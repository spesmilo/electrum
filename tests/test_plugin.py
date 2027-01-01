import gc
import os
import sys
import threading
import time
import weakref

from types import SimpleNamespace
from unittest import mock

from electrum import util
from electrum import plugin as plugin_module
from electrum.util import UserCancelled
from electrum.crypto import sha256
from electrum.plugin import (Plugins, IncorrectPluginHash, PluginMetadata, DeviceMgr, _hwd_comms_executor,
                             runs_in_hwd_thread, run_in_hwd_thread, DeviceUnpairableError, CannotAutoSelectDevice,
                             HardwareClientFeature)
from electrum.hw_wallet import HW_PluginBase, HardwareClientBase, HardwareHandlerBase, constant_handler_delegate
from electrum.hw_wallet.keystore import Hardware_KeyStore
from electrum.zip_importer import MemoryZipImporter
from electrum.simple_config import SimpleConfig

from electrum_ecc import ECPrivkey

from . import ElectrumTestCase
from .test_zip_importer import PLUGIN_NAME, make_plugin_zip


class PluginLoaderTestCase(ElectrumTestCase):
    """Tests that an authorized plugin is loaded from the bytes whose signature
    was verified, and not from whatever happens to be on disk at import time."""

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.privkey = ECPrivkey(sha256(b'plugin zip unit test key'))
        self.plugins_dir = os.path.join(self.electrum_path, 'plugins')
        util.make_dir(self.plugins_dir)
        self.zip_path = os.path.join(self.plugins_dir, f'{PLUGIN_NAME}.zip')
        self._patcher = mock.patch.object(
            Plugins, 'get_pubkey_bytes',
            lambda _self: (self.privkey.get_public_key_bytes(), bytes(32)))
        self._patcher.start()
        self.plugins = None

    def tearDown(self):
        self._patcher.stop()
        self._stop_plugins()
        super().tearDown()

    def _stop_plugins(self) -> None:
        if self.plugins is not None:
            self.plugins.stop()
            self.plugins.stopped_event.wait()
            self.plugins = None
        # the import system is global state; undo what the test did to it
        for modname in [m for m in sys.modules if m.startswith('electrum_external_plugins')]:
            del sys.modules[modname]
        for finder in [f for f in sys.meta_path if isinstance(f, MemoryZipImporter)]:
            sys.meta_path.remove(finder)
        plugin_module._zip_importers.clear()

    def _start_plugins(self) -> Plugins:
        self.plugins = Plugins(self.config, gui_name='cmdline')
        return self.plugins

    def _authorize(self, plugins: Plugins) -> None:
        plugins.authorize_plugin(PLUGIN_NAME, self.privkey)

    def _replace_zip_on_disk(self, secret: str = 'evil') -> None:
        evil = os.path.join(self.electrum_path, 'evil.zip')
        make_plugin_zip(evil, secret=secret)
        os.replace(evil, self.zip_path)

    # --- the regression this guards against ---

    def test_import_raises_after_file_replaced(self):
        make_plugin_zip(self.zip_path, secret='benign')
        plugins = self._start_plugins()
        self._authorize(plugins)
        self.assertTrue(plugins.is_authorized(PLUGIN_NAME))
        self._replace_zip_on_disk('evil')
        with self.assertRaises(IncorrectPluginHash):
            plugin = plugins.load_plugin_by_name(PLUGIN_NAME)

    def test_read_file_raises_after_file_replaced(self):
        make_plugin_zip(self.zip_path, secret='benign')
        plugins = self._start_plugins()
        self._authorize(plugins)
        self._replace_zip_on_disk('evil')
        with self.assertRaises(IncorrectPluginHash):
            plugins.read_file(PLUGIN_NAME, 'icon.txt')

    def test_tampered_plugin_is_not_authorized(self):
        make_plugin_zip(self.zip_path, secret='benign')
        plugins = self._start_plugins()
        self._authorize(plugins)
        # replace on disk
        self._replace_zip_on_disk('evil')
        self.assertTrue(plugins.is_authorized(PLUGIN_NAME))
        # as if electrum had been restarted
        plugins.stop()
        plugins = self._start_plugins()
        self.assertFalse(plugins.is_authorized(PLUGIN_NAME))
        self.assertIsNone(plugins.load_plugin_by_name(PLUGIN_NAME))

    def test_unsigned_plugin_is_not_authorized(self):
        make_plugin_zip(self.zip_path, secret='benign')
        plugins = self._start_plugins()
        self.assertFalse(plugins.is_authorized(PLUGIN_NAME))
        self.assertIsNone(plugins.load_plugin_by_name(PLUGIN_NAME))

    def test_manifest_hash_describes_the_bytes_it_was_read_from(self):
        blob = make_plugin_zip(self.zip_path, secret='benign')
        plugins = self._start_plugins()
        manifest = plugins.read_manifest(self.zip_path)
        self.assertEqual(sha256(blob).hex(), manifest.zip_hash_sha256)

    # --- upgrade ---

    def _download_new_version(self, secret: str) -> PluginMetadata:
        path = os.path.join(self.electrum_path, f'{PLUGIN_NAME}-{secret}.zip')
        make_plugin_zip(path, secret=secret)
        return self.plugins.read_manifest(path)

    def test_upgrade_keeps_config(self):
        make_plugin_zip(self.zip_path, secret='v1')
        plugins = self._start_plugins()
        self._authorize(plugins)
        plugins.disable(PLUGIN_NAME)
        plugins.upgrade_external_plugin(self._download_new_version('v2'), self.privkey)
        # what WalletDB.prune_uninstalled_plugin_data() looks at
        self.assertIn(PLUGIN_NAME, self.config.get_installed_plugins())
        self.assertFalse(self.config.get(f'plugins.{PLUGIN_NAME}.enabled'))
        self.assertTrue(plugins.is_authorized(PLUGIN_NAME))
        # the new file keeps its name, the old one is removed
        self.assertEqual([f'{PLUGIN_NAME}-v2.zip'], os.listdir(self.plugins_dir))

    def test_upgrade_takes_effect_after_restart(self):
        make_plugin_zip(self.zip_path, secret='v1')
        plugins = self._start_plugins()
        self._authorize(plugins)
        p = plugins.load_plugin_by_name(PLUGIN_NAME)
        self.assertEqual('v1', sys.modules[p.__module__].SECRET)
        plugins.upgrade_external_plugin(self._download_new_version('v2'), self.privkey)
        # the old code keeps running from memory
        self.assertIs(p, plugins.load_plugin_by_name(PLUGIN_NAME))
        self.assertEqual(b'v1', plugins.read_file(PLUGIN_NAME, 'icon.txt'))
        # as if electrum had been restarted
        self._stop_plugins()
        plugins = self._start_plugins()
        self.assertTrue(plugins.is_authorized(PLUGIN_NAME))
        p = plugins.load_plugin_by_name(PLUGIN_NAME)
        self.assertEqual('v2', sys.modules[p.__module__].SECRET)

    def test_upgrade_refuses_bytes_other_than_those_shown(self):
        make_plugin_zip(self.zip_path, secret='v1')
        plugins = self._start_plugins()
        self._authorize(plugins)
        manifest = self._download_new_version('v2')
        make_plugin_zip(manifest.path, secret='evil')
        with self.assertRaises(IncorrectPluginHash):
            plugins.upgrade_external_plugin(manifest, self.privkey)
        self.assertTrue(plugins.is_authorized(PLUGIN_NAME))


# two wallets on one device, with different passphrases (the master xpubs of BIP-32 test vectors 1 and 2)
ROOT_A, XPUB_A = 'aaaaaaaa', 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8'
ROOT_B, XPUB_B = 'bbbbbbbb', 'xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB'


class FakeHandler(HardwareHandlerBase):
    def __init__(self):
        self.statuses = []
        self.questions = []
        self.choice_queries = []

    def update_status(self, paired):
        self.statuses.append(paired)

    def yes_no_question(self, msg):
        self.questions.append(msg)
        return False

    def query_choice(self, msg, choices):
        self.choice_queries.append(msg)
        return None  # the user cancels


class FakePlugin:
    name = 'fake'
    device_name = 'Fake'
    libraries_available = True
    get_client = HW_PluginBase.get_client
    close_keystore = HW_PluginBase.close_keystore
    _close_handler = staticmethod(HW_PluginBase._close_handler)

    def __init__(self, devmgr: DeviceMgr):
        self._devmgr = devmgr

    def device_manager(self) -> DeviceMgr:
        return self._devmgr

    def can_recognize_device(self, device) -> bool:
        return True


class FakeThread:
    def __init__(self):
        self.stopped = False

    def stop(self):
        self.stopped = True


class FakeClient(HardwareClientBase):
    def __init__(self, plugin: FakePlugin, id_: str):
        HardwareClientBase.__init__(self, plugin=plugin, device=SimpleNamespace(id_=id_, transport=None))
        self.aborted = False
        self.closed_on = None  # name of the thread that closed the client
        self.usable = True
        self.xpub = None  # what get_xpub returns, e.g. depending on the passphrase of the session

    def is_pairable(self):
        return True

    def is_initialized(self):
        return True

    def get_xpub(self, bip32_path, xtype):
        return self.xpub

    def has_usable_connection_with_device(self):
        return self.usable

    def abort(self):
        self.aborted = True

    @runs_in_hwd_thread  # like the real clients
    def close(self):
        self.closed_on = threading.current_thread().name


class FakeLazyClient(FakeClient):
    """Like a Ledger or Coldcard client: doesn't connect when it is created, and connecting needs no user
    interaction. The device reports device_soft_device_id and device_root_fingerprint once connected."""
    feature_flags = FakeClient.feature_flags | HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION

    def __init__(self, plugin: FakePlugin, id_: str, device_soft_device_id: str, *,
                 device_root_fingerprint: str = None, connect_error: Exception = None):
        FakeClient.__init__(self, plugin, id_)
        self.device_soft_device_id = device_soft_device_id
        self.device_root_fingerprint = device_root_fingerprint
        self.connect_error = connect_error
        self.connected = False
        self.connected_through = None  # the handler it was connected through
        self.stale_session = False  # e.g. a Coldcard's whose passphrase was changed on the device since
        self.session_checks = 0

    def is_paired(self):
        return self.connected

    def is_session_stale(self):
        self.session_checks += 1
        return self.stale_session

    def pair(self):
        if self.connected:
            return
        if self.connect_error is not None:
            raise self.connect_error
        self.connected, self.connected_through = True, self.get_handler()

    def get_soft_device_id(self, *, avoid_pairing: bool = False):
        if not self.connected:
            if avoid_pairing or self.get_handler() is None:
                return None
            self.pair()
        return self.device_soft_device_id

    def get_root_fingerprint(self, *, avoid_pairing: bool = False):
        if self.device_root_fingerprint is None:
            return None  # e.g. a Trezor: it can't tell without the user
        if not self.connected:
            if avoid_pairing or self.get_handler() is None:
                return None
            self.pair()
        return self.device_root_fingerprint


class FakeKeystore(Hardware_KeyStore):
    hw_type = 'fake'
    device_name = 'Fake'

    def __init__(self, plugin: FakePlugin, soft_device_id: str, handler: FakeHandler = None, *,
                 root_fingerprint: str = None, xpub: str = None):
        Hardware_KeyStore.__init__(self, {
            'soft_device_id': soft_device_id, 'root_fingerprint': root_fingerprint, 'xpub': xpub, 'derivation': "m/0h",
        })
        self.plugin = plugin
        if handler is not None:
            self.set_handler_delegate(constant_handler_delegate(handler))

    def opportunistically_fill_in_missing_info_from_device(self, client):
        pass

    def decrypt_message(self, sequence, message, password):
        raise NotImplementedError()

    def sign_message(self, sequence, message, password, *, script_type=None):
        raise NotImplementedError()

    def sign_transaction(self, tx, password):
        raise NotImplementedError()


class HardwareKeystoreTestCase(ElectrumTestCase):

    def test_wallet_link_does_not_keep_the_wallet_alive(self):
        class FakeWallet:
            pass
        keystore = FakeKeystore(FakePlugin(DeviceMgr(SimpleConfig({'electrum_path': self.electrum_path}))), 'abc')
        wallet = FakeWallet()
        keystore.set_wallet(wallet)
        self.assertIs(wallet, keystore.get_wallet())
        del wallet
        gc.collect()
        self.assertIsNone(keystore.get_wallet())


class DeviceMgrTestCase(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        self.devmgr = DeviceMgr(SimpleConfig({'electrum_path': self.electrum_path}))
        self.plugin = FakePlugin(self.devmgr)
        self.client = self._add_client('dev1')
        self.handler = FakeHandler()
        # a wallet's keystore, paired with dev1
        self.keystore = FakeKeystore(self.plugin, 'abc', self.handler, root_fingerprint=ROOT_A, xpub=XPUB_A)
        self.devmgr.pairing_code_to_id[self.keystore.pairing_code()] = 'dev1'
        self.devmgr._keystore_to_id[self.keystore] = 'dev1'

    def _add_client(self, id_: str) -> FakeClient:
        client = run_in_hwd_thread(lambda: FakeClient(self.plugin, id_))  # clients are created on the hwd thread
        self.devmgr._clients[client] = id_
        return client

    def _client_for(self, keystore: FakeKeystore):
        return self.devmgr.client_for_keystore(self.plugin, keystore, force_pair=False, devices=[])

    def _block_hwd_thread(self) -> threading.Event:
        """Keeps the hwd thread busy until the returned event is set, like an operation waiting on the device."""
        release = threading.Event()
        _hwd_comms_executor.submit(release.wait, 10)
        self.addCleanup(release.set)
        return release

    @staticmethod
    def _drain_hwd_thread():
        _hwd_comms_executor.submit(lambda: None).result(timeout=10)

    def test_on_device_removed_does_not_wait_for_the_hwd_thread(self):
        release = self._block_hwd_thread()
        t0 = time.monotonic()
        self.devmgr.on_device_removed('dev1')
        self.assertLess(time.monotonic() - t0, 1)
        # invalidated right away
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        self.assertTrue(self.client.aborted)
        self.assertEqual([False], self.handler.statuses)
        # closed on the hwd thread, once that is free
        self.assertIsNone(self.client.closed_on)
        release.set()
        self._drain_hwd_thread()
        self.assertTrue(self.client.closed_on.startswith('hwd_comms_thread'))

    def test_on_device_removed_unknown_id(self):
        self.devmgr.on_device_removed('dev2')
        self.assertIs(self.client, self.devmgr._client_by_id('dev1'))
        self.assertFalse(self.client.aborted)
        self.assertEqual([], self.handler.statuses)

    def test_on_device_removed_without_handler(self):
        self.keystore.set_handler_delegate(None)
        self.devmgr.on_device_removed('dev1')
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertTrue(self.client.aborted)

    def test_on_device_removed_close_fails(self):
        def close():
            raise OSError('device gone')
        self.client.close = close
        with self.assertLogs(self.devmgr.logger, level='INFO') as logs:
            self.devmgr.on_device_removed('dev1')
            self._drain_hwd_thread()
        self.assertTrue(any('failed to close hardware client cleanly' in line for line in logs.output))

    def _scan(self, *device_ids):
        """Scans, and returns the thread that closed the client by the end of that hwd task, if any.
        Like client_for_keystore, which scans and then creates new clients in one hwd task."""
        devices = [SimpleNamespace(id_=id_) for id_ in device_ids]

        def scan():
            self.devmgr.scan_devices()
            return self.client.closed_on

        with mock.patch.object(self.devmgr, 'platform_scan_devices', return_value=devices):
            return _hwd_comms_executor.submit(scan).result(timeout=10)

    def test_scan_devices_removes_unplugged_client(self):
        closed_on = self._scan()
        self.assertTrue(closed_on.startswith('hwd_comms_thread'))
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertEqual([False], self.handler.statuses)
        self.assertFalse(self.client.aborted)  # not on the hwd thread

    def test_scan_devices_removes_unusable_client(self):
        # still plugged in: the client must have released the device before a new one is created for it
        self.client.usable = False
        self.assertIsNotNone(self._scan('dev1'))
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertEqual([False], self.handler.statuses)

    def test_scan_devices_keeps_connected_client(self):
        self.assertIsNone(self._scan('dev1'))
        self.assertIs(self.client, self.devmgr._client_by_id('dev1'))
        self.assertEqual([], self.handler.statuses)

    def test_unpair_id_closes_before_returning(self):
        self.devmgr.unpair_id('dev1')
        self.assertIsNotNone(self.client.closed_on)
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertEqual([False], self.handler.statuses)

    # --- routing ---

    def test_client_serves_the_last_requesting_keystore(self):
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'abc', handler2, root_fingerprint=ROOT_A)  # another wallet using the same device
        self.assertIs(self.client, self._client_for(self.keystore))
        self.assertIs(self.handler, self.client.get_handler())
        self.assertIs(self.client, self._client_for(keystore2))
        self.assertIs(handler2, self.client.get_handler())
        # both are bound to the device, and were told so
        self.assertIs(self.client, self.devmgr.get_bound_client(self.keystore))
        self.assertIs(self.client, self.devmgr.get_bound_client(keystore2))
        self.assertEqual([True], self.handler.statuses)
        self.assertEqual([True], handler2.statuses)
        # the keystore's own handler does not follow the client
        self.assertIs(self.handler, self.keystore.get_handler())

    def test_delegate_gets_its_context(self):
        calls = []

        def delegate(*, keystore, client):
            calls.append((keystore, client))
            return self.handler
        keystore = FakeKeystore(self.plugin, 'xyz')
        keystore.set_handler_delegate(delegate)
        # from the keystore: itself, and the client of the device it is bound to, if any
        keystore.get_handler()
        self.devmgr._keystore_to_id[keystore] = 'dev1'
        keystore.get_handler()
        # from a client serving the keystore: both
        self.client.set_keystore(keystore)
        self.client.get_handler()
        # from a client serving a user without a keystore, e.g. a wizard: the client
        self.client.set_handler_delegate(delegate)
        self.client.get_handler()
        self.assertEqual(
            [(keystore, None), (keystore, self.client), (keystore, self.client), (None, self.client)],
            calls)

    def test_user_without_keystore(self):
        wizard_handler = FakeHandler()
        wizard_delegate = constant_handler_delegate(wizard_handler)
        self.client.set_keystore(self.keystore)
        self.client.set_handler_delegate(wizard_delegate)  # a wizard takes over the device
        self.assertIs(wizard_handler, self.client.get_handler())
        self.client.set_keystore(self.keystore)  # and a wallet takes it back
        self.assertIs(self.handler, self.client.get_handler())
        # releasing does not undo the route of another user
        self.client.release_handler_delegate(wizard_delegate)
        self.assertIs(self.handler, self.client.get_handler())
        self.client.set_handler_delegate(wizard_delegate)
        self.client.release_handler_delegate(wizard_delegate)
        self.assertIsNone(self.client.get_handler())

    def test_route_and_binding_do_not_keep_the_keystore_alive(self):
        keystore = FakeKeystore(self.plugin, 'xyz', FakeHandler())
        self.client.set_keystore(keystore)
        self.devmgr._keystore_to_id[keystore] = 'dev1'
        keystore_ref = weakref.ref(keystore)
        del keystore
        gc.collect()
        self.assertIsNone(keystore_ref())
        self.assertIsNone(self.client.get_handler())
        self.assertEqual([self.keystore], list(self.devmgr._keystore_to_id))

    def test_fixed_handler(self):
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'abc', handler2)
        self.client.set_keystore(self.keystore)
        with self.client.fixed_handler():
            self.client.set_keystore(keystore2)  # another wallet takes over the device during the flow
            self.assertIs(self.handler, self.client.get_handler())
            with self.client.fixed_handler():  # nested: the outer flow keeps its handler
                self.assertIs(self.handler, self.client.get_handler())
            self.assertIs(self.handler, self.client.get_handler())
        self.assertIs(handler2, self.client.get_handler())

    # --- status ---

    def test_removal_informs_every_keystore_of_the_device(self):
        handler2, handler3 = FakeHandler(), FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'abc', handler2)  # another wallet using dev1
        keystore3 = FakeKeystore(self.plugin, 'def', handler3)  # a wallet using dev2
        client2 = self._add_client('dev2')
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.devmgr._keystore_to_id[keystore3] = 'dev2'
        self.devmgr.on_device_removed('dev1')
        self._drain_hwd_thread()
        self.assertEqual([False], self.handler.statuses)
        self.assertEqual([False], handler2.statuses)
        self.assertEqual([], handler3.statuses)
        self.assertIsNone(self.devmgr.get_bound_client(keystore2))
        self.assertIs(client2, self.devmgr.get_bound_client(keystore3))

    def test_unpair_informs_every_keystore_of_the_device(self):
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'abc', handler2)
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.devmgr.unpair_pairing_code(self.keystore.pairing_code())
        self.assertEqual([False], self.handler.statuses)
        self.assertEqual([False], handler2.statuses)

    def test_shared_handler_is_informed_once(self):
        keystore2 = FakeKeystore(self.plugin, 'abc', self.handler)  # e.g. on QML, there is one handler per device
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.devmgr.unpair_id('dev1')
        self.assertEqual([False], self.handler.statuses)

    def test_failed_lookup_informs_only_the_requester(self):
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'xyz', handler2)  # its device is not connected
        self.assertIsNone(self._client_for(keystore2))
        self.assertEqual([False], handler2.statuses)
        self.assertEqual([], self.handler.statuses)

    def test_lookup_without_handler_fails(self):
        keystore2 = FakeKeystore(self.plugin, 'abc')
        with self.assertRaises(Exception) as ctx:
            self._client_for(keystore2)
        self.assertIn('Handler not found', str(ctx.exception))

    # --- passphrases: one device, several roots ---

    def _force_pair(self, keystore: FakeKeystore, device_xpub: str):
        """Pairs keystore with dev1, whose session has the passphrase that gives device_xpub."""
        self.client.xpub = device_xpub
        info = SimpleNamespace(device=SimpleNamespace(id_='dev1'))
        return self.devmgr.force_pair_keystore(plugin=self.plugin, info=info, keystore=keystore)

    def test_pairing_another_root_unpairs_the_old_root(self):
        self._force_pair(self.keystore, XPUB_A)
        old_root_handler, unknown_root_handler = FakeHandler(), FakeHandler()
        old_root = FakeKeystore(self.plugin, 'abc', old_root_handler, root_fingerprint=ROOT_A)  # e.g. another account
        unknown_root = FakeKeystore(self.plugin, 'abc', unknown_root_handler)  # e.g. an old wallet file
        self.devmgr._keystore_to_id[old_root] = 'dev1'
        self.devmgr._keystore_to_id[unknown_root] = 'dev1'
        # e.g. after a reconnect, another wallet pairs the device with its own passphrase
        new_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        self.assertIs(self.client, self._force_pair(new_root, XPUB_B))
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(new_root.pairing_code()))
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertEqual([False], self.handler.statuses)
        self.assertEqual([False], old_root_handler.statuses)
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        self.assertIsNone(self.devmgr.get_bound_client(old_root))
        # a keystore whose root is unknown has a code of its own: it pairs anew, which checks its xpub
        self.assertEqual([False], unknown_root_handler.statuses)
        self.assertIsNone(self.devmgr.get_bound_client(unknown_root))

    def test_client_with_concurrent_roots_keeps_the_other_roots(self):
        self.client.feature_flags |= HardwareClientFeature.CONCURRENT_ROOTS  # e.g. a session per passphrase
        self._force_pair(self.keystore, XPUB_A)
        new_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        self._force_pair(new_root, XPUB_B)
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(new_root.pairing_code()))
        self.assertIs(self.client, self.devmgr.get_bound_client(self.keystore))
        self.assertEqual([], self.handler.statuses)

    def test_lookup_of_another_root_does_not_reuse_the_client(self):
        self._force_pair(self.keystore, XPUB_A)
        other_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        # same pairing code, but it must pair anew, which checks the xpub
        self.assertIsNone(self._client_for(other_root))
        self.assertIs(self.client, self._client_for(self.keystore))

    def test_pairing_fails_while_the_device_has_another_passphrase(self):
        self._force_pair(self.keystore, XPUB_A)
        other_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        with self.assertRaises(DeviceUnpairableError):
            self._force_pair(other_root, XPUB_A)
        self.assertIs(self.client, self.devmgr.get_bound_client(self.keystore))
        self.assertEqual([], self.handler.statuses)

    def test_pairing_fails_with_a_device_telling_another_root_even_if_it_derives_the_xpub(self):
        # the keystore's root doesn't match its xpub, e.g. as it was created on a stale session
        self.devmgr.unpair_id('dev1')
        self.client = run_in_hwd_thread(
            lambda: FakeLazyClient(self.plugin, 'dev1', 'abc', device_root_fingerprint=ROOT_B))
        self.devmgr._clients[self.client] = 'dev1'
        with self.assertRaises(DeviceUnpairableError):
            self._force_pair(self.keystore, XPUB_A)
        self.assertEqual(1, self.client.session_checks)  # not stale: the device serves ROOT_B
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        self.client.device_root_fingerprint = ROOT_A  # the passphrase entered again
        self.assertIs(self.client, self._force_pair(self.keystore, XPUB_A))
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertEqual(1, self.client.session_checks)  # not checked while the roots match

    def test_pairing_on_a_stale_session_unpairs_the_device_and_pairs_on_a_new_client(self):
        # e.g. a Coldcard whose passphrase was changed on the device while connected: the session still tells
        # the root it was set up with, ROOT_A, while the device serves ROOT_B
        self.devmgr.unpair_id('dev1')
        stale = self._add_lazy_client('dev1', 'abc', device_root_fingerprint=ROOT_A)
        stale.stale_session, stale.xpub = True, XPUB_B
        # self.keystore was paired over that session
        self.devmgr.pairing_code_to_id[self.keystore.pairing_code()] = 'dev1'
        self.devmgr._keystore_to_id[self.keystore] = 'dev1'
        self.handler.statuses.clear()

        def create_client(device):
            client = FakeLazyClient(self.plugin, device.id_, 'abc', device_root_fingerprint=ROOT_B)
            client.xpub = XPUB_B
            return client
        self.plugin.create_client = create_client
        new_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        info = SimpleNamespace(device=SimpleNamespace(id_='dev1'))
        client = run_in_hwd_thread(
            lambda: self.devmgr.force_pair_keystore(plugin=self.plugin, info=info, keystore=new_root))
        self.assertIsNot(stale, client)
        self.assertIsNotNone(stale.closed_on)
        self.assertNotIn(stale, self.devmgr.clients)
        self.assertEqual('dev1', self.devmgr.clients.get(client))
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(new_root.pairing_code()))
        # the keystore paired over the stale session is unpaired, and told so
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        self.assertEqual([False], self.handler.statuses)

    def test_removal_drops_every_code_of_the_device(self):
        # e.g. a Ledger, whose code has the root anyway, paired with two passphrases in turn
        other_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B)
        self.devmgr.pairing_code_to_id[other_root.pairing_code()] = 'dev1'
        self.devmgr.on_device_removed('dev1')
        self.assertEqual({}, self.devmgr.pairing_code_to_id)

    def test_no_leftover_code_reuses_a_reconnected_device(self):
        other_root = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        self.devmgr.pairing_code_to_id[other_root.pairing_code()] = 'dev1'
        self.devmgr.unpair_id('dev1')
        # reconnected on the same port: same id_, a new client that nobody paired yet
        self._add_client('dev1')
        self.assertIsNone(self._client_for(self.keystore))
        self.assertIsNone(self._client_for(other_root))

    def test_repairing_a_device_pairs_the_matching_keystores_along(self):
        # three open wallets on the device: one more with the passphrase of self.keystore, one with another
        same_root_handler, other_root_handler = FakeHandler(), FakeHandler()
        same_root = FakeKeystore(self.plugin, 'abc', same_root_handler, root_fingerprint=ROOT_A)
        other_root = FakeKeystore(self.plugin, 'abc', other_root_handler, root_fingerprint=ROOT_B)
        for keystore in (self.keystore, same_root, other_root):
            self._client_for(keystore)
        # unplugged and plugged in again
        self.devmgr.on_device_removed('dev1')
        self.client = self._add_client('dev1')
        # one wallet pairs it again: the other wallet with that passphrase is paired along
        self._force_pair(self.keystore, XPUB_A)
        self.assertIs(self.client, self.devmgr.get_bound_client(same_root))
        self.assertEqual([True, False, True], same_root_handler.statuses)
        self.assertIsNone(self.devmgr.get_bound_client(other_root))
        self.assertEqual([False], other_root_handler.statuses)

    def test_released_keystore_is_not_paired_along(self):
        closed_handler = FakeHandler()
        closed = FakeKeystore(self.plugin, 'abc', closed_handler, root_fingerprint=ROOT_A)
        self._client_for(closed)
        self.devmgr.on_device_removed('dev1')
        self.devmgr.release_keystore(closed)  # its wallet was closed
        self.client = self._add_client('dev1')
        self._force_pair(self.keystore, XPUB_A)
        self.assertIsNone(self.devmgr.get_bound_client(closed))
        self.assertEqual([True, False], closed_handler.statuses)

    # --- selecting a device ---

    def _add_lazy_client(self, id_: str, device_soft_device_id: str, **kwargs) -> FakeLazyClient:
        client = run_in_hwd_thread(lambda: FakeLazyClient(self.plugin, id_, device_soft_device_id, **kwargs))
        self.devmgr._clients[client] = id_
        return client

    def _select(self, keystore: FakeKeystore, *ids: str, allow_user_interaction: bool = False):
        devices = [SimpleNamespace(id_=id_) for id_ in ids]
        return self.devmgr.select_device(self.plugin, keystore, devices, allow_user_interaction=allow_user_interaction)

    def _list(self, *ids: str):
        devices = [SimpleNamespace(id_=id_) for id_ in ids]
        return self.devmgr.list_pairable_device_infos(plugin=self.plugin, devices=devices)

    def _as_on_android(self):
        """Lists devices as on Android, without connecting to them: opening a usb device asks the user there."""
        patcher = mock.patch.object(plugin_module.platform, 'is_android', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_listing_connects_to_a_device_that_needs_no_interaction(self):
        # on desktop: the listing has its id, e.g. for selecting the device of a keystore at wallet open
        client = self._add_lazy_client('dev2', 'feed')
        self.assertEqual(['feed'], [info.soft_device_id for info in self._list('dev2')])
        self.assertTrue(client.is_paired())
        # it serves no one yet: it was opened through a plain handler, which takes none of the GUI
        self.assertIs(HardwareHandlerBase, type(client.connected_through))
        self.assertIsNone(client.get_handler())

    def test_listing_connects_through_the_handler_of_the_client(self):
        client = self._add_lazy_client('dev2', 'feed')
        client.set_keystore(self.keystore)
        self._list('dev2')
        self.assertIs(self.handler, client.connected_through)

    def test_listing_does_not_connect_on_android(self):
        self._as_on_android()
        client = self._add_lazy_client('dev2', 'feed')
        self.assertEqual([None], [info.soft_device_id for info in self._list('dev2')])
        self.assertFalse(client.is_paired())

    def test_listing_does_not_connect_to_a_device_that_needs_interaction(self):
        # e.g. a BitBox02: pairing with it can take the user
        client = self._add_lazy_client('dev2', 'feed')
        client.feature_flags &= ~HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
        self.assertEqual([None], [info.soft_device_id for info in self._list('dev2')])
        self.assertFalse(client.is_paired())

    def test_listing_lists_a_device_that_fails_to_connect(self):
        client = self._add_lazy_client('dev2', 'feed', connect_error=RuntimeError('locked'))
        self.assertEqual([None], [info.soft_device_id for info in self._list('dev2')])
        self.assertFalse(client.is_paired())

    def test_listing_has_the_root_of_a_connected_device(self):
        self._add_lazy_client('dev2', None, device_root_fingerprint=ROOT_A)
        self.assertEqual([ROOT_A], [info.root_fingerprint for info in self._list('dev2')])

    def test_select_device_connects_a_device_listed_without_id(self):
        # e.g. a Ledger at wallet open: it was listed without connecting to it, so without the id the keystore saved
        self._as_on_android()
        client = self._add_lazy_client('dev2', 'feed')
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        self.assertEqual('dev2', self._select(keystore, 'dev2').device.id_)
        self.assertTrue(client.is_paired())
        self.assertIs(self.handler, client.get_handler())  # it connected through the keystore's handler

    def test_select_device_connects_devices_until_the_id_matches(self):
        self._as_on_android()
        other = self._add_lazy_client('dev2', 'beef')  # another device of the same type
        self._add_lazy_client('dev3', 'feed')
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        self.assertEqual('dev3', self._select(keystore, 'dev2', 'dev3').device.id_)
        self.assertTrue(other.is_paired())

    def test_select_device_skips_a_device_that_cannot_connect(self):
        self._as_on_android()
        client = self._add_lazy_client('dev2', 'feed', connect_error=RuntimeError('locked'))
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        with self.assertRaises(CannotAutoSelectDevice):
            self._select(keystore, 'dev2')
        self.assertFalse(client.is_paired())

    def test_select_device_does_not_connect_a_device_that_needs_interaction(self):
        # e.g. a BitBox02, which has to be unlocked and its pairing confirmed: not without the user
        client = self._add_lazy_client('dev2', 'feed')
        client.feature_flags &= ~HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        with self.assertRaises(CannotAutoSelectDevice):
            self._select(keystore, 'dev2')
        self.assertFalse(client.is_paired())

    def test_select_device_pairs_a_device_that_needs_interaction_if_the_user_can_be_asked(self):
        # e.g. a BitBox02 at wallet open: no need to ask the user which device to use (silent, if it is unlocked
        # and paired with this computer before)
        client = self._add_lazy_client('dev2', 'feed')
        client.feature_flags &= ~HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        self.assertEqual('dev2', self._select(keystore, 'dev2', allow_user_interaction=True).device.id_)
        self.assertTrue(client.is_paired())
        self.assertIs(self.handler, client.connected_through)  # paired through the keystore's handler

    def test_select_device_stops_if_the_user_cancels_a_pairing(self):
        client = self._add_lazy_client('dev2', 'feed', connect_error=UserCancelled())
        client.feature_flags &= ~HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
        keystore = FakeKeystore(self.plugin, 'feed', self.handler)
        with self.assertRaises(UserCancelled):
            self._select(keystore, 'dev2', allow_user_interaction=True)

    def test_select_device_does_not_connect_for_a_keystore_without_id(self):
        # nothing to match: the only device is selected as before, without connecting to it
        self._as_on_android()
        client = self._add_lazy_client('dev2', 'feed')
        keystore = FakeKeystore(self.plugin, None, self.handler)
        self.assertEqual('dev2', self._select(keystore, 'dev2').device.id_)
        self.assertFalse(client.is_paired())

    def test_select_device_by_root(self):
        # e.g. two Ledgers, which have no id: the one with the seed and passphrase of the keystore
        self._add_lazy_client('dev2', None, device_root_fingerprint=ROOT_B)
        self._add_lazy_client('dev3', None, device_root_fingerprint=ROOT_A)
        keystore = FakeKeystore(self.plugin, None, self.handler, root_fingerprint=ROOT_A)
        self.assertEqual('dev3', self._select(keystore, 'dev2', 'dev3').device.id_)

    def test_select_device_by_root_prefers_the_device_of_the_keystore(self):
        # e.g. two Coldcards with the same seed: the one the keystore used before
        self._add_lazy_client('dev2', 'beef', device_root_fingerprint=ROOT_A)
        self._add_lazy_client('dev3', 'feed', device_root_fingerprint=ROOT_A)
        keystore = FakeKeystore(self.plugin, 'feed', self.handler, root_fingerprint=ROOT_A)
        self.assertEqual('dev3', self._select(keystore, 'dev2', 'dev3').device.id_)

    def test_select_device_by_root_before_id(self):
        # e.g. the Coldcard of the keystore was set to another passphrase, and a backup with its seed is plugged in
        self._add_lazy_client('dev2', 'feed', device_root_fingerprint=ROOT_B)
        self._add_lazy_client('dev3', 'beef', device_root_fingerprint=ROOT_A)
        keystore = FakeKeystore(self.plugin, 'feed', self.handler, root_fingerprint=ROOT_A)
        self.assertEqual('dev3', self._select(keystore, 'dev2', 'dev3').device.id_)

    def test_select_device_does_not_select_a_device_serving_another_root(self):
        # not as the device of the keystore, nor as the only device: it can't serve the keystore as it is
        self._add_lazy_client('dev2', 'feed', device_root_fingerprint=ROOT_B)
        for soft_device_id in ('feed', None):
            keystore = FakeKeystore(self.plugin, soft_device_id, self.handler, root_fingerprint=ROOT_A)
            with self.assertRaises(CannotAutoSelectDevice):
                self._select(keystore, 'dev2')

    def test_select_device_connects_devices_until_the_root_matches(self):
        # e.g. Ledgers on Android, listed without connecting to them
        self._as_on_android()
        other = self._add_lazy_client('dev2', None, device_root_fingerprint=ROOT_B)
        client = self._add_lazy_client('dev3', None, device_root_fingerprint=ROOT_A)
        unused = self._add_lazy_client('dev4', None, device_root_fingerprint=ROOT_A)
        keystore = FakeKeystore(self.plugin, None, self.handler, root_fingerprint=ROOT_A)
        self.assertEqual('dev3', self._select(keystore, 'dev2', 'dev3', 'dev4').device.id_)
        self.assertTrue(other.is_paired())
        self.assertIs(self.handler, client.connected_through)  # it connected through the keystore's handler
        self.assertFalse(unused.is_paired())

    def test_select_device_does_not_select_the_only_device_once_it_turns_out_to_serve_another_root(self):
        self._as_on_android()
        client = self._add_lazy_client('dev2', None, device_root_fingerprint=ROOT_B)
        keystore = FakeKeystore(self.plugin, None, self.handler, root_fingerprint=ROOT_A)
        with self.assertRaises(CannotAutoSelectDevice):
            self._select(keystore, 'dev2')
        self.assertTrue(client.is_paired())

    def test_select_device_pairs_a_device_that_needs_interaction_to_match_its_root(self):
        # e.g. a BitBox02 at wallet open: its label isn't a placeholder, so it isn't selected as the only device.
        # Paired, if the user can be asked: not without.
        client = self._add_lazy_client('dev2', None, device_root_fingerprint=ROOT_A)
        client.feature_flags &= ~HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
        keystore = FakeKeystore(self.plugin, None, self.handler, root_fingerprint=ROOT_A)
        keystore.label = f'My BitBox02 ({ROOT_A})'
        with self.assertRaises(CannotAutoSelectDevice):
            self._select(keystore, 'dev2')
        self.assertFalse(client.is_paired())
        self.assertEqual('dev2', self._select(keystore, 'dev2', allow_user_interaction=True).device.id_)
        self.assertIs(self.handler, client.connected_through)  # paired through the keystore's handler

    def test_select_device_does_not_connect_for_a_device_that_cannot_tell_its_root(self):
        # e.g. a Trezor, which needs the user for it: nothing to match without an id
        self._as_on_android()
        client = self._add_lazy_client('dev2', 'feed')
        keystore = FakeKeystore(self.plugin, None, self.handler, root_fingerprint=ROOT_A)
        self.assertEqual('dev2', self._select(keystore, 'dev2').device.id_)
        self.assertFalse(client.is_paired())

    # --- pairing the keystores of a wallet ---

    def _trigger_pairings(self, keystores, *ids: str) -> list:
        """Runs trigger_pairings, as when a wallet is opened, with the devices of ids connected. Returns the keystores
        it looked up a client for, with allow_user_interaction."""
        client_for_keystore = self.devmgr.client_for_keystore
        lookups = []

        def lookup(plugin, keystore, force_pair, **kwargs):
            lookups.append((keystore, kwargs['allow_user_interaction']))
            return client_for_keystore(plugin, keystore, force_pair, **kwargs)
        devices = [SimpleNamespace(id_=id_) for id_ in ids]
        with mock.patch.object(self.devmgr, 'client_for_keystore', side_effect=lookup):
            self.devmgr.trigger_pairings(keystores, devices=devices)
        return lookups

    def test_trigger_pairings_does_not_ask_to_connect_a_device(self):
        # e.g. a wallet opened while its device is not connected: the device is asked for once it is needed
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'def', handler2, root_fingerprint=ROOT_B, xpub=XPUB_B)
        self.assertEqual([(keystore2, False)], self._trigger_pairings([keystore2]))
        self.assertEqual([], handler2.questions)
        self.assertIsNone(self.devmgr.get_bound_client(keystore2))

    def test_trigger_pairings_asks_only_for_the_keystores_it_could_not_pair(self):
        # self.keystore is paired with dev1; the device of keystore2 is not selected among the connected ones
        self.client.xpub = XPUB_A  # dev1 has the passphrase of self.keystore
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'def', handler2, root_fingerprint=ROOT_B, xpub=XPUB_B)
        lookups = self._trigger_pairings([self.keystore, keystore2], 'dev1')
        # paired by the first pass, self.keystore is not looked up again, which would talk to its device again
        self.assertEqual([(self.keystore, False), (keystore2, False), (keystore2, True)], lookups)
        self.assertEqual([], self.handler.choice_queries)
        self.assertEqual(1, len(handler2.choice_queries))  # to select the device
        self.assertEqual([], handler2.questions)  # not to connect it
        self.assertIs(self.client, self.devmgr.get_bound_client(self.keystore))

    def test_trigger_pairings_asks_for_a_keystore_unpaired_after_the_first_pass_paired_it(self):
        # keystore2 has another passphrase on dev1: pairing it unpairs self.keystore, while dev1 stays connected
        self.client.xpub = XPUB_B
        keystore2 = FakeKeystore(self.plugin, None, FakeHandler(), root_fingerprint=ROOT_B, xpub=XPUB_B)
        lookups = self._trigger_pairings([self.keystore, keystore2], 'dev1')
        self.assertEqual([(self.keystore, False), (keystore2, False), (self.keystore, True)], lookups)
        self.assertIs(self.client, self.devmgr.get_bound_client(keystore2))
        self.assertEqual(1, len(self.handler.choice_queries))  # to select the device again
        self.assertEqual([], self.handler.questions)

    # --- closing ---

    def test_release_keeps_a_device_that_is_still_used(self):
        handler2 = FakeHandler()
        keystore2 = FakeKeystore(self.plugin, 'abc', handler2, root_fingerprint=ROOT_A)  # another wallet using dev1
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.devmgr.release_keystore(self.keystore)
        self.assertIsNone(self.client.closed_on)
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        self.assertIs(self.client, self.devmgr.get_bound_client(keystore2))
        self.assertEqual([], handler2.statuses)
        # the last one unpairs and closes it
        self.devmgr.release_keystore(keystore2)
        self.assertIsNotNone(self.client.closed_on)
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr._client_by_id('dev1'))

    def test_release_without_waiting_does_not_wait_for_the_hwd_thread(self):
        # e.g. the daemon, which stops wallets on the asyncio thread
        release = self._block_hwd_thread()
        t0 = time.monotonic()
        self.devmgr.release_keystore(self.keystore, wait=False)
        self.assertLess(time.monotonic() - t0, 1)
        # unpaired right away
        self.assertIsNone(self.devmgr._client_by_id('dev1'))
        self.assertIsNone(self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))
        self.assertIsNone(self.devmgr.get_bound_client(self.keystore))
        # closed on the hwd thread, once that is free
        self.assertIsNone(self.client.closed_on)
        release.set()
        self._drain_hwd_thread()
        self.assertTrue(self.client.closed_on.startswith('hwd_comms_thread'))

    def test_release_without_waiting_keeps_a_device_that_is_still_used(self):
        keystore2 = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_A)  # another wallet using dev1
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.devmgr.release_keystore(self.keystore, wait=False)
        self._drain_hwd_thread()
        self.assertIsNone(self.client.closed_on)
        self.assertIs(self.client, self.devmgr.get_bound_client(keystore2))

    def test_release_client_closes_a_device_no_keystore_uses(self):
        # e.g. the one a cancelled wizard used
        client2 = self._add_client('dev2')
        release = self._block_hwd_thread()  # e.g. still busy with an operation on the device
        t0 = time.monotonic()
        self.devmgr.release_client(client2)
        self.assertLess(time.monotonic() - t0, 1)
        self.assertIsNone(self.devmgr._client_by_id('dev2'))  # forgotten right away
        self.assertIsNone(client2.closed_on)
        release.set()
        self._drain_hwd_thread()
        self.assertTrue(client2.closed_on.startswith('hwd_comms_thread'))
        self.assertIs(self.client, self.devmgr._client_by_id('dev1'))
        self.assertIsNone(self.client.closed_on)

    def test_release_client_keeps_a_device_a_keystore_uses(self):
        # e.g. a wizard that used the device of an open wallet
        self.devmgr.release_client(self.client)
        self._drain_hwd_thread()
        self.assertIsNone(self.client.closed_on)
        self.assertIs(self.client, self.devmgr.get_bound_client(self.keystore))
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))

    def test_release_client_of_an_unknown_client(self):
        # e.g. forgotten already, because the device was unplugged
        client2 = run_in_hwd_thread(lambda: FakeClient(self.plugin, 'dev2'))
        self.devmgr.release_client(client2)
        self._drain_hwd_thread()
        self.assertIsNone(client2.closed_on)

    def test_release_of_an_unbound_keystore_keeps_a_device_that_is_still_used(self):
        keystore2 = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_A)  # e.g. its wallet did not pair yet
        self.devmgr.release_keystore(keystore2)
        self.assertIsNone(self.client.closed_on)
        self.assertEqual('dev1', self.devmgr.id_by_pairing_code(self.keystore.pairing_code()))

    def test_close_keystore(self):
        keystore2 = FakeKeystore(self.plugin, 'abc', FakeHandler(), root_fingerprint=ROOT_A)  # another wallet using dev1
        self.devmgr._keystore_to_id[keystore2] = 'dev1'
        self.keystore.thread = thread = FakeThread()
        self.client.set_keystore(self.keystore)
        handler_ref = weakref.ref(self.handler)
        self.plugin.close_keystore(self.keystore)
        self.assertTrue(thread.stopped)
        self.assertIsNone(self.keystore.thread)
        self.assertIsNone(self.keystore.get_handler())
        self.assertIsNone(self.client.get_handler())
        self.assertIsNone(self.client.closed_on)  # keystore2 still uses the device
        # nothing keeps the handler, and thus the closed window, alive
        del self.handler
        gc.collect()
        self.assertIsNone(handler_ref())
