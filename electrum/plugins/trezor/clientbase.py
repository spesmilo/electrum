import time
from contextlib import ExitStack, nullcontext
from struct import pack
from typing import TYPE_CHECKING, Optional, Dict

import electrum_ecc as ecc

from electrum.i18n import _
from electrum.util import UserCancelled, UserFacingException
from electrum.keystore import bip39_normalize_passphrase
from electrum.bip32 import BIP32Node, convert_bip32_strpath_to_intpath as parse_path
from electrum.logging import Logger
from electrum.plugin import runs_in_hwd_thread, HardwareClientFeature, DeviceTransport
from electrum.hw_wallet.plugin import OutdatedHwFirmwareException, HardwareClientBase, with_paired_device

from trezorlib.client import TrezorClient, PassphraseSetting, AppManifest, get_client
from trezorlib.exceptions import TrezorFailure, Cancelled, OutdatedFirmwareError
from trezorlib.messages import WordRequestType, FailureType, ButtonRequestType, Capability, Features
from trezorlib import models
from trezorlib.thp.client import TrezorClientThp
from trezorlib.thp.pairing import CodeEntry, ControllerLifecycle
import trezorlib.btc
import trezorlib.device

from trezorlib.messages import RecoveryDeviceInputMethod

if TYPE_CHECKING:
    from trezorlib.client import Session
    from electrum.plugin import Device


MESSAGES = {
    ButtonRequestType.ConfirmOutput:
        _("Confirm the transaction output on your {} device"),
    ButtonRequestType.ResetDevice:
        _("Complete the initialization process on your {} device"),
    ButtonRequestType.ConfirmWord:
        _("Write down the seed word shown on your {}"),
    ButtonRequestType.WipeDevice:
        _("Confirm on your {} that you want to wipe it clean"),
    ButtonRequestType.ProtectCall:
        _("Confirm on your {} device the message to sign"),
    ButtonRequestType.SignTx:
        _("Confirm the total amount spent and the transaction fee on your {} device"),
    ButtonRequestType.Address:
        _("Confirm wallet address on your {} device"),
    ButtonRequestType._Deprecated_ButtonRequest_PassphraseType:
        _("Choose on your {} device where to enter your passphrase"),
    ButtonRequestType.PassphraseEntry:
        _("Please enter your passphrase on the {} device"),
    'default': _("Check your {} device to continue"),
}

# trezorlib THP does not support cross-thread cancellation.
# https://github.com/trezor/trezor-firmware/issues/7112
CANCEL_SUPPORTED = frozenset({models.T1B1, models.T2T1, models.T2B1, models.T3T1, models.T3B1})

class TrezorClientBase(HardwareClientBase, Logger):
    """Doesn't connect when it is created: pair() connects, through the handler, when the device is
    first used, and pairs it over THP. Until then it has no trezorlib client."""
    # Connecting needs no interaction with the device, pairing a THP device does: the user enters the code it
    # shows. So get_soft_device_id connects without pairing, and a THP device tells its id only once paired.
    # Connecting to the device adds what it can do by its model and firmware: HOST_CAN_CANCEL_DEVICE_OP, and as far
    # as its passphrase settings allow, CONCURRENT_ROOTS, PASSPHRASE_ON_HOST and PASSPHRASE_ON_DEVICE, see
    # _update_feature_flags().
    feature_flags = HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION

    def __init__(self, device: 'Device', plugin):
        HardwareClientBase.__init__(self, plugin=plugin, device=device)
        Logger.__init__(self)

        if plugin.is_outdated_fw_ignored():
            TrezorClient.is_outdated = lambda *args, **kwargs: False

        # the sessions opened on the device, by the root fingerprint of their passphrase, see session
        self._sessions: Dict[str, 'Session'] = {}
        self._last_session: Optional['Session'] = None
        # what the device can do by its model and firmware (see connect()), and its passphrase settings: a
        # Trezor One always tells them, the other models only while unlocked. None until told.
        self._device_flags = HardwareClientFeature(0)
        self._passphrase_enabled: Optional[bool] = None
        self._passphrase_always_on_device: Optional[bool] = None
        self.device_name = plugin.device_name

        self.app = AppManifest(
            app_name="Electrum",
            credentials=(),
            button_callback=self.button_request,
            pin_callback=self.get_pin,
        )
        self._client: Optional[TrezorClient] = None  # once connected, see connect()

        self.msg = None
        self.creating_wallet = False

        self.in_flow = False

        self.used()

    def client_impl(self) -> Optional[TrezorClient]:
        # Over THP, the trezorlib client of a connected device can only be talked to once paired, see pair().
        # Over protocol v1 there is no pairing: connected is paired.
        client = self._client
        return client if client is not None and client.pairing.is_paired() else None

    def is_paired(self) -> bool:
        return self.client_impl() is not None

    @runs_in_hwd_thread
    def connect(self) -> None:
        """Connects to the device, through the handler, without pairing it: over THP that opens a channel. That
        needs no interaction with the device."""
        if self._client is not None:
            return
        handler = self.get_handler()
        if handler is None:
            self.logger.error('cannot connect to the device without a handler')
            return
        self.logger.info(f"connecting to device at {self.device.path}")
        usb_device = None  # trezorlib finds the bridge's, the emulator's and bluetooth devices by their path
        if self.device.transport == DeviceTransport.USB_VENDOR:
            # from the generic usb enumeration. libusb cannot open a device by its path: the handler gives the
            # libusb device (on desktop the one of the device manager's last scan), for trezorlib's transport
            usb_device = handler.open_usb_device(self.device, self.device_manager())
            if usb_device is None:
                raise UserFacingException(_('Could not open the {}.').format(self.device_name))
        transport = self.plugin.create_transport(self.device, usb_device)
        client = get_client(self.app, transport)
        model = client.model
        if model.is_unknown:
            self.logger.warning("Unknown Trezor model: %s", model)
        self._device_flags = self._device_feature_flags(client)
        self._client, self.transport_handle = client, usb_device
        # over THP, the firmware version and the features are only known once paired
        thp = isinstance(client, TrezorClientThp)
        protocol = 'THP' if thp else f"firmware {'.'.join(map(str, client.version))}"
        self.logger.info(f"connected to device at {self.device.path}: {model.internal_name}, {protocol}, "
                         f"by model and firmware: {self._device_flags.name or 'none'}")
        self._update_feature_flags(None if thp else client.features)

    @staticmethod
    def _device_feature_flags(client: TrezorClient) -> HardwareClientFeature:
        """What the device can do, by its model and firmware. Trezor One 1.9.0, the other models 2.3.0, and every
        firmware with THP support multiple sessions, the only way trezorlib takes a passphrase. With them:
        - the device serves several passphrases, i.e. roots, at the same time, a session each: over protocol v1
          the firmware caches them, over THP each has its own id on the channel;
        - the passphrase can be entered on the host, and on the device on all models but the Trezor One.
        The host can cancel an operation the device waits on the user for on the models in CANCEL_SUPPORTED."""
        flags = HardwareClientFeature(0)
        if client.model in CANCEL_SUPPORTED:
            flags |= HardwareClientFeature.HOST_CAN_CANCEL_DEVICE_OP
        if isinstance(client, TrezorClientThp):
            supports_sessions = True  # the firmware version is only known once paired
        elif client.model in models.LEGACY_MODELS:
            supports_sessions = client.version >= (1, 9, 0)
        elif client.model in models.CORE_MODELS:
            supports_sessions = client.version >= (2, 3, 0)
        else:
            supports_sessions = False  # an unknown model
        if not supports_sessions:
            return flags
        flags |= HardwareClientFeature.CONCURRENT_ROOTS | HardwareClientFeature.PASSPHRASE_ON_HOST
        if client.model not in models.LEGACY_MODELS:
            flags |= HardwareClientFeature.PASSPHRASE_ON_DEVICE
        return flags

    def _update_feature_flags(self, features: Optional[Features]) -> None:
        """Takes the passphrase settings from features, if they tell them, and sets feature_flags: what the device
        can do by its model and firmware, as far as its passphrase settings allow. With passphrases disabled, or
        before the settings are known, it has none of the passphrase flags (CONCURRENT_ROOTS, PASSPHRASE_ON_HOST,
        PASSPHRASE_ON_DEVICE): it serves one root, the standard wallet. With the passphrase always entered on the
        device, not on the host."""
        if features is not None:
            if features.passphrase_protection is not None:
                self._passphrase_enabled = features.passphrase_protection
            if features.passphrase_always_on_device is not None:
                self._passphrase_always_on_device = features.passphrase_always_on_device
        flags = self._device_flags
        if not self._passphrase_enabled:
            flags &= ~(HardwareClientFeature.CONCURRENT_ROOTS | HardwareClientFeature.PASSPHRASE_ON_HOST
                       | HardwareClientFeature.PASSPHRASE_ON_DEVICE)
        elif self._passphrase_always_on_device:
            flags &= ~HardwareClientFeature.PASSPHRASE_ON_HOST
        feature_flags = type(self).feature_flags | flags
        if feature_flags != self.feature_flags:
            self.logger.info(f"feature flags: {feature_flags.name}")
        self.feature_flags = feature_flags

    @runs_in_hwd_thread
    def pair(self) -> None:
        # Connect, then pair a THP device: the user enters the code that it shows.
        if self.is_paired():
            return
        self.connect()
        if self._client is None or self.is_paired():  # no handler to connect through, or protocol v1
            return
        # in a flow, which shows the button requests of the device and turns its errors into ours, unless the
        # caller has one, like the wizard's pairing page
        with nullcontext() if self.in_flow else self.run_flow():
            pairing = self._client.pairing
            with self._client:
                try:
                    method = CodeEntry(pairing)
                    code = self.get_handler().get_word(_("Enter 6-digit pairing code:"))
                    method.send_code(code)

                    assert pairing.state is ControllerLifecycle.PAIRING_COMPLETED
                    pairing.finish()
                except Exception:
                    # Drop THP client (a new channel will be created later)
                    self._client = self.transport_handle = None
                    raise

    @property
    def session(self) -> 'Session':
        """The trezorlib session to talk to the device in. A device that keeps a session per root (passphrase),
        by its model and firmware, talks in the session of the root of the keystore that the client serves. Users
        whose root is unknown, e.g. a wizard, or a keystore from an old wallet file, talk in the last used session,
        as do all users of a device that keeps one session. Opening a session asks for the passphrase, if enabled."""
        root = self._served_root()
        session = self._last_session if root is None else self._sessions.get(root)
        if session is None or session.is_invalid:  # not opened yet, or the device no longer has it
            session = self._open_session(expected_root=root)
        self._last_session = session
        return session

    def _served_root(self) -> Optional[str]:
        """The root fingerprint of the keystore that the client serves, if the device keeps a session per root
        and the keystore knows its root. By model and firmware, also with passphrases disabled: then a keystore of
        another root than the standard wallet's must not get the session of the standard wallet either."""
        if HardwareClientFeature.CONCURRENT_ROOTS not in self._device_flags:
            return None
        keystore_ref = self._route[0]
        keystore = keystore_ref() if keystore_ref is not None else None
        root = keystore.get_root_fingerprint() if keystore is not None else None
        return root.lower() if root else None

    def _open_session(self, *, expected_root: Optional[str]) -> 'Session':
        """Opens a session with the passphrase that the user gives, if enabled. If that passphrase gives
        another root than expected_root, the session is closed again."""
        assert self.get_handler() is not None, "No UI handler for session"
        self.client_impl().ensure_unlocked()  # unlock device so features are populated and we know about passphrase

        features = self.client_impl().features
        self._update_feature_flags(features)  # unlocked, the device tells its passphrase settings
        if not features.passphrase_protection:
            passphrase = PassphraseSetting.STANDARD_WALLET  # (empty passphrase)
        elif features.passphrase_always_on_device:
            # the device asks for the passphrase itself, prompting in electrum as well would make the user
            # enter it twice
            passphrase = PassphraseSetting.ON_DEVICE
        else:
            passphrase = self.get_passphrase(Capability.PassphraseEntry in features.capabilities)

        session = self.client_impl().get_session(passphrase=passphrase)
        root = session.get_root_fingerprint().hex()
        self.logger.info(f"Opened {session} ({features.passphrase_protection=}, "
                         f"on_device={passphrase is PassphraseSetting.ON_DEVICE})")
        if expected_root is not None and root != expected_root:
            # it must not serve the keystore: its keys are those of another root
            session.close()
            raise UserFacingException(
                _("Your {} opened a different wallet. Check your passphrase.").format(self.device_name))
        # a root has one session, and the device no longer has the invalid ones
        if (replaced := self._sessions.get(root)) is not None and not replaced.is_invalid:
            replaced.close()
        self._sessions = {r: s for r, s in self._sessions.items() if not s.is_invalid}
        self._sessions[root] = session
        return session

    def run_flow(self, message=None, creating_wallet=False):
        if self.in_flow:
            raise RuntimeError("Overlapping call to run_flow")

        self.in_flow = True
        self.msg = message
        self.creating_wallet = creating_wallet
        self.prevent_timeouts()
        self._flow_exit_stack = ExitStack()
        self._flow_exit_stack.enter_context(self.fixed_handler())
        return self

    def end_flow(self):
        self.in_flow = False
        self.msg = None
        self.creating_wallet = False
        try:
            self.get_handler().finished()
        finally:
            self._flow_exit_stack.close()
        self.used()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, e, traceback):
        self.end_flow()
        if e is not None:
            if isinstance(e, Cancelled):
                raise UserCancelled() from e
            elif isinstance(e, TrezorFailure):
                raise RuntimeError(str(e)) from e
            elif isinstance(e, OutdatedFirmwareError):
                raise OutdatedHwFirmwareException(e) from e
            else:
                return False
        return True

    @property
    def features(self):
        assert self.is_paired(), "No features"
        return self.client_impl().features

    def label(self, *, avoid_pairing: bool = False):
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                # Not without the handler: this happens when listing the devices, which must not connect.
                return super().label()
            self.connect()
            if not self.is_paired():  # a THP device: pairing it takes the user
                return super().label()
        return self.features.label

    def get_soft_device_id(self, *, avoid_pairing: bool = False):
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                # Not without the handler: this happens when listing the devices, which must not connect.
                return None
            self.connect()
            if not self.is_paired():  # a THP device: pairing it takes the user
                return None
        return self.features.device_id

    def is_initialized(self) -> bool | None:
        if not self.is_paired():
            return None  # can't tell before pairing (connecting, over protocol v1), which listing doesn't do

        return bool(self.features.initialized)

    def is_pairable(self):
        if not self.is_paired():
            return True
        return not self.features.bootloader_mode

    @runs_in_hwd_thread
    @with_paired_device
    def get_features(self):
        features = self.features
        self._update_feature_flags(features)
        return features

    @runs_in_hwd_thread
    def has_usable_connection_with_device(self):
        if self.in_flow:
            return True
        if not self.is_paired():
            return True  # nothing to test before pairing, and testing must not pair

        try:
            self.client_impl().ping(message="")
        except Exception as e:
            self.logger.exception("No connection: %s", e)
            return False
        return True

    def used(self):
        self.last_operation = time.time()

    def prevent_timeouts(self):
        self.last_operation = float('inf')

    @runs_in_hwd_thread
    def timeout(self, cutoff):
        '''Time out the client if the last operation was before cutoff.'''
        if self.is_paired() and self.last_operation < cutoff:
            self.logger.info("timed out")
            self.clear_session()

    def i4b(self, x):
        return pack('>I', x)

    @runs_in_hwd_thread
    @with_paired_device
    def get_xpub(self, bip32_path, xtype, creating=False):
        address_n = parse_path(bip32_path)
        with self.run_flow(creating_wallet=creating):
            node = trezorlib.btc.get_public_node(self.session, address_n).node
        return BIP32Node(xtype=xtype,
                         eckey=ecc.ECPubkey(node.public_key),
                         chaincode=node.chain_code,
                         depth=node.depth,
                         fingerprint=self.i4b(node.fingerprint),
                         child_number=self.i4b(node.child_num)).to_xpub()

    @runs_in_hwd_thread
    @with_paired_device
    def toggle_passphrase(self):
        if self.features.passphrase_protection:
            msg = _("Confirm on your {} device to disable passphrases")
        else:
            msg = _("Confirm on your {} device to enable passphrases")
        enabled = not self.features.passphrase_protection
        with self.run_flow(msg):
            trezorlib.device.apply_settings(self.session, use_passphrase=enabled)
        self._update_feature_flags(self.client_impl().features)  # apply_settings refreshed them

    @runs_in_hwd_thread
    @with_paired_device
    def set_passphrase_always_on_device(self, enabled: bool):
        """Whether the passphrase is always entered on the device, never on the host. The device must take the
        passphrase itself (Capability.PassphraseEntry), and have passphrases enabled."""
        if enabled:
            msg = _("Confirm on your {} device to always enter passphrases on it")
        else:
            msg = _("Confirm on your {} device to also allow entering passphrases in Electrum")
        # in a seedless session: changing where the passphrase is entered must not ask for one
        with self.run_flow(msg), self.client_impl().get_session(None) as seedless_session:
            trezorlib.device.apply_settings(seedless_session, passphrase_always_on_device=enabled)
        self._update_feature_flags(self.client_impl().features)  # apply_settings refreshed them

    @runs_in_hwd_thread
    @with_paired_device
    def change_label(self, label):
        with self.run_flow(_("Confirm the new label on your {} device")):
            trezorlib.device.apply_settings(self.session, label=label)

    @runs_in_hwd_thread
    @with_paired_device
    def change_homescreen(self, homescreen):
        with self.run_flow(_("Confirm on your {} device to change your home screen")):
            trezorlib.device.apply_settings(self.session, homescreen=homescreen)

    @runs_in_hwd_thread
    @with_paired_device
    def set_pin(self, remove):
        if remove:
            msg = _("Confirm on your {} device to disable PIN protection")
        elif self.features.pin_protection:
            msg = _("Confirm on your {} device to change your PIN")
        else:
            msg = _("Confirm on your {} device to set a PIN")
        with self.run_flow(msg):
            trezorlib.device.change_pin(self.session, remove)

    @runs_in_hwd_thread
    def clear_session(self):
        '''Clear the session to force pin (and passphrase if enabled)
        re-entry.  Does not leak exceptions.'''
        self.logger.info(f"clear session: {self}")
        self.prevent_timeouts()
        try:
            self.close()
        except BaseException as e:
            # If the device was removed it has the same effect...
            self.logger.info(f"clear_session: ignoring error {e}")

    @runs_in_hwd_thread
    def close(self):
        '''Called when Our wallet was closed or the device removed.'''
        if not self.is_paired():
            return  # no session to end, and a device that isn't paired can't be locked
        sessions = [session for session in self._sessions.values() if not session.is_invalid]
        self._sessions, self._last_session = {}, None
        self.logger.info("locking: %s", self.client_impl())
        self.client_impl().lock()
        for session in sessions:
            self.logger.info("closing: %s", session)
            session.close()

    def cancel(self) -> None:
        # trezorlib sends Cancel to the device, on which the operation fails with Cancelled, see __exit__
        client = self._client
        if client is not None:
            client.cancel()

    @runs_in_hwd_thread
    @with_paired_device
    def is_uptodate(self):
        if self.client_impl().is_outdated():
            return False
        return self.client_impl().version >= self.plugin.minimum_firmware

    def get_trezor_model(self):
        return self._client.model.name  # known once connected, also before a THP device is paired

    def device_model_name(self):
        if self._client is None:
            return self.device_name  # the model is unknown before connecting
        model = self.get_trezor_model()
        if model == '1':
            return "Trezor One"
        elif model == 'T':
            return "Trezor T"
        elif model == "Safe 3":
            return "Trezor Safe 3"
        elif model == "Safe 5":
            return "Trezor Safe 5"
        elif model == "Safe 7":
            return "Trezor Safe 7"
        return None

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def show_address(self, address_str, script_type, multisig=None):
        coin_name = self.plugin.get_coin_name()
        address_n = parse_path(address_str)
        with self.run_flow():
            return trezorlib.btc.get_address(
                self.session,
                coin_name,
                address_n,
                show_display=True,
                script_type=script_type,
                multisig=multisig)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def sign_message(self, address_str, message, *, script_type):
        coin_name = self.plugin.get_coin_name()
        address_n = parse_path(address_str)
        with self.run_flow():
            return trezorlib.btc.sign_message(
                self.session,
                coin_name,
                address_n,
                message,
                script_type=script_type,
                no_script_type=True)

    @runs_in_hwd_thread
    @with_paired_device
    def recover_device(self, recovery_type, *args, **kwargs):
        input_callback = self.mnemonic_callback(recovery_type)
        with self.run_flow(), self.client_impl().get_session(None) as seedless_session:
            return trezorlib.device.recover(
                seedless_session,
                *args,
                input_callback=input_callback,
                type=recovery_type,
                **kwargs)

    # ========= Unmodified trezorlib methods =========

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def sign_tx(self, *args, **kwargs):
        with self.run_flow():
            return trezorlib.btc.sign_tx(self.session, *args, **kwargs)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def get_ownership_id(self, *args, **kwargs):
        with self.run_flow():
            return trezorlib.btc.get_ownership_id(self.session, *args, **kwargs)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def get_ownership_proof(self, *args, **kwargs):
        with self.run_flow():
            return trezorlib.btc.get_ownership_proof(self.session, *args, **kwargs)

    @runs_in_hwd_thread
    @with_paired_device
    def reset_device(self, *args, **kwargs):
        with self.run_flow(), self.client_impl().get_session(None) as seedless_session:
            return trezorlib.device.reset(seedless_session, *args, **kwargs)

    @runs_in_hwd_thread
    @with_paired_device
    def wipe_device(self, *args, **kwargs):
        with self.run_flow(), self.client_impl().get_session(None) as seedless_session:
            return trezorlib.device.wipe(seedless_session, *args, **kwargs)

    # ========= UI methods ==========
    # trezorlib calls them during any exchange with the device, also while pairing it over THP: so they use the
    # connected client, not client_impl()

    def button_request(self, br):
        message = self.msg or MESSAGES.get(br.code) or MESSAGES['default']
        self.show_device_prompt(message.format(self.device_name))

    def get_pin(self, code=None):
        show_strength = True
        if code == 2:
            msg = _("Enter a new PIN for your {}:")
        elif code == 3:
            msg = (_("Re-enter the new PIN for your {}.\n\n"
                     "NOTE: the positions of the numbers have changed!"))
        else:
            msg = _("Enter your current {} PIN:")
            show_strength = False
        handler = self.get_handler()
        pin = handler.get_pin(msg.format(self.device_name), show_strength=show_strength)
        if not pin:
            raise Cancelled
        # check PIN length. Depends on model and firmware version
        # https://github.com/trezor/trezor-firmware/issues/1167
        limit = 9
        if self.get_trezor_model() == "1":
            if (1, 10, 0) <= self._client.version:
                limit = 50
        else:
            if (2, 4, 0) <= self._client.version:
                limit = 50
        if len(pin) > limit:
            handler.show_error(_('The PIN cannot be longer than {} characters.').format(limit))
            raise Cancelled
        return pin

    def get_passphrase(self, available_on_device):
        if self.creating_wallet:
            msg = _("Enter a passphrase to generate this wallet.  Each time "
                    "you use this wallet your {} will prompt you for the "
                    "passphrase.  If you forget the passphrase you cannot "
                    "access the bitcoins in the wallet.").format(self.device_name)
        else:
            msg = _("Enter the passphrase to unlock this wallet:")

        handler = self.get_handler()
        handler.passphrase_on_device = available_on_device
        passphrase = handler.get_passphrase(msg, self.creating_wallet)
        if passphrase is PassphraseSetting.ON_DEVICE:
            return passphrase
        if passphrase is None:
            raise Cancelled
        passphrase = bip39_normalize_passphrase(passphrase)
        length = len(passphrase)
        if length > 50:
            handler.show_error(_("Too long passphrase ({} > 50 chars).").format(length))
            raise Cancelled
        return passphrase

    def _matrix_char(self, matrix_type):
        num = 9 if matrix_type == WordRequestType.Matrix9 else 6
        char = self.get_handler().get_matrix(num)
        if char == 'x':
            raise Cancelled
        return char

    def mnemonic_callback(self, recovery_type):
        if recovery_type is None:
            return None

        if recovery_type == RecoveryDeviceInputMethod.Matrix:
            return self._matrix_char

        step = 0
        def word_callback(_ignored):
            nonlocal step
            step += 1
            msg = _("Step {}/24.  Enter seed word as explained on your {}:").format(step, self.device_name)
            word = self.get_handler().get_word(msg)
            if not word:
                raise Cancelled
            return word
        return word_callback
