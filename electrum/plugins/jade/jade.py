import os
import base64
import json
from contextlib import nullcontext
from functools import wraps
from typing import Optional, TYPE_CHECKING

from electrum import bip32, constants
from electrum import crandom
from electrum.crypto import sha256
from electrum.i18n import _
from electrum.hw_wallet.keystore import Hardware_KeyStore
from electrum.transaction import PartialTransaction, Transaction
from electrum.wallet import Multisig_Wallet
from electrum.util import UserCancelled, UserFacingException
from electrum.logging import get_logger
from electrum.plugin import runs_in_hwd_thread, Device, DeviceTransport, HardwareClientFeature
from electrum.network import Network

from electrum.hw_wallet import HW_PluginBase, HardwareClientBase, with_paired_device, DeviceNotInitialized
from electrum.hw_wallet.plugin import OutdatedHwFirmwareException

if TYPE_CHECKING:
    from electrum.plugin import DeviceInfo
    from electrum.wizard import NewWalletWizard
    from electrum.hw_wallet.plugin import HardwareHandlerBase

_logger = get_logger(__name__)

#import logging
#LOGGING = logging.INFO
#if LOGGING:
#    logger = logging.getLogger('electrum.plugins.jade.jadepy.jade')
#    logger.setLevel(LOGGING)
#    device_logger = logging.getLogger('electrum.plugins.jade.jadepy.jade-device')
#    device_logger.setLevel(LOGGING)

try:
    # Do imports
    from .jadepy import jade
    from .jadepy.jade import JadeAPI
    from .jadepy.jade_error import JadeError
    from .jadepy.jade_serial import JadeSerialImpl
    from serial.tools import list_ports
except ImportError as e:
    _logger.exception('error importing Jade plugin deps')
else:
    class _JadeSerialImpl(JadeSerialImpl):
        """jadepy's serial backend, but the handler opens the port: on Android, it has to ask the user for
        permission to use the device. While open, the port is the client's transport handle."""

        def __init__(self, client: 'Jade_Client', handler: 'HardwareHandlerBase', timeout: float):
            JadeSerialImpl.__init__(self, client.device.path, jade.DEFAULT_BAUD_RATE, timeout)
            self._client = client
            self._handler = handler

        def connect(self):
            assert self.ser is None
            ser = self._handler.open_serial_device(self._client.device, baudrate=self.baud,
                                                   timeout=self.timeout)
            try:
                self._clear_rts_dtr(ser)
            except BaseException:
                ser.close()
                raise
            self.ser = self._client.transport_handle = ser

        def disconnect(self):
            assert self.ser is not None
            ser, self.ser = self.ser, None
            if self._client.transport_handle is ser:
                self._client.transport_handle = None
            try:
                self._clear_rts_dtr(ser)
            finally:
                ser.close()

        @staticmethod
        def _clear_rts_dtr(ser) -> None:
            # Ensure RTS and DTR are not set, as this can cause the hw to reboot. On any port, as only usb serial
            # ports come here. (jadepy >= 1.0.39 does it only for /dev/tty*, to leave out libjade's pty, which
            # leaves out Windows' COMx and macOS' /dev/cu.* too.)
            ser.setRTS(False)
            ser.setDTR(False)

# Ignore -beta and -rc etc labels
def _versiontuple(v):
    return tuple(map(int, (v.split('-')[0].split('.'))))

def _is_multisig(wallet):
    return type(wallet) is Multisig_Wallet

# Ensure a multisig wallet is registered on Jade hw.
# Derives and returns the deterministic name for that multisig registration
def _register_multisig_wallet(wallet, keystore, address):
    wallet_fingerprint_hash = sha256(wallet.get_fingerprint())
    multisig_name = 'ele' + wallet_fingerprint_hash.hex()[:12]

    # Collect all the signer data in case we need to register the
    # multisig wallet on the Jade hw - NOTE: re-register is a no-op.
    signers = []
    for kstore in wallet.get_keystores():
        fingerprint = kstore.get_root_fingerprint()
        bip32_path_prefix = kstore.get_derivation_prefix()
        derivation_path = bip32.convert_bip32_strpath_to_intpath(bip32_path_prefix)

        # Jade only understands standard xtypes, so convert here
        node = bip32.BIP32Node.from_xkey(kstore.xpub)
        standard_xpub = node._replace(xtype='standard').to_xkey()

        signers.append({'fingerprint': bytes.fromhex(fingerprint),
                        'derivation': derivation_path,
                        'xpub': standard_xpub,
                        'path': []})

    # Check multisig is registered - re-registering is a no-op
    # NOTE: electrum multisigs appear to always be sorted-multisig
    txin_type = wallet.get_txin_type(address)
    keystore.register_multisig(multisig_name, txin_type, True, wallet.m, signers)

    # Return the name used to register the wallet
    return multisig_name

# Helper to adapt Jade's http call/data to Network.send_http_on_proxy()
def _http_request(params):
    # Use the first non-onion url
    url = [url for url in params['urls'] if not url.endswith('.onion')][0]
    method = params['method'].lower()
    json_payload = params.get('data')
    json_response = Network.send_http_on_proxy(method, url, json=json_payload)
    return {'body': json.loads(json_response)}


def map_exceptions(func):
    """Decorator for the Jade_Client methods that wait on the user on the Jade, e.g. to confirm an operation, or to
    enter the PIN. Raises UserCancelled if the user declines or cancels it on the Jade: the Jade answers with error code
    USER_CANCELLED, on which jadepy raises JadeError."""
    @wraps(func)
    def wrapper(self: 'Jade_Client', *args, **kwargs):
        try:
            return func(self, *args, **kwargs)
        except JadeError as e:
            if e.code != JadeError.USER_CANCELLED:
                raise
            raise UserCancelled() from e
    return wrapper


class Jade_Client(HardwareClientBase):
    """Doesn't connect when it is created: pair() connects, through the handler, when the device is
    first used."""
    feature_flags = HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION

    @staticmethod
    def _network() -> str:
        return 'localtest' if constants.net.NET_NAME == 'regtest' else constants.net.NET_NAME

    ADDRTYPES = {'standard': 'pkh(k)',
                 'p2pkh': 'pkh(k)',
                 'p2wpkh': 'wpkh(k)',
                 'p2wpkh-p2sh': 'sh(wpkh(k))'}

    MULTI_ADDRTYPES = {'standard': 'sh(multi(k))',
                       'p2sh': 'sh(multi(k))',
                       'p2wsh': 'wsh(multi(k))',
                       'p2wsh-p2sh': 'sh(wsh(multi(k)))'}

    @classmethod
    def _convertAddrType(cls, addrType: str, multisig: bool) -> str:
        return cls.MULTI_ADDRTYPES[addrType] if multisig else cls.ADDRTYPES[addrType]

    def __init__(self, device: 'Device', plugin: HW_PluginBase):
        HardwareClientBase.__init__(self, plugin=plugin, device=device)
        # not connected yet: pair() connects when the device is first used
        self._client_impl = None  # type: Optional[JadeAPI]
        self.fwversion = None
        self.efusemac = None

    def client_impl(self) -> Optional['JadeAPI']:
        return self._client_impl

    def is_paired(self) -> bool:
        return self._client_impl is not None

    @runs_in_hwd_thread
    def pair(self):
        # Connect: open the device, check the firmware version and push some host entropy into the Jade. That
        # needs no interaction with the Jade: it asks for its PIN when authenticate() unlocks it. The serial port
        # is opened through the handler (on Android, that asks the user for permission); jadepy connects to the
        # simulator itself.
        if self._client_impl is not None:
            return
        handler = self.get_handler()
        is_serial = self.device.transport == DeviceTransport.USB_SERIAL
        if is_serial and handler is None:
            _logger.error('cannot open the device without a handler')
            return

        def create_jade_api(timeout: Optional[int]) -> 'JadeAPI':
            if is_serial:
                return JadeAPI(jade.JadeInterface(
                    _JadeSerialImpl(self, handler, timeout or jade.DEFAULT_SERIAL_TIMEOUT)))
            return JadeAPI.create_serial(self.device.path, timeout=timeout)

        # Connect with a small timeout to test connection
        jade_api = create_jade_api(timeout=1)
        jade_api.connect()
        try:
            verinfo = jade_api.get_version_info()
        finally:
            jade_api.disconnect()
        fwversion = _versiontuple(verinfo['JADE_VERSION'])
        efusemac = verinfo['EFUSEMAC']

        # Check minimum supported firmware version
        if self.plugin.MIN_SUPPORTED_FW_VERSION > fwversion:
            msg = (_('Outdated {} firmware for device labelled {}. Please '
                     'update using a Blockstream Green companion app')
                   .format(self.plugin.device_name, efusemac[-6:]))
            self.plugin.logger.info(msg)
            raise OutdatedHwFirmwareException(msg)

        # Reconnect with the default timeout for all subsequent calls
        jade_api = create_jade_api(timeout=None)
        jade_api.connect()
        try:
            # Push some host entropy into jade
            jade_api.add_entropy(crandom.get_rand_bytes(32))
        except BaseException:
            jade_api.disconnect()
            raise
        self.fwversion = fwversion
        self.efusemac = efusemac
        self._client_impl = jade_api

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def authenticate(self):
        # Ensure Jade unlocked - always call hw unit at least once
        # If the hw is already unlocked, this call returns immediately/no-op
        # NOTE: uses provided http/networking which respects any user proxy
        # unlocking a locked Jade waits for the user to enter the PIN on it
        waits_for_user = (self.get_handler() is not None
                          and self._client_impl.get_version_info()['JADE_STATE'] not in ('READY', 'TEMP'))
        prompt = _('Please unlock your {} device').format(self.plugin.device_name)
        with self.device_prompt(prompt) if waits_for_user else nullcontext():
            authenticated = False
            while not authenticated:
                authenticated = self._client_impl.auth_user(self._network(), http_request_fn=_http_request)

    def is_pairable(self):
        return True

    @runs_in_hwd_thread
    def close(self):
        jade_api, self._client_impl = self._client_impl, None
        if jade_api is not None:
            jade_api.disconnect()  # closes the transport handle, see _JadeSerialImpl

    @runs_in_hwd_thread
    def is_initialized(self):
        if not self.is_paired():
            return True  # can't tell before connecting, which listing the devices must not do
        verinfo = self._client_impl.get_version_info()
        return verinfo['JADE_STATE'] != 'UNINIT'

    def fail_if_not_initialized(self) -> None:
        # the devices are listed without connecting, so an uninitialized Jade is only noticed once used,
        # see is_initialized()
        if not self.is_initialized():
            raise DeviceNotInitialized(
                _('This {} is not initialized. Use manufacturer tooling to initialize the device.')
                .format(self.device_model_name()))

    def label(self, *, avoid_pairing: bool = False) -> Optional[str]:
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                # Not without the handler: this happens when listing the devices, which must not connect.
                return super().label()
            self.pair()
        return self.efusemac[-6:]

    def get_soft_device_id(self, *, avoid_pairing: bool = False) -> Optional[str]:
        if not self.is_paired() and (avoid_pairing or self.get_handler() is None):
            # Not without the handler: this happens when listing the devices, which must not connect.
            return None
        return f'Jade {self.label()}'

    def device_model_name(self):
        return 'Blockstream Jade'

    @runs_in_hwd_thread
    def has_usable_connection_with_device(self):
        if not self.is_paired():
            return True  # nothing to test before connecting, and testing must not connect

        try:
            verinfo = self._client_impl.get_version_info()
            return verinfo['EFUSEMAC'] == self.efusemac
        except BaseException:
            return False

    @runs_in_hwd_thread
    @with_paired_device
    @map_exceptions
    def get_xpub(self, bip32_path, xtype):
        self.fail_if_not_initialized()
        self.authenticate()

        # Jade only provides traditional xpubs ...
        path = bip32.convert_bip32_strpath_to_intpath(bip32_path)
        xpub = self._client_impl.get_xpub(self._network(), path)

        # ... so convert to relevant xtype locally
        node = bip32.BIP32Node.from_xkey(xpub)
        return node._replace(xtype=xtype).to_xkey()

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def sign_message(self, bip32_path_prefix, sequence, message):
        self.authenticate()

        path = bip32.convert_bip32_strpath_to_intpath(bip32_path_prefix)
        path.extend(sequence)

        if isinstance(message, bytes) or isinstance(message, bytearray):
            message = message.decode('utf-8')

        # Signature verification does not work with anti-exfil, so stick with default (rfc6979)
        sig = self._client_impl.sign_message(path, message)
        return base64.b64decode(sig, validate=True)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def sign_psbt(self, psbt_bytes):
        self.authenticate()

        # Pass as PSBT to Jade for signing.  As of fw v0.1.47 Jade should handle PSBT natively.
        return self._client_impl.sign_psbt(self._network(), psbt_bytes)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def show_address(self, bip32_path_prefix, sequence, txin_type):
        self.authenticate()
        path = bip32.convert_bip32_strpath_to_intpath(bip32_path_prefix)
        path.extend(sequence)
        script_variant = self._convertAddrType(txin_type, multisig=False)
        address = self._client_impl.get_receive_address(self._network(), path, variant=script_variant)
        return address

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def register_multisig(self, multisig_name, txin_type, sorted, threshold, signers):
        self.authenticate()
        variant = self._convertAddrType(txin_type, multisig=True)
        return self._client_impl.register_multisig(self._network(), multisig_name, variant, sorted, threshold, signers)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def show_address_multi(self, multisig_name, paths):
        self.authenticate()
        return self._client_impl.get_receive_address(self._network(), paths, multisig_name=multisig_name)

class Jade_KeyStore(Hardware_KeyStore):
    hw_type = 'jade'
    device_name = 'Jade'

    plugin: 'JadePlugin'

    def decrypt_message(self, sequence, message, password):
        raise UserFacingException(_('Encryption and decryption are not implemented by {}').format(self.device_name))

    def _get_unlocked_client(self) -> 'Jade_Client':
        # before an operation shows its message: unlocking shows a message of its own, and closes it when unlocked
        client = self.get_client()
        client.authenticate()
        return client

    @runs_in_hwd_thread
    def sign_message(self, sequence, message, password, *, script_type=None):
        client = self._get_unlocked_client()
        with client.device_prompt(_("Please confirm signing the message with your Jade device...")):
            bip32_path_prefix = self.get_derivation_prefix()
            return client.sign_message(bip32_path_prefix, sequence, message)

    @runs_in_hwd_thread
    def sign_transaction(self, tx, password):
        if tx.is_complete():
            return

        client = self._get_unlocked_client()
        with client.device_prompt(_("Preparing to sign transaction ...")):
            wallet = self.get_wallet()
            if _is_multisig(wallet):
                # Register multisig on Jade using any change addresses
                for txout in tx.outputs():
                    if txout.is_mine and txout.is_change:
                        # Multisig - wallet details must be registered on Jade hw
                        _register_multisig_wallet(wallet, self, txout.address)

            # NOTE: sign_psbt() does not use AE signatures, so sticks with default (rfc6979)
            client.show_device_prompt(_("Please confirm the transaction details on your Jade device..."))

            psbt_bytes = tx.serialize_as_bytes()
            psbt_bytes = client.sign_psbt(psbt_bytes)
            signed_tx = PartialTransaction.from_raw_psbt(psbt_bytes)

            # Copy signatures into original tx
            tx.combine_with_other_psbt(signed_tx)

    @runs_in_hwd_thread
    def show_address(self, sequence, txin_type):
        client = self._get_unlocked_client()
        with client.device_prompt(_("Showing address ...")):
            bip32_path_prefix = self.get_derivation_prefix()
            return client.show_address(bip32_path_prefix, sequence, txin_type)

    @runs_in_hwd_thread
    def register_multisig(self, name, txin_type, sorted, threshold, signers):
        client = self._get_unlocked_client()
        with client.device_prompt(_("Please confirm the multisig wallet details on your Jade device...")):
            return client.register_multisig(name, txin_type, sorted, threshold, signers)

    @runs_in_hwd_thread
    def show_address_multi(self, multisig_name, paths):
        client = self._get_unlocked_client()
        with client.device_prompt(_("Showing address ...")):
            return client.show_address_multi(multisig_name, paths)


class JadePlugin(HW_PluginBase):
    keystore_class = Jade_KeyStore
    minimum_library = (0, 0, 1)
    DEVICE_IDS = JadeSerialImpl.JADE_DEVICE_IDS
    SUPPORTED_XTYPES = ('standard', 'p2wpkh-p2sh', 'p2wpkh', 'p2wsh-p2sh', 'p2wsh')
    MIN_SUPPORTED_FW_VERSION = (0, 1, 47)

    # For testing with qemu simulator (experimental)
    SIMULATOR_PATH = None  # 'tcp:127.0.0.1:2222'
    SIMULATOR_TEST_SEED = None  # bytes.fromhex('b90e532426d0dc20fffe01037048c018e940300038b165c211915c672e07762c')

    icon_unpaired = "jade_unpaired.png"
    icon_paired = "jade.png"

    def enumerate_serial(self):
        # Jade is not really an HID device, it shows as a serial/com port device.
        # Scan com ports looking for the relevant vid and pid, and use 'path' to
        # hold the path to the serial port device, eg. /dev/ttyUSB0
        devices = []
        for devinfo in list_ports.comports():
            device_product_key = (devinfo.vid, devinfo.pid)
            if device_product_key in self.DEVICE_IDS:
                device = Device(path=devinfo.device,
                                interface_number=-1,
                                # the port path too, as the serial number can be missing (e.g. CH340)
                                id_=f"{devinfo.device},{devinfo.serial_number or ''}",
                                product_key=device_product_key,
                                usage_page=-1,
                                transport=DeviceTransport.USB_SERIAL)
                devices.append(device)
        return devices

    def enumerate_simulator(self):
        # Maybe look for Jade Qemu simulator if the vars are set (experimental)
        if self.SIMULATOR_PATH is None or self.SIMULATOR_TEST_SEED is None:
            return []

        device = Device(path=self.SIMULATOR_PATH,
                        interface_number=-1,
                        id_='Jade Qemu Simulator',
                        product_key=self.DEVICE_IDS[0],
                        usage_page=-1,
                        transport=DeviceTransport.NET)
        # The simulator serves one connection at a time: while a client is connected to it, a new connection
        # waits, and probing it would time out. Keep listing it then: the device manager checks that client's
        # connection (has_usable_connection_with_device).
        for client in self.device_manager().clients:
            if isinstance(client, Jade_Client) and client.device.id_ == device.id_ and client.is_paired():
                return [device]

        devices = []
        try:
            # If we can connect to a simulator, and it has a wallet or we can poke a seed in, add that too
            client = Jade_Client(device, plugin=self)
            client.pair()
            try:
                # Setting the seed shows a warning on the simulator, which waits for it to be dismissed unless it
                # runs unattended: so only when it has no wallet yet
                if (client.client_impl().get_version_info()['JADE_STATE'] != 'UNINIT'
                        or client.client_impl().set_seed(self.SIMULATOR_TEST_SEED)):
                    devices.append(device)
            finally:
                client.close()
        except Exception as e:
            # If we get any sort of error do not add the simulator
            _logger.debug("Failed to connect to Jade simulator at {}".format(self.SIMULATOR_PATH))
            _logger.debug(e)

        return devices

    def __init__(self, parent, config, name):
        HW_PluginBase.__init__(self, parent, config, name)

        self.libraries_available = self.check_libraries_available()
        if not self.libraries_available:
            return

        # Register our own serial/com port scanning function
        self.device_manager().register_enumerate_func(self.enumerate_serial)
        # Register our simulator
        self.device_manager().register_enumerate_func(self.enumerate_simulator)

    def get_library_version(self):
        try:
            from . import jadepy
            version = jadepy.__version__
        except ImportError:
            raise
        except Exception:
            version = "unknown"
        return version

    @runs_in_hwd_thread
    def create_client(self, device: 'Device'):
        return Jade_Client(device, plugin=self)

    def show_address(self, wallet, address, keystore=None):
        if keystore is None:
            keystore = wallet.get_keystore()
        if not self.show_address_helper(wallet, address, keystore):
            return

        path_suffix = wallet.get_address_index(address)
        if _is_multisig(wallet):
            # Multisig - wallet details must be registered on Jade hw
            multisig_name = _register_multisig_wallet(wallet, keystore, address)

            # Jade only needs the path suffix(es) and the multisig registration
            # name to generate the address, as the fixed derivation part is
            # embedded in the multisig wallet registration record
            # NOTE: all cosigners have same path suffix
            paths = [path_suffix] * wallet.n
            hw_address = keystore.show_address_multi(multisig_name, paths)
        else:
            # Single-sig/standard
            txin_type = wallet.get_txin_type(address)
            hw_address = keystore.show_address(path_suffix, txin_type)

        if hw_address != address:
            keystore.get_handler().show_error(_('The address generated by {} does not match!').format(self.device_name))

    def wizard_entry_for_device(self, device_info: 'DeviceInfo', *, new_wallet=True) -> str:
        if new_wallet:
            return 'jade_start' if device_info.initialized else 'jade_not_initialized'
        else:
            return 'jade_unlock'

    # insert jade pages in new wallet wizard
    def extend_wizard(self, wizard: 'NewWalletWizard'):
        views = {
            'jade_start': {
                'next': 'jade_xpub',
            },
            'jade_xpub': {
                'next': lambda d: wizard.wallet_password_view(d) if wizard.last_cosigner(d) else 'multisig_cosigner_keystore',
                'accept': wizard.maybe_master_pubkey,
                'last': lambda d: wizard.is_single_password() and wizard.last_cosigner(d)
            },
            'jade_not_initialized': {},
            'jade_unlock': {
                'last': True
            },
        }
        wizard.navmap_merge(views)
