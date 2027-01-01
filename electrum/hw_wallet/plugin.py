#!/usr/bin/env python
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2025 The Electrum Developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import threading
import weakref
from abc import abstractmethod, ABC
from contextlib import contextmanager
from functools import partial, wraps
from typing import TYPE_CHECKING, Sequence, Optional, Type, Iterable, Any, Callable, Tuple

from electrum.plugin import (
    BasePlugin, hook, Device, DeviceMgr, assert_runs_in_hwd_thread, runs_in_hwd_thread, DeviceTransport,
    HardwareClientFeature,
)
from electrum.i18n import _
from electrum.logging import get_logger
from electrum.bitcoin import is_address, opcodes
from electrum.util import versiontuple, UserFacingException, ChoiceItem
from electrum.transaction import TxOutput, PartialTransaction
from electrum.bip32 import BIP32Node
from electrum.storage import get_derivation_used_for_hw_device_encryption
from electrum.keystore import Xpub
from electrum.plugin import DeviceInfo

from .keystore import Hardware_KeyStore

if TYPE_CHECKING:
    from electrum.wallet import Abstract_Wallet
    from electrum.wizard import AbstractWizard

_logger = get_logger(__name__)


# the usb interface class of vendor-specific interfaces: libusb's LIBUSB_CLASS_VENDOR_SPEC
USB_CLASS_VENDOR_SPEC = 0xFF


# Picks the handler that gets the user interaction of a keystore or client. Installed by the GUI, and
# called as delegate(keystore=..., client=...) with what is known (either can be None).
# It is called on any thread, mostly the hwd thread: it must be cheap, only return a reference
# (no GUI calls), and must not call get_handler().
HandlerDelegate = Callable[..., Optional['HardwareHandlerBase']]


def constant_handler_delegate(handler: Optional['HardwareHandlerBase']) -> HandlerDelegate:
    def delegate(*, keystore, client):
        return handler
    return delegate


class HW_PluginBase(BasePlugin, ABC):
    keystore_class: Type['Hardware_KeyStore']
    libraries_available: bool
    SUPPORTED_XTYPES = ()

    # define supported library versions:  minimum_library <= x < maximum_library
    minimum_library = (0,)
    maximum_library = (float('inf'),)

    DEVICE_IDS: Iterable[Any]

    def __init__(self, parent, config, name):
        BasePlugin.__init__(self, parent, config, name)
        self.device_name = self.keystore_class.device_name
        self.keystore_class.plugin = self
        self._ignore_outdated_fw = False

    def is_enabled(self):
        return True

    def device_manager(self) -> 'DeviceMgr':
        return self.parent.device_manager

    def create_device_from_hid_enumeration(self, d: dict, *, product_key) -> Optional['Device']:
        # note: id_ needs to be unique between simultaneously connected devices,
        #       and ideally unchanged while a device is connected.
        # Older versions of hid don't provide interface_number
        interface_number = d.get('interface_number', -1)
        serial_number = d.get('serial_number')
        usage_page = d['usage_page']
        # NOTE: usage page not available on android during enumeration, only after device-open.
        # id_=str(d['path']) in itself might be sufficient, but this had to be touched
        # a number of times already, so let's just go for the overkill approach:
        id_ = f"{d['path']},{serial_number},{interface_number},{usage_page}"
        device = Device(
            path=d['path'],
            interface_number=interface_number,
            id_=id_,
            product_key=product_key,
            usage_page=usage_page,
            product_name=d.get('product_string'),
            serial_number=serial_number,
            transport=DeviceTransport.USB_HID,
        )
        return device

    def create_device_from_usb_enumeration(self, d: dict, *, product_key) -> Optional['Device']:
        # d describes a device that the usb enumeration found, like the dicts of the hid enumeration: 'path',
        # 'vendor_id', 'product_id', 'product_string' (None if the enumeration can't tell without opening the
        # device) and 'interfaces', the (number, class) of each interface, see
        # DeviceMgr.create_device_from_usb_enumeration.
        # Takes devices with a vendor-specific interface, what trezorlib and keepkeylib call webusb. The Device is
        # for the vendor-specific interface with the lowest number: e.g. a main link, not a debug link after it.
        vendor_interface_numbers = [number for number, class_ in d['interfaces'] if class_ == USB_CLASS_VENDOR_SPEC]
        if not vendor_interface_numbers:
            return None
        return Device(
            path=d['path'],
            interface_number=min(vendor_interface_numbers),
            id_=d['path'],
            product_key=product_key,
            usage_page=0,
            product_name=d['product_string'],
            transport=DeviceTransport.USB_VENDOR,
        )

    @hook
    def close_wallet(self, wallet: 'Abstract_Wallet'):
        keystores = [keystore for keystore in wallet.get_keystores() if isinstance(keystore, self.keystore_class)]
        # close the handlers of all of them first: the wallet's pairing runs in the thread of one of them,
        # and can be waiting for an answer to a prompt for any of them
        for keystore in keystores:
            self._close_handler(keystore)
        for keystore in keystores:
            self.close_keystore(keystore)

    @staticmethod
    def _close_handler(keystore: 'Hardware_KeyStore') -> None:
        if handler := keystore.get_handler():
            handler.close()

    def close_keystore(self, keystore: 'Hardware_KeyStore') -> None:
        """Detaches keystore from the GUI and from its device, e.g. when its wallet is closed."""
        # cancel the prompts of its handler, which no one will answer anymore: a device operation of its
        # thread can be waiting for an answer, and stopping the thread waits for that operation
        self._close_handler(keystore)
        # stop the thread first: if unpairing raises, the thread must not be leaked,
        # as a still-running QThread would make Qt abort() the process at shutdown
        if keystore.thread:
            keystore.thread.stop()
            keystore.thread = None
        keystore.set_handler_delegate(None)
        self.device_manager().release_keystore(keystore)

    def get_client(self, keystore: 'Hardware_KeyStore', force_pair: bool = True, *,
                   devices: Sequence['Device'] = None,
                   allow_user_interaction: bool = True) -> Optional['HardwareClientBase']:
        devmgr = self.device_manager()
        client = devmgr.client_for_keystore(self, keystore, force_pair,
                                            devices=devices,
                                            allow_user_interaction=allow_user_interaction)
        return client

    def show_address(self, wallet: 'Abstract_Wallet', address, keystore: 'Hardware_KeyStore' = None):
        pass  # implemented in child classes

    def show_address_helper(self, wallet, address, keystore=None):
        if keystore is None:
            keystore = wallet.get_keystore()
        if not is_address(address):
            keystore.get_handler().show_error(_('Invalid Bitcoin Address'))
            return False
        if not wallet.is_mine(address):
            keystore.get_handler().show_error(_('Address not in wallet.'))
            return False
        if type(keystore) != self.keystore_class:
            return False
        return True

    def get_library_version(self) -> str:
        """Returns the version of the 3rd party python library
        for the hw wallet. For example '0.9.0'

        Returns 'unknown' if library is found but cannot determine version.
        Raises 'ImportError' if library is not found.
        Raises 'LibraryFoundButUnusable' if found but there was some problem (includes version num).
        """
        raise NotImplementedError()

    def check_libraries_available(self) -> bool:
        def version_str(t):
            return ".".join(str(i) for i in t)

        try:
            # this might raise ImportError or LibraryFoundButUnusable
            library_version = self.get_library_version()
            # if no exception so far, we might still raise LibraryFoundButUnusable
            if (library_version == 'unknown'
                    or versiontuple(library_version) < self.minimum_library
                    or versiontuple(library_version) >= self.maximum_library):
                raise LibraryFoundButUnusable(library_version=library_version)
        except ImportError as e:
            self.libraries_available_message = (
                _("Missing libraries for {}.").format(self.name)
                + f"\n    {e!r}"
            )
            return False
        except LibraryFoundButUnusable as e:
            library_version = e.library_version
            self.libraries_available_message = (
                    _("Library version for '{}' is incompatible.").format(self.name)
                    + '\nInstalled: {}, Needed: {} <= x < {}'
                    .format(library_version, version_str(self.minimum_library), version_str(self.maximum_library)))
            self.logger.warning(self.libraries_available_message)
            return False

        return True

    def get_library_not_available_message(self) -> str:
        if hasattr(self, 'libraries_available_message'):
            message = self.libraries_available_message
        else:
            message = _("Missing libraries for {}.").format(self.name)
        message += '\n' + _("Make sure you install it with python3")
        return message

    def set_ignore_outdated_fw(self):
        self._ignore_outdated_fw = True

    def is_outdated_fw_ignored(self) -> bool:
        return self._ignore_outdated_fw

    def create_client(self, device: 'Device') -> Optional['HardwareClientBase']:
        raise NotImplementedError()

    def create_handler(self, window) -> 'HardwareHandlerBase':
        # note: in Qt GUI, 'window' is either an ElectrumWindow or an QENewWalletWizard
        raise NotImplementedError()

    def can_recognize_device(self, device: Device) -> bool:
        """Whether the plugin thinks it can handle the given device.
        Used for filtering all connected hardware devices to only those by this vendor.
        """
        return device.product_key in self.DEVICE_IDS

    @abstractmethod
    def wizard_entry_for_device(self, device_info: 'DeviceInfo', *, new_wallet: bool) -> str:
        """Return view name for device
        """
        pass

    @hook
    def init_wallet_wizard(self, wizard: 'AbstractWizard') -> None:
        self.extend_wizard(wizard)

    @abstractmethod
    def extend_wizard(self, wizard: 'AbstractWizard') -> None:
        pass


def with_paired_device(func=None, *, do_pair: bool = True):
    """Decorator for the HardwareClientBase methods that talk to the device: they need the client to be paired with
    it (see HardwareClientBase.client_impl). If it isn't, do_pair pairs it first (see HardwareClientBase.pair).
    Raises DeviceNotPaired if the client isn't paired then."""
    if func is None:
        return partial(with_paired_device, do_pair=do_pair)

    @wraps(func)
    def wrapper(self: 'HardwareClientBase', *args, **kwargs):
        if self.client_impl() is None:
            if do_pair:
                _logger.info(f'{func.__qualname__}: pairing device')
                self.pair()
            if self.client_impl() is None:
                _logger.error(f'{func.__qualname__}: error: device not paired')
                raise DeviceNotPaired(_("The {} is not paired. Please reconnect it and try again.")
                                      .format(self.plugin.device_name))
        return func(self, *args, **kwargs)
    return wrapper


class HardwareClientBase(ABC):
    # Whom the client serves, which decides its handler: (keystore, None), or (None, delegate) for a user
    # without a keystore, e.g. a wizard. A device is shared, so the last user wins.
    # Class-level defaults: device libraries can call back before __init__ has run.
    _route = (None, None)  # type: Tuple[Optional[weakref.ref[Hardware_KeyStore]], Optional[HandlerDelegate]]
    _route_lock = threading.Lock()
    _fixed_handler = None  # type: Optional[HardwareHandlerBase]
    # What the client can do: a subclass sets the flags of its device.
    feature_flags = HardwareClientFeature(0)

    def __init__(self, *, plugin: 'HW_PluginBase', device: 'Device'):
        assert_runs_in_hwd_thread()
        self.plugin = plugin
        self.device = device
        # The transport that Electrum opened to the device, through the handler, e.g. a hid device. The device
        # library talks to the device over it, see client_impl().
        self.transport_handle = None  # type: Optional[Any]

    def set_keystore(self, keystore: 'Hardware_KeyStore') -> None:
        """The client now serves keystore: the keystore's delegate picks the handler."""
        with self._route_lock:
            self._route = (weakref.ref(keystore), None)

    def set_handler_delegate(self, delegate: 'HandlerDelegate') -> None:
        """The client now serves a user without a keystore, e.g. a wizard."""
        with self._route_lock:
            self._route = (None, delegate)

    def release_handler_delegate(self, delegate: 'HandlerDelegate') -> None:
        """Undoes set_handler_delegate, unless another user took over the client since."""
        with self._route_lock:
            if self._route[1] == delegate:
                self._route = (None, None)

    def get_handler(self) -> Optional['HardwareHandlerBase']:
        if (handler := self._fixed_handler) is not None:
            return handler
        keystore_ref, delegate = self._route
        if keystore_ref is not None:
            keystore = keystore_ref()
            return keystore.get_handler(client=self) if keystore is not None else None
        if delegate is not None:
            return delegate(keystore=None, client=self)
        return None

    @contextmanager
    def fixed_handler(self, handler: Optional['HardwareHandlerBase'] = None):
        """Keeps get_handler() on one handler during a flow: e.g. show_message() and the finished()
        that closes its dialog must reach the same handler, even if another user takes over the client.
        handler: that one, instead of the current one."""
        if self._fixed_handler is not None:  # nested: the outer flow keeps its handler
            yield
            return
        self._fixed_handler = handler or self.get_handler()
        try:
            yield
        finally:
            self._fixed_handler = None

    def show_device_prompt(self, msg: str) -> None:
        """Shows msg while the device waits on the user, e.g. to confirm an operation on it, until the handler's
        finished(): with a Cancel if the host can cancel the operation (HOST_CAN_CANCEL_DEVICE_OP, see cancel()),
        or else telling that it can only be cancelled on the device."""
        can_cancel = HardwareClientFeature.HOST_CAN_CANCEL_DEVICE_OP in self.feature_flags
        self.get_handler().show_message(msg, on_cancel=self.cancel if can_cancel else None, can_cancel=can_cancel)

    @contextmanager
    def device_prompt(self, msg: str):
        """Shows msg during the block, see show_device_prompt(), and closes it at the end of the block. In the
        block, show_device_prompt() shows another message in its place, e.g. for the next step of the operation."""
        with self.fixed_handler():
            handler = self.get_handler()
            self.show_device_prompt(msg)
            try:
                yield
            finally:
                handler.finished()

    def device_manager(self) -> 'DeviceMgr':
        return self.plugin.device_manager()

    @abstractmethod
    def is_pairable(self) -> bool:
        pass

    @abstractmethod
    def close(self):
        pass

    def abort(self):  # noqa: B027
        """abort the current operation (if any). not on hww thread, as that thread is likely blocking
           TODO: enforce running NOT on hww thread."""
        pass

    def cancel(self) -> None:  # noqa: B027
        """Cancels the operation that the device waits on the user for: the Cancel of show_device_prompt(), for a
        client with HOST_CAN_CANCEL_DEVICE_OP. Called from the GUI thread while the operation waits on the hwd
        thread; the operation then fails with UserCancelled."""

    def timeout(self, cutoff) -> None:  # noqa: B027
        pass

    @abstractmethod
    def is_initialized(self) -> bool:
        """True if initialized, False if wiped."""
        pass

    def label(self, *, avoid_pairing: bool = False) -> Optional[str]:
        """The name given by the user to the device.

        Note: labels are shown to the user to help distinguish their devices,
        and they are also used as a fallback to distinguish devices programmatically.
        So ideally, different devices would have different labels.
        """
        # When returning a constant here (i.e. not implementing the method in the way
        # it is supposed to work), make sure the return value is in electrum.plugin.PLACEHOLDER_HW_CLIENT_LABELS
        return " "

    def get_soft_device_id(self, *, avoid_pairing: bool = False) -> Optional[str]:
        """An id-like string that is used to distinguish devices programmatically.
        This is a long term id for the device, that does not change between reconnects.
        This method should not prompt the user, i.e. no user interaction, as it is used
        during USB device enumeration (called for each unpaired device).
        Stored in the wallet file.

        It identifies the physical device uniquely, so it is None if the device cannot be identified uniquely,
        e.g. if all devices of its kind report the same USB serial number. This default identifies none.
        Don't fall back to the root fingerprint: it names the seed and passphrase in use, not the device.
        Devices with the same seed share it, and it changes with the passphrase. A keystore without a soft
        device id is tracked by its plugin name and root fingerprint only, see Hardware_KeyStore.pairing_code.

        Also None while the id is not known yet, e.g. before connecting: with avoid_pairing, or without
        a handler, it must not connect to the device to find out.
        """
        return None

    def get_root_fingerprint(self, *, avoid_pairing: bool = False) -> Optional[str]:
        """The root fingerprint of the seed and passphrase the device serves, as far as the client knows: e.g. a
        Coldcard client tells the root its session was set up with, which goes stale if the passphrase is changed on
        the device during the session, see is_session_stale. Used to select the device of a keystore, and to check
        that device before pairing the keystore with it, see DeviceMgr.select_device and force_pair_keystore. Unlike
        request_root_fingerprint_from_device, it must not need the user, e.g. for a PIN or passphrase, except to
        connect or pair (select_device only lets it pair if the user can be asked): None if the device cannot tell
        it without, as this default assumes.

        Also None while it is not known yet, e.g. before connecting: with avoid_pairing, or without a handler,
        it must not connect to the device to find out.
        """
        return None

    def is_session_stale(self) -> bool:
        """Whether the session with the device no longer reflects it, e.g. a Coldcard's, which keeps telling the
        root it was set up with, while the passphrase can be changed on the device. Asked when the root the client
        tells doesn't match a keystore's at pairing, see DeviceMgr.force_pair_keystore, which then unpairs the device
        and pairs it anew on a new client. It may take the device a moment, but must not need the user.
        False by default: a client that asks the device for its root each time can't go stale."""
        return False

    def is_paired(self):
        return True

    def client_impl(self) -> Optional[Any]:
        """The implementation specific instance the client talks to the device through, e.g. the device library's
        client, over transport_handle. None while the client is not paired with the device, see pair()."""
        return None

    def pair(self) -> None:  # noqa: B027
        """Connects to the device, through the handler, and pairs with it, which may need the user, e.g. to confirm
        a pairing code. Does nothing if paired already. with_paired_device calls it for the methods that need it."""

    def connect(self) -> None:
        """Connects to the device, through the handler, if that needs no user interaction (see
        CONNECTS_WITHOUT_INTERACTION): enough to tell its id, label and state, unless it still has to be paired.
        Does nothing if connected already. A client whose pair() needs the user then overrides it."""
        if HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION in self.feature_flags:
            self.pair()

    def get_device_info_for_enumeration(self) -> 'DeviceInfo':
        # retrieve DeviceInfo without triggering pairing (same behaviour as without a handler)
        device = self.device  # TODO: generalize? bitbox02 specific? Device must always be recorded
        return DeviceInfo(
            device=device,
            label=self.label() if self.is_paired() else HardwareClientBase.label(self),
            initialized=self.is_initialized(),
            plugin_name=self.plugin.name,
            soft_device_id=self.get_soft_device_id() if self.is_paired() else HardwareClientBase.get_soft_device_id(self),
            model_name=self.device_model_name(),
            root_fingerprint=self.get_root_fingerprint() if self.is_paired() else None,
        )

    @abstractmethod
    def has_usable_connection_with_device(self) -> bool:
        pass

    @abstractmethod
    def get_xpub(self, bip32_path: str, xtype) -> str:
        pass

    @runs_in_hwd_thread
    def request_root_fingerprint_from_device(self) -> str:
        # digitalbitbox (at least) does not reveal xpubs corresponding to unhardened paths
        # so ask for a direct child, and read out fingerprint from that:
        child_of_root_xpub = self.get_xpub("m/0'", xtype='standard')
        root_fingerprint = BIP32Node.from_xkey(child_of_root_xpub).fingerprint.hex().lower()
        return root_fingerprint

    @runs_in_hwd_thread
    def get_password_for_storage_encryption(self) -> str:
        # note: using a different password based on hw device type is highly undesirable! see #5993
        derivation = get_derivation_used_for_hw_device_encryption()
        xpub = self.get_xpub(derivation, "standard")
        password = Xpub.get_pubkey_from_xpub(xpub, ()).hex()
        return password

    def device_model_name(self) -> Optional[str]:
        """Return the name of the model of this device, which might be displayed in the UI.
        E.g. for Trezor, "Trezor One" or "Trezor T".
        If this method is not defined for a plugin, the plugin name is used as default
        """
        return self.plugin.name


class HardwareClientDummy(HardwareClientBase):
    """Hw device we recognize but do not support.
    E.g. for Ledger HW.1 devices that we used to support in the past, but no longer do.
    This allows showing an error message to the user.
    """
    def __init__(self, *, plugin: 'HW_PluginBase', device: 'Device', error_text: str):
        HardwareClientBase.__init__(self, plugin=plugin, device=device)
        self.error_text = error_text

    def get_xpub(self, bip32_path: str, xtype) -> str:
        raise Exception(self.error_text)

    def get_device_info_for_enumeration(self) -> 'DeviceInfo':
        # listing the device fails with the error, which is how it is shown to the user
        raise Exception(self.error_text)

    def is_pairable(self) -> bool:
        return False

    def close(self):
        pass

    def is_initialized(self) -> bool:
        """True if initialized, False if wiped."""
        return True

    def label(self) -> Optional[str]:
        return "dummy_client"

    def has_usable_connection_with_device(self) -> bool:
        return True


class HardwareHandlerBase:
    """An interface between the GUI and the device handling logic for handling I/O."""
    win = None
    device_name: str

    def get_gui_thread(self) -> Optional['threading.Thread']:
        if self.win is not None:
            if hasattr(self.win, 'gui_thread'):
                return self.win.gui_thread

    def close(self) -> None:
        """The GUI no longer answers the prompts of this handler, e.g. because its window closes.
        A prompt that a device operation waits for is cancelled (UserCancelled), and so are later ones."""
        pass

    def open_hid_device(self, device: 'Device'):
        import hid
        hid_device = hid.device()
        hid_device.open_path(device.path)
        return hid_device

    def open_serial_device(self, device: 'Device', *, baudrate: int, timeout: Optional[float] = None):
        """Opens the serial port of device, e.g. /dev/ttyACM0 or COM3, and returns it as a pyserial Serial.
        timeout applies to reads and writes, in seconds; None waits forever."""
        import serial
        return serial.Serial(device.path, baudrate, timeout=timeout, write_timeout=timeout)

    def open_usb_device(self, device: 'Device', device_manager: 'DeviceMgr'):
        """Gives the libusb device of a USB_VENDOR device (a usb1.USBDevice, or an object with its open()), which
        its transport opens to talk to it: libusb cannot open a device by its path. By default the one of the device
        manager's last scan. A frontend where using a usb device takes the user's permission (Android) gives its own.
        None if there is none, e.g. the device was unplugged."""
        return device_manager.get_usb_device(device)

    def update_status(self, paired: bool) -> None:
        pass

    def query_choice(self, msg: str, choices: Sequence[ChoiceItem]) -> Optional[Any]:
        """Returns ChoiceItem.key (for selected item), or None if the user cancels the dialog."""
        raise NotImplementedError()

    def yes_no_question(self, msg: str) -> bool:
        raise NotImplementedError()

    def show_message(self, msg: str, on_cancel=None, *, can_cancel: bool = True) -> None:
        """Shows msg while the device does an operation, until finished(). on_cancel, if given, cancels the operation.
        can_cancel: whether the operation can be cancelled from the host (see HardwareClientFeature's
        HOST_CAN_CANCEL_DEVICE_OP). If not, the user is told that it can only be cancelled on the device."""
        raise NotImplementedError()

    def show_warning(self, msg: str, blocking: bool = False) -> None:
        raise NotImplementedError()

    def show_error(self, msg: str, blocking: bool = False) -> None:
        raise NotImplementedError()

    def finished(self) -> None:
        pass

    def get_word(self, msg: str) -> str:
        raise NotImplementedError()

    def get_passphrase(self, msg: str, confirm: bool) -> Optional[str]:
        raise NotImplementedError()

    def get_pin(self, msg: str, *, show_strength: bool = True) -> str:
        raise NotImplementedError()


def is_any_tx_output_on_change_branch(tx: PartialTransaction) -> bool:
    return any([txout.is_change for txout in tx.outputs()])


def trezor_validate_op_return_output_and_get_data(output: TxOutput) -> bytes:
    validate_op_return_output(output)
    script = output.scriptpubkey
    if not (script[0] == opcodes.OP_RETURN and
            script[1] == len(script) - 2 and script[1] <= 75):
        raise UserFacingException(_("Only OP_RETURN scripts, with one constant push, are supported."))
    return script[2:]


def validate_op_return_output(output: TxOutput, *, max_size: int | None = None) -> None:
    script = output.scriptpubkey
    if script[0] != opcodes.OP_RETURN:
        raise UserFacingException(_("Only OP_RETURN scripts are supported."))
    if max_size is not None and len(script) > max_size:
        raise UserFacingException(_("OP_RETURN payload too large." + "\n"
                                  + f"(scriptpubkey size {len(script)} > {max_size})"))
    if output.value != 0:
        raise UserFacingException(_("Amount for OP_RETURN output must be zero."))


def only_hook_if_libraries_available(func):
    # note: this decorator must wrap @hook, not the other way around,
    # as 'hook' uses the name of the function it wraps
    def wrapper(self: 'HW_PluginBase', *args, **kwargs):
        if not self.libraries_available: return None
        return func(self, *args, **kwargs)
    return wrapper


class LibraryFoundButUnusable(Exception):
    def __init__(self, library_version='unknown'):
        self.library_version = library_version


class OutdatedHwFirmwareException(UserFacingException):

    def text_ignore_old_fw_and_continue(self) -> str:
        suffix = (_("The firmware of your hardware device is too old. "
                    "If possible, you should upgrade it. "
                    "You can ignore this error and try to continue, however things are likely to break.") + "\n\n" +
                  _("Ignore and continue?"))
        if str(self):
            return str(self) + "\n\n" + suffix
        else:
            return suffix


class OperationCancelled(UserFacingException):
    """Emitted when an operation is cancelled by user on a HW device
    """
    pass


class DeviceNotPaired(UserFacingException):
    """The client isn't paired with its device, and with_paired_device didn't, or couldn't, pair it."""


class DeviceNotInitialized(UserFacingException):
    """The device has no wallet yet: it has to be set up before it can be used."""
