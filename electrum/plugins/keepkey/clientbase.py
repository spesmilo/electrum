import time
from functools import wraps
from struct import pack
from typing import Optional

import electrum_ecc as ecc

from electrum.i18n import _
from electrum.util import UserCancelled, UserFacingException
from electrum.keystore import bip39_normalize_passphrase
from electrum.bip32 import BIP32Node, convert_bip32_strpath_to_intpath
from electrum.logging import Logger
from electrum.plugin import runs_in_hwd_thread, HardwareClientFeature
from electrum.hw_wallet.plugin import HardwareClientBase, with_paired_device


class GuiMixin(object):
    # Requires: self.proto, self.device_name, self.get_handler(), self.show_device_prompt()

    messages = {
        3: _("Confirm the transaction output on your {} device"),
        4: _("Confirm internal entropy on your {} device to begin"),
        5: _("Write down the seed word shown on your {}"),
        6: _("Confirm on your {} that you want to wipe it clean"),
        7: _("Confirm on your {} device the message to sign"),
        8: _("Confirm the total amount spent and the transaction fee on your "
             "{} device"),
        10: _("Confirm wallet address on your {} device"),
        'default': _("Check your {} device to continue"),
    }

    def callback_Failure(self, msg):
        # BaseClient's unfortunate call() implementation forces us to
        # raise exceptions on failure in order to unwind the stack.
        # However, making the user acknowledge they cancelled
        # gets old very quickly, so we suppress those.  The NotInitialized
        # one is misnamed and indicates a passphrase request was cancelled.
        if msg.code in (self.types.Failure_PinCancelled,
                        self.types.Failure_ActionCancelled,
                        self.types.Failure_NotInitialized):
            raise UserCancelled()
        raise RuntimeError(msg.message)

    def callback_ButtonRequest(self, msg):
        message = self.msg
        if not message:
            message = self.messages.get(msg.code, self.messages['default'])
        self.show_device_prompt(message.format(self.device_name))
        return self.proto.ButtonAck()

    def callback_PinMatrixRequest(self, msg):
        show_strength = True
        if msg.type == 2:
            msg = _("Enter a new PIN for your {}:")
        elif msg.type == 3:
            msg = (_("Re-enter the new PIN for your {}.\n\n"
                     "NOTE: the positions of the numbers have changed!"))
        else:
            msg = _("Enter your current {} PIN:")
            show_strength = False
        handler = self.get_handler()
        pin = handler.get_pin(msg.format(self.device_name), show_strength=show_strength)
        if len(pin) > 9:
            handler.show_error(_('The PIN cannot be longer than 9 characters.'))
            pin = ''  # to cancel below
        if not pin:
            return self.proto.Cancel()
        return self.proto.PinMatrixAck(pin=pin)

    def callback_PassphraseRequest(self, req):
        if self.creating_wallet:
            msg = _("Enter a passphrase to generate this wallet.  Each time "
                    "you use this wallet your {} will prompt you for the "
                    "passphrase.  If you forget the passphrase you cannot "
                    "access the bitcoins in the wallet.").format(self.device_name)
        else:
            msg = _("Enter the passphrase to unlock this wallet:")
        handler = self.get_handler()
        passphrase = handler.get_passphrase(msg, self.creating_wallet)
        if passphrase is None:
            return self.proto.Cancel()
        passphrase = bip39_normalize_passphrase(passphrase)

        ack = self.proto.PassphraseAck(passphrase=passphrase)
        length = len(ack.passphrase)
        if length > 50:
            handler.show_error(_("Too long passphrase ({} > 50 chars).").format(length))
            return self.proto.Cancel()
        return ack

    def callback_WordRequest(self, msg):
        self.step += 1
        msg = _("Step {}/24.  Enter seed word as explained on "
                "your {}:").format(self.step, self.device_name)
        word = self.get_handler().get_word(msg)
        # Unfortunately the device can't handle self.proto.Cancel()
        return self.proto.WordAck(word=word)

    def callback_CharacterRequest(self, msg):
        char_info = self.get_handler().get_char(msg)
        if not char_info:
            return self.proto.Cancel()
        return self.proto.CharacterAck(**char_info)


class KeepKeyClientBase(HardwareClientBase, GuiMixin, Logger):
    """Doesn't connect when it is created: pair() connects, through the handler, when the device is
    first used. Until then it has no transport and no features."""
    # The host can cancel an operation the device waits on the user for, see cancel().
    feature_flags = (HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION
                     | HardwareClientFeature.HOST_CAN_CANCEL_DEVICE_OP)

    def __init__(self, device, plugin, proto):
        HardwareClientBase.__init__(self, plugin=plugin, device=device)
        self.proto = proto
        self.device_name = plugin.device_name
        self.tx_api = plugin
        self.types = plugin.types
        self.features = None
        self.msg = None
        self.creating_wallet = False
        Logger.__init__(self)
        self.used()

    def __str__(self):
        if not self.is_paired():
            return f"not paired ({self.device.path})"
        return "%s/%s" % (self.label(), self.features.device_id)

    def client_impl(self) -> Optional['KeepKeyClientBase']:
        # keepkeylib's client is mixed into this class: once connected (the features read), that is this client
        return self if self.features is not None else None

    def is_paired(self) -> bool:
        return self.client_impl() is not None

    @runs_in_hwd_thread
    def pair(self):
        # Connect: get the libusb device through the handler (on Android, that asks the user for permission), read
        # the features of the device, and check its firmware. That needs no interaction with the KeepKey: it asks
        # for its PIN when an operation needs it.
        if self.is_paired():
            return
        handler = self.get_handler()
        if handler is None:
            self.logger.error('cannot open the device without a handler')
            return
        # libusb cannot open a device by its path: the handler gives the libusb device (on desktop the one of the
        # generic usb enumeration), for keepkeylib's transport, which opens it only while talking to the device
        usb_device = handler.open_usb_device(self.device, self.device_manager())
        if usb_device is None:
            raise UserFacingException(_('Could not open the {}.').format(self.device_name))
        transport = self.plugin.webusb_transport(usb_device)
        self.transport_handle, self.transport = usb_device, transport
        try:
            self.init_device()  # reads the features
            # Try a ping for device sanity
            self.ping('t')
            if not self.atleast_version(*self.plugin.minimum_firmware):
                msg = (_('Outdated {} firmware for device labelled {}. Please '
                         'download the updated firmware from {}')
                       .format(self.device_name, self.features.label, self.plugin.firmware_URL))
                self.logger.info(msg)
                raise UserFacingException(msg)
        except BaseException:
            self.transport = self.features = self.transport_handle = None
            transport.close()
            raise

    def label(self, *, avoid_pairing: bool = False):
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                # Not without the handler: this happens when listing the devices, which must not connect.
                return super().label()
            self.pair()
        return self.features.label

    def get_soft_device_id(self, *, avoid_pairing: bool = False):
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                # Not without the handler: this happens when listing the devices, which must not connect.
                return None
            self.pair()
        return self.features.device_id

    def is_initialized(self):
        if not self.is_paired():
            return None  # can't tell before connecting, which listing the devices must not do
        return self.features.initialized

    def is_pairable(self):
        if not self.is_paired():
            return True  # can't tell before connecting
        return not self.features.bootloader_mode

    @runs_in_hwd_thread
    @with_paired_device
    def get_features(self):
        return self.features

    @runs_in_hwd_thread
    def has_usable_connection_with_device(self):
        if not self.is_paired():
            return True  # nothing to test before connecting, and testing must not connect
        try:
            res = self.ping("electrum pinging device")
            assert res == "electrum pinging device"
        except BaseException:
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

    @staticmethod
    def expand_path(n):
        return convert_bip32_strpath_to_intpath(n)

    def cancel(self):
        '''Cancels the operation that the device waits on the user for: the Cancel of the message that a button
        request shows. From the GUI thread, while the operation waits on the hwd thread, for the answer of the
        device: not through the hwd thread, which would only send the cancel once the operation has ended. The
        operation then fails with UserCancelled, see callback_Failure.'''
        transport = self.transport
        if transport is None or transport.session_depth == 0:  # not talking to the device: nothing to cancel
            return
        try:
            transport.write(self.proto.Cancel())
        except Exception as e:  # e.g. the operation just ended, and released the device
            self.logger.info(f"cannot cancel: {e!r}")

    def i4b(self, x):
        if x < 0:
            # hack. workaround for https://github.com/spesmilo/electrum/issues/7779
            x += 2 ** 32
        return pack('>I', x)

    @runs_in_hwd_thread
    @with_paired_device
    def get_xpub(self, bip32_path, xtype):
        address_n = self.expand_path(bip32_path)
        creating = False
        node = self.get_public_node(address_n, creating).node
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
            self.msg = _("Confirm on your {} device to disable passphrases")
        else:
            self.msg = _("Confirm on your {} device to enable passphrases")
        enabled = not self.features.passphrase_protection
        self.apply_settings(use_passphrase=enabled)

    @runs_in_hwd_thread
    def change_label(self, label):
        self.msg = _("Confirm the new label on your {} device")
        self.apply_settings(label=label)

    @runs_in_hwd_thread
    def change_homescreen(self, homescreen):
        self.msg = _("Confirm on your {} device to change your home screen")
        self.apply_settings(homescreen=homescreen)

    @runs_in_hwd_thread
    @with_paired_device
    def set_pin(self, remove):
        if remove:
            self.msg = _("Confirm on your {} device to disable PIN protection")
        elif self.features.pin_protection:
            self.msg = _("Confirm on your {} device to change your PIN")
        else:
            self.msg = _("Confirm on your {} device to set a PIN")
        self.change_pin(remove)

    @runs_in_hwd_thread
    def clear_session(self):
        '''Clear the session to force pin (and passphrase if enabled)
        re-entry.  Does not leak exceptions.'''
        if not self.is_paired():
            return  # no session without a connection
        self.logger.info(f"clear session: {self}")
        self.prevent_timeouts()
        try:
            super(KeepKeyClientBase, self).clear_session()
        except BaseException as e:
            # If the device was removed it has the same effect...
            self.logger.info(f"clear_session: ignoring error {e}")

    @runs_in_hwd_thread
    def get_public_node(self, address_n, creating):
        self.creating_wallet = creating
        return super(KeepKeyClientBase, self).get_public_node(address_n)

    @runs_in_hwd_thread
    def close(self):
        '''Called when Our wallet was closed or the device removed.'''
        if not self.is_paired():
            return
        self.logger.info("closing client")
        self.clear_session()
        # Release the device
        transport, self.transport, self.features, self.transport_handle = self.transport, None, None, None
        transport.close()

    def firmware_version(self):
        f = self.features
        return (f.major_version, f.minor_version, f.patch_version)

    def atleast_version(self, major, minor=0, patch=0):
        return self.firmware_version() >= (major, minor, patch)

    @staticmethod
    def wrapper(func):
        '''Wrap methods to clear any message box they opened.'''

        @wraps(func)
        def wrapped(self, *args, **kwargs):
            with self.fixed_handler():
                try:
                    self.prevent_timeouts()
                    return func(self, *args, **kwargs)
                finally:
                    self.used()
                    self.get_handler().finished()
                    self.creating_wallet = False
                    self.msg = None

        return wrapped

    @staticmethod
    def wrap_methods(cls):
        # do_pair: whether the method connects the device, when not connected yet. The others are used with a
        # device that a keystore was paired with, so that is connected already.
        for method, do_pair in [('apply_settings', True), ('change_pin', True),
                                ('get_address', False), ('get_public_node', True),
                                ('load_device_by_mnemonic', True), ('load_device_by_xprv', True),
                                ('recovery_device', True), ('reset_device', True), ('sign_message', False),
                                ('sign_tx', False), ('wipe_device', True)]:
            setattr(cls, method, with_paired_device(cls.wrapper(getattr(cls, method)), do_pair=do_pair))
