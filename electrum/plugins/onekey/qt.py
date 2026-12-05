import threading

from PyQt6.QtCore import pyqtSignal, pyqtSlot
from PyQt6.QtWidgets import QMessageBox

from electrum import constants
from electrum.bip32 import normalize_bip32_derivation
from electrum.gui.qt.wizard.wallet import WCScriptAndDerivation, WCHWXPub, WCHWUnlock, WCHWUninitialized
from electrum.hw_wallet.qt import QtHandlerBase, QtPluginBase
from electrum.hw_wallet.plugin import only_hook_if_libraries_available
from electrum.i18n import _
from electrum.plugin import hook, runs_in_hwd_thread
from electrum.storage import WalletStorage
from electrum.util import InvalidPassword, UserCancelled, UserFacingException
from electrum.wallet import Multisig_Wallet, Standard_Wallet

from .onekey import OneKeyPlugin


class Plugin(OneKeyPlugin, QtPluginBase):
    icon_unpaired = "onekey_unpaired.svg"
    icon_paired = "onekey.svg"

    def create_handler(self, window):
        return OneKeyQtHandler(window)

    @only_hook_if_libraries_available
    @hook
    def receive_menu(self, menu, addrs, wallet):
        if len(addrs) == 1 and type(wallet) in (Standard_Wallet, Multisig_Wallet):
            self._add_menu_action(menu, addrs[0], wallet)

    @only_hook_if_libraries_available
    @hook
    def transaction_dialog_address_menu(self, menu, addr, wallet):
        if type(wallet) in (Standard_Wallet, Multisig_Wallet):
            self._add_menu_action(menu, addr, wallet)

    def extend_wizard(self, wizard):
        super().extend_wizard(wizard)
        wizard.navmap_merge({
            "onekey_start": {"gui": WCOneKeyScript},
            "onekey_xpub": {"gui": WCOneKeyXPub},
            "onekey_not_initialized": {"gui": WCHWUninitialized},
            "onekey_unlock": {"gui": WCOneKeyUnlock},
        })


class OneKeyQtHandler(QtHandlerBase):
    passphrase_retry_signal = pyqtSignal()
    passphrase_wallet_signal = pyqtSignal()

    def __init__(self, window):
        super().__init__(window, "OneKey")
        self._wallet_choice_done = threading.Event()
        self._wallet_choice = None
        self.passphrase_retry_signal.connect(self._choose_passphrase_retry)
        self.passphrase_wallet_signal.connect(self._choose_passphrase_wallet)

    def choose_passphrase_wallet(self):
        """Ask which wallet a new keystore uses when passphrase is enabled (hardware thread)."""
        if threading.current_thread() is threading.main_thread():
            raise UserFacingException(_("OneKey wallet selection must run on the hardware thread."))
        self._wallet_choice = None
        self._wallet_choice_done.clear()
        self.passphrase_wallet_signal.emit()
        self._wallet_choice_done.wait()
        return self._wallet_choice

    @pyqtSlot()
    def _choose_passphrase_wallet(self):
        try:
            box = QMessageBox(self.top_level_window())
            box.setIcon(QMessageBox.Icon.Question)
            box.setWindowTitle("OneKey")
            box.setText(_(
                "Passphrase is enabled on this OneKey. Use the standard wallet, "
                "or enter a passphrase on the device to open a hidden wallet."
            ))
            standard = box.addButton(_("Standard wallet"), QMessageBox.ButtonRole.AcceptRole)
            hidden = box.addButton(_("Enter passphrase on device"), QMessageBox.ButtonRole.AcceptRole)
            box.addButton(QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(standard)
            box.exec()
            if box.clickedButton() is standard:
                self._wallet_choice = "standard"
            elif box.clickedButton() is hidden:
                self._wallet_choice = "select-hidden"
        finally:
            self._wallet_choice_done.set()

    def choose_passphrase_retry(self, *, allow_hidden=True):
        if threading.current_thread() is threading.main_thread():
            raise UserFacingException(_("OneKey wallet selection must run on the hardware thread."))
        self._wallet_choice = None
        self._allow_hidden_retry = allow_hidden
        self._wallet_choice_done.clear()
        self.passphrase_retry_signal.emit()
        self._wallet_choice_done.wait()
        return self._wallet_choice

    @pyqtSlot()
    def _choose_passphrase_retry(self):
        try:
            box = QMessageBox(self.top_level_window())
            box.setIcon(QMessageBox.Icon.Question)
            box.setWindowTitle("OneKey")
            box.setText(_(
                "The current OneKey wallet did not encrypt this file. "
                "Unlock the matching wallet on your OneKey and retry."
            ))
            current = box.addButton(_("Retry current wallet"), QMessageBox.ButtonRole.AcceptRole)
            hidden = (box.addButton(_("Enter passphrase on device"), QMessageBox.ButtonRole.AcceptRole)
                      if self._allow_hidden_retry else None)
            box.addButton(QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(current)
            box.exec()
            if box.clickedButton() is current:
                self._wallet_choice = "current"
            elif hidden is not None and box.clickedButton() is hidden:
                self._wallet_choice = "select-hidden"
        finally:
            self._wallet_choice_done.set()


def _device_manager(component):
    plugins = getattr(component, "plugins", None) or getattr(getattr(component, "wizard", None), "plugins", None)
    return getattr(plugins, "device_manager", None)


def _ensure_wizard_client(component, info, handler=None, *, cancelled=None):
    """Return a paired client for info.device.id_, re-pairing if it was dropped.

    Without handler this must run on the GUI thread, which builds the Qt handler.
    """
    if cancelled is not None and cancelled.is_set():
        return None
    manager = _device_manager(component)
    if manager is None:
        return None
    client = manager.client_by_id(info.device.id_, scan_now=False)
    if client is not None and getattr(client, "attached", lambda: True)():
        return client
    # DeviceMgr.scan_devices() does not call create_client() for an unpaired device.
    # Re-create and register the client if the physical device is still attached.
    plugins = getattr(component, "plugins", None) or getattr(getattr(component, "wizard", None), "plugins", None)
    plugin = plugins.get_plugin(info.plugin_name) if plugins is not None else None
    if plugin is None or not hasattr(plugin, "create_client"):
        return None
    if handler is None:
        # Qt handlers must be constructed on the GUI thread.
        handler = plugin.create_handler(getattr(component, "wizard", None))

    @runs_in_hwd_thread
    def restore():
        if cancelled is not None and cancelled.is_set():
            return None
        client = manager.client_by_id(info.device.id_, scan_now=False)
        if client is not None:
            if client.attached():
                return client
            client.close()
        devices = plugin.enumerate_for_recovery(info.device.id_, cancelled=cancelled)
        matched = next((dev for dev in devices if dev.id_ == info.device.id_), None)
        if matched is None or (cancelled is not None and cancelled.is_set()):
            return None
        # Creation and registration must finish before a queued lookup can sweep.
        # DeviceMgr has no cancellation argument. Scope the token to its synchronous
        # plugin callback on the serialized hardware worker.
        previous = getattr(plugin, "_creation_cancelled", None)
        plugin._creation_cancelled = cancelled
        try:
            return manager.create_client(matched, handler, plugin)
        finally:
            plugin._creation_cancelled = previous

    try:
        return restore()
    except Exception:
        return None


class WCOneKeyScript(WCScriptAndDerivation):
    # No wallet options here. Like Electrum's Trezor and Ledger plugins, the wallet
    # follows the device: see OneKeyClient._open_new_wallet().

    def on_ready(self):
        super().on_ready()
        if (constants.net is constants.BitcoinTestnet and self.wizard_data.get("wallet_type") == "multisig"
                and self.choice_w is not None):
            bip45 = normalize_bip32_derivation("m/45'/0")
            for choice in self.choice_w.choices:
                if choice.key == "standard" and normalize_bip32_derivation(choice.extra_data) == bip45:
                    choice.extra_data = "m/48'/1'/0'/0'"
                    if self.choice_w.selected_key == "standard":
                        try:
                            is_default = normalize_bip32_derivation(self.derivation_path_edit.text()) == bip45
                        except ValueError:
                            is_default = False
                        if is_default:
                            self.derivation_path_edit.setText(choice.extra_data)


class WCOneKeyUnlock(WCHWUnlock):
    def on_ready(self):
        _name, info = self.wizard_data["hardware_device"]
        self.plugin = self.plugins.get_plugin(info.plugin_name)
        self.title = _("Unlocking {} ({})").format(info.model_name, info.label)
        client = _ensure_wizard_client(self, info)
        if client is None:
            self.error = _("Client for hardware device was unpaired.")
            self.busy = False
            self.validate()
            return
        client.handler = self.plugin.create_handler(self.wizard)

        def unlock_task():
            try:
                self.password = self._unlock_password(client)
            except UserCancelled as exc:
                self.error = repr(exc)
            except Exception as exc:
                self.error = repr(exc)
                self.logger.exception(repr(exc))
            self.busy = False
            self.validate()

        self.busy = True
        threading.Thread(target=unlock_task, daemon=True).start()

    def _unlock_password(self, client):
        # Try the active device session first (PIN_ANY accepts both Main PIN and Attach PIN).
        mode = "current"
        while True:
            password = self._encryption_password(client, mode)
            if self._password_decrypts(password):
                return password
            if not client.has_usable_connection_with_device():
                raise UserFacingException(_("Reconnect OneKey using the wallet wizard."))
            mode = client.handler.choose_passphrase_retry(allow_hidden=client.passphrase_enabled is not False)
            if mode not in ("current", "select-hidden"):
                self.error = _("This OneKey wallet did not encrypt this file.")
                return None

    def _encryption_password(self, client, mode):
        # Decrypting an existing file must not reuse a wallet already open on this device.
        client.request_wallet_mode(mode)
        client.begin_storage_unlock_selection()
        return client.get_password_for_storage_encryption()

    def _password_decrypts(self, password):
        storage = WalletStorage(self.wizard_data["wallet_name"])
        if not storage.is_encrypted_with_hw_device():
            return True
        try:
            storage.decrypt(password)
        except InvalidPassword:
            return False
        return True


class WCOneKeyXPub(WCHWXPub):
    def on_ready(self):
        hw = self.wizard.current_cosigner(self.wizard_data).get("hardware_device")
        if hw and isinstance(hw, (tuple, list)) and len(hw) >= 2:
            _ensure_wizard_client(self, hw[1])
        super().on_ready()

    def get_xpub_from_client(self, client, derivation, xtype):
        if self.wizard_data["wallet_type"] not in ("standard", "multisig"):
            raise UserFacingException(_("Only standard and multisig OneKey wallets are supported."))
        if self.wizard_data["wallet_type"] == "multisig" and xtype not in ("standard", "p2wsh", "p2wsh-p2sh"):
            raise UserFacingException(_("OneKey supports p2sh, p2wsh and p2wsh-p2sh multisig wallets."))
        # Follow the device unlock; a Main PIN unlock with passphrase enabled asks which wallet.
        client.request_wallet_mode("new")
        # DeviceMgr keeps one client per serial. A new wallet must not inherit the previous choice.
        client.begin_new_wallet_selection()
        return super().get_xpub_from_client(client, derivation, xtype)
