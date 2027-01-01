# Electrum - lightweight Bitcoin client
# Copyright (C) 2016  The Electrum developers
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

import weakref
from typing import TYPE_CHECKING, Dict, Optional, Sequence, Type

from electrum.keystore import Xpub, KeyStore, BIP32_KeyStore
from electrum.plugin import run_hook
from electrum.util import WalletFileException

if TYPE_CHECKING:
    from electrum.gui.common_qt.util import TaskThread
    from electrum.plugin import Device
    from electrum.wallet import Abstract_Wallet
    from .plugin import HW_PluginBase, HardwareClientBase, HardwareHandlerBase, HandlerDelegate


class Hardware_KeyStore(Xpub, KeyStore):
    hw_type: str
    device_name: str
    plugin: 'HW_PluginBase'
    thread: Optional['TaskThread'] = None

    type = 'hardware'

    def __init__(self, d):
        Xpub.__init__(self, derivation_prefix=d.get('derivation'), root_fingerprint=d.get('root_fingerprint'))
        KeyStore.__init__(self)
        self.xpub = d.get('xpub')
        self.label = d.get('label')  # type: Optional[str]
        self.soft_device_id = d.get('soft_device_id')  # type: Optional[str]
        # Errors and other user interaction go through a handler, which a delegate installed by the
        # GUI picks, e.g. the handler of the window showing the wallet.
        self._handler_delegate = None  # type: Optional[HandlerDelegate]
        self._wallet_ref = None  # type: Optional[weakref.ref[Abstract_Wallet]]
        run_hook('init_keystore', self)

    def watching_only_keystore(self):
        return BIP32_KeyStore({
            'xpub': self.xpub,
            'root_fingerprint': self.get_root_fingerprint(),
            'derivation': self.get_derivation_prefix(),
        })

    def set_label(self, label: Optional[str]) -> None:
        self.label = label

    def may_have_password(self):
        return False

    def is_deterministic(self):
        return True

    def get_type_text(self) -> str:
        return f'hw[{self.hw_type}]'

    def set_wallet(self, wallet: Optional['Abstract_Wallet']) -> None:
        # a weak reference: the wallet owns its keystores
        self._wallet_ref = weakref.ref(wallet) if wallet is not None else None

    def get_wallet(self) -> Optional['Abstract_Wallet']:
        return self._wallet_ref() if self._wallet_ref is not None else None

    def dump(self):
        return {
            'type': self.type,
            'hw_type': self.hw_type,
            'xpub': self.xpub,
            'derivation': self.get_derivation_prefix(),
            'root_fingerprint': self.get_root_fingerprint(),
            'label': self.label,
            'soft_device_id': self.soft_device_id,
        }

    def is_watching_only(self):
        """The wallet is not watching-only; the user will be prompted for
        pin and passphrase as appropriate when needed."""
        assert not self.has_seed()
        return False

    def set_handler_delegate(self, delegate: Optional['HandlerDelegate']) -> None:
        self._handler_delegate = delegate

    def get_handler(self, *, client: 'HardwareClientBase' = None) -> Optional['HardwareHandlerBase']:
        delegate = self._handler_delegate
        if delegate is None:
            return None
        if client is None:
            client = self.plugin.device_manager().get_bound_client(self)
        return delegate(keystore=self, client=client)

    def get_client(
            self,
            force_pair: bool = True,
            *,
            devices: Sequence['Device'] = None,
            allow_user_interaction: bool = True,
    ) -> Optional['HardwareClientBase']:
        return self.plugin.get_client(
            self,
            force_pair=force_pair,
            devices=devices,
            allow_user_interaction=allow_user_interaction,
        )

    def get_password_for_storage_encryption(self) -> str:
        client = self.get_client()
        return client.get_password_for_storage_encryption()

    def has_usable_connection_with_device(self) -> bool:
        # we try to create a client even if there isn't one already,
        # but do not prompt the user if auto-select fails:
        client = self.get_client(
            force_pair=True,
            allow_user_interaction=False,
        )
        if client is None:
            return False
        return client.has_usable_connection_with_device()

    def ready_to_sign(self):
        return super().ready_to_sign() and self.has_usable_connection_with_device()

    def opportunistically_fill_in_missing_info_from_device(self, client: 'HardwareClientBase'):
        assert client is not None
        if self._root_fingerprint is None:
            self._root_fingerprint = client.request_root_fingerprint_from_device()
            self.is_requesting_to_be_rewritten_to_wallet_file = True
        if self.label != client.label():
            self.label = client.label()
            self.is_requesting_to_be_rewritten_to_wallet_file = True
        if self.soft_device_id != client.get_soft_device_id():
            self.soft_device_id = client.get_soft_device_id()
            self.is_requesting_to_be_rewritten_to_wallet_file = True

    def pairing_code(self) -> str:
        """Used by the DeviceMgr to keep track of paired hw devices. Names the device and the root it is
        paired with: the root changes with the passphrase, while e.g. a Trezor's soft device id doesn't.
        It includes the plugin name, so keystores of different plugins never share a code. Without a soft
        device id (the device cannot be identified uniquely), it names the plugin and the root only: any
        device of the plugin paired with that root serves the keystore."""
        root = self.get_root_fingerprint()
        return f"{self.plugin.name}/{self.soft_device_id or ''}/{root.lower() if root else ''}"


hw_keystores = {}  # type: Dict[str, Type[Hardware_KeyStore]]

def register_keystore(hw_type: str, constructor: Type[Hardware_KeyStore]) -> None:
    hw_keystores[hw_type] = constructor

def hardware_keystore(d) -> Hardware_KeyStore:
    hw_type = d['hw_type']
    if hw_type in hw_keystores:
        constructor = hw_keystores[hw_type]
        return constructor(d)
    raise WalletFileException(f'unknown hardware type: {hw_type}. '
                              f'hw_keystores: {list(hw_keystores)}')
