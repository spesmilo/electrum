# Copyright (C) 2026 The Electrum developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php

import threading
from typing import TYPE_CHECKING, Dict, Mapping, Optional, Sequence

from . import util
from .i18n import _
from .logging import Logger
from .util import bfh, log_exceptions, OldTaskGroup, ESocksProxy
from .bip32 import BIP32Node
from .bitcoin import opcodes
from .transaction import Transaction, get_script_type_from_output_script
from .lnchannel import ChannelBackup
from .lnutil import ImportedChannelBackupStorage, OnchainChannelBackupStorage, LnFeatures, LnKeyFamily, generate_keypair
from .lntransport import LNTransport, LNPeerAddr
from .lnpeer import Peer
from .lnworker import LNWALLET_FEATURES, CB_MAGIC_BYTES
from .trampoline import trampolines_by_id

if TYPE_CHECKING:
    from .network import Network
    from .lnwatcher import LNWatcher
    from .wallet import Abstract_Wallet, WalletWarning


class ArchivedLightningKeys:
    """keys of an archived lightning_privkey2, used by the v2 backups it created"""

    def __init__(self, xprv: str):
        node = BIP32Node.from_xkey(xprv)
        self.node_keypair = generate_keypair(node, LnKeyFamily.NODE_KEY)
        self.static_payment_key = generate_keypair(node, LnKeyFamily.PAYMENT_BASE)


class LNBackups(Logger):
    """Channel backups of a wallet: imported, or found on-chain.
    Imported backups contain their own keys, so the wallet does not need lightning keys to use them.
    On-chain backups are only found if the wallet has lightning keys.
    """

    def __init__(self, wallet: 'Abstract_Wallet'):
        self.wallet = wallet
        Logger.__init__(self)
        self.db = wallet.db
        self.config = wallet.config
        xprv = self.db.get('archived_lightning_privkey2')
        self.archived_keys = ArchivedLightningKeys(xprv) if xprv else None
        self.lock = threading.RLock()
        self._channel_backups = {}  # type: Dict[bytes, ChannelBackup]
        # order is important: imported should overwrite onchain
        for name in ["onchain_channel_backups", "imported_channel_backups"]:
            channel_backups = self.db.get_dict(name)
            for channel_id, storage in channel_backups.items():
                if isinstance(storage, str):
                    storage = ImportedChannelBackupStorage.from_bytes(bytes.fromhex(storage))
                assert isinstance(storage, (OnchainChannelBackupStorage, ImportedChannelBackupStorage))
                self._channel_backups[bfh(channel_id)] = cb = ChannelBackup(storage, lnworker=self)
                self.wallet.set_reserved_addresses_for_chan(cb, reserved=True)
        self.subscribe_to_channels()

    def subscribe_to_channels(self):
        for cb in self.channel_backups.values():
            self.lnwatcher.add_channel(cb)

    def diagnostic_name(self):
        return self.wallet.diagnostic_name()

    @property
    def network(self) -> Optional['Network']:
        return self.wallet.network

    @property
    def lnwatcher(self) -> 'LNWatcher':
        return self.wallet.lnwatcher

    @property
    def features(self) -> LnFeatures:
        # used by Peer, to request a force close
        return LNWALLET_FEATURES

    @property
    def channel_backups(self) -> Mapping[bytes, ChannelBackup]:
        """Returns a read-only copy of channel backups."""
        with self.lock:
            return self._channel_backups.copy()

    def channel_by_txo(self, txo: str) -> Optional[ChannelBackup]:
        for cb in self.channel_backups.values():
            if cb.funding_outpoint.to_str() == txo:
                return cb
        return None

    async def handle_onchain_state(self, chan: ChannelBackup) -> None:
        if self.network is None:
            # network not started yet
            return
        util.trigger_callback('channel', self.wallet, chan)

    def channel_state_changed(self, chan: ChannelBackup) -> None:
        util.trigger_callback('channel', self.wallet, chan)

    def get_startup_warnings(self) -> Sequence['WalletWarning']:
        from .wallet import WalletWarning
        warnings = []
        if any(isinstance(cb.cb, ImportedChannelBackupStorage) and cb.cb.backup_version == 0 for cb in self.channel_backups.values()):
            warnings.append(WalletWarning(
                key='ln_chan_backup_pre_v1_gh-8536',
                title=_('Outdated channel backups') + ' [gh-8536]',
                show_once=False,  # show on every startup
                message=''.join([
                    _("This wallet contains old (v0) channel backups that can only be used to recover channel funds "
                      "in some scenarios. They were exported with an older version of Electrum."), ' ',
                    _("Please import new backups, exported by the wallet these channels belong to."),
                ])))
        if any(not cb.can_sweep_their_ctx_to_remote() for cb in self.channel_backups.values()):
            warnings.append(WalletWarning(
                key='ln_chan_backups_pre_v3_gh-10852-2',
                title=_('Unusable channel backups') + ' [gh-10852-2]',
                show_once=False,  # show on every startup
                message=''.join([
                    _("This wallet contains old (v2) channel backups that cannot be used to request a force close, "
                      "because they were exported with an older version of Electrum."), ' ',
                    _("Please import new backups, exported by the wallet these channels belong to."), '\n\n',
                    _("If you have lost access to that wallet, please open an issue on GitHub."),
                ])))
        return warnings

    def import_channel_backup(self, data):
        xpub = self.wallet.get_fingerprint()
        cb_blob = ImportedChannelBackupStorage.decrypt_encrypted_str(data, password=xpub)
        cb_storage = ImportedChannelBackupStorage.from_bytes(cb_blob)
        channel_id = cb_storage.channel_id()
        if channel_id.hex() in self.db.get_dict("channels"):
            raise Exception('Channel already in wallet')
        if existing_backup := self._channel_backups.get(channel_id):
            if existing_backup.is_imported and existing_backup.cb.backup_version > cb_storage.backup_version:
                raise util.UserFacingException(_("You already have a newer version of this backup in your wallet."))
        self.logger.info(f'importing channel backup: {channel_id.hex()}')
        d = self.db.get_dict("imported_channel_backups")
        d[channel_id.hex()] = cb_blob.hex()
        with self.lock:
            cb = ChannelBackup(cb_storage, lnworker=self)
            self._channel_backups[channel_id] = cb
        self.wallet.set_reserved_addresses_for_chan(cb, reserved=True)
        self.wallet.save_db()
        util.trigger_callback('channels_updated', self.wallet)
        self.lnwatcher.remove_callback(cb.funding_outpoint.to_str())
        self.lnwatcher.add_channel(cb)
        if not cb.can_sweep_their_ctx_to_remote():
            # the user has lost their channel state and cannot locally force close. If they'd request a remote fclose
            # they wouldn't be able to claim their to_remote output. However, they could collaborate with the channel
            # counterparty (likely one of the hardcoded trampolines) and manually construct a transaction to spend
            # the channel funding UTXO as they do have the multisig key in their backup ("manual collaborative close").
            raise util.UserFacingException(
                _("The channel backup you imported cannot be used to request a force close. Please generate a new backup. "
                  "If you lost your wallet data, please open an issue on GitHub.")
            )

    def remove_channel_backup(self, channel_id):
        chan = self.channel_backups[channel_id]
        assert chan.can_be_deleted()
        found = False
        onchain_backups = self.db.get_dict("onchain_channel_backups")
        imported_backups = self.db.get_dict("imported_channel_backups")
        if channel_id.hex() in onchain_backups:
            onchain_backups.pop(channel_id.hex())
            found = True
        if channel_id.hex() in imported_backups:
            imported_backups.pop(channel_id.hex())
            found = True
        if not found:
            raise Exception('Channel not found')
        with self.lock:
            self._channel_backups.pop(channel_id)
        self.lnwatcher.remove_callback(chan.funding_outpoint.to_str())
        self.wallet.set_reserved_addresses_for_chan(chan, reserved=False)
        self.wallet.save_db()
        util.trigger_callback('channels_updated', self.wallet)

    @log_exceptions
    async def request_force_close(self, channel_id: bytes):
        cb = self.channel_backups.get(channel_id)
        if not cb:
            raise Exception(f'channel backup not found {self.channel_backups}')
        cb = cb.cb # storage
        self.logger.info(f'requesting channel force close: {channel_id.hex()}')
        if isinstance(cb, ImportedChannelBackupStorage):
            node_id = cb.node_id
            privkey = cb.privkey
            addresses = [(cb.host, cb.port, 0)]
        else:
            assert isinstance(cb, OnchainChannelBackupStorage)
            privkey = self.wallet.lnworker.node_keypair.privkey
            for pubkey, peer_addr in trampolines_by_id().items():
                if pubkey.startswith(cb.node_id_prefix):
                    node_id = pubkey
                    addresses = [(peer_addr.host, peer_addr.port, 0)]
                    break
            else:
                # we will try with gossip (see below)
                addresses = []

        async def _request_fclose(addresses):
            for host, port, timestamp in addresses:
                peer_addr = LNPeerAddr(host, port, node_id)
                transport = LNTransport(privkey, peer_addr, e_proxy=ESocksProxy.from_network_settings(self.network))
                peer = Peer(self, node_id, transport, is_channel_backup=True)
                try:
                    async with OldTaskGroup(wait=any) as group:
                        await group.spawn(peer._message_loop())
                        await group.spawn(peer.request_force_close(channel_id))
                    async with util.async_timeout(1):
                        peer.transport.close()
                        await peer.transport.writer.wait_closed()  # flush write-buffer
                    return True
                except Exception as e:
                    self.logger.info(f'failed to connect {host} {e}')
                    continue
            else:
                return False
        # try first without gossip db
        success = await _request_fclose(addresses)
        if success:
            return
        # try with gossip db
        if not self.network.channel_db:
            raise Exception(_('Please enable gossip'))
        node_id = self.network.channel_db.get_node_by_prefix(cb.node_id_prefix)
        addresses_from_gossip = self.network.channel_db.get_node_addresses(node_id)
        if not addresses_from_gossip:
            raise Exception('Peer not found in gossip database')
        success = await _request_fclose(addresses_from_gossip)
        if not success:
            raise Exception('failed to connect')

    def maybe_add_backup_from_tx(self, tx: Transaction):
        """note: currently no support for batched channel opens"""
        lnworker = self.wallet.lnworker
        if not lnworker:
            return  # on-chain backups are encrypted with our lightning key
        assert self.wallet.adb.db.is_in_verified_tx(tx.txid())
        if not any(self.wallet.is_mine(self.wallet.adb.get_txin_address(txin)) for txin in tx.inputs()):
            # only allow funding tx with inputs of our wallet to prevent replay of the channel backup.
            # note: is_mine can be false during initial wallet synchronization: we might learn
            #       of more-and-more inputs of being is_mine, as we roll the gap_limit forward.
            #       Hence maybe_add_backup_from_tx also needs to be called on adb_updated_tx.
            # note: if the channel was funded with wallet-external UTXOs we won't detect the backup (we don't do this).
            return
        funding_txid = tx.txid()
        if any(funding_txid == c.funding_outpoint.txid for c in lnworker.get_channel_objects().values()):
            # Check we don't override imported backups or full channels.
            return
        funding_address = None
        node_id_prefix = None
        # note: loop is quadratic but that's ok as we require at least 1 tx input to be is_mine
        for i, o in enumerate(tx.outputs()):
            script_type = get_script_type_from_output_script(o.scriptpubkey)
            if script_type == 'p2wsh':
                for o2 in tx.outputs():
                    if o2.scriptpubkey.startswith(bytes([opcodes.OP_RETURN])):
                        encrypted_data = o2.scriptpubkey[2:]
                        data = lnworker.decrypt_cb_data(encrypted_data, o.address)
                        if data.startswith(CB_MAGIC_BYTES):
                            funding_index = i
                            funding_address = o.address
                            node_id_prefix = data[len(CB_MAGIC_BYTES):]
        if node_id_prefix is None:
            return
        cb_storage = OnchainChannelBackupStorage(
            node_id_prefix=node_id_prefix,
            funding_txid=funding_txid,
            funding_index=funding_index,
            funding_address=funding_address,
            is_initiator=True)
        self.logger.info(f"adding backup from tx")
        d = self.db.get_dict("onchain_channel_backups")
        channel_id: str = cb_storage.channel_id().hex()
        d[channel_id] = cb_storage
        cb = ChannelBackup(cb_storage, lnworker=self)
        self.wallet.set_reserved_addresses_for_chan(cb, reserved=True)
        self.wallet.save_db()
        with self.lock:
            self._channel_backups[bfh(channel_id)] = cb
        util.trigger_callback('channels_updated', self.wallet)
        self.lnwatcher.add_channel(cb)
