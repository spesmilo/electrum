# Copyright (C) 2018 The Electrum developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php

import asyncio
from typing import TYPE_CHECKING, Optional, Dict, Callable, Awaitable

from . import util
from .util import (
    TxMinedInfo, BelowDustLimit, NoDynamicFeeEstimates, OldTaskGroup, EventListener, event_listener, log_exceptions,
    ignore_exceptions, now
)
from .transaction import Transaction, TxOutpoint
from .logging import Logger
from .address_synchronizer import TX_HEIGHT_LOCAL, AddressSynchronizer
from .lnutil import REDEEM_AFTER_DOUBLE_SPENT_DELAY
from .lnsweep import KeepWatchingTXO, SweepInfo, MaybeSweepInfo

if TYPE_CHECKING:
    from .network import Network
    from .lnworker import LNWallet
    from .lnchannel import AbstractChannel
    from .wallet import Abstract_Wallet


class LNWatcher(Logger, EventListener):
    MAX_CALLBACK_TRIGGER_DELAY_SEC = 600
    CALLBACK_LOOP_POLL_INTERVAL_SEC = 5

    def __init__(self, wallet: 'Abstract_Wallet'):
        self.wallet = wallet
        Logger.__init__(self)
        self.adb = wallet.adb
        self.config = wallet.config
        self.callbacks = {}  # type: Dict[str, Callable[[], Awaitable[None]]]  # address/txo -> lambda function
        self.network = None
        self.register_callbacks()
        self._pending_force_closes = {}  # type: Dict['AbstractChannel', int]  # chan -> lowest remote htlc timeout height
        self.taskgroup = OldTaskGroup()
        self._last_callback_trigger_ts = 0

    def start_network(self, network: 'Network'):
        assert not self.network, "already started?"
        self.network = network
        asyncio.run_coroutine_threadsafe(self._main_loop(), util.get_asyncio_loop())

    async def stop(self):
        await self.taskgroup.cancel_remaining()
        self.unregister_callbacks()

    async def _main_loop(self):
        self.logger.debug("starting taskgroup")
        try:
            async with self.taskgroup as group:
                await group.spawn(self._callback_loop())  # keeps group alive
        except Exception:
            self.logger.exception("taskgroup crashed")
        finally:
            self.logger.debug("taskgroup stopped")

    async def _callback_loop(self):
        """
        Triggers the callbacks if no event has triggered them within the
        last MAX_CALLBACK_TRIGGER_DELAY_SEC (e.g. during a prolonged time without new blocks)
        """
        ts_start = now()
        while True:
            max_delay = self.MAX_CALLBACK_TRIGGER_DELAY_SEC
            if now() - ts_start < max_delay:
                max_delay /= 10  # if wallet just recently opened, be much more eager
            time_since_last_cb_trigger = now() - self._last_callback_trigger_ts
            if time_since_last_cb_trigger > max_delay:
                await self.trigger_callbacks()
            await asyncio.sleep(self.CALLBACK_LOOP_POLL_INTERVAL_SEC)

    def remove_callback(self, key: str) -> None:  # address or outpoint
        self.callbacks.pop(key, None)

    def add_address_callback(
        self,
        address: str,
        callback: Callable[[], Awaitable[None]],
        *,
        subscribe: bool = True,
    ) -> None:
        if subscribe:
            # FIXME even when called with subscribe=False, adb likely already has this address.
            #   wallet.adb==lnwatcher.adb, and adb.db==wallet.db, which is persisted to disk.
            #   A call to adb.add_address at any time will add the address to the persistent DB.
            #   So in practice adb has the channel-related and swap-related addresses we *ever*
            #   subscribed to, and will have adb.synchronizer sub to them again.
            #   (even for old redeemed channels and old swaps)
            self.adb.add_address(address)
        assert address not in self.callbacks, f"not overriding existing callback: {address=}"
        self.callbacks[address] = callback

    def add_outpoint_callback(
        self,
        outpoint: str,
        callback: Callable[[], Awaitable[None]],
        *,
        address: str,
        subscribe: bool = True,
    ) -> None:
        if subscribe:  # FIXME: see add_address_callback
            self.adb.add_address(address)
        assert outpoint not in self.callbacks, f"not overriding existing callback: {outpoint=}"
        self.callbacks[outpoint] = callback

    async def trigger_callbacks(self, *, requires_synchronizer: bool = True):
        if requires_synchronizer and not self.adb.synchronizer:
            self.logger.debug("synchronizer not set yet")
            return
        if not self.callbacks:
            return  # e.g. wallet without lightning
        for key, callback in list(self.callbacks.items()):
            try:
                await callback()
            except Exception:
                self.logger.exception(f"LNWatcher callback failed {key=}")
        # send callback to GUI
        util.trigger_callback('wallet_updated', self.wallet)
        self._last_callback_trigger_ts = now()

    @event_listener
    async def on_event_blockchain_updated(self, *args):
        await self.trigger_callbacks()

    @event_listener
    async def on_event_adb_added_tx(self, adb: AddressSynchronizer, tx_hash: str, tx: Transaction):
        # called for every tx added to the adb: by the synchronizer, or if we add a local tx
        if adb != self.adb:
            return
        if adb.db.is_in_verified_tx(tx_hash):
            self._maybe_add_backup_from_tx(tx)
        await self.trigger_callbacks()

    @event_listener
    async def on_event_adb_updated_tx(self, adb: AddressSynchronizer, tx_hash: str, tx: Transaction):
        if adb != self.adb:
            return
        if adb.db.is_in_verified_tx(tx_hash):
            self._maybe_add_backup_from_tx(tx)

    @event_listener
    async def on_event_adb_added_verified_tx(self, adb: AddressSynchronizer, tx_hash: str):
        if adb != self.adb:
            return
        if tx := adb.db.get_transaction(tx_hash):
            # if we don't have the tx yet, the backup will be added once the tx gets added
            self._maybe_add_backup_from_tx(tx)
        await self.trigger_callbacks()

    def _maybe_add_backup_from_tx(self, tx: Transaction) -> None:
        if self.wallet.lnworker:
            self.wallet.lnworker.maybe_add_backup_from_tx(tx)

    @event_listener
    async def on_event_adb_set_up_to_date(self, adb):
        if adb != self.adb:
            return
        await self.trigger_callbacks()

    def add_channel(self, chan: 'AbstractChannel') -> None:
        outpoint = chan.funding_outpoint.to_str()
        address = chan.get_funding_address()
        lnworker = chan.lnworker
        callback = lambda: self.check_onchain_situation(lnworker, address, outpoint)
        # keyed by outpoint, as we cannot fully enforce uniqueness of the funding address.
        # a remote peer might reuse the funding_pubkey, causing the address to conflict with a channel backup.
        self.add_outpoint_callback(outpoint, callback, address=address, subscribe=chan.need_to_subscribe())

    @ignore_exceptions
    @log_exceptions
    async def check_onchain_situation(self, lnworker: 'LNWallet', address: str, funding_outpoint: str) -> None:
        # early return if address has not been added yet
        if not self.adb.is_mine(address):
            return
        # inspect_tx_candidate might have added new addresses, in which case we return early
        # note: maybe we should wait until adb.is_up_to_date... (?)
        funding_txid = funding_outpoint.split(':')[0]
        funding_height = self.adb.get_tx_height(funding_txid)
        closing_txid = self.adb.get_spender(funding_outpoint)
        closing_height = self.adb.get_tx_height(closing_txid)
        if closing_txid:
            self.adb.subscribe_to_outputs(closing_txid)
            closing_tx = self.adb.db.get_transaction(closing_txid)
            if closing_tx:
                keep_watching = await self.sweep_commitment_transaction(lnworker, funding_outpoint, closing_tx)
                if not keep_watching:
                    self.remove_callback(funding_outpoint)
            else:
                self.logger.info(f"channel {funding_outpoint} closed by {closing_txid}. still waiting for tx itself...")
                keep_watching = True
        else:
            keep_watching = True
        await self.update_channel_state(
            lnworker,
            funding_outpoint=funding_outpoint,
            funding_txid=funding_txid,
            funding_height=funding_height,
            closing_txid=closing_txid,
            closing_height=closing_height,
            keep_watching=keep_watching)

    def diagnostic_name(self):
        return f"{self.wallet.diagnostic_name()}-LNW"

    async def update_channel_state(
            self, lnworker: 'LNWallet', *, funding_outpoint: str, funding_txid: str,
            funding_height: TxMinedInfo, closing_txid: str,
            closing_height: TxMinedInfo, keep_watching: bool) -> None:
        chan = lnworker.channel_by_txo(funding_outpoint)
        if not chan:
            return
        chan.update_onchain_state(
            funding_txid=funding_txid,
            funding_height=funding_height,
            closing_txid=closing_txid,
            closing_height=closing_height,
            keep_watching=keep_watching)
        if closing_height.conf > 0:
            self._pending_force_closes.pop(chan, None)
        await lnworker.handle_onchain_state(chan)

    async def sweep_commitment_transaction(self, lnworker: 'LNWallet', funding_outpoint: str, closing_tx: Transaction) -> bool:
        """This function is called when a channel was closed. In this case
        we need to check for redeemable outputs of the commitment transaction
        or spenders down the line (HTLC-timeout/success transactions).

        Returns whether we should continue to monitor.

        Side-effects:
          - sets defaults labels
          - populates wallet._accounting_addresses
        """
        assert closing_tx
        chan = lnworker.channel_by_txo(funding_outpoint)
        if not chan:
            return False
        self._pending_force_closes.pop(chan, None)  # recomputed below
        # detect who closed and get information about how to claim outputs
        is_local_ctx, sweep_info_dict = chan.get_ctx_sweep_info(closing_tx)
        # note: we need to keep watching *at least* until the closing tx is deeply mined,
        #       possibly longer if there are TXOs to sweep
        keep_watching = not self.adb.is_deeply_mined(closing_tx.txid())
        # create and broadcast transactions
        for prevout, sweep_info in sweep_info_dict.items():
            try:
                keep_watching |= self._sweep_ctx_output(prevout, sweep_info, chan, closing_tx, is_local_ctx)
            except Exception as e:
                # in case a single sweep crashes we keep sweeping the other outputs
                self.logger.exception(f"failed to sweep {prevout=}")
                keep_watching = True
        return keep_watching

    def _sweep_ctx_output(
        self,
        prevout: str,
        sweep_info: MaybeSweepInfo,
        chan: 'AbstractChannel',
        closing_tx: Transaction,
        is_local_ctx: bool,
    ) -> bool:
        keep_watching = False
        local_height = self.adb.get_local_height()
        prev_txid, prev_index = prevout.split(':')
        name = sweep_info.name + ' ' + chan.get_id_for_log()
        self.wallet.set_default_label(prevout, name)
        if isinstance(sweep_info, KeepWatchingTXO):  # haven't yet decided if we want to sweep
            return sweep_info.until_height > local_height
        assert isinstance(sweep_info, SweepInfo), sweep_info
        if not self.adb.db.get_transaction(prev_txid):
            # do not keep watching if prevout does not exist
            self.logger.info(f'prevout does not exist for {name}: {prevout}')
            return False
        watch_sweep_info = self.maybe_redeem(sweep_info)
        spender_txid = self.adb.get_spender(prevout)  # note: LOCAL spenders don't count
        spender_tx = self.adb.db.get_transaction(spender_txid) if spender_txid else None
        if spender_tx:
            # the spender might be the remote, revoked or not
            htlc_sweepinfo = chan.maybe_sweep_htlcs(closing_tx, spender_tx)
            if htlc_sweepinfo:
                self.adb.subscribe_to_outputs(spender_txid)
            for prevout2, htlc_sweep_info in htlc_sweepinfo.items():
                self.wallet.set_default_label(prevout2, htlc_sweep_info.name)
                if isinstance(htlc_sweep_info, KeepWatchingTXO):  # haven't yet decided if we want to sweep
                    keep_watching |= htlc_sweep_info.until_height > local_height
                    continue
                assert isinstance(htlc_sweep_info, SweepInfo), htlc_sweep_info
                watch_htlc_sweep_info = self.maybe_redeem(htlc_sweep_info)
                htlc_tx_spender = self.adb.get_spender(prevout2)
                if htlc_tx_spender:
                    keep_watching |= not self.adb.is_deeply_mined(htlc_tx_spender)
                    self.maybe_add_accounting_address(htlc_tx_spender, htlc_sweep_info)
                else:
                    keep_watching |= watch_htlc_sweep_info
            keep_watching |= not self.adb.is_deeply_mined(spender_txid)
            self.maybe_extract_preimage(chan, spender_tx, prevout)
            self.maybe_add_accounting_address(spender_txid, sweep_info)
        else:
            keep_watching |= watch_sweep_info
        self.maybe_add_pending_forceclose(
            chan=chan,
            spender_txid=spender_txid,
            is_local_ctx=is_local_ctx,
            sweep_info=sweep_info,
        )
        return keep_watching

    def get_pending_force_closes(self) -> Dict['AbstractChannel', int]:
        return dict(self._pending_force_closes)

    def maybe_redeem(self, sweep_info: 'SweepInfo') -> bool:
        """ returns 'keep_watching' """
        try:
            self.wallet.txbatcher.add_sweep_input('lnwatcher', sweep_info)
        except BelowDustLimit:
            self.logger.debug(f"maybe_redeem: BelowDustLimit: {sweep_info.name}")
            # utxo is considered dust at *current* fee estimates.
            # but maybe the fees atm are very high? We will retry later.
            pass
        except NoDynamicFeeEstimates:
            self.logger.debug(f"maybe_redeem: NoDynamicFeeEstimates: {sweep_info.name}")
            pass  # will retry later
        if sweep_info.is_anchor():
            return False
        return True

    def maybe_extract_preimage(self, chan: 'AbstractChannel', spender_tx: Transaction, prevout: str):
        if not spender_tx.is_complete():
            self.logger.info('spender tx is unsigned')
            return
        txin_idx = spender_tx.get_input_idx_that_spent_prevout(TxOutpoint.from_str(prevout))
        assert txin_idx is not None
        spender_txin = spender_tx.inputs()[txin_idx]
        chan.extract_preimage_from_htlc_txin(
            spender_txin,
            is_deeply_mined=self.adb.is_deeply_mined(spender_tx.txid()),
        )

    def maybe_add_accounting_address(self, spender_txid: str, sweep_info: 'SweepInfo'):
        spender_tx = self.adb.db.get_transaction(spender_txid) if spender_txid else None
        if not spender_tx:
            return
        for i, txin in enumerate(spender_tx.inputs()):
            if txin.prevout == sweep_info.txin.prevout:
                break
        else:
            return
        if sweep_info.name in ['offered-htlc', 'received-htlc']:
            # always consider ours
            pass
        else:
            witness = txin.witness_elements()
            for sig in witness:
                # fixme: verify sig is ours
                witness2 = sweep_info.txin.make_witness(sig)
                if txin.witness == witness2:
                    break
            else:
                self.logger.info(f"signature not found {sweep_info.name}, {txin.prevout.to_str()}")
                return
        self.logger.info(f'adding txin address {sweep_info.name}, {txin.prevout.to_str()}')
        prev_txid, prev_index = txin.prevout.to_str().split(':')
        prev_tx = self.adb.db.get_transaction(prev_txid)
        txout = prev_tx.outputs()[int(prev_index)]
        self.wallet._accounting_addresses.add(txout.address)

    def maybe_add_pending_forceclose(
        self,
        *,
        chan: 'AbstractChannel',
        spender_txid: Optional[str],
        is_local_ctx: bool,
        sweep_info: 'SweepInfo',
    ) -> None:
        """Adds chan into dict of ongoing force-closures if the user should keep the wallet open, waiting for it.
        (we are waiting for ctx to be confirmed and there are received htlcs)
        """
        if is_local_ctx and sweep_info.name == 'received-htlc':
            their_cltv = sweep_info.their_cltv_abs
            assert their_cltv is not None, f"missing cltv for {sweep_info}"
            if self.adb.get_local_height() > their_cltv + REDEEM_AFTER_DOUBLE_SPENT_DELAY:
                # We had plenty of time to sweep. The remote also had time to time out the htlc.
                # Maybe its value has been ~dust at current and past fee levels (every time we checked).
                # We should not keep warning the user forever.
                return
            tx_mined_status = self.adb.get_tx_height(spender_txid)
            if tx_mined_status.height() == TX_HEIGHT_LOCAL:
                self._pending_force_closes[chan] = min(
                    their_cltv,
                    self._pending_force_closes.get(chan, their_cltv),  # collect lowest timeout (if multiple htlcs exist)
                )
