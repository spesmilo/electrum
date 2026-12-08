# Electrum - lightweight Bitcoin client
# Copyright (C) 2018 The Electrum Developers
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

# States of a transaction. db: raw tx in db.transactions, held: in self._held_txs,
# verified: in db.verified_tx, unverified/unconfirmed: in self.unverified_tx/unconfirmed_tx.
#
# +-------------------------+-------------------------------------------------------------+
# | State                   | Meaning                                                     |
# +=========================+=============================================================+
# | db                      | local (or future)                                           |
# | db+unconfirmed          | mempool                                                     |
# | db+unverified           | claimed mined, proof pending                                |
# | db+verified             | verified                                                    |
# +-------------------------+-------------------------------------------------------------+
# | unconfirmed             | mempool, raw tx requested                                   |
# | unverified              | claimed mined, raw tx requested                             |
# +-------------------------+-------------------------------------------------------------+
# | held+unverified         | raw tx received, waiting for its proof                      |
# | held+unconfirmed        | lost a conflict: waiting for undo_verifications             |
# +-------------------------+-------------------------------------------------------------+

import asyncio
import copy
import dataclasses
import threading
import itertools
from collections import defaultdict
from typing import TYPE_CHECKING, Dict, Optional, Set, Tuple, NamedTuple, Sequence

from .crypto import sha256
from . import bitcoin, util
from .bitcoin import COINBASE_MATURITY
from .util import (
    profiler, bfh, TxMinedInfo, UnrelatedTransactionException, UnverifiedTxSignature, InvalidTxSignature,
    UnverifiableTxSignature, with_lock, OldTaskGroup,
)
from .transaction import (
    Transaction, TxOutput, TxInput, PartialTxInput, TxOutpoint, PartialTransaction, tx_from_any,
)
from .script_interpreter import (
    PrecomputedTransactionData, ScriptVerificationError, MissingSpentOutputs, MEMPOOL_FLAGS, verify_input,
)
from .synchronizer import Synchronizer
from .verifier import SPV
from .blockchain import hash_header, Blockchain
from .i18n import _
from .logging import Logger
from .util import EventListener, event_listener

if TYPE_CHECKING:
    from .network import Network
    from .wallet_db import WalletDB
    from .simple_config import SimpleConfig


TX_HEIGHT_FUTURE = -3
TX_HEIGHT_LOCAL = -2
TX_HEIGHT_UNCONF_PARENT = -1
TX_HEIGHT_UNCONFIRMED = 0

TX_TIMESTAMP_INF = 999_999_999_999
TX_HEIGHT_INF = 10 ** 9


from enum import IntEnum, auto

class TxMinedDepth(IntEnum):
    """ IntEnum because we call min() in get_deepest_tx_mined_depth_for_txids """
    DEEP = auto()
    SHALLOW = auto()
    MEMPOOL = auto()
    FREE = auto()


class HistoryItem(NamedTuple):
    txid: str
    tx_mined_status: TxMinedInfo
    delta: int
    fee: Optional[int]
    balance: int


class AddressSynchronizer(Logger, EventListener):
    """ address database """

    network: Optional['Network']
    asyncio_loop: Optional['asyncio.AbstractEventLoop'] = None
    synchronizer: Optional['Synchronizer']
    verifier: Optional['SPV']

    def __init__(self, db: 'WalletDB', config: 'SimpleConfig', *, name: str | None = None):
        self.db = db
        self.config = config
        self.name = name
        self.network = None
        Logger.__init__(self)
        # verifier (SPV) and synchronizer are started in start_network
        self.synchronizer = None
        self.verifier = None
        self.lock = threading.RLock()
        self.future_tx = {}  # type: Dict[str, int]  # txid -> wanted (abs) height
        # Txs the server claims are mined but still pending verification:
        self.unverified_tx = defaultdict(int)  # type: Dict[str, int]  # txid -> height. Access with self.lock.
        # Txs received from the server, held until verified (claimed mined) or until a reorg (lost a conflict):
        self._held_txs = {}  # type: Dict[str, Transaction]  # txid -> tx. Access with self.lock.
        # Txs the server claims are in the mempool:
        self.unconfirmed_tx = defaultdict(int)  # type: Dict[str, int]  # txid -> height. Access with self.lock.
        # thread local storage for caching stuff
        self.threadlocal_cache = threading.local()

        self._get_balance_cache = {}
        self._get_utxos_cache = {}

        self.load_and_cleanup()

    @with_lock
    def invalidate_cache(self):
        self._get_balance_cache.clear()
        self._get_utxos_cache.clear()

    def diagnostic_name(self):
        return self.name or ""

    @with_lock
    def load_and_cleanup(self):
        self.load_local_history()
        self.load_unverified_transactions()
        self.remove_local_transactions_we_dont_have()

    def is_mine(self, address: Optional[str]) -> bool:
        """Returns whether an address is in our set.

        Differences between adb.is_mine and wallet.is_mine:
        - adb.is_mine: addrs that we are watching (e.g. via Synchronizer)
            - lnwatcher adds its own lightning-related addresses that are not part of the wallet
        - wallet.is_mine: addrs that are part of the wallet balance or the wallet might sign for
            - an offline wallet might learn from a PSBT about addrs beyond its gap limit
        Neither set is guaranteed to be a subset of the other.
        """
        if not address: return False
        return self.db.is_addr_in_history(address)

    def get_addresses(self):
        return sorted(self.db.get_history())

    @with_lock
    def get_address_history(self, addr: str) -> Dict[str, int]:
        """Returns the history for the address, as a txid->height dict.
        In addition to what we have from the server, this includes local and future txns.
        Note: heights are SPV-verified.

        Also see related method db.get_addr_history, which stores the response from the server,
        so that only includes txns the server sees.
        """
        h = {}
        related_txns = self._history_local.get(addr, set())
        for tx_hash in related_txns:
            tx_height = self.get_tx_height(tx_hash).height()
            h[tx_hash] = tx_height
        return h

    def get_address_history_len(self, addr: str) -> int:
        """Return number of transactions where address is involved."""
        return len(self._history_local.get(addr, ()))

    @with_lock
    def get_spent_output(self, txin: TxInput, *, prev_tx: Transaction | None = None) -> Optional[TxOutput]:
        """Returns the output spent by txin, if its parent tx has that output."""
        prev_txid = txin.prevout.txid.hex()
        prev_tx = prev_tx or self.db.get_transaction(prev_txid)
        assert prev_tx is None or prev_txid == prev_tx.txid()
        outputs = prev_tx.outputs() if prev_tx else []
        return outputs[txin.prevout.out_idx] if txin.prevout.out_idx < len(outputs) else None

    @with_lock
    def get_txin_address(self, txin: TxInput) -> Optional[str]:
        if txin.address:
            return txin.address
        prevout_hash = txin.prevout.txid.hex()
        prevout_n = txin.prevout.out_idx
        for addr in self.db.get_txo_addresses(prevout_hash):
            d = self.db.get_txo_addr(prevout_hash, addr)
            if prevout_n in d:
                return addr
        spent_output = self.get_spent_output(txin)
        return spent_output.address if spent_output else None

    @with_lock
    def get_txin_value(self, txin: TxInput, *, address: str | None = None) -> Optional[int]:
        if txin.value_sats() is not None:
            return txin.value_sats()
        prevout_hash = txin.prevout.txid.hex()
        prevout_n = txin.prevout.out_idx
        if address is None:
            address = self.get_txin_address(txin)
        if address:
            d = self.db.get_txo_addr(prevout_hash, address)
            try:
                v, cb = d[prevout_n]
                return v
            except KeyError:
                pass
        spent_output = self.get_spent_output(txin)
        return spent_output.value if spent_output else None

    @with_lock
    def load_unverified_transactions(self):
        # review transactions that are in the history
        for addr in self.db.get_history():
            hist = self.db.get_addr_history(addr)
            for tx_hash, tx_height in hist:
                # add it in case it was previously unconfirmed
                self.add_unverified_or_unconfirmed_tx(tx_hash, tx_height)

    def start_network(self, network: Optional['Network']) -> None:
        assert self.network is None, "already started"
        self.network = network
        if self.network is not None:
            assert network.config is self.config
            self.synchronizer = Synchronizer(self)
            self.verifier = SPV(self.network, self)
            self.asyncio_loop = network.asyncio_loop
            self.register_callbacks()
            self._update_stored_local_height()

    @event_listener
    @with_lock
    def on_event_blockchain_updated(self, *args):
        self.invalidate_cache()
        self._update_stored_local_height()

    async def stop(self):
        if self.network:
            try:
                async with OldTaskGroup() as group:
                    if self.synchronizer:
                        await group.spawn(self.synchronizer.stop())
                    if self.verifier:
                        await group.spawn(self.verifier.stop())
            finally:  # even if we get cancelled
                self.synchronizer = None
                self.verifier = None
                self.unregister_callbacks()
                self.network = None

    def add_address(self, address: str) -> None:
        if address not in self.db.history:
            self.db.history[address] = []
        if self.synchronizer:
            self.synchronizer.add(address)
        self.up_to_date_changed()

    @with_lock
    def get_conflicting_transactions(self, tx: Transaction, *, include_self: bool = False) -> Set[str]:
        """Returns a set of transaction hashes from the wallet history that are
        directly conflicting with tx, i.e. they have common outpoints being
        spent with tx.

        include_self specifies whether the tx itself should be reported as a
        conflict (if already in wallet history)
        """
        conflicting_txns = set()
        for txin in tx.inputs():
            if txin.is_coinbase_input():
                continue
            prevout_hash = txin.prevout.txid.hex()
            prevout_n = txin.prevout.out_idx
            spending_tx_hash = self.db.get_spent_outpoint(prevout_hash, prevout_n)
            if spending_tx_hash is None:
                continue
            # this outpoint has already been spent, by spending_tx
            # annoying assert that has revealed several bugs over time:
            assert self.db.get_transaction(spending_tx_hash), "spending tx not in wallet db"
            conflicting_txns |= {spending_tx_hash}
        if tx_hash := tx.txid():
            if tx_hash in conflicting_txns:
                # this tx is already in history, so it conflicts with itself
                if len(conflicting_txns) > 1:
                    raise Exception('Found conflicting transactions already in wallet history.')
                if not include_self:
                    conflicting_txns -= {tx_hash}
        return conflicting_txns

    @profiler(min_threshold=0.1)
    def add_transaction(self, tx: Transaction, *, allow_unrelated=False, is_new=True, replace_mempool=False) -> bool:
        """
        Returns whether the tx was successfully added to the wallet history.
        Note that a transaction may need to be added several times, if our
        list of addresses has increased. This will return True even if the
        transaction was already in self.db.
        If replace_mempool is set, a local tx displaces conflicting txns that the server reports as unmined.
        """
        assert tx, tx
        # note: tx.is_complete() is not necessarily True; tx might be partial
        # but it *needs* to have a txid:
        tx_hash = tx.txid()
        if tx_hash is None:
            raise Exception("cannot add tx without txid to wallet history")
        # For sanity, try to serialize and deserialize tx early:
        tx_from_any(str(tx), sanitize=False)  # see if raises (no-side-effects)
        with self.lock:
            # NOTE: returning if tx in self.transactions might seem like a good idea
            # BUT we track is_mine inputs in a txn, and during subsequent calls
            # of add_transaction tx, we might learn of more-and-more inputs of
            # being is_mine, as we roll the gap_limit forward
            is_coinbase = tx.inputs()[0].is_coinbase_input()
            tx_height = self.get_tx_height(tx_hash, force_local_if_missing_tx=False).height()
            if not allow_unrelated:
                # note that during sync, if the transactions are not properly sorted,
                # it could happen that we think tx is unrelated but actually one of the inputs is is_mine.
                # this is the main motivation for allow_unrelated
                is_mine = any([self.is_mine(self.get_txin_address(txin)) for txin in tx.inputs()])
                is_for_me = any([self.is_mine(txo.address) for txo in tx.outputs()])
                if not is_mine and not is_for_me:
                    raise UnrelatedTransactionException()
            # check signatures of inputs spending our coins
            stored_tx = self.db.get_transaction(tx_hash)
            is_new_witness = stored_tx is None or isinstance(stored_tx, PartialTransaction)
            checked_tx = tx if is_new_witness else stored_tx  # db keeps a complete tx
            try:
                self._verify_new_inputs(checked_tx, is_new_witness=is_new_witness)
            except UnverifiedTxSignature:
                if not is_new_witness:
                    self.remove_transaction(tx_hash)
                raise
            # Find all conflicting transactions.
            # In case of a conflict,
            #     1. confirmed > mempool > local
            #     2. this new txn has priority over existing ones
            # When this method exits, there must NOT be any conflict, so
            # either keep this txn and remove all conflicting (along with dependencies)
            #     or drop this txn
            conflicting_txns = self.get_conflicting_transactions(tx)
            if conflicting_txns:
                existing_mempool_txn = any(
                    self.get_tx_height(tx_hash2).height() in (TX_HEIGHT_UNCONFIRMED, TX_HEIGHT_UNCONF_PARENT)
                    for tx_hash2 in conflicting_txns)
                existing_confirmed_txn = any(
                    self.get_tx_height(tx_hash2).height() > 0
                    for tx_hash2 in conflicting_txns)
                if existing_confirmed_txn and tx_height <= 0:
                    # this is a non-confirmed tx that conflicts with confirmed txns; drop.
                    return False
                # before SPV, height() is 0 for a tx reported as mined
                reported_mined = any(self.get_tx_height(tx_hash2)._height > 0 for tx_hash2 in conflicting_txns)
                if existing_mempool_txn and tx_height == TX_HEIGHT_LOCAL and (not replace_mempool or reported_mined):
                    # this is a local tx that conflicts with non-local txns; drop.
                    return False
                # keep this txn and remove all conflicting
                for tx_hash2 in conflicting_txns:
                    self.remove_transaction(tx_hash2)
            # add inputs
            txi_changed = False
            def add_value_from_prev_output():
                nonlocal txi_changed
                # note: this takes linear time in num is_mine outputs of prev_tx
                addr = self.get_txin_address(txi)
                if addr and self.is_mine(addr):
                    outputs = self.db.get_txo_addr(prevout_hash, addr)
                    try:
                        v, is_cb = outputs[prevout_n]
                    except KeyError:
                        pass
                    else:
                        txi_changed |= self.db.add_txi_addr(tx_hash, addr, ser, v)
                        self.invalidate_cache()
            for txi in tx.inputs():
                if txi.is_coinbase_input():
                    continue
                prevout_hash = txi.prevout.txid.hex()
                prevout_n = txi.prevout.out_idx
                ser = txi.prevout.to_str()
                self.db.set_spent_outpoint(prevout_hash, prevout_n, tx_hash)
                add_value_from_prev_output()
            # add outputs
            for n, txo in enumerate(tx.outputs()):
                v = txo.value
                ser = tx_hash + ':%d'%n
                scripthash = bitcoin.script_to_scripthash(txo.scriptpubkey)
                self.db.add_prevout_by_scripthash(scripthash, prevout=TxOutpoint.from_str(ser), value=v)
                addr = txo.address
                if addr and self.is_mine(addr):
                    self.db.add_txo_addr(tx_hash, addr, n, v, is_coinbase)
                    self.invalidate_cache()
                    # give v to txi that spends me
                    next_tx = self.db.get_spent_outpoint(tx_hash, n)
                    if next_tx is not None:
                        spender_tx = self.db.get_transaction(next_tx)
                        if spender_tx and (ser, v) not in self.db.get_txi_addr(next_tx, addr):
                            # not linked yet: verify its script first
                            # FIXME: taproot inputs require all parents for verification, however we remove the
                            #  (child) tx after the first parent was received (and deemed insufficient).
                            try:
                                self._verify_txin_scripts(spender_tx, prevouts={ser}, prev_txs={tx_hash: tx})
                            except UnverifiedTxSignature as e:
                                self.logger.warning(f"removing tx {next_tx}: {e!r}")
                                self.remove_transaction(next_tx)
                                continue
                        is_new_txi = self.db.add_txi_addr(next_tx, addr, ser, v)
                        self._add_tx_to_local_history(next_tx)
                        if is_new_txi:
                            assert spender_tx
                            util.trigger_callback('adb_updated_tx', self, next_tx, spender_tx)
            # add to local history
            self._add_tx_to_local_history(tx_hash)
            # save
            self.db.add_transaction(tx_hash, tx)
            self.db.add_num_inputs_to_tx(tx_hash, len(tx.inputs()))
            if is_new:
                util.trigger_callback('adb_added_tx', self, tx_hash, tx)
            elif txi_changed:
                # adb_updated_tx: we learned of more is_mine inputs of an already known tx
                util.trigger_callback('adb_updated_tx', self, tx_hash, tx)
            return True

    def _verify_new_inputs(self, tx: Transaction, *, is_new_witness: bool) -> None:
        """Verifies the scripts of the txins of tx that spend our coins, against their parent txs in the db.
        A txin whose parent is not in the db is verified when the parent is added.
        If is_new_witness (tx will replace the stored one), txins already linked to our coins are verified too.
        Raises InvalidTxSignature or UnverifiableTxSignature."""
        txid = tx.txid()
        txi_addrs = [] if is_new_witness else self.db.get_txi_addresses(txid)
        linked_prevouts = {prevout for addr in txi_addrs for prevout, _v in self.db.get_txi_addr(txid, addr)}
        our_prevouts = set()
        for txin in tx.inputs():
            spent_output = self.get_spent_output(txin)
            if spent_output and self.is_mine(spent_output.address):
                our_prevouts.add(txin.prevout.to_str())
        self._verify_txin_scripts(tx, prevouts=our_prevouts - linked_prevouts, prev_txs=None)

    def _verify_txin_scripts(self, tx: Transaction, *, prevouts: Set[str], prev_txs: Optional[dict[str, Transaction]]) -> None:
        """Verifies that the txins of tx that spend prevouts are valid, under mempool policy, against their parent txs.
        Parent transactions not yet stored in the db can be passed through prev_txs.
        Ignores mined, partial and unsigned transactions.
        Raises InvalidTxSignature if a txin is not valid.
        Raises UnverifiableTxSignature if that could not be determined: a taproot signature commits to all
        spent outputs, and one is missing; the interpreter fails.
        """
        if not prevouts or not tx.is_complete():
            return
        if isinstance(tx, PartialTransaction):
            tx = Transaction(tx.serialize())  # the network tx, as the db stores it
        if self.db.is_in_verified_tx(tx.txid()):
            return  # mined
        prev_txs = prev_txs or {}
        spent_outputs = [self.get_spent_output(txin, prev_tx=prev_txs.get(txin.prevout.txid.hex())) for txin in tx.inputs()]
        try:
            txdata = PrecomputedTransactionData(tx, spent_outputs)
            for txin_idx, txin in enumerate(tx.inputs()):
                if txin.prevout.to_str() in prevouts:
                    verify_input(txdata, txin_idx, flags=MEMPOOL_FLAGS)
        except ScriptVerificationError as e:
            self.logger.info(f"tx {tx.txid()}: {e!r}")
            raise InvalidTxSignature() from e
        except MissingSpentOutputs as e:
            self.logger.info(f"tx {tx.txid()}: {e!r}")
            raise UnverifiableTxSignature() from e
        except Exception as e:
            # A bug in the interpreter.
            # If it propagated, a tx could disconnect us from every server, or keep the wallet from loading.
            e.add_note(f"txid: {tx.txid()}")
            util.send_exception_to_crash_reporter(e)
            raise UnverifiableTxSignature() from e

    @with_lock
    def remove_transaction(self, tx_hash: str) -> None:
        """Removes a transaction AND all its dependents/children
        from the wallet history.
        """
        to_remove = {tx_hash}
        to_remove |= self.get_depending_transactions(tx_hash)
        for txid in to_remove:
            self._remove_transaction(txid)

    def _remove_transaction(self, tx_hash: str) -> None:
        """Removes a single transaction from the wallet history, and attempts
         to undo all effects of the tx (spending inputs, creating outputs, etc).
        """
        def remove_from_spent_outpoints():
            # undo spends in spent_outpoints
            if tx is not None:
                # if we have the tx, this branch is faster
                for txin in tx.inputs():
                    if txin.is_coinbase_input():
                        continue
                    prevout_hash = txin.prevout.txid.hex()
                    prevout_n = txin.prevout.out_idx
                    self.db.remove_spent_outpoint(prevout_hash, prevout_n)
            else:
                # expensive but always works
                for prevout_hash, prevout_n in self.db.list_spent_outpoints():
                    spending_txid = self.db.get_spent_outpoint(prevout_hash, prevout_n)
                    if spending_txid == tx_hash:
                        self.db.remove_spent_outpoint(prevout_hash, prevout_n)

        with self.lock:
            self.logger.info(f"removing tx from history {tx_hash}")
            tx = self.db.remove_transaction(tx_hash)
            remove_from_spent_outpoints()
            self._remove_tx_from_local_history(tx_hash)
            self.invalidate_cache()
            self.db.remove_txi(tx_hash)
            self.db.remove_txo(tx_hash)
            self.db.remove_tx_fee(tx_hash)
            self.db.remove_verified_tx(tx_hash)
            self.unverified_tx.pop(tx_hash, None)
            self.unconfirmed_tx.pop(tx_hash, None)
            if tx:
                for idx, txo in enumerate(tx.outputs()):
                    scripthash = bitcoin.script_to_scripthash(txo.scriptpubkey)
                    prevout = TxOutpoint(bfh(tx_hash), idx)
                    self.db.remove_prevout_by_scripthash(scripthash, prevout=prevout, value=txo.value)
        util.trigger_callback('adb_removed_tx', self, tx_hash, tx)

    @with_lock
    def get_depending_transactions(self, tx_hash: str) -> Set[str]:
        """Returns all (grand-)children of tx_hash in this wallet."""
        children = set()
        to_visit = [tx_hash]
        while to_visit:
            txid = to_visit.pop()
            for n in self.db.get_spent_outpoints(txid):
                other_hash = self.db.get_spent_outpoint(txid, n)
                assert other_hash is not None
                if other_hash not in children:
                    children.add(other_hash)
                    to_visit.append(other_hash)
        return children

    @with_lock
    def receive_tx_callback(self, tx: Transaction, *, tx_height: Optional[int] = None) -> None:
        txid = tx.txid()
        assert txid is not None
        if tx_height is not None:
            # note: tx_height is only set by the unit tests: to inject a tx into the history
            self.add_unverified_or_unconfirmed_tx(txid, tx_height)
        elif txid in self.unverified_tx:
            # the server claims tx is mined: only add it once verified,
            # - so that its scripts need not be verified
            # - so it cannot kick out conflicting already verified txs while unverified
            self._held_txs[txid] = tx
            return
        self._held_txs.pop(txid, None)
        try:
            if not self.add_transaction(tx, allow_unrelated=True):
                self._held_txs[txid] = tx  # lost a conflict: retried in undo_verifications
        except UnverifiedTxSignature as e:
            # We stay connected: if a bug in the script interpreter is the cause, we would disconnect from
            # every server. If the tx gets mined, it is added once verified.
            self.logger.warning(f"rejected tx {txid}: {e!r}")

    @with_lock
    def receive_history_callback(self, addr: str, hist: Sequence[Tuple[str, int]], tx_fees: Dict[str, int]):
        old_hist = self.get_address_history(addr)
        hist_set = set(hist)
        for tx_hash, height in old_hist.items():  # local-view of already *added* full txs, with SPV-ed heights
            if (tx_hash, height) not in hist_set:  # server-view of new history
                if self._is_verified_tx_in_chain(tx_hash):
                    continue  # only a reorg can undo an SPV proof, see undo_verifications
                # make tx local
                self.unverified_tx.pop(tx_hash, None)
                self.unconfirmed_tx.pop(tx_hash, None)
                self.db.remove_verified_tx(tx_hash)
                if self.verifier:
                    self.verifier.remove_spv_proof_for_tx(tx_hash)
                self.invalidate_cache()
        self.db.set_addr_history(addr, hist)

        for tx_hash, tx_height in hist:
            # add it in case it was previously unconfirmed
            self.add_unverified_or_unconfirmed_tx(tx_hash, tx_height)
            # if addr is new, we have to recompute txi and txo
            tx = self.db.get_transaction(tx_hash)
            if tx is None:
                continue
            try:
                self.add_transaction(tx, allow_unrelated=True, is_new=False)
            except UnverifiedTxSignature as e:
                # the stored tx may have been sent by another server, with an invalid witness.
                # _request_missing_txs will ask the current server for it
                self.logger.warning(f"removed tx {tx_hash}: {e!r}")
                continue
            # if we already had this tx, see if its height changed (e.g. local->unconfirmed)
            old_height = old_hist.get(tx_hash, None)
            if old_height is not None and old_height != tx_height:
                util.trigger_callback('adb_tx_height_changed', self, tx_hash, old_height, tx_height)

        # Store fees
        for tx_hash, fee_sat in tx_fees.items():
            self.db.add_tx_fee_from_server(tx_hash, fee_sat)

    @with_lock
    @profiler
    def load_local_history(self):
        self._history_local = {}  # type: Dict[str, Set[str]]  # address -> set(txid)
        self._address_history_changed_events = defaultdict(asyncio.Event)  # address -> Event
        for txid in itertools.chain(self.db.list_txi(), self.db.list_txo()):
            self._add_tx_to_local_history(txid)

    @with_lock
    def remove_local_transactions_we_dont_have(self):
        for txid in itertools.chain(self.db.list_txi(), self.db.list_txo()):
            tx_height = self.get_tx_height(txid).height()
            if tx_height == TX_HEIGHT_LOCAL and not self.db.get_transaction(txid):
                self.remove_transaction(txid)

    @with_lock
    def clear_history(self):
        self.db.clear_history()
        self._history_local.clear()
        self.invalidate_cache()

    @with_lock
    def _get_tx_sort_key(self, tx_hash: str) -> Tuple[int, int]:
        """Returns a key to be used for sorting txs."""
        tx_mined_info = self.get_tx_height(tx_hash)
        height = self.tx_height_to_sort_height(tx_mined_info.height())
        txpos = tx_mined_info.txpos or -1
        return height, txpos

    @classmethod
    def tx_height_to_sort_height(cls, height: int | None = None):
        """Return a height-like value to be used for sorting txs."""
        if height is not None:
            if height > 0:
                return height
            if height == TX_HEIGHT_UNCONFIRMED:
                return TX_HEIGHT_INF
            if height == TX_HEIGHT_UNCONF_PARENT:
                return TX_HEIGHT_INF + 1
            if height == TX_HEIGHT_FUTURE:
                return TX_HEIGHT_INF + 2
            if height == TX_HEIGHT_LOCAL:
                return TX_HEIGHT_INF + 3
        return TX_HEIGHT_INF + 100

    def with_local_height_cached(func):
        # get local height only once, as it's relatively expensive.
        # take care that nested calls work as expected
        def f(self, *args, **kwargs):
            orig_val = getattr(self.threadlocal_cache, 'local_height', None)
            self.threadlocal_cache.local_height = orig_val or self.get_local_height()
            try:
                return func(self, *args, **kwargs)
            finally:
                self.threadlocal_cache.local_height = orig_val
        return f

    @with_lock
    @with_local_height_cached
    def get_history(self, domain) -> Sequence[HistoryItem]:
        domain = set(domain)
        # 1. Get the history of each address in the domain, maintain the
        #    delta of a tx as the sum of its deltas on domain addresses
        tx_deltas = defaultdict(int)  # type: Dict[str, int]
        for addr in domain:
            h = self.get_address_history(addr).items()
            for tx_hash, height in h:
                tx_deltas[tx_hash] += self.get_tx_delta(tx_hash, addr)
        # 2. create sorted history
        history = []
        for tx_hash in tx_deltas:
            delta = tx_deltas[tx_hash]
            tx_mined_status = self.get_tx_height(tx_hash)
            fee = self.get_tx_fee(tx_hash)
            history.append((tx_hash, tx_mined_status, delta, fee))
        history.sort(key = lambda x: self._get_tx_sort_key(x[0]))
        # 3. add balance
        h2 = []
        balance = 0
        for tx_hash, tx_mined_status, delta, fee in history:
            balance += delta
            h2.append(HistoryItem(
                txid=tx_hash,
                tx_mined_status=tx_mined_status,
                delta=delta,
                fee=fee,
                balance=balance))
        # sanity check
        c, u, x = self.get_balance(domain)
        if balance != c + u + x:
            self.logger.error(f'sanity check failed! c={c},u={u},x={x} while history balance={balance}')
            raise Exception("wallet.get_history() failed balance sanity-check")
        return h2

    @with_lock
    def _add_tx_to_local_history(self, txid):
        for addr in itertools.chain(self.db.get_txi_addresses(txid), self.db.get_txo_addresses(txid)):
            cur_hist = self._history_local.get(addr, set())
            cur_hist.add(txid)
            self._history_local[addr] = cur_hist
            self._mark_address_history_changed(addr)

    @with_lock
    def _remove_tx_from_local_history(self, txid):
        for addr in itertools.chain(self.db.get_txi_addresses(txid), self.db.get_txo_addresses(txid)):
            cur_hist = self._history_local.get(addr, set())
            try:
                cur_hist.remove(txid)
            except KeyError:
                pass
            else:
                self._history_local[addr] = cur_hist
                self._mark_address_history_changed(addr)

    def _mark_address_history_changed(self, addr: str) -> None:
        def set_and_clear():
            event = self._address_history_changed_events[addr]
            # history for this address changed, wake up coroutines:
            event.set()
            # clear event immediately so that coroutines can wait() for the next change:
            event.clear()
        if self.asyncio_loop:
            self.asyncio_loop.call_soon_threadsafe(set_and_clear)

    async def wait_for_address_history_to_change(self, addr: str) -> None:
        """Wait until the server tells us about a new transaction related to addr.

        Unconfirmed and confirmed transactions are not distinguished, and so e.g. SPV
        is not taken into account.
        """
        assert self.is_mine(addr), "address needs to be is_mine to be watched"
        await self._address_history_changed_events[addr].wait()

    @with_lock
    def add_unverified_or_unconfirmed_tx(self, tx_hash: str, tx_height: int) -> None:
        assert tx_height >= TX_HEIGHT_UNCONF_PARENT, f"got {tx_height=} for {tx_hash=}"  # forbid local/future txs here
        if self.db.is_in_verified_tx(tx_hash):
            if tx_height <= 0 and not self._is_verified_tx_in_chain(tx_hash):
                # tx was previously SPV-verified but now in mempool (probably reorg)
                self.db.remove_verified_tx(tx_hash)
                self.unconfirmed_tx[tx_hash] = tx_height
                self.invalidate_cache()
                if self.verifier:
                    self.verifier.remove_spv_proof_for_tx(tx_hash)
        else:
            if tx_height > 0:
                self.unconfirmed_tx.pop(tx_hash, None)
                self.unverified_tx[tx_hash] = tx_height
            else:
                claimed_mined = self.unverified_tx.pop(tx_hash, None) is not None
                self.unconfirmed_tx[tx_hash] = tx_height
                if claimed_mined and (tx := self._held_txs.get(tx_hash)):
                    self.receive_tx_callback(tx)  # no proof to wait for anymore
            self.invalidate_cache()

    @with_lock
    def remove_unverified_tx(self, tx_hash: str, tx_height: int) -> None:
        new_height = self.unverified_tx.get(tx_hash)
        if new_height == tx_height:
            self.unverified_tx.pop(tx_hash, None)
            self.invalidate_cache()
            self._add_held_tx(tx_hash)

    def add_verified_tx(self, tx_hash: str, info: TxMinedInfo):
        # Remove from the unverified and unconfirmed maps and add to the verified map
        with self.lock:
            self.unverified_tx.pop(tx_hash, None)
            self.unconfirmed_tx.pop(tx_hash, None)  # the claim may have changed while we requested the proof
            self.db.add_verified_tx(tx_hash, info)
            self.invalidate_cache()
            self._add_held_tx(tx_hash)
        util.trigger_callback('adb_added_verified_tx', self, tx_hash)

    def _add_held_tx(self, tx_hash: str) -> None:
        tx = self._held_txs.pop(tx_hash, None)
        if tx is None:
            return
        try:
            self.add_transaction(tx, allow_unrelated=True)
        except UnverifiedTxSignature as e:
            # tx is not at the height the server claimed: as in receive_tx_callback, we stay connected
            self.logger.warning(f"rejected tx {tx_hash}: {e!r}")

    @with_lock
    def is_held_tx(self, tx_hash: str) -> bool:
        return tx_hash in self._held_txs

    @with_lock
    def clear_held_txs(self) -> None:
        self._held_txs.clear()

    @with_lock
    def get_unverified_txs(self) -> Dict[str, int]:
        '''Returns a map from tx hash to transaction height, for the txs we have (stored or held)'''
        return {tx_hash: height for tx_hash, height in self.unverified_tx.items()
                if tx_hash in self._held_txs or self.db.get_transaction(tx_hash)}

    def _is_verified_tx_in_chain(self, tx_hash: str) -> bool:
        """Whether tx is SPV-verified in our current chain"""
        info = self.db.get_verified_tx(tx_hash)
        if info is None:
            return False
        if self.network is None:
            return True
        header = self.network.blockchain().read_header(info._height)
        return header is None or hash_header(header) == info.header_hash  # None: e.g. below checkpoint

    def _get_height_in_server_history(self, tx_hash: str) -> Optional[int]:
        # note: this assumes add_transaction() was already called for tx_hash
        for addr in self.db.get_txi_addresses(tx_hash) + self.db.get_txo_addresses(tx_hash):
            for txid, height in self.db.get_addr_history(addr):
                if txid == tx_hash:
                    return height
        return None

    def undo_verifications(self, blockchain: Blockchain, *, above_height: int) -> Set[str]:
        '''Used by the verifier to force a re-check of existing spv proofs (e.g. when a reorg has happened)

        blockchain: current chain, to re-check proofs against
        above_height: set to 0 to re-check all proofs, or to known reorg-height if available
        '''
        txs = set()
        with self.lock:
            self.logger.info(f"maybe undo_verifications above height {above_height}")
            all_verified_txs = self.db.list_verified_tx().items()
            # filter to "above_height"
            all_verified_txs = [x for x in all_verified_txs if x[1]._height > above_height]
            # sort: youngest (shallowest) first
            all_verified_txs = sorted(all_verified_txs, key=lambda x: -x[1]._height)
            # rm "verified" status of all txs until we find first one with valid proof for current chain
            for tx_hash, info in all_verified_txs:
                tx_height = info._height
                header = blockchain.read_header(tx_height)
                if header and hash_header(header) == info.header_hash:
                    self.logger.info(f"undo_verifications: youngest non-stale spv proof at {tx_height}")
                    break  # this proof is valid => all deeper proofs valid
                self.db.remove_verified_tx(tx_hash)
                # use the height in the server history: the status update may have
                # come before the reorg headers, or not at all (same height on the new fork)
                server_height = self._get_height_in_server_history(tx_hash)
                self.add_unverified_or_unconfirmed_tx(tx_hash, tx_height if server_height is None else server_height)
                txs.add(tx_hash)
            if txs:
                self.logger.info(f"undo_verifications: found {len(txs)} stale proofs")
                self.invalidate_cache()
                # txs that lost a conflict with them, see receive_tx_callback
                for tx_hash in [h for h in self._held_txs if h not in self.unverified_tx]:
                    self._add_held_tx(tx_hash)

        for tx_hash in txs:
            util.trigger_callback('adb_removed_verified_tx', self, tx_hash)
        return txs

    def get_local_height(self) -> int:
        """ return last known height if we are offline """
        cached_local_height = getattr(self.threadlocal_cache, 'local_height', None)
        if cached_local_height is not None:
            return cached_local_height
        return self.network.get_local_height() if self.network else self.db.get('stored_height', 0)

    def _update_stored_local_height(self) -> None:
        self.db.put('stored_height', self.get_local_height())

    def set_future_tx(self, txid: str, *, wanted_height: int):
        """Mark a local tx as "future" (encumbered by a timelock).
        wanted_height is the min (abs) block height at which the tx can get into the mempool (be broadcast).
                      note: tx becomes consensus-valid to be mined in a block at height wanted_height+1
        In case of a CSV-locked tx with unconfirmed inputs, the wanted_height is a best-case guess.
        """
        with self.lock:
            old_height = self.future_tx.get(txid) or None
            self.future_tx[txid] = wanted_height
        if old_height != wanted_height:
            util.trigger_callback('adb_set_future_tx', self, txid)

    def get_tx_height(
        self,
        tx_hash: str,
        *,
        force_local_if_missing_tx: bool = True,
    ) -> TxMinedInfo:
        if tx_hash is None:  # ugly backwards compat...
            return TxMinedInfo(_height=TX_HEIGHT_LOCAL, conf=0)
        with self.lock:
            if verified_tx_mined_info := self.db.get_verified_tx(tx_hash):  # mined and spv-ed
                conf = max(self.get_local_height() - verified_tx_mined_info._height + 1, 0)
                tx_mined_info = dataclasses.replace(verified_tx_mined_info, conf=conf)
            elif tx_hash in self.unverified_tx:  # mined, no spv
                height = self.unverified_tx[tx_hash]
                tx_mined_info = TxMinedInfo(_height=height, conf=0)
            elif tx_hash in self.unconfirmed_tx: # mempool
                height = self.unconfirmed_tx[tx_hash]
                tx_mined_info = TxMinedInfo(_height=height, conf=0)
            elif wanted_height := self.future_tx.get(tx_hash):  # future
                if wanted_height > self.get_local_height():
                    tx_mined_info = TxMinedInfo(_height=TX_HEIGHT_FUTURE, conf=0, wanted_height=wanted_height)
                else:
                    tx_mined_info = TxMinedInfo(_height=TX_HEIGHT_LOCAL, conf=0)
            else:  # local
                tx_mined_info = TxMinedInfo(_height=TX_HEIGHT_LOCAL, conf=0)
            if tx_mined_info.height() in (TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE):
                return tx_mined_info
            if force_local_if_missing_tx:
                # It can happen for a txid in any state (unconf/unverified/verified) that we
                # don't have the raw tx yet, simply due to network timing.
                # Having only a partial tx is another variant of this.
                # FIXME in fact even if we have a complete tx saved, the server might have
                #       a different tx if only the witness differs. We should compare wtxids.
                tx = self.db.get_transaction(tx_hash)
                if tx is None or isinstance(tx, PartialTransaction):
                    return TxMinedInfo(_height=TX_HEIGHT_LOCAL, conf=0)
            return tx_mined_info

    def up_to_date_changed(self) -> None:
        # fire triggers
        util.trigger_callback('adb_set_up_to_date', self)

    def is_up_to_date(self):
        if not self.synchronizer or not self.verifier:
            return False
        return self.synchronizer.is_up_to_date() and self.verifier.is_up_to_date()

    def reset_netrequest_counters(self) -> None:
        if self.synchronizer:
            self.synchronizer.reset_request_counters()
        if self.verifier:
            self.verifier.reset_request_counters()

    def get_history_sync_state_details(self) -> Tuple[int, int]:
        nsent, nans = 0, 0
        if self.synchronizer:
            n1, n2 = self.synchronizer.num_requests_sent_and_answered()
            nsent += n1
            nans += n2
        if self.verifier:
            n1, n2 = self.verifier.num_requests_sent_and_answered()
            nsent += n1
            nans += n2
        return nsent, nans

    @with_lock
    def get_tx_delta(self, tx_hash: str, address: str) -> int:
        """effect of tx on address"""
        delta = 0
        # subtract the value of coins sent from address
        d = self.db.get_txi_addr(tx_hash, address)
        for n, v in d:
            delta -= v
        # add the value of the coins received at address
        d = self.db.get_txo_addr(tx_hash, address)
        for n, (v, cb) in d.items():
            delta += v
        return delta

    @with_lock
    def get_tx_fee(self, txid: str) -> Optional[int]:
        """Returns tx_fee or None. Use server fee only if tx is unconfirmed and not mine.

        Note: being fast is prioritised over completeness here. We try to avoid deserializing
              the tx, as that is expensive if we are called for the whole history. We sometimes
              incorrectly early-exit and return None, e.g. for not-all-ismine-input txs,
              where we could calculate the fee if we deserialized (but to see if we have all
              the parent txs available, we would have to deserialize first).
              More expensive but more complete alternative: wallet.get_tx_info(tx).fee
        """
        # check if stored fee is available
        fee = self.db.get_tx_fee(txid, trust_server=False)
        if fee is not None:
            return fee
        # delete server-sent fee for confirmed txns
        confirmed = self.get_tx_height(txid).conf > 0
        if confirmed:
            self.db.add_tx_fee_from_server(txid, None)
        # if all inputs are ismine, try to calc fee now;
        # otherwise, return stored value
        num_all_inputs = self.db.get_num_all_inputs_of_tx(txid)
        if num_all_inputs is not None:
            # check if tx is mine
            num_ismine_inputs = self.db.get_num_ismine_inputs_of_tx(txid)
            assert num_ismine_inputs <= num_all_inputs, (num_ismine_inputs, num_all_inputs)
            # trust server if tx is unconfirmed and not mine
            if num_ismine_inputs < num_all_inputs:
                return None if confirmed else self.db.get_tx_fee(txid, trust_server=True)
        # lookup tx and deserialize it.
        # note that deserializing is expensive, hence above hacks
        tx = self.db.get_transaction(txid)
        if not tx:
            return None
        # compute fee if possible
        v_in = v_out = 0
        for txin in tx.inputs():
            addr = self.get_txin_address(txin)
            value = self.get_txin_value(txin, address=addr)
            if value is None:
                v_in = None
            elif v_in is not None:
                v_in += value
        for txout in tx.outputs():
            v_out += txout.value
        if v_in is not None:
            fee = v_in - v_out
        else:
            fee = None
        # save result
        self.db.add_tx_fee_we_calculated(txid, fee)
        self.db.add_num_inputs_to_tx(txid, len(tx.inputs()))
        return fee

    @with_lock
    def get_addr_io(self, address: str):
        h = self.get_address_history(address).items()
        received = {}  # type: Dict[str, tuple[int, int, int, bool]]
        sent = {}  # type: Dict[str, tuple[str, int, int]]
        for tx_hash, height in h:
            tx_mined_info = self.get_tx_height(tx_hash)
            txpos = tx_mined_info.txpos if tx_mined_info.txpos is not None else -1
            d = self.db.get_txo_addr(tx_hash, address)
            for n, (v, is_cb) in d.items():
                received[tx_hash + ':%d'%n] = (height, txpos, v, is_cb)
            l = self.db.get_txi_addr(tx_hash, address)
            for txi, v in l:
                sent[txi] = tx_hash, height, txpos
        return received, sent

    def get_addr_outputs(self, address: str) -> Dict[TxOutpoint, PartialTxInput]:
        received, sent = self.get_addr_io(address)
        out = {}
        for prevout_str, v in received.items():
            tx_height, tx_pos, value, is_cb = v
            prevout = TxOutpoint.from_str(prevout_str)
            utxo = PartialTxInput(prevout=prevout, is_coinbase_output=is_cb)
            utxo._trusted_address = address
            utxo._trusted_value_sats = value
            utxo.block_height = tx_height
            utxo.block_txpos = tx_pos
            if prevout_str in sent:
                txid, height, pos = sent[prevout_str]
                utxo.spent_txid = txid
                utxo.spent_height = height
            else:
                utxo.spent_txid = None
                utxo.spent_height = None
            out[prevout] = utxo
        return out

    def get_addr_utxo(self, address: str) -> Dict[TxOutpoint, PartialTxInput]:
        out = self.get_addr_outputs(address)
        for k, v in list(out.items()):
            if v.spent_height is not None:
                out.pop(k)
        return out

    # return the total amount ever received by an address
    def get_addr_received(self, address):
        received, sent = self.get_addr_io(address)
        return sum([value for height, pos, value, is_cb in received.values()])

    @with_lock
    @with_local_height_cached
    def get_balance(self, domain, *, excluded_addresses: Set[str] = None,
                    excluded_coins: Set[str] = None) -> Tuple[int, int, int]:
        """Return the balance of a set of addresses:
        confirmed and matured, unconfirmed, unmatured
        Note: intended for display-purposes. would need extreme care for "has enough funds" checks (see #8835)
        """
        if excluded_addresses is None:
            excluded_addresses = set()
        assert isinstance(excluded_addresses, set), f"excluded_addresses should be set, not {type(excluded_addresses)}"
        domain = set(domain) - excluded_addresses
        if excluded_coins is None:
            excluded_coins = set()
        assert isinstance(excluded_coins, set), f"excluded_coins should be set, not {type(excluded_coins)}"

        cache_key = sha256(','.join(sorted(domain)) + ';'
                           + ','.join(sorted(excluded_coins)))
        cached_value = self._get_balance_cache.get(cache_key)
        if cached_value:
            return cached_value

        coins = {}
        for address in domain:
            coins.update(self.get_addr_outputs(address))

        c = u = x = 0
        mempool_height = self.get_local_height() + 1  # height of next block
        for utxo in coins.values():  # type: PartialTxInput
            if utxo.spent_height is not None:
                continue
            if utxo.prevout.to_str() in excluded_coins:
                continue
            v = utxo.value_sats()
            tx_height = utxo.block_height
            is_cb = utxo.is_coinbase_output()
            if is_cb and tx_height + COINBASE_MATURITY > mempool_height:
                x += v
            elif tx_height > 0:
                c += v
            else:
                txid = utxo.prevout.txid.hex()
                tx = self.db.get_transaction(txid)
                assert tx is not None # txid comes from get_addr_io
                # we look at the outputs that are spent by this transaction
                # if those outputs are ours and confirmed, we count this coin as confirmed
                confirmed_spent_amount = 0
                for txin in tx.inputs():
                    if txin.prevout in coins:
                        coin = coins[txin.prevout]
                        if coin.block_height > 0:
                            confirmed_spent_amount += coin.value_sats()
                # Compare amount, in case tx has confirmed and unconfirmed inputs, or is a coinjoin.
                # (fixme: tx may have multiple change outputs)
                if confirmed_spent_amount >= v:
                    c += v
                else:
                    c += confirmed_spent_amount
                    u += v - confirmed_spent_amount
        result = c, u, x
        # cache result.
        # Cache needs to be invalidated if a transaction is added to/
        # removed from history; or on new blocks (maturity...)
        self._get_balance_cache[cache_key] = result
        return result

    @with_lock
    @with_local_height_cached
    def get_utxos(
            self,
            domain,
            *,
            excluded_addresses=None,
            mature_only: bool = False,
            confirmed_funding_only: bool = False,
            confirmed_spending_only: bool = False,
            nonlocal_only: bool = False,
            block_height: int | None = None,
    ) -> Sequence[PartialTxInput]:
        if block_height is not None:
            # caller wants the UTXOs we had at a given height; check other parameters
            assert confirmed_funding_only
            assert confirmed_spending_only
            assert nonlocal_only
        else:
            block_height = self.get_local_height()
        coins = []
        domain = set(domain)
        if excluded_addresses:
            domain = set(domain) - set(excluded_addresses)
        mempool_height = block_height + 1  # height of next block
        cache_key = sha256(
            ','.join(sorted(domain))
            + f";{mature_only};{confirmed_funding_only};{confirmed_spending_only};{nonlocal_only};{block_height}"
        )
        cached = self._get_utxos_cache.get(cache_key)
        if cached is not None:
            return copy.deepcopy(cached)
        for addr in domain:
            txos = self.get_addr_outputs(addr)
            for txo in txos.values():
                if txo.spent_height is not None:
                    if not confirmed_spending_only:
                        continue
                    if confirmed_spending_only and 0 < txo.spent_height <= block_height:
                        continue
                if confirmed_funding_only and not (0 < txo.block_height <= block_height):
                    continue
                if nonlocal_only and txo.block_height in (TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE):
                    continue
                if (mature_only and txo.is_coinbase_output()
                        and txo.block_height + COINBASE_MATURITY > mempool_height):
                    continue
                coins.append(txo)
                continue
        self._get_utxos_cache[cache_key] = copy.deepcopy(coins)
        return coins

    def is_used(self, address: str) -> bool:
        """Whether any tx ever touched `address`."""
        return self.get_address_history_len(address) != 0

    def is_used_as_from_address(self, address: str) -> bool:
        """Whether any tx ever spent from `address`."""
        received, sent = self.get_addr_io(address)
        return len(sent) > 0

    def is_empty(self, address: str) -> bool:
        coins = self.get_addr_utxo(address)
        return not bool(coins)

    @with_lock
    @with_local_height_cached
    def address_is_old(self, address: str, *, req_conf: int = 3) -> bool:
        """Returns whether address has any history that is deeply confirmed.
        Used for reorg-safe(ish) gap limit roll-forward.
        """
        max_conf = -1
        h = self.db.get_addr_history(address)
        needs_spv_check = not self.config.NETWORK_SKIPMERKLECHECK
        for tx_hash, tx_height in h:
            if needs_spv_check:
                tx_age = self.get_tx_height(tx_hash).conf
            else:
                if tx_height <= 0:
                    tx_age = 0
                else:
                    tx_age = self.get_local_height() - tx_height + 1
            max_conf = max(max_conf, tx_age)
        return max_conf >= req_conf

    @with_lock
    def get_spender(self, outpoint: str) -> Optional[str]:
        """
        returns txid spending outpoint.
        """
        prev_txid, index = outpoint.split(':')
        spender_txid = self.db.get_spent_outpoint(prev_txid, int(index))
        # discard local spenders
        tx_mined_status = self.get_tx_height(spender_txid)
        if tx_mined_status.height() in [TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE]:
            spender_txid = None
        return spender_txid

    def has_children(self, tx_hash: str) -> bool:
        """Returns whether an output of tx_hash is spent by a tx that is not local."""
        return any(self.get_spender(f'{tx_hash}:{n}') for n in self.db.get_spent_outpoints(tx_hash))

    def subscribe_to_outputs(self, spender_txid: str):
        spender_tx = self.db.get_transaction(spender_txid)
        for i, o in enumerate(spender_tx.outputs()):
            if o.address is None:
                continue
            if not self.is_mine(o.address):
                self.add_address(o.address)

    def get_tx_mined_depth(self, txid: str):
        if not txid:
            return TxMinedDepth.FREE
        tx_mined_depth = self.get_tx_height(txid)
        height, conf = tx_mined_depth.height(), tx_mined_depth.conf
        if conf > 20:  # FIXME unify with lnutil.REDEEM_AFTER_DOUBLE_SPENT_DELAY ?
            return TxMinedDepth.DEEP
        elif conf > 0:
            return TxMinedDepth.SHALLOW
        elif height in (TX_HEIGHT_UNCONFIRMED, TX_HEIGHT_UNCONF_PARENT):
            return TxMinedDepth.MEMPOOL
        elif height in (TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE):
            return TxMinedDepth.FREE
        elif height > 0 and conf == 0:
            # unverified but claimed to be mined
            return TxMinedDepth.MEMPOOL
        else:
            raise NotImplementedError()

    def is_deeply_mined(self, txid):
        return self.get_tx_mined_depth(txid) == TxMinedDepth.DEEP
