# This class batches outgoing payments and incoming utxo sweeps.
# It ensures that we do not send a payment twice.
#
# Explanation of the problem:
# Suppose we are asked to send two payments: first o1, and then o2.
# We replace tx1(o1) (that pays to o1) with tx1'(o1,o2), that pays to o1 and o2.
# tx1 and tx1' use the same inputs, so they cannot both be mined in the same blockchain.
# If tx1 is mined instead of tx1', we now need to pay o2, so we will broadcast a new transaction tx2(o2).
# However, tx1 may be removed from the blockchain, due to a reorg, and a chain with tx1' can become the valid one.
# In that case, we might pay o2 twice: with tx1' and with tx2
#
# The following code prevents that by making tx2 a child of tx1.
# This is denoted by tx2(tx1|o2).
#
# Example:
#
# output 1:     tx1(o1) ---------------
#                                      \
# output 2:     tx1'(o1,o2)-------      ----> tx2(tx1|o2) ------
#                                 \     \                       \
# output 3:     tx1''(o1,o2,o3)    \     ---> tx2'(tx1|o2,o3)    ---->  tx3(tx2|o3)  (if tx2 is mined)
#                                   \
#                                    -------------------------------->  tx3(tx1'|o3) (if tx1' is mined)
#
# In the above example, we have to make 3 payments.
# Suppose we have broadcast tx1, tx1' and tx1''
#  - if tx1 gets mined, we broadcast: tx2'(tx1|o2,o3)
#  - if tx1' gets mined, we broadcast tx3(tx1'|o3)
#
# Note that there are two possible execution paths that may lead to the creation of tx3:
#   - as a child of tx2
#   - as a child of tx1'
#
# A batch is a set of incompatible txs, such as [tx1, tx1', tx1''].
# Note that we do not persist older batches. We only persist the current batch in self.batch_txids.
# Thus, if we need to broadcast tx2 or tx2', then self.batch_txids is reset, and the old batch is forgotten.
#
# A replacement is added to adb once the server has accepted it. Else, its predecessor remains
# our latest tx, and we create a new replacement at the next block.
# A tx without predecessor is added to adb before it is broadcast, and rebroadcast once per block.
#
#
# Notes:
#
# 1. CPFP:
# When a batch is forgotten but not mined, we no longer bump its fee.
# However, the current code does not treat the next batch as a CPFP when computing the fee.
#
# 2. Reorgs:
# This code does not guarantee that a payment or a sweep will happen.
# This is fine for sweeps; it is the responsibility of the caller (lnwatcher) to add them again.
# To make payments reorg-safe, we would need to persist more data and redo failed payments.
#
# 3. batch_payments and batch_inputs are not persisted.
# In the case of sweeps, lnwatcher ensures that SweepInfo is added again after a client restart.
# In order to generalize that logic to payments, callers would need to pass a unique ID along with
# the payment output, so that we can prevent paying twice.
#
# 4. Children of the base tx:
# We do not replace a base tx that has children, because the replacement would have to pay
# for evicting them: what we add goes to a new batch instead. We only see children that spend outputs
# we watch: our own addresses, swap lockup addresses, and outputs watched by lnwatcher.
# With other callers, a replacement may be rejected because of children we do not see,
# and what it adds waits until the base tx is mined.
#
# - nLocktime/CLTV values (bip-65) and nSequence/CSV values (bip-112) are either explicitly
#   or implicitly block-height-based everywhere in this file.
#   SCRIPT execution fails on height vs timestamp confusion, and
#   it is not safe to do naive integer comparison between these values without establishing type.
#   TODO review this is correct, and add checks.
#    nLocktime/CLTV usage in particular seems dangerously *implicit* for being block-heights

import asyncio
import threading
import copy
from typing import Dict, Sequence, Optional, TYPE_CHECKING, Mapping, Set, List, Tuple

from . import util
from .bitcoin import dust_threshold
from .logging import Logger
from .util import log_exceptions, NotEnoughFunds, BelowDustLimit, NoDynamicFeeEstimates, OldTaskGroup
from .transaction import PartialTransaction, PartialTxOutput, Transaction, TxOutpoint, PartialTxInput
from .address_synchronizer import TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE
from .lnsweep import SweepInfo
from .json_db import locked, StoredDict
from .fee_policy import FeePolicy

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet


NUM_CONF = 3  # confirmations of a replacement of our base tx that has no change, before a new batch is started from it


class TxBatchFailure(Exception): pass


class TxBatcher(Logger):

    SLEEP_INTERVAL = 1

    def __init__(self, wallet: 'Abstract_Wallet'):
        Logger.__init__(self)
        self.lock = threading.RLock()
        self.storage = wallet.db.get_stored_item("tx_batches", {})
        self.tx_batches = {}  # type: Dict[str, TxBatch]
        self.wallet = wallet
        for key, item_storage in self.storage.items():
            self.tx_batches[key] = TxBatch(self.wallet, item_storage)
        self._legacy_htlcs = {}  # type: Dict[TxOutpoint, SweepInfo]
        self.taskgroup = None  # type: Optional[OldTaskGroup]
        self.password_future = None  # type: Optional[asyncio.Future[Optional[str]]]

    @locked
    def add_payment_output(self, key: str, output: 'PartialTxOutput') -> None:
        batch = self._maybe_create_new_batch(key, fee_policy_name=key)
        batch.add_payment_output(output)

    @locked
    def remove_payment_output(self, key: str, output: 'PartialTxOutput') -> None:
        """Removes output from the payments of batch key. Only guarantees that the output will not be tried again.
        A tx that already pays it keeps it, and so do its replacements.
        """
        if batch := self.tx_batches.get(key):
            batch.remove_payment_output(output)

    @locked
    def add_sweep_input(self, key: str, sweep_info: 'SweepInfo') -> None:
        """Can raise BelowDustLimit or NoDynamicFeeEstimates."""
        if sweep_info.txin and sweep_info.txout:
            # detect legacy htlc using name and csv delay
            if sweep_info.name in ['received-htlc', 'offered-htlc'] and sweep_info.csv_delay == 0:
                if sweep_info.txin.prevout not in self._legacy_htlcs:
                    self.logger.info(f'received {sweep_info.name}')
                    self._legacy_htlcs[sweep_info.txin.prevout] = sweep_info
                return
        fee_policy_name = key
        sweeps_only = sweep_info.can_be_contested or sweep_info.is_anchor()
        if sweep_info.is_anchor() or sweep_info.must_be_swept_alone(self.wallet.adb.get_local_height()):
            # create a batch only for that input. an anchor spends an unconfirmed ctx: a replacement cannot add it (BIP 125 rule 2)
            key = sweep_info.txin.prevout.to_str()
        elif sweep_info.can_be_contested:
            # batched until the other party can time it out
            key = f'{key}_contested'
            if sweep_info.txout:
                # an htlc tx is signed with its locktime, which our tx must have
                key += f'_{sweep_info.our_cltv_abs}'
        # the batch whose tx spends the input needs it to sign replacements, whatever its key, e.g. from an older version
        batch = next((b for b in list(self.tx_batches.values()) if b.spends(sweep_info.txin.prevout)), None)
        if batch is None:
            batch = self._maybe_create_new_batch(key, fee_policy_name, sweeps_only=sweeps_only)
        batch.add_sweep_input(sweep_info)

    def _maybe_create_new_batch(self, key: str, fee_policy_name: str, *, sweeps_only: bool = False) -> 'TxBatch':
        assert util.get_running_loop() == util.get_asyncio_loop(), f"this must be run on the asyncio thread!"
        if key not in self.storage:
            self.logger.info(f'creating new batch: {key}')
            self.storage[key] = { 'fee_policy_name': fee_policy_name, 'txids': [], 'prevout': None, 'sweeps_only': sweeps_only }
            self.tx_batches[key] = batch = TxBatch(self.wallet, self.storage[key])
            if self.taskgroup:
                asyncio.ensure_future(self.taskgroup.spawn(self.run_batch(key, batch)))
        return self.tx_batches[key]

    @locked
    def delete_batch(self, key: str) -> None:
        self.logger.info(f'deleting TxBatch {key}')
        self.storage.pop(key)
        self.tx_batches.pop(key)

    def find_batch_by_tx(self, tx: Transaction) -> Optional['TxBatch']:
        """The batch whose _prevout tx spends."""
        prevouts = set(txin.prevout.to_str() for txin in tx.inputs())
        for k, v in list(self.tx_batches.items()):
            if v._prevout in prevouts:
                return v
        return None

    def find_batch_of_txid(self, txid: str) -> Optional[str]:
        for k, v in self.tx_batches.items():
            if v.is_mine(txid):
                return k
        return None

    def is_mine(self, txid: str) -> bool:
        # used to prevent GUI from interfering
        return bool(self.find_batch_of_txid(txid))

    def is_sweeps_only_tx(self, txid: str) -> bool:
        """Whether txid is a tx of a batch for an anchor or contested inputs."""
        tx = self.wallet.adb.db.get_transaction(txid)
        return any(b._sweeps_only and b.is_mine(txid) and not b._is_cpfp_of_mined_ctxs(tx) for b in list(self.tx_batches.values()))

    def get_held_coins(self) -> Set[TxOutpoint]:
        """Coins that other spenders must not take: the inputs of a tx we are signing,
        and the outputs of an unmined tx of an anchor or contested batch, which a child would prevent us from replacing.
        """
        adb = self.wallet.adb
        coins = set()
        for batch in list(self.tx_batches.values()):
            coins |= batch._held_prevouts
            for txid in list(batch._batch_txids):
                if (tx := adb.db.get_transaction(txid)) and adb.get_tx_height(txid).height() <= 0 and self.is_sweeps_only_tx(txid):
                    coins |= {TxOutpoint(bytes.fromhex(txid), i) for i in range(len(tx.outputs()))}
        return coins

    async def run_batch(self, key: str, batch: 'TxBatch') -> None:
        await batch.run()
        self.delete_batch(key)

    @log_exceptions
    async def run(self):
        self.taskgroup = OldTaskGroup()
        for key, batch in self.tx_batches.items():
            await self.taskgroup.spawn(self.run_batch(key, batch))
        async with self.taskgroup as group:
            await group.spawn(self.redeem_legacy_htlcs())

    async def redeem_legacy_htlcs(self) -> None:
        while True:
            await asyncio.sleep(self.SLEEP_INTERVAL)
            for sweep_info in list(self._legacy_htlcs.values()):
                await self._maybe_redeem_legacy_htlcs(sweep_info)

    async def _maybe_redeem_legacy_htlcs(self, sweep_info: 'SweepInfo') -> None:
        assert sweep_info.csv_delay == 0
        local_height = self.wallet.network.get_local_height()
        wanted_height = sweep_info.our_cltv_abs
        if wanted_height - local_height > 0:
            return
        outpoint = sweep_info.txin.prevout.to_str()
        prev_txid, index = outpoint.split(':')
        if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
            tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
            if tx_mined_status.height() > 0:
                return
            if tx_mined_status.height() not in [TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE]:
                # prevout spent (or spender in mempool), nothing left to do. see also _to_sweep_after() comment.
                return
        self.logger.info(f'will broadcast standalone tx {sweep_info.name}')
        tx = PartialTransaction.from_io([sweep_info.txin], [sweep_info.txout], locktime=sweep_info.our_cltv_abs, version=2)
        self.wallet.sign_transaction(tx, password=None, ignore_warnings=True)
        if await self.wallet.network.try_broadcasting(tx, sweep_info.name):
            self.wallet.adb.add_transaction(tx)

    async def get_password(self, txid: str) -> Optional[str]:
        # daemon, android have password in memory
        password = self.wallet.get_unlocked_password()
        if password:
            return password
        future = self.get_password_future(txid)
        try:

            await future
        except asyncio.CancelledError as e:
            return None
        password = future.result()
        return password

    @locked
    def set_password_future(self, password: Optional[str]) -> None:
        if self.password_future is not None:
            if password is not None:
                self.password_future.set_result(password)
            else:
                self.password_future.cancel()
            self.password_future = None
            util.trigger_callback('password_not_required', self.wallet)

    @locked
    def get_password_future(self, txid: str):
        if self.password_future is None:
            self.password_future = asyncio.Future()
            self.password_future.txids = []
            self.logger.info(f'password required: {txid}')
        self.password_future.txids.append(txid)
        util.trigger_callback('password_required', self.wallet)
        return self.password_future


class TxBatch(Logger):

    def __init__(self, wallet: 'Abstract_Wallet', storage: StoredDict):
        Logger.__init__(self)
        self.wallet = wallet
        self.storage = storage
        self.lock = threading.RLock()
        self.batch_payments = []  # type: List[PartialTxOutput]      # payments we need to make
        self.batch_inputs = {}  # type: Dict[TxOutpoint, SweepInfo]  # inputs we need to sweep
        # list of tx that were broadcast. Each tx is a RBF replacement of the previous one. Ony one can get mined.
        self._prevout = storage.get('prevout')  # type: Optional[str]
        self._batch_txids = storage['txids']  # type: List[str]
        self._fee_policy_name = storage.get('fee_policy_name', 'default')  # type: str
        self._base_tx = None  # type: Optional[PartialTransaction]   # current batch tx. last element of batch_txids
        self._sweeps_only = storage.get('sweeps_only', False)  # for an anchor or contested inputs: never has payments
        self._broadcast_heights = {}  # type: Dict[str, int]  # txid -> height of our last broadcast
        self._retry_height = 0  # do not create a tx before that height
        self._held_prevouts = set()  # type: Set[TxOutpoint]  # inputs of the tx we are signing, until it is in adb

    @property
    def fee_policy(self) -> FeePolicy:
        # this assumes the descriptor is in config.fee_policy
        cv_name = 'fee_policy' + '.' + self._fee_policy_name
        descriptor = self.wallet.config.get(cv_name, 'eta:2')
        return FeePolicy(descriptor)

    @log_exceptions
    async def run(self) -> None:
        while not self.is_done():
            await asyncio.sleep(self.wallet.txbatcher.SLEEP_INTERVAL)
            if not (self.wallet.network and self.wallet.network.is_connected()):
                continue
            try:
                await self.run_iteration()
            except TxBatchFailure as e:
                self.logger.warning(str(e))
                break
            except Exception as e:
                self.logger.exception(f'TxBatch error: {repr(e)}')
                break

    def is_mine(self, txid: str) -> bool:
        return txid in self._batch_txids

    def spends(self, prevout: TxOutpoint) -> bool:
        """Whether one of our txs spends prevout."""
        spender_txid = self.wallet.adb.db.get_spent_outpoint(prevout.txid.hex(), prevout.out_idx)
        return bool(spender_txid) and self.is_mine(spender_txid)

    def _is_prevout_ours(self) -> bool:
        """Whether _prevout is an unspent coin of ours."""
        return self._prevout is not None and self.wallet.get_prevout_utxo(TxOutpoint.from_str(self._prevout)) is not None

    def is_contested(self) -> bool:
        """Whether another party can spend an input of the batch."""
        return any(s.can_be_contested for s in list(self.batch_inputs.values()))

    def _should_be_dropped(self, sweep_info: SweepInfo) -> bool:
        """Whether the other party can time out sweep_info, and thus evict a tx that sweeps it with our other inputs."""
        return len(self.batch_inputs) > 1 and sweep_info.must_be_swept_alone(self.wallet.adb.get_local_height())

    @locked
    def add_payment_output(self, output: 'PartialTxOutput') -> None:
        # todo: maybe we should raise NotEnoughFunds here
        self.batch_payments.append(output)

    @locked
    def remove_payment_output(self, output: 'PartialTxOutput') -> None:
        if output in self.batch_payments:
            self.batch_payments.remove(output)

    def is_dust(self, sweep_info: SweepInfo) -> bool:
        """Can raise NoDynamicFeeEstimates."""
        if sweep_info.dust_override:
            return False
        witness_size = len(sweep_info.txin.make_witness(71*b'\x00'))
        # other sweeps that our next tx can include, i.e. not waiting for their csv or cltv
        others = [s for p, s in self.batch_inputs.items() if p != sweep_info.txin.prevout and self._can_broadcast(s, None)[0]]
        # FIXME: this rejects small sweeps that would be profitable if batched together,
        # because it requires at least one profitable input in order to add more.
        if sweep_info.txout is None:
            value = sweep_info.txin.value_sats()
            tx_size_vbytes = 41 + witness_size//4  # swept input without witness (41)
            if not others:
                # not batched: tx overhead (~11) + p2wpkh output (31)
                tx_size_vbytes += 42
        else:
            # zero-fee htlc tx: a p2wpkh input of ours pays its fee
            value = sweep_info.txout.value
            tx_size_vbytes = 41 + witness_size//4 + Transaction.estimated_output_size_for_script(sweep_info.txout.scriptpubkey)
            if not any(s.txout for s in others):
                # not batched with another htlc tx: tx overhead and change (11 + 31 = 42), wallet input (68)
                tx_size_vbytes += 42 + 68
        fee = self.fee_policy.estimate_fee(tx_size_vbytes, network=self.wallet.network)
        is_dust = value - fee <= dust_threshold()
        self.logger.info(f'{sweep_info.name} size = {tx_size_vbytes}: {is_dust=}', only_once=True)
        return is_dust

    @locked
    def add_sweep_input(self, sweep_info: 'SweepInfo') -> None:
        """Can raise BelowDustLimit or NoDynamicFeeEstimates."""
        # a tx of ours spends it, e.g. after a restart: we need it to sign the replacements of that tx
        spent_by_us = self.spends(sweep_info.txin.prevout)
        if not spent_by_us and sweep_info.is_expired(self.wallet.adb.get_local_height()):
            self.logger.info(f'not adding expired sweep: {sweep_info.name}')
            return
        if not spent_by_us and self.is_dust(sweep_info):
            # note: this uses the current fee estimates. Just because something is dust
            #       at the current fee levels, if fees go down, it might still become
            #       worthwhile to sweep. So callers might want to retry later.
            raise BelowDustLimit
        txin = sweep_info.txin
        if txin.prevout in self.batch_inputs:
            return
        # early return if the spending tx is confirmed
        # if its block is orphaned, the txin will be added again
        prevout = txin.prevout.to_str()
        prev_txid, index = prevout.split(':')
        if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
            tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
            if tx_mined_status.height() > 0:
                return
        self.logger.info(f'add_sweep_info: {sweep_info.name} {sweep_info.txin.prevout.to_str()}')
        self.batch_inputs[txin.prevout] = sweep_info

    @locked
    def _to_pay_after(self, tx: Optional[PartialTransaction]) -> Sequence[PartialTxOutput]:
        if not tx:
            return list(self.batch_payments)
        # note: the below is equivalent to
        #   to_pay = multiset(self.batch_payments) - multiset(tx.outputs())
        to_pay = []
        outputs = copy.deepcopy(tx.outputs())
        for x in self.batch_payments:
            if x not in outputs:
                to_pay.append(x)
            else:
                outputs.remove(x)
        return to_pay

    @locked
    def has_only_batch_outputs(self, tx: PartialTransaction) -> bool:
        """Whether all outputs of tx are ours, batch payments, or txouts of the sweep inputs it spends."""
        prevouts = set(txin.prevout for txin in tx.inputs())
        expected = list(self.batch_payments)
        expected += [s.txout for p, s in self.batch_inputs.items() if s.txout and p in prevouts]
        for txout in tx.outputs():
            if self.wallet.is_mine(txout.address):
                continue
            if txout not in expected:
                return False
            expected.remove(txout)
        return True

    @locked
    def _to_sweep_after(self, tx: Optional[PartialTransaction]) -> Dict[TxOutpoint, SweepInfo]:
        tx_prevouts = set(txin.prevout for txin in tx.inputs()) if tx else set()
        result = []  # type: list[tuple[TxOutpoint, SweepInfo]]
        for prevout, sweep_info in list(self.batch_inputs.items()):
            assert prevout == sweep_info.txin.prevout
            if prevout in tx_prevouts:
                # the current batch tx spends this input. We must not drop the sweep_info
                # here: add_sweep_info_to_tx needs it to sign the replacement of that tx.
                continue
            if sweep_info.is_expired(self.wallet.adb.get_local_height()):
                self.logger.info(f"sweep expired, giving up on {sweep_info.name} {prevout}")
                self.batch_inputs.pop(prevout)
                continue
            if self._should_be_dropped(sweep_info):
                # it is added again, to a batch of its own
                self.logger.info(f"the other party can spend {sweep_info.name} {prevout}: sweeping it apart")
                self.batch_inputs.pop(prevout)
                continue
            prev_txid, index = prevout.to_str().split(':')
            if not (prev_tx := self.wallet.adb.db.get_transaction(prev_txid)):
                continue
            if sweep_info.is_anchor():
                prev_tx_mined_status = self.wallet.adb.get_tx_height(prev_txid)
                if prev_tx_mined_status.conf > 0:
                    self.logger.info(f"anchor not needed {prevout}")
                    self.batch_inputs.pop(prevout)
                    continue
                prev_tx_current_fee = self.wallet.adb.get_tx_fee(prev_txid)
                try:
                    prev_tx_target_fee = self.fee_policy.estimate_fee(
                        prev_tx.estimated_size(),
                        network=self.wallet.network,
                    )
                except NoDynamicFeeEstimates:
                    prev_tx_target_fee = None
                fees_available = prev_tx_current_fee and prev_tx_target_fee
                if fees_available and prev_tx_current_fee > prev_tx_target_fee:
                    self.logger.info(
                        f"not using anchor now, fee sufficient: "
                        f"{prev_tx_current_fee=} > {prev_tx_target_fee=}", only_once=True,
                    )
                    continue
            if spender_txid := self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index)):
                tx_mined_status = self.wallet.adb.get_tx_height(spender_txid)
                if tx_mined_status.height() > 0:
                    # nothing to sweep. if its block is orphaned, the txin will be added again
                    self.batch_inputs.pop(prevout)
                    continue
                if tx_mined_status.height() not in [TX_HEIGHT_LOCAL, TX_HEIGHT_FUTURE]:
                    # spent by a tx that is not our base_tx (in the mempool).
                    # do not compete with it, even if it is unconfirmed:
                    #  - it might be ours (e.g. another device with the same seed)
                    #  - for timelocked outputs (e.g. in lightning), by the time the counterparty can spend,
                    #    our exclusive window has passed already. we don't engage in rbf race.
                    # FIXME electrum server could lie and inject unconfirmed spends
                    continue
            result.append((prevout, sweep_info))
        return dict(result)

    def _is_cpfp_of_mined_ctxs(self, tx: Transaction) -> bool:
        """Whether tx only sweeps anchors of ctxs that are mined."""
        sweeps = [s for txin in tx.inputs() if (s := self.batch_inputs.get(txin.prevout))]
        return bool(sweeps) and not self.batch_payments and all(
            s.is_anchor() and self.wallet.adb.get_tx_height(s.txin.prevout.txid.hex()).conf > 0 for s in sweeps)

    def _should_bump_fee(self, base_tx: Optional[PartialTransaction]) -> bool:
        if base_tx is None:
            return False
        if not self.is_mine(base_tx.txid()):
            return False
        if self._is_cpfp_of_mined_ctxs(base_tx):
            return False
        sweeps = [s for txin in base_tx.inputs() if (s := self.batch_inputs.get(txin.prevout))]
        if sweeps and not self.batch_payments and all(self.is_dust(s) for s in sweeps):
            return False  # the sweeps are worth less than the fee bump
        base_tx_fee = base_tx.get_fee()
        recommended_fee = self.fee_policy.estimate_fee(base_tx.estimated_size(), network=self.wallet.network)
        should_bump_fee = base_tx_fee * 1.1 < recommended_fee
        if should_bump_fee:
            self.logger.info(f'base tx fee too low {base_tx_fee} < {recommended_fee}. we will bump the fee')
        return should_bump_fee

    def is_done(self) -> bool:
        """Whether nothing is left to pay or sweep, and no coin is left that our next tx must spend."""
        if self.batch_inputs or self.batch_payments:
            return False
        if self._prevout is None:
            return True
        if not self._batch_txids:
            # chained to a tx, before our first tx: a payment added again after a restart must spend its change
            return self.wallet.adb.get_tx_height(self._prevout.split(':')[0]).conf > 0
        return False  # a tx of ours is not settled. after a restart, only _prevout leads back to it

    def can_sign_inputs(self, tx) -> bool:
        # Fixme: on restart, may return False until self.batch_inputs is populated
        return all(self.wallet.is_mine(txin.address) or txin.prevout in self.batch_inputs for txin in tx.inputs())

    async def find_base_tx(self) -> Optional[PartialTransaction]:
        if not self._prevout:
            return None
        prev_txid, index = self._prevout.split(':')
        txid = self.wallet.adb.db.get_spent_outpoint(prev_txid, int(index))
        wallet_tx = self.wallet.adb.db.get_transaction(txid) if txid else None
        if not wallet_tx:
            if self._sweeps_only and (not self.batch_inputs or any(self._should_be_dropped(s) for s in list(self.batch_inputs.values()))):
                # our last tx is gone, and nothing is left to sweep, e.g. the other party's spend was mined, or an input leaves the batch
                self._start_new_batch(None)
            return None
        tx = PartialTransaction.from_tx(wallet_tx)  # strips witness (hence rebroadcasting wallet_tx below)
        tx.add_info_from_wallet(self.wallet)  # this sets is_change

        tx_mined_status = self.wallet.adb.get_tx_height(txid)
        conf = tx_mined_status.conf
        if self.is_mine(txid) and conf == 0:
            if self._base_tx is None:
                self.logger.info(f'found base_tx {txid}')
            self._base_tx = tx
        elif self.is_mine(txid):
            self.logger.info(f'base tx confirmed {txid}')
            self._start_new_batch(tx)
            return await self.find_base_tx()  # the change of tx might be spent
        elif tx_mined_status.height() == TX_HEIGHT_LOCAL and not self.wallet.txbatcher.is_mine(txid):
            # not in the mempool, and no batch will broadcast it: its inputs can be spent again
            self.logger.info(f'removing {txid}, which replaced our base tx and is local')
            self.wallet.adb.remove_transaction(txid)
            return None
        elif conf == 0 and tx.has_change() and self.has_only_batch_outputs(tx) and self.can_sign_inputs(tx):
            self.logger.info(f'base tx was replaced by {tx.txid()}')
            self._add_batch_tx(tx)
            self._base_tx = tx
        elif conf < NUM_CONF and not tx.has_change() and not self.is_contested():
            # our next tx would not conflict with the tx it replaced
            self.logger.info(f'base tx was replaced by {txid}, which has no change. waiting until it is mined', only_once=True)
            return tx
        elif conf == 0 and not self._sweeps_only and self.wallet.txbatcher.is_sweeps_only_tx(txid):
            # our next tx would be its child, and prevent its batch from replacing it
            self.logger.info(f'base tx was replaced by {txid}, of an anchor or contested batch. waiting until it is mined', only_once=True)
            return tx
        else:
            # it is mined, or another spender took _prevout, e.g. the GUI or another batch, and replacing its tx would pay its outputs.
            # chain onto it: like it, our next tx conflicts with our previous txs, so nothing is paid twice.
            # in a contested batch, another party spent an input: sweep the others without waiting
            self.logger.info(f'base tx was replaced by {txid}: starting new batch')
            self._start_new_batch(tx)
            return await self.find_base_tx()  # the change of tx might be spent
        if tx_mined_status.height() in [TX_HEIGHT_LOCAL]:
            sweeps = [s for txin in tx.inputs() if (s := self.batch_inputs.get(txin.prevout))]
            if self._broadcast_heights.get(txid) != self.wallet.adb.get_local_height() and any(self._should_be_dropped(s) for s in sweeps):
                # the other party may have evicted it, and could do it again: the next tx sweeps the others
                self.logger.info(f'removing {txid}: the other party can spend one of its inputs')
                self.wallet.adb.remove_transaction(txid)
                return await self.find_base_tx()
            # this may happen if our Electrum server is unresponsive
            # server could also be lying to us. Rebroadcasting might
            # help, if we have switched to another server.
            await self._rebroadcast_with_ancestors(txid)

        return self._base_tx

    async def run_iteration(self) -> None:
        base_tx = await self.find_base_tx()
        if base_tx and not self.is_mine(base_tx.txid()):
            return  # waiting until it is mined
        if base_tx is None and self._prevout:
            # no tx of ours spends _prevout: our next tx needs the tx that created it
            prev_txid = self._prevout.split(':')[0]
            if self.wallet.adb.db.get_transaction(prev_txid):
                await self._rebroadcast_with_ancestors(prev_txid)
            elif self.batch_payments:
                # a payment must spend _prevout, so that it is not made twice
                raise TxBatchFailure(f"parent tx missing, dropping batch {len(self.batch_inputs)=}, {len(self.batch_payments)=}")
            else:
                # our txs are gone with the tx that created _prevout: the sweeps that are left start over
                self._start_new_batch(None)
        if base_tx and self.wallet.adb.has_children(base_tx.txid()):
            # replacing it would evict its children
            if self._to_pay_after(base_tx) or self._to_sweep_after(base_tx):
                self.logger.info(f'base tx {base_tx.txid()} has children: starting new batch')
                self._start_new_batch(base_tx)
            return
        if self.wallet.adb.get_local_height() < self._retry_height:
            return
        if base_tx and not self.can_sign_inputs(base_tx):
            # e.g. after a restart, before the sweep inputs are added again
            self.logger.info(f'cannot sign all inputs of {base_tx.txid()}: not replacing it', only_once=True)
            return

        try:
            tx = self.create_next_transaction(base_tx)
        except NoDynamicFeeEstimates:
            self.logger.debug('no dynamic fee estimates available')
            return
        except TxBatchFailure:
            raise
        except Exception as e:
            # nothing was broadcast: keep the batch, and try again at the next block
            self.logger.exception(f'Cannot create batch transaction: {repr(e)}')
            self._retry_height = self.wallet.adb.get_local_height() + 1
            return

        if tx is None:
            # nothing to do
            return

        # hold its coins until it is in adb
        self._held_prevouts = set(txin.prevout for txin in tx.inputs())
        try:
            # await password
            # Note: A payment removed while we wait for the password is still broadcast
            if not await self.sign_transaction(tx):
                return
            # ours from here on, whatever the server answers
            self._add_batch_tx(tx)
            if not base_tx:
                # no predecessor to keep in adb: tx is saved before it is broadcast, and rebroadcast until it is mined
                self.wallet.adb.add_transaction(tx)
            accepted = await self._broadcast(tx)
            saved = self.wallet.adb.db.get_transaction(tx.txid()) is not None
            if accepted and not saved:
                # tx displaces its predecessor, or the unmined tx that kept it out of adb
                saved = self.wallet.adb.add_transaction(tx, replace_mempool=True)
            if not saved:
                # what is in adb stays: our next tx conflicts with tx, even if tx was relayed
                self._retry_height = self.wallet.adb.get_local_height() + 1
                return
            self._base_tx = tx
        finally:
            self._held_prevouts = set()

    async def _broadcast(self, tx: Transaction) -> bool:
        self._broadcast_heights[tx.txid()] = self.wallet.adb.get_local_height()
        return await self.wallet.network.try_broadcasting(tx, 'batch')

    async def _rebroadcast(self, tx: Transaction) -> None:
        """Broadcasts tx at most once per block, or at each call if another party can spend an input of the batch."""
        if tx.is_complete() and (self.is_contested() or self._broadcast_heights.get(tx.txid()) != self.wallet.adb.get_local_height()):
            await self._broadcast(tx)

    async def _rebroadcast_with_ancestors(self, txid: str) -> None:
        """Rebroadcasts the local txs among txid and its ancestors, parents first."""
        adb = self.wallet.adb
        seen = set()
        chain = []
        def visit(txid_: str) -> None:
            if txid_ in seen:
                return
            seen.add(txid_)
            tx = adb.db.get_transaction(txid_)
            if not tx or adb.get_tx_height(txid_).height() != TX_HEIGHT_LOCAL:
                return
            for txin in tx.inputs():
                visit(txin.prevout.txid.hex())
            chain.append(tx)
        visit(txid)
        for tx in chain:
            await self._rebroadcast(tx)

    async def sign_transaction(self, tx: PartialTransaction) -> Optional[PartialTransaction]:
        tx.add_info_from_wallet(self.wallet)  # this adds input amounts
        self.add_sweep_info_to_tx(tx)
        pw_required = self.wallet.has_keystore_encryption() and tx.requires_keystore()
        password = await self.wallet.txbatcher.get_password(tx.txid()) if pw_required else None
        if password is None and pw_required:
            return None
        self.wallet.sign_transaction(tx, password)
        assert tx.is_complete()
        return tx

    def create_next_transaction(self, base_tx: Optional[PartialTransaction]) -> Optional[PartialTransaction]:
        to_pay = self._to_pay_after(base_tx)
        to_sweep = self._to_sweep_after(base_tx)
        to_sweep_now = []  # type: list[SweepInfo]
        for k, v in to_sweep.items():
            can_broadcast, wanted_height = self._can_broadcast(v, base_tx)
            if can_broadcast and self.is_dust(v):
                # fees rose since it was added: lnwatcher adds it again once it is worth sweeping
                self.logger.info(f'dropping {v.name}: dust at current fees')
                self.batch_inputs.pop(k)
                continue
            if can_broadcast:
                to_sweep_now.append(v)
            else:
                try:
                    self.wallet.add_future_tx(v, wanted_height)
                except NotEnoughFunds as e:  # only for display
                    self.logger.info(f'cannot add future tx for {v.name}: {e!r}', only_once=True)
        while True:
            if not to_pay and not to_sweep_now and not self._should_bump_fee(base_tx):
                return None
            try:
                tx = self._create_batch_tx(base_tx=base_tx, to_sweep=to_sweep_now, to_pay=to_pay)
            except NotEnoughFunds:
                if to_pay:
                    k = max(to_pay, key=lambda x: x.value)
                    self.logger.info(f'Not enough funds, removing output {k}')
                    to_pay.remove(k)
                    continue
                else:
                    self.logger.info(f'Not enough funds, waiting')
                    return None
            # 100 kb max standardness rule
            if tx.estimated_size() < 100_000:
                break
            to_sweep_now = to_sweep_now[0:len(to_sweep_now)//2]
            to_pay = to_pay[0:len(to_pay)//2]

        self.logger.info(f'created tx {tx.txid()} with {len(tx.inputs())} inputs and {len(tx.outputs())} outputs')
        return tx

    def add_sweep_info_to_tx(self, base_tx: PartialTransaction) -> None:
        for txin in base_tx.inputs():
            if sweep_info := self.batch_inputs.get(txin.prevout):
                if hasattr(sweep_info.txin, 'make_witness'):
                    txin.make_witness = sweep_info.txin.make_witness
                    txin.privkey = sweep_info.txin.privkey
                    txin.witness_script = sweep_info.txin.witness_script
                    txin.script_sig = sweep_info.txin.script_sig

    def _create_batch_tx(
        self,
        *,
        base_tx: Optional[PartialTransaction],
        to_sweep: Sequence[SweepInfo],
        to_pay: Sequence[PartialTxOutput],
    ) -> PartialTransaction:
        self.logger.info(f'to_sweep: {[x.txin.prevout.to_str() for x in to_sweep]}')
        self.logger.info(f'to_pay: {to_pay}')
        inputs = []  # type: List[PartialTxInput]
        outputs = []  # type: List[PartialTxOutput]
        locktime = base_tx.locktime if base_tx else None
        # sort inputs so that txin-txout pairs are first
        for sweep_info in sorted(to_sweep, key=lambda x: not bool(x.txout)):
            if sweep_info.our_cltv_abs is not None:
                if locktime is None or locktime < sweep_info.our_cltv_abs:  # FIXME height vs timestamp confusion
                    # nLockTime must be greater than or equal to the stack operand.
                    locktime = sweep_info.our_cltv_abs
            inputs.append(copy.deepcopy(sweep_info.txin))
            if sweep_info.txout:
                outputs.append(sweep_info.txout)
        self.logger.info(f'locktime: {locktime}')
        num_pairs = len(outputs)  # so far, the txouts of the pairs
        outputs += to_pay
        # create tx
        contested = self.is_contested()
        # a replacement that adds an unconfirmed coin is rejected by Bitcoin Core v30 and older (BIP125 rule 2).
        # in a contested batch or a CPFP of a ctx, the other party could make a coin vanish that it sent us unconfirmed, and evict our tx
        confirmed_only = base_tx or contested or any(s.is_anchor() for s in to_sweep)
        coins = self.wallet.get_spendable_coins(nonlocal_only=True, confirmed_only=True if confirmed_only else None)
        # without a tx of ours in adb, only _prevout makes our next tx conflict with the txs we broadcast
        respend = base_tx is None and (self.batch_payments or self._is_prevout_ours())
        inputs += [self._create_input_from_prevout(coins)] if respend else []
        tx = self.wallet.make_unsigned_transaction(
            coins=coins,
            fee_policy=self.fee_policy,
            base_tx=base_tx,
            inputs=inputs,
            outputs=outputs,
            num_pairs=num_pairs,
            locktime=locktime,
            BIP69_sort=False,
            merge_duplicate_outputs=False,
            require_change=True,  # a new batch can be chained to it
            spend_ln_reserve=not self.batch_payments,  # sweeps, e.g. an anchor CPFP
        )
        # this assert will fail if we merge duplicate outputs
        for o in outputs: assert o in tx.outputs()
        return tx

    @locked
    def _start_new_batch(self, tx: Optional[PartialTransaction]) -> None:
        to_pay = self._to_pay_after(tx)
        self.batch_payments = to_pay
        self.batch_inputs = self._to_sweep_after(tx)
        self._batch_txids.clear()
        self._broadcast_heights.clear()
        self._retry_height = 0
        self._base_tx = None
        if tx and tx.has_change() and to_pay:
            # chain to tx: our next tx spends its change, so that it conflicts with a replacement of tx
            change_index = next(i for i, o in enumerate(tx.outputs()) if o.is_change)
            self._prevout = TxOutpoint(bytes.fromhex(tx.txid()), change_index).to_str()
        else:
            self._prevout = None
        self.storage['prevout'] = self._prevout

    @locked
    def _add_batch_tx(self, tx: PartialTransaction) -> None:
        """Records tx as ours, with the input that leads back to it: find_base_tx looks for the spender of _prevout."""
        prevouts = [txin.prevout for txin in tx.inputs()]
        if self._prevout is None or TxOutpoint.from_str(self._prevout) not in prevouts:
            self._prevout = self._choose_prevout(tx).to_str()
        self.storage['prevout'] = self._prevout
        self._batch_txids.append(tx.txid())

    def _choose_prevout(self, tx: PartialTransaction) -> TxOutpoint:
        """The input that all txs of the batch spend. find_base_tx looks for its spender."""
        # with payments, or in a contested batch, a confirmed coin of ours: it cannot vanish, and no other party can spend it.
        # with payments, our next tx spends it again, so that nothing is paid twice.
        # in a contested batch, the tx of the other party is not taken for a replacement of our base tx
        ours = self.batch_payments or self.is_contested()
        confirmed = [txin.prevout for txin in tx.inputs() if ours and (txin.block_height or 0) > 0 and self.wallet.is_mine(txin.address)]
        return confirmed[0] if confirmed else tx.inputs()[0].prevout  # a sweep input

    def _create_input_from_prevout(self, coins: Sequence[PartialTxInput]) -> PartialTxInput:
        """An input that cannot vanish with the tx that created it. Our replacements keep it."""
        if self._prevout:
            # the first input of our last batch tx, which is gone, or the change of the parent tx:
            # spend it, so that payments cannot be made twice
            coin = self.wallet.get_prevout_utxo(TxOutpoint.from_str(self._prevout))
            if coin is None:
                raise TxBatchFailure(f'cannot spend {self._prevout}, dropping batch')
        else:
            # a coin we received unconfirmed could vanish, as its sender can replace the tx that created it
            confirmed = [c for c in coins if c.block_height > 0]
            if not confirmed:
                raise NotEnoughFunds()
            coin = max(confirmed, key=lambda c: c.value_sats())
        coin.nsequence = 0xffffffff - 2
        return coin

    def _can_broadcast(self, sweep_info: 'SweepInfo', base_tx: 'Transaction') -> Tuple[bool, Optional[int]]:
        prevout = sweep_info.txin.prevout.to_str()
        name = sweep_info.name
        prev_txid, index = prevout.split(':')
        can_broadcast = True
        wanted_height_cltv = None
        wanted_height_csv = None
        # the tx is broadcast to the main server, which may lag behind our tip
        local_height = self.wallet.network.get_local_height()
        if server_height := self.wallet.network.get_server_height():  # 0 without a main interface
            local_height = min(local_height, server_height)
        if sweep_info.our_cltv_abs:
            wanted_height_cltv = sweep_info.our_cltv_abs
            if wanted_height_cltv - local_height > 0:
                can_broadcast = False
        prev_height = self.wallet.adb.get_tx_height(prev_txid).height()
        if sweep_info.csv_delay:
            if prev_height > 0:
                wanted_height_csv = prev_height + sweep_info.csv_delay - 1
                if wanted_height_csv - local_height > 0:
                    can_broadcast = False
            else:
                can_broadcast = False
                wanted_height_csv = local_height + sweep_info.csv_delay
        if not can_broadcast:
            wanted_height = max((wanted_height_csv or 0), (wanted_height_cltv or 0))
        else:
            wanted_height = None
        if base_tx and prev_height <= 0:
            # we cannot add unconfirmed inputs to existing base_tx (per RBF rules)
            # thus, we will wait until the current batch is confirmed
            if can_broadcast:
                can_broadcast = False
                wanted_height = local_height + 1
        return can_broadcast, wanted_height

