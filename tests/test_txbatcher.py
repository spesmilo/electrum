import logging
from unittest import mock
import asyncio
import dataclasses
import copy

from aiorpcx import timeout_after

import electrum.fee_policy
from electrum import keystore, wallet, lnutil
from electrum import SimpleConfig
from electrum import util
from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED, TX_HEIGHT_LOCAL
from electrum.transaction import Transaction, PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint, TxInput
from electrum.bitcoin import construct_witness
from electrum.logging import console_stderr_handler, Logger
from electrum.interface import TxBroadcastServerReturnedError, RequestTimedOut
from electrum.submarine_swaps import SwapManager, SwapData
from electrum.lnsweep import SweepInfo, sweep_ctx_anchor
from electrum.fee_policy import FeeTimeEstimates, FeePolicy
from electrum.script_interpreter import MEMPOOL_FLAGS, PrecomputedTransactionData, verify_input
from electrum.txbatcher import TxBatch, TxBatcher

from . import ElectrumTestCase
from .test_wallet_vertical import WalletIntegrityHelper, read_test_vector
from .test_address_synchronizer import fund, make_tx

WALLET_DATA = read_test_vector('cause_carbon_wallet.json')


def verify_transaction(tx: Transaction, spent_outputs: list) -> None:
    """Raises ScriptVerificationError if an input of tx does not spend its output under mempool policy, as adb checks it."""
    txdata = PrecomputedTransactionData(tx, spent_outputs)
    for txin_index in range(len(tx.inputs())):
        verify_input(txdata, txin_index, flags=MEMPOOL_FLAGS)

class MockNetwork(Logger):

    def __init__(self, config):
        Logger.__init__(self)
        self.config = config
        self.fee_estimates = FeeTimeEstimates()
        self.asyncio_loop = util.get_asyncio_loop()
        self.interface = None
        self.relay_fee = 1000
        self.wallets = []
        self._tx_queue = asyncio.Queue()  # txs relayed to the bitcoin network
        self.local_height = 42
        # 'ok', 'rejected' (not relayed), 'timeout' (relayed, but we get an error),
        # or 'rejected_but_relayed' (a lying server)
        self.broadcast_outcomes = []  # outcomes of the next broadcasts
        self.broadcasts = []  # txids of all broadcast attempts
        self.default_broadcast_outcome = 'ok'
        # if set, the server sends relayed txs to the wallets only in sync()
        self.sync_delay = False
        self._unsynced = []

    def get_local_height(self):
        return self.local_height

    def get_server_height(self):
        return self.local_height

    def blockchain(self):
        class BlockchainMock:
            def is_tip_stale(self):
                return True
        return BlockchainMock()

    async def broadcast_transaction(self, tx, *, timeout=None):
        self.broadcasts.append(tx.txid())
        outcome = self.broadcast_outcomes.pop(0) if self.broadcast_outcomes else self.default_broadcast_outcome
        if outcome == 'rejected':
            raise TxBroadcastServerReturnedError('rejected')
        self._tx_queue.put_nowait(tx)
        self._unsynced.append(tx)
        if not self.sync_delay:
            self.sync()
        if outcome == 'timeout':
            raise RequestTimedOut()
        if outcome == 'rejected_but_relayed':
            raise TxBroadcastServerReturnedError('rejected')

    async def try_broadcasting(self, tx, name):
        try:
            await self.broadcast_transaction(tx)
        except Exception:
            return False
        return True

    def sync(self):
        for tx in self._unsynced:
            for w in self.wallets:
                w.adb.receive_tx_callback(tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        self._unsynced.clear()

    async def next_tx(self):
        tx = await util.wait_for2(self._tx_queue.get(), timeout=10)
        return tx

    def is_connected(self):
        return True


SWAP_FUNDING_TX = "01000000000101500e9d67647481864edfb020b5c45e1c40d90f06b0130f9faed1a5149c6d26450000000000ffffffff0226080300000000002200205059c44bf57534303ab8f090f06b7bde58f5d2522440247a1ff6b41bdca9348df312c20100000000160014021d4f3b17921d790e1c022367a5bb078ce4deb402483045022100d41331089a2031396a1db8e4dec6dda9cacefe1288644b92f8e08a23325aa19b02204159230691601f7d726e4e6e0b7124d3377620f400d699a01095f0b0a09ee26a012102d60315c72c0cefd41c6d07883c20b88be3fc37aac7912f0052722a95de0de71600000000"
SWAP_CLAIM_TX = "02000000000101f9db8580febd5c0f85b6f1576c83f7739109e3a2d772743e3217e9537fea7e89000000000001000000017e05030000000000160014b113a47f3718da3fd161339a6681c150fef2cfe30347304402203d82b5b559b2e1dce6e92c5733c0c8db4a2ac32e333c8b37a0215b6e310cc52702207e3dc4599373447285e264dbbff8c86894e224d963991b25d6b6121d0322954e0120f1939b5723155713855d7ebea6e174f77d41d669269e7f138856c3de190e7a366a8201208763a914d7a62ef0270960fe23f0f351b28caadab62c21838821030bfd61153816df786036ea293edce851d3a4b9f4a1c66bdc1a17f00ffef3d6b167750334ef24b1752102fc8128f17f9e666ea281c702171ab16c1dd2a4337b71f08970f5aa10c608a93268ac00000000"

SWAPDATA = SwapData(
    is_reverse=True,
    locktime=2420532,
    onchain_amount=198694,
    lightning_amount=200000,
    redeem_script=bytes.fromhex('8201208763a914d7a62ef0270960fe23f0f351b28caadab62c21838821030bfd61153816df786036ea293edce851d3a4b9f4a1c66bdc1a17f00ffef3d6b167750334ef24b1752102fc8128f17f9e666ea281c702171ab16c1dd2a4337b71f08970f5aa10c608a93268ac'),
    preimage=bytes.fromhex('f1939b5723155713855d7ebea6e174f77d41d669269e7f138856c3de190e7a36'),
    prepay_hash=None,
    privkey=bytes.fromhex('58fd0018a9a2737d1d6b81d380df96bf0c858473a9592015508a270a7c9b1d8d'),
    lockup_address='tb1q2pvugjl4w56rqw4c7zg0q6mmmev0t5jjy3qzg7sl766phh9fxjxsrtl77t',
    claim_to_output=None,
    funding_txid='897eea7f53e917323e7472d7a2e3099173f7836c57f1b6850f5cbdfe8085dbf9',
    spending_txid=None,
    is_redeemed=False,
)

txin = PartialTxInput(
    prevout=TxOutpoint(txid=bytes.fromhex(SWAPDATA.funding_txid), out_idx=0),
)
txin._trusted_value_sats = SWAPDATA.onchain_amount
txin, locktime = SwapManager.create_claim_txin(txin=txin, swap=SWAPDATA)
SWAP_SWEEP_INFO = SweepInfo(
    txin=txin,
    our_cltv_abs=locktime,
    txout=None,
    name='swap claim',
    can_be_contested=False,
    dust_override=False,
)
anchor_chan_ctx = Transaction(
    "02000000000101d24af3b7adefff5a068f736d64842c18da7087b41ba43ab5b999c545c5f1606501000000008d0d5d8"
    "0024a010000000000002200207b95cb2555b3f8fc246d26ac38023ec8edf423d70b41dfe17efc89baa6e0cc72740003"
    "000000000022002075f8af76a5b5c4b25e4aee3a4f96a190a168bde5d9761de8d45d3e49cd6f1d82040047304402200"
    "6524eb2f467bf1eacd2116ea79a80c182eb95e18d0fa24fc5c600581ec4aa5f02206f50bdfc3577ca3bc9892eade7d8"
    "1a9b06b9a8803296fad689af9fee9375191d0147304402202112d08ffa79010b1d698ca9fb0790119a42f7b70e183a2"
    "a05dbf79c32806d3b022001cd3e3aec8c1142c8689e9e679c684ea82dcde8c86cf8e55466c743b3647b1f0147522103"
    "0551e6017a0e9dbffd468c2a08ecf8446b532f0a6d5db291eb77026f2ef3deb421034f986fd43561d52a96b19fbdd0c"
    "296f0442034d3f3f63fc394320a95750d42a852ae08572d20"
)
chan_multisig_key = lnutil.Keypair(
    privkey="4c8b2c19d6528f54a4c900d87b3d8dbf746314925d126e0abf8e2ed965a9302f",
    pubkey="034f986fd43561d52a96b19fbdd0c296f0442034d3f3f63fc394320a95750d42a8",
)
anchor_txin = sweep_ctx_anchor(ctx=anchor_chan_ctx, multisig_key=chan_multisig_key)
ANCHOR_SWEEP_INFO = SweepInfo(
    name='local_anchor',
    our_cltv_abs=None,
    txin=anchor_txin,
    txout=None,
    can_be_contested=False,
    dust_override=True,
)


OUTGOING_ADDRESS = 'tb1q7rl9cxr85962ztnsze089zs8ycv52hk43f3m9n'


def mine_tx(wallet, tx: Transaction) -> None:
    """Adds tx to the history of wallet, mined and verified."""
    wallet.adb.receive_tx_callback(tx, tx_height=1)
    tx_mined_status = wallet.adb.get_tx_height(tx.txid())
    wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))


def add_swap_funding_tx(wallet) -> None:
    """Adds the swap funding tx, mined: SWAP_SWEEP_INFO spends it."""
    wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
    mine_tx(wallet, tx)


def add_swap_sweep(wallet, **kwargs) -> SweepInfo:
    """A sweep like SWAP_SWEEP_INFO, of a mined parent of its own."""
    parent = fund(Transaction(SWAP_FUNDING_TX).outputs()[0].address, SWAP_SWEEP_INFO.txin.value_sats(), coinbase=False)
    wallet.adb.db.transactions[parent.txid()] = parent
    mine_tx(wallet, parent)
    txin = copy.deepcopy(SWAP_SWEEP_INFO.txin)
    txin.prevout = TxOutpoint(bytes.fromhex(parent.txid()), 0)
    return SWAP_SWEEP_INFO._replace(txin=txin, **kwargs)


def add_contested_sweep(wallet, **kwargs) -> SweepInfo:
    """A sweep like SWAP_SWEEP_INFO that another party can spend, of a mined parent of its own."""
    return add_swap_sweep(wallet, can_be_contested=True, **kwargs)


class TestTxBatcher(ElectrumTestCase):

    TESTNET = True

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        console_stderr_handler.setLevel(logging.DEBUG)

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.config.FEE_POLICY = 'feerate:5000'

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.network = MockNetwork(self.config)

    def create_standard_wallet_from_seed(self, seed_words, *, config=None, gap_limit=2):
        if config is None:
            config = self.config
        ks = keystore.from_seed(seed_words, passphrase='', for_multisig=False)
        return WalletIntegrityHelper.create_standard_wallet(ks, gap_limit=gap_limit, config=config)

    def _create_wallet(self):
        wallet = self.create_standard_wallet_from_seed(WALLET_DATA["seed"])
        wallet.start_network(self.network)
        wallet.txbatcher.SLEEP_INTERVAL = 0.01
        self.network.wallets.append(wallet)
        return wallet

    async def _fund_wallet(self, wallet) -> Transaction:
        """Broadcasts the funding tx, and mines it: the first input of a batch with payments is confirmed."""
        funding_tx = Transaction(WALLET_DATA["funding_tx"])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        mine_tx(wallet, funding_tx)
        return funding_tx

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_payments(self, mock_save_db):
        # output 1:     tx1(o1) ---------------
        #                                      \
        # output 2:     tx1'(o1,o2)             ----> tx2(tx1|o2)
        #
        # tx1 is broadcast, and replaced by tx1'
        # tx1 gets mined
        # txbatcher creates a new transaction tx2, child of tx1
        #
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = await self._fund_wallet(wallet)
        assert wallet.adb.get_transaction(funding_tx.txid()) is not None
        self.logger.info(f'wallet balance {wallet.get_balance()}')
        # payment 1 -> tx1(output1)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        assert output1 in tx1.outputs()
        # payment 2 -> tx2(output1, output2)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        assert wallet.adb.get_transaction(tx1_prime.txid()) is not None
        assert len(tx1_prime.outputs()) == 3
        assert output1 in tx1_prime.outputs()
        assert output2 in tx1_prime.outputs()
        # tx1 gets confirmed, tx2 gets removed
        mine_tx(wallet, tx1)
        assert wallet.adb.get_transaction(tx1.txid()) is not None
        assert wallet.adb.get_transaction(tx1_prime.txid()) is None
        # txbatcher creates tx2
        tx2 = await self.network.next_tx()
        assert output1 in tx1.outputs()
        assert output2 in tx2.outputs()
        # check that tx2 is child of tx1
        assert len(tx2.inputs()) == 1
        assert tx2.inputs()[0].prevout.txid.hex() == tx1.txid()
        # payment 3 -> tx2'(o2, o3), still child of tx1
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        tx2_prime = await self.network.next_tx()
        assert output2 in tx2_prime.outputs()
        assert output3 in tx2_prime.outputs()
        assert tx2_prime.inputs()[0].prevout.txid.hex() == tx1.txid()


    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_payments__parent_replaced_in_mempool(self, mock_save_db):
        # output 1:     tx1(o1)
        # output 2:     tx1'(o1,o2)     accepted, but the server has not told us yet
        # output 3:     tx1''(o1,o2,o3) rejected: tx1' remains our latest tx
        # next block:   tx1'''(o1,o2,o3)
        #
        # txbatcher must not pay o2 again.
        wallet = self._create_wallet()
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        # the server lags behind the mempool
        self.network.sync_delay = True
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        assert output2 in tx1_prime.outputs()
        assert wallet.adb.get_transaction(tx1.txid()) is None
        assert wallet.adb.get_transaction(tx1_prime.txid()) is not None
        self.network.default_broadcast_outcome = 'rejected'
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        await asyncio.sleep(10 * wallet.txbatcher.SLEEP_INTERVAL)
        assert self.network.broadcasts[-1] != tx1_prime.txid()
        assert wallet.adb.get_transaction(self.network.broadcasts[-1]) is None
        # the server tells us about tx1'
        self.network.default_broadcast_outcome = 'ok'
        self.network.sync_delay = False
        self.network.sync()
        assert wallet.adb.get_tx_height(tx1_prime.txid()).height() == TX_HEIGHT_UNCONFIRMED
        self.network.local_height += 1
        # txbatcher must not pay o2 again
        tx1_prime_prime = await self.network.next_tx()
        assert output2 in tx1_prime_prime.outputs()
        assert output3 in tx1_prime_prime.outputs()
        # tx1_prime_prime and tx1_prime spend the same input
        assert tx1_prime_prime.inputs()[0].prevout == tx1_prime.inputs()[0].prevout

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_sweep__broadcast_failed_but_relayed(self, mock_save_db):
        # sweep:        tx1(s)          pays nothing, has change
        # output 2:     tx1'(s,o2)      rejected by the server, but the tx was relayed
        #
        # tx1 remains our latest tx, and our next tx would conflict with tx1'.
        # Once the server tells us about tx1', we adopt it: o2 is not paid twice
        wallet = self._create_wallet()
        await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        tx1 = await self.network.next_tx()
        assert tx1.has_change()
        # the server relays the tx, but reports that it rejected it
        self.network.sync_delay = True
        self.network.broadcast_outcomes = ['rejected_but_relayed']
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        assert output2 in tx1_prime.outputs()
        await asyncio.sleep(10 * wallet.txbatcher.SLEEP_INTERVAL)
        assert self.network._tx_queue.empty()
        assert wallet.adb.get_transaction(tx1.txid()) is not None
        assert wallet.adb.get_transaction(tx1_prime.txid()) is None
        # the server tells us about tx1'
        self.network.sync_delay = False
        self.network.sync()
        self.network.local_height += 1
        await asyncio.sleep(10 * wallet.txbatcher.SLEEP_INTERVAL)
        assert wallet.adb.get_transaction(tx1.txid()) is None
        assert wallet.txbatcher.tx_batches['default']._base_tx.txid() == tx1_prime.txid()
        assert self.network._tx_queue.empty()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_sweep__broadcast_failed_but_relayed__restart(self, mock_save_db):
        # same as test_batch_sweep__broadcast_failed_but_relayed, but Electrum restarts before
        # the server tells us about tx1': o2 is paid again by a tx that conflicts with tx1'
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        # the server relays the tx, but reports that it rejected it
        self.network.sync_delay = True
        self.network.broadcast_outcomes = ['rejected_but_relayed']
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        assert output2 in tx1_prime.outputs()
        # restart: payments and sweeps are not persisted, they are added again
        batch = TxBatch(wallet, batch.storage)
        self.assertFalse(batch.is_done())
        batch.add_payment_output(output2)
        batch.add_sweep_input(SWAP_SWEEP_INFO)
        await batch.run_iteration()
        tx1_prime_prime = await self.network.next_tx()
        self.assertIn(output2, tx1_prime_prime.outputs())
        self.assertIn(SWAP_SWEEP_INFO.txin.prevout, [txin.prevout for txin in tx1_prime_prime.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_parent_change_spent_by_other_tx(self, mock_save_db):
        # tx1(o1) is mined while o2 is pending, so o2 must be paid by a child of tx1.
        # another tx, which has no change, spends the change of tx1: we wait until it is mined
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        mine_tx(wallet, tx1)
        coins = [c for c in wallet.get_utxos() if c.prevout.txid.hex() == tx1.txid()]
        other_tx = wallet.make_unsigned_transaction(
            coins=coins, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, '!')], fee_policy=FeePolicy('feerate:2000'))
        wallet.sign_transaction(other_tx, password=None)
        wallet.adb.receive_tx_callback(other_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        # other_tx is mined, and we have another coin
        mine_tx(wallet, other_tx)
        funding_tx2 = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        mine_tx(wallet, funding_tx2)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertNotIn(output1, tx2.outputs())

    async def _make_local_batch_tx(self):
        """Returns a wallet and its batch, whose tx1 pays o1 and was rejected by the server, so it is LOCAL."""
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        self.network.default_broadcast_outcome = 'rejected'
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = batch._base_tx
        self.assertEqual(TX_HEIGHT_LOCAL, wallet.adb.get_tx_height(tx1.txid()).height())
        return wallet, batch, tx1

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_rejected_replacement_keeps_base(self, mock_save_db):
        # tx1'(o1,o2) is rejected: it is not added to adb, and tx1 remains our base tx.
        # at the next block, a new replacement of tx1 is created
        wallet, batch, tx1 = await self._make_local_batch_tx()
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        tx1_prime_txid = self.network.broadcasts[-1]
        self.assertNotEqual(tx1.txid(), tx1_prime_txid)
        self.assertIsNone(wallet.adb.get_transaction(tx1_prime_txid))
        self.assertEqual(TX_HEIGHT_LOCAL, wallet.adb.get_tx_height(tx1.txid()).height())
        self.assertEqual(tx1.txid(), batch._base_tx.txid())
        n = len(self.network.broadcasts)
        await batch.run_iteration()
        self.assertEqual(n, len(self.network.broadcasts))
        # next block: tx1 is rebroadcast, and the server accepts a new replacement
        self.network.default_broadcast_outcome = 'ok'
        self.network.local_height += 1
        await batch.run_iteration()
        self.assertEqual(tx1.txid(), (await self.network.next_tx()).txid())
        tx1_prime_prime = await self.network.next_tx()
        self.assertIn(output2, tx1_prime_prime.outputs())
        self.assertEqual(tx1.inputs()[0].prevout, tx1_prime_prime.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_rejected_replacement_then_base_is_mined(self, mock_save_db):
        # tx1'(o1,o2) is rejected: tx1 remains our latest tx. tx1 gets mined: tx2(tx1|o2) pays o2
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.network.broadcast_outcomes = ['rejected']
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        self.assertIsNone(wallet.adb.get_transaction(self.network.broadcasts[-1]))
        self.assertEqual(tx1.txid(), batch._base_tx.txid())
        # tx1 gets mined
        mine_tx(wallet, tx1)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertNotIn(output1, tx2.outputs())
        self.assertIn(output2, tx2.outputs())
        self.assertIn(tx1.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_cancelled_replacement_keeps_local_base(self, mock_save_db):
        # same, but the password is not entered
        wallet, batch, tx1 = await self._make_local_batch_tx()
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        with mock.patch.object(batch, 'sign_transaction', mock.AsyncMock(return_value=None)):
            await batch.run_iteration()
        self.assertIsNotNone(wallet.adb.get_transaction(tx1.txid()))
        self.assertEqual(tx1.txid(), (await batch.find_base_tx()).txid())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_coins_reserved_while_signing(self, mock_save_db):
        # while we wait for the password, the coins of tx1 are not spendable, and tx1 is not stored
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        coins = [c.prevout for c in wallet.get_spendable_coins()]
        async def sign_transaction(tx):
            self.assertIsNone(wallet.adb.get_transaction(tx.txid()))
            spendable = [c.prevout for c in wallet.get_spendable_coins()]
            self.assertTrue(all(txin.prevout not in spendable for txin in tx.inputs()))
            return None  # the password is not entered
        with mock.patch.object(batch, 'sign_transaction', sign_transaction):
            await batch.run_iteration()
        self.assertEqual(coins, [c.prevout for c in wallet.get_spendable_coins()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_remove_payment_output(self, mock_save_db):
        # o2 is removed before tx1 is made, and is not paid
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        wallet.txbatcher.add_payment_output('default', output2)
        wallet.txbatcher.remove_payment_output('default', output2)
        await wallet.txbatcher.tx_batches['default'].run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(output1, tx1.outputs())
        self.assertNotIn(output2, tx1.outputs())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_unknown_broadcast_outcome_keeps_base(self, mock_save_db):
        # the broadcast of tx1'(o1,o2) times out, but tx1' was relayed. tx1 remains our base tx, and tx1' is ours:
        # once the server sends it to us, the next payment replaces it
        wallet = self._create_wallet()
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        self.network.sync_delay = True
        self.network.broadcast_outcomes = ['timeout']
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        await asyncio.sleep(10 * wallet.txbatcher.SLEEP_INTERVAL)
        self.assertTrue(self.network._tx_queue.empty())
        self.assertEqual(tx1.txid(), wallet.txbatcher.tx_batches['default']._base_tx.txid())
        self.assertTrue(wallet.txbatcher.is_mine(tx1_prime.txid()))
        # the server sends tx1'
        self.network.sync_delay = False
        self.network.sync()
        self.network.local_height += 1
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        tx1_prime_prime = await self.network.next_tx()
        self.assertIn(output2, tx1_prime_prime.outputs())
        self.assertIn(output3, tx1_prime_prime.outputs())
        self.assertEqual(tx1.inputs()[0].prevout, tx1_prime_prime.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_base_tx_with_children_starts_new_batch(self, mock_save_db):
        # tx1(o1) is in the mempool, and o1, paid to us, is spent by a child: replacing tx1 would evict it.
        # o2 is paid by tx2(tx1|o2) instead
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(wallet.get_receiving_address(), 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        coins = [c for c in wallet.get_spendable_coins() if c.prevout.txid.hex() == tx1.txid() and c.address == output1.address]
        child = wallet.make_unsigned_transaction(
            coins=coins, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, '!')], fee_policy=FeePolicy('feerate:2000'))
        wallet.sign_transaction(child, password=None)
        wallet.adb.receive_tx_callback(child, tx_height=TX_HEIGHT_UNCONFIRMED)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertNotIn(output1, tx2.outputs())
        self.assertIn(tx1.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])
        self.assertIsNotNone(wallet.adb.get_transaction(tx1.txid()))
        self.assertIsNotNone(wallet.adb.get_transaction(child.txid()))

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_sweep_of_forgotten_base_is_added_again(self, mock_save_db):
        # tx1 sweeps s1, and has a child. s2 is added: the batch forgets tx1, and tx2 sweeps s2.
        # lnwatcher adds s1 again, and it is not swept while tx1 is in the mempool.
        # tx1 and its child leave the mempool: s1 is swept again
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        s1, s2 = SWAP_SWEEP_INFO, add_swap_sweep(wallet)
        wallet.txbatcher.add_sweep_input('default', s1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        coins = [c for c in wallet.get_utxos() if c.prevout.txid.hex() == tx1.txid()]
        child = wallet.make_unsigned_transaction(
            coins=coins, outputs=[PartialTxOutput.from_address_and_value(wallet.get_receiving_address(), '!')],
            fee_policy=FeePolicy('feerate:2000'))
        wallet.sign_transaction(child, password=None)
        wallet.adb.receive_tx_callback(child, tx_height=TX_HEIGHT_UNCONFIRMED)
        wallet.txbatcher.add_sweep_input('default', s2)
        await batch.run_iteration()
        self.assertEqual([], batch._batch_txids)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual([s2.txin.prevout], [txin.prevout for txin in tx2.inputs()])
        wallet.txbatcher.add_sweep_input('default', s1)
        self.assertIn(s1.txin.prevout, batch.batch_inputs)
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        # what receive_history_callback does when the server drops a tx
        wallet.adb.unconfirmed_tx.pop(tx1.txid())
        wallet.adb.unconfirmed_tx.pop(child.txid())
        wallet.adb.invalidate_cache()
        await batch.run_iteration()
        tx3 = await self.network.next_tx()
        self.assertIn(s1.txin.prevout, [txin.prevout for txin in tx3.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_base_tx_children_seen_after_rejected_replacement(self, mock_save_db):
        # tx1 pays o1 to an address we watch, and C spends o1, but adb does not know C yet.
        # tx1', which adds o2, is rejected because of C: tx1 remains our latest tx. When the server
        # reports C, a new batch chained to tx1 pays o2
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(wallet.get_receiving_address(), 50_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        # C, in the mempool of the server
        prevout = TxOutpoint(bytes.fromhex(tx1.txid()), tx1.outputs().index(output1))
        coins = [c for c in wallet.get_utxos() if c.prevout == prevout]
        child = wallet.make_unsigned_transaction(
            coins=coins, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)], fee_policy=batch.fee_policy)
        wallet.sign_transaction(child, password=None)
        child = Transaction(child.serialize())
        self.network.default_broadcast_outcome = 'rejected'
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        self.assertIsNone(wallet.adb.get_transaction(self.network.broadcasts[-1]))
        self.assertIsNotNone(wallet.adb.get_transaction(tx1.txid()))
        # the server reports C
        self.network.default_broadcast_outcome = 'ok'
        wallet.adb.receive_tx_callback(child, tx_height=TX_HEIGHT_UNCONFIRMED)
        await batch.run_iteration()
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertNotIn(output1, tx2.outputs())
        self.assertIn(tx1.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_new_batch_chained_after_restart(self, mock_save_db):
        # tx1(o1) has a child, so o2 starts a new batch chained to tx1. Electrum restarts before tx2
        # is created, and o2 is added again: tx2 must still spend the change of tx1
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(wallet.get_receiving_address(), 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        coins = [c for c in wallet.get_spendable_coins() if c.prevout.txid.hex() == tx1.txid() and c.address == output1.address]
        child = wallet.make_unsigned_transaction(
            coins=coins, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, '!')], fee_policy=FeePolicy('feerate:2000'))
        wallet.sign_transaction(child, password=None)
        wallet.adb.receive_tx_callback(child, tx_height=TX_HEIGHT_UNCONFIRMED)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        # restart: payments are not persisted, o2 is added again
        batch = TxBatch(wallet, batch.storage)
        self.assertFalse(batch.is_done())
        batch.add_payment_output(output2)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertEqual(tx1.txid(), tx2.inputs()[0].prevout.txid.hex())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_local_ancestors_are_rebroadcast(self, mock_save_db):
        # tx1 has a child, so tx2 is chained to tx1. tx2 has a child, so tx3 is chained to tx2.
        # tx1, tx2 and tx3 drop out of the mempool: they are rebroadcast, parents first
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        addr1, addr2 = wallet.get_receiving_addresses()[0:2]

        def spend_output(tx, address):
            coins = [c for c in wallet.get_spendable_coins() if c.prevout.txid.hex() == tx.txid() and c.address == address]
            child = wallet.make_unsigned_transaction(
                coins=coins, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, '!')], fee_policy=FeePolicy('feerate:2000'))
            wallet.sign_transaction(child, password=None)
            wallet.adb.receive_tx_callback(child, tx_height=TX_HEIGHT_UNCONFIRMED)

        wallet.txbatcher.add_payment_output('default', PartialTxOutput.from_address_and_value(addr1, 10_000))
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        spend_output(tx1, addr1)
        wallet.txbatcher.add_payment_output('default', PartialTxOutput.from_address_and_value(addr2, 20_000))
        await batch.run_iteration()
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(tx1.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])
        spend_output(tx2, addr2)
        wallet.txbatcher.add_payment_output('default', PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000))
        await batch.run_iteration()
        await batch.run_iteration()
        tx3 = await self.network.next_tx()
        self.assertIn(tx2.txid(), [txin.prevout.txid.hex() for txin in tx3.inputs()])
        # tx1, tx2 and tx3 drop out of the mempool
        for tx in [tx1, tx2, tx3]:
            wallet.adb.unconfirmed_tx.pop(tx.txid())
        wallet.adb.invalidate_cache()
        n = len(self.network.broadcasts)
        self.network.local_height += 1
        await batch.run_iteration()
        self.assertEqual([tx1.txid(), tx2.txid(), tx3.txid()], self.network.broadcasts[n:])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_displaced_by_predecessor(self, mock_save_db):
        # the server accepts tx1'(o1,o2), but sends us tx1 again, which displaces tx1'.
        # the next tx is built on tx1, and conflicts with tx1'
        wallet = self._create_wallet()
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        self.network.sync_delay = True
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        wallet.adb.receive_tx_callback(tx1, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(wallet.adb.get_transaction(tx1_prime.txid()))
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertIn(output3, tx2.outputs())
        self.assertEqual(tx1.inputs()[0].prevout, tx2.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_of_tx_reported_as_mined(self, mock_save_db):
        # tx1 is reported as mined, but not verified yet: tx1'(o1,o2) is rejected, it is not added to adb,
        # and it is not tried again in this block. once tx1 is confirmed, tx2(tx1|o2) pays o2
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        wallet.adb.add_unverified_or_unconfirmed_tx(tx1.txid(), self.network.local_height)
        self.network.default_broadcast_outcome = 'rejected'
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        self.assertIsNotNone(wallet.adb.get_transaction(tx1.txid()))
        self.assertIsNone(wallet.adb.get_transaction(self.network.broadcasts[-1]))
        n = len(self.network.broadcasts)
        await batch.run_iteration()
        self.assertEqual(n, len(self.network.broadcasts))
        tx_mined_status = wallet.adb.get_tx_height(tx1.txid())
        wallet.adb.add_verified_tx(tx1.txid(), dataclasses.replace(tx_mined_status, conf=1))
        self.network.default_broadcast_outcome = 'ok'
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertNotIn(output1, tx2.outputs())
        self.assertIn(output2, tx2.outputs())
        self.assertIn(tx1.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_local_tx_is_rebroadcast_once_per_block(self, mock_save_db):
        wallet, batch, tx1 = await self._make_local_batch_tx()
        n = len(self.network.broadcasts)
        for i in range(3):
            await batch.run_iteration()
        self.assertEqual(n, len(self.network.broadcasts))
        self.network.local_height += 1
        await batch.run_iteration()
        self.assertEqual([tx1.txid()], self.network.broadcasts[n:])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_rejected_fee_bump_keeps_base(self, mock_save_db):
        # fees rise, and the fee bump of tx1 is rejected: tx1 remains our latest tx.
        # at the next block, a new fee bump is created, with the current fee estimate
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        wallet.config.FEE_POLICY = 'feerate:10000'
        self.network.broadcast_outcomes = ['rejected']
        await batch.run_iteration()
        tx1_prime_txid = self.network.broadcasts[-1]
        self.assertNotEqual(tx1.txid(), tx1_prime_txid)
        self.assertIsNotNone(wallet.adb.get_transaction(tx1.txid()))
        self.assertIsNone(wallet.adb.get_transaction(tx1_prime_txid))
        n = len(self.network.broadcasts)
        await batch.run_iteration()
        self.assertEqual(n, len(self.network.broadcasts))
        # next block
        wallet.config.FEE_POLICY = 'feerate:20000'
        self.network.local_height += 1
        await batch.run_iteration()
        tx1_prime_prime = await self.network.next_tx()
        self.assertNotEqual(tx1_prime_txid, tx1_prime_prime.txid())
        self.assertIn(output1, tx1_prime_prime.outputs())
        self.assertEqual(tx1.inputs()[0].prevout, tx1_prime_prime.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_build_exception_keeps_batch(self, mock_save_db):
        # an exception while creating a tx neither drops the batch nor its base tx:
        # the tx is created again at the next block
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        with mock.patch.object(batch, 'create_next_transaction', side_effect=Exception('test')):
            await batch.run_iteration()
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        self.network.local_height += 1
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(output1, tx1.outputs())
        # with a base tx
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        with mock.patch.object(batch, 'create_next_transaction', side_effect=Exception('test')):
            await batch.run_iteration()
        self.assertEqual([tx1.txid()], batch._batch_txids)
        self.network.local_height += 1
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertIn(output2, tx1_prime.outputs())
        self.assertEqual(tx1.inputs()[0].prevout, tx1_prime.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_future_tx_failure_does_not_block_ready_outputs(self, mock_save_db):
        # add_future_tx, which only creates a tx for display, raises for a sweep that is not ready yet
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        later_sweep = SWAP_SWEEP_INFO._replace(our_cltv_abs=self.network.local_height + 100)
        wallet.txbatcher.add_sweep_input('default', later_sweep)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        with mock.patch.object(wallet, 'add_future_tx', side_effect=util.NotEnoughFunds()):
            await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(output1, tx1.outputs())
        self.assertNotIn(later_sweep.txin.prevout, [txin.prevout for txin in tx1.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_restart_before_sweep_is_added_again(self, mock_save_db):
        # after a restart, the sweep info of the input of tx1 is unknown until the caller adds it again:
        # tx1 must not be replaced before that, as we could not sign its input
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        # restart, and fees rise
        batch = TxBatch(wallet, batch.storage)
        wallet.txbatcher.tx_batches['default'] = batch
        wallet.config.FEE_POLICY = 'feerate:10000'
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        # the caller adds the sweep again
        batch.add_sweep_input(SWAP_SWEEP_INFO)
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertNotEqual(tx1.txid(), tx1_prime.txid())
        self.assertEqual(tx1.inputs()[0].prevout, tx1_prime.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_restart_input_of_base_that_became_dust_is_added_again(self, mock_save_db):
        # after a restart, fees rose so much that the input of tx1 is dust on its own: the caller adds it
        # again anyway, as we need it to sign a replacement of tx1, here one that adds a payment
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        mine_tx(wallet, fund(wallet.get_receiving_address(), 1_000_000, coinbase=False))
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        batch = TxBatch(wallet, batch.storage)
        wallet.txbatcher.tx_batches['default'] = batch
        wallet.config.FEE_POLICY = f'feerate:{SWAP_SWEEP_INFO.txin.value_sats() * 1000 // 130}'  # its fee alone exceeds its value
        self.assertTrue(batch.is_dust(SWAP_SWEEP_INFO))
        batch.add_sweep_input(SWAP_SWEEP_INFO)
        wallet.txbatcher.add_payment_output('default', PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000))
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertNotEqual(tx1.txid(), tx1_prime.txid())
        self.assertIn(SWAP_SWEEP_INFO.txin.prevout, [txin.prevout for txin in tx1_prime.inputs()])

    async def _make_replacement_without_change(self):
        """tx1(s,c,o1,o2) is replaced by F(s,c,o1), which we did not create and which has no change.
        Returns the wallet, its batch, tx1, F, o1 and o2. The batch is driven manually."""
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        funding_tx = await self._fund_wallet(wallet)
        # a smaller confirmed coin, to pay o2 once F is mined
        funding_tx2 = fund(wallet.get_receiving_address(), 30_000, coinbase=False)
        mine_tx(wallet, funding_tx2)
        add_swap_funding_tx(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        wallet.txbatcher.add_payment_output('default', output1)
        wallet.txbatcher.add_payment_output('default', output2)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        assert output1 in tx1.outputs() and output2 in tx1.outputs() and tx1.has_change()
        assert batch.storage['prevout'].split(':')[0] == funding_tx.txid()
        # F: same inputs as tx1, only o1, validly signed
        replacement = copy.deepcopy(tx1)
        replacement._outputs = [output1]
        replacement.remove_signatures()
        replacement.invalidate_ser_cache()
        wallet.sign_transaction(replacement, password=None)
        replacement = Transaction(replacement.serialize())
        spent = [wallet.adb.get_transaction(txin.prevout.txid.hex()).outputs()[txin.prevout.out_idx] for txin in replacement.inputs()]
        verify_transaction(replacement, spent)
        wallet.adb.receive_tx_callback(replacement, tx_height=TX_HEIGHT_UNCONFIRMED)
        assert wallet.adb.get_transaction(tx1.txid()) is None
        return wallet, batch, tx1, replacement, output1, output2

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch__replacement_without_change_waits_until_mined(self, mock_save_db):
        # tx1 might still get mined: txbatcher must not pay o2 with a tx that does not conflict with tx1.
        wallet, batch, tx1, replacement, output1, output2 = await self._make_replacement_without_change()
        # F is not mined, so we must wait
        await batch.run_iteration()
        assert self.network._tx_queue.empty()
        # F gets mined: tx1 can no longer be mined
        mine_tx(wallet, replacement)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        assert output1 not in tx2.outputs()
        assert output2 in tx2.outputs()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch__replacement_without_change_waits_after_restart(self, mock_save_db):
        # same, but Electrum restarts, and the batch runs before o2 is added again: it must still wait
        wallet, batch, tx1, replacement, output1, output2 = await self._make_replacement_without_change()
        batch = TxBatch(wallet, batch.storage)
        await batch.run_iteration()
        batch.add_payment_output(output2)
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        # F gets mined
        mine_tx(wallet, replacement)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertNotIn(output1, tx2.outputs())
        self.assertIn(output2, tx2.outputs())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch__replacement_without_change_becomes_local(self, mock_save_db):
        # the server drops F, which becomes LOCAL: it is removed from adb, and the next tx spends s again
        wallet, batch, tx1, replacement, output1, output2 = await self._make_replacement_without_change()
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        # what receive_history_callback does when the server drops a tx
        wallet.adb.unconfirmed_tx.pop(replacement.txid())
        wallet.adb.invalidate_cache()
        self.assertEqual(TX_HEIGHT_LOCAL, wallet.adb.get_tx_height(replacement.txid()).height())
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIsNone(wallet.adb.get_transaction(replacement.txid()))
        self.assertIn(output1, tx2.outputs())
        self.assertIn(output2, tx2.outputs())
        self.assertIn(SWAP_SWEEP_INFO.txin.prevout, [txin.prevout for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch__base_vanished_next_tx_spends_first_input(self, mock_save_db):
        # tx1 = [c, u] pays o1: c is confirmed, u was received unconfirmed. The sender of u replaces the tx
        # that created it, which evicts tx1, and may restore it later: the next tx paying o1 must spend c
        wallet = self._create_wallet()
        funding_tx = await self._fund_wallet(wallet)
        confirmed_balance = sum(c.value_sats() for c in wallet.get_spendable_coins())
        funding_tx2 = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        wallet.adb.receive_tx_callback(funding_tx2, tx_height=TX_HEIGHT_UNCONFIRMED)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, confirmed_balance + 50_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        prevout = tx1.inputs()[0].prevout
        self.assertEqual(funding_tx.txid(), prevout.txid.hex())
        self.assertIn(funding_tx2.txid(), [txin.prevout.txid.hex() for txin in tx1.inputs()])
        # the sender of u replaces funding_tx2
        funding_tx2_replacement = make_tx(funding_tx2.inputs(), [(wallet.get_receiving_addresses()[1], 199_000)])
        wallet.adb.receive_tx_callback(funding_tx2_replacement, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(wallet.adb.get_transaction(tx1.txid()))
        # the next tx paying o1 conflicts with tx1
        tx2 = await self.network.next_tx()
        self.assertIn(output1, tx2.outputs())
        self.assertEqual(prevout, tx2.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_payment_waits_for_a_confirmed_coin(self, mock_save_db):
        # the only coin of the wallet was received unconfirmed: o1 is paid once that coin is mined
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        funding_tx = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        mine_tx(wallet, funding_tx)
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(output1, tx1.outputs())
        self.assertEqual(funding_tx.txid(), tx1.inputs()[0].prevout.txid.hex())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_rbf_batching__cannot_batch_as_would_need_to_use_ismine_outputs_of_basetx(self, mock_save_db):
        """Wallet history contains unconf tx1 that spends all its coins to two ismine outputs,
        one 'recv' address (20k sats) and one 'change' (80k sats).
        The user tries to create tx2, that pays an invoice for 90k sats.
        The tx batcher fails  to batch, and should create a child transaction
        """
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = await self._fund_wallet(wallet)
        assert wallet.adb.get_transaction(funding_tx.txid()) is not None
        self.logger.info(f'wallet balance1 {wallet.get_balance()}')

        # to_self_payment tx1
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        assert len(tx1.outputs()) == 2
        assert output1 in tx1.outputs()

        # outgoing payment tx2
        output2 = PartialTxOutput.from_address_and_value("tb1qkfn0fude7z789uys2u7sf80kd4805zpvs3na0h", 90_000)
        wallet.txbatcher.add_payment_output('default', output2)
        # before tx1 gets confirmed, txbatch.create_transaction will raise notenoughfunds
        await asyncio.sleep(wallet.txbatcher.SLEEP_INTERVAL)

        # tx1 gets confirmed
        mine_tx(wallet, tx1)

        tx2 = await self.network.next_tx()
        assert len(tx2.outputs()) == 2
        assert output2 in tx2.outputs()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_of_base_tx_with_outputs_not_in_batch(self, mock_save_db):
        """We follow a replacement of the base tx only if all its outputs are ours or in the batch,
        otherwise our next replacement would pay its other outputs too.
        """
        wallet = self._create_wallet()
        # fund wallet
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        batch = wallet.txbatcher.tx_batches['default']

        # tx1 is replaced by a fee bump: it becomes the base tx
        tx1_bumped = wallet.make_unsigned_transaction(outputs=[], fee_policy=FeePolicy('feerate:10000'), base_tx=tx1)
        wallet.sign_transaction(tx1_bumped, password=None)
        wallet.adb.receive_tx_callback(tx1_bumped, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertEqual(tx1_bumped.txid(), (await batch.find_base_tx()).txid())

        # tx1_bumped is replaced by a tx that also pays someone else: we start a new batch
        output_other = PartialTxOutput.from_address_and_value('tb1qkfn0fude7z789uys2u7sf80kd4805zpvs3na0h', 30_000)
        tx1_other = wallet.make_unsigned_transaction(outputs=[output_other], fee_policy=FeePolicy('feerate:20000'), base_tx=tx1_bumped)
        wallet.sign_transaction(tx1_other, password=None)
        wallet.adb.receive_tx_callback(tx1_other, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(await batch.find_base_tx())

        # a confirmed coin, for the first input of the next tx: the change of tx1_other is not confirmed
        funding_tx2 = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        mine_tx(wallet, funding_tx2)
        # the next payment does not replace tx1_other, so output_other is not paid by us,
        # and output1, paid by tx1_other, is not paid again
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertNotIn(output_other, tx2.outputs())
        self.assertNotIn(output1, tx2.outputs())
        self.assertIsNotNone(wallet.adb.get_transaction(tx1_other.txid()))

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_of_base_tx_with_txout_of_sweep_input(self, mock_save_db):
        """The txout of a sweep input is a batch output of a replacement only if it spends that input."""
        wallet = self._create_wallet()
        # fund wallet
        await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        # a sweep input paired with an output, like a first-stage htlc tx
        sweep_txout = PartialTxOutput.from_address_and_value('tb1qy6xmdj96v5dzt3j08hgc05yk3kltqsnmw4r6ry', SWAPDATA.onchain_amount)
        sweep_info = SWAP_SWEEP_INFO._replace(txout=sweep_txout)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        tx1 = await self.network.next_tx()
        self.assertIn(sweep_txout, tx1.outputs())
        batch = wallet.txbatcher.tx_batches['default']

        # without the sweep input, the txout is not a batch output
        tx1_without_sweep = PartialTransaction.from_io(
            [txin for txin in tx1.inputs() if txin.prevout != sweep_info.txin.prevout], tx1.outputs())
        self.assertFalse(batch.has_only_batch_outputs(tx1_without_sweep))

        # tx1 is replaced by a fee bump that spends the sweep input: it becomes the base tx
        tx1_bumped = wallet.make_unsigned_transaction(outputs=[], fee_policy=FeePolicy('feerate:10000'), base_tx=tx1)
        wallet.sign_transaction(tx1_bumped, password=None)
        wallet.adb.receive_tx_callback(tx1_bumped, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertEqual(tx1_bumped.txid(), (await batch.find_base_tx()).txid())


    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_sweeps_are_batched_until_they_can_be_timed_out(self, mock_save_db):
        # the other party can only time out s1 and s2, later: they are swept together.
        # it can time out s3 now, and spend s4 at any time: they have a batch each
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        height = self.network.local_height
        s1, s2, s3, s4 = [add_contested_sweep(wallet, their_cltv_abs=h) for h in (height + 1, height + 2, height, 0)]
        for sweep_info in (s1, s2, s3, s4):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        self.assertEqual(['default_contested', s3.txin.prevout.to_str(), s4.txin.prevout.to_str()], list(wallet.txbatcher.tx_batches))
        await wallet.txbatcher.tx_batches['default_contested'].run_iteration()
        tx1 = await self.network.next_tx()
        self.assertEqual([s1.txin.prevout, s2.txin.prevout], [txin.prevout for txin in tx1.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_pairs_are_batched_by_locktime(self, mock_save_db):
        # an htlc tx is signed with its locktime: p1 and p3 are swept together, p2 apart
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batches manually
        await self._fund_wallet(wallet)
        mine_tx(wallet, fund(wallet.get_receiving_address(), 1_000_000, coinbase=False))  # a coin for each batch
        height = self.network.local_height
        txout = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, SWAP_SWEEP_INFO.txin.value_sats())
        p1, p2, p3 = [add_contested_sweep(wallet, txout=txout, our_cltv_abs=h, their_cltv_abs=height + 100) for h in (height - 1, height, height - 1)]
        for sweep_info in (p1, p2, p3):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        self.assertEqual({f'default_contested_{height - 1}', f'default_contested_{height}'}, set(wallet.txbatcher.tx_batches))
        for locktime, pairs in [(height - 1, [p1, p3]), (height, [p2])]:
            await wallet.txbatcher.tx_batches[f'default_contested_{locktime}'].run_iteration()
            tx = await self.network.next_tx()
            self.assertEqual(locktime, tx.locktime)
            self.assertEqual([p.txin.prevout for p in pairs], [txin.prevout for txin in tx.inputs()][:len(pairs)])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_batch_sweeps_the_others_without_waiting(self, mock_save_db):
        # tx1 sweeps s1 and s2, and the other party times out s1, its first input: tx2 sweeps s2 at once
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        height = self.network.local_height
        s1, s2 = [add_contested_sweep(wallet, their_cltv_abs=h) for h in (height + 1, height + 100)]
        for sweep_info in (s1, s2):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default_contested']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertEqual(s1.txin.prevout.to_str(), batch.storage['prevout'])
        self.network.local_height += 1
        their_txin = TxInput(prevout=s1.txin.prevout, script_sig=b'', witness=construct_witness([b'theirs']))
        their_tx = make_tx([their_txin], [(wallet.get_receiving_address(), s1.txin.value_sats() - 1000)])  # related, so that adb stores it
        wallet.adb.receive_tx_callback(their_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(wallet.adb.get_transaction(tx1.txid()))
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual([s2.txin.prevout], [txin.prevout for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_sweep_is_dropped_once_it_can_be_timed_out(self, mock_save_db):
        # tx1 sweeps s1 and s2. at the next block, the other party can time out s1, and evicts tx1 with a tx that
        # we do not see: tx1 is not broadcast again, tx2 sweeps s2 without s1, and s1 gets a batch of its own
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batches manually
        await self._fund_wallet(wallet)
        height = self.network.local_height
        s1, s2 = [add_contested_sweep(wallet, their_cltv_abs=h) for h in (height + 1, height + 100)]
        for sweep_info in (s1, s2):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default_contested']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertEqual([s1.txin.prevout, s2.txin.prevout], [txin.prevout for txin in tx1.inputs()])
        self.network.local_height += 1
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())  # tx1 is in the mempool
        # what receive_history_callback does when the server drops a tx
        wallet.adb.unconfirmed_tx.pop(tx1.txid())
        wallet.adb.invalidate_cache()
        n = len(self.network.broadcasts)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual([tx2.txid()], self.network.broadcasts[n:])
        self.assertEqual([s2.txin.prevout], [txin.prevout for txin in tx2.inputs()])
        # s1 is added again
        wallet.txbatcher.add_sweep_input('default', s1)
        await wallet.txbatcher.tx_batches[s1.txin.prevout.to_str()].run_iteration()
        tx3 = await self.network.next_tx()
        self.assertEqual([s1.txin.prevout], [txin.prevout for txin in tx3.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_replacement_is_kept_until_the_server_reports_it(self, mock_save_db):
        # the other party can time out s1, which tx1 sweeps with s2. fees rise: the replacement of tx1 is local
        # until the server reports it. it is broadcast again, and it is not removed
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        height = self.network.local_height
        s1, s2 = [add_contested_sweep(wallet, their_cltv_abs=h) for h in (height + 1, height + 100)]
        for sweep_info in (s1, s2):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default_contested']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.network.local_height += 1
        self.network.sync_delay = True
        wallet.config.FEE_POLICY = 'feerate:20000'
        await batch.run_iteration()
        tx1_bumped = await self.network.next_tx()
        self.assertEqual([txin.prevout for txin in tx1.inputs()], [txin.prevout for txin in tx1_bumped.inputs()])
        self.assertEqual(TX_HEIGHT_LOCAL, wallet.adb.get_tx_height(tx1_bumped.txid()).height())
        n = len(self.network.broadcasts)
        await batch.run_iteration()
        self.assertEqual([tx1_bumped.txid()], self.network.broadcasts[n:])
        self.assertIsNotNone(wallet.adb.get_transaction(tx1_bumped.txid()))

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_batch_forgets_a_dropped_prevout(self, mock_save_db):
        # tx1 sweeps s1, its _prevout, and s2. the other party can time out both, and its spend of s2 evicts tx1:
        # s1 is dropped, and the batch must not take the tx that sweeps it apart for its own
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batches manually
        await self._fund_wallet(wallet)
        height = self.network.local_height
        s1, s2 = [add_contested_sweep(wallet, their_cltv_abs=height + 1) for _ in range(2)]
        for sweep_info in (s1, s2):
            wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default_contested']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertEqual(s1.txin.prevout.to_str(), batch.storage['prevout'])
        self.network.local_height += 1
        their_txin = TxInput(prevout=s2.txin.prevout, script_sig=b'', witness=construct_witness([b'theirs']))
        their_tx = make_tx([their_txin], [(wallet.get_receiving_address(), s2.txin.value_sats() - 1000)])  # related, so that adb stores it
        wallet.adb.receive_tx_callback(their_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        wallet.txbatcher.add_sweep_input('default', s1)
        await wallet.txbatcher.tx_batches[s1.txin.prevout.to_str()].run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual([s1.txin.prevout], [txin.prevout for txin in tx2.inputs()])
        self.assertIsNone(await batch.find_base_tx())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_sweep_is_funded_by_a_confirmed_coin(self, mock_save_db):
        # s needs a coin of ours: it waits for a confirmed one, which becomes _prevout. the other party
        # spends s, and its tx vanishes later: tx2 sweeps s again, and spends that coin again
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        unconfirmed_tx = fund(wallet.get_receiving_address(), 1_000_000, coinbase=False)
        wallet.adb.receive_tx_callback(unconfirmed_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        txout = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, SWAP_SWEEP_INFO.txin.value_sats())
        s = add_contested_sweep(wallet, txout=txout)
        wallet.txbatcher.add_sweep_input('default', s)
        batch, = wallet.txbatcher.tx_batches.values()
        await batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        funding_tx = await self._fund_wallet(wallet)
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        coin = next(txin.prevout for txin in tx1.inputs() if txin.prevout.txid.hex() == funding_tx.txid())
        self.assertEqual(coin.to_str(), batch.storage['prevout'])
        their_txin = TxInput(prevout=s.txin.prevout, script_sig=b'', witness=construct_witness([b'theirs']))
        their_tx = make_tx([their_txin], [(wallet.get_receiving_address(), s.txin.value_sats() - 1000)])  # related, so that adb stores it
        wallet.adb.receive_tx_callback(their_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(wallet.adb.get_transaction(tx1.txid()))
        wallet.adb.remove_transaction(their_tx.txid())
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual([s.txin.prevout, coin], [txin.prevout for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_contested_batch_ends_when_their_spend_is_mined(self, mock_save_db):
        # tx1 sweeps s with our coin, _prevout. the other party's spend of s is mined, while we run or after a restart:
        # tx1 is gone, nothing spends _prevout, nothing is left to sweep, and the batch ends
        for restart in (False, True):
            with self.subTest(restart=restart):
                wallet = self._create_wallet()
                wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
                await self._fund_wallet(wallet)
                txout = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, SWAP_SWEEP_INFO.txin.value_sats())
                s = add_contested_sweep(wallet, txout=txout)
                wallet.txbatcher.add_sweep_input('default', s)
                (key, batch), = wallet.txbatcher.tx_batches.items()
                await batch.run_iteration()
                tx1 = await self.network.next_tx()
                if restart:
                    batch = TxBatcher(wallet).tx_batches[key]  # the sweep is resolved: it is not added again
                their_txin = TxInput(prevout=s.txin.prevout, script_sig=b'', witness=construct_witness([b'theirs']))
                their_tx = make_tx([their_txin], [(wallet.get_receiving_address(), s.txin.value_sats() - 1000)])  # related, so that adb stores it
                mine_tx(wallet, their_tx)
                self.assertIsNone(wallet.adb.get_transaction(tx1.txid()))
                for _ in range(2):
                    await batch.run_iteration()
                self.assertTrue(batch.is_done())
                self.assertTrue(self.network._tx_queue.empty())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_unconfirmed_change_of_contested_sweep_is_not_spendable(self, mock_save_db):
        # tx1 sweeps s. o needs its change, and waits: tx1 has no child, and is replaced when fees rise.
        # once the replacement is mined, tx2 pays o with its change
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batches manually
        await self._fund_wallet(wallet)
        confirmed_balance = sum(c.value_sats() for c in wallet.get_spendable_coins())
        s = add_contested_sweep(wallet)
        wallet.txbatcher.add_sweep_input('default', s)
        batch, = wallet.txbatcher.tx_batches.values()
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        output = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, confirmed_balance + 10_000)
        wallet.txbatcher.add_payment_output('default', output)
        payment_batch = wallet.txbatcher.tx_batches['default']
        await payment_batch.run_iteration()
        self.assertTrue(self.network._tx_queue.empty())
        wallet.config.FEE_POLICY = 'feerate:20000'
        await batch.run_iteration()
        tx1_bumped = await self.network.next_tx()
        self.assertEqual([s.txin.prevout], [txin.prevout for txin in tx1_bumped.inputs()])
        self.assertGreater(tx1_bumped.get_fee(), tx1.get_fee())
        mine_tx(wallet, tx1_bumped)
        await payment_batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertIn(output, tx2.outputs())
        self.assertIn(tx1_bumped.txid(), [txin.prevout.txid.hex() for txin in tx2.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_payment_batch_does_not_end_before_its_payments_are_added_again(self, mock_save_db):
        # tx1 = [c, u] pays o1, and u vanishes with tx1. payments are not persisted: after a restart, the batch has
        # none until o1 is added again, and must not end meanwhile, so that the tx paying o1 again conflicts with tx1
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        confirmed_balance = sum(c.value_sats() for c in wallet.get_spendable_coins())
        funding_tx2 = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        wallet.adb.receive_tx_callback(funding_tx2, tx_height=TX_HEIGHT_UNCONFIRMED)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, confirmed_balance + 50_000)
        wallet.txbatcher.add_payment_output('default', output1)
        await wallet.txbatcher.tx_batches['default'].run_iteration()
        tx1 = await self.network.next_tx()
        prevout = tx1.inputs()[0].prevout
        funding_tx2_replacement = make_tx(funding_tx2.inputs(), [(wallet.get_receiving_addresses()[1], 199_000)])
        wallet.adb.receive_tx_callback(funding_tx2_replacement, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(wallet.adb.get_transaction(tx1.txid()))
        batch = TxBatcher(wallet).tx_batches['default']
        await batch.run_iteration()
        self.assertFalse(batch.is_done())
        batch.add_payment_output(output1)
        await batch.run_iteration()
        tx2 = await self.network.next_tx()
        self.assertEqual(prevout, tx2.inputs()[0].prevout)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_txin_txout_pairs_are_aligned(self, mock_save_db):
        # tx1 pays o1 and o2. Its replacement adds a sweep input paired with an output, signed with
        # SIGHASH_SINGLE: they are put first, at the same index, and the first input of tx1 is still _prevout
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        funding_tx = await self._fund_wallet(wallet)
        add_swap_funding_tx(wallet)
        for value in (10_000, 20_000):
            wallet.txbatcher.add_payment_output('default', PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, value))
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        first = tx1.inputs()[0].prevout
        self.assertEqual(funding_tx.txid(), first.txid.hex())
        sweep_txout = PartialTxOutput.from_address_and_value('tb1qy6xmdj96v5dzt3j08hgc05yk3kltqsnmw4r6ry', SWAPDATA.onchain_amount)
        sweep_info = SWAP_SWEEP_INFO._replace(txout=sweep_txout)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertEqual(sweep_info.txin.prevout, tx1_prime.inputs()[0].prevout)
        self.assertEqual(sweep_txout, tx1_prime.outputs()[0])
        self.assertIn(first, [txin.prevout for txin in tx1_prime.inputs()])
        self.assertEqual(first.to_str(), batch.storage['prevout'])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_sweep_from_submarine_swap(self, mock_save_db):
        self.maxDiff = None
        # create wallet
        wallet = self._create_wallet()
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        tx = await self.network.next_tx()
        txid = tx.txid()
        self.assertEqual(SWAP_CLAIM_TX, str(tx))
        # add a new payment, reusing the same input
        # this tests that txin.make_witness() can be called more than once
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        new_tx = await self.network.next_tx()
        # check that we batched with previous tx
        assert new_tx.inputs()[0].prevout == tx.inputs()[0].prevout == txin.prevout
        assert output1 in new_tx.outputs()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_sweep_with_use_change_disabled(self, mock_save_db):
        """A sweep tx has no txo of its own, so it needs a change output, even if the
        'use_change' option is disabled. Also, the change of a batch must never be sent
        back to the address of a sweep input, as that address is not ismine.
        """
        wallet = self._create_wallet()
        wallet.use_change = False
        add_swap_funding_tx(wallet)
        # sweep-only batch: the swept funds end up in the (forced) change output
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        tx = await self.network.next_tx()
        self.assertEqual(1, len(tx.outputs()))
        self.assertTrue(wallet.is_mine(tx.outputs()[0].address))
        # add a payment to the batch. the batch now has a txo, but the change still must
        # not be sent to the address of the sweep input
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        new_tx = await self.network.next_tx()
        self.assertIn(output1, new_tx.outputs())
        self.assertEqual(2, len(new_tx.outputs()))
        for txout in new_tx.outputs():
            if txout == output1:
                continue
            self.assertTrue(wallet.is_mine(txout.address), f'change sent to {txout.address}')

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_dust_change_gets_another_input(self, mock_save_db):
        # the change of tx1'(o1,o2) would be dust, and would be dropped: tx1' spends one more coin,
        # so that it has change, and a new batch can be chained to it
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        batch = wallet.txbatcher.tx_batches['default']
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        funding_tx2 = fund(wallet.get_receiving_address(), 200_000, coinbase=False)
        mine_tx(wallet, funding_tx2)
        # o2 leaves a change of 100 sat in tx1'
        trial = wallet.make_unsigned_transaction(
            coins=[], fee_policy=batch.fee_policy, base_tx=tx1, outputs=[PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 1_000)],
            BIP69_sort=False, merge_duplicate_outputs=False)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 1_000 + trial.get_change_outputs()[0].value - 100)
        wallet.txbatcher.add_payment_output('default', output2)
        await batch.run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertIn(output2, tx1_prime.outputs())
        self.assertIn(funding_tx2.txid(), [txin.prevout.txid.hex() for txin in tx1_prime.inputs()])
        self.assertTrue(tx1_prime.has_change())

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_sweep_and_payment_with_use_change_disabled(self, mock_save_db):
        """A batch that combines a sweep input with a payment output must not send its
        change back to the address of the sweep input, as that address is not ismine.
        """
        wallet = self._create_wallet()
        wallet.use_change = False
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        # fund wallet
        await self._fund_wallet(wallet)
        # add the swap funding tx
        add_swap_funding_tx(wallet)
        # the batch contains both a sweep input and a payment output
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx = wallet.txbatcher.tx_batches['default'].create_next_transaction(None)
        self.assertIn(output1, tx.outputs())
        self.assertEqual(2, len(tx.outputs()))
        for txout in tx.outputs():
            if txout == output1:
                continue
            self.assertTrue(wallet.is_mine(txout.address), f'change sent to {txout.address}')

    async def test_to_sweep_after_anchor_sweep_conditions(self):
        # create wallet
        wallet = self._create_wallet()
        wallet.txbatcher.add_sweep_input('lnwatcher', ANCHOR_SWEEP_INFO)
        anchor_batch = wallet.txbatcher.tx_batches[anchor_txin.prevout.to_str()]

        # does not return sweep info if prev_tx is not in db
        to_sweep_no_tx = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_no_tx)

        # returns sweep input if anchor_chan_ctx conf < 1
        wallet.adb.db.transactions[anchor_chan_ctx.txid()] = anchor_chan_ctx
        to_sweep_no_conf = anchor_batch._to_sweep_after(tx=None)
        self.assertEqual(to_sweep_no_conf[anchor_txin.prevout], ANCHOR_SWEEP_INFO)
        self.assertEqual(len(to_sweep_no_conf), 1)

        # does not return sweep input if ctx fee is already higher than target fee
        with mock.patch.object(wallet.adb, 'get_tx_fee', return_value=2000), \
                mock.patch.object(electrum.fee_policy.FeePolicy, 'estimate_fee', return_value=1000):
            to_sweep_high_fee = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_high_fee)

        # after the ctx is confirmed the anchor claim shouldn't be broadcast anymore
        mine_tx(wallet, anchor_chan_ctx)
        self.assertIn(anchor_txin.prevout, anchor_batch.batch_inputs)
        to_sweep_ctx_conf = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_ctx_conf)
        self.assertFalse(anchor_batch.batch_inputs)
        self.assertEqual(wallet.txbatcher.tx_batches[anchor_txin.prevout.to_str()], anchor_batch)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_anchor_cpfp_can_spend_ln_reserve(self, mock_save_db):
        # LN_UTXO_RESERVE exists to fund an anchor CPFP: a batch without payments may spend it, a batch with payments may not
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batches manually
        await self._fund_wallet(wallet)
        wallet.adb.db.transactions[anchor_chan_ctx.txid()] = anchor_chan_ctx
        wallet.config.FEE_POLICY_SWAPS = wallet.config.FEE_POLICY
        with mock.patch.object(wallet, 'should_keep_reserve_utxo', return_value=True):
            output = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
            wallet.txbatcher.add_payment_output('swaps', output)
            await wallet.txbatcher.tx_batches['swaps'].run_iteration()
            self.assertTrue(self.network._tx_queue.empty())
            wallet.txbatcher.add_sweep_input('default', ANCHOR_SWEEP_INFO)
            batch = wallet.txbatcher.tx_batches[anchor_txin.prevout.to_str()]
            await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(anchor_txin.prevout, [txin.prevout for txin in tx1.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_anchor_not_needed_yet_waits_in_its_batch(self, mock_save_db):
        # the ctx pays enough fees, so the anchor is not used yet: it waits in its own batch,
        # and is used once the ctx needs fees
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        wallet.adb.db.transactions[anchor_chan_ctx.txid()] = anchor_chan_ctx
        with mock.patch.object(wallet.adb, 'get_tx_fee', return_value=1_000_000):
            wallet.txbatcher.add_sweep_input('default', ANCHOR_SWEEP_INFO)
            batch = wallet.txbatcher.tx_batches[anchor_txin.prevout.to_str()]
            await batch.run_iteration()
        self.assertIn(anchor_txin.prevout, batch.batch_inputs)
        self.assertTrue(self.network._tx_queue.empty())
        # the fee of the ctx is no longer sufficient
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        self.assertIn(anchor_txin.prevout, [txin.prevout for txin in tx1.inputs()])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_anchor_is_added_again_to_the_batch_that_spends_it(self, mock_save_db):
        # an older version batched anchors with the other sweeps. after an upgrade and a restart, the anchor
        # goes to the batch whose tx spends it, which can then sign the replacement of that tx
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        await self._fund_wallet(wallet)
        wallet.adb.db.transactions[anchor_chan_ctx.txid()] = anchor_chan_ctx
        batch = wallet.txbatcher._maybe_create_new_batch('default', 'default')
        batch.add_sweep_input(ANCHOR_SWEEP_INFO)
        await batch.run_iteration()
        tx1 = await self.network.next_tx()
        txbatcher = TxBatcher(wallet)
        txbatcher.add_sweep_input('default', ANCHOR_SWEEP_INFO)
        self.assertEqual(['default'], list(txbatcher.tx_batches))
        wallet.config.FEE_POLICY = 'feerate:20000'  # tx1 needs a bump
        await txbatcher.tx_batches['default'].run_iteration()
        tx1_prime = await self.network.next_tx()
        self.assertNotEqual(tx1.txid(), tx1_prime.txid())
        self.assertIn(anchor_txin.prevout, [txin.prevout for txin in tx1_prime.inputs()])

    async def test_add_sweep_input_ignores_expired_sweep_info(self):
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        self.assertFalse(wallet.txbatcher.tx_batches['default'].batch_inputs)

    async def test_to_sweep_after_drops_expired_input(self):
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']

        # one block before the expiry height we still want to sweep
        to_sweep = batch._to_sweep_after(tx=None)
        self.assertEqual({sweep_info.txin.prevout: sweep_info}, to_sweep)

        # at the expiry height we give up on the input
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_to_sweep_after_drops_input_spent_by_mined_tx(self, mock_save_db):
        # s is spent by a tx we did not create, which gets mined: s is dropped, and the batch is done
        wallet = self._create_wallet()
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        add_swap_funding_tx(wallet)
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        batch = wallet.txbatcher.tx_batches['default']
        txin = copy.deepcopy(SWAP_SWEEP_INFO.txin)
        spender = PartialTransaction.from_io(
            [txin], [PartialTxOutput.from_address_and_value(wallet.get_receiving_address(), 190_000)],
            locktime=SWAP_SWEEP_INFO.our_cltv_abs, version=2)
        sig = spender.sign_txin(0, txin.privkey)
        spender.inputs()[0].witness = spender.inputs()[0].make_witness(sig)
        spender = Transaction(spender.serialize())
        mine_tx(wallet, spender)
        self.assertFalse(batch._to_sweep_after(None))
        self.assertFalse(batch.batch_inputs)
        self.assertTrue(batch.is_done())

    async def test_to_sweep_after_drops_expired_input_whose_prev_tx_is_missing(self):
        """Giving up on an expired input must not depend on having its prev tx in the db,
        otherwise the input lingers in batch_inputs forever."""
        wallet = self._create_wallet()
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']
        self.assertIn(sweep_info.txin.prevout, batch.batch_inputs)

        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

    async def test_add_sweep_input_works_again_after_expired_input_was_dropped(self):
        """After we gave up on an expired input, the same prevout can be added to the
        batch again, e.g. by _claim_swap re-adding a swap claim without expiry because
        the preimage became public."""
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']

        # the input expires and is dropped
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

        # the same prevout is added again, this time without expiry
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        self.assertIn(SWAP_SWEEP_INFO.txin.prevout, batch.batch_inputs)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_to_sweep_after_keeps_expired_input_of_current_batch_tx(self, mock_save_db):
        """We don't drop an expired sweep if the current batch tx already spends it"""
        wallet = self._create_wallet()
        add_swap_funding_tx(wallet)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']
        claim_tx = await self.network.next_tx()
        self.assertEqual(sweep_info.txin.prevout, claim_tx.inputs()[0].prevout)

        # the expiry height is reached while our tx is still unconfirmed
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(claim_tx))
        self.assertIn(sweep_info.txin.prevout, batch.batch_inputs)

        # we can still create and sign a replacement of the tx that spends the input
        output = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output)
        new_tx = await self.network.next_tx()
        self.assertEqual(sweep_info.txin.prevout, new_tx.inputs()[0].prevout)
        self.assertIn(output, new_tx.outputs())

    async def _wait_for_base_tx(self, txbatch, should_be_none=False):
        async with timeout_after(10):
            while True:
                base_tx = txbatch._base_tx
                if (base_tx is not None) ^ should_be_none:
                    return base_tx
                await asyncio.sleep(0.1)
