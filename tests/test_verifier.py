# -*- coding: utf-8 -*-
from typing import Sequence

import aiorpcx

from electrum.bitcoin import hash_decode, hash_encode
from electrum.crypto import sha256d
from electrum.transaction import Transaction
from electrum.util import bfh
from electrum.verifier import (
    SPV, InnerNodeOfSpvProofIsValidTx, LeftSiblingDuplicate, MerkleVerificationFailure,
    MerkleRootMismatch, _verify_tx_is_in_block, verify_tx_is_in_block_with_network_fallback,
    CoinbaseTxHasNonzeroPrevout,
)

from . import ElectrumTestCase


class TestVerifier_CVE_2017_12842(ElectrumTestCase):
    # these tests are regarding CVE-2017-12842, the attack described in
    # https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2018-June/016105.html
    TESTNET = True

    MERKLE_BRANCH = [
        'f2994fd4546086b21b4916b76cf901afb5c4db1c3ecbfc91d6f4cae1186dfe12',
        '6b65935528311901c7acda7db817bd6e3ce2f05d1c62c385b7caadb65fac7520',
    ]
    MERKLE_ROOT = '11dbac015b6969ea75509dd1250f33c04ec4d562c2d895de139a65f62f808254'
    VALID_64_BYTE_TX = ('0200000001cb659c5528311901a7aada7db817bd6e3ce2f05d1c62c385b7caad'
                        'b65fac75201234000000fabcdefa01abcd1234010000000405060708fabcdefa')
    assert len(VALID_64_BYTE_TX) == 128
    # two txids that look like a tx if concatenated
    TXID_LEFT = hash_encode(bfh(VALID_64_BYTE_TX[:64]))
    TXID_RIGHT = hash_encode(bfh(VALID_64_BYTE_TX[64:]))

    def test_verify_ok_t_tx(self):
        """Actually mined 64 byte tx should not raise."""
        t_tx = Transaction(self.VALID_64_BYTE_TX)
        t_tx_hash = t_tx.txid()
        self.assertEqual(self.MERKLE_ROOT, SPV.hash_merkle_root(self.MERKLE_BRANCH, t_tx_hash, 3))

    def test_verify_fail_f_tx_odd(self):
        """Raise if inner node of merkle branch is valid tx. ('odd' fake leaf position)"""
        # first 32 bytes of T encoded as hash
        fake_branch_node = self.TXID_LEFT
        fake_mbranch = [fake_branch_node] + self.MERKLE_BRANCH
        # last 32 bytes of T encoded as hash
        f_tx_hash = self.TXID_RIGHT
        with self.assertRaises(InnerNodeOfSpvProofIsValidTx):
            SPV.hash_merkle_root(fake_mbranch, f_tx_hash, 7)

    def test_verify_fail_f_tx_even(self):
        """Raise if inner node of merkle branch is valid tx. ('even' fake leaf position)"""
        # last 32 bytes of T encoded as hash
        fake_branch_node = self.TXID_RIGHT
        fake_mbranch = [fake_branch_node] + self.MERKLE_BRANCH
        # first 32 bytes of T encoded as hash
        f_tx_hash = self.TXID_LEFT
        with self.assertRaises(InnerNodeOfSpvProofIsValidTx):
            SPV.hash_merkle_root(fake_mbranch, f_tx_hash, 6)


class MockInterfaceServingBlock:
    """Serves the txs of a single block, the way an honest server would."""

    def __init__(self, raw_txs: dict[str, str], txids: list[str]):
        self.raw_txs = raw_txs  # txid->raw_tx
        self.txids = txids  # leaves of the merkle tree

    def merkle_root(self) -> str:
        tx_pos = 0
        mbranch = self.merkle_branch(tx_pos)
        return SPV.hash_merkle_root(mbranch, self.txids[tx_pos], tx_pos, trusted_tree_depth=len(mbranch))

    def merkle_branch(self, tx_pos: int) -> list[str]:
        branch = []
        level = [hash_decode(txid) for txid in self.txids]
        while len(level) > 1:
            if len(level) & 1:
                level.append(level[-1])
            branch.append(hash_encode(level[tx_pos ^ 1]))
            level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
            tx_pos >>= 1
        return branch

    async def get_txid_from_txpos(self, tx_height: int, tx_pos: int, merkle: bool):
        if tx_pos >= len(self.txids):
            raise aiorpcx.jsonrpc.RPCError(1, "no tx at position")
        return {'tx_hash': self.txids[tx_pos], 'merkle': self.merkle_branch(tx_pos)}

    async def get_transaction(self, tx_hash: str, *, timeout=None) -> str:
        return self.raw_txs[tx_hash]


class TestVerifier_inner_node_is_valid_tx_but_proof_is_honest(ElectrumTestCase):
    # False-positive handling for "CVE-2017-12842 protection".
    TESTNET = True

    COINBASE_TX = ('01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff'
                   '0403a0bb0dffffffff0100f2052a01000000015100000000')
    NORMAL_TX = ('0100000001cb659c5528311901a7aada7db817bd6e3ce2f05d1c62c385b7caadb65fac7520000000000'
                 '0ffffffff0100e1f505000000000151ffffffff')
    VALID_64_BYTE_TX = TestVerifier_CVE_2017_12842.VALID_64_BYTE_TX
    # two txids that look like a tx if concatenated
    TXID_LEFT = TestVerifier_CVE_2017_12842.TXID_LEFT
    TXID_RIGHT = TestVerifier_CVE_2017_12842.TXID_RIGHT
    BLOCK_HEIGHT = 1000

    def _block(self, *, txids: Sequence[str], cb_tx: str = COINBASE_TX):
        raw_txs = {Transaction(cb_tx).txid(): cb_tx}  # client only ever requests full tx for coinbase, others not needed
        interface = MockInterfaceServingBlock(raw_txs, [Transaction(cb_tx).txid(), *txids])
        return interface, {'merkle_root': interface.merkle_root()}

    async def test_verify_fail_f_tx(self):
        """The attack (CVE-2017-12842): a 64 byte tx was mined, and the server tries to pass off one half of it as a txid."""
        t_tx_hash = Transaction(self.VALID_64_BYTE_TX).txid()
        interface, header = self._block(txids=[Transaction(self.NORMAL_TX).txid(), Transaction(self.NORMAL_TX).txid(), t_tx_hash])
        for f_tx_hash, fake_branch_node, pos in ((self.TXID_LEFT, self.TXID_RIGHT, 6), (self.TXID_RIGHT, self.TXID_LEFT, 7)):
            fake_mbranch = [fake_branch_node] + interface.merkle_branch(3)
            # inner node looks like valid tx (due to attack!), so without knowing tree_depth, raise:
            with self.assertRaises(InnerNodeOfSpvProofIsValidTx):
                header['merkle_root'], SPV.hash_merkle_root(fake_mbranch, f_tx_hash, pos)
            # if we know tree_depth the true tree_depth, also raise:
            with self.assertRaises(MerkleVerificationFailure):
                header['merkle_root'], SPV.hash_merkle_root(fake_mbranch, f_tx_hash, pos, trusted_tree_depth=2)
            # if we mistakenly trusted the forged tree_depth, then the attack would succeed:
            self.assertEqual(header['merkle_root'], SPV.hash_merkle_root(fake_mbranch, f_tx_hash, pos, trusted_tree_depth=len(fake_mbranch)))
            # if we don't know tree_depth, we can learn it from the network:
            with self.assertRaises(MerkleVerificationFailure):
                await verify_tx_is_in_block_with_network_fallback(
                    f_tx_hash, fake_mbranch, pos, header, self.BLOCK_HEIGHT, interface=interface)

    async def test_verify_ok_txids_that_look_like_tx(self):
        interface, header = self._block(txids=[Transaction(self.NORMAL_TX).txid(), self.TXID_LEFT, self.TXID_RIGHT])
        for txid, pos in ((self.TXID_LEFT, 2), (self.TXID_RIGHT, 3)):
            merkle_branch = interface.merkle_branch(pos)
            # inner node looks like valid tx (accidentally), so without knowing tree_depth, raise:
            with self.assertRaises(InnerNodeOfSpvProofIsValidTx):
                _verify_tx_is_in_block(txid, merkle_branch, pos, header, self.BLOCK_HEIGHT)
            # but if we know tree_depth, don't raise:
            _verify_tx_is_in_block(txid, merkle_branch, pos, header, self.BLOCK_HEIGHT, trusted_tree_depth=2)
            # if we don't know tree_depth, we can learn it from the network:
            await verify_tx_is_in_block_with_network_fallback(
                txid, merkle_branch, pos, header, self.BLOCK_HEIGHT, interface=interface)

    async def test_verify_fail_invalid_merkle_branch(self):
        """The slow path still requires a valid merkle branches."""
        interface, header = self._block(txids=[Transaction(self.NORMAL_TX).txid(), self.TXID_LEFT, self.TXID_RIGHT])
        other_interface, _ = self._block(txids=[self.TXID_LEFT, self.TXID_LEFT, self.TXID_RIGHT])
        # TXID_LEFT+TXID_RIGHT will trigger InnerNodeOfSpvProofIsValidTx, and "slow path" with network fallback will be taken.
        # - detect invalid merkle_branch for coinbase tx:
        with self.assertRaises(MerkleRootMismatch):
            await verify_tx_is_in_block_with_network_fallback(
                self.TXID_LEFT, interface.merkle_branch(2), 2, header, self.BLOCK_HEIGHT, interface=other_interface)
        # - detect invalid merkle_branch for target tx:
        with self.assertRaises(MerkleRootMismatch):
            await verify_tx_is_in_block_with_network_fallback(
                self.TXID_LEFT, other_interface.merkle_branch(2), 2, header, self.BLOCK_HEIGHT, interface=interface)

    async def test_verify_fail_coinbase_tx_has_nonzero_prevout(self):
        interface, header = self._block(
            txids=[Transaction(self.NORMAL_TX).txid(), self.TXID_LEFT, self.TXID_RIGHT],
            cb_tx=self.NORMAL_TX)
        with self.assertRaises(CoinbaseTxHasNonzeroPrevout):
            await verify_tx_is_in_block_with_network_fallback(
                self.TXID_LEFT, interface.merkle_branch(2), 2, header, self.BLOCK_HEIGHT, interface=interface)

    async def test_verify_fail_network_error(self):
        interface, header = self._block(txids=[Transaction(self.NORMAL_TX).txid(), self.TXID_LEFT, self.TXID_RIGHT])
        merkle_branch = interface.merkle_branch(2)
        interface.txids = []  # server will send error for "blockchain.transaction.id_from_pos"
        with self.assertRaises(MerkleVerificationFailure):
            await verify_tx_is_in_block_with_network_fallback(
                self.TXID_LEFT, merkle_branch, 2, header, self.BLOCK_HEIGHT, interface=interface)


class TestVerifier_CVE_2012_2459(ElectrumTestCase):
    # These tests are regarding CVE-2012-2459.
    # Bitcoin's Merkle tree duplicates odd nodes to balance the tree. An attacker can
    # exploit this by constructing a tree where a duplicated subtree is treated
    # as containing real leaves, allowing forged proofs for phantom leaf positions.
    #
    # Example with 11 real leaves and forged 16-leaf claim:
    #
    # Real tree (11 leaves):
    #
    #                           **root**
    #                   __________/  \_________
    #                  /                       \
    #                 14                        c       Height 3
    #             _ /   \ _                    / \
    #           /           \                 /   \
    #          6             13              b     b'   Height 2
    #        /    \        /    \         /     \
    #       2      5      9      12      17      a      Height 1
    #      / \    / \    / \    /  \    /  \    /  \
    #     0   1  3   4  7   8  10  11  15  16  18  18'  Height 0
    #     --------------------------------------------------------
    #     0   1  2   3  4   5   6   7   8   9  10       Leaf index
    #
    #     Nodes marked with ' are duplicates to balance the tree.
    #
    # Forged tree (attacker claims 16 leaves):
    #
    #                           **root**
    #                   __________/  \________________
    #                  /                              \
    #                 14                              c                   Height 3
    #             _ /   \ _                    _____/   \_____
    #           /           \                 /               \
    #          6             13              b                 b'         Height 2
    #        /    \        /    \         /     \           /     \
    #       2      5      9      12      17      a        17'      a'     Height 1
    #      / \    / \    / \    /  \    /  \    /  \     /  \     /  \
    #     0   1  3   4  7   8  10  11  15  16  18  18'  15' 16'  18' 18'  Height 0
    #     --------------------------------------------------------------------------
    #     0   1  2   3  4   5   6   7   8   9  10  11!  12! 13!  14! 15!  Leaf index
    #
    #     Nodes with ! are phantom leaves. The attacker duplicated the entire
    #     subtree under 'b' to create fake leaves 11-15.
    #
    # The attack works because:
    #   - Real proof for leaf 10:   [18', 17 , b', 14] with b' as RIGHT sibling
    #   - Forged proof for leaf 14: [18', 17', b , 14] with b as LEFT sibling
    #
    # We can guard against this: in forged proofs, a duplicate will appear as a LEFT sibling
    # (sibling == current when index bit is 1).
    # Legitimate duplicates for balancing only appear as RIGHT siblings.
    TESTNET = True

    # from testnet3 block 4909055 (https://blockstream.info/testnet/block/00000000c4a54b073c224bbf1f7c40cc85498a823e1dd5d20be51e6464a3dab9)
    # but even if it gets reorged, point is:
    # - block has 3 txns total, so valid indices [0,1,2]
    # - next power of 2 is 4, so merkle tree leaves will be [t0,t1,t2,t2']
    # - TXID is for t2, so its real index is 2, but index 3 could be "forged" for it as well
    MERKLE_BRANCH = [
        '9b2c7e407188465594832cfbe84c9758029084527c855ea29a16603e5d1c51b6',
        'a8484ccbaa74ffa060d0a500f7ce3ea4953beace18df8384024dfa9290385b1c',
    ]
    MERKLE_ROOT = '3465af659f6438b133c6d980accbb61b7be43f8ad899e40054e33b37aecba28e'
    TXID = '9b2c7e407188465594832cfbe84c9758029084527c855ea29a16603e5d1c51b6'

    def test_valid_right_sibling_duplicate(self):
        leaf_pos_in_tree = 2
        self.assertEqual(self.MERKLE_ROOT, SPV.hash_merkle_root(self.MERKLE_BRANCH, self.TXID, leaf_pos_in_tree))

    def test_malicious_left_sibling_duplicate(self):
        leaf_pos_in_tree = 3
        with self.assertRaises(LeftSiblingDuplicate):
            SPV.hash_merkle_root(self.MERKLE_BRANCH, self.TXID, leaf_pos_in_tree)
