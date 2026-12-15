# Electrum - Lightweight Bitcoin Client
# Copyright (c) 2012 Thomas Voegtlin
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

import asyncio
from typing import Sequence, Optional, TYPE_CHECKING

import aiorpcx

from . import util
from .util import TxMinedInfo, NetworkJobOnDefaultServer
from .crypto import sha256d
from .bitcoin import hash_decode, hash_encode
from .transaction import Transaction
from .blockchain import hash_header, CHUNK_SIZE, Blockchain
from .interface import GracefulDisconnect, BHI_LOCK_PRIO_MEDIUM
from . import constants

if TYPE_CHECKING:
    from .network import Network
    from .interface import Interface
    from .address_synchronizer import AddressSynchronizer


class MerkleVerificationFailure(Exception): pass
class MissingBlockHeader(MerkleVerificationFailure): pass
class MerkleRootMismatch(MerkleVerificationFailure): pass
class InnerNodeOfSpvProofIsValidTx(MerkleVerificationFailure): pass
class LeftSiblingDuplicate(MerkleVerificationFailure): pass
class CoinbaseTxHasNonzeroPrevout(MerkleVerificationFailure): pass


class SPV(NetworkJobOnDefaultServer):
    """ Simple Payment Verification """

    MAX_PENDING_MERKLE_TASKS = 100

    def __init__(self, network: 'Network', wallet: 'AddressSynchronizer'):
        self.wallet = wallet
        # invariant: wallet.db.verified_tx is consistent: all spv proofs in it are valid
        #            against the same Blockchain object (in the stable state: self.blockchain).
        #            To achieve this,
        #            - self.blockchain is not reset on server switch, only _maybe_undo_verifications
        #              can write it. (on the asyncio thread)
        #            - proofs are checked against self.blockchain (on the asyncio thread)
        self.blockchain = network.blockchain()
        self.wallet.undo_verifications(self.blockchain, above_height=0)
        NetworkJobOnDefaultServer.__init__(self, network)

    def _reset(self):
        super()._reset()
        self.merkle_roots = {}  # txid -> merkle root (once it has been verified)
        self.requested_merkle = set()  # txid set of pending requests

    async def _run_tasks(self, *, taskgroup):
        await super()._run_tasks(taskgroup=taskgroup)
        async with taskgroup as group:
            await group.spawn(self.main)

    def diagnostic_name(self):
        return self.wallet.diagnostic_name()

    async def main(self):
        while True:
            self._maybe_undo_verifications()
            await self._request_proofs()
            await asyncio.sleep(0.1)

    async def _request_proofs(self):
        local_height = self.blockchain.height()
        unverified = self.wallet.get_unverified_txs()
        chunks_without_headers = set()  # chunk indexes, each one is requested only once per call

        for tx_hash, tx_height in unverified.items():
            # do not request merkle branch if we already requested it
            if tx_hash in self.requested_merkle or tx_hash in self.merkle_roots:
                continue
            # or before headers are available
            if not (0 < tx_height <= local_height):
                continue
            # if it's in the checkpoint region, we still might not have the header
            chunk_idx = tx_height // CHUNK_SIZE
            if chunk_idx in chunks_without_headers or chunk_idx in self.interface.requested_chunks:
                continue
            header = self.blockchain.read_header(tx_height)  # somewhat expensive, hence early returns before.
            if header is None:
                if tx_height <= constants.net.max_checkpoint():
                    # FIXME these requests are not counted (self._requests_sent += 1)
                    chunks_without_headers.add(chunk_idx)
                    await self.taskgroup.spawn(self.interface.request_chunk_below_max_checkpoint(height=tx_height))
                continue
            # request now
            if len(self.requested_merkle) >= self.MAX_PENDING_MERKLE_TASKS:
                return
            self.requested_merkle.add(tx_hash)
            self.logger.info(f'requested merkle {tx_hash}')
            await self.taskgroup.spawn(self._request_and_verify_single_proof, tx_hash, tx_height)

    async def _request_and_verify_single_proof(self, tx_hash, tx_height):
        try:
            self._requests_sent += 1
            async with self._network_request_semaphore:
                merkle = await self.interface.get_merkle_for_transaction(tx_hash, tx_height)
        except aiorpcx.jsonrpc.RPCError:
            self.logger.info(f'tx {tx_hash} not at height {tx_height}')
            # This can happen if e.g. adb.undo_verifications() incorrectly guessed the height
            # after a reorg; or if there was a reorg just now, after we received the height.
            self.wallet.remove_unverified_tx(tx_hash, tx_height)
            self.requested_merkle.discard(tx_hash)
            return
        finally:
            self._requests_answered += 1
        # Verify the hash of the server-provided merkle branch to a
        # transaction matches the merkle root of its block
        if tx_height != merkle.get('block_height'):
            self.logger.info('requested tx_height {} differs from received tx_height {} for txid {}'
                             .format(tx_height, merkle.get('block_height'), tx_hash))
        tx_height = merkle.get('block_height')
        pos = merkle.get('pos')
        merkle_branch = merkle.get('merkle')
        # we need to wait if header sync/reorg is still ongoing, hence lock:
        async with self.network.bhi_lock(priority=BHI_LOCK_PRIO_MEDIUM):
            if self.interface.blockchain() != self.blockchain:
                # there was a reorg. Simplest to drop the proof and let _request_proofs() try again.
                self.requested_merkle.discard(tx_hash)
                return
        chain = self.blockchain
        header = chain.read_header(tx_height)
        try:
            await verify_tx_is_in_block_with_network_fallback(
                tx_hash, merkle_branch, pos, header, tx_height, interface=self.interface)
        except MerkleVerificationFailure as e:
            if self.network.config.NETWORK_SKIPMERKLECHECK:
                self.logger.info(f"skipping merkle proof check {tx_hash}")
            else:
                self.logger.info(repr(e))
                raise GracefulDisconnect(e) from e
        if self.blockchain != chain:
            # reorg during network fallback
            self.requested_merkle.discard(tx_hash)
            return
        # we passed all the tests
        self.merkle_roots[tx_hash] = header.get('merkle_root')
        self.requested_merkle.discard(tx_hash)
        self.logger.info(f"verified {tx_hash}")
        header_hash = hash_header(header)
        tx_info = TxMinedInfo(_height=tx_height,
                              timestamp=header.get('timestamp'),
                              txpos=pos,
                              header_hash=header_hash)
        self.wallet.add_verified_tx(tx_hash, tx_info)

    @classmethod
    def hash_merkle_root(
        cls,
        merkle_branch: Sequence[str],
        tx_hash: str,
        leaf_pos_in_tree: int,
        *,
        trusted_tree_depth: Optional[int] = None,
    ) -> str:
        """Return calculated merkle root."""
        if trusted_tree_depth is not None and len(merkle_branch) != trusted_tree_depth:
            raise MerkleVerificationFailure(
                f"merkle branch has wrong length for {tx_hash}: {len(merkle_branch)} != {trusted_tree_depth}")
        try:
            h = hash_decode(tx_hash)
            merkle_branch_bytes = [hash_decode(item) for item in merkle_branch]
            leaf_pos_in_tree = int(leaf_pos_in_tree)  # raise if invalid
        except Exception as e:
            raise MerkleVerificationFailure(e)
        if leaf_pos_in_tree < 0:
            raise MerkleVerificationFailure('leaf_pos_in_tree must be non-negative')
        index = leaf_pos_in_tree
        for sibling in merkle_branch_bytes:
            if len(sibling) != 32:
                raise MerkleVerificationFailure('all merkle branch items have to be 32 bytes long')
            is_right_child = (index & 1)
            inner_node = (sibling + h) if is_right_child else (h + sibling)
            # CVE-2017-12842 protection: inner node must not be a valid tx (this heuristic can have false positives!)
            if trusted_tree_depth is None:  # if we know true depth, can skip check - and ignore false positives
                cls._raise_if_valid_tx(inner_node.hex())
            # CVE-2012-2459 protection: reject left-sibling duplicates
            if is_right_child and sibling == h:
                raise LeftSiblingDuplicate()
            h = sha256d(inner_node)
            index >>= 1
        if index != 0:
            raise MerkleVerificationFailure(f'leaf_pos_in_tree too large for branch')
        return hash_encode(h)

    @classmethod
    def _raise_if_valid_tx(cls, raw_tx: str):
        # CVE-2017-12842: If an inner node of the merkle proof is also a valid tx, chances are, this is an attack.
        # https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2018-June/016105.html
        # https://lists.linuxfoundation.org/pipermail/bitcoin-dev/attachments/20180609/9f4f5b1f/attachment-0001.pdf
        # https://bitcoin.stackexchange.com/questions/76121/how-is-the-leaf-node-weakness-in-merkle-trees-exploitable/76122#76122
        tx = Transaction(raw_tx)
        try:
            tx.deserialize()
        except Exception:
            pass
        else:
            raise InnerNodeOfSpvProofIsValidTx()

    def _maybe_undo_verifications(self):
        assert util.get_running_loop() == util.get_asyncio_loop(), f"this must be run on the asyncio thread!"
        old_chain = self.blockchain
        cur_chain = self.interface.blockchain()
        if cur_chain != old_chain:
            self.blockchain = cur_chain
            above_height = cur_chain.get_height_of_last_common_block_with_chain(old_chain)
            tx_hashes = self.wallet.undo_verifications(cur_chain, above_height=above_height)
            for tx_hash in tx_hashes:
                self.logger.info(f"redoing {tx_hash}")
                self.remove_spv_proof_for_tx(tx_hash)

    def remove_spv_proof_for_tx(self, tx_hash):
        self.merkle_roots.pop(tx_hash, None)

    def is_up_to_date(self):
        return (not self.requested_merkle
                and not self.wallet.get_unverified_txs())


def _verify_tx_is_in_block(
    tx_hash: str,
    merkle_branch: Sequence[str],
    leaf_pos_in_tree: int,
    block_header: Optional[dict],
    block_height: int,
    *,
    trusted_tree_depth: Optional[int] = None,
) -> None:
    """Raises MerkleVerificationFailure if verification fails.

    If trusted_tree_depth is not set, this has a false-rejection-rate somewhat below 10**(-9),
    due to heuristics, raising InnerNodeOfSpvProofIsValidTx.
    """
    if not block_header:
        raise MissingBlockHeader("merkle verification failed for {} (missing header {})"
                                 .format(tx_hash, block_height))
    if len(merkle_branch) > 30:
        raise MerkleVerificationFailure(f"merkle branch too long: {len(merkle_branch)}")
    calc_merkle_root = SPV.hash_merkle_root(
        merkle_branch, tx_hash, leaf_pos_in_tree, trusted_tree_depth=trusted_tree_depth)
    if block_header.get('merkle_root') != calc_merkle_root:
        raise MerkleRootMismatch("merkle verification failed for {} ({} != {})".format(
            tx_hash, block_header.get('merkle_root'), calc_merkle_root))


async def verify_tx_is_in_block_with_network_fallback(
    tx_hash: str,
    merkle_branch: Sequence[str],
    leaf_pos_in_tree: int,
    block_header: Optional[dict],
    block_height: int,
    *,
    interface: 'Interface',
) -> None:
    """Like _verify_tx_is_in_block, but without false-rejections.
    Raises MerkleVerificationFailure if verification fails.
    """
    # Fast path: we try to check the proof without knowing the tree_depth of the merkle tree.
    try:
        _verify_tx_is_in_block(tx_hash, merkle_branch, leaf_pos_in_tree, block_header, block_height)
        return
    except InnerNodeOfSpvProofIsValidTx:
        pass  # proof either incorrect, or heuristics tripped accidentally. further checks needed.
    # Slow path: download coinbase tx and merkle branch for it, to learn tree_depth
    try:
        res = await interface.get_txid_from_txpos(tx_height=block_height, tx_pos=0, merkle=True)
        coinbase_txid = res['tx_hash']
        coinbase_branch = res['merkle']
        coinbase_tx = Transaction(await interface.get_transaction(coinbase_txid))
    except aiorpcx.jsonrpc.RPCError as e:
        raise MerkleVerificationFailure(f"failed to get coinbase tx of block {block_height}") from e
    tree_depth = len(coinbase_branch)
    # 1. verify merkle branch for coinbase tx.
    #    - Use given "tree_depth" even though it might be fake.
    #      Faking "tree_depth" for a tx with an all-zero prevout would be extremely expensive.
    #      If the check passes, that also proves the given "tree_depth" was correct.
    if not coinbase_tx.is_coinbase_tx():  # checks that tx has an all-zero prevout
        raise CoinbaseTxHasNonzeroPrevout(f"tx at position 0 of block {block_height} is not a coinbase tx")
    _verify_tx_is_in_block(
        coinbase_txid, coinbase_branch, 0, block_header, block_height,
        trusted_tree_depth=tree_depth,
    )
    # 2. verify merkle branch for target "tx", with the just verified "tree_depth".
    _verify_tx_is_in_block(
        tx_hash, merkle_branch, leaf_pos_in_tree, block_header, block_height,
        trusted_tree_depth=tree_depth,
    )
