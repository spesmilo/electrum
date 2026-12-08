import asyncio
import json
import os
import tempfile
import time
import threading
import unittest
from unittest import mock
from types import SimpleNamespace
from typing import List

from electrum import constants
from electrum.simple_config import SimpleConfig
from electrum.blockchain import BlockchainManager
from electrum.interface import Interface, ServerAddr, ChainResolutionMode
from electrum.network import (
    Network, normalize_server_host, filter_excluded, normalize_blacklist_entry, HostMatcher,
    parse_server_blacklist, SERVER_BLACKLIST_MAX_BYTES, SERVER_BLACKLIST_UPDATE_INTERVAL,
)
from electrum.crypto import sha256
from electrum.logging import Logger
from electrum.util import OldTaskGroup
from electrum import util
from electrum import network as network_module

from . import ElectrumTestCase
from . import test_blockchain


CRM = ChainResolutionMode


class MockBlockchain:

    def __init__(self, headers: List[str], bc_mgr: 'BlockchainManager', *, forkpoint: int = 0):
        self._headers = headers
        self.forkpoint = forkpoint
        self.bc_mgr = bc_mgr

    def height(self) -> int:
        return len(self._headers) - 1

    def save_header(self, header: dict) -> None:
        assert header['block_height'] == self.height()+1, f"new {header['block_height']=}, cur {self.height()=}"
        self._headers.append(header['mock']['id'])

    def check_header(self, header: dict) -> bool:
        return header['mock']['id'] in self._headers

    def can_connect(self, header: dict, *, check_height: bool = True) -> bool:
        height = header['block_height']
        if check_height and self.height() != height - 1:
            return False
        if self.check_header(header):
            return True
        return header['mock']['prev_id'] in self._headers

    def fork(parent, header: dict) -> 'MockBlockchain':
        if not parent.can_connect(header, check_height=False):
            raise Exception("forking header does not connect to parent chain")
        forkpoint = header.get('block_height')
        self = MockBlockchain(parent._headers[:forkpoint], parent.bc_mgr, forkpoint=forkpoint)
        self.save_header(header)
        chain_id = header['mock']['id']
        with self.bc_mgr.blockchains_lock:
            self.bc_mgr.blockchains[chain_id] = self
        return self


class MockNetwork(Logger):

    def __init__(self, config: SimpleConfig):
        Logger.__init__(self)
        self.config = config
        self.bc_mgr = BlockchainManager.from_config(config)
        self.asyncio_loop = util.get_asyncio_loop()
        self.taskgroup = OldTaskGroup()
        self.proxy = None
        self.bhi_lock = asyncio.Lock()
        # for switch_lagging_interface
        self.auto_connect = True
        self.interface = None
        self.interfaces = {}
        self.interfaces_lock = threading.Lock()
        self.default_server = None
        self._blockchain = self.bc_mgr.get_best_chain()

    blockchain = Network.blockchain
    get_server_height = Network.get_server_height
    get_local_height = Network.get_local_height
    _server_is_lagging = Network._server_is_lagging
    switch_lagging_interface = Network.switch_lagging_interface

    async def switch_to_interface(self, server: ServerAddr):
        self.default_server = server
        self.interface = self.interfaces[server]


class MockInterface(Interface):
    def __init__(self, config: SimpleConfig):
        self.config = config
        network = MockNetwork(config)
        super().__init__(network=network, server=ServerAddr.from_str('mock-server:50000:t'))
        self.q = asyncio.Queue()

    async def get_block_header(self, height: int, *, mode: ChainResolutionMode) -> dict:
        assert self.q.qsize() > 0, (height, mode)
        item = await self.q.get()
        self.logger.debug(f"step with {height=}. {mode=}. will get {item=}")
        assert item['block_height'] == height, (item['block_height'], height)
        assert mode in item['mock'], (mode, item)
        return item

    async def run(self):
        return

    async def _maybe_warm_headers_cache(self, *args, **kwargs):
        return


class TestHeaderChainResolution(ElectrumTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        constants.BitcoinRegtest.set_as_network()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        constants.BitcoinMainnet.set_as_network()

    def tearDown(self):
        super().tearDown()

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.interface = MockInterface(self.config)

    async def test_catchup_one_block_behind(self):
        """Single chain, but client is behind. The client's height is 5, server is on block 6.
        - first missing block found during *catchup* phase
        """
        ifa = self.interface
        ifa.tip = 6
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 6, 'mock': {CRM.CATCHUP:1, 'id': '06a', 'prev_id': '05a'}})
        res = await ifa.sync_until(ifa.tip)
        self.assertEqual((CRM.CATCHUP, 7), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 1)

    async def test_catchup_already_up_to_date(self):
        """Single chain, local chain tip already matches server tip."""
        ifa = self.interface
        ifa.tip = 5
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 5, 'mock': {CRM.CATCHUP:1, 'id': '05a', 'prev_id': '04a'}})
        res = await ifa.sync_until(ifa.tip)
        self.assertEqual((CRM.CATCHUP, 6), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 1)

    async def test_catchup_client_ahead_of_lagging_server(self):
        """Single chain, server is lagging."""
        ifa = self.interface
        ifa.tip = 3
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 3, 'mock': {CRM.CATCHUP:1, 'id': '03a', 'prev_id': '02a'}})
        res = await ifa.sync_until(ifa.tip)
        self.assertEqual((CRM.CATCHUP, 4), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 1)

    async def test_catchup_fast_forward(self):
        """Single chain, but client is behind. The client's height is 5, server is already on block 12.
        - first missing block found during *backward* phase
        """
        ifa = self.interface
        ifa.tip = 12
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 12, 'mock': {CRM.CATCHUP:1, 'id': '12a', 'prev_id': '11a'}})
        ifa.q.put_nowait({'block_height': 6, 'mock': {CRM.BACKWARD:1, 'id': '06a', 'prev_id': '05a'}})
        ifa.q.put_nowait({'block_height': 7, 'mock': {CRM.CATCHUP: 1, 'id': '07a', 'prev_id': '06a'}})
        ifa.q.put_nowait({'block_height': 8, 'mock': {CRM.CATCHUP: 1, 'id': '08a', 'prev_id': '07a'}})
        ifa.q.put_nowait({'block_height': 9, 'mock': {CRM.CATCHUP: 1, 'id': '09a', 'prev_id': '08a'}})
        res = await ifa.sync_until(ifa.tip, next_height=9)
        self.assertEqual((CRM.CATCHUP, 10), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 1)

    async def test_fork(self):
        """client starts on main chain, has no knowledge of any fork.
        server is on other side of chain split, the last common block is height 6.
        - first missing block found during *binary* phase
        - is *new* fork
        """
        ifa = self.interface
        ifa.tip = 8
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a", "06a", "07a", "08a", "09a", "10a", "11a", "12a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 8, 'mock': {CRM.CATCHUP:1, 'id': '08b', 'prev_id': '07b'}})
        ifa.q.put_nowait({'block_height': 7, 'mock': {CRM.BACKWARD:1, 'id': '07b', 'prev_id': '06a'}})
        ifa.q.put_nowait({'block_height': 5, 'mock': {CRM.BACKWARD:1, 'id': '05a', 'prev_id': '04a'}})
        ifa.q.put_nowait({'block_height': 6, 'mock': {CRM.BINARY:1, 'id': '06a', 'prev_id': '05a'}})
        res = await ifa.sync_until(ifa.tip, next_height=7)
        self.assertEqual((CRM.FORK, 8), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 2)

    async def test_can_connect_during_backward(self):
        """client starts on main chain. client already knows about another fork, which has local height 4.
        server is on that fork but has more blocks.
        - first missing block found during *backward* phase
        - is *existing* fork
        """
        ifa = self.interface
        ifa.tip = 8
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a", "06a", "07a", "08a", "09a", "10a", "11a", "12a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
            "03b": MockBlockchain(["00a", "01a", "02a", "03b", "04b"], ifa.bc_mgr, forkpoint=3),
        }
        ifa.q.put_nowait({'block_height': 8, 'mock': {CRM.CATCHUP:1, 'id': '08b', 'prev_id': '07b'}})
        ifa.q.put_nowait({'block_height': 7, 'mock': {CRM.BACKWARD:1, 'id': '07b', 'prev_id': '06b'}})
        ifa.q.put_nowait({'block_height': 5, 'mock': {CRM.BACKWARD:1, 'id': '05b', 'prev_id': '04b'}})
        ifa.q.put_nowait({'block_height': 6, 'mock': {CRM.CATCHUP:1, 'id': '06b', 'prev_id': '05b'}})
        res = await ifa.sync_until(ifa.tip, next_height=6)
        self.assertEqual((CRM.CATCHUP, 7), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 2)

    async def test_chain_false_during_binary(self):
        """client starts on main chain, has no knowledge of any fork.
        server is on other side of chain split, the last common block is height 3.
        - first missing block found during *binary* phase
        - is *new* fork
        """
        ifa = self.interface
        ifa.tip = 8
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a", "06a", "07a", "08a", "09a", "10a", "11a", "12a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
        }
        ifa.q.put_nowait({'block_height': 8, 'mock': {CRM.CATCHUP:1, 'id': '08b', 'prev_id': '07b'}})
        ifa.q.put_nowait({'block_height': 7, 'mock': {CRM.BACKWARD:1, 'id': '07b', 'prev_id': '06b'}})
        ifa.q.put_nowait({'block_height': 5, 'mock': {CRM.BACKWARD:1, 'id': '05b', 'prev_id': '04b'}})
        ifa.q.put_nowait({'block_height': 1, 'mock': {CRM.BACKWARD:1, 'id': '01a', 'prev_id': '00a'}})
        ifa.q.put_nowait({'block_height': 3, 'mock': {CRM.BINARY:1, 'id': '03a', 'prev_id': '02a'}})
        ifa.q.put_nowait({'block_height': 4, 'mock': {CRM.BINARY:1, 'id': '04b', 'prev_id': '03a'}})
        ifa.q.put_nowait({'block_height': 5, 'mock': {CRM.CATCHUP:1, 'id': '05b', 'prev_id': '04b'}})
        ifa.q.put_nowait({'block_height': 6, 'mock': {CRM.CATCHUP:1, 'id': '06b', 'prev_id': '05b'}})
        res = await ifa.sync_until(ifa.tip, next_height=6)
        self.assertEqual((CRM.CATCHUP, 7), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 2)

    async def test_chain_true_during_binary(self):
        """client starts on main chain. client already knows about another fork, which has local height 10.
        server is on that fork but has more blocks.
        - first missing block found during *binary* phase
        - is *existing* fork
        """
        ifa = self.interface
        ifa.tip = 20
        ifa.blockchain = MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a", "06a", "07a", "08a", "09a", "10a", "11a", "12a", "13a", "14a"], ifa.bc_mgr)
        ifa.bc_mgr.blockchains = {
            "00a": ifa.blockchain,
            "07b": MockBlockchain(["00a", "01a", "02a", "03a", "04a", "05a", "06a", "07b", "08b", "09b", "10b"], ifa.bc_mgr, forkpoint=7),
        }
        ifa.q.put_nowait({'block_height': 20, 'mock': {CRM.CATCHUP:1, 'id': '20b', 'prev_id': '19b'}})
        ifa.q.put_nowait({'block_height': 15, 'mock': {CRM.BACKWARD:1, 'id': '15b', 'prev_id': '14b'}})
        ifa.q.put_nowait({'block_height': 13, 'mock': {CRM.BACKWARD:1, 'id': '13b', 'prev_id': '12b'}})
        ifa.q.put_nowait({'block_height': 9, 'mock': {CRM.BACKWARD:1, 'id': '09b', 'prev_id': '08b'}})
        ifa.q.put_nowait({'block_height': 11, 'mock': {CRM.BINARY:1, 'id': '11b', 'prev_id': '10b'}})
        ifa.q.put_nowait({'block_height': 10, 'mock': {CRM.BINARY:1, 'id': '10b', 'prev_id': '09b'}})
        ifa.q.put_nowait({'block_height': 11, 'mock': {CRM.CATCHUP:1, 'id': '11b', 'prev_id': '10b'}})
        ifa.q.put_nowait({'block_height': 12, 'mock': {CRM.CATCHUP:1, 'id': '12b', 'prev_id': '11b'}})
        ifa.q.put_nowait({'block_height': 13, 'mock': {CRM.CATCHUP:1, 'id': '13b', 'prev_id': '12b'}})
        res = await ifa.sync_until(ifa.tip, next_height=13)
        self.assertEqual((CRM.CATCHUP, 14), res)
        self.assertEqual(ifa.q.qsize(), 0)
        self.assertEqual(len(ifa.bc_mgr.blockchains), 2)

    async def test_switch_away_from_server_stuck_below_reorg(self):
        """The main server is stuck below the forkpoint of a reorg (#11112).
        The reorg turns the chain object of the main interface into the losing branch,
        whose tip no server is on. We should still switch to a server at the tip of the best chain.
        """
        headers = test_blockchain.TestBlockchain.HEADERS
        network = self.interface.network
        chain = network.bc_mgr.get_best_chain()
        for name in "ABCDEFOPQ":
            chain.save_header(headers[name])
        stuck_iface = SimpleNamespace(
            server=ServerAddr.from_str('stuck-server:50000:t'), tip=5, tip_header=headers['F'], blockchain=chain)
        network.interface = stuck_iface
        network.default_server = stuck_iface.server
        # reorg: the fork G..J becomes the best chain, chain is left with O..Q
        fork = chain.fork(headers['G'])
        for name in "HIJ":
            fork.save_header(headers[name])
        self.assertEqual(fork, network.bc_mgr.get_best_chain())
        self.assertEqual((6, 8), (chain.forkpoint, chain.height()))
        good_iface = SimpleNamespace(
            server=ServerAddr.from_str('good-server:50000:t'), tip=9, tip_header=headers['J'], blockchain=fork)
        network.interfaces = {iface.server: iface for iface in (stuck_iface, good_iface)}

        await network.switch_lagging_interface()
        self.assertEqual(fork, stuck_iface.blockchain)
        self.assertEqual(good_iface, network.interface)


class TestServerExclusionList(ElectrumTestCase):

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.known_hosts = sorted(
            host for host, portmap in constants.net.DEFAULT_SERVERS.items() if 's' in portmap)
        assert len(self.known_hosts) >= 3

    def tearDown(self):
        network_module._INSTANCE = None
        super().tearDown()

    def _create_network(self) -> Network:
        network_module._INSTANCE = None
        return Network(self.config)

    def test_normalize_server_host(self):
        self.assertEqual("electrum.example.com", normalize_server_host("electrum.example.com"))
        self.assertEqual("electrum.example.com", normalize_server_host("  Electrum.Example.COM "))
        self.assertEqual("electrum.example.com", normalize_server_host("electrum.example.com:50002"))
        self.assertEqual("electrum.example.com", normalize_server_host("electrum.example.com:50001:t"))
        self.assertEqual("192.168.1.5", normalize_server_host("192.168.1.5"))
        self.assertEqual("192.168.1.5", normalize_server_host("192.168.1.5:50002:s"))
        self.assertEqual("2001:db8::1", normalize_server_host("2001:DB8::1"))
        self.assertEqual("2001:db8::1", normalize_server_host("[2001:db8::1]"))
        self.assertEqual("2001:db8::1", normalize_server_host("[2001:db8::1]:50002"))
        self.assertEqual("2001:db8::1", normalize_server_host("[2001:db8::1]:50002:s"))
        self.assertIsNone(normalize_server_host(""))
        self.assertIsNone(normalize_server_host("   "))
        self.assertIsNone(normalize_server_host("not a host"))
        self.assertIsNone(normalize_server_host("electrum.example.com:notaport"))
        self.assertIsNone(normalize_server_host(None))

    def test_filter_excluded(self):
        hostmap = {
            "a.example.com": {"s": "50002"},
            "B.example.com": {"s": "50002", "t": "50001"},
            "c.example.com": {"t": "50001"},
        }
        self.assertEqual(hostmap, filter_excluded(hostmap, []))
        self.assertEqual(
            {"a.example.com": {"s": "50002"}},
            filter_excluded(hostmap, ["b.example.com", "c.example.com", "d.example.com"]))

    async def test_exclusion_list_is_stored_in_config(self):
        network = self._create_network()
        self.assertEqual([], network.get_excluded_servers())
        self.assertFalse(network.is_server_excluded("a.example.com"))

        await network.set_server_excluded("A.example.com:50002:s", add=True)
        await network.set_server_excluded("a.example.com", add=True)  # duplicate
        await network.set_server_excluded("b.example.com", add=True)
        self.assertEqual(["a.example.com", "b.example.com"], self.config.NETWORK_EXCLUDED_SERVERS)
        self.assertEqual(["a.example.com", "b.example.com"], network.get_excluded_servers())
        # all ports and protocols of the host are excluded
        self.assertTrue(network.is_server_excluded("a.example.com"))
        self.assertTrue(network.is_server_excluded(ServerAddr.from_str("a.example.com:50002:s")))
        self.assertTrue(network.is_server_excluded(ServerAddr.from_str("A.example.com:50001:t")))
        self.assertFalse(network.is_server_excluded(ServerAddr.from_str("c.example.com:50002:s")))

        await network.set_server_excluded("a.example.com:50001:t", add=False)
        await network.set_server_excluded("c.example.com", add=False)  # was not in list
        self.assertEqual(["b.example.com"], self.config.NETWORK_EXCLUDED_SERVERS)
        self.assertFalse(network.is_server_excluded("a.example.com"))

        with self.assertRaises(ValueError):
            await network.set_server_excluded("not a host", add=True)
        self.assertEqual(["b.example.com"], self.config.NETWORK_EXCLUDED_SERVERS)

    async def test_invalid_entries_in_config_are_ignored(self):
        self.config.NETWORK_EXCLUDED_SERVERS = ["A.example.com", "not a host", 5, "a.example.com:50002:s"]
        network = self._create_network()
        self.assertEqual(["a.example.com"], network.get_excluded_servers())

    async def test_get_servers_skips_excluded(self):
        excluded_host, other_host = self.known_hosts[:2]
        self.config.NETWORK_EXCLUDED_SERVERS = [excluded_host, "bookmarked.example.com", "recent.example.com"]
        self.config.NETWORK_BOOKMARKED_SERVERS = ["bookmarked.example.com:50002:s"]
        network = self._create_network()
        network._recent_servers = [ServerAddr.from_str("recent.example.com:50002:s")]
        network.server_peers = {"peer.example.com": {"s": "50002"}}
        hostmap = network.get_servers()
        self.assertNotIn(excluded_host, hostmap)
        self.assertNotIn("bookmarked.example.com", hostmap)
        self.assertNotIn("recent.example.com", hostmap)
        self.assertIn(other_host, hostmap)

        await network.set_server_excluded(excluded_host, add=False)
        self.assertIn(excluded_host, network.get_servers())

    async def test_entry_with_port_excludes_all_ports_of_host(self):
        network = self._create_network()
        network._recent_servers = [
            ServerAddr.from_str("peer.example.com:50002:s"), ServerAddr.from_str("peer.example.com:50001:t")]
        network._allowed_protocols = {"s", "t"}
        self.assertEqual({"s": "50002", "t": "50001"}, network.get_servers()["peer.example.com"])

        await network.set_server_excluded("peer.example.com:50002:s", add=True)
        self.assertEqual(["peer.example.com"], self.config.NETWORK_EXCLUDED_SERVERS)
        self.assertNotIn("peer.example.com", network.get_servers())
        for server_str in ("peer.example.com:50002:s", "peer.example.com:50001:t", "peer.example.com:12345:s"):
            self.assertTrue(network.is_server_excluded(ServerAddr.from_str(server_str)))
        # the recently used servers on both ports of that host are not picked anymore
        for _ in range(20):
            self.assertNotEqual("peer.example.com", network._get_next_server_to_try().host)

    async def test_next_server_to_try_is_never_excluded(self):
        allowed_host = self.known_hosts[0]
        excluded_recent_server = ServerAddr.from_str("recent.example.com:50002:s")
        self.config.NETWORK_EXCLUDED_SERVERS = self.known_hosts[1:] + [excluded_recent_server.host]
        network = self._create_network()
        # recently used servers are tried first, unless they are excluded:
        network._recent_servers = [excluded_recent_server]
        for _ in range(20):
            server = network._get_next_server_to_try()
            self.assertEqual(allowed_host, server.host)

        await network.set_server_excluded(allowed_host, add=True)
        self.assertIsNone(network._get_next_server_to_try())

        await network.set_server_excluded(excluded_recent_server.host, add=False)
        self.assertEqual(excluded_recent_server, network._get_next_server_to_try())

    async def test_default_server_with_auto_connect_is_not_excluded(self):
        excluded_server = ServerAddr(self.known_hosts[0], 50002, protocol="s")
        self.config.NETWORK_EXCLUDED_SERVERS = self.known_hosts[:-1]
        self.config.NETWORK_AUTO_CONNECT = True
        # the main server that was used the last time:
        self.config.NETWORK_SERVER = str(excluded_server)
        network = self._create_network()
        self.assertEqual(self.known_hosts[-1], network.default_server.host)
        # same if no server is set in the config:
        self.config.NETWORK_SERVER = None
        network = self._create_network()
        self.assertEqual(self.known_hosts[-1], network.default_server.host)

    async def test_default_server_with_auto_connect_when_all_are_excluded(self):
        self.config.NETWORK_EXCLUDED_SERVERS = self.known_hosts
        self.config.NETWORK_AUTO_CONNECT = True
        self.config.NETWORK_SERVER = str(ServerAddr(self.known_hosts[0], 50002, protocol="s"))
        network = self._create_network()
        self.assertEqual(ServerAddr.from_str("localhost:1:s"), network.default_server)

    async def test_explicitly_selected_server_can_be_excluded(self):
        excluded_server = ServerAddr(self.known_hosts[0], 50002, protocol="s")
        self.config.NETWORK_EXCLUDED_SERVERS = [excluded_server.host]
        self.config.NETWORK_SERVER = str(excluded_server)
        for oneserver in (False, True):
            with self.subTest(oneserver=oneserver):
                self.config.NETWORK_AUTO_CONNECT = False
                self.config.NETWORK_ONESERVER = oneserver
                network = self._create_network()
                self.assertEqual(excluded_server, network.default_server)

    async def test_enabling_auto_connect_replaces_excluded_server(self):
        excluded_server = ServerAddr(self.known_hosts[0], 50002, protocol="s")
        self.config.NETWORK_EXCLUDED_SERVERS = self.known_hosts[:-1]
        self.config.NETWORK_AUTO_CONNECT = False
        self.config.NETWORK_SERVER = str(excluded_server)
        network = self._create_network()
        self.assertEqual(excluded_server, network.default_server)

        net_params = network.get_parameters()._replace(auto_connect=True)
        await network.set_parameters(net_params)
        self.assertEqual(self.known_hosts[-1], network.default_server.host)

    def _mock_connections(self, network: Network, servers: List[ServerAddr]):
        """Pretend that network is connected to servers, the first one being the main server."""
        class FakeInterface:
            def __init__(self, server):
                self.server = server
        closed = []  # type: List[ServerAddr]
        switched_to = []  # type: List[ServerAddr]
        async def close_interface(iface):
            closed.append(iface.server)
            network.interfaces.pop(iface.server, None)
        async def switch_to_interface(server):
            switched_to.append(server)
            network.default_server = server
        network.taskgroup = OldTaskGroup()
        network.interfaces = {server: FakeInterface(server) for server in servers}
        network.default_server = servers[0]
        network._close_interface = close_interface
        network.switch_to_interface = switch_to_interface
        return closed, switched_to

    async def test_excluding_connected_servers_with_auto_connect(self):
        self.config.NETWORK_AUTO_CONNECT = True
        network = self._create_network()
        main_server, server2, server3 = [ServerAddr(host, 50002, protocol="s") for host in self.known_hosts[:3]]
        closed, switched_to = self._mock_connections(network, [main_server, server2, server3])

        await network.set_server_excluded(server2.host, add=True)
        await asyncio.sleep(0)
        self.assertEqual([server2], closed)
        self.assertEqual([], switched_to)
        # excluding the main server makes us switch to another connected server
        await network.set_server_excluded(main_server.host, add=True)
        await asyncio.sleep(0)
        self.assertEqual([server3], switched_to)
        # removing from the list does not touch connections
        await network.set_server_excluded(main_server.host, add=False)
        await asyncio.sleep(0)
        self.assertEqual([server2], closed)
        self.assertEqual([server3], switched_to)

    async def test_excluding_only_connected_server_with_auto_connect(self):
        self.config.NETWORK_AUTO_CONNECT = True
        self.config.NETWORK_EXCLUDED_SERVERS = self.known_hosts[2:]
        network = self._create_network()
        main_server, other_server = [ServerAddr(host, 50002, protocol="s") for host in self.known_hosts[:2]]
        closed, switched_to = self._mock_connections(network, [main_server])

        await network.set_server_excluded(main_server.host, add=True)
        await asyncio.sleep(0)
        # we start connecting to a server that is not excluded
        self.assertEqual([other_server], switched_to)

    async def test_excluding_connected_servers_without_auto_connect(self):
        self.config.NETWORK_AUTO_CONNECT = False
        network = self._create_network()
        main_server, server2, server3 = [ServerAddr(host, 50002, protocol="s") for host in self.known_hosts[:3]]
        closed, switched_to = self._mock_connections(network, [main_server, server2, server3])

        await network.set_server_excluded(server2.host, add=True)
        await asyncio.sleep(0)
        # the main server was explicitly selected by the user, so we keep using it
        await network.set_server_excluded(main_server.host, add=True)
        await asyncio.sleep(0)
        self.assertEqual([server2], closed)
        self.assertEqual([], switched_to)


    # server blacklist (shipped with Electrum)

    def _create_network_with_blacklist(self, entries: List[str]) -> Network:
        with mock.patch.object(constants.net, '_cached_server_blacklist', entries):
            return self._create_network()

    def test_normalize_blacklist_entry(self):
        self.assertEqual("bad.example.com", normalize_blacklist_entry(" Bad.Example.com "))
        self.assertEqual("*.example.com", normalize_blacklist_entry("*.Example.com"))
        self.assertEqual("*.a.example.co.uk", normalize_blacklist_entry("*.a.example.co.uk"))
        self.assertEqual("203.0.113.7", normalize_blacklist_entry("203.0.113.7"))
        self.assertEqual("2001:db8::1", normalize_blacklist_entry("2001:DB8::1"))
        self.assertEqual("xn--alimentosnario-2nb.com", normalize_blacklist_entry("alimentosnariño.com"))
        self.assertEqual("*.xn--alimentosnario-2nb.com", normalize_blacklist_entry("*.alimentosnariño.com"))
        for entry in ("", "*", "*.", "*.com", "*.203.0.113.7", "a.*.example.com",
                      "not a host", "*.not a host", None, 5):
            with self.subTest(entry=entry):
                self.assertIsNone(normalize_blacklist_entry(entry))

    def test_host_matcher(self):
        matcher = HostMatcher(["*.example.com", "bad.example.org", "203.0.113.7"])
        self.assertEqual("*.example.com", matcher.match("example.com"))
        self.assertEqual("*.example.com", matcher.match("a.example.com"))
        self.assertEqual("*.example.com", matcher.match("a.b.Example.COM"))
        self.assertEqual("bad.example.org", matcher.match("BAD.example.org"))
        self.assertEqual("203.0.113.7", matcher.match("203.0.113.7"))
        for host in ("notexample.com", "example.com.evil.net", "example.org",
                     "a.bad.example.org", "203.0.113.70", "com"):
            with self.subTest(host=host):
                self.assertIsNone(matcher.match(host))
        self.assertEqual(
            {"other.example.net": {"s": "50002"}},
            filter_excluded({"a.example.com": {"s": "50002"}, "other.example.net": {"s": "50002"}}, ["*.example.com"]))

    def test_shipped_blacklist_is_valid(self):
        for net in (constants.BitcoinMainnet, constants.BitcoinTestnet, constants.BitcoinTestnet4):
            with self.subTest(net=net.NET_NAME):
                entries = net.SERVER_BLACKLIST
                if net is constants.BitcoinMainnet:
                    self.assertGreater(len(entries), 0)
                for entry in entries:
                    self.assertIsNotNone(normalize_blacklist_entry(entry), entry)
                # a hardcoded server on the blacklist should be removed from servers.json
                matcher = HostMatcher(normalize_blacklist_entry(entry) for entry in entries)
                for host in net.DEFAULT_SERVERS:
                    self.assertIsNone(matcher.match(host), host)

    async def test_blacklisted_servers_are_excluded(self):
        bad_host = self.known_hosts[0]
        network = self._create_network_with_blacklist(["*.example.com", bad_host, "not a host"])
        self.assertEqual(sorted(["*.example.com", bad_host]), network.get_server_blacklist())
        self.assertEqual([], network.get_excluded_servers())  # the user's own list is separate
        network._recent_servers = [
            ServerAddr.from_str("peer.example.com:50002:s"), ServerAddr.from_str("peer.example.net:50002:s")]
        hostmap = network.get_servers()
        self.assertNotIn(bad_host, hostmap)
        self.assertNotIn("peer.example.com", hostmap)
        self.assertIn("peer.example.net", hostmap)
        self.assertTrue(network.is_server_excluded(ServerAddr.from_str("a.b.example.com:50001:t")))
        for _ in range(20):
            self.assertNotEqual(bad_host, network._get_next_server_to_try().host)

    async def test_default_server_with_auto_connect_is_not_blacklisted(self):
        blacklisted_server = ServerAddr(self.known_hosts[0], 50002, protocol="s")
        self.config.NETWORK_AUTO_CONNECT = True
        self.config.NETWORK_SERVER = str(blacklisted_server)
        network = self._create_network_with_blacklist([blacklisted_server.host])
        self.assertNotEqual(blacklisted_server.host, network.default_server.host)
        # but the user can still select it explicitly
        self.config.NETWORK_AUTO_CONNECT = False
        network = self._create_network_with_blacklist([blacklisted_server.host])
        self.assertEqual(blacklisted_server, network.default_server)

    async def test_user_can_ignore_blacklist_entries(self):
        network = self._create_network_with_blacklist(["*.example.com", "bad.example.org"])
        self.assertTrue(network.is_server_excluded("a.example.com"))
        await network.set_blacklist_entry_allowed("*.Example.com", allowed=True)
        self.assertEqual(["*.example.com"], self.config.NETWORK_SERVER_BLACKLIST_ALLOWED)
        self.assertEqual(["*.example.com"], network.get_allowed_blacklist_entries())
        self.assertEqual(["bad.example.org"], network.get_active_blacklist_entries())
        self.assertFalse(network.is_server_excluded("a.example.com"))
        self.assertTrue(network.is_server_excluded("bad.example.org"))
        # still listed, so the GUI can offer to block it again
        self.assertEqual(["*.example.com", "bad.example.org"], network.get_server_blacklist())
        # the user's own list still applies
        await network.set_server_excluded("a.example.com", add=True)
        self.assertTrue(network.is_server_excluded("a.example.com"))
        self.assertFalse(network.is_server_excluded("b.example.com"))

        await network.set_blacklist_entry_allowed("*.example.com", allowed=False)
        self.assertEqual([], self.config.NETWORK_SERVER_BLACKLIST_ALLOWED)
        self.assertTrue(network.is_server_excluded("b.example.com"))
        with self.assertRaises(ValueError):
            await network.set_blacklist_entry_allowed("*.com", allowed=True)

    async def test_blacklist_can_be_turned_off(self):
        self.config.NETWORK_USE_SERVER_BLACKLIST = False
        network = self._create_network_with_blacklist(["*.example.com"])
        self.assertEqual([], network.get_active_blacklist_entries())
        self.assertFalse(network.is_server_excluded("a.example.com"))
        self.config.NETWORK_USE_SERVER_BLACKLIST = True
        self.assertTrue(network.is_server_excluded("a.example.com"))

    async def test_blocking_blacklist_entry_again_drops_connections(self):
        self.config.NETWORK_AUTO_CONNECT = True
        bad_host = self.known_hosts[1]
        self.config.NETWORK_SERVER_BLACKLIST_ALLOWED = [bad_host]
        network = self._create_network_with_blacklist([bad_host])
        main_server, server2, server3 = [ServerAddr(host, 50002, protocol="s") for host in self.known_hosts[:3]]
        closed, switched_to = self._mock_connections(network, [main_server, server2, server3])
        await network.set_blacklist_entry_allowed(bad_host, allowed=False)
        await asyncio.sleep(0)
        self.assertEqual([server2], closed)
        self.assertEqual([], switched_to)


    async def test_connected_ip_addr_is_checked(self):
        # the host name is not listed, but the address it resolved to is
        server = ServerAddr.from_str("innocent.example.com:50002:s")
        self.config.NETWORK_EXCLUDED_SERVERS = ["198.51.100.9"]
        self.config.NETWORK_AUTO_CONNECT = True
        network = self._create_network_with_blacklist(["203.0.113.7"])
        self.assertFalse(network.is_server_excluded(server))
        iface = SimpleNamespace(proxy=None, network=network, server=server, ip_addr=lambda: "203.0.113.7")
        self.assertFalse(Interface._is_connected_ip_addr_allowed(iface))
        # the host is now excluded for this session (not saved in the config)
        self.assertTrue(network.is_server_excluded(server))
        self.assertEqual(["198.51.100.9"], self.config.NETWORK_EXCLUDED_SERVERS)
        for ip_addr in ("198.51.100.9", "::ffff:198.51.100.9"):  # user list, also as IPv4-mapped IPv6
            with self.subTest(ip_addr=ip_addr):
                other = ServerAddr.from_str("other.example.com:50002:s")
                iface = SimpleNamespace(
                    proxy=None, network=network, server=other, ip_addr=lambda ip_addr=ip_addr: ip_addr)
                self.assertFalse(Interface._is_connected_ip_addr_allowed(iface))
                network._hosts_excluded_by_ip_addr.clear()
        # an address that is not listed, or one the user allowed, is fine
        await network.set_blacklist_entry_allowed("203.0.113.7", allowed=True)
        for ip_addr in ("203.0.113.7", "192.0.2.1", None):
            with self.subTest(ip_addr=ip_addr):
                iface = SimpleNamespace(
                    proxy=None, network=network, server=server, ip_addr=lambda ip_addr=ip_addr: ip_addr)
                self.assertTrue(Interface._is_connected_ip_addr_allowed(iface))

    async def test_connected_ip_addr_is_not_checked_through_proxy(self):
        server = ServerAddr.from_str("innocent.example.com:50002:s")
        network = self._create_network_with_blacklist(["203.0.113.7"])
        # through a proxy, the peer address is the proxy's: nothing to check
        iface = SimpleNamespace(proxy=object(), network=network, server=server, ip_addr=lambda: "203.0.113.7")
        self.assertTrue(Interface._is_connected_ip_addr_allowed(iface))
        self.assertFalse(network.is_server_excluded(server))

    async def test_connected_ip_addr_of_explicitly_selected_server(self):
        server = ServerAddr.from_str("innocent.example.com:50002:s")
        self.config.NETWORK_AUTO_CONNECT = False
        self.config.NETWORK_SERVER = str(server)
        network = self._create_network_with_blacklist(["203.0.113.7"])
        iface = SimpleNamespace(proxy=None, network=network, server=server, ip_addr=lambda: "203.0.113.7")
        self.assertTrue(Interface._is_connected_ip_addr_allowed(iface))

    # updating the server blacklist

    def test_parse_server_blacklist(self):
        self.assertEqual(["*.example.com", "203.0.113.7"], parse_server_blacklist(b'["203.0.113.7", "*.Example.com"]'))
        self.assertEqual([], parse_server_blacklist('[]'))
        for data in (b"", b"not json", b'{"a": 1}', b'"203.0.113.7"', b'["203.0.113.7", 5]',
                     b'["*.com"]', b'["not a host"]', b'\xff\xfe'):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    parse_server_blacklist(data)
        with self.assertRaises(ValueError):  # too large
            parse_server_blacklist(json.dumps(["a.example.com"] * (SERVER_BLACKLIST_MAX_BYTES // 10)))
        with self.assertRaises(ValueError):  # blocks most of the hardcoded servers
            parse_server_blacklist(json.dumps(self.known_hosts))

    def _mock_download(self, *, data: bytes = None, exc: Exception = None):
        """Replaces Network.async_send_http_on_proxy. Returns the list of requested urls."""
        requested_urls = []

        class FakeContent:
            async def read(self, n):
                return data[:n]

        class FakeResponse:
            content = FakeContent()

            def raise_for_status(self):
                if exc:
                    raise exc

        async def fake_send_http_on_proxy(method, url, *, on_finish=None, **kwargs):
            requested_urls.append(url)
            return await on_finish(FakeResponse())
        patcher = mock.patch.object(Network, 'async_send_http_on_proxy', staticmethod(fake_send_http_on_proxy))
        return patcher, requested_urls

    async def test_update_server_blacklist(self):
        network = self._create_network_with_blacklist(["*.example.com", "bad.example.org"])
        self.assertIsNone(network.get_server_blacklist_updated_at())
        self.assertTrue(network._is_server_blacklist_update_due())
        patcher, requested_urls = self._mock_download(data=b'["*.example.com", "new.example.net"]')
        with patcher:
            self.assertTrue(await network.update_server_blacklist())
        self.assertEqual([constants.net.SERVER_BLACKLIST_URL], requested_urls)
        self.assertTrue(constants.net.SERVER_BLACKLIST_URL.startswith("https://"))
        # downloaded entries are added; entries we were released with stay, even if the download lacks them
        self.assertEqual(["*.example.com", "bad.example.org", "new.example.net"], network.get_server_blacklist())
        self.assertTrue(network.is_server_excluded("new.example.net"))
        self.assertTrue(network.is_server_excluded("bad.example.org"))
        self.assertIsNotNone(network.get_server_blacklist_updated_at())
        self.assertFalse(network._is_server_blacklist_update_due())
        # the user can ignore downloaded entries too
        await network.set_blacklist_entry_allowed("new.example.net", allowed=True)
        self.assertFalse(network.is_server_excluded("new.example.net"))
        # the downloaded copy is used after a restart
        network = self._create_network_with_blacklist(["*.example.com", "bad.example.org"])
        self.assertEqual(["*.example.com", "bad.example.org", "new.example.net"], network.get_server_blacklist())
        self.assertFalse(network._is_server_blacklist_update_due())

    async def test_failed_update_keeps_the_list(self):
        network = self._create_network_with_blacklist(["bad.example.org"])
        for patcher, _urls in (
                self._mock_download(data=b"<html>not found</html>"),
                self._mock_download(data=b'["*.com"]'),
                self._mock_download(data=b"[]", exc=Exception("HTTP 404")),
                self._mock_download(data=b'["a.example.com", ' + b' ' * SERVER_BLACKLIST_MAX_BYTES + b']')):
            with patcher:
                self.assertFalse(await network.update_server_blacklist())
        self.assertEqual(["bad.example.org"], network.get_server_blacklist())
        self.assertIsNone(network.get_server_blacklist_updated_at())
        self.assertFalse(os.path.exists(network._get_downloaded_server_blacklist_path()))

    async def test_update_can_be_turned_off(self):
        self.config.NETWORK_UPDATE_SERVER_BLACKLIST = False
        network = self._create_network_with_blacklist(["bad.example.org"])
        self.assertFalse(network._is_server_blacklist_update_due())
        self.config.NETWORK_UPDATE_SERVER_BLACKLIST = True
        self.assertTrue(network._is_server_blacklist_update_due())
        # due again after a day
        network._set_downloaded_server_blacklist([], timestamp=int(time.time()) - SERVER_BLACKLIST_UPDATE_INTERVAL - 1)
        self.assertTrue(network._is_server_blacklist_update_due())
        network._set_downloaded_server_blacklist([], timestamp=int(time.time()) + 3600)  # clock went back
        self.assertTrue(network._is_server_blacklist_update_due())

    async def test_broken_downloaded_copy_is_ignored(self):
        path = os.path.join(self.config.path, "server_blacklist")
        for content in ("garbage", '{"timestamp": 1, "entries": ["*.com"]}', '{"entries": ["a.example.com"]}'):
            with self.subTest(content=content):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
                network = self._create_network_with_blacklist(["bad.example.org"])
                self.assertEqual(["bad.example.org"], network.get_server_blacklist())
                self.assertIsNone(network.get_server_blacklist_updated_at())

    async def test_update_drops_connections_to_new_entries(self):
        self.config.NETWORK_AUTO_CONNECT = True
        network = self._create_network_with_blacklist([])
        main_server, server2, server3 = [ServerAddr(host, 50002, protocol="s") for host in self.known_hosts[:3]]
        closed, switched_to = self._mock_connections(network, [main_server, server2, server3])
        patcher, _urls = self._mock_download(data=json.dumps([server2.host]).encode())
        with patcher:
            self.assertTrue(await network.update_server_blacklist())
        await asyncio.sleep(0)
        self.assertEqual([server2], closed)
        self.assertEqual([], switched_to)


if __name__ == "__main__":
    constants.BitcoinRegtest.set_as_network()
    unittest.main()
