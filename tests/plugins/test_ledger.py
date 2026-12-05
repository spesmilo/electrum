from unittest import TestCase, mock

from electrum import constants
from electrum.plugins.ledger import ledger


class TestLedgerNetwork(TestCase):

    @mock.patch.object(ledger, 'Chain', mock.sentinel, create=True)
    def test_get_chain(self):
        for network, expected in (
            (constants.BitcoinMainnet, mock.sentinel.MAIN),
            (constants.BitcoinTestnet, mock.sentinel.TEST),
            (constants.BitcoinTestnet4, mock.sentinel.TEST),
            (constants.BitcoinSignet, mock.sentinel.SIGNET),
            (constants.BitcoinRegtest, mock.sentinel.REGTEST),
        ):
            with self.subTest(network=network.NET_NAME), mock.patch.object(constants, 'net', network):
                self.assertIs(ledger.get_chain(), expected)

    def test_unsupported_network(self):
        with mock.patch.object(constants, 'net', constants.BitcoinSimnet):
            with self.assertRaises(ValueError):
                ledger.get_chain()
