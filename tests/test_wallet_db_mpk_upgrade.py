import unittest

from electrum.wallet_db import WalletDBUpgrader


class TestConvertVersion75(unittest.TestCase):

    def test_strips_prefixed_old_mpk(self):
        # Reproduce the wallet shape from #11170: an old-style keystore whose
        # mpk carries the '04' uncompressed-point prefix (130 hex chars).
        bare = 'ab' * 64
        data = {
            'seed_version': 74,
            'wallet_type': 'standard',
            'keystore': {'type': 'old', 'mpk': '04' + bare},
        }
        WalletDBUpgrader(data)._convert_version_75()
        self.assertEqual(data['keystore']['mpk'], bare)
        self.assertEqual(data['seed_version'], 75)

    def test_bare_mpk_unchanged(self):
        bare = 'ab' * 64
        data = {
            'seed_version': 74,
            'wallet_type': 'standard',
            'keystore': {'type': 'old', 'mpk': bare},
        }
        WalletDBUpgrader(data)._convert_version_75()
        self.assertEqual(data['keystore']['mpk'], bare)
        self.assertEqual(data['seed_version'], 75)

    def test_other_keystore_types_untouched(self):
        data = {
            'seed_version': 74,
            'wallet_type': 'standard',
            'keystore': {'type': 'bip32', 'xpub': '04' + 'ab' * 64},
        }
        WalletDBUpgrader(data)._convert_version_75()
        self.assertEqual(data['keystore']['xpub'], '04' + 'ab' * 64)
        self.assertEqual(data['seed_version'], 75)


if __name__ == '__main__':
    unittest.main()
