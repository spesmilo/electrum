import unittest

import electrum_ecc as ecc

from electrum.keystore import Old_KeyStore
from electrum.util import BitcoinException


def _bare_mpk() -> str:
    priv = ecc.ECPrivkey.from_secret_scalar(1)
    return priv.get_public_key_bytes(compressed=False)[1:].hex()


class TestOldKeyStoreMpk(unittest.TestCase):

    def test_normalize_strips_04_prefix(self):
        bare = _bare_mpk()
        self.assertEqual(len(bare), 128)
        self.assertEqual(Old_KeyStore._normalize_mpk('04' + bare), bare)
        self.assertEqual(Old_KeyStore._normalize_mpk(bare), bare)
        self.assertIsNone(Old_KeyStore._normalize_mpk(None))

    def test_prefixed_mpk_from_wallet_file(self):
        # Wallet files that store the mpk with its '04' prefix used to crash
        # wallet loading with InvalidECPointException (#11170); the mpk is
        # now normalized on load and derives the same pubkeys.
        bare = _bare_mpk()
        expected = Old_KeyStore.get_pubkey_from_mpk(bare, 0, 0)
        ks = Old_KeyStore({'mpk': '04' + bare})
        self.assertEqual(ks.mpk, bare)
        self.assertEqual(ks.derive_pubkey(0, 0), expected)

    def test_invalid_point_raises_bitcoin_exception(self):
        bad = 'ff' * 64  # x >= curve order p, never a valid point
        with self.assertRaises(BitcoinException):
            Old_KeyStore.get_pubkey_from_mpk(bad, 0, 0)


if __name__ == '__main__':
    unittest.main()
