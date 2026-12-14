from unittest import TestCase

from electrum import lnurl


class TestLnurl(TestCase):
    def test_decode(self):
        LNURL = (
            "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E5K7TELWY7NXENRXVMRGDTZXSENJCM98PJNWXQ96S9"
        )
        url = lnurl.decode_lnurl(LNURL)
        self.assertEqual("https://service.io/?q=3fc3645b439ce8e7", url)

    def test_encode(self):
        lnurl_ = lnurl.encode_lnurl("https://jhoenicke.de/.well-known/lnurlp/mempool")
        self.assertEqual(
            "LNURL1DP68GURN8GHJ76NGDAJKU6TRDDJJUER99UH8WETVDSKKKMN0WAHZ7MRWW4EXCUP0D4JK6UR0DAKQHMHNX2",
            lnurl_)

    def test_lightning_address_to_url(self):
        for address, expected in (
            ("mempool@jhoenicke.de",
             "https://jhoenicke.de/.well-known/lnurlp/mempool"),
            ("first.last@sub.domain.example.co.uk",
             "https://sub.domain.example.co.uk/.well-known/lnurlp/first.last"),
            ("Some_User-1@Example.COM",
             "https://Example.COM/.well-known/lnurlp/Some_User-1"),
            ("user-with+tag@domain.com",
             "https://domain.com/.well-known/lnurlp/user-with+tag")
        ):
            self.assertEqual(expected, lnurl.lightning_address_to_url(address))

        # only one tag
        for address in (
            "+user@domain.com",
            "user++tag@domain.com",
            "user+tag+@domain.com",
            "user+tag+othertag@domain.com",
            "user+@domain.com",
        ):
            self.assertIsNone(lnurl.lightning_address_to_url(address), f"should be rejected: {address!r}")

    def test_lightning_address_to_url_rejects_url_metacharacters(self):
        """username and domain are interpolated into the url, so they must not be able to
        steer the request elsewhere."""
        for address in (
            # path traversal / path append
            "../../admin/reset@bank.com",
            "a/b@bank.com",
            "..@bank.com",
            ".@bank.com",
            # percent-encoding, which the server may well decode back into a '/'
            "a%2e%2e%2fadmin@bank.com",
            # query and fragment
            "user?redirect=evil@bank.com",
            "user#@bank.com",
            # host trickery
            "user@bank.com/x.y",
            "user@bank.com:8443",
            "user@bank.com@evil.com",
            "user@127.0.0.1",
            # trailing newline
            "user@bank.com\n",
            # not an address at all
            "user@localhost",
            "userbank.com",
            "",
        ):
            self.assertIsNone(lnurl.lightning_address_to_url(address), f"should be rejected: {address!r}")

    def test_parse_lnurl3_response(self):
        # Test successful parsing with all fields
        sample_response = {
            'callback': 'https://service.io/withdraw?sessionid=123',
            'k1': 'abcdef1234567890',
            'defaultDescription': 'Withdraw from service',
            'minWithdrawable': 10_000_000,
            'maxWithdrawable': 100_000_000,
        }

        result = lnurl._parse_lnurl3_response(sample_response)

        self.assertEqual('https://service.io/withdraw?sessionid=123', result.callback_url)
        self.assertEqual('abcdef1234567890', result.k1)
        self.assertEqual('Withdraw from service', result.default_description)
        self.assertEqual(10_000, result.min_withdrawable_sat)
        self.assertEqual(100_000, result.max_withdrawable_sat)
        # callback_url and k1 redeem the withdrawal, they must not end up in logs
        self.assertIn('service.io', repr(result))
        self.assertNotIn('sessionid', repr(result))
        self.assertNotIn('abcdef1234567890', repr(result))

        # Test with .onion URL
        onion_response = {
            'callback': 'http://robosatsy56bwqn56qyadmcxkx767hnabg4mihxlmgyt6if5gnuxvzad.onion/withdraw?sessionid=123',
            'k1': 'abcdef1234567890',
            'minWithdrawable': 10_000_000,
            'maxWithdrawable': 100_000_000
        }

        result = lnurl._parse_lnurl3_response(onion_response)
        self.assertEqual('http://robosatsy56bwqn56qyadmcxkx767hnabg4mihxlmgyt6if5gnuxvzad.onion/withdraw?sessionid=123',
                         result.callback_url)
        self.assertEqual('', result.default_description)  # Missing defaultDescription uses empty string

        # Test missing callback (should raise error)
        no_callback_response = {
            'k1': 'abcdef1234567890',
            'minWithdrawable': 10_000_000,
            'maxWithdrawable': 100_000_000
        }

        with self.assertRaises(lnurl.LNURLError):
            lnurl._parse_lnurl3_response(no_callback_response)

        # Test unsafe callback URL
        unsafe_response = {
            'callback': 'http://service.io/withdraw?sessionid=123',  # HTTP URL
            'k1': 'abcdef1234567890',
            'minWithdrawable': 10_000_000,
            'maxWithdrawable': 100_000_000
        }

        with self.assertRaises(lnurl.LNURLError):
            lnurl._parse_lnurl3_response(unsafe_response)

        # Test missing k1 (should raise error)
        no_k1_response = {
            'callback': 'https://service.io/withdraw?sessionid=123',
            'minWithdrawable': 10_000_000,
            'maxWithdrawable': 100_000_000
        }

        with self.assertRaises(lnurl.LNURLError):
            lnurl._parse_lnurl3_response(no_k1_response)

        # Test missing withdrawable amounts (should raise error)
        no_amounts_response = {
            'callback': 'https://service.io/withdraw?sessionid=123',
            'k1': 'abcdef1234567890',
        }

        with self.assertRaises(lnurl.LNURLError):
            lnurl._parse_lnurl3_response(no_amounts_response)

        # Test malformed withdrawable amounts (should raise error)
        bad_amounts_response = {
            'callback': 'https://service.io/withdraw?sessionid=123',
            'k1': 'abcdef1234567890',
            'minWithdrawable': 'this is not a number',
            'maxWithdrawable': 100_000_000
        }

        with self.assertRaises(lnurl.LNURLError):
            lnurl._parse_lnurl3_response(bad_amounts_response)
