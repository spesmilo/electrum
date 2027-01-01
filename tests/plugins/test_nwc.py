import asyncio
import json
from types import SimpleNamespace

from electrum import util
from electrum.invoices import PR_PAID, Request
from electrum.lnutil import PaymentFailure
from electrum.util import OldTaskGroup
from electrum.plugins.nwc.nwcserver import NWCServer

from .. import ElectrumTestCase
from .. import lnhelpers


class TestNWCServer(ElectrumTestCase):
    TESTNET = True

    async def test_budget_partial_mpp(self):
        """Ensure the pay_invoice method does its budget accounting correctly
        if LNWallet raises PaymentFailure with pending htlcs (e.g. if payee fails mpp partially)."""
        graph = lnhelpers.prepare_chans_and_peers_in_graph(self)
        alice, bob = graph.workers['alice'], graph.workers['bob']
        bob_peer = graph.peers[('bob', 'alice')]
        bob.enable_htlc_settle = False  # bob holds the htlc: he neither settles nor fails it
        amount_msat = 100_000_000
        lnaddr, invoice = lnhelpers.prepare_invoice(bob, amount_msat=amount_msat)
        client_pub = 'aa' * 32
        # the limit fits one such payment, but not two
        nwc = NWCServer(alice.config, alice.wallet, {client_pub: {'daily_limit_sat': 150_000}})

        # alice gives up on the payment while her htlc is still pending
        gave_up = asyncio.Event()
        orig_pay_to_node = alice.pay_to_node

        async def pay_to_node_that_gives_up(**kwargs):
            task = asyncio.ensure_future(orig_pay_to_node(**kwargs))
            await bob_peer.received_commitsig_event.wait()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            gave_up.set()
            raise PaymentFailure('giving up while htlcs are unresolved')

        alice.pay_to_node = pay_to_node_that_gives_up

        async with OldTaskGroup() as group:
            for peer in graph.peers.values():
                await group.spawn(peer._message_loop())
                await group.spawn(peer.htlc_switch())
            for peer in graph.peers.values():
                await peer.initialized
            nwc_task = await group.spawn(nwc.pay_invoice(invoice.lightning_invoice, None, client_pub))
            await util.wait_for2(gave_up.wait(), timeout=2)
            self.assertTrue(alice.has_unresolved_sent_htlcs(lnaddr.paymenthash))
            # budget still reserved while there are pending htlcs
            self.assertGreaterEqual(
                nwc.get_used_budget_msat(client_pub),
                amount_msat,
                "payment released from the budget while bob can still take the money",
            )
            # bob fulfills the htlc after alice gave up
            bob.enable_htlc_settle = True
            async with util.async_timeout(10):
                await nwc_task
            # NWCServer.pay_invoice returned, budget didn't get deducted again as the payment settled
            self.assertGreaterEqual(
                nwc.get_used_budget_msat(client_pub),
                amount_msat,
                "late settlement not counted against the budget",
            )
            await group.cancel_remaining()

    async def test_lookup_invoice_by_bolt11_reports_settled_incoming_invoice(self):
        """Regression test for https://github.com/spesmilo/electrum/issues/11447
        A settled incoming invoice looked up by its bolt11 string must be reported
        as "settled", same as when looked up by payment_hash."""
        graph = lnhelpers.prepare_chans_and_peers_in_graph(self)
        alice, bob = graph.workers['alice'], graph.workers['bob']
        amount_msat = 100_000_000
        lnaddr, invoice = lnhelpers.prepare_invoice(bob, amount_msat=amount_msat)
        # register the invoice as an incoming request in bob's wallet,
        # as if it had been created via make_invoice
        req = Request(
            outputs=[],
            message='coffee',
            time=lnaddr.date,
            amount_msat=amount_msat,
            exp=3600,
            height=0,
            payment_hash=lnaddr.paymenthash,
        )
        bob.wallet.add_payment_request(req)
        client_pub = 'aa' * 32
        nwc = NWCServer(bob.config, bob.wallet, {client_pub: {'daily_limit_sat': 150_000}})
        responses = []

        async def capture_response(to_pubkey_hex, content, response_event_id):
            responses.append(json.loads(content))

        nwc.send_encrypted_response = capture_response
        request_event = SimpleNamespace(pubkey=client_pub, id='bb' * 32)

        async with OldTaskGroup() as group:
            for peer in graph.peers.values():
                await group.spawn(peer._message_loop())
                await group.spawn(peer.htlc_switch())
            for peer in graph.peers.values():
                await peer.initialized
            result, log = await alice.pay_invoice(invoice)
            self.assertTrue(result)
            self.assertEqual(PR_PAID, bob.wallet.get_invoice_status(req))
            await nwc.handle_lookup_invoice(request_event, {"invoice": invoice.lightning_invoice})
            await group.cancel_remaining()

        self.assertEqual(1, len(responses), responses)
        self.assertEqual("lookup_invoice", responses[0]["result_type"])
        self.assertEqual("settled", responses[0]["result"]["state"])
