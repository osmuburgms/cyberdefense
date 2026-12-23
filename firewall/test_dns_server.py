#!/usr/bin/env python3
import unittest
from ipaddress import IPv4Address
from types import SimpleNamespace

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from attempts import WINDOW_SECONDS, Attempts
from dns_server import MAX_TTL, ClientMap, Policy, Resolver


LAB1, LAB2 = "192.168.20.11", "192.168.30.11"


def policy(*rules):
    return Policy({"version": "v", "lists": [{"id": "threats", "urls": []}], "rules": [
        {"action": action, "sources": sources, "domains": domains} for action, sources, domains in rules
    ]})


class PolicyTests(unittest.TestCase):
    def test_blocks_subdomains_but_not_similar_names(self):
        rules = policy(("block", None, {"youtube.com": "YouTube"}))
        client = IPv4Address(LAB1)
        self.assertEqual(rules.blocked(client, "youtube.com", {}), ("YouTube", None))
        self.assertEqual(rules.blocked(client, "m.www.youtube.com", {}), ("YouTube", None))
        self.assertIsNone(rules.blocked(client, "notyoutube.com", {}))
        self.assertIsNone(rules.blocked(client, "youtube.com.ec", {}))

    def test_source_and_allow_list(self):
        rules = policy(
            ("block", ["192.168.1.0/24", "192.168.20.0/24", "192.168.30.0/24"], {"x.com": "X"}),
            ("allow", ["192.168.30.0/24"], {"x.com": "X"}),
        )
        self.assertEqual(rules.blocked(IPv4Address(LAB1), "x.com", {}), ("X", None))
        self.assertIsNone(rules.blocked(IPv4Address(LAB2), "x.com", {}))

    def test_empty_group_applies_to_nobody(self):
        self.assertIsNone(policy(("block", [], {"x.com": "X"})).blocked(IPv4Address(LAB1), "x.com", {}))


    def test_lists_apply_after_the_rules_of_the_administrator(self):
        lists = {"threats": frozenset({"malo.com", "x.com", "falso.com"})}
        rules = policy(("block", None, {"x.com": "X"}), ("allow", None, {"falso.com": "falso.com"}))
        client = IPv4Address(LAB1)
        self.assertEqual(rules.blocked(client, "www.malo.com", lists), ("malo.com", "threats"))
        self.assertEqual(rules.blocked(client, "x.com", lists), ("X", None))
        self.assertIsNone(rules.blocked(client, "falso.com", lists))
        self.assertIsNone(rules.blocked(client, "bueno.com", lists))
        # Una lista que el administrador desactivó ya no se consulta.
        rules.lists = []
        self.assertIsNone(rules.blocked(client, "malo.com", lists))


class ClientMapTests(unittest.TestCase):
    def test_recovers_the_real_address(self):
        real = ClientMap("10.66.0.0/16=192.168.0.0/16")
        self.assertEqual(str(real("10.66.20.11")), LAB1)
        self.assertEqual(str(real("192.168.122.50")), "192.168.122.50")
        self.assertEqual(str(ClientMap("")("10.66.20.11")), "10.66.20.11")


class AttemptsTests(unittest.TestCase):
    def test_groups_queries_by_window_and_survives_a_failed_report(self):
        now = [WINDOW_SECONDS * 10.0]
        attempts = Attempts(clock=lambda: now[0])
        client = IPv4Address(LAB1)
        attempts.add(client, "YouTube", "youtube.com")
        attempts.add(client, "YouTube", "ytimg.com")
        sent = attempts.take()
        self.assertEqual([event["queries"] for event in sent], [2])
        attempts.add(client, "YouTube", "youtube.com")
        attempts.restore(sent)
        self.assertEqual([event["queries"] for event in attempts.take()], [3])
        attempts.add(client, "YouTube", "youtube.com")
        now[0] += WINDOW_SECONDS
        attempts.add(client, "YouTube", "youtube.com")
        self.assertEqual(len(attempts.take()), 2)


class ResolverTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.records = ["192.0.2.1"]
        self.online = True
        self.resolver = Resolver([], ClientMap(""), Attempts(), SimpleNamespace(domains={}), forward=self.forward)
        self.resolver.policy = policy(("block", None, {"youtube.com": "YouTube"}))

    async def forward(self, query):
        if not self.online:
            return None
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text(query.question[0].name, 3600, "IN", "A", *self.records))
        return response

    async def ask(self, name, udp=True, **options):
        query = dns.message.make_query(name, "A", **options)
        return dns.message.from_wire(await self.resolver.answer(query.to_wire(), LAB1, udp))

    async def test_denies_blocked_and_forwards_the_rest(self):
        self.assertEqual((await self.ask("WWW.YouTube.com")).rcode(), dns.rcode.NXDOMAIN)
        allowed = await self.ask("espol.edu.ec")
        self.assertEqual(allowed.rcode(), dns.rcode.NOERROR)
        self.assertEqual(allowed.answer[0].ttl, MAX_TTL)
        self.assertEqual([event["target"] for event in self.resolver.attempts.take()], ["YouTube"])

    async def test_browser_canary_is_denied_without_counting(self):
        self.assertEqual((await self.ask("use-application-dns.net")).rcode(), dns.rcode.NXDOMAIN)
        self.assertEqual(self.resolver.attempts.take(), [])

    async def test_large_answers_move_to_tcp(self):
        self.records = [f"192.0.2.{number}" for number in range(1, 120)]
        self.assertTrue((await self.ask("grande.example")).flags & dns.flags.TC)
        self.assertEqual(len((await self.ask("grande.example", udp=False)).answer[0]), 119)

    async def test_upstream_failure_and_garbage(self):
        self.online = False
        self.assertEqual((await self.ask("espol.edu.ec")).rcode(), dns.rcode.SERVFAIL)
        self.assertIsNone(await self.resolver.answer(b"basura", LAB1, True))


if __name__ == "__main__":
    unittest.main()
