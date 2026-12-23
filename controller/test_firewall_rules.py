#!/usr/bin/env python3
import unittest
from types import SimpleNamespace

from firewall_rules import FIREWALL_COOKIE, PRIORITIES, compile_rule, compile_rules, flow_key
from ryu_ips_controller import MITIGATION_COOKIE, MITIGATION_PRIORITY


class FirewallRulesTests(unittest.TestCase):
    def test_ips_mitigation_always_wins(self):
        self.assertLess(max(PRIORITIES.values()), MITIGATION_PRIORITY)
        self.assertNotEqual(FIREWALL_COOKIE, MITIGATION_COOKIE)

    def test_block_expands_ports(self):
        flows = compile_rule({
            "action": "block", "source": "192.168.20.0/24",
            "destination": "192.168.1.10/32", "protocol": "tcp", "ports": [22, 80],
        })
        self.assertEqual({dict(fields)["tcp_dst"] for _, fields in flows}, {22, 80})
        for priority, fields in flows:
            self.assertEqual(priority, PRIORITIES["block"])
            self.assertEqual(dict(fields)["ipv4_src"], "192.168.20.0/24")
            self.assertEqual(dict(fields)["ipv4_dst"], "192.168.1.10")

    def test_allow_includes_the_reply(self):
        flows = [dict(fields) for _, fields in compile_rule({
            "action": "allow", "source": "192.168.1.11", "destination": "192.168.1.10",
            "protocol": "tcp", "ports": [80],
        })]
        self.assertEqual(len(flows), 2)
        self.assertIn({"eth_type": 0x0800, "ip_proto": 6, "ipv4_src": "192.168.1.10",
                       "ipv4_dst": "192.168.1.11", "tcp_src": 80}, flows)

    def test_rejects_unsafe_or_invalid_rules(self):
        for rule in (
            {"action": "block"},
            {"action": "block", "source": "0.0.0.0/0", "protocol": "tcp"},
            {"action": "drop", "source": "192.168.1.10"},
            {"action": "block", "source": "no-es-ip"},
            {"action": "block", "source": "192.168.1.10", "ports": [80]},
            {"action": "block", "source": "192.168.1.10", "protocol": "tcp", "ports": [70000]},
            {"action": "block", "source": "192.168.1.10", "protocol": "tcp", "ports": [True]},
        ):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                compile_rules([rule])

    def test_tunnels_can_be_blocked_everywhere(self):
        self.assertEqual(
            compile_rule({"action": "block", "protocol": "gre"}),
            {(PRIORITIES["block"], (("eth_type", 0x0800), ("ip_proto", 47)))},
        )

    def test_switch_flows_match_compiled_flows(self):
        expected = compile_rule({"action": "block", "source": "192.168.20.0/24"})
        flow = SimpleNamespace(priority=PRIORITIES["block"], match={
            "eth_type": 0x0800, "ipv4_src": ("192.168.20.0", "255.255.255.0"),
        })
        self.assertEqual({flow_key(flow)}, expected)


if __name__ == "__main__":
    unittest.main()
