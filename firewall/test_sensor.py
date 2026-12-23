#!/usr/bin/env python3
import struct
import tempfile
import unittest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from attempts import Attempts
from sensor import ESP, GRE, PACKET_OUTGOING, TCP, UDP, Classifier, Packet, Policy, Sensor, build_filter, parse, switch_ports


PC, GATEWAY, OUTSIDE = "192.168.20.11", "192.168.20.1", "203.0.113.10"
VPN = [{"protocol": "udp", "ports": [500, 51820]}, {"protocol": "tcp", "ports": [1194]}, {"protocol": "gre", "ports": []}]


def frame(protocol, port=0, source=PC, destination=OUTSIDE, flags=0x02, options=b"", fragment=0):
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45 + len(options) // 4, 0, 0, 0, fragment, 64, protocol, 0,
        IPv4Address(source).packed, IPv4Address(destination).packed,
    )
    ports = struct.pack("!HH", 40000, port)
    body = ports + (struct.pack("!IIBBHHH", 0, 0, 0x50, flags, 0, 0, 0) if protocol == TCP else b"\0" * 4)
    return b"\0" * 12 + b"\x08\x00" + header + options + body


class ParseTests(unittest.TestCase):
    def test_reads_the_destination(self):
        self.assertEqual(parse(frame(UDP, 53)), Packet(IPv4Address(PC), IPv4Address(OUTSIDE), UDP, 53))
        self.assertEqual(parse(frame(TCP, 853, options=b"\0" * 8)).port, 853)
        self.assertIsNone(parse(frame(GRE)).port)

    def test_ignores_what_does_not_start_a_connection(self):
        self.assertIsNone(parse(frame(TCP, 853, flags=0x10)))
        self.assertIsNone(parse(frame(TCP, 853, flags=0x12)))
        self.assertIsNone(parse(frame(UDP, 53, fragment=100)))
        self.assertIsNone(parse(frame(UDP, 53)[:35]))
        self.assertIsNone(parse(b"\0" * 12 + b"\x86\xdd" + b"\0" * 60))


class ClassifierTests(unittest.TestCase):
    def setUp(self):
        self.classify = Classifier([IPv4Network("192.168.20.0/24")], {IPv4Address(GATEWAY)})

    def found(self, protocol, port=None, source=PC, destination=OUTSIDE):
        return self.classify(Packet(IPv4Address(source), IPv4Address(destination), protocol, port))

    def test_reports_other_dns_but_not_the_gateway(self):
        self.assertEqual(self.found(UDP, 53), ("DNS externo", "evasion"))
        self.assertEqual(self.found(TCP, 853), ("DNS cifrado", "evasion"))
        self.assertIsNone(self.found(UDP, 53, destination=GATEWAY))
        self.assertIsNone(self.found(TCP, 443))

    def test_ignores_replies_and_other_networks(self):
        self.assertIsNone(self.found(UDP, 51820, source=OUTSIDE, destination=PC))
        self.assertIsNone(self.found(UDP, 53, source=GATEWAY))

    def test_reports_vpn_only_while_blocked_and_not_allowed(self):
        self.assertIsNone(self.found(UDP, 51820))
        self.classify.policy = Policy({"vpn": VPN, "allow": [
            {"source": "192.168.20.12/32", "destination": None, "protocol": "any", "ports": []},
            {"source": None, "destination": "198.51.100.7/32", "protocol": "udp", "ports": [51820]},
        ]})
        self.assertEqual(self.found(UDP, 51820), ("VPN WireGuard", "vpn"))
        self.assertEqual(self.found(GRE), ("VPN PPTP", "vpn"))
        self.assertIsNone(self.found(ESP))
        self.assertIsNone(self.found(UDP, 51820, source="192.168.20.12"))
        self.assertIsNone(self.found(UDP, 51820, destination="198.51.100.7"))
        self.assertEqual(self.found(UDP, 500, destination="198.51.100.7"), ("VPN IPsec", "vpn"))


class SensorTests(unittest.TestCase):
    def setUp(self):
        self.sensor = Sensor(
            Classifier([IPv4Network("192.168.20.0/24")], {IPv4Address(GATEWAY)}), Attempts(),
            fetch=None, report=None, ports=lambda: {"lab1pc1-e1"},
        )
        self.sensor.refresh_ports()

    def test_counts_each_packet_once_and_only_on_switch_ports(self):
        self.sensor.handle(frame(UDP, 53), "lab1pc1-e1", 0)
        self.sensor.handle(frame(UDP, 53), "gateway-e2", PACKET_OUTGOING)
        self.sensor.handle(frame(UDP, 53), "wlp1s0", 0)
        event, = self.sensor.attempts.take()
        self.assertEqual((event["client"], event["target"], event["domain"], event["queries"]), (PC, "DNS externo", f"{OUTSIDE}:53", 1))

    def test_finds_switch_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("ovs-system", "virbr0", "lab1pc1-e1", "lab1pc1-e2", "wlan0"):
                (root / name).mkdir()
            (root / "lab1pc1-e1/master").symlink_to(root / "ovs-system")
            (root / "lab1pc1-e2/master").symlink_to(root / "virbr0")
            self.assertEqual(switch_ports(root), {"lab1pc1-e1"})

    def test_filter_jumps_stay_inside_the_program(self):
        for vpn in (set(), {(UDP, 500), (TCP, 1194), (GRE, None), (ESP, None)}):
            program = build_filter(vpn)
            for index, (_code, yes, no, _value) in enumerate(program):
                self.assertTrue(0 <= min(yes, no) and max(yes, no) < 256)
                self.assertLess(index + max(yes, no), len(program) - 1 + (index == len(program) - 1))


if __name__ == "__main__":
    unittest.main()
