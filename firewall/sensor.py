#!/usr/bin/env python3
"""Sensor de evasión: registra los intentos de saltarse el filtro.

Escucha los puertos del switch SDN, antes de que las reglas descarten los
paquetes. Solo observa: no bloquea ni envía alertas. Detecta por puerto y
protocolo, así que no reconoce una VPN o un DNS disfrazados de HTTPS.
"""

import ctypes
import logging
import os
import signal
import socket
import struct
import threading
import time
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import NamedTuple
from urllib.error import URLError

from attempts import Attempts
from backend_client import call


POLL_SECONDS = 3
READY_FILE = Path("/tmp/cyberdefense-firewall-ready")
SYS_NET = Path("/sys/class/net")
# Interfaz del núcleo que agrupa los puertos de Open vSwitch.
OVS_MASTER = "ovs-system"

ETH_P_ALL, ETH_P_IP = 0x0003, 0x0800
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26
ICMP, TCP, UDP, GRE, ESP = 1, 6, 17, 47, 50
PROTOCOLS = {"icmp": ICMP, "tcp": TCP, "udp": UDP, "gre": GRE, "esp": ESP}
SYN, ACK = 0x02, 0x10

DNS_PORT, ENCRYPTED_DNS_PORT = 53, 853
VPN_NAMES = {
    (UDP, 500): "IPsec", (UDP, 4500): "IPsec", (ESP, None): "IPsec",
    (UDP, 1194): "OpenVPN", (TCP, 1194): "OpenVPN", (UDP, 51820): "WireGuard",
    (UDP, 1701): "L2TP", (TCP, 1723): "PPTP", (GRE, None): "PPTP",
}

log = logging.getLogger("sensor")


class Packet(NamedTuple):
    source: IPv4Address
    destination: IPv4Address
    protocol: int
    port: int | None


def parse(frame: bytes) -> Packet | None:
    """Destino de un paquete IPv4. De TCP solo interesa el inicio de conexión."""
    if len(frame) < 34 or struct.unpack_from("!H", frame, 12)[0] != ETH_P_IP or frame[14] >> 4 != 4:
        return None
    protocol, port = frame[23], None
    if protocol in (TCP, UDP):
        start = 14 + (frame[14] & 0x0F) * 4
        is_fragment = struct.unpack_from("!H", frame, 20)[0] & 0x1FFF
        if is_fragment or len(frame) < start + (14 if protocol == TCP else 4):
            return None
        if protocol == TCP and frame[start + 13] & (SYN | ACK) != SYN:
            return None
        port = struct.unpack_from("!H", frame, start + 2)[0]
    return Packet(IPv4Address(frame[26:30]), IPv4Address(frame[30:34]), protocol, port)


class Policy:
    """VPN que se bloquean ahora y reglas de red que permiten excepciones."""

    def __init__(self, document: dict):
        self.vpn = {
            (PROTOCOLS[item["protocol"]], port)
            for item in document["vpn"] for port in item["ports"] or [None]
        }
        self.allow = [
            (
                IPv4Network(rule["source"] or "0.0.0.0/0"),
                IPv4Network(rule["destination"] or "0.0.0.0/0"),
                PROTOCOLS.get(rule["protocol"]),
                set(rule["ports"]),
            )
            for rule in document["allow"]
        ]

    def allows(self, packet: Packet) -> bool:
        return any(
            packet.source in source and packet.destination in destination
            and protocol in (None, packet.protocol) and (not ports or packet.port in ports)
            for source, destination, protocol, ports in self.allow
        )


NOTHING = Policy({"vpn": [], "allow": []})


class Classifier:
    def __init__(self, networks: list[IPv4Network], dns_servers: set[IPv4Address]):
        self.networks = networks
        self.dns_servers = dns_servers
        self.policy = NOTHING

    def __call__(self, packet: Packet) -> tuple[str, str] | None:
        """Nombre del intento y su tipo; None si el paquete es normal."""
        if packet.source in self.dns_servers or not any(packet.source in network for network in self.networks):
            return None
        if packet.protocol in (TCP, UDP):
            if packet.port == DNS_PORT:
                return None if packet.destination in self.dns_servers else ("DNS externo", "evasion")
            if packet.port == ENCRYPTED_DNS_PORT:
                return "DNS cifrado", "evasion"
        key = packet.protocol, packet.port
        if key in self.policy.vpn and not self.policy.allows(packet):
            return f"VPN {VPN_NAMES[key]}" if key in VPN_NAMES else "VPN", "vpn"
        return None


def build_filter(vpn: set[tuple[int, int | None]]) -> list[tuple[int, int, int, int]]:
    """Filtro BPF: el núcleo descarta lo demás y un ataque no satura al sensor."""
    LDB, LDH, LDW, LDX_IP = 0x30, 0x28, 0x20, 0xB1
    LDB_X, LDH_X, AND, JEQ, JSET, RET = 0x50, 0x48, 0x54, 0x15, 0x45, 0x06
    PACKET_TYPE = 0xFFFFF000 + 4

    def one_of(values) -> list[tuple]:
        return [(JEQ, "accept", None, value) for value in sorted(values)]

    def ports(protocol: int) -> set[int]:
        return {DNS_PORT, ENCRYPTED_DNS_PORT, *(port for kind, port in vpn if kind == protocol)}

    transport = [(LDH, None, None, 20), (JSET, "drop", None, 0x1FFF), (LDX_IP, None, None, 14)]
    program = [
        (LDH, None, None, 12), (JEQ, None, "drop", ETH_P_IP),
        (LDW, None, None, PACKET_TYPE), (JEQ, "drop", None, PACKET_OUTGOING),
        (LDB, None, None, 23),
        *one_of(protocol for protocol, port in vpn if port is None),
        (JEQ, "tcp", None, TCP), (JEQ, None, "drop", UDP),
        *transport, (LDH_X, None, None, 16), *one_of(ports(UDP)), (RET, None, None, 0),
        "tcp",
        *transport, (LDB_X, None, None, 27), (AND, None, None, SYN | ACK), (JEQ, None, "drop", SYN),
        (LDH_X, None, None, 16), *one_of(ports(TCP)),
        "drop", (RET, None, None, 0),
        "accept", (RET, None, None, 0xFFFF),
    ]
    labels, instructions = {}, []
    for item in program:
        if isinstance(item, str):
            labels[item] = len(instructions)
        else:
            instructions.append(item)
    # Los saltos se cuentan desde la instrucción siguiente.
    return [
        (code, *(labels[label] - index - 1 if label else 0 for label in (yes, no)), value)
        for index, (code, yes, no, value) in enumerate(instructions)
    ]


def attach_filter(listener: socket.socket, instructions: list[tuple[int, int, int, int]]) -> None:
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *item) for item in instructions))
    listener.setsockopt(
        socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(instructions), ctypes.addressof(code))
    )


def switch_ports(root: Path = SYS_NET) -> set[str]:
    """Puertos actuales del switch: cambian al agregar equipos."""
    ports = set()
    for interface in root.iterdir():
        try:
            if (interface / "master").resolve(strict=True).name == OVS_MASTER:
                ports.add(interface.name)
        except OSError:
            continue
    return ports


class Sensor:
    def __init__(self, classifier: Classifier, attempts: Attempts, fetch, report, ports=switch_ports):
        self.classifier = classifier
        self.attempts = attempts
        self.fetch = fetch
        self.report = report
        self.find_ports = ports
        self.ports = set()
        self.document = None

    def open(self) -> socket.socket:
        listener = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        attach_filter(listener, build_filter(self.classifier.policy.vpn))
        listener.settimeout(0.5)
        return listener

    def handle(self, frame: bytes, interface: str, kind: int) -> None:
        # Se cuenta al salir del equipo, no cuando el switch lo reenvía.
        if kind == PACKET_OUTGOING or interface not in self.ports:
            return
        packet = parse(frame)
        found = self.classifier(packet) if packet else None
        if found:
            target, protection = found
            address = str(packet.destination)
            if packet.port is not None:
                address += f":{packet.port}"
            self.attempts.add(packet.source, target, address, protection)

    def capture(self, listener: socket.socket, seconds: float) -> None:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            try:
                frame, address = listener.recvfrom(256)
            except TimeoutError:
                continue
            self.handle(frame, address[0], address[2])

    def refresh_ports(self) -> None:
        ports = self.find_ports()
        if ports != self.ports:
            log.info("Puertos observados: %s", ", ".join(sorted(ports)) or "ninguno")
            self.ports = ports

    def sync(self, listener: socket.socket) -> None:
        document = self.fetch()
        if document != self.document:
            self.classifier.policy = Policy(document)
            attach_filter(listener, build_filter(self.classifier.policy.vpn))
            self.document = document
        events = self.attempts.take()
        if events:
            try:
                self.report(events)
            except (URLError, OSError, ValueError):
                self.attempts.restore(events)
                raise


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    def values(name: str) -> list[str]:
        return [value.strip() for value in os.environ.get(name, "").split(",") if value.strip()]

    url, api_key = os.environ["IPS_FIREWALL_API_URL"].rstrip("/"), os.environ["IPS_API_KEY"]
    sensor = Sensor(
        Classifier(
            [IPv4Network(value) for value in values("IPS_SENSOR_NETWORKS")],
            {IPv4Address(value) for value in values("IPS_SENSOR_DNS")},
        ),
        Attempts(),
        fetch=lambda: call("GET", f"{url}/sensor/policy", api_key),
        report=lambda events: call("POST", f"{url}/dns/attempts", api_key, {"attempts": events}),
    )
    listener = sensor.open()
    log.info("Sensor de evasión iniciado")
    backend_ok = True
    while not stop.is_set():
        sensor.refresh_ports()
        try:
            sensor.sync(listener)
            READY_FILE.touch()
            if not backend_ok:
                log.info("Backend disponible de nuevo")
            backend_ok = True
        except (URLError, OSError, ValueError, KeyError) as error:
            if backend_ok:
                log.warning("Backend no disponible: %s", error)
            backend_ok = False
        sensor.capture(listener, POLL_SECONDS)


if __name__ == "__main__":
    main()
