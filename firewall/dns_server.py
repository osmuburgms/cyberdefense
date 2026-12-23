#!/usr/bin/env python3
"""DNS del firewall: niega los sitios bloqueados y reenvía el resto.

No decide reglas. Obtiene del backend la política ya resuelta, la aplica según
la IP del equipo y devuelve los intentos bloqueados para el registro.
"""

import asyncio
import logging
import os
import signal
import socket
import struct
import time
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from backend_client import call
from blocklists import Blocklists


POLL_SECONDS = 3
# Acota cuánto tarda un equipo en notar un sitio recién bloqueado o liberado.
MAX_TTL = 60
BLOCKED_TTL = 10
WINDOW_SECONDS = 300
MAX_QUERIES = 500
MAX_PENDING_EVENTS = 5000
TCP_IDLE_SECONDS = 10
READY_FILE = Path("/tmp/cyberdefense-firewall-ready")

log = logging.getLogger("dns")


class Policy:
    def __init__(self, document: dict):
        self.version = document["version"]
        self.rules = [
            (
                rule["action"],
                # None es toda la red; una lista vacía, un grupo sin equipos.
                None if rule["sources"] is None else [IPv4Network(source) for source in rule["sources"]],
                rule["domains"],
            )
            for rule in document["rules"]
        ]
        self.lists = document["lists"]

    def blocked(self, client: IPv4Address, name: str, lists: dict) -> tuple[str, str | None] | None:
        """Sitio bloqueado y lista que lo contiene; None si está permitido."""
        labels = name.split(".")
        # youtube.com abarca también www.youtube.com.
        suffixes = [".".join(labels[index:]) for index in range(len(labels))]
        found = None
        for action, sources, domains in self.rules:
            if sources is not None and not any(client in source for source in sources):
                continue
            target = next((domains[suffix] for suffix in suffixes if suffix in domains), None)
            if target is None:
                continue
            if action == "allow":
                return None
            found = found or (target, None)
        if found:
            return found
        # Desde el dominio más específico; nunca una terminación como "com".
        for suffix in suffixes[:-1]:
            for item in self.lists:
                if suffix in lists.get(item["id"], ()):
                    return suffix, item["id"]
        return None


class ClientMap:
    """Recupera la IP real del equipo tras la traducción del gateway."""

    def __init__(self, spec: str):
        self.networks = None
        if spec:
            seen, real = (IPv4Network(value.strip()) for value in spec.split("="))
            if seen.prefixlen != real.prefixlen:
                raise ValueError("IPS_DNS_CLIENT_MAP requiere dos redes del mismo tamaño")
            self.networks = seen, real

    def __call__(self, address: str) -> IPv4Address:
        client = IPv4Address(address)
        if self.networks and client in self.networks[0]:
            seen, real = self.networks
            return real.network_address + (int(client) - int(seen.network_address))
        return client


class Attempts:
    """Agrupa las consultas repetidas: una visita genera muchas."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.pending = {}

    def add(self, client: IPv4Address, target: str, domain: str, protection: str | None = None) -> None:
        now = self.clock()
        key = (str(client), target, int(now // WINDOW_SECONDS))
        event = self.pending.get(key)
        if event:
            event["queries"] += 1
            event["last_at"] = now
        elif len(self.pending) < MAX_PENDING_EVENTS:
            self.pending[key] = {
                "client": key[0], "target": target, "window": key[2],
                "protection": protection, "domain": domain,
                "queries": 1, "first_at": now, "last_at": now,
            }

    def take(self, limit: int = 500) -> list[dict]:
        return [self.pending.pop(key) for key in list(self.pending)[:limit]]

    def restore(self, events: list[dict]) -> None:
        for event in events:
            key = (event["client"], event["target"], event["window"])
            newer = self.pending.get(key)
            if newer:
                event = {**event, "queries": event["queries"] + newer["queries"], "last_at": newer["last_at"]}
            self.pending[key] = event


class Resolver:
    def __init__(self, upstreams: list[str], client_map: ClientMap, attempts: Attempts, blocklists: Blocklists, forward=None):
        self.upstreams = upstreams
        self.client_map = client_map
        self.attempts = attempts
        self.blocklists = blocklists
        self.policy = None
        self.forward = forward or self._forward
        self.slots = asyncio.Semaphore(MAX_QUERIES)

    async def _forward(self, query):
        for upstream in self.upstreams:
            try:
                response, _tcp = await dns.asyncquery.udp_with_fallback(query, upstream, timeout=3)
                return response
            except (OSError, EOFError, dns.exception.DNSException):
                continue
        return None

    async def answer(self, wire: bytes, address: str, udp: bool) -> bytes | None:
        try:
            query = dns.message.from_wire(wire)
        except dns.exception.DNSException:
            return None
        if query.flags & dns.flags.QR or len(query.question) != 1:
            return None
        name = query.question[0].name.to_text(omit_final_dot=True).lower()
        client = self.client_map(address)
        blocked = self.policy.blocked(client, name, self.blocklists.domains)
        if blocked:
            target, protection = blocked
            self.attempts.add(client, target, name, protection)
        # Firefox desactiva su DNS cifrado al no encontrar este nombre.
        if blocked or name == "use-application-dns.net":
            return self._denied(query).to_wire()

        async with self.slots:
            upstream_query = dns.message.make_query(
                query.question[0].name, query.question[0].rdtype, query.question[0].rdclass,
                use_edns=0, payload=1232, want_dnssec=bool(query.ednsflags & dns.flags.DO),
            )
            upstream = await self.forward(upstream_query)
        response = dns.message.make_response(query, recursion_available=True)
        if upstream is None:
            response.set_rcode(dns.rcode.SERVFAIL)
            return response.to_wire()
        response.set_rcode(upstream.rcode())
        response.answer, response.authority, response.additional = (
            upstream.answer, upstream.authority, upstream.additional,
        )
        for rrset in response.answer + response.authority + response.additional:
            rrset.ttl = min(rrset.ttl, MAX_TTL)
        return self._fit(response, query, udp)

    @staticmethod
    def _denied(query):
        response = dns.message.make_response(query, recursion_available=True)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.authority.append(dns.rrset.from_text(
            query.question[0].name, BLOCKED_TTL, "IN", "SOA",
            f"firewall.cyberdefense. admin.cyberdefense. 1 3600 600 86400 {BLOCKED_TTL}",
        ))
        return response

    @staticmethod
    def _fit(response, query, udp: bool) -> bytes:
        wire = response.to_wire(max_size=65535)
        limit = min(max(query.payload, 512), 1232)
        if udp and len(wire) > limit:
            # El cliente repite la consulta por TCP.
            truncated = dns.message.make_response(query, recursion_available=True)
            truncated.flags |= dns.flags.TC
            wire = truncated.to_wire()
        return wire


class UDPServer(asyncio.DatagramProtocol):
    def __init__(self, resolver: Resolver):
        self.resolver = resolver
        self.tasks = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        if len(self.tasks) >= 2 * MAX_QUERIES:
            return
        task = asyncio.create_task(self._reply(data, address))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _reply(self, data, address):
        try:
            wire = await self.resolver.answer(data, address[0], udp=True)
        except Exception:
            log.exception("Consulta sin responder")
            return
        if wire:
            self.transport.sendto(wire, address)


async def serve_tcp(resolver: Resolver, reader, writer) -> None:
    address = writer.get_extra_info("peername")[0]
    try:
        while True:
            async with asyncio.timeout(TCP_IDLE_SECONDS):
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                data = await reader.readexactly(size)
            wire = await resolver.answer(data, address, udp=False)
            if not wire:
                break
            writer.write(struct.pack("!H", len(wire)) + wire)
            await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError, OSError):
        pass
    finally:
        writer.close()


class Backend:
    def __init__(self, url: str, api_key: str):
        self.url = url.rstrip("/")
        self.api_key = api_key

    def policy(self, version: str) -> dict:
        return call("GET", f"{self.url}/dns/policy?version={quote(version)}", self.api_key)

    def report(self, events: list[dict]) -> None:
        call("POST", f"{self.url}/dns/attempts", self.api_key, {"attempts": events})

    def report_lists(self, status: dict) -> None:
        call("POST", f"{self.url}/dns/lists", self.api_key, {"lists": status})


async def sync(resolver: Resolver, backend: Backend) -> None:
    """Un ciclo: envía los intentos y actualiza la política si cambió."""
    version = resolver.policy.version if resolver.policy else ""
    document = await asyncio.to_thread(backend.policy, version)
    if document["version"] != version:
        resolver.policy = Policy(document)
        log.info("Política actualizada: %d reglas", len(resolver.policy.rules))
        # Confirma sin esperar al siguiente ciclo la versión que ya se aplica.
        await asyncio.to_thread(backend.policy, resolver.policy.version)
    events = resolver.attempts.take()
    if events:
        try:
            await asyncio.to_thread(backend.report, events)
        except (URLError, OSError, ValueError):
            resolver.attempts.restore(events)
            raise


async def keep_lists(resolver: Resolver, backend: Backend) -> None:
    """Mantiene las listas aparte: descargar no debe retrasar la política."""
    blocklists, reported = resolver.blocklists, None
    while True:
        try:
            if resolver.policy:
                await asyncio.to_thread(blocklists.update, resolver.policy.lists)
                if blocklists.status != reported:
                    status = blocklists.status
                    await asyncio.to_thread(backend.report_lists, status)
                    reported = status
        except (URLError, OSError, ValueError):
            pass  # Sin backend: se reintenta en el próximo ciclo.
        except Exception:
            log.exception("Listas sin actualizar")
        await asyncio.sleep(POLL_SECONDS)


def bind(kind: int, host: str, port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, kind)
    if kind == socket.SOCK_STREAM:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # La dirección puede aparecer después, cuando arranque la red del laboratorio.
    listener.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_FREEBIND", 15), 1)
    listener.setblocking(False)
    listener.bind((host, port))
    return listener


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    host = os.environ.get("IPS_DNS_LISTEN", "0.0.0.0")
    port = int(os.environ.get("IPS_DNS_PORT", "53"))
    upstreams = [value.strip() for value in os.environ.get("IPS_DNS_UPSTREAMS", "1.1.1.1,8.8.8.8").split(",") if value.strip()]
    backend = Backend(os.environ["IPS_FIREWALL_API_URL"], os.environ["IPS_API_KEY"])
    blocklists = Blocklists(Path(os.environ.get("IPS_LISTS_DIR", "/var/lib/cyberdefense-lists")))
    resolver = Resolver(upstreams, ClientMap(os.environ.get("IPS_DNS_CLIENT_MAP", "")), Attempts(), blocklists)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, stop.set)

    lists_task = asyncio.create_task(keep_lists(resolver, backend))
    server = None
    backend_ok = True
    while not stop.is_set():
        try:
            await sync(resolver, backend)
            READY_FILE.touch()
            if not backend_ok:
                log.info("Backend disponible de nuevo")
            backend_ok = True
        except (URLError, OSError, ValueError, KeyError) as error:
            # Se sigue filtrando con la última política recibida.
            if backend_ok:
                log.warning("Backend no disponible: %s", error)
            backend_ok = False
        if resolver.policy and server is None:
            # Nunca se atiende sin política: equivaldría a no filtrar.
            await loop.create_datagram_endpoint(lambda: UDPServer(resolver), sock=bind(socket.SOCK_DGRAM, host, port))
            server = await asyncio.start_server(
                lambda reader, writer: serve_tcp(resolver, reader, writer), sock=bind(socket.SOCK_STREAM, host, port)
            )
            log.info("DNS del firewall en %s:%d", host, port)
        try:
            await asyncio.wait_for(stop.wait(), POLL_SECONDS)
        except TimeoutError:
            pass
    lists_task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
