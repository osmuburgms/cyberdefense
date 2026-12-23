"""Registro de intentos bloqueados, común al DNS y al sensor."""

import time
from ipaddress import IPv4Address


WINDOW_SECONDS = 300
MAX_PENDING_EVENTS = 5000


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
