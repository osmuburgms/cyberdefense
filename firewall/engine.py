#!/usr/bin/env python3
"""Motor del firewall: lleva al switch las reglas guardadas en MongoDB.

El dashboard solo escribe reglas. Este servicio decide cuáles están vigentes,
las entrega a Ryu y publica el resultado para que el dashboard lo muestre.
"""

import json
import logging
import os
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pymongo import MongoClient
from pymongo.errors import PyMongoError


POLL_SECONDS = 2
RESYNC_SECONDS = 30
READY_FILE = Path("/tmp/cyberdefense-firewall-ready")
RULE_FIELDS = ("action", "source", "destination", "protocol", "ports")

log = logging.getLogger("firewall")


def is_active(rule: dict, now: datetime) -> bool:
    expires_at = rule.get("expires_at")
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return bool(rule.get("enabled")) and (expires_at is None or expires_at > now)


def switch_rules(rules: list[dict]) -> list[dict]:
    return [{field: rule.get(field) for field in RULE_FIELDS} for rule in rules]


def push_rules(url: str, api_key: str, rules: list[dict]) -> str | None:
    """Entrega las reglas a Ryu. Devuelve el error, o None si quedó confirmado."""
    request = Request(
        url,
        data=json.dumps({"rules": rules}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="PUT",
    )
    try:
        with urlopen(request, timeout=20):
            return None
    except HTTPError as error:
        try:
            return str(json.loads(error.read())["error"])
        except (ValueError, KeyError, TypeError):
            return f"Ryu respondió HTTP {error.code}"
    except (URLError, OSError) as error:
        return f"No se puede conectar con Ryu: {error}"


class Engine:
    def __init__(self, db, push, clock=time.monotonic):
        self.db = db
        self.push = push
        self.clock = clock
        self.applied = None
        self.synced_at = 0.0
        self.last_error = None

    def tick(self) -> None:
        now = datetime.now(timezone.utc)
        active = [rule for rule in self.db.firewall_rules.find() if is_active(rule, now)]
        rules = switch_rules(active)
        due = self.clock() - self.synced_at >= RESYNC_SECONDS
        if rules != self.applied or due:
            error = self.push(rules)
            self.applied = None if error else rules
            self.synced_at = self.clock()
            if error and error != self.last_error:
                log.warning("Reglas sin aplicar: %s", error)
            elif not error and (self.last_error or not due):
                log.info("Reglas vigentes en el switch: %d", len(rules))
            self.last_error = error
        self.db.firewall_status.update_one(
            {"_id": "engine"},
            {"$set": {
                "ok": self.last_error is None,
                "error": self.last_error,
                "checked_at": now,
                # Versión exacta de cada regla que el motor evaluó.
                "rules": {str(rule["_id"]): rule["version"] for rule in active},
            }},
            upsert=True,
        )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    url = os.environ.get("IPS_RYU_FIREWALL_URL", "http://ryu:8080/firewall/rules")
    api_key = os.environ["IPS_API_KEY"]
    client = MongoClient(os.environ["MONGO_URL"], serverSelectionTimeoutMS=5000)
    engine = Engine(client.cyberdefense, lambda rules: push_rules(url, api_key, rules))
    log.info("Motor del firewall iniciado")
    database_ok = True
    while not stop.is_set():
        try:
            engine.tick()
            READY_FILE.touch()
            if not database_ok:
                log.info("MongoDB disponible de nuevo")
            database_ok = True
        except PyMongoError as error:
            # El switch conserva las últimas reglas mientras vuelve MongoDB.
            if database_ok:
                log.warning("MongoDB no disponible: %s", str(error)[:200])
            database_ok = False
        stop.wait(POLL_SECONDS)


if __name__ == "__main__":
    main()
