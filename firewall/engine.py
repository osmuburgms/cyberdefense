#!/usr/bin/env python3
"""Motor del firewall: lleva al switch la política de red vigente.

El backend decide qué reglas están vigentes. Este servicio las entrega a Ryu,
comprueba el resultado y lo informa para que el dashboard lo muestre.
"""

import json
import logging
import os
import signal
import threading
import time
from pathlib import Path
from urllib.error import HTTPError, URLError

from backend_client import call


POLL_SECONDS = 2
RESYNC_SECONDS = 30
READY_FILE = Path("/tmp/cyberdefense-firewall-ready")

log = logging.getLogger("firewall")


def push_rules(url: str, api_key: str, rules: list[dict]) -> str | None:
    """Entrega las reglas a Ryu. Devuelve el error, o None si quedó confirmado."""
    try:
        call("PUT", url, api_key, {"rules": rules}, timeout=20)
        return None
    except HTTPError as error:
        try:
            return str(json.loads(error.read())["error"])
        except (ValueError, KeyError, TypeError):
            return f"Ryu respondió HTTP {error.code}"
    except (URLError, OSError, ValueError) as error:
        return f"No se puede conectar con Ryu: {error}"


class Engine:
    def __init__(self, fetch, push, report, clock=time.monotonic):
        self.fetch = fetch
        self.push = push
        self.report = report
        self.clock = clock
        self.policy = None
        self.applied = None
        self.synced_at = 0.0
        self.last_error = None

    def tick(self) -> None:
        """Un ciclo. Propaga el error si el backend no responde."""
        failure = None
        try:
            self.policy = self.fetch()
        except (URLError, OSError, ValueError) as error:
            failure = error
        # Sin backend se siguen reponiendo en el switch las últimas reglas.
        if self.policy is not None:
            self._sync(self.policy)
        if failure:
            raise failure
        self.report({"version": self.policy["version"], "error": self.last_error})

    def _sync(self, policy: dict) -> None:
        changed = policy["version"] != self.applied
        if not changed and self.clock() - self.synced_at < RESYNC_SECONDS:
            return
        error = self.push(policy["rules"])
        self.applied = None if error else policy["version"]
        self.synced_at = self.clock()
        if error and error != self.last_error:
            log.warning("Reglas sin aplicar: %s", error)
        elif not error and changed:
            log.info("Reglas vigentes en el switch: %d", len(policy["rules"]))
        self.last_error = error


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    ryu = os.environ["IPS_RYU_FIREWALL_URL"]
    backend = os.environ["IPS_FIREWALL_API_URL"].rstrip("/")
    api_key = os.environ["IPS_API_KEY"]
    engine = Engine(
        fetch=lambda: call("GET", f"{backend}/network/policy", api_key),
        push=lambda rules: push_rules(ryu, api_key, rules),
        report=lambda result: call("POST", f"{backend}/network/status", api_key, result),
    )
    log.info("Motor del firewall iniciado")
    backend_ok = True
    while not stop.is_set():
        try:
            engine.tick()
            READY_FILE.touch()
            if not backend_ok:
                log.info("Backend disponible de nuevo")
            backend_ok = True
        except (URLError, OSError, ValueError) as error:
            if backend_ok:
                log.warning("Backend no disponible: %s", error)
            backend_ok = False
        stop.wait(POLL_SECONDS)


if __name__ == "__main__":
    main()
