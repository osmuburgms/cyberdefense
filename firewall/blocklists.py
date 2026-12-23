"""Listas públicas de dominios: descarga, copia local y actualización."""

import logging
import os
import re
import time
from pathlib import Path
from urllib.request import urlopen


REFRESH_SECONDS = 12 * 3600
RETRY_SECONDS = 300
MAX_BYTES = 64 * 1024 * 1024
# Una respuesta más corta indica un error de la fuente, no una lista vacía.
MIN_DOMAINS = 100
DOMAIN_RE = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")

log = logging.getLogger("lists")


def parse(text: str) -> frozenset[str]:
    """Acepta un dominio por línea o el formato hosts (0.0.0.0 dominio)."""
    domains = set()
    for line in text.splitlines():
        words = line.partition("#")[0].split()
        if words:
            domain = words[-1].lower().removeprefix("*.").rstrip(".")
            if DOMAIN_RE.fullmatch(domain):
                domains.add(domain)
    if len(domains) < MIN_DOMAINS:
        raise ValueError("La fuente devolvió una lista incompleta")
    return frozenset(domains)


def download(url: str) -> str:
    with urlopen(url, timeout=60) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("La lista supera el tamaño permitido")
    return data.decode("utf-8", errors="replace")


class Blocklists:
    def __init__(self, directory: Path, fetch=download, clock=time.time):
        self.directory = directory
        self.fetch = fetch
        self.clock = clock
        # Se reemplazan completos: el DNS los lee mientras se actualizan.
        self.domains = {}
        self.status = {}
        self.retry_at = {}

    def update(self, wanted: list[dict]) -> None:
        """Deja cargadas las listas pedidas. Bloquea: se ejecuta en otro hilo."""
        names = {item["id"] for item in wanted}
        self.domains = {name: value for name, value in self.domains.items() if name in names}
        self.status = {name: value for name, value in self.status.items() if name in names}
        for item in wanted:
            self._update(item["id"], item["urls"])

    def _update(self, name: str, urls: list[str]) -> None:
        path = self.directory / f"{name}.txt"
        if name not in self.domains and path.exists():
            try:
                self._load(name, parse(path.read_text(encoding="utf-8")), path.stat().st_mtime)
            except (OSError, ValueError) as error:
                log.warning("Copia local de %s ilegible: %s", name, error)
        now = self.clock()
        updated_at = self.status.get(name, {}).get("updated_at") or 0
        if now - updated_at < REFRESH_SECONDS or now < self.retry_at.get(name, 0):
            return
        error = None
        for url in urls:
            try:
                text = self.fetch(url)
                domains = parse(text)
            except (OSError, ValueError) as failure:
                error = str(failure)
                log.warning("No se pudo descargar %s: %s", url, failure)
                continue
            self._load(name, domains, now)
            self.retry_at.pop(name, None)
            self._save(path, text, now)
            log.info("Lista %s actualizada: %d dominios", name, len(domains))
            return
        # Se sigue usando la última versión descargada.
        self.retry_at[name] = now + RETRY_SECONDS
        previous = self.status.get(name, {"domains": 0, "updated_at": None})
        self.status = {**self.status, name: {**previous, "error": error}}

    def _load(self, name: str, domains: frozenset[str], updated_at: float) -> None:
        self.domains = {**self.domains, name: domains}
        self.status = {**self.status, name: {"domains": len(domains), "updated_at": updated_at, "error": None}}

    def _save(self, path: Path, text: str, now: float) -> None:
        temporary = path.with_suffix(".tmp")
        try:
            temporary.write_text(text, encoding="utf-8")
            os.utime(temporary, (now, now))
            temporary.replace(path)
        except OSError as error:
            log.warning("Lista sin copia local: %s", error)
