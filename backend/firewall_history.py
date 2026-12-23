"""Historial de cambios del firewall, encadenado y sellado en Solana.

Cada entrada incluye la huella de la anterior: modificar o borrar una rompe la
cadena. En Solana solo se publica la huella, nunca las reglas ni los nombres.
"""

import asyncio
import hashlib
import json
from datetime import datetime, timezone

from fastapi import BackgroundTasks, HTTPException


GENESIS = "0" * 64
SIGNED_FIELDS = ("at", "user", "action", "kind", "name", "before", "after", "previous")


def entry_hash(entry: dict) -> str:
    content = {"number": entry["_id"], **{field: entry[field] for field in SIGNED_FIELDS}}
    canonical = json.dumps(content, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seal_text(entry: dict) -> str:
    return f"AUDIT_FIREWALL | Cambio: {entry['_id']} | SHA-256: {entry['hash']}"


def first_broken(entries: list[dict]) -> int | None:
    """Número de la primera entrada que no encaja en la cadena."""
    previous = GENESIS
    for number, entry in enumerate(entries, start=1):
        try:
            valid = entry["_id"] == number and entry["previous"] == previous and entry["hash"] == entry_hash(entry)
        except KeyError:
            valid = False
        if not valid:
            return number
        previous = entry["hash"]
    return None


class History:
    def __init__(self, collection, seal=None, read_seal=None):
        self.collection = collection
        self.seal = seal
        self.read_seal = read_seal
        self.lock = asyncio.Lock()

    async def record(
        self, tasks: BackgroundTasks, user: str, action: str, kind: str,
        before: dict | None, after: dict | None,
    ) -> None:
        async with self.lock:
            last = await self.collection.find_one({}, sort=[("_id", -1)])
            entry = {
                "_id": last["_id"] + 1 if last else 1,
                "at": datetime.now(timezone.utc).isoformat(),
                "user": user,
                "action": action,
                "kind": kind,
                "name": (after or before)["name"],
                "before": before,
                "after": after,
                "previous": last["hash"] if last else GENESIS,
            }
            entry["hash"] = entry_hash(entry)
            await self.collection.insert_one({
                **entry, "blockchain_status": "queued" if self.seal else "disabled",
            })
        if self.seal:
            tasks.add_task(self._seal, entry)

    async def _seal(self, entry: dict) -> None:
        await self.seal(
            seal_text(entry), lambda update: self.collection.update_one({"_id": entry["_id"]}, update)
        )

    async def verify(self) -> dict:
        entries = [entry async for entry in self.collection.find({}).sort("_id", 1)]
        result = {"entries": len(entries), "broken_at": first_broken(entries), "sealed": None, "seal": "none", "detail": None}
        # La última huella sellada responde por todas las anteriores.
        sealed = next((entry for entry in reversed(entries) if entry.get("blockchain_status") == "confirmed"), None)
        if sealed is None:
            return result
        result["sealed"] = sealed["_id"]
        if self.read_seal is None:
            return {**result, "seal": "unavailable", "detail": "La auditoría en Solana está desactivada"}
        try:
            memo = (await self.read_seal(sealed["blockchain_signature"]))["memo"]
        except HTTPException as error:
            return {**result, "seal": "unavailable", "detail": error.detail}
        return {**result, "seal": "match" if memo == seal_text(sealed) else "mismatch"}
