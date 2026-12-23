"""API de reglas del firewall para el dashboard.

Solo guarda reglas en MongoDB; el servicio firewall/ las lleva al switch.
"""

from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from typing import Annotated, Literal

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator


MAX_RULES = 500
ENGINE_TIMEOUT = timedelta(seconds=60)


class RuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=80)
    action: Literal["block", "allow"]
    source: str | None = None
    destination: str | None = None
    protocol: Literal["any", "tcp", "udp", "icmp"] = "any"
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=list, max_length=32)
    enabled: bool = True
    expires_at: AwareDatetime | None = None

    @field_validator("source", "destination")
    @classmethod
    def normalize_network(cls, value: str | None) -> str | None:
        if not value:
            return None
        try:
            network = IPv4Network(value, strict=False)
        except ValueError as error:
            raise ValueError("Usa una IPv4 o una red, por ejemplo 192.168.20.0/24") from error
        return None if network.prefixlen == 0 else str(network)

    @field_validator("ports")
    @classmethod
    def unique_ports(cls, value: list[int]) -> list[int]:
        return sorted(set(value))

    @model_validator(mode="after")
    def check_scope(self):
        if self.ports and self.protocol not in {"tcp", "udp"}:
            raise ValueError("Los puertos requieren el protocolo TCP o UDP")
        if self.action == "block" and not (self.source or self.destination or self.ports):
            raise ValueError("Indica un origen, un destino o un puerto: la regla bloquearía toda la red")
        return self


class RuleEnabledModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def rule_state(rule: dict, engine: dict | None, now: datetime) -> str:
    """Estado real de la regla según lo último que confirmó el motor."""
    if not engine or now - _utc(engine["checked_at"]) > ENGINE_TIMEOUT:
        return "unknown"
    expires_at = _utc(rule.get("expires_at"))
    active = rule["enabled"] and (expires_at is None or expires_at > now)
    evaluated = engine.get("rules", {}).get(str(rule["_id"]))
    if not engine.get("ok") or evaluated != (rule["version"] if active else None):
        return "pending"
    if active:
        return "applied"
    return "expired" if rule["enabled"] else "disabled"


def _public(rule: dict, engine: dict | None, now: datetime) -> dict:
    body = {key: value for key, value in rule.items() if key != "_id"}
    for field in ("expires_at", "created_at", "updated_at"):
        value = _utc(body.get(field))
        body[field] = value.isoformat() if value else None
    return {"id": str(rule["_id"]), **body, "state": rule_state(rule, engine, now)}


def _rule_id(value: str) -> ObjectId:
    if not ObjectId.is_valid(value):
        raise HTTPException(status_code=404, detail="Regla no encontrada")
    return ObjectId(value)


def create_firewall_router(db, get_current_user, require_admin) -> APIRouter:
    router = APIRouter(prefix="/api/firewall", tags=["firewall"])
    rules, status = db.firewall_rules, db.firewall_status

    async def present(rule: dict) -> dict:
        engine = await status.find_one({"_id": "engine"})
        return _public(rule, engine, datetime.now(timezone.utc))

    async def update(rule_id: str, values: dict) -> dict:
        key = {"_id": _rule_id(rule_id)}
        values["updated_at"] = datetime.now(timezone.utc)
        result = await rules.update_one(key, {"$set": values, "$inc": {"version": 1}})
        rule = await rules.find_one(key) if result.matched_count else None
        if not rule:
            raise HTTPException(status_code=404, detail="Regla no encontrada")
        return await present(rule)

    @router.get("/rules")
    async def list_rules(_user: dict = Depends(get_current_user)):
        engine = await status.find_one({"_id": "engine"})
        now = datetime.now(timezone.utc)
        return {
            "engine": {
                "online": bool(engine) and now - _utc(engine["checked_at"]) <= ENGINE_TIMEOUT,
                "error": engine.get("error") if engine else None,
            },
            "rules": [_public(rule, engine, now) async for rule in rules.find({}).sort("created_at", -1)],
        }

    @router.post("/rules", status_code=201)
    async def create_rule(body: RuleModel, admin: dict = Depends(require_admin)):
        if await rules.count_documents({}) >= MAX_RULES:
            raise HTTPException(status_code=409, detail=f"Se alcanzó el máximo de {MAX_RULES} reglas")
        now = datetime.now(timezone.utc)
        rule = {
            **body.model_dump(),
            "version": 1,
            "created_by": admin["username"],
            "created_at": now,
            "updated_at": now,
        }
        rule["_id"] = (await rules.insert_one(rule)).inserted_id
        return await present(rule)

    @router.put("/rules/{rule_id}")
    async def replace_rule(rule_id: str, body: RuleModel, _admin: dict = Depends(require_admin)):
        return await update(rule_id, body.model_dump())

    @router.patch("/rules/{rule_id}")
    async def toggle_rule(rule_id: str, body: RuleEnabledModel, _admin: dict = Depends(require_admin)):
        return await update(rule_id, {"enabled": body.enabled})

    @router.delete("/rules/{rule_id}")
    async def delete_rule(rule_id: str, _admin: dict = Depends(require_admin)):
        result = await rules.delete_one({"_id": _rule_id(rule_id)})
        if not result.deleted_count:
            raise HTTPException(status_code=404, detail="Regla no encontrada")
        return {"status": "ok"}

    return router
