"""API del firewall para el dashboard y sus servicios.

Solo guarda reglas en MongoDB. El servicio firewall/ lleva las de red al switch
y el DNS del firewall consulta aquí la política de sitios.
"""

import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Literal

from bson import ObjectId
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator
from pymongo import UpdateOne


MAX_RULES = 500
ENGINE_TIMEOUT = timedelta(seconds=60)
ATTEMPTS_RETENTION = timedelta(days=90)
CATALOG = json.loads(Path(__file__).with_name("firewall_catalog.json").read_text(encoding="utf-8"))
SERVICES = {
    name: domains for category in CATALOG.values() for name, domains in category["services"].items()
}
DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def normalize_network(value: str | None) -> str | None:
    if not value:
        return None
    try:
        network = IPv4Network(value, strict=False)
    except ValueError as error:
        raise ValueError("Usa una IPv4 o una red, por ejemplo 192.168.20.0/24") from error
    return None if network.prefixlen == 0 else str(network)


def normalize_domain(value: str) -> str:
    """Acepta lo que se copia del navegador: https://www.sitio.com/ruta."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value.strip().lower())
    host = re.split(r"[/?#:]", host, maxsplit=1)[0].strip(".").removeprefix("*.").removeprefix("www.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError(f"Sitio inválido: {value}") from error
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or not all(DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"Sitio inválido: {value}. Usa un dominio, por ejemplo youtube.com")
    return host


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
    def check_network(cls, value: str | None) -> str | None:
        return normalize_network(value)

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


class SiteRuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=80)
    action: Literal["block", "allow"]
    source: str | None = None
    domains: list[str] = Field(default_factory=list, max_length=200)
    services: list[str] = Field(default_factory=list, max_length=100)
    categories: list[str] = Field(default_factory=list, max_length=50)
    enabled: bool = True
    expires_at: AwareDatetime | None = None

    @field_validator("source")
    @classmethod
    def check_network(cls, value: str | None) -> str | None:
        return normalize_network(value)

    @field_validator("domains")
    @classmethod
    def check_domains(cls, value: list[str]) -> list[str]:
        return sorted({normalize_domain(domain) for domain in value})

    @model_validator(mode="after")
    def check_targets(self):
        for kind, values, known in (
            ("Servicio", self.services, SERVICES), ("Categoría", self.categories, CATALOG),
        ):
            unknown = sorted(set(values) - set(known))
            if unknown:
                raise ValueError(f"{kind} desconocido en el catálogo: {', '.join(unknown)}")
        self.services, self.categories = sorted(set(self.services)), sorted(set(self.categories))
        if not (self.domains or self.services or self.categories):
            raise ValueError("Indica al menos un sitio, un servicio o una categoría")
        return self


class AttemptModel(BaseModel):
    client: IPv4Address
    target: str = Field(min_length=1, max_length=253)
    window: int = Field(ge=0)
    domain: str = Field(min_length=1, max_length=255)
    queries: int = Field(ge=1)
    first_at: float = Field(ge=0)
    last_at: float = Field(ge=0)


class AttemptsModel(BaseModel):
    attempts: list[AttemptModel] = Field(max_length=500)


class RuleEnabledModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _utc(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def is_active(rule: dict, now: datetime) -> bool:
    expires_at = _utc(rule.get("expires_at"))
    return rule["enabled"] and (expires_at is None or expires_at > now)


def is_online(service: dict | None, now: datetime) -> bool:
    return bool(service) and now - _utc(service["checked_at"]) <= ENGINE_TIMEOUT


def site_policy(rules: list[dict], now: datetime) -> dict:
    """Política que aplica el DNS: cada dominio con el nombre que se registrará."""
    compiled = []
    for rule in rules:
        if not is_active(rule, now):
            continue
        domains = {}
        for category in rule["categories"]:
            for service, names in CATALOG.get(category, {"services": {}})["services"].items():
                domains.update(dict.fromkeys(names, service))
        for service in rule["services"]:
            domains.update(dict.fromkeys(SERVICES.get(service, []), service))
        for domain in rule["domains"]:
            domains.setdefault(domain, domain)
        compiled.append({"action": rule["action"], "source": rule["source"], "domains": domains})
    digest = hashlib.sha256(json.dumps(compiled, sort_keys=True).encode("utf-8")).hexdigest()
    return {"version": digest[:16], "rules": compiled}


def site_state(rule: dict, dns: dict | None, version: str, now: datetime) -> str:
    if not is_online(dns, now):
        return "unknown"
    if dns.get("version") != version:
        return "pending"
    if is_active(rule, now):
        return "applied"
    return "expired" if rule["enabled"] else "disabled"


def rule_state(rule: dict, engine: dict | None, now: datetime) -> str:
    """Estado real de la regla según lo último que confirmó el motor."""
    if not is_online(engine, now):
        return "unknown"
    active = is_active(rule, now)
    evaluated = engine.get("rules", {}).get(str(rule["_id"]))
    if not engine.get("ok") or evaluated != (rule["version"] if active else None):
        return "pending"
    if active:
        return "applied"
    return "expired" if rule["enabled"] else "disabled"


def _public(rule: dict, state: str) -> dict:
    body = {key: value for key, value in rule.items() if key != "_id"}
    for field in ("expires_at", "created_at", "updated_at"):
        value = _utc(body.get(field))
        body[field] = value.isoformat() if value else None
    return {"id": str(rule["_id"]), **body, "state": state}


def _rule_id(value: str) -> ObjectId:
    if not ObjectId.is_valid(value):
        raise HTTPException(status_code=404, detail="Regla no encontrada")
    return ObjectId(value)


def create_firewall_router(db, get_current_user, require_admin, engine_key: str) -> APIRouter:
    router = APIRouter(prefix="/api/firewall", tags=["firewall"])
    rules, status = db.firewall_rules, db.firewall_status

    sites, attempts = db.firewall_sites, db.firewall_attempts
    attempts_ready = False

    async def require_engine(x_api_key: str = Header(default="")):
        if not engine_key or not secrets.compare_digest(x_api_key.encode("utf-8"), engine_key.encode("utf-8")):
            raise HTTPException(status_code=401, detail="Se requiere la clave de motor")

    async def present(rule: dict) -> dict:
        engine = await status.find_one({"_id": "engine"})
        return _public(rule, rule_state(rule, engine, datetime.now(timezone.utc)))

    async def present_sites(found: list[dict]) -> list[dict]:
        now = datetime.now(timezone.utc)
        dns = await status.find_one({"_id": "dns"})
        version = (await current_policy(now))["version"]
        return [_public(rule, site_state(rule, dns, version, now)) for rule in found]

    async def current_policy(now: datetime) -> dict:
        return site_policy([rule async for rule in sites.find({}).sort("created_at", 1)], now)

    async def create(collection, body: BaseModel, admin: dict) -> dict:
        if await collection.count_documents({}) >= MAX_RULES:
            raise HTTPException(status_code=409, detail=f"Se alcanzó el máximo de {MAX_RULES} reglas")
        now = datetime.now(timezone.utc)
        rule = {
            **body.model_dump(),
            "version": 1,
            "created_by": admin["username"],
            "created_at": now,
            "updated_at": now,
        }
        rule["_id"] = (await collection.insert_one(rule)).inserted_id
        return rule

    async def update(collection, rule_id: str, values: dict) -> dict:
        key = {"_id": _rule_id(rule_id)}
        values["updated_at"] = datetime.now(timezone.utc)
        result = await collection.update_one(key, {"$set": values, "$inc": {"version": 1}})
        rule = await collection.find_one(key) if result.matched_count else None
        if not rule:
            raise HTTPException(status_code=404, detail="Regla no encontrada")
        return rule

    async def delete(collection, rule_id: str) -> dict:
        result = await collection.delete_one({"_id": _rule_id(rule_id)})
        if not result.deleted_count:
            raise HTTPException(status_code=404, detail="Regla no encontrada")
        return {"status": "ok"}

    @router.get("/rules")
    async def list_rules(_user: dict = Depends(get_current_user)):
        engine = await status.find_one({"_id": "engine"})
        now = datetime.now(timezone.utc)
        return {
            "engine": {
                "online": is_online(engine, now),
                "error": engine.get("error") if engine else None,
            },
            "rules": [_public(rule, rule_state(rule, engine, now)) async for rule in rules.find({}).sort("created_at", -1)],
        }

    @router.post("/rules", status_code=201)
    async def create_rule(body: RuleModel, admin: dict = Depends(require_admin)):
        return await present(await create(rules, body, admin))

    @router.put("/rules/{rule_id}")
    async def replace_rule(rule_id: str, body: RuleModel, _admin: dict = Depends(require_admin)):
        return await present(await update(rules, rule_id, body.model_dump()))

    @router.patch("/rules/{rule_id}")
    async def toggle_rule(rule_id: str, body: RuleEnabledModel, _admin: dict = Depends(require_admin)):
        return await present(await update(rules, rule_id, {"enabled": body.enabled}))

    @router.delete("/rules/{rule_id}")
    async def delete_rule(rule_id: str, _admin: dict = Depends(require_admin)):
        return await delete(rules, rule_id)

    @router.get("/catalog")
    async def get_catalog(_user: dict = Depends(get_current_user)):
        return CATALOG

    @router.get("/sites")
    async def list_sites(_user: dict = Depends(get_current_user)):
        dns = await status.find_one({"_id": "dns"})
        found = [rule async for rule in sites.find({}).sort("created_at", -1)]
        return {
            "dns": {"online": is_online(dns, datetime.now(timezone.utc))},
            "rules": await present_sites(found),
        }

    @router.post("/sites", status_code=201)
    async def create_site(body: SiteRuleModel, admin: dict = Depends(require_admin)):
        return (await present_sites([await create(sites, body, admin)]))[0]

    @router.put("/sites/{rule_id}")
    async def replace_site(rule_id: str, body: SiteRuleModel, _admin: dict = Depends(require_admin)):
        return (await present_sites([await update(sites, rule_id, body.model_dump())]))[0]

    @router.patch("/sites/{rule_id}")
    async def toggle_site(rule_id: str, body: RuleEnabledModel, _admin: dict = Depends(require_admin)):
        return (await present_sites([await update(sites, rule_id, {"enabled": body.enabled})]))[0]

    @router.delete("/sites/{rule_id}")
    async def delete_site(rule_id: str, _admin: dict = Depends(require_admin)):
        return await delete(sites, rule_id)

    # Muestra la navegación de personas concretas: solo para el administrador.
    @router.get("/attempts")
    async def list_attempts(limit: int = Query(100, ge=1, le=500), _admin: dict = Depends(require_admin)):
        return [
            {
                **{key: value for key, value in item.items() if key != "_id"},
                "first_at": _utc(item["first_at"]).isoformat(),
                "last_at": _utc(item["last_at"]).isoformat(),
            }
            async for item in attempts.find({}).sort("last_at", -1).limit(limit)
        ]

    @router.get("/dns/policy", dependencies=[Depends(require_engine)], include_in_schema=False)
    async def get_dns_policy(version: str = Query("", max_length=64)):
        now = datetime.now(timezone.utc)
        policy = await current_policy(now)
        await status.update_one(
            {"_id": "dns"}, {"$set": {"version": version, "checked_at": now}}, upsert=True
        )
        return {**policy, "rules": None} if version == policy["version"] else policy

    @router.post("/dns/attempts", dependencies=[Depends(require_engine)], include_in_schema=False)
    async def record_attempts(body: AttemptsModel):
        nonlocal attempts_ready
        if not attempts_ready:
            await attempts.create_index("last_at", expireAfterSeconds=int(ATTEMPTS_RETENTION.total_seconds()))
            attempts_ready = True
        # Un documento por equipo, sitio y ventana: contar documentos es contar intentos.
        operations = [
            UpdateOne(
                {"_id": f"{item.client}|{item.target}|{item.window}"},
                {
                    "$setOnInsert": {"client": str(item.client), "target": item.target, "domain": item.domain},
                    "$inc": {"queries": item.queries},
                    "$min": {"first_at": datetime.fromtimestamp(item.first_at, timezone.utc)},
                    "$max": {"last_at": datetime.fromtimestamp(item.last_at, timezone.utc)},
                },
                upsert=True,
            )
            for item in body.attempts
        ]
        if operations:
            await attempts.bulk_write(operations, ordered=False)
        return {"status": "ok"}

    return router
