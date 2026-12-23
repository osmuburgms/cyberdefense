"""API del firewall para el dashboard y sus servicios.

Guarda reglas en MongoDB. El motor (switch) y el DNS del servicio firewall/
consultan aquí la política vigente e informan de lo que aplicaron.
"""

import secrets
from datetime import date, datetime, time, timedelta, timezone
from ipaddress import IPv4Address
from typing import Annotated, Literal

from bson import ObjectId
from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator
from pymongo import UpdateOne

from firewall_policy import (
    CATALOG,
    SERVICE_CATEGORY,
    SERVICES,
    TIMEZONE,
    as_utc,
    network_policy,
    normalize_domain,
    normalize_network,
    rule_phase,
    site_policy,
)


MAX_RULES = 500
SERVICE_TIMEOUT = timedelta(seconds=60)
ATTEMPTS_RETENTION = timedelta(days=90)
OTHER_CATEGORY = "Otros sitios"


class ScheduleModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # 0 es lunes. Si el fin no es posterior al inicio, termina al día siguiente.
    days: list[Annotated[int, Field(ge=0, le=6)]] = Field(min_length=1, max_length=7)
    start: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")

    @field_validator("days")
    @classmethod
    def unique_days(cls, value: list[int]) -> list[int]:
        return sorted(set(value))


class BaseRuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=80)
    action: Literal["block", "allow"]
    source: str | None = None
    source_group: str | None = None
    schedule: ScheduleModel | None = None
    enabled: bool = True
    expires_at: AwareDatetime | None = None

    @field_validator("source")
    @classmethod
    def check_source(cls, value: str | None) -> str | None:
        return normalize_network(value)

    @model_validator(mode="after")
    def check_single_source(self):
        self.source_group = self.source_group or None
        if self.source and self.source_group:
            raise ValueError("Elige una dirección o un grupo, no ambos")
        return self


class RuleModel(BaseRuleModel):
    destination: str | None = None
    protocol: Literal["any", "tcp", "udp", "icmp"] = "any"
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(default_factory=list, max_length=32)

    @field_validator("destination")
    @classmethod
    def check_destination(cls, value: str | None) -> str | None:
        return normalize_network(value)

    @field_validator("ports")
    @classmethod
    def unique_ports(cls, value: list[int]) -> list[int]:
        return sorted(set(value))

    @model_validator(mode="after")
    def check_scope(self):
        if self.ports and self.protocol not in {"tcp", "udp"}:
            raise ValueError("Los puertos requieren el protocolo TCP o UDP")
        if self.action == "block" and not (self.source or self.source_group or self.destination or self.ports):
            raise ValueError("Indica un origen, un destino o un puerto: la regla bloquearía toda la red")
        return self


class SiteRuleModel(BaseRuleModel):
    domains: list[str] = Field(default_factory=list, max_length=200)
    services: list[str] = Field(default_factory=list, max_length=100)
    categories: list[str] = Field(default_factory=list, max_length=50)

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


class GroupModel(BaseModel):
    """Un grupo de equipos, o una persona con los equipos a su cargo."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=60)
    kind: Literal["group", "person"] = "group"
    members: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("members")
    @classmethod
    def check_members(cls, value: list[str]) -> list[str]:
        members = {normalize_network(member) for member in value}
        if None in members:
            raise ValueError("Cada miembro debe ser una IP o una red concreta")
        return sorted(members)


class RuleEnabledModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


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


class EngineReportModel(BaseModel):
    version: str = Field(max_length=64)
    error: str | None = Field(default=None, max_length=500)


def is_online(service: dict | None, now: datetime) -> bool:
    return bool(service) and now - as_utc(service["checked_at"]) <= SERVICE_TIMEOUT


def rule_state(rule: dict, service: dict | None, policy: dict, now: datetime) -> str:
    """Estado confirmado por el servicio que aplica la regla."""
    if not is_online(service, now):
        return "unknown"
    if service.get("error") or service.get("version") != policy["version"]:
        return "pending"
    phase = rule_phase(rule, now)
    return "applied" if phase == "active" else phase


def _public(document: dict, **extra) -> dict:
    body = {key: value for key, value in document.items() if key != "_id"}
    for field in ("expires_at", "created_at", "updated_at", "first_at", "last_at"):
        if isinstance(body.get(field), datetime):
            body[field] = as_utc(body[field]).isoformat()
    return {"id": str(document["_id"]), **body, **extra}


def _object_id(value: str) -> ObjectId:
    if not ObjectId.is_valid(value):
        raise HTTPException(status_code=404, detail="No encontrado")
    return ObjectId(value)


def create_firewall_router(db, get_current_user, require_admin, engine_key: str) -> APIRouter:
    router = APIRouter(prefix="/api/firewall", tags=["firewall"])
    groups, status, attempts = db.firewall_groups, db.firewall_status, db.firewall_attempts
    attempts_ready = False

    async def require_engine(x_api_key: str = Header(default="")):
        if not engine_key or not secrets.compare_digest(x_api_key.encode("utf-8"), engine_key.encode("utf-8")):
            raise HTTPException(status_code=401, detail="Se requiere la clave de motor")

    async def load_policy(collection, compile_policy, now: datetime) -> dict:
        known = {str(group["_id"]): group async for group in groups.find({})}
        rules = [rule async for rule in collection.find({}).sort("_id", 1)]
        return compile_policy(rules, known, now)

    async def update(collection, document_id: str, values: dict, **extra) -> dict:
        key = {"_id": _object_id(document_id)}
        values["updated_at"] = datetime.now(timezone.utc)
        result = await collection.update_one(key, {"$set": values, **extra})
        document = await collection.find_one(key) if result.matched_count else None
        if not document:
            raise HTTPException(status_code=404, detail="No encontrado")
        return document

    async def insert(collection, values: dict, admin: dict) -> dict:
        if await collection.count_documents({}) >= MAX_RULES:
            raise HTTPException(status_code=409, detail=f"Se alcanzó el máximo de {MAX_RULES} elementos")
        now = datetime.now(timezone.utc)
        document = {**values, "created_by": admin["username"], "created_at": now, "updated_at": now}
        document["_id"] = (await collection.insert_one(document)).inserted_id
        return document

    def add_rule_routes(path: str, collection, model, service_id: str, compile_policy) -> None:
        """Las reglas de red y de sitios comparten el mismo ciclo de vida."""

        async def present(rules: list[dict]) -> list[dict]:
            now = datetime.now(timezone.utc)
            service = await status.find_one({"_id": service_id})
            policy = await load_policy(collection, compile_policy, now)
            return [_public(rule, state=rule_state(rule, service, policy, now)) for rule in rules]

        async def check_group(body) -> None:
            group_id = body.source_group
            if group_id and not (
                ObjectId.is_valid(group_id) and await groups.find_one({"_id": ObjectId(group_id)})
            ):
                raise HTTPException(status_code=422, detail="El grupo elegido ya no existe")

        @router.get(path)
        async def list_rules(_user: dict = Depends(get_current_user)):
            service = await status.find_one({"_id": service_id})
            return {
                "service": {
                    "online": is_online(service, datetime.now(timezone.utc)),
                    "error": service.get("error") if service else None,
                },
                "rules": await present([rule async for rule in collection.find({}).sort("_id", -1)]),
            }

        @router.post(path, status_code=201)
        async def create_rule(body: model, admin: dict = Depends(require_admin)):
            await check_group(body)
            return (await present([await insert(collection, {**body.model_dump(), "version": 1}, admin)]))[0]

        @router.put(path + "/{rule_id}")
        async def replace_rule(rule_id: str, body: model, _admin: dict = Depends(require_admin)):
            await check_group(body)
            rule = await update(collection, rule_id, body.model_dump(), **{"$inc": {"version": 1}})
            return (await present([rule]))[0]

        @router.patch(path + "/{rule_id}")
        async def toggle_rule(rule_id: str, body: RuleEnabledModel, _admin: dict = Depends(require_admin)):
            rule = await update(collection, rule_id, {"enabled": body.enabled}, **{"$inc": {"version": 1}})
            return (await present([rule]))[0]

        @router.delete(path + "/{rule_id}")
        async def delete_rule(rule_id: str, _admin: dict = Depends(require_admin)):
            if not (await collection.delete_one({"_id": _object_id(rule_id)})).deleted_count:
                raise HTTPException(status_code=404, detail="No encontrado")
            return {"status": "ok"}

    add_rule_routes("/rules", db.firewall_rules, RuleModel, "engine", network_policy)
    add_rule_routes("/sites", db.firewall_sites, SiteRuleModel, "dns", site_policy)

    @router.get("/catalog")
    async def get_catalog(_user: dict = Depends(get_current_user)):
        return CATALOG

    # --- Grupos de equipos y responsables ---

    async def check_group_name(body: GroupModel, group_id: str | None = None) -> None:
        existing = await groups.find_one({"name": body.name})
        if existing and str(existing["_id"]) != group_id:
            raise HTTPException(status_code=409, detail=f"Ya existe «{body.name}»")

    @router.get("/groups")
    async def list_groups(_user: dict = Depends(get_current_user)):
        return [_public(group) async for group in groups.find({}).sort("name", 1)]

    @router.post("/groups", status_code=201)
    async def create_group(body: GroupModel, admin: dict = Depends(require_admin)):
        await check_group_name(body)
        return _public(await insert(groups, body.model_dump(), admin))

    @router.put("/groups/{group_id}")
    async def replace_group(group_id: str, body: GroupModel, _admin: dict = Depends(require_admin)):
        await check_group_name(body, group_id)
        return _public(await update(groups, group_id, body.model_dump()))

    @router.delete("/groups/{group_id}")
    async def delete_group(group_id: str, _admin: dict = Depends(require_admin)):
        key = _object_id(group_id)
        for collection in (db.firewall_rules, db.firewall_sites):
            rule = await collection.find_one({"source_group": group_id})
            if rule:
                raise HTTPException(status_code=409, detail=f"Lo usa la regla «{rule['name']}»")
        if not (await groups.delete_one({"_id": key})).deleted_count:
            raise HTTPException(status_code=404, detail="No encontrado")
        return {"status": "ok"}

    # --- Intentos bloqueados: muestran la navegación de personas concretas,
    #     así que solo los consulta el administrador. ---

    def attempts_query(start: date | None, end: date | None, client: IPv4Address | None) -> tuple[date, date, dict]:
        today = datetime.now(TIMEZONE).date()
        end = end or today
        start = start or end - timedelta(days=6)
        if start > end or end - start > ATTEMPTS_RETENTION:
            raise HTTPException(status_code=422, detail="Elige un período válido de hasta 90 días")
        query = {"last_at": {
            "$gte": datetime.combine(start, time.min, TIMEZONE),
            "$lt": datetime.combine(end + timedelta(days=1), time.min, TIMEZONE),
        }}
        if client:
            query["client"] = str(client)
        return start, end, query

    @router.get("/attempts")
    async def list_attempts(
        start: date | None = None,
        end: date | None = None,
        client: IPv4Address | None = None,
        limit: int = Query(100, ge=1, le=500),
        _admin: dict = Depends(require_admin),
    ):
        _start, _end, query = attempts_query(start, end, client)
        return [_public(item) async for item in attempts.find(query).sort("last_at", -1).limit(limit)]

    @router.get("/stats")
    async def get_stats(
        start: date | None = None,
        end: date | None = None,
        client: IPv4Address | None = None,
        _admin: dict = Depends(require_admin),
    ):
        start, end, query = attempts_query(start, end, client)

        def count_by(expression):
            return [{"$group": {"_id": expression, "attempts": {"$sum": 1}}}, {"$sort": {"attempts": -1, "_id": 1}}]

        local = {"date": "$last_at", "timezone": str(TIMEZONE)}
        cursor = attempts.aggregate([
            {"$match": query},
            {"$facet": {
                "targets": count_by("$target"),
                "clients": count_by("$client"),
                "days": count_by({"$dateToString": {"format": "%Y-%m-%d", **local}}),
                "hours": count_by({"$hour": local}),
            }},
        ])
        found = (await cursor.to_list(1))[0]
        counts = {key: {item["_id"]: item["attempts"] for item in items} for key, items in found.items()}

        categories = {}
        for target, amount in counts["targets"].items():
            label = SERVICE_CATEGORY.get(target, OTHER_CATEGORY)
            categories[label] = categories.get(label, 0) + amount

        def ranking(values: dict, limit: int | None = None) -> list[dict]:
            ordered = sorted(values.items(), key=lambda item: (-item[1], item[0]))
            return [{"label": label, "attempts": amount} for label, amount in ordered[:limit]]

        days = [(start + timedelta(days=offset)).isoformat() for offset in range((end - start).days + 1)]
        return {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "total": sum(counts["targets"].values()),
            "total_targets": len(counts["targets"]),
            "total_clients": len(counts["clients"]),
            "targets": ranking(counts["targets"], 10),
            "clients": ranking(counts["clients"], 10),
            "categories": ranking(categories),
            "days": [{"label": day, "attempts": counts["days"].get(day, 0)} for day in days],
            "hours": [{"label": f"{hour:02d}:00", "attempts": counts["hours"].get(hour, 0)} for hour in range(24)],
        }

    # --- Servicios del firewall (clave de motor) ---

    engine_only = {"dependencies": [Depends(require_engine)], "include_in_schema": False}

    @router.get("/network/policy", **engine_only)
    async def get_network_policy():
        policy = await load_policy(db.firewall_rules, network_policy, datetime.now(timezone.utc))
        return {"version": policy["version"], "rules": policy["rules"]}

    @router.post("/network/status", **engine_only)
    async def report_network_status(body: EngineReportModel):
        await status.update_one(
            {"_id": "engine"},
            {"$set": {**body.model_dump(), "checked_at": datetime.now(timezone.utc)}},
            upsert=True,
        )
        return {"status": "ok"}

    @router.get("/dns/policy", **engine_only)
    async def get_dns_policy(version: str = Query("", max_length=64)):
        now = datetime.now(timezone.utc)
        policy = await load_policy(db.firewall_sites, site_policy, now)
        await status.update_one(
            {"_id": "dns"}, {"$set": {"version": version, "checked_at": now}}, upsert=True
        )
        unchanged = version == policy["version"]
        return {"version": policy["version"], "rules": None if unchanged else policy["rules"]}

    @router.post("/dns/attempts", **engine_only)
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
