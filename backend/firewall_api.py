"""API del firewall para el dashboard y sus servicios.

Guarda reglas en MongoDB. El motor (switch) y el DNS del servicio firewall/
consultan aquí la política vigente e informan de lo que aplicaron.
"""

import secrets
from datetime import date, datetime, time, timedelta, timezone
from ipaddress import IPv4Address
from typing import Annotated, Literal

from bson import ObjectId
from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator
from pymongo import ReturnDocument, UpdateOne

from firewall_history import History
from firewall_policy import (
    CATALOG,
    EVASION_LABEL,
    PROTECTIONS,
    SERVICE_CATEGORY,
    SERVICES,
    TIMEZONE,
    as_utc,
    network_policy,
    normalize_domain,
    normalize_network,
    rule_phase,
    sensor_policy,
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
    # Lista de protección que lo bloqueó; None si fue una regla.
    protection: str | None = Field(default=None, max_length=32)
    window: int = Field(ge=0)
    domain: str = Field(min_length=1, max_length=255)
    queries: int = Field(ge=1)
    first_at: float = Field(ge=0)
    last_at: float = Field(ge=0)


class AttemptsModel(BaseModel):
    attempts: list[AttemptModel] = Field(max_length=500)


class ListStatusModel(BaseModel):
    domains: int = Field(ge=0)
    updated_at: float | None = Field(default=None, ge=0)
    error: str | None = None


class ListsModel(BaseModel):
    lists: dict[str, ListStatusModel] = Field(max_length=20)


class EngineReportModel(BaseModel):
    version: str = Field(max_length=64)
    error: str | None = Field(default=None, max_length=500)


def is_online(service: dict | None, now: datetime) -> bool:
    return bool(service) and now - as_utc(service["checked_at"]) <= SERVICE_TIMEOUT


def service_state(service: dict | None, policy: dict, now: datetime) -> str:
    """Si el servicio que aplica la política confirmó la versión vigente."""
    if not is_online(service, now):
        return "unknown"
    if service.get("error") or service.get("version") != policy["version"]:
        return "pending"
    return "applied"


def in_force(rule: dict, service: dict, changed_at: datetime | None, now: datetime) -> bool:
    """Si la regla sigue igual que en la última política que confirmó el servicio."""
    applied_at = as_utc(service.get("applied_at"))
    # Sin versión, el servicio acaba de iniciar y todavía no aplica ninguna.
    if service.get("error") or not service.get("version") or not applied_at or not changed_at:
        return False
    return as_utc(changed_at) < applied_at and rule_phase(rule, applied_at) == rule_phase(rule, now)


def rule_state(
    rule: dict, service: dict | None, policy: dict, now: datetime, changed_at: datetime | None = None,
) -> str:
    """Un cambio en una regla no deja pendientes a las demás."""
    state = service_state(service, policy, now)
    if state == "unknown" or (state == "pending" and not in_force(rule, service, changed_at, now)):
        return state
    phase = rule_phase(rule, now)
    return "applied" if phase == "active" else phase


def _public(document: dict, **extra) -> dict:
    body = {key: value for key, value in document.items() if key != "_id"}
    for field in ("expires_at", "created_at", "updated_at", "first_at", "last_at"):
        if isinstance(body.get(field), datetime):
            body[field] = as_utc(body[field]).isoformat()
    return {"id": str(document["_id"]), **body, **extra}


def _audited(document: dict) -> dict:
    """Contenido de una regla o grupo para el historial."""
    ignored = {"created_by", "created_at", "updated_at", "version"}
    return {key: value for key, value in _public(document).items() if key not in ignored}


def _object_id(value: str) -> ObjectId:
    if not ObjectId.is_valid(value):
        raise HTTPException(status_code=404, detail="No encontrado")
    return ObjectId(value)


def create_firewall_router(
    db, get_current_user, require_admin, engine_key: str, seal=None, read_seal=None,
) -> APIRouter:
    router = APIRouter(prefix="/api/firewall", tags=["firewall"])
    groups, status, attempts = db.firewall_groups, db.firewall_status, db.firewall_attempts
    settings = db.firewall_settings
    history = History(db.firewall_history, seal, read_seal)
    attempts_ready = False

    async def require_engine(x_api_key: str = Header(default="")):
        if not engine_key or not secrets.compare_digest(x_api_key.encode("utf-8"), engine_key.encode("utf-8")):
            raise HTTPException(status_code=401, detail="Se requiere la clave de motor")

    async def load_policy(collection, compile_policy, now: datetime) -> dict:
        known = {str(group["_id"]): group async for group in groups.find({})}
        rules = [rule async for rule in collection.find({}).sort("_id", 1)]
        return compile_policy(rules, known, await active_protections(), now)

    async def active_protections() -> set[str]:
        stored = await settings.find_one({"_id": "protections"}) or {}
        return {name for name in PROTECTIONS if stored.get(name)}

    async def update(collection, document_id: str, values: dict, **extra) -> tuple[dict, dict]:
        """Devuelve el documento antes y después del cambio."""
        key = {"_id": _object_id(document_id)}
        values["updated_at"] = datetime.now(timezone.utc)
        before = await collection.find_one_and_update(
            key, {"$set": values, **extra}, return_document=ReturnDocument.BEFORE
        )
        after = await collection.find_one(key) if before else None
        if not after:
            raise HTTPException(status_code=404, detail="No encontrado")
        return before, after

    async def delete(collection, document_id: str) -> dict:
        document = await collection.find_one_and_delete({"_id": _object_id(document_id)})
        if not document:
            raise HTTPException(status_code=404, detail="No encontrado")
        return document

    async def log_change(tasks, admin: dict, action: str, kind: str, before=None, after=None) -> None:
        await history.record(
            tasks, admin["username"], action, kind,
            _audited(before) if before else None, _audited(after) if after else None,
        )

    async def insert(collection, values: dict, admin: dict) -> dict:
        if await collection.count_documents({}) >= MAX_RULES:
            raise HTTPException(status_code=409, detail=f"Se alcanzó el máximo de {MAX_RULES} elementos")
        now = datetime.now(timezone.utc)
        document = {**values, "created_by": admin["username"], "created_at": now, "updated_at": now}
        document["_id"] = (await collection.insert_one(document)).inserted_id
        return document

    def add_rule_routes(path: str, kind: str, collection, model, service_id: str, compile_policy) -> None:
        """Las reglas de red y de sitios comparten el mismo ciclo de vida."""

        async def present(rules: list[dict]) -> list[dict]:
            now = datetime.now(timezone.utc)
            service = await status.find_one({"_id": service_id})
            policy = await load_policy(collection, compile_policy, now)
            group_changes = {str(group["_id"]): as_utc(group["updated_at"]) async for group in groups.find({})}

            def changed_at(rule: dict) -> datetime:
                # Editar un grupo también cambia las reglas que lo usan.
                updated_at = as_utc(rule["updated_at"])
                return max(updated_at, group_changes.get(rule.get("source_group"), updated_at))

            return [_public(rule, state=rule_state(rule, service, policy, now, changed_at(rule))) for rule in rules]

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
        async def create_rule(tasks: BackgroundTasks, body: model, admin: dict = Depends(require_admin)):
            await check_group(body)
            rule = await insert(collection, {**body.model_dump(), "version": 1}, admin)
            await log_change(tasks, admin, "create", kind, after=rule)
            return (await present([rule]))[0]

        @router.put(path + "/{rule_id}")
        async def replace_rule(tasks: BackgroundTasks, rule_id: str, body: model, admin: dict = Depends(require_admin)):
            await check_group(body)
            before, rule = await update(collection, rule_id, body.model_dump(), **{"$inc": {"version": 1}})
            await log_change(tasks, admin, "update", kind, before, rule)
            return (await present([rule]))[0]

        @router.patch(path + "/{rule_id}")
        async def toggle_rule(
            tasks: BackgroundTasks, rule_id: str, body: RuleEnabledModel, admin: dict = Depends(require_admin),
        ):
            before, rule = await update(collection, rule_id, {"enabled": body.enabled}, **{"$inc": {"version": 1}})
            await log_change(tasks, admin, "enable" if body.enabled else "disable", kind, before, rule)
            return (await present([rule]))[0]

        @router.delete(path + "/{rule_id}")
        async def delete_rule(tasks: BackgroundTasks, rule_id: str, admin: dict = Depends(require_admin)):
            await log_change(tasks, admin, "delete", kind, before=await delete(collection, rule_id))
            return {"status": "ok"}

    add_rule_routes("/rules", "rule", db.firewall_rules, RuleModel, "engine", network_policy)
    add_rule_routes("/sites", "site", db.firewall_sites, SiteRuleModel, "dns", site_policy)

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
    async def create_group(tasks: BackgroundTasks, body: GroupModel, admin: dict = Depends(require_admin)):
        await check_group_name(body)
        group = await insert(groups, body.model_dump(), admin)
        await log_change(tasks, admin, "create", "group", after=group)
        return _public(group)

    @router.put("/groups/{group_id}")
    async def replace_group(
        tasks: BackgroundTasks, group_id: str, body: GroupModel, admin: dict = Depends(require_admin),
    ):
        await check_group_name(body, group_id)
        before, group = await update(groups, group_id, body.model_dump())
        await log_change(tasks, admin, "update", "group", before, group)
        return _public(group)

    @router.delete("/groups/{group_id}")
    async def delete_group(tasks: BackgroundTasks, group_id: str, admin: dict = Depends(require_admin)):
        for collection in (db.firewall_rules, db.firewall_sites):
            rule = await collection.find_one({"source_group": group_id})
            if rule:
                raise HTTPException(status_code=409, detail=f"Lo usa la regla «{rule['name']}»")
        await log_change(tasks, admin, "delete", "group", before=await delete(groups, group_id))
        return {"status": "ok"}

    # --- Protecciones: listas públicas y bloqueo de VPN ---

    @router.get("/protections")
    async def list_protections(_user: dict = Depends(get_current_user)):
        now = datetime.now(timezone.utc)
        enabled = await active_protections()
        dns, engine = await status.find_one({"_id": "dns"}), await status.find_one({"_id": "engine"})
        dns_state = service_state(dns, await load_policy(db.firewall_sites, site_policy, now), now)
        engine_state = service_state(engine, await load_policy(db.firewall_rules, network_policy, now), now)
        result = []
        for name, protection in PROTECTIONS.items():
            info = ((dns or {}).get("lists") or {}).get(name) if name in enabled else None
            states = [dns_state, *([engine_state] if name == "vpn" else [])]
            if name not in enabled:
                state = "disabled"
            elif "unknown" in states:
                state = "unknown"
            elif "pending" in states or not (info and info["domains"]):
                state = "pending"
            else:
                state = "applied"
            result.append({
                "id": name, "label": protection["label"], "enabled": name in enabled, "state": state, "list": info,
            })
        return result

    @router.patch("/protections/{name}")
    async def toggle_protection(
        tasks: BackgroundTasks, name: str, body: RuleEnabledModel, admin: dict = Depends(require_admin),
    ):
        if name not in PROTECTIONS:
            raise HTTPException(status_code=404, detail="No encontrado")
        await settings.update_one({"_id": "protections"}, {"$set": {name: body.enabled}}, upsert=True)
        label = PROTECTIONS[name]["label"]
        await history.record(
            tasks, admin["username"], "enable" if body.enabled else "disable", "protection",
            None, {"name": label, "enabled": body.enabled},
        )
        return {"status": "ok"}

    # --- Historial de cambios ---

    @router.get("/history")
    async def list_history(
        before: int | None = Query(None, ge=1),
        limit: int = Query(50, ge=1, le=200),
        _admin: dict = Depends(require_admin),
    ):
        query = {"_id": {"$lt": before}} if before else {}
        return [
            {**entry, "id": entry.pop("_id")}
            async for entry in history.collection.find(query).sort("_id", -1).limit(limit)
        ]

    @router.get("/history/verify")
    async def verify_history(_admin: dict = Depends(require_admin)):
        return await history.verify()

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
                "sites": [{"$match": {"protection": None}}, *count_by("$target")],
                "protections": [{"$match": {"protection": {"$ne": None}}}, *count_by("$protection")],
                "clients": count_by("$client"),
                "days": count_by({"$dateToString": {"format": "%Y-%m-%d", **local}}),
                "hours": count_by({"$hour": local}),
            }},
        ])
        found = (await cursor.to_list(1))[0]
        counts = {key: {item["_id"]: item["attempts"] for item in items} for key, items in found.items()}

        categories = {}
        for target, amount in counts["sites"].items():
            label = SERVICE_CATEGORY.get(target, OTHER_CATEGORY)
            categories[label] = categories.get(label, 0) + amount
        for name, amount in counts["protections"].items():
            categories[EVASION_LABEL if name == "evasion" else PROTECTIONS.get(name, {"label": name})["label"]] = amount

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
        return await load_policy(db.firewall_rules, network_policy, datetime.now(timezone.utc))

    @router.post("/network/status", **engine_only)
    async def report_network_status(body: EngineReportModel):
        now = datetime.now(timezone.utc)
        policy = await load_policy(db.firewall_rules, network_policy, now)
        report = {**body.model_dump(), "checked_at": now}
        if not body.error and body.version == policy["version"]:
            report["applied_at"] = now
        await status.update_one({"_id": "engine"}, {"$set": report}, upsert=True)
        return {"status": "ok"}

    @router.get("/dns/policy", **engine_only)
    async def get_dns_policy(version: str = Query("", max_length=64)):
        now = datetime.now(timezone.utc)
        policy = await load_policy(db.firewall_sites, site_policy, now)
        confirmed = version == policy["version"]
        report = {"version": version, "checked_at": now, **({"applied_at": now} if confirmed else {})}
        await status.update_one({"_id": "dns"}, {"$set": report}, upsert=True)
        return {"version": policy["version"]} if confirmed else policy

    @router.get("/sensor/policy", **engine_only)
    async def get_sensor_policy():
        return await load_policy(db.firewall_rules, sensor_policy, datetime.now(timezone.utc))

    @router.post("/dns/lists", **engine_only)
    async def report_lists(body: ListsModel):
        await status.update_one({"_id": "dns"}, {"$set": body.model_dump()}, upsert=True)
        return {"status": "ok"}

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
                    "$setOnInsert": {
                        "client": str(item.client), "target": item.target,
                        "protection": item.protection, "domain": item.domain,
                    },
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
