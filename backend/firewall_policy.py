"""Qué reglas del firewall están vigentes y a qué equipos se aplican.

Única fuente de estas decisiones: el switch y el DNS reciben el resultado.
"""

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from pathlib import Path
from zoneinfo import ZoneInfo


TIMEZONE = ZoneInfo(os.environ.get("IPS_TIMEZONE", "").strip() or "America/Guayaquil")
CATALOG = json.loads(Path(__file__).with_name("firewall_catalog.json").read_text(encoding="utf-8"))
SERVICES = {
    name: domains for category in CATALOG.values() for name, domains in category["services"].items()
}
SERVICE_CATEGORY = {
    name: category["label"] for category in CATALOG.values() for name in category["services"]
}
DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
HAGEZI = (
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}-onlydomains.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/{}-onlydomains.txt",
)
# Protecciones que se activan completas; cada una usa una lista pública.
PROTECTIONS = {
    "threats": {
        "label": "Malware y phishing",
        "urls": [url.format("tif.medium") for url in HAGEZI],
    },
    "vpn": {
        "label": "VPN y proxys",
        "urls": [url.format("doh-vpn-proxy-bypass") for url in HAGEZI],
    },
}
# Puertos y protocolos habituales de OpenVPN, WireGuard, IPsec, L2TP y PPTP.
VPN_TRAFFIC = (
    ("udp", [500, 1194, 1701, 4500, 51820]),
    ("tcp", [1194, 1723]),
    ("gre", []),
    ("esp", []),
)
# Intentos de evasión que registra el sensor.
EVASION_LABEL = "Evasión del DNS"
NETWORK_FIELDS = ("action", "destination", "protocol", "ports")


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


def as_utc(value: datetime | None) -> datetime | None:
    """MongoDB devuelve fechas UTC sin zona horaria."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def in_schedule(schedule: dict | None, now: datetime) -> bool:
    if not schedule:
        return True
    local = now.astimezone(TIMEZONE)
    minute = f"{local.hour:02d}:{local.minute:02d}"
    today, yesterday = local.weekday(), (local - timedelta(days=1)).weekday()
    start, end, days = schedule["start"], schedule["end"], schedule["days"]
    if start < end:
        return today in days and start <= minute < end
    # Cruza la medianoche: la madrugada pertenece al turno del día anterior.
    return (today in days and minute >= start) or (yesterday in days and minute < end)


def rule_phase(rule: dict, now: datetime) -> str:
    """active, disabled, expired o scheduled (fuera de su horario)."""
    if not rule["enabled"]:
        return "disabled"
    expires_at = as_utc(rule.get("expires_at"))
    if expires_at is not None and expires_at <= now:
        return "expired"
    return "active" if in_schedule(rule.get("schedule"), now) else "scheduled"


def rule_sources(rule: dict, groups: dict[str, dict]) -> list[str] | None:
    """Direcciones a las que se aplica. None es toda la red; [] es nadie."""
    group_id = rule.get("source_group")
    if group_id:
        return groups[group_id]["members"] if group_id in groups else []
    return [rule["source"]] if rule.get("source") else None


def _versioned(**policy) -> dict:
    digest = hashlib.sha256(json.dumps(policy, sort_keys=True).encode("utf-8")).hexdigest()
    return {"version": digest[:16], **policy}


def site_policy(rules: list[dict], groups: dict[str, dict], protections: set[str], now: datetime) -> dict:
    """Política del DNS: cada dominio con el nombre que se registrará."""
    compiled = []
    for rule in rules:
        if rule_phase(rule, now) != "active":
            continue
        domains = {}
        for category in rule["categories"]:
            for service, names in CATALOG.get(category, {"services": {}})["services"].items():
                domains.update(dict.fromkeys(names, service))
        for service in rule["services"]:
            domains.update(dict.fromkeys(SERVICES.get(service, []), service))
        for domain in rule["domains"]:
            domains.setdefault(domain, domain)
        compiled.append({
            "action": rule["action"], "sources": rule_sources(rule, groups), "domains": domains,
        })
    lists = [{"id": name, "urls": item["urls"]} for name, item in PROTECTIONS.items() if name in protections]
    return _versioned(rules=compiled, lists=lists)


def network_policy(rules: list[dict], groups: dict[str, dict], protections: set[str], now: datetime) -> dict:
    """Política del switch: una entrada por cada dirección de origen."""
    compiled = []
    for rule in rules:
        if rule_phase(rule, now) != "active":
            continue
        sources = rule_sources(rule, groups)
        for source in [None] if sources is None else sources:
            compiled.append({"source": source, **{field: rule[field] for field in NETWORK_FIELDS}})
    if "vpn" in protections:
        compiled += [
            {"action": "block", "source": None, "destination": None, "protocol": protocol, "ports": ports}
            for protocol, ports in VPN_TRAFFIC
        ]
    return _versioned(rules=compiled)


def sensor_policy(rules: list[dict], groups: dict[str, dict], protections: set[str], now: datetime) -> dict:
    """Lo que el sensor necesita para no contar una VPN permitida."""
    network = network_policy(rules, groups, protections, now)["rules"]
    vpn = VPN_TRAFFIC if "vpn" in protections else ()
    return {
        "vpn": [{"protocol": protocol, "ports": ports} for protocol, ports in vpn],
        "allow": [rule for rule in network if rule["action"] == "allow"],
    }
