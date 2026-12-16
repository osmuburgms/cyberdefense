import ipaddress
import re


HOST_SEGMENTS = {
    "servers": {
        "label": "Servidores",
        "vlan": 10,
        "subnet": "192.168.1.0/24",
    },
    "lab1": {
        "label": "Laboratorio 1",
        "vlan": 20,
        "subnet": "192.168.20.0/24",
    },
    "lab2": {
        "label": "Laboratorio 2",
        "vlan": 30,
        "subnet": "192.168.30.0/24",
    },
}

HOST_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")


def segment_for_ip(ip: str) -> dict | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for segment in HOST_SEGMENTS.values():
        if address in ipaddress.ip_network(segment["subnet"]):
            return segment
    return None


def validate_host_data(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Se esperaba un objeto de host")

    name = data.get("name")
    if not isinstance(name, str) or not HOST_NAME_RE.fullmatch(name):
        raise ValueError("El nombre debe usar 2-32 caracteres: minúsculas, números y guiones")

    segment_id = data.get("segment_id")
    if segment_id not in HOST_SEGMENTS:
        raise ValueError("Segmento SDN inválido")

    try:
        address = ipaddress.IPv4Address(data.get("ip", ""))
    except ipaddress.AddressValueError as error:
        raise ValueError("Se requiere una dirección IPv4 válida") from error

    network = ipaddress.IPv4Network(HOST_SEGMENTS[segment_id]["subnet"])
    if address not in network or address in {network.network_address, network.broadcast_address}:
        raise ValueError(f"La IP debe pertenecer a {network}")

    role = data.get("role")
    if role not in {"server", "pc"}:
        raise ValueError("Tipo de equipo inválido")

    operating_system = data.get("os", "ubuntu")
    if operating_system != "ubuntu":
        raise ValueError("Por ahora solo se admite Ubuntu")

    return {
        "name": name,
        "ip": str(address),
        "segment_id": segment_id,
        "role": role,
        "os": operating_system,
    }


def host_metadata(data: dict, status: str | None = None) -> dict:
    segment = HOST_SEGMENTS[data["segment_id"]]
    host = {
        "id": data["name"],
        "name": data["name"],
        "label": data["name"],
        "ip": data["ip"],
        "role": data["role"],
        "os": data["os"],
        "segment_id": data["segment_id"],
        "segment": segment["label"],
        "vlan": segment["vlan"],
        "subnet": segment["subnet"],
    }
    if status:
        host["status"] = status
    return host
