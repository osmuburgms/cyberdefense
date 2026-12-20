#!/usr/bin/env python3
"""Restricted host-side VNX and switch agent exposed over a Unix socket."""

import argparse
import http.client
import http.server
import ipaddress
import json
import os
import secrets
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

from host_config import HOST_SEGMENTS, host_metadata, segment_for_ip, validate_host_data


MAX_BODY_SIZE = 8192
COMMAND_TIMEOUT = 90


class AgentError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _atomic_write(path: Path, content: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary_path, path)
    except Exception:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def _vm_element(data: dict) -> ET.Element:
    segment = HOST_SEGMENTS[data["segment_id"]]
    vm = ET.Element("vm", {"name": data["name"], "type": "lxc", "arch": "x86_64"})
    filesystem = ET.SubElement(vm, "filesystem", {"type": "cow"})
    filesystem.text = "/usr/share/vnx/filesystems/rootfs_lxc_ubuntu64"

    sdn_interface = ET.SubElement(vm, "if", {"id": "1", "net": "SDN_Net"})
    vlan = ET.SubElement(sdn_interface, "vlan")
    ET.SubElement(vlan, "tag", {"id": str(segment["vlan"])})
    ET.SubElement(sdn_interface, "ipv4").text = f'{data["ip"]}/24'

    external_interface = ET.SubElement(vm, "if", {"id": "2", "net": "virbr0"})
    ET.SubElement(external_interface, "ipv4").text = "dhcp"

    startup = ET.SubElement(vm, "exec", {"seq": "on_boot", "type": "verbatim"})
    startup.text = 'echo "root:root" | chpasswd'
    return vm


def render_scenario(base_scenario: Path, hosts: list[dict]) -> bytes:
    tree = ET.parse(base_scenario)
    root = tree.getroot()
    existing_names = {
        vm.get("name") for vm in root.findall("vm") if vm.get("name")
    }
    for data in hosts:
        normalized = validate_host_data(data)
        if normalized["name"] in existing_names:
            raise ValueError(f"El host {normalized['name']} ya existe en el escenario")
        existing_names.add(normalized["name"])
        root.append(_vm_element(normalized))
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class HostProvisioner:
    def __init__(
        self,
        base_scenario: Path,
        runtime_dir: Path,
        api_key_file: Path,
        socket_path: Path,
        ryu_api_port: int = 8080,
    ):
        self.base_scenario = base_scenario
        self.runtime_dir = runtime_dir
        self.api_key_file = api_key_file
        self.socket_path = socket_path
        if not 1 <= ryu_api_port <= 65535:
            raise ValueError("El puerto de la API de Ryu debe estar entre 1 y 65535")
        self.ryu_api_port = ryu_api_port
        self.hosts_file = runtime_dir / "hosts.json"
        self.scenario_file = runtime_dir / "datacenter_sdn.xml"
        self.lock = threading.Lock()
        self.hosts = self._load_hosts()
        self._write_state(self.hosts)
        self.api_key = api_key_file.read_text(encoding="utf-8").strip()
        if not self.api_key:
            raise RuntimeError("La clave del motor está vacía")

    def _load_hosts(self) -> list[dict]:
        if not self.hosts_file.exists():
            return []
        try:
            raw_hosts = json.loads(self.hosts_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RuntimeError(f"No se pudo leer el inventario: {error}") from error
        if not isinstance(raw_hosts, list):
            raise RuntimeError("El inventario persistente de hosts no es una lista")
        return [validate_host_data(host) for host in raw_hosts]

    def _write_state(self, hosts: list[dict]) -> None:
        scenario = render_scenario(self.base_scenario, hosts)
        inventory = json.dumps(hosts, ensure_ascii=True, indent=2).encode("utf-8")
        _atomic_write(self.hosts_file, inventory)
        _atomic_write(self.scenario_file, scenario, mode=0o644)

    def _run(self, argv: list[str], timeout: int = COMMAND_TIMEOUT) -> subprocess.CompletedProcess:
        try:
            result = subprocess.run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError as error:
            raise AgentError(503, f"No se encontró el ejecutable {argv[0]}") from error
        except subprocess.TimeoutExpired as error:
            raise AgentError(504, f"La operación VNX superó {timeout} segundos") from error
        return result

    def _scenario_running(self) -> None:
        result = self._run(["vnx", "-f", str(self.scenario_file), "--show-status"], timeout=20)
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).strip()[:1000]
            raise AgentError(503, detail or "No se pudo consultar el estado del escenario VNX")
        if "Scenario datacenter_sdn (running)" not in result.stdout:
            raise AgentError(409, "Inicia el escenario SDN antes de añadir equipos")

    def _static_hosts(self) -> tuple[set[str], set[str]]:
        tree = ET.parse(self.base_scenario)
        names: set[str] = set()
        addresses: set[str] = set()
        for vm in tree.getroot().findall("vm"):
            if vm.get("name"):
                names.add(vm.get("name"))
            for value in vm.findall("./if/ipv4"):
                address = (value.text or "").split("/", 1)[0].strip()
                try:
                    addresses.add(str(ipaddress.IPv4Address(address)))
                except ipaddress.AddressValueError:
                    continue
        return names, addresses

    def _ensure_container_name_available(self, name: str) -> None:
        result = self._run(["lxc-info", "-n", name, "-s"], timeout=10)
        if result.returncode == 0:
            raise AgentError(409, f"Ya existe un contenedor LXC llamado {name}")
        if result.returncode not in {1, 2}:
            detail = (result.stdout + result.stderr).strip()[:500]
            raise AgentError(503, detail or "No se pudo comprobar el inventario LXC")

    def list_hosts(self) -> list[dict]:
        hosts = []
        for data in self.hosts:
            result = self._run(["lxc-info", "-n", data["name"], "-s"], timeout=10)
            state = "running" if result.returncode == 0 and "RUNNING" in result.stdout.upper() else "stopped"
            hosts.append(host_metadata(data, state))
        return hosts

    def _ryu_request(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"X-API-Key": self.api_key}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", self.ryu_api_port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw_body = response.read(65536)
        except (OSError, http.client.HTTPException, TimeoutError) as error:
            raise AgentError(503, f"No se puede conectar con Ryu: {error}") from error
        finally:
            connection.close()

        try:
            data = json.loads(raw_body)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise AgentError(502, "Ryu devolvió una respuesta inválida") from error
        if not isinstance(data, dict):
            raise AgentError(502, "Ryu devolvió una respuesta inválida")
        if response.status >= 400:
            raise AgentError(502, str(data.get("error", f"Ryu respondió HTTP {response.status}")))
        return data

    def list_blocked_ips(self) -> dict:
        result = self._ryu_request("GET", "/ips/blocked")
        blocked = result.get("blocked")
        if result.get("status") != "ok" or not isinstance(blocked, list):
            raise AgentError(502, "Ryu devolvió una lista de bloqueos inválida")
        for item in blocked:
            if not isinstance(item, dict) or not isinstance(item.get("switches"), list):
                raise AgentError(502, "Ryu devolvió una entrada de bloqueo inválida")
            try:
                address = ipaddress.IPv4Address(item.get("ip", ""))
            except ipaddress.AddressValueError as error:
                raise AgentError(502, "Ryu devolvió una IP de bloqueo inválida") from error
            segment = segment_for_ip(str(address))
            if not segment:
                raise AgentError(502, f"Ryu reportó una IP fuera de los segmentos SDN: {address}")
            network = ipaddress.IPv4Network(segment["subnet"])
            if address in {network.network_address, network.broadcast_address}:
                raise AgentError(502, f"Ryu reportó una dirección no válida como host: {address}")
            item["ip"] = str(address)
        return result

    def unblock_ip(self, payload: dict) -> dict:
        raw_ip = payload.get("ip") if isinstance(payload, dict) else None
        if not isinstance(raw_ip, str):
            raise AgentError(400, "Se requiere una dirección IPv4 válida")
        try:
            address = ipaddress.IPv4Address(raw_ip)
        except ipaddress.AddressValueError as error:
            raise AgentError(400, "Se requiere una dirección IPv4 válida") from error
        segment = segment_for_ip(str(address))
        if not segment:
            raise AgentError(400, "La IP no pertenece a una subred SDN autorizada")
        network = ipaddress.IPv4Network(segment["subnet"])
        if address in {network.network_address, network.broadcast_address}:
            raise AgentError(400, "La IP indicada no puede corresponder a un host")

        result = self._ryu_request("POST", "/ips/unblock", {"ip": str(address)})
        if result.get("status") != "unblocked" or result.get("ip") != str(address):
            raise AgentError(502, "Ryu no confirmó el desbloqueo de la IP")
        return result

    def _rollback_creation(self, name: str, pending_hosts: list[dict], reason: str) -> str:
        try:
            cleanup = self._run([
                "vnx",
                "-f",
                str(self.scenario_file),
                "--destroy",
                "-M",
                name,
            ])
        except AgentError as error:
            cleanup_detail = str(error)
            cleanup_succeeded = False
        else:
            cleanup_detail = (cleanup.stdout + cleanup.stderr).strip()[:500]
            cleanup_succeeded = cleanup.returncode == 0

        if cleanup_succeeded:
            self._write_state(self.hosts)
            return reason

        self.hosts = pending_hosts
        self._write_state(self.hosts)
        return f"{reason}; host conservado para recuperación, limpieza fallida: {cleanup_detail or 'sin detalle'}"

    def create_host(self, payload: dict) -> dict:
        try:
            data = validate_host_data(payload)
        except ValueError as error:
            raise AgentError(400, str(error)) from error

        with self.lock:
            self._scenario_running()
            static_names, static_ips = self._static_hosts()
            dynamic_names = {host["name"] for host in self.hosts}
            used_ips = static_ips | {host["ip"] for host in self.hosts}
            if data["name"] in static_names or data["name"] in dynamic_names:
                raise AgentError(409, f"Ya existe un equipo llamado {data['name']}")
            if data["ip"] in used_ips:
                raise AgentError(409, f"La dirección IP {data['ip']} ya está asignada")
            self._ensure_container_name_available(data["name"])

            pending_hosts = [*self.hosts, data]
            self._write_state(pending_hosts)
            try:
                result = self._run([
                    "vnx",
                    "-f",
                    str(self.scenario_file),
                    "--create",
                    "--no-console",
                    "-M",
                    data["name"],
                ])
                if result.returncode == 0:
                    status = self._run(["lxc-info", "-n", data["name"], "-s"], timeout=10)
                    running = status.returncode == 0 and "RUNNING" in status.stdout.upper()
                else:
                    running = False
            except AgentError as error:
                reason = self._rollback_creation(data["name"], pending_hosts, str(error))
                raise AgentError(error.status, reason) from error
            if not running:
                detail = (result.stdout + result.stderr).strip()[:1500]
                reason = detail or (
                    "VNX terminó con código distinto de cero"
                    if result.returncode != 0
                    else f"LXC no reportó el host {data['name']} en estado RUNNING"
                )
                raise AgentError(502, self._rollback_creation(data["name"], pending_hosts, reason))

            self.hosts = pending_hosts
            return host_metadata(data, "running")


class UnixHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, provisioner, socket_uid, socket_gid):
        self.provisioner = provisioner
        self.server_uid = socket_uid
        self.server_gid = socket_gid
        super().__init__(address, handler)

    def server_bind(self):
        if self.server_address and os.path.lexists(self.server_address):
            file_info = os.lstat(self.server_address)
            if not stat.S_ISSOCK(file_info.st_mode):
                raise RuntimeError("El destino del socket existe y no es un socket Unix")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.2)
                probe.connect(self.server_address)
            except (OSError, http.client.HTTPException):
                os.unlink(self.server_address)
            else:
                raise RuntimeError("Ya hay un agente escuchando en el socket configurado")
            finally:
                probe.close()
        super().server_bind()
        os.chmod(self.server_address, 0o660)
        if self.server_uid is not None and self.server_gid is not None:
            os.chown(self.server_address, self.server_uid, self.server_gid)

    def server_close(self):
        super().server_close()
        try:
            os.unlink(self.server_address)
        except FileNotFoundError:
            pass


class RequestHandler(http.server.BaseHTTPRequestHandler):
    server: UnixHTTPServer

    def log_message(self, format_string: str, *args) -> None:
        print(f"[host-agent] {format_string % args}", file=sys.stderr)

    def _send_json(self, status: int, body: dict | list) -> None:
        encoded = json.dumps(body, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _authorized(self) -> bool:
        provided = self.headers.get("X-API-Key", "").strip()
        return bool(provided) and secrets.compare_digest(provided, self.server.provisioner.api_key)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise AgentError(400, "Content-Length inválido") from error
        if length <= 0 or length > MAX_BODY_SIZE:
            raise AgentError(413, "El cuerpo de la solicitud está vacío o es demasiado grande")
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise AgentError(400, "JSON inválido") from error
        if not isinstance(body, dict):
            raise AgentError(400, "Se esperaba un objeto JSON")
        return body

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if not self._authorized():
            self._send_json(401, {"detail": "Clave de motor inválida"})
            return
        if path == "/hosts":
            try:
                self._send_json(200, self.server.provisioner.list_hosts())
            except AgentError as error:
                self._send_json(error.status, {"detail": str(error)})
            return
        if path == "/switch/blocked":
            try:
                self._send_json(200, self.server.provisioner.list_blocked_ips())
            except AgentError as error:
                self._send_json(error.status, {"detail": str(error)})
            return
        self._send_json(404, {"detail": "Ruta no encontrada"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if not self._authorized():
            self._send_json(401, {"detail": "Clave de motor inválida"})
            return
        if path == "/shutdown":
            self._send_json(202, {"status": "stopping"})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        if path == "/switch/unblock":
            try:
                result = self.server.provisioner.unblock_ip(self._read_json())
            except AgentError as error:
                self._send_json(error.status, {"detail": str(error)})
                return
            self._send_json(200, result)
            return
        if path != "/hosts":
            self._send_json(404, {"detail": "Ruta no encontrada"})
            return
        try:
            host = self.server.provisioner.create_host(self._read_json())
        except AgentError as error:
            self._send_json(error.status, {"detail": str(error)})
            return
        self._send_json(201, {"host": host})


def check_socket(socket_path: Path) -> bool:
    connection = http.client.HTTPConnection("localhost", timeout=1)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.settimeout(1)
    try:
        connection.sock.connect(str(socket_path))
        connection.request("GET", "/health")
        response = connection.getresponse()
        return response.status == 200
    except OSError:
        return False
    finally:
        connection.close()


def stop_agent(socket_path: Path, api_key_file: Path) -> int:
    if not check_socket(socket_path):
        return 0
    api_key = api_key_file.read_text(encoding="utf-8").strip()
    connection = http.client.HTTPConnection("localhost", timeout=3)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.sock.settimeout(3)
    try:
        connection.sock.connect(str(socket_path))
        connection.request("POST", "/shutdown", headers={"X-API-Key": api_key})
        response = connection.getresponse()
        response.read()
        if response.status != 202:
            print(f"No se pudo detener el agente (HTTP {response.status})", file=sys.stderr)
            return 1
        for _ in range(30):
            if not check_socket(socket_path):
                return 0
            time.sleep(0.1)
        print("El agente no se detuvo dentro del plazo esperado", file=sys.stderr)
        return 1
    except (OSError, http.client.HTTPException) as error:
        print(f"No se pudo detener el agente: {error}", file=sys.stderr)
        return 1
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--stop", action="store_true")
    parser.add_argument("--base-scenario", type=Path)
    parser.add_argument("--runtime-dir", type=Path)
    parser.add_argument("--api-key-file", type=Path)
    parser.add_argument("--ryu-api-port", type=int, default=8080)
    parser.add_argument("--socket-uid", type=int)
    parser.add_argument("--socket-gid", type=int)
    args = parser.parse_args()

    if args.check:
        return 0 if check_socket(args.socket) else 1
    if args.stop:
        if not args.api_key_file:
            parser.error("--api-key-file es obligatorio al detener el agente")
        return stop_agent(args.socket, args.api_key_file)
    if not args.base_scenario or not args.runtime_dir or not args.api_key_file:
        parser.error("--base-scenario, --runtime-dir y --api-key-file son obligatorios")

    provisioner = HostProvisioner(
        args.base_scenario,
        args.runtime_dir,
        args.api_key_file,
        args.socket,
        args.ryu_api_port,
    )
    server = UnixHTTPServer(
        str(args.socket),
        RequestHandler,
        provisioner,
        args.socket_uid,
        args.socket_gid,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
