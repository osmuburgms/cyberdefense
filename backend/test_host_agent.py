import http.client
import json
import os
import socket
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from host_agent import (
    AgentError,
    HostProvisioner,
    RequestHandler,
    UnixHTTPServer,
    check_socket,
    render_scenario,
    stop_agent,
)
from host_config import host_metadata, validate_host_data


ROOT = Path(__file__).resolve().parents[1]
BASE_SCENARIO = ROOT / "scenarios" / "datacenter_sdn.xml"


class HostConfigTests(unittest.TestCase):
    def test_validates_ipv4_against_selected_segment(self):
        host = validate_host_data({
            "name": "lab1pc3",
            "ip": "192.168.20.13",
            "segment_id": "lab1",
            "role": "pc",
            "os": "ubuntu",
        })

        self.assertEqual(host["ip"], "192.168.20.13")
        self.assertEqual(host_metadata(host)["vlan"], 20)

    def test_rejects_bad_names_ips_segments_and_operating_systems(self):
        valid = {
            "name": "server6",
            "ip": "192.168.1.16",
            "segment_id": "servers",
            "role": "server",
            "os": "ubuntu",
        }
        cases = (
            {"name": "Bad Name"},
            {"ip": "192.168.30.21"},
            {"segment_id": "unknown"},
            {"os": "debian"},
        )
        for change in cases:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_host_data({**valid, **change})

    def test_renders_only_the_requested_vm_on_the_configured_vlan(self):
        host = {
            "name": "newlabpc",
            "ip": "192.168.30.21",
            "segment_id": "lab2",
            "role": "pc",
            "os": "ubuntu",
        }

        document = ET.fromstring(render_scenario(BASE_SCENARIO, [host]))
        vm = document.find("./vm[@name='newlabpc']")

        self.assertIsNotNone(vm)
        self.assertEqual(vm.find("./if[@id='1']/vlan/tag").get("id"), "30")
        self.assertEqual(vm.findtext("./if[@id='1']/ipv4"), "192.168.30.21/24")
        self.assertEqual(vm.findtext("./if[@id='2']/ipv4"), "dhcp")

    def test_does_not_allow_a_static_vm_name_to_be_reused(self):
        host = {
            "name": "server1",
            "ip": "192.168.1.16",
            "segment_id": "servers",
            "role": "server",
            "os": "ubuntu",
        }
        with self.assertRaisesRegex(ValueError, "ya existe"):
            render_scenario(BASE_SCENARIO, [host])


class HostProvisionerTests(unittest.TestCase):
    def test_unblock_ip_only_for_an_address_in_an_sdn_segment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_file = root / "engine-key"
            key_file.write_text("test-engine-key", encoding="utf-8")
            provisioner = HostProvisioner(BASE_SCENARIO, root / "runtime", key_file, root / "agent.sock")

            with patch.object(
                provisioner,
                "_ryu_request",
                return_value={"status": "unblocked", "ip": "192.168.1.50", "switches": ["1"]},
            ) as request:
                result = provisioner.unblock_ip({"ip": "192.168.1.50"})
                self.assertEqual(result["status"], "unblocked")
                request.assert_called_once_with("POST", "/ips/unblock", {"ip": "192.168.1.50"})

                with self.assertRaisesRegex(AgentError, "subred SDN"):
                    provisioner.unblock_ip({"ip": "8.8.8.8"})

    def test_rolls_back_when_vnx_or_lxc_status_checks_raise(self):
        host = {
            "name": "newlabpc",
            "ip": "192.168.30.21",
            "segment_id": "lab2",
            "role": "pc",
            "os": "ubuntu",
        }

        for failed_command in ("create", "status"):
            with self.subTest(failed_command=failed_command), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runtime_dir = root / "runtime"
                key_file = root / "engine-key"
                key_file.write_text("test-engine-key", encoding="utf-8")
                provisioner = HostProvisioner(BASE_SCENARIO, runtime_dir, key_file, root / "agent.sock")

                if failed_command == "create":
                    run_results = [
                        AgentError(504, "VNX timed out"),
                        CompletedProcess(["vnx"], 0, "", ""),
                    ]
                else:
                    run_results = [
                        CompletedProcess(["vnx"], 0, "", ""),
                        AgentError(504, "LXC status timed out"),
                        CompletedProcess(["vnx"], 0, "", ""),
                    ]

                with (
                    patch.object(provisioner, "_scenario_running"),
                    patch.object(provisioner, "_static_hosts", return_value=(set(), set())),
                    patch.object(provisioner, "_ensure_container_name_available"),
                    patch.object(provisioner, "_run", side_effect=run_results),
                ):
                    with self.assertRaises(AgentError) as error:
                        provisioner.create_host(host)

                self.assertEqual(error.exception.status, 504)
                self.assertEqual(provisioner.hosts, [])
                self.assertEqual(json.loads(provisioner.hosts_file.read_text(encoding="utf-8")), [])


class HostAgentSocketTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.socket_path = Path(self.temporary_directory.name) / "host-agent.sock"

        class FakeProvisioner:
            api_key = "test-engine-key"

            def __init__(self):
                self.blocked = [
                    {"ip": "192.168.1.50", "switches": ["0000000000000001"]},
                    {"ip": "192.168.20.50", "switches": ["0000000000000001"]},
                ]

            def list_hosts(self):
                return []

            def create_host(self, _payload):
                return {"id": "testhost"}

            def list_blocked_ips(self):
                return {"status": "ok", "blocked": self.blocked}

            def unblock_ip(self, payload):
                ip = payload["ip"]
                self.blocked = [entry for entry in self.blocked if entry["ip"] != ip]
                return {"status": "unblocked", "ip": ip, "switches": ["0000000000000001"]}

        self.server = UnixHTTPServer(
            str(self.socket_path),
            RequestHandler,
            FakeProvisioner(),
            os.getuid(),
            os.getgid(),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temporary_directory.cleanup()

    def test_socket_health_and_authenticated_inventory(self):
        self.assertTrue(check_socket(self.socket_path))

        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request("GET", "/hosts")
        unauthorized = connection.getresponse()
        unauthorized.read()
        self.assertEqual(unauthorized.status, 401)
        connection.close()

        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request(
            "POST",
            "/hosts",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        unauthorized = connection.getresponse()
        unauthorized.read()
        self.assertEqual(unauthorized.status, 401)
        connection.close()

        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request("GET", "/hosts", headers={"X-API-Key": "test-engine-key"})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"[]")
        connection.close()

    def test_agent_can_be_stopped_over_the_authenticated_socket(self):
        key_file = Path(self.temporary_directory.name) / "engine-key"
        key_file.write_text("test-engine-key", encoding="utf-8")

        self.assertEqual(stop_agent(self.socket_path, key_file), 0)
        self.thread.join(timeout=2)
        self.assertFalse(check_socket(self.socket_path))

    def test_block_list_and_selective_unblock_require_the_engine_key(self):
        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request("GET", "/switch/blocked")
        unauthorized = connection.getresponse()
        unauthorized.read()
        self.assertEqual(unauthorized.status, 401)
        connection.close()

        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request("GET", "/switch/blocked", headers={"X-API-Key": "test-engine-key"})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(
            json.loads(response.read())["blocked"],
            [
                {"ip": "192.168.1.50", "switches": ["0000000000000001"]},
                {"ip": "192.168.20.50", "switches": ["0000000000000001"]},
            ],
        )
        connection.close()

        connection = http.client.HTTPConnection("localhost", timeout=2)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.connect(str(self.socket_path))
        connection.request(
            "POST",
            "/switch/unblock",
            body=json.dumps({"ip": "192.168.1.50"}),
            headers={"Content-Type": "application/json", "X-API-Key": "test-engine-key"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read())["ip"], "192.168.1.50")
        self.assertEqual(
            [entry["ip"] for entry in self.server.provisioner.blocked],
            ["192.168.20.50"],
        )
        connection.close()


if __name__ == "__main__":
    unittest.main()
