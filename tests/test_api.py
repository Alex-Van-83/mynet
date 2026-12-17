"""Integration HTTP tests for MyNet REST API (auth, monitoring, CRUD, ipsets, diagnostics, static)."""

from __future__ import annotations

import base64
from collections.abc import Sequence
import csv
from datetime import datetime, timezone
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import struct
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
import urllib.error
import urllib.request
import zlib

from mynet.api import (
    MAX_JSON_BODY_BYTES,
    MyNetAPIService,
    MyNetHTTPServer,
    create_http_server,
    sanitize_interface_for_api,
)
from mynet.apply_engine import ApplyEngine
from mynet.auth import AuthManager
from mynet.constants import (
    CLIENT_OTHER_ID,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DNSMASQ_CONF_PATH,
    DNSMASQ_PID_PATH,
    TRAFFIC_LOG_DROP_INTERFACE_ID,
)
from mynet.dns_manager import DnsManager
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig
from mynet.healthcheck import HealthMonitor
from mynet.ipset_manager import IPSetManager
from mynet.metrics_db import MetricsDB, bytes_delta_to_mbps, utc_day_from_ts, utc_hour_ts
from mynet.store import SettingsStore


def _valid_awg_key(seed_char: str) -> str:
    return base64.b64encode(bytes([ord(seed_char)]) * 32).decode("ascii")


def _sample_interface_config(
    address: str = "10.9.0.2/32",
    endpoint_host: str = "198.51.100.10",
    *,
    key_seed: str = "A",
) -> dict[str, Any]:
    return {
        "address": address,
        "private_key": _valid_awg_key(key_seed),
        "public_key": _valid_awg_key("P"),
        "preshared_key": "",
        "endpoint_host": endpoint_host,
        "endpoint_port": 51820,
        "persistent_keepalive": 25,
        "mtu": 1280,
        "awg_params": {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        },
    }


class _MockDockerRunner:
    """Lightweight fake Docker/Amnezia command runner for API integration tests."""

    def __init__(self, *, now_ts: int) -> None:
        self.now_ts = now_ts
        self.container_name = "amnezia-awg2"
        self.reachable = True
        self.tunnel_pubkey = _valid_awg_key("P")
        self.client1_pubkey = _valid_awg_key("1")
        self.client2_pubkey = _valid_awg_key("2")
        self.client3_pubkey = _valid_awg_key("3")
        self.clients_table_json = json.dumps(
            [
                {
                    "clientId": self.client1_pubkey,
                    "userData": {"clientName": "Phone Alice"},
                },
                {
                    "clientId": self.client3_pubkey,
                    "userData": {"clientName": "Laptop Bob"},
                },
            ]
        )
        self.server_conf = (
            "[Interface]\n"
            "Address = 10.8.1.1/24\n"
            "[Peer]\n"
            f"PublicKey = {self.client1_pubkey}\n"
            "AllowedIPs = 10.8.1.2/32\n"
            "[Peer]\n"
            f"PublicKey = {self.client3_pubkey}\n"
            "AllowedIPs = 10.8.1.4/32\n"
        )
        self.commands: list[list[str]] = []
        self.dnsmasq_pid: int | None = None
        self.dnsmasq_conf: str = ""
        self.ipset_counts: dict[str, int] = {"mynet_set_main": 0}

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        self.commands.append(cmd_list)

        if not self.reachable:
            return CommandResult(1, "", "Cannot connect to the Docker daemon")

        if cmd_list[:2] == ["docker", "ps"]:
            return CommandResult(0, f"{self.container_name}\nmynet\n", "")

        if cmd_list[:2] == ["docker", "inspect"]:
            target = cmd_list[2]
            if target == self.container_name:
                payload = [
                    {
                        "State": {"Running": True, "Status": "running"},
                        "NetworkSettings": {
                            "Networks": {
                                "amnezia-dns-net": {
                                    "IPAddress": "172.29.172.2",
                                    "Gateway": "172.29.172.1",
                                }
                            }
                        },
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")
            if target == "mynet":
                payload = [
                    {
                        "State": {"Running": True, "Status": "running"},
                        "NetworkSettings": {
                            "Networks": {
                                "amnezia-dns-net": {
                                    "IPAddress": "172.29.172.10",
                                    "Gateway": "172.29.172.1",
                                }
                            }
                        },
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")
            return CommandResult(1, "", "No such object")

        if cmd_list[:2] == ["docker", "exec"]:
            inner = cmd_list[4:] if len(cmd_list) > 2 and cmd_list[2] == "-i" else cmd_list[3:]
            return self._handle_exec(inner, input_text=input_text)

        return CommandResult(0, "", "")

    def _handle_exec(self, inner: list[str], *, input_text: str | None = None) -> CommandResult:
        if not inner:
            return CommandResult(0, "", "")

        if inner == ["true"]:
            return CommandResult(0, "", "")

        if inner[:2] == ["ls", "-1"]:
            if inner[2] == "/opt/amnezia/awg2":
                return CommandResult(0, "awg0.conf\nclientsTable\n", "")
            return CommandResult(1, "", "No such file or directory")

        if inner == ["awg", "show", "interfaces"]:
            return CommandResult(0, "awg0 mynet0\n", "")

        if inner[:4] == ["ip", "-4", "-o", "addr"]:
            return CommandResult(0, "3: awg0    inet 10.8.1.1/24 scope global awg0\n", "")

        if inner[:2] == ["cat", "/opt/amnezia/awg2/clientsTable"]:
            return CommandResult(0, self.clients_table_json, "")

        if inner[:2] == ["cat", "/opt/amnezia/awg2/awg0.conf"]:
            return CommandResult(0, self.server_conf, "")

        if inner == ["awg", "show", "awg0", "dump"]:
            hs = self.now_ts - 15
            return CommandResult(
                0,
                "priv\tpub\t51820\toff\n"
                f"{self.client1_pubkey}\t(none)\t198.51.100.55:41234\t10.8.1.2/32\t{hs}\t50000\t120000\t25\n"
                f"{self.client3_pubkey}\t(none)\t(none)\t10.8.1.4/32\t0\t0\t0\t25\n",
                "",
            )

        if inner == ["awg", "show", "all", "dump"]:
            hs = self.now_ts - 10
            return CommandResult(
                0,
                "awg0\tpriv\tpub\t51820\toff\n"
                f"awg0\t{self.client1_pubkey}\t(none)\t198.51.100.55:41234\t10.8.1.2/32\t{hs}\t50000\t120000\t25\n"
                "mynet0\tpriv\tpub\t51821\toff\n"
                f"mynet0\t{self.tunnel_pubkey}\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t{hs}\t250000\t90000\t25\n",
                "",
            )

        if inner == ["awg", "show"]:
            return CommandResult(0, "interface: awg0\ninterface: mynet0\n", "")

        if inner[0] == "ping":
            return CommandResult(
                0,
                "3 packets transmitted, 3 packets received, 0% packet loss\n"
                "round-trip min/avg/max = 18.1/21.4/24.0 ms\n",
                "",
            )

        if inner[:2] == ["sh", "-c"] and "nf_conntrack_count" in inner[2]:
            return CommandResult(0, "142\n65536\n", "")

        if inner[:2] == ["sh", "-c"] and "command -v ipset" in inner[2]:
            return CommandResult(0, "", "")

        if inner[:2] == ["sh", "-c"] and "command -v dnsmasq" in inner[2]:
            return CommandResult(0, "", "")

        if inner[:2] == ["sh", "-c"] and "cat >" in inner[2] and DNSMASQ_CONF_PATH in inner[2]:
            self.dnsmasq_conf = input_text or ""
            return CommandResult(0, "", "")

        if inner[:2] == ["sh", "-c"] and DNSMASQ_PID_PATH in inner[2] and "rm -f" in inner[2]:
            self.dnsmasq_pid = None
            self.dnsmasq_conf = ""
            return CommandResult(0, "", "")

        if inner[:2] == ["sh", "-c"] and DNSMASQ_PID_PATH in inner[2] and "kill -0" in inner[2]:
            if self.dnsmasq_pid is not None:
                return CommandResult(0, f"{self.dnsmasq_pid}\n", "")
            return CommandResult(0, "", "")

        if inner[0] == "dnsmasq":
            self.dnsmasq_pid = 5678
            return CommandResult(0, "", "")

        if inner[:2] == ["ipset", "create"] and len(inner) >= 3:
            self.ipset_counts.setdefault(inner[2], 0)
            return CommandResult(0, "", "")

        if inner[:2] == ["ipset", "flush"] and len(inner) >= 3:
            self.ipset_counts[inner[2]] = 0
            return CommandResult(0, "", "")

        if inner[:2] == ["ipset", "list"]:
            if "-n" in inner:
                return CommandResult(0, "\n".join(sorted(self.ipset_counts)) + "\n", "")
            if "-t" in inner:
                if len(inner) >= 4 and inner[2] != "-t":
                    target = inner[2]
                    cnt = self.ipset_counts.get(target, 0)
                    return CommandResult(
                        0,
                        f"Name: {target}\nType: hash:net\nNumber of entries: {cnt}\n",
                        "",
                    )
                blocks = [
                    f"Name: {name}\nType: hash:net\nNumber of entries: {cnt}\n"
                    for name, cnt in sorted(self.ipset_counts.items())
                ]
                return CommandResult(0, "\n".join(blocks), "")
            return CommandResult(0, "Name: mynet_set_main\nType: hash:net\n", "")

        if inner[:2] == ["ipset", "restore"]:
            return CommandResult(0, "", "")

        if inner[:3] == ["ip", "-4", "route"] and "default" in inner:
            return CommandResult(0, "default via 172.29.172.1 dev eth0\n", "")

        if inner == ["ip", "-4", "route", "show"]:
            return CommandResult(0, "default via 172.29.172.1 dev eth0\n", "")

        if inner == ["ip", "-4", "route", "show", "table", "all"]:
            return CommandResult(
                0,
                "default dev mynet0 table 100\n"
                "blackhole default table 199\n"
                "default via 172.29.172.1 dev eth0\n",
                "",
            )

        if inner[:3] == ["ip", "-4", "rule"]:
            if "show" in inner:
                return CommandResult(
                    0,
                    "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n",
                    "",
                )
            return CommandResult(0, "", "")

        if inner[:2] == ["ip", "-o"] and "link" in inner:
            return CommandResult(0, "1: lo: <LOOPBACK,UP>\n2: eth0: <UP>\n3: awg0: <UP>\n", "")

        if inner[0] == "iptables":
            if "-L" in inner and "MYNET_STATS" in inner:
                return CommandResult(
                    0,
                    "Chain MYNET_STATS (1 references)\n"
                    "    pkts      bytes target     prot opt in     out     source               destination\n"
                    f"      12     24000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x{DIR_DIRECT_MARK:x}/0xffff0000\n"
                    f"       4      8000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x{DIR_LOCAL_MARK:x}/0xffff0000\n",
                    "",
                )
            if "-L" in inner and "-t" in inner and "mangle" in inner:
                return CommandResult(
                    0,
                    "Chain PREROUTING (policy ACCEPT 16 packets, 32000 bytes)\n"
                    " pkts bytes target     prot opt in     out     source               destination\n"
                    "   16 32000 MYNET_PREROUTING  all  --  *      *       0.0.0.0/0            0.0.0.0/0\n\n"
                    "Chain MYNET_PREROUTING (1 references)\n"
                    " pkts bytes target     prot opt in     out     source               destination\n"
                    "   16 32000 MYNET_STATS  all  --  *      *       0.0.0.0/0            0.0.0.0/0\n\n"
                    "Chain MYNET_STATS (1 references)\n"
                    " pkts bytes target     prot opt in     out     source               destination\n"
                    f"   12 24000            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x{DIR_DIRECT_MARK:x}/0xffff0000\n"
                    f"    4  8000            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x{DIR_LOCAL_MARK:x}/0xffff0000\n",
                    "",
                )
            if "-S" in inner:
                return CommandResult(0, "-P PREROUTING ACCEPT\n-P FORWARD ACCEPT\n", "")
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")


class _HTTPTestResponse:
    """Normalized HTTP response wrapper for test assertions."""

    def __init__(self, status: int, headers: dict[str, str], raw_headers: list[tuple[str, str]], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.raw_headers = raw_headers
        self.body = body

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def set_cookies(self) -> list[str]:
        return [val for key, val in self.raw_headers if key.lower() == "set-cookie"]

    def cookie_pair(self) -> str:
        cookies = self.set_cookies()
        if not cookies:
            return ""
        return cookies[0].split(";", 1)[0].strip()


class TestMyNetAPI(unittest.TestCase):
    """Integration tests running real MyNetHTTPServer on 127.0.0.1:0."""

    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self.tmp_ctx.name)
        self.now_ts = int(time.time())

        self.env = EnvConfig(
            healthcheck_interval=15,
            healthcheck_ping_target="1.1.1.1",
            webui_port=8080,
            session_ttl=3600,
        )

        # Fake /proc and /host/sys/class/net directories for HealthMonitor system metrics
        self.proc_dir = self.tmp_dir / "proc"
        self.proc_dir.mkdir()
        self.host_sys_net_dir = self.tmp_dir / "host_sys_net"
        (self.proc_dir / "loadavg").write_text("0.42 0.35 0.28 1/120 1234\n", encoding="utf-8")
        (self.proc_dir / "meminfo").write_text(
            "MemTotal:        2048000 kB\n"
            "MemFree:          512000 kB\n"
            "MemAvailable:    1024000 kB\n",
            encoding="utf-8",
        )

        # Static Web-UI directory + outside secret file for traversal tests
        self.static_dir = self.tmp_dir / "webui"
        self.static_dir.mkdir()
        (self.static_dir / "index.html").write_text(
            "<!doctype html><html><body>MyNet UI</body></html>",
            encoding="utf-8",
        )
        (self.static_dir / "app.js").write_text("console.log('mynet');\n", encoding="utf-8")
        (self.tmp_dir / "outside_secret.txt").write_text("TOP_SECRET", encoding="utf-8")

        self.runner = _MockDockerRunner(now_ts=self.now_ts)
        self.docker = AmneziaDockerClient(runner=self.runner)
        self.store = SettingsStore(self.tmp_dir / "configs" / "settings.json")
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg2",
                "last_sync_at": "2026-01-01T00:00:00Z",
            },
            [
                {
                    "id": "cli_alice",
                    "public_key": self.runner.client1_pubkey,
                    "name": "Phone Alice",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cli_removed",
                    "public_key": self.runner.client2_pubkey,
                    "name": "Old Tablet",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": False,
                },
            ],
        )

        self.iface_online, _ = self.store.create_interface(
            name="EU Tunnel",
            protocol="awg1",
            config=_sample_interface_config(address="10.9.0.2/32", endpoint_host="198.51.100.10"),
            enabled=True,
        )
        self.iface_disabled, _ = self.store.create_interface(
            name="Backup Tunnel",
            protocol="awg1",
            config=_sample_interface_config(
                address="10.9.1.2/32",
                endpoint_host="198.51.100.20",
                key_seed="B",
            ),
            enabled=False,
        )

        self.ipset_manager = IPSetManager(
            self.docker,
            ipsets_dir=self.tmp_dir / "data" / "ipsets",
            env=self.env,
        )
        self.dg_fetch_responses: dict[str, str] = {
            "https://example.invalid/domains.txt": "*.googlevideo.com\nyoutu.be\n",
            "https://example.invalid/domains_v2.txt": "youtube.com\nytimg.com\ngooglevideo.com\n",
        }
        self.domain_group_manager = DomainGroupManager(
            groups_dir=self.tmp_dir / "data" / "domain_groups",
            env=self.env,
            fetcher=lambda url, timeout, max_bytes: self.dg_fetch_responses[url],
            lock=self.store.lock,
        )
        self.dns_manager = DnsManager(self.docker)
        self.apply_engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env,
            domain_group_manager=self.domain_group_manager,
            dns_manager=self.dns_manager,
            runtime_state_path=self.tmp_dir / "data" / "runtime_state.json",
        )
        self.metrics_db = MetricsDB(self.tmp_dir / "data" / "metrics.db")
        self.auth_manager = AuthManager(
            auth_path=self.tmp_dir / "data" / "auth.json",
            secret_path=self.tmp_dir / ".ui_secret",
            initial_password_path=self.tmp_dir / ".admin_initial_password",
            session_ttl=3600,
            pbkdf2_iterations=1_000,
        )
        self.auth_manager.ensure_initialized()
        self.auth_manager.set_password("admin1234")

        self.health_monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,
            self.metrics_db,
            env=self.env,
            proc_root=self.proc_dir,
            host_sys_net_root=self.host_sys_net_dir,
            time_fn=lambda: float(self.now_ts),
        )

        self.api_service = MyNetAPIService(
            store=self.store,
            docker=self.docker,
            ipset_manager=self.ipset_manager,
            apply_engine=self.apply_engine,
            metrics_db=self.metrics_db,
            auth_manager=self.auth_manager,
            health_monitor=self.health_monitor,
            env=self.env,
            static_dir=self.static_dir,
        )

        self.server: MyNetHTTPServer = create_http_server(
            self.api_service,
            host="127.0.0.1",
            port=0,
        )
        self.port: int = int(self.server.server_address[1])
        self.base_url: str = f"http://127.0.0.1:{self.port}"
        self.server_thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=3.0)
        self.metrics_db.close()
        self.tmp_ctx.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        raw_body: bytes | None = None,
        cookie: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> _HTTPTestResponse:
        headers: dict[str, str] = {}
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif raw_body is not None:
            data = raw_body
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        if extra_headers:
            headers.update(extra_headers)

        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                raw_hdrs = list(resp.headers.items())
                hdr_map = {k.lower(): v for k, v in raw_hdrs}
                return _HTTPTestResponse(resp.status, hdr_map, raw_hdrs, resp.read())
        except urllib.error.HTTPError as err:
            raw_hdrs = list(err.headers.items())
            hdr_map = {k.lower(): v for k, v in raw_hdrs}
            body = err.read()
            err.close()
            return _HTTPTestResponse(err.code, hdr_map, raw_hdrs, body)

    def _raw_http_request(
        self,
        method: str,
        raw_path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> _HTTPTestResponse:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.request(method, raw_path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw_hdrs = list(resp.getheaders())
            hdr_map = {k.lower(): v for k, v in raw_hdrs}
            data = resp.read()
            return _HTTPTestResponse(resp.status, hdr_map, raw_hdrs, data)
        finally:
            conn.close()

    def _login(self, password: str = "admin1234") -> tuple[_HTTPTestResponse, str]:
        resp = self._request("POST", "/api/auth/login", json_body={"password": password})
        return resp, resp.cookie_pair()

    # ------------------------------------------------------------------
    # Health & Auth tests
    # ------------------------------------------------------------------

    def test_health_is_public_and_has_security_headers(self) -> None:
        resp = self._request("GET", "/api/health")
        self.assertEqual(resp.status, 200)
        self.assertEqual(
            resp.json(),
            {"status": "ok", "service": "mynet", "password_configured": True},
        )
        self.assertEqual(resp.headers.get("content-type"), "application/json; charset=utf-8")
        self.assertEqual(resp.headers.get("cache-control"), "no-store")
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")

    def test_protected_endpoints_require_cookie(self) -> None:
        protected = [
            ("GET", "/api/auth/me"),
            ("POST", "/api/auth/logout"),
            ("POST", "/api/auth/password"),
            ("GET", "/api/dashboard"),
            ("GET", "/api/metrics/tunnels"),
            ("GET", "/api/metrics/clients"),
            ("GET", "/api/metrics/routes"),
            ("GET", "/api/metrics/client-routes"),
            ("GET", "/api/metrics/system"),
            ("GET", "/api/metrics/history"),
            ("GET", "/api/clients"),
            ("POST", "/api/clients/sync"),
            ("PATCH", "/api/clients/cli_1/toggle"),
            ("PATCH", "/api/clients/cli_1/admin"),
            ("GET", "/api/interfaces"),
            ("POST", "/api/interfaces"),
            ("PUT", "/api/interfaces/if_1"),
            ("PATCH", "/api/interfaces/if_1/toggle"),
            ("DELETE", "/api/interfaces/if_1"),
            ("GET", "/api/tables"),
            ("POST", "/api/tables"),
            ("PUT", "/api/tables/tbl_1"),
            ("PATCH", "/api/tables/tbl_1/toggle"),
            ("DELETE", "/api/tables/tbl_1"),
            ("PATCH", "/api/domain-groups/dg_1/toggle"),
            ("GET", "/api/ipsets"),
            ("POST", "/api/ipsets"),
            ("PUT", "/api/ipsets/set_1"),
            ("PATCH", "/api/ipsets/set_1/toggle"),
            ("POST", "/api/ipsets/set_1/refresh"),
            ("DELETE", "/api/ipsets/set_1"),
            ("GET", "/api/routes"),
            ("POST", "/api/routes"),
            ("PUT", "/api/routes/route_1"),
            ("PATCH", "/api/routes/route_1/toggle"),
            ("DELETE", "/api/routes/route_1"),
            ("GET", "/api/status"),
            ("POST", "/api/apply"),
            ("GET", "/api/diagnostics"),
            ("GET", "/api/system/network"),
            ("PUT", "/api/system/network"),
        ]
        for method, path in protected:
            with self.subTest(method=method, path=path):
                resp = self._request(method, path)
                self.assertEqual(resp.status, 401)
                payload = resp.json()
                self.assertEqual(payload["code"], "UNAUTHORIZED")
                self.assertIn("error", payload)
                self.assertIsInstance(payload["details"], dict)

    def test_login_me_and_logout_lifecycle(self) -> None:
        # Missing password field -> 400 VALIDATION_ERROR
        missing_pw = self._request("POST", "/api/auth/login", json_body={})
        self.assertEqual(missing_pw.status, 400)
        self.assertEqual(missing_pw.json()["code"], "VALIDATION_ERROR")

        bad_resp = self._request("POST", "/api/auth/login", json_body={"password": "wrong"})
        self.assertEqual(bad_resp.status, 401)
        self.assertEqual(bad_resp.json()["code"], "INVALID_CREDENTIALS")

        login_resp, cookie = self._login()
        self.assertEqual(login_resp.status, 200)
        login_data = login_resp.json()
        self.assertTrue(login_data["ok"])
        self.assertEqual(login_data["session"]["sub"], "admin")

        set_cookie_headers = login_resp.set_cookies()
        self.assertEqual(len(set_cookie_headers), 1)
        self.assertIn("mynet_session=", set_cookie_headers[0])
        self.assertIn("HttpOnly", set_cookie_headers[0])
        self.assertIn("SameSite=Strict", set_cookie_headers[0])

        me_resp = self._request("GET", "/api/auth/me", cookie=cookie)
        self.assertEqual(me_resp.status, 200)
        self.assertTrue(me_resp.json()["authenticated"])
        self.assertEqual(me_resp.json()["session"]["sub"], "admin")

        tampered = self._request("GET", "/api/auth/me", cookie="mynet_session=invalid.token")
        self.assertEqual(tampered.status, 401)
        self.assertEqual(tampered.json()["code"], "UNAUTHORIZED")

        logout_resp = self._request("POST", "/api/auth/logout", cookie=cookie)
        self.assertEqual(logout_resp.status, 200)
        self.assertTrue(logout_resp.json()["ok"])
        logout_cookies = logout_resp.set_cookies()
        self.assertEqual(len(logout_cookies), 1)
        self.assertIn("Max-Age=0", logout_cookies[0])

    def test_password_change_invalidates_other_sessions_and_reissues_cookie(self) -> None:
        _, cookie_tab1 = self._login()
        _, cookie_tab2 = self._login()

        # Wrong current password -> 401
        wrong_resp = self._request(
            "POST",
            "/api/auth/password",
            json_body={"current_password": "wrong", "new_password": "newpass5678"},
            cookie=cookie_tab1,
        )
        self.assertEqual(wrong_resp.status, 401)
        self.assertEqual(wrong_resp.json()["code"], "INVALID_PASSWORD")

        # Too short new password -> 400 VALIDATION_ERROR
        short_resp = self._request(
            "POST",
            "/api/auth/password",
            json_body={"current_password": "admin1234", "new_password": "12"},
            cookie=cookie_tab1,
        )
        self.assertEqual(short_resp.status, 400)
        self.assertEqual(short_resp.json()["code"], "VALIDATION_ERROR")

        # Valid change -> 200 + new Set-Cookie
        change_resp = self._request(
            "POST",
            "/api/auth/password",
            json_body={"current_password": "admin1234", "new_password": "newpass5678"},
            cookie=cookie_tab1,
        )
        self.assertEqual(change_resp.status, 200)
        self.assertTrue(change_resp.json()["ok"])
        new_cookie = change_resp.cookie_pair()
        self.assertTrue(new_cookie.startswith("mynet_session="))
        self.assertNotEqual(new_cookie, cookie_tab1)

        # Old cookies from both tabs must now return 401
        self.assertEqual(self._request("GET", "/api/auth/me", cookie=cookie_tab1).status, 401)
        self.assertEqual(self._request("GET", "/api/auth/me", cookie=cookie_tab2).status, 401)

        # New cookie works immediately
        me_new = self._request("GET", "/api/auth/me", cookie=new_cookie)
        self.assertEqual(me_new.status, 200)
        self.assertTrue(me_new.json()["authenticated"])
        self.assertEqual(me_new.json()["session"]["ver"], 2)

    def test_initial_password_setup_lifecycle_and_conflict_protection(self) -> None:
        # Simulate fresh installation without data/auth.json
        auth_file = self.tmp_dir / "data" / "auth.json"
        if auth_file.exists():
            auth_file.unlink()

        health_before = self._request("GET", "/api/health")
        self.assertEqual(health_before.status, 200)
        self.assertEqual(
            health_before.json(),
            {"status": "ok", "service": "mynet", "password_configured": False},
        )

        # Protected endpoints must still return 401 without session even when password is not configured
        for method, path in (
            ("GET", "/api/auth/me"),
            ("GET", "/api/dashboard"),
            ("GET", "/api/interfaces"),
            ("GET", "/api/routes"),
            ("GET", "/api/status"),
        ):
            with self.subTest(method=method, path=path):
                unauth_resp = self._request(method, path)
                self.assertEqual(unauth_resp.status, 401)
                self.assertEqual(unauth_resp.json()["code"], "UNAUTHORIZED")

        # POST /api/auth/login before setup -> 401 PASSWORD_NOT_CONFIGURED
        login_before = self._request("POST", "/api/auth/login", json_body={"password": "anything"})
        self.assertEqual(login_before.status, 401)
        self.assertEqual(login_before.json()["code"], "PASSWORD_NOT_CONFIGURED")

        # POST /api/auth/setup validation errors -> 400 Bad Request, password stays unconfigured
        missing_pw = self._request("POST", "/api/auth/setup", json_body={})
        self.assertEqual(missing_pw.status, 400)
        self.assertEqual(missing_pw.json()["code"], "VALIDATION_ERROR")

        short_pw = self._request("POST", "/api/auth/setup", json_body={"password": "123"})
        self.assertEqual(short_pw.status, 400)
        self.assertEqual(short_pw.json()["code"], "VALIDATION_ERROR")
        self.assertFalse(self._request("GET", "/api/health").json()["password_configured"])

        # Public POST /api/auth/setup without cookie -> 200 + HttpOnly; SameSite=Strict Set-Cookie
        setup_resp = self._request(
            "POST",
            "/api/auth/setup",
            json_body={"password": "FirstSetupPass#2026"},
        )
        self.assertEqual(setup_resp.status, 200)
        setup_data = setup_resp.json()
        self.assertTrue(setup_data["ok"])
        self.assertEqual(setup_data["session"]["sub"], "admin")
        self.assertEqual(setup_data["session"]["ver"], 1)

        set_cookie_headers = setup_resp.set_cookies()
        self.assertEqual(len(set_cookie_headers), 1)
        self.assertIn("mynet_session=", set_cookie_headers[0])
        self.assertIn("HttpOnly", set_cookie_headers[0])
        self.assertIn("SameSite=Strict", set_cookie_headers[0])
        cookie = setup_resp.cookie_pair()

        # Health now reports password_configured: True and cookie grants immediate access
        health_after = self._request("GET", "/api/health")
        self.assertEqual(health_after.status, 200)
        self.assertTrue(health_after.json()["password_configured"])

        me_resp = self._request("GET", "/api/auth/me", cookie=cookie)
        self.assertEqual(me_resp.status, 200)
        self.assertTrue(me_resp.json()["authenticated"])
        self.assertEqual(me_resp.json()["session"]["sub"], "admin")

        # Repeated POST /api/auth/setup (both without cookie and with cookie) -> 409 PASSWORD_ALREADY_CONFIGURED
        repeat_no_cookie = self._request(
            "POST",
            "/api/auth/setup",
            json_body={"password": "HijackAttempt#999"},
        )
        self.assertEqual(repeat_no_cookie.status, 409)
        self.assertEqual(repeat_no_cookie.json()["code"], "PASSWORD_ALREADY_CONFIGURED")

        repeat_with_cookie = self._request(
            "POST",
            "/api/auth/setup",
            json_body={"password": "HijackAttempt#999"},
            cookie=cookie,
        )
        self.assertEqual(repeat_with_cookie.status, 409)
        self.assertEqual(repeat_with_cookie.json()["code"], "PASSWORD_ALREADY_CONFIGURED")

        # Configured password works for login and was not overwritten
        login_ok = self._request(
            "POST",
            "/api/auth/login",
            json_body={"password": "FirstSetupPass#2026"},
        )
        self.assertEqual(login_ok.status, 200)
        self.assertTrue(login_ok.json()["ok"])

        login_hijack = self._request(
            "POST",
            "/api/auth/login",
            json_body={"password": "HijackAttempt#999"},
        )
        self.assertEqual(login_hijack.status, 401)
        self.assertEqual(login_hijack.json()["code"], "INVALID_CREDENTIALS")

    # ------------------------------------------------------------------
    # Dashboard & metrics tests
    # ------------------------------------------------------------------

    def test_dashboard_and_live_metrics_endpoints(self) -> None:
        _, cookie = self._login()

        # Populate live snapshots via HealthMonitor.run_once() and record an incident
        self.health_monitor.run_once()
        self.metrics_db.open_tunnel_incident(
            self.iface_online["id"],
            started_at=self.now_ts - 600,
            reason="ping_loss",
        )
        self.metrics_db.close_tunnel_incident(
            self.iface_online["id"],
            recovered_at=self.now_ts - 540,
        )

        dash_resp = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash_resp.status, 200)
        dash = dash_resp.json()

        self.assertEqual(len(dash["tunnels"]), 2)
        self.assertEqual(
            dash["tunnels_summary"],
            {"total": 2, "online": 1, "offline": 0, "disabled": 1},
        )
        self.assertEqual(
            dash["clients"],
            {
                "total": 2,
                "online": 1,
                "present_in_amnezia": 1,
                "removed_in_amnezia": 1,
                "disabled": 0,
            },
        )
        self.assertGreaterEqual(len(dash["routes"]), 2)  # direct + local
        self.assertEqual(dash["system"]["conntrack_count"], 142)
        self.assertEqual(dash["system"]["conntrack_max"], 65536)
        self.assertEqual(dash["outages_24h"].get(self.iface_online["id"]), 1)
        self.assertEqual(dash["total_outages_24h"], 1)
        self.assertEqual(len(dash["recent_incidents"]), 1)

        tunnels_resp = self._request("GET", "/api/metrics/tunnels", cookie=cookie)
        self.assertEqual(tunnels_resp.status, 200)
        self.assertEqual(len(tunnels_resp.json()["tunnels"]), 2)

        clients_resp = self._request("GET", "/api/metrics/clients", cookie=cookie)
        self.assertEqual(clients_resp.status, 200)
        self.assertEqual(len(clients_resp.json()["clients"]), 2)

        routes_resp = self._request("GET", "/api/metrics/routes", cookie=cookie)
        self.assertEqual(routes_resp.status, 200)
        route_ids = {r["id"] for r in routes_resp.json()["routes"]}
        self.assertIn("direct", route_ids)
        self.assertIn("local", route_ids)

        system_resp = self._request("GET", "/api/metrics/system", cookie=cookie)
        self.assertEqual(system_resp.status, 200)
        self.assertAlmostEqual(system_resp.json()["system"]["load1"], 0.42)

    def test_metrics_history_all_types_clamping_and_validation(self) -> None:
        _, cookie = self._login()
        ts = self.now_ts - 60

        self.metrics_db.record_tunnel_sample(
            ts,
            self.iface_online["id"],
            status="ONLINE",
            handshake_age_sec=10,
            rtt_ms=21.4,
            packet_loss_pct=0.0,
            rx_bytes_delta=1000,
            tx_bytes_delta=500,
            rx_mbps=0.5,
            tx_mbps=0.25,
        )
        self.metrics_db.record_client_sample(
            ts,
            "cli_alice",
            online=True,
            handshake_age_sec=12,
            rx_bytes_delta=2048,
            tx_bytes_delta=1024,
            rx_mbps=1.0,
            tx_mbps=0.5,
        )
        self.metrics_db.record_route_sample(
            ts,
            "direct",
            packets_delta=10,
            bytes_delta=4096,
            mbps=0.2,
        )
        self.metrics_db.record_system_sample(
            ts,
            load1=0.5,
            load5=0.4,
            load15=0.3,
            mem_total_kb=2048000,
            mem_used_kb=1024000,
            mem_available_kb=1024000,
            conntrack_count=100,
            conntrack_max=65536,
            cpu_pct=42.75,
        )
        self.metrics_db.open_tunnel_incident(
            self.iface_online["id"],
            started_at=ts,
            reason="handshake_timeout",
        )

        # type=tunnels + clamping hours=999 -> 240
        r_tunnels = self._request(
            "GET",
            f"/api/metrics/history?type=tunnels&hours=999&entity_id={self.iface_online['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_tunnels.status, 200)
        self.assertEqual(r_tunnels.json()["type"], "tunnels")
        self.assertEqual(r_tunnels.json()["hours"], 240)
        self.assertEqual(len(r_tunnels.json()["items"]), 1)

        # type=clients
        r_clients = self._request(
            "GET",
            "/api/metrics/history?type=clients&hours=0&entity_id=cli_alice",
            cookie=cookie,
        )
        self.assertEqual(r_clients.status, 200)
        self.assertEqual(r_clients.json()["hours"], 1)
        self.assertEqual(len(r_clients.json()["items"]), 1)

        # type=routes
        r_routes = self._request(
            "GET",
            "/api/metrics/history?type=routes&entity_id=direct",
            cookie=cookie,
        )
        self.assertEqual(r_routes.status, 200)
        self.assertEqual(len(r_routes.json()["items"]), 1)

        # type=system (safe even before any HealthMonitor tick)
        r_sys = self._request("GET", "/api/metrics/history?type=system&hours=12", cookie=cookie)
        self.assertEqual(r_sys.status, 200)
        sys_hist_body = r_sys.json()
        self.assertEqual(sys_hist_body["type"], "system")
        self.assertEqual(sys_hist_body["hours"], 12)
        self.assertIsNone(sys_hist_body["net_iface"])
        self.assertIsNone(sys_hist_body["net_source"])
        self.assertIsNone(sys_hist_body["net_capacity_mbps"])
        self.assertEqual(sys_hist_body["net_capacity_source"], "unknown")
        self.assertEqual(len(sys_hist_body["items"]), 1)
        self.assertAlmostEqual(sys_hist_body["items"][0]["cpu_pct"], 42.75)

        # type=daily + clamping days=999 -> 90
        r_daily = self._request(
            "GET",
            "/api/metrics/history?type=daily&days=999&entity_type=client&entity_id=cli_alice",
            cookie=cookie,
        )
        self.assertEqual(r_daily.status, 200)
        self.assertEqual(r_daily.json()["days"], 90)
        self.assertEqual(len(r_daily.json()["items"]), 1)

        # type=incidents + clamping limit=5000 -> 1000
        r_inc = self._request(
            "GET",
            f"/api/metrics/history?type=incidents&limit=5000&entity_id={self.iface_online['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_inc.status, 200)
        self.assertEqual(r_inc.json()["limit"], 1000)
        self.assertEqual(len(r_inc.json()["items"]), 1)

        # Invalid type -> 400
        r_bad_type = self._request("GET", "/api/metrics/history?type=bogus", cookie=cookie)
        self.assertEqual(r_bad_type.status, 400)
        self.assertEqual(r_bad_type.json()["code"], "INVALID_QUERY_PARAM")

        # Invalid entity_type for daily -> 400
        r_bad_etype = self._request(
            "GET",
            "/api/metrics/history?type=daily&entity_type=bogus",
            cookie=cookie,
        )
        self.assertEqual(r_bad_etype.status, 400)
        self.assertEqual(r_bad_etype.json()["code"], "INVALID_QUERY_PARAM")

        # Non-integer hours -> 400
        r_bad_hours = self._request("GET", "/api/metrics/history?type=tunnels&hours=abc", cookie=cookie)
        self.assertEqual(r_bad_hours.status, 400)
        self.assertEqual(r_bad_hours.json()["code"], "INVALID_QUERY_PARAM")

    def test_system_cpu_metrics_in_dashboard_snapshot_and_history(self) -> None:
        _, cookie = self._login()
        stat_path = self.proc_dir / "stat"

        # Tick 1: baseline /proc/stat with 2 logical cores -> cpu_pct is None, cpu_cores == 2
        stat_path.write_text(
            "cpu  1000 0 200 3800 0 0 0 0 0 0\n"
            "cpu0 500 0 100 1900 0 0 0 0 0 0\n"
            "cpu1 500 0 100 1900 0 0 0 0 0 0\n",
            encoding="utf-8",
        )
        self.health_monitor.run_once()

        dash1 = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash1.status, 200)
        self.assertIsNone(dash1.json()["system"]["cpu_pct"])
        self.assertEqual(dash1.json()["system"]["cpu_cores"], 2)

        sys1 = self._request("GET", "/api/metrics/system", cookie=cookie)
        self.assertEqual(sys1.status, 200)
        self.assertIsNone(sys1.json()["system"]["cpu_pct"])
        self.assertEqual(sys1.json()["system"]["cpu_cores"], 2)

        # Tick 2: +100 busy, +300 idle -> 25.0% CPU
        self.now_ts += 15
        self.runner.now_ts = self.now_ts
        stat_path.write_text(
            "cpu  1080 0 220 4050 50 0 0 0 10 0\n"
            "cpu0 540 0 110 2025 25 0 0 0 5 0\n"
            "cpu1 540 0 110 2025 25 0 0 0 5 0\n",
            encoding="utf-8",
        )
        self.health_monitor.run_once()

        dash2 = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash2.status, 200)
        self.assertEqual(dash2.json()["system"]["cpu_pct"], 25.0)
        self.assertEqual(dash2.json()["system"]["cpu_cores"], 2)

        sys2 = self._request("GET", "/api/metrics/system", cookie=cookie)
        self.assertEqual(sys2.status, 200)
        self.assertEqual(sys2.json()["system"]["cpu_pct"], 25.0)
        self.assertEqual(sys2.json()["system"]["cpu_cores"], 2)

        hist_resp = self._request("GET", "/api/metrics/history?type=system&hours=12", cookie=cookie)
        self.assertEqual(hist_resp.status, 200)
        items = hist_resp.json()["items"]
        self.assertEqual(len(items), 2)
        self.assertIsNone(items[0]["cpu_pct"])
        self.assertEqual(items[1]["cpu_pct"], 25.0)

    def _write_host_sys_net_iface(
        self,
        iface: str,
        *,
        rx_bytes: int,
        tx_bytes: int,
        speed: str | None = None,
        operstate: str = "up",
        has_device: bool = True,
    ) -> None:
        iface_dir = self.host_sys_net_dir / iface
        stats_dir = iface_dir / "statistics"
        stats_dir.mkdir(parents=True, exist_ok=True)
        (stats_dir / "rx_bytes").write_text(f"{rx_bytes}\n", encoding="utf-8")
        (stats_dir / "tx_bytes").write_text(f"{tx_bytes}\n", encoding="utf-8")
        (iface_dir / "operstate").write_text(f"{operstate}\n", encoding="utf-8")
        if has_device:
            (iface_dir / "device").mkdir(exist_ok=True)
        speed_path = iface_dir / "speed"
        if speed is None:
            if speed_path.exists():
                speed_path.unlink()
        else:
            speed_path.write_text(f"{speed}\n", encoding="utf-8")

    def test_system_network_endpoints_and_history_metadata(self) -> None:
        _, cookie = self._login()

        # 1. Cold start (before any HealthMonitor tick): detects host NIC from /host/sys/class/net
        self._write_host_sys_net_iface(
            "eth0",
            rx_bytes=1_000_000,
            tx_bytes=500_000,
            speed="1000",
        )
        cold_get = self._request("GET", "/api/system/network", cookie=cookie)
        self.assertEqual(cold_get.status, 200)
        cold_body = cold_get.json()
        self.assertEqual(cold_body["server"], {"network_capacity_mbps": None})
        self.assertEqual(cold_body["runtime"]["net_iface"], "eth0")
        self.assertEqual(cold_body["runtime"]["net_source"], "host")
        self.assertEqual(cold_body["runtime"]["net_link_speed_mbps"], 1000.0)
        self.assertEqual(cold_body["runtime"]["net_capacity_mbps"], 1000.0)
        self.assertEqual(cold_body["runtime"]["net_capacity_source"], "detected")
        self.assertIsNone(cold_body["runtime"]["env_capacity_mbps"])
        self.assertIsNone(cold_body["runtime"]["net_rx_mbps"])
        self.assertIsNone(cold_body["runtime"]["net_tx_mbps"])
        self.assertIsNone(cold_body["runtime"]["net_total_mbps"])
        self.assertIsNone(cold_body["runtime"]["net_used_pct"])

        # 2. Tick 1 (baseline) + Tick 2 (+125 MB RX, +62.5 MB TX over 10s -> 100 / 50 Mbps)
        self.health_monitor.run_once()
        self.now_ts += 10
        self.runner.now_ts = self.now_ts
        self._write_host_sys_net_iface(
            "eth0",
            rx_bytes=1_000_000 + 125_000_000,
            tx_bytes=500_000 + 62_500_000,
            speed="1000",
        )
        self.health_monitor.run_once()

        # Check live metrics in /api/metrics/system and /api/dashboard
        sys_before = self._request("GET", "/api/metrics/system", cookie=cookie)
        self.assertEqual(sys_before.status, 200)
        sys_snap = sys_before.json()["system"]
        self.assertEqual(sys_snap["net_iface"], "eth0")
        self.assertEqual(sys_snap["net_source"], "host")
        self.assertEqual(sys_snap["net_rx_mbps"], 100.0)
        self.assertEqual(sys_snap["net_tx_mbps"], 50.0)
        self.assertEqual(sys_snap["net_total_mbps"], 150.0)
        self.assertEqual(sys_snap["net_link_speed_mbps"], 1000.0)
        self.assertEqual(sys_snap["net_capacity_mbps"], 1000.0)
        self.assertEqual(sys_snap["net_capacity_source"], "detected")
        self.assertEqual(sys_snap["net_used_pct"], 10.0)

        dash_before = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash_before.status, 200)
        self.assertEqual(dash_before.json()["system"]["net_capacity_mbps"], 1000.0)
        self.assertEqual(dash_before.json()["system"]["net_used_pct"], 10.0)

        # 3. PUT /api/system/network -> persists setting, refreshes runtime immediately,
        # recalculates net_used_pct in /api/metrics/system & /api/dashboard, and NEVER calls apply_engine.apply()
        with (
            mock.patch.object(
                self.apply_engine,
                "apply",
                wraps=self.apply_engine.apply,
            ) as spy_apply,
            mock.patch.object(
                self.apply_engine,
                "apply_routing_only",
                wraps=self.apply_engine.apply_routing_only,
            ) as spy_apply_routing,
        ):
            put_resp = self._request(
                "PUT",
                "/api/system/network",
                json_body={"network_capacity_mbps": 500},
                cookie=cookie,
            )
            self.assertEqual(put_resp.status, 200)
            put_body = put_resp.json()
            self.assertTrue(put_body["ok"])
            self.assertEqual(put_body["server"], {"network_capacity_mbps": 500})
            self.assertEqual(put_body["runtime"]["net_capacity_mbps"], 500.0)
            self.assertEqual(put_body["runtime"]["net_capacity_source"], "manual")
            self.assertEqual(put_body["runtime"]["net_rx_mbps"], 100.0)
            self.assertEqual(put_body["runtime"]["net_tx_mbps"], 50.0)
            self.assertEqual(put_body["runtime"]["net_total_mbps"], 150.0)
            self.assertEqual(put_body["runtime"]["net_used_pct"], 20.0)
            spy_apply.assert_not_called()
            spy_apply_routing.assert_not_called()

        self.assertEqual(self.store.get_server_settings(), {"network_capacity_mbps": 500})

        # Immediate recalculation reflected in /api/metrics/system, /api/dashboard, and GET /api/system/network
        sys_after = self._request("GET", "/api/metrics/system", cookie=cookie)
        self.assertEqual(sys_after.status, 200)
        self.assertEqual(sys_after.json()["system"]["net_capacity_mbps"], 500.0)
        self.assertEqual(sys_after.json()["system"]["net_capacity_source"], "manual")
        self.assertEqual(sys_after.json()["system"]["net_used_pct"], 20.0)

        dash_after = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash_after.status, 200)
        self.assertEqual(dash_after.json()["system"]["net_capacity_mbps"], 500.0)
        self.assertEqual(dash_after.json()["system"]["net_capacity_source"], "manual")
        self.assertEqual(dash_after.json()["system"]["net_used_pct"], 20.0)

        get_after = self._request("GET", "/api/system/network", cookie=cookie)
        self.assertEqual(get_after.status, 200)
        self.assertEqual(get_after.json()["server"], {"network_capacity_mbps": 500})
        self.assertEqual(get_after.json()["runtime"]["net_capacity_mbps"], 500.0)
        self.assertEqual(get_after.json()["runtime"]["net_capacity_source"], "manual")
        self.assertEqual(get_after.json()["runtime"]["net_used_pct"], 20.0)

        # Wrapped payload {"server": {"network_capacity_mbps": ...}} is also supported
        put_wrapped = self._request(
            "PUT",
            "/api/system/network",
            json_body={"server": {"network_capacity_mbps": 250}},
            cookie=cookie,
        )
        self.assertEqual(put_wrapped.status, 200)
        self.assertEqual(put_wrapped.json()["server"], {"network_capacity_mbps": 250})
        self.assertEqual(put_wrapped.json()["runtime"]["net_capacity_mbps"], 250.0)
        self.assertEqual(put_wrapped.json()["runtime"]["net_capacity_source"], "manual")
        self.assertEqual(put_wrapped.json()["runtime"]["net_used_pct"], 40.0)

        # 4. GET /api/metrics/history?type=system returns root network metadata and item net_* fields
        hist_resp = self._request("GET", "/api/metrics/history?type=system&hours=12", cookie=cookie)
        self.assertEqual(hist_resp.status, 200)
        hist_body = hist_resp.json()
        self.assertEqual(hist_body["type"], "system")
        self.assertEqual(hist_body["hours"], 12)
        self.assertEqual(hist_body["net_iface"], "eth0")
        self.assertEqual(hist_body["net_source"], "host")
        self.assertEqual(hist_body["net_capacity_mbps"], 250.0)
        self.assertEqual(hist_body["net_capacity_source"], "manual")
        self.assertEqual(len(hist_body["items"]), 2)
        self.assertIsNone(hist_body["items"][0]["net_rx_mbps"])
        self.assertIsNone(hist_body["items"][0]["net_tx_mbps"])
        self.assertIsNone(hist_body["items"][0]["net_rx_bytes_delta"])
        self.assertIsNone(hist_body["items"][0]["net_tx_bytes_delta"])
        self.assertEqual(hist_body["items"][1]["net_rx_mbps"], 100.0)
        self.assertEqual(hist_body["items"][1]["net_tx_mbps"], 50.0)
        self.assertEqual(hist_body["items"][1]["net_rx_bytes_delta"], 125_000_000)
        self.assertEqual(hist_body["items"][1]["net_tx_bytes_delta"], 62_500_000)

        # 5. Resetting manual capacity to null / "" falls back to detected -> env -> unknown
        reset_detected = self._request(
            "PUT",
            "/api/system/network",
            json_body={"network_capacity_mbps": None},
            cookie=cookie,
        )
        self.assertEqual(reset_detected.status, 200)
        self.assertEqual(reset_detected.json()["server"], {"network_capacity_mbps": None})
        self.assertEqual(reset_detected.json()["runtime"]["net_capacity_mbps"], 1000.0)
        self.assertEqual(reset_detected.json()["runtime"]["net_capacity_source"], "detected")
        self.assertEqual(reset_detected.json()["runtime"]["net_used_pct"], 10.0)

        # Fallback to env when SERVER_NETWORK_CAPACITY_MBPS is configured
        self.health_monitor._env = EnvConfig(
            healthcheck_interval=15,
            healthcheck_ping_target="1.1.1.1",
            webui_port=8080,
            session_ttl=3600,
            server_network_capacity_mbps=200.0,
        )
        reset_env = self._request(
            "PUT",
            "/api/system/network",
            json_body={"network_capacity_mbps": ""},
            cookie=cookie,
        )
        self.assertEqual(reset_env.status, 200)
        self.assertEqual(reset_env.json()["server"], {"network_capacity_mbps": None})
        self.assertEqual(reset_env.json()["runtime"]["env_capacity_mbps"], 200.0)
        self.assertEqual(reset_env.json()["runtime"]["net_capacity_mbps"], 200.0)
        self.assertEqual(reset_env.json()["runtime"]["net_capacity_source"], "env")
        self.assertEqual(reset_env.json()["runtime"]["net_used_pct"], 50.0)

        # Fallback to unknown when neither manual, env, nor detected speed is available
        self.health_monitor._env = self.env
        self.now_ts += 10
        self.runner.now_ts = self.now_ts
        self._write_host_sys_net_iface(
            "eth0",
            rx_bytes=1_000_000 + 250_000_000,
            tx_bytes=500_000 + 125_000_000,
            speed="-1",
        )
        self.health_monitor.run_once()
        reset_unknown = self._request(
            "PUT",
            "/api/system/network",
            json_body={"network_capacity_mbps": None},
            cookie=cookie,
        )
        self.assertEqual(reset_unknown.status, 200)
        self.assertEqual(reset_unknown.json()["server"], {"network_capacity_mbps": None})
        self.assertIsNone(reset_unknown.json()["runtime"]["net_link_speed_mbps"])
        self.assertIsNone(reset_unknown.json()["runtime"]["net_capacity_mbps"])
        self.assertEqual(reset_unknown.json()["runtime"]["net_capacity_source"], "unknown")
        self.assertIsNone(reset_unknown.json()["runtime"]["net_used_pct"])

        # 6. Validation errors -> 400 Bad Request with code="VALIDATION_ERROR"
        self.store.update_server_settings({"network_capacity_mbps": 500})
        invalid_payloads: list[dict[str, Any]] = [
            {"network_capacity_mbps": 0},
            {"network_capacity_mbps": -10},
            {"network_capacity_mbps": 200000},
            {"network_capacity_mbps": "bad"},
            {"network_capacity_mbps": True},
            {"network_capacity_mbps": False},
            {"server": "invalid"},
            {"server": None},
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                bad_resp = self._request(
                    "PUT",
                    "/api/system/network",
                    json_body=payload,
                    cookie=cookie,
                )
                self.assertEqual(bad_resp.status, 400)
                self.assertEqual(bad_resp.json()["code"], "VALIDATION_ERROR")

        # Persisted setting remains intact after validation errors
        self.assertEqual(self.store.get_server_settings(), {"network_capacity_mbps": 500})

    # ------------------------------------------------------------------
    # Clients, Status, Apply & Diagnostics tests
    # ------------------------------------------------------------------

    def test_clients_list_and_sync(self) -> None:
        _, cookie = self._login()
        self.health_monitor.run_once()

        list_resp = self._request("GET", "/api/clients", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        clients = {c["id"]: c for c in list_resp.json()["clients"]}
        self.assertIn("cli_alice", clients)
        self.assertTrue(clients["cli_alice"]["online"])
        self.assertEqual(clients["cli_alice"]["rx_bytes"], 50000)
        self.assertEqual(clients["cli_alice"]["tx_bytes"], 120000)
        self.assertIn("rx_mbps", clients["cli_alice"])
        self.assertIn("tx_mbps", clients["cli_alice"])
        self.assertFalse(clients["cli_removed"]["online"])
        self.assertFalse(clients["cli_removed"]["present_in_amnezia"])

        sync_resp = self._request("POST", "/api/clients/sync", cookie=cookie)
        self.assertEqual(sync_resp.status, 200)
        sync_data = sync_resp.json()
        self.assertTrue(sync_data["ok"])
        self.assertEqual(sync_data["amnezia"]["container_name"], "amnezia-awg2")
        self.assertEqual(sync_data["amnezia"]["subnet"], "10.8.1.0/24")

        synced_names = {c["name"]: c["present_in_amnezia"] for c in sync_data["clients"]}
        self.assertTrue(synced_names["Phone Alice"])
        self.assertTrue(synced_names["Laptop Bob"])
        self.assertFalse(synced_names["Old Tablet"])

    def test_status_apply_and_diagnostics(self) -> None:
        _, cookie = self._login()

        # Status when Amnezia container is reachable
        status_resp = self._request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status_resp.status, 200)
        status_data = status_resp.json()
        self.assertTrue(status_data["amnezia_reachable"])
        self.assertEqual(status_data["amnezia"]["container_name"], "amnezia-awg2")
        self.assertIsNone(status_data["last_apply"])
        self.assertEqual(status_data["env"]["WEBUI_PORT"], 8080)
        self.assertIn("interfaces", status_data["warnings"])
        self.assertIn("routes", status_data["warnings"])

        # Apply rules
        apply_resp = self._request("POST", "/api/apply", cookie=cookie)
        self.assertEqual(apply_resp.status, 200)
        apply_data = apply_resp.json()
        self.assertTrue(apply_data["ok"])
        self.assertEqual(apply_data["apply"]["container_name"], "amnezia-awg2")
        self.assertIn("mynet0", apply_data["apply"]["active_interfaces"])

        # Status now contains last_apply
        status_after = self._request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status_after.status, 200)
        self.assertIsNotNone(status_after.json()["last_apply"])
        self.assertTrue(status_after.json()["last_apply"]["ok"])

        # Diagnostics
        diag_resp = self._request("GET", "/api/diagnostics", cookie=cookie)
        self.assertEqual(diag_resp.status, 200)
        diag_data = diag_resp.json()
        self.assertEqual(diag_data["container_name"], "amnezia-awg2")
        self.assertIn("awg_show", diag_data["sections"])
        self.assertIn("ip_route_mynet_tables", diag_data["sections"])
        self.assertTrue(diag_data["sections"]["awg_show"]["ok"])
        self.assertEqual(
            diag_data["sections"]["iptables_mangle_stats"]["command"],
            "iptables -w 5 -t mangle -L -n -v",
        )
        self.assertTrue(diag_data["sections"]["iptables_mangle_stats"]["ok"])
        self.assertIn("Chain MYNET_STATS", diag_data["sections"]["iptables_mangle_stats"]["stdout"])

        # Status must NOT crash when Docker / Amnezia is unreachable
        self.runner.reachable = False
        status_down = self._request("GET", "/api/status", cookie=cookie)
        self.assertEqual(status_down.status, 200)
        self.assertFalse(status_down.json()["amnezia_reachable"])

    # ------------------------------------------------------------------
    # Static Web-UI serving & Path Traversal tests
    # ------------------------------------------------------------------

    def test_static_serving_spa_fallback_and_path_traversal_protection(self) -> None:
        # Root -> index.html
        root_resp = self._request("GET", "/")
        self.assertEqual(root_resp.status, 200)
        self.assertIn("text/html", root_resp.headers.get("content-type", ""))
        self.assertIn(b"MyNet UI", root_resp.body)
        self.assertEqual(root_resp.headers.get("x-frame-options"), "DENY")

        # JS asset
        js_resp = self._request("GET", "/app.js")
        self.assertEqual(js_resp.status, 200)
        self.assertIn("javascript", js_resp.headers.get("content-type", ""))
        self.assertIn(b"console.log('mynet')", js_resp.body)

        # HEAD on JS asset
        head_resp = self._request("HEAD", "/app.js")
        self.assertEqual(head_resp.status, 200)
        self.assertEqual(head_resp.body, b"")
        self.assertEqual(int(head_resp.headers["content-length"]), len(js_resp.body))

        # SPA route without file extension -> index.html
        spa_resp = self._request("GET", "/tunnels")
        self.assertEqual(spa_resp.status, 200)
        self.assertIn(b"MyNet UI", spa_resp.body)

        # Missing file with extension -> 404
        missing_resp = self._request("GET", "/missing.js")
        self.assertEqual(missing_resp.status, 404)

        # Path traversal attacks using raw HTTP connection so client doesn't normalize '..'
        for attack_path in (
            "/../../etc/passwd",
            "/../outside_secret.txt",
            "/%2e%2e/outside_secret.txt",
            "/sub/../../outside_secret.txt",
            "/..\\outside_secret.txt",
        ):
            with self.subTest(attack_path=attack_path):
                attack_resp = self._raw_http_request("GET", attack_path)
                self.assertIn(attack_resp.status, (403, 404))
                self.assertNotIn(b"TOP_SECRET", attack_resp.body)
                self.assertNotIn(b"MyNet UI", attack_resp.body)

    def test_missing_static_dir_does_not_crash(self) -> None:
        self.api_service.static_dir = None
        resp = self._request("GET", "/")
        self.assertEqual(resp.status, 200)
        self.assertFalse(resp.json()["ui_installed"])

        missing_resp = self._request("GET", "/app.js")
        self.assertEqual(missing_resp.status, 404)

    # ------------------------------------------------------------------
    # Error handling tests (400, 404, 405, 500)
    # ------------------------------------------------------------------

    def test_invalid_json_body_oversize_unknown_route_method_and_internal_error(self) -> None:
        _, cookie = self._login()

        # Malformed JSON on public login endpoint -> 400 INVALID_JSON
        bad_json_resp = self._request("POST", "/api/auth/login", raw_body=b"{broken json")
        self.assertEqual(bad_json_resp.status, 400)
        self.assertEqual(bad_json_resp.json()["code"], "INVALID_JSON")

        # Non-object JSON root (list instead of dict) -> 400 INVALID_JSON
        list_json_resp = self._request("POST", "/api/auth/login", raw_body=b"[1, 2, 3]")
        self.assertEqual(list_json_resp.status, 400)
        self.assertEqual(list_json_resp.json()["code"], "INVALID_JSON")

        # Oversize Content-Length -> 400 PAYLOAD_TOO_LARGE
        oversize_resp = self._raw_http_request(
            "POST",
            "/api/auth/login",
            body=b"",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(MAX_JSON_BODY_BYTES + 1),
            },
        )
        self.assertEqual(oversize_resp.status, 400)
        self.assertEqual(oversize_resp.json()["code"], "PAYLOAD_TOO_LARGE")

        # Unknown /api/* path (authenticated) -> 404 NOT_FOUND
        not_found_resp = self._request("GET", "/api/unknown", cookie=cookie)
        self.assertEqual(not_found_resp.status, 404)
        self.assertEqual(not_found_resp.json()["code"], "NOT_FOUND")

        # Wrong HTTP method on existing route -> 405 METHOD_NOT_ALLOWED
        wrong_method_resp = self._request("POST", "/api/status", cookie=cookie)
        self.assertEqual(wrong_method_resp.status, 405)
        self.assertEqual(wrong_method_resp.json()["code"], "METHOD_NOT_ALLOWED")
        self.assertIn("GET", wrong_method_resp.headers.get("allow", ""))

        # Unexpected exception inside handler -> 500 INTERNAL_ERROR without leaking traceback
        with (
            self.assertLogs("mynet.api", level="ERROR") as captured_logs,
            mock.patch.object(
                self.apply_engine,
                "collect_diagnostics",
                side_effect=RuntimeError("SECRET_INTERNAL_TRACE_123"),
            ),
        ):
            err_resp = self._request("GET", "/api/diagnostics", cookie=cookie)
        self.assertEqual(err_resp.status, 500)
        err_data = err_resp.json()
        self.assertEqual(err_data["code"], "INTERNAL_ERROR")
        self.assertNotIn("SECRET_INTERNAL_TRACE_123", json.dumps(err_data))
        self.assertTrue(
            any("SECRET_INTERNAL_TRACE_123" in record for record in captured_logs.output)
        )

    # ------------------------------------------------------------------
    # Part 2 CRUD tests: interfaces, tables, ipsets, routes & auto-apply
    # ------------------------------------------------------------------

    @staticmethod
    def _build_sample_conf(
        *,
        address: str = "10.10.0.2/32, fd00::2/128",
        priv_seed: str = "X",
        pub_seed: str = "Y",
        psk_seed: str | None = "Z",
        endpoint: str = "203.0.113.50:51820",
        awg2: bool = False,
    ) -> str:
        lines = [
            "[Interface]",
            f"Address = {address}",
            f"PrivateKey = {_valid_awg_key(priv_seed)}",
            "MTU = 1320",
            "Jc = 4",
            "Jmin = 40",
            "Jmax = 70",
            "S1 = 15",
            "S2 = 20",
        ]
        if awg2:
            lines.extend(
                [
                    "S3 = 10",
                    "S4 = 12",
                    "H1 = 1000-2000",
                    "H2 = 3000-4000",
                    "H3 = 5000-6000",
                    "H4 = 7000-8000",
                    "I1 = <b 0xc0a80101>",
                ]
            )
        else:
            lines.extend(
                [
                    "H1 = 100001",
                    "H2 = 100002",
                    "H3 = 100003",
                    "H4 = 100004",
                ]
            )
        lines.extend(
            [
                "",
                "[Peer]",
                f"PublicKey = {_valid_awg_key(pub_seed)}",
            ]
        )
        if psk_seed is not None:
            lines.append(f"PresharedKey = {_valid_awg_key(psk_seed)}")
        lines.extend(
            [
                f"Endpoint = {endpoint}",
                "AllowedIPs = 0.0.0.0/0, ::/0",
                "PersistentKeepalive = 0",
            ]
        )
        return "\n".join(lines) + "\n"

    @staticmethod
    def _encode_vpn_uri(conf_text: str) -> str:
        payload_dict = {
            "defaultContainer": "amnezia-awg2",
            "containers": [
                {
                    "container": "amnezia-awg2",
                    "awg": {
                        "last_config": json.dumps({"config": conf_text}),
                    },
                }
            ],
        }
        raw_json = json.dumps(payload_dict).encode("utf-8")
        compressed = struct.pack(">I", len(raw_json)) + zlib.compress(raw_json)
        b64 = base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")
        return f"vpn://{b64}"

    def _assert_interface_secrets_masked(
        self,
        iface_payload: dict[str, Any],
        *,
        expected_has_private: bool = True,
        expected_has_psk: bool = False,
    ) -> None:
        cfg = iface_payload["config"]
        self.assertNotIn("private_key", cfg)
        self.assertNotIn("preshared_key", cfg)
        self.assertEqual(cfg.get("has_private_key"), expected_has_private)
        self.assertEqual(cfg.get("has_preshared_key"), expected_has_psk)

    def test_interfaces_full_crud_import_masking_validation_and_conflict(self) -> None:
        _, cookie = self._login()
        self.health_monitor.run_once()

        # Unit check on sanitize_interface_for_api directly
        sanitized_sample = sanitize_interface_for_api(self.iface_online)
        self._assert_interface_secrets_masked(
            sanitized_sample,
            expected_has_private=True,
            expected_has_psk=False,
        )
        # Original record in store is untouched
        self.assertIn("private_key", self.iface_online["config"])

        # 1. GET /api/interfaces returns sanitized list with runtime metrics & warnings
        list_resp = self._request("GET", "/api/interfaces", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        ifaces_by_id = {item["id"]: item for item in list_resp.json()["interfaces"]}
        self.assertEqual(len(ifaces_by_id), 2)
        online_item = ifaces_by_id[self.iface_online["id"]]
        disabled_item = ifaces_by_id[self.iface_disabled["id"]]
        self._assert_interface_secrets_masked(online_item, expected_has_psk=False)
        self._assert_interface_secrets_masked(disabled_item, expected_has_psk=False)
        self.assertEqual(online_item["status"], "ONLINE")
        self.assertIsNotNone(online_item["rtt_ms"])
        self.assertEqual(online_item["rx_bytes"], 250000)
        self.assertEqual(online_item["tx_bytes"], 90000)
        self.assertIn("handshake_age_sec", online_item)
        self.assertIn("packet_loss_pct", online_item)
        self.assertIn("rx_mbps", online_item)
        self.assertIn("tx_mbps", online_item)
        self.assertIn("outages_24h", online_item)
        self.assertEqual(online_item["warnings"], [])
        self.assertEqual(disabled_item["status"], "DISABLED")

        # 2. POST /api/interfaces importing .conf (with IPv6 stripped, PSK present, keepalive=0 -> 25)
        conf_text = self._build_sample_conf(
            address="10.10.0.2/32, fd00::2/128",
            priv_seed="C",
            pub_seed="D",
            psk_seed="K",
            endpoint="203.0.113.50:51820",
            awg2=False,
        )
        create_conf_resp = self._request(
            "POST",
            "/api/interfaces",
            json_body={
                "name": "NL WireGuard",
                "raw_config": conf_text,
                "ping_target": "8.8.8.8",
                "enabled": True,
            },
            cookie=cookie,
        )
        self.assertEqual(create_conf_resp.status, 201)
        create_conf_data = create_conf_resp.json()
        nl_iface = create_conf_data["interface"]
        nl_id = nl_iface["id"]
        self.assertEqual(nl_iface["name"], "NL WireGuard")
        self.assertEqual(nl_iface["protocol"], "awg1")
        self.assertEqual(nl_iface["config"]["address"], "10.10.0.2/32")
        self.assertEqual(nl_iface["config"]["persistent_keepalive"], 25)
        self.assertEqual(nl_iface["ping_target"], "8.8.8.8")
        self._assert_interface_secrets_masked(nl_iface, expected_has_psk=True)
        self.assertNotIn(_valid_awg_key("C"), create_conf_resp.body.decode("utf-8"))
        self.assertNotIn(_valid_awg_key("K"), create_conf_resp.body.decode("utf-8"))
        self.assertTrue(create_conf_data["apply"]["ok"])
        self.assertEqual(create_conf_data["warnings"], [])

        # 3. POST /api/interfaces importing vpn:// URI (AWG v2) with duplicate internal IP -> 201 + warning
        awg2_conf = self._build_sample_conf(
            address="10.10.0.2/32",
            priv_seed="E",
            pub_seed="F",
            psk_seed=None,
            endpoint="203.0.113.60:51820",
            awg2=True,
        )
        vpn_uri = self._encode_vpn_uri(awg2_conf)
        create_vpn_resp = self._request(
            "POST",
            "/api/interfaces",
            json_body={
                "name": "DE AWG2",
                "vpn_uri": vpn_uri,
            },
            cookie=cookie,
        )
        self.assertEqual(create_vpn_resp.status, 201)
        vpn_data = create_vpn_resp.json()
        de_iface = vpn_data["interface"]
        de_id = de_iface["id"]
        self.assertEqual(de_iface["protocol"], "awg2")
        self._assert_interface_secrets_masked(de_iface, expected_has_psk=False)
        self.assertEqual(len(vpn_data["warnings"]), 1)
        self.assertEqual(vpn_data["warnings"][0]["code"], "DUPLICATE_UPSTREAM_IP")
        self.assertIn(nl_id, vpn_data["warnings"][0]["conflicting_interface_ids"])

        # GET /api/interfaces also reflects DUPLICATE_UPSTREAM_IP warning
        list_after_dup = self._request("GET", "/api/interfaces", cookie=cookie)
        dup_map = {item["id"]: item for item in list_after_dup.json()["interfaces"]}
        self.assertEqual(dup_map[de_id]["warnings"][0]["code"], "DUPLICATE_UPSTREAM_IP")
        self.assertEqual(dup_map[nl_id]["warnings"][0]["code"], "DUPLICATE_UPSTREAM_IP")

        # 4. Error 400 SUBNET_CONFLICT when tunnel IP overlaps amnezia.subnet (10.8.1.0/24)
        conflict_conf = self._build_sample_conf(
            address="10.8.1.55/32",
            priv_seed="G",
            pub_seed="H",
            psk_seed=None,
            endpoint="203.0.113.70:51820",
        )
        subnet_err_resp = self._request(
            "POST",
            "/api/interfaces",
            json_body={"name": "Bad Subnet", "raw_config": conflict_conf},
            cookie=cookie,
        )
        self.assertEqual(subnet_err_resp.status, 400)
        self.assertEqual(subnet_err_resp.json()["code"], "SUBNET_CONFLICT")

        # 5. Error 400 AWG2_INCOMPATIBLE_CONTAINER when entry container is amnezia-awg (v1)
        orig_amnezia = self.store.get_amnezia()
        self.store.update_amnezia_and_clients(
            {**orig_amnezia, "container_name": "amnezia-awg"},
            self.store.list_clients(),
        )
        try:
            awg2_err_resp = self._request(
                "POST",
                "/api/interfaces",
                json_body={"name": "Blocked AWG2", "raw_config": awg2_conf},
                cookie=cookie,
            )
            self.assertEqual(awg2_err_resp.status, 400)
            self.assertEqual(awg2_err_resp.json()["code"], "AWG2_INCOMPATIBLE_CONTAINER")
        finally:
            self.store.update_amnezia_and_clients(orig_amnezia, self.store.list_clients())

        # 6. PUT /api/interfaces/{id} updating ONLY metadata (name, ping_target) without resending keys
        put_meta_resp = self._request(
            "PUT",
            f"/api/interfaces/{nl_id}",
            json_body={"name": "NL WireGuard Renamed", "ping_target": "9.9.9.9"},
            cookie=cookie,
        )
        self.assertEqual(put_meta_resp.status, 200)
        put_meta_iface = put_meta_resp.json()["interface"]
        self.assertEqual(put_meta_iface["name"], "NL WireGuard Renamed")
        self.assertEqual(put_meta_iface["ping_target"], "9.9.9.9")
        self._assert_interface_secrets_masked(put_meta_iface, expected_has_psk=True)
        # Verify secrets are preserved verbatim in SettingsStore
        stored_nl = self.store.get_interface(nl_id)
        self.assertEqual(stored_nl["config"]["private_key"], _valid_awg_key("C"))
        self.assertEqual(stored_nl["config"]["preshared_key"], _valid_awg_key("K"))

        # 7. PUT /api/interfaces/{id} updating config dict without private_key / preshared_key
        put_cfg_resp = self._request(
            "PUT",
            f"/api/interfaces/{nl_id}",
            json_body={
                "config": {
                    "mtu": 1380,
                    "endpoint_host": "203.0.113.55",
                    "private_key": "",
                }
            },
            cookie=cookie,
        )
        self.assertEqual(put_cfg_resp.status, 200)
        put_cfg_iface = put_cfg_resp.json()["interface"]
        self.assertEqual(put_cfg_iface["config"]["mtu"], 1380)
        self.assertEqual(put_cfg_iface["config"]["endpoint_host"], "203.0.113.55")
        self._assert_interface_secrets_masked(put_cfg_iface, expected_has_psk=True)
        stored_nl_after = self.store.get_interface(nl_id)
        self.assertEqual(stored_nl_after["config"]["private_key"], _valid_awg_key("C"))
        self.assertEqual(stored_nl_after["config"]["preshared_key"], _valid_awg_key("K"))

        # 8. PATCH /api/interfaces/{id}/toggle (explicit false, then empty body -> true)
        toggle_off = self._request(
            "PATCH",
            f"/api/interfaces/{nl_id}/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(toggle_off.status, 200)
        self.assertFalse(toggle_off.json()["interface"]["enabled"])
        self._assert_interface_secrets_masked(toggle_off.json()["interface"], expected_has_psk=True)

        toggle_on = self._request(
            "PATCH",
            f"/api/interfaces/{nl_id}/toggle",
            cookie=cookie,
        )
        self.assertEqual(toggle_on.status, 200)
        self.assertTrue(toggle_on.json()["interface"]["enabled"])
        self._assert_interface_secrets_masked(toggle_on.json()["interface"], expected_has_psk=True)

        # 9. 404 on unknown interface id
        missing_put = self._request(
            "PUT",
            "/api/interfaces/if_does_not_exist",
            json_body={"name": "Nope"},
            cookie=cookie,
        )
        self.assertEqual(missing_put.status, 404)
        self.assertEqual(missing_put.json()["code"], "NOT_FOUND")

        # 10. 409 Conflict when deleting interface referenced by a balancing table
        tbl_resp = self._request(
            "POST",
            "/api/tables",
            json_body={"name": "Lock Pool", "interface_ids": [nl_id]},
            cookie=cookie,
        )
        self.assertEqual(tbl_resp.status, 201)
        tbl_id = tbl_resp.json()["table"]["id"]

        del_conflict = self._request("DELETE", f"/api/interfaces/{nl_id}", cookie=cookie)
        self.assertEqual(del_conflict.status, 409)
        conflict_body = del_conflict.json()
        self.assertEqual(conflict_body["code"], "ENTITY_IN_USE")
        self.assertIn(tbl_id, conflict_body["details"]["used_by"])

        # Remove table, then DELETE interfaces succeeds
        self.assertEqual(
            self._request("DELETE", f"/api/tables/{tbl_id}", cookie=cookie).status,
            200,
        )
        del_nl = self._request("DELETE", f"/api/interfaces/{nl_id}", cookie=cookie)
        self.assertEqual(del_nl.status, 200)
        self.assertTrue(del_nl.json()["ok"])
        self.assertEqual(del_nl.json()["deleted_id"], nl_id)

        del_de = self._request("DELETE", f"/api/interfaces/{de_id}", cookie=cookie)
        self.assertEqual(del_de.status, 200)

    def test_tables_full_crud_kill_switch_and_conflict(self) -> None:
        _, cookie = self._login()
        self.health_monitor.run_once()

        # Table 1: only manually disabled interface -> cascade paused (kill_switch_active = False)
        r_tbl_ks = self._request(
            "POST",
            "/api/tables",
            json_body={
                "name": "Disabled Pool",
                "interface_ids": [self.iface_disabled["id"]],
            },
            cookie=cookie,
        )
        self.assertEqual(r_tbl_ks.status, 201)
        tbl_ks_id = r_tbl_ks.json()["table"]["id"]
        self.assertTrue(r_tbl_ks.json()["apply"]["ok"])
        self.assertTrue(r_tbl_ks.json()["table"]["enabled"])
        self.assertFalse(r_tbl_ks.json()["table"]["effective_enabled"])
        self.assertTrue(r_tbl_ks.json()["table"]["cascade_disabled"])
        self.assertEqual(r_tbl_ks.json()["table"]["disabled_reasons"], ["no_enabled_interfaces"])

        # Table 2: online + disabled interface -> online_count = 1, kill_switch_active = False
        r_tbl_ok = self._request(
            "POST",
            "/api/tables",
            json_body={
                "name": "Active Pool",
                "interface_ids": [self.iface_online["id"], self.iface_disabled["id"]],
            },
            cookie=cookie,
        )
        self.assertEqual(r_tbl_ok.status, 201)
        tbl_ok_id = r_tbl_ok.json()["table"]["id"]

        # Table 3: enabled interface that is OFFLINE -> emergency kill_switch_active = True
        iface_offline, _ = self.store.create_interface(
            name="Offline Tunnel",
            protocol="awg1",
            config=_sample_interface_config(
                address="10.9.50.2/32",
                endpoint_host="198.51.100.50",
                key_seed="Q",
            ),
            enabled=True,
        )
        r_tbl_offline = self._request(
            "POST",
            "/api/tables",
            json_body={
                "name": "Emergency Pool",
                "interface_ids": [iface_offline["id"]],
            },
            cookie=cookie,
        )
        self.assertEqual(r_tbl_offline.status, 201)
        tbl_offline_id = r_tbl_offline.json()["table"]["id"]

        # GET /api/tables verifies interfaces enrichment, online_count, cascade fields & kill_switch_active
        list_resp = self._request("GET", "/api/tables", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        tables_by_id = {t["id"]: t for t in list_resp.json()["tables"]}

        self.assertEqual(tables_by_id[tbl_ks_id]["online_count"], 0)
        self.assertFalse(tables_by_id[tbl_ks_id]["kill_switch_active"])
        self.assertFalse(tables_by_id[tbl_ks_id]["effective_enabled"])
        self.assertTrue(tables_by_id[tbl_ks_id]["cascade_disabled"])
        self.assertEqual(tables_by_id[tbl_ks_id]["disabled_reasons"], ["no_enabled_interfaces"])
        self.assertEqual(tables_by_id[tbl_ks_id]["interfaces"][0]["status"], "DISABLED")

        self.assertEqual(tables_by_id[tbl_offline_id]["online_count"], 0)
        self.assertTrue(tables_by_id[tbl_offline_id]["effective_enabled"])
        self.assertFalse(tables_by_id[tbl_offline_id]["cascade_disabled"])
        self.assertTrue(tables_by_id[tbl_offline_id]["kill_switch_active"])
        self.assertEqual(tables_by_id[tbl_offline_id]["interfaces"][0]["status"], "OFFLINE")

        self.assertEqual(tables_by_id[tbl_ok_id]["online_count"], 1)
        self.assertFalse(tables_by_id[tbl_ok_id]["kill_switch_active"])
        self.assertTrue(tables_by_id[tbl_ok_id]["effective_enabled"])
        ok_iface_statuses = {
            item["id"]: item["status"] for item in tables_by_id[tbl_ok_id]["interfaces"]
        }
        self.assertEqual(ok_iface_statuses[self.iface_online["id"]], "ONLINE")
        self.assertEqual(ok_iface_statuses[self.iface_disabled["id"]], "DISABLED")

        # Toggle online interface off -> Active Pool enters cascade pause (kill_switch_active=False)
        self.assertEqual(
            self._request(
                "PATCH",
                f"/api/interfaces/{self.iface_online['id']}/toggle",
                json_body={"enabled": False},
                cookie=cookie,
            ).status,
            200,
        )
        list_after_toggle = self._request("GET", "/api/tables", cookie=cookie)
        t_after = {t["id"]: t for t in list_after_toggle.json()["tables"]}[tbl_ok_id]
        self.assertEqual(t_after["online_count"], 0)
        self.assertFalse(t_after["effective_enabled"])
        self.assertTrue(t_after["cascade_disabled"])
        self.assertEqual(t_after["disabled_reasons"], ["no_enabled_interfaces"])
        self.assertFalse(t_after["kill_switch_active"])

        # Clean up extra emergency table & interface
        self.assertEqual(
            self._request("DELETE", f"/api/tables/{tbl_offline_id}", cookie=cookie).status,
            200,
        )
        self.assertEqual(
            self._request("DELETE", f"/api/interfaces/{iface_offline['id']}", cookie=cookie).status,
            200,
        )

        # Re-enable online interface
        self.assertEqual(
            self._request(
                "PATCH",
                f"/api/interfaces/{self.iface_online['id']}/toggle",
                json_body={"enabled": True},
                cookie=cookie,
            ).status,
            200,
        )

        # PUT /api/tables/{id} updates name and interface list
        put_resp = self._request(
            "PUT",
            f"/api/tables/{tbl_ok_id}",
            json_body={
                "name": "Active Pool v2",
                "interface_ids": [self.iface_online["id"]],
            },
            cookie=cookie,
        )
        self.assertEqual(put_resp.status, 200)
        self.assertEqual(put_resp.json()["table"]["name"], "Active Pool v2")
        self.assertEqual(put_resp.json()["table"]["interface_ids"], [self.iface_online["id"]])

        # Validation 400 on unknown interface & 404 on unknown table
        self.assertEqual(
            self._request(
                "POST",
                "/api/tables",
                json_body={"name": "Bad", "interface_ids": ["if_missing"]},
                cookie=cookie,
            ).status,
            400,
        )
        self.assertEqual(
            self._request(
                "PUT",
                "/api/tables/tbl_missing",
                json_body={"name": "X"},
                cookie=cookie,
            ).status,
            404,
        )

        # Create route using tbl_ok_id -> DELETE tbl_ok_id must return 409 Conflict
        route_resp = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Via Active Pool",
                "priority": 10,
                "action": "table",
                "table_id": tbl_ok_id,
            },
            cookie=cookie,
        )
        self.assertEqual(route_resp.status, 201)
        route_id = route_resp.json()["route"]["id"]

        del_conflict = self._request("DELETE", f"/api/tables/{tbl_ok_id}", cookie=cookie)
        self.assertEqual(del_conflict.status, 409)
        self.assertEqual(del_conflict.json()["code"], "ENTITY_IN_USE")
        self.assertIn(route_id, del_conflict.json()["details"]["used_by"])

        # Delete route, then delete tables
        self.assertEqual(
            self._request("DELETE", f"/api/routes/{route_id}", cookie=cookie).status,
            200,
        )
        del_ok = self._request("DELETE", f"/api/tables/{tbl_ok_id}", cookie=cookie)
        self.assertEqual(del_ok.status, 200)
        self.assertTrue(del_ok.json()["ok"])
        self.assertEqual(del_ok.json()["deleted_id"], tbl_ok_id)
        self.assertEqual(
            self._request("DELETE", f"/api/tables/{tbl_ks_id}", cookie=cookie).status,
            200,
        )

    def test_ipsets_full_crud_refresh_validation_and_conflict(self) -> None:
        _, cookie = self._login()

        url_payloads: dict[str, str] = {
            "https://lists.example.invalid/set1.txt": "198.51.100.0/24\n203.0.113.10\n",
        }
        fetch_calls: list[str] = []

        def fake_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetch_calls.append(url)
            if url not in url_payloads:
                raise RuntimeError("HTTP 404")
            return url_payloads[url]

        self.ipset_manager._fetcher = fake_fetcher

        # Invalid id (> 20 chars) -> 400 INVALID_IPSET_ID
        bad_id_resp = self._request(
            "POST",
            "/api/ipsets",
            json_body={
                "id": "a" * 21,
                "name": "Too Long",
                "manual_entries": ["192.0.2.1"],
            },
            cookie=cookie,
        )
        self.assertEqual(bad_id_resp.status, 400)
        self.assertEqual(bad_id_resp.json()["code"], "INVALID_IPSET_ID")

        # POST /api/ipsets with manual entries + URL (atomic ipset swap, no ApplyEngine.apply)
        with mock.patch.object(
            self.apply_engine,
            "apply",
            wraps=self.apply_engine.apply,
        ) as apply_spy:
            create_resp = self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "custom_list",
                    "name": "Custom Services",
                    "urls": ["https://lists.example.invalid/set1.txt"],
                    "manual_entries": ["192.0.2.5", "192.0.2.0/24"],
                },
                cookie=cookie,
            )
            self.assertEqual(create_resp.status, 201)
            created = create_resp.json()
            self.assertEqual(created["ipset"]["id"], "custom_list")
            self.assertEqual(created["ipset"]["entry_count"], 4)
            self.assertIsNotNone(created["ipset"]["last_update_at"])
            self.assertIsNone(created["ipset"]["last_error"])
            self.assertGreaterEqual(created["ipset"]["maxelem"], 262144)
            self.assertEqual(created["status"]["entry_count"], 4)
            self.assertEqual(apply_spy.call_count, 0)

        # GET /api/ipsets includes runtime status fields (last_update_at, entry_count, last_error, maxelem)
        list_resp = self._request("GET", "/api/ipsets", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        ipsets = list_resp.json()["ipsets"]
        self.assertEqual(len(ipsets), 1)
        self.assertEqual(ipsets[0]["id"], "custom_list")
        self.assertEqual(ipsets[0]["entry_count"], 4)
        self.assertIsNotNone(ipsets[0]["last_update_at"])
        self.assertIsNone(ipsets[0]["last_error"])
        self.assertGreaterEqual(ipsets[0]["maxelem"], 262144)

        # PUT /api/ipsets/{id} updates entries via atomic swap WITHOUT rebuilding iptables
        with mock.patch.object(
            self.apply_engine,
            "apply",
            wraps=self.apply_engine.apply,
        ) as apply_spy:
            put_resp = self._request(
                "PUT",
                "/api/ipsets/custom_list",
                json_body={
                    "name": "Custom Services v2",
                    "urls": ["https://lists.example.invalid/set1.txt"],
                    "manual_entries": ["192.0.2.5"],
                },
                cookie=cookie,
            )
            self.assertEqual(put_resp.status, 200)
            self.assertEqual(put_resp.json()["ipset"]["name"], "Custom Services v2")
            self.assertEqual(put_resp.json()["ipset"]["entry_count"], 3)
            self.assertEqual(apply_spy.call_count, 0)

        # POST /api/ipsets/{id}/refresh re-fetches URL and performs atomic ipset swap without iptables rebuild
        url_payloads["https://lists.example.invalid/set1.txt"] = (
            "198.51.100.0/24\n203.0.113.10\n203.0.113.11\n203.0.113.12\n"
        )
        cmd_count_before = len(self.runner.commands)
        with mock.patch.object(
            self.apply_engine,
            "apply",
            wraps=self.apply_engine.apply,
        ) as apply_spy:
            refresh_resp = self._request(
                "POST",
                "/api/ipsets/custom_list/refresh",
                cookie=cookie,
            )
            self.assertEqual(refresh_resp.status, 200)
            self.assertEqual(refresh_resp.json()["ipset"]["entry_count"], 5)
            self.assertEqual(apply_spy.call_count, 0)

        refresh_cmds = self.runner.commands[cmd_count_before:]
        self.assertTrue(
            any("ipset" in cmd and "restore" in cmd for cmd in refresh_cmds),
            "Expected atomic `ipset restore -exist` command on refresh",
        )
        self.assertFalse(
            any("iptables" in cmd for cmd in refresh_cmds),
            "Refresh must NOT rebuild iptables",
        )

        # Refresh on nonexistent ipset -> 404
        self.assertEqual(
            self._request("POST", "/api/ipsets/no_such_set/refresh", cookie=cookie).status,
            404,
        )

        # Attach ipset to a route -> DELETE ipset returns 409 Conflict
        route_resp = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Direct Custom Set",
                "priority": 5,
                "action": "direct",
                "ipset_ids": ["custom_list"],
            },
            cookie=cookie,
        )
        self.assertEqual(route_resp.status, 201)
        route_id = route_resp.json()["route"]["id"]

        del_conflict = self._request("DELETE", "/api/ipsets/custom_list", cookie=cookie)
        self.assertEqual(del_conflict.status, 409)
        self.assertEqual(del_conflict.json()["code"], "ENTITY_IN_USE")
        self.assertIn(route_id, del_conflict.json()["details"]["used_by"])

        # Remove route -> DELETE ipset removes files and calls apply
        self.assertEqual(
            self._request("DELETE", f"/api/routes/{route_id}", cookie=cookie).status,
            200,
        )
        zone_file = self.ipset_manager.ipsets_dir / "custom_list.zone"
        self.assertTrue(zone_file.exists())

        with mock.patch.object(
            self.apply_engine,
            "apply",
            wraps=self.apply_engine.apply,
        ) as apply_spy:
            del_resp = self._request("DELETE", "/api/ipsets/custom_list", cookie=cookie)
            self.assertEqual(del_resp.status, 200)
            self.assertTrue(del_resp.json()["ok"])
            self.assertEqual(del_resp.json()["deleted_id"], "custom_list")
            self.assertTrue(del_resp.json()["apply"]["ok"])
            self.assertEqual(apply_spy.call_count, 1)

        self.assertFalse(zone_file.exists())

    def test_routes_full_crud_sorting_warnings_toggle_and_apply_hook(self) -> None:
        _, cookie = self._login()

        # Prepare a balancing table for action="table"
        tbl_resp = self._request(
            "POST",
            "/api/tables",
            json_body={
                "name": "Main Pool",
                "interface_ids": [self.iface_online["id"]],
            },
            cookie=cookie,
        )
        self.assertEqual(tbl_resp.status, 201)
        tbl_id = tbl_resp.json()["table"]["id"]

        # Create routes with fractional priorities out of order + verify ApplyEngine.apply hook
        with mock.patch.object(
            self.apply_engine,
            "apply",
            wraps=self.apply_engine.apply,
        ) as apply_spy:
            r_high = self._request(
                "POST",
                "/api/routes",
                json_body={
                    "name": "Removed Client Drop",
                    "priority": 10.25,
                    "action": "drop",
                    "client_ids": ["cli_removed"],
                },
                cookie=cookie,
            )
            self.assertEqual(r_high.status, 201)
            high_data = r_high.json()
            high_id = high_data["route"]["id"]
            self.assertAlmostEqual(high_data["route"]["priority"], 10.25)
            self.assertEqual(len(high_data["warnings"]), 1)
            self.assertEqual(high_data["warnings"][0]["code"], "CLIENT_MISSING_IN_AMNEZIA")
            self.assertEqual(high_data["route"]["warnings"][0]["code"], "CLIENT_MISSING_IN_AMNEZIA")

            r_low = self._request(
                "POST",
                "/api/routes",
                json_body={
                    "name": "Alice Via Pool",
                    "priority": 2.5,
                    "action": "table",
                    "table_id": tbl_id,
                    "client_ids": ["cli_alice"],
                },
                cookie=cookie,
            )
            self.assertEqual(r_low.status, 201)
            low_id = r_low.json()["route"]["id"]
            self.assertEqual(r_low.json()["warnings"], [])

            self.assertEqual(apply_spy.call_count, 2)
            for call in apply_spy.call_args_list:
                self.assertEqual(
                    call.kwargs.get("on_before_iptables_flush"),
                    self.health_monitor.handle_pre_flush_stats,
                )

        # GET /api/routes is sorted by ascending priority and includes warnings
        list_resp = self._request("GET", "/api/routes", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        routes = list_resp.json()["routes"]
        self.assertEqual([r["id"] for r in routes], [low_id, high_id])
        self.assertEqual(routes[0]["warnings"], [])
        self.assertEqual(routes[1]["warnings"][0]["code"], "CLIENT_MISSING_IN_AMNEZIA")

        # PUT /api/routes/{id} updates priority and changes action table -> direct
        put_resp = self._request(
            "PUT",
            f"/api/routes/{low_id}",
            json_body={
                "name": "Alice Direct",
                "priority": 20.5,
                "action": "direct",
            },
            cookie=cookie,
        )
        self.assertEqual(put_resp.status, 200)
        self.assertEqual(put_resp.json()["route"]["action"], "direct")
        self.assertIsNone(put_resp.json()["route"]["table_id"])
        self.assertAlmostEqual(put_resp.json()["route"]["priority"], 20.5)

        # Sorting updated after priority change
        list_reordered = self._request("GET", "/api/routes", cookie=cookie)
        self.assertEqual(
            [r["id"] for r in list_reordered.json()["routes"]],
            [high_id, low_id],
        )

        # Invalid negative priority -> 400 INVALID_PRIORITY
        bad_prio = self._request(
            "POST",
            "/api/routes",
            json_body={"name": "Bad", "priority": -1, "action": "direct"},
            cookie=cookie,
        )
        self.assertEqual(bad_prio.status, 400)
        self.assertEqual(bad_prio.json()["code"], "INVALID_PRIORITY")

        # PATCH /api/routes/{id}/toggle (explicit false, then invert -> true)
        toggle_off = self._request(
            "PATCH",
            f"/api/routes/{high_id}/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(toggle_off.status, 200)
        self.assertFalse(toggle_off.json()["route"]["enabled"])

        toggle_on = self._request(
            "PATCH",
            f"/api/routes/{high_id}/toggle",
            cookie=cookie,
        )
        self.assertEqual(toggle_on.status, 200)
        self.assertTrue(toggle_on.json()["route"]["enabled"])

        # DELETE /api/routes/{id} + 404 on second delete
        del_resp = self._request("DELETE", f"/api/routes/{high_id}", cookie=cookie)
        self.assertEqual(del_resp.status, 200)
        self.assertTrue(del_resp.json()["ok"])
        self.assertEqual(del_resp.json()["deleted_id"], high_id)

        self.assertEqual(
            self._request("DELETE", f"/api/routes/{high_id}", cookie=cookie).status,
            404,
        )

    def test_mutation_propagates_mynet_error_when_amnezia_unavailable(self) -> None:
        _, cookie = self._login()
        self.runner.reachable = False

        resp = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Persisted Offline Route",
                "priority": 1,
                "action": "direct",
            },
            cookie=cookie,
        )
        self.assertEqual(resp.status, 500)
        payload = resp.json()
        self.assertIn("error", payload)
        self.assertIn("code", payload)
        # Configuration change remains safely saved in settings.json for the next apply
        saved_names = [r["name"] for r in self.store.list_routes()]
        self.assertIn("Persisted Offline Route", saved_names)

    def test_domain_groups_crud_refresh_auth_and_conflict(self) -> None:
        # 401 without session cookie
        self.assertEqual(self._request("GET", "/api/domain-groups").status, 401)
        self.assertEqual(
            self._request("POST", "/api/domain-groups", json_body={"name": "NoAuth"}).status,
            401,
        )

        _, cookie = self._login()

        # GET /api/domain-groups initially empty with dns_enabled=False
        list_empty = self._request("GET", "/api/domain-groups", cookie=cookie)
        self.assertEqual(list_empty.status, 200)
        self.assertEqual(list_empty.json()["domain_groups"], [])
        self.assertFalse(list_empty.json()["dns_enabled"])

        # POST /api/domain-groups -> 400 on invalid payload (no urls and no manual_domains)
        bad_create = self._request(
            "POST",
            "/api/domain-groups",
            json_body={"name": "Empty DG", "urls": [], "manual_domains": []},
            cookie=cookie,
        )
        self.assertEqual(bad_create.status, 400)

        # POST /api/domain-groups -> 201 Created with URL fetch + manual domains
        created = self._request(
            "POST",
            "/api/domain-groups",
            json_body={
                "id": "dg_yt",
                "name": "YouTube",
                "urls": ["https://example.invalid/domains.txt"],
                "manual_domains": ["youtube.com"],
            },
            cookie=cookie,
        )
        self.assertEqual(created.status, 201)
        created_body = created.json()
        self.assertEqual(created_body["domain_group"]["id"], "dg_yt")
        self.assertEqual(created_body["domain_group"]["domain_count"], 3)
        self.assertIsNone(created_body["domain_group"]["last_error"])
        self.assertTrue((self.domain_group_manager.groups_dir / "dg_yt.domains").exists())

        # GET /api/domain-groups returns enriched runtime status
        listed = self._request("GET", "/api/domain-groups", cookie=cookie)
        self.assertEqual(listed.status, 200)
        self.assertEqual(len(listed.json()["domain_groups"]), 1)
        self.assertEqual(listed.json()["domain_groups"][0]["domain_count"], 3)

        # PUT /api/domain-groups/{id} -> 200 OK and 404 for unknown
        updated = self._request(
            "PUT",
            "/api/domain-groups/dg_yt",
            json_body={
                "name": "YouTube Updated",
                "urls": ["https://example.invalid/domains_v2.txt"],
                "manual_domains": ["music.youtube.com"],
            },
            cookie=cookie,
        )
        self.assertEqual(updated.status, 200)
        self.assertEqual(updated.json()["domain_group"]["name"], "YouTube Updated")
        self.assertEqual(updated.json()["domain_group"]["domain_count"], 4)

        self.assertEqual(
            self._request(
                "PUT",
                "/api/domain-groups/nonexistent",
                json_body={"name": "X", "manual_domains": ["a.com"]},
                cookie=cookie,
            ).status,
            404,
        )

        # POST /api/domain-groups/{id}/refresh -> 200 OK (and 404 for unknown)
        self.dg_fetch_responses["https://example.invalid/domains_v2.txt"] = "youtube.com\n"
        refreshed = self._request(
            "POST",
            "/api/domain-groups/dg_yt/refresh",
            cookie=cookie,
        )
        self.assertEqual(refreshed.status, 200)
        self.assertEqual(refreshed.json()["domain_group"]["domain_count"], 2)
        self.assertEqual(
            self._request("POST", "/api/domain-groups/missing/refresh", cookie=cookie).status,
            404,
        )

        # Bind dg_yt to a dynamic ipset -> DELETE must return 409 Conflict
        dyn_resp = self._request(
            "POST",
            "/api/ipsets",
            json_body={
                "id": "yt_dyn",
                "name": "YouTube Dyn",
                "mode": "dynamic",
                "domain_group_ids": ["dg_yt"],
                "dynamic_ttl": 3600,
            },
            cookie=cookie,
        )
        self.assertEqual(dyn_resp.status, 201)

        conflict_del = self._request("DELETE", "/api/domain-groups/dg_yt", cookie=cookie)
        self.assertEqual(conflict_del.status, 409)
        self.assertEqual(conflict_del.json()["code"], "ENTITY_IN_USE")

        # Remove dynamic ipset, then DELETE /api/domain-groups/dg_yt succeeds and cleans cache files
        self.assertEqual(self._request("DELETE", "/api/ipsets/yt_dyn", cookie=cookie).status, 200)
        ok_del = self._request("DELETE", "/api/domain-groups/dg_yt", cookie=cookie)
        self.assertEqual(ok_del.status, 200)
        self.assertTrue(ok_del.json()["ok"])
        self.assertEqual(ok_del.json()["deleted_id"], "dg_yt")
        self.assertFalse((self.domain_group_manager.groups_dir / "dg_yt.domains").exists())
        self.assertEqual(
            self._request("DELETE", "/api/domain-groups/dg_yt", cookie=cookie).status,
            404,
        )

    def test_dns_get_and_put_endpoints(self) -> None:
        self.assertEqual(self._request("GET", "/api/dns").status, 401)
        self.assertEqual(
            self._request("PUT", "/api/dns", json_body={"enabled": True}).status,
            401,
        )

        _, cookie = self._login()

        # GET /api/dns default state
        get_resp = self._request("GET", "/api/dns", cookie=cookie)
        self.assertEqual(get_resp.status, 200)
        get_body = get_resp.json()
        self.assertFalse(get_body["dns"]["enabled"])
        self.assertFalse(get_body["status"]["running"])

        # PUT /api/dns validation error -> 400
        bad_dns = self._request(
            "PUT",
            "/api/dns",
            json_body={"listen_port": 80},
            cookie=cookie,
        )
        self.assertEqual(bad_dns.status, 400)

        # Create domain group + dynamic ipset, then enable DNS via PUT /api/dns
        self._request(
            "POST",
            "/api/domain-groups",
            json_body={
                "id": "dg_ai",
                "name": "AI",
                "manual_domains": ["openai.com", "chatgpt.com"],
            },
            cookie=cookie,
        )
        self._request(
            "POST",
            "/api/ipsets",
            json_body={
                "id": "ai_dyn",
                "name": "AI Dyn",
                "mode": "dynamic",
                "domain_group_ids": ["dg_ai"],
                "dynamic_ttl": 7200,
            },
            cookie=cookie,
        )

        put_on = self._request(
            "PUT",
            "/api/dns",
            json_body={
                "enabled": True,
                "upstream_servers": ["1.1.1.1", "9.9.9.9"],
                "listen_port": 5353,
                "block_doh_canaries": True,
            },
            cookie=cookie,
        )
        self.assertEqual(put_on.status, 200)
        put_on_body = put_on.json()
        self.assertTrue(put_on_body["dns"]["enabled"])
        self.assertTrue(put_on_body["status"]["running"])
        self.assertEqual(put_on_body["status"]["pid"], 5678)
        self.assertEqual(put_on_body["status"]["bound_domains_count"], 2)
        self.assertEqual(put_on_body["status"]["dynamic_ipsets_count"], 1)
        self.assertTrue(put_on_body["apply"]["ok"])
        self.assertIn("ipset=/chatgpt.com/openai.com/mynet_ai_dyn", self.runner.dnsmasq_conf)

        # Updating domain group while dns.enabled=True rebuilds dnsmasq config automatically
        self._request(
            "PUT",
            "/api/domain-groups/dg_ai",
            json_body={"manual_domains": ["openai.com", "chatgpt.com", "claude.ai"]},
            cookie=cookie,
        )
        self.assertIn("claude.ai", self.runner.dnsmasq_conf)

        # Turn DNS off via PUT /api/dns
        put_off = self._request(
            "PUT",
            "/api/dns",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(put_off.status, 200)
        self.assertFalse(put_off.json()["dns"]["enabled"])
        self.assertFalse(put_off.json()["status"]["running"])

    def test_dynamic_ipsets_live_counts_refresh_rejected_and_flush(self) -> None:
        self.assertEqual(self._request("POST", "/api/ipsets/any/flush").status, 401)

        _, cookie = self._login()

        # Create static ipset and domain group + dynamic ipset
        static_resp = self._request(
            "POST",
            "/api/ipsets",
            json_body={
                "id": "static_one",
                "name": "Static One",
                "mode": "static",
                "manual_entries": ["203.0.113.10"],
            },
            cookie=cookie,
        )
        self.assertEqual(static_resp.status, 201)

        self._request(
            "POST",
            "/api/domain-groups",
            json_body={"id": "dg_soc", "name": "Social", "manual_domains": ["x.com"]},
            cookie=cookie,
        )
        dyn_resp = self._request(
            "POST",
            "/api/ipsets",
            json_body={
                "id": "dyn_soc",
                "name": "Dynamic Social",
                "mode": "dynamic",
                "domain_group_ids": ["dg_soc"],
                "dynamic_ttl": 3600,
            },
            cookie=cookie,
        )
        self.assertEqual(dyn_resp.status, 201)
        self.assertIn("apply", dyn_resp.json())

        # Simulate kernel accumulating 17 IPs in mynet_dyn_soc
        self.runner.ipset_counts["mynet_dyn_soc"] = 17

        # GET /api/ipsets returns live kernel count for dynamic ipset
        list_resp = self._request("GET", "/api/ipsets", cookie=cookie)
        self.assertEqual(list_resp.status, 200)
        by_id = {item["id"]: item for item in list_resp.json()["ipsets"]}
        self.assertEqual(by_id["dyn_soc"]["entry_count"], 17)
        self.assertEqual(by_id["static_one"]["entry_count"], 1)

        # POST /api/ipsets/{id}/refresh on dynamic ipset -> 400 Bad Request
        bad_refresh = self._request("POST", "/api/ipsets/dyn_soc/refresh", cookie=cookie)
        self.assertEqual(bad_refresh.status, 400)
        self.assertEqual(bad_refresh.json()["code"], "INVALID_IPSET_MODE")

        # POST /api/ipsets/{id}/flush on static ipset -> 400 Bad Request
        bad_flush = self._request("POST", "/api/ipsets/static_one/flush", cookie=cookie)
        self.assertEqual(bad_flush.status, 400)
        self.assertEqual(bad_flush.json()["code"], "INVALID_IPSET_MODE")

        # POST /api/ipsets/{id}/flush on nonexistent -> 404 Not Found
        self.assertEqual(
            self._request("POST", "/api/ipsets/missing_set/flush", cookie=cookie).status,
            404,
        )

        # POST /api/ipsets/{id}/flush on dynamic ipset -> 200 OK and resets kernel count to 0
        ok_flush = self._request("POST", "/api/ipsets/dyn_soc/flush", cookie=cookie)
        self.assertEqual(ok_flush.status, 200)
        self.assertEqual(ok_flush.json()["ipset"]["entry_count"], 0)
        self.assertEqual(self.runner.ipset_counts["mynet_dyn_soc"], 0)

        # PUT /api/ipsets/{id} updates dynamic_ttl and triggers apply
        upd_dyn = self._request(
            "PUT",
            "/api/ipsets/dyn_soc",
            json_body={"dynamic_ttl": 14400},
            cookie=cookie,
        )
        self.assertEqual(upd_dyn.status, 200)
        self.assertEqual(upd_dyn.json()["ipset"]["dynamic_ttl"], 14400)
        self.assertIn("apply", upd_dyn.json())

    # ------------------------------------------------------------------
    # Sprint 12: Client x Route matrix, history, ?days=, and sync auto-apply
    # ------------------------------------------------------------------

    def test_metrics_client_routes_endpoint_and_validation(self) -> None:
        _, cookie = self._login()

        # Seed client x route traffic across today and 10 days ago
        self.metrics_db.record_client_route_sample(
            self.now_ts - 120,
            "cli_alice",
            "direct",
            rx_bytes_delta=10_000,
            tx_bytes_delta=4_000,
            rx_mbps=1.2,
            tx_mbps=0.4,
        )
        self.metrics_db.record_client_route_sample(
            self.now_ts - 10 * 86400,
            "cli_alice",
            "direct",
            rx_bytes_delta=50_000,
            tx_bytes_delta=20_000,
            rx_mbps=2.5,
            tx_mbps=0.9,
        )
        self.metrics_db.record_client_route_sample(
            self.now_ts - 120,
            "cli_removed",
            "local",
            rx_bytes_delta=2_000,
            tx_bytes_delta=1_000,
            rx_mbps=0.1,
            tx_mbps=0.05,
        )

        # Filtered by client_id + days=7 (excludes 10-day-old sample)
        r_7d = self._request(
            "GET",
            "/api/metrics/client-routes?client_id=cli_alice&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_7d.status, 200)
        body_7d = r_7d.json()
        self.assertEqual(body_7d["client_id"], "cli_alice")
        self.assertEqual(body_7d["days"], 7)
        by_dir_7d = {item["direction_id"]: item for item in body_7d["items"]}
        self.assertIn("direct", by_dir_7d)
        self.assertIn("local", by_dir_7d)
        self.assertEqual(by_dir_7d["direct"]["rx_bytes"], 10_000)
        self.assertEqual(by_dir_7d["direct"]["tx_bytes"], 4_000)
        self.assertEqual(by_dir_7d["direct"]["total_bytes"], 14_000)
        self.assertEqual(by_dir_7d["direct"]["kind"], "direct")

        # Clamping days=999 -> 90 (includes both samples)
        r_90d = self._request(
            "GET",
            "/api/metrics/client-routes?client_id=cli_alice&days=999",
            cookie=cookie,
        )
        self.assertEqual(r_90d.status, 200)
        self.assertEqual(r_90d.json()["days"], 90)
        by_dir_90d = {item["direction_id"]: item for item in r_90d.json()["items"]}
        self.assertEqual(by_dir_90d["direct"]["rx_bytes"], 60_000)
        self.assertEqual(by_dir_90d["direct"]["tx_bytes"], 24_000)

        # Clamping days=0 -> 1
        r_1d = self._request(
            "GET",
            "/api/metrics/client-routes?days=0",
            cookie=cookie,
        )
        self.assertEqual(r_1d.status, 200)
        self.assertIsNone(r_1d.json()["client_id"])
        self.assertEqual(r_1d.json()["days"], 1)
        by_pair = {
            (item["client_id"], item["direction_id"]): item
            for item in r_1d.json()["items"]
        }
        self.assertEqual(by_pair[("cli_alice", "direct")]["client_name"], "Phone Alice")
        self.assertEqual(by_pair[("cli_removed", "local")]["client_name"], "Old Tablet")

        # Invalid days -> 400 INVALID_QUERY_PARAM
        r_bad = self._request(
            "GET",
            "/api/metrics/client-routes?days=invalid",
            cookie=cookie,
        )
        self.assertEqual(r_bad.status, 400)
        self.assertEqual(r_bad.json()["code"], "INVALID_QUERY_PARAM")

    def test_metrics_history_client_routes_granularities_and_validation(self) -> None:
        _, cookie = self._login()

        self.metrics_db.record_client_route_sample(
            self.now_ts - 600,
            "cli_alice",
            "direct",
            rx_bytes_delta=12_000,
            tx_bytes_delta=3_000,
            rx_mbps=0.8,
            tx_mbps=0.2,
        )
        self.metrics_db.record_client_route_sample(
            self.now_ts - 5 * 86400,
            "cli_alice",
            "direct",
            rx_bytes_delta=40_000,
            tx_bytes_delta=10_000,
            rx_mbps=1.5,
            tx_mbps=0.5,
        )
        self.metrics_db.record_client_route_sample(
            self.now_ts - 40 * 86400,
            "cli_alice",
            "local",
            rx_bytes_delta=8_000,
            tx_bytes_delta=2_000,
            rx_mbps=0.3,
            tx_mbps=0.1,
        )

        # Default / hours <= 48 -> auto selects raw
        r_raw = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&client_id=cli_alice&direction_id=direct&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_raw.status, 200)
        body_raw = r_raw.json()
        self.assertEqual(body_raw["type"], "client_routes")
        self.assertEqual(body_raw["client_id"], "cli_alice")
        self.assertEqual(body_raw["direction_id"], "direct")
        self.assertEqual(body_raw["hours"], 24)
        self.assertIsNone(body_raw["days"])
        self.assertEqual(body_raw["granularity"], "raw")
        self.assertEqual(len(body_raw["items"]), 1)
        self.assertEqual(body_raw["items"][0]["rx_bytes"], 12_000)

        # entity_id alias + days=7 -> auto selects hourly
        r_hourly = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&entity_id=cli_alice&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_hourly.status, 200)
        body_hourly = r_hourly.json()
        self.assertEqual(body_hourly["client_id"], "cli_alice")
        self.assertEqual(body_hourly["days"], 7)
        self.assertEqual(body_hourly["granularity"], "hourly")
        self.assertEqual(len(body_hourly["items"]), 2)

        # days=999 clamped to 90 -> auto selects daily
        r_daily = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&client_id=cli_alice&days=999",
            cookie=cookie,
        )
        self.assertEqual(r_daily.status, 200)
        body_daily = r_daily.json()
        self.assertEqual(body_daily["days"], 90)
        self.assertEqual(body_daily["granularity"], "daily")
        self.assertEqual(len(body_daily["items"]), 3)

        # hours clamped to 2160 + explicit granularity=hourly
        r_clamp_hours = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&hours=9999&granularity=hourly",
            cookie=cookie,
        )
        self.assertEqual(r_clamp_hours.status, 200)
        self.assertEqual(r_clamp_hours.json()["hours"], 2160)
        self.assertEqual(r_clamp_hours.json()["granularity"], "hourly")

        # Invalid granularity -> 400 INVALID_QUERY_PARAM
        r_bad_gran = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&granularity=weekly",
            cookie=cookie,
        )
        self.assertEqual(r_bad_gran.status, 400)
        self.assertEqual(r_bad_gran.json()["code"], "INVALID_QUERY_PARAM")

        # Invalid days -> 400 INVALID_QUERY_PARAM
        r_bad_days = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&days=nope",
            cookie=cookie,
        )
        self.assertEqual(r_bad_days.status, 400)
        self.assertEqual(r_bad_days.json()["code"], "INVALID_QUERY_PARAM")

    def test_metrics_client_routes_and_history_group_by_and_multi_filters(self) -> None:
        _, cookie = self._login()

        ts_recent = self.now_ts - 300
        self.metrics_db.record_client_route_samples_batch(
            [
                (ts_recent, "c1", "r1", 10_000, 2_000, 1.5, 0.3),
                (ts_recent, "c1", "direct", 5_000, 1_000, 0.5, 0.1),
                (ts_recent, "c1", "local", 99_000, 99_000, 5.0, 5.0),
                (ts_recent, "c2", "r1", 20_000, 4_000, 2.5, 0.6),
                (ts_recent, "c2", "direct", 7_000, 3_000, 0.8, 0.2),
                (ts_recent, "c3", "r1", 50_000, 10_000, 6.0, 1.0),
            ],
            write_point=True,
        )

        # GET /api/metrics/history?type=client_routes with group_by=client, repeated client_id & comma direction_id
        r_cli = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&group_by=client"
            "&client_id=c1&client_id=c2&direction_id=r1,direct&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_cli.status, 200)
        body_cli = r_cli.json()
        self.assertEqual(body_cli["type"], "client_routes")
        self.assertEqual(body_cli["group_by"], "client")
        self.assertIsNone(body_cli["client_id"])
        self.assertEqual(body_cli["client_ids"], ["c1", "c2"])
        self.assertIsNone(body_cli["direction_id"])
        self.assertEqual(body_cli["direction_ids"], ["r1", "direct"])
        self.assertEqual(body_cli["granularity"], "raw")
        by_cli = {item["client_id"]: item for item in body_cli["items"]}
        self.assertEqual(set(by_cli.keys()), {"c1", "c2"})
        self.assertEqual(by_cli["c1"]["group_id"], "c1")
        self.assertEqual(by_cli["c1"]["rx_bytes"], 15_000)
        self.assertEqual(by_cli["c1"]["tx_bytes"], 3_000)
        self.assertEqual(by_cli["c2"]["rx_bytes"], 27_000)
        self.assertEqual(by_cli["c2"]["tx_bytes"], 7_000)

        # GET /api/metrics/history?type=client_routes with group_by=route & client_ids / direction_ids aliases
        r_route = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&group_by=route"
            "&client_ids=c1,c2,c1&direction_ids=r1&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_route.status, 200)
        body_route = r_route.json()
        self.assertEqual(body_route["group_by"], "route")
        self.assertIsNone(body_route["client_id"])
        self.assertEqual(body_route["client_ids"], ["c1", "c2"])
        self.assertEqual(body_route["direction_id"], "r1")
        self.assertEqual(body_route["direction_ids"], ["r1"])
        self.assertEqual(len(body_route["items"]), 1)
        self.assertEqual(body_route["items"][0]["direction_id"], "r1")
        self.assertEqual(body_route["items"][0]["group_id"], "r1")
        self.assertEqual(body_route["items"][0]["rx_bytes"], 30_000)
        self.assertEqual(body_route["items"][0]["tx_bytes"], 6_000)

        # Invalid group_by -> 400 INVALID_QUERY_PARAM
        r_bad_gb = self._request(
            "GET",
            "/api/metrics/history?type=client_routes&group_by=bad",
            cookie=cookie,
        )
        self.assertEqual(r_bad_gb.status, 400)
        bad_gb_body = r_bad_gb.json()
        self.assertEqual(bad_gb_body["code"], "INVALID_QUERY_PARAM")
        self.assertEqual(bad_gb_body["details"]["param"], "group_by")

        # GET /api/metrics/client-routes with multiple client_ids & direction_ids
        r_snap_multi = self._request(
            "GET",
            "/api/metrics/client-routes?client_id=c1&client_ids=c2,c1&direction_id=r1,direct&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_snap_multi.status, 200)
        snap_multi = r_snap_multi.json()
        self.assertIsNone(snap_multi["client_id"])
        self.assertEqual(snap_multi["client_ids"], ["c1", "c2"])
        self.assertEqual(snap_multi["direction_ids"], ["r1", "direct"])
        pairs = {(item["client_id"], item["direction_id"]) for item in snap_multi["items"]}
        self.assertEqual(pairs, {("c1", "r1"), ("c1", "direct"), ("c2", "r1"), ("c2", "direct")})

        # Single client_id + direction_id preserves single-client semantics and filters by direction
        r_snap_single = self._request(
            "GET",
            "/api/metrics/client-routes?client_id=cli_alice&direction_ids=direct&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_snap_single.status, 200)
        snap_single = r_snap_single.json()
        self.assertEqual(snap_single["client_id"], "cli_alice")
        self.assertEqual(snap_single["client_ids"], ["cli_alice"])
        self.assertEqual(snap_single["direction_ids"], ["direct"])
        self.assertEqual(
            [(item["client_id"], item["direction_id"]) for item in snap_single["items"]],
            [("cli_alice", "direct")],
        )

    def test_clients_and_metrics_clients_days_parameter(self) -> None:
        _, cookie = self._login()
        self.health_monitor.run_once()

        self.metrics_db.record_client_sample(
            self.now_ts - 60,
            "cli_alice",
            online=True,
            handshake_age_sec=10,
            rx_bytes_delta=1_500,
            tx_bytes_delta=500,
        )
        self.metrics_db.record_client_sample(
            self.now_ts - 10 * 86400,
            "cli_alice",
            online=True,
            handshake_age_sec=10,
            rx_bytes_delta=8_500,
            tx_bytes_delta=3_500,
        )

        # /api/clients?days=1 vs days=30
        c_1d = self._request("GET", "/api/clients?days=1", cookie=cookie)
        self.assertEqual(c_1d.status, 200)
        alice_1d = {c["id"]: c for c in c_1d.json()["clients"]}["cli_alice"]
        self.assertEqual(alice_1d["total_rx_bytes"], 1_500)
        self.assertEqual(alice_1d["total_tx_bytes"], 500)

        c_30d = self._request("GET", "/api/clients?days=30", cookie=cookie)
        self.assertEqual(c_30d.status, 200)
        alice_30d = {c["id"]: c for c in c_30d.json()["clients"]}["cli_alice"]
        self.assertEqual(alice_30d["total_rx_bytes"], 10_000)
        self.assertEqual(alice_30d["total_tx_bytes"], 4_000)

        # /api/metrics/clients?days=1 vs days=30
        mc_1d = self._request("GET", "/api/metrics/clients?days=1", cookie=cookie)
        self.assertEqual(mc_1d.status, 200)
        malice_1d = {c["id"]: c for c in mc_1d.json()["clients"]}["cli_alice"]
        self.assertEqual(malice_1d["total_rx_bytes"], 1_500)

        mc_30d = self._request("GET", "/api/metrics/clients?days=30", cookie=cookie)
        self.assertEqual(mc_30d.status, 200)
        malice_30d = {c["id"]: c for c in mc_30d.json()["clients"]}["cli_alice"]
        self.assertEqual(malice_30d["total_rx_bytes"], 10_000)

        # Invalid days -> 400
        self.assertEqual(
            self._request("GET", "/api/clients?days=bad", cookie=cookie).status,
            400,
        )
        self.assertEqual(
            self._request("GET", "/api/metrics/clients?days=bad", cookie=cookie).status,
            400,
        )

    def test_clients_sync_apply_routing_only_and_warning_handling(self) -> None:
        _, cookie = self._login()

        with mock.patch.object(
            self.apply_engine,
            "apply_routing_only",
            wraps=self.apply_engine.apply_routing_only,
        ) as spy_apply:
            # 1. Topology changes (Laptop Bob added) -> triggers apply_routing_only
            r1 = self._request("POST", "/api/clients/sync", cookie=cookie)
            self.assertEqual(r1.status, 200)
            self.assertTrue(r1.json()["ok"])
            self.assertNotIn("apply_warning", r1.json())
            self.assertEqual(spy_apply.call_count, 1)

            # 2. Repeat with no changes -> does NOT trigger apply_routing_only
            r2 = self._request("POST", "/api/clients/sync", cookie=cookie)
            self.assertEqual(r2.status, 200)
            self.assertEqual(spy_apply.call_count, 1)

            # 3. Rename only -> updates name, does NOT trigger apply_routing_only
            self.runner.clients_table_json = json.dumps(
                [
                    {
                        "clientId": self.runner.client1_pubkey,
                        "userData": {"clientName": "Phone Alice Renamed"},
                    },
                    {
                        "clientId": self.runner.client3_pubkey,
                        "userData": {"clientName": "Laptop Bob"},
                    },
                ]
            )
            r3 = self._request("POST", "/api/clients/sync", cookie=cookie)
            self.assertEqual(r3.status, 200)
            names_r3 = {c["public_key"]: c["name"] for c in r3.json()["clients"]}
            self.assertEqual(names_r3[self.runner.client1_pubkey], "Phone Alice Renamed")
            self.assertEqual(spy_apply.call_count, 1)

        # 4. IP change + apply_routing_only raises -> 200 OK with apply_warning
        self.runner.server_conf = (
            "[Interface]\n"
            "Address = 10.8.1.1/24\n"
            "[Peer]\n"
            f"PublicKey = {self.runner.client1_pubkey}\n"
            "AllowedIPs = 10.8.1.2/32\n"
            "[Peer]\n"
            f"PublicKey = {self.runner.client3_pubkey}\n"
            "AllowedIPs = 10.8.1.44/32\n"
        )
        with mock.patch.object(
            self.apply_engine,
            "apply_routing_only",
            side_effect=RuntimeError("iptables lock timeout"),
        ):
            r4 = self._request("POST", "/api/clients/sync", cookie=cookie)
        self.assertEqual(r4.status, 200)
        body4 = r4.json()
        self.assertTrue(body4["ok"])
        self.assertIn("apply_warning", body4)
        self.assertIn("iptables lock timeout", body4["apply_warning"])
        ips_r4 = {c["public_key"]: c["ip"] for c in body4["clients"]}
        self.assertEqual(ips_r4[self.runner.client3_pubkey], "10.8.1.44")

    def test_metrics_tunnels_tree_endpoint_filters_and_unassigned(self) -> None:
        _, cookie = self._login()

        # Setup:
        # - self.iface_online (if_shared) is in BOTH tbl_nl and tbl_de
        # - iface_nl2 is only in tbl_nl
        # - self.iface_disabled is NOT in any table ("Без таблицы")
        iface_nl2, _ = self.store.create_interface(
            name="NL Tunnel 2",
            protocol="awg1",
            config=_sample_interface_config(
                address="10.9.2.2/32",
                endpoint_host="198.51.100.30",
                key_seed="C",
            ),
            enabled=True,
        )
        if_shared_id = self.iface_online["id"]
        if_nl2_id = iface_nl2["id"]
        if_unassigned_id = self.iface_disabled["id"]

        tbl_nl = self.store.create_table(
            name="Нидерланды",
            interface_ids=[if_shared_id, if_nl2_id],
        )
        tbl_de = self.store.create_table(
            name="Германия",
            interface_ids=[if_shared_id],
        )
        r_yt, _ = self.store.create_route(
            name="YouTube",
            priority=10.0,
            action="table",
            table_id=tbl_nl["id"],
        )
        r_ai, _ = self.store.create_route(
            name="AI",
            priority=20.0,
            action="table",
            table_id=tbl_de["id"],
        )

        self.health_monitor.run_once()
        ts_recent = self.now_ts - 120
        self.metrics_db.record_tunnel_sample(
            ts_recent,
            if_unassigned_id,
            status="DISABLED",
            handshake_age_sec=None,
            rtt_ms=None,
            packet_loss_pct=None,
            rx_bytes_delta=45_000,
            tx_bytes_delta=15_000,
        )
        self.metrics_db.record_client_route_samples_batch(
            [
                (ts_recent, "c1", r_yt["id"], if_shared_id, 100_000, 20_000, 1.5, 0.3),
                (ts_recent, "c1", r_yt["id"], if_nl2_id, 50_000, 10_000, 0.7, 0.1),
                (ts_recent, "c2", r_yt["id"], if_shared_id, 80_000, 15_000, 1.0, 0.2),
                (ts_recent, "c1", r_ai["id"], if_shared_id, 200_000, 40_000, 2.5, 0.5),
            ],
            write_point=True,
        )

        # 1. Unfiltered GET /api/metrics/tunnels-tree?days=7
        r_all = self._request("GET", "/api/metrics/tunnels-tree?days=7", cookie=cookie)
        self.assertEqual(r_all.status, 200)
        body_all = r_all.json()
        self.assertEqual(body_all["days"], 7)
        self.assertFalse(body_all["has_filter"])
        self.assertEqual(body_all["client_ids"], [])
        self.assertEqual(body_all["direction_ids"], [])
        tables_all = {t["id"]: t for t in body_all["tables"]}
        self.assertEqual(tables_all[tbl_nl["id"]]["rx_bytes"], 230_000)
        self.assertEqual(tables_all[tbl_nl["id"]]["tx_bytes"], 45_000)
        self.assertEqual(tables_all[tbl_de["id"]]["rx_bytes"], 200_000)
        self.assertEqual(tables_all[tbl_de["id"]]["tx_bytes"], 40_000)
        self.assertIsNotNone(body_all["unassigned"])
        self.assertEqual(body_all["unassigned"]["id"], "__unassigned__")
        self.assertEqual(body_all["unassigned"]["rx_bytes"], 45_000)
        self.assertEqual(body_all["unassigned"]["tx_bytes"], 15_000)

        # 2. Filtered GET /api/metrics/tunnels-tree?client_id=c1&direction_id=r_yt&days=7
        r_filt = self._request(
            "GET",
            f"/api/metrics/tunnels-tree?client_id=c1&direction_id={r_yt['id']}&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_filt.status, 200)
        body_filt = r_filt.json()
        self.assertTrue(body_filt["has_filter"])
        self.assertEqual(body_filt["client_ids"], ["c1"])
        self.assertEqual(body_filt["direction_ids"], [r_yt["id"]])
        tables_filt = {t["id"]: t for t in body_filt["tables"]}
        self.assertEqual(tables_filt[tbl_nl["id"]]["rx_bytes"], 150_000)
        self.assertEqual(tables_filt[tbl_nl["id"]]["tx_bytes"], 30_000)
        self.assertEqual(tables_filt[tbl_de["id"]]["rx_bytes"], 0)
        self.assertEqual(tables_filt[tbl_de["id"]]["tx_bytes"], 0)
        self.assertIsNotNone(body_filt["unassigned"])
        self.assertEqual(body_filt["unassigned"]["rx_bytes"], 0)
        self.assertEqual(body_filt["unassigned"]["tx_bytes"], 0)

        # 3. Invalid days -> 400 INVALID_QUERY_PARAM
        r_bad_days = self._request("GET", "/api/metrics/tunnels-tree?days=bad", cookie=cookie)
        self.assertEqual(r_bad_days.status, 400)
        self.assertEqual(r_bad_days.json()["code"], "INVALID_QUERY_PARAM")

    def test_metrics_history_tunnels_traffic_tunnel_table_and_validation(self) -> None:
        _, cookie = self._login()

        iface_nl2, _ = self.store.create_interface(
            name="NL Tunnel 2",
            protocol="awg1",
            config=_sample_interface_config(
                address="10.9.3.2/32",
                endpoint_host="198.51.100.31",
                key_seed="D",
            ),
            enabled=True,
        )
        if_shared_id = self.iface_online["id"]
        if_nl2_id = iface_nl2["id"]

        tbl_nl = self.store.create_table(
            name="NL Pool",
            interface_ids=[if_shared_id, if_nl2_id],
        )
        tbl_de = self.store.create_table(
            name="DE Pool",
            interface_ids=[if_shared_id],
        )
        r_yt, _ = self.store.create_route(
            name="YouTube",
            priority=10.0,
            action="table",
            table_id=tbl_nl["id"],
        )
        r_ai, _ = self.store.create_route(
            name="AI",
            priority=20.0,
            action="table",
            table_id=tbl_de["id"],
        )

        ts_recent = self.now_ts - 300
        ts_4d = self.now_ts - 4 * 86400
        ts_40d = self.now_ts - 40 * 86400

        self.metrics_db.record_client_route_samples_batch(
            [
                # Recent bucket (raw)
                (ts_recent, "c1", r_yt["id"], if_shared_id, 100_000, 20_000, 2.0, 0.4),
                (ts_recent, "c1", r_yt["id"], if_nl2_id, 60_000, 10_000, 1.2, 0.2),
                (ts_recent, "c2", r_yt["id"], if_shared_id, 40_000, 5_000, 0.8, 0.1),
                (ts_recent, "c1", r_ai["id"], if_shared_id, 300_000, 50_000, 6.0, 1.0),
                (ts_recent, "c1", "direct", "", 999_000, 999_000, 20.0, 20.0),
                # 4 days ago (hourly when days=7)
                (ts_4d, "c1", r_yt["id"], if_shared_id, 900_000, 180_000, 3.0, 0.6),
                (ts_4d, "c1", r_ai["id"], if_shared_id, 450_000, 90_000, 1.5, 0.3),
                # 40 days ago (daily when days=90)
                (ts_40d, "c1", r_yt["id"], if_shared_id, 8_640_000, 1_080_000, 5.0, 1.0),
            ],
            write_point=True,
        )

        # 1. group_by=tunnel (raw): aggregates if_shared across r_yt + r_ai and excludes interface_id=""
        r_tun = self._request(
            "GET",
            "/api/metrics/history?type=tunnels_traffic&group_by=tunnel&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_tun.status, 200)
        body_tun = r_tun.json()
        self.assertEqual(body_tun["type"], "tunnels_traffic")
        self.assertEqual(body_tun["group_by"], "tunnel")
        self.assertEqual(body_tun["granularity"], "raw")
        by_tun = {item["interface_id"]: item for item in body_tun["items"]}
        self.assertEqual(set(by_tun.keys()), {if_shared_id, if_nl2_id})
        self.assertEqual(by_tun[if_shared_id]["rx_bytes"], 440_000)  # 100k + 40k + 300k
        self.assertEqual(by_tun[if_shared_id]["tx_bytes"], 75_000)   # 20k + 5k + 50k
        self.assertEqual(by_tun[if_nl2_id]["rx_bytes"], 60_000)
        self.assertEqual(by_tun[if_nl2_id]["tx_bytes"], 10_000)

        # 2. group_by=table (raw): NO double-counting of shared tunnel if_shared across tbl_nl and tbl_de!
        r_tbl = self._request(
            "GET",
            "/api/metrics/history?type=tunnels_traffic&group_by=table&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_tbl.status, 200)
        body_tbl = r_tbl.json()
        self.assertEqual(body_tbl["type"], "tunnels_traffic")
        self.assertEqual(body_tbl["group_by"], "table")
        self.assertEqual(body_tbl["granularity"], "raw")
        by_tbl = {item["table_id"]: item for item in body_tbl["items"]}
        self.assertEqual(set(by_tbl.keys()), {tbl_nl["id"], tbl_de["id"]})
        # tbl_nl gets ONLY r_yt traffic: 100k + 60k + 40k = 200k RX, 20k + 10k + 5k = 35k TX
        self.assertEqual(by_tbl[tbl_nl["id"]]["group_id"], tbl_nl["id"])
        self.assertEqual(by_tbl[tbl_nl["id"]]["rx_bytes"], 200_000)
        self.assertEqual(by_tbl[tbl_nl["id"]]["tx_bytes"], 35_000)
        self.assertEqual(by_tbl[tbl_nl["id"]]["total_bytes"], 235_000)
        self.assertEqual(by_tbl[tbl_nl["id"]]["rx_mbps"], 4.0)
        self.assertEqual(by_tbl[tbl_nl["id"]]["tx_mbps"], 0.7)
        self.assertEqual(by_tbl[tbl_nl["id"]]["total_mbps"], 4.7)
        # tbl_de gets ONLY r_ai traffic: 300k RX, 50k TX
        self.assertEqual(by_tbl[tbl_de["id"]]["rx_bytes"], 300_000)
        self.assertEqual(by_tbl[tbl_de["id"]]["tx_bytes"], 50_000)
        self.assertEqual(by_tbl[tbl_de["id"]]["total_bytes"], 350_000)
        self.assertEqual(by_tbl[tbl_de["id"]]["rx_mbps"], 6.0)
        self.assertEqual(by_tbl[tbl_de["id"]]["tx_mbps"], 1.0)

        # 3. group_by=table with hourly granularity (days=7) and multi-filter client_ids + direction_ids
        r_tbl_hr = self._request(
            "GET",
            f"/api/metrics/history?type=tunnels_traffic&group_by=table"
            f"&client_id=c1,c2&direction_ids={r_yt['id']}&days=7",
            cookie=cookie,
        )
        self.assertEqual(r_tbl_hr.status, 200)
        body_hr = r_tbl_hr.json()
        self.assertEqual(body_hr["granularity"], "hourly")
        self.assertEqual(body_hr["client_ids"], ["c1", "c2"])
        self.assertEqual(body_hr["direction_ids"], [r_yt["id"]])
        self.assertTrue(all(item["table_id"] == tbl_nl["id"] for item in body_hr["items"]))
        self.assertEqual(len(body_hr["items"]), 2)
        # Check hourly speed recalculation from rx_bytes over 3600s
        older_hr = body_hr["items"][0]
        self.assertEqual(older_hr["rx_bytes"], 900_000)
        self.assertEqual(older_hr["rx_mbps"], bytes_delta_to_mbps(900_000, 3600.0))
        self.assertEqual(older_hr["tx_mbps"], bytes_delta_to_mbps(180_000, 3600.0))

        # 4. group_by=table with daily granularity (days=90)
        r_tbl_day = self._request(
            "GET",
            f"/api/metrics/history?type=tunnels_traffic&group_by=table"
            f"&client_id=c1&direction_id={r_yt['id']}&days=90",
            cookie=cookie,
        )
        self.assertEqual(r_tbl_day.status, 200)
        body_day = r_tbl_day.json()
        self.assertEqual(body_day["granularity"], "daily")
        oldest_day = body_day["items"][0]
        self.assertEqual(oldest_day["rx_bytes"], 8_640_000)
        self.assertEqual(oldest_day["rx_mbps"], bytes_delta_to_mbps(8_640_000, 86400.0))

        # 5. client_routes history with optional interface_id & group_by=interface
        r_cr_iface = self._request(
            "GET",
            f"/api/metrics/history?type=client_routes&group_by=interface"
            f"&interface_id={if_nl2_id}&hours=24",
            cookie=cookie,
        )
        self.assertEqual(r_cr_iface.status, 200)
        body_cr_iface = r_cr_iface.json()
        self.assertEqual(body_cr_iface["group_by"], "interface")
        self.assertEqual(body_cr_iface["interface_ids"], [if_nl2_id])
        self.assertEqual(len(body_cr_iface["items"]), 1)
        self.assertEqual(body_cr_iface["items"][0]["interface_id"], if_nl2_id)
        self.assertEqual(body_cr_iface["items"][0]["rx_bytes"], 60_000)

        # 6. Invalid group_by -> 400 INVALID_QUERY_PARAM
        r_bad_gb = self._request(
            "GET",
            "/api/metrics/history?type=tunnels_traffic&group_by=bad",
            cookie=cookie,
        )
        self.assertEqual(r_bad_gb.status, 400)
        bad_gb_body = r_bad_gb.json()
        self.assertEqual(bad_gb_body["code"], "INVALID_QUERY_PARAM")
        self.assertEqual(bad_gb_body["details"]["param"], "group_by")

        # 7. Invalid granularity -> 400 INVALID_QUERY_PARAM
        r_bad_gran = self._request(
            "GET",
            "/api/metrics/history?type=tunnels_traffic&granularity=bad",
            cookie=cookie,
        )
        self.assertEqual(r_bad_gran.status, 400)
        self.assertEqual(r_bad_gran.json()["code"], "INVALID_QUERY_PARAM")

    def test_summary_metrics_endpoints_hours_parameter_clamping_and_validation(self) -> None:
        _, cookie = self._login()

        if_main_id = self.iface_online["id"]
        if_unassigned_id = self.iface_disabled["id"]
        tbl_nl = self.store.create_table(
            name="NL Pool",
            interface_ids=[if_main_id],
        )
        r_yt, _ = self.store.create_route(
            name="YouTube",
            priority=10.0,
            action="table",
            table_id=tbl_nl["id"],
        )

        self.health_monitor.run_once()

        t_30m = self.now_ts - 30 * 60
        t_3h = self.now_ts - 3 * 3600
        t_12h = self.now_ts - 12 * 3600
        t_5d = self.now_ts - 5 * 86400
        t_20d = self.now_ts - 20 * 86400

        # Seed unassigned tunnel samples
        for ts_val, rx_b, tx_b in (
            (t_30m, 1_000, 200),
            (t_3h, 2_000, 400),
            (t_12h, 4_000, 800),
            (t_5d, 8_000, 1_600),
            (t_20d, 16_000, 3_200),
        ):
            self.metrics_db.record_tunnel_sample(
                ts_val,
                if_unassigned_id,
                status="DISABLED",
                handshake_age_sec=None,
                rtt_ms=None,
                packet_loss_pct=None,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
            )

        # Seed client samples
        for ts_val, rx_b, tx_b in (
            (t_30m, 500, 100),
            (t_3h, 1_500, 300),
            (t_12h, 3_000, 600),
            (t_20d, 10_000, 2_000),
        ):
            self.metrics_db.record_client_sample(
                ts_val,
                "cli_alice",
                online=True,
                handshake_age_sec=10,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
            )

        # Seed 3D client-route-interface samples
        self.metrics_db.record_client_route_samples_batch(
            [
                (t_30m, "cli_alice", r_yt["id"], if_main_id, 10_000, 1_000, 1.0, 0.1),
                (t_3h, "cli_alice", r_yt["id"], if_main_id, 20_000, 2_000, 1.5, 0.2),
                (t_12h, "cli_alice", r_yt["id"], if_main_id, 40_000, 4_000, 2.0, 0.3),
                (t_5d, "cli_alice", r_yt["id"], if_main_id, 80_000, 8_000, 2.5, 0.4),
                (t_20d, "cli_alice", r_yt["id"], if_main_id, 160_000, 16_000, 3.0, 0.5),
            ],
            write_point=True,
        )

        # 1. GET /api/metrics/tunnels-tree
        tt_1h = self._request("GET", "/api/metrics/tunnels-tree?hours=1", cookie=cookie)
        self.assertEqual(tt_1h.status, 200)
        b_tt_1h = tt_1h.json()
        self.assertEqual(b_tt_1h["hours"], 1)
        self.assertIsNone(b_tt_1h["days"])
        self.assertEqual({t["id"]: t for t in b_tt_1h["tables"]}[tbl_nl["id"]]["rx_bytes"], 10_000)
        self.assertEqual(b_tt_1h["unassigned"]["rx_bytes"], 1_000)

        tt_6h = self._request("GET", "/api/metrics/tunnels-tree?hours=6", cookie=cookie)
        self.assertEqual(tt_6h.status, 200)
        b_tt_6h = tt_6h.json()
        self.assertEqual(b_tt_6h["hours"], 6)
        self.assertIsNone(b_tt_6h["days"])
        self.assertEqual({t["id"]: t for t in b_tt_6h["tables"]}[tbl_nl["id"]]["rx_bytes"], 30_000)
        self.assertEqual(b_tt_6h["unassigned"]["rx_bytes"], 3_000)

        tt_24h = self._request("GET", "/api/metrics/tunnels-tree?hours=24", cookie=cookie)
        self.assertEqual(tt_24h.status, 200)
        b_tt_24h = tt_24h.json()
        self.assertEqual(b_tt_24h["hours"], 24)
        self.assertIsNone(b_tt_24h["days"])
        self.assertEqual({t["id"]: t for t in b_tt_24h["tables"]}[tbl_nl["id"]]["rx_bytes"], 70_000)
        self.assertEqual(b_tt_24h["unassigned"]["rx_bytes"], 7_000)

        # Clamping hours=9999 -> 240 and hours=0 -> 1
        tt_max = self._request("GET", "/api/metrics/tunnels-tree?hours=9999", cookie=cookie)
        self.assertEqual(tt_max.status, 200)
        self.assertEqual(tt_max.json()["hours"], 240)
        self.assertIsNone(tt_max.json()["days"])
        self.assertEqual(
            {t["id"]: t for t in tt_max.json()["tables"]}[tbl_nl["id"]]["rx_bytes"],
            150_000,
        )

        tt_min = self._request("GET", "/api/metrics/tunnels-tree?hours=0", cookie=cookie)
        self.assertEqual(tt_min.status, 200)
        self.assertEqual(tt_min.json()["hours"], 1)

        # Backwards compatibility: days without hours keeps days int and hours None
        tt_30d = self._request("GET", "/api/metrics/tunnels-tree?days=30", cookie=cookie)
        self.assertEqual(tt_30d.status, 200)
        self.assertEqual(tt_30d.json()["days"], 30)
        self.assertIsNone(tt_30d.json()["hours"])
        self.assertEqual(
            {t["id"]: t for t in tt_30d.json()["tables"]}[tbl_nl["id"]]["rx_bytes"],
            310_000,
        )

        # Priority: hours wins over days, while invalid days still returns 400
        tt_both = self._request("GET", "/api/metrics/tunnels-tree?days=30&hours=1", cookie=cookie)
        self.assertEqual(tt_both.status, 200)
        self.assertEqual(tt_both.json()["hours"], 1)
        self.assertIsNone(tt_both.json()["days"])
        self.assertEqual(
            {t["id"]: t for t in tt_both.json()["tables"]}[tbl_nl["id"]]["rx_bytes"],
            10_000,
        )

        tt_bad_h = self._request("GET", "/api/metrics/tunnels-tree?hours=bad", cookie=cookie)
        self.assertEqual(tt_bad_h.status, 400)
        self.assertEqual(tt_bad_h.json()["code"], "INVALID_QUERY_PARAM")

        tt_bad_d = self._request("GET", "/api/metrics/tunnels-tree?days=bad&hours=1", cookie=cookie)
        self.assertEqual(tt_bad_d.status, 400)
        self.assertEqual(tt_bad_d.json()["code"], "INVALID_QUERY_PARAM")

        # 2. GET /api/clients and GET /api/metrics/clients
        for endpoint in ("/api/clients", "/api/metrics/clients"):
            with self.subTest(endpoint=endpoint):
                r_1h = self._request("GET", f"{endpoint}?hours=1", cookie=cookie)
                self.assertEqual(r_1h.status, 200)
                alice_1h = {c["id"]: c for c in r_1h.json()["clients"]}["cli_alice"]
                self.assertEqual(alice_1h["total_rx_bytes"], 500)
                self.assertEqual(alice_1h["total_tx_bytes"], 100)
                self.assertEqual(alice_1h["total_bytes"], 600)

                r_6h = self._request("GET", f"{endpoint}?hours=6", cookie=cookie)
                self.assertEqual(r_6h.status, 200)
                alice_6h = {c["id"]: c for c in r_6h.json()["clients"]}["cli_alice"]
                self.assertEqual(alice_6h["total_rx_bytes"], 2_000)
                self.assertEqual(alice_6h["total_tx_bytes"], 400)
                self.assertEqual(alice_6h["total_bytes"], 2_400)

                r_24h = self._request("GET", f"{endpoint}?hours=24", cookie=cookie)
                self.assertEqual(r_24h.status, 200)
                alice_24h = {c["id"]: c for c in r_24h.json()["clients"]}["cli_alice"]
                self.assertEqual(alice_24h["total_rx_bytes"], 5_000)
                self.assertEqual(alice_24h["total_tx_bytes"], 1_000)
                self.assertEqual(alice_24h["total_bytes"], 6_000)

                # Clamping hours=9999 -> 240 (excludes 20d sample)
                r_max = self._request("GET", f"{endpoint}?hours=9999", cookie=cookie)
                self.assertEqual(r_max.status, 200)
                alice_max = {c["id"]: c for c in r_max.json()["clients"]}["cli_alice"]
                self.assertEqual(alice_max["total_rx_bytes"], 5_000)

                # Clamping hours=0 -> 1
                r_min = self._request("GET", f"{endpoint}?hours=0", cookie=cookie)
                self.assertEqual(r_min.status, 200)
                alice_min = {c["id"]: c for c in r_min.json()["clients"]}["cli_alice"]
                self.assertEqual(alice_min["total_rx_bytes"], 500)

                # Invalid hours -> 400 INVALID_QUERY_PARAM
                r_bad = self._request("GET", f"{endpoint}?hours=bad", cookie=cookie)
                self.assertEqual(r_bad.status, 400)
                self.assertEqual(r_bad.json()["code"], "INVALID_QUERY_PARAM")

        # 3. GET /api/metrics/client-routes
        cr_1h = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&hours=1",
            cookie=cookie,
        )
        self.assertEqual(cr_1h.status, 200)
        b_cr_1h = cr_1h.json()
        self.assertEqual(b_cr_1h["hours"], 1)
        self.assertIsNone(b_cr_1h["days"])
        self.assertEqual(len(b_cr_1h["items"]), 1)
        self.assertEqual(b_cr_1h["items"][0]["rx_bytes"], 10_000)
        self.assertEqual(b_cr_1h["items"][0]["tx_bytes"], 1_000)

        cr_6h = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&hours=6",
            cookie=cookie,
        )
        self.assertEqual(cr_6h.status, 200)
        b_cr_6h = cr_6h.json()
        self.assertEqual(b_cr_6h["hours"], 6)
        self.assertIsNone(b_cr_6h["days"])
        self.assertEqual(b_cr_6h["items"][0]["rx_bytes"], 30_000)
        self.assertEqual(b_cr_6h["items"][0]["tx_bytes"], 3_000)

        cr_24h = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&hours=24",
            cookie=cookie,
        )
        self.assertEqual(cr_24h.status, 200)
        b_cr_24h = cr_24h.json()
        self.assertEqual(b_cr_24h["hours"], 24)
        self.assertIsNone(b_cr_24h["days"])
        self.assertEqual(b_cr_24h["items"][0]["rx_bytes"], 70_000)
        self.assertEqual(b_cr_24h["items"][0]["tx_bytes"], 7_000)

        # Clamping hours=9999 -> 2160 (90d hourly retention includes 20d sample)
        cr_max = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&hours=9999",
            cookie=cookie,
        )
        self.assertEqual(cr_max.status, 200)
        b_cr_max = cr_max.json()
        self.assertEqual(b_cr_max["hours"], 2160)
        self.assertIsNone(b_cr_max["days"])
        self.assertEqual(b_cr_max["items"][0]["rx_bytes"], 310_000)

        # Clamping hours=0 -> 1
        cr_min = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&hours=0",
            cookie=cookie,
        )
        self.assertEqual(cr_min.status, 200)
        self.assertEqual(cr_min.json()["hours"], 1)
        self.assertIsNone(cr_min.json()["days"])

        # Backwards compatibility: days=7 -> days=7, hours=None
        cr_7d = self._request(
            "GET",
            f"/api/metrics/client-routes?client_id=cli_alice&direction_id={r_yt['id']}&days=7",
            cookie=cookie,
        )
        self.assertEqual(cr_7d.status, 200)
        b_cr_7d = cr_7d.json()
        self.assertEqual(b_cr_7d["days"], 7)
        self.assertIsNone(b_cr_7d["hours"])
        self.assertEqual(b_cr_7d["items"][0]["rx_bytes"], 150_000)

        # Invalid hours -> 400 INVALID_QUERY_PARAM
        cr_bad = self._request("GET", "/api/metrics/client-routes?hours=bad", cookie=cookie)
        self.assertEqual(cr_bad.status, 400)
        self.assertEqual(cr_bad.json()["code"], "INVALID_QUERY_PARAM")

    # ------------------------------------------------------------------
    # Sprint 18: Traffic Log (site usage) REST API & CSV export
    # ------------------------------------------------------------------

    def test_traffic_log_endpoints_require_auth(self) -> None:
        self.assertEqual(self._request("GET", "/api/traffic-log/settings").status, 401)
        self.assertEqual(
            self._request("PUT", "/api/traffic-log/settings", json_body={"enabled": True}).status,
            401,
        )
        self.assertEqual(self._request("GET", "/api/traffic-log").status, 401)
        self.assertEqual(self._request("GET", "/api/traffic-log/export.csv").status, 401)
        self.assertEqual(self._request("POST", "/api/traffic-log/clear").status, 401)

    def test_traffic_log_settings_get_put_and_dns_reconfigure(self) -> None:
        _, cookie = self._login()

        # 1. Default GET /api/traffic-log/settings without attached collector
        self.metrics_db.record_site_usage_batch(
            [
                {
                    "ts": self.now_ts - 60,
                    "client_id": "cli_alice",
                    "site": "example.com",
                    "hits": 2,
                    "rx_bytes": 1000,
                    "tx_bytes": 200,
                    "direction_id": "direct",
                }
            ]
        )
        get_default = self._request("GET", "/api/traffic-log/settings", cookie=cookie)
        self.assertEqual(get_default.status, 200)
        body_default = get_default.json()
        self.assertEqual(body_default["traffic_log"], {"enabled": False, "sni_enabled": True})
        self.assertFalse(body_default["runtime"]["enabled"])
        self.assertTrue(body_default["runtime"]["sni_enabled"])
        self.assertFalse(body_default["runtime"]["running"])
        self.assertFalse(body_default["runtime"]["dns_enabled"])
        self.assertEqual(body_default["runtime"]["sni_mode"], "off")
        self.assertEqual(body_default["runtime"]["hourly_rows"], 1)
        self.assertEqual(body_default["runtime"]["daily_rows"], 1)

        # 2. Attach mock collector to verify get_runtime_status() and reconfigure() calls
        fake_collector = mock.MagicMock()
        fake_collector.get_runtime_status.side_effect = lambda: {
            "enabled": bool(self.store.get_traffic_log()["enabled"]),
            "sni_enabled": bool(self.store.get_traffic_log()["sni_enabled"]),
            "running": bool(self.store.get_traffic_log()["enabled"]),
            "conntrack_ok": bool(self.store.get_traffic_log()["enabled"]),
            "dns_ok": bool(
                self.store.get_traffic_log()["enabled"] and self.store.get_dns()["enabled"]
            ),
            "dns_enabled": bool(self.store.get_dns()["enabled"]),
            "sni_ok": bool(
                self.store.get_traffic_log()["enabled"]
                and self.store.get_traffic_log()["sni_enabled"]
            ),
            "sni_mode": (
                "nflog"
                if (
                    self.store.get_traffic_log()["enabled"]
                    and self.store.get_traffic_log()["sni_enabled"]
                )
                else "off"
            ),
            "dns_cache_size": 7,
            "active_flows": 3,
            "hourly_rows": 1,
            "daily_rows": 1,
            "last_error": None,
        }
        self.api_service.traffic_log_collector = fake_collector

        # Validation error -> 400, reconfigure not called
        bad_put = self._request(
            "PUT",
            "/api/traffic-log/settings",
            json_body={"enabled": "yes"},
            cookie=cookie,
        )
        self.assertEqual(bad_put.status, 400)
        fake_collector.reconfigure.assert_not_called()

        # Enable traffic_log + sni -> runs apply and calls collector.reconfigure()
        self.runner.commands.clear()
        put_on = self._request(
            "PUT",
            "/api/traffic-log/settings",
            json_body={"enabled": True, "sni_enabled": True},
            cookie=cookie,
        )
        self.assertEqual(put_on.status, 200)
        body_on = put_on.json()
        self.assertEqual(body_on["traffic_log"], {"enabled": True, "sni_enabled": True})
        self.assertTrue(body_on["runtime"]["running"])
        self.assertEqual(body_on["runtime"]["sni_mode"], "nflog")
        self.assertEqual(body_on["runtime"]["dns_cache_size"], 7)
        self.assertIsNotNone(body_on["apply"])
        self.assertTrue(body_on["apply"]["ok"])
        fake_collector.reconfigure.assert_called_once()
        # Verify apply prepared nf_conntrack_acct inside Amnezia container
        self.assertTrue(
            any("nf_conntrack_acct=1" in " ".join(cmd) for cmd in self.runner.commands),
            msg="ApplyEngine must enable nf_conntrack_acct=1 when traffic_log is enabled",
        )

        # Partial update (toggle only sni_enabled=False) keeps enabled=True
        put_no_sni = self._request(
            "PUT",
            "/api/traffic-log/settings",
            json_body={"sni_enabled": False},
            cookie=cookie,
        )
        self.assertEqual(put_no_sni.status, 200)
        self.assertEqual(
            put_no_sni.json()["traffic_log"],
            {"enabled": True, "sni_enabled": False},
        )
        self.assertEqual(put_no_sni.json()["runtime"]["sni_mode"], "off")
        self.assertEqual(fake_collector.reconfigure.call_count, 2)

        # PUT /api/dns also triggers traffic_log_collector.reconfigure()
        dns_on = self._request(
            "PUT",
            "/api/dns",
            json_body={"enabled": True},
            cookie=cookie,
        )
        self.assertEqual(dns_on.status, 200)
        self.assertEqual(fake_collector.reconfigure.call_count, 3)
        self.assertIn("log-queries", self.runner.dnsmasq_conf)

        # Graceful behavior when Amnezia container is unreachable during PUT /api/traffic-log/settings
        self.runner.reachable = False
        put_offline = self._request(
            "PUT",
            "/api/traffic-log/settings",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(put_offline.status, 200)
        body_offline = put_offline.json()
        self.assertEqual(body_offline["traffic_log"], {"enabled": False, "sni_enabled": False})
        self.assertIsNone(body_offline["apply"])
        self.assertIn("apply_warning", body_offline)
        self.assertTrue(bool(body_offline["runtime"]["last_error"]))
        self.assertEqual(fake_collector.reconfigure.call_count, 4)

    def test_traffic_log_query_filters_enrichment_sorting_csv_and_clear(self) -> None:
        _, cookie = self._login()

        # Configure table & routes for rich name enrichment
        tbl = self.store.create_table(
            name="EU Pool",
            interface_ids=[self.iface_online["id"]],
        )
        ipset_yt = self.store.create_ipset(
            name="YouTube IPs",
            manual_entries=["203.0.113.10/32"],
        )
        route_yt, _ = self.store.create_route(
            name="YouTube, EU",
            priority=10,
            action="table",
            table_id=tbl["id"],
            client_ids=[],
            ipset_ids=[ipset_yt["id"]],
        )
        route_drop, _ = self.store.create_route(
            name="Block Ads",
            priority=20,
            action="drop",
            client_ids=[],
            ipset_ids=[ipset_yt["id"]],
        )

        # Seed hourly & daily rows across multiple clients, routes, tables, tunnels, and IP-only flag
        base_hour = utc_hour_ts(self.now_ts) - 3600
        prev_hour = base_hour - 3600
        old_day_ts = self.now_ts - 5 * 86400

        self.metrics_db.record_site_usage_batch(
            [
                {
                    "ts": base_hour + 120,
                    "client_id": "cli_alice",
                    "site": "googlevideo.com",
                    "is_ip": False,
                    "direction_id": route_yt["id"],
                    "table_id": tbl["id"],
                    "interface_id": self.iface_online["id"],
                    "hits": 15,
                    "rx_bytes": 500_000,
                    "tx_bytes": 50_000,
                },
                {
                    "ts": base_hour + 180,
                    "client_id": CLIENT_OTHER_ID,
                    "site": "1.1.1.1",
                    "is_ip": True,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 5,
                    "rx_bytes": 4_000,
                    "tx_bytes": 1_000,
                },
                {
                    "ts": prev_hour + 300,
                    "client_id": "cli_deleted_unknown",
                    "site": "ads.tracker.example",
                    "is_ip": False,
                    "direction_id": route_drop["id"],
                    "table_id": "",
                    "interface_id": TRAFFIC_LOG_DROP_INTERFACE_ID,
                    "hits": 30,
                    "rx_bytes": 0,
                    "tx_bytes": 2_000,
                },
                {
                    "ts": prev_hour + 400,
                    "client_id": "cli_removed",
                    "site": "ghost.example",
                    "is_ip": False,
                    "direction_id": "route_ghost",
                    "table_id": "tbl_ghost",
                    "interface_id": "if_ghost",
                    "hits": 3,
                    "rx_bytes": 8_000,
                    "tx_bytes": 2_000,
                },
                {
                    "ts": prev_hour + 500,
                    "client_id": "cli_alice",
                    "site": "vpn.local.example",
                    "is_ip": False,
                    "direction_id": "local",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 1,
                    "rx_bytes": 1_000,
                    "tx_bytes": 500,
                },
                {
                    "ts": old_day_ts,
                    "client_id": "cli_alice",
                    "site": "archive.org",
                    "is_ip": False,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 7,
                    "rx_bytes": 100_000,
                    "tx_bytes": 20_000,
                },
            ]
        )

        # 1. GET /api/traffic-log?hours=24 -> auto selects hourly, excludes 5-day-old row
        r_hourly = self._request("GET", "/api/traffic-log?hours=24", cookie=cookie)
        self.assertEqual(r_hourly.status, 200)
        b_hourly = r_hourly.json()
        self.assertEqual(b_hourly["granularity"], "hourly")
        self.assertEqual(b_hourly["total_count"], 5)
        self.assertEqual(b_hourly["limit"], 100)
        self.assertEqual(b_hourly["offset"], 0)
        self.assertEqual(b_hourly["summary"]["total_hits"], 54)
        self.assertEqual(b_hourly["summary"]["total_bytes"], 568_500)
        self.assertEqual(b_hourly["summary"]["unique_sites"], 5)

        by_site = {item["site"]: item for item in b_hourly["items"]}
        # Check enrichment for known client/route/table/tunnel
        yt_row = by_site["googlevideo.com"]
        self.assertEqual(yt_row["client_name"], "Phone Alice")
        self.assertEqual(yt_row["client_ip"], "10.8.1.2")
        self.assertEqual(yt_row["route_name"], "YouTube, EU")
        self.assertEqual(yt_row["table_name"], "EU Pool")
        self.assertEqual(yt_row["interface_name"], "EU Tunnel")
        self.assertEqual(yt_row["linux_iface"], self.iface_online["linux_iface"])
        self.assertEqual(yt_row["hour_ts"], base_hour)

        # Check enrichment for __other__, direct, empty table/interface
        ip_row = by_site["1.1.1.1"]
        self.assertTrue(ip_row["is_ip"])
        self.assertEqual(ip_row["client_name"], "Прочие клиенты")
        self.assertEqual(ip_row["client_ip"], "")
        self.assertEqual(ip_row["route_name"], "По умолчанию (direct)")
        self.assertEqual(ip_row["table_name"], "—")
        self.assertEqual(ip_row["interface_name"], "direct")
        self.assertEqual(ip_row["linux_iface"], "direct")

        # Check enrichment for deleted client + drop interface
        drop_row = by_site["ads.tracker.example"]
        self.assertEqual(drop_row["client_name"], "cli_deleted_unknown")
        self.assertEqual(drop_row["client_ip"], "")
        self.assertEqual(drop_row["route_name"], "Block Ads")
        self.assertEqual(drop_row["table_name"], "—")
        self.assertEqual(drop_row["interface_name"], "drop")
        self.assertEqual(drop_row["linux_iface"], "drop")

        # Check enrichment for deleted route/table/tunnel fallbacks + removed-in-amnezia client
        ghost_row = by_site["ghost.example"]
        self.assertEqual(ghost_row["client_name"], "Old Tablet")
        self.assertEqual(ghost_row["client_ip"], "10.8.1.3")
        self.assertEqual(ghost_row["route_name"], "route_ghost")
        self.assertEqual(ghost_row["table_name"], "tbl_ghost")
        self.assertEqual(ghost_row["interface_name"], "if_ghost")
        self.assertEqual(ghost_row["linux_iface"], "")

        # Check enrichment for local direction
        local_row = by_site["vpn.local.example"]
        self.assertEqual(local_row["route_name"], "Локальный (VPN)")

        # 2. Filters: client_id (comma-separated), site, direction_id, table_id, interface_id, hide_ip_only
        r_hide_ip = self._request(
            "GET",
            "/api/traffic-log?hours=24&hide_ip_only=true",
            cookie=cookie,
        )
        self.assertEqual(r_hide_ip.status, 200)
        self.assertEqual(r_hide_ip.json()["total_count"], 4)
        self.assertNotIn("1.1.1.1", [i["site"] for i in r_hide_ip.json()["items"]])

        r_clients = self._request(
            "GET",
            f"/api/traffic-log?hours=24&client_id=cli_alice,{CLIENT_OTHER_ID}",
            cookie=cookie,
        )
        self.assertEqual(r_clients.status, 200)
        self.assertEqual(
            {i["site"] for i in r_clients.json()["items"]},
            {"googlevideo.com", "1.1.1.1", "vpn.local.example"},
        )

        r_site = self._request(
            "GET",
            "/api/traffic-log?hours=24&site=GOOGLEVIDEO",
            cookie=cookie,
        )
        self.assertEqual(r_site.status, 200)
        self.assertEqual([i["site"] for i in r_site.json()["items"]], ["googlevideo.com"])

        r_dirs = self._request(
            "GET",
            f"/api/traffic-log?hours=24&direction_id={route_yt['id']}&direction_id={route_drop['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_dirs.status, 200)
        self.assertEqual(
            {i["site"] for i in r_dirs.json()["items"]},
            {"googlevideo.com", "ads.tracker.example"},
        )

        r_tbl_none = self._request(
            "GET",
            "/api/traffic-log?hours=24&table_id=__none__",
            cookie=cookie,
        )
        self.assertEqual(r_tbl_none.status, 200)
        self.assertEqual(
            {i["site"] for i in r_tbl_none.json()["items"]},
            {"1.1.1.1", "ads.tracker.example", "vpn.local.example"},
        )

        r_iface_direct = self._request(
            "GET",
            "/api/traffic-log?hours=24&interface_id=__direct__",
            cookie=cookie,
        )
        self.assertEqual(r_iface_direct.status, 200)
        self.assertEqual(
            {i["site"] for i in r_iface_direct.json()["items"]},
            {"1.1.1.1", "vpn.local.example"},
        )

        r_iface_drop = self._request(
            "GET",
            "/api/traffic-log?hours=24&interface_id=__drop__",
            cookie=cookie,
        )
        self.assertEqual(r_iface_drop.status, 200)
        self.assertEqual([i["site"] for i in r_iface_drop.json()["items"]], ["ads.tracker.example"])

        # 3. Sorting & pagination
        r_sorted = self._request(
            "GET",
            "/api/traffic-log?hours=24&sort_by=hits&sort_dir=desc&limit=2&offset=1",
            cookie=cookie,
        )
        self.assertEqual(r_sorted.status, 200)
        b_sorted = r_sorted.json()
        self.assertEqual(b_sorted["total_count"], 5)
        self.assertEqual(b_sorted["limit"], 2)
        self.assertEqual(b_sorted["offset"], 1)
        self.assertEqual(
            [i["site"] for i in b_sorted["items"]],
            ["googlevideo.com", "1.1.1.1"],
        )

        # 4. Daily granularity via days=7
        r_daily = self._request(
            "GET",
            "/api/traffic-log?days=7&sort_by=bytes&sort_dir=desc",
            cookie=cookie,
        )
        self.assertEqual(r_daily.status, 200)
        b_daily = r_daily.json()
        self.assertEqual(b_daily["granularity"], "daily")
        self.assertEqual(b_daily["total_count"], 6)
        self.assertIsNone(b_daily["items"][0]["hour_ts"])
        self.assertEqual(b_daily["items"][0]["site"], "googlevideo.com")
        self.assertEqual(b_daily["items"][1]["site"], "archive.org")

        # 5. Query parameter validation -> 400 Bad Request
        for bad_qs in (
            "hours=abc",
            "days=xyz",
            "granularity=weekly",
            "sort_by=nonexistent",
            "sort_dir=sideways",
            "hide_ip_only=maybe",
            "limit=abc",
            "offset=abc",
        ):
            with self.subTest(bad_qs=bad_qs):
                bad_resp = self._request("GET", f"/api/traffic-log?{bad_qs}", cookie=cookie)
                self.assertEqual(bad_resp.status, 400)
                self.assertEqual(bad_resp.json()["code"], "INVALID_QUERY_PARAM")

        # 6. GET /api/traffic-log/export.csv (hourly with BOM, headers, quoting, filters)
        csv_hourly = self._request(
            "GET",
            "/api/traffic-log/export.csv?hours=24&hide_ip_only=1&sort_by=bytes&sort_dir=desc",
            cookie=cookie,
        )
        self.assertEqual(csv_hourly.status, 200)
        self.assertEqual(csv_hourly.headers.get("content-type"), "text/csv; charset=utf-8")
        self.assertEqual(
            csv_hourly.headers.get("content-disposition"),
            'attachment; filename="mynet-traffic-log.csv"',
        )
        self.assertTrue(csv_hourly.body.startswith(b"\xef\xbb\xbf"))

        rows_hourly = list(csv.reader(io.StringIO(csv_hourly.body.decode("utf-8-sig"))))
        self.assertEqual(
            rows_hourly[0],
            [
                "Дата",
                "Клиент",
                "Сайт",
                "Количество обращений",
                "Объём трафика (байт)",
                "Маршрут",
                "Таблица",
                "Тоннель",
            ],
        )
        self.assertEqual(len(rows_hourly), 5)  # header + 4 non-IP rows
        expected_hour_str = datetime.fromtimestamp(base_hour, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:00 UTC"
        )
        self.assertEqual(
            rows_hourly[1],
            [
                expected_hour_str,
                "Phone Alice",
                "googlevideo.com",
                "15",
                "550000",
                "YouTube, EU",
                "EU Pool",
                "EU Tunnel",
            ],
        )

        # Daily CSV export -> YYYY-MM-DD in Date column
        csv_daily = self._request(
            "GET",
            "/api/traffic-log/export.csv?days=7&site=archive.org",
            cookie=cookie,
        )
        self.assertEqual(csv_daily.status, 200)
        self.assertTrue(csv_daily.body.startswith(b"\xef\xbb\xbf"))
        rows_daily = list(csv.reader(io.StringIO(csv_daily.body.decode("utf-8-sig"))))
        self.assertEqual(len(rows_daily), 2)
        self.assertEqual(
            rows_daily[1],
            [
                utc_day_from_ts(old_day_ts),
                "Phone Alice",
                "archive.org",
                "7",
                "120000",
                "По умолчанию (direct)",
                "—",
                "direct",
            ],
        )

        # Invalid query parameter on CSV export -> 400 JSON
        bad_csv = self._request(
            "GET",
            "/api/traffic-log/export.csv?granularity=bad",
            cookie=cookie,
        )
        self.assertEqual(bad_csv.status, 400)
        self.assertEqual(bad_csv.json()["code"], "INVALID_QUERY_PARAM")

        # 7. POST /api/traffic-log/clear calls collector.clear_buffer() and clears only site_usage_*
        self.metrics_db.open_tunnel_incident(
            self.iface_online["id"],
            started_at=self.now_ts - 60,
            reason="ping_loss",
        )
        fake_collector = mock.MagicMock()
        self.api_service.traffic_log_collector = fake_collector

        clear_resp = self._request("POST", "/api/traffic-log/clear", cookie=cookie)
        self.assertEqual(clear_resp.status, 200)
        clear_body = clear_resp.json()
        self.assertTrue(clear_body["ok"])
        self.assertEqual(clear_body["deleted_hourly"], 6)
        self.assertEqual(clear_body["deleted_daily"], 6)
        fake_collector.clear_buffer.assert_called_once()

        after_clear = self._request("GET", "/api/traffic-log?days=90", cookie=cookie)
        self.assertEqual(after_clear.status, 200)
        self.assertEqual(after_clear.json()["total_count"], 0)
        self.assertEqual(after_clear.json()["items"], [])
        # Other MetricsDB tables remain untouched
        self.assertEqual(len(self.metrics_db.get_incidents()), 1)

    def test_traffic_log_multi_select_filters_and_csv_export(self) -> None:
        _, cookie = self._login()

        tbl_eu = self.store.create_table(
            name="EU Pool",
            interface_ids=[self.iface_online["id"]],
        )
        tbl_us = self.store.create_table(
            name="US Pool",
            interface_ids=[self.iface_disabled["id"]],
        )
        ipset_demo = self.store.create_ipset(
            name="Demo IPs",
            manual_entries=["203.0.113.20/32"],
        )
        route_eu, _ = self.store.create_route(
            name="Route EU",
            priority=10,
            action="table",
            table_id=tbl_eu["id"],
            client_ids=[],
            ipset_ids=[ipset_demo["id"]],
        )
        route_us, _ = self.store.create_route(
            name="Route US",
            priority=20,
            action="table",
            table_id=tbl_us["id"],
            client_ids=[],
            ipset_ids=[ipset_demo["id"]],
        )
        route_drop, _ = self.store.create_route(
            name="Route Drop",
            priority=30,
            action="drop",
            client_ids=[],
            ipset_ids=[ipset_demo["id"]],
        )

        base_hour = utc_hour_ts(self.now_ts) - 3600
        self.metrics_db.record_site_usage_batch(
            [
                {
                    "ts": base_hour + 60,
                    "client_id": "cli_alice",
                    "site": "eu.example",
                    "is_ip": False,
                    "direction_id": route_eu["id"],
                    "table_id": tbl_eu["id"],
                    "interface_id": self.iface_online["id"],
                    "hits": 10,
                    "rx_bytes": 100_000,
                    "tx_bytes": 10_000,
                },
                {
                    "ts": base_hour + 120,
                    "client_id": "cli_removed",
                    "site": "us.example",
                    "is_ip": False,
                    "direction_id": route_us["id"],
                    "table_id": tbl_us["id"],
                    "interface_id": self.iface_disabled["id"],
                    "hits": 8,
                    "rx_bytes": 80_000,
                    "tx_bytes": 8_000,
                },
                {
                    "ts": base_hour + 180,
                    "client_id": CLIENT_OTHER_ID,
                    "site": "direct.example",
                    "is_ip": False,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 6,
                    "rx_bytes": 60_000,
                    "tx_bytes": 6_000,
                },
                {
                    "ts": base_hour + 240,
                    "client_id": "cli_alice",
                    "site": "ads.example",
                    "is_ip": False,
                    "direction_id": route_drop["id"],
                    "table_id": "",
                    "interface_id": TRAFFIC_LOG_DROP_INTERFACE_ID,
                    "hits": 20,
                    "rx_bytes": 0,
                    "tx_bytes": 4_000,
                },
                {
                    "ts": base_hour + 300,
                    "client_id": "cli_removed",
                    "site": "local.example",
                    "is_ip": False,
                    "direction_id": "local",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 2,
                    "rx_bytes": 2_000,
                    "tx_bytes": 1_000,
                },
            ]
        )

        # 1. Backward compatibility with single table_id and interface_id
        r_single_tbl = self._request(
            "GET",
            f"/api/traffic-log?hours=24&table_id={tbl_eu['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_single_tbl.status, 200)
        self.assertEqual([i["site"] for i in r_single_tbl.json()["items"]], ["eu.example"])

        r_single_tbl_none = self._request(
            "GET",
            "/api/traffic-log?hours=24&table_id=__none__",
            cookie=cookie,
        )
        self.assertEqual(r_single_tbl_none.status, 200)
        self.assertEqual(
            {i["site"] for i in r_single_tbl_none.json()["items"]},
            {"direct.example", "ads.example", "local.example"},
        )

        r_single_iface = self._request(
            "GET",
            f"/api/traffic-log?hours=24&interface_id={self.iface_online['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_single_iface.status, 200)
        self.assertEqual([i["site"] for i in r_single_iface.json()["items"]], ["eu.example"])

        r_single_iface_drop = self._request(
            "GET",
            "/api/traffic-log?hours=24&interface_id=__drop__",
            cookie=cookie,
        )
        self.assertEqual(r_single_iface_drop.status, 200)
        self.assertEqual([i["site"] for i in r_single_iface_drop.json()["items"]], ["ads.example"])

        # 2. Repeated query parameters for all 4 filters
        r_rep_tables = self._request(
            "GET",
            f"/api/traffic-log?hours=24&table_id=__none__&table_id={tbl_eu['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_rep_tables.status, 200)
        self.assertEqual(
            {i["site"] for i in r_rep_tables.json()["items"]},
            {"eu.example", "direct.example", "ads.example", "local.example"},
        )

        r_rep_ifaces = self._request(
            "GET",
            "/api/traffic-log?hours=24&interface_id=__direct__&interface_id=__drop__",
            cookie=cookie,
        )
        self.assertEqual(r_rep_ifaces.status, 200)
        self.assertEqual(
            {i["site"] for i in r_rep_ifaces.json()["items"]},
            {"direct.example", "ads.example", "local.example"},
        )

        r_rep_clients = self._request(
            "GET",
            f"/api/traffic-log?hours=24&client_id=cli_alice&client_id={CLIENT_OTHER_ID}",
            cookie=cookie,
        )
        self.assertEqual(r_rep_clients.status, 200)
        self.assertEqual(
            {i["site"] for i in r_rep_clients.json()["items"]},
            {"eu.example", "direct.example", "ads.example"},
        )

        r_rep_dirs = self._request(
            "GET",
            f"/api/traffic-log?hours=24&direction_id=direct&direction_id={route_eu['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_rep_dirs.status, 200)
        self.assertEqual(
            {i["site"] for i in r_rep_dirs.json()["items"]},
            {"eu.example", "direct.example"},
        )

        # 3. Comma-separated plural params (table_ids, interface_ids, client_ids, direction_ids)
        r_csv_params = self._request(
            "GET",
            (
                f"/api/traffic-log?hours=24"
                f"&table_ids=__none__,{tbl_eu['id']}"
                f"&interface_ids=__direct__,{self.iface_online['id']}"
            ),
            cookie=cookie,
        )
        self.assertEqual(r_csv_params.status, 200)
        b_csv_params = r_csv_params.json()
        self.assertEqual(b_csv_params["total_count"], 3)
        self.assertEqual(
            {i["site"] for i in b_csv_params["items"]},
            {"eu.example", "direct.example", "local.example"},
        )

        r_csv_clients_dirs = self._request(
            "GET",
            (
                f"/api/traffic-log?hours=24"
                f"&client_ids=cli_alice,cli_removed"
                f"&direction_ids={route_us['id']},local"
            ),
            cookie=cookie,
        )
        self.assertEqual(r_csv_clients_dirs.status, 200)
        self.assertEqual(
            {i["site"] for i in r_csv_clients_dirs.json()["items"]},
            {"us.example", "local.example"},
        )

        # Combining singular + plural forms merges both lists
        r_mixed = self._request(
            "GET",
            f"/api/traffic-log?hours=24&table_id={tbl_eu['id']}&table_ids={tbl_us['id']}",
            cookie=cookie,
        )
        self.assertEqual(r_mixed.status, 200)
        self.assertEqual(
            {i["site"] for i in r_mixed.json()["items"]},
            {"eu.example", "us.example"},
        )

        # 4. GET /api/traffic-log/export.csv with multiple table_id and interface_id
        csv_rep = self._request(
            "GET",
            (
                f"/api/traffic-log/export.csv?hours=24"
                f"&table_id=__none__&table_id={tbl_eu['id']}"
                f"&interface_id=__drop__&interface_id={self.iface_online['id']}"
                f"&sort_by=site&sort_dir=asc"
            ),
            cookie=cookie,
        )
        self.assertEqual(csv_rep.status, 200)
        self.assertTrue(csv_rep.body.startswith(b"\xef\xbb\xbf"))
        rows_rep = list(csv.reader(io.StringIO(csv_rep.body.decode("utf-8-sig"))))
        self.assertEqual(len(rows_rep), 3)  # header + 2 filtered rows
        self.assertEqual([row[2] for row in rows_rep[1:]], ["ads.example", "eu.example"])

        csv_plural = self._request(
            "GET",
            (
                f"/api/traffic-log/export.csv?hours=24"
                f"&table_ids={tbl_eu['id']},{tbl_us['id']}"
                f"&interface_ids={self.iface_online['id']},{self.iface_disabled['id']}"
                f"&sort_by=site&sort_dir=asc"
            ),
            cookie=cookie,
        )
        self.assertEqual(csv_plural.status, 200)
        rows_plural = list(csv.reader(io.StringIO(csv_plural.body.decode("utf-8-sig"))))
        self.assertEqual(len(rows_plural), 3)  # header + 2 filtered rows
        self.assertEqual([row[2] for row in rows_plural[1:]], ["eu.example", "us.example"])

    # ------------------------------------------------------------------
    # Sprint 20: ADR-009 entity toggle, non-destructive cascade & client admin
    # ------------------------------------------------------------------

    def test_tables_toggle_and_right_branch_cascade(self) -> None:
        _, cookie = self._login()
        self.health_monitor.run_once()

        # Enabled interface with no live peer -> OFFLINE (emergency Kill-Switch when table enabled)
        iface_offline, _ = self.store.create_interface(
            name="Offline Upstream",
            protocol="awg1",
            config=_sample_interface_config(
                address="10.9.60.2/32",
                endpoint_host="198.51.100.60",
                key_seed="M",
            ),
            enabled=True,
        )

        # Verify interface cascade fields in GET /api/interfaces
        iface_list = self._request("GET", "/api/interfaces", cookie=cookie).json()["interfaces"]
        ifaces_by_id = {item["id"]: item for item in iface_list}
        self.assertTrue(ifaces_by_id[self.iface_online["id"]]["effective_enabled"])
        self.assertFalse(ifaces_by_id[self.iface_online["id"]]["cascade_disabled"])
        self.assertEqual(ifaces_by_id[self.iface_online["id"]]["disabled_reasons"], [])
        self.assertFalse(ifaces_by_id[self.iface_disabled["id"]]["effective_enabled"])
        self.assertEqual(ifaces_by_id[self.iface_disabled["id"]]["disabled_reasons"], ["manual"])

        tbl_emerg_resp = self._request(
            "POST",
            "/api/tables",
            json_body={"name": "Emergency Table", "interface_ids": [iface_offline["id"]]},
            cookie=cookie,
        )
        self.assertEqual(tbl_emerg_resp.status, 201)
        tbl_emerg_id = tbl_emerg_resp.json()["table"]["id"]

        tbl_live_resp = self._request(
            "POST",
            "/api/tables",
            json_body={"name": "Live Table", "interface_ids": [self.iface_online["id"]]},
            cookie=cookie,
        )
        self.assertEqual(tbl_live_resp.status, 201)
        tbl_live_id = tbl_live_resp.json()["table"]["id"]

        route_emerg = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Route Emergency",
                "priority": 10,
                "action": "table",
                "table_id": tbl_emerg_id,
            },
            cookie=cookie,
        )
        self.assertEqual(route_emerg.status, 201)
        r_emerg_id = route_emerg.json()["route"]["id"]
        self.assertTrue(route_emerg.json()["route"]["effective_enabled"])
        self.assertFalse(route_emerg.json()["route"]["cascade_disabled"])
        self.assertEqual(route_emerg.json()["route"]["disabled_reasons"], [])

        route_live = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Route Live",
                "priority": 20,
                "action": "table",
                "table_id": tbl_live_id,
            },
            cookie=cookie,
        )
        self.assertEqual(route_live.status, 201)
        r_live_id = route_live.json()["route"]["id"]

        # Initially tbl_emerg has kill_switch_active=True (enabled, OFFLINE tunnel)
        tables_before = {
            t["id"]: t for t in self._request("GET", "/api/tables", cookie=cookie).json()["tables"]
        }
        self.assertTrue(tables_before[tbl_emerg_id]["kill_switch_active"])
        self.assertTrue(tables_before[tbl_emerg_id]["effective_enabled"])

        # PATCH /api/tables/{id}/toggle -> False: disables table, clears kill_switch_active, pauses route
        toggle_off = self._request(
            "PATCH",
            f"/api/tables/{tbl_emerg_id}/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(toggle_off.status, 200)
        off_body = toggle_off.json()
        self.assertFalse(off_body["table"]["enabled"])
        self.assertFalse(off_body["table"]["effective_enabled"])
        self.assertFalse(off_body["table"]["cascade_disabled"])
        self.assertEqual(off_body["table"]["disabled_reasons"], ["manual"])
        self.assertTrue(off_body["apply"]["ok"])

        tables_after_off = {
            t["id"]: t for t in self._request("GET", "/api/tables", cookie=cookie).json()["tables"]
        }
        self.assertFalse(tables_after_off[tbl_emerg_id]["enabled"])
        self.assertFalse(tables_after_off[tbl_emerg_id]["effective_enabled"])
        self.assertFalse(tables_after_off[tbl_emerg_id]["kill_switch_active"])
        self.assertEqual(tables_after_off[tbl_emerg_id]["disabled_reasons"], ["manual"])

        routes_after_off = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_after_off[r_emerg_id]["enabled"])
        self.assertFalse(routes_after_off[r_emerg_id]["effective_enabled"])
        self.assertTrue(routes_after_off[r_emerg_id]["cascade_disabled"])
        self.assertEqual(routes_after_off[r_emerg_id]["disabled_reasons"], ["table_disabled"])
        self.assertTrue(routes_after_off[r_live_id]["effective_enabled"])

        # PATCH /api/tables/{id}/toggle with empty body -> inverts False -> True and auto-restores route
        toggle_on = self._request(
            "PATCH",
            f"/api/tables/{tbl_emerg_id}/toggle",
            cookie=cookie,
        )
        self.assertEqual(toggle_on.status, 200)
        self.assertTrue(toggle_on.json()["table"]["enabled"])
        self.assertTrue(toggle_on.json()["table"]["effective_enabled"])
        self.assertEqual(toggle_on.json()["table"]["disabled_reasons"], [])

        routes_after_on = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_after_on[r_emerg_id]["effective_enabled"])
        self.assertFalse(routes_after_on[r_emerg_id]["cascade_disabled"])
        self.assertEqual(routes_after_on[r_emerg_id]["disabled_reasons"], [])

        # Turning off the tunnel cascades to tbl_live (no_enabled_interfaces) and route_live (table_disabled)
        iface_off = self._request(
            "PATCH",
            f"/api/interfaces/{self.iface_online['id']}/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(iface_off.status, 200)
        self.assertFalse(iface_off.json()["interface"]["effective_enabled"])
        self.assertEqual(iface_off.json()["interface"]["disabled_reasons"], ["manual"])

        tables_after_iface_off = {
            t["id"]: t for t in self._request("GET", "/api/tables", cookie=cookie).json()["tables"]
        }
        self.assertTrue(tables_after_iface_off[tbl_live_id]["cascade_disabled"])
        self.assertFalse(tables_after_iface_off[tbl_live_id]["effective_enabled"])
        self.assertFalse(tables_after_iface_off[tbl_live_id]["kill_switch_active"])
        self.assertEqual(
            tables_after_iface_off[tbl_live_id]["disabled_reasons"],
            ["no_enabled_interfaces"],
        )
        routes_after_iface_off = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_after_iface_off[r_live_id]["cascade_disabled"])
        self.assertEqual(routes_after_iface_off[r_live_id]["disabled_reasons"], ["table_disabled"])

        # Re-enable tunnel -> table and route recover automatically
        self.assertEqual(
            self._request(
                "PATCH",
                f"/api/interfaces/{self.iface_online['id']}/toggle",
                json_body={"enabled": True},
                cookie=cookie,
            ).status,
            200,
        )
        routes_recovered = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_recovered[r_live_id]["effective_enabled"])
        self.assertFalse(routes_recovered[r_live_id]["cascade_disabled"])

        # 404 on unknown table & 400 on non-bool enabled
        self.assertEqual(
            self._request("PATCH", "/api/tables/tbl_missing/toggle", cookie=cookie).status,
            404,
        )
        self.assertEqual(
            self._request(
                "PATCH",
                f"/api/tables/{tbl_live_id}/toggle",
                json_body={"enabled": "yes"},
                cookie=cookie,
            ).status,
            400,
        )

    def test_domain_groups_toggle_auto_flush_and_left_branch_cascade(self) -> None:
        _, cookie = self._login()

        # Create 2 domain groups and 2 dynamic ipsets (one single-group, one multi-group)
        self.assertEqual(
            self._request(
                "POST",
                "/api/domain-groups",
                json_body={
                    "id": "dg_alpha",
                    "name": "Alpha",
                    "manual_domains": ["alpha.example.com"],
                },
                cookie=cookie,
            ).status,
            201,
        )
        self.assertEqual(
            self._request(
                "POST",
                "/api/domain-groups",
                json_body={
                    "id": "dg_beta",
                    "name": "Beta",
                    "manual_domains": ["beta.example.com"],
                },
                cookie=cookie,
            ).status,
            201,
        )
        self.assertEqual(
            self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "dyn_alpha",
                    "name": "Dyn Alpha Only",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_alpha"],
                    "dynamic_ttl": 3600,
                },
                cookie=cookie,
            ).status,
            201,
        )
        self.assertEqual(
            self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "dyn_combo",
                    "name": "Dyn Combo",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_alpha", "dg_beta"],
                    "dynamic_ttl": 3600,
                },
                cookie=cookie,
            ).status,
            201,
        )

        # Enable DNS so dnsmasq config is generated and verified
        self.assertEqual(
            self._request("PUT", "/api/dns", json_body={"enabled": True}, cookie=cookie).status,
            200,
        )
        self.assertIn("alpha.example.com", self.runner.dnsmasq_conf)
        self.assertIn("beta.example.com", self.runner.dnsmasq_conf)

        r_alpha_resp = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Route Alpha",
                "priority": 10,
                "action": "direct",
                "ipset_ids": ["dyn_alpha"],
            },
            cookie=cookie,
        )
        self.assertEqual(r_alpha_resp.status, 201)
        r_alpha_id = r_alpha_resp.json()["route"]["id"]

        r_combo_resp = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Route Combo",
                "priority": 20,
                "action": "direct",
                "ipset_ids": ["dyn_combo"],
            },
            cookie=cookie,
        )
        self.assertEqual(r_combo_resp.status, 201)
        r_combo_id = r_combo_resp.json()["route"]["id"]

        # Simulate accumulated kernel entries in both dynamic ipsets
        self.runner.ipset_counts["mynet_dyn_alpha"] = 14
        self.runner.ipset_counts["mynet_dyn_combo"] = 9
        cmd_idx = len(self.runner.commands)

        # PATCH /api/domain-groups/dg_alpha/toggle -> False triggers auto-flush + apply + cascade pause
        off_resp = self._request(
            "PATCH",
            "/api/domain-groups/dg_alpha/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(off_resp.status, 200)
        off_data = off_resp.json()
        self.assertFalse(off_data["domain_group"]["enabled"])
        self.assertFalse(off_data["domain_group"]["effective_enabled"])
        self.assertFalse(off_data["domain_group"]["cascade_disabled"])
        self.assertEqual(off_data["domain_group"]["disabled_reasons"], ["manual"])
        self.assertEqual(set(off_data["flushed_ipset_ids"]), {"dyn_alpha", "dyn_combo"})
        self.assertTrue(off_data["apply"]["ok"])

        new_cmds = self.runner.commands[cmd_idx:]
        self.assertTrue(
            any(cmd[-3:] == ["ipset", "flush", "mynet_dyn_alpha"] for cmd in new_cmds),
            "Expected auto-flush of mynet_dyn_alpha on domain group disable",
        )
        self.assertTrue(
            any(cmd[-3:] == ["ipset", "flush", "mynet_dyn_combo"] for cmd in new_cmds),
            "Expected auto-flush of mynet_dyn_combo on domain group disable",
        )
        self.assertEqual(self.runner.ipset_counts["mynet_dyn_alpha"], 0)
        self.assertEqual(self.runner.ipset_counts["mynet_dyn_combo"], 0)

        # dnsmasq must drop alpha.example.com and keep beta.example.com
        self.assertNotIn("alpha.example.com", self.runner.dnsmasq_conf)
        self.assertIn("beta.example.com", self.runner.dnsmasq_conf)

        # Verify GET /api/domain-groups, GET /api/ipsets and GET /api/routes cascade states
        dg_map = {
            g["id"]: g
            for g in self._request("GET", "/api/domain-groups", cookie=cookie).json()["domain_groups"]
        }
        self.assertFalse(dg_map["dg_alpha"]["effective_enabled"])
        self.assertEqual(dg_map["dg_alpha"]["disabled_reasons"], ["manual"])
        self.assertTrue(dg_map["dg_beta"]["effective_enabled"])

        ipset_map = {
            s["id"]: s for s in self._request("GET", "/api/ipsets", cookie=cookie).json()["ipsets"]
        }
        self.assertTrue(ipset_map["dyn_alpha"]["enabled"])
        self.assertFalse(ipset_map["dyn_alpha"]["effective_enabled"])
        self.assertTrue(ipset_map["dyn_alpha"]["cascade_disabled"])
        self.assertEqual(
            ipset_map["dyn_alpha"]["disabled_reasons"],
            ["no_enabled_domain_groups"],
        )
        self.assertTrue(ipset_map["dyn_combo"]["effective_enabled"])
        self.assertFalse(ipset_map["dyn_combo"]["cascade_disabled"])

        route_map = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(route_map[r_alpha_id]["enabled"])
        self.assertFalse(route_map[r_alpha_id]["effective_enabled"])
        self.assertTrue(route_map[r_alpha_id]["cascade_disabled"])
        self.assertEqual(route_map[r_alpha_id]["disabled_reasons"], ["no_enabled_ipsets"])
        self.assertTrue(route_map[r_combo_id]["effective_enabled"])

        # DNS fallback status when Amnezia is unreachable still respects disabled domain groups
        self.runner.reachable = False
        try:
            dns_fallback = self._request("GET", "/api/dns", cookie=cookie)
            self.assertEqual(dns_fallback.status, 200)
            self.assertEqual(dns_fallback.json()["status"]["bound_domains_count"], 1)
            self.assertEqual(dns_fallback.json()["status"]["dynamic_ipsets_count"], 1)
        finally:
            self.runner.reachable = True

        # Re-enable dg_alpha via empty-body toggle -> no flush, auto-recovers dyn_alpha and route
        cmd_idx_on = len(self.runner.commands)
        on_resp = self._request(
            "PATCH",
            "/api/domain-groups/dg_alpha/toggle",
            cookie=cookie,
        )
        self.assertEqual(on_resp.status, 200)
        on_data = on_resp.json()
        self.assertTrue(on_data["domain_group"]["enabled"])
        self.assertTrue(on_data["domain_group"]["effective_enabled"])
        self.assertEqual(on_data["flushed_ipset_ids"], [])
        self.assertFalse(
            any(
                "ipset" in cmd and "flush" in cmd
                for cmd in self.runner.commands[cmd_idx_on:]
            ),
            "Enabling a domain group must not flush dynamic ipsets",
        )
        self.assertIn("alpha.example.com", self.runner.dnsmasq_conf)

        ipsets_rec = {
            s["id"]: s for s in self._request("GET", "/api/ipsets", cookie=cookie).json()["ipsets"]
        }
        self.assertTrue(ipsets_rec["dyn_alpha"]["effective_enabled"])
        self.assertFalse(ipsets_rec["dyn_alpha"]["cascade_disabled"])
        self.assertEqual(ipsets_rec["dyn_alpha"]["disabled_reasons"], [])

        routes_rec = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_rec[r_alpha_id]["effective_enabled"])
        self.assertFalse(routes_rec[r_alpha_id]["cascade_disabled"])
        self.assertEqual(routes_rec[r_alpha_id]["disabled_reasons"], [])

        # 404 & 400 validation
        self.assertEqual(
            self._request("PATCH", "/api/domain-groups/dg_missing/toggle", cookie=cookie).status,
            404,
        )
        self.assertEqual(
            self._request(
                "PATCH",
                "/api/domain-groups/dg_alpha/toggle",
                json_body={"enabled": 123},
                cookie=cookie,
            ).status,
            400,
        )

    def test_ipsets_toggle_static_and_dynamic_with_auto_flush_and_route_cascade(self) -> None:
        _, cookie = self._login()

        self.assertEqual(
            self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "st_list",
                    "name": "Static List",
                    "mode": "static",
                    "manual_entries": ["203.0.113.10/32"],
                },
                cookie=cookie,
            ).status,
            201,
        )
        self.assertEqual(
            self._request(
                "POST",
                "/api/domain-groups",
                json_body={"id": "dg_dyn", "name": "Dyn DG", "manual_domains": ["svc.example"]},
                cookie=cookie,
            ).status,
            201,
        )
        self.assertEqual(
            self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "dy_list",
                    "name": "Dynamic List",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_dyn"],
                    "dynamic_ttl": 3600,
                },
                cookie=cookie,
            ).status,
            201,
        )

        r_st = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Static Route",
                "priority": 10,
                "action": "direct",
                "ipset_ids": ["st_list"],
            },
            cookie=cookie,
        ).json()["route"]["id"]
        r_dy = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Dynamic Route",
                "priority": 20,
                "action": "direct",
                "ipset_ids": ["dy_list"],
            },
            cookie=cookie,
        ).json()["route"]["id"]
        r_both = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "Both Route",
                "priority": 30,
                "action": "direct",
                "ipset_ids": ["st_list", "dy_list"],
            },
            cookie=cookie,
        ).json()["route"]["id"]
        r_all = self._request(
            "POST",
            "/api/routes",
            json_body={
                "name": "All IPv4 Route",
                "priority": 40,
                "action": "direct",
                "ipset_ids": [],
            },
            cookie=cookie,
        ).json()["route"]["id"]

        # 1. Disable static ipset -> no kernel flush, pauses r_st only
        cmd_idx_st = len(self.runner.commands)
        st_off = self._request(
            "PATCH",
            "/api/ipsets/st_list/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(st_off.status, 200)
        st_off_data = st_off.json()
        self.assertFalse(st_off_data["ipset"]["enabled"])
        self.assertFalse(st_off_data["ipset"]["effective_enabled"])
        self.assertFalse(st_off_data["ipset"]["cascade_disabled"])
        self.assertEqual(st_off_data["ipset"]["disabled_reasons"], ["manual"])
        self.assertTrue(st_off_data["apply"]["ok"])
        self.assertFalse(
            any(
                cmd[-3:] == ["ipset", "flush", "mynet_st_list"]
                for cmd in self.runner.commands[cmd_idx_st:]
            )
        )

        routes_1 = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_1[r_st]["cascade_disabled"])
        self.assertEqual(routes_1[r_st]["disabled_reasons"], ["no_enabled_ipsets"])
        self.assertTrue(routes_1[r_dy]["effective_enabled"])
        self.assertTrue(routes_1[r_both]["effective_enabled"])
        self.assertTrue(routes_1[r_all]["effective_enabled"])

        # 2. Disable dynamic ipset -> runs auto-flush mynet_dy_list, pauses r_dy AND r_both
        self.runner.ipset_counts["mynet_dy_list"] = 11
        cmd_idx_dy = len(self.runner.commands)
        dy_off = self._request(
            "PATCH",
            "/api/ipsets/dy_list/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(dy_off.status, 200)
        self.assertFalse(dy_off.json()["ipset"]["enabled"])
        self.assertFalse(dy_off.json()["ipset"]["effective_enabled"])
        self.assertEqual(dy_off.json()["ipset"]["disabled_reasons"], ["manual"])
        self.assertTrue(
            any(
                cmd[-3:] == ["ipset", "flush", "mynet_dy_list"]
                for cmd in self.runner.commands[cmd_idx_dy:]
            ),
            "Expected auto-flush of mynet_dy_list on dynamic ipset disable",
        )
        self.assertEqual(self.runner.ipset_counts["mynet_dy_list"], 0)

        routes_2 = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_2[r_st]["cascade_disabled"])
        self.assertTrue(routes_2[r_dy]["cascade_disabled"])
        self.assertTrue(routes_2[r_both]["cascade_disabled"])
        self.assertEqual(routes_2[r_both]["disabled_reasons"], ["no_enabled_ipsets"])
        # Empty ipset_ids route ("All IPv4") is unaffected
        self.assertTrue(routes_2[r_all]["effective_enabled"])

        # 3. Re-enable dynamic ipset via empty body -> restores r_dy and r_both, no flush
        cmd_idx_re = len(self.runner.commands)
        dy_on = self._request("PATCH", "/api/ipsets/dy_list/toggle", cookie=cookie)
        self.assertEqual(dy_on.status, 200)
        self.assertTrue(dy_on.json()["ipset"]["enabled"])
        self.assertTrue(dy_on.json()["ipset"]["effective_enabled"])
        self.assertFalse(
            any(
                "ipset" in cmd and "flush" in cmd
                for cmd in self.runner.commands[cmd_idx_re:]
            )
        )
        routes_3 = {
            r["id"]: r for r in self._request("GET", "/api/routes", cookie=cookie).json()["routes"]
        }
        self.assertTrue(routes_3[r_st]["cascade_disabled"])
        self.assertTrue(routes_3[r_dy]["effective_enabled"])
        self.assertTrue(routes_3[r_both]["effective_enabled"])

        # 404 & 400 validation
        self.assertEqual(
            self._request("PATCH", "/api/ipsets/no_such_set/toggle", cookie=cookie).status,
            404,
        )
        self.assertEqual(
            self._request(
                "PATCH",
                "/api/ipsets/st_list/toggle",
                json_body={"enabled": "no"},
                cookie=cookie,
            ).status,
            400,
        )

    def test_post_put_optional_enabled_for_tables_domain_groups_and_ipsets(self) -> None:
        _, cookie = self._login()

        # 1. Tables POST/PUT with optional enabled
        tbl_post = self._request(
            "POST",
            "/api/tables",
            json_body={
                "name": "Disabled On Create",
                "interface_ids": [self.iface_online["id"]],
                "enabled": False,
            },
            cookie=cookie,
        )
        self.assertEqual(tbl_post.status, 201)
        tbl_id = tbl_post.json()["table"]["id"]
        self.assertFalse(tbl_post.json()["table"]["enabled"])
        self.assertFalse(tbl_post.json()["table"]["effective_enabled"])
        self.assertEqual(tbl_post.json()["table"]["disabled_reasons"], ["manual"])

        # PUT omitting enabled preserves enabled=False
        tbl_put_keep = self._request(
            "PUT",
            f"/api/tables/{tbl_id}",
            json_body={"name": "Still Disabled"},
            cookie=cookie,
        )
        self.assertEqual(tbl_put_keep.status, 200)
        self.assertFalse(tbl_put_keep.json()["table"]["enabled"])
        self.assertFalse(tbl_put_keep.json()["table"]["effective_enabled"])

        # PUT with enabled=True enables table
        tbl_put_on = self._request(
            "PUT",
            f"/api/tables/{tbl_id}",
            json_body={"enabled": True},
            cookie=cookie,
        )
        self.assertEqual(tbl_put_on.status, 200)
        self.assertTrue(tbl_put_on.json()["table"]["enabled"])
        self.assertTrue(tbl_put_on.json()["table"]["effective_enabled"])

        # 2. Domain groups POST/PUT with optional enabled + auto-flush on PUT enabled True -> False
        dg_fetch_calls: list[str] = []
        orig_dg_fetcher = self.domain_group_manager._fetcher

        def tracking_dg_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            dg_fetch_calls.append(url)
            return orig_dg_fetcher(url, timeout, max_bytes)

        self.domain_group_manager._fetcher = tracking_dg_fetcher

        # POST with enabled=False skips URL fetch and dnsmasq restart
        dg_post = self._request(
            "POST",
            "/api/domain-groups",
            json_body={
                "id": "dg_opt",
                "name": "Disabled DG",
                "urls": ["https://example.invalid/domains.txt"],
                "manual_domains": ["opt.example"],
                "enabled": False,
            },
            cookie=cookie,
        )
        self.assertEqual(dg_post.status, 201)
        self.assertFalse(dg_post.json()["domain_group"]["enabled"])
        self.assertFalse(dg_post.json()["domain_group"]["effective_enabled"])
        self.assertEqual(dg_post.json()["domain_group"]["disabled_reasons"], ["manual"])
        self.assertEqual(dg_fetch_calls, [])

        # PUT omitting enabled keeps enabled=False and skips URL fetch / apply
        dg_put_keep = self._request(
            "PUT",
            "/api/domain-groups/dg_opt",
            json_body={"name": "Still Disabled DG"},
            cookie=cookie,
        )
        self.assertEqual(dg_put_keep.status, 200)
        self.assertFalse(dg_put_keep.json()["domain_group"]["enabled"])
        self.assertNotIn("apply", dg_put_keep.json())
        self.assertEqual(dg_fetch_calls, [])

        # PUT with enabled=True fetches URLs and runs apply
        dg_put_on = self._request(
            "PUT",
            "/api/domain-groups/dg_opt",
            json_body={"enabled": True},
            cookie=cookie,
        )
        self.assertEqual(dg_put_on.status, 200)
        self.assertTrue(dg_put_on.json()["domain_group"]["enabled"])
        self.assertTrue(dg_put_on.json()["domain_group"]["effective_enabled"])
        self.assertEqual(len(dg_fetch_calls), 1)
        self.assertTrue(dg_put_on.json()["apply"]["ok"])
        self.assertEqual(dg_put_on.json()["flushed_ipset_ids"], [])

        # Attach dynamic ipset and disable via PUT enabled=False -> auto-flushes dynamic ipset
        self.assertEqual(
            self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "dyn_via_put",
                    "name": "Dyn Put",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_opt"],
                    "dynamic_ttl": 3600,
                },
                cookie=cookie,
            ).status,
            201,
        )
        self.runner.ipset_counts["mynet_dyn_via_put"] = 6
        cmd_idx_dg_put = len(self.runner.commands)
        dg_put_off = self._request(
            "PUT",
            "/api/domain-groups/dg_opt",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(dg_put_off.status, 200)
        self.assertFalse(dg_put_off.json()["domain_group"]["enabled"])
        self.assertEqual(dg_put_off.json()["flushed_ipset_ids"], ["dyn_via_put"])
        self.assertTrue(dg_put_off.json()["apply"]["ok"])
        self.assertTrue(
            any(
                cmd[-3:] == ["ipset", "flush", "mynet_dyn_via_put"]
                for cmd in self.runner.commands[cmd_idx_dg_put:]
            )
        )
        self.assertEqual(self.runner.ipset_counts["mynet_dyn_via_put"], 0)

        # 3. Ipsets POST/PUT with optional enabled (static & dynamic)
        with (
            mock.patch.object(
                self.apply_engine,
                "apply",
                wraps=self.apply_engine.apply,
            ) as apply_spy,
            mock.patch.object(
                self.ipset_manager,
                "sync_ipset",
                wraps=self.ipset_manager.sync_ipset,
            ) as sync_spy,
        ):
            st_post_off = self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "st_disabled",
                    "name": "Disabled Static",
                    "mode": "static",
                    "manual_entries": ["192.0.2.55/32"],
                    "enabled": False,
                },
                cookie=cookie,
            )
            self.assertEqual(st_post_off.status, 201)
            self.assertFalse(st_post_off.json()["ipset"]["enabled"])
            self.assertFalse(st_post_off.json()["ipset"]["effective_enabled"])
            self.assertEqual(st_post_off.json()["ipset"]["disabled_reasons"], ["manual"])
            self.assertNotIn("apply", st_post_off.json())

            # Dynamic ipset created with enabled=False also skips apply
            dy_post_off = self._request(
                "POST",
                "/api/ipsets",
                json_body={
                    "id": "dy_disabled",
                    "name": "Disabled Dynamic",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_opt"],
                    "dynamic_ttl": 3600,
                    "enabled": False,
                },
                cookie=cookie,
            )
            self.assertEqual(dy_post_off.status, 201)
            self.assertFalse(dy_post_off.json()["ipset"]["enabled"])
            self.assertNotIn("apply", dy_post_off.json())

            # PUT static disabled ipset omitting enabled stays disabled without sync/apply
            st_put_keep = self._request(
                "PUT",
                "/api/ipsets/st_disabled",
                json_body={"name": "Still Disabled Static"},
                cookie=cookie,
            )
            self.assertEqual(st_put_keep.status, 200)
            self.assertFalse(st_put_keep.json()["ipset"]["enabled"])
            self.assertNotIn("apply", st_put_keep.json())

            self.assertEqual(apply_spy.call_count, 0)
            self.assertEqual(sync_spy.call_count, 0)

        # PUT static disabled ipset with enabled=True runs apply and enables it
        st_put_on = self._request(
            "PUT",
            "/api/ipsets/st_disabled",
            json_body={"enabled": True},
            cookie=cookie,
        )
        self.assertEqual(st_put_on.status, 200)
        self.assertTrue(st_put_on.json()["ipset"]["enabled"])
        self.assertTrue(st_put_on.json()["ipset"]["effective_enabled"])
        self.assertTrue(st_put_on.json()["apply"]["ok"])

        # PUT dynamic enabled ipset with enabled=False triggers auto-flush + apply
        self.runner.ipset_counts["mynet_dyn_via_put"] = 4
        cmd_idx_dy_put = len(self.runner.commands)
        dy_put_off = self._request(
            "PUT",
            "/api/ipsets/dyn_via_put",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(dy_put_off.status, 200)
        self.assertFalse(dy_put_off.json()["ipset"]["enabled"])
        self.assertTrue(dy_put_off.json()["apply"]["ok"])
        self.assertTrue(
            any(
                cmd[-3:] == ["ipset", "flush", "mynet_dyn_via_put"]
                for cmd in self.runner.commands[cmd_idx_dy_put:]
            )
        )
        self.assertEqual(self.runner.ipset_counts["mynet_dyn_via_put"], 0)

    def test_clients_admin_role_and_toggle_safeguards(self) -> None:
        _, cookie = self._login()

        # Sync clients so we have 2 live clients (cli_alice + Laptop Bob) and 1 removed (cli_removed)
        sync_resp = self._request("POST", "/api/clients/sync", cookie=cookie)
        self.assertEqual(sync_resp.status, 200)
        sync_body = sync_resp.json()
        self.assertIsNone(sync_body["admin_client_id"])
        bob_client = next(c for c in sync_body["clients"] if c["name"] == "Laptop Bob")
        bob_id = bob_client["id"]

        # GET /api/clients exposes admin_client_id=None and enabled/is_admin flags
        list_init = self._request("GET", "/api/clients", cookie=cookie)
        self.assertEqual(list_init.status, 200)
        self.assertIsNone(list_init.json()["admin_client_id"])
        clients_init = {c["id"]: c for c in list_init.json()["clients"]}
        self.assertTrue(clients_init["cli_alice"]["enabled"])
        self.assertFalse(clients_init["cli_alice"]["is_admin"])

        # 1. Disabling any client without an active admin -> 409 ADMIN_NOT_ASSIGNED
        no_admin_resp = self._request(
            "PATCH",
            f"/api/clients/{bob_id}/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(no_admin_resp.status, 409)
        self.assertEqual(no_admin_resp.json()["code"], "ADMIN_NOT_ASSIGNED")

        # 2. Invalid PATCH /api/clients/{id}/admin payload -> 400 VALIDATION_ERROR
        for bad_body in ({}, {"is_admin": "true"}, {"is_admin": 1}, {"is_admin": None}):
            with self.subTest(bad_body=bad_body):
                bad_admin = self._request(
                    "PATCH",
                    "/api/clients/cli_alice/admin",
                    json_body=bad_body,
                    cookie=cookie,
                )
                self.assertEqual(bad_admin.status, 400)
                self.assertEqual(bad_admin.json()["code"], "VALIDATION_ERROR")

        # 3. Assigning removed client as admin -> 400 INVALID_ADMIN_CLIENT
        removed_admin = self._request(
            "PATCH",
            "/api/clients/cli_removed/admin",
            json_body={"is_admin": True},
            cookie=cookie,
        )
        self.assertEqual(removed_admin.status, 400)
        self.assertEqual(removed_admin.json()["code"], "INVALID_ADMIN_CLIENT")

        # 4. Assigning cli_alice as admin -> 200 OK, NO apply() / apply_routing_only() called
        with (
            mock.patch.object(
                self.apply_engine,
                "apply",
                wraps=self.apply_engine.apply,
            ) as spy_apply,
            mock.patch.object(
                self.apply_engine,
                "apply_routing_only",
                wraps=self.apply_engine.apply_routing_only,
            ) as spy_routing_only,
        ):
            set_alice_admin = self._request(
                "PATCH",
                "/api/clients/cli_alice/admin",
                json_body={"is_admin": True},
                cookie=cookie,
            )
            self.assertEqual(set_alice_admin.status, 200)
            body_admin = set_alice_admin.json()
            self.assertTrue(body_admin["client"]["is_admin"])
            self.assertEqual(body_admin["admin_client_id"], "cli_alice")
            self.assertNotIn("apply", body_admin)
            spy_apply.assert_not_called()
            spy_routing_only.assert_not_called()

        # GET /api/clients reflects admin_client_id
        self.assertEqual(
            self._request("GET", "/api/clients", cookie=cookie).json()["admin_client_id"],
            "cli_alice",
        )

        # 5. Disabling the admin client itself -> 409 CANNOT_DISABLE_ADMIN
        disable_admin = self._request(
            "PATCH",
            "/api/clients/cli_alice/toggle",
            json_body={"enabled": False},
            cookie=cookie,
        )
        self.assertEqual(disable_admin.status, 409)
        self.assertEqual(disable_admin.json()["code"], "CANNOT_DISABLE_ADMIN")

        # 6. Disabling non-admin client bob_id -> 200 OK + calls apply_routing_only()
        with mock.patch.object(
            self.apply_engine,
            "apply_routing_only",
            wraps=self.apply_engine.apply_routing_only,
        ) as spy_routing_only:
            disable_bob = self._request(
                "PATCH",
                f"/api/clients/{bob_id}/toggle",
                json_body={"enabled": False},
                cookie=cookie,
            )
            self.assertEqual(disable_bob.status, 200)
            bob_off_body = disable_bob.json()
            self.assertFalse(bob_off_body["client"]["enabled"])
            self.assertEqual(bob_off_body["admin_client_id"], "cli_alice")
            self.assertTrue(bob_off_body["apply"]["ok"])
            spy_routing_only.assert_called_once()

        # Dashboard reflects disabled=1
        dash_disabled = self._request("GET", "/api/dashboard", cookie=cookie)
        self.assertEqual(dash_disabled.status, 200)
        self.assertEqual(dash_disabled.json()["clients"]["disabled"], 1)

        # 7. Assigning a disabled client as admin -> 400 INVALID_ADMIN_CLIENT
        bob_as_admin = self._request(
            "PATCH",
            f"/api/clients/{bob_id}/admin",
            json_body={"is_admin": True},
            cookie=cookie,
        )
        self.assertEqual(bob_as_admin.status, 400)
        self.assertEqual(bob_as_admin.json()["code"], "INVALID_ADMIN_CLIENT")

        # 8. Revoking admin while another client is disabled -> 409 ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED
        revoke_while_disabled = self._request(
            "PATCH",
            "/api/clients/cli_alice/admin",
            json_body={"is_admin": False},
            cookie=cookie,
        )
        self.assertEqual(revoke_while_disabled.status, 409)
        self.assertEqual(
            revoke_while_disabled.json()["code"],
            "ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED",
        )

        # Sync preserves admin_client_id and disabled state
        sync_after = self._request("POST", "/api/clients/sync", cookie=cookie)
        self.assertEqual(sync_after.status, 200)
        self.assertEqual(sync_after.json()["admin_client_id"], "cli_alice")
        synced_by_id = {c["id"]: c for c in sync_after.json()["clients"]}
        self.assertFalse(synced_by_id[bob_id]["enabled"])
        self.assertTrue(synced_by_id["cli_alice"]["is_admin"])

        # 9. Re-enabling bob_id with empty body (invert False -> True)
        enable_bob = self._request(
            "PATCH",
            f"/api/clients/{bob_id}/toggle",
            cookie=cookie,
        )
        self.assertEqual(enable_bob.status, 200)
        self.assertTrue(enable_bob.json()["client"]["enabled"])
        self.assertEqual(enable_bob.json()["admin_client_id"], "cli_alice")
        self.assertEqual(
            self._request("GET", "/api/dashboard", cookie=cookie).json()["clients"]["disabled"],
            0,
        )

        # 10. Transfer admin role to bob_id, then revoke it cleanly
        transfer_admin = self._request(
            "PATCH",
            f"/api/clients/{bob_id}/admin",
            json_body={"is_admin": True},
            cookie=cookie,
        )
        self.assertEqual(transfer_admin.status, 200)
        self.assertEqual(transfer_admin.json()["admin_client_id"], bob_id)
        clients_after_transfer = {
            c["id"]: c for c in self._request("GET", "/api/clients", cookie=cookie).json()["clients"]
        }
        self.assertFalse(clients_after_transfer["cli_alice"]["is_admin"])
        self.assertTrue(clients_after_transfer[bob_id]["is_admin"])

        revoke_ok = self._request(
            "PATCH",
            f"/api/clients/{bob_id}/admin",
            json_body={"is_admin": False},
            cookie=cookie,
        )
        self.assertEqual(revoke_ok.status, 200)
        self.assertFalse(revoke_ok.json()["client"]["is_admin"])
        self.assertIsNone(revoke_ok.json()["admin_client_id"])

        # 404 on unknown client for /toggle and /admin
        self.assertEqual(
            self._request("PATCH", "/api/clients/cli_missing/toggle", cookie=cookie).status,
            404,
        )
        self.assertEqual(
            self._request(
                "PATCH",
                "/api/clients/cli_missing/admin",
                json_body={"is_admin": True},
                cookie=cookie,
            ).status,
            404,
        )


if __name__ == "__main__":
    unittest.main()
