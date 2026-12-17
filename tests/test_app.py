"""End-to-end integration tests for `MyNetApp`, `AppPaths`, and `python -m mynet` CLI."""

from __future__ import annotations

import base64
from collections.abc import Sequence
import contextlib
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import queue
import sqlite3
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

from mynet.__main__ import _build_arg_parser, main as cli_main
from mynet.app import AppPaths, MyNetApp
from mynet.constants import DEFAULT_HOST_SYS_NET_ROOT
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.env import EnvConfig
from mynet.metrics_db import MetricsDB
from mynet.traffic_log import ConntrackEvent, DnsLogEvent, RoutingLookupContext, TrafficLogCollector


def _valid_awg_key(seed_char: str) -> str:
    return base64.b64encode(bytes([ord(seed_char)]) * 32).decode("ascii")


def _sample_interface_payload(
    name: str = "Upstream DE",
    address: str = "10.9.0.2/32",
    endpoint_host: str = "198.51.100.10",
) -> dict[str, Any]:
    return {
        "name": name,
        "enabled": True,
        "protocol": "awg2",
        "ping_target": "1.1.1.1",
        "config": {
            "address": address,
            "private_key": _valid_awg_key("A"),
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
        },
    }


def _make_fake_proc(root: Path) -> Path:
    proc_dir = root / "fake_proc"
    proc_dir.mkdir(parents=True, exist_ok=True)
    (proc_dir / "loadavg").write_text("0.25 0.30 0.20 1/120 4242\n", encoding="utf-8")
    (proc_dir / "meminfo").write_text(
        "MemTotal:        2048000 kB\n"
        "MemFree:          512000 kB\n"
        "MemAvailable:    1024000 kB\n",
        encoding="utf-8",
    )
    return proc_dir


class _BlockingLineStream:
    """Queue-backed line stream simulating a live `docker events` stdout pipe."""

    def __init__(self, initial_lines: Sequence[str] = ()) -> None:
        self._queue: queue.Queue[str | None] = queue.Queue()
        for line in initial_lines:
            self._queue.put(line)
        self.closed: bool = False

    def push(self, line: str) -> None:
        self._queue.put(line)

    def push_eof(self) -> None:
        self._queue.put(None)

    def readline(self) -> str:
        if self.closed:
            return ""
        item = self._queue.get()
        if item is None:
            return ""
        return item

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._queue.put(None)


class _FakeEventsProcess:
    """Mock `subprocess.Popen` for streaming `docker events` lines."""

    def __init__(self, initial_lines: Sequence[str] = ()) -> None:
        self.stdout = _BlockingLineStream(initial_lines)
        self.stderr = io.StringIO("")
        self.terminated: bool = False
        self.killed: bool = False
        self._returncode: int | None = None

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        self._returncode = -15
        self.stdout.close()

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9
        self.stdout.close()

    def wait(self, timeout: float | None = None) -> int:
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


class _BlockingBinaryStream:
    """Event-backed binary stream simulating a live pcap stdout pipe."""

    def __init__(self) -> None:
        self._closed = threading.Event()

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def read(self, size: int = -1) -> bytes:
        self._closed.wait(timeout=5.0)
        return b""

    def close(self) -> None:
        self._closed.set()


class _FakeBinaryProcess:
    """Mock binary `subprocess.Popen` for SNI tcpdump streams."""

    def __init__(self) -> None:
        self.stdout = _BlockingBinaryStream()
        self.stderr = io.BytesIO(b"")
        self.terminated: bool = False
        self.killed: bool = False
        self._returncode: int | None = None

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        self._returncode = -15
        self.stdout.close()

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9
        self.stdout.close()

    def wait(self, timeout: float | None = None) -> int:
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


class _MockDockerRunner:
    """Deterministic fake Docker/Amnezia command runner for full MyNetApp tests."""

    def __init__(
        self,
        *,
        amnezia_running: bool = True,
        container_name: str = "amnezia-awg2",
    ) -> None:
        self.amnezia_running: bool = amnezia_running
        self.container_name: str = container_name
        self.now_ts: int = int(time.time())
        self.tunnel_pubkey: str = _valid_awg_key("P")
        self.client1_pubkey: str = _valid_awg_key("1")
        self.client2_pubkey: str = _valid_awg_key("2")
        self.created_ifaces: set[str] = set()
        self.commands: list[list[str]] = []
        self._lock = threading.Lock()

        self.clients_table_json = json.dumps(
            [
                {
                    "clientId": self.client1_pubkey,
                    "userData": {"clientName": "Alice Phone"},
                },
                {
                    "clientId": self.client2_pubkey,
                    "userData": {"clientName": "Bob Laptop"},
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
            f"PublicKey = {self.client2_pubkey}\n"
            "AllowedIPs = 10.8.1.3/32\n"
        )

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        with self._lock:
            self.commands.append(cmd_list)
            running = self.amnezia_running

        if cmd_list[:2] == ["docker", "ps"]:
            if running:
                return CommandResult(0, f"{self.container_name}\nmynet\n", "")
            return CommandResult(0, "mynet\n", "")

        if cmd_list[:2] == ["docker", "inspect"]:
            target = cmd_list[2]
            if target == self.container_name and running:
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
            return CommandResult(1, "", f"Error: No such object: {target}")

        if cmd_list[:2] == ["docker", "exec"]:
            if not running:
                return CommandResult(1, "", f"Error: container {self.container_name} is not running")
            inner = cmd_list[4:] if len(cmd_list) > 2 and cmd_list[2] == "-i" else cmd_list[3:]
            return self._handle_exec(inner, input_text=input_text)

        return CommandResult(0, "", "")

    def _handle_exec(
        self,
        inner: list[str],
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        if not inner or inner == ["true"]:
            return CommandResult(0, "", "")

        if inner[:2] == ["ls", "-1"]:
            if inner[2] == "/opt/amnezia/awg2":
                return CommandResult(0, "awg0.conf\nclientsTable\n", "")
            return CommandResult(1, "", "No such file or directory")

        if inner == ["awg", "show", "interfaces"]:
            with self._lock:
                extra = " ".join(sorted(self.created_ifaces))
            out = f"awg0 {extra}".strip() + "\n"
            return CommandResult(0, out, "")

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
                f"{self.client2_pubkey}\t(none)\t(none)\t10.8.1.3/32\t0\t0\t0\t25\n",
                "",
            )

        if inner == ["awg", "show", "all", "dump"]:
            hs = self.now_ts - 10
            lines = [
                "awg0\tpriv\tpub\t51820\toff",
                f"awg0\t{self.client1_pubkey}\t(none)\t198.51.100.55:41234\t10.8.1.2/32\t{hs}\t50000\t120000\t25",
            ]
            with self._lock:
                ifaces = sorted(self.created_ifaces)
            for iface in ifaces:
                lines.append(f"{iface}\tpriv\tpub\t51821\toff")
                lines.append(
                    f"{iface}\t{self.tunnel_pubkey}\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t{hs}\t250000\t90000\t25"
                )
            return CommandResult(0, "\n".join(lines) + "\n", "")

        if inner[:2] == ["sh", "-c"] and "command -v ipset" in inner[2]:
            return CommandResult(0, "", "")

        if inner[:2] == ["sh", "-c"] and "nf_conntrack_count" in inner[2]:
            return CommandResult(0, "128\n65536\n", "")

        if inner[:2] == ["sh", "-c"] and "amneziawg-go" in inner[2]:
            for token in inner[2].split():
                cleaned = token.strip("'\"")
                if cleaned.startswith("mynet") and cleaned[5:].isdigit():
                    with self._lock:
                        self.created_ifaces.add(cleaned)
            return CommandResult(0, "", "")

        if inner[:3] == ["ip", "-o", "link"] or inner[:2] == ["ip", "link"]:
            if "show" in inner:
                with self._lock:
                    ifaces = sorted(self.created_ifaces)
                if len(inner) >= 4 and inner[-2] == "dev":
                    target_dev = inner[-1]
                    if target_dev in ("lo", "eth0", "awg0") or target_dev in ifaces:
                        return CommandResult(0, f"10: {target_dev}: <POINTOPOINT,UP> mtu 1280\n", "")
                    return CommandResult(1, "", f"Device \"{target_dev}\" does not exist.")
                lines = [
                    "1: lo: <LOOPBACK,UP> mtu 65536",
                    "2: eth0: <BROADCAST,UP> mtu 1500",
                    "3: awg0: <POINTOPOINT,UP> mtu 1280",
                ]
                for idx, iface in enumerate(ifaces, start=10):
                    lines.append(f"{idx}: {iface}: <POINTOPOINT,UP> mtu 1280")
                return CommandResult(0, "\n".join(lines) + "\n", "")
            return CommandResult(0, "", "")

        if inner[:3] == ["ip", "-4", "route"] and "default" in inner:
            return CommandResult(0, "default via 172.29.172.1 dev eth0\n", "")

        if inner == ["ip", "-4", "rule", "show"]:
            return CommandResult(
                0,
                "0:\tfrom all lookup local\n"
                "32766:\tfrom all lookup main\n"
                "32767:\tfrom all lookup default\n",
                "",
            )

        if inner[0] == "ping":
            return CommandResult(
                0,
                "3 packets transmitted, 3 packets received, 0% packet loss\n"
                "round-trip min/avg/max = 14.2/16.5/18.9 ms\n",
                "",
            )

        if inner[:2] == ["ipset", "list"]:
            return CommandResult(0, "", "")

        if inner[0] == "iptables":
            if "-L" in inner and "MYNET_STATS" in inner:
                return CommandResult(
                    0,
                    "Chain MYNET_STATS (1 references)\n"
                    "    pkts      bytes target     prot opt in     out     source               destination\n",
                    "",
                )
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    cookie: str | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    conn = HTTPConnection("127.0.0.1", port, timeout=5.0)
    headers: dict[str, str] = {}
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))
    if cookie is not None:
        headers["Cookie"] = cookie

    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        parsed = json.loads(raw) if raw.strip() else {}
        return resp.status, resp_headers, parsed
    finally:
        conn.close()


class TestMyNetAppIntegration(unittest.TestCase):
    """End-to-end tests for MyNetApp orchestration, HTTP server, watchers, and shutdown."""

    def test_full_startup_http_auth_dashboard_status_and_graceful_shutdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            paths.initial_password_path.write_text("admin-secret-42\n", encoding="utf-8")
            proc_root = _make_fake_proc(base)

            runner = _MockDockerRunner(amnezia_running=True)
            docker = AmneziaDockerClient(runner=runner)
            fake_events_proc = _FakeEventsProcess()
            env = EnvConfig(healthcheck_interval=60, ipset_update_interval=3600)

            app = MyNetApp(
                env=env,
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                events_process_factory=lambda _cmd: fake_events_proc,
                proc_root=proc_root,
                enable_watchers=True,
                enable_healthcheck=True,
            )

            # Shared RLock invariant and DomainGroupManager / DnsManager wiring across components
            self.assertEqual(paths.domain_groups_dir, base / "data" / "domain_groups")
            self.assertIs(app.store.lock, app.apply_engine.lock)
            self.assertIs(app.store.lock, app.ipset_manager._lock)
            self.assertIs(app.store.lock, app.domain_group_manager._lock)
            self.assertEqual(app.domain_group_manager.groups_dir, paths.domain_groups_dir)
            self.assertIs(app.apply_engine.domain_group_manager, app.domain_group_manager)
            self.assertIs(app.apply_engine.dns_manager, app.dns_manager)
            self.assertIs(app.ipset_updater._domain_group_manager, app.domain_group_manager)
            self.assertIs(app.ipset_updater._dns_manager, app.dns_manager)
            self.assertIs(app.api_service.domain_group_manager, app.domain_group_manager)
            self.assertIs(app.api_service.dns_manager, app.dns_manager)
            self.assertIsInstance(app.traffic_log_collector, TrafficLogCollector)
            self.assertIs(app.api_service.traffic_log_collector, app.traffic_log_collector)

            try:
                app.start()
                # Idempotent second start() must not re-bind or duplicate threads
                first_port = app.bound_port
                self.assertIsNotNone(first_port)
                assert first_port is not None
                app.start()
                self.assertEqual(app.bound_port, first_port)

                # Bootstrap completed sync + initial apply without warnings
                boot = app.last_bootstrap_result
                self.assertIsNotNone(boot)
                assert boot is not None
                self.assertTrue(boot["synced"])
                self.assertTrue(boot["applied"])
                self.assertEqual(boot["container_name"], "amnezia-awg2")
                self.assertIsNone(boot["warning"])
                self.assertTrue(boot["auth"]["password_configured"])

                # Store synced with Amnezia clients & runtime_state persisted
                self.assertEqual(app.store.get_amnezia()["container_name"], "amnezia-awg2")
                self.assertEqual(len(app.store.list_clients()), 2)
                self.assertTrue(paths.runtime_state_path.exists())
                self.assertTrue(paths.auth_path.exists())
                self.assertTrue(paths.ui_secret_path.exists())

                # Background workers are running
                self.assertTrue(app.health_monitor.is_running)
                self.assertTrue(app.ipset_updater.is_running)
                self.assertTrue(app.docker_watcher.is_running)

                # GET /api/health (public)
                status, _, health_body = _http_request(first_port, "GET", "/api/health")
                self.assertEqual(status, 200)
                self.assertEqual(health_body["status"], "ok")
                self.assertTrue(health_body["password_configured"])

                # Protected endpoint requires auth
                status, _, _ = _http_request(first_port, "GET", "/api/dashboard")
                self.assertEqual(status, 401)

                # Login using initial password from .admin_initial_password
                status, headers, login_body = _http_request(
                    first_port,
                    "POST",
                    "/api/auth/login",
                    body={"password": "admin-secret-42"},
                )
                self.assertEqual(status, 200)
                self.assertTrue(login_body["ok"])
                set_cookie = headers.get("set-cookie", "")
                self.assertIn("mynet_session=", set_cookie)
                cookie_pair = set_cookie.split(";", 1)[0]

                # Authenticated GET /api/dashboard
                status, _, dash_body = _http_request(
                    first_port,
                    "GET",
                    "/api/dashboard",
                    cookie=cookie_pair,
                )
                self.assertEqual(status, 200)
                self.assertEqual(dash_body["clients"]["total"], 2)
                self.assertIn("tunnels_summary", dash_body)
                self.assertIn("system", dash_body)

                # Authenticated GET /api/status
                status, _, status_body = _http_request(
                    first_port,
                    "GET",
                    "/api/status",
                    cookie=cookie_pair,
                )
                self.assertEqual(status, 200)
                self.assertTrue(status_body["amnezia_reachable"])
                self.assertEqual(status_body["amnezia"]["container_name"], "amnezia-awg2")
                self.assertIsNotNone(status_body["last_apply"])
            finally:
                app.stop(timeout=3.0)

            # Verify clean shutdown of all threads, events process, HTTP server, and MetricsDB
            self.assertFalse(app.is_running)
            self.assertIsNone(app.bound_port)
            self.assertFalse(app.health_monitor.is_running)
            self.assertFalse(app.ipset_updater.is_running)
            self.assertFalse(app.docker_watcher.is_running)
            self.assertTrue(fake_events_proc.terminated or fake_events_proc.stdout.closed)
            with self.assertRaises(sqlite3.ProgrammingError):
                app.metrics_db.get_incidents()

            # Second stop() must be completely idempotent
            app.stop(timeout=1.0)

    def test_startup_resilient_when_amnezia_container_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            paths.initial_password_path.write_text("fallback-pass-99\n", encoding="utf-8")
            proc_root = _make_fake_proc(base)

            runner = _MockDockerRunner(amnezia_running=False)
            docker = AmneziaDockerClient(runner=runner)
            fake_events_proc = _FakeEventsProcess()
            env = EnvConfig(healthcheck_interval=60, ipset_update_interval=3600)

            app = MyNetApp(
                env=env,
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                events_process_factory=lambda _cmd: fake_events_proc,
                proc_root=proc_root,
                enable_watchers=True,
                enable_healthcheck=False,
            )

            try:
                app.start()
                self.assertTrue(app.is_running)
                self.assertIsNotNone(app.bound_port)
                assert app.bound_port is not None

                boot = app.last_bootstrap_result
                self.assertIsNotNone(boot)
                assert boot is not None
                self.assertFalse(boot["synced"])
                self.assertFalse(boot["applied"])
                self.assertIsInstance(boot["warning"], str)
                self.assertTrue(len(boot["warning"]) > 0)

                # HTTP API is still alive and serving /api/health
                status, _, health_body = _http_request(app.bound_port, "GET", "/api/health")
                self.assertEqual(status, 200)
                self.assertEqual(health_body["status"], "ok")
                self.assertTrue(health_body["password_configured"])

                # Auth and /api/status still work gracefully reporting unreachable Amnezia
                status, headers, _ = _http_request(
                    app.bound_port,
                    "POST",
                    "/api/auth/login",
                    body={"password": "fallback-pass-99"},
                )
                self.assertEqual(status, 200)
                cookie_pair = headers["set-cookie"].split(";", 1)[0]

                status, _, status_body = _http_request(
                    app.bound_port,
                    "GET",
                    "/api/status",
                    cookie=cookie_pair,
                )
                self.assertEqual(status, 200)
                self.assertFalse(status_body["amnezia_reachable"])
            finally:
                app.stop(timeout=3.0)

    def test_docker_events_watcher_triggers_recovery_notify_and_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            proc_root = _make_fake_proc(base)

            # Start with Amnezia stopped so initial bootstrap skips sync/apply
            runner = _MockDockerRunner(amnezia_running=False)
            docker = AmneziaDockerClient(runner=runner)
            fake_events_proc = _FakeEventsProcess()
            env = EnvConfig(healthcheck_interval=60, ipset_update_interval=3600)

            app = MyNetApp(
                env=env,
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                events_process_factory=lambda _cmd: fake_events_proc,
                proc_root=proc_root,
                enable_watchers=True,
                enable_healthcheck=False,
            )

            try:
                # Pre-configure one enabled upstream tunnel in SettingsStore
                iface, _ = app.store.create_interface(**_sample_interface_payload())
                iface_id = iface["id"]
                self.assertEqual(app.health_monitor.get_tunnel_online_map(), {})

                app.start(run_initial_sync=True, run_initial_apply=True)
                self.assertFalse(app.last_bootstrap_result["synced"])  # type: ignore[index]
                self.assertEqual(app.docker_watcher.recovery_count, 0)

                # Simulate Amnezia container coming up and emitting a Docker start event
                runner.amnezia_running = True
                start_event = json.dumps(
                    {
                        "Type": "container",
                        "Action": "start",
                        "Actor": {
                            "ID": "amnezia123",
                            "Attributes": {"name": "amnezia-awg2"},
                        },
                    }
                )
                fake_events_proc.stdout.push(start_event + "\n")

                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline and app.docker_watcher.recovery_count < 1:
                    time.sleep(0.05)

                self.assertEqual(app.docker_watcher.recovery_count, 1)

                # Verify on_amnezia_recovered called HealthMonitor.notify_tunnels_started()
                online_map = app.health_monitor.get_tunnel_online_map()
                self.assertTrue(online_map.get(iface_id))

                # Verify sync_with_amnezia + ApplyEngine.apply succeeded
                self.assertEqual(app.store.get_amnezia()["container_name"], "amnezia-awg2")
                self.assertEqual(len(app.store.list_clients()), 2)
                last_apply = app.apply_engine.get_last_apply_result()
                self.assertIsNotNone(last_apply)
                assert last_apply is not None
                self.assertTrue(last_apply["ok"])
                self.assertEqual(last_apply["container_name"], "amnezia-awg2")
            finally:
                app.stop(timeout=3.0)

    def test_serve_forever_exits_cleanly_on_request_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            proc_root = _make_fake_proc(base)
            runner = _MockDockerRunner(amnezia_running=False)
            docker = AmneziaDockerClient(runner=runner)

            app = MyNetApp(
                env=EnvConfig(),
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                proc_root=proc_root,
                enable_watchers=False,
                enable_healthcheck=False,
            )

            errors: list[BaseException] = []

            def _run() -> None:
                try:
                    app.serve_forever(
                        run_initial_sync=False,
                        run_initial_apply=False,
                        install_signals=False,
                    )
                except BaseException as exc:
                    errors.append(exc)

            worker = threading.Thread(target=_run, daemon=True)
            worker.start()

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not app.is_running:
                time.sleep(0.02)

            self.assertTrue(app.is_running)
            self.assertIsNotNone(app.bound_port)

            app.request_stop()
            worker.join(timeout=3.0)

            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertFalse(app.is_running)
            self.assertIsNone(app.bound_port)

    def test_traffic_log_collector_lifecycle_recovery_and_flush_on_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            proc_root = _make_fake_proc(base)

            runner = _MockDockerRunner(amnezia_running=True)
            docker = AmneziaDockerClient(runner=runner)
            fake_events_proc = _FakeEventsProcess()
            spawned_tlog_cmds: list[list[str]] = []
            spawned_tlog_procs: list[Any] = []
            spawn_lock = threading.Lock()

            def fake_tlog_factory(cmd: Sequence[str], *, binary: bool = False) -> Any:
                proc: Any = _FakeBinaryProcess() if binary else _FakeEventsProcess()
                with spawn_lock:
                    spawned_tlog_cmds.append([str(part) for part in cmd])
                    spawned_tlog_procs.append(proc)
                return proc

            # 1. With enable_watchers=False, traffic_log_collector must NOT be started
            app_no_watchers = MyNetApp(
                env=EnvConfig(healthcheck_interval=60, ipset_update_interval=3600),
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                events_process_factory=lambda _cmd: _FakeEventsProcess(),
                traffic_log_process_factory=fake_tlog_factory,
                proc_root=proc_root,
                enable_watchers=False,
                enable_healthcheck=False,
            )
            try:
                app_no_watchers.store.update_traffic_log({"enabled": True, "sni_enabled": True})
                app_no_watchers.start(run_initial_sync=False, run_initial_apply=False)
                self.assertFalse(app_no_watchers.traffic_log_collector.get_runtime_status()["running"])
                self.assertEqual(spawned_tlog_cmds, [])
            finally:
                app_no_watchers.stop(timeout=3.0)

            # 2. With enable_watchers=True and traffic_log enabled, collector starts,
            #    receives Amnezia restart notification, and flushes pending events BEFORE MetricsDB closes.
            app = MyNetApp(
                env=EnvConfig(healthcheck_interval=60, ipset_update_interval=3600),
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                events_process_factory=lambda _cmd: fake_events_proc,
                traffic_log_process_factory=fake_tlog_factory,
                proc_root=proc_root,
                enable_watchers=True,
                enable_healthcheck=False,
            )

            try:
                app.start(run_initial_sync=True, run_initial_apply=True)

                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not app.traffic_log_collector.get_runtime_status()["running"]:
                    time.sleep(0.02)

                status = app.traffic_log_collector.get_runtime_status()
                self.assertTrue(status["running"])
                self.assertTrue(status["enabled"])
                self.assertTrue(status["sni_enabled"])
                with spawn_lock:
                    self.assertTrue(
                        any("conntrack" in cmd for cmd in spawned_tlog_cmds),
                        msg=f"Expected conntrack reader to start, got {spawned_tlog_cmds}",
                    )

                # _get_traffic_log_runtime_maps reads direction_marks populated by initial apply
                dir_marks, _iface_map = app._get_traffic_log_runtime_maps()
                self.assertIn("direct", dir_marks)
                self.assertIn("local", dir_marks)

                # Amnezia container recovery notifies traffic_log_collector.notify_amnezia_restarted
                with mock.patch.object(
                    app.traffic_log_collector,
                    "notify_amnezia_restarted",
                    wraps=app.traffic_log_collector.notify_amnezia_restarted,
                ) as spy_restart:
                    app.docker_watcher.recover_amnezia("amnezia-awg2")
                    spy_restart.assert_called_once_with("amnezia-awg2")

                # Push a synthetic completed flow into correlator buffer right before stop()
                ctx = RoutingLookupContext.from_settings(
                    app.store.get_snapshot(),
                    direction_marks=dir_marks,
                )
                now_ts = float(int(time.time()))
                app.traffic_log_collector.correlator.on_dns_event(
                    DnsLogEvent(kind="query", domain="www.example.com", value="10.8.1.2"),
                    now=now_ts,
                )
                app.traffic_log_collector.correlator.on_dns_event(
                    DnsLogEvent(kind="reply", domain="www.example.com", value="93.184.216.34"),
                    now=now_ts,
                )
                app.traffic_log_collector.correlator.on_conntrack_event(
                    ConntrackEvent(
                        event_type="DESTROY",
                        proto="tcp",
                        src_ip="10.8.1.2",
                        dst_ip="93.184.216.34",
                        sport=51000,
                        dport=443,
                        orig_bytes=1200,
                        reply_bytes=8800,
                        mark=dir_marks["direct"],
                    ),
                    context=ctx,
                    now=now_ts,
                )
            finally:
                app.stop(timeout=3.0)

            # Collector stopped cleanly and terminated all child streams
            self.assertFalse(app.traffic_log_collector.get_runtime_status()["running"])
            with spawn_lock:
                self.assertTrue(all(p.terminated or p.stdout.closed for p in spawned_tlog_procs))

            # Verify final flush persisted the buffered record into SQLite before MetricsDB.close()
            verify_db = MetricsDB(paths.metrics_db_path)
            try:
                res = verify_db.query_site_usage(hours=24)
                self.assertEqual(res["total_count"], 1)
                self.assertEqual(res["items"][0]["site"], "example.com")
                self.assertEqual(res["items"][0]["total_bytes"], 10_000)
                self.assertEqual(res["items"][0]["hits"], 1)
            finally:
                verify_db.close()

    def test_host_sys_net_root_forwarded_to_health_monitor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            paths = AppPaths.from_base_dir(base)
            proc_root = _make_fake_proc(base)
            custom_sys_net = base / "fake_sys_net"
            eth0_stats = custom_sys_net / "eth0" / "statistics"
            eth0_stats.mkdir(parents=True, exist_ok=True)
            (eth0_stats / "rx_bytes").write_text("123456\n", encoding="utf-8")
            (eth0_stats / "tx_bytes").write_text("654321\n", encoding="utf-8")
            (custom_sys_net / "eth0" / "operstate").write_text("up\n", encoding="utf-8")
            (custom_sys_net / "eth0" / "speed").write_text("1000\n", encoding="utf-8")
            (custom_sys_net / "eth0" / "device").mkdir(exist_ok=True)

            docker = AmneziaDockerClient(runner=_MockDockerRunner(amnezia_running=False))

            default_app = MyNetApp(
                env=EnvConfig(),
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                proc_root=proc_root,
                enable_watchers=False,
                enable_healthcheck=False,
            )
            try:
                self.assertEqual(
                    default_app.health_monitor._host_sys_net_root,
                    Path(DEFAULT_HOST_SYS_NET_ROOT),
                )
            finally:
                default_app.stop(timeout=1.0)

            custom_app = MyNetApp(
                env=EnvConfig(),
                paths=paths,
                host="127.0.0.1",
                port=0,
                docker=docker,
                proc_root=proc_root,
                host_sys_net_root=custom_sys_net,
                enable_watchers=False,
                enable_healthcheck=False,
            )
            try:
                self.assertEqual(
                    custom_app.health_monitor._host_sys_net_root,
                    custom_sys_net,
                )
                runtime = custom_app.health_monitor.get_system_network_runtime()
                self.assertEqual(runtime["net_iface"], "eth0")
                self.assertEqual(runtime["net_source"], "host")
                self.assertEqual(runtime["net_link_speed_mbps"], 1000.0)
                self.assertEqual(runtime["net_capacity_mbps"], 1000.0)
                self.assertEqual(runtime["net_capacity_source"], "detected")
            finally:
                custom_app.stop(timeout=1.0)


class TestAppPathsAndCLI(unittest.TestCase):
    """Tests for `AppPaths.from_base_dir` and `mynet.__main__` argument parsing."""

    def test_app_paths_from_base_dir(self) -> None:
        base = Path("/opt/mynet-test")
        paths = AppPaths.from_base_dir(base)
        self.assertEqual(paths.settings_path, base / "configs/settings.json")
        self.assertEqual(paths.ipsets_dir, base / "data/ipsets")
        self.assertEqual(paths.runtime_state_path, base / "data/runtime_state.json")
        self.assertEqual(paths.metrics_db_path, base / "data/metrics.db")
        self.assertEqual(paths.auth_path, base / "data/auth.json")
        self.assertEqual(paths.ui_secret_path, base / ".ui_secret")
        self.assertEqual(paths.initial_password_path, base / ".admin_initial_password")
        self.assertEqual(paths.static_dir, base / "webui")

    def test_cli_arg_parser_defaults(self) -> None:
        parser = _build_arg_parser()
        args = parser.parse_args([])
        self.assertEqual(args.host, "0.0.0.0")
        self.assertIsNone(args.port)
        self.assertIsNone(args.base_dir)
        self.assertIsNone(args.settings)
        self.assertIsNone(args.static_dir)
        self.assertEqual(args.self_container, "mynet")
        self.assertFalse(args.no_initial_sync)
        self.assertFalse(args.no_initial_apply)
        self.assertEqual(args.log_level, "INFO")

    def test_cli_arg_parser_custom_flags(self) -> None:
        parser = _build_arg_parser()
        args = parser.parse_args(
            [
                "--host",
                "127.0.0.1",
                "--port",
                "9090",
                "--base-dir",
                "/srv/mynet",
                "--settings",
                "/etc/mynet/settings.json",
                "--static-dir",
                "/srv/mynet/dist",
                "--self-container",
                "mynet-sidecar",
                "--no-initial-sync",
                "--no-initial-apply",
                "--log-level",
                "debug",
            ]
        )
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 9090)
        self.assertEqual(args.base_dir, "/srv/mynet")
        self.assertEqual(args.settings, "/etc/mynet/settings.json")
        self.assertEqual(args.static_dir, "/srv/mynet/dist")
        self.assertEqual(args.self_container, "mynet-sidecar")
        self.assertTrue(args.no_initial_sync)
        self.assertTrue(args.no_initial_apply)
        self.assertEqual(args.log_level, "DEBUG")

    def test_cli_arg_parser_rejects_invalid_port_and_log_level(self) -> None:
        parser = _build_arg_parser()
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args(["--port", "70000"])
            with self.assertRaises(SystemExit):
                parser.parse_args(["--log-level", "TRACE"])

    def test_cli_main_wires_app_and_calls_serve_forever(self) -> None:
        with mock.patch("mynet.__main__.MyNetApp") as mock_app_cls:
            mock_instance = mock_app_cls.return_value
            rc = cli_main(
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8088",
                    "--base-dir",
                    "/tmp/mynet-cli",
                    "--settings",
                    "/tmp/custom-settings.json",
                    "--static-dir",
                    "/tmp/custom-webui",
                    "--self-container",
                    "mynet-custom",
                    "--no-initial-sync",
                    "--log-level",
                    "WARNING",
                ]
            )
            self.assertEqual(rc, 0)
            mock_app_cls.assert_called_once()
            _, kwargs = mock_app_cls.call_args
            self.assertEqual(kwargs["host"], "127.0.0.1")
            self.assertEqual(kwargs["port"], 8088)
            self.assertEqual(kwargs["self_container"], "mynet-custom")
            self.assertEqual(kwargs["paths"].settings_path, Path("/tmp/custom-settings.json"))
            self.assertEqual(kwargs["paths"].static_dir, Path("/tmp/custom-webui"))
            self.assertEqual(kwargs["paths"].metrics_db_path, Path("/tmp/mynet-cli/data/metrics.db"))
            mock_instance.serve_forever.assert_called_once_with(
                run_initial_sync=False,
                run_initial_apply=True,
            )


if __name__ == "__main__":
    unittest.main()
