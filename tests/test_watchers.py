"""Unit tests for `mynet.watchers` (`IPSetUpdater`, `DockerEventsWatcher`, and parsers)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import io
import json
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

from mynet.apply_engine import ApplyResult
from mynet.constants import MyNetError
from mynet.domain_groups import DomainGroupRuntimeStatus
from mynet.env import EnvConfig
from mynet.ipset_manager import IPSetRuntimeStatus
from mynet.net_rules import TrafficCounter
from mynet.store import SettingsStore
from mynet.watchers import (
    DOCKER_EVENTS_COMMAND,
    DockerEventsWatcher,
    IPSetUpdater,
    _default_process_factory,
    is_amnezia_start_event,
    parse_docker_event_line,
)


def _make_apply_result(container_name: str = "amnezia-awg2") -> ApplyResult:
    return ApplyResult(
        ok=True,
        applied_at="2026-01-01T00:00:00Z",
        container_name=container_name,
        mynet_docker_ip="172.29.172.10",
        active_interfaces=("mynet0",),
        skipped_interfaces={},
        ipset_statuses={},
        pre_flush_stats={},
        direction_marks={"local": 0x00010000, "direct": 0x00020000},
        ip_rule_base_priority=10000,
        warnings=(),
        errors=(),
    )


def _event_json(
    container_name: str,
    *,
    event_type: str = "container",
    action: str = "start",
) -> str:
    return json.dumps(
        {
            "Type": event_type,
            "Action": action,
            "Actor": {
                "ID": "abc123",
                "Attributes": {
                    "name": container_name,
                },
            },
        }
    )


class _BlockingLineStream:
    """Queue-backed text stream simulating a live `docker events` stdout pipe."""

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


class _FakePopen:
    """Mock subprocess.Popen object for testing `DockerEventsWatcher` without Docker."""

    def __init__(
        self,
        lines: Sequence[str] = (),
        *,
        eof_after_lines: bool = True,
        ignore_terminate: bool = False,
    ) -> None:
        self.stdout: Any
        if eof_after_lines:
            self.stdout = io.StringIO("".join(lines))
        else:
            self.stdout = _BlockingLineStream(lines)
        self.stderr = io.StringIO("")
        self.ignore_terminate = ignore_terminate
        self.terminated: bool = False
        self.killed: bool = False
        self.waited: int = 0
        self._returncode: int | None = None

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        if not self.ignore_terminate:
            self._returncode = -15
            if isinstance(self.stdout, _BlockingLineStream):
                self.stdout.push_eof()

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9
        if isinstance(self.stdout, _BlockingLineStream):
            self.stdout.push_eof()

    def wait(self, timeout: float | None = None) -> int:
        self.waited += 1
        if self._returncode is None and self.ignore_terminate and not self.killed:
            raise subprocess.TimeoutExpired(cmd=list(DOCKER_EVENTS_COMMAND), timeout=timeout or 1.0)
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


class TestDockerEventParsers(unittest.TestCase):
    """Tests for `parse_docker_event_line` and `is_amnezia_start_event`."""

    def test_parse_docker_event_line_valid_and_invalid_inputs(self) -> None:
        raw = _event_json("amnezia-awg2")
        parsed = parse_docker_event_line(raw + "\n")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["Type"], "container")
        self.assertEqual(parsed["Action"], "start")

        self.assertIsNone(parse_docker_event_line(""))
        self.assertIsNone(parse_docker_event_line("   \r\n"))
        self.assertIsNone(parse_docker_event_line("{broken json"))
        self.assertIsNone(parse_docker_event_line('["not", "a", "dict"]'))
        self.assertIsNone(parse_docker_event_line("123"))

    def test_is_amnezia_start_event_variants(self) -> None:
        ev_awg2 = parse_docker_event_line(_event_json("amnezia-awg2"))
        assert ev_awg2 is not None
        self.assertEqual(is_amnezia_start_event(ev_awg2), "amnezia-awg2")

        ev_awg1 = parse_docker_event_line(_event_json("amnezia-awg"))
        assert ev_awg1 is not None
        self.assertEqual(is_amnezia_start_event(ev_awg1), "amnezia-awg")

        ev_leading_slash = parse_docker_event_line(_event_json("/amnezia-awg2"))
        assert ev_leading_slash is not None
        self.assertEqual(is_amnezia_start_event(ev_leading_slash), "amnezia-awg2")

        # Lowercase legacy Docker fields (`type` / `status`)
        ev_legacy = {
            "type": "container",
            "status": "start",
            "Actor": {"Attributes": {"name": "amnezia-awg2"}},
        }
        self.assertEqual(is_amnezia_start_event(ev_legacy), "amnezia-awg2")

    def test_is_amnezia_start_event_ignores_unrelated_events(self) -> None:
        for container, event_type, action in (
            ("nginx", "container", "start"),
            ("mynet", "container", "start"),
            ("amnezia-dns", "container", "start"),
            ("amnezia-awg2", "container", "die"),
            ("amnezia-awg2", "container", "stop"),
            ("amnezia-awg2", "network", "start"),
        ):
            ev = parse_docker_event_line(
                _event_json(container, event_type=event_type, action=action)
            )
            assert ev is not None
            self.assertIsNone(
                is_amnezia_start_event(ev),
                msg=f"Event should be ignored: {(container, event_type, action)}",
            )

        self.assertIsNone(is_amnezia_start_event({"Type": "container", "Action": "start"}))
        self.assertIsNone(
            is_amnezia_start_event({"Type": "container", "Action": "start", "Actor": {}})
        )


class TestIPSetUpdater(unittest.TestCase):
    """Tests for `IPSetUpdater`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.settings_path = Path(self._tmp.name) / "settings.json"
        self.store = SettingsStore(self.settings_path)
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
            [],
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_run_once_updates_only_url_ipsets_and_isolates_errors(self) -> None:
        self.store.create_ipset(
            name="Manual Only",
            urls=[],
            manual_entries=["203.0.113.10"],
        )
        url_set_1 = self.store.create_ipset(
            name="URL Set Failing",
            urls=["https://example.invalid/fail.txt"],
            manual_entries=[],
        )
        url_set_2 = self.store.create_ipset(
            name="URL Set OK",
            urls=["https://example.invalid/ok.txt"],
            manual_entries=["198.51.100.1"],
        )

        docker = mock.MagicMock()
        ipset_manager = mock.MagicMock()
        errors_seen: list[tuple[str, Exception]] = []
        sync_calls: list[tuple[str, str, bool, bool]] = []
        lock_was_free_during_sync: list[bool] = []

        def fake_sync(
            container_name: str,
            ipset_cfg: Mapping[str, Any],
            *,
            fetch_urls: bool = True,
            ensure_binary: bool = True,
        ) -> IPSetRuntimeStatus:
            # Verify store.lock is NOT held during sync_ipset (checked from another thread)
            acquired_in_worker: list[bool] = []

            def probe_lock() -> None:
                acquired = self.store.lock.acquire(blocking=False)
                if acquired:
                    self.store.lock.release()
                acquired_in_worker.append(acquired)

            t = threading.Thread(target=probe_lock)
            t.start()
            t.join(timeout=2.0)
            lock_was_free_during_sync.append(acquired_in_worker[0])

            sid = str(ipset_cfg["id"])
            sync_calls.append((container_name, sid, fetch_urls, ensure_binary))
            if sid == url_set_1["id"]:
                raise RuntimeError("simulated download failure")
            return IPSetRuntimeStatus(
                ipset_id=sid,
                last_update_at="2026-01-01T01:00:00Z",
                entry_count=42,
                last_error=None,
            )

        ipset_manager.sync_ipset.side_effect = fake_sync

        updater = IPSetUpdater(
            self.store,
            ipset_manager,
            docker,
            env=EnvConfig(ipset_update_interval=3600),
            on_error=lambda sid, exc: errors_seen.append((sid, exc)),
        )

        self.assertIsNone(updater.last_run_at)
        result = updater.run_once()

        self.assertEqual(len(sync_calls), 2)
        self.assertEqual(
            sync_calls,
            [
                ("amnezia-awg2", url_set_1["id"], True, True),
                ("amnezia-awg2", url_set_2["id"], True, True),
            ],
        )
        self.assertEqual(lock_was_free_during_sync, [True, True])
        self.assertEqual(list(result.keys()), [url_set_2["id"]])
        self.assertEqual(result[url_set_2["id"]].entry_count, 42)
        self.assertEqual(len(errors_seen), 1)
        self.assertEqual(errors_seen[0][0], url_set_1["id"])
        self.assertIsInstance(errors_seen[0][1], RuntimeError)
        self.assertIsNotNone(updater.last_run_at)
        docker.find_amnezia_container.assert_not_called()

    def test_run_once_skips_docker_when_no_url_ipsets_exist(self) -> None:
        self.store.create_ipset(
            name="Manual Only",
            urls=[],
            manual_entries=["203.0.113.5"],
        )
        # Clear container_name so find_amnezia_container would be called if Docker were touched
        self.store.update_amnezia_and_clients({"container_name": ""}, [])

        docker = mock.MagicMock()
        ipset_manager = mock.MagicMock()
        updater = IPSetUpdater(self.store, ipset_manager, docker)

        result = updater.run_once()

        self.assertEqual(result, {})
        docker.find_amnezia_container.assert_not_called()
        ipset_manager.sync_ipset.assert_not_called()

    def test_run_once_container_resolution_priority(self) -> None:
        url_set = self.store.create_ipset(
            name="URL Set",
            urls=["https://example.invalid/list.txt"],
            manual_entries=[],
        )
        docker = mock.MagicMock()
        docker.find_amnezia_container.return_value = "amnezia-awg"
        ipset_manager = mock.MagicMock()
        ipset_manager.sync_ipset.side_effect = lambda container, cfg, **kw: IPSetRuntimeStatus(
            ipset_id=cfg["id"],
            entry_count=1,
        )

        updater = IPSetUpdater(self.store, ipset_manager, docker)

        # 1. Explicit container_name takes precedence
        updater.run_once(container_name="amnezia-awg-explicit")
        self.assertEqual(ipset_manager.sync_ipset.call_args.args[0], "amnezia-awg-explicit")

        # 2. Fallback to docker.find_amnezia_container when settings.amnezia.container_name is empty
        self.store.update_amnezia_and_clients({"container_name": ""}, [])
        updater.run_once()
        docker.find_amnezia_container.assert_called_once()
        self.assertEqual(ipset_manager.sync_ipset.call_args.args[0], "amnezia-awg")
        self.assertEqual(url_set["id"], ipset_manager.sync_ipset.call_args.args[1]["id"])

    def test_background_thread_start_trigger_now_error_resilience_and_stop(self) -> None:
        self.store.create_ipset(
            name="URL Set",
            urls=["https://example.invalid/list.txt"],
            manual_entries=[],
        )
        self.store.update_amnezia_and_clients({"container_name": ""}, [])

        run_events = [threading.Event(), threading.Event()]
        call_count = 0

        docker = mock.MagicMock()

        def fake_find_container() -> str:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                run_events[0].set()
                raise MyNetError("container temporarily gone", code="AMNEZIA_CONTAINER_NOT_FOUND")
            return "amnezia-awg2"

        docker.find_amnezia_container.side_effect = fake_find_container

        ipset_manager = mock.MagicMock()

        def fake_sync(container: str, cfg: Mapping[str, Any], **kw: Any) -> IPSetRuntimeStatus:
            run_events[1].set()
            return IPSetRuntimeStatus(ipset_id=cfg["id"], entry_count=5)

        ipset_manager.sync_ipset.side_effect = fake_sync

        updater = IPSetUpdater(
            self.store,
            ipset_manager,
            docker,
            interval_seconds=3600.0,
        )

        try:
            self.assertFalse(updater.is_running)
            updater.start()
            updater.start()  # Idempotent second start
            self.assertTrue(updater.is_running)

            # First trigger fails in find_amnezia_container; thread must survive
            updater.trigger_now()
            self.assertTrue(run_events[0].wait(timeout=3.0))

            # Wait briefly for loop to return to wait(), then trigger again
            time.sleep(0.05)
            self.assertTrue(updater.is_running)

            updater.trigger_now()
            self.assertTrue(run_events[1].wait(timeout=3.0))
        finally:
            updater.stop(timeout=3.0)

        self.assertFalse(updater.is_running)
        self.assertGreaterEqual(call_count, 2)

    def test_run_once_updates_domain_groups_skips_dynamic_ipsets_and_reloads_dns(self) -> None:
        dg_manual = self.store.create_domain_group(
            {
                "id": "dg_manual",
                "name": "Manual Only DG",
                "urls": [],
                "manual_domains": ["manual.example"],
            }
        )
        dg_url = self.store.create_domain_group(
            {
                "id": "dg_url",
                "name": "URL DG",
                "urls": ["https://example.invalid/domains.txt"],
                "manual_domains": [],
            }
        )
        self.store.create_ipset(
            name="Dynamic Set",
            ipset_id="dyn_set",
            mode="dynamic",
            domain_group_ids=[dg_manual["id"], dg_url["id"]],
            dynamic_ttl=3600,
        )

        docker = mock.MagicMock()
        ipset_manager = mock.MagicMock()
        dg_manager = mock.MagicMock()
        dg_manager.sync_group.return_value = DomainGroupRuntimeStatus(
            group_id=dg_url["id"],
            domain_count=3,
        )
        dg_manager.get_all_domains_map.return_value = {
            "dg_manual": ["manual.example"],
            "dg_url": ["a.example", "b.example", "c.example"],
        }
        dns_manager = mock.MagicMock()

        updater = IPSetUpdater(
            self.store,
            ipset_manager,
            docker,
            domain_group_manager=dg_manager,
            dns_manager=dns_manager,
        )

        # 1. With dns.enabled=False: dynamic ipset skipped, URL domain group synced, dnsmasq NOT reloaded
        res = updater.run_once()
        self.assertEqual(res, {})
        ipset_manager.sync_ipset.assert_not_called()
        dg_manager.sync_group.assert_called_once()
        self.assertEqual(dg_manager.sync_group.call_args.args[0]["id"], "dg_url")
        self.assertTrue(dg_manager.sync_group.call_args.kwargs.get("fetch_urls"))
        dns_manager.apply_dns.assert_not_called()

        # 2. With dns.enabled=True: URL domain group synced and dnsmasq softly restarted
        dg_manager.sync_group.reset_mock()
        self.store.update_dns({"enabled": True})
        updater.run_once()
        ipset_manager.sync_ipset.assert_not_called()
        dg_manager.sync_group.assert_called_once()
        dns_manager.apply_dns.assert_called_once()
        self.assertEqual(dns_manager.apply_dns.call_args.args[0], "amnezia-awg2")
        self.assertEqual(
            dns_manager.apply_dns.call_args.args[2],
            {
                "dg_manual": ["manual.example"],
                "dg_url": ["a.example", "b.example", "c.example"],
            },
        )

    def test_run_once_skips_disabled_ipsets_and_domain_groups(self) -> None:
        set_on = self.store.create_ipset(
            name="Static Enabled",
            ipset_id="static_on",
            urls=["https://example.invalid/on.txt"],
            manual_entries=[],
            enabled=True,
        )
        self.store.create_ipset(
            name="Static Disabled",
            ipset_id="static_off",
            urls=["https://example.invalid/off.txt"],
            manual_entries=[],
            enabled=False,
        )
        self.store.create_domain_group(
            {
                "id": "dg_on",
                "name": "DG Enabled",
                "enabled": True,
                "urls": ["https://example.invalid/dg_on.txt"],
                "manual_domains": ["on.example"],
            }
        )
        self.store.create_domain_group(
            {
                "id": "dg_off",
                "name": "DG Disabled",
                "enabled": False,
                "urls": ["https://example.invalid/dg_off.txt"],
                "manual_domains": ["off.example"],
            }
        )
        self.store.update_dns({"enabled": True})

        docker = mock.MagicMock()
        ipset_manager = mock.MagicMock()
        ipset_manager.sync_ipset.side_effect = lambda container, cfg, **kw: IPSetRuntimeStatus(
            ipset_id=str(cfg["id"]),
            entry_count=10,
        )
        dg_manager = mock.MagicMock()
        dg_manager.sync_group.side_effect = lambda cfg, **kw: DomainGroupRuntimeStatus(
            group_id=str(cfg["id"]),
            domain_count=5,
        )
        dg_manager.get_all_domains_map.return_value = {"dg_on": ["on.example"]}
        dns_manager = mock.MagicMock()

        updater = IPSetUpdater(
            self.store,
            ipset_manager,
            docker,
            domain_group_manager=dg_manager,
            dns_manager=dns_manager,
        )

        res = updater.run_once()

        self.assertEqual(list(res.keys()), [set_on["id"]])
        ipset_manager.sync_ipset.assert_called_once()
        self.assertEqual(ipset_manager.sync_ipset.call_args.args[1]["id"], "static_on")
        dg_manager.sync_group.assert_called_once()
        self.assertEqual(dg_manager.sync_group.call_args.args[0]["id"], "dg_on")
        dg_manager.get_all_domains_map.assert_called_once()
        self.assertEqual(
            [g["id"] for g in dg_manager.get_all_domains_map.call_args.args[0]],
            ["dg_on"],
        )
        dns_manager.apply_dns.assert_called_once()

        # When all URL ipsets and URL domain groups are disabled, run_once is a complete no-op
        ipset_manager.sync_ipset.reset_mock()
        dg_manager.sync_group.reset_mock()
        dns_manager.apply_dns.reset_mock()
        self.store.toggle_ipset("static_on", False)
        self.store.toggle_domain_group("dg_on", False)
        self.store.update_amnezia_and_clients({"container_name": ""}, [])

        res_all_off = updater.run_once()
        self.assertEqual(res_all_off, {})
        ipset_manager.sync_ipset.assert_not_called()
        dg_manager.sync_group.assert_not_called()
        dns_manager.apply_dns.assert_not_called()
        docker.find_amnezia_container.assert_not_called()


class TestDockerEventsWatcher(unittest.TestCase):
    """Tests for `DockerEventsWatcher`."""

    def test_default_process_factory_redirects_stderr_to_devnull(self) -> None:
        fake_proc = mock.MagicMock()
        with mock.patch("mynet.watchers.subprocess.Popen", return_value=fake_proc) as popen_mock:
            proc = _default_process_factory(["docker", "events"])

        self.assertIs(proc, fake_proc)
        popen_mock.assert_called_once_with(
            ["docker", "events"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.settings_path = Path(self._tmp.name) / "settings.json"
        self.store = SettingsStore(self.settings_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_recover_amnezia_strict_order_and_apply_engine_lock(self) -> None:
        call_log: list[str] = []
        lock_held_checks: list[bool] = []
        apply_lock = threading.RLock()

        def assert_lock_held() -> None:
            # Verify another thread cannot acquire apply_lock while recover_amnezia runs
            can_acquire: list[bool] = []

            def probe() -> None:
                acquired = apply_lock.acquire(blocking=False)
                if acquired:
                    apply_lock.release()
                can_acquire.append(acquired)

            t = threading.Thread(target=probe)
            t.start()
            t.join(timeout=2.0)
            lock_held_checks.append(not can_acquire[0])

        docker = mock.MagicMock()

        def fake_ensure_shared_network(target: str, self_c: str) -> dict[str, Any]:
            assert_lock_held()
            call_log.append(f"ensure_shared_network:{target}:{self_c}")
            return {"network_name": "amnezia-dns-net", "mynet_docker_ip": "172.29.172.10"}

        def fake_ensure_ipset_installed(target: str) -> bool:
            assert_lock_held()
            call_log.append(f"ensure_ipset_installed:{target}")
            return True

        def fake_sync_with_amnezia(
            existing_clients: Sequence[Mapping[str, Any]],
            *,
            container_name: str | None = None,
        ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            assert_lock_held()
            call_log.append(f"sync_with_amnezia:{container_name}")
            amnezia = {
                "container_name": container_name or "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg2",
                "last_sync_at": "2026-01-01T02:00:00Z",
            }
            clients = [
                {
                    "id": "cli_111111111111",
                    "public_key": "pubA",
                    "name": "Alice",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                }
            ]
            return amnezia, clients

        docker.ensure_shared_network.side_effect = fake_ensure_shared_network
        docker.ensure_ipset_installed.side_effect = fake_ensure_ipset_installed
        docker.sync_with_amnezia.side_effect = fake_sync_with_amnezia

        real_update = self.store.update_amnezia_and_clients

        def tracked_update(amz: Mapping[str, Any], clients: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
            assert_lock_held()
            call_log.append("store.update_amnezia_and_clients")
            return real_update(amz, clients)

        self.store.update_amnezia_and_clients = tracked_update  # type: ignore[method-assign]

        def on_recovered(container: str) -> None:
            assert_lock_held()
            call_log.append(f"on_amnezia_recovered:{container}")

        def get_online_map() -> dict[str, bool]:
            assert_lock_held()
            call_log.append("get_tunnel_online_map")
            return {"if_1": True}

        def on_before_flush(counters: dict[str, TrafficCounter]) -> None:
            pass

        apply_engine = mock.MagicMock()
        apply_engine.lock = apply_lock

        def fake_apply(**kwargs: Any) -> ApplyResult:
            assert_lock_held()
            call_log.append(f"apply_engine.apply:{kwargs['container_name']}")
            self.assertEqual(kwargs["tunnel_online_map"], {"if_1": True})
            self.assertIs(kwargs["on_before_iptables_flush"], on_before_flush)
            return _make_apply_result(kwargs["container_name"])

        apply_engine.apply.side_effect = fake_apply

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            self_container="mynet-sidecar",
            get_tunnel_online_map=get_online_map,
            on_before_iptables_flush=on_before_flush,
            on_amnezia_recovered=on_recovered,
        )

        result = watcher.recover_amnezia("amnezia-awg2")

        self.assertTrue(result.ok)
        self.assertEqual(result.container_name, "amnezia-awg2")
        self.assertEqual(watcher.recovery_count, 1)
        self.assertEqual(
            call_log,
            [
                "ensure_shared_network:amnezia-awg2:mynet-sidecar",
                "ensure_ipset_installed:amnezia-awg2",
                "sync_with_amnezia:amnezia-awg2",
                "store.update_amnezia_and_clients",
                "on_amnezia_recovered:amnezia-awg2",
                "get_tunnel_online_map",
                "apply_engine.apply:amnezia-awg2",
            ],
        )
        self.assertTrue(all(lock_held_checks))
        self.assertEqual(self.store.get_amnezia()["container_name"], "amnezia-awg2")
        self.assertEqual(len(self.store.list_clients()), 1)

    def test_recover_amnezia_tolerates_network_connect_failure_and_callback_error(self) -> None:
        docker = mock.MagicMock()
        docker.find_amnezia_container.return_value = "amnezia-awg"
        docker.ensure_shared_network.side_effect = MyNetError(
            "network connect failed",
            code="DOCKER_NETWORK_CONNECT_FAILED",
        )
        docker.sync_with_amnezia.return_value = (
            {
                "container_name": "amnezia-awg",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg",
                "last_sync_at": "2026-01-01T02:00:00Z",
            },
            [],
        )

        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()
        apply_engine.apply.return_value = _make_apply_result("amnezia-awg")

        def broken_callback(container: str) -> None:
            raise RuntimeError("health monitor callback boom")

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            on_amnezia_recovered=broken_callback,
        )

        result = watcher.recover_amnezia()

        self.assertTrue(result.ok)
        docker.find_amnezia_container.assert_called_once()
        docker.ensure_ipset_installed.assert_called_once_with("amnezia-awg")
        apply_engine.apply.assert_called_once_with(
            tunnel_online_map=None,
            on_before_iptables_flush=None,
            container_name="amnezia-awg",
        )
        self.assertEqual(watcher.recovery_count, 1)

    def test_events_stream_recovery_debounce_reconnect_and_stop(self) -> None:
        docker = mock.MagicMock()
        docker.sync_with_amnezia.return_value = (
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg2",
                "last_sync_at": "2026-01-01T03:00:00Z",
            },
            [],
        )

        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()
        apply_engine.apply.side_effect = lambda **kw: _make_apply_result(kw["container_name"])

        recovered_containers: list[str] = []
        first_recovery_done = threading.Event()
        third_spawn_reached = threading.Event()

        def on_recovered(container: str) -> None:
            recovered_containers.append(container)
            first_recovery_done.set()

        spawned_commands: list[tuple[str, ...]] = []
        spawned_procs: list[_FakePopen] = []
        spawn_timestamps: list[float] = []

        def fake_factory(cmd: Sequence[str]) -> _FakePopen:
            spawned_commands.append(tuple(cmd))
            spawn_timestamps.append(time.monotonic())
            attempt = len(spawned_commands)
            if attempt == 1:
                # 1st process emits unrelated event, broken JSON, 3 rapid amnezia-awg2 starts
                # (debounce must collapse them into a single recovery), then exits (EOF).
                proc = _FakePopen(
                    lines=[
                        _event_json("nginx") + "\n",
                        "{broken-json\n",
                        _event_json("amnezia-awg2") + "\n",
                        _event_json("/amnezia-awg2") + "\n",
                        _event_json("amnezia-awg2") + "\n",
                    ],
                    eof_after_lines=True,
                )
                spawned_procs.append(proc)
                return proc
            if attempt == 2:
                # 2nd attempt fails to spawn (OSError) -> triggers backoff reconnect
                raise OSError("docker daemon temporarily unavailable")
            # 3rd attempt stays open until stop() terminates it
            proc = _FakePopen(lines=[], eof_after_lines=False)
            spawned_procs.append(proc)
            third_spawn_reached.set()
            return proc

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            on_amnezia_recovered=on_recovered,
            debounce_seconds=0.06,
            reconnect_backoff_base=0.03,
            reconnect_backoff_max=0.12,
            process_factory=fake_factory,
        )

        try:
            self.assertFalse(watcher.is_running)
            watcher.start()
            watcher.start()  # Idempotent
            self.assertTrue(watcher.is_running)

            self.assertTrue(first_recovery_done.wait(timeout=3.0))
            self.assertTrue(third_spawn_reached.wait(timeout=3.0))
        finally:
            watcher.stop(timeout=3.0)

        self.assertFalse(watcher.is_running)
        self.assertEqual(recovered_containers, ["amnezia-awg2"])
        self.assertEqual(watcher.recovery_count, 1)
        self.assertGreaterEqual(len(spawned_commands), 3)
        self.assertEqual(spawned_commands[0], DOCKER_EVENTS_COMMAND)

        # Backoff grew between attempt 1->2 (~0.03s) and attempt 2->3 (~0.06s)
        gap_2_to_3 = spawn_timestamps[2] - spawn_timestamps[1]
        self.assertGreaterEqual(gap_2_to_3, 0.04)

        # Final live process was cleanly terminated and its streams closed
        last_proc = spawned_procs[-1]
        self.assertTrue(last_proc.terminated)
        self.assertTrue(last_proc.stdout.closed)
        self.assertTrue(last_proc.stderr.closed)

    def test_stop_falls_back_to_kill_when_process_ignores_terminate(self) -> None:
        docker = mock.MagicMock()
        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()

        started = threading.Event()
        procs: list[_FakePopen] = []

        def fake_factory(cmd: Sequence[str]) -> _FakePopen:
            proc = _FakePopen(lines=[], eof_after_lines=False, ignore_terminate=True)
            procs.append(proc)
            started.set()
            return proc

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            debounce_seconds=0.01,
            reconnect_backoff_base=0.01,
            reconnect_backoff_max=0.05,
            process_factory=fake_factory,
        )

        watcher.start()
        self.assertTrue(started.wait(timeout=2.0))
        watcher.stop(timeout=3.0)

        self.assertFalse(watcher.is_running)
        self.assertEqual(len(procs), 1)
        self.assertTrue(procs[0].terminated)
        self.assertTrue(procs[0].killed)
        self.assertTrue(procs[0].stdout.closed)

    def test_recover_amnezia_waits_for_interface_before_acquiring_lock(self) -> None:
        call_log: list[str] = []
        apply_lock = threading.RLock()
        lock_free_during_wait: list[bool] = []
        wait_kwargs_seen: dict[str, Any] = {}

        docker = mock.MagicMock()

        def fake_wait(
            container_name: str,
            *,
            timeout: float = 45.0,
            poll_interval: float = 2.0,
            stop_event: threading.Event | None = None,
        ) -> tuple[str, str, str]:
            can_acquire: list[bool] = []

            def probe() -> None:
                acquired = apply_lock.acquire(blocking=False)
                if acquired:
                    apply_lock.release()
                can_acquire.append(acquired)

            t = threading.Thread(target=probe)
            t.start()
            t.join(timeout=2.0)
            lock_free_during_wait.append(can_acquire[0])
            wait_kwargs_seen.update(
                {
                    "container_name": container_name,
                    "timeout": timeout,
                    "poll_interval": poll_interval,
                    "stop_event": stop_event,
                }
            )
            call_log.append(f"wait_for_amnezia_interface:{container_name}")
            return ("awg0", "10.8.3.0", "10.8.3.0/24")

        def fake_ensure_shared_network(target: str, self_c: str) -> dict[str, Any]:
            call_log.append(f"ensure_shared_network:{target}")
            return {"network_name": "amnezia-dns-net", "mynet_docker_ip": "172.29.172.10"}

        docker.wait_for_amnezia_interface.side_effect = fake_wait
        docker.ensure_shared_network.side_effect = fake_ensure_shared_network
        docker.sync_with_amnezia.return_value = (
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.3.0",
                "subnet": "10.8.3.0/24",
                "dns_ip": "10.8.3.0",
                "config_dir": "/opt/amnezia/awg",
                "last_sync_at": "2026-01-01T02:00:00Z",
            },
            [],
        )

        apply_engine = mock.MagicMock()
        apply_engine.lock = apply_lock
        apply_engine.apply.return_value = _make_apply_result("amnezia-awg2")

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            interface_ready_timeout=12.0,
            interface_ready_poll_interval=0.5,
        )

        result = watcher.recover_amnezia("amnezia-awg2")

        self.assertTrue(result.ok)
        self.assertEqual(lock_free_during_wait, [True])
        self.assertEqual(
            call_log[:2],
            [
                "wait_for_amnezia_interface:amnezia-awg2",
                "ensure_shared_network:amnezia-awg2",
            ],
        )
        self.assertEqual(wait_kwargs_seen["container_name"], "amnezia-awg2")
        self.assertEqual(wait_kwargs_seen["timeout"], 12.0)
        self.assertEqual(wait_kwargs_seen["poll_interval"], 0.5)
        self.assertIsInstance(wait_kwargs_seen["stop_event"], threading.Event)

    def test_recover_amnezia_continues_gracefully_when_wait_times_out(self) -> None:
        docker = mock.MagicMock()
        docker.wait_for_amnezia_interface.return_value = None
        docker.sync_with_amnezia.return_value = (
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.0",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.0",
                "config_dir": "/opt/amnezia/awg",
                "last_sync_at": "2026-01-01T02:00:00Z",
            },
            [],
        )

        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()
        apply_engine.apply.return_value = _make_apply_result("amnezia-awg2")

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            interface_ready_timeout=5.0,
            interface_ready_poll_interval=1.0,
        )

        with self.assertLogs("mynet.watchers", level="WARNING") as logs:
            result = watcher.recover_amnezia("amnezia-awg2")

        self.assertTrue(result.ok)
        self.assertEqual(watcher.recovery_count, 1)
        docker.wait_for_amnezia_interface.assert_called_once()
        apply_engine.apply.assert_called_once()
        self.assertTrue(any("не появился" in msg for msg in logs.output))

    def test_interface_ready_parameter_validation(self) -> None:
        docker = mock.MagicMock()
        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()

        for bad_timeout in (-1, -0.1, True, False):
            with self.assertRaises(ValueError):
                DockerEventsWatcher(
                    self.store,
                    docker,
                    apply_engine,
                    interface_ready_timeout=bad_timeout,  # type: ignore[arg-type]
                )

        for bad_poll in (0, -0.5, True, False):
            with self.assertRaises(ValueError):
                DockerEventsWatcher(
                    self.store,
                    docker,
                    apply_engine,
                    interface_ready_poll_interval=bad_poll,  # type: ignore[arg-type]
                )

    def test_recover_amnezia_invokes_composite_recovery_callback_with_container_name(self) -> None:
        docker = mock.MagicMock()
        docker.sync_with_amnezia.return_value = (
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg2",
                "last_sync_at": "2026-01-01T02:00:00Z",
            },
            [],
        )
        apply_engine = mock.MagicMock()
        apply_engine.lock = threading.RLock()
        apply_engine.apply.return_value = _make_apply_result("amnezia-awg2")

        notified: list[tuple[str, str]] = []

        def composite_on_recovered(container_name: str) -> None:
            notified.append(("health_monitor", container_name))
            notified.append(("traffic_log_collector", container_name))

        watcher = DockerEventsWatcher(
            self.store,
            docker,
            apply_engine,
            on_amnezia_recovered=composite_on_recovered,
            interface_ready_timeout=0.0,
        )

        result = watcher.recover_amnezia("amnezia-awg2")
        self.assertTrue(result.ok)
        self.assertEqual(
            notified,
            [
                ("health_monitor", "amnezia-awg2"),
                ("traffic_log_collector", "amnezia-awg2"),
            ],
        )
        apply_engine.apply.assert_called_once()


if __name__ == "__main__":
    unittest.main()
