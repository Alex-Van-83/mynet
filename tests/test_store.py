"""Unit and multi-threaded stress tests for SettingsStore (mynet.store)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any
from unittest import mock
import unittest

from mynet.constants import (
    MAX_INTERFACES,
    SCHEMA_VERSION,
    BadRequestError,
    ConflictError,
    NotFoundError,
)
from mynet.store import SettingsStore

KEY_PRIV: str = base64.b64encode(b"\x11" * 32).decode("ascii")
KEY_PUB: str = base64.b64encode(b"\x22" * 32).decode("ascii")
KEY_PSK: str = base64.b64encode(b"\x33" * 32).decode("ascii")


def _make_awg_params(**overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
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
    }
    params.update(overrides)
    return params


def _make_interface_config(address: str = "10.9.0.2/32", **overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "address": address,
        "private_key": KEY_PRIV,
        "public_key": KEY_PUB,
        "preshared_key": "",
        "endpoint_host": "203.0.113.10",
        "endpoint_port": 51820,
        "persistent_keepalive": 25,
        "mtu": 1280,
        "awg_params": _make_awg_params(),
    }
    cfg.update(overrides)
    return cfg


class SettingsStoreInitializationTests(unittest.TestCase):
    """Initialization, persistence, reload, RLock sharing, and atomic write tests."""

    def test_creates_default_settings_and_reloads_from_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "configs" / "settings.json"
            self.assertFalse(settings_path.exists())

            store = SettingsStore(settings_path)
            self.assertTrue(settings_path.exists())
            self.assertEqual(store.path, settings_path)

            expected_default = {
                "schema_version": SCHEMA_VERSION,
                "amnezia": {
                    "container_name": "",
                    "interface": "awg0",
                    "gateway_ip": "10.8.1.1",
                    "subnet": "10.8.1.0/24",
                    "dns_ip": "10.8.1.1",
                    "config_dir": "/opt/amnezia/awg",
                    "last_sync_at": "",
                },
                "server": {
                    "network_capacity_mbps": None,
                },
                "clients": [],
                "interfaces": [],
                "tables": [],
                "dns": {
                    "enabled": False,
                    "upstream_servers": ["1.1.1.1", "8.8.8.8"],
                    "listen_port": 5353,
                    "block_doh_canaries": True,
                },
                "traffic_log": {
                    "enabled": False,
                    "sni_enabled": True,
                },
                "domain_groups": [],
                "ipsets": [],
                "routes": [],
            }
            self.assertEqual(store.get_snapshot(), expected_default)
            on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk, expected_default)

            # Populate entities and reload from disk with a fresh SettingsStore instance
            store.update_amnezia_and_clients(
                amnezia={
                    "container_name": "amnezia-awg2",
                    "interface": "awg0",
                    "gateway_ip": "10.8.1.1",
                    "subnet": "10.8.1.0/24",
                    "dns_ip": "10.8.1.1",
                    "config_dir": "/opt/amnezia/awg",
                    "last_sync_at": "2026-01-15T12:00:00Z",
                },
                clients=[
                    {
                        "id": "client_phone",
                        "public_key": KEY_PUB,
                        "name": "Смартфон",
                        "ip": "10.8.1.2",
                        "present_in_amnezia": True,
                    }
                ],
            )
            iface, _ = store.create_interface(
                name="EU-1",
                protocol="awg2",
                config=_make_interface_config(
                    "10.9.0.2/32",
                    awg_params=_make_awg_params(s3=10, s4=12),
                ),
                ping_target="1.1.1.1",
            )
            table = store.create_table(name="Основной пул", interface_ids=[iface["id"]])
            ipset = store.create_ipset(
                name="Сервисы",
                urls=["https://example.invalid/list.txt"],
                manual_entries=["198.51.100.5/24"],
                ipset_id="set_services",
            )
            route, _ = store.create_route(
                name="Маршрут сервисов",
                priority=10.5,
                action="table",
                table_id=table["id"],
                client_ids=["client_phone"],
                ipset_ids=[ipset["id"]],
            )

            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_snapshot(), store.get_snapshot())
            self.assertEqual(reloaded.get_interface(iface["id"])["linux_iface"], "mynet0")
            self.assertEqual(reloaded.get_table(table["id"])["name"], "Основной пул")
            self.assertEqual(
                reloaded.get_ipset("set_services")["manual_entries"],
                ["198.51.100.0/24"],
            )
            self.assertEqual(reloaded.get_route(route["id"])["priority"], 10.5)

    def test_shared_rlock_and_reentrant_access(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            shared_lock = threading.RLock()
            settings_path = Path(tmp_dir) / "settings.json"
            store = SettingsStore(settings_path, lock=shared_lock)
            self.assertIs(store.lock, shared_lock)

            with store.lock:
                created = store.create_ipset(
                    name="Локальный список",
                    manual_entries=["203.0.113.10"],
                )
                self.assertEqual(store.get_ipset(created["id"])["name"], "Локальный список")

    def test_deepcopy_isolation_prevents_external_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = SettingsStore(Path(tmp_dir) / "settings.json")
            iface, _ = store.create_interface(
                name="EU-1",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
            )
            iface["name"] = "MUTATED"
            iface["config"]["endpoint_port"] = 9999

            fetched = store.get_interface(iface["id"])
            self.assertEqual(fetched["name"], "EU-1")
            self.assertEqual(fetched["config"]["endpoint_port"], 51820)

            snapshot = store.get_snapshot()
            snapshot["interfaces"].clear()
            snapshot["amnezia"]["subnet"] = "172.16.0.0/16"
            self.assertEqual(len(store.list_interfaces()), 1)
            self.assertEqual(store.get_amnezia()["subnet"], "10.8.1.0/24")

    def test_no_residual_temp_files_and_cleanup_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg_dir = Path(tmp_dir) / "configs"
            settings_path = cfg_dir / "settings.json"
            store = SettingsStore(settings_path)

            for i in range(5):
                store.create_ipset(
                    name=f"Список {i}",
                    manual_entries=[f"203.0.113.{i + 1}"],
                )

            leftover = list(cfg_dir.glob(".settings.*.tmp"))
            self.assertEqual(leftover, [])

            before_failure = store.get_snapshot()
            with mock.patch("mynet.store.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    store.create_ipset(
                        name="Не должен сохраниться",
                        manual_entries=["198.51.100.1"],
                    )

            self.assertEqual(list(cfg_dir.glob(".settings.*.tmp")), [])
            self.assertEqual(store.get_snapshot(), before_failure)
            on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk, before_failure)

    def test_invalid_json_or_schema_version_raises_bad_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_json_path = Path(tmp_dir) / "bad.json"
            bad_json_path.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(BadRequestError) as ctx_json:
                SettingsStore(bad_json_path)
            self.assertEqual(ctx_json.exception.code, "INVALID_SETTINGS_JSON")

            bad_ver_path = Path(tmp_dir) / "bad_ver.json"
            bad_ver_path.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
            with self.assertRaises(BadRequestError) as ctx_ver:
                SettingsStore(bad_ver_path)
            self.assertEqual(ctx_ver.exception.code, "UNSUPPORTED_SCHEMA_VERSION")

    def test_backward_compatibility_with_legacy_settings_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            legacy_path = Path(tmp_dir) / "settings.json"
            legacy_doc = {
                "schema_version": SCHEMA_VERSION,
                "amnezia": {
                    "container_name": "amnezia-awg2",
                    "interface": "awg0",
                    "gateway_ip": "10.8.1.1",
                    "subnet": "10.8.1.0/24",
                    "dns_ip": "10.8.1.1",
                    "config_dir": "/opt/amnezia/awg",
                    "last_sync_at": "",
                },
                "clients": [],
                "interfaces": [],
                "tables": [],
                "ipsets": [
                    {
                        "id": "set_legacy",
                        "name": "Legacy Static",
                        "urls": ["https://example.invalid/list.txt"],
                        "manual_entries": ["203.0.113.10"],
                    }
                ],
                "routes": [],
            }
            legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")

            store = SettingsStore(legacy_path)
            self.assertEqual(
                store.get_dns(),
                {
                    "enabled": False,
                    "upstream_servers": ["1.1.1.1", "8.8.8.8"],
                    "listen_port": 5353,
                    "block_doh_canaries": True,
                },
            )
            self.assertEqual(
                store.get_traffic_log(),
                {"enabled": False, "sni_enabled": True},
            )
            self.assertEqual(
                store.get_server_settings(),
                {"network_capacity_mbps": None},
            )
            self.assertEqual(store.list_domain_groups(), [])
            self.assertEqual(
                store.get_ipset("set_legacy"),
                {
                    "id": "set_legacy",
                    "name": "Legacy Static",
                    "enabled": True,
                    "mode": "static",
                    "urls": ["https://example.invalid/list.txt"],
                    "manual_entries": ["203.0.113.10"],
                    "domain_group_ids": [],
                    "dynamic_ttl": 86400,
                },
            )

            # Explicit traffic_log: null and server: null also fall back cleanly to defaults
            legacy_doc["traffic_log"] = None
            legacy_doc["server"] = None
            legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
            store_null = SettingsStore(legacy_path)
            self.assertEqual(
                store_null.get_traffic_log(),
                {"enabled": False, "sni_enabled": True},
            )
            self.assertEqual(
                store_null.get_server_settings(),
                {"network_capacity_mbps": None},
            )

            # Explicit traffic_log and server sections on disk are loaded and normalized
            legacy_doc["traffic_log"] = {"enabled": True, "sni_enabled": False}
            legacy_doc["server"] = {"network_capacity_mbps": "500"}
            legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
            store_explicit = SettingsStore(legacy_path)
            self.assertEqual(
                store_explicit.get_traffic_log(),
                {"enabled": True, "sni_enabled": False},
            )
            self.assertEqual(
                store_explicit.get_server_settings(),
                {"network_capacity_mbps": 500},
            )

    def test_traffic_log_get_and_update_persistence_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "configs" / "settings.json"
            store = SettingsStore(settings_path)

            initial = store.get_traffic_log()
            self.assertEqual(initial, {"enabled": False, "sni_enabled": True})

            # Deepcopy isolation
            initial["enabled"] = True
            self.assertEqual(store.get_traffic_log(), {"enabled": False, "sni_enabled": True})

            # Partial update: enable traffic log, preserve sni_enabled=True
            updated_1 = store.update_traffic_log({"enabled": True})
            self.assertEqual(updated_1, {"enabled": True, "sni_enabled": True})
            updated_1["sni_enabled"] = False
            self.assertEqual(store.get_traffic_log(), {"enabled": True, "sni_enabled": True})

            # Partial update: disable SNI, preserve enabled=True
            updated_2 = store.update_traffic_log({"sni_enabled": False})
            self.assertEqual(updated_2, {"enabled": True, "sni_enabled": False})

            # Persisted to disk and survives reload
            on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["traffic_log"], {"enabled": True, "sni_enabled": False})
            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_traffic_log(), {"enabled": True, "sni_enabled": False})

            # Full update
            updated_3 = store.update_traffic_log({"enabled": False, "sni_enabled": True})
            self.assertEqual(updated_3, {"enabled": False, "sni_enabled": True})

            # Invalid payloads raise BadRequestError and leave state/disk untouched
            before_err = store.get_snapshot()
            for bad in (
                {"enabled": "true"},
                {"enabled": 1},
                {"enabled": None},
                {"sni_enabled": "false"},
                {"sni_enabled": 0},
                {"sni_enabled": None},
                "not-a-dict",
                None,
            ):
                with self.subTest(payload=bad):
                    with self.assertRaises(BadRequestError) as ctx:
                        store.update_traffic_log(bad)  # type: ignore[arg-type]
                    self.assertEqual(ctx.exception.http_status, 400)

            self.assertEqual(store.get_snapshot(), before_err)

    def test_server_settings_get_and_update_persistence_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "configs" / "settings.json"
            store = SettingsStore(settings_path)

            initial = store.get_server_settings()
            self.assertEqual(initial, {"network_capacity_mbps": None})

            # Deepcopy isolation
            initial["network_capacity_mbps"] = 999
            self.assertEqual(store.get_server_settings(), {"network_capacity_mbps": None})

            # Update via keyword argument and verify persistence + reload
            updated_1 = store.update_server_settings(network_capacity_mbps=1000)
            self.assertEqual(updated_1, {"network_capacity_mbps": 1000})
            self.assertIs(type(updated_1["network_capacity_mbps"]), int)
            updated_1["network_capacity_mbps"] = 42
            self.assertEqual(store.get_server_settings(), {"network_capacity_mbps": 1000})

            on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["server"], {"network_capacity_mbps": 1000})
            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_server_settings(), {"network_capacity_mbps": 1000})

            # Update via mapping payload with float string and empty dict preservation
            updated_2 = store.update_server_settings({"network_capacity_mbps": "250.5"})
            self.assertEqual(updated_2, {"network_capacity_mbps": 250.5})
            self.assertEqual(store.update_server_settings({}), {"network_capacity_mbps": 250.5})

            # Reset back to None via keyword argument and verify on disk + reload
            reset_1 = store.update_server_settings(network_capacity_mbps=None)
            self.assertEqual(reset_1, {"network_capacity_mbps": None})
            on_disk_reset = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk_reset["server"], {"network_capacity_mbps": None})
            reloaded_reset = SettingsStore(settings_path)
            self.assertEqual(reloaded_reset.get_server_settings(), {"network_capacity_mbps": None})

            # Reset via mapping payload (None and empty string)
            store.update_server_settings({"network_capacity_mbps": 500})
            self.assertEqual(
                store.update_server_settings({"network_capacity_mbps": ""}),
                {"network_capacity_mbps": None},
            )
            store.update_server_settings(network_capacity_mbps=200)
            self.assertEqual(
                store.update_server_settings({"network_capacity_mbps": None}),
                {"network_capacity_mbps": None},
            )

            # Invalid payloads/values raise BadRequestError and leave state/disk untouched
            store.update_server_settings(network_capacity_mbps=300)
            before_err = store.get_snapshot()
            for call_fn in (
                lambda: store.update_server_settings(network_capacity_mbps=0),
                lambda: store.update_server_settings(network_capacity_mbps=-5),
                lambda: store.update_server_settings(network_capacity_mbps=100001),
                lambda: store.update_server_settings(network_capacity_mbps=True),
                lambda: store.update_server_settings(network_capacity_mbps="bad"),
                lambda: store.update_server_settings({"network_capacity_mbps": float("nan")}),
                lambda: store.update_server_settings("not-a-dict"),  # type: ignore[arg-type]
                lambda: store.update_server_settings(None),
            ):
                with self.assertRaises(BadRequestError) as ctx:
                    call_fn()
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "VALIDATION_ERROR")

            self.assertEqual(store.get_snapshot(), before_err)
            self.assertEqual(json.loads(settings_path.read_text(encoding="utf-8")), before_err)
            self.assertEqual(
                json.loads(settings_path.read_text(encoding="utf-8")),
                before_err,
            )


class SettingsStoreCrudAndIntegrityTests(unittest.TestCase):
    """Full CRUD lifecycle, linux_iface reuse, sorting, warnings, and 409 integrity checks."""

    def test_full_crud_lifecycle_and_route_priority_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "configs" / "settings.json"
            store = SettingsStore(settings_path)

            sync_res = store.update_amnezia_and_clients(
                amnezia={
                    "container_name": "amnezia-awg2",
                    "subnet": "10.8.1.5/24",
                    "last_sync_at": "2026-02-01T10:00:00Z",
                },
                clients=[
                    {
                        "id": "c_active",
                        "public_key": KEY_PUB,
                        "name": "Ноутбук",
                        "ip": "10.8.1.2",
                        "present_in_amnezia": True,
                    },
                    {
                        "id": "c_missing",
                        "public_key": KEY_PSK,
                        "name": "Старый телефон",
                        "ip": "10.8.1.3",
                        "present_in_amnezia": False,
                    },
                ],
            )
            self.assertEqual(sync_res["amnezia"]["subnet"], "10.8.1.0/24")
            self.assertEqual(len(store.list_clients()), 2)

            # Interfaces CRUD + warnings
            iface1, warn1 = store.create_interface(
                name="  EU-1  ",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
                ping_target="1.1.1.1",
            )
            self.assertEqual(warn1, [])
            self.assertRegex(iface1["id"], r"^if_[0-9a-f]{8}$")
            self.assertEqual(iface1["linux_iface"], "mynet0")
            self.assertEqual(iface1["name"], "EU-1")
            self.assertTrue(iface1["enabled"])

            # Duplicate upstream IP triggers DUPLICATE_UPSTREAM_IP warning
            iface2, warn2 = store.create_interface(
                name="EU-2",
                protocol="awg2",
                config=_make_interface_config(
                    "10.9.0.2/32",
                    endpoint_host="203.0.113.20",
                    awg_params=_make_awg_params(s3=8, s4=12),
                ),
            )
            self.assertEqual(iface2["linux_iface"], "mynet1")
            self.assertEqual(len(warn2), 1)
            self.assertEqual(warn2[0]["code"], "DUPLICATE_UPSTREAM_IP")
            self.assertEqual(warn2[0]["conflicting_interface_ids"], [iface1["id"]])
            self.assertEqual(
                store.get_interface_warnings(iface1["id"])[0]["conflicting_interface_ids"],
                [iface2["id"]],
            )

            # Update interface2 address -> removes duplicate IP warning and keeps mynet1
            iface2_updated, warn2_updated = store.update_interface(
                iface2["id"],
                name="EU-2 Updated",
                protocol="awg2",
                config=_make_interface_config(
                    "10.9.0.3/32",
                    endpoint_host="203.0.113.20",
                    awg_params=_make_awg_params(s3=8, s4=12),
                ),
                ping_target="8.8.8.8",
            )
            self.assertEqual(warn2_updated, [])
            self.assertEqual(iface2_updated["linux_iface"], "mynet1")
            self.assertEqual(iface2_updated["name"], "EU-2 Updated")
            self.assertEqual(iface2_updated["ping_target"], "8.8.8.8")
            self.assertEqual(store.get_interface_warnings(iface1["id"]), [])

            toggled_iface = store.toggle_interface(iface1["id"])
            self.assertFalse(toggled_iface["enabled"])
            toggled_iface = store.toggle_interface(iface1["id"], enabled=True)
            self.assertTrue(toggled_iface["enabled"])

            # Subnet conflict and AWG2 incompatible container checks via store
            with self.assertRaises(BadRequestError) as ctx_sub:
                store.create_interface(
                    name="Conflict",
                    protocol="awg1",
                    config=_make_interface_config("10.8.1.25/32"),
                )
            self.assertEqual(ctx_sub.exception.code, "SUBNET_CONFLICT")

            # Tables CRUD
            tbl = store.create_table(
                name="Пул Европа",
                interface_ids=[iface1["id"], iface2["id"]],
            )
            self.assertRegex(tbl["id"], r"^tbl_[0-9a-f]{8}$")
            self.assertEqual(len(store.list_tables()), 1)

            tbl_updated = store.update_table(
                tbl["id"],
                name="Пул EU Основной",
                interface_ids=[iface1["id"]],
            )
            self.assertEqual(tbl_updated["name"], "Пул EU Основной")
            self.assertEqual(tbl_updated["interface_ids"], [iface1["id"]])

            # IPSets CRUD (auto ID and explicit ID + duplicate check)
            ipset_auto = store.create_ipset(
                name="Авто список",
                manual_entries=["203.0.113.10", "198.51.100.7/24"],
            )
            self.assertRegex(ipset_auto["id"], r"^set_[0-9a-f]{8}$")
            self.assertEqual(len(ipset_auto["id"]), 12)

            ipset_custom = store.create_ipset(
                name="Медиа",
                urls=["https://example.invalid/media.txt"],
                ipset_id="media_v4",
            )
            self.assertEqual(ipset_custom["id"], "media_v4")

            with self.assertRaises(ConflictError) as ctx_dup_ipset:
                store.create_ipset(
                    name="Дубликат",
                    manual_entries=["203.0.113.99"],
                    ipset_id="media_v4",
                )
            self.assertEqual(ctx_dup_ipset.exception.http_status, 409)
            self.assertEqual(ctx_dup_ipset.exception.code, "DUPLICATE_ID")

            ipset_custom_upd = store.update_ipset(
                "media_v4",
                name="Медиа обновлённый",
                urls=["https://example.invalid/media-v2.txt"],
                manual_entries=["192.0.2.0/24"],
            )
            self.assertEqual(ipset_custom_upd["name"], "Медиа обновлённый")
            self.assertEqual(ipset_custom_upd["manual_entries"], ["192.0.2.0/24"])

            # Routes CRUD + priority sorting + missing client warnings
            r_low, _ = store.create_route(
                name="Низкий приоритет",
                priority=50,
                action="direct",
            )
            r_high, r_high_warn = store.create_route(
                name="Высокий приоритет",
                priority="2.5",
                action="table",
                table_id=tbl["id"],
                client_ids=["c_active", "c_missing"],
                ipset_ids=[ipset_auto["id"], "media_v4"],
            )
            self.assertEqual(len(r_high_warn), 1)
            self.assertEqual(r_high_warn[0]["code"], "CLIENT_MISSING_IN_AMNEZIA")
            self.assertEqual(store.get_route_warnings(r_high["id"])[0]["missing_client_ids"], ["c_missing"])
            self.assertIn(r_high["id"], store.collect_warnings()["routes"])

            r_tie_1, _ = store.create_route(
                name="Равный приоритет A",
                priority=10,
                action="drop",
            )
            r_tie_2, _ = store.create_route(
                name="Равный приоритет B",
                priority=10.0,
                action="direct",
            )

            expected_tie_order = sorted([r_tie_1["id"], r_tie_2["id"]])
            expected_order = [r_high["id"], *expected_tie_order, r_low["id"]]
            self.assertEqual([r["id"] for r in store.list_routes()], expected_order)

            disk_routes = json.loads(settings_path.read_text(encoding="utf-8"))["routes"]
            self.assertEqual([r["id"] for r in disk_routes], expected_order)

            # Update route priority -> re-sorts in memory and on disk
            store.update_route(
                r_low["id"],
                name="Стал самым первым",
                priority=0,
                action="direct",
            )
            self.assertEqual(store.list_routes()[0]["id"], r_low["id"])
            disk_routes_after = json.loads(settings_path.read_text(encoding="utf-8"))["routes"]
            self.assertEqual(disk_routes_after[0]["id"], r_low["id"])

            # Toggle and delete route
            toggled_route = store.toggle_route(r_low["id"])
            self.assertFalse(toggled_route["enabled"])
            store.delete_route(r_low["id"])
            with self.assertRaises(NotFoundError):
                store.get_route(r_low["id"])

    def test_linux_iface_allocation_reuse_and_max_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = SettingsStore(Path(tmp_dir) / "settings.json")

            if0, _ = store.create_interface(
                name="T0",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
            )
            if1, _ = store.create_interface(
                name="T1",
                protocol="awg1",
                config=_make_interface_config("10.9.0.3/32"),
            )
            if2, _ = store.create_interface(
                name="T2",
                protocol="awg1",
                config=_make_interface_config("10.9.0.4/32"),
            )
            self.assertEqual(
                [if0["linux_iface"], if1["linux_iface"], if2["linux_iface"]],
                ["mynet0", "mynet1", "mynet2"],
            )

            # Free mynet0 -> next created tunnel must reuse mynet0
            store.delete_interface(if0["id"])
            if0_reused, _ = store.create_interface(
                name="T0-Reused",
                protocol="awg1",
                config=_make_interface_config("10.9.0.5/32"),
            )
            self.assertEqual(if0_reused["linux_iface"], "mynet0")

            # Next tunnel gets mynet3
            if3, _ = store.create_interface(
                name="T3",
                protocol="awg1",
                config=_make_interface_config("10.9.0.6/32"),
            )
            self.assertEqual(if3["linux_iface"], "mynet3")

            # Fill up remaining slots up to MAX_INTERFACES (99)
            while len(store.list_interfaces()) < MAX_INTERFACES:
                idx = len(store.list_interfaces())
                octet3, octet4 = divmod(idx + 10, 250)
                store.create_interface(
                    name=f"Extra-{idx}",
                    protocol="awg1",
                    config=_make_interface_config(f"10.10.{octet3}.{octet4 + 1}/32"),
                )

            with self.assertRaises(ConflictError) as ctx_max:
                store.create_interface(
                    name="Overflow",
                    protocol="awg1",
                    config=_make_interface_config("10.11.0.2/32"),
                )
            self.assertEqual(ctx_max.exception.http_status, 409)
            self.assertEqual(ctx_max.exception.code, "MAX_INTERFACES_REACHED")

    def test_referential_integrity_409_conflict_and_delete_after_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = SettingsStore(Path(tmp_dir) / "settings.json")

            iface1, _ = store.create_interface(
                name="EU-1",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
            )
            iface2, _ = store.create_interface(
                name="EU-2",
                protocol="awg1",
                config=_make_interface_config("10.9.0.3/32"),
            )
            table = store.create_table(
                name="Основной пул",
                interface_ids=[iface1["id"], iface2["id"]],
            )
            ipset = store.create_ipset(
                name="Сервисы",
                manual_entries=["203.0.113.10"],
            )
            # Disabled route still enforces referential integrity
            route, _ = store.create_route(
                name="Отключённое правило",
                priority=10,
                action="table",
                table_id=table["id"],
                ipset_ids=[ipset["id"]],
                enabled=False,
            )

            with self.assertRaises(ConflictError) as ctx_if:
                store.delete_interface(iface1["id"])
            self.assertEqual(ctx_if.exception.http_status, 409)
            self.assertEqual(ctx_if.exception.code, "ENTITY_IN_USE")
            self.assertEqual(ctx_if.exception.details["used_by"], [table["id"]])

            with self.assertRaises(ConflictError) as ctx_tbl:
                store.delete_table(table["id"])
            self.assertEqual(ctx_tbl.exception.http_status, 409)
            self.assertEqual(ctx_tbl.exception.code, "ENTITY_IN_USE")
            self.assertEqual(ctx_tbl.exception.details["used_by"], [route["id"]])

            with self.assertRaises(ConflictError) as ctx_set:
                store.delete_ipset(ipset["id"])
            self.assertEqual(ctx_set.exception.http_status, 409)
            self.assertEqual(ctx_set.exception.code, "ENTITY_IN_USE")
            self.assertEqual(ctx_set.exception.details["used_by"], [route["id"]])

            # Unlink iface1 from table -> iface1 can now be deleted
            store.update_table(
                table["id"],
                name="Основной пул",
                interface_ids=[iface2["id"]],
            )
            store.delete_interface(iface1["id"])
            self.assertEqual([i["id"] for i in store.list_interfaces()], [iface2["id"]])

            # Switch route action to direct and empty ipset_ids -> table and ipset can be deleted
            store.update_route(
                route["id"],
                name="Отключённое правило",
                priority=10,
                action="direct",
                ipset_ids=[],
                enabled=False,
            )
            store.delete_ipset(ipset["id"])
            store.delete_table(table["id"])
            store.delete_interface(iface2["id"])
            store.delete_route(route["id"])

            self.assertEqual(store.list_interfaces(), [])
            self.assertEqual(store.list_tables(), [])
            self.assertEqual(store.list_ipsets(), [])
            self.assertEqual(store.list_routes(), [])

    def test_dns_domain_groups_and_dynamic_ipsets_crud_and_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            store = SettingsStore(settings_path)

            # DNS get/update (partial & full)
            self.assertFalse(store.get_dns()["enabled"])
            updated_dns = store.update_dns({"enabled": True})
            self.assertEqual(
                updated_dns,
                {
                    "enabled": True,
                    "upstream_servers": ["1.1.1.1", "8.8.8.8"],
                    "listen_port": 5353,
                    "block_doh_canaries": True,
                },
            )
            updated_dns_2 = store.update_dns(
                {
                    "upstream_servers": ["9.9.9.9", "1.0.0.1", "9.9.9.9"],
                    "listen_port": 5354,
                    "block_doh_canaries": False,
                }
            )
            self.assertEqual(
                updated_dns_2,
                {
                    "enabled": True,
                    "upstream_servers": ["9.9.9.9", "1.0.0.1"],
                    "listen_port": 5354,
                    "block_doh_canaries": False,
                },
            )

            # Domain groups CRUD
            dg_auto = store.create_domain_group(
                {
                    "name": "  YouTube  ",
                    "manual_domains": ["*.youtube.com", "domain:youtu.be"],
                }
            )
            self.assertRegex(dg_auto["id"], r"^dg_[0-9a-f]{8}$")
            self.assertEqual(dg_auto["name"], "YouTube")
            self.assertEqual(dg_auto["manual_domains"], ["youtube.com", "youtu.be"])
            self.assertEqual(dg_auto["urls"], [])

            dg_custom = store.create_domain_group(
                {
                    "id": "dg_openai",
                    "name": "OpenAI",
                    "urls": ["https://example.invalid/openai.txt"],
                }
            )
            self.assertEqual(dg_custom["id"], "dg_openai")

            with self.assertRaises(ConflictError) as ctx_dup_dg:
                store.create_domain_group(
                    {
                        "id": "dg_openai",
                        "name": "Dup",
                        "manual_domains": ["openai.com"],
                    }
                )
            self.assertEqual(ctx_dup_dg.exception.http_status, 409)
            self.assertEqual(ctx_dup_dg.exception.code, "DUPLICATE_ID")

            dg_updated = store.update_domain_group(
                "dg_openai",
                {
                    "name": "OpenAI Updated",
                    "urls": ["https://example.invalid/openai-v2.txt"],
                    "manual_domains": ["chatgpt.com"],
                },
            )
            self.assertEqual(dg_updated["name"], "OpenAI Updated")
            self.assertEqual(dg_updated["manual_domains"], ["chatgpt.com"])

            # Dynamic IPSet referencing domain groups
            dyn_set = store.create_ipset(
                name="YouTube Dyn",
                mode="dynamic",
                domain_group_ids=[dg_auto["id"], "dg_openai"],
                dynamic_ttl=7200,
                ipset_id="set_yt_dyn",
            )
            self.assertEqual(
                dyn_set,
                {
                    "id": "set_yt_dyn",
                    "name": "YouTube Dyn",
                    "enabled": True,
                    "mode": "dynamic",
                    "urls": [],
                    "manual_entries": [],
                    "domain_group_ids": [dg_auto["id"], "dg_openai"],
                    "dynamic_ttl": 7200,
                },
            )

            # Unknown domain group rejected
            with self.assertRaises(BadRequestError) as ctx_unk_dg:
                store.create_ipset(
                    name="Bad Dyn",
                    mode="dynamic",
                    domain_group_ids=["dg_nonexistent"],
                )
            self.assertEqual(ctx_unk_dg.exception.code, "UNKNOWN_DOMAIN_GROUP")

            # Deleting referenced domain group raises 409 Conflict
            with self.assertRaises(ConflictError) as ctx_in_use:
                store.delete_domain_group(dg_auto["id"])
            self.assertEqual(ctx_in_use.exception.http_status, 409)
            self.assertEqual(ctx_in_use.exception.code, "ENTITY_IN_USE")
            self.assertEqual(ctx_in_use.exception.details["used_by"], ["set_yt_dyn"])

            # Reload from disk preserves dns, domain_groups, dynamic ipsets
            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_snapshot(), store.get_snapshot())

            # Unlink dg_auto from dyn_set -> deletion succeeds and returns deleted record
            store.update_ipset(
                "set_yt_dyn",
                name="OpenAI Dyn",
                mode="dynamic",
                domain_group_ids=["dg_openai"],
                dynamic_ttl=3600,
            )
            deleted_dg = store.delete_domain_group(dg_auto["id"])
            self.assertEqual(deleted_dg["id"], dg_auto["id"])
            with self.assertRaises(NotFoundError):
                store.get_domain_group(dg_auto["id"])

    def test_not_found_errors_for_missing_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = SettingsStore(Path(tmp_dir) / "settings.json")

            for fn in (
                lambda: store.get_interface("if_missing"),
                lambda: store.get_interface_warnings("if_missing"),
                lambda: store.toggle_interface("if_missing"),
                lambda: store.delete_interface("if_missing"),
                lambda: store.update_interface(
                    "if_missing",
                    name="X",
                    protocol="awg1",
                    config=_make_interface_config(),
                ),
                lambda: store.get_table("tbl_missing"),
                lambda: store.toggle_table("tbl_missing"),
                lambda: store.update_table("tbl_missing", name="X", interface_ids=["if_1"]),
                lambda: store.delete_table("tbl_missing"),
                lambda: store.get_ipset("set_missing"),
                lambda: store.toggle_ipset("set_missing"),
                lambda: store.update_ipset(
                    "set_missing",
                    name="X",
                    manual_entries=["203.0.113.1"],
                ),
                lambda: store.delete_ipset("set_missing"),
                lambda: store.get_domain_group("dg_missing"),
                lambda: store.toggle_domain_group("dg_missing"),
                lambda: store.update_domain_group(
                    "dg_missing",
                    {"name": "X", "manual_domains": ["example.com"]},
                ),
                lambda: store.delete_domain_group("dg_missing"),
                lambda: store.get_client("client_missing"),
                lambda: store.toggle_client("client_missing"),
                lambda: store.set_client_admin("client_missing", True),
                lambda: store.get_route("route_missing"),
                lambda: store.get_route_warnings("route_missing"),
                lambda: store.toggle_route("route_missing"),
                lambda: store.delete_route("route_missing"),
                lambda: store.update_route(
                    "route_missing",
                    name="X",
                    priority=1,
                    action="direct",
                ),
            ):
                with self.assertRaises(NotFoundError) as ctx:
                    fn()
                self.assertEqual(ctx.exception.http_status, 404)
                self.assertEqual(ctx.exception.code, "NOT_FOUND")

    def test_runtime_fields_and_passwords_are_never_written_to_settings_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            store = SettingsStore(settings_path)

            store.update_amnezia_and_clients(
                amnezia={
                    "container_name": "amnezia-awg2",
                    "password": "secret-admin-password",
                    "last_error": "should-be-stripped",
                },
                clients=[
                    {
                        "id": "c1",
                        "public_key": KEY_PUB,
                        "name": "Телефон",
                        "ip": "10.8.1.2",
                        "present_in_amnezia": True,
                        "rx_bytes": 123456,
                        "password_hash": "hash",
                    }
                ],
            )
            cfg_with_extra = _make_interface_config("10.9.0.2/32")
            cfg_with_extra["last_error"] = "handshake timeout"
            cfg_with_extra["password"] = "secret"
            store.create_interface(name="EU-1", protocol="awg1", config=cfg_with_extra)
            store.create_ipset(name="IPSet-1", manual_entries=["203.0.113.1"])

            raw_text = settings_path.read_text(encoding="utf-8")
            for forbidden in (
                "last_update_at",
                "entry_count",
                "last_error",
                "password",
                "password_hash",
                "rx_bytes",
            ):
                self.assertNotIn(forbidden, raw_text)


class SettingsStoreToggleAndAdminTests(unittest.TestCase):
    """Tests for entity enabled flags, toggle_* methods, legacy loading, and admin safeguards."""

    def test_legacy_settings_defaults_duplicate_admin_dedup_and_invalid_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            legacy_doc: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "amnezia": {
                    "container_name": "amnezia-awg2",
                    "interface": "awg0",
                    "gateway_ip": "10.8.1.1",
                    "subnet": "10.8.1.0/24",
                    "dns_ip": "10.8.1.1",
                    "config_dir": "/opt/amnezia/awg",
                    "last_sync_at": "",
                },
                "clients": [
                    {
                        "id": "c_legacy",
                        "public_key": KEY_PUB,
                        "name": "Телефон",
                        "ip": "10.8.1.2",
                        "present_in_amnezia": True,
                    }
                ],
                "interfaces": [
                    {
                        "id": "if_1",
                        "name": "EU-1",
                        "linux_iface": "mynet0",
                        "enabled": True,
                        "protocol": "awg1",
                        "ping_target": None,
                        "config": _make_interface_config("10.9.0.2/32"),
                    }
                ],
                "tables": [
                    {
                        "id": "tbl_legacy",
                        "name": "Legacy Table",
                        "interface_ids": ["if_1"],
                    }
                ],
                "domain_groups": [
                    {
                        "id": "dg_legacy",
                        "name": "Legacy DG",
                        "urls": [],
                        "manual_domains": ["example.com"],
                    }
                ],
                "ipsets": [
                    {
                        "id": "set_legacy",
                        "name": "Legacy Set",
                        "urls": [],
                        "manual_entries": ["203.0.113.10"],
                    }
                ],
                "routes": [],
            }
            settings_path.write_text(json.dumps(legacy_doc), encoding="utf-8")

            store = SettingsStore(settings_path)
            self.assertIs(store.get_table("tbl_legacy")["enabled"], True)
            self.assertIs(store.get_domain_group("dg_legacy")["enabled"], True)
            self.assertIs(store.get_ipset("set_legacy")["enabled"], True)
            self.assertEqual(
                store.get_client("c_legacy"),
                {
                    "id": "c_legacy",
                    "public_key": KEY_PUB,
                    "name": "Телефон",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
            )
            self.assertIsNone(store.get_active_admin_client_id())

            # Duplicate is_admin on disk: keeps first live+enabled admin
            dup_live_doc = json.loads(json.dumps(legacy_doc))
            dup_live_doc["clients"] = [
                {
                    "id": "c_removed",
                    "public_key": KEY_PRIV,
                    "name": "Removed",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": "c_disabled",
                    "public_key": KEY_PUB,
                    "name": "Disabled",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": True,
                },
                {
                    "id": "c_live_1",
                    "public_key": KEY_PSK,
                    "name": "Live 1",
                    "ip": "10.8.1.4",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": "c_live_2",
                    "public_key": KEY_PSK,
                    "name": "Live 2",
                    "ip": "10.8.1.5",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                },
            ]
            settings_path.write_text(json.dumps(dup_live_doc), encoding="utf-8")
            store_dup_live = SettingsStore(settings_path)
            admins = [c["id"] for c in store_dup_live.list_clients() if c["is_admin"]]
            self.assertEqual(admins, ["c_live_1"])
            self.assertEqual(store_dup_live.get_active_admin_client_id(), "c_live_1")

            # Duplicate is_admin when none are live+enabled: keeps first in list
            dup_none_live_doc = json.loads(json.dumps(legacy_doc))
            dup_none_live_doc["clients"] = [
                {
                    "id": "c_removed_1",
                    "public_key": KEY_PRIV,
                    "name": "Removed 1",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": "c_disabled_2",
                    "public_key": KEY_PUB,
                    "name": "Disabled 2",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": True,
                },
            ]
            settings_path.write_text(json.dumps(dup_none_live_doc), encoding="utf-8")
            store_dup_none = SettingsStore(settings_path)
            admins_none = [c["id"] for c in store_dup_none.list_clients() if c["is_admin"]]
            self.assertEqual(admins_none, ["c_removed_1"])
            self.assertIsNone(store_dup_none.get_active_admin_client_id())

            # Non-boolean enabled in tables / domain_groups / ipsets / clients fails on load
            for section, field, bad_val in (
                ("tables", "enabled", "yes"),
                ("tables", "enabled", None),
                ("domain_groups", "enabled", 1),
                ("ipsets", "enabled", "false"),
                ("clients", "enabled", "yes"),
                ("clients", "is_admin", 1),
            ):
                with self.subTest(section=section, field=field, bad_val=bad_val):
                    broken = json.loads(json.dumps(legacy_doc))
                    broken[section][0][field] = bad_val
                    settings_path.write_text(json.dumps(broken), encoding="utf-8")
                    with self.assertRaises(BadRequestError) as ctx:
                        SettingsStore(settings_path)
                    self.assertEqual(ctx.exception.http_status, 400)

    def test_toggle_table_domain_group_and_ipset_and_update_preserves_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            store = SettingsStore(settings_path)
            iface, _ = store.create_interface(
                name="EU-1",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
            )

            # Tables: default enabled=True, explicit enabled=False, toggle, update preserves
            tbl = store.create_table(name="Pool A", interface_ids=[iface["id"]])
            self.assertIs(tbl["enabled"], True)

            tbl_off = store.create_table(
                name="Pool B",
                interface_ids=[iface["id"]],
                enabled=False,
            )
            self.assertIs(tbl_off["enabled"], False)

            toggled = store.toggle_table(tbl["id"])
            self.assertIs(toggled["enabled"], False)
            self.assertIs(store.toggle_table(tbl["id"])["enabled"], True)
            self.assertIs(store.toggle_table(tbl["id"], enabled=False)["enabled"], False)
            self.assertIs(store.toggle_table(tbl["id"], enabled=False)["enabled"], False)

            # update_table without enabled preserves False; explicit True enables it
            upd_tbl = store.update_table(
                tbl["id"],
                name="Pool A Renamed",
                interface_ids=[iface["id"]],
            )
            self.assertIs(upd_tbl["enabled"], False)
            upd_tbl_on = store.update_table(
                tbl["id"],
                name="Pool A Enabled",
                interface_ids=[iface["id"]],
                enabled=True,
            )
            self.assertIs(upd_tbl_on["enabled"], True)

            with self.assertRaises(BadRequestError):
                store.toggle_table(tbl["id"], enabled="yes")  # type: ignore[arg-type]

            # Domain groups: default True, explicit False, toggle, update preserves when omitted/None
            dg = store.create_domain_group(
                {"id": "dg_video", "name": "Video", "manual_domains": ["youtube.com"]}
            )
            self.assertIs(dg["enabled"], True)
            dg_off = store.create_domain_group(
                {
                    "id": "dg_paused",
                    "name": "Paused",
                    "manual_domains": ["example.org"],
                    "enabled": False,
                }
            )
            self.assertIs(dg_off["enabled"], False)

            self.assertIs(store.toggle_domain_group("dg_video")["enabled"], False)
            self.assertIs(store.toggle_domain_group("dg_video", enabled=True)["enabled"], True)
            self.assertIs(store.toggle_domain_group("dg_video", enabled=False)["enabled"], False)

            upd_dg_omit = store.update_domain_group(
                "dg_video",
                {"name": "Video Renamed", "manual_domains": ["youtu.be"]},
            )
            self.assertIs(upd_dg_omit["enabled"], False)
            upd_dg_none = store.update_domain_group(
                "dg_video",
                {"name": "Video Still Off", "manual_domains": ["youtu.be"], "enabled": None},
            )
            self.assertIs(upd_dg_none["enabled"], False)
            upd_dg_on = store.update_domain_group(
                "dg_video",
                {"name": "Video On", "manual_domains": ["youtu.be"], "enabled": True},
            )
            self.assertIs(upd_dg_on["enabled"], True)

            with self.assertRaises(BadRequestError):
                store.toggle_domain_group("dg_video", enabled=1)  # type: ignore[arg-type]

            # Ipsets (static & dynamic): default True, explicit False, toggle, update preserves
            ipset_static = store.create_ipset(
                name="Static Set",
                manual_entries=["203.0.113.10"],
                ipset_id="set_static",
            )
            self.assertIs(ipset_static["enabled"], True)

            ipset_dyn = store.create_ipset(
                name="Dynamic Set",
                mode="dynamic",
                domain_group_ids=["dg_video"],
                ipset_id="set_dyn",
                enabled=False,
            )
            self.assertIs(ipset_dyn["enabled"], False)

            self.assertIs(store.toggle_ipset("set_static")["enabled"], False)
            self.assertIs(store.toggle_ipset("set_static")["enabled"], True)
            self.assertIs(store.toggle_ipset("set_static", enabled=False)["enabled"], False)

            upd_set = store.update_ipset(
                "set_static",
                name="Static Updated",
                manual_entries=["203.0.113.11"],
            )
            self.assertIs(upd_set["enabled"], False)
            upd_set_on = store.update_ipset(
                "set_static",
                name="Static Re-enabled",
                manual_entries=["203.0.113.11"],
                enabled=True,
            )
            self.assertIs(upd_set_on["enabled"], True)

            with self.assertRaises(BadRequestError):
                store.toggle_ipset("set_static", enabled="false")  # type: ignore[arg-type]

            # Reload from disk confirms persistence
            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_snapshot(), store.get_snapshot())
            self.assertIs(reloaded.get_table(tbl_off["id"])["enabled"], False)
            self.assertIs(reloaded.get_domain_group("dg_paused")["enabled"], False)
            self.assertIs(reloaded.get_ipset("set_dyn")["enabled"], False)

    def test_client_admin_role_and_toggle_client_safeguards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            store = SettingsStore(settings_path)

            base_clients = [
                {
                    "id": "c_laptop",
                    "public_key": KEY_PRIV,
                    "name": "Ноутбук",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                },
                {
                    "id": "c_phone",
                    "public_key": KEY_PUB,
                    "name": "Телефон",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                },
                {
                    "id": "c_tablet",
                    "public_key": KEY_PSK,
                    "name": "Планшет",
                    "ip": "10.8.1.4",
                    "present_in_amnezia": True,
                },
                {
                    "id": "c_removed",
                    "public_key": KEY_PSK,
                    "name": "Удалённый",
                    "ip": "10.8.1.5",
                    "present_in_amnezia": False,
                },
            ]
            store.update_amnezia_and_clients(
                amnezia={"container_name": "amnezia-awg2"},
                clients=base_clients,
            )

            # Deepcopy isolation on get_client
            fetched = store.get_client("c_laptop")
            self.assertIs(fetched["enabled"], True)
            self.assertIs(fetched["is_admin"], False)
            fetched["is_admin"] = True
            self.assertIs(store.get_client("c_laptop")["is_admin"], False)
            self.assertIsNone(store.get_active_admin_client_id())

            # 1. Cannot disable any client without an assigned active admin (409 ADMIN_NOT_ASSIGNED)
            with self.assertRaises(ConflictError) as ctx_no_admin:
                store.toggle_client("c_phone")
            self.assertEqual(ctx_no_admin.exception.http_status, 409)
            self.assertEqual(ctx_no_admin.exception.code, "ADMIN_NOT_ASSIGNED")
            self.assertEqual(ctx_no_admin.exception.details, {"client_id": "c_phone"})

            # Non-bool is_admin or enabled rejected with 400
            for bad_bool in ("true", 1, 0, None):
                with self.subTest(bad_is_admin=bad_bool):
                    with self.assertRaises(BadRequestError) as ctx_bad_admin:
                        store.set_client_admin("c_laptop", bad_bool)  # type: ignore[arg-type]
                    self.assertEqual(ctx_bad_admin.exception.http_status, 400)
                    self.assertEqual(ctx_bad_admin.exception.details.get("field"), "is_admin")

            with self.assertRaises(BadRequestError):
                store.toggle_client("c_phone", enabled="false")  # type: ignore[arg-type]

            # 2. Cannot assign removed client as admin (400 INVALID_ADMIN_CLIENT)
            with self.assertRaises(BadRequestError) as ctx_removed:
                store.set_client_admin("c_removed", True)
            self.assertEqual(ctx_removed.exception.http_status, 400)
            self.assertEqual(ctx_removed.exception.code, "INVALID_ADMIN_CLIENT")
            self.assertEqual(ctx_removed.exception.details["present_in_amnezia"], False)

            # 3. Assign c_laptop as admin
            admin_rec = store.set_client_admin("c_laptop", True)
            self.assertIs(admin_rec["is_admin"], True)
            self.assertEqual(store.get_active_admin_client_id(), "c_laptop")

            # 4. Cannot disable admin itself (409 CANNOT_DISABLE_ADMIN)
            with self.assertRaises(ConflictError) as ctx_self:
                store.toggle_client("c_laptop")
            self.assertEqual(ctx_self.exception.http_status, 409)
            self.assertEqual(ctx_self.exception.code, "CANNOT_DISABLE_ADMIN")
            self.assertEqual(
                ctx_self.exception.details,
                {"client_id": "c_laptop", "admin_client_id": "c_laptop"},
            )
            # Idempotent enable=True on admin succeeds
            self.assertIs(store.toggle_client("c_laptop", enabled=True)["enabled"], True)

            # 5. Disable another client c_phone succeeds and persists
            disabled_phone = store.toggle_client("c_phone")
            self.assertIs(disabled_phone["enabled"], False)
            self.assertIs(SettingsStore(settings_path).get_client("c_phone")["enabled"], False)

            # 6. Cannot assign disabled client as admin (400 INVALID_ADMIN_CLIENT)
            with self.assertRaises(BadRequestError) as ctx_dis_admin:
                store.set_client_admin("c_phone", True)
            self.assertEqual(ctx_dis_admin.exception.http_status, 400)
            self.assertEqual(ctx_dis_admin.exception.code, "INVALID_ADMIN_CLIENT")
            self.assertEqual(ctx_dis_admin.exception.details["enabled"], False)

            # 7. Cannot revoke admin role while any client is disabled
            with self.assertRaises(ConflictError) as ctx_revoke:
                store.set_client_admin("c_laptop", False)
            self.assertEqual(ctx_revoke.exception.http_status, 409)
            self.assertEqual(
                ctx_revoke.exception.code,
                "ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED",
            )
            self.assertEqual(ctx_revoke.exception.details, {"client_id": "c_laptop"})

            # Setting is_admin=False on a non-admin is a safe no-op even with disabled clients
            self.assertIs(store.set_client_admin("c_tablet", False)["is_admin"], False)

            # 8. Transfer admin role to c_tablet -> auto-clears is_admin on c_laptop
            new_admin = store.set_client_admin("c_tablet", True)
            self.assertIs(new_admin["is_admin"], True)
            self.assertIs(store.get_client("c_laptop")["is_admin"], False)
            self.assertEqual(store.get_active_admin_client_id(), "c_tablet")

            # 9. Sync without enabled/is_admin fields preserves existing flags
            store.update_amnezia_and_clients(
                amnezia={"last_sync_at": "2026-03-01T00:00:00Z"},
                clients=base_clients,
            )
            self.assertIs(store.get_client("c_tablet")["is_admin"], True)
            self.assertIs(store.get_client("c_phone")["enabled"], False)

            # 10. Previous admin becomes present_in_amnezia=False -> no active admin
            clients_admin_gone = json.loads(json.dumps(base_clients))
            for c in clients_admin_gone:
                if c["id"] == "c_tablet":
                    c["present_in_amnezia"] = False
            store.update_amnezia_and_clients(
                amnezia={"last_sync_at": "2026-03-01T01:00:00Z"},
                clients=clients_admin_gone,
            )
            self.assertIs(store.get_client("c_tablet")["is_admin"], True)
            self.assertIsNone(store.get_active_admin_client_id())

            # Cannot disable c_laptop while admin is missing in Amnezia
            with self.assertRaises(ConflictError) as ctx_gone:
                store.toggle_client("c_laptop", enabled=False)
            self.assertEqual(ctx_gone.exception.http_status, 409)
            self.assertEqual(ctx_gone.exception.code, "ADMIN_NOT_ASSIGNED")

            # Re-enabling disabled c_phone is ALWAYS allowed even without active admin
            reenabled_phone = store.toggle_client("c_phone")
            self.assertIs(reenabled_phone["enabled"], True)

            # Assigning c_laptop as admin auto-clears is_admin from removed c_tablet
            store.set_client_admin("c_laptop", True)
            self.assertIs(store.get_client("c_laptop")["is_admin"], True)
            self.assertIs(store.get_client("c_tablet")["is_admin"], False)
            self.assertEqual(store.get_active_admin_client_id(), "c_laptop")

            # 11. Now that all clients are enabled, revoking admin role succeeds
            revoked = store.set_client_admin("c_laptop", False)
            self.assertIs(revoked["is_admin"], False)
            self.assertIsNone(store.get_active_admin_client_id())
            self.assertIsNone(SettingsStore(settings_path).get_active_admin_client_id())


class SettingsStoreConcurrencyTests(unittest.TestCase):
    """Multi-threaded stress tests (8 threads x 25 operations)."""

    def test_multithreaded_stress_8_threads_x_25_operations(self) -> None:
        num_threads = 8
        ops_per_thread = 25

        with tempfile.TemporaryDirectory() as tmp_dir:
            cfg_dir = Path(tmp_dir) / "configs"
            settings_path = cfg_dir / "settings.json"
            store = SettingsStore(settings_path)

            # Seed one initial tunnel + table so threads can create table/direct/drop routes
            seed_iface, _ = store.create_interface(
                name="Seed-Tunnel",
                protocol="awg1",
                config=_make_interface_config("10.9.0.2/32"),
            )
            seed_table = store.create_table(
                name="Seed-Table",
                interface_ids=[seed_iface["id"]],
            )

            barrier = threading.Barrier(num_threads)
            errors: list[BaseException] = []
            errors_lock = threading.Lock()

            def worker(tid: int) -> None:
                try:
                    barrier.wait(timeout=10.0)
                    created_route_ids: list[str] = []
                    created_iface_ids: list[str] = []

                    for step in range(ops_per_thread):
                        if step % 5 == 0:
                            iface, _ = store.create_interface(
                                name=f"Tunnel-{tid}-{step}",
                                protocol="awg1",
                                config=_make_interface_config(
                                    f"10.{20 + tid}.0.{step + 2}/32"
                                ),
                            )
                            created_iface_ids.append(iface["id"])
                        elif step % 5 == 1:
                            ipset = store.create_ipset(
                                name=f"Set-{tid}-{step}",
                                manual_entries=[f"203.0.{tid}.{step + 1}"],
                            )
                            route, _ = store.create_route(
                                name=f"Route-{tid}-{step}",
                                priority=round((ops_per_thread - step) + tid * 0.1, 2),
                                action="table",
                                table_id=seed_table["id"],
                                ipset_ids=[ipset["id"]],
                            )
                            created_route_ids.append(route["id"])
                        elif step % 5 == 2:
                            route, _ = store.create_route(
                                name=f"Direct-{tid}-{step}",
                                priority=step,
                                action="direct",
                            )
                            created_route_ids.append(route["id"])
                        elif step % 5 == 3:
                            if created_route_ids:
                                store.toggle_route(created_route_ids[-1])
                            if created_iface_ids:
                                store.toggle_interface(created_iface_ids[-1])
                        else:
                            snap = store.get_snapshot()
                            self.assertEqual(snap["schema_version"], SCHEMA_VERSION)
                            routes = store.list_routes()
                            self.assertEqual(
                                routes,
                                sorted(routes, key=lambda r: (r["priority"], r["id"])),
                            )
                except BaseException as exc:  # pragma: no cover - failure collector
                    with errors_lock:
                        errors.append(exc)

            threads = [
                threading.Thread(target=worker, args=(tid,), name=f"store-worker-{tid}")
                for tid in range(num_threads)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30.0)
                self.assertFalse(thread.is_alive(), f"Thread {thread.name} timed out")

            self.assertEqual(errors, [])

            # No leftover temp files
            self.assertEqual(list(cfg_dir.glob(".settings.*.tmp")), [])

            # Disk JSON must be valid and identical to in-memory snapshot and fresh reload
            raw_disk = json.loads(settings_path.read_text(encoding="utf-8"))
            mem_snapshot = store.get_snapshot()
            self.assertEqual(raw_disk, mem_snapshot)

            reloaded = SettingsStore(settings_path)
            self.assertEqual(reloaded.get_snapshot(), mem_snapshot)

            # Verify exact counts and uniqueness invariants:
            # Each thread runs 25 steps (0..24):
            # - step % 5 == 0 -> 5 interfaces per thread -> 8 * 5 + 1 seed = 41 interfaces
            # - step % 5 == 1 -> 5 ipsets + 5 routes per thread -> 40 ipsets
            # - step % 5 == 2 -> 5 routes per thread -> 8 * (5 + 5) = 80 routes
            self.assertEqual(len(mem_snapshot["interfaces"]), 1 + num_threads * 5)
            self.assertEqual(len(mem_snapshot["ipsets"]), num_threads * 5)
            self.assertEqual(len(mem_snapshot["routes"]), num_threads * 10)

            linux_ifaces = [i["linux_iface"] for i in mem_snapshot["interfaces"]]
            self.assertEqual(len(linux_ifaces), len(set(linux_ifaces)))
            for name in linux_ifaces:
                self.assertIsNotNone(re.fullmatch(r"mynet\d+", name))

            routes = mem_snapshot["routes"]
            self.assertEqual(
                routes,
                sorted(routes, key=lambda r: (r["priority"], r["id"])),
            )


if __name__ == "__main__":
    unittest.main()
