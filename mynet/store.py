"""Thread-safe configuration store for ``configs/settings.json``."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import ipaddress
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
from typing import Any

from mynet.cascade import get_active_admin_client_id
from mynet.constants import (
    DEFAULT_AMNEZIA_CONFIG_DIR,
    DEFAULT_AMNEZIA_GATEWAY_IP,
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_AMNEZIA_SUBNET,
    DEFAULT_DNS_LISTEN_PORT,
    DEFAULT_DNS_UPSTREAM_SERVERS,
    DEFAULT_DYNAMIC_IPSET_TTL,
    DEFAULT_IPSET_MODE,
    DEFAULT_SETTINGS_PATH,
    INTERFACE_PREFIX,
    MAX_INTERFACES,
    SCHEMA_VERSION,
    BadRequestError,
    ConflictError,
    NotFoundError,
)
from mynet.validation import (
    check_domain_group_not_in_use,
    check_interface_not_in_use,
    check_ipset_not_in_use,
    check_table_not_in_use,
    validate_dns_payload,
    validate_domain_group_id,
    validate_domain_group_payload,
    validate_interface_payload,
    validate_ipset_id,
    validate_ipset_payload,
    validate_route_payload,
    validate_server_payload,
    validate_table_payload,
    validate_traffic_log_payload,
)

__all__ = ["SettingsStore"]

_UNSET: object = object()

_AMNEZIA_KEYS: tuple[str, ...] = (
    "container_name",
    "interface",
    "gateway_ip",
    "subnet",
    "dns_ip",
    "config_dir",
    "last_sync_at",
)


def _make_default_amnezia() -> dict[str, str]:
    return {
        "container_name": "",
        "interface": DEFAULT_AMNEZIA_INTERFACE,
        "gateway_ip": DEFAULT_AMNEZIA_GATEWAY_IP,
        "subnet": DEFAULT_AMNEZIA_SUBNET,
        "dns_ip": DEFAULT_AMNEZIA_GATEWAY_IP,
        "config_dir": DEFAULT_AMNEZIA_CONFIG_DIR,
        "last_sync_at": "",
    }


def _make_default_dns() -> dict[str, Any]:
    return {
        "enabled": False,
        "upstream_servers": list(DEFAULT_DNS_UPSTREAM_SERVERS),
        "listen_port": DEFAULT_DNS_LISTEN_PORT,
        "block_doh_canaries": True,
    }


def _make_default_traffic_log() -> dict[str, Any]:
    return {
        "enabled": False,
        "sni_enabled": True,
    }


def _make_default_server() -> dict[str, Any]:
    return {
        "network_capacity_mbps": None,
    }


def _make_default_settings() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "amnezia": _make_default_amnezia(),
        "server": _make_default_server(),
        "clients": [],
        "interfaces": [],
        "tables": [],
        "dns": _make_default_dns(),
        "traffic_log": _make_default_traffic_log(),
        "domain_groups": [],
        "ipsets": [],
        "routes": [],
    }


def _is_strict_prefix_digits(prefix_str: str) -> bool:
    if not prefix_str or not (prefix_str.isascii() and prefix_str.isdigit()):
        return False
    if len(prefix_str) > 1 and prefix_str.startswith("0"):
        return False
    return True


def _validate_optional_ipv4(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError as exc:
        raise BadRequestError(
            f"Поле «{field_name}» должно быть валидным IPv4-адресом: {value!r}",
            details={"field": field_name, "value": value},
        ) from exc


def _validate_optional_ipv4_cidr(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    addr_str, sep, prefix_str = cleaned.partition("/")
    if not sep or not addr_str or "/" in prefix_str or not _is_strict_prefix_digits(prefix_str):
        raise BadRequestError(
            f"Поле «{field_name}» должно быть валидной подсетью IPv4 CIDR: {value!r}",
            details={"field": field_name, "value": value},
        )
    try:
        ipaddress.IPv4Address(addr_str)
        return str(ipaddress.IPv4Network(f"{addr_str}/{prefix_str}", strict=False))
    except ValueError as exc:
        raise BadRequestError(
            f"Поле «{field_name}» должно быть валидной подсетью IPv4 CIDR: {value!r}",
            details={"field": field_name, "value": value},
        ) from exc


def _normalize_amnezia_section(
    raw_amnezia: Any,
    base_amnezia: Mapping[str, str] | None = None,
) -> dict[str, str]:
    if not isinstance(raw_amnezia, Mapping):
        raise BadRequestError(
            "Поле «amnezia» должно быть объектом",
            details={"field": "amnezia"},
        )

    merged: dict[str, str] = (
        dict(base_amnezia) if base_amnezia is not None else _make_default_amnezia()
    )
    for key in _AMNEZIA_KEYS:
        if key not in raw_amnezia:
            continue
        raw_val = raw_amnezia[key]
        if not isinstance(raw_val, str):
            raise BadRequestError(
                f"Поле «amnezia.{key}» должно быть строкой",
                details={"field": f"amnezia.{key}"},
            )
        merged[key] = raw_val.strip()

    merged["gateway_ip"] = _validate_optional_ipv4(merged["gateway_ip"], "amnezia.gateway_ip")
    merged["dns_ip"] = _validate_optional_ipv4(merged["dns_ip"], "amnezia.dns_ip")
    merged["subnet"] = _validate_optional_ipv4_cidr(merged["subnet"], "amnezia.subnet")

    return {key: merged[key] for key in _AMNEZIA_KEYS}


def _normalize_clients_section(raw_clients: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_clients, Sequence) or isinstance(raw_clients, (str, bytes, bytearray)):
        raise BadRequestError(
            "Поле «clients» должно быть списком объектов клиентов",
            details={"field": "clients"},
        )

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_clients):
        if not isinstance(item, Mapping):
            raise BadRequestError(
                f"Элемент clients[{idx}] должен быть объектом",
                details={"field": f"clients[{idx}]"},
            )

        raw_id = item.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise BadRequestError(
                f"Поле «clients[{idx}].id» должно быть непустой строкой",
                details={"field": f"clients[{idx}].id"},
            )
        client_id = raw_id.strip()
        if client_id in seen_ids:
            raise ConflictError(
                f"Дублирующийся идентификатор клиента «{client_id}»",
                code="DUPLICATE_ID",
                details={"id": client_id},
            )
        seen_ids.add(client_id)

        raw_public_key = item.get("public_key", "")
        if not isinstance(raw_public_key, str):
            raise BadRequestError(
                f"Поле «clients[{idx}].public_key» должно быть строкой",
                details={"field": f"clients[{idx}].public_key"},
            )

        raw_name = item.get("name", "")
        if not isinstance(raw_name, str):
            raise BadRequestError(
                f"Поле «clients[{idx}].name» должно быть строкой",
                details={"field": f"clients[{idx}].name"},
            )

        raw_ip = item.get("ip", "")
        if not isinstance(raw_ip, str):
            raise BadRequestError(
                f"Поле «clients[{idx}].ip» должно быть строкой",
                details={"field": f"clients[{idx}].ip"},
            )
        normalized_ip = _validate_optional_ipv4(raw_ip, f"clients[{idx}].ip")

        raw_present = item.get("present_in_amnezia", True)
        if not isinstance(raw_present, bool):
            raise BadRequestError(
                f"Поле «clients[{idx}].present_in_amnezia» должно быть булевым значением",
                details={"field": f"clients[{idx}].present_in_amnezia"},
            )

        raw_enabled = item.get("enabled", True)
        if raw_enabled is None:
            raw_enabled = True
        if not isinstance(raw_enabled, bool):
            raise BadRequestError(
                f"Поле «clients[{idx}].enabled» должно быть булевым значением",
                details={"field": f"clients[{idx}].enabled"},
            )

        raw_admin = item.get("is_admin", False)
        if raw_admin is None:
            raw_admin = False
        if not isinstance(raw_admin, bool):
            raise BadRequestError(
                f"Поле «clients[{idx}].is_admin» должно быть булевым значением",
                details={"field": f"clients[{idx}].is_admin"},
            )

        normalized.append(
            {
                "id": client_id,
                "public_key": raw_public_key.strip(),
                "name": raw_name.strip(),
                "ip": normalized_ip,
                "present_in_amnezia": raw_present,
                "enabled": raw_enabled,
                "is_admin": raw_admin,
            }
        )

    admin_indices = [i for i, client in enumerate(normalized) if client["is_admin"]]
    if len(admin_indices) > 1:
        keeper_idx = next(
            (
                i
                for i in admin_indices
                if normalized[i]["present_in_amnezia"] and normalized[i]["enabled"]
            ),
            admin_indices[0],
        )
        for i in admin_indices:
            if i != keeper_idx:
                normalized[i]["is_admin"] = False

    return normalized


def _route_sort_key(route: Mapping[str, Any]) -> tuple[float, str]:
    return (float(route["priority"]), str(route["id"]))


def _compute_interface_warnings(
    target_iface: Mapping[str, Any],
    all_interfaces: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    target_id = target_iface.get("id")
    target_cfg = target_iface.get("config")
    if not isinstance(target_cfg, Mapping):
        return []
    target_addr_raw = target_cfg.get("address")
    if not isinstance(target_addr_raw, str) or not target_addr_raw.strip():
        return []
    try:
        target_ip = ipaddress.IPv4Interface(target_addr_raw.strip()).ip
    except ValueError:
        return []

    conflicting_ids: list[str] = []
    conflicting_labels: list[str] = []
    for other in all_interfaces:
        if not isinstance(other, Mapping):
            continue
        other_id = other.get("id")
        if other_id == target_id:
            continue
        other_cfg = other.get("config")
        if not isinstance(other_cfg, Mapping):
            continue
        other_addr_raw = other_cfg.get("address")
        if not isinstance(other_addr_raw, str) or not other_addr_raw.strip():
            continue
        try:
            other_ip = ipaddress.IPv4Interface(other_addr_raw.strip()).ip
        except ValueError:
            continue
        if other_ip == target_ip:
            other_id_str = str(other_id) if other_id is not None else ""
            if other_id_str:
                conflicting_ids.append(other_id_str)
            other_name = other.get("name")
            label = (
                f"{other_name} ({other_id_str})"
                if isinstance(other_name, str) and other_name.strip() and other_id_str
                else (other_id_str or str(other_name or "unknown"))
            )
            conflicting_labels.append(label)

    if not conflicting_ids:
        return []

    return [
        {
            "code": "DUPLICATE_UPSTREAM_IP",
            "message": (
                f"Внутренний IPv4-адрес {target_ip} совпадает с другими "
                f"upstream-туннелями: {', '.join(conflicting_labels)}."
            ),
            "conflicting_interface_ids": conflicting_ids,
        }
    ]


def _compute_route_warnings(
    route: Mapping[str, Any],
    clients: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    clients_by_id: dict[str, Mapping[str, Any]] = {
        client["id"]: client
        for client in clients
        if isinstance(client, Mapping) and isinstance(client.get("id"), str)
    }
    raw_client_ids = route.get("client_ids", ())
    if not isinstance(raw_client_ids, Sequence) or isinstance(
        raw_client_ids, (str, bytes, bytearray)
    ):
        return []

    missing_client_ids: list[str] = []
    missing_client_labels: list[str] = []
    for cid in raw_client_ids:
        if not isinstance(cid, str):
            continue
        client_obj = clients_by_id.get(cid)
        if client_obj is None or client_obj.get("present_in_amnezia") is False:
            missing_client_ids.append(cid)
            cname = client_obj.get("name") if client_obj is not None else None
            label = f"{cname} ({cid})" if isinstance(cname, str) and cname.strip() else cid
            missing_client_labels.append(label)

    if not missing_client_ids:
        return []

    return [
        {
            "code": "CLIENT_MISSING_IN_AMNEZIA",
            "message": (
                "Некоторые клиенты маршрута удалены из конфигурации Amnezia: "
                f"{', '.join(missing_client_labels)}."
            ),
            "missing_client_ids": missing_client_ids,
        }
    ]


class SettingsStore:
    """Thread-safe persistent store for ``configs/settings.json``."""

    def __init__(
        self,
        path: str | Path = DEFAULT_SETTINGS_PATH,
        *,
        lock: threading.RLock | None = None,
    ) -> None:
        self.path: Path = Path(path)
        self.lock: threading.RLock = lock if lock is not None else threading.RLock()
        self._data: dict[str, Any] = _make_default_settings()
        self._initialized: bool = False
        self.ensure_initialized()

    def ensure_initialized(self) -> dict[str, Any]:
        """Ensure ``self.path`` exists on disk and in-memory state is loaded."""
        with self.lock:
            if not self._initialized:
                if self.path.exists():
                    self._data = self._load_from_disk()
                else:
                    default_data = _make_default_settings()
                    self._atomic_write(default_data)
                    self._data = default_data
                self._initialized = True
            elif not self.path.exists():
                self._atomic_write(self._data)
            return copy.deepcopy(self._data)

    def _load_from_disk(self) -> dict[str, Any]:
        try:
            raw_text = self.path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise BadRequestError(
                f"Файл конфигурации {self.path} содержит некорректный JSON: {exc.msg}",
                code="INVALID_SETTINGS_JSON",
            ) from exc

        if not isinstance(parsed, Mapping):
            raise BadRequestError(
                f"Корень конфигурации {self.path} должен быть JSON-объектом",
                code="INVALID_SETTINGS_SCHEMA",
            )

        raw_version = parsed.get("schema_version", SCHEMA_VERSION)
        if isinstance(raw_version, bool) or raw_version != SCHEMA_VERSION:
            raise BadRequestError(
                f"Неподдерживаемая версия схемы settings.json: {raw_version!r}",
                code="UNSUPPORTED_SCHEMA_VERSION",
                details={"schema_version": raw_version},
            )

        amnezia = _normalize_amnezia_section(parsed.get("amnezia", {}))
        clients = _normalize_clients_section(parsed.get("clients", []))

        raw_dns = parsed.get("dns")
        if raw_dns is None:
            dns = _make_default_dns()
        else:
            dns = validate_dns_payload(raw_dns)

        raw_traffic_log = parsed.get("traffic_log")
        if raw_traffic_log is None:
            traffic_log = _make_default_traffic_log()
        else:
            traffic_log = validate_traffic_log_payload(raw_traffic_log)

        raw_server = parsed.get("server")
        if raw_server is None:
            server = _make_default_server()
        else:
            server = validate_server_payload(raw_server)

        try:
            raw_interfaces = parsed.get("interfaces", [])
            if not isinstance(raw_interfaces, list):
                raise TypeError("interfaces must be a list")
            canonical_cfg_keys = (
                "address",
                "private_key",
                "public_key",
                "preshared_key",
                "endpoint_host",
                "endpoint_port",
                "persistent_keepalive",
                "mtu",
                "awg_params",
            )
            interfaces: list[dict[str, Any]] = []
            for item in raw_interfaces:
                if not isinstance(item, Mapping) or not isinstance(item.get("config"), Mapping):
                    raise TypeError("interface item and config must be objects")
                raw_cfg = item["config"]
                clean_cfg = {
                    key: copy.deepcopy(raw_cfg[key])
                    for key in canonical_cfg_keys
                    if key in raw_cfg
                }
                interfaces.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item["name"]),
                        "linux_iface": str(item["linux_iface"]),
                        "enabled": bool(item["enabled"]),
                        "protocol": str(item["protocol"]),
                        "ping_target": item.get("ping_target"),
                        "config": clean_cfg,
                    }
                )

            raw_tables = parsed.get("tables", [])
            if not isinstance(raw_tables, list):
                raise TypeError("tables must be a list")
            tables: list[dict[str, Any]] = []
            for item in raw_tables:
                if not isinstance(item, Mapping) or not isinstance(item["interface_ids"], list):
                    raise TypeError("table item must be an object with interface_ids list")
                raw_enabled = item.get("enabled", True)
                if not isinstance(raw_enabled, bool):
                    raise TypeError("table enabled must be a boolean")
                tables.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item["name"]),
                        "interface_ids": [str(iid) for iid in item["interface_ids"]],
                        "enabled": raw_enabled,
                    }
                )

            raw_domain_groups = parsed.get("domain_groups")
            if raw_domain_groups is None:
                raw_domain_groups = []
            if not isinstance(raw_domain_groups, list):
                raise TypeError("domain_groups must be a list")
            domain_groups: list[dict[str, Any]] = []
            for item in raw_domain_groups:
                if not isinstance(item, Mapping):
                    raise TypeError("domain_group item must be an object")
                dg_urls = item.get("urls", [])
                dg_manual = item.get("manual_domains", [])
                if not isinstance(dg_urls, list) or not isinstance(dg_manual, list):
                    raise TypeError("domain_group urls and manual_domains must be lists")
                raw_enabled = item.get("enabled", True)
                if not isinstance(raw_enabled, bool):
                    raise TypeError("domain_group enabled must be a boolean")
                domain_groups.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item["name"]),
                        "enabled": raw_enabled,
                        "urls": [str(u) for u in dg_urls],
                        "manual_domains": [str(d) for d in dg_manual],
                    }
                )

            raw_ipsets = parsed.get("ipsets", [])
            if not isinstance(raw_ipsets, list):
                raise TypeError("ipsets must be a list")
            ipsets: list[dict[str, Any]] = []
            for item in raw_ipsets:
                if not isinstance(item, Mapping):
                    raise TypeError("ipset item must be an object")
                raw_enabled = item.get("enabled", True)
                if not isinstance(raw_enabled, bool):
                    raise TypeError("ipset enabled must be a boolean")
                raw_mode = item.get("mode")
                mode = DEFAULT_IPSET_MODE if raw_mode is None else str(raw_mode)
                raw_dg_ids = item.get("domain_group_ids")
                if raw_dg_ids is None:
                    dg_ids: list[str] = []
                elif isinstance(raw_dg_ids, list):
                    dg_ids = [str(gid) for gid in raw_dg_ids]
                else:
                    raise TypeError("ipset domain_group_ids must be a list")
                raw_ttl = item.get("dynamic_ttl")
                if raw_ttl is None:
                    dynamic_ttl = DEFAULT_DYNAMIC_IPSET_TTL
                elif isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
                    raise TypeError("ipset dynamic_ttl must be an integer")
                else:
                    dynamic_ttl = raw_ttl
                ipsets.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item["name"]),
                        "enabled": raw_enabled,
                        "mode": mode,
                        "urls": [str(u) for u in item.get("urls", [])],
                        "manual_entries": [str(e) for e in item.get("manual_entries", [])],
                        "domain_group_ids": dg_ids,
                        "dynamic_ttl": dynamic_ttl,
                    }
                )

            raw_routes = parsed.get("routes", [])
            if not isinstance(raw_routes, list):
                raise TypeError("routes must be a list")
            routes: list[dict[str, Any]] = []
            for item in raw_routes:
                if not isinstance(item, Mapping):
                    raise TypeError("route item must be an object")
                routes.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item["name"]),
                        "priority": float(item["priority"]),
                        "enabled": bool(item["enabled"]),
                        "client_ids": [str(cid) for cid in item.get("client_ids", [])],
                        "ipset_ids": [str(sid) for sid in item.get("ipset_ids", [])],
                        "action": str(item["action"]),
                        "table_id": item.get("table_id"),
                    }
                )
        except (KeyError, TypeError, ValueError) as exc:
            raise BadRequestError(
                f"Некорректная структура разделов в {self.path}: {exc}",
                code="INVALID_SETTINGS_SCHEMA",
            ) from exc

        routes.sort(key=_route_sort_key)

        return {
            "schema_version": SCHEMA_VERSION,
            "amnezia": amnezia,
            "server": server,
            "clients": clients,
            "interfaces": interfaces,
            "tables": tables,
            "dns": dns,
            "traffic_log": traffic_log,
            "domain_groups": domain_groups,
            "ipsets": ipsets,
            "routes": routes,
        }

    def _atomic_write(self, data: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        tmp_path: str | None = None
        tmp_file = None
        try:
            tmp_file = tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                dir=self.path.parent,
                prefix=".settings.",
                suffix=".tmp",
                delete=False,
            )
            tmp_path = tmp_file.name
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
            tmp_file.close()
            tmp_file = None
            os.replace(tmp_path, self.path)
            tmp_path = None
        except BaseException:
            if tmp_file is not None:
                try:
                    tmp_file.close()
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise

    @staticmethod
    def _generate_unique_id(prefix: str, existing_items: Sequence[Mapping[str, Any]]) -> str:
        existing_ids = {
            item.get("id")
            for item in existing_items
            if isinstance(item, Mapping) and isinstance(item.get("id"), str)
        }
        while True:
            candidate = f"{prefix}_{secrets.token_hex(4)}"
            if candidate not in existing_ids:
                return candidate

    def _allocate_linux_iface(self) -> str:
        used_ifaces = {
            iface.get("linux_iface")
            for iface in self._data["interfaces"]
            if isinstance(iface, Mapping) and isinstance(iface.get("linux_iface"), str)
        }
        for index in range(MAX_INTERFACES):
            candidate = f"{INTERFACE_PREFIX}{index}"
            if candidate not in used_ifaces:
                return candidate
        raise ConflictError(
            f"Достигнут лимит количества upstream-туннелей ({MAX_INTERFACES})",
            code="MAX_INTERFACES_REACHED",
            details={"max_interfaces": MAX_INTERFACES},
        )

    @staticmethod
    def _find_index_by_id(
        items: Sequence[Mapping[str, Any]],
        entity_id: str,
        entity_label: str,
    ) -> int:
        if isinstance(entity_id, str):
            for idx, item in enumerate(items):
                if item.get("id") == entity_id:
                    return idx
        raise NotFoundError(
            f"{entity_label} «{entity_id}» не найден(а)",
            details={"id": entity_id},
        )

    @staticmethod
    def _resolve_toggle_flag(current_enabled: bool, requested: bool | None) -> bool:
        if requested is None:
            return not bool(current_enabled)
        if not isinstance(requested, bool):
            raise BadRequestError(
                "Поле «enabled» должно быть булевым значением (true/false)",
                details={"field": "enabled"},
            )
        return requested

    # ------------------------------------------------------------------
    # Snapshot, Amnezia metadata & synced clients
    # ------------------------------------------------------------------

    def get_snapshot(self) -> dict[str, Any]:
        """Return a deep copy of the entire ``settings.json`` document."""
        with self.lock:
            return copy.deepcopy(self._data)

    def get_amnezia(self) -> dict[str, Any]:
        """Return a deep copy of the ``amnezia`` metadata section."""
        with self.lock:
            return copy.deepcopy(self._data["amnezia"])

    def list_clients(self) -> list[dict[str, Any]]:
        """Return a deep copy of the ``clients`` list."""
        with self.lock:
            return copy.deepcopy(self._data["clients"])

    def get_client(self, client_id: str) -> dict[str, Any]:
        """Return a single client by ``client_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["clients"], client_id, "Клиент")
            return copy.deepcopy(self._data["clients"][idx])

    def get_active_admin_client_id(self) -> str | None:
        """Return the ID of the active (live and enabled) admin client, or ``None``."""
        with self.lock:
            return get_active_admin_client_id(self._data["clients"])

    def toggle_client(
        self,
        client_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for a client with admin-role safeguards."""
        with self.lock:
            idx = self._find_index_by_id(self._data["clients"], client_id, "Клиент")
            current = self._data["clients"][idx]
            new_enabled = self._resolve_toggle_flag(current.get("enabled", True), enabled)
            if new_enabled is False:
                admin_id = get_active_admin_client_id(self._data["clients"])
                if admin_id is None:
                    raise ConflictError(
                        "Невозможно отключить клиента: сначала назначьте активного клиента-администратора.",
                        code="ADMIN_NOT_ASSIGNED",
                        details={"client_id": client_id},
                    )
                if client_id == admin_id or bool(current.get("is_admin", False)):
                    raise ConflictError(
                        "Невозможно отключить клиента-администратора. Сначала передайте роль администратора другому клиенту.",
                        code="CANNOT_DISABLE_ADMIN",
                        details={"client_id": client_id, "admin_client_id": admin_id},
                    )
            next_data = copy.deepcopy(self._data)
            next_data["clients"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["clients"][idx])

    def set_client_admin(self, client_id: str, is_admin: bool) -> dict[str, Any]:
        """Assign or revoke the administrator role (``is_admin``) for a client."""
        if not isinstance(is_admin, bool):
            raise BadRequestError(
                "Поле «is_admin» должно быть булевым значением (true/false)",
                details={"field": "is_admin"},
            )
        with self.lock:
            idx = self._find_index_by_id(self._data["clients"], client_id, "Клиент")
            current = self._data["clients"][idx]
            next_data = copy.deepcopy(self._data)
            if is_admin is True:
                present = bool(current.get("present_in_amnezia", True))
                enabled = bool(current.get("enabled", True))
                if not present or not enabled:
                    raise BadRequestError(
                        "Назначить администратором можно только живого включённого клиента (присутствует в Amnezia и не отключён).",
                        code="INVALID_ADMIN_CLIENT",
                        details={
                            "client_id": client_id,
                            "present_in_amnezia": present,
                            "enabled": enabled,
                        },
                    )
                for item in next_data["clients"]:
                    item["is_admin"] = item["id"] == client_id
            else:
                if bool(current.get("is_admin", False)) and any(
                    not bool(c.get("enabled", True)) for c in self._data["clients"]
                ):
                    raise ConflictError(
                        "Нельзя снять роль администратора, пока среди клиентов есть отключённые устройства.",
                        code="ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED",
                        details={"client_id": client_id},
                    )
                next_data["clients"][idx]["is_admin"] = False
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["clients"][idx])

    def update_amnezia_and_clients(
        self,
        amnezia: Mapping[str, Any],
        clients: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Atomically update ``amnezia`` and ``clients`` sections."""
        with self.lock:
            normalized_amnezia = _normalize_amnezia_section(amnezia, self._data["amnezia"])
            existing_by_id: dict[str, Mapping[str, Any]] = {
                c["id"]: c
                for c in self._data["clients"]
                if isinstance(c, Mapping) and isinstance(c.get("id"), str)
            }
            if isinstance(clients, Sequence) and not isinstance(
                clients, (str, bytes, bytearray)
            ):
                explicit_admin_present = any(
                    isinstance(item, Mapping) and item.get("is_admin") is True
                    for item in clients
                )
                enriched_clients: list[Any] = []
                for item in clients:
                    if isinstance(item, Mapping) and isinstance(item.get("id"), str):
                        prev = existing_by_id.get(item["id"].strip())
                        if prev is not None and (
                            "enabled" not in item or "is_admin" not in item
                        ):
                            merged_item = dict(item)
                            if "enabled" not in merged_item:
                                merged_item["enabled"] = bool(prev.get("enabled", True))
                            if "is_admin" not in merged_item:
                                merged_item["is_admin"] = (
                                    False
                                    if explicit_admin_present
                                    else bool(prev.get("is_admin", False))
                                )
                            enriched_clients.append(merged_item)
                            continue
                    enriched_clients.append(item)
                normalized_clients = _normalize_clients_section(enriched_clients)
            else:
                normalized_clients = _normalize_clients_section(clients)
            next_data = copy.deepcopy(self._data)
            next_data["amnezia"] = normalized_amnezia
            next_data["clients"] = normalized_clients
            self._atomic_write(next_data)
            self._data = next_data
            return {
                "amnezia": copy.deepcopy(self._data["amnezia"]),
                "clients": copy.deepcopy(self._data["clients"]),
            }

    # ------------------------------------------------------------------
    # Warnings helpers
    # ------------------------------------------------------------------

    def get_interface_warnings(self, interface_id: str) -> list[dict[str, Any]]:
        """Compute active non-fatal warnings for ``interface_id``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["interfaces"], interface_id, "Туннель")
            return _compute_interface_warnings(
                self._data["interfaces"][idx],
                self._data["interfaces"],
            )

    def get_route_warnings(self, route_id: str) -> list[dict[str, Any]]:
        """Compute active non-fatal warnings for ``route_id``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["routes"], route_id, "Маршрут")
            return _compute_route_warnings(
                self._data["routes"][idx],
                self._data["clients"],
            )

    def collect_warnings(self) -> dict[str, dict[str, list[dict[str, Any]]]]:
        """Collect all active warnings keyed by ``interfaces`` and ``routes`` IDs."""
        with self.lock:
            iface_warnings: dict[str, list[dict[str, Any]]] = {}
            for iface in self._data["interfaces"]:
                warnings = _compute_interface_warnings(iface, self._data["interfaces"])
                if warnings:
                    iface_warnings[iface["id"]] = warnings

            route_warnings: dict[str, list[dict[str, Any]]] = {}
            for route in self._data["routes"]:
                warnings = _compute_route_warnings(route, self._data["clients"])
                if warnings:
                    route_warnings[route["id"]] = warnings

            return {
                "interfaces": iface_warnings,
                "routes": route_warnings,
            }

    # ------------------------------------------------------------------
    # Upstream tunnels (interfaces) CRUD
    # ------------------------------------------------------------------

    def list_interfaces(self) -> list[dict[str, Any]]:
        """Return a deep copy of all upstream tunnels."""
        with self.lock:
            return copy.deepcopy(self._data["interfaces"])

    def get_interface(self, interface_id: str) -> dict[str, Any]:
        """Return a single upstream tunnel by ``interface_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["interfaces"], interface_id, "Туннель")
            return copy.deepcopy(self._data["interfaces"][idx])

    def create_interface(
        self,
        *,
        name: str,
        protocol: str,
        config: Mapping[str, Any],
        ping_target: str | None = None,
        enabled: bool = True,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Validate, allocate ``mynetN``, and persist a new upstream tunnel."""
        with self.lock:
            amnezia = self._data["amnezia"]
            normalized, warnings = validate_interface_payload(
                name=name,
                protocol=protocol,
                config=config,
                ping_target=ping_target,
                enabled=enabled,
                amnezia_subnet=amnezia.get("subnet") or None,
                amnezia_container_name=amnezia.get("container_name") or None,
                existing_interfaces=self._data["interfaces"],
                current_id=None,
            )
            linux_iface = self._allocate_linux_iface()
            interface_id = self._generate_unique_id("if", self._data["interfaces"])
            record: dict[str, Any] = {
                "id": interface_id,
                "name": normalized["name"],
                "linux_iface": linux_iface,
                "enabled": normalized["enabled"],
                "protocol": normalized["protocol"],
                "ping_target": normalized["ping_target"],
                "config": normalized["config"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["interfaces"].append(record)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record), copy.deepcopy(warnings)

    def update_interface(
        self,
        interface_id: str,
        *,
        name: str,
        protocol: str,
        config: Mapping[str, Any],
        ping_target: str | None = None,
        enabled: bool | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Validate and update an existing tunnel while preserving its ``linux_iface``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["interfaces"], interface_id, "Туннель")
            current = self._data["interfaces"][idx]
            effective_enabled = current["enabled"] if enabled is None else enabled
            amnezia = self._data["amnezia"]
            normalized, warnings = validate_interface_payload(
                name=name,
                protocol=protocol,
                config=config,
                ping_target=ping_target,
                enabled=effective_enabled,
                amnezia_subnet=amnezia.get("subnet") or None,
                amnezia_container_name=amnezia.get("container_name") or None,
                existing_interfaces=self._data["interfaces"],
                current_id=interface_id,
            )
            record: dict[str, Any] = {
                "id": interface_id,
                "name": normalized["name"],
                "linux_iface": current["linux_iface"],
                "enabled": normalized["enabled"],
                "protocol": normalized["protocol"],
                "ping_target": normalized["ping_target"],
                "config": normalized["config"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["interfaces"][idx] = record
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record), copy.deepcopy(warnings)

    def toggle_interface(
        self,
        interface_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for an upstream tunnel."""
        with self.lock:
            idx = self._find_index_by_id(self._data["interfaces"], interface_id, "Туннель")
            current = self._data["interfaces"][idx]
            new_enabled = self._resolve_toggle_flag(current["enabled"], enabled)
            next_data = copy.deepcopy(self._data)
            next_data["interfaces"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["interfaces"][idx])

    def delete_interface(self, interface_id: str) -> None:
        """Delete an upstream tunnel if it is not referenced by any balancing table."""
        with self.lock:
            idx = self._find_index_by_id(self._data["interfaces"], interface_id, "Туннель")
            check_interface_not_in_use(interface_id, self._data["tables"])
            next_data = copy.deepcopy(self._data)
            del next_data["interfaces"][idx]
            self._atomic_write(next_data)
            self._data = next_data

    # ------------------------------------------------------------------
    # Load-balancing tables CRUD
    # ------------------------------------------------------------------

    def list_tables(self) -> list[dict[str, Any]]:
        """Return a deep copy of all load-balancing tables."""
        with self.lock:
            return copy.deepcopy(self._data["tables"])

    def get_table(self, table_id: str) -> dict[str, Any]:
        """Return a single load-balancing table by ``table_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["tables"],
                table_id,
                "Таблица балансировки",
            )
            return copy.deepcopy(self._data["tables"][idx])

    def create_table(
        self,
        *,
        name: str,
        interface_ids: Sequence[str],
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Validate and persist a new load-balancing table."""
        with self.lock:
            normalized = validate_table_payload(
                name,
                interface_ids,
                existing_interfaces=self._data["interfaces"],
                enabled=enabled,
            )
            table_id = self._generate_unique_id("tbl", self._data["tables"])
            record: dict[str, Any] = {
                "id": table_id,
                "name": normalized["name"],
                "interface_ids": normalized["interface_ids"],
                "enabled": normalized["enabled"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["tables"].append(record)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def update_table(
        self,
        table_id: str,
        *,
        name: str,
        interface_ids: Sequence[str],
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Validate and update an existing load-balancing table."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["tables"],
                table_id,
                "Таблица балансировки",
            )
            current = self._data["tables"][idx]
            effective_enabled = (
                bool(current.get("enabled", True)) if enabled is None else enabled
            )
            normalized = validate_table_payload(
                name,
                interface_ids,
                existing_interfaces=self._data["interfaces"],
                enabled=effective_enabled,
            )
            record: dict[str, Any] = {
                "id": table_id,
                "name": normalized["name"],
                "interface_ids": normalized["interface_ids"],
                "enabled": normalized["enabled"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["tables"][idx] = record
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def toggle_table(
        self,
        table_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for a load-balancing table."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["tables"],
                table_id,
                "Таблица балансировки",
            )
            current = self._data["tables"][idx]
            new_enabled = self._resolve_toggle_flag(current.get("enabled", True), enabled)
            next_data = copy.deepcopy(self._data)
            next_data["tables"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["tables"][idx])

    def delete_table(self, table_id: str) -> None:
        """Delete a load-balancing table if it is not referenced by any route."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["tables"],
                table_id,
                "Таблица балансировки",
            )
            check_table_not_in_use(table_id, self._data["routes"])
            next_data = copy.deepcopy(self._data)
            del next_data["tables"][idx]
            self._atomic_write(next_data)
            self._data = next_data

    # ------------------------------------------------------------------
    # DNS interception settings
    # ------------------------------------------------------------------

    def get_dns(self) -> dict[str, Any]:
        """Return a deep copy of the ``dns`` settings section."""
        with self.lock:
            return copy.deepcopy(self._data["dns"])

    def update_dns(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and atomically update the ``dns`` settings section."""
        if not isinstance(payload, Mapping):
            raise BadRequestError(
                "Настройки DNS должны быть JSON-объектом",
                details={"field": "dns"},
            )
        with self.lock:
            merged = {**self._data["dns"], **payload}
            normalized = validate_dns_payload(merged)
            next_data = copy.deepcopy(self._data)
            next_data["dns"] = normalized
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["dns"])

    # ------------------------------------------------------------------
    # Traffic log settings
    # ------------------------------------------------------------------

    def get_traffic_log(self) -> dict[str, Any]:
        """Return a deep copy of the ``traffic_log`` settings section."""
        with self.lock:
            return copy.deepcopy(self._data["traffic_log"])

    def update_traffic_log(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and atomically update the ``traffic_log`` settings section."""
        with self.lock:
            current = self._data["traffic_log"]
            normalized = validate_traffic_log_payload(payload, existing=current)
            next_data = copy.deepcopy(self._data)
            next_data["traffic_log"] = normalized
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["traffic_log"])

    # ------------------------------------------------------------------
    # Server settings
    # ------------------------------------------------------------------

    def get_server_settings(self) -> dict[str, Any]:
        """Return a deep copy of the ``server`` settings section."""
        with self.lock:
            return copy.deepcopy(self._data["server"])

    def update_server_settings(
        self,
        payload: Mapping[str, Any] | None = None,
        *,
        network_capacity_mbps: Any = _UNSET,
    ) -> dict[str, Any]:
        """Validate and atomically update the ``server`` settings section."""
        with self.lock:
            merged: dict[str, Any] = dict(self._data["server"])
            if payload is not None:
                if not isinstance(payload, Mapping):
                    raise BadRequestError(
                        "Настройки сервера должны быть JSON-объектом",
                        code="VALIDATION_ERROR",
                        details={"field": "server"},
                    )
                if "network_capacity_mbps" in payload:
                    merged["network_capacity_mbps"] = payload["network_capacity_mbps"]
            elif network_capacity_mbps is _UNSET:
                raise BadRequestError(
                    "Настройки сервера должны быть JSON-объектом",
                    code="VALIDATION_ERROR",
                    details={"field": "server"},
                )
            if network_capacity_mbps is not _UNSET:
                merged["network_capacity_mbps"] = network_capacity_mbps

            normalized = validate_server_payload(merged)
            next_data = copy.deepcopy(self._data)
            next_data["server"] = normalized
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["server"])

    # ------------------------------------------------------------------
    # Domain groups (domain_groups) CRUD
    # ------------------------------------------------------------------

    def list_domain_groups(self) -> list[dict[str, Any]]:
        """Return a deep copy of all domain groups."""
        with self.lock:
            return copy.deepcopy(self._data["domain_groups"])

    def get_domain_group(self, group_id: str) -> dict[str, Any]:
        """Return a single domain group by ``group_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["domain_groups"],
                group_id,
                "Доменная группа",
            )
            return copy.deepcopy(self._data["domain_groups"][idx])

    def create_domain_group(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and persist a new domain group with auto-generated or explicit ``id``."""
        if not isinstance(payload, Mapping):
            raise BadRequestError(
                "Тело запроса доменной группы должно быть JSON-объектом",
                details={"field": "payload"},
            )
        with self.lock:
            raw_id = payload.get("id")
            if raw_id is not None:
                resolved_id = validate_domain_group_id(raw_id)
                if any(
                    item.get("id") == resolved_id for item in self._data["domain_groups"]
                ):
                    raise ConflictError(
                        f"Доменная группа с идентификатором «{resolved_id}» уже существует",
                        code="DUPLICATE_ID",
                        details={"id": resolved_id},
                    )
            else:
                resolved_id = validate_domain_group_id(
                    self._generate_unique_id("dg", self._data["domain_groups"])
                )

            normalized = validate_domain_group_payload({**payload, "id": resolved_id})
            record: dict[str, Any] = {
                "id": resolved_id,
                "name": normalized["name"],
                "enabled": normalized["enabled"],
                "urls": normalized["urls"],
                "manual_domains": normalized["manual_domains"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["domain_groups"].append(record)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def update_domain_group(
        self,
        group_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Validate and update an existing domain group."""
        if not isinstance(payload, Mapping):
            raise BadRequestError(
                "Тело запроса доменной группы должно быть JSON-объектом",
                details={"field": "payload"},
            )
        with self.lock:
            idx = self._find_index_by_id(
                self._data["domain_groups"],
                group_id,
                "Доменная группа",
            )
            current = self._data["domain_groups"][idx]
            merged_payload: dict[str, Any] = {**payload, "id": group_id}
            if "enabled" not in payload or payload["enabled"] is None:
                merged_payload["enabled"] = bool(current.get("enabled", True))
            normalized = validate_domain_group_payload(merged_payload)
            record: dict[str, Any] = {
                "id": group_id,
                "name": normalized["name"],
                "enabled": normalized["enabled"],
                "urls": normalized["urls"],
                "manual_domains": normalized["manual_domains"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["domain_groups"][idx] = record
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def toggle_domain_group(
        self,
        group_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for a domain group."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["domain_groups"],
                group_id,
                "Доменная группа",
            )
            current = self._data["domain_groups"][idx]
            new_enabled = self._resolve_toggle_flag(current.get("enabled", True), enabled)
            next_data = copy.deepcopy(self._data)
            next_data["domain_groups"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["domain_groups"][idx])

    def delete_domain_group(self, group_id: str) -> dict[str, Any]:
        """Delete a domain group if it is not referenced by any ipset."""
        with self.lock:
            idx = self._find_index_by_id(
                self._data["domain_groups"],
                group_id,
                "Доменная группа",
            )
            check_domain_group_not_in_use(group_id, self._data["ipsets"])
            deleted = copy.deepcopy(self._data["domain_groups"][idx])
            next_data = copy.deepcopy(self._data)
            del next_data["domain_groups"][idx]
            self._atomic_write(next_data)
            self._data = next_data
            return deleted

    # ------------------------------------------------------------------
    # IP lists (ipsets) CRUD
    # ------------------------------------------------------------------

    def list_ipsets(self) -> list[dict[str, Any]]:
        """Return a deep copy of all IP lists (without runtime fields)."""
        with self.lock:
            return copy.deepcopy(self._data["ipsets"])

    def get_ipset(self, ipset_id: str) -> dict[str, Any]:
        """Return a single IP list by ``ipset_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["ipsets"], ipset_id, "IP-список")
            return copy.deepcopy(self._data["ipsets"][idx])

    def create_ipset(
        self,
        *,
        name: str,
        urls: Sequence[str] = (),
        manual_entries: Sequence[str] = (),
        ipset_id: str | None = None,
        mode: str = DEFAULT_IPSET_MODE,
        domain_group_ids: Sequence[str] = (),
        dynamic_ttl: int | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Validate and persist a new IP list with auto-generated or explicit ``ipset_id``."""
        with self.lock:
            if ipset_id is not None:
                resolved_id = validate_ipset_id(ipset_id)
                if any(item.get("id") == resolved_id for item in self._data["ipsets"]):
                    raise ConflictError(
                        f"IP-список с идентификатором «{resolved_id}» уже существует",
                        code="DUPLICATE_ID",
                        details={"id": resolved_id},
                    )
            else:
                resolved_id = validate_ipset_id(
                    self._generate_unique_id("set", self._data["ipsets"])
                )

            normalized = validate_ipset_payload(
                {
                    "id": resolved_id,
                    "name": name,
                    "mode": mode,
                    "urls": urls,
                    "manual_entries": manual_entries,
                    "domain_group_ids": domain_group_ids,
                    "dynamic_ttl": (
                        DEFAULT_DYNAMIC_IPSET_TTL if dynamic_ttl is None else dynamic_ttl
                    ),
                },
                enabled=enabled,
                domain_groups=self._data["domain_groups"],
            )
            record: dict[str, Any] = {
                "id": resolved_id,
                "name": normalized["name"],
                "enabled": normalized["enabled"],
                "mode": normalized["mode"],
                "urls": normalized["urls"],
                "manual_entries": normalized["manual_entries"],
                "domain_group_ids": normalized["domain_group_ids"],
                "dynamic_ttl": normalized["dynamic_ttl"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["ipsets"].append(record)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def update_ipset(
        self,
        ipset_id: str,
        *,
        name: str,
        urls: Sequence[str] = (),
        manual_entries: Sequence[str] = (),
        mode: str | None = None,
        domain_group_ids: Sequence[str] = (),
        dynamic_ttl: int | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Validate and update an existing IP list."""
        with self.lock:
            idx = self._find_index_by_id(self._data["ipsets"], ipset_id, "IP-список")
            current = self._data["ipsets"][idx]
            effective_mode = (
                current.get("mode", DEFAULT_IPSET_MODE) if mode is None else mode
            )
            effective_ttl = (
                current.get("dynamic_ttl", DEFAULT_DYNAMIC_IPSET_TTL)
                if dynamic_ttl is None
                else dynamic_ttl
            )
            effective_enabled = (
                bool(current.get("enabled", True)) if enabled is None else enabled
            )
            normalized = validate_ipset_payload(
                {
                    "name": name,
                    "mode": effective_mode,
                    "urls": urls,
                    "manual_entries": manual_entries,
                    "domain_group_ids": domain_group_ids,
                    "dynamic_ttl": effective_ttl,
                },
                enabled=effective_enabled,
                domain_groups=self._data["domain_groups"],
            )
            record: dict[str, Any] = {
                "id": ipset_id,
                "name": normalized["name"],
                "enabled": normalized["enabled"],
                "mode": normalized["mode"],
                "urls": normalized["urls"],
                "manual_entries": normalized["manual_entries"],
                "domain_group_ids": normalized["domain_group_ids"],
                "dynamic_ttl": normalized["dynamic_ttl"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["ipsets"][idx] = record
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record)

    def toggle_ipset(
        self,
        ipset_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for an IP list."""
        with self.lock:
            idx = self._find_index_by_id(self._data["ipsets"], ipset_id, "IP-список")
            current = self._data["ipsets"][idx]
            new_enabled = self._resolve_toggle_flag(current.get("enabled", True), enabled)
            next_data = copy.deepcopy(self._data)
            next_data["ipsets"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["ipsets"][idx])

    def delete_ipset(self, ipset_id: str) -> None:
        """Delete an IP list if it is not referenced by any route."""
        with self.lock:
            idx = self._find_index_by_id(self._data["ipsets"], ipset_id, "IP-список")
            check_ipset_not_in_use(ipset_id, self._data["routes"])
            next_data = copy.deepcopy(self._data)
            del next_data["ipsets"][idx]
            self._atomic_write(next_data)
            self._data = next_data

    # ------------------------------------------------------------------
    # Routing rules (routes) CRUD
    # ------------------------------------------------------------------

    def list_routes(self) -> list[dict[str, Any]]:
        """Return a deep copy of all routing rules sorted by ``(priority, id)``."""
        with self.lock:
            routes_copy = copy.deepcopy(self._data["routes"])
            routes_copy.sort(key=_route_sort_key)
            return routes_copy

    def get_route(self, route_id: str) -> dict[str, Any]:
        """Return a single routing rule by ``route_id`` or raise ``NotFoundError``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["routes"], route_id, "Маршрут")
            return copy.deepcopy(self._data["routes"][idx])

    def create_route(
        self,
        *,
        name: str,
        priority: int | float | str,
        action: str,
        table_id: str | None = None,
        client_ids: Sequence[str] = (),
        ipset_ids: Sequence[str] = (),
        enabled: bool = True,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Validate, persist, and sort a new routing rule by ``(priority, id)``."""
        with self.lock:
            normalized, warnings = validate_route_payload(
                name=name,
                priority=priority,
                action=action,
                table_id=table_id,
                client_ids=client_ids,
                ipset_ids=ipset_ids,
                enabled=enabled,
                existing_clients=self._data["clients"],
                existing_ipsets=self._data["ipsets"],
                existing_tables=self._data["tables"],
            )
            route_id = self._generate_unique_id("route", self._data["routes"])
            record: dict[str, Any] = {
                "id": route_id,
                "name": normalized["name"],
                "priority": normalized["priority"],
                "enabled": normalized["enabled"],
                "client_ids": normalized["client_ids"],
                "ipset_ids": normalized["ipset_ids"],
                "action": normalized["action"],
                "table_id": normalized["table_id"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["routes"].append(record)
            next_data["routes"].sort(key=_route_sort_key)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record), copy.deepcopy(warnings)

    def update_route(
        self,
        route_id: str,
        *,
        name: str,
        priority: int | float | str,
        action: str,
        table_id: str | None = None,
        client_ids: Sequence[str] = (),
        ipset_ids: Sequence[str] = (),
        enabled: bool | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Validate, update, and resort an existing routing rule by ``(priority, id)``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["routes"], route_id, "Маршрут")
            current = self._data["routes"][idx]
            effective_enabled = current["enabled"] if enabled is None else enabled
            normalized, warnings = validate_route_payload(
                name=name,
                priority=priority,
                action=action,
                table_id=table_id,
                client_ids=client_ids,
                ipset_ids=ipset_ids,
                enabled=effective_enabled,
                existing_clients=self._data["clients"],
                existing_ipsets=self._data["ipsets"],
                existing_tables=self._data["tables"],
            )
            record: dict[str, Any] = {
                "id": route_id,
                "name": normalized["name"],
                "priority": normalized["priority"],
                "enabled": normalized["enabled"],
                "client_ids": normalized["client_ids"],
                "ipset_ids": normalized["ipset_ids"],
                "action": normalized["action"],
                "table_id": normalized["table_id"],
            }
            next_data = copy.deepcopy(self._data)
            next_data["routes"][idx] = record
            next_data["routes"].sort(key=_route_sort_key)
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(record), copy.deepcopy(warnings)

    def toggle_route(
        self,
        route_id: str,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Enable, disable, or invert ``enabled`` for a routing rule."""
        with self.lock:
            idx = self._find_index_by_id(self._data["routes"], route_id, "Маршрут")
            current = self._data["routes"][idx]
            new_enabled = self._resolve_toggle_flag(current["enabled"], enabled)
            next_data = copy.deepcopy(self._data)
            next_data["routes"][idx]["enabled"] = new_enabled
            self._atomic_write(next_data)
            self._data = next_data
            return copy.deepcopy(self._data["routes"][idx])

    def delete_route(self, route_id: str) -> None:
        """Delete a routing rule by ``route_id``."""
        with self.lock:
            idx = self._find_index_by_id(self._data["routes"], route_id, "Маршрут")
            next_data = copy.deepcopy(self._data)
            del next_data["routes"][idx]
            self._atomic_write(next_data)
            self._data = next_data
