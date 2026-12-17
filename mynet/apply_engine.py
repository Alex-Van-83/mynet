"""Idempotent network orchestration engine, uninstall routine, diagnostics, and CLI for MyNet."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any

from mynet.cascade import resolve_effective_states
from mynet.constants import (
    BLACKHOLE_ROUTE_TABLE,
    DEFAULT_DOMAIN_GROUPS_DIR,
    DEFAULT_IPSETS_DIR,
    DEFAULT_RUNTIME_STATE_PATH,
    DEFAULT_SETTINGS_PATH,
    DNSMASQ_CONF_PATH,
    DNSMASQ_PID_PATH,
    IPTABLES_WAIT_SECONDS,
    ROUTE_TABLE_MIN,
    MyNetError,
)
from mynet.dns_manager import DnsManager
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig, load_env_config
from mynet.ipset_manager import IPSetManager
from mynet.net_rules import (
    NetRulesExecutor,
    StatsSnapshot,
    TrafficCounter,
    allocate_direction_marks,
    build_network_plan,
)
from mynet.store import SettingsStore
from mynet.tunnels import TunnelManager

__all__ = [
    "ApplyEngine",
    "ApplyResult",
    "RuntimeState",
    "UninstallResult",
    "main",
]

logger = logging.getLogger(__name__)

_ROUTE_TABLE_TOKEN_RE: re.Pattern[str] = re.compile(r"\btable\s+(\d+)\b")


def _utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically write JSON document to ``path`` using a temp file and ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _dedupe_ipv4_list(raw_ips: Sequence[str]) -> list[str]:
    """Normalize and deduplicate valid IPv4 host addresses preserving order."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_ips:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            canonical = str(ipaddress.IPv4Address(cleaned))
        except (ipaddress.AddressValueError, ValueError):
            continue
        if canonical not in seen:
            seen.add(canonical)
            result.append(canonical)
    return result


def _serialize_counters(
    counters: Mapping[str, TrafficCounter],
) -> dict[str, dict[str, int]]:
    """Convert ``TrafficCounter`` mapping into JSON-ready dictionaries."""
    return {
        str(direction_id): {
            "packets": int(counter.packets),
            "bytes": int(counter.bytes),
        }
        for direction_id, counter in counters.items()
    }


def _filter_mynet_route_tables(raw_output: str) -> str:
    """Keep only routing table lines belonging to MyNet tables (`100..199`)."""
    matched_lines: list[str] = []
    for line in raw_output.splitlines():
        tbl_match = _ROUTE_TABLE_TOKEN_RE.search(line)
        if tbl_match is None:
            continue
        table_id = int(tbl_match.group(1))
        if ROUTE_TABLE_MIN <= table_id <= BLACKHOLE_ROUTE_TABLE:
            matched_lines.append(line)
    return "\n".join(matched_lines)


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """Structured result of ``ApplyEngine.apply`` / ``ApplyEngine.apply_routing_only``."""

    ok: bool
    applied_at: str
    container_name: str
    mynet_docker_ip: str | None
    active_interfaces: tuple[str, ...]
    skipped_interfaces: dict[str, str]
    ipset_statuses: dict[str, dict[str, Any]]
    pre_flush_stats: dict[str, dict[str, int]]
    direction_marks: dict[str, int]
    ip_rule_base_priority: int
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    client_stats_map: dict[str, str] = field(default_factory=dict)
    interface_stats_map: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize apply result into a JSON-ready dictionary."""
        return {
            "ok": self.ok,
            "applied_at": self.applied_at,
            "container_name": self.container_name,
            "mynet_docker_ip": self.mynet_docker_ip,
            "active_interfaces": list(self.active_interfaces),
            "skipped_interfaces": dict(self.skipped_interfaces),
            "ipset_statuses": copy.deepcopy(self.ipset_statuses),
            "pre_flush_stats": copy.deepcopy(self.pre_flush_stats),
            "direction_marks": dict(self.direction_marks),
            "client_stats_map": dict(self.client_stats_map),
            "interface_stats_map": dict(self.interface_stats_map),
            "ip_rule_base_priority": self.ip_rule_base_priority,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }


@dataclass(frozen=True, slots=True)
class UninstallResult:
    """Structured result of ``ApplyEngine.uninstall``."""

    ok: bool
    uninstalled_at: str
    container_name: str
    removed_interfaces: tuple[str, ...]
    removed_ipsets: tuple[str, ...]
    removed_endpoint_routes: tuple[str, ...]
    pre_flush_stats: dict[str, dict[str, int]]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize uninstall result into a JSON-ready dictionary."""
        return {
            "ok": self.ok,
            "uninstalled_at": self.uninstalled_at,
            "container_name": self.container_name,
            "removed_interfaces": list(self.removed_interfaces),
            "removed_ipsets": list(self.removed_ipsets),
            "removed_endpoint_routes": list(self.removed_endpoint_routes),
            "pre_flush_stats": copy.deepcopy(self.pre_flush_stats),
            "errors": list(self.errors),
        }


@dataclass(slots=True)
class RuntimeState:
    """Persistent runtime state stored in ``data/runtime_state.json``."""

    direction_marks: dict[str, int] = field(default_factory=dict)
    client_stats_map: dict[str, str] = field(default_factory=dict)
    interface_stats_map: dict[str, str] = field(default_factory=dict)
    ip_rule_base_priority: int | None = None
    amnezia_subnet: str | None = None
    endpoint_ips: list[str] = field(default_factory=list)
    active_linux_ifaces: list[str] = field(default_factory=list)
    last_apply_result: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize runtime state into a JSON-ready dictionary."""
        return {
            "direction_marks": dict(self.direction_marks),
            "client_stats_map": dict(self.client_stats_map),
            "interface_stats_map": dict(self.interface_stats_map),
            "ip_rule_base_priority": self.ip_rule_base_priority,
            "amnezia_subnet": self.amnezia_subnet,
            "endpoint_ips": list(self.endpoint_ips),
            "active_linux_ifaces": list(self.active_linux_ifaces),
            "last_apply_result": copy.deepcopy(self.last_apply_result),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> RuntimeState:
        """Parse and sanitize runtime state loaded from JSON."""
        if not isinstance(raw, Mapping):
            return cls()

        direction_marks: dict[str, int] = {}
        raw_marks = raw.get("direction_marks")
        if isinstance(raw_marks, Mapping):
            for key, val in raw_marks.items():
                if isinstance(key, str) and key.strip() and isinstance(val, int) and not isinstance(val, bool):
                    direction_marks[key.strip()] = val

        client_stats_map: dict[str, str] = {}
        raw_client_stats_map = raw.get("client_stats_map")
        if isinstance(raw_client_stats_map, Mapping):
            for key, val in raw_client_stats_map.items():
                if (
                    isinstance(key, str)
                    and key.strip()
                    and isinstance(val, str)
                    and val.strip()
                ):
                    client_stats_map[key.strip()] = val.strip()

        interface_stats_map: dict[str, str] = {}
        raw_interface_stats_map = raw.get("interface_stats_map")
        if isinstance(raw_interface_stats_map, Mapping):
            for key, val in raw_interface_stats_map.items():
                if (
                    isinstance(key, str)
                    and key.strip()
                    and isinstance(val, str)
                    and val.strip()
                ):
                    interface_stats_map[key.strip()] = val.strip()

        raw_prio = raw.get("ip_rule_base_priority")
        ip_rule_base_priority = (
            raw_prio
            if isinstance(raw_prio, int) and not isinstance(raw_prio, bool) and raw_prio >= 1
            else None
        )

        raw_subnet = raw.get("amnezia_subnet")
        amnezia_subnet = (
            raw_subnet.strip()
            if isinstance(raw_subnet, str) and raw_subnet.strip()
            else None
        )

        raw_endpoints = raw.get("endpoint_ips")
        endpoint_ips = (
            _dedupe_ipv4_list(raw_endpoints)
            if isinstance(raw_endpoints, Sequence) and not isinstance(raw_endpoints, (str, bytes, bytearray))
            else []
        )

        raw_ifaces = raw.get("active_linux_ifaces")
        active_linux_ifaces: list[str] = []
        if isinstance(raw_ifaces, Sequence) and not isinstance(raw_ifaces, (str, bytes, bytearray)):
            seen_ifaces: set[str] = set()
            for item in raw_ifaces:
                if isinstance(item, str) and item.strip() and item.strip() not in seen_ifaces:
                    cleaned = item.strip()
                    seen_ifaces.add(cleaned)
                    active_linux_ifaces.append(cleaned)

        raw_last_apply = raw.get("last_apply_result")
        last_apply_result = copy.deepcopy(dict(raw_last_apply)) if isinstance(raw_last_apply, Mapping) else None

        return cls(
            direction_marks=direction_marks,
            client_stats_map=client_stats_map,
            interface_stats_map=interface_stats_map,
            ip_rule_base_priority=ip_rule_base_priority,
            amnezia_subnet=amnezia_subnet,
            endpoint_ips=endpoint_ips,
            active_linux_ifaces=active_linux_ifaces,
            last_apply_result=last_apply_result,
        )


class ApplyEngine:
    """Thread-safe idempotent orchestrator for MyNet network state inside the Amnezia container."""

    def __init__(
        self,
        store: SettingsStore,
        docker: AmneziaDockerClient,
        ipset_manager: IPSetManager,
        *,
        env: EnvConfig | None = None,
        tunnel_manager: TunnelManager | None = None,
        rules_executor: NetRulesExecutor | None = None,
        domain_group_manager: DomainGroupManager | None = None,
        dns_manager: DnsManager | None = None,
        runtime_state_path: str | Path = DEFAULT_RUNTIME_STATE_PATH,
        lock: threading.RLock | None = None,
        self_container: str = "mynet",
    ) -> None:
        self._store: SettingsStore = store
        self._docker: AmneziaDockerClient = docker
        self._ipset_manager: IPSetManager = ipset_manager
        self._env: EnvConfig = env if env is not None else EnvConfig()
        self._tunnel_manager: TunnelManager = (
            tunnel_manager if tunnel_manager is not None else TunnelManager(docker)
        )
        self._rules_executor: NetRulesExecutor = (
            rules_executor if rules_executor is not None else NetRulesExecutor(docker)
        )
        self._runtime_state_path: Path = Path(runtime_state_path)
        self.lock: threading.RLock = lock if lock is not None else store.lock
        default_groups_dir = self._ipset_manager.ipsets_dir.parent / "domain_groups"
        self._domain_group_manager: DomainGroupManager = (
            domain_group_manager
            if domain_group_manager is not None
            else DomainGroupManager(
                groups_dir=default_groups_dir,
                env=self._env,
                lock=self.lock,
            )
        )
        self._dns_manager: DnsManager = (
            dns_manager if dns_manager is not None else DnsManager(docker)
        )
        self._self_container: str = self_container
        with self.lock:
            self._state: RuntimeState = self._load_runtime_state()

    @property
    def domain_group_manager(self) -> DomainGroupManager:
        """Managed domain groups cache and status manager."""
        return self._domain_group_manager

    @property
    def dns_manager(self) -> DnsManager:
        """Managed isolated `dnsmasq` controller."""
        return self._dns_manager

    @property
    def runtime_state_path(self) -> Path:
        """Path to persistent ``data/runtime_state.json``."""
        return self._runtime_state_path

    @property
    def env(self) -> EnvConfig:
        """Runtime environment configuration."""
        return self._env

    def _load_runtime_state(self) -> RuntimeState:
        if not self._runtime_state_path.exists():
            return RuntimeState()
        try:
            raw_text = self._runtime_state_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "Не удалось загрузить runtime-состояние %s (%s); используется пустое состояние",
                self._runtime_state_path,
                exc,
            )
            return RuntimeState()
        return RuntimeState.from_dict(parsed)

    def _save_runtime_state(self, state: RuntimeState) -> None:
        _atomic_write_json(self._runtime_state_path, state.to_dict())
        self._state = state

    def _resolve_container_name(
        self,
        settings: Mapping[str, Any],
        explicit_container: str | None = None,
    ) -> str:
        if isinstance(explicit_container, str) and explicit_container.strip():
            return explicit_container.strip()
        amnezia = settings.get("amnezia")
        if isinstance(amnezia, Mapping):
            configured = amnezia.get("container_name")
            if isinstance(configured, str) and configured.strip():
                return configured.strip()
        return self._docker.find_amnezia_container()

    def get_last_apply_result(self) -> dict[str, Any] | None:
        """Return a deep copy of the last ``ApplyResult.to_dict()`` from memory/runtime state."""
        with self.lock:
            if self._state.last_apply_result is None:
                return None
            return copy.deepcopy(self._state.last_apply_result)

    def apply(
        self,
        *,
        tunnel_online_map: Mapping[str, bool] | None = None,
        mynet_docker_ip: str | None = None,
        fetch_missing_ipsets: bool = True,
        reconcile_tunnels: bool = True,
        on_before_iptables_flush: Callable[[StatsSnapshot], None] | None = None,
        container_name: str | None = None,
    ) -> ApplyResult:
        """Idempotently apply MyNet ipsets, tunnels, routing tables, ip rules, and iptables."""
        with self.lock:
            settings = self._store.get_snapshot()
            cascade = resolve_effective_states(settings)
            amnezia_raw = settings.get("amnezia")
            amnezia_cfg: dict[str, Any] = dict(amnezia_raw) if isinstance(amnezia_raw, Mapping) else {}
            current_subnet_raw = amnezia_cfg.get("subnet")
            current_subnet: str | None = (
                current_subnet_raw.strip()
                if isinstance(current_subnet_raw, str) and current_subnet_raw.strip()
                else None
            )

            resolved_container = self._resolve_container_name(settings, container_name)
            amnezia_for_reconcile = dict(amnezia_cfg)
            amnezia_for_reconcile["container_name"] = resolved_container

            warnings: list[str] = []
            errors: list[str] = []

            # 3. Resolve MyNet Docker IP for Web-UI DNAT/FORWARD rules
            resolved_mynet_ip: str | None
            if mynet_docker_ip is not None:
                cleaned_ip = mynet_docker_ip.strip()
                resolved_mynet_ip = cleaned_ip if cleaned_ip else None
            else:
                try:
                    net_info = self._docker.ensure_shared_network(
                        resolved_container,
                        self._self_container,
                    )
                    raw_net_ip = net_info.get("mynet_docker_ip")
                    resolved_mynet_ip = (
                        raw_net_ip.strip()
                        if isinstance(raw_net_ip, str) and raw_net_ip.strip()
                        else None
                    )
                except MyNetError as exc:
                    if exc.code == "DOCKER_NETWORK_CONNECT_FAILED":
                        warnings.append(
                            f"Не удалось подключить контейнер '{self._self_container}' "
                            f"к сети '{resolved_container}': {exc.message}"
                        )
                        resolved_mynet_ip = None
                    else:
                        raise

            # 4a. Sync domain groups (full apply) — URL fetch failures must not break apply
            domain_groups_cfg = settings.get("domain_groups") or ()
            active_domain_groups_cfg = [
                g
                for g in domain_groups_cfg
                if isinstance(g, Mapping)
                and (gid := str(g.get("id") or "").strip())
                and (
                    gid not in cascade.domain_groups
                    or cascade.domain_groups[gid].effective_enabled
                )
            ]
            if reconcile_tunnels or fetch_missing_ipsets:
                try:
                    dg_statuses = self._domain_group_manager.ensure_all_groups(
                        active_domain_groups_cfg,
                        fetch_missing=fetch_missing_ipsets,
                    )
                    for gid, dg_status in dg_statuses.items():
                        if dg_status.last_error:
                            warnings.append(
                                f"Доменная группа '{gid}': {dg_status.last_error}"
                            )
                except Exception as exc:
                    err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                    warnings.append(f"Синхронизация доменных групп: {err_msg}")

            # 4b. Sync ipsets (full apply) or reuse current runtime statuses (fast routing-only path)
            ipsets_cfg = settings.get("ipsets") or []
            active_ipsets_cfg = [
                item
                for item in ipsets_cfg
                if isinstance(item, Mapping)
                and (sid := str(item.get("id") or "").strip())
                and (sid not in cascade.ipsets or cascade.ipsets[sid].effective_enabled)
            ]
            if reconcile_tunnels or fetch_missing_ipsets:
                updated_statuses = self._ipset_manager.ensure_all_ipsets(
                    resolved_container,
                    active_ipsets_cfg,
                    fetch_missing=fetch_missing_ipsets,
                )
                raw_statuses = {
                    **self._ipset_manager.get_all_statuses(),
                    **updated_statuses,
                }
            else:
                raw_statuses = self._ipset_manager.get_all_statuses()

            ipset_statuses: dict[str, dict[str, Any]] = {}
            for sid, status in raw_statuses.items():
                ipset_statuses[sid] = status.to_dict()
                if status.last_error:
                    warnings.append(f"IP-список '{sid}': {status.last_error}")

            # 5. Reconcile upstream tunnels or inspect live interfaces for fast path
            interfaces_cfg = settings.get("interfaces") or []
            skipped_interfaces: dict[str, str] = {}
            active_linux_ifaces_list: list[str]
            new_endpoint_ips: list[str]

            if reconcile_tunnels:
                default_gw = self._docker.get_default_gateway(resolved_container)
                tunnel_res = self._tunnel_manager.reconcile(
                    resolved_container,
                    interfaces_cfg,
                    amnezia_for_reconcile,
                    default_gateway=default_gw,
                    previous_endpoint_ips=self._state.endpoint_ips,
                )
                active_linux_ifaces_list = list(tunnel_res.active_ifaces)
                skipped_interfaces = dict(tunnel_res.skipped_interfaces)
                warnings.extend(tunnel_res.warnings)
                new_endpoint_ips = _dedupe_ipv4_list(list(tunnel_res.endpoint_ips.values()))
            else:
                existing_ifaces = self._tunnel_manager.list_existing_mynet_interfaces(
                    resolved_container
                )
                enabled_linux_ifaces = {
                    str(item.get("linux_iface") or "").strip()
                    for item in interfaces_cfg
                    if isinstance(item, Mapping) and bool(item.get("enabled", False))
                }
                active_linux_ifaces_list = [
                    iface for iface in existing_ifaces if iface in enabled_linux_ifaces
                ]
                new_endpoint_ips = list(self._state.endpoint_ips)

            # 6. Inspect current IPv4 policy routing rules inside Amnezia container
            effective_cleanup_subnet = self._state.amnezia_subnet or current_subnet
            existing_rules = self._rules_executor.list_ip_rules(
                resolved_container,
                managed_base_priority=self._state.ip_rule_base_priority,
                amnezia_subnet=effective_cleanup_subnet,
            )

            # 7. Build deterministic network plan
            plan = build_network_plan(
                settings,
                tunnel_online_map=tunnel_online_map,
                active_linux_ifaces=set(active_linux_ifaces_list),
                mynet_docker_ip=resolved_mynet_ip,
                webui_port=self._env.webui_port,
                existing_ip_rules=existing_rules,
                existing_direction_marks=self._state.direction_marks,
                existing_client_stats_map=self._state.client_stats_map,
            )
            warnings.extend(plan.warnings)

            # 8. Snapshot MYNET_STATS, clean old MyNet rules, and apply new plan
            snapshot_marks = (
                {**plan.direction_marks, **self._state.direction_marks}
                if self._state.direction_marks
                else None
            )
            snapshot_ifaces = (
                {**plan.interface_stats_map, **self._state.interface_stats_map}
                if self._state.interface_stats_map
                else plan.interface_stats_map
            )
            pre_flush_counters = self._rules_executor.apply_plan(
                resolved_container,
                plan,
                previous_direction_marks=snapshot_marks,
                previous_client_stats_map=self._state.client_stats_map or plan.client_stats_map,
                previous_interface_stats_map=snapshot_ifaces,
                previous_base_priority=self._state.ip_rule_base_priority,
                amnezia_subnet=effective_cleanup_subnet,
                on_before_iptables_flush=on_before_iptables_flush,
            )
            pre_flush_stats = _serialize_counters(pre_flush_counters)

            # 9. Destroy orphaned and inactive mynet_* ipsets AFTER iptables rules no longer reference them
            if reconcile_tunnels:
                active_ipset_ids = [
                    str(item["id"]).strip()
                    for item in active_ipsets_cfg
                    if isinstance(item.get("id"), str) and item["id"].strip()
                ]
                try:
                    self._ipset_manager.cleanup_unused_ipsets(
                        resolved_container,
                        active_ipset_ids,
                    )
                except Exception as exc:
                    warnings.append(
                        f"Не удалось очистить неиспользуемые наборы ipset: {exc}"
                    )

            # 9b. Apply isolated dnsmasq configuration when enabled (or stop it when disabled)
            if reconcile_tunnels:
                try:
                    domains_map = self._domain_group_manager.get_all_domains_map(
                        active_domain_groups_cfg
                    )
                    dns_status = self._dns_manager.apply_dns(
                        resolved_container,
                        settings,
                        domains_map,
                    )
                    if dns_status.last_error:
                        warnings.append(f"DNS (dnsmasq): {dns_status.last_error}")
                except Exception as exc:
                    err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                    errors.append(f"DNS (dnsmasq): {err_msg}")
                    try:
                        self._dns_manager.stop_dns(resolved_container)
                    except Exception:
                        pass

            # 9c. Prepare container tools and kernel conntrack accounting for traffic log (non-blocking)
            if reconcile_tunnels:
                raw_tlog = settings.get("traffic_log")
                tlog_enabled = (
                    bool(raw_tlog.get("enabled", False))
                    if isinstance(raw_tlog, Mapping)
                    else False
                )
                sni_enabled = (
                    bool(raw_tlog.get("sni_enabled", True))
                    if isinstance(raw_tlog, Mapping)
                    else True
                )
                if tlog_enabled:
                    try:
                        self._docker.ensure_conntrack_installed(resolved_container)
                    except Exception as exc:
                        err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                        warnings.append(f"Журнал трафика (conntrack-tools): {err_msg}")

                    try:
                        acct_res = self._docker.exec_in_container(
                            resolved_container,
                            [
                                "sh",
                                "-c",
                                "sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 "
                                "&& (sysctl -w net.netfilter.nf_conntrack_timestamp=1 >/dev/null 2>&1 || true)",
                            ],
                            check=False,
                        )
                        if acct_res.returncode != 0:
                            stderr_msg = acct_res.stderr.strip() or acct_res.stdout.strip()
                            detail = (
                                f": {stderr_msg}"
                                if stderr_msg
                                else f" (код {acct_res.returncode})"
                            )
                            warnings.append(
                                f"Журнал трафика: не удалось включить net.netfilter.nf_conntrack_acct=1{detail}"
                            )
                    except Exception as exc:
                        err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                        warnings.append(f"Журнал трафика (nf_conntrack_acct): {err_msg}")

                    if sni_enabled:
                        try:
                            self._docker.ensure_tcpdump_installed(resolved_container)
                        except Exception as exc:
                            err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                            warnings.append(f"Журнал трафика (tcpdump): {err_msg}")

            # 10. Assemble ApplyResult and atomically persist runtime_state.json
            result = ApplyResult(
                ok=(len(errors) == 0),
                applied_at=_utc_now_iso(),
                container_name=resolved_container,
                mynet_docker_ip=resolved_mynet_ip,
                active_interfaces=tuple(active_linux_ifaces_list),
                skipped_interfaces=skipped_interfaces,
                ipset_statuses=ipset_statuses,
                pre_flush_stats=pre_flush_stats,
                direction_marks=dict(plan.direction_marks),
                ip_rule_base_priority=plan.base_priority,
                warnings=tuple(warnings),
                errors=tuple(errors),
                client_stats_map=dict(plan.client_stats_map),
                interface_stats_map=dict(plan.interface_stats_map),
            )

            next_state = RuntimeState(
                direction_marks=dict(plan.direction_marks),
                client_stats_map=dict(plan.client_stats_map),
                interface_stats_map=dict(plan.interface_stats_map),
                ip_rule_base_priority=plan.base_priority,
                amnezia_subnet=current_subnet,
                endpoint_ips=new_endpoint_ips,
                active_linux_ifaces=list(active_linux_ifaces_list),
                last_apply_result=result.to_dict(),
            )
            self._save_runtime_state(next_state)
            return result

    def apply_routing_only(
        self,
        *,
        tunnel_online_map: Mapping[str, bool] | None = None,
        mynet_docker_ip: str | None = None,
        on_before_iptables_flush: Callable[[StatsSnapshot], None] | None = None,
    ) -> ApplyResult:
        """Fast routing-only re-apply for healthcheck transitions without ipset/tunnel churn."""
        return self.apply(
            tunnel_online_map=tunnel_online_map,
            mynet_docker_ip=mynet_docker_ip,
            fetch_missing_ipsets=False,
            reconcile_tunnels=False,
            on_before_iptables_flush=on_before_iptables_flush,
        )

    def uninstall(
        self,
        *,
        container_name: str | None = None,
        on_before_iptables_flush: Callable[[StatsSnapshot], None] | None = None,
    ) -> UninstallResult:
        """Best-effort idempotent removal of all MyNet objects inside the Amnezia container."""
        with self.lock:
            settings = self._store.get_snapshot()
            errors: list[str] = []

            try:
                resolved_container = self._resolve_container_name(settings, container_name)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                return UninstallResult(
                    ok=False,
                    uninstalled_at=_utc_now_iso(),
                    container_name="",
                    removed_interfaces=(),
                    removed_ipsets=(),
                    removed_endpoint_routes=(),
                    pre_flush_stats={},
                    errors=(err_msg,),
                )

            # 2. Snapshot final MYNET_STATS before flushing iptables
            pre_flush_counters: StatsSnapshot = StatsSnapshot()
            try:
                routes_cfg = settings.get("routes") or ()
                marks_for_snapshot = allocate_direction_marks(
                    routes_cfg,
                    existing_map=self._state.direction_marks,
                )
                marks_for_snapshot.update(self._state.direction_marks)
                pre_flush_counters = self._rules_executor.snapshot_stats(
                    resolved_container,
                    marks_for_snapshot,
                    client_stats_map=self._state.client_stats_map,
                    interface_stats_map=self._state.interface_stats_map,
                )
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Снятие финального среза MYNET_STATS: {err_msg}")

            if on_before_iptables_flush is not None:
                try:
                    on_before_iptables_flush(pre_flush_counters)
                except Exception as exc:
                    errors.append(f"Обработчик on_before_iptables_flush: {exc}")

            pre_flush_stats = _serialize_counters(pre_flush_counters)

            # 3. Remove all MYNET_* iptables chains and jumps (including Web-UI & MYNET_STATS)
            try:
                self._rules_executor.cleanup_iptables(resolved_container)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Очистка iptables MYNET_*: {err_msg}")

            # 4. Remove all MyNet ip rules and flush routing tables 100..199
            amnezia_cfg = settings.get("amnezia")
            current_subnet = (
                str(amnezia_cfg.get("subnet") or "").strip() or None
                if isinstance(amnezia_cfg, Mapping)
                else None
            )
            cleanup_subnet = self._state.amnezia_subnet or current_subnet
            try:
                self._rules_executor.cleanup_ip_rules_and_routes(
                    resolved_container,
                    managed_base_priority=self._state.ip_rule_base_priority,
                    amnezia_subnet=cleanup_subnet,
                )
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Очистка ip rule и таблиц маршрутизации 100..199: {err_msg}")

            # 5. Stop and remove all mynet* interfaces, amneziawg-go processes, sockets, and /32 endpoint routes
            endpoint_candidates_raw: list[str] = list(self._state.endpoint_ips)
            raw_interfaces = settings.get("interfaces") or ()
            if isinstance(raw_interfaces, Sequence):
                for iface in raw_interfaces:
                    if not isinstance(iface, Mapping):
                        continue
                    cfg = iface.get("config")
                    if not isinstance(cfg, Mapping):
                        continue
                    host = cfg.get("endpoint_host")
                    if isinstance(host, str) and host.strip():
                        endpoint_candidates_raw.append(host.strip())
            candidate_endpoints = _dedupe_ipv4_list(endpoint_candidates_raw)

            default_gw: tuple[str, str] | None = None
            try:
                default_gw = self._docker.get_default_gateway(resolved_container)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Определение шлюза по умолчанию: {err_msg}")

            removed_interfaces: list[str] = []
            removed_endpoint_routes: list[str] = []
            try:
                removed_interfaces = self._tunnel_manager.teardown_all(
                    resolved_container,
                    endpoint_ips=candidate_endpoints,
                    default_gateway=default_gw,
                )
                removed_endpoint_routes = list(candidate_endpoints)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Удаление интерфейсов mynet* и /32-маршрутов Endpoint: {err_msg}")

            # 6. Destroy all mynet_* and mynet_tmp_* ipsets
            removed_ipsets: list[str] = []
            try:
                removed_ipsets = self._ipset_manager.destroy_all_mynet_ipsets(resolved_container)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Удаление наборов ipset mynet_*: {err_msg}")

            # 6b. Stop isolated dnsmasq process and remove its temporary config/PID files
            try:
                self._dns_manager.stop_dns(resolved_container)
            except Exception as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                errors.append(f"Остановка dnsmasq: {err_msg}")

            # 7. Update runtime_state.json clearing active runtime network artifacts
            next_state = RuntimeState(
                direction_marks=dict(self._state.direction_marks),
                client_stats_map=dict(self._state.client_stats_map),
                interface_stats_map=dict(self._state.interface_stats_map),
                ip_rule_base_priority=None,
                amnezia_subnet=self._state.amnezia_subnet,
                endpoint_ips=[],
                active_linux_ifaces=[],
                last_apply_result=copy.deepcopy(self._state.last_apply_result),
            )
            try:
                self._save_runtime_state(next_state)
            except OSError as exc:
                errors.append(f"Сохранение runtime_state.json: {exc}")

            return UninstallResult(
                ok=(len(errors) == 0),
                uninstalled_at=_utc_now_iso(),
                container_name=resolved_container,
                removed_interfaces=tuple(removed_interfaces),
                removed_ipsets=tuple(removed_ipsets),
                removed_endpoint_routes=tuple(removed_endpoint_routes),
                pre_flush_stats=pre_flush_stats,
                errors=tuple(errors),
            )

    def collect_diagnostics(
        self,
        *,
        container_name: str | None = None,
    ) -> dict[str, Any]:
        """Collect strictly read-only network diagnostics from inside the Amnezia container."""
        settings = self._store.get_snapshot()
        resolved_container = self._resolve_container_name(settings, container_name)

        wait_sec = str(IPTABLES_WAIT_SECONDS)
        commands: tuple[tuple[str, list[str]], ...] = (
            ("awg_show", ["awg", "show"]),
            ("ipset_summary", ["ipset", "list", "-t"]),
            ("iptables_mangle", ["iptables", "-w", wait_sec, "-t", "mangle", "-S"]),
            (
                "iptables_mangle_stats",
                ["iptables", "-w", wait_sec, "-t", "mangle", "-L", "-n", "-v"],
            ),
            ("iptables_filter", ["iptables", "-w", wait_sec, "-t", "filter", "-S"]),
            ("iptables_nat", ["iptables", "-w", wait_sec, "-t", "nat", "-S"]),
            ("ip_rule", ["ip", "-4", "rule", "show"]),
            ("ip_route_main", ["ip", "-4", "route", "show"]),
            ("ip_route_mynet_tables", ["ip", "-4", "route", "show", "table", "all"]),
            (
                "dnsmasq",
                [
                    "sh",
                    "-c",
                    (
                        f"if [ -f {DNSMASQ_PID_PATH} ]; then "
                        f"pid=$(cat {DNSMASQ_PID_PATH} 2>/dev/null); "
                        f'if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then '
                        f'echo "status=running pid=$pid"; '
                        f'else echo "status=stopped stale_pid=$pid"; fi; '
                        f'else echo "status=stopped"; fi; '
                        f"if [ -f {DNSMASQ_CONF_PATH} ]; then "
                        f'echo "--- {DNSMASQ_CONF_PATH} ---"; '
                        f"head -n 40 {DNSMASQ_CONF_PATH}; "
                        f"fi"
                    ),
                ],
            ),
        )

        sections: dict[str, dict[str, Any]] = {}
        for section_name, cmd in commands:
            try:
                res = self._docker.exec_in_container(
                    resolved_container,
                    cmd,
                    check=False,
                )
                stdout_text = res.stdout
                if section_name == "ip_route_mynet_tables" and res.returncode == 0:
                    stdout_text = _filter_mynet_route_tables(stdout_text)
                sections[section_name] = {
                    "command": " ".join(cmd),
                    "returncode": res.returncode,
                    "stdout": stdout_text,
                    "stderr": res.stderr.strip(),
                    "ok": res.returncode == 0,
                }
            except MyNetError as exc:
                sections[section_name] = {
                    "command": " ".join(cmd),
                    "returncode": -1,
                    "stdout": "",
                    "stderr": exc.message,
                    "ok": False,
                }

        return {
            "container_name": resolved_container,
            "collected_at": _utc_now_iso(),
            "sections": sections,
        }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m mynet.apply_engine",
        description="Идемпотентный сетевой движок MyNet (apply / uninstall / diagnostics).",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Выполнить полное идемпотентное применение правил MyNet.",
    )
    mode_group.add_argument(
        "--uninstall",
        action="store_true",
        help="Полностью удалить объекты MyNet из контейнера Amnezia.",
    )
    mode_group.add_argument(
        "--diagnostics",
        action="store_true",
        help="Собрать read-only диагностику сетевых правил контейнера Amnezia.",
    )
    parser.add_argument(
        "--settings",
        default=DEFAULT_SETTINGS_PATH,
        help=f"Путь к settings.json (по умолчанию: {DEFAULT_SETTINGS_PATH}).",
    )
    parser.add_argument(
        "--ipsets-dir",
        default=DEFAULT_IPSETS_DIR,
        help=f"Каталог кэша ipsets (по умолчанию: {DEFAULT_IPSETS_DIR}).",
    )
    parser.add_argument(
        "--domain-groups-dir",
        default=DEFAULT_DOMAIN_GROUPS_DIR,
        help=f"Каталог кэша доменных групп (по умолчанию: {DEFAULT_DOMAIN_GROUPS_DIR}).",
    )
    parser.add_argument(
        "--runtime-state",
        default=DEFAULT_RUNTIME_STATE_PATH,
        help=f"Путь к runtime_state.json (по умолчанию: {DEFAULT_RUNTIME_STATE_PATH}).",
    )
    parser.add_argument(
        "--mynet-ip",
        default=None,
        help="Явный Docker IPv4 контейнера mynet для правил Web-UI DNAT/FORWARD.",
    )
    parser.add_argument(
        "--container",
        default=None,
        help="Явное имя Docker-контейнера Amnezia (переопределяет settings.json).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``python -m mynet.apply_engine``."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        env = load_env_config()
        store = SettingsStore(args.settings)
        docker = AmneziaDockerClient()
        ipset_manager = IPSetManager(
            docker,
            ipsets_dir=args.ipsets_dir,
            env=env,
            lock=store.lock,
        )
        domain_group_manager = DomainGroupManager(
            groups_dir=args.domain_groups_dir,
            env=env,
            lock=store.lock,
        )
        dns_manager = DnsManager(docker)
        engine = ApplyEngine(
            store,
            docker,
            ipset_manager,
            env=env,
            domain_group_manager=domain_group_manager,
            dns_manager=dns_manager,
            runtime_state_path=args.runtime_state,
        )

        if args.apply:
            res = engine.apply(
                mynet_docker_ip=args.mynet_ip,
                container_name=args.container,
            )
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
            return 0 if res.ok else 1

        if args.uninstall:
            res = engine.uninstall(container_name=args.container)
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
            return 0 if res.ok else 1

        diag = engine.collect_diagnostics(container_name=args.container)
        print(json.dumps(diag, ensure_ascii=False, indent=2))
        return 0
    except MyNetError as exc:
        payload = {
            "ok": False,
            "error": exc.message,
            "code": exc.code,
            "details": exc.details,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1
    except Exception as exc:
        payload = {
            "ok": False,
            "error": str(exc),
            "code": "INTERNAL_ERROR",
            "details": {},
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
