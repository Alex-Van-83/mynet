"""Isolated `dnsmasq` configuration renderer and lifecycle manager inside Amnezia container."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import ipaddress
import re
import shlex
from typing import Any

from mynet.cascade import resolve_effective_states
from mynet.constants import (
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_DNS_LISTEN_PORT,
    DEFAULT_DNS_UPSTREAM_SERVERS,
    DNSMASQ_CONF_PATH,
    DNSMASQ_PID_PATH,
    DOH_CANARY_DOMAINS,
    INTERFACE_PREFIX,
    IPSET_PREFIX,
    MAX_DNS_LISTEN_PORT,
    MIN_DNS_LISTEN_PORT,
    TRAFFIC_LOG_DNS_LOG_PATH,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.validation import parse_domain_entries, validate_ipset_id

__all__ = [
    "DnsManager",
    "DnsRuntimeStatus",
    "render_dnsmasq_config",
]

_IPSET_DOMAINS_PER_LINE: int = 20
_DNSMASQ_CACHE_SIZE: int = 4096
_INTERFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _normalize_ipv4(raw_ip: Any) -> str | None:
    """Return normalized plain IPv4 string or ``None`` if invalid."""
    if not isinstance(raw_ip, str):
        return None
    cleaned = raw_ip.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError:
        return None


def _resolve_listen_port(dns_cfg: Mapping[str, Any]) -> int:
    raw_port = dns_cfg.get("listen_port", DEFAULT_DNS_LISTEN_PORT)
    if (
        isinstance(raw_port, int)
        and not isinstance(raw_port, bool)
        and MIN_DNS_LISTEN_PORT <= raw_port <= MAX_DNS_LISTEN_PORT
    ):
        return raw_port
    return DEFAULT_DNS_LISTEN_PORT


def _normalize_interface_name(raw_iface: Any) -> str | None:
    """Return validated safe Linux interface name (excluding `mynet*`) or ``None``."""
    if not isinstance(raw_iface, str):
        return None
    cleaned = raw_iface.strip()
    if not cleaned:
        return None
    if not _INTERFACE_NAME_RE.match(cleaned):
        return None
    if cleaned.startswith(INTERFACE_PREFIX):
        return None
    return cleaned


def _extract_listen_interfaces(settings: Mapping[str, Any]) -> list[str]:
    """Extract validated `amnezia.interface` (falling back to `DEFAULT_AMNEZIA_INTERFACE`)."""
    amnezia = settings.get("amnezia")
    if isinstance(amnezia, Mapping):
        iface = _normalize_interface_name(amnezia.get("interface"))
        if iface is not None:
            return [iface]
    return [DEFAULT_AMNEZIA_INTERFACE]


@dataclass(frozen=True, slots=True)
class DnsRuntimeStatus:
    """Runtime status of the isolated `dnsmasq` process inside the Amnezia container."""

    enabled: bool
    running: bool
    pid: int | None = None
    listen_port: int = DEFAULT_DNS_LISTEN_PORT
    bound_domains_count: int = 0
    dynamic_ipsets_count: int = 0
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize DNS runtime status into a JSON-ready dictionary."""
        return {
            "enabled": self.enabled,
            "running": self.running,
            "pid": self.pid,
            "listen_port": self.listen_port,
            "bound_domains_count": self.bound_domains_count,
            "dynamic_ipsets_count": self.dynamic_ipsets_count,
            "last_error": self.last_error,
        }


def render_dnsmasq_config(
    dns_cfg: Mapping[str, Any],
    *,
    listen_ips: Sequence[str] = (),
    listen_interfaces: Sequence[str] = (),
    ipsets: Sequence[Mapping[str, Any]],
    domains_by_group: Mapping[str, Sequence[str]],
    domain_groups: Sequence[Mapping[str, Any]] | None = None,
    log_queries: bool = False,
    log_facility_path: str | None = None,
) -> tuple[str, int, int]:
    """Render `/tmp/mynet-dnsmasq.conf` and return `(config_text, bound_domains_count, dynamic_ipsets_count)`."""
    listen_port = _resolve_listen_port(dns_cfg)

    resolved_listen_ips: list[str] = ["127.0.0.1"]
    seen_listen: set[str] = {"127.0.0.1"}
    if not isinstance(listen_ips, (str, bytes, bytearray)):
        for raw_ip in listen_ips:
            normalized = _normalize_ipv4(raw_ip)
            if normalized is not None and normalized not in seen_listen:
                seen_listen.add(normalized)
                resolved_listen_ips.append(normalized)

    resolved_listen_interfaces: list[str] = []
    seen_interfaces: set[str] = set()
    if not isinstance(listen_interfaces, (str, bytes, bytearray)):
        for raw_iface in listen_interfaces:
            normalized_iface = _normalize_interface_name(raw_iface)
            if normalized_iface is not None and normalized_iface not in seen_interfaces:
                seen_interfaces.add(normalized_iface)
                resolved_listen_interfaces.append(normalized_iface)

    raw_upstreams = dns_cfg.get("upstream_servers")
    upstream_ips: list[str] = []
    seen_upstreams: set[str] = set()
    if isinstance(raw_upstreams, Sequence) and not isinstance(raw_upstreams, (str, bytes, bytearray)):
        for raw_srv in raw_upstreams:
            normalized = _normalize_ipv4(raw_srv)
            if normalized is not None and normalized not in seen_upstreams:
                seen_upstreams.add(normalized)
                upstream_ips.append(normalized)
    if not upstream_ips:
        upstream_ips = list(DEFAULT_DNS_UPSTREAM_SERVERS)

    block_doh_canaries = bool(dns_cfg.get("block_doh_canaries", True))

    lines: list[str] = [
        f"port={listen_port}",
    ]
    for ip_str in resolved_listen_ips:
        lines.append(f"listen-address={ip_str}")
    for iface in resolved_listen_interfaces:
        lines.append(f"interface={iface}")

    lines.extend(
        [
            "bind-dynamic",
            "no-resolv",
            "no-hosts",
            f"cache-size={_DNSMASQ_CACHE_SIZE}",
        ]
    )

    if log_queries:
        lines.append("log-queries")
        if isinstance(log_facility_path, str) and log_facility_path.strip():
            lines.append(f"log-facility={log_facility_path.strip()}")

    for upstream in upstream_ips:
        lines.append(f"server={upstream}")

    if block_doh_canaries:
        for canary in DOH_CANARY_DOMAINS:
            lines.append(f"address=/{canary}/")

    domain_to_sets: dict[str, set[str]] = {}
    dynamic_ipsets_count = 0

    cascade = (
        resolve_effective_states({"ipsets": ipsets, "domain_groups": domain_groups})
        if domain_groups is not None
        else None
    )

    for ipset_cfg in ipsets:
        if not isinstance(ipset_cfg, Mapping):
            continue
        mode = str(ipset_cfg.get("mode") or "").strip().lower()
        if mode != "dynamic":
            continue
        raw_id = ipset_cfg.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            continue
        validated_id = validate_ipset_id(raw_id.strip())

        if cascade is not None:
            ipset_state = cascade.ipsets.get(validated_id)
            if ipset_state is None or not ipset_state.effective_enabled:
                continue
            group_ids: Sequence[Any] = cascade.active_domain_group_ids_by_ipset.get(
                validated_id,
                (),
            )
        else:
            raw_enabled = ipset_cfg.get("enabled")
            if raw_enabled is not None and not bool(raw_enabled):
                continue
            raw_group_ids = ipset_cfg.get("domain_group_ids") or ()
            group_ids = (
                ()
                if not isinstance(raw_group_ids, Sequence)
                or isinstance(raw_group_ids, (str, bytes, bytearray))
                else raw_group_ids
            )

        dynamic_ipsets_count += 1
        kernel_set_name = f"{IPSET_PREFIX}{validated_id}"

        for group_id in group_ids:
            if not isinstance(group_id, str):
                continue
            raw_domains = domains_by_group.get(group_id)
            if not raw_domains:
                continue
            normalized_domains = parse_domain_entries(raw_domains, strict_syntax=False)
            for domain in normalized_domains:
                domain_to_sets.setdefault(domain, set()).add(kernel_set_name)

    sets_to_domains: dict[tuple[str, ...], list[str]] = {}
    for domain, target_sets in domain_to_sets.items():
        sets_key = tuple(sorted(target_sets))
        sets_to_domains.setdefault(sets_key, []).append(domain)

    for sets_key in sorted(sets_to_domains.keys()):
        sorted_domains = sorted(sets_to_domains[sets_key])
        sets_csv = ",".join(sets_key)
        for idx in range(0, len(sorted_domains), _IPSET_DOMAINS_PER_LINE):
            chunk = sorted_domains[idx : idx + _IPSET_DOMAINS_PER_LINE]
            domains_part = "/".join(chunk)
            lines.append(f"ipset=/{domains_part}/{sets_csv}")

    config_text = "\n".join(lines) + "\n"
    return config_text, len(domain_to_sets), dynamic_ipsets_count


class DnsManager:
    """Manages isolated `dnsmasq` configuration, start/stop, and status inside Amnezia container."""

    def __init__(
        self,
        docker: AmneziaDockerClient,
        *,
        conf_path: str = DNSMASQ_CONF_PATH,
        pid_path: str = DNSMASQ_PID_PATH,
        dns_log_path: str = TRAFFIC_LOG_DNS_LOG_PATH,
    ) -> None:
        self._docker: AmneziaDockerClient = docker
        self._conf_path: str = conf_path
        self._pid_path: str = pid_path
        self._dns_log_path: str = dns_log_path
        self._last_error: str | None = None

    @property
    def conf_path(self) -> str:
        """Path to the isolated `dnsmasq` configuration file inside the container."""
        return self._conf_path

    @property
    def pid_path(self) -> str:
        """Path to the `dnsmasq` PID file inside the container."""
        return self._pid_path

    @property
    def dns_log_path(self) -> str:
        """Path to the `dnsmasq` query log file inside the container."""
        return self._dns_log_path

    def _read_running_pid(self, container_name: str) -> int | None:
        quoted_pid = shlex.quote(self._pid_path)
        cmd = (
            f"if [ -f {quoted_pid} ]; then "
            f"pid=$(cat {quoted_pid} 2>/dev/null); "
            f'if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then '
            f'echo "$pid"; '
            f"fi; "
            f"fi"
        )
        res = self._docker.exec_in_container(
            container_name,
            ["sh", "-c", cmd],
            check=False,
        )
        if res.returncode != 0:
            return None
        raw_pid = res.stdout.strip()
        if not raw_pid:
            return None
        try:
            pid = int(raw_pid, 10)
        except ValueError:
            return None
        return pid if pid > 0 else None

    def stop_dns(self, container_name: str) -> None:
        """Stop running `dnsmasq` process by PID file and remove its temporary files."""
        quoted_pid = shlex.quote(self._pid_path)
        quoted_conf = shlex.quote(self._conf_path)
        quoted_log = shlex.quote(self._dns_log_path)
        cmd = (
            f"if [ -f {quoted_pid} ]; then "
            f"pid=$(cat {quoted_pid} 2>/dev/null); "
            f'if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then '
            f'kill "$pid" 2>/dev/null || true; '
            f"i=0; "
            f'while [ $i -lt 10 ] && kill -0 "$pid" 2>/dev/null; do '
            f"sleep 0.1; i=$((i + 1)); "
            f"done; "
            f'if kill -0 "$pid" 2>/dev/null; then '
            f'kill -9 "$pid" 2>/dev/null || true; '
            f"fi; "
            f"fi; "
            f"fi; "
            f"rm -f {quoted_pid} {quoted_conf} {quoted_log}"
        )
        self._docker.exec_in_container(
            container_name,
            ["sh", "-c", cmd],
            check=False,
        )

    def apply_dns(
        self,
        container_name: str,
        settings: Mapping[str, Any],
        domains_by_group: Mapping[str, Sequence[str]],
    ) -> DnsRuntimeStatus:
        """Apply DNS interception settings: start/restart `dnsmasq` when enabled, or stop it."""
        raw_dns = settings.get("dns")
        dns_cfg: Mapping[str, Any] = raw_dns if isinstance(raw_dns, Mapping) else {}
        raw_ipsets = settings.get("ipsets")
        ipsets: Sequence[Mapping[str, Any]] = (
            raw_ipsets
            if isinstance(raw_ipsets, Sequence)
            and not isinstance(raw_ipsets, (str, bytes, bytearray))
            else ()
        )
        raw_domain_groups = settings.get("domain_groups")
        domain_groups: Sequence[Mapping[str, Any]] = (
            raw_domain_groups
            if isinstance(raw_domain_groups, Sequence)
            and not isinstance(raw_domain_groups, (str, bytes, bytearray))
            else ()
        )
        listen_interfaces = _extract_listen_interfaces(settings)
        listen_port = _resolve_listen_port(dns_cfg)
        enabled = bool(dns_cfg.get("enabled", False))

        raw_tlog = settings.get("traffic_log")
        log_queries = (
            bool(raw_tlog.get("enabled", False))
            if isinstance(raw_tlog, Mapping)
            else False
        )

        config_text, bound_domains_count, dynamic_ipsets_count = render_dnsmasq_config(
            dns_cfg,
            listen_ips=("127.0.0.1",),
            listen_interfaces=listen_interfaces,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
            log_queries=log_queries,
            log_facility_path=self._dns_log_path if log_queries else None,
        )

        if not enabled:
            self.stop_dns(container_name)
            self._last_error = None
            return DnsRuntimeStatus(
                enabled=False,
                running=False,
                pid=None,
                listen_port=listen_port,
                bound_domains_count=bound_domains_count,
                dynamic_ipsets_count=dynamic_ipsets_count,
                last_error=None,
            )

        self._docker.ensure_dnsmasq_installed(container_name)
        self.stop_dns(container_name)

        self._docker.exec_in_container(
            container_name,
            ["sh", "-c", f"cat > {shlex.quote(self._conf_path)}"],
            stdin=config_text,
            check=True,
        )

        start_res = self._docker.exec_in_container(
            container_name,
            [
                "dnsmasq",
                f"--conf-file={self._conf_path}",
                f"--pid-file={self._pid_path}",
                "--user=root",
            ],
            check=False,
        )
        if start_res.returncode != 0:
            stderr_msg = start_res.stderr.strip() or start_res.stdout.strip()
            detail_suffix = (
                f": {stderr_msg}" if stderr_msg else f" (код {start_res.returncode})"
            )
            err_text = f"Не удалось запустить dnsmasq в контейнере {container_name}{detail_suffix}"
            self._last_error = err_text
            raise MyNetError(
                err_text,
                code="DNSMASQ_START_FAILED",
                http_status=500,
                details={
                    "container": container_name,
                    "returncode": start_res.returncode,
                    "stderr": start_res.stderr.strip(),
                },
            )

        pid = self._read_running_pid(container_name)
        if pid is None:
            self._last_error = "Процесс dnsmasq не обнаружен после запуска"
            return DnsRuntimeStatus(
                enabled=True,
                running=False,
                pid=None,
                listen_port=listen_port,
                bound_domains_count=bound_domains_count,
                dynamic_ipsets_count=dynamic_ipsets_count,
                last_error=self._last_error,
            )

        self._last_error = None
        return DnsRuntimeStatus(
            enabled=True,
            running=True,
            pid=pid,
            listen_port=listen_port,
            bound_domains_count=bound_domains_count,
            dynamic_ipsets_count=dynamic_ipsets_count,
            last_error=None,
        )

    def get_status(
        self,
        container_name: str,
        settings: Mapping[str, Any],
        domains_by_group: Mapping[str, Sequence[str]],
    ) -> DnsRuntimeStatus:
        """Inspect live `dnsmasq` process state and bound domain/ipset counters."""
        raw_dns = settings.get("dns")
        dns_cfg: Mapping[str, Any] = raw_dns if isinstance(raw_dns, Mapping) else {}
        raw_ipsets = settings.get("ipsets")
        ipsets: Sequence[Mapping[str, Any]] = (
            raw_ipsets
            if isinstance(raw_ipsets, Sequence)
            and not isinstance(raw_ipsets, (str, bytes, bytearray))
            else ()
        )
        raw_domain_groups = settings.get("domain_groups")
        domain_groups: Sequence[Mapping[str, Any]] = (
            raw_domain_groups
            if isinstance(raw_domain_groups, Sequence)
            and not isinstance(raw_domain_groups, (str, bytes, bytearray))
            else ()
        )
        listen_interfaces = _extract_listen_interfaces(settings)
        listen_port = _resolve_listen_port(dns_cfg)
        enabled = bool(dns_cfg.get("enabled", False))

        _, bound_domains_count, dynamic_ipsets_count = render_dnsmasq_config(
            dns_cfg,
            listen_ips=("127.0.0.1",),
            listen_interfaces=listen_interfaces,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
        )

        pid = self._read_running_pid(container_name)
        running = pid is not None
        return DnsRuntimeStatus(
            enabled=enabled,
            running=running,
            pid=pid,
            listen_port=listen_port,
            bound_domains_count=bound_domains_count,
            dynamic_ipsets_count=dynamic_ipsets_count,
            last_error=None if running else self._last_error,
        )
