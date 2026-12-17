"""Unified background HealthMonitor, tunnel state machine, and metrics collector for MyNet."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
import logging
import math
from pathlib import Path
import re
import threading
import time
from typing import Any

from mynet.apply_engine import ApplyEngine
from mynet.cascade import EntityEffectiveState, resolve_effective_states
from mynet.constants import (
    CLIENT_OTHER_ID,
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_HOST_SYS_NET_ROOT,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient, _extract_first_ipv4
from mynet.env import EnvConfig
from mynet.metrics_db import (
    CLIENT_ROUTE_DAILY_RETENTION_DAYS,
    CLIENT_ROUTE_HOURLY_RETENTION_DAYS,
    DETAIL_RETENTION_HOURS,
    MetricsDB,
    bytes_delta_to_mbps,
    compute_counter_delta,
)
from mynet.net_rules import (
    ClientRouteCounter,
    NetRulesExecutor,
    StatsSnapshot,
    TrafficCounter,
    allocate_direction_marks,
    parse_mynet_iface_index,
    tunnel_fwmark,
)
from mynet.store import SettingsStore

logger = logging.getLogger(__name__)

GRACE_PERIOD_SECONDS: int = 30
HANDSHAKE_TIMEOUT_SECONDS: int = 180
OFFLINE_CONSECUTIVE_PING_FAILURES: int = 3
CLIENT_ONLINE_THRESHOLD_SECONDS: int = 180
CLIENT_NAME_SYNC_INTERVAL_SECONDS: int = 300
PING_COUNT: int = 3
PING_TIMEOUT_SECONDS: int = 2
PING_LOSS_WINDOW_SIZE: int = 20
PRUNE_INTERVAL_SECONDS: int = 3600

__all__ = [
    "GRACE_PERIOD_SECONDS",
    "HANDSHAKE_TIMEOUT_SECONDS",
    "OFFLINE_CONSECUTIVE_PING_FAILURES",
    "CLIENT_ONLINE_THRESHOLD_SECONDS",
    "CLIENT_NAME_SYNC_INTERVAL_SECONDS",
    "PING_COUNT",
    "PING_TIMEOUT_SECONDS",
    "PING_LOSS_WINDOW_SIZE",
    "PRUNE_INTERVAL_SECONDS",
    "HealthMonitor",
    "PingResult",
    "parse_awg_all_dump",
    "parse_ping_output",
    "parse_proc_loadavg",
    "parse_proc_meminfo",
    "parse_proc_stat_cpu",
    "compute_cpu_usage_pct",
    "parse_proc_net_dev",
    "parse_default_route_iface",
    "read_host_sys_net_sample",
    "resolve_network_capacity",
    "compute_network_used_pct",
]

_PING_STATS_RE: re.Pattern[str] = re.compile(
    r"(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received"
    r"(?:,\s*[^,\n]+)*?,\s*(\d+(?:\.\d+)?)%\s+packet\s+loss",
    re.IGNORECASE,
)
_PING_STATS_FALLBACK_RE: re.Pattern[str] = re.compile(
    r"(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:packets?\s+)?received",
    re.IGNORECASE,
)
_PING_RTT_RE: re.Pattern[str] = re.compile(
    r"(?:round-trip|rtt)\s+min/avg/max(?:/(?:mdev|stddev))?\s*=\s*"
    r"([0-9]+(?:\.[0-9]+)?)/([0-9]+(?:\.[0-9]+)?)/([0-9]+(?:\.[0-9]+)?)"
    r"(?:/[0-9]+(?:\.[0-9]+)?)?\s*ms",
    re.IGNORECASE,
)
_PING_LINE_TIME_RE: re.Pattern[str] = re.compile(
    r"\btime=([0-9]+(?:\.[0-9]+)?)\s*ms\b",
    re.IGNORECASE,
)
_MEMINFO_LINE_RE: re.Pattern[str] = re.compile(r"^\s*([A-Za-z0-9_()]+):\s*(\d+)")
_PROC_STAT_CPU_CORE_RE: re.Pattern[str] = re.compile(r"^cpu\d+$")

_CONNTRACK_CMD: tuple[str, ...] = (
    "sh",
    "-c",
    "cat /proc/sys/net/netfilter/nf_conntrack_count "
    "/proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true",
)
_NET_ROUTE_MARKER: str = "---ROUTE---"
_NET_DEV_MARKER: str = "---DEV---"
_CONNTRACK_AND_NET_CMD: tuple[str, ...] = (
    "sh",
    "-c",
    "cat /proc/sys/net/netfilter/nf_conntrack_count "
    "/proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true; "
    "echo '---ROUTE---'; "
    "ip -4 route show default 2>/dev/null || ip route show default 2>/dev/null || true; "
    "echo '---DEV---'; "
    "cat /proc/net/dev 2>/dev/null || true",
)
_EXCLUDED_HOST_NET_PREFIXES: tuple[str, ...] = (
    "lo",
    "docker",
    "br-",
    "veth",
    "amn",
    "wg",
    "awg",
    "mynet",
    "tun",
    "tap",
    "virbr",
    "cni",
    "flannel",
    "tailscale",
    "zt",
)
_MAX_VALID_LINK_SPEED_MBPS: float = 1_000_000.0


def _safe_non_negative_int(raw: str) -> int:
    """Convert numeric string to non-negative integer, returning 0 on invalid values."""
    try:
        parsed = int(raw.strip(), 10)
    except ValueError:
        return 0
    return parsed if parsed >= 0 else 0


@dataclass(frozen=True, slots=True)
class PingResult:
    """Parsed result of an active ICMP ping probe."""

    transmitted: int
    received: int
    packet_loss_pct: float
    avg_rtt_ms: float | None
    ok: bool


def parse_awg_all_dump(raw_dump: str) -> dict[str, list[dict[str, Any]]]:
    """Parse `awg show all dump` output into `{iface_name: [peer_dict, ...]}`."""
    if not raw_dump or not raw_dump.strip():
        return {}

    result: dict[str, list[dict[str, Any]]] = {}
    for raw_line in raw_dump.splitlines():
        line = raw_line.strip("\r\n")
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) == 5 or len(cols) >= 14:
            iface = cols[0].strip()
            if iface:
                result.setdefault(iface, [])
            continue
        if len(cols) != 9:
            continue

        iface = cols[0].strip()
        public_key = cols[1].strip()
        if not iface or not public_key:
            continue

        psk_raw = cols[2].strip()
        endpoint_raw = cols[3].strip()
        allowed_ips_raw = cols[4].strip()
        latest_handshake = _safe_non_negative_int(cols[5])
        rx_bytes = _safe_non_negative_int(cols[6])
        tx_bytes = _safe_non_negative_int(cols[7])
        keepalive_raw = cols[8].strip()
        persistent_keepalive = (
            0
            if keepalive_raw.lower() in ("off", "(none)", "")
            else _safe_non_negative_int(keepalive_raw)
        )

        result.setdefault(iface, []).append(
            {
                "iface": iface,
                "public_key": public_key,
                "preshared_key": None if psk_raw in ("(none)", "") else psk_raw,
                "endpoint": None if endpoint_raw in ("(none)", "") else endpoint_raw,
                "allowed_ips": allowed_ips_raw,
                "latest_handshake": latest_handshake,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "persistent_keepalive": persistent_keepalive,
            }
        )

    return result


def parse_ping_output(
    stdout: str,
    stderr: str = "",
    returncode: int = 0,
) -> PingResult:
    """Parse BusyBox (Alpine) and iputils (Debian/Ubuntu) `ping` command output."""
    combined = f"{stdout}\n{stderr}" if stderr else stdout

    stats_match = _PING_STATS_RE.search(stdout) or _PING_STATS_RE.search(combined)
    transmitted = 0
    received = 0
    packet_loss_pct: float | None = None

    if stats_match is not None:
        transmitted = int(stats_match.group(1))
        received = int(stats_match.group(2))
        packet_loss_pct = max(0.0, min(100.0, float(stats_match.group(3))))
    else:
        fallback_match = _PING_STATS_FALLBACK_RE.search(stdout) or _PING_STATS_FALLBACK_RE.search(
            combined
        )
        if fallback_match is None:
            return PingResult(
                transmitted=0,
                received=0,
                packet_loss_pct=100.0,
                avg_rtt_ms=None,
                ok=False,
            )
        transmitted = int(fallback_match.group(1))
        received = int(fallback_match.group(2))
        if transmitted > 0:
            packet_loss_pct = max(
                0.0,
                min(100.0, round(((transmitted - received) / transmitted) * 100.0, 2)),
            )
        else:
            packet_loss_pct = 100.0

    ok = received > 0
    avg_rtt_ms: float | None = None
    if ok:
        rtt_match = _PING_RTT_RE.search(stdout) or _PING_RTT_RE.search(combined)
        if rtt_match is not None:
            avg_rtt_ms = float(rtt_match.group(2))
        else:
            line_rtts = [float(m.group(1)) for m in _PING_LINE_TIME_RE.finditer(combined)]
            if line_rtts:
                avg_rtt_ms = round(sum(line_rtts) / len(line_rtts), 3)

    if packet_loss_pct is None:
        packet_loss_pct = 0.0 if ok else 100.0

    return PingResult(
        transmitted=transmitted,
        received=received,
        packet_loss_pct=packet_loss_pct,
        avg_rtt_ms=avg_rtt_ms,
        ok=ok,
    )


def parse_proc_loadavg(raw: str) -> tuple[float, float, float]:
    """Parse `/proc/loadavg` content into `(load1, load5, load15)`."""
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3:
            raise ValueError(f"Malformed /proc/loadavg line: {line!r}")
        return (float(parts[0]), float(parts[1]), float(parts[2]))
    raise ValueError("Empty /proc/loadavg content")


def parse_proc_meminfo(raw: str) -> dict[str, int]:
    """Parse `/proc/meminfo` content into KB totals (`mem_total_kb`, `mem_used_kb`, `mem_available_kb`)."""
    values: dict[str, int] = {}
    for raw_line in raw.splitlines():
        match = _MEMINFO_LINE_RE.match(raw_line)
        if match is not None:
            values[match.group(1)] = max(0, int(match.group(2), 10))

    if "MemTotal" not in values:
        raise ValueError("Missing MemTotal in /proc/meminfo")

    mem_total_kb = values["MemTotal"]
    if "MemAvailable" in values:
        mem_available_kb = values["MemAvailable"]
    else:
        mem_available_kb = (
            values.get("MemFree", 0)
            + values.get("Buffers", 0)
            + values.get("Cached", 0)
        )
    mem_used_kb = max(0, mem_total_kb - mem_available_kb)
    return {
        "mem_total_kb": mem_total_kb,
        "mem_used_kb": mem_used_kb,
        "mem_available_kb": mem_available_kb,
    }


def parse_proc_stat_cpu(raw: str) -> tuple[int, int, int | None]:
    """Parse `/proc/stat` content into `(total_ticks, idle_ticks, cpu_cores)`."""
    total_ticks: int | None = None
    idle_ticks: int | None = None
    core_count = 0

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        label = parts[0]
        if label == "cpu" and total_ticks is None:
            if len(parts) < 5:
                raise ValueError(f"Malformed /proc/stat cpu line: {line!r}")
            try:
                values = [int(tok, 10) for tok in parts[1:]]
            except ValueError as exc:
                raise ValueError(f"Non-numeric /proc/stat cpu values: {line!r}") from exc
            if any(v < 0 for v in values):
                raise ValueError(f"Negative /proc/stat cpu values: {line!r}")
            idle_ticks = values[3] + (values[4] if len(values) > 4 else 0)
            total_ticks = sum(values[:8])
        elif _PROC_STAT_CPU_CORE_RE.match(label) is not None:
            core_count += 1

    if total_ticks is None or idle_ticks is None:
        raise ValueError("Missing aggregate cpu line in /proc/stat")

    return total_ticks, idle_ticks, (core_count if core_count > 0 else None)


def compute_cpu_usage_pct(
    previous: tuple[int, int] | None,
    current: tuple[int, int],
) -> float | None:
    """Compute CPU busy percentage (0.0..100.0) from two `(total_ticks, idle_ticks)` samples."""
    if previous is None:
        return None
    total_delta = int(current[0]) - int(previous[0])
    idle_delta = int(current[1]) - int(previous[1])
    if total_delta <= 0:
        return None
    busy_delta = max(0, total_delta - max(0, idle_delta))
    return round(max(0.0, min(100.0, (busy_delta / total_delta) * 100.0)), 2)


def _parse_conntrack_output(raw: str) -> tuple[int | None, int | None]:
    """Parse two-line output of `cat nf_conntrack_count nf_conntrack_max`."""
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if len(lines) < 2:
        return None, None
    try:
        count = int(lines[0], 10)
        maximum = int(lines[1], 10)
    except ValueError:
        return None, None
    if count < 0 or maximum < 0:
        return None, None
    return count, maximum


def parse_proc_net_dev(raw: str) -> dict[str, tuple[int, int]]:
    """Parse ``/proc/net/dev`` output into ``{iface_name: (rx_bytes, tx_bytes)}``."""
    if not raw or not raw.strip():
        return {}

    result: dict[str, tuple[int, int]] = {}
    lines = raw.splitlines()
    start_idx = 2 if len(lines) >= 2 and "|" in lines[0] and "|" in lines[1] else 0
    for raw_line in lines[start_idx:]:
        if ":" not in raw_line:
            continue
        iface_part, _, rest = raw_line.partition(":")
        iface = iface_part.strip()
        if not iface or "|" in iface:
            continue
        cols = rest.split()
        if len(cols) < 9:
            continue
        try:
            rx_bytes = int(cols[0], 10)
            tx_bytes = int(cols[8], 10)
        except ValueError:
            continue
        if rx_bytes < 0 or tx_bytes < 0:
            continue
        result[iface] = (rx_bytes, tx_bytes)
    return result


def parse_default_route_iface(raw: str) -> str | None:
    """Extract the interface name following ``dev`` in ``ip route show default`` output."""
    if not raw or not raw.strip():
        return None
    for raw_line in raw.splitlines():
        tokens = raw_line.strip().split()
        if not tokens:
            continue
        for idx, token in enumerate(tokens[:-1]):
            if token == "dev":
                iface = tokens[idx + 1].strip()
                if iface:
                    return iface
    return None


def read_host_sys_net_sample(sys_net_root: str | Path) -> dict[str, Any] | None:
    """Select the primary external host NIC from ``/host/sys/class/net`` and read its counters."""
    root = Path(sys_net_root)
    try:
        if not root.is_dir():
            return None
        entries = list(root.iterdir())
    except OSError:
        return None

    candidates: list[dict[str, Any]] = []
    for entry in entries:
        name = entry.name.strip()
        if not name or name == "lo":
            continue
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue

        stats_dir = entry / "statistics"
        try:
            rx_raw = (stats_dir / "rx_bytes").read_text(encoding="utf-8").strip()
            tx_raw = (stats_dir / "tx_bytes").read_text(encoding="utf-8").strip()
            rx_bytes = int(rx_raw, 10)
            tx_bytes = int(tx_raw, 10)
        except (OSError, ValueError):
            continue
        if rx_bytes < 0 or tx_bytes < 0:
            continue

        device_path = entry / "device"
        try:
            has_device = device_path.exists() or device_path.is_symlink()
        except OSError:
            has_device = False

        try:
            operstate = (entry / "operstate").read_text(encoding="utf-8").strip().lower()
        except OSError:
            operstate = ""

        link_speed_mbps: float | None = None
        try:
            speed_raw = (entry / "speed").read_text(encoding="utf-8").strip()
        except OSError:
            speed_raw = ""
        if speed_raw and "_" not in speed_raw:
            try:
                speed_val = float(speed_raw)
            except ValueError:
                speed_val = -1.0
            if math.isfinite(speed_val) and 0.0 < speed_val <= _MAX_VALID_LINK_SPEED_MBPS:
                link_speed_mbps = float(speed_val)

        candidates.append(
            {
                "iface": name,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "has_device": has_device,
                "operstate": operstate,
                "link_speed_mbps": link_speed_mbps,
            }
        )

    if not candidates:
        return None

    device_candidates = [c for c in candidates if c["has_device"]]
    if device_candidates:
        up_device = [c for c in device_candidates if c["operstate"] == "up"]
        pool = up_device if up_device else device_candidates
    else:
        fallback_candidates = [
            c
            for c in candidates
            if not c["iface"].lower().startswith(_EXCLUDED_HOST_NET_PREFIXES)
        ]
        if not fallback_candidates:
            return None
        up_fallback = [
            c for c in fallback_candidates if c["operstate"] in ("up", "unknown")
        ]
        pool = up_fallback if up_fallback else fallback_candidates

    winner = min(pool, key=lambda c: (-(c["rx_bytes"] + c["tx_bytes"]), c["iface"]))
    return {
        "iface": winner["iface"],
        "source": "host",
        "rx_bytes": winner["rx_bytes"],
        "tx_bytes": winner["tx_bytes"],
        "link_speed_mbps": winner["link_speed_mbps"],
    }


def _parse_positive_mbps(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    rounded = round(parsed, 2)
    return rounded if rounded > 0.0 else None


def resolve_network_capacity(
    manual_mbps: float | None,
    env_mbps: float | None,
    detected_mbps: float | None,
) -> tuple[float | None, str]:
    """Resolve effective channel capacity in Mbps by priority ``manual -> env -> detected``."""
    for value, source in (
        (manual_mbps, "manual"),
        (env_mbps, "env"),
        (detected_mbps, "detected"),
    ):
        parsed = _parse_positive_mbps(value)
        if parsed is not None:
            return parsed, source
    return None, "unknown"


def compute_network_used_pct(
    rx_mbps: float | None,
    tx_mbps: float | None,
    capacity_mbps: float | None,
) -> float | None:
    """Compute Full-Duplex channel utilization percentage ``max(rx, tx) / capacity * 100``."""
    if capacity_mbps is None or isinstance(capacity_mbps, bool):
        return None
    try:
        cap = float(capacity_mbps)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(cap) or cap <= 0.0:
        return None
    if rx_mbps is None and tx_mbps is None:
        return None

    rx_val = 0.0
    if rx_mbps is not None and not isinstance(rx_mbps, bool):
        rx_f = float(rx_mbps)
        if math.isfinite(rx_f) and rx_f > 0.0:
            rx_val = rx_f
    tx_val = 0.0
    if tx_mbps is not None and not isinstance(tx_mbps, bool):
        tx_f = float(tx_mbps)
        if math.isfinite(tx_f) and tx_f > 0.0:
            tx_val = tx_f
    peak = max(rx_val, tx_val)
    return round(max(0.0, (peak / cap) * 100.0), 2)


def _parse_conntrack_and_net_output(
    raw: str,
) -> tuple[int | None, int | None, dict[str, Any] | None]:
    """Parse combined conntrack + Amnezia default-route ``/proc/net/dev`` output.

    Also accepts legacy two-line conntrack-only output without markers for backward compatibility.
    """
    if _NET_ROUTE_MARKER not in raw:
        ct_count, ct_max = _parse_conntrack_output(raw)
        return ct_count, ct_max, None

    ct_part, _, after_route = raw.partition(_NET_ROUTE_MARKER)
    ct_count, ct_max = _parse_conntrack_output(ct_part)
    if _NET_DEV_MARKER not in after_route:
        return ct_count, ct_max, None

    route_part, _, dev_part = after_route.partition(_NET_DEV_MARKER)
    iface = parse_default_route_iface(route_part)
    dev_counters = parse_proc_net_dev(dev_part)
    if iface is None or iface not in dev_counters:
        return ct_count, ct_max, None

    rx_bytes, tx_bytes = dev_counters[iface]
    return (
        ct_count,
        ct_max,
        {
            "iface": iface,
            "source": "amnezia",
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "link_speed_mbps": None,
        },
    )


@dataclass(slots=True)
class _TunnelRuntime:
    """Mutable per-tunnel state maintained across healthcheck ticks."""

    status: str = "ONLINE"
    started_at: float | None = None
    consecutive_ping_failures: int = 0
    loss_window: deque[float] = field(
        default_factory=lambda: deque(maxlen=PING_LOSS_WINDOW_SIZE)
    )
    prev_rx_bytes: int | None = None
    prev_tx_bytes: int | None = None
    snapshot: dict[str, Any] = field(default_factory=dict)


class HealthMonitor:
    """Unified background monitor for tunnel healthcheck, auto-failover, and metrics collection."""

    def __init__(
        self,
        store: SettingsStore,
        docker: AmneziaDockerClient,
        apply_engine: ApplyEngine,
        metrics_db: MetricsDB,
        *,
        env: EnvConfig | None = None,
        rules_executor: NetRulesExecutor | None = None,
        proc_root: str | Path = "/proc",
        host_sys_net_root: str | Path = DEFAULT_HOST_SYS_NET_ROOT,
        time_fn: Callable[[], float] = time.time,
        ping_count: int = PING_COUNT,
        ping_timeout: int = PING_TIMEOUT_SECONDS,
    ) -> None:
        self._store: SettingsStore = store
        self._docker: AmneziaDockerClient = docker
        self._apply_engine: ApplyEngine = apply_engine
        self._metrics_db: MetricsDB = metrics_db
        self._env: EnvConfig = env if env is not None else EnvConfig()
        self._rules_executor: NetRulesExecutor = (
            rules_executor if rules_executor is not None else NetRulesExecutor(docker)
        )
        self._proc_root: Path = Path(proc_root)
        self._host_sys_net_root: Path = Path(host_sys_net_root)
        self._time_fn: Callable[[], float] = time_fn
        self._ping_count: int = max(1, int(ping_count))
        self._ping_timeout: int = max(1, int(ping_timeout))

        self._state_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._last_tick_ts: float | None = None
        self._last_prune_ts: float | None = None

        self._tunnel_states: dict[str, _TunnelRuntime] = {}
        self._tunnel_order: list[str] = []

        self._prev_client_counters: dict[str, tuple[int, int]] = {}
        self._clients_snapshot: list[dict[str, Any]] = []

        self._prev_route_counters: dict[str, TrafficCounter] = {}
        self._pending_pre_flush_deltas: dict[str, tuple[int, int]] = {}
        self._route_stats_flushed: bool = False
        self._routes_snapshot: list[dict[str, Any]] = []

        self._prev_client_route_counters: dict[tuple[str, str], ClientRouteCounter] = {}
        self._pending_cr_pre_flush_deltas: dict[tuple[str, str], tuple[int, int]] = {}
        self._client_route_stats_flushed: bool = False
        self._client_routes_snapshot: dict[tuple[str, str], dict[str, Any]] = {}
        self._prev_cr_iface_counters: dict[tuple[str, str, str], ClientRouteCounter] = {}
        self._pending_cri_pre_flush_deltas: dict[tuple[str, str, str], tuple[int, int]] = {}
        self._cri_stats_flushed: bool = False
        self._cri_snapshot: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._last_client_name_sync_ts: float | None = None

        self._prev_cpu_ticks: tuple[int, int] | None = None
        self._prev_net_sample: tuple[str, str, int, int, float] | None = None
        self._system_snapshot: dict[str, Any] = {}

    @property
    def is_running(self) -> bool:
        """Return True if the background monitoring thread is alive."""
        with self._state_lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start the background healthcheck & metrics collection loop idempotently."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="mynet-health-monitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the background loop to stop and wait for thread exit."""
        self._stop_event.set()
        with self._state_lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._state_lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("Необработанная ошибка в цикле HealthMonitor")
            if self._stop_event.wait(timeout=float(self._env.healthcheck_interval)):
                break

    def notify_tunnels_started(
        self,
        interface_ids: Iterable[str] | None = None,
    ) -> None:
        """Start 30-second grace period and reset failure counters for started/restarted tunnels."""
        now = float(self._time_fn())
        now_ts = int(now)

        if interface_ids is None:
            settings = self._store.get_snapshot()
            raw_ifaces = settings.get("interfaces") or ()
            target_ids = [
                str(item.get("id") or "").strip()
                for item in raw_ifaces
                if isinstance(item, Mapping)
                and bool(item.get("enabled", False))
                and str(item.get("id") or "").strip()
            ]
        else:
            target_ids = [
                str(iface_id).strip()
                for iface_id in interface_ids
                if isinstance(iface_id, str) and iface_id.strip()
            ]

        closed_incident_ids: list[str] = []
        with self._state_lock:
            for iface_id in target_ids:
                state = self._tunnel_states.get(iface_id)
                if state is None:
                    state = _TunnelRuntime(status="ONLINE", started_at=now)
                    self._tunnel_states[iface_id] = state
                else:
                    if state.status == "OFFLINE":
                        closed_incident_ids.append(iface_id)
                    state.started_at = now
                    state.consecutive_ping_failures = 0
                    if state.status in ("OFFLINE", "DISABLED"):
                        state.status = "ONLINE"
                if state.snapshot:
                    state.snapshot["status"] = "ONLINE"
                    state.snapshot["consecutive_ping_failures"] = 0

        for iface_id in closed_incident_ids:
            try:
                self._metrics_db.close_tunnel_incident(iface_id, recovered_at=now_ts)
            except Exception:
                logger.exception(
                    "Не удалось закрыть инцидент при перезапуске туннеля %s",
                    iface_id,
                )

    def handle_pre_flush_stats(
        self,
        counters: Mapping[str, TrafficCounter],
    ) -> None:
        """Persist MYNET_STATS delta before iptables flush and reset baseline counters to 0."""
        now_ts = int(self._time_fn())

        with self._state_lock:
            all_keys = set(self._prev_route_counters.keys()) | set(counters.keys())
            for direction_id, counter in counters.items():
                prev = self._prev_route_counters.get(direction_id)
                pkts_delta = compute_counter_delta(
                    prev.packets if prev is not None else None,
                    counter.packets,
                    first_as_delta=True,
                )
                bytes_delta = compute_counter_delta(
                    prev.bytes if prev is not None else None,
                    counter.bytes,
                    first_as_delta=True,
                )
                if bytes_delta > 0 or pkts_delta > 0:
                    self._metrics_db.record_route_sample(
                        now_ts,
                        direction_id,
                        packets_delta=pkts_delta,
                        bytes_delta=bytes_delta,
                        mbps=0.0,
                        write_point=False,
                    )
                    pend_pkts, pend_bytes = self._pending_pre_flush_deltas.get(
                        direction_id,
                        (0, 0),
                    )
                    self._pending_pre_flush_deltas[direction_id] = (
                        pend_pkts + pkts_delta,
                        pend_bytes + bytes_delta,
                    )

            for direction_id in all_keys:
                self._prev_route_counters[direction_id] = TrafficCounter(
                    packets=0,
                    bytes=0,
                )
            self._route_stats_flushed = True

            cri_map = getattr(counters, "client_route_interfaces", None)
            cr_map = getattr(counters, "client_routes", None)
            has_valid_cri = isinstance(cri_map, Mapping) and any(
                isinstance(k, tuple) and len(k) == 3 for k in cri_map.keys()
            )
            if has_valid_cri:
                assert isinstance(cri_map, Mapping)
                all_cri_keys: set[tuple[str, str, str]] = set(self._prev_cr_iface_counters.keys())
                cri_batch: list[tuple[int, str, str, str, int, int, float, float]] = []
                for key, cri_counter in cri_map.items():
                    if not (isinstance(key, tuple) and len(key) == 3):
                        continue
                    norm_key = (str(key[0]), str(key[1]), str(key[2] or "").strip())
                    all_cri_keys.add(norm_key)
                    prev_cri = self._prev_cr_iface_counters.get(norm_key)
                    rx_delta = compute_counter_delta(
                        prev_cri.rx_bytes if prev_cri is not None else None,
                        cri_counter.rx_bytes,
                        first_as_delta=True,
                    )
                    tx_delta = compute_counter_delta(
                        prev_cri.tx_bytes if prev_cri is not None else None,
                        cri_counter.tx_bytes,
                        first_as_delta=True,
                    )
                    if rx_delta > 0 or tx_delta > 0:
                        client_id, direction_id, interface_id = norm_key
                        cri_batch.append(
                            (
                                now_ts,
                                client_id,
                                direction_id,
                                interface_id,
                                rx_delta,
                                tx_delta,
                                0.0,
                                0.0,
                            )
                        )
                        pend_rx, pend_tx = self._pending_cri_pre_flush_deltas.get(
                            norm_key,
                            (0, 0),
                        )
                        self._pending_cri_pre_flush_deltas[norm_key] = (
                            pend_rx + rx_delta,
                            pend_tx + tx_delta,
                        )
                if cri_batch:
                    self._metrics_db.record_client_route_samples_batch(
                        cri_batch,
                        write_point=False,
                    )
                for norm_key in all_cri_keys:
                    self._prev_cr_iface_counters[norm_key] = ClientRouteCounter(0, 0, 0, 0)
                self._cri_stats_flushed = True

                # Reset 2D baselines without double-writing to MetricsDB
                all_cr_keys = set(self._prev_client_route_counters.keys())
                if isinstance(cr_map, Mapping):
                    all_cr_keys |= set(cr_map.keys())
                for key in all_cr_keys:
                    if isinstance(key, tuple) and len(key) == 2:
                        self._prev_client_route_counters[key] = ClientRouteCounter(0, 0, 0, 0)
                self._client_route_stats_flushed = True
            elif isinstance(cr_map, Mapping):
                all_cr_keys = set(self._prev_client_route_counters.keys()) | set(cr_map.keys())
                cr_batch: list[tuple[int, str, str, int, int, float, float]] = []
                for key, cr_counter in cr_map.items():
                    if not (isinstance(key, tuple) and len(key) == 2):
                        continue
                    prev_cr = self._prev_client_route_counters.get(key)
                    rx_delta = compute_counter_delta(
                        prev_cr.rx_bytes if prev_cr is not None else None,
                        cr_counter.rx_bytes,
                        first_as_delta=True,
                    )
                    tx_delta = compute_counter_delta(
                        prev_cr.tx_bytes if prev_cr is not None else None,
                        cr_counter.tx_bytes,
                        first_as_delta=True,
                    )
                    if rx_delta > 0 or tx_delta > 0:
                        client_id, direction_id = str(key[0]), str(key[1])
                        cr_batch.append(
                            (now_ts, client_id, direction_id, rx_delta, tx_delta, 0.0, 0.0)
                        )
                        pend_rx, pend_tx = self._pending_cr_pre_flush_deltas.get(key, (0, 0))
                        self._pending_cr_pre_flush_deltas[key] = (
                            pend_rx + rx_delta,
                            pend_tx + tx_delta,
                        )
                if cr_batch:
                    self._metrics_db.record_client_route_samples_batch(
                        cr_batch,
                        write_point=False,
                    )
                for key in all_cr_keys:
                    if isinstance(key, tuple) and len(key) == 2:
                        self._prev_client_route_counters[key] = ClientRouteCounter(0, 0, 0, 0)
                self._client_route_stats_flushed = True
                if isinstance(cri_map, Mapping):
                    for norm_key in list(self._prev_cr_iface_counters.keys()):
                        self._prev_cr_iface_counters[norm_key] = ClientRouteCounter(0, 0, 0, 0)
                    self._cri_stats_flushed = True

    def _resolve_target_container(
        self,
        settings: Mapping[str, Any],
        container_name: str | None = None,
    ) -> str | None:
        if isinstance(container_name, str) and container_name.strip():
            return container_name.strip()
        amnezia = settings.get("amnezia")
        if isinstance(amnezia, Mapping):
            configured = amnezia.get("container_name")
            if isinstance(configured, str) and configured.strip():
                return configured.strip()
        try:
            return self._docker.find_amnezia_container()
        except MyNetError as exc:
            logger.warning("Контейнер Amnezia недоступен на тике healthcheck: %s", exc.message)
            return None

    def _get_existing_direction_marks(self) -> Mapping[str, int] | None:
        last_apply = self._apply_engine.get_last_apply_result()
        if isinstance(last_apply, Mapping):
            raw_marks = last_apply.get("direction_marks")
            if isinstance(raw_marks, Mapping):
                return raw_marks
        runtime_state = getattr(self._apply_engine, "_state", None)
        raw_state_marks = getattr(runtime_state, "direction_marks", None)
        if isinstance(raw_state_marks, Mapping) and raw_state_marks:
            return raw_state_marks
        return None

    def _get_existing_client_stats_map(self) -> Mapping[str, str] | None:
        last_apply = self._apply_engine.get_last_apply_result()
        if isinstance(last_apply, Mapping):
            raw_map = last_apply.get("client_stats_map")
            if isinstance(raw_map, Mapping) and raw_map:
                return raw_map
        runtime_state = getattr(self._apply_engine, "_state", None)
        raw_state_map = getattr(runtime_state, "client_stats_map", None)
        if isinstance(raw_state_map, Mapping) and raw_state_map:
            return raw_state_map
        return None

    def _get_existing_interface_stats_map(
        self,
        settings: Mapping[str, Any] | None = None,
    ) -> dict[str, str]:
        result: dict[str, str] = {}
        effective_settings = settings if settings is not None else self._store.get_snapshot()
        raw_interfaces = (
            effective_settings.get("interfaces")
            if isinstance(effective_settings, Mapping)
            else None
        )
        if isinstance(raw_interfaces, Sequence) and not isinstance(
            raw_interfaces, (str, bytes, bytearray)
        ):
            for iface in raw_interfaces:
                if not isinstance(iface, Mapping):
                    continue
                iface_id = str(iface.get("id") or "").strip()
                linux_iface = str(iface.get("linux_iface") or "").strip()
                if not iface_id or not linux_iface:
                    continue
                try:
                    idx = parse_mynet_iface_index(linux_iface)
                    mark_hex = f"0x{tunnel_fwmark(idx):04x}"
                except ValueError:
                    continue
                result[mark_hex] = iface_id

        runtime_state = getattr(self._apply_engine, "_state", None)
        raw_state_map = getattr(runtime_state, "interface_stats_map", None)
        if isinstance(raw_state_map, Mapping):
            for raw_mark, raw_iface_id in raw_state_map.items():
                mark_str = str(raw_mark).strip()
                iface_str = str(raw_iface_id).strip()
                if mark_str and iface_str:
                    result[mark_str] = iface_str

        last_apply = self._apply_engine.get_last_apply_result()
        if isinstance(last_apply, Mapping):
            raw_last_map = last_apply.get("interface_stats_map")
            if isinstance(raw_last_map, Mapping):
                for raw_mark, raw_iface_id in raw_last_map.items():
                    mark_str = str(raw_mark).strip()
                    iface_str = str(raw_iface_id).strip()
                    if mark_str and iface_str:
                        result[mark_str] = iface_str

        return result

    def _ping_tunnel(self, container_name: str, linux_iface: str, target: str) -> PingResult:
        cmd = [
            "ping",
            "-I",
            linux_iface,
            "-c",
            str(self._ping_count),
            "-W",
            str(self._ping_timeout),
            target,
        ]
        exec_timeout = float(self._ping_count * self._ping_timeout + 5)
        try:
            res = self._docker.exec_in_container(
                container_name,
                cmd,
                timeout=exec_timeout,
                check=False,
            )
        except MyNetError as exc:
            logger.warning(
                "Ошибка выполнения ping через %s -> %s: %s",
                linux_iface,
                target,
                exc.message,
            )
            return PingResult(
                transmitted=self._ping_count,
                received=0,
                packet_loss_pct=100.0,
                avg_rtt_ms=None,
                ok=False,
            )
        return parse_ping_output(res.stdout, res.stderr, res.returncode)

    @staticmethod
    def _select_tunnel_peer(
        peers: Sequence[Mapping[str, Any]],
        expected_pubkey: str,
    ) -> Mapping[str, Any] | None:
        if not peers:
            return None
        if expected_pubkey:
            for peer in peers:
                if str(peer.get("public_key") or "").strip() == expected_pubkey:
                    return peer
        return peers[0]

    def _get_manual_network_capacity_mbps(self) -> float | None:
        getter = getattr(self._store, "get_server_settings", None)
        if not callable(getter):
            return None
        try:
            server_cfg = getter()
        except Exception:
            logger.debug("Не удалось прочитать настройки server из SettingsStore", exc_info=True)
            return None
        if not isinstance(server_cfg, Mapping):
            return None
        return _parse_positive_mbps(server_cfg.get("network_capacity_mbps"))

    def _collect_system_metrics(
        self,
        target_container: str | None,
        now_ts: int,
        *,
        elapsed: float | None = None,
    ) -> dict[str, Any]:
        load1, load5, load15 = 0.0, 0.0, 0.0
        load_ok = False
        try:
            raw_loadavg = (self._proc_root / "loadavg").read_text(encoding="utf-8")
            load1, load5, load15 = parse_proc_loadavg(raw_loadavg)
            load_ok = True
        except (OSError, ValueError) as exc:
            logger.debug("Не удалось прочитать %s/loadavg: %s", self._proc_root, exc)

        mem_info = {"mem_total_kb": 0, "mem_used_kb": 0, "mem_available_kb": 0}
        mem_ok = False
        try:
            raw_meminfo = (self._proc_root / "meminfo").read_text(encoding="utf-8")
            mem_info = parse_proc_meminfo(raw_meminfo)
            mem_ok = True
        except (OSError, ValueError) as exc:
            logger.debug("Не удалось прочитать %s/meminfo: %s", self._proc_root, exc)

        cpu_pct: float | None = None
        cpu_cores: int | None = None
        cpu_ok = False
        try:
            raw_stat = (self._proc_root / "stat").read_text(encoding="utf-8")
            total_ticks, idle_ticks, cpu_cores = parse_proc_stat_cpu(raw_stat)
            with self._state_lock:
                cpu_pct = compute_cpu_usage_pct(
                    self._prev_cpu_ticks,
                    (total_ticks, idle_ticks),
                )
                self._prev_cpu_ticks = (total_ticks, idle_ticks)
            cpu_ok = True
        except (OSError, ValueError) as exc:
            logger.debug("Не удалось прочитать %s/stat: %s", self._proc_root, exc)

        host_net_sample = read_host_sys_net_sample(self._host_sys_net_root)
        net_sample: dict[str, Any] | None = host_net_sample

        conntrack_count: int | None = None
        conntrack_max: int | None = None
        if target_container is not None:
            ct_cmd = _CONNTRACK_CMD if host_net_sample is not None else _CONNTRACK_AND_NET_CMD
            try:
                ct_res = self._docker.exec_in_container(
                    target_container,
                    list(ct_cmd),
                    check=False,
                )
                if ct_res.returncode == 0:
                    if host_net_sample is not None:
                        conntrack_count, conntrack_max = _parse_conntrack_output(ct_res.stdout)
                    else:
                        conntrack_count, conntrack_max, fallback_net = (
                            _parse_conntrack_and_net_output(ct_res.stdout)
                        )
                        if fallback_net is not None:
                            net_sample = fallback_net
            except MyNetError as exc:
                logger.warning(
                    "Не удалось прочитать nf_conntrack в контейнере %s: %s",
                    target_container,
                    exc.message,
                )

        net_ok = net_sample is not None
        net_iface: str | None = None
        net_source: str | None = None
        net_link_speed_mbps: float | None = None
        net_rx_mbps: float | None = None
        net_tx_mbps: float | None = None
        net_total_mbps: float | None = None
        net_rx_bytes_delta: int | None = None
        net_tx_bytes_delta: int | None = None

        now_float = float(self._time_fn())
        if net_sample is not None:
            net_iface = str(net_sample["iface"])
            net_source = str(net_sample["source"])
            net_link_speed_mbps = net_sample.get("link_speed_mbps")
            cur_rx_bytes = int(net_sample["rx_bytes"])
            cur_tx_bytes = int(net_sample["tx_bytes"])

            with self._state_lock:
                prev = self._prev_net_sample
                if prev is not None and prev[0] == net_source and prev[1] == net_iface:
                    dt = now_float - prev[4]
                    if dt <= 0.0 and elapsed is not None and elapsed > 0.0:
                        dt = float(elapsed)
                    if dt > 0.0:
                        net_rx_bytes_delta = compute_counter_delta(
                            prev[2],
                            cur_rx_bytes,
                            first_as_delta=False,
                        )
                        net_tx_bytes_delta = compute_counter_delta(
                            prev[3],
                            cur_tx_bytes,
                            first_as_delta=False,
                        )
                        net_rx_mbps = bytes_delta_to_mbps(net_rx_bytes_delta, dt)
                        net_tx_mbps = bytes_delta_to_mbps(net_tx_bytes_delta, dt)
                        net_total_mbps = round(net_rx_mbps + net_tx_mbps, 4)
                self._prev_net_sample = (
                    net_source,
                    net_iface,
                    cur_rx_bytes,
                    cur_tx_bytes,
                    now_float,
                )
        else:
            with self._state_lock:
                self._prev_net_sample = None

        manual_capacity_mbps = self._get_manual_network_capacity_mbps()
        env_capacity_mbps = _parse_positive_mbps(
            getattr(self._env, "server_network_capacity_mbps", None)
        )
        net_capacity_mbps, net_capacity_source = resolve_network_capacity(
            manual_capacity_mbps,
            env_capacity_mbps,
            net_link_speed_mbps,
        )
        net_used_pct = compute_network_used_pct(
            net_rx_mbps,
            net_tx_mbps,
            net_capacity_mbps,
        )

        mem_total_kb = mem_info["mem_total_kb"]
        mem_used_kb = mem_info["mem_used_kb"]
        mem_available_kb = mem_info["mem_available_kb"]

        snapshot: dict[str, Any] = {
            "ts": now_ts,
            "load1": load1,
            "load5": load5,
            "load15": load15,
            "cpu_pct": cpu_pct,
            "cpu_cores": cpu_cores,
            "mem_total_kb": mem_total_kb,
            "mem_used_kb": mem_used_kb,
            "mem_available_kb": mem_available_kb,
            "mem_used_pct": (
                round((mem_used_kb / mem_total_kb) * 100.0, 2)
                if mem_total_kb > 0
                else 0.0
            ),
            "conntrack_count": conntrack_count,
            "conntrack_max": conntrack_max,
            "conntrack_used_pct": (
                round((conntrack_count / conntrack_max) * 100.0, 2)
                if conntrack_count is not None
                and conntrack_max is not None
                and conntrack_max > 0
                else None
            ),
            "net_iface": net_iface,
            "net_source": net_source,
            "net_rx_mbps": net_rx_mbps,
            "net_tx_mbps": net_tx_mbps,
            "net_total_mbps": net_total_mbps,
            "net_link_speed_mbps": net_link_speed_mbps,
            "net_capacity_mbps": net_capacity_mbps,
            "net_capacity_source": net_capacity_source,
            "net_used_pct": net_used_pct,
        }

        if load_ok or mem_ok or cpu_ok or conntrack_count is not None or net_ok:
            self._metrics_db.record_system_sample(
                now_ts,
                load1=load1,
                load5=load5,
                load15=load15,
                mem_total_kb=mem_total_kb,
                mem_used_kb=mem_used_kb,
                mem_available_kb=mem_available_kb,
                conntrack_count=conntrack_count,
                conntrack_max=conntrack_max,
                cpu_pct=cpu_pct,
                net_rx_mbps=net_rx_mbps,
                net_tx_mbps=net_tx_mbps,
                net_rx_bytes_delta=net_rx_bytes_delta,
                net_tx_bytes_delta=net_tx_bytes_delta,
            )

        with self._state_lock:
            self._system_snapshot = dict(snapshot)

        return snapshot

    def _collect_route_stats(
        self,
        target_container: str,
        settings: Mapping[str, Any],
        now_ts: int,
        elapsed: float,
    ) -> list[dict[str, Any]]:
        raw_routes = settings.get("routes")
        routes_seq: Sequence[Mapping[str, Any]] = (
            raw_routes if isinstance(raw_routes, Sequence) else ()
        )
        cascade = resolve_effective_states(settings)

        # Build ordered list of active directions: effective routes (sorted by priority, id) + direct + local
        effective_routes = [
            r
            for r in routes_seq
            if isinstance(r, Mapping)
            and (rid := str(r.get("id") or "").strip())
            and (
                (route_state := cascade.routes.get(rid)) is not None
                and route_state.effective_enabled
            )
        ]
        effective_routes.sort(
            key=lambda r: (float(r.get("priority", 0.0)), str(r.get("id") or ""))
        )

        directions_meta: list[dict[str, Any]] = []
        active_direction_ids: set[str] = set()
        for route in effective_routes:
            route_id = str(route["id"]).strip()
            if route_id in ("direct", "local") or route_id in active_direction_ids:
                continue
            active_direction_ids.add(route_id)
            directions_meta.append(
                {
                    "id": route_id,
                    "name": str(route.get("name") or route_id),
                    "kind": "route",
                    "action": str(route.get("action") or "direct"),
                    "priority": float(route.get("priority", 0.0)),
                }
            )

        directions_meta.append(
            {
                "id": "direct",
                "name": "Прямой выход (direct)",
                "kind": "direct",
                "action": "direct",
                "priority": None,
            }
        )
        directions_meta.append(
            {
                "id": "local",
                "name": "Локальный трафик VPN (local)",
                "kind": "local",
                "action": "local",
                "priority": None,
            }
        )
        active_direction_ids.update(("direct", "local"))

        try:
            with self._apply_engine.lock:
                existing_marks = self._get_existing_direction_marks()
                existing_client_stats_map = self._get_existing_client_stats_map()
                existing_interface_stats_map = self._get_existing_interface_stats_map(settings)
                direction_marks = allocate_direction_marks(
                    routes_seq,
                    existing_map=existing_marks,
                )
                raw_counters = self._rules_executor.snapshot_stats(
                    target_container,
                    direction_marks,
                    client_stats_map=existing_client_stats_map,
                    interface_stats_map=existing_interface_stats_map,
                )
        except MyNetError as exc:
            logger.warning(
                "Не удалось снять счётчики MYNET_STATS в %s: %s",
                target_container,
                exc.message,
            )
            return self.get_routes_snapshot()

        # Process deltas under _state_lock (never holding _state_lock while taking apply_engine.lock)
        snapshot_entries: list[dict[str, Any]] = []
        samples_to_record: list[tuple[str, int, int, float]] = []
        cr_samples_to_record: list[
            tuple[int, str, str, int, int, float, float]
            | tuple[int, str, str, str, int, int, float, float]
        ] = []

        with self._state_lock:
            first_as_delta = self._route_stats_flushed
            ordered_ids = [meta["id"] for meta in directions_meta]
            extra_ids = sorted(
                (set(raw_counters.keys()) | set(self._pending_pre_flush_deltas.keys()))
                - active_direction_ids
            )

            computed_by_id: dict[str, tuple[int, int, int, int, float]] = {}
            for direction_id in (*ordered_ids, *extra_ids):
                counter = raw_counters.get(direction_id)
                prev = self._prev_route_counters.get(direction_id)
                if counter is not None:
                    pkts_delta = compute_counter_delta(
                        prev.packets if prev is not None else None,
                        counter.packets,
                        first_as_delta=first_as_delta,
                    )
                    bytes_delta = compute_counter_delta(
                        prev.bytes if prev is not None else None,
                        counter.bytes,
                        first_as_delta=first_as_delta,
                    )
                    self._prev_route_counters[direction_id] = counter
                    cur_packets = counter.packets
                    cur_bytes = counter.bytes
                else:
                    pkts_delta = 0
                    bytes_delta = 0
                    cur_packets = 0
                    cur_bytes = 0

                pending_pkts, pending_bytes = self._pending_pre_flush_deltas.pop(
                    direction_id,
                    (0, 0),
                )
                interval_pkts = pkts_delta + pending_pkts
                interval_bytes = bytes_delta + pending_bytes
                mbps = bytes_delta_to_mbps(interval_bytes, elapsed)

                # Pass ONLY new post-flush deltas so daily_traffic does not double-count
                # pre-flush bytes already persisted in handle_pre_flush_stats().
                samples_to_record.append((direction_id, pkts_delta, bytes_delta, mbps))
                computed_by_id[direction_id] = (
                    cur_packets,
                    cur_bytes,
                    interval_pkts,
                    interval_bytes,
                    mbps,
                )

            self._route_stats_flushed = False

            for meta in directions_meta:
                direction_id = meta["id"]
                cur_pkts, cur_bytes, interval_pkts, interval_bytes, mbps = computed_by_id[
                    direction_id
                ]
                snapshot_entries.append(
                    {
                        "id": direction_id,
                        "name": meta["name"],
                        "kind": meta["kind"],
                        "action": meta["action"],
                        "priority": meta["priority"],
                        "packets": cur_pkts,
                        "bytes": cur_bytes,
                        "packets_delta": interval_pkts,
                        "bytes_delta": interval_bytes,
                        "mbps": mbps,
                        "updated_at": now_ts,
                    }
                )
            self._routes_snapshot = copy.deepcopy(snapshot_entries)

            raw_cri = getattr(raw_counters, "client_route_interfaces", None)
            raw_cr = getattr(raw_counters, "client_routes", None)
            normalized_raw_cri: dict[tuple[str, str, str], ClientRouteCounter] = {}
            if isinstance(raw_cri, Mapping):
                for key, cri_counter in raw_cri.items():
                    if isinstance(key, tuple) and len(key) == 3:
                        norm_key = (str(key[0]), str(key[1]), str(key[2] or "").strip())
                        normalized_raw_cri[norm_key] = cri_counter

            if normalized_raw_cri or self._pending_cri_pre_flush_deltas:
                cri_first_as_delta = self._cri_stats_flushed
                all_cri_keys = sorted(
                    set(normalized_raw_cri.keys())
                    | set(self._pending_cri_pre_flush_deltas.keys())
                )
                new_cri_snapshot: dict[tuple[str, str, str], dict[str, Any]] = {}
                new_cr_snapshot: dict[tuple[str, str], dict[str, Any]] = {}

                for key in all_cri_keys:
                    client_id, direction_id, interface_id = key
                    cri_counter = normalized_raw_cri.get(key)
                    prev_cri = self._prev_cr_iface_counters.get(key)
                    if cri_counter is not None:
                        rx_delta = compute_counter_delta(
                            prev_cri.rx_bytes if prev_cri is not None else None,
                            cri_counter.rx_bytes,
                            first_as_delta=cri_first_as_delta,
                        )
                        tx_delta = compute_counter_delta(
                            prev_cri.tx_bytes if prev_cri is not None else None,
                            cri_counter.tx_bytes,
                            first_as_delta=cri_first_as_delta,
                        )
                        self._prev_cr_iface_counters[key] = cri_counter
                        cur_rx_pkts = cri_counter.rx_packets
                        cur_rx_bytes = cri_counter.rx_bytes
                        cur_tx_pkts = cri_counter.tx_packets
                        cur_tx_bytes = cri_counter.tx_bytes
                    else:
                        rx_delta = 0
                        tx_delta = 0
                        cur_rx_pkts = 0
                        cur_rx_bytes = 0
                        cur_tx_pkts = 0
                        cur_tx_bytes = 0

                    pending_rx, pending_tx = self._pending_cri_pre_flush_deltas.pop(
                        key,
                        (0, 0),
                    )
                    interval_rx = rx_delta + pending_rx
                    interval_tx = tx_delta + pending_tx
                    rx_mbps = bytes_delta_to_mbps(interval_rx, elapsed)
                    tx_mbps = bytes_delta_to_mbps(interval_tx, elapsed)

                    if rx_delta > 0 or tx_delta > 0 or rx_mbps > 0.0 or tx_mbps > 0.0:
                        cr_samples_to_record.append(
                            (
                                now_ts,
                                client_id,
                                direction_id,
                                interface_id,
                                rx_delta,
                                tx_delta,
                                rx_mbps,
                                tx_mbps,
                            )
                        )

                    new_cri_snapshot[key] = {
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "updated_at": now_ts,
                    }

                    key_2d = (client_id, direction_id)
                    agg_2d = new_cr_snapshot.get(key_2d)
                    if agg_2d is None:
                        new_cr_snapshot[key_2d] = {
                            "client_id": client_id,
                            "direction_id": direction_id,
                            "rx_packets": cur_rx_pkts,
                            "rx_bytes": cur_rx_bytes,
                            "tx_packets": cur_tx_pkts,
                            "tx_bytes": cur_tx_bytes,
                            "rx_bytes_delta": interval_rx,
                            "tx_bytes_delta": interval_tx,
                            "rx_mbps": rx_mbps,
                            "tx_mbps": tx_mbps,
                            "total_mbps": round(rx_mbps + tx_mbps, 4),
                            "updated_at": now_ts,
                        }
                    else:
                        agg_2d["rx_packets"] += cur_rx_pkts
                        agg_2d["rx_bytes"] += cur_rx_bytes
                        agg_2d["tx_packets"] += cur_tx_pkts
                        agg_2d["tx_bytes"] += cur_tx_bytes
                        agg_2d["rx_bytes_delta"] += interval_rx
                        agg_2d["tx_bytes_delta"] += interval_tx
                        agg_2d["rx_mbps"] = round(agg_2d["rx_mbps"] + rx_mbps, 4)
                        agg_2d["tx_mbps"] = round(agg_2d["tx_mbps"] + tx_mbps, 4)
                        agg_2d["total_mbps"] = round(agg_2d["rx_mbps"] + agg_2d["tx_mbps"], 4)

                stale_cri_keys = [
                    k for k in self._prev_cr_iface_counters if k not in normalized_raw_cri
                ]
                for stale_k in stale_cri_keys:
                    del self._prev_cr_iface_counters[stale_k]

                self._cri_snapshot = new_cri_snapshot
                self._client_routes_snapshot = new_cr_snapshot
                self._cri_stats_flushed = False
                self._client_route_stats_flushed = False
                self._pending_cr_pre_flush_deltas.clear()
            elif isinstance(raw_cr, Mapping):
                cr_first_as_delta = self._client_route_stats_flushed
                all_cr_keys = sorted(
                    k
                    for k in (set(raw_cr.keys()) | set(self._pending_cr_pre_flush_deltas.keys()))
                    if isinstance(k, tuple) and len(k) == 2
                )
                new_cr_snapshot = {}
                for key in all_cr_keys:
                    client_id, direction_id = str(key[0]), str(key[1])
                    cr_counter = raw_cr.get(key)
                    prev_cr = self._prev_client_route_counters.get(key)
                    if cr_counter is not None:
                        rx_delta = compute_counter_delta(
                            prev_cr.rx_bytes if prev_cr is not None else None,
                            cr_counter.rx_bytes,
                            first_as_delta=cr_first_as_delta,
                        )
                        tx_delta = compute_counter_delta(
                            prev_cr.tx_bytes if prev_cr is not None else None,
                            cr_counter.tx_bytes,
                            first_as_delta=cr_first_as_delta,
                        )
                        self._prev_client_route_counters[key] = cr_counter
                        cur_rx_pkts = cr_counter.rx_packets
                        cur_rx_bytes = cr_counter.rx_bytes
                        cur_tx_pkts = cr_counter.tx_packets
                        cur_tx_bytes = cr_counter.tx_bytes
                    else:
                        rx_delta = 0
                        tx_delta = 0
                        cur_rx_pkts = 0
                        cur_rx_bytes = 0
                        cur_tx_pkts = 0
                        cur_tx_bytes = 0

                    pending_rx, pending_tx = self._pending_cr_pre_flush_deltas.pop(
                        key,
                        (0, 0),
                    )
                    interval_rx = rx_delta + pending_rx
                    interval_tx = tx_delta + pending_tx
                    rx_mbps = bytes_delta_to_mbps(interval_rx, elapsed)
                    tx_mbps = bytes_delta_to_mbps(interval_tx, elapsed)

                    if rx_delta > 0 or tx_delta > 0 or rx_mbps > 0.0 or tx_mbps > 0.0:
                        cr_samples_to_record.append(
                            (
                                now_ts,
                                client_id,
                                direction_id,
                                rx_delta,
                                tx_delta,
                                rx_mbps,
                                tx_mbps,
                            )
                        )

                    new_cr_snapshot[(client_id, direction_id)] = {
                        "client_id": client_id,
                        "direction_id": direction_id,
                        "rx_packets": cur_rx_pkts,
                        "rx_bytes": cur_rx_bytes,
                        "tx_packets": cur_tx_pkts,
                        "tx_bytes": cur_tx_bytes,
                        "rx_bytes_delta": interval_rx,
                        "tx_bytes_delta": interval_tx,
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "total_mbps": round(rx_mbps + tx_mbps, 4),
                        "updated_at": now_ts,
                    }

                stale_cr_keys = [
                    k for k in self._prev_client_route_counters if k not in raw_cr
                ]
                for stale_k in stale_cr_keys:
                    del self._prev_client_route_counters[stale_k]

                self._cri_snapshot = {}
                self._prev_cr_iface_counters.clear()
                self._cri_stats_flushed = False
                self._client_routes_snapshot = new_cr_snapshot
                self._client_route_stats_flushed = False

        for direction_id, pkts_delta, bytes_delta, mbps in samples_to_record:
            self._metrics_db.record_route_sample(
                now_ts,
                direction_id,
                packets_delta=pkts_delta,
                bytes_delta=bytes_delta,
                mbps=mbps,
                write_point=True,
            )

        if cr_samples_to_record:
            self._metrics_db.record_client_route_samples_batch(
                cr_samples_to_record,
                write_point=True,
            )

        return snapshot_entries

    def _sync_amnezia_network_if_drifted(
        self,
        target_container: str,
        settings: dict[str, Any],
    ) -> tuple[dict[str, Any], str | None, bool]:
        """Detect live Amnezia interface/gateway/subnet drift and trigger full sync + apply."""
        probe_fn = getattr(self._docker, "probe_live_gateway_and_subnet", None)
        if not callable(probe_fn):
            return settings, None, False

        amnezia_cfg = settings.get("amnezia")
        if isinstance(amnezia_cfg, Mapping):
            saved_iface = (
                str(amnezia_cfg.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip()
                or DEFAULT_AMNEZIA_INTERFACE
            )
            saved_gw = str(amnezia_cfg.get("gateway_ip") or "").strip()
            saved_subnet = str(amnezia_cfg.get("subnet") or "").strip()
        else:
            saved_iface = DEFAULT_AMNEZIA_INTERFACE
            saved_gw = ""
            saved_subnet = ""

        try:
            live = probe_fn(target_container, interface=saved_iface)
        except MyNetError as exc:
            logger.warning(
                "Не удалось проверить живой интерфейс Amnezia в контейнере '%s': %s",
                target_container,
                exc.message,
            )
            return settings, None, False

        if live is None:
            return settings, None, False

        live_iface, live_gw, live_subnet = live
        if (
            live_iface == saved_iface
            and live_gw == saved_gw
            and live_subnet == saved_subnet
        ):
            return settings, None, False

        logger.info(
            "Обнаружена смена сетевых параметров Amnezia в '%s': "
            "(%s, %s, %s) -> (%s, %s, %s); запускаю синхронизацию и переприменение правил",
            target_container,
            saved_iface,
            saved_gw,
            saved_subnet,
            live_iface,
            live_gw,
            live_subnet,
        )

        error_msg: str | None = None
        try:
            with self._apply_engine.lock:
                existing_clients = self._store.list_clients()
                amnezia_params, merged_clients = self._docker.sync_with_amnezia(
                    existing_clients,
                    container_name=target_container,
                )
                self._store.update_amnezia_and_clients(amnezia_params, merged_clients)
                self._apply_engine.apply(
                    tunnel_online_map=self.get_tunnel_online_map(),
                    on_before_iptables_flush=self.handle_pre_flush_stats,
                    container_name=target_container,
                )
        except Exception as exc:
            error_msg = str(exc)
            logger.exception(
                "Ошибка автоматической синхронизации и переприменения правил после смены подсети Amnezia"
            )

        return self._store.get_snapshot(), error_msg, True

    @staticmethod
    def _client_topology_signature(
        clients: Sequence[Mapping[str, Any]],
    ) -> list[tuple[str, str, str, bool, bool]]:
        return [
            (
                str(c.get("id") or "").strip(),
                str(c.get("public_key") or "").strip(),
                str(c.get("ip") or "").strip(),
                bool(c.get("present_in_amnezia", True)),
                True if c.get("enabled") is None else bool(c.get("enabled")),
            )
            for c in clients
            if isinstance(c, Mapping)
        ]

    @staticmethod
    def _client_full_signature(
        clients: Sequence[Mapping[str, Any]],
    ) -> list[tuple[str, str, str, str, bool, bool, bool]]:
        return [
            (
                str(c.get("id") or "").strip(),
                str(c.get("public_key") or "").strip(),
                str(c.get("name") or "").strip(),
                str(c.get("ip") or "").strip(),
                bool(c.get("present_in_amnezia", True)),
                True if c.get("enabled") is None else bool(c.get("enabled")),
                bool(c.get("is_admin", False)),
            )
            for c in clients
            if isinstance(c, Mapping)
        ]

    def _sync_clients_if_drifted(
        self,
        target_container: str,
        settings: dict[str, Any],
        awg_dump: Mapping[str, Sequence[Mapping[str, Any]]],
        now: float,
    ) -> tuple[dict[str, Any], str | None]:
        """Auto-sync clients on live peer/IP drift (<= 15s) or periodic rename check (5 min)."""
        amnezia_cfg = settings.get("amnezia")
        local_iface = (
            str(amnezia_cfg.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip()
            if isinstance(amnezia_cfg, Mapping)
            else DEFAULT_AMNEZIA_INTERFACE
        ) or DEFAULT_AMNEZIA_INTERFACE

        if local_iface not in awg_dump:
            return settings, None

        live_peers: dict[str, str] = {}
        for peer in awg_dump.get(local_iface, ()):
            if not isinstance(peer, Mapping):
                continue
            pub_key = str(peer.get("public_key") or "").strip()
            if not pub_key:
                continue
            ipv4 = _extract_first_ipv4(peer.get("allowed_ips"))
            if ipv4 is not None:
                live_peers[pub_key] = ipv4

        saved_active: dict[str, str] = {}
        for client in settings.get("clients") or ():
            if not isinstance(client, Mapping):
                continue
            if not bool(client.get("present_in_amnezia", True)):
                continue
            pub_key = str(client.get("public_key") or "").strip()
            if not pub_key:
                continue
            ip_val = _extract_first_ipv4(client.get("ip")) or str(client.get("ip") or "").strip()
            saved_active[pub_key] = ip_val

        # Trigger 1: immediate peer/IP drift detection from `awg show all dump` (0 extra docker exec)
        if live_peers != saved_active:
            logger.info(
                "Обнаружено изменение состава или IP клиентов Amnezia на '%s' "
                "(сохранено: %d, активно: %d); запускаю автосинхронизацию и обновление правил",
                local_iface,
                len(saved_active),
                len(live_peers),
            )
            error_msg: str | None = None
            try:
                with self._apply_engine.lock:
                    existing_clients = self._store.list_clients()
                    amnezia_params, merged_clients = self._docker.sync_with_amnezia(
                        existing_clients,
                        container_name=target_container,
                    )
                    self._store.update_amnezia_and_clients(amnezia_params, merged_clients)
                    self._apply_engine.apply_routing_only(
                        tunnel_online_map=self.get_tunnel_online_map(),
                        on_before_iptables_flush=self.handle_pre_flush_stats,
                    )
                with self._state_lock:
                    self._last_client_name_sync_ts = now
            except Exception as exc:
                error_msg = str(exc)
                logger.exception(
                    "Ошибка автосинхронизации клиентов Amnezia после изменения пиров"
                )
            return self._store.get_snapshot(), error_msg

        # Trigger 2: periodic rename check from `clientsTable` every CLIENT_NAME_SYNC_INTERVAL_SECONDS
        with self._state_lock:
            if self._last_client_name_sync_ts is None:
                self._last_client_name_sync_ts = now
                return settings, None
            due_name_sync = (
                (now - self._last_client_name_sync_ts) >= CLIENT_NAME_SYNC_INTERVAL_SECONDS
            )

        if not due_name_sync:
            return settings, None

        error_msg = None
        try:
            with self._apply_engine.lock:
                existing_clients = self._store.list_clients()
                amnezia_params, merged_clients = self._docker.sync_with_amnezia(
                    existing_clients,
                    container_name=target_container,
                )
                with self._state_lock:
                    self._last_client_name_sync_ts = now

                topology_changed = (
                    self._client_topology_signature(existing_clients)
                    != self._client_topology_signature(merged_clients)
                )
                any_changed = (
                    self._client_full_signature(existing_clients)
                    != self._client_full_signature(merged_clients)
                )
                if topology_changed:
                    logger.info(
                        "При плановой проверке клиентов Amnezia обнаружены изменения состава/IP; "
                        "обновляю настройки и правила маршрутизации"
                    )
                    self._store.update_amnezia_and_clients(amnezia_params, merged_clients)
                    self._apply_engine.apply_routing_only(
                        tunnel_online_map=self.get_tunnel_online_map(),
                        on_before_iptables_flush=self.handle_pre_flush_stats,
                    )
                elif any_changed:
                    logger.info(
                        "При плановой проверке клиентов Amnezia обновлены имена клиентов "
                        "(без переприменения iptables)"
                    )
                    self._store.update_amnezia_and_clients(amnezia_params, merged_clients)
        except Exception as exc:
            error_msg = str(exc)
            logger.exception("Ошибка плановой сверки имён клиентов Amnezia")

        return self._store.get_snapshot(), error_msg

    def run_once(self, *, container_name: str | None = None) -> dict[str, Any]:
        """Execute one complete healthcheck, failover, metrics, and pruning cycle."""
        settings = self._store.get_snapshot()
        now = float(self._time_fn())
        now_ts = int(now)

        with self._state_lock:
            if self._last_tick_ts is None:
                elapsed = float(self._env.healthcheck_interval)
            else:
                elapsed = max(0.0, now - self._last_tick_ts)

        target_container = self._resolve_target_container(settings, container_name)
        status_changed = False
        reapply_error: str | None = None
        container_available = target_container is not None

        if target_container is not None:
            # Step A: Single `awg show all dump` call for both upstream tunnels and clients
            awg_dump: dict[str, list[dict[str, Any]]] = {}
            try:
                dump_res = self._docker.exec_in_container(
                    target_container,
                    ["awg", "show", "all", "dump"],
                    check=False,
                )
                if dump_res.returncode == 0:
                    awg_dump = parse_awg_all_dump(dump_res.stdout)
                else:
                    logger.warning(
                        "Команда `awg show all dump` завершилась с кодом %d: %s",
                        dump_res.returncode,
                        dump_res.stderr.strip(),
                    )
            except MyNetError as exc:
                container_available = False
                logger.warning(
                    "Не удалось выполнить `awg show all dump` в %s: %s",
                    target_container,
                    exc.message,
                )

            if container_available:
                # Step A2: Detect Amnezia interface/gateway/subnet drift and auto-sync
                settings, drift_error, network_synced = self._sync_amnezia_network_if_drifted(
                    target_container,
                    settings,
                )
                if drift_error is not None:
                    reapply_error = drift_error
                if network_synced:
                    with self._state_lock:
                        self._last_client_name_sync_ts = now
                else:
                    # Step A3: Auto-sync clients on peer/IP drift or periodic rename check
                    settings, client_sync_error = self._sync_clients_if_drifted(
                        target_container,
                        settings,
                        awg_dump,
                        now,
                    )
                    if client_sync_error is not None and reapply_error is None:
                        reapply_error = client_sync_error

                # Step B: Upstream tunnels healthcheck & state machine
                raw_interfaces = settings.get("interfaces") or ()
                seen_iface_ids: list[str] = []
                seen_iface_set: set[str] = set()

                for iface in raw_interfaces:
                    if not isinstance(iface, Mapping):
                        continue
                    iface_id = str(iface.get("id") or "").strip()
                    if not iface_id:
                        continue
                    seen_iface_ids.append(iface_id)
                    seen_iface_set.add(iface_id)

                    linux_iface = str(iface.get("linux_iface") or "").strip()
                    name = str(iface.get("name") or iface_id)
                    enabled = bool(iface.get("enabled", False))
                    ping_target = (
                        str(iface.get("ping_target") or "").strip()
                        or self._env.healthcheck_ping_target
                    )

                    if not enabled:
                        with self._state_lock:
                            state = self._tunnel_states.get(iface_id)
                            if state is None:
                                state = _TunnelRuntime(status="DISABLED", started_at=None)
                                self._tunnel_states[iface_id] = state
                            else:
                                state.status = "DISABLED"
                                state.started_at = None
                                state.consecutive_ping_failures = 0
                                state.loss_window.clear()
                                state.prev_rx_bytes = None
                                state.prev_tx_bytes = None
                            state.snapshot = {
                                "id": iface_id,
                                "name": name,
                                "linux_iface": linux_iface,
                                "enabled": False,
                                "status": "DISABLED",
                                "handshake_age_sec": None,
                                "latest_handshake": 0,
                                "rtt_ms": None,
                                "packet_loss_pct": None,
                                "consecutive_ping_failures": 0,
                                "rx_bytes": 0,
                                "tx_bytes": 0,
                                "rx_mbps": 0.0,
                                "tx_mbps": 0.0,
                                "ping_target": ping_target,
                                "updated_at": now_ts,
                            }
                        self._metrics_db.close_tunnel_incident(iface_id, recovered_at=now_ts)
                        continue

                    # Enabled tunnel
                    cfg_raw = iface.get("config")
                    expected_pubkey = (
                        str(cfg_raw.get("public_key") or "").strip()
                        if isinstance(cfg_raw, Mapping)
                        else ""
                    )
                    peer = self._select_tunnel_peer(
                        awg_dump.get(linux_iface, ()),
                        expected_pubkey,
                    )
                    if peer is not None:
                        latest_handshake = int(peer.get("latest_handshake", 0))
                        handshake_age_sec = (
                            max(0, now_ts - latest_handshake)
                            if latest_handshake > 0
                            else None
                        )
                        rx_bytes = int(peer.get("rx_bytes", 0))
                        tx_bytes = int(peer.get("tx_bytes", 0))
                    else:
                        latest_handshake = 0
                        handshake_age_sec = None
                        rx_bytes = 0
                        tx_bytes = 0

                    # Active ICMP ping strictly outside apply_engine.lock and _state_lock
                    ping_res = self._ping_tunnel(target_container, linux_iface, ping_target)

                    opened_reason: str | None = None
                    should_close_incident = False

                    with self._state_lock:
                        state = self._tunnel_states.get(iface_id)
                        if state is None:
                            state = _TunnelRuntime(status="ONLINE", started_at=now)
                            self._tunnel_states[iface_id] = state
                        elif state.status == "DISABLED" or state.started_at is None:
                            state.status = "ONLINE"
                            state.started_at = now
                            state.consecutive_ping_failures = 0

                        if peer is not None:
                            rx_delta = compute_counter_delta(
                                state.prev_rx_bytes,
                                rx_bytes,
                                first_as_delta=False,
                            )
                            tx_delta = compute_counter_delta(
                                state.prev_tx_bytes,
                                tx_bytes,
                                first_as_delta=False,
                            )
                            state.prev_rx_bytes = rx_bytes
                            state.prev_tx_bytes = tx_bytes
                        else:
                            rx_delta = 0
                            tx_delta = 0

                        rx_mbps = bytes_delta_to_mbps(rx_delta, elapsed)
                        tx_mbps = bytes_delta_to_mbps(tx_delta, elapsed)

                        state.loss_window.append(ping_res.packet_loss_pct)
                        rolling_loss_pct = round(
                            sum(state.loss_window) / len(state.loss_window),
                            2,
                        )

                        if ping_res.ok:
                            state.consecutive_ping_failures = 0
                        else:
                            state.consecutive_ping_failures += 1

                        prev_status = state.status
                        assert state.started_at is not None
                        in_grace = (now - state.started_at) < GRACE_PERIOD_SECONDS
                        handshake_ok = (
                            handshake_age_sec is not None
                            and handshake_age_sec <= HANDSHAKE_TIMEOUT_SECONDS
                        )
                        ping_failed_threshold = (
                            state.consecutive_ping_failures >= OFFLINE_CONSECUTIVE_PING_FAILURES
                        )

                        new_status = prev_status
                        if in_grace:
                            new_status = "ONLINE"
                        elif prev_status == "ONLINE":
                            if not handshake_ok:
                                new_status = "OFFLINE"
                                opened_reason = "handshake_timeout"
                            elif ping_failed_threshold:
                                new_status = "OFFLINE"
                                opened_reason = "ping_loss"
                        else:  # prev_status == "OFFLINE"
                            if handshake_ok and ping_res.ok:
                                new_status = "ONLINE"
                                should_close_incident = True

                        state.status = new_status
                        consecutive_failures = state.consecutive_ping_failures
                        state.snapshot = {
                            "id": iface_id,
                            "name": name,
                            "linux_iface": linux_iface,
                            "enabled": True,
                            "status": new_status,
                            "handshake_age_sec": handshake_age_sec,
                            "latest_handshake": latest_handshake,
                            "rtt_ms": ping_res.avg_rtt_ms,
                            "packet_loss_pct": rolling_loss_pct,
                            "consecutive_ping_failures": consecutive_failures,
                            "rx_bytes": rx_bytes,
                            "tx_bytes": tx_bytes,
                            "rx_mbps": rx_mbps,
                            "tx_mbps": tx_mbps,
                            "ping_target": ping_target,
                            "updated_at": now_ts,
                        }

                    if opened_reason is not None:
                        self._metrics_db.open_tunnel_incident(
                            iface_id,
                            started_at=now_ts,
                            reason=opened_reason,
                        )
                        status_changed = True
                    elif should_close_incident:
                        self._metrics_db.close_tunnel_incident(
                            iface_id,
                            recovered_at=now_ts,
                        )
                        status_changed = True

                    self._metrics_db.record_tunnel_sample(
                        now_ts,
                        iface_id,
                        status=new_status,
                        handshake_age_sec=handshake_age_sec,
                        rtt_ms=ping_res.avg_rtt_ms,
                        packet_loss_pct=rolling_loss_pct,
                        rx_bytes_delta=rx_delta,
                        tx_bytes_delta=tx_delta,
                        rx_mbps=rx_mbps,
                        tx_mbps=tx_mbps,
                    )

                with self._state_lock:
                    stale_ifaces = [
                        iid for iid in self._tunnel_states if iid not in seen_iface_set
                    ]
                    for stale_id in stale_ifaces:
                        del self._tunnel_states[stale_id]
                    self._tunnel_order = seen_iface_ids

                # Step C: Automatic routing/Kill-Switch re-apply on tunnel status transition
                if status_changed:
                    online_map = self.get_tunnel_online_map()
                    try:
                        self._apply_engine.apply_routing_only(
                            tunnel_online_map=online_map,
                            on_before_iptables_flush=self.handle_pre_flush_stats,
                        )
                    except Exception as exc:
                        reapply_error = str(exc)
                        logger.exception(
                            "Ошибка автоматического переприменения правил после смены статуса туннелей"
                        )

                # Step D: Client device telemetry from Amnezia local interface
                amnezia_cfg = settings.get("amnezia")
                local_iface = (
                    str(amnezia_cfg.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip()
                    if isinstance(amnezia_cfg, Mapping)
                    else DEFAULT_AMNEZIA_INTERFACE
                ) or DEFAULT_AMNEZIA_INTERFACE
                local_peers = awg_dump.get(local_iface, ())
                peer_by_pubkey: dict[str, Mapping[str, Any]] = {
                    str(p.get("public_key") or "").strip(): p
                    for p in local_peers
                    if str(p.get("public_key") or "").strip()
                }

                clients_snapshot: list[dict[str, Any]] = []
                seen_client_ids: set[str] = set()
                client_samples: list[tuple[str, bool, int | None, int, int, float, float]] = []

                with self._state_lock:
                    for client in settings.get("clients") or ():
                        if not isinstance(client, Mapping):
                            continue
                        client_id = str(client.get("id") or "").strip()
                        if not client_id:
                            continue
                        seen_client_ids.add(client_id)

                        pub_key = str(client.get("public_key") or "").strip()
                        client_name = str(client.get("name") or client_id)
                        client_ip = str(client.get("ip") or "")
                        present_in_amnezia = bool(client.get("present_in_amnezia", True))
                        client_enabled = (
                            True if client.get("enabled") is None else bool(client.get("enabled"))
                        )
                        client_is_admin = bool(client.get("is_admin", False))
                        peer = peer_by_pubkey.get(pub_key)

                        if peer is not None:
                            latest_handshake = int(peer.get("latest_handshake", 0))
                            handshake_age_sec = (
                                max(0, now_ts - latest_handshake)
                                if latest_handshake > 0
                                else None
                            )
                            rx_bytes = int(peer.get("rx_bytes", 0))
                            tx_bytes = int(peer.get("tx_bytes", 0))
                            endpoint = peer.get("endpoint")
                            prev_rx, prev_tx = self._prev_client_counters.get(
                                client_id,
                                (None, None),
                            )
                            rx_delta = compute_counter_delta(
                                prev_rx,
                                rx_bytes,
                                first_as_delta=False,
                            )
                            tx_delta = compute_counter_delta(
                                prev_tx,
                                tx_bytes,
                                first_as_delta=False,
                            )
                            self._prev_client_counters[client_id] = (rx_bytes, tx_bytes)
                        else:
                            latest_handshake = 0
                            handshake_age_sec = None
                            rx_bytes = 0
                            tx_bytes = 0
                            endpoint = None
                            rx_delta = 0
                            tx_delta = 0

                        online = (
                            handshake_age_sec is not None
                            and handshake_age_sec <= CLIENT_ONLINE_THRESHOLD_SECONDS
                        )
                        rx_mbps = bytes_delta_to_mbps(rx_delta, elapsed)
                        tx_mbps = bytes_delta_to_mbps(tx_delta, elapsed)

                        client_samples.append(
                            (
                                client_id,
                                online,
                                handshake_age_sec,
                                rx_delta,
                                tx_delta,
                                rx_mbps,
                                tx_mbps,
                            )
                        )
                        clients_snapshot.append(
                            {
                                "id": client_id,
                                "name": client_name,
                                "ip": client_ip,
                                "public_key": pub_key,
                                "present_in_amnezia": present_in_amnezia,
                                "enabled": client_enabled,
                                "is_admin": client_is_admin,
                                "online": online,
                                "handshake_age_sec": handshake_age_sec,
                                "latest_handshake": latest_handshake,
                                "endpoint": endpoint,
                                "rx_bytes": rx_bytes,
                                "tx_bytes": tx_bytes,
                                "rx_mbps": rx_mbps,
                                "tx_mbps": tx_mbps,
                                "updated_at": now_ts,
                            }
                        )

                    for stale_cid in [
                        cid for cid in self._prev_client_counters if cid not in seen_client_ids
                    ]:
                        del self._prev_client_counters[stale_cid]
                    self._clients_snapshot = copy.deepcopy(clients_snapshot)

                for (
                    client_id,
                    online,
                    handshake_age_sec,
                    rx_delta,
                    tx_delta,
                    rx_mbps,
                    tx_mbps,
                ) in client_samples:
                    self._metrics_db.record_client_sample(
                        now_ts,
                        client_id,
                        online=online,
                        handshake_age_sec=handshake_age_sec,
                        rx_bytes_delta=rx_delta,
                        tx_bytes_delta=tx_delta,
                        rx_mbps=rx_mbps,
                        tx_mbps=tx_mbps,
                    )

                # Step E: Direction traffic breakdown from MYNET_STATS
                self._collect_route_stats(
                    target_container,
                    settings,
                    now_ts,
                    elapsed,
                )

        # Step F: Entry server resource metrics (/proc local + host /sys/class/net + conntrack in Amnezia)
        system_snapshot = self._collect_system_metrics(
            target_container if container_available else None,
            now_ts,
            elapsed=elapsed,
        )

        # Step G: Periodic retention pruning (240h detailed / 90d daily & incidents)
        pruned: dict[str, int] | None = None
        should_prune = False
        with self._state_lock:
            if (
                self._last_prune_ts is None
                or (now - self._last_prune_ts) >= PRUNE_INTERVAL_SECONDS
            ):
                should_prune = True
            self._last_tick_ts = now

        if should_prune:
            try:
                pruned = self._metrics_db.prune_old_data(now_ts)
                with self._state_lock:
                    self._last_prune_ts = now
            except Exception:
                logger.exception("Ошибка фоновой очистки устаревших метрик в MetricsDB")

        return {
            "ts": now_ts,
            "container_name": target_container,
            "container_available": container_available,
            "status_changed": status_changed,
            "reapply_error": reapply_error,
            "tunnels": self.get_tunnels_snapshot(),
            "clients": self.get_clients_snapshot(),
            "routes": self.get_routes_snapshot(),
            "system": system_snapshot,
            "pruned": pruned,
        }

    def get_tunnel_online_map(self) -> dict[str, bool]:
        """Return `{interface_id: is_online}` map for all known tunnels."""
        with self._state_lock:
            return {
                iface_id: (state.status == "ONLINE")
                for iface_id, state in self._tunnel_states.items()
            }

    def get_tunnels_snapshot(self) -> list[dict[str, Any]]:
        """Return runtime snapshots for tunnels enriched with 24h outages and 30d totals."""
        now_ts = int(self._time_fn())
        outages_24h = self._metrics_db.get_tunnel_outage_counts_24h(now_ts=now_ts)
        totals_30d = self._metrics_db.get_totals_by_entity("tunnel", days=30, now_ts=now_ts)

        with self._state_lock:
            ordered_ids = list(self._tunnel_order)
            for iface_id in self._tunnel_states:
                if iface_id not in ordered_ids:
                    ordered_ids.append(iface_id)

            result: list[dict[str, Any]] = []
            for iface_id in ordered_ids:
                state = self._tunnel_states.get(iface_id)
                if state is None:
                    continue
                item = (
                    copy.deepcopy(state.snapshot)
                    if state.snapshot
                    else {
                        "id": iface_id,
                        "status": state.status,
                        "consecutive_ping_failures": state.consecutive_ping_failures,
                    }
                )
                totals = totals_30d.get(iface_id) or {}
                item["outages_24h"] = int(outages_24h.get(iface_id, 0))
                item["total_rx_bytes"] = int(totals.get("rx_bytes", 0))
                item["total_tx_bytes"] = int(totals.get("tx_bytes", 0))
                item["total_bytes"] = int(totals.get("total_bytes", 0))
                result.append(item)
            return result

    @staticmethod
    def _normalize_id_sequence(values: Sequence[str] | None) -> list[str]:
        if values is None:
            return []
        if isinstance(values, str):
            cleaned = values.strip()
            return [cleaned] if cleaned else []
        if isinstance(values, (bytes, bytearray)):
            return []
        result: list[str] = []
        seen: set[str] = set()
        for item in values:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                result.append(cleaned)
        return result

    def get_tunnels_tree_snapshot(
        self,
        *,
        client_ids: Sequence[str] | None = None,
        direction_ids: Sequence[str] | None = None,
        days: int = 30,
        hours: int | None = None,
    ) -> dict[str, Any]:
        """Return hierarchical Table -> Tunnels (+ Unassigned) snapshot with 3D traffic filtering."""
        settings = self._store.get_snapshot()
        cascade = resolve_effective_states(settings)
        now_ts = int(self._time_fn())
        clamped_days = max(1, min(CLIENT_ROUTE_DAILY_RETENTION_DAYS, int(days)))
        effective_hours: int | None = (
            max(1, min(DETAIL_RETENTION_HOURS, int(hours))) if hours is not None else None
        )

        filter_clients = self._normalize_id_sequence(client_ids)
        filter_dirs = self._normalize_id_sequence(direction_ids)
        filter_clients_set = set(filter_clients)
        filter_dirs_set = set(filter_dirs)
        has_filter = bool(filter_clients or filter_dirs)

        tunnels_list = self.get_tunnels_snapshot()
        outages_24h_map = self._metrics_db.get_tunnel_outage_counts_24h(now_ts=now_ts)
        physical_totals = self._metrics_db.get_totals_by_entity(
            "tunnel",
            days=clamped_days,
            hours=effective_hours,
            now_ts=now_ts,
        )

        tunnels_by_id: dict[str, dict[str, Any]] = {}
        for item in tunnels_list:
            if not isinstance(item, Mapping):
                continue
            tid = str(item.get("id") or "").strip()
            if tid:
                tunnels_by_id[tid] = dict(item)

        ordered_all_iface_ids: list[str] = []
        seen_all_iface_ids: set[str] = set()
        for iface in settings.get("interfaces") or ():
            if not isinstance(iface, Mapping):
                continue
            iface_id = str(iface.get("id") or "").strip()
            if not iface_id:
                continue
            if iface_id not in seen_all_iface_ids:
                seen_all_iface_ids.add(iface_id)
                ordered_all_iface_ids.append(iface_id)

            enabled = bool(iface.get("enabled", False))
            existing = tunnels_by_id.get(iface_id)
            if existing is None:
                tunnels_by_id[iface_id] = {
                    "id": iface_id,
                    "name": str(iface.get("name") or iface_id),
                    "linux_iface": str(iface.get("linux_iface") or ""),
                    "enabled": enabled,
                    "status": "DISABLED" if not enabled else "OFFLINE",
                    "rtt_ms": None,
                    "packet_loss_pct": None,
                    "handshake_age_sec": None,
                    "rx_mbps": 0.0,
                    "tx_mbps": 0.0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "outages_24h": int(outages_24h_map.get(iface_id, 0)),
                }
            else:
                existing.setdefault("name", str(iface.get("name") or iface_id))
                existing.setdefault("linux_iface", str(iface.get("linux_iface") or ""))
                existing.setdefault("enabled", enabled)
                existing.setdefault("status", "DISABLED" if not enabled else "OFFLINE")
                existing.setdefault("rtt_ms", None)
                existing.setdefault("packet_loss_pct", None)
                existing.setdefault("handshake_age_sec", None)
                existing.setdefault("rx_mbps", 0.0)
                existing.setdefault("tx_mbps", 0.0)
                existing.setdefault("outages_24h", int(outages_24h_map.get(iface_id, 0)))

        for tid in tunnels_by_id:
            if tid not in seen_all_iface_ids:
                seen_all_iface_ids.add(tid)
                ordered_all_iface_ids.append(tid)

        routes_by_table: dict[str, set[str]] = {}
        for route in settings.get("routes") or ():
            if not isinstance(route, Mapping):
                continue
            if str(route.get("action") or "").strip() != "table":
                continue
            rid = str(route.get("id") or "").strip()
            tbl_id = str(route.get("table_id") or "").strip()
            if rid and tbl_id:
                routes_by_table.setdefault(tbl_id, set()).add(rid)

        db_3d = self._metrics_db.get_client_route_interface_totals(
            client_ids=filter_clients or None,
            direction_ids=filter_dirs or None,
            days=clamped_days,
            hours=effective_hours,
            exclude_empty_interface=True,
            now_ts=now_ts,
        )
        db_by_dir_iface: dict[tuple[str, str], dict[str, int]] = {
            (str(row["direction_id"]), str(row["interface_id"])): {
                "rx_bytes": int(row["rx_bytes"]),
                "tx_bytes": int(row["tx_bytes"]),
                "total_bytes": int(row["total_bytes"]),
            }
            for row in db_3d
        }

        live_by_dir_iface: dict[tuple[str, str], dict[str, float]] = {}
        with self._state_lock:
            cri_items = list(self._cri_snapshot.items())
        for (cid, did, iface_id), cell in cri_items:
            if not iface_id:
                continue
            if filter_clients_set and cid not in filter_clients_set:
                continue
            if filter_dirs_set and did not in filter_dirs_set:
                continue
            bucket = live_by_dir_iface.setdefault(
                (did, iface_id),
                {"rx_mbps": 0.0, "tx_mbps": 0.0},
            )
            bucket["rx_mbps"] += float(cell.get("rx_mbps", 0.0))
            bucket["tx_mbps"] += float(cell.get("tx_mbps", 0.0))

        def _build_tunnel_child(
            iface_id: str,
            *,
            rx_mbps: float,
            tx_mbps: float,
            rx_bytes: int,
            tx_bytes: int,
            total_bytes: int,
        ) -> dict[str, Any]:
            phys = tunnels_by_id.get(iface_id) or {}
            enabled = bool(phys.get("enabled", False))
            status = str(phys.get("status") or ("OFFLINE" if enabled else "DISABLED"))
            r_mbps = round(float(rx_mbps), 4)
            t_mbps = round(float(tx_mbps), 4)
            return {
                "id": iface_id,
                "name": str(phys.get("name") or iface_id),
                "linux_iface": str(phys.get("linux_iface") or ""),
                "enabled": enabled,
                "status": status,
                "rtt_ms": phys.get("rtt_ms"),
                "packet_loss_pct": phys.get("packet_loss_pct"),
                "handshake_age_sec": phys.get("handshake_age_sec"),
                "outages_24h": int(phys.get("outages_24h", outages_24h_map.get(iface_id, 0))),
                "rx_mbps": r_mbps,
                "tx_mbps": t_mbps,
                "total_mbps": round(r_mbps + t_mbps, 4),
                "rx_bytes": int(rx_bytes),
                "tx_bytes": int(tx_bytes),
                "total_bytes": int(total_bytes),
            }

        def _aggregate_group(
            group_id: str,
            group_name: str,
            child_tunnels: list[dict[str, Any]],
            *,
            compute_kill_switch: bool,
            table_state: EntityEffectiveState | None = None,
            enabled: bool = True,
        ) -> dict[str, Any]:
            online_count = sum(1 for t in child_tunnels if t["status"] == "ONLINE")
            offline_count = sum(1 for t in child_tunnels if t["status"] == "OFFLINE")
            disabled_count = sum(1 for t in child_tunnels if t["status"] == "DISABLED")
            total_count = len(child_tunnels)
            online_rtts = [
                float(t["rtt_ms"])
                for t in child_tunnels
                if t["status"] == "ONLINE" and t["rtt_ms"] is not None
            ]
            avg_rtt_ms = (
                round(sum(online_rtts) / len(online_rtts), 1)
                if online_rtts
                else None
            )
            enabled_losses = [
                float(t["packet_loss_pct"])
                for t in child_tunnels
                if t["status"] != "DISABLED" and t["packet_loss_pct"] is not None
            ]
            packet_loss_pct = (
                round(sum(enabled_losses) / len(enabled_losses), 1)
                if enabled_losses
                else None
            )
            outages_sum = sum(int(t["outages_24h"]) for t in child_tunnels)
            sum_rx_mbps = round(sum(float(t["rx_mbps"]) for t in child_tunnels), 4)
            sum_tx_mbps = round(sum(float(t["tx_mbps"]) for t in child_tunnels), 4)
            sum_rx_bytes = sum(int(t["rx_bytes"]) for t in child_tunnels)
            sum_tx_bytes = sum(int(t["tx_bytes"]) for t in child_tunnels)
            sum_total_bytes = sum(int(t["total_bytes"]) for t in child_tunnels)
            if table_state is not None:
                group_enabled = bool(table_state.enabled)
                group_effective_enabled = bool(table_state.effective_enabled)
                group_cascade_disabled = bool(table_state.cascade_disabled)
                group_disabled_reasons = list(table_state.disabled_reasons)
            else:
                group_enabled = bool(enabled)
                group_effective_enabled = True
                group_cascade_disabled = False
                group_disabled_reasons = []
            kill_switch_active = (
                bool(group_effective_enabled and total_count > 0 and online_count == 0)
                if compute_kill_switch
                else False
            )
            return {
                "id": group_id,
                "name": group_name,
                "enabled": group_enabled,
                "effective_enabled": group_effective_enabled,
                "cascade_disabled": group_cascade_disabled,
                "disabled_reasons": group_disabled_reasons,
                "online_count": online_count,
                "offline_count": offline_count,
                "disabled_count": disabled_count,
                "total_count": total_count,
                "kill_switch_active": kill_switch_active,
                "avg_rtt_ms": avg_rtt_ms,
                "packet_loss_pct": packet_loss_pct,
                "outages_24h": outages_sum,
                "rx_mbps": sum_rx_mbps,
                "tx_mbps": sum_tx_mbps,
                "total_mbps": round(sum_rx_mbps + sum_tx_mbps, 4),
                "rx_bytes": sum_rx_bytes,
                "tx_bytes": sum_tx_bytes,
                "total_bytes": sum_total_bytes,
                "tunnels": child_tunnels,
            }

        table_nodes: list[dict[str, Any]] = []
        assigned_iface_ids: set[str] = set()

        for tbl in settings.get("tables") or ():
            if not isinstance(tbl, Mapping):
                continue
            tbl_id = str(tbl.get("id") or "").strip()
            if not tbl_id:
                continue
            tbl_name = str(tbl.get("name") or tbl_id)
            raw_members = tbl.get("interface_ids")
            member_ids: list[str] = []
            seen_members: set[str] = set()
            if isinstance(raw_members, Sequence) and not isinstance(
                raw_members, (str, bytes, bytearray)
            ):
                for raw_iid in raw_members:
                    iid = str(raw_iid or "").strip()
                    if iid and iid not in seen_members:
                        seen_members.add(iid)
                        member_ids.append(iid)

            assigned_iface_ids.update(member_ids)
            tbl_routes = routes_by_table.get(tbl_id, set())
            effective_dirs = (
                tbl_routes & filter_dirs_set if filter_dirs_set else tbl_routes
            )

            child_tunnels: list[dict[str, Any]] = []
            for iface_id in member_ids:
                t_rx_mbps = 0.0
                t_tx_mbps = 0.0
                t_rx_bytes = 0
                t_tx_bytes = 0
                t_total_bytes = 0
                for did in effective_dirs:
                    live_cell = live_by_dir_iface.get((did, iface_id))
                    if live_cell is not None:
                        t_rx_mbps += live_cell["rx_mbps"]
                        t_tx_mbps += live_cell["tx_mbps"]
                    db_cell = db_by_dir_iface.get((did, iface_id))
                    if db_cell is not None:
                        t_rx_bytes += db_cell["rx_bytes"]
                        t_tx_bytes += db_cell["tx_bytes"]
                        t_total_bytes += db_cell["total_bytes"]
                child_tunnels.append(
                    _build_tunnel_child(
                        iface_id,
                        rx_mbps=t_rx_mbps,
                        tx_mbps=t_tx_mbps,
                        rx_bytes=t_rx_bytes,
                        tx_bytes=t_tx_bytes,
                        total_bytes=t_total_bytes,
                    )
                )

            tbl_state = cascade.tables.get(tbl_id)
            tbl_fallback_enabled = (
                True if tbl.get("enabled") is None else bool(tbl.get("enabled"))
            )
            table_nodes.append(
                _aggregate_group(
                    tbl_id,
                    tbl_name,
                    child_tunnels,
                    compute_kill_switch=True,
                    table_state=tbl_state,
                    enabled=tbl_fallback_enabled,
                )
            )

        unassigned_tunnels: list[dict[str, Any]] = []
        for iface_id in ordered_all_iface_ids:
            if iface_id in assigned_iface_ids:
                continue
            phys = tunnels_by_id.get(iface_id) or {}
            if not has_filter:
                ptot = physical_totals.get(iface_id) or {}
                u_rx_bytes = int(ptot.get("rx_bytes", 0))
                u_tx_bytes = int(ptot.get("tx_bytes", 0))
                u_total_bytes = int(ptot.get("total_bytes", u_rx_bytes + u_tx_bytes))
                u_rx_mbps = float(phys.get("rx_mbps", 0.0))
                u_tx_mbps = float(phys.get("tx_mbps", 0.0))
            else:
                u_rx_bytes = 0
                u_tx_bytes = 0
                u_total_bytes = 0
                u_rx_mbps = 0.0
                u_tx_mbps = 0.0
            unassigned_tunnels.append(
                _build_tunnel_child(
                    iface_id,
                    rx_mbps=u_rx_mbps,
                    tx_mbps=u_tx_mbps,
                    rx_bytes=u_rx_bytes,
                    tx_bytes=u_tx_bytes,
                    total_bytes=u_total_bytes,
                )
            )

        unassigned_node = (
            _aggregate_group(
                "__unassigned__",
                "Без таблицы",
                unassigned_tunnels,
                compute_kill_switch=False,
            )
            if unassigned_tunnels
            else None
        )

        return {
            "days": None if effective_hours is not None else clamped_days,
            "hours": effective_hours,
            "client_ids": filter_clients,
            "direction_ids": filter_dirs,
            "has_filter": has_filter,
            "tables": table_nodes,
            "unassigned": unassigned_node,
        }

    def get_clients_snapshot(
        self,
        *,
        days: int = 30,
        hours: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return runtime snapshots for client devices enriched with daily or sliding-hour traffic totals."""
        now_ts = int(self._time_fn())
        effective_hours: int | None = (
            max(1, min(DETAIL_RETENTION_HOURS, int(hours))) if hours is not None else None
        )
        totals = self._metrics_db.get_totals_by_entity(
            "client",
            days=days,
            hours=effective_hours,
            now_ts=now_ts,
        )

        with self._state_lock:
            result = copy.deepcopy(self._clients_snapshot)

        store_clients = self._store.list_clients()
        if not result:
            for client in store_clients:
                cid = str(client.get("id") or "").strip()
                if not cid:
                    continue
                result.append(
                    {
                        "id": cid,
                        "name": str(client.get("name") or cid),
                        "ip": str(client.get("ip") or ""),
                        "public_key": str(client.get("public_key") or ""),
                        "present_in_amnezia": bool(client.get("present_in_amnezia", True)),
                        "enabled": (
                            True if client.get("enabled") is None else bool(client.get("enabled"))
                        ),
                        "is_admin": bool(client.get("is_admin", False)),
                        "online": False,
                        "handshake_age_sec": None,
                        "latest_handshake": 0,
                        "endpoint": None,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "rx_mbps": 0.0,
                        "tx_mbps": 0.0,
                        "updated_at": None,
                    }
                )
        else:
            clients_by_id: dict[str, Mapping[str, Any]] = {
                str(c.get("id") or "").strip(): c
                for c in store_clients
                if isinstance(c, Mapping) and str(c.get("id") or "").strip()
            }
            for item in result:
                cid = str(item.get("id") or "").strip()
                stored = clients_by_id.get(cid)
                if stored is not None:
                    item["enabled"] = (
                        True if stored.get("enabled") is None else bool(stored.get("enabled"))
                    )
                    item["is_admin"] = bool(stored.get("is_admin", False))
                else:
                    item.setdefault("enabled", True)
                    item.setdefault("is_admin", False)

        for item in result:
            cid = str(item.get("id") or "")
            client_totals = totals.get(cid) or {}
            item["total_rx_bytes"] = int(client_totals.get("rx_bytes", 0))
            item["total_tx_bytes"] = int(client_totals.get("tx_bytes", 0))
            item["total_bytes"] = int(client_totals.get("total_bytes", 0))
        return result

    def get_client_routes_snapshot(
        self,
        *,
        client_id: str | None = None,
        days: int = 30,
        hours: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return per-(client, direction) live speed and daily or sliding-hour traffic breakdown."""
        now_ts = int(self._time_fn())
        clean_client_id = client_id.strip() if isinstance(client_id, str) and client_id.strip() else None
        effective_hours: int | None = (
            max(1, min(CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24, int(hours)))
            if hours is not None
            else None
        )

        db_totals = self._metrics_db.get_client_route_totals(
            client_id=clean_client_id,
            days=days,
            hours=effective_hours,
            now_ts=now_ts,
        )
        totals_by_key: dict[tuple[str, str], dict[str, Any]] = {
            (str(row["client_id"]), str(row["direction_id"])): row
            for row in db_totals
        }

        with self._state_lock:
            runtime_cr = copy.deepcopy(self._client_routes_snapshot)

        settings = self._store.get_snapshot()
        cascade = resolve_effective_states(settings)
        raw_routes = settings.get("routes") or ()
        all_routes_by_id: dict[str, Mapping[str, Any]] = {}
        effective_routes: list[Mapping[str, Any]] = []
        for route in raw_routes:
            if not isinstance(route, Mapping):
                continue
            rid = str(route.get("id") or "").strip()
            if not rid or rid in ("direct", "local"):
                continue
            all_routes_by_id[rid] = route
            route_state = cascade.routes.get(rid)
            if route_state is not None and route_state.effective_enabled:
                effective_routes.append(route)
        effective_routes.sort(
            key=lambda r: (float(r.get("priority", 0.0)), str(r.get("id") or ""))
        )

        raw_clients = settings.get("clients") or ()
        clients_by_id: dict[str, Mapping[str, Any]] = {}
        client_order: list[str] = []
        for client in raw_clients:
            if not isinstance(client, Mapping):
                continue
            cid = str(client.get("id") or "").strip()
            if not cid or cid in clients_by_id:
                continue
            clients_by_id[cid] = client
            client_order.append(cid)

        def _client_name(cid: str) -> str:
            if cid == CLIENT_OTHER_ID:
                return "Прочие клиенты"
            meta = clients_by_id.get(cid)
            if meta is not None:
                return str(meta.get("name") or cid)
            return cid

        def _direction_meta(direction_id: str) -> dict[str, Any]:
            if direction_id == "direct":
                return {
                    "direction_name": "Прямой выход (direct)",
                    "kind": "direct",
                    "action": "direct",
                }
            if direction_id == "local":
                return {
                    "direction_name": "Локальный трафик VPN (local)",
                    "kind": "local",
                    "action": "local",
                }
            route = all_routes_by_id.get(direction_id)
            if route is not None:
                return {
                    "direction_name": str(route.get("name") or direction_id),
                    "kind": "route",
                    "action": str(route.get("action") or "direct"),
                }
            return {
                "direction_name": direction_id,
                "kind": "route",
                "action": "unknown",
            }

        def _route_applies_to_client(route: Mapping[str, Any], cid: str) -> bool:
            raw_cids = route.get("client_ids")
            if not raw_cids:
                return True
            if isinstance(raw_cids, Sequence) and not isinstance(raw_cids, (str, bytes, bytearray)):
                return cid in {str(item).strip() for item in raw_cids if str(item).strip()}
            return True

        def _build_entry(cid: str, direction_id: str) -> dict[str, Any]:
            rt = runtime_cr.get((cid, direction_id)) or {}
            tot = totals_by_key.get((cid, direction_id)) or {}
            meta = _direction_meta(direction_id)
            rx_mbps = round(float(rt.get("rx_mbps", 0.0)), 4)
            tx_mbps = round(float(rt.get("tx_mbps", 0.0)), 4)
            total_mbps = round(rx_mbps + tx_mbps, 4)
            rx_bytes = int(tot.get("rx_bytes", 0))
            tx_bytes = int(tot.get("tx_bytes", 0))
            total_bytes = int(tot.get("total_bytes", 0))
            max_rx_mbps = round(max(float(tot.get("max_rx_mbps", 0.0)), rx_mbps), 4)
            max_tx_mbps = round(max(float(tot.get("max_tx_mbps", 0.0)), tx_mbps), 4)
            return {
                "client_id": cid,
                "client_name": _client_name(cid),
                "direction_id": direction_id,
                "direction_name": meta["direction_name"],
                "kind": meta["kind"],
                "action": meta["action"],
                "rx_mbps": rx_mbps,
                "tx_mbps": tx_mbps,
                "total_mbps": total_mbps,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "total_bytes": total_bytes,
                "max_rx_mbps": max_rx_mbps,
                "max_tx_mbps": max_tx_mbps,
                "updated_at": rt.get("updated_at"),
            }

        if clean_client_id is not None:
            ordered_dirs: list[str] = []
            seen_dirs: set[str] = set()
            for route in effective_routes:
                rid = str(route["id"]).strip()
                if rid not in seen_dirs and _route_applies_to_client(route, clean_client_id):
                    seen_dirs.add(rid)
                    ordered_dirs.append(rid)
            for base_dir in ("direct", "local"):
                if base_dir not in seen_dirs:
                    seen_dirs.add(base_dir)
                    ordered_dirs.append(base_dir)

            extra_dirs: set[str] = set()
            for (k_cid, k_did), tot in totals_by_key.items():
                if k_cid == clean_client_id and k_did not in seen_dirs and int(tot.get("total_bytes", 0)) > 0:
                    extra_dirs.add(k_did)
            for (k_cid, k_did), rt in runtime_cr.items():
                if k_cid == clean_client_id and k_did not in seen_dirs and (
                    float(rt.get("rx_mbps", 0.0)) > 0.0 or float(rt.get("tx_mbps", 0.0)) > 0.0
                ):
                    extra_dirs.add(k_did)
            ordered_dirs.extend(sorted(extra_dirs))
            return [_build_entry(clean_client_id, did) for did in ordered_dirs]

        # Full matrix across all clients and directions present in runtime or DB totals
        all_keys: set[tuple[str, str]] = set(totals_by_key.keys()) | set(runtime_cr.keys())
        if not all_keys:
            return []

        dir_rank: dict[str, int] = {
            str(route["id"]).strip(): idx for idx, route in enumerate(effective_routes)
        }
        dir_rank["direct"] = len(effective_routes)
        dir_rank["local"] = len(effective_routes) + 1
        client_rank: dict[str, int] = {cid: idx for idx, cid in enumerate(client_order)}
        client_rank[CLIENT_OTHER_ID] = len(client_order)

        sorted_keys = sorted(
            all_keys,
            key=lambda pair: (
                client_rank.get(pair[0], len(client_order) + 1),
                pair[0],
                dir_rank.get(pair[1], len(effective_routes) + 2),
                pair[1],
            ),
        )
        return [_build_entry(cid, did) for cid, did in sorted_keys]

    def get_routes_snapshot(self) -> list[dict[str, Any]]:
        """Return runtime snapshots for route directions (`route`s + `direct` + `local`)."""
        now_ts = int(self._time_fn())
        totals_30d = self._metrics_db.get_totals_by_entity("route", days=30, now_ts=now_ts)

        with self._state_lock:
            result = copy.deepcopy(self._routes_snapshot)

        for item in result:
            did = str(item.get("id") or "")
            totals = totals_30d.get(did) or {}
            item["total_bytes"] = int(totals.get("total_bytes", 0))
            item["total_packets"] = int(totals.get("packets", 0))
        return result

    def get_system_snapshot(self) -> dict[str, Any]:
        """Return the latest entry-server system metrics snapshot."""
        with self._state_lock:
            return copy.deepcopy(self._system_snapshot)

    def refresh_system_network_capacity(self) -> dict[str, Any]:
        """Recompute effective network capacity and utilization on the current system snapshot."""
        manual_mbps = self._get_manual_network_capacity_mbps()
        env_mbps = _parse_positive_mbps(
            getattr(self._env, "server_network_capacity_mbps", None)
        )

        with self._state_lock:
            has_snapshot = bool(self._system_snapshot)

        probe_sample: dict[str, Any] | None = None
        if not has_snapshot:
            probe_sample = read_host_sys_net_sample(self._host_sys_net_root)

        with self._state_lock:
            if self._system_snapshot:
                net_iface = self._system_snapshot.get("net_iface")
                net_source = self._system_snapshot.get("net_source")
                net_link_speed_mbps = self._system_snapshot.get("net_link_speed_mbps")
                net_rx_mbps = self._system_snapshot.get("net_rx_mbps")
                net_tx_mbps = self._system_snapshot.get("net_tx_mbps")
                net_total_mbps = self._system_snapshot.get("net_total_mbps")
            else:
                net_iface = probe_sample["iface"] if probe_sample is not None else None
                net_source = probe_sample["source"] if probe_sample is not None else None
                net_link_speed_mbps = (
                    probe_sample["link_speed_mbps"] if probe_sample is not None else None
                )
                net_rx_mbps = None
                net_tx_mbps = None
                net_total_mbps = None

            net_capacity_mbps, net_capacity_source = resolve_network_capacity(
                manual_mbps,
                env_mbps,
                net_link_speed_mbps,
            )
            net_used_pct = compute_network_used_pct(
                net_rx_mbps,
                net_tx_mbps,
                net_capacity_mbps,
            )

            if self._system_snapshot:
                self._system_snapshot["net_capacity_mbps"] = net_capacity_mbps
                self._system_snapshot["net_capacity_source"] = net_capacity_source
                self._system_snapshot["net_used_pct"] = net_used_pct

        return {
            "net_iface": net_iface,
            "net_source": net_source,
            "net_link_speed_mbps": net_link_speed_mbps,
            "net_capacity_mbps": net_capacity_mbps,
            "net_capacity_source": net_capacity_source,
            "env_capacity_mbps": env_mbps,
            "net_rx_mbps": net_rx_mbps,
            "net_tx_mbps": net_tx_mbps,
            "net_total_mbps": net_total_mbps,
            "net_used_pct": net_used_pct,
        }

    def get_system_network_runtime(self) -> dict[str, Any]:
        """Return current host network interface runtime info and effective channel capacity."""
        return self.refresh_system_network_capacity()
