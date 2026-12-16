"""Unified background HealthMonitor, tunnel state machine, and metrics collector for MyNet."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any

from mynet.apply_engine import ApplyEngine
from mynet.constants import DEFAULT_AMNEZIA_INTERFACE, MyNetError
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.env import EnvConfig
from mynet.metrics_db import MetricsDB, bytes_delta_to_mbps, compute_counter_delta
from mynet.net_rules import NetRulesExecutor, TrafficCounter, allocate_direction_marks
from mynet.store import SettingsStore

logger = logging.getLogger(__name__)

GRACE_PERIOD_SECONDS: int = 30
HANDSHAKE_TIMEOUT_SECONDS: int = 180
OFFLINE_CONSECUTIVE_PING_FAILURES: int = 3
CLIENT_ONLINE_THRESHOLD_SECONDS: int = 180
PING_COUNT: int = 3
PING_TIMEOUT_SECONDS: int = 2
PING_LOSS_WINDOW_SIZE: int = 20
PRUNE_INTERVAL_SECONDS: int = 3600

__all__ = [
    "GRACE_PERIOD_SECONDS",
    "HANDSHAKE_TIMEOUT_SECONDS",
    "OFFLINE_CONSECUTIVE_PING_FAILURES",
    "CLIENT_ONLINE_THRESHOLD_SECONDS",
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

_CONNTRACK_CMD: tuple[str, ...] = (
    "sh",
    "-c",
    "cat /proc/sys/net/netfilter/nf_conntrack_count "
    "/proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true",
)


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

    def _collect_system_metrics(
        self,
        target_container: str | None,
        now_ts: int,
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

        conntrack_count: int | None = None
        conntrack_max: int | None = None
        if target_container is not None:
            try:
                ct_res = self._docker.exec_in_container(
                    target_container,
                    list(_CONNTRACK_CMD),
                    check=False,
                )
                if ct_res.returncode == 0:
                    conntrack_count, conntrack_max = _parse_conntrack_output(ct_res.stdout)
            except MyNetError as exc:
                logger.warning(
                    "Не удалось прочитать nf_conntrack в контейнере %s: %s",
                    target_container,
                    exc.message,
                )

        mem_total_kb = mem_info["mem_total_kb"]
        mem_used_kb = mem_info["mem_used_kb"]
        mem_available_kb = mem_info["mem_available_kb"]

        snapshot: dict[str, Any] = {
            "ts": now_ts,
            "load1": load1,
            "load5": load5,
            "load15": load15,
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
        }

        if load_ok or mem_ok or conntrack_count is not None:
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

        # Build ordered list of active directions: enabled routes (sorted by priority, id) + direct + local
        enabled_routes = [
            r
            for r in routes_seq
            if isinstance(r, Mapping)
            and bool(r.get("enabled", False))
            and str(r.get("id") or "").strip()
        ]
        enabled_routes.sort(
            key=lambda r: (float(r.get("priority", 0.0)), str(r.get("id") or ""))
        )

        directions_meta: list[dict[str, Any]] = []
        active_direction_ids: set[str] = set()
        for route in enabled_routes:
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
                direction_marks = allocate_direction_marks(
                    routes_seq,
                    existing_map=existing_marks,
                )
                raw_counters = self._rules_executor.snapshot_stats(
                    target_container,
                    direction_marks,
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

        for direction_id, pkts_delta, bytes_delta, mbps in samples_to_record:
            self._metrics_db.record_route_sample(
                now_ts,
                direction_id,
                packets_delta=pkts_delta,
                bytes_delta=bytes_delta,
                mbps=mbps,
                write_point=True,
            )

        return snapshot_entries

    def _sync_amnezia_network_if_drifted(
        self,
        target_container: str,
        settings: dict[str, Any],
    ) -> tuple[dict[str, Any], str | None]:
        """Detect live Amnezia interface/gateway/subnet drift and trigger full sync + apply."""
        probe_fn = getattr(self._docker, "probe_live_gateway_and_subnet", None)
        if not callable(probe_fn):
            return settings, None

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
            return settings, None

        if live is None:
            return settings, None

        live_iface, live_gw, live_subnet = live
        if (
            live_iface == saved_iface
            and live_gw == saved_gw
            and live_subnet == saved_subnet
        ):
            return settings, None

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
                settings, drift_error = self._sync_amnezia_network_if_drifted(
                    target_container,
                    settings,
                )
                if drift_error is not None:
                    reapply_error = drift_error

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

        # Step F: Entry server resource metrics (/proc local + conntrack in Amnezia)
        system_snapshot = self._collect_system_metrics(
            target_container if container_available else None,
            now_ts,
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

    def get_clients_snapshot(self) -> list[dict[str, Any]]:
        """Return runtime snapshots for client devices enriched with 30d traffic totals."""
        now_ts = int(self._time_fn())
        totals_30d = self._metrics_db.get_totals_by_entity("client", days=30, now_ts=now_ts)

        with self._state_lock:
            result = copy.deepcopy(self._clients_snapshot)

        for item in result:
            cid = str(item.get("id") or "")
            totals = totals_30d.get(cid) or {}
            item["total_rx_bytes"] = int(totals.get("rx_bytes", 0))
            item["total_tx_bytes"] = int(totals.get("tx_bytes", 0))
            item["total_bytes"] = int(totals.get("total_bytes", 0))
        return result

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
