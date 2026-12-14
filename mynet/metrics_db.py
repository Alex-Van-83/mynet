"""Thread-safe SQLite metrics and incident storage with WAL mode and retention pruning."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any

from mynet.constants import DEFAULT_METRICS_DB_PATH

DETAIL_RETENTION_HOURS: int = 240
DAILY_RETENTION_DAYS: int = 90
INCIDENT_RETENTION_DAYS: int = 90
VALID_ENTITY_TYPES: tuple[str, ...] = ("tunnel", "client", "route")
VALID_INCIDENT_REASONS: tuple[str, ...] = ("handshake_timeout", "ping_loss")

__all__ = [
    "DETAIL_RETENTION_HOURS",
    "DAILY_RETENTION_DAYS",
    "INCIDENT_RETENTION_DAYS",
    "VALID_ENTITY_TYPES",
    "VALID_INCIDENT_REASONS",
    "MetricsDB",
    "compute_counter_delta",
    "bytes_delta_to_mbps",
    "utc_day_from_ts",
]


def compute_counter_delta(
    previous: int | None,
    current: int,
    *,
    first_as_delta: bool = False,
) -> int:
    """Compute non-negative counter delta with counter-reset protection."""
    cur = max(0, int(current))
    if previous is None:
        return cur if first_as_delta else 0
    prev = max(0, int(previous))
    if cur >= prev:
        return cur - prev
    return cur


def bytes_delta_to_mbps(bytes_delta: int, interval_seconds: float) -> float:
    """Convert a byte delta over an interval in seconds into Mbps (4 decimals)."""
    if bytes_delta <= 0 or interval_seconds <= 0:
        return 0.0
    return round((bytes_delta * 8.0) / (interval_seconds * 1_000_000.0), 4)


def utc_day_from_ts(ts: int | float) -> str:
    """Return the UTC calendar date string ``YYYY-MM-DD`` for a Unix timestamp."""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d")


class MetricsDB:
    """Thread-safe SQLite storage for MyNet metrics, daily aggregates, and incidents."""

    def __init__(self, db_path: str | Path = DEFAULT_METRICS_DB_PATH) -> None:
        raw_path = str(db_path)
        self.db_path: str = raw_path
        if raw_path != ":memory:":
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(raw_path, check_same_thread=False, timeout=5.0)
        self._conn.row_factory = sqlite3.Row

        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._init_schema()

    def __enter__(self) -> MetricsDB:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def _init_schema(self) -> None:
        """Create all metrics tables and indexes idempotently."""
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tunnel_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    interface_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    handshake_age_sec INTEGER,
                    rtt_ms REAL,
                    packet_loss_pct REAL,
                    rx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    tx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    rx_mbps REAL NOT NULL DEFAULT 0.0,
                    tx_mbps REAL NOT NULL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_tunnel_points_iface_ts
                    ON tunnel_points (interface_id, ts);
                CREATE INDEX IF NOT EXISTS idx_tunnel_points_ts
                    ON tunnel_points (ts);

                CREATE TABLE IF NOT EXISTS client_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    client_id TEXT NOT NULL,
                    online INTEGER NOT NULL DEFAULT 0,
                    handshake_age_sec INTEGER,
                    rx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    tx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    rx_mbps REAL NOT NULL DEFAULT 0.0,
                    tx_mbps REAL NOT NULL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_client_points_client_ts
                    ON client_points (client_id, ts);
                CREATE INDEX IF NOT EXISTS idx_client_points_ts
                    ON client_points (ts);

                CREATE TABLE IF NOT EXISTS route_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    direction_id TEXT NOT NULL,
                    packets_delta INTEGER NOT NULL DEFAULT 0,
                    bytes_delta INTEGER NOT NULL DEFAULT 0,
                    mbps REAL NOT NULL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_route_points_dir_ts
                    ON route_points (direction_id, ts);
                CREATE INDEX IF NOT EXISTS idx_route_points_ts
                    ON route_points (ts);

                CREATE TABLE IF NOT EXISTS system_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    load1 REAL NOT NULL,
                    load5 REAL NOT NULL,
                    load15 REAL NOT NULL,
                    mem_total_kb INTEGER NOT NULL,
                    mem_used_kb INTEGER NOT NULL,
                    mem_available_kb INTEGER NOT NULL,
                    conntrack_count INTEGER,
                    conntrack_max INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_system_points_ts
                    ON system_points (ts);

                CREATE TABLE IF NOT EXISTS daily_traffic (
                    day TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    packets INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, entity_type, entity_id)
                );
                CREATE INDEX IF NOT EXISTS idx_daily_traffic_type_day
                    ON daily_traffic (entity_type, day);

                CREATE TABLE IF NOT EXISTS tunnel_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    interface_id TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    recovered_at INTEGER,
                    reason TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tunnel_incidents_iface_started
                    ON tunnel_incidents (interface_id, started_at);
                CREATE INDEX IF NOT EXISTS idx_tunnel_incidents_started
                    ON tunnel_incidents (started_at);
                """
            )

    def _accumulate_daily_traffic(
        self,
        day: str,
        entity_type: str,
        entity_id: str,
        *,
        rx_bytes: int = 0,
        tx_bytes: int = 0,
        total_bytes: int | None = None,
        packets: int = 0,
    ) -> None:
        rx = max(0, int(rx_bytes))
        tx = max(0, int(tx_bytes))
        total = max(0, int(total_bytes)) if total_bytes is not None else rx + tx
        pkts = max(0, int(packets))
        self._conn.execute(
            """
            INSERT INTO daily_traffic (
                day, entity_type, entity_id, rx_bytes, tx_bytes, total_bytes, packets
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(day, entity_type, entity_id) DO UPDATE SET
                rx_bytes = rx_bytes + excluded.rx_bytes,
                tx_bytes = tx_bytes + excluded.tx_bytes,
                total_bytes = total_bytes + excluded.total_bytes,
                packets = packets + excluded.packets
            """,
            (day, entity_type, entity_id, rx, tx, total, pkts),
        )

    def record_tunnel_sample(
        self,
        ts: int,
        interface_id: str,
        *,
        status: str,
        handshake_age_sec: int | None,
        rtt_ms: float | None,
        packet_loss_pct: float | None,
        rx_bytes_delta: int = 0,
        tx_bytes_delta: int = 0,
        rx_mbps: float = 0.0,
        tx_mbps: float = 0.0,
    ) -> None:
        """Record a tunnel telemetry sample and accumulate daily traffic."""
        ts_int = int(ts)
        rx_delta = max(0, int(rx_bytes_delta))
        tx_delta = max(0, int(tx_bytes_delta))
        hs_age = None if handshake_age_sec is None else int(handshake_age_sec)
        rtt = None if rtt_ms is None else float(rtt_ms)
        loss = None if packet_loss_pct is None else float(packet_loss_pct)

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO tunnel_points (
                    ts, interface_id, status, handshake_age_sec, rtt_ms,
                    packet_loss_pct, rx_bytes_delta, tx_bytes_delta,
                    rx_mbps, tx_mbps
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_int,
                    interface_id,
                    status,
                    hs_age,
                    rtt,
                    loss,
                    rx_delta,
                    tx_delta,
                    float(rx_mbps),
                    float(tx_mbps),
                ),
            )
            if rx_delta > 0 or tx_delta > 0:
                self._accumulate_daily_traffic(
                    utc_day_from_ts(ts_int),
                    "tunnel",
                    interface_id,
                    rx_bytes=rx_delta,
                    tx_bytes=tx_delta,
                    total_bytes=rx_delta + tx_delta,
                )

    def record_client_sample(
        self,
        ts: int,
        client_id: str,
        *,
        online: bool,
        handshake_age_sec: int | None,
        rx_bytes_delta: int = 0,
        tx_bytes_delta: int = 0,
        rx_mbps: float = 0.0,
        tx_mbps: float = 0.0,
    ) -> None:
        """Record a client telemetry sample and accumulate daily traffic."""
        ts_int = int(ts)
        rx_delta = max(0, int(rx_bytes_delta))
        tx_delta = max(0, int(tx_bytes_delta))
        hs_age = None if handshake_age_sec is None else int(handshake_age_sec)

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO client_points (
                    ts, client_id, online, handshake_age_sec,
                    rx_bytes_delta, tx_bytes_delta, rx_mbps, tx_mbps
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_int,
                    client_id,
                    1 if online else 0,
                    hs_age,
                    rx_delta,
                    tx_delta,
                    float(rx_mbps),
                    float(tx_mbps),
                ),
            )
            if rx_delta > 0 or tx_delta > 0:
                self._accumulate_daily_traffic(
                    utc_day_from_ts(ts_int),
                    "client",
                    client_id,
                    rx_bytes=rx_delta,
                    tx_bytes=tx_delta,
                    total_bytes=rx_delta + tx_delta,
                )

    def record_route_sample(
        self,
        ts: int,
        direction_id: str,
        *,
        packets_delta: int = 0,
        bytes_delta: int = 0,
        mbps: float = 0.0,
        write_point: bool = True,
    ) -> None:
        """Record a route direction traffic sample and accumulate daily traffic."""
        ts_int = int(ts)
        pkts_delta = max(0, int(packets_delta))
        b_delta = max(0, int(bytes_delta))

        with self._lock, self._conn:
            if write_point:
                self._conn.execute(
                    """
                    INSERT INTO route_points (
                        ts, direction_id, packets_delta, bytes_delta, mbps
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ts_int, direction_id, pkts_delta, b_delta, float(mbps)),
                )
            if b_delta > 0 or pkts_delta > 0:
                self._accumulate_daily_traffic(
                    utc_day_from_ts(ts_int),
                    "route",
                    direction_id,
                    rx_bytes=0,
                    tx_bytes=0,
                    total_bytes=b_delta,
                    packets=pkts_delta,
                )

    def record_system_sample(
        self,
        ts: int,
        *,
        load1: float,
        load5: float,
        load15: float,
        mem_total_kb: int,
        mem_used_kb: int,
        mem_available_kb: int,
        conntrack_count: int | None,
        conntrack_max: int | None,
    ) -> None:
        """Record an entry-server resource usage sample."""
        ts_int = int(ts)
        ct_count = None if conntrack_count is None else int(conntrack_count)
        ct_max = None if conntrack_max is None else int(conntrack_max)

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO system_points (
                    ts, load1, load5, load15,
                    mem_total_kb, mem_used_kb, mem_available_kb,
                    conntrack_count, conntrack_max
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_int,
                    float(load1),
                    float(load5),
                    float(load15),
                    int(mem_total_kb),
                    int(mem_used_kb),
                    int(mem_available_kb),
                    ct_count,
                    ct_max,
                ),
            )

    def open_tunnel_incident(
        self,
        interface_id: str,
        *,
        started_at: int,
        reason: str,
    ) -> int:
        """Open a tunnel outage incident idempotently and return its ID."""
        if reason not in VALID_INCIDENT_REASONS:
            raise ValueError(
                f"Invalid incident reason {reason!r}; expected one of {VALID_INCIDENT_REASONS}"
            )
        started_ts = int(started_at)

        with self._lock, self._conn:
            existing = self._conn.execute(
                """
                SELECT id FROM tunnel_incidents
                WHERE interface_id = ? AND recovered_at IS NULL
                ORDER BY started_at DESC, id DESC
                LIMIT 1
                """,
                (interface_id,),
            ).fetchone()
            if existing is not None:
                return int(existing["id"])

            cur = self._conn.execute(
                """
                INSERT INTO tunnel_incidents (interface_id, started_at, recovered_at, reason)
                VALUES (?, ?, NULL, ?)
                """,
                (interface_id, started_ts, reason),
            )
            return int(cur.lastrowid)

    def close_tunnel_incident(
        self,
        interface_id: str,
        *,
        recovered_at: int,
    ) -> int | None:
        """Close the latest open outage incident for an interface."""
        rec_input = int(recovered_at)

        with self._lock, self._conn:
            existing = self._conn.execute(
                """
                SELECT id, started_at FROM tunnel_incidents
                WHERE interface_id = ? AND recovered_at IS NULL
                ORDER BY started_at DESC, id DESC
                LIMIT 1
                """,
                (interface_id,),
            ).fetchone()
            if existing is None:
                return None

            incident_id = int(existing["id"])
            rec_ts = max(int(existing["started_at"]), rec_input)
            self._conn.execute(
                "UPDATE tunnel_incidents SET recovered_at = ? WHERE id = ?",
                (rec_ts, incident_id),
            )
            return incident_id

    def prune_old_data(self, now_ts: int | None = None) -> dict[str, int]:
        """Delete expired rows according to 240h / 90d retention limits."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        detail_cutoff = now - DETAIL_RETENTION_HOURS * 3600
        daily_cutoff_day = utc_day_from_ts(now - DAILY_RETENTION_DAYS * 86400)
        incident_cutoff = now - INCIDENT_RETENTION_DAYS * 86400

        with self._lock, self._conn:
            deleted_tunnel = self._conn.execute(
                "DELETE FROM tunnel_points WHERE ts < ?",
                (detail_cutoff,),
            ).rowcount
            deleted_client = self._conn.execute(
                "DELETE FROM client_points WHERE ts < ?",
                (detail_cutoff,),
            ).rowcount
            deleted_route = self._conn.execute(
                "DELETE FROM route_points WHERE ts < ?",
                (detail_cutoff,),
            ).rowcount
            deleted_system = self._conn.execute(
                "DELETE FROM system_points WHERE ts < ?",
                (detail_cutoff,),
            ).rowcount
            deleted_daily = self._conn.execute(
                "DELETE FROM daily_traffic WHERE day < ?",
                (daily_cutoff_day,),
            ).rowcount
            deleted_incidents = self._conn.execute(
                """
                DELETE FROM tunnel_incidents
                WHERE recovered_at IS NOT NULL AND recovered_at < ?
                """,
                (incident_cutoff,),
            ).rowcount

        return {
            "tunnel_points": max(0, int(deleted_tunnel)),
            "client_points": max(0, int(deleted_client)),
            "route_points": max(0, int(deleted_route)),
            "system_points": max(0, int(deleted_system)),
            "daily_traffic": max(0, int(deleted_daily)),
            "tunnel_incidents": max(0, int(deleted_incidents)),
        }

    def get_tunnel_outage_counts_24h(
        self,
        now_ts: int | None = None,
    ) -> dict[str, int]:
        """Return count of incidents started in the last 24 hours per interface."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        since_ts = now - 86400

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT interface_id, COUNT(*) AS cnt
                FROM tunnel_incidents
                WHERE started_at >= ?
                GROUP BY interface_id
                """,
                (since_ts,),
            ).fetchall()

        return {str(row["interface_id"]): int(row["cnt"]) for row in rows}

    def get_incidents(
        self,
        *,
        interface_id: str | None = None,
        since_ts: int | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Return tunnel outage incidents sorted newest-first."""
        clauses: list[str] = []
        params: list[Any] = []
        if interface_id is not None:
            clauses.append("interface_id = ?")
            params.append(interface_id)
        if since_ts is not None:
            clauses.append("started_at >= ?")
            params.append(int(since_ts))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, int(limit))
        params.append(safe_limit)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, interface_id, started_at, recovered_at, reason
                FROM tunnel_incidents
                {where_sql}
                ORDER BY started_at DESC, id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        result: list[dict[str, Any]] = []
        for row in rows:
            started = int(row["started_at"])
            recovered = None if row["recovered_at"] is None else int(row["recovered_at"])
            duration = None if recovered is None else recovered - started
            result.append(
                {
                    "id": int(row["id"]),
                    "interface_id": str(row["interface_id"]),
                    "started_at": started,
                    "recovered_at": recovered,
                    "duration_sec": duration,
                    "reason": str(row["reason"]),
                }
            )
        return result

    @staticmethod
    def _clamp_hours(hours: int) -> int:
        return max(1, min(DETAIL_RETENTION_HOURS, int(hours)))

    @staticmethod
    def _clamp_days(days: int) -> int:
        return max(1, min(DAILY_RETENTION_DAYS, int(days)))

    def get_tunnel_history(
        self,
        *,
        interface_id: str | None = None,
        hours: int = 24,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return detailed tunnel metric points within the clamped hour window."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        since_ts = now - self._clamp_hours(hours) * 3600

        clauses = ["ts >= ?"]
        params: list[Any] = [since_ts]
        if interface_id is not None:
            clauses.append("interface_id = ?")
            params.append(interface_id)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    id, ts, interface_id, status, handshake_age_sec, rtt_ms,
                    packet_loss_pct, rx_bytes_delta, tx_bytes_delta,
                    rx_mbps, tx_mbps
                FROM tunnel_points
                WHERE {' AND '.join(clauses)}
                ORDER BY ts ASC, id ASC
                """,
                params,
            ).fetchall()

        return [dict(row) for row in rows]

    def get_client_history(
        self,
        *,
        client_id: str | None = None,
        hours: int = 24,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return detailed client metric points within the clamped hour window."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        since_ts = now - self._clamp_hours(hours) * 3600

        clauses = ["ts >= ?"]
        params: list[Any] = [since_ts]
        if client_id is not None:
            clauses.append("client_id = ?")
            params.append(client_id)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    id, ts, client_id, online, handshake_age_sec,
                    rx_bytes_delta, tx_bytes_delta, rx_mbps, tx_mbps
                FROM client_points
                WHERE {' AND '.join(clauses)}
                ORDER BY ts ASC, id ASC
                """,
                params,
            ).fetchall()

        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["online"] = bool(item["online"])
            result.append(item)
        return result

    def get_route_history(
        self,
        *,
        direction_id: str | None = None,
        hours: int = 24,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return detailed route traffic points within the clamped hour window."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        since_ts = now - self._clamp_hours(hours) * 3600

        clauses = ["ts >= ?"]
        params: list[Any] = [since_ts]
        if direction_id is not None:
            clauses.append("direction_id = ?")
            params.append(direction_id)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT id, ts, direction_id, packets_delta, bytes_delta, mbps
                FROM route_points
                WHERE {' AND '.join(clauses)}
                ORDER BY ts ASC, id ASC
                """,
                params,
            ).fetchall()

        return [dict(row) for row in rows]

    def get_system_history(
        self,
        *,
        hours: int = 24,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return detailed entry-server system metric points."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        since_ts = now - self._clamp_hours(hours) * 3600

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    id, ts, load1, load5, load15,
                    mem_total_kb, mem_used_kb, mem_available_kb,
                    conntrack_count, conntrack_max
                FROM system_points
                WHERE ts >= ?
                ORDER BY ts ASC, id ASC
                """,
                (since_ts,),
            ).fetchall()

        return [dict(row) for row in rows]

    def get_daily_traffic(
        self,
        *,
        entity_type: str | None = None,
        entity_id: str | None = None,
        days: int = 30,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return daily traffic aggregates sorted by day, entity_type, entity_id."""
        if entity_type is not None and entity_type not in VALID_ENTITY_TYPES:
            raise ValueError(
                f"Invalid entity_type {entity_type!r}; expected one of {VALID_ENTITY_TYPES}"
            )
        now = int(time.time()) if now_ts is None else int(now_ts)
        clamped_days = self._clamp_days(days)
        since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)

        clauses = ["day >= ?"]
        params: list[Any] = [since_day]
        if entity_type is not None:
            clauses.append("entity_type = ?")
            params.append(entity_type)
        if entity_id is not None:
            clauses.append("entity_id = ?")
            params.append(entity_id)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT day, entity_type, entity_id, rx_bytes, tx_bytes, total_bytes, packets
                FROM daily_traffic
                WHERE {' AND '.join(clauses)}
                ORDER BY day ASC, entity_type ASC, entity_id ASC
                """,
                params,
            ).fetchall()

        return [dict(row) for row in rows]

    def get_totals_by_entity(
        self,
        entity_type: str,
        *,
        days: int = 30,
        now_ts: int | None = None,
    ) -> dict[str, dict[str, int]]:
        """Return summed daily traffic totals grouped by entity_id."""
        if entity_type not in VALID_ENTITY_TYPES:
            raise ValueError(
                f"Invalid entity_type {entity_type!r}; expected one of {VALID_ENTITY_TYPES}"
            )
        now = int(time.time()) if now_ts is None else int(now_ts)
        clamped_days = self._clamp_days(days)
        since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    entity_id,
                    COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                    COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                    COALESCE(SUM(total_bytes), 0) AS total_bytes,
                    COALESCE(SUM(packets), 0) AS packets
                FROM daily_traffic
                WHERE entity_type = ? AND day >= ?
                GROUP BY entity_id
                ORDER BY entity_id ASC
                """,
                (entity_type, since_day),
            ).fetchall()

        return {
            str(row["entity_id"]): {
                "rx_bytes": int(row["rx_bytes"]),
                "tx_bytes": int(row["tx_bytes"]),
                "total_bytes": int(row["total_bytes"]),
                "packets": int(row["packets"]),
            }
            for row in rows
        }
