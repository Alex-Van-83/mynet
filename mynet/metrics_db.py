"""Thread-safe SQLite metrics and incident storage with WAL mode and retention pruning."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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
CLIENT_ROUTE_DETAIL_RETENTION_HOURS: int = 48
CLIENT_ROUTE_HOURLY_RETENTION_DAYS: int = 90
CLIENT_ROUTE_DAILY_RETENTION_DAYS: int = 90
SITE_USAGE_HOURLY_RETENTION_HOURS: int = 48
SITE_USAGE_DAILY_RETENTION_DAYS: int = 90
VALID_ENTITY_TYPES: tuple[str, ...] = ("tunnel", "client", "route")
VALID_INCIDENT_REASONS: tuple[str, ...] = ("handshake_timeout", "ping_loss")
VALID_CLIENT_ROUTE_GRANULARITIES: tuple[str, ...] = ("auto", "raw", "hourly", "daily")
VALID_CLIENT_ROUTE_GROUP_BY: tuple[str, ...] = ("route", "client", "interface")
VALID_SITE_USAGE_GRANULARITIES: tuple[str, ...] = ("auto", "hourly", "daily")
VALID_SITE_USAGE_SORT_BY: tuple[str, ...] = (
    "date",
    "client",
    "site",
    "hits",
    "bytes",
    "route",
    "table",
    "tunnel",
)

__all__ = [
    "DETAIL_RETENTION_HOURS",
    "DAILY_RETENTION_DAYS",
    "INCIDENT_RETENTION_DAYS",
    "CLIENT_ROUTE_DETAIL_RETENTION_HOURS",
    "CLIENT_ROUTE_HOURLY_RETENTION_DAYS",
    "CLIENT_ROUTE_DAILY_RETENTION_DAYS",
    "SITE_USAGE_HOURLY_RETENTION_HOURS",
    "SITE_USAGE_DAILY_RETENTION_DAYS",
    "VALID_ENTITY_TYPES",
    "VALID_INCIDENT_REASONS",
    "VALID_CLIENT_ROUTE_GRANULARITIES",
    "VALID_CLIENT_ROUTE_GROUP_BY",
    "VALID_SITE_USAGE_GRANULARITIES",
    "VALID_SITE_USAGE_SORT_BY",
    "MetricsDB",
    "compute_counter_delta",
    "bytes_delta_to_mbps",
    "utc_day_from_ts",
    "utc_hour_ts",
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


def utc_hour_ts(ts: int | float) -> int:
    """Return the start-of-hour Unix timestamp (floored to 3600s) for ``ts``."""
    return (int(ts) // 3600) * 3600


def _utc_day_to_ts(day: str) -> int:
    """Return UTC midnight Unix timestamp for a ``YYYY-MM-DD`` calendar date."""
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def _normalize_id_filter(
    single: str | None,
    multiple: Sequence[str] | None,
) -> list[str]:
    """Merge single and multiple ID filters into a trimmed, deduplicated list preserving order."""
    result: list[str] = []
    seen: set[str] = set()

    def _add(value: Any) -> None:
        if not isinstance(value, str):
            return
        cleaned = value.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)

    if single is not None:
        _add(single)
    if multiple is not None:
        if isinstance(multiple, (str, bytes, bytearray)):
            if isinstance(multiple, str):
                _add(multiple)
        else:
            for item in multiple:
                _add(item)
    return result


def _append_id_filter_clause(
    clauses: list[str],
    params: list[Any],
    column: str,
    values: Sequence[str],
) -> None:
    """Append an equality or ``IN (...)`` SQL filter clause for ``column``."""
    if not values:
        return
    if len(values) == 1:
        clauses.append(f"{column} = ?")
        params.append(values[0])
    else:
        placeholders = ", ".join("?" for _ in values)
        clauses.append(f"{column} IN ({placeholders})")
        params.extend(values)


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
                    conntrack_max INTEGER,
                    cpu_pct REAL,
                    net_rx_mbps REAL,
                    net_tx_mbps REAL,
                    net_rx_bytes_delta INTEGER,
                    net_tx_bytes_delta INTEGER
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

                CREATE TABLE IF NOT EXISTS client_route_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    client_id TEXT NOT NULL,
                    direction_id TEXT NOT NULL,
                    interface_id TEXT NOT NULL DEFAULT '',
                    rx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    tx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                    rx_mbps REAL NOT NULL DEFAULT 0.0,
                    tx_mbps REAL NOT NULL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_cr_points_client_dir_ts
                    ON client_route_points (client_id, direction_id, ts);
                CREATE INDEX IF NOT EXISTS idx_cr_points_ts
                    ON client_route_points (ts);

                CREATE TABLE IF NOT EXISTS client_route_hourly (
                    hour_ts INTEGER NOT NULL,
                    client_id TEXT NOT NULL,
                    direction_id TEXT NOT NULL,
                    interface_id TEXT NOT NULL DEFAULT '',
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                    max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                    samples_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hour_ts, client_id, direction_id, interface_id)
                );
                CREATE INDEX IF NOT EXISTS idx_cr_hourly_client_hour
                    ON client_route_hourly (client_id, hour_ts);
                CREATE INDEX IF NOT EXISTS idx_cr_hourly_hour
                    ON client_route_hourly (hour_ts);

                CREATE TABLE IF NOT EXISTS client_route_daily (
                    day TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    direction_id TEXT NOT NULL,
                    interface_id TEXT NOT NULL DEFAULT '',
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                    max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY (day, client_id, direction_id, interface_id)
                );
                CREATE INDEX IF NOT EXISTS idx_cr_daily_client_day
                    ON client_route_daily (client_id, day);
                CREATE INDEX IF NOT EXISTS idx_cr_daily_day
                    ON client_route_daily (day);

                CREATE TABLE IF NOT EXISTS site_usage_hourly (
                    hour_ts INTEGER NOT NULL,
                    client_id TEXT NOT NULL,
                    site TEXT NOT NULL,
                    is_ip INTEGER NOT NULL DEFAULT 0,
                    direction_id TEXT NOT NULL,
                    table_id TEXT NOT NULL DEFAULT '',
                    interface_id TEXT NOT NULL DEFAULT '',
                    hits INTEGER NOT NULL DEFAULT 0,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    last_seen_ts INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hour_ts, client_id, site, direction_id, table_id, interface_id)
                );
                CREATE INDEX IF NOT EXISTS idx_site_usage_hourly_hour
                    ON site_usage_hourly (hour_ts);
                CREATE INDEX IF NOT EXISTS idx_site_usage_hourly_client_hour
                    ON site_usage_hourly (client_id, hour_ts);
                CREATE INDEX IF NOT EXISTS idx_site_usage_hourly_site_hour
                    ON site_usage_hourly (site, hour_ts);

                CREATE TABLE IF NOT EXISTS site_usage_daily (
                    day TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    site TEXT NOT NULL,
                    is_ip INTEGER NOT NULL DEFAULT 0,
                    direction_id TEXT NOT NULL,
                    table_id TEXT NOT NULL DEFAULT '',
                    interface_id TEXT NOT NULL DEFAULT '',
                    hits INTEGER NOT NULL DEFAULT 0,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    last_seen_ts INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, client_id, site, direction_id, table_id, interface_id)
                );
                CREATE INDEX IF NOT EXISTS idx_site_usage_daily_day
                    ON site_usage_daily (day);
                CREATE INDEX IF NOT EXISTS idx_site_usage_daily_client_day
                    ON site_usage_daily (client_id, day);
                CREATE INDEX IF NOT EXISTS idx_site_usage_daily_site_day
                    ON site_usage_daily (site, day);
                """
            )
            self._migrate_client_route_tables_to_3d()
            self._migrate_system_points_cpu()
            self._migrate_system_points_network()
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cr_points_iface_ts
                    ON client_route_points (interface_id, ts)
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cr_hourly_iface_hour
                    ON client_route_hourly (interface_id, hour_ts)
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cr_daily_iface_day
                    ON client_route_daily (interface_id, day)
                """
            )

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self._conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(row["name"]) for row in rows}

    def _migrate_system_points_cpu(self) -> None:
        """Idempotently add nullable cpu_pct column to legacy system_points tables."""
        if "cpu_pct" in self._table_columns("system_points"):
            return

        started_tx = False
        if not self._conn.in_transaction:
            self._conn.execute("BEGIN IMMEDIATE")
            started_tx = True

        try:
            self._conn.execute("ALTER TABLE system_points ADD COLUMN cpu_pct REAL")
            if started_tx:
                self._conn.commit()
        except Exception:
            if started_tx and self._conn.in_transaction:
                self._conn.rollback()
            raise

    def _migrate_system_points_network(self) -> None:
        """Idempotently add nullable network columns to legacy system_points tables."""
        cols = self._table_columns("system_points")
        missing = [
            (name, col_type)
            for name, col_type in (
                ("net_rx_mbps", "REAL"),
                ("net_tx_mbps", "REAL"),
                ("net_rx_bytes_delta", "INTEGER"),
                ("net_tx_bytes_delta", "INTEGER"),
            )
            if name not in cols
        ]
        if not missing:
            return

        started_tx = False
        if not self._conn.in_transaction:
            self._conn.execute("BEGIN IMMEDIATE")
            started_tx = True

        try:
            for name, col_type in missing:
                self._conn.execute(
                    f"ALTER TABLE system_points ADD COLUMN {name} {col_type}"
                )
            if started_tx:
                self._conn.commit()
        except Exception:
            if started_tx and self._conn.in_transaction:
                self._conn.rollback()
            raise

    def _migrate_client_route_tables_to_3d(self) -> None:
        """Idempotently migrate legacy 2D client_route_* tables to 3D (with interface_id)."""
        needs_points = "interface_id" not in self._table_columns("client_route_points")
        needs_hourly = "interface_id" not in self._table_columns("client_route_hourly")
        needs_daily = "interface_id" not in self._table_columns("client_route_daily")

        if not (needs_points or needs_hourly or needs_daily):
            return

        started_tx = False
        if not self._conn.in_transaction:
            self._conn.execute("BEGIN IMMEDIATE")
            started_tx = True

        try:
            if needs_points:
                self._conn.execute(
                    "ALTER TABLE client_route_points "
                    "ADD COLUMN interface_id TEXT NOT NULL DEFAULT ''"
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_points_iface_ts
                        ON client_route_points (interface_id, ts)
                    """
                )

            if needs_hourly:
                self._conn.execute("DROP TABLE IF EXISTS client_route_hourly_v2_old")
                self._conn.execute(
                    "ALTER TABLE client_route_hourly RENAME TO client_route_hourly_v2_old"
                )
                self._conn.execute(
                    """
                    CREATE TABLE client_route_hourly (
                        hour_ts INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        direction_id TEXT NOT NULL,
                        interface_id TEXT NOT NULL DEFAULT '',
                        rx_bytes INTEGER NOT NULL DEFAULT 0,
                        tx_bytes INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                        max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                        samples_count INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (hour_ts, client_id, direction_id, interface_id)
                    )
                    """
                )
                self._conn.execute(
                    """
                    INSERT INTO client_route_hourly (
                        hour_ts, client_id, direction_id, interface_id,
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps, samples_count
                    )
                    SELECT
                        hour_ts, client_id, direction_id, '',
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps, samples_count
                    FROM client_route_hourly_v2_old
                    """
                )
                self._conn.execute("DROP TABLE client_route_hourly_v2_old")
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_hourly_client_hour
                        ON client_route_hourly (client_id, hour_ts)
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_hourly_iface_hour
                        ON client_route_hourly (interface_id, hour_ts)
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_hourly_hour
                        ON client_route_hourly (hour_ts)
                    """
                )

            if needs_daily:
                self._conn.execute("DROP TABLE IF EXISTS client_route_daily_v2_old")
                self._conn.execute(
                    "ALTER TABLE client_route_daily RENAME TO client_route_daily_v2_old"
                )
                self._conn.execute(
                    """
                    CREATE TABLE client_route_daily (
                        day TEXT NOT NULL,
                        client_id TEXT NOT NULL,
                        direction_id TEXT NOT NULL,
                        interface_id TEXT NOT NULL DEFAULT '',
                        rx_bytes INTEGER NOT NULL DEFAULT 0,
                        tx_bytes INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                        max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                        PRIMARY KEY (day, client_id, direction_id, interface_id)
                    )
                    """
                )
                self._conn.execute(
                    """
                    INSERT INTO client_route_daily (
                        day, client_id, direction_id, interface_id,
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps
                    )
                    SELECT
                        day, client_id, direction_id, '',
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps
                    FROM client_route_daily_v2_old
                    """
                )
                self._conn.execute("DROP TABLE client_route_daily_v2_old")
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_daily_client_day
                        ON client_route_daily (client_id, day)
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_daily_iface_day
                        ON client_route_daily (interface_id, day)
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_cr_daily_day
                        ON client_route_daily (day)
                    """
                )

            if started_tx:
                self._conn.commit()
        except Exception:
            if started_tx and self._conn.in_transaction:
                self._conn.rollback()
            raise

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

    def _write_client_route_sample_unlocked(
        self,
        ts: int,
        client_id: str,
        direction_id: str,
        *,
        interface_id: str = "",
        rx_bytes_delta: int = 0,
        tx_bytes_delta: int = 0,
        rx_mbps: float = 0.0,
        tx_mbps: float = 0.0,
        write_point: bool = True,
    ) -> None:
        ts_int = int(ts)
        clean_iface = str(interface_id or "").strip()
        rx_delta = max(0, int(rx_bytes_delta))
        tx_delta = max(0, int(tx_bytes_delta))
        rx_rate = max(0.0, float(rx_mbps))
        tx_rate = max(0.0, float(tx_mbps))

        if rx_delta == 0 and tx_delta == 0 and rx_rate == 0.0 and tx_rate == 0.0:
            return

        if write_point:
            self._conn.execute(
                """
                INSERT INTO client_route_points (
                    ts, client_id, direction_id, interface_id,
                    rx_bytes_delta, tx_bytes_delta, rx_mbps, tx_mbps
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_int,
                    client_id,
                    direction_id,
                    clean_iface,
                    rx_delta,
                    tx_delta,
                    rx_rate,
                    tx_rate,
                ),
            )

        if rx_delta > 0 or tx_delta > 0:
            total_delta = rx_delta + tx_delta
            hour_ts = utc_hour_ts(ts_int)
            day = utc_day_from_ts(ts_int)
            sample_inc = 1 if write_point else 0

            self._conn.execute(
                """
                INSERT INTO client_route_hourly (
                    hour_ts, client_id, direction_id, interface_id,
                    rx_bytes, tx_bytes, total_bytes,
                    max_rx_mbps, max_tx_mbps, samples_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hour_ts, client_id, direction_id, interface_id) DO UPDATE SET
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes,
                    total_bytes = total_bytes + excluded.total_bytes,
                    max_rx_mbps = MAX(max_rx_mbps, excluded.max_rx_mbps),
                    max_tx_mbps = MAX(max_tx_mbps, excluded.max_tx_mbps),
                    samples_count = samples_count + excluded.samples_count
                """,
                (
                    hour_ts,
                    client_id,
                    direction_id,
                    clean_iface,
                    rx_delta,
                    tx_delta,
                    total_delta,
                    rx_rate,
                    tx_rate,
                    sample_inc,
                ),
            )

            self._conn.execute(
                """
                INSERT INTO client_route_daily (
                    day, client_id, direction_id, interface_id,
                    rx_bytes, tx_bytes, total_bytes,
                    max_rx_mbps, max_tx_mbps
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(day, client_id, direction_id, interface_id) DO UPDATE SET
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes,
                    total_bytes = total_bytes + excluded.total_bytes,
                    max_rx_mbps = MAX(max_rx_mbps, excluded.max_rx_mbps),
                    max_tx_mbps = MAX(max_tx_mbps, excluded.max_tx_mbps)
                """,
                (
                    day,
                    client_id,
                    direction_id,
                    clean_iface,
                    rx_delta,
                    tx_delta,
                    total_delta,
                    rx_rate,
                    tx_rate,
                ),
            )

    def record_client_route_sample(
        self,
        ts: int,
        client_id: str,
        direction_id: str,
        *,
        interface_id: str = "",
        rx_bytes_delta: int = 0,
        tx_bytes_delta: int = 0,
        rx_mbps: float = 0.0,
        tx_mbps: float = 0.0,
        write_point: bool = True,
    ) -> None:
        """Record a sparse (client, direction, interface) sample and roll up hourly/daily aggregates."""
        rx_delta = max(0, int(rx_bytes_delta))
        tx_delta = max(0, int(tx_bytes_delta))
        rx_rate = max(0.0, float(rx_mbps))
        tx_rate = max(0.0, float(tx_mbps))

        if rx_delta == 0 and tx_delta == 0 and rx_rate == 0.0 and tx_rate == 0.0:
            return
        if not write_point and rx_delta == 0 and tx_delta == 0:
            return

        with self._lock, self._conn:
            self._write_client_route_sample_unlocked(
                ts,
                client_id,
                direction_id,
                interface_id=interface_id,
                rx_bytes_delta=rx_delta,
                tx_bytes_delta=tx_delta,
                rx_mbps=rx_rate,
                tx_mbps=tx_rate,
                write_point=write_point,
            )

    def record_client_route_samples_batch(
        self,
        samples: Sequence[
            tuple[int, str, str, int, int, float, float]
            | tuple[int, str, str, str, int, int, float, float]
        ],
        *,
        write_point: bool = True,
    ) -> None:
        """Record a batch of sparse (client, direction[, interface]) samples in one transaction."""
        non_zero: list[tuple[int, str, str, str, int, int, float, float]] = []
        for sample in samples:
            if len(sample) == 7:
                ts, client_id, direction_id, rx_b, tx_b, rx_m, tx_m = sample
                iface_id = ""
            elif len(sample) == 8:
                ts, client_id, direction_id, iface_id, rx_b, tx_b, rx_m, tx_m = sample
            else:
                raise ValueError(
                    f"Invalid client_route sample tuple length {len(sample)}; expected 7 or 8"
                )
            rx_delta = max(0, int(rx_b))
            tx_delta = max(0, int(tx_b))
            rx_rate = max(0.0, float(rx_m))
            tx_rate = max(0.0, float(tx_m))
            if rx_delta == 0 and tx_delta == 0 and rx_rate == 0.0 and tx_rate == 0.0:
                continue
            if not write_point and rx_delta == 0 and tx_delta == 0:
                continue
            non_zero.append(
                (
                    int(ts),
                    client_id,
                    direction_id,
                    str(iface_id or "").strip(),
                    rx_delta,
                    tx_delta,
                    rx_rate,
                    tx_rate,
                )
            )

        if not non_zero:
            return

        with self._lock, self._conn:
            for (
                ts_int,
                client_id,
                direction_id,
                iface_id,
                rx_delta,
                tx_delta,
                rx_rate,
                tx_rate,
            ) in non_zero:
                self._write_client_route_sample_unlocked(
                    ts_int,
                    client_id,
                    direction_id,
                    interface_id=iface_id,
                    rx_bytes_delta=rx_delta,
                    tx_bytes_delta=tx_delta,
                    rx_mbps=rx_rate,
                    tx_mbps=tx_rate,
                    write_point=write_point,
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
        cpu_pct: float | None = None,
        net_rx_mbps: float | None = None,
        net_tx_mbps: float | None = None,
        net_rx_bytes_delta: int | None = None,
        net_tx_bytes_delta: int | None = None,
    ) -> None:
        """Record an entry-server resource usage sample."""
        ts_int = int(ts)
        ct_count = None if conntrack_count is None else int(conntrack_count)
        ct_max = None if conntrack_max is None else int(conntrack_max)
        cpu_val = None if cpu_pct is None else round(max(0.0, min(100.0, float(cpu_pct))), 2)
        net_rx_val = None if net_rx_mbps is None else round(max(0.0, float(net_rx_mbps)), 4)
        net_tx_val = None if net_tx_mbps is None else round(max(0.0, float(net_tx_mbps)), 4)
        net_rx_b = None if net_rx_bytes_delta is None else max(0, int(net_rx_bytes_delta))
        net_tx_b = None if net_tx_bytes_delta is None else max(0, int(net_tx_bytes_delta))

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO system_points (
                    ts, load1, load5, load15,
                    mem_total_kb, mem_used_kb, mem_available_kb,
                    conntrack_count, conntrack_max, cpu_pct,
                    net_rx_mbps, net_tx_mbps,
                    net_rx_bytes_delta, net_tx_bytes_delta
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    cpu_val,
                    net_rx_val,
                    net_tx_val,
                    net_rx_b,
                    net_tx_b,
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
        """Delete expired rows according to 240h / 48h / 90d retention limits."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        detail_cutoff = now - DETAIL_RETENTION_HOURS * 3600
        daily_cutoff_day = utc_day_from_ts(now - DAILY_RETENTION_DAYS * 86400)
        incident_cutoff = now - INCIDENT_RETENTION_DAYS * 86400
        cr_detail_cutoff = now - CLIENT_ROUTE_DETAIL_RETENTION_HOURS * 3600
        cr_hourly_cutoff = now - CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 86400
        cr_daily_cutoff_day = utc_day_from_ts(now - CLIENT_ROUTE_DAILY_RETENTION_DAYS * 86400)
        site_hourly_cutoff = now - SITE_USAGE_HOURLY_RETENTION_HOURS * 3600
        site_daily_cutoff_day = utc_day_from_ts(now - SITE_USAGE_DAILY_RETENTION_DAYS * 86400)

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
            deleted_cr_points = self._conn.execute(
                "DELETE FROM client_route_points WHERE ts < ?",
                (cr_detail_cutoff,),
            ).rowcount
            deleted_cr_hourly = self._conn.execute(
                "DELETE FROM client_route_hourly WHERE hour_ts < ?",
                (cr_hourly_cutoff,),
            ).rowcount
            deleted_cr_daily = self._conn.execute(
                "DELETE FROM client_route_daily WHERE day < ?",
                (cr_daily_cutoff_day,),
            ).rowcount
            deleted_site_hourly = self._conn.execute(
                "DELETE FROM site_usage_hourly WHERE hour_ts < ?",
                (site_hourly_cutoff,),
            ).rowcount
            deleted_site_daily = self._conn.execute(
                "DELETE FROM site_usage_daily WHERE day < ?",
                (site_daily_cutoff_day,),
            ).rowcount

        return {
            "tunnel_points": max(0, int(deleted_tunnel)),
            "client_points": max(0, int(deleted_client)),
            "route_points": max(0, int(deleted_route)),
            "system_points": max(0, int(deleted_system)),
            "daily_traffic": max(0, int(deleted_daily)),
            "tunnel_incidents": max(0, int(deleted_incidents)),
            "client_route_points": max(0, int(deleted_cr_points)),
            "client_route_hourly": max(0, int(deleted_cr_hourly)),
            "client_route_daily": max(0, int(deleted_cr_daily)),
            "site_usage_hourly": max(0, int(deleted_site_hourly)),
            "site_usage_daily": max(0, int(deleted_site_daily)),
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
                    conntrack_count, conntrack_max, cpu_pct,
                    net_rx_mbps, net_tx_mbps,
                    net_rx_bytes_delta, net_tx_bytes_delta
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
        hours: int | None = None,
        now_ts: int | None = None,
    ) -> dict[str, dict[str, int]]:
        """Return summed traffic totals grouped by entity_id (daily or sliding hours)."""
        if entity_type not in VALID_ENTITY_TYPES:
            raise ValueError(
                f"Invalid entity_type {entity_type!r}; expected one of {VALID_ENTITY_TYPES}"
            )
        now = int(time.time()) if now_ts is None else int(now_ts)

        if hours is not None:
            clamped_hours = self._clamp_hours(hours)
            since_ts = now - clamped_hours * 3600
            if entity_type == "tunnel":
                sql = """
                    SELECT
                        interface_id AS entity_id,
                        COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                        COALESCE(SUM(rx_bytes_delta + tx_bytes_delta), 0) AS total_bytes,
                        0 AS packets
                    FROM tunnel_points
                    WHERE ts >= ?
                    GROUP BY interface_id
                    ORDER BY interface_id ASC
                """
            elif entity_type == "client":
                sql = """
                    SELECT
                        client_id AS entity_id,
                        COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                        COALESCE(SUM(rx_bytes_delta + tx_bytes_delta), 0) AS total_bytes,
                        0 AS packets
                    FROM client_points
                    WHERE ts >= ?
                    GROUP BY client_id
                    ORDER BY client_id ASC
                """
            else:  # route
                sql = """
                    SELECT
                        direction_id AS entity_id,
                        0 AS rx_bytes,
                        0 AS tx_bytes,
                        COALESCE(SUM(bytes_delta), 0) AS total_bytes,
                        COALESCE(SUM(packets_delta), 0) AS packets
                    FROM route_points
                    WHERE ts >= ?
                    GROUP BY direction_id
                    ORDER BY direction_id ASC
                """

            with self._lock:
                rows = self._conn.execute(sql, (since_ts,)).fetchall()
        else:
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

    def get_client_totals_for_days(
        self,
        *,
        days: int = 30,
        hours: int | None = None,
        now_ts: int | None = None,
    ) -> dict[str, dict[str, int]]:
        """Return summed traffic totals grouped by client_id."""
        return self.get_totals_by_entity("client", days=days, hours=hours, now_ts=now_ts)

    def get_client_route_totals(
        self,
        *,
        client_id: str | None = None,
        days: int = 30,
        hours: int | None = None,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return summed client x direction traffic totals (daily or sliding hours)."""
        now = int(time.time()) if now_ts is None else int(now_ts)

        if hours is not None:
            clamped_hours = max(1, min(CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24, int(hours)))
            since_ts = now - clamped_hours * 3600
            if clamped_hours <= CLIENT_ROUTE_DETAIL_RETENTION_HOURS:
                clauses = ["ts >= ?"]
                params: list[Any] = [since_ts]
                if client_id is not None:
                    clauses.append("client_id = ?")
                    params.append(client_id)

                with self._lock:
                    rows = self._conn.execute(
                        f"""
                        SELECT
                            client_id,
                            direction_id,
                            COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                            COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                            COALESCE(SUM(rx_bytes_delta + tx_bytes_delta), 0) AS total_bytes,
                            COALESCE(MAX(rx_mbps), 0.0) AS max_rx_mbps,
                            COALESCE(MAX(tx_mbps), 0.0) AS max_tx_mbps
                        FROM client_route_points
                        WHERE {' AND '.join(clauses)}
                        GROUP BY client_id, direction_id
                        ORDER BY client_id ASC, direction_id ASC
                        """,
                        params,
                    ).fetchall()
            else:
                since_hour = utc_hour_ts(since_ts)
                clauses = ["hour_ts >= ?"]
                params = [since_hour]
                if client_id is not None:
                    clauses.append("client_id = ?")
                    params.append(client_id)

                with self._lock:
                    rows = self._conn.execute(
                        f"""
                        SELECT
                            client_id,
                            direction_id,
                            COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                            COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                            COALESCE(SUM(total_bytes), 0) AS total_bytes,
                            COALESCE(MAX(max_rx_mbps), 0.0) AS max_rx_mbps,
                            COALESCE(MAX(max_tx_mbps), 0.0) AS max_tx_mbps
                        FROM client_route_hourly
                        WHERE {' AND '.join(clauses)}
                        GROUP BY client_id, direction_id
                        ORDER BY client_id ASC, direction_id ASC
                        """,
                        params,
                    ).fetchall()
        else:
            clamped_days = max(1, min(CLIENT_ROUTE_DAILY_RETENTION_DAYS, int(days)))
            since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)

            clauses = ["day >= ?"]
            params = [since_day]
            if client_id is not None:
                clauses.append("client_id = ?")
                params.append(client_id)

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        client_id,
                        direction_id,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(MAX(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(MAX(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_daily
                    WHERE {' AND '.join(clauses)}
                    GROUP BY client_id, direction_id
                    ORDER BY client_id ASC, direction_id ASC
                    """,
                    params,
                ).fetchall()

        return [
            {
                "client_id": str(row["client_id"]),
                "direction_id": str(row["direction_id"]),
                "rx_bytes": int(row["rx_bytes"]),
                "tx_bytes": int(row["tx_bytes"]),
                "total_bytes": int(row["total_bytes"]),
                "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
            }
            for row in rows
        ]

    @staticmethod
    def _resolve_client_route_window(
        *,
        hours: int | None,
        days: int | None,
        granularity: str,
        now_ts: int | None,
    ) -> tuple[str, int, str]:
        """Validate granularity and return ``(effective_granularity, since_ts, since_day)``."""
        if granularity not in VALID_CLIENT_ROUTE_GRANULARITIES:
            raise ValueError(
                f"Invalid granularity {granularity!r}; "
                f"expected one of {VALID_CLIENT_ROUTE_GRANULARITIES}"
            )

        now = int(time.time()) if now_ts is None else int(now_ts)
        max_hours = CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24

        if days is not None:
            clamped_days = max(1, min(CLIENT_ROUTE_DAILY_RETENTION_DAYS, int(days)))
            since_ts = now - clamped_days * 86400
            since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)
            if granularity == "auto":
                if clamped_days <= 2:
                    effective = "raw"
                elif clamped_days <= 30:
                    effective = "hourly"
                else:
                    effective = "daily"
            else:
                effective = granularity
        elif hours is not None:
            clamped_hours = max(1, min(max_hours, int(hours)))
            since_ts = now - clamped_hours * 3600
            since_day = utc_day_from_ts(since_ts)
            if granularity == "auto":
                if clamped_hours <= 48:
                    effective = "raw"
                elif clamped_hours <= 720:
                    effective = "hourly"
                else:
                    effective = "daily"
            else:
                effective = granularity
        else:
            since_ts = now - 24 * 3600
            since_day = utc_day_from_ts(since_ts)
            effective = "raw" if granularity == "auto" else granularity

        return effective, since_ts, since_day

    def get_client_route_history(
        self,
        *,
        client_id: str | None = None,
        client_ids: Sequence[str] | None = None,
        direction_id: str | None = None,
        direction_ids: Sequence[str] | None = None,
        interface_id: str | None = None,
        interface_ids: Sequence[str] | None = None,
        exclude_empty_interface: bool = False,
        group_by: str = "route",
        hours: int | None = None,
        days: int | None = None,
        granularity: str = "auto",
        now_ts: int | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Return normalized client x direction x interface traffic history with automatic granularity."""
        effective, since_ts, since_day = self._resolve_client_route_window(
            hours=hours,
            days=days,
            granularity=granularity,
            now_ts=now_ts,
        )
        if group_by not in VALID_CLIENT_ROUTE_GROUP_BY:
            raise ValueError(
                f"Invalid group_by {group_by!r}; "
                f"expected one of {VALID_CLIENT_ROUTE_GROUP_BY}"
            )

        filter_clients = _normalize_id_filter(client_id, client_ids)
        filter_dirs = _normalize_id_filter(direction_id, direction_ids)
        filter_ifaces = _normalize_id_filter(interface_id, interface_ids)
        if group_by == "route":
            group_col = "direction_id"
        elif group_by == "client":
            group_col = "client_id"
        else:
            group_col = "interface_id"

        items: list[dict[str, Any]] = []

        if effective == "raw":
            clauses = ["ts >= ?"]
            params: list[Any] = [since_ts]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        ts,
                        {group_col} AS group_key,
                        COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                        COALESCE(SUM(rx_mbps), 0.0) AS rx_mbps,
                        COALESCE(SUM(tx_mbps), 0.0) AS tx_mbps
                    FROM client_route_points
                    WHERE {' AND '.join(clauses)}
                    GROUP BY ts, {group_col}
                    ORDER BY ts ASC, {group_col} ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                ts_val = int(row["ts"])
                group_id = str(row["group_key"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                rx_mbps = round(float(row["rx_mbps"]), 4)
                tx_mbps = round(float(row["tx_mbps"]), 4)
                entry: dict[str, Any] = {
                    "ts": ts_val,
                    "day": utc_day_from_ts(ts_val),
                    "group_id": group_id,
                    group_col: group_id,
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "total_bytes": rx_bytes + tx_bytes,
                    "rx_mbps": rx_mbps,
                    "tx_mbps": tx_mbps,
                    "total_mbps": round(rx_mbps + tx_mbps, 4),
                    "max_rx_mbps": rx_mbps,
                    "max_tx_mbps": tx_mbps,
                }
                items.append(entry)

        elif effective == "hourly":
            since_hour = utc_hour_ts(since_ts)
            clauses = ["hour_ts >= ?"]
            params = [since_hour]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        hour_ts AS ts,
                        {group_col} AS group_key,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(SUM(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(SUM(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_hourly
                    WHERE {' AND '.join(clauses)}
                    GROUP BY hour_ts, {group_col}
                    ORDER BY hour_ts ASC, {group_col} ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                ts_val = int(row["ts"])
                group_id = str(row["group_key"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                total_bytes = int(row["total_bytes"])
                rx_mbps = bytes_delta_to_mbps(rx_bytes, 3600.0)
                tx_mbps = bytes_delta_to_mbps(tx_bytes, 3600.0)
                entry = {
                    "ts": ts_val,
                    "day": utc_day_from_ts(ts_val),
                    "group_id": group_id,
                    group_col: group_id,
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "total_bytes": total_bytes,
                    "rx_mbps": rx_mbps,
                    "tx_mbps": tx_mbps,
                    "total_mbps": round(rx_mbps + tx_mbps, 4),
                    "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                    "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
                }
                items.append(entry)

        else:  # daily
            clauses = ["day >= ?"]
            params = [since_day]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        day,
                        {group_col} AS group_key,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(SUM(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(SUM(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_daily
                    WHERE {' AND '.join(clauses)}
                    GROUP BY day, {group_col}
                    ORDER BY day ASC, {group_col} ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                day_str = str(row["day"])
                group_id = str(row["group_key"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                total_bytes = int(row["total_bytes"])
                rx_mbps = bytes_delta_to_mbps(rx_bytes, 86400.0)
                tx_mbps = bytes_delta_to_mbps(tx_bytes, 86400.0)
                entry = {
                    "ts": _utc_day_to_ts(day_str),
                    "day": day_str,
                    "group_id": group_id,
                    group_col: group_id,
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "total_bytes": total_bytes,
                    "rx_mbps": rx_mbps,
                    "tx_mbps": tx_mbps,
                    "total_mbps": round(rx_mbps + tx_mbps, 4),
                    "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                    "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
                }
                items.append(entry)

        return effective, items

    def get_client_route_interface_totals(
        self,
        *,
        client_ids: Sequence[str] | None = None,
        direction_ids: Sequence[str] | None = None,
        interface_ids: Sequence[str] | None = None,
        days: int = 30,
        hours: int | None = None,
        exclude_empty_interface: bool = False,
        now_ts: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return summed direction x interface traffic totals (daily or sliding hours)."""
        now = int(time.time()) if now_ts is None else int(now_ts)

        filter_clients = _normalize_id_filter(None, client_ids)
        filter_dirs = _normalize_id_filter(None, direction_ids)
        filter_ifaces = _normalize_id_filter(None, interface_ids)

        if hours is not None:
            clamped_hours = max(1, min(CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24, int(hours)))
            since_ts = now - clamped_hours * 3600
            if clamped_hours <= CLIENT_ROUTE_DETAIL_RETENTION_HOURS:
                clauses = ["ts >= ?"]
                params: list[Any] = [since_ts]
                _append_id_filter_clause(clauses, params, "client_id", filter_clients)
                _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
                _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
                if exclude_empty_interface:
                    clauses.append("interface_id != ''")

                with self._lock:
                    rows = self._conn.execute(
                        f"""
                        SELECT
                            direction_id,
                            interface_id,
                            COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                            COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                            COALESCE(SUM(rx_bytes_delta + tx_bytes_delta), 0) AS total_bytes,
                            COALESCE(MAX(rx_mbps), 0.0) AS max_rx_mbps,
                            COALESCE(MAX(tx_mbps), 0.0) AS max_tx_mbps
                        FROM client_route_points
                        WHERE {' AND '.join(clauses)}
                        GROUP BY direction_id, interface_id
                        ORDER BY direction_id ASC, interface_id ASC
                        """,
                        params,
                    ).fetchall()
            else:
                since_hour = utc_hour_ts(since_ts)
                clauses = ["hour_ts >= ?"]
                params = [since_hour]
                _append_id_filter_clause(clauses, params, "client_id", filter_clients)
                _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
                _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
                if exclude_empty_interface:
                    clauses.append("interface_id != ''")

                with self._lock:
                    rows = self._conn.execute(
                        f"""
                        SELECT
                            direction_id,
                            interface_id,
                            COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                            COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                            COALESCE(SUM(total_bytes), 0) AS total_bytes,
                            COALESCE(MAX(max_rx_mbps), 0.0) AS max_rx_mbps,
                            COALESCE(MAX(max_tx_mbps), 0.0) AS max_tx_mbps
                        FROM client_route_hourly
                        WHERE {' AND '.join(clauses)}
                        GROUP BY direction_id, interface_id
                        ORDER BY direction_id ASC, interface_id ASC
                        """,
                        params,
                    ).fetchall()
        else:
            clamped_days = max(1, min(CLIENT_ROUTE_DAILY_RETENTION_DAYS, int(days)))
            since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)

            clauses = ["day >= ?"]
            params = [since_day]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        direction_id,
                        interface_id,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(MAX(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(MAX(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_daily
                    WHERE {' AND '.join(clauses)}
                    GROUP BY direction_id, interface_id
                    ORDER BY direction_id ASC, interface_id ASC
                    """,
                    params,
                ).fetchall()

        return [
            {
                "direction_id": str(row["direction_id"]),
                "interface_id": str(row["interface_id"]),
                "rx_bytes": int(row["rx_bytes"]),
                "tx_bytes": int(row["tx_bytes"]),
                "total_bytes": int(row["total_bytes"]),
                "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
            }
            for row in rows
        ]

    def get_direction_interface_history(
        self,
        *,
        client_ids: Sequence[str] | None = None,
        direction_ids: Sequence[str] | None = None,
        interface_ids: Sequence[str] | None = None,
        hours: int | None = None,
        days: int | None = None,
        granularity: str = "auto",
        exclude_empty_interface: bool = True,
        now_ts: int | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Return traffic history grouped by ``(time_bucket, direction_id, interface_id)``."""
        effective, since_ts, since_day = self._resolve_client_route_window(
            hours=hours,
            days=days,
            granularity=granularity,
            now_ts=now_ts,
        )

        filter_clients = _normalize_id_filter(None, client_ids)
        filter_dirs = _normalize_id_filter(None, direction_ids)
        filter_ifaces = _normalize_id_filter(None, interface_ids)

        items: list[dict[str, Any]] = []

        if effective == "raw":
            clauses = ["ts >= ?"]
            params: list[Any] = [since_ts]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        ts,
                        direction_id,
                        interface_id,
                        COALESCE(SUM(rx_bytes_delta), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes_delta), 0) AS tx_bytes,
                        COALESCE(SUM(rx_mbps), 0.0) AS rx_mbps,
                        COALESCE(SUM(tx_mbps), 0.0) AS tx_mbps
                    FROM client_route_points
                    WHERE {' AND '.join(clauses)}
                    GROUP BY ts, direction_id, interface_id
                    ORDER BY ts ASC, direction_id ASC, interface_id ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                ts_val = int(row["ts"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                rx_mbps = round(float(row["rx_mbps"]), 4)
                tx_mbps = round(float(row["tx_mbps"]), 4)
                items.append(
                    {
                        "ts": ts_val,
                        "day": utc_day_from_ts(ts_val),
                        "direction_id": str(row["direction_id"]),
                        "interface_id": str(row["interface_id"]),
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "total_bytes": rx_bytes + tx_bytes,
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "total_mbps": round(rx_mbps + tx_mbps, 4),
                        "max_rx_mbps": rx_mbps,
                        "max_tx_mbps": tx_mbps,
                    }
                )

        elif effective == "hourly":
            since_hour = utc_hour_ts(since_ts)
            clauses = ["hour_ts >= ?"]
            params = [since_hour]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        hour_ts AS ts,
                        direction_id,
                        interface_id,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(SUM(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(SUM(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_hourly
                    WHERE {' AND '.join(clauses)}
                    GROUP BY hour_ts, direction_id, interface_id
                    ORDER BY hour_ts ASC, direction_id ASC, interface_id ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                ts_val = int(row["ts"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                total_bytes = int(row["total_bytes"])
                rx_mbps = bytes_delta_to_mbps(rx_bytes, 3600.0)
                tx_mbps = bytes_delta_to_mbps(tx_bytes, 3600.0)
                items.append(
                    {
                        "ts": ts_val,
                        "day": utc_day_from_ts(ts_val),
                        "direction_id": str(row["direction_id"]),
                        "interface_id": str(row["interface_id"]),
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "total_bytes": total_bytes,
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "total_mbps": round(rx_mbps + tx_mbps, 4),
                        "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                        "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
                    }
                )

        else:  # daily
            clauses = ["day >= ?"]
            params = [since_day]
            _append_id_filter_clause(clauses, params, "client_id", filter_clients)
            _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)
            _append_id_filter_clause(clauses, params, "interface_id", filter_ifaces)
            if exclude_empty_interface:
                clauses.append("interface_id != ''")

            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT
                        day,
                        direction_id,
                        interface_id,
                        COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                        COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(SUM(max_rx_mbps), 0.0) AS max_rx_mbps,
                        COALESCE(SUM(max_tx_mbps), 0.0) AS max_tx_mbps
                    FROM client_route_daily
                    WHERE {' AND '.join(clauses)}
                    GROUP BY day, direction_id, interface_id
                    ORDER BY day ASC, direction_id ASC, interface_id ASC
                    """,
                    params,
                ).fetchall()

            for row in rows:
                day_str = str(row["day"])
                rx_bytes = int(row["rx_bytes"])
                tx_bytes = int(row["tx_bytes"])
                total_bytes = int(row["total_bytes"])
                rx_mbps = bytes_delta_to_mbps(rx_bytes, 86400.0)
                tx_mbps = bytes_delta_to_mbps(tx_bytes, 86400.0)
                items.append(
                    {
                        "ts": _utc_day_to_ts(day_str),
                        "day": day_str,
                        "direction_id": str(row["direction_id"]),
                        "interface_id": str(row["interface_id"]),
                        "rx_bytes": rx_bytes,
                        "tx_bytes": tx_bytes,
                        "total_bytes": total_bytes,
                        "rx_mbps": rx_mbps,
                        "tx_mbps": tx_mbps,
                        "total_mbps": round(rx_mbps + tx_mbps, 4),
                        "max_rx_mbps": round(float(row["max_rx_mbps"]), 4),
                        "max_tx_mbps": round(float(row["max_tx_mbps"]), 4),
                    }
                )

        return effective, items

    def record_site_usage_batch(
        self,
        entries: Sequence[Mapping[str, Any]],
    ) -> int:
        """Record a batch of site usage events into hourly and daily tables in one transaction."""
        hourly_rows: list[tuple[Any, ...]] = []
        daily_rows: list[tuple[Any, ...]] = []

        for entry in entries:
            raw_client = entry.get("client_id")
            client_id = (
                raw_client.strip()
                if isinstance(raw_client, str)
                else (str(raw_client).strip() if raw_client is not None else "")
            )
            raw_site = entry.get("site")
            site = (
                raw_site.strip().lower()
                if isinstance(raw_site, str)
                else (str(raw_site).strip().lower() if raw_site is not None else "")
            )
            if not client_id or not site:
                continue

            hits = max(0, int(entry.get("hits", 0) or 0))
            rx_bytes = max(0, int(entry.get("rx_bytes", 0) or 0))
            tx_bytes = max(0, int(entry.get("tx_bytes", 0) or 0))
            if hits == 0 and rx_bytes == 0 and tx_bytes == 0:
                continue

            raw_total = entry.get("total_bytes")
            total_bytes = (
                max(0, int(raw_total))
                if raw_total is not None
                else (rx_bytes + tx_bytes)
            )

            raw_ts = entry.get("ts")
            raw_hour_ts = entry.get("hour_ts")
            raw_day = entry.get("day")

            ts_int: int | None = None if raw_ts is None else int(raw_ts)

            if raw_hour_ts is not None:
                hour_ts = int(raw_hour_ts)
            elif ts_int is not None:
                hour_ts = utc_hour_ts(ts_int)
            elif raw_day is not None and str(raw_day).strip():
                hour_ts = _utc_day_to_ts(str(raw_day).strip())
            else:
                ts_int = int(time.time())
                hour_ts = utc_hour_ts(ts_int)

            if raw_day is not None and str(raw_day).strip():
                day = str(raw_day).strip()
            elif ts_int is not None:
                day = utc_day_from_ts(ts_int)
            else:
                day = utc_day_from_ts(hour_ts)

            raw_last_seen = entry.get("last_seen_ts")
            if raw_last_seen is not None:
                last_seen_ts = max(0, int(raw_last_seen))
            elif ts_int is not None:
                last_seen_ts = max(0, ts_int)
            else:
                last_seen_ts = max(0, hour_ts)

            raw_is_ip = entry.get("is_ip", 0)
            if isinstance(raw_is_ip, bool):
                is_ip = 1 if raw_is_ip else 0
            else:
                is_ip = 1 if int(raw_is_ip or 0) else 0

            raw_dir = entry.get("direction_id")
            direction_id = str(raw_dir).strip() if raw_dir is not None else ""
            if not direction_id:
                direction_id = "direct"

            raw_table = entry.get("table_id")
            table_id = str(raw_table).strip() if raw_table is not None else ""

            raw_iface = entry.get("interface_id")
            interface_id = str(raw_iface).strip() if raw_iface is not None else ""

            hourly_rows.append(
                (
                    hour_ts,
                    client_id,
                    site,
                    is_ip,
                    direction_id,
                    table_id,
                    interface_id,
                    hits,
                    rx_bytes,
                    tx_bytes,
                    total_bytes,
                    last_seen_ts,
                )
            )
            daily_rows.append(
                (
                    day,
                    client_id,
                    site,
                    is_ip,
                    direction_id,
                    table_id,
                    interface_id,
                    hits,
                    rx_bytes,
                    tx_bytes,
                    total_bytes,
                    last_seen_ts,
                )
            )

        if not hourly_rows:
            return 0

        with self._lock, self._conn:
            self._conn.executemany(
                """
                INSERT INTO site_usage_hourly (
                    hour_ts, client_id, site, is_ip, direction_id, table_id, interface_id,
                    hits, rx_bytes, tx_bytes, total_bytes, last_seen_ts
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hour_ts, client_id, site, direction_id, table_id, interface_id) DO UPDATE SET
                    hits = hits + excluded.hits,
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes,
                    total_bytes = total_bytes + excluded.total_bytes,
                    last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts),
                    is_ip = MIN(is_ip, excluded.is_ip)
                """,
                hourly_rows,
            )
            self._conn.executemany(
                """
                INSERT INTO site_usage_daily (
                    day, client_id, site, is_ip, direction_id, table_id, interface_id,
                    hits, rx_bytes, tx_bytes, total_bytes, last_seen_ts
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(day, client_id, site, direction_id, table_id, interface_id) DO UPDATE SET
                    hits = hits + excluded.hits,
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes,
                    total_bytes = total_bytes + excluded.total_bytes,
                    last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts),
                    is_ip = MIN(is_ip, excluded.is_ip)
                """,
                daily_rows,
            )

        return len(hourly_rows)

    def query_site_usage(
        self,
        *,
        hours: int | None = None,
        days: int | None = None,
        granularity: str = "auto",
        client_ids: Sequence[str] | None = None,
        site_query: str | None = None,
        direction_ids: Sequence[str] | None = None,
        table_id: str | None = None,
        table_ids: Sequence[str] | None = None,
        interface_id: str | None = None,
        interface_ids: Sequence[str] | None = None,
        hide_ip_only: bool = False,
        sort_by: str = "date",
        sort_dir: str = "desc",
        limit: int = 100,
        offset: int = 0,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Query aggregated site usage with filtering, sorting, pagination, and summary."""
        if granularity not in VALID_SITE_USAGE_GRANULARITIES:
            raise ValueError(
                f"Invalid granularity {granularity!r}; "
                f"expected one of {VALID_SITE_USAGE_GRANULARITIES}"
            )

        if granularity == "hourly":
            effective = "hourly"
        elif granularity == "daily":
            effective = "daily"
        else:
            effective = "hourly" if hours is not None else "daily"

        now = int(time.time()) if now_ts is None else int(now_ts)
        clauses: list[str] = []
        params: list[Any] = []

        if effective == "hourly":
            if hours is not None:
                clamped_hours = max(1, min(SITE_USAGE_HOURLY_RETENTION_HOURS, int(hours)))
            elif days is not None:
                clamped_hours = max(1, min(SITE_USAGE_HOURLY_RETENTION_HOURS, int(days) * 24))
            else:
                clamped_hours = 24
            since_hour = utc_hour_ts(now - clamped_hours * 3600)
            table_name = "site_usage_hourly"
            time_col = "hour_ts"
            clauses.append("hour_ts >= ?")
            params.append(since_hour)
        else:
            if days is not None:
                clamped_days = max(1, min(SITE_USAGE_DAILY_RETENTION_DAYS, int(days)))
            elif hours is not None:
                clamped_days = max(
                    1,
                    min(SITE_USAGE_DAILY_RETENTION_DAYS, (max(1, int(hours)) + 23) // 24),
                )
            else:
                clamped_days = 7
            since_day = utc_day_from_ts(now - (clamped_days - 1) * 86400)
            table_name = "site_usage_daily"
            time_col = "day"
            clauses.append("day >= ?")
            params.append(since_day)

        filter_clients = _normalize_id_filter(None, client_ids)
        filter_dirs = _normalize_id_filter(None, direction_ids)
        _append_id_filter_clause(clauses, params, "client_id", filter_clients)
        _append_id_filter_clause(clauses, params, "direction_id", filter_dirs)

        if isinstance(site_query, str):
            cleaned_site = site_query.strip().lower()
            if cleaned_site:
                escaped_site = (
                    cleaned_site.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                clauses.append("site LIKE ? ESCAPE '\\'")
                params.append(f"%{escaped_site}%")

        raw_tables = _normalize_id_filter(table_id, table_ids)
        resolved_tables = list(
            dict.fromkeys("" if item == "__none__" else item for item in raw_tables)
        )
        _append_id_filter_clause(clauses, params, "table_id", resolved_tables)

        raw_interfaces = _normalize_id_filter(interface_id, interface_ids)
        resolved_interfaces = list(
            dict.fromkeys("" if item == "__direct__" else item for item in raw_interfaces)
        )
        _append_id_filter_clause(clauses, params, "interface_id", resolved_interfaces)

        if hide_ip_only:
            clauses.append("is_ip = 0")

        where_sql = " AND ".join(clauses)

        sort_key = sort_by.strip().lower() if isinstance(sort_by, str) else "date"
        if sort_key not in VALID_SITE_USAGE_SORT_BY:
            sort_key = "date"
        dir_key = sort_dir.strip().lower() if isinstance(sort_dir, str) else "desc"
        sql_dir = "ASC" if dir_key == "asc" else "DESC"

        sort_column_map = {
            "date": time_col,
            "client": "client_id",
            "site": "site",
            "hits": "hits",
            "bytes": "total_bytes",
            "route": "direction_id",
            "table": "table_id",
            "tunnel": "interface_id",
        }
        primary_col = sort_column_map[sort_key]
        if sort_key == "date":
            order_sql = (
                f"{primary_col} {sql_dir}, total_bytes DESC, "
                "client_id ASC, site ASC, direction_id ASC, table_id ASC, interface_id ASC"
            )
        elif sort_key == "bytes":
            order_sql = (
                f"total_bytes {sql_dir}, {time_col} DESC, "
                "client_id ASC, site ASC, direction_id ASC, table_id ASC, interface_id ASC"
            )
        else:
            order_sql = (
                f"{primary_col} {sql_dir}, {time_col} DESC, total_bytes DESC, "
                "client_id ASC, site ASC, direction_id ASC, table_id ASC, interface_id ASC"
            )

        safe_limit = max(1, min(10000, int(limit)))
        safe_offset = max(0, int(offset))

        with self._lock:
            agg = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_count,
                    COALESCE(SUM(hits), 0) AS total_hits,
                    COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                    COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                    COALESCE(SUM(total_bytes), 0) AS total_bytes,
                    COUNT(DISTINCT site) AS unique_sites
                FROM {table_name}
                WHERE {where_sql}
                """,
                params,
            ).fetchone()

            rows = self._conn.execute(
                f"""
                SELECT
                    {time_col},
                    last_seen_ts,
                    client_id,
                    site,
                    is_ip,
                    hits,
                    rx_bytes,
                    tx_bytes,
                    total_bytes,
                    direction_id,
                    table_id,
                    interface_id
                FROM {table_name}
                WHERE {where_sql}
                ORDER BY {order_sql}
                LIMIT ? OFFSET ?
                """,
                [*params, safe_limit, safe_offset],
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            if effective == "hourly":
                hour_val = int(row["hour_ts"])
                date_str = utc_day_from_ts(hour_val)
                hour_ts_out: int | None = hour_val
            else:
                date_str = str(row["day"])
                hour_ts_out = None
            items.append(
                {
                    "date": date_str,
                    "hour_ts": hour_ts_out,
                    "last_seen_ts": int(row["last_seen_ts"]),
                    "client_id": str(row["client_id"]),
                    "site": str(row["site"]),
                    "is_ip": bool(row["is_ip"]),
                    "hits": int(row["hits"]),
                    "rx_bytes": int(row["rx_bytes"]),
                    "tx_bytes": int(row["tx_bytes"]),
                    "total_bytes": int(row["total_bytes"]),
                    "direction_id": str(row["direction_id"]),
                    "table_id": str(row["table_id"]),
                    "interface_id": str(row["interface_id"]),
                }
            )

        return {
            "granularity": effective,
            "total_count": int(agg["total_count"]) if agg is not None else 0,
            "limit": safe_limit,
            "offset": safe_offset,
            "summary": {
                "total_hits": int(agg["total_hits"]) if agg is not None else 0,
                "rx_bytes": int(agg["rx_bytes"]) if agg is not None else 0,
                "tx_bytes": int(agg["tx_bytes"]) if agg is not None else 0,
                "total_bytes": int(agg["total_bytes"]) if agg is not None else 0,
                "unique_sites": int(agg["unique_sites"]) if agg is not None else 0,
            },
            "items": items,
        }

    def get_site_usage_counts(self) -> dict[str, int]:
        """Return row counts for site_usage_hourly and site_usage_daily."""
        with self._lock:
            hourly_cnt = self._conn.execute(
                "SELECT COUNT(*) FROM site_usage_hourly"
            ).fetchone()[0]
            daily_cnt = self._conn.execute(
                "SELECT COUNT(*) FROM site_usage_daily"
            ).fetchone()[0]
        return {
            "hourly_rows": int(hourly_cnt),
            "daily_rows": int(daily_cnt),
        }

    def clear_site_usage(self) -> dict[str, int]:
        """Delete all rows from site_usage_hourly and site_usage_daily without touching other tables."""
        with self._lock, self._conn:
            deleted_hourly = self._conn.execute(
                "DELETE FROM site_usage_hourly"
            ).rowcount
            deleted_daily = self._conn.execute(
                "DELETE FROM site_usage_daily"
            ).rowcount
        return {
            "deleted_hourly": max(0, int(deleted_hourly)),
            "deleted_daily": max(0, int(deleted_daily)),
        }
