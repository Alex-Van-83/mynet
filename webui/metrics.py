"""SQLite metrics storage, live bandwidth speed computation, and client quota accounting."""
from __future__ import annotations

import datetime
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _safe_tz(tz_name: str) -> datetime.tzinfo:
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, Exception):  # noqa: BLE001
        return datetime.timezone.utc


class MetricsStore:
    """Thread-safe SQLite collector for clients and tunnel nodes."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._last_sample_ts: float = 0.0
        self._live_clients: dict[str, dict[str, Any]] = {}
        self._live_nodes: dict[str, dict[str, Any]] = {}
        self._last_prune_ts: float = 0.0
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS client_totals (
                        pubkey TEXT PRIMARY KEY,
                        last_raw_rx INTEGER NOT NULL DEFAULT 0,
                        last_raw_tx INTEGER NOT NULL DEFAULT 0,
                        cum_rx INTEGER NOT NULL DEFAULT 0,
                        cum_tx INTEGER NOT NULL DEFAULT 0,
                        updated_ts INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS node_totals (
                        node_id TEXT PRIMARY KEY,
                        last_raw_rx INTEGER NOT NULL DEFAULT 0,
                        last_raw_tx INTEGER NOT NULL DEFAULT 0,
                        cum_rx INTEGER NOT NULL DEFAULT 0,
                        cum_tx INTEGER NOT NULL DEFAULT 0,
                        updated_ts INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS client_samples (
                        ts INTEGER NOT NULL,
                        pubkey TEXT NOT NULL,
                        rx_delta INTEGER NOT NULL,
                        tx_delta INTEGER NOT NULL,
                        online INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (ts, pubkey)
                    );
                    CREATE INDEX IF NOT EXISTS idx_client_samples_ts ON client_samples(ts);
                    CREATE INDEX IF NOT EXISTS idx_client_samples_pk_ts ON client_samples(pubkey, ts);

                    CREATE TABLE IF NOT EXISTS node_samples (
                        ts INTEGER NOT NULL,
                        node_id TEXT NOT NULL,
                        tunnel_id TEXT NOT NULL,
                        rx_delta INTEGER NOT NULL,
                        tx_delta INTEGER NOT NULL,
                        healthy INTEGER NOT NULL DEFAULT 1,
                        PRIMARY KEY (ts, node_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_node_samples_ts ON node_samples(ts);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def record_snapshot(
        self,
        peers: list[dict[str, Any]],
        nodes_state: list[dict[str, Any]],
        handshake_max_age: int = 180,
        retention_days: int = 30,
    ) -> None:
        """Record a snapshot from awg dump, computing monotonic deltas and live speeds."""
        now_f = time.time()
        now_i = int(now_f)
        with self._lock:
            dt = max(1.0, now_f - self._last_sample_ts) if self._last_sample_ts > 0 else 0.0
            self._last_sample_ts = now_f

            conn = self._connect()
            try:
                cur_totals = {
                    r["pubkey"]: dict(r)
                    for r in conn.execute("SELECT * FROM client_totals").fetchall()
                }
                node_totals = {
                    r["node_id"]: dict(r)
                    for r in conn.execute("SELECT * FROM node_totals").fetchall()
                }

                new_live_clients: dict[str, dict[str, Any]] = {}
                for p in peers:
                    pk = p["public_key"]
                    # Note: on server awg0, server's rx_bytes = client upload, server's tx_bytes = client download!
                    srv_rx = int(p.get("rx_bytes") or 0)
                    srv_tx = int(p.get("tx_bytes") or 0)
                    hs = int(p.get("latest_handshake") or 0)
                    hs_age = (now_i - hs) if hs > 0 else -1
                    online = 1 if (hs > 0 and hs_age <= handshake_max_age) else 0

                    prev = cur_totals.get(pk)
                    if prev is None:
                        # First observation: initialize baseline without creating an artificial spike in time-series
                        rx_delta = 0
                        tx_delta = 0
                        cum_rx = srv_rx
                        cum_tx = srv_tx
                    else:
                        last_rx = int(prev["last_raw_rx"])
                        last_tx = int(prev["last_raw_tx"])
                        rx_delta = (srv_rx - last_rx) if srv_rx >= last_rx else srv_rx
                        tx_delta = (srv_tx - last_tx) if srv_tx >= last_tx else srv_tx
                        cum_rx = int(prev["cum_rx"]) + rx_delta
                        cum_tx = int(prev["cum_tx"]) + tx_delta

                    conn.execute(
                        """
                        INSERT INTO client_totals(pubkey, last_raw_rx, last_raw_tx, cum_rx, cum_tx, updated_ts)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(pubkey) DO UPDATE SET
                            last_raw_rx=excluded.last_raw_rx,
                            last_raw_tx=excluded.last_raw_tx,
                            cum_rx=excluded.cum_rx,
                            cum_tx=excluded.cum_tx,
                            updated_ts=excluded.updated_ts
                        """,
                        (pk, srv_rx, srv_tx, cum_rx, cum_tx, now_i),
                    )
                    if dt > 0 and (rx_delta > 0 or tx_delta > 0 or online):
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO client_samples(ts, pubkey, rx_delta, tx_delta, online)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (now_i, pk, rx_delta, tx_delta, online),
                        )

                    # From client's perspective: download = server tx, upload = server rx
                    dl_bps = int((tx_delta * 8) / dt) if dt > 0 else 0
                    ul_bps = int((rx_delta * 8) / dt) if dt > 0 else 0
                    new_live_clients[pk] = {
                        "public_key": pk,
                        "ip": p.get("ip", ""),
                        "endpoint": p.get("endpoint", ""),
                        "latest_handshake": hs,
                        "handshake_age_sec": hs_age,
                        "online": bool(online),
                        "download_bytes": cum_tx,
                        "upload_bytes": cum_rx,
                        "total_bytes": cum_rx + cum_tx,
                        "download_bps": dl_bps,
                        "upload_bps": ul_bps,
                    }

                new_live_nodes: dict[str, dict[str, Any]] = {}
                for n in nodes_state:
                    nid = n["id"]
                    tid = n["tunnel_id"]
                    raw_rx = int(n.get("rx_bytes") or 0)
                    raw_tx = int(n.get("tx_bytes") or 0)
                    healthy = 1 if n.get("healthy") else 0

                    prev_n = node_totals.get(nid)
                    if prev_n is None:
                        rx_d = 0
                        tx_d = 0
                        cum_rx_n = raw_rx
                        cum_tx_n = raw_tx
                    else:
                        lrx = int(prev_n["last_raw_rx"])
                        ltx = int(prev_n["last_raw_tx"])
                        rx_d = (raw_rx - lrx) if raw_rx >= lrx else raw_rx
                        tx_d = (raw_tx - ltx) if raw_tx >= ltx else raw_tx
                        cum_rx_n = int(prev_n["cum_rx"]) + rx_d
                        cum_tx_n = int(prev_n["cum_tx"]) + tx_d

                    conn.execute(
                        """
                        INSERT INTO node_totals(node_id, last_raw_rx, last_raw_tx, cum_rx, cum_tx, updated_ts)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(node_id) DO UPDATE SET
                            last_raw_rx=excluded.last_raw_rx,
                            last_raw_tx=excluded.last_raw_tx,
                            cum_rx=excluded.cum_rx,
                            cum_tx=excluded.cum_tx,
                            updated_ts=excluded.updated_ts
                        """,
                        (nid, raw_rx, raw_tx, cum_rx_n, cum_tx_n, now_i),
                    )
                    if dt > 0:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO node_samples(ts, node_id, tunnel_id, rx_delta, tx_delta, healthy)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (now_i, nid, tid, rx_d, tx_d, healthy),
                        )

                    new_live_nodes[nid] = {
                        **n,
                        "cum_rx_bytes": cum_rx_n,
                        "cum_tx_bytes": cum_tx_n,
                        "rx_bps": int((rx_d * 8) / dt) if dt > 0 else 0,
                        "tx_bps": int((tx_d * 8) / dt) if dt > 0 else 0,
                    }

                # Periodic retention cleanup once per hour
                if now_f - self._last_prune_ts > 3600:
                    cutoff = now_i - (retention_days * 86400)
                    conn.execute("DELETE FROM client_samples WHERE ts < ?", (cutoff,))
                    conn.execute("DELETE FROM node_samples WHERE ts < ?", (cutoff,))
                    self._last_prune_ts = now_f

                conn.commit()
                self._live_clients = new_live_clients
                self._live_nodes = new_live_nodes
            finally:
                conn.close()

    def get_live_state(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        with self._lock:
            return dict(self._live_clients), dict(self._live_nodes)

    def get_client_period_usage(self, pubkey: str, period: str, tz_name: str, offset_bytes: int = 0) -> int:
        """Compute client used bytes for daily, monthly, or total quota."""
        tz = _safe_tz(tz_name)
        now_dt = datetime.datetime.now(tz)
        with self._lock:
            conn = self._connect()
            try:
                if period == "total":
                    row = conn.execute(
                        "SELECT cum_rx + cum_tx AS total FROM client_totals WHERE pubkey = ?",
                        (pubkey,),
                    ).fetchone()
                    val = int(row["total"]) if row and row["total"] is not None else 0
                    return max(0, val - offset_bytes)

                if period == "daily":
                    start_dt = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
                else:  # monthly
                    start_dt = now_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

                start_ts = int(start_dt.timestamp())
                row = conn.execute(
                    "SELECT COALESCE(SUM(rx_delta + tx_delta), 0) AS used FROM client_samples WHERE pubkey = ? AND ts >= ?",
                    (pubkey, start_ts),
                ).fetchone()
                val = int(row["used"]) if row else 0
                return max(0, val - offset_bytes)
            finally:
                conn.close()

    def get_current_total_bytes(self, pubkey: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT cum_rx + cum_tx AS total FROM client_totals WHERE pubkey = ?",
                    (pubkey,),
                ).fetchone()
                return int(row["total"]) if row and row["total"] is not None else 0
            finally:
                conn.close()

    def query_history(self, range_key: str = "24h", pubkey: str | None = None) -> dict[str, Any]:
        """Return bucketed time-series for SVG charts."""
        ranges = {
            "1h": (3600, 60),          # 60 buckets of 1 min
            "6h": (6 * 3600, 300),     # 72 buckets of 5 min
            "24h": (86400, 900),       # 96 buckets of 15 min
            "7d": (7 * 86400, 3600),   # 168 buckets of 1 hour
            "30d": (30 * 86400, 14400),  # 180 buckets of 4 hours
        }
        window_sec, step_sec = ranges.get(range_key, ranges["24h"])
        now_i = int(time.time())
        end_bucket = (now_i // step_sec) * step_sec
        start_bucket = end_bucket - window_sec + step_sec

        buckets = list(range(start_bucket, end_bucket + step_sec, step_sec))
        idx_map = {b: i for i, b in enumerate(buckets)}
        dl_series = [0] * len(buckets)
        ul_series = [0] * len(buckets)
        tunnel_series: dict[str, list[int]] = {}
        top_clients: list[dict[str, Any]] = []

        with self._lock:
            conn = self._connect()
            try:
                if pubkey:
                    rows = conn.execute(
                        """
                        SELECT (ts / ?) * ? AS b, SUM(tx_delta) AS dl, SUM(rx_delta) AS ul
                        FROM client_samples
                        WHERE ts >= ? AND pubkey = ?
                        GROUP BY b
                        """,
                        (step_sec, step_sec, start_bucket, pubkey),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT (ts / ?) * ? AS b, SUM(tx_delta) AS dl, SUM(rx_delta) AS ul
                        FROM client_samples
                        WHERE ts >= ?
                        GROUP BY b
                        """,
                        (step_sec, step_sec, start_bucket),
                    ).fetchall()

                for r in rows:
                    b = int(r["b"])
                    if b in idx_map:
                        i = idx_map[b]
                        dl_series[i] = int(r["dl"] or 0)
                        ul_series[i] = int(r["ul"] or 0)

                t_rows = conn.execute(
                    """
                    SELECT tunnel_id, (ts / ?) * ? AS b, SUM(rx_delta + tx_delta) AS tot
                    FROM node_samples
                    WHERE ts >= ?
                    GROUP BY tunnel_id, b
                    """,
                    (step_sec, step_sec, start_bucket),
                ).fetchall()
                for r in t_rows:
                    tid = str(r["tunnel_id"])
                    b = int(r["b"])
                    if b in idx_map:
                        arr = tunnel_series.setdefault(tid, [0] * len(buckets))
                        arr[idx_map[b]] = int(r["tot"] or 0)

                c_rows = conn.execute(
                    """
                    SELECT pubkey, SUM(tx_delta) AS dl, SUM(rx_delta) AS ul
                    FROM client_samples
                    WHERE ts >= ?
                    GROUP BY pubkey
                    ORDER BY (dl + ul) DESC
                    LIMIT 20
                    """,
                    (start_bucket,),
                ).fetchall()
                for r in c_rows:
                    dl_b = int(r["dl"] or 0)
                    ul_b = int(r["ul"] or 0)
                    top_clients.append(
                        {
                            "public_key": str(r["pubkey"]),
                            "download_bytes": dl_b,
                            "upload_bytes": ul_b,
                            "total_bytes": dl_b + ul_b,
                        }
                    )
            finally:
                conn.close()

        return {
            "range": range_key,
            "step_sec": step_sec,
            "timestamps": buckets,
            "download_bytes": dl_series,
            "upload_bytes": ul_series,
            "tunnels_bytes": tunnel_series,
            "top_clients": top_clients,
        }
