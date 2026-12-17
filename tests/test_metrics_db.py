"""Unit tests for mynet.metrics_db."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from mynet.metrics_db import (
    CLIENT_ROUTE_DAILY_RETENTION_DAYS,
    CLIENT_ROUTE_DETAIL_RETENTION_HOURS,
    CLIENT_ROUTE_HOURLY_RETENTION_DAYS,
    DAILY_RETENTION_DAYS,
    DETAIL_RETENTION_HOURS,
    INCIDENT_RETENTION_DAYS,
    SITE_USAGE_DAILY_RETENTION_DAYS,
    SITE_USAGE_HOURLY_RETENTION_HOURS,
    VALID_CLIENT_ROUTE_GRANULARITIES,
    VALID_CLIENT_ROUTE_GROUP_BY,
    VALID_SITE_USAGE_GRANULARITIES,
    VALID_SITE_USAGE_SORT_BY,
    MetricsDB,
    bytes_delta_to_mbps,
    compute_counter_delta,
    utc_day_from_ts,
    utc_hour_ts,
)


class HelperFunctionsTests(unittest.TestCase):
    def test_compute_counter_delta_first_sample(self) -> None:
        self.assertEqual(compute_counter_delta(None, 12345), 0)
        self.assertEqual(compute_counter_delta(None, 12345, first_as_delta=False), 0)
        self.assertEqual(compute_counter_delta(None, 12345, first_as_delta=True), 12345)
        self.assertEqual(compute_counter_delta(None, -100, first_as_delta=True), 0)

    def test_compute_counter_delta_growth_and_reset(self) -> None:
        self.assertEqual(compute_counter_delta(1000, 1500), 500)
        self.assertEqual(compute_counter_delta(1000, 1000), 0)
        # Counter reset after interface restart / MYNET_STATS flush
        self.assertEqual(compute_counter_delta(5000, 320), 320)
        self.assertEqual(compute_counter_delta(5000, 0), 0)
        # Negative current treated as 0
        self.assertEqual(compute_counter_delta(5000, -42), 0)

    def test_bytes_delta_to_mbps(self) -> None:
        self.assertEqual(bytes_delta_to_mbps(0, 15.0), 0.0)
        self.assertEqual(bytes_delta_to_mbps(-100, 15.0), 0.0)
        self.assertEqual(bytes_delta_to_mbps(1000, 0.0), 0.0)
        self.assertEqual(bytes_delta_to_mbps(1000, -5.0), 0.0)
        # 1,250,000 bytes/sec == 10.0 Mbps
        self.assertEqual(bytes_delta_to_mbps(1_250_000, 1.0), 10.0)
        # 100,000 bytes over 15 sec = 800,000 / 15,000,000 = 0.053333... -> 0.0533
        self.assertEqual(bytes_delta_to_mbps(100_000, 15.0), 0.0533)

    def test_utc_day_from_ts(self) -> None:
        ts = int(datetime(2026, 3, 15, 23, 59, 59, tzinfo=timezone.utc).timestamp())
        self.assertEqual(utc_day_from_ts(ts), "2026-03-15")
        self.assertEqual(utc_day_from_ts(ts + 1), "2026-03-16")

    def test_utc_hour_ts(self) -> None:
        h_start = int(datetime(2026, 3, 15, 14, 0, 0, tzinfo=timezone.utc).timestamp())
        self.assertEqual(utc_hour_ts(h_start), h_start)
        self.assertEqual(utc_hour_ts(h_start + 1), h_start)
        self.assertEqual(utc_hour_ts(h_start + 3599), h_start)
        self.assertEqual(utc_hour_ts(h_start + 3599.9), h_start)
        self.assertEqual(utc_hour_ts(h_start + 3600), h_start + 3600)
        self.assertEqual(
            VALID_CLIENT_ROUTE_GRANULARITIES,
            ("auto", "raw", "hourly", "daily"),
        )


class MetricsDBTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base_ts = int(datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc).timestamp())

    def test_file_db_uses_wal_mode_and_creates_parent_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "nested" / "metrics.db"
            with MetricsDB(db_path) as db:
                self.assertTrue(db_path.exists())
                # Verify journal mode via separate read-only check
                conn = sqlite3.connect(str(db_path))
                try:
                    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                    self.assertEqual(str(mode).lower(), "wal")
                finally:
                    conn.close()
                db.record_system_sample(
                    self.base_ts,
                    load1=0.25,
                    load5=0.30,
                    load15=0.15,
                    mem_total_kb=1_000_000,
                    mem_used_kb=400_000,
                    mem_available_kb=600_000,
                    conntrack_count=120,
                    conntrack_max=65536,
                )

            # Re-opening must be idempotent and preserve data
            with MetricsDB(db_path) as db2:
                rows = db2.get_system_history(hours=24, now_ts=self.base_ts + 60)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["conntrack_count"], 120)

    def test_record_and_read_all_point_types_with_filtering_and_clamping(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts
            old_250h = now - 250 * 3600
            within_200h = now - 200 * 3600
            recent_2h = now - 2 * 3600

            # Tunnel points
            db.record_tunnel_sample(
                old_250h,
                "if_eu_1",
                status="ONLINE",
                handshake_age_sec=10,
                rtt_ms=25.5,
                packet_loss_pct=0.0,
                rx_bytes_delta=100,
                tx_bytes_delta=50,
                rx_mbps=0.1,
                tx_mbps=0.05,
            )
            db.record_tunnel_sample(
                within_200h,
                "if_eu_1",
                status="ONLINE",
                handshake_age_sec=12,
                rtt_ms=28.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=200,
                tx_bytes_delta=100,
                rx_mbps=0.2,
                tx_mbps=0.1,
            )
            db.record_tunnel_sample(
                recent_2h,
                "if_us_1",
                status="OFFLINE",
                handshake_age_sec=None,
                rtt_ms=None,
                packet_loss_pct=100.0,
            )

            # hours=999 must clamp to DETAIL_RETENTION_HOURS (240h), excluding 250h point
            all_tunnels = db.get_tunnel_history(hours=999, now_ts=now)
            self.assertEqual(len(all_tunnels), 2)
            self.assertEqual([r["ts"] for r in all_tunnels], [within_200h, recent_2h])

            eu_only = db.get_tunnel_history(interface_id="if_eu_1", hours=240, now_ts=now)
            self.assertEqual(len(eu_only), 1)
            self.assertEqual(eu_only[0]["interface_id"], "if_eu_1")
            self.assertEqual(eu_only[0]["rtt_ms"], 28.0)

            # hours=0 clamps to 1h -> excludes recent_2h
            self.assertEqual(db.get_tunnel_history(hours=0, now_ts=now), [])

            # Client points
            db.record_client_sample(
                recent_2h,
                "client_1",
                online=True,
                handshake_age_sec=15,
                rx_bytes_delta=1000,
                tx_bytes_delta=500,
                rx_mbps=1.2,
                tx_mbps=0.6,
            )
            db.record_client_sample(
                now - 1800,
                "client_2",
                online=False,
                handshake_age_sec=None,
            )
            clients = db.get_client_history(hours=24, now_ts=now)
            self.assertEqual(len(clients), 2)
            self.assertIs(clients[0]["online"], True)
            self.assertIs(clients[1]["online"], False)
            self.assertIsNone(clients[1]["handshake_age_sec"])

            c1 = db.get_client_history(client_id="client_1", hours=24, now_ts=now)
            self.assertEqual(len(c1), 1)
            self.assertEqual(c1[0]["client_id"], "client_1")

            # Route points (including write_point=False)
            db.record_route_sample(
                recent_2h,
                "route_1",
                packets_delta=50,
                bytes_delta=40_000,
                mbps=0.5,
                write_point=True,
            )
            db.record_route_sample(
                now - 600,
                "direct",
                packets_delta=20,
                bytes_delta=10_000,
                mbps=0.1,
                write_point=False,
            )
            routes = db.get_route_history(hours=24, now_ts=now)
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0]["direction_id"], "route_1")
            self.assertEqual(
                db.get_route_history(direction_id="direct", hours=24, now_ts=now),
                [],
            )
            # Even with write_point=False, daily_traffic must contain "direct"
            route_totals = db.get_totals_by_entity("route", days=1, now_ts=now)
            self.assertEqual(route_totals["direct"]["total_bytes"], 10_000)
            self.assertEqual(route_totals["direct"]["packets"], 20)

            # System points
            db.record_system_sample(
                recent_2h,
                load1=0.5,
                load5=0.4,
                load15=0.3,
                mem_total_kb=2_000_000,
                mem_used_kb=500_000,
                mem_available_kb=1_500_000,
                conntrack_count=None,
                conntrack_max=None,
            )
            sys_hist = db.get_system_history(hours=24, now_ts=now)
            self.assertEqual(len(sys_hist), 1)
            self.assertIsNone(sys_hist[0]["conntrack_count"])

    def test_daily_traffic_aggregation_and_totals(self) -> None:
        with MetricsDB(":memory:") as db:
            day0 = self.base_ts
            day_minus_1 = self.base_ts - 86400
            day_minus_40 = self.base_ts - 40 * 86400

            # Same day accumulation
            db.record_tunnel_sample(
                day0 - 600,
                "if_1",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=10.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=1000,
                tx_bytes_delta=400,
            )
            db.record_tunnel_sample(
                day0 - 300,
                "if_1",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=11.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=2000,
                tx_bytes_delta=600,
            )
            # Zero-delta sample should not disturb or create spurious row
            db.record_tunnel_sample(
                day0,
                "if_zero",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=11.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=0,
                tx_bytes_delta=0,
            )
            # Previous day
            db.record_tunnel_sample(
                day_minus_1,
                "if_1",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=12.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=500,
                tx_bytes_delta=500,
            )
            # Outside 30-day window (40 days ago)
            db.record_tunnel_sample(
                day_minus_40,
                "if_1",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=12.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=9999,
                tx_bytes_delta=1,
            )

            daily_30 = db.get_daily_traffic(entity_type="tunnel", days=30, now_ts=day0)
            self.assertEqual(len(daily_30), 2)
            self.assertEqual(daily_30[0]["day"], utc_day_from_ts(day_minus_1))
            self.assertEqual(daily_30[0]["total_bytes"], 1000)
            self.assertEqual(daily_30[1]["day"], utc_day_from_ts(day0))
            self.assertEqual(daily_30[1]["rx_bytes"], 3000)
            self.assertEqual(daily_30[1]["tx_bytes"], 1000)
            self.assertEqual(daily_30[1]["total_bytes"], 4000)

            totals_30 = db.get_totals_by_entity("tunnel", days=30, now_ts=day0)
            self.assertEqual(
                totals_30,
                {
                    "if_1": {
                        "rx_bytes": 3500,
                        "tx_bytes": 1500,
                        "total_bytes": 5000,
                        "packets": 0,
                    }
                },
            )

            totals_90 = db.get_totals_by_entity("tunnel", days=90, now_ts=day0)
            self.assertEqual(totals_90["if_1"]["total_bytes"], 15000)

            with self.assertRaises(ValueError):
                db.get_totals_by_entity("invalid_type", now_ts=day0)
            with self.assertRaises(ValueError):
                db.get_daily_traffic(entity_type="invalid_type", now_ts=day0)

    def test_incidents_lifecycle_and_outage_counts_24h(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts

            with self.assertRaises(ValueError):
                db.open_tunnel_incident("if_1", started_at=now, reason="unknown")

            # Idempotent open
            inc1 = db.open_tunnel_incident(
                "if_1",
                started_at=now - 3600,
                reason="handshake_timeout",
            )
            inc1_dup = db.open_tunnel_incident(
                "if_1",
                started_at=now - 3500,
                reason="ping_loss",
            )
            self.assertEqual(inc1, inc1_dup)

            # Open incident has duration_sec=None
            open_list = db.get_incidents(interface_id="if_1")
            self.assertEqual(len(open_list), 1)
            self.assertIsNone(open_list[0]["recovered_at"])
            self.assertIsNone(open_list[0]["duration_sec"])

            # Close incident and verify duration
            closed_id = db.close_tunnel_incident("if_1", recovered_at=now - 3000)
            self.assertEqual(closed_id, inc1)
            self.assertIsNone(db.close_tunnel_incident("if_1", recovered_at=now - 2900))

            # Second incident within 24h, test recovered_at clamping when < started_at
            inc2 = db.open_tunnel_incident("if_1", started_at=now - 600, reason="ping_loss")
            self.assertNotEqual(inc1, inc2)
            db.close_tunnel_incident("if_1", recovered_at=now - 900)

            # Older incident > 24h ago (should not count in 24h outages)
            inc_old = db.open_tunnel_incident(
                "if_1",
                started_at=now - 90_000,
                reason="ping_loss",
            )
            db.close_tunnel_incident("if_1", recovered_at=now - 89_000)

            # Incident on another interface within 24h (left open)
            db.open_tunnel_incident("if_2", started_at=now - 100, reason="handshake_timeout")

            counts = db.get_tunnel_outage_counts_24h(now_ts=now)
            self.assertEqual(counts, {"if_1": 2, "if_2": 1})

            incidents = db.get_incidents(interface_id="if_1")
            self.assertEqual([i["id"] for i in incidents], [inc2, inc1, inc_old])
            self.assertEqual(incidents[0]["duration_sec"], 0)
            self.assertEqual(incidents[1]["duration_sec"], 600)
            self.assertEqual(incidents[2]["duration_sec"], 1000)

            # Filter by since_ts and limit
            limited = db.get_incidents(since_ts=now - 4000, limit=2)
            self.assertEqual(len(limited), 2)
            self.assertEqual(limited[0]["interface_id"], "if_2")
            self.assertEqual(limited[1]["id"], inc2)

    def test_prune_old_data_retention_240h_and_90d(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts
            detail_cutoff = now - DETAIL_RETENTION_HOURS * 3600
            daily_old_ts = now - (DAILY_RETENTION_DAYS + 2) * 86400
            daily_keep_ts = now - (DAILY_RETENTION_DAYS - 2) * 86400
            incident_old_ts = now - (INCIDENT_RETENTION_DAYS + 5) * 86400
            incident_keep_ts = now - (INCIDENT_RETENTION_DAYS - 5) * 86400

            # Old & fresh detailed points across all 4 tables
            db.record_tunnel_sample(
                detail_cutoff - 1,
                "if_1",
                status="ONLINE",
                handshake_age_sec=10,
                rtt_ms=20.0,
                packet_loss_pct=0.0,
            )
            db.record_tunnel_sample(
                detail_cutoff,
                "if_1",
                status="ONLINE",
                handshake_age_sec=10,
                rtt_ms=20.0,
                packet_loss_pct=0.0,
            )

            db.record_client_sample(
                detail_cutoff - 10,
                "c_1",
                online=True,
                handshake_age_sec=5,
            )
            db.record_client_sample(
                detail_cutoff + 10,
                "c_1",
                online=True,
                handshake_age_sec=5,
            )

            db.record_route_sample(detail_cutoff - 1, "r_1", packets_delta=1, bytes_delta=100)
            db.record_route_sample(detail_cutoff + 1, "r_1", packets_delta=1, bytes_delta=100)

            db.record_system_sample(
                detail_cutoff - 1,
                load1=0.1,
                load5=0.1,
                load15=0.1,
                mem_total_kb=1000,
                mem_used_kb=500,
                mem_available_kb=500,
                conntrack_count=10,
                conntrack_max=100,
            )
            db.record_system_sample(
                detail_cutoff,
                load1=0.2,
                load5=0.2,
                load15=0.2,
                mem_total_kb=1000,
                mem_used_kb=500,
                mem_available_kb=500,
                conntrack_count=11,
                conntrack_max=100,
            )

            # Daily traffic: one older than 90d, one within 90d
            db.record_route_sample(
                daily_old_ts,
                "r_old",
                packets_delta=5,
                bytes_delta=500,
                write_point=False,
            )
            db.record_route_sample(
                daily_keep_ts,
                "r_keep",
                packets_delta=5,
                bytes_delta=500,
                write_point=False,
            )

            # Incidents:
            # 1) closed & recovered > 90d ago -> delete
            db.open_tunnel_incident("if_old", started_at=incident_old_ts - 600, reason="ping_loss")
            db.close_tunnel_incident("if_old", recovered_at=incident_old_ts)
            # 2) closed & recovered < 90d ago -> keep
            db.open_tunnel_incident("if_recent", started_at=incident_keep_ts - 600, reason="ping_loss")
            db.close_tunnel_incident("if_recent", recovered_at=incident_keep_ts)
            # 3) still open even if started > 90d ago -> MUST keep
            open_inc = db.open_tunnel_incident(
                "if_still_down",
                started_at=incident_old_ts - 1000,
                reason="handshake_timeout",
            )

            deleted = db.prune_old_data(now_ts=now)
            self.assertEqual(deleted["tunnel_points"], 1)
            self.assertEqual(deleted["client_points"], 1)
            self.assertEqual(deleted["route_points"], 1)
            self.assertEqual(deleted["system_points"], 1)
            self.assertEqual(deleted["daily_traffic"], 1)
            self.assertEqual(deleted["tunnel_incidents"], 1)
            self.assertEqual(deleted["client_route_points"], 0)
            self.assertEqual(deleted["client_route_hourly"], 0)
            self.assertEqual(deleted["client_route_daily"], 0)

            self.assertEqual(len(db.get_tunnel_history(hours=240, now_ts=now)), 1)
            self.assertEqual(len(db.get_client_history(hours=240, now_ts=now)), 1)
            self.assertEqual(len(db.get_route_history(hours=240, now_ts=now)), 1)
            self.assertEqual(len(db.get_system_history(hours=240, now_ts=now)), 1)

            remaining_daily = db.get_daily_traffic(days=90, now_ts=now)
            remaining_ids = {row["entity_id"] for row in remaining_daily}
            self.assertNotIn("r_old", remaining_ids)
            self.assertIn("r_keep", remaining_ids)

            remaining_incidents = db.get_incidents()
            remaining_inc_ids = {row["id"] for row in remaining_incidents}
            self.assertEqual(len(remaining_incidents), 2)
            self.assertIn(open_inc, remaining_inc_ids)

    def test_thread_safety_parallel_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent.db"
            errors: list[BaseException] = []
            num_threads = 6
            iterations = 40

            with MetricsDB(db_path) as db:
                def worker(worker_id: int) -> None:
                    try:
                        for i in range(iterations):
                            ts = self.base_ts + i
                            db.record_tunnel_sample(
                                ts,
                                f"if_{worker_id}",
                                status="ONLINE",
                                handshake_age_sec=10,
                                rtt_ms=15.0,
                                packet_loss_pct=0.0,
                                rx_bytes_delta=100,
                                tx_bytes_delta=50,
                                rx_mbps=0.1,
                                tx_mbps=0.05,
                            )
                            db.record_route_sample(
                                ts,
                                "direct",
                                packets_delta=2,
                                bytes_delta=200,
                                mbps=0.01,
                            )
                            if i % 10 == 0:
                                db.get_totals_by_entity("route", days=1, now_ts=ts)
                    except BaseException as exc:  # pragma: no cover - assertion target
                        errors.append(exc)

                threads = [
                    threading.Thread(target=worker, args=(idx,))
                    for idx in range(num_threads)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                self.assertEqual(errors, [])
                tunnel_totals = db.get_totals_by_entity(
                    "tunnel",
                    days=1,
                    now_ts=self.base_ts + iterations,
                )
                self.assertEqual(len(tunnel_totals), num_threads)
                for idx in range(num_threads):
                    self.assertEqual(tunnel_totals[f"if_{idx}"]["rx_bytes"], iterations * 100)
                    self.assertEqual(tunnel_totals[f"if_{idx}"]["tx_bytes"], iterations * 50)
                    self.assertEqual(tunnel_totals[f"if_{idx}"]["total_bytes"], iterations * 150)

                route_totals = db.get_totals_by_entity(
                    "route",
                    days=1,
                    now_ts=self.base_ts + iterations,
                )
                self.assertEqual(
                    route_totals["direct"]["total_bytes"],
                    num_threads * iterations * 200,
                )
                self.assertEqual(
                    route_totals["direct"]["packets"],
                    num_threads * iterations * 2,
                )

    def test_client_route_sparse_recording_rollup_and_preflush(self) -> None:
        with MetricsDB(":memory:") as db:
            hour_start = utc_hour_ts(self.base_ts)

            # All-zero and negative samples must NOT insert rows anywhere
            db.record_client_route_sample(hour_start + 10, "cli_1", "route_yt")
            db.record_client_route_sample(
                hour_start + 20,
                "cli_1",
                "route_yt",
                rx_bytes_delta=-50,
                tx_bytes_delta=-10,
                rx_mbps=-1.0,
                tx_mbps=-0.5,
            )
            # write_point=False with 0 bytes must also produce no rows
            db.record_client_route_sample(
                hour_start + 30,
                "cli_1",
                "route_yt",
                rx_bytes_delta=0,
                tx_bytes_delta=0,
                rx_mbps=5.0,
                tx_mbps=2.0,
                write_point=False,
            )
            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                0,
            )
            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_hourly").fetchone()[0],
                0,
            )
            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_daily").fetchone()[0],
                0,
            )

            # Two normal samples in the same hour + one pre-flush (write_point=False)
            db.record_client_route_sample(
                hour_start + 60,
                "cli_1",
                "route_yt",
                rx_bytes_delta=1000,
                tx_bytes_delta=200,
                rx_mbps=12.5,
                tx_mbps=1.2,
                write_point=True,
            )
            db.record_client_route_sample(
                hour_start + 120,
                "cli_1",
                "route_yt",
                rx_bytes_delta=2500,
                tx_bytes_delta=300,
                rx_mbps=8.0,
                tx_mbps=4.75,
                write_point=True,
            )
            db.record_client_route_sample(
                hour_start + 150,
                "cli_1",
                "route_yt",
                rx_bytes_delta=500,
                tx_bytes_delta=100,
                rx_mbps=20.0,
                tx_mbps=0.5,
                write_point=False,
            )

            # Another sample later same day, next hour
            db.record_client_route_sample(
                hour_start + 3660,
                "cli_1",
                "route_yt",
                rx_bytes_delta=1000,
                tx_bytes_delta=400,
                rx_mbps=15.0,
                tx_mbps=6.25,
                write_point=True,
            )

            # Points table must have only the 3 samples with write_point=True
            points_cnt = db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0]
            self.assertEqual(points_cnt, 3)

            # First hour hourly aggregate: bytes summed (incl. pre-flush), max preserved, samples_count=2
            h1 = db._conn.execute(
                """
                SELECT rx_bytes, tx_bytes, total_bytes, max_rx_mbps, max_tx_mbps, samples_count
                FROM client_route_hourly
                WHERE hour_ts = ? AND client_id = 'cli_1' AND direction_id = 'route_yt'
                """,
                (hour_start,),
            ).fetchone()
            self.assertIsNotNone(h1)
            self.assertEqual(h1["rx_bytes"], 4000)
            self.assertEqual(h1["tx_bytes"], 600)
            self.assertEqual(h1["total_bytes"], 4600)
            self.assertAlmostEqual(h1["max_rx_mbps"], 20.0)
            self.assertAlmostEqual(h1["max_tx_mbps"], 4.75)
            self.assertEqual(h1["samples_count"], 2)

            # Daily aggregate combines both hours + pre-flush
            day_str = utc_day_from_ts(hour_start)
            d1 = db._conn.execute(
                """
                SELECT rx_bytes, tx_bytes, total_bytes, max_rx_mbps, max_tx_mbps
                FROM client_route_daily
                WHERE day = ? AND client_id = 'cli_1' AND direction_id = 'route_yt'
                """,
                (day_str,),
            ).fetchone()
            self.assertIsNotNone(d1)
            self.assertEqual(d1["rx_bytes"], 5000)
            self.assertEqual(d1["tx_bytes"], 1000)
            self.assertEqual(d1["total_bytes"], 6000)
            self.assertAlmostEqual(d1["max_rx_mbps"], 20.0)
            self.assertAlmostEqual(d1["max_tx_mbps"], 6.25)

    def test_record_client_route_samples_batch(self) -> None:
        with MetricsDB(":memory:") as db:
            ts = utc_hour_ts(self.base_ts) + 120

            # Empty and all-zero batches are no-ops
            db.record_client_route_samples_batch([])
            db.record_client_route_samples_batch(
                [(ts, "cli_1", "direct", 0, 0, 0.0, 0.0)]
            )
            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                0,
            )

            # Mixed batch with non-zero & zero entries
            db.record_client_route_samples_batch(
                [
                    (ts, "cli_1", "route_yt", 1000, 250, 2.0, 0.5),
                    (ts, "cli_1", "direct", 0, 0, 0.0, 0.0),
                    (ts, "cli_2", "route_yt", 3000, 500, 6.0, 1.0),
                ],
                write_point=True,
            )
            # Pre-flush batch (write_point=False) adds bytes to hourly/daily only
            db.record_client_route_samples_batch(
                [
                    (ts + 15, "cli_1", "route_yt", 500, 50, 3.5, 0.2),
                    (ts + 15, "cli_2", "local", 200, 100, 0.4, 0.2),
                ],
                write_point=False,
            )

            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                2,
            )
            totals = db.get_client_route_totals(days=1, now_ts=ts + 60)
            by_key = {(r["client_id"], r["direction_id"]): r for r in totals}
            self.assertEqual(by_key[("cli_1", "route_yt")]["rx_bytes"], 1500)
            self.assertEqual(by_key[("cli_1", "route_yt")]["tx_bytes"], 300)
            self.assertEqual(by_key[("cli_1", "route_yt")]["total_bytes"], 1800)
            self.assertAlmostEqual(by_key[("cli_1", "route_yt")]["max_rx_mbps"], 3.5)
            self.assertEqual(by_key[("cli_2", "route_yt")]["total_bytes"], 3500)
            self.assertEqual(by_key[("cli_2", "local")]["total_bytes"], 300)
            self.assertNotIn(("cli_1", "direct"), by_key)

    def test_get_client_route_history_granularities_and_aggregation(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t_recent = now - 3600  # 1h ago
            t_5d = now - 5 * 86400  # 5d ago
            t_45d = now - 45 * 86400  # 45d ago

            # Two clients at the same recent timestamp on route_yt + one on direct
            db.record_client_route_samples_batch(
                [
                    (t_recent, "cli_1", "route_yt", 450_000, 90_000, 10.0, 2.0),
                    (t_recent, "cli_2", "route_yt", 900_000, 180_000, 20.0, 4.0),
                    (t_recent, "cli_1", "direct", 180_000, 45_000, 3.0, 1.0),
                ],
                write_point=True,
            )
            # 5 days ago (within hourly 7d/30d window)
            db.record_client_route_samples_batch(
                [
                    (t_5d, "cli_1", "route_yt", 1_800_000, 450_000, 15.0, 3.0),
                    (t_5d, "cli_2", "route_yt", 900_000, 450_000, 7.5, 1.5),
                ],
                write_point=False,
            )
            # 45 days ago (within daily 90d window)
            db.record_client_route_samples_batch(
                [
                    (t_45d, "cli_1", "route_yt", 10_800_000, 5_400_000, 25.0, 8.0),
                    (t_45d, "cli_2", "route_yt", 5_400_000, 2_700_000, 12.0, 4.0),
                ],
                write_point=False,
            )

            # Invalid granularity raises ValueError
            with self.assertRaises(ValueError):
                db.get_client_route_history(granularity="weekly", now_ts=now)

            # Auto granularity selection checks
            gran_default, items_default = db.get_client_route_history(now_ts=now)
            self.assertEqual(gran_default, "raw")
            self.assertEqual(len(items_default), 2)  # direct + aggregated route_yt

            gran_48h, _ = db.get_client_route_history(hours=48, now_ts=now)
            self.assertEqual(gran_48h, "raw")

            gran_2d, _ = db.get_client_route_history(days=2, now_ts=now)
            self.assertEqual(gran_2d, "raw")

            gran_49h, _ = db.get_client_route_history(hours=49, now_ts=now)
            self.assertEqual(gran_49h, "hourly")

            gran_7d, items_7d = db.get_client_route_history(days=7, now_ts=now)
            self.assertEqual(gran_7d, "hourly")
            self.assertEqual(len(items_7d), 3)  # t_5d(route_yt), t_recent(direct, route_yt)

            gran_30d, _ = db.get_client_route_history(days=30, now_ts=now)
            self.assertEqual(gran_30d, "hourly")

            gran_720h, _ = db.get_client_route_history(hours=720, now_ts=now)
            self.assertEqual(gran_720h, "hourly")

            gran_721h, _ = db.get_client_route_history(hours=721, now_ts=now)
            self.assertEqual(gran_721h, "daily")

            gran_90d, items_90d = db.get_client_route_history(days=90, now_ts=now)
            self.assertEqual(gran_90d, "daily")
            self.assertEqual(len(items_90d), 4)

            # Verify RAW aggregation across all clients (client_id=None)
            raw_by_dir = {item["direction_id"]: item for item in items_default}
            yt_raw = raw_by_dir["route_yt"]
            self.assertEqual(yt_raw["ts"], t_recent)
            self.assertEqual(yt_raw["day"], utc_day_from_ts(t_recent))
            self.assertEqual(yt_raw["rx_bytes"], 1_350_000)
            self.assertEqual(yt_raw["tx_bytes"], 270_000)
            self.assertEqual(yt_raw["total_bytes"], 1_620_000)
            self.assertAlmostEqual(yt_raw["rx_mbps"], 30.0)
            self.assertAlmostEqual(yt_raw["tx_mbps"], 6.0)
            self.assertAlmostEqual(yt_raw["total_mbps"], 36.0)
            self.assertAlmostEqual(yt_raw["max_rx_mbps"], 30.0)
            self.assertAlmostEqual(yt_raw["max_tx_mbps"], 6.0)

            # Filter by client_id + direction_id on RAW
            gran_c1, c1_raw = db.get_client_route_history(
                client_id="cli_1",
                direction_id="route_yt",
                hours=24,
                now_ts=now,
            )
            self.assertEqual(gran_c1, "raw")
            self.assertEqual(len(c1_raw), 1)
            self.assertEqual(c1_raw[0]["rx_bytes"], 450_000)
            self.assertAlmostEqual(c1_raw[0]["rx_mbps"], 10.0)

            # Verify HOURLY aggregation across all clients & avg speed over 3600s
            _, h_yt = db.get_client_route_history(
                direction_id="route_yt",
                days=7,
                now_ts=now,
            )
            self.assertEqual(len(h_yt), 2)
            h_5d = h_yt[0]
            self.assertEqual(h_5d["ts"], utc_hour_ts(t_5d))
            self.assertEqual(h_5d["rx_bytes"], 2_700_000)
            self.assertEqual(h_5d["tx_bytes"], 900_000)
            self.assertEqual(h_5d["total_bytes"], 3_600_000)
            self.assertEqual(h_5d["rx_mbps"], bytes_delta_to_mbps(2_700_000, 3600.0))
            self.assertEqual(h_5d["tx_mbps"], bytes_delta_to_mbps(900_000, 3600.0))
            self.assertEqual(h_5d["total_mbps"], round(h_5d["rx_mbps"] + h_5d["tx_mbps"], 4))
            self.assertAlmostEqual(h_5d["max_rx_mbps"], 22.5)
            self.assertAlmostEqual(h_5d["max_tx_mbps"], 4.5)

            # Verify DAILY aggregation across all clients, UTC midnight ts, avg speed over 86400s
            _, d_yt = db.get_client_route_history(
                direction_id="route_yt",
                days=90,
                now_ts=now,
            )
            self.assertEqual(len(d_yt), 3)
            d_45 = d_yt[0]
            expected_day = utc_day_from_ts(t_45d)
            expected_midnight = int(
                datetime.strptime(expected_day, "%Y-%m-%d")
                .replace(tzinfo=timezone.utc)
                .timestamp()
            )
            self.assertEqual(d_45["day"], expected_day)
            self.assertEqual(d_45["ts"], expected_midnight)
            self.assertEqual(d_45["rx_bytes"], 16_200_000)
            self.assertEqual(d_45["tx_bytes"], 8_100_000)
            self.assertEqual(d_45["total_bytes"], 24_300_000)
            self.assertEqual(d_45["rx_mbps"], bytes_delta_to_mbps(16_200_000, 86400.0))
            self.assertEqual(d_45["tx_mbps"], bytes_delta_to_mbps(8_100_000, 86400.0))
            self.assertAlmostEqual(d_45["max_rx_mbps"], 37.0)
            self.assertAlmostEqual(d_45["max_tx_mbps"], 12.0)

            # Explicit granularity override: force hourly for 24h window
            gran_forced, forced_items = db.get_client_route_history(
                client_id="cli_1",
                hours=24,
                granularity="hourly",
                now_ts=now,
            )
            self.assertEqual(gran_forced, "hourly")
            self.assertEqual(len(forced_items), 2)

    def test_get_client_route_totals_and_client_totals_windows(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts
            d0 = now
            d5 = now - 5 * 86400
            d20 = now - 20 * 86400
            d60 = now - 60 * 86400
            d100 = now - 100 * 86400

            for ts_val, rx, tx, max_r, max_t in (
                (d0, 100, 50, 1.0, 0.5),
                (d5, 200, 100, 5.0, 2.0),
                (d20, 400, 200, 3.0, 4.0),
                (d60, 800, 400, 9.0, 1.0),
                (d100, 1600, 800, 50.0, 50.0),
            ):
                db.record_client_route_sample(
                    ts_val,
                    "cli_a",
                    "route_1",
                    rx_bytes_delta=rx,
                    tx_bytes_delta=tx,
                    rx_mbps=max_r,
                    tx_mbps=max_t,
                    write_point=False,
                )
            db.record_client_route_sample(
                d0,
                "cli_b",
                "direct",
                rx_bytes_delta=500,
                tx_bytes_delta=250,
                rx_mbps=4.0,
                tx_mbps=2.0,
                write_point=False,
            )

            # 1 day window
            t1 = db.get_client_route_totals(client_id="cli_a", days=1, now_ts=now)
            self.assertEqual(len(t1), 1)
            self.assertEqual(t1[0]["rx_bytes"], 100)
            self.assertEqual(t1[0]["tx_bytes"], 50)
            self.assertEqual(t1[0]["total_bytes"], 150)
            self.assertAlmostEqual(t1[0]["max_rx_mbps"], 1.0)

            # 7 days window (d0 + d5)
            t7 = db.get_client_route_totals(client_id="cli_a", days=7, now_ts=now)
            self.assertEqual(t7[0]["rx_bytes"], 300)
            self.assertAlmostEqual(t7[0]["max_rx_mbps"], 5.0)
            self.assertAlmostEqual(t7[0]["max_tx_mbps"], 2.0)

            # 30 days window (d0 + d5 + d20)
            t30 = db.get_client_route_totals(client_id="cli_a", days=30, now_ts=now)
            self.assertEqual(t30[0]["rx_bytes"], 700)
            self.assertAlmostEqual(t30[0]["max_tx_mbps"], 4.0)

            # 90 days window (d0 + d5 + d20 + d60; d100 excluded even if days=999)
            t90 = db.get_client_route_totals(client_id="cli_a", days=999, now_ts=now)
            self.assertEqual(t90[0]["rx_bytes"], 1500)
            self.assertEqual(t90[0]["tx_bytes"], 750)
            self.assertEqual(t90[0]["total_bytes"], 2250)
            self.assertAlmostEqual(t90[0]["max_rx_mbps"], 9.0)

            # All clients (client_id=None), sorted by (client_id, direction_id)
            t_all = db.get_client_route_totals(days=1, now_ts=now)
            self.assertEqual(
                [(r["client_id"], r["direction_id"]) for r in t_all],
                [("cli_a", "route_1"), ("cli_b", "direct")],
            )

            # Wrapper get_client_totals_for_days
            db.record_client_sample(
                d0,
                "cli_a",
                online=True,
                handshake_age_sec=5,
                rx_bytes_delta=1000,
                tx_bytes_delta=2000,
            )
            db.record_client_sample(
                d60,
                "cli_a",
                online=True,
                handshake_age_sec=5,
                rx_bytes_delta=3000,
                tx_bytes_delta=4000,
            )
            ct30 = db.get_client_totals_for_days(days=30, now_ts=now)
            self.assertEqual(ct30["cli_a"]["rx_bytes"], 1000)
            self.assertEqual(ct30["cli_a"]["tx_bytes"], 2000)
            ct90 = db.get_client_totals_for_days(days=90, now_ts=now)
            self.assertEqual(ct90["cli_a"]["total_bytes"], 10_000)

    def test_prune_old_data_client_route_48h_and_90d(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            cr_point_cutoff = now - CLIENT_ROUTE_DETAIL_RETENTION_HOURS * 3600
            cr_hourly_cutoff = now - CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 86400
            cr_daily_old = now - (CLIENT_ROUTE_DAILY_RETENTION_DAYS + 2) * 86400
            cr_daily_keep = now - (CLIENT_ROUTE_DAILY_RETENTION_DAYS - 2) * 86400

            # Raw points around 48h boundary
            db.record_client_route_sample(
                cr_point_cutoff - 1,
                "cli_1",
                "route_1",
                rx_bytes_delta=100,
                rx_mbps=1.0,
                write_point=True,
            )
            db.record_client_route_sample(
                cr_point_cutoff,
                "cli_1",
                "route_1",
                rx_bytes_delta=200,
                rx_mbps=2.0,
                write_point=True,
            )

            # Hourly / daily around 90d boundary
            db.record_client_route_sample(
                cr_hourly_cutoff - 3600,
                "cli_old_h",
                "route_1",
                rx_bytes_delta=300,
                write_point=False,
            )
            db.record_client_route_sample(
                cr_hourly_cutoff,
                "cli_keep_h",
                "route_1",
                rx_bytes_delta=400,
                write_point=False,
            )
            db.record_client_route_sample(
                cr_daily_old,
                "cli_old_d",
                "route_1",
                rx_bytes_delta=500,
                write_point=False,
            )
            db.record_client_route_sample(
                cr_daily_keep,
                "cli_keep_d",
                "route_1",
                rx_bytes_delta=600,
                write_point=False,
            )

            deleted = db.prune_old_data(now_ts=now)
            self.assertEqual(deleted["client_route_points"], 1)
            self.assertEqual(deleted["client_route_hourly"], 2)  # cr_hourly_cutoff-3600 & cr_daily_old
            self.assertEqual(deleted["client_route_daily"], 1)  # cr_daily_old (cr_hourly_cutoff-3600 is same day if now=12:00 UTC!)

            # Verify remaining raw point is only cr_point_cutoff
            _, rem_raw = db.get_client_route_history(
                granularity="raw",
                hours=48,
                now_ts=now,
            )
            self.assertEqual(len(rem_raw), 1)
            self.assertEqual(rem_raw[0]["ts"], cr_point_cutoff)

            # Verify remaining hourly rows: cli_keep_h kept, cli_old_h & cli_old_d purged
            rem_hourly_clients = {
                row["client_id"]
                for row in db._conn.execute(
                    "SELECT DISTINCT client_id FROM client_route_hourly"
                ).fetchall()
            }
            self.assertNotIn("cli_old_h", rem_hourly_clients)
            self.assertNotIn("cli_old_d", rem_hourly_clients)
            self.assertIn("cli_keep_h", rem_hourly_clients)
            self.assertIn("cli_keep_d", rem_hourly_clients)
            self.assertIn("cli_1", rem_hourly_clients)

            # Verify old daily client was purged and kept ones remain
            rem_totals = db.get_client_route_totals(days=90, now_ts=now)
            rem_clients = {r["client_id"] for r in rem_totals}
            self.assertNotIn("cli_old_d", rem_clients)
            self.assertIn("cli_keep_d", rem_clients)
            self.assertIn("cli_1", rem_clients)

    def test_get_client_route_history_group_by_and_multi_filters(self) -> None:
        self.assertEqual(VALID_CLIENT_ROUTE_GROUP_BY, ("route", "client", "interface"))

        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t_raw = now - 3600
            t_5d = now - 5 * 86400
            t_45d = now - 45 * 86400

            # Seed 3 clients x 3 directions across raw, hourly, and daily windows
            db.record_client_route_samples_batch(
                [
                    (t_raw, "c1", "r1", 100_000, 20_000, 2.0, 0.5),
                    (t_raw, "c1", "direct", 50_000, 10_000, 1.0, 0.2),
                    (t_raw, "c1", "local", 999_000, 999_000, 9.0, 9.0),
                    (t_raw, "c2", "r1", 200_000, 40_000, 4.0, 0.8),
                    (t_raw, "c2", "direct", 70_000, 30_000, 1.5, 0.5),
                    (t_raw, "c3", "r1", 500_000, 100_000, 10.0, 2.0),
                ],
                write_point=True,
            )
            db.record_client_route_samples_batch(
                [
                    (t_5d, "c1", "r1", 1_000_000, 200_000, 8.0, 2.0),
                    (t_5d, "c1", "direct", 500_000, 100_000, 3.0, 1.0),
                    (t_5d, "c1", "local", 400_000, 50_000, 5.0, 0.5),
                    (t_5d, "c2", "direct", 600_000, 300_000, 4.0, 1.5),
                    (t_5d, "c3", "r1", 900_000, 100_000, 7.0, 1.0),
                ],
                write_point=False,
            )
            db.record_client_route_samples_batch(
                [
                    (t_45d, "c1", "r1", 4_000_000, 1_000_000, 12.0, 3.0),
                    (t_45d, "c1", "direct", 2_000_000, 500_000, 6.0, 1.5),
                    (t_45d, "c2", "r1", 3_000_000, 750_000, 9.0, 2.5),
                    (t_45d, "c2", "local", 1_500_000, 250_000, 5.0, 1.0),
                    (t_45d, "c3", "direct", 8_000_000, 2_000_000, 20.0, 4.0),
                ],
                write_point=False,
            )

            # Invalid group_by raises ValueError
            with self.assertRaises(ValueError):
                db.get_client_route_history(group_by="tunnel", now_ts=now)

            # Backward-compatible group_by="route" includes both direction_id and group_id
            gran_route, route_items = db.get_client_route_history(
                client_ids=["c1", "c2", " c1 "],
                direction_ids=["r1", "direct"],
                group_by="route",
                hours=24,
                now_ts=now,
            )
            self.assertEqual(gran_route, "raw")
            self.assertEqual(len(route_items), 2)
            by_dir = {item["direction_id"]: item for item in route_items}
            self.assertEqual(by_dir["r1"]["group_id"], "r1")
            self.assertEqual(by_dir["r1"]["rx_bytes"], 300_000)
            self.assertEqual(by_dir["r1"]["tx_bytes"], 60_000)
            self.assertAlmostEqual(by_dir["r1"]["rx_mbps"], 6.0)
            self.assertEqual(by_dir["direct"]["group_id"], "direct")
            self.assertEqual(by_dir["direct"]["rx_bytes"], 120_000)
            self.assertEqual(by_dir["direct"]["tx_bytes"], 40_000)

            # RAW with group_by="client" + multiple client_ids & direction_ids (c3 & local excluded)
            gran_raw_c, raw_c_items = db.get_client_route_history(
                client_ids=["c1", "c2"],
                direction_ids=["r1", "direct"],
                group_by="client",
                hours=24,
                now_ts=now,
            )
            self.assertEqual(gran_raw_c, "raw")
            self.assertEqual([item["client_id"] for item in raw_c_items], ["c1", "c2"])
            raw_by_cli = {item["client_id"]: item for item in raw_c_items}
            self.assertEqual(raw_by_cli["c1"]["group_id"], "c1")
            self.assertNotIn("direction_id", raw_by_cli["c1"])
            self.assertEqual(raw_by_cli["c1"]["rx_bytes"], 150_000)
            self.assertEqual(raw_by_cli["c1"]["tx_bytes"], 30_000)
            self.assertEqual(raw_by_cli["c1"]["total_bytes"], 180_000)
            self.assertAlmostEqual(raw_by_cli["c1"]["rx_mbps"], 3.0)
            self.assertAlmostEqual(raw_by_cli["c1"]["tx_mbps"], 0.7)
            self.assertAlmostEqual(raw_by_cli["c1"]["total_mbps"], 3.7)
            self.assertEqual(raw_by_cli["c2"]["rx_bytes"], 270_000)
            self.assertEqual(raw_by_cli["c2"]["tx_bytes"], 70_000)
            self.assertAlmostEqual(raw_by_cli["c2"]["rx_mbps"], 5.5)

            # HOURLY with group_by="client" + multiple filters (t_5d + t_raw)
            gran_h_c, h_c_items = db.get_client_route_history(
                client_id="c1",
                client_ids=["c2"],
                direction_id="r1",
                direction_ids=["direct"],
                group_by="client",
                days=7,
                now_ts=now,
            )
            self.assertEqual(gran_h_c, "hourly")
            h_5d_by_cli = {
                item["client_id"]: item
                for item in h_c_items
                if item["ts"] == utc_hour_ts(t_5d)
            }
            self.assertEqual(set(h_5d_by_cli.keys()), {"c1", "c2"})
            self.assertEqual(h_5d_by_cli["c1"]["group_id"], "c1")
            self.assertEqual(h_5d_by_cli["c1"]["rx_bytes"], 1_500_000)
            self.assertEqual(h_5d_by_cli["c1"]["tx_bytes"], 300_000)
            self.assertEqual(h_5d_by_cli["c1"]["total_bytes"], 1_800_000)
            self.assertEqual(
                h_5d_by_cli["c1"]["rx_mbps"],
                bytes_delta_to_mbps(1_500_000, 3600.0),
            )
            self.assertAlmostEqual(h_5d_by_cli["c1"]["max_rx_mbps"], 11.0)
            self.assertAlmostEqual(h_5d_by_cli["c1"]["max_tx_mbps"], 3.0)
            self.assertEqual(h_5d_by_cli["c2"]["rx_bytes"], 600_000)
            self.assertEqual(h_5d_by_cli["c2"]["tx_bytes"], 300_000)

            # DAILY with group_by="client" + multiple filters (c3 and local excluded)
            gran_d_c, d_c_items = db.get_client_route_history(
                client_ids=["c1", "c2"],
                direction_ids=["r1", "direct"],
                group_by="client",
                days=90,
                now_ts=now,
            )
            self.assertEqual(gran_d_c, "daily")
            day_45 = utc_day_from_ts(t_45d)
            d_45_by_cli = {
                item["client_id"]: item
                for item in d_c_items
                if item["day"] == day_45
            }
            self.assertEqual(set(d_45_by_cli.keys()), {"c1", "c2"})
            self.assertEqual(d_45_by_cli["c1"]["group_id"], "c1")
            self.assertEqual(d_45_by_cli["c1"]["rx_bytes"], 6_000_000)
            self.assertEqual(d_45_by_cli["c1"]["tx_bytes"], 1_500_000)
            self.assertEqual(d_45_by_cli["c1"]["total_bytes"], 7_500_000)
            self.assertEqual(
                d_45_by_cli["c1"]["rx_mbps"],
                bytes_delta_to_mbps(6_000_000, 86400.0),
            )
            self.assertAlmostEqual(d_45_by_cli["c1"]["max_rx_mbps"], 18.0)
            self.assertAlmostEqual(d_45_by_cli["c1"]["max_tx_mbps"], 4.5)
            # c2 only includes r1 (local excluded)
            self.assertEqual(d_45_by_cli["c2"]["rx_bytes"], 3_000_000)
            self.assertEqual(d_45_by_cli["c2"]["tx_bytes"], 750_000)
            self.assertAlmostEqual(d_45_by_cli["c2"]["max_rx_mbps"], 9.0)

    def test_migrate_legacy_2d_db_to_3d_idempotent_without_data_loss(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.db"
            hour_ts = utc_hour_ts(self.base_ts)
            day_str = utc_day_from_ts(hour_ts)
            ts_point = hour_ts + 120

            # Manually create a Sprint 12 legacy 2D SQLite database
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE client_route_points (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        direction_id TEXT NOT NULL,
                        rx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                        tx_bytes_delta INTEGER NOT NULL DEFAULT 0,
                        rx_mbps REAL NOT NULL DEFAULT 0.0,
                        tx_mbps REAL NOT NULL DEFAULT 0.0
                    );
                    CREATE INDEX idx_cr_points_client_dir_ts
                        ON client_route_points (client_id, direction_id, ts);
                    CREATE INDEX idx_cr_points_ts
                        ON client_route_points (ts);

                    CREATE TABLE client_route_hourly (
                        hour_ts INTEGER NOT NULL,
                        client_id TEXT NOT NULL,
                        direction_id TEXT NOT NULL,
                        rx_bytes INTEGER NOT NULL DEFAULT 0,
                        tx_bytes INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                        max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                        samples_count INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (hour_ts, client_id, direction_id)
                    );
                    CREATE INDEX idx_cr_hourly_client_hour
                        ON client_route_hourly (client_id, hour_ts);
                    CREATE INDEX idx_cr_hourly_hour
                        ON client_route_hourly (hour_ts);

                    CREATE TABLE client_route_daily (
                        day TEXT NOT NULL,
                        client_id TEXT NOT NULL,
                        direction_id TEXT NOT NULL,
                        rx_bytes INTEGER NOT NULL DEFAULT 0,
                        tx_bytes INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        max_rx_mbps REAL NOT NULL DEFAULT 0.0,
                        max_tx_mbps REAL NOT NULL DEFAULT 0.0,
                        PRIMARY KEY (day, client_id, direction_id)
                    );
                    CREATE INDEX idx_cr_daily_client_day
                        ON client_route_daily (client_id, day);
                    CREATE INDEX idx_cr_daily_day
                        ON client_route_daily (day);
                    """
                )
                conn.execute(
                    """
                    INSERT INTO client_route_points (
                        ts, client_id, direction_id,
                        rx_bytes_delta, tx_bytes_delta, rx_mbps, tx_mbps
                    )
                    VALUES (?, 'cli_1', 'route_yt', 1000, 200, 2.5, 0.5)
                    """,
                    (ts_point,),
                )
                conn.execute(
                    """
                    INSERT INTO client_route_hourly (
                        hour_ts, client_id, direction_id,
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps, samples_count
                    )
                    VALUES (?, 'cli_1', 'route_yt', 5000, 1000, 6000, 12.5, 3.0, 4)
                    """,
                    (hour_ts,),
                )
                conn.execute(
                    """
                    INSERT INTO client_route_daily (
                        day, client_id, direction_id,
                        rx_bytes, tx_bytes, total_bytes,
                        max_rx_mbps, max_tx_mbps
                    )
                    VALUES (?, 'cli_1', 'route_yt', 20000, 4000, 24000, 15.0, 4.0)
                    """,
                    (day_str,),
                )
                conn.commit()
            finally:
                conn.close()

            # Open with MetricsDB -> must migrate cleanly in-place
            with MetricsDB(db_path) as db:
                # Verify 3D schema columns, PKs, indexes, and absence of temp tables
                tables = {
                    row[0]
                    for row in db._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                self.assertNotIn("client_route_hourly_v2_old", tables)
                self.assertNotIn("client_route_daily_v2_old", tables)

                pts_cols = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(client_route_points)").fetchall()
                }
                self.assertIn("interface_id", pts_cols)

                hourly_pk = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(client_route_hourly)").fetchall()
                    if row["pk"] > 0
                }
                self.assertEqual(hourly_pk, {"hour_ts", "client_id", "direction_id", "interface_id"})

                daily_pk = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(client_route_daily)").fetchall()
                    if row["pk"] > 0
                }
                self.assertEqual(daily_pk, {"day", "client_id", "direction_id", "interface_id"})

                for tbl, expected_indexes in (
                    (
                        "client_route_points",
                        {"idx_cr_points_client_dir_ts", "idx_cr_points_iface_ts", "idx_cr_points_ts"},
                    ),
                    (
                        "client_route_hourly",
                        {"idx_cr_hourly_client_hour", "idx_cr_hourly_iface_hour", "idx_cr_hourly_hour"},
                    ),
                    (
                        "client_route_daily",
                        {"idx_cr_daily_client_day", "idx_cr_daily_iface_day", "idx_cr_daily_day"},
                    ),
                ):
                    actual_indexes = {
                        row["name"]
                        for row in db._conn.execute(f"PRAGMA index_list({tbl})").fetchall()
                    }
                    self.assertTrue(expected_indexes.issubset(actual_indexes))

                # Legacy rows preserved with interface_id == ''
                p_row = db._conn.execute(
                    "SELECT * FROM client_route_points WHERE ts = ?", (ts_point,)
                ).fetchone()
                self.assertEqual(p_row["interface_id"], "")
                self.assertEqual(p_row["rx_bytes_delta"], 1000)

                h_row = db._conn.execute(
                    "SELECT * FROM client_route_hourly WHERE hour_ts = ?", (hour_ts,)
                ).fetchone()
                self.assertEqual(h_row["interface_id"], "")
                self.assertEqual(h_row["total_bytes"], 6000)
                self.assertEqual(h_row["samples_count"], 4)

                d_row = db._conn.execute(
                    "SELECT * FROM client_route_daily WHERE day = ?", (day_str,)
                ).fetchone()
                self.assertEqual(d_row["interface_id"], "")
                self.assertEqual(d_row["total_bytes"], 24000)

                # Write new 3D samples on the SAME (ts/hour_ts/day, client_id, direction_id)
                # with different interface_ids -> must NOT overwrite each other or legacy ''
                db.record_client_route_sample(
                    ts_point,
                    "cli_1",
                    "route_yt",
                    interface_id="if_eu_1",
                    rx_bytes_delta=3000,
                    tx_bytes_delta=500,
                    rx_mbps=6.0,
                    tx_mbps=1.0,
                )
                db.record_client_route_sample(
                    ts_point,
                    "cli_1",
                    "route_yt",
                    interface_id="if_us_1",
                    rx_bytes_delta=4000,
                    tx_bytes_delta=600,
                    rx_mbps=8.0,
                    tx_mbps=1.5,
                )

                self.assertEqual(
                    db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                    3,
                )
                self.assertEqual(
                    db._conn.execute("SELECT COUNT(*) FROM client_route_hourly").fetchone()[0],
                    3,
                )
                self.assertEqual(
                    db._conn.execute("SELECT COUNT(*) FROM client_route_daily").fetchone()[0],
                    3,
                )

                # Backward-compatible 2D totals sum all interface_ids ('', if_eu_1, if_us_1)
                totals_2d = db.get_client_route_totals(client_id="cli_1", days=1, now_ts=ts_point)
                self.assertEqual(len(totals_2d), 1)
                self.assertEqual(totals_2d[0]["rx_bytes"], 27000)
                self.assertEqual(totals_2d[0]["tx_bytes"], 5100)
                self.assertEqual(totals_2d[0]["total_bytes"], 32100)

            # Re-opening DB and calling _init_schema() again must be 100% idempotent
            with MetricsDB(db_path) as db2:
                db2._init_schema()
                self.assertEqual(
                    db2._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                    3,
                )
                self.assertEqual(
                    db2._conn.execute("SELECT COUNT(*) FROM client_route_hourly").fetchone()[0],
                    3,
                )
                self.assertEqual(
                    db2._conn.execute("SELECT COUNT(*) FROM client_route_daily").fetchone()[0],
                    3,
                )
                totals_after = db2.get_client_route_totals(
                    client_id="cli_1", days=1, now_ts=ts_point
                )
                self.assertEqual(totals_after[0]["total_bytes"], 32100)

    def test_record_client_route_samples_batch_7_and_8_tuples(self) -> None:
        with MetricsDB(":memory:") as db:
            ts = utc_hour_ts(self.base_ts) + 300

            # Mixed batch with 7-tuples (legacy) and 8-tuples (3D with interface_id)
            db.record_client_route_samples_batch(
                [
                    (ts, "c1", "direct", 1000, 200, 1.5, 0.3),
                    (ts, "c1", "route_eu", " if_eu_1 ", 2000, 400, 4.0, 0.8),
                    (ts, "c1", "route_eu", "if_eu_2", 3000, 600, 6.0, 1.2),
                    (ts, "c1", "route_eu", "if_eu_1", 0, 0, 0.0, 0.0),  # skipped
                ],
                write_point=True,
            )
            # Pre-flush 8-tuple adds to hourly & daily only
            db.record_client_route_samples_batch(
                [
                    (ts + 10, "c1", "route_eu", "if_eu_1", 500, 100, 9.0, 2.0),
                ],
                write_point=False,
            )

            # Invalid tuple length raises ValueError
            with self.assertRaises(ValueError):
                db.record_client_route_samples_batch(
                    [(ts, "c1", "direct", 100, 50)]  # type: ignore[list-item]
                )

            self.assertEqual(
                db._conn.execute("SELECT COUNT(*) FROM client_route_points").fetchone()[0],
                3,
            )

            totals_3d = db.get_client_route_interface_totals(days=1, now_ts=ts + 60)
            by_pair = {(r["direction_id"], r["interface_id"]): r for r in totals_3d}
            self.assertEqual(by_pair[("direct", "")]["total_bytes"], 1200)
            self.assertEqual(by_pair[("route_eu", "if_eu_1")]["rx_bytes"], 2500)
            self.assertEqual(by_pair[("route_eu", "if_eu_1")]["tx_bytes"], 500)
            self.assertAlmostEqual(by_pair[("route_eu", "if_eu_1")]["max_rx_mbps"], 9.0)
            self.assertEqual(by_pair[("route_eu", "if_eu_2")]["total_bytes"], 3600)

            # 2D totals sum if_eu_1 + if_eu_2 under route_eu
            totals_2d = db.get_client_route_totals(client_id="c1", days=1, now_ts=ts + 60)
            by_dir = {r["direction_id"]: r for r in totals_2d}
            self.assertEqual(by_dir["route_eu"]["rx_bytes"], 5500)
            self.assertEqual(by_dir["route_eu"]["tx_bytes"], 1100)
            self.assertEqual(by_dir["route_eu"]["total_bytes"], 6600)

    def test_client_route_history_group_by_interface_and_3d_queries(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t_raw = now - 3600  # 1h ago (raw)
            t_5d = now - 5 * 86400  # 5d ago (hourly)
            t_45d = now - 45 * 86400  # 45d ago (daily)

            # Shared interface if_eu_1 is used by BOTH route_yt (table_a) and route_ai (table_b)
            # plus direct traffic with interface_id=""
            db.record_client_route_samples_batch(
                [
                    (t_raw, "c1", "route_yt", "if_eu_1", 400_000, 100_000, 8.0, 2.0),
                    (t_raw, "c2", "route_yt", "if_eu_1", 200_000, 50_000, 4.0, 1.0),
                    (t_raw, "c1", "route_yt", "if_eu_2", 300_000, 60_000, 6.0, 1.2),
                    (t_raw, "c1", "route_ai", "if_eu_1", 150_000, 30_000, 3.0, 0.6),
                    (t_raw, "c1", "direct", "", 500_000, 100_000, 10.0, 2.0),
                ],
                write_point=True,
            )
            db.record_client_route_samples_batch(
                [
                    (t_5d, "c1", "route_yt", "if_eu_1", 1_800_000, 360_000, 12.0, 3.0),
                    (t_5d, "c2", "route_yt", "if_eu_1", 900_000, 180_000, 6.0, 1.5),
                    (t_5d, "c1", "route_ai", "if_eu_1", 450_000, 90_000, 4.0, 1.0),
                    (t_5d, "c1", "route_yt", "if_eu_2", 600_000, 120_000, 5.0, 1.0),
                    (t_5d, "c1", "direct", "", 700_000, 140_000, 7.0, 1.4),
                ],
                write_point=False,
            )
            db.record_client_route_samples_batch(
                [
                    (t_45d, "c1", "route_yt", "if_eu_1", 8_640_000, 1_728_000, 20.0, 5.0),
                    (t_45d, "c2", "route_yt", "if_eu_1", 4_320_000, 864_000, 10.0, 2.5),
                    (t_45d, "c1", "route_ai", "if_eu_1", 2_160_000, 432_000, 7.0, 1.5),
                    (t_45d, "c1", "route_yt", "if_eu_2", 3_000_000, 600_000, 8.0, 2.0),
                    (t_45d, "c1", "direct", "", 5_000_000, 1_000_000, 15.0, 3.0),
                ],
                write_point=False,
            )

            # 1) get_client_route_history with group_by="interface" on RAW
            gran_r, raw_ifaces = db.get_client_route_history(
                group_by="interface",
                exclude_empty_interface=True,
                hours=24,
                now_ts=now,
            )
            self.assertEqual(gran_r, "raw")
            self.assertEqual([i["interface_id"] for i in raw_ifaces], ["if_eu_1", "if_eu_2"])
            raw_by_if = {i["interface_id"]: i for i in raw_ifaces}
            self.assertEqual(raw_by_if["if_eu_1"]["group_id"], "if_eu_1")
            self.assertEqual(raw_by_if["if_eu_1"]["rx_bytes"], 750_000)
            self.assertEqual(raw_by_if["if_eu_1"]["tx_bytes"], 180_000)
            self.assertAlmostEqual(raw_by_if["if_eu_1"]["rx_mbps"], 15.0)
            self.assertAlmostEqual(raw_by_if["if_eu_1"]["tx_mbps"], 3.6)

            # Without exclude_empty_interface, "" is included
            _, raw_with_empty = db.get_client_route_history(
                group_by="interface",
                exclude_empty_interface=False,
                hours=24,
                now_ts=now,
            )
            self.assertEqual([i["interface_id"] for i in raw_with_empty], ["", "if_eu_1", "if_eu_2"])

            # Filter by interface_ids on HOURLY
            gran_h, h_ifaces = db.get_client_route_history(
                group_by="interface",
                interface_ids=["if_eu_1"],
                client_ids=["c1"],
                exclude_empty_interface=True,
                days=7,
                now_ts=now,
            )
            self.assertEqual(gran_h, "hourly")
            h_5d = [i for i in h_ifaces if i["ts"] == utc_hour_ts(t_5d)]
            self.assertEqual(len(h_5d), 1)
            self.assertEqual(h_5d[0]["interface_id"], "if_eu_1")
            self.assertEqual(h_5d[0]["rx_bytes"], 2_250_000)  # route_yt + route_ai for c1
            self.assertEqual(h_5d[0]["tx_bytes"], 450_000)
            self.assertEqual(h_5d[0]["rx_mbps"], bytes_delta_to_mbps(2_250_000, 3600.0))

            # Filter by interface_ids on DAILY
            gran_d, d_ifaces = db.get_client_route_history(
                group_by="interface",
                interface_ids=["if_eu_1", "if_eu_2"],
                direction_ids=["route_yt"],
                exclude_empty_interface=True,
                days=90,
                now_ts=now,
            )
            self.assertEqual(gran_d, "daily")
            day_45 = utc_day_from_ts(t_45d)
            d_45_by_if = {i["interface_id"]: i for i in d_ifaces if i["day"] == day_45}
            self.assertEqual(set(d_45_by_if.keys()), {"if_eu_1", "if_eu_2"})
            self.assertEqual(d_45_by_if["if_eu_1"]["rx_bytes"], 12_960_000)  # c1 + c2 on route_yt
            self.assertEqual(d_45_by_if["if_eu_2"]["rx_bytes"], 3_000_000)

            # 2) get_client_route_interface_totals
            totals_all_30 = db.get_client_route_interface_totals(
                days=30,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(
                [(r["direction_id"], r["interface_id"]) for r in totals_all_30],
                [("route_ai", "if_eu_1"), ("route_yt", "if_eu_1"), ("route_yt", "if_eu_2")],
            )
            by_di = {(r["direction_id"], r["interface_id"]): r for r in totals_all_30}
            self.assertEqual(by_di[("route_yt", "if_eu_1")]["rx_bytes"], 3_300_000)
            self.assertEqual(by_di[("route_yt", "if_eu_1")]["tx_bytes"], 690_000)
            self.assertEqual(by_di[("route_yt", "if_eu_1")]["total_bytes"], 3_990_000)
            self.assertAlmostEqual(by_di[("route_yt", "if_eu_1")]["max_rx_mbps"], 12.0)
            self.assertEqual(by_di[("route_ai", "if_eu_1")]["rx_bytes"], 600_000)

            # Filter totals by client_ids + direction_ids + 90d window (includes t_45d)
            totals_c2_90 = db.get_client_route_interface_totals(
                client_ids=["c2"],
                direction_ids=["route_yt"],
                days=90,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(len(totals_c2_90), 1)
            self.assertEqual(totals_c2_90[0]["direction_id"], "route_yt")
            self.assertEqual(totals_c2_90[0]["interface_id"], "if_eu_1")
            self.assertEqual(totals_c2_90[0]["rx_bytes"], 5_420_000)  # 200k + 900k + 4320k

            # With exclude_empty_interface=False, direct ("") is returned
            totals_inc_empty = db.get_client_route_interface_totals(
                days=1,
                exclude_empty_interface=False,
                now_ts=now,
            )
            self.assertIn(("direct", ""), {(r["direction_id"], r["interface_id"]) for r in totals_inc_empty})

            # 3) get_direction_interface_history across RAW, HOURLY, DAILY
            with self.assertRaises(ValueError):
                db.get_direction_interface_history(granularity="invalid", now_ts=now)

            # RAW (default exclude_empty_interface=True excludes direct/'')
            g_di_raw, di_raw = db.get_direction_interface_history(
                hours=24,
                now_ts=now,
            )
            self.assertEqual(g_di_raw, "raw")
            self.assertEqual(
                [(r["direction_id"], r["interface_id"]) for r in di_raw],
                [("route_ai", "if_eu_1"), ("route_yt", "if_eu_1"), ("route_yt", "if_eu_2")],
            )
            raw_di_map = {(r["direction_id"], r["interface_id"]): r for r in di_raw}
            yt_if1 = raw_di_map[("route_yt", "if_eu_1")]
            self.assertEqual(yt_if1["ts"], t_raw)
            self.assertEqual(yt_if1["day"], utc_day_from_ts(t_raw))
            self.assertEqual(yt_if1["rx_bytes"], 600_000)  # c1 + c2
            self.assertEqual(yt_if1["tx_bytes"], 150_000)
            self.assertEqual(yt_if1["total_bytes"], 750_000)
            self.assertAlmostEqual(yt_if1["rx_mbps"], 12.0)
            self.assertAlmostEqual(yt_if1["tx_mbps"], 3.0)
            self.assertAlmostEqual(yt_if1["total_mbps"], 15.0)
            self.assertAlmostEqual(yt_if1["max_rx_mbps"], 12.0)
            self.assertAlmostEqual(yt_if1["max_tx_mbps"], 3.0)
            # route_ai on the same if_eu_1 stays separate (no double-counting across tables)
            self.assertEqual(raw_di_map[("route_ai", "if_eu_1")]["rx_bytes"], 150_000)

            # HOURLY with client_ids + direction_ids filter
            g_di_h, di_h = db.get_direction_interface_history(
                client_ids=["c1"],
                direction_ids=["route_yt", "route_ai"],
                days=7,
                now_ts=now,
            )
            self.assertEqual(g_di_h, "hourly")
            h_5d_map = {
                (r["direction_id"], r["interface_id"]): r
                for r in di_h
                if r["ts"] == utc_hour_ts(t_5d)
            }
            self.assertEqual(
                set(h_5d_map.keys()),
                {("route_yt", "if_eu_1"), ("route_yt", "if_eu_2"), ("route_ai", "if_eu_1")},
            )
            self.assertEqual(h_5d_map[("route_yt", "if_eu_1")]["rx_bytes"], 1_800_000)
            self.assertEqual(
                h_5d_map[("route_yt", "if_eu_1")]["rx_mbps"],
                bytes_delta_to_mbps(1_800_000, 3600.0),
            )
            self.assertAlmostEqual(h_5d_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 12.0)

            # DAILY with interface_ids filter & exclude_empty_interface=False check
            g_di_d, di_d = db.get_direction_interface_history(
                interface_ids=["if_eu_1"],
                days=90,
                now_ts=now,
            )
            self.assertEqual(g_di_d, "daily")
            d_45_map = {
                (r["direction_id"], r["interface_id"]): r
                for r in di_d
                if r["day"] == day_45
            }
            self.assertEqual(
                set(d_45_map.keys()),
                {("route_yt", "if_eu_1"), ("route_ai", "if_eu_1")},
            )
            self.assertEqual(d_45_map[("route_yt", "if_eu_1")]["rx_bytes"], 12_960_000)
            self.assertEqual(
                d_45_map[("route_yt", "if_eu_1")]["rx_mbps"],
                bytes_delta_to_mbps(12_960_000, 86400.0),
            )
            self.assertAlmostEqual(d_45_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 30.0)
            self.assertEqual(d_45_map[("route_ai", "if_eu_1")]["rx_bytes"], 2_160_000)

    def test_prune_old_data_client_route_3d_rows(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            old_pt = now - CLIENT_ROUTE_DETAIL_RETENTION_HOURS * 3600 - 10
            keep_pt = now - 600
            old_daily = now - (CLIENT_ROUTE_DAILY_RETENTION_DAYS + 3) * 86400

            db.record_client_route_samples_batch(
                [
                    (old_pt, "c1", "r1", "if_1", 100, 50, 1.0, 0.5),
                    (old_pt, "c1", "r1", "if_2", 200, 60, 2.0, 0.6),
                    (keep_pt, "c1", "r1", "if_1", 300, 70, 3.0, 0.7),
                ],
                write_point=True,
            )
            db.record_client_route_samples_batch(
                [
                    (old_daily, "c1", "r1", "if_1", 400, 80, 4.0, 0.8),
                    (old_daily, "c1", "r1", "if_2", 500, 90, 5.0, 0.9),
                ],
                write_point=False,
            )

            deleted = db.prune_old_data(now_ts=now)
            self.assertEqual(deleted["client_route_points"], 2)
            self.assertEqual(deleted["client_route_hourly"], 2)
            self.assertEqual(deleted["client_route_daily"], 2)

            _, rem = db.get_direction_interface_history(hours=24, now_ts=now)
            self.assertEqual(len(rem), 1)
            self.assertEqual(rem[0]["interface_id"], "if_1")
            self.assertEqual(rem[0]["rx_bytes"], 300)

    def test_system_points_cpu_pct_recording_default_and_clamping(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts

            # Backward-compatible call without cpu_pct defaults to None
            db.record_system_sample(
                now - 300,
                load1=0.25,
                load5=0.20,
                load15=0.15,
                mem_total_kb=2_000_000,
                mem_used_kb=500_000,
                mem_available_kb=1_500_000,
                conntrack_count=100,
                conntrack_max=65536,
            )
            # Normal cpu_pct value
            db.record_system_sample(
                now - 240,
                load1=0.50,
                load5=0.40,
                load15=0.30,
                mem_total_kb=2_000_000,
                mem_used_kb=600_000,
                mem_available_kb=1_400_000,
                conntrack_count=150,
                conntrack_max=65536,
                cpu_pct=37.45,
            )
            # Rounding to 2 decimal places
            db.record_system_sample(
                now - 180,
                load1=0.60,
                load5=0.50,
                load15=0.40,
                mem_total_kb=2_000_000,
                mem_used_kb=700_000,
                mem_available_kb=1_300_000,
                conntrack_count=160,
                conntrack_max=65536,
                cpu_pct=37.456,
            )
            # Out-of-range values clamped to [0.0, 100.0]
            db.record_system_sample(
                now - 120,
                load1=0.10,
                load5=0.10,
                load15=0.10,
                mem_total_kb=2_000_000,
                mem_used_kb=400_000,
                mem_available_kb=1_600_000,
                conntrack_count=50,
                conntrack_max=65536,
                cpu_pct=-12.5,
            )
            db.record_system_sample(
                now - 60,
                load1=4.00,
                load5=3.50,
                load15=2.50,
                mem_total_kb=2_000_000,
                mem_used_kb=1_800_000,
                mem_available_kb=200_000,
                conntrack_count=5000,
                conntrack_max=65536,
                cpu_pct=145.9,
            )

            rows = db.get_system_history(hours=24, now_ts=now)
            self.assertEqual(len(rows), 5)
            self.assertIn("cpu_pct", rows[0])
            self.assertIsNone(rows[0]["cpu_pct"])
            self.assertEqual(rows[1]["cpu_pct"], 37.45)
            self.assertEqual(rows[2]["cpu_pct"], 37.46)
            self.assertEqual(rows[3]["cpu_pct"], 0.0)
            self.assertEqual(rows[4]["cpu_pct"], 100.0)

    def test_migrate_legacy_system_points_adds_cpu_pct_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_system.db"
            legacy_ts = self.base_ts - 600
            new_ts = self.base_ts - 60

            # Build a legacy SQLite DB where system_points has NO cpu_pct column
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE system_points (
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
                    CREATE INDEX idx_system_points_ts
                        ON system_points (ts);
                    """
                )
                conn.execute(
                    """
                    INSERT INTO system_points (
                        ts, load1, load5, load15,
                        mem_total_kb, mem_used_kb, mem_available_kb,
                        conntrack_count, conntrack_max
                    )
                    VALUES (?, 0.75, 0.55, 0.35, 4096000, 1024000, 3072000, 321, 65536)
                    """,
                    (legacy_ts,),
                )
                conn.commit()
            finally:
                conn.close()

            # First open with MetricsDB must add nullable cpu_pct column and preserve legacy row
            with MetricsDB(db_path) as db:
                cols = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(system_points)").fetchall()
                }
                self.assertIn("cpu_pct", cols)

                hist_before = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_before), 1)
                legacy_row = hist_before[0]
                self.assertEqual(legacy_row["ts"], legacy_ts)
                self.assertAlmostEqual(legacy_row["load1"], 0.75)
                self.assertAlmostEqual(legacy_row["load5"], 0.55)
                self.assertAlmostEqual(legacy_row["load15"], 0.35)
                self.assertEqual(legacy_row["mem_total_kb"], 4096000)
                self.assertEqual(legacy_row["mem_used_kb"], 1024000)
                self.assertEqual(legacy_row["mem_available_kb"], 3072000)
                self.assertEqual(legacy_row["conntrack_count"], 321)
                self.assertEqual(legacy_row["conntrack_max"], 65536)
                self.assertIsNone(legacy_row["cpu_pct"])

                # Write new row with cpu_pct=42.5
                db.record_system_sample(
                    new_ts,
                    load1=1.25,
                    load5=1.05,
                    load15=0.85,
                    mem_total_kb=4096000,
                    mem_used_kb=1500000,
                    mem_available_kb=2596000,
                    conntrack_count=450,
                    conntrack_max=65536,
                    cpu_pct=42.5,
                )

                hist_after = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_after), 2)
                self.assertIsNone(hist_after[0]["cpu_pct"])
                self.assertEqual(hist_after[1]["ts"], new_ts)
                self.assertEqual(hist_after[1]["cpu_pct"], 42.5)

            # Re-opening DB and re-running _init_schema() must succeed idempotently
            with MetricsDB(db_path) as db2:
                db2._init_schema()
                hist_reopen = db2.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_reopen), 2)
                self.assertIsNone(hist_reopen[0]["cpu_pct"])
                self.assertEqual(hist_reopen[1]["cpu_pct"], 42.5)

    def test_system_points_network_recording_default_rounding_and_clamping(self) -> None:
        with MetricsDB(":memory:") as db:
            now = self.base_ts

            # 1) Backward-compatible call without network kwargs -> all 4 fields are None
            db.record_system_sample(
                now - 300,
                load1=0.20,
                load5=0.18,
                load15=0.15,
                mem_total_kb=2_000_000,
                mem_used_kb=500_000,
                mem_available_kb=1_500_000,
                conntrack_count=100,
                conntrack_max=65536,
                cpu_pct=12.5,
            )
            # 2) Valid network values with rounding to 4 decimals
            db.record_system_sample(
                now - 240,
                load1=0.50,
                load5=0.40,
                load15=0.30,
                mem_total_kb=2_000_000,
                mem_used_kb=600_000,
                mem_available_kb=1_400_000,
                conntrack_count=200,
                conntrack_max=65536,
                cpu_pct=35.0,
                net_rx_mbps=123.45678,
                net_tx_mbps=45.67891,
                net_rx_bytes_delta=15_000_000,
                net_tx_bytes_delta=5_500_000,
            )
            # 3) Negative values clamped to 0.0 / 0
            db.record_system_sample(
                now - 180,
                load1=0.30,
                load5=0.25,
                load15=0.20,
                mem_total_kb=2_000_000,
                mem_used_kb=550_000,
                mem_available_kb=1_450_000,
                conntrack_count=120,
                conntrack_max=65536,
                net_rx_mbps=-5.25,
                net_tx_mbps=-0.001,
                net_rx_bytes_delta=-100,
                net_tx_bytes_delta=-1,
            )
            # 4) Explicit zero values stay 0.0 / 0 (distinct from None)
            db.record_system_sample(
                now - 120,
                load1=0.15,
                load5=0.12,
                load15=0.10,
                mem_total_kb=2_000_000,
                mem_used_kb=450_000,
                mem_available_kb=1_550_000,
                conntrack_count=90,
                conntrack_max=65536,
                net_rx_mbps=0.0,
                net_tx_mbps=0.0,
                net_rx_bytes_delta=0,
                net_tx_bytes_delta=0,
            )
            # 5) Partial network fields leave omitted ones as None
            db.record_system_sample(
                now - 60,
                load1=0.22,
                load5=0.20,
                load15=0.18,
                mem_total_kb=2_000_000,
                mem_used_kb=520_000,
                mem_available_kb=1_480_000,
                conntrack_count=110,
                conntrack_max=65536,
                net_rx_mbps=10.5,
                net_tx_bytes_delta=4096,
            )

            rows = db.get_system_history(hours=24, now_ts=now)
            self.assertEqual(len(rows), 5)

            # Row 0: defaults -> None
            for key in (
                "net_rx_mbps",
                "net_tx_mbps",
                "net_rx_bytes_delta",
                "net_tx_bytes_delta",
            ):
                self.assertIn(key, rows[0])
                self.assertIsNone(rows[0][key])

            # Row 1: valid values & types
            self.assertIsInstance(rows[1]["net_rx_mbps"], float)
            self.assertIsInstance(rows[1]["net_tx_mbps"], float)
            self.assertIsInstance(rows[1]["net_rx_bytes_delta"], int)
            self.assertIsInstance(rows[1]["net_tx_bytes_delta"], int)
            self.assertEqual(rows[1]["net_rx_mbps"], 123.4568)
            self.assertEqual(rows[1]["net_tx_mbps"], 45.6789)
            self.assertEqual(rows[1]["net_rx_bytes_delta"], 15_000_000)
            self.assertEqual(rows[1]["net_tx_bytes_delta"], 5_500_000)

            # Row 2: negative values clamped to 0.0 / 0
            self.assertIsInstance(rows[2]["net_rx_mbps"], float)
            self.assertIsInstance(rows[2]["net_tx_mbps"], float)
            self.assertIsInstance(rows[2]["net_rx_bytes_delta"], int)
            self.assertIsInstance(rows[2]["net_tx_bytes_delta"], int)
            self.assertEqual(rows[2]["net_rx_mbps"], 0.0)
            self.assertEqual(rows[2]["net_tx_mbps"], 0.0)
            self.assertEqual(rows[2]["net_rx_bytes_delta"], 0)
            self.assertEqual(rows[2]["net_tx_bytes_delta"], 0)

            # Row 3: explicit zeros
            self.assertEqual(rows[3]["net_rx_mbps"], 0.0)
            self.assertEqual(rows[3]["net_tx_mbps"], 0.0)
            self.assertEqual(rows[3]["net_rx_bytes_delta"], 0)
            self.assertEqual(rows[3]["net_tx_bytes_delta"], 0)

            # Row 4: partial fields
            self.assertEqual(rows[4]["net_rx_mbps"], 10.5)
            self.assertIsNone(rows[4]["net_tx_mbps"])
            self.assertIsNone(rows[4]["net_rx_bytes_delta"])
            self.assertEqual(rows[4]["net_tx_bytes_delta"], 4096)

    def test_migrate_legacy_system_points_adds_network_columns_idempotently(self) -> None:
        net_cols = (
            "net_rx_mbps",
            "net_tx_mbps",
            "net_rx_bytes_delta",
            "net_tx_bytes_delta",
        )

        # Case A: legacy DB predating both cpu_pct and net_* columns
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_pre_cpu.db"
            legacy_ts = self.base_ts - 600
            new_ts = self.base_ts - 60

            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE system_points (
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
                    CREATE INDEX idx_system_points_ts
                        ON system_points (ts);
                    """
                )
                conn.execute(
                    """
                    INSERT INTO system_points (
                        ts, load1, load5, load15,
                        mem_total_kb, mem_used_kb, mem_available_kb,
                        conntrack_count, conntrack_max
                    )
                    VALUES (?, 0.40, 0.30, 0.20, 4096000, 1024000, 3072000, 210, 65536)
                    """,
                    (legacy_ts,),
                )
                conn.commit()
            finally:
                conn.close()

            with MetricsDB(db_path) as db:
                cols = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(system_points)").fetchall()
                }
                self.assertIn("cpu_pct", cols)
                for col in net_cols:
                    self.assertIn(col, cols)

                hist_before = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_before), 1)
                self.assertEqual(hist_before[0]["ts"], legacy_ts)
                self.assertIsNone(hist_before[0]["cpu_pct"])
                for col in net_cols:
                    self.assertIsNone(hist_before[0][col])

                db.record_system_sample(
                    new_ts,
                    load1=0.90,
                    load5=0.80,
                    load15=0.70,
                    mem_total_kb=4096000,
                    mem_used_kb=1500000,
                    mem_available_kb=2596000,
                    conntrack_count=350,
                    conntrack_max=65536,
                    cpu_pct=51.25,
                    net_rx_mbps=88.1234,
                    net_tx_mbps=77.5678,
                    net_rx_bytes_delta=11_015_425,
                    net_tx_bytes_delta=9_695_975,
                )

                hist_after = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_after), 2)
                for col in net_cols:
                    self.assertIsNone(hist_after[0][col])
                self.assertEqual(hist_after[1]["cpu_pct"], 51.25)
                self.assertEqual(hist_after[1]["net_rx_mbps"], 88.1234)
                self.assertEqual(hist_after[1]["net_tx_mbps"], 77.5678)
                self.assertEqual(hist_after[1]["net_rx_bytes_delta"], 11_015_425)
                self.assertEqual(hist_after[1]["net_tx_bytes_delta"], 9_695_975)

            with MetricsDB(db_path) as db2:
                db2._init_schema()
                db2._migrate_system_points_network()
                hist_reopen = db2.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_reopen), 2)
                for col in net_cols:
                    self.assertIsNone(hist_reopen[0][col])
                self.assertEqual(hist_reopen[1]["net_rx_mbps"], 88.1234)
                self.assertEqual(hist_reopen[1]["net_tx_bytes_delta"], 9_695_975)

        # Case B: legacy DB with cpu_pct, but without net_* columns
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_with_cpu.db"
            legacy_ts = self.base_ts - 900
            new_ts = self.base_ts - 30

            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE system_points (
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
                        cpu_pct REAL
                    );
                    CREATE INDEX idx_system_points_ts
                        ON system_points (ts);
                    """
                )
                conn.execute(
                    """
                    INSERT INTO system_points (
                        ts, load1, load5, load15,
                        mem_total_kb, mem_used_kb, mem_available_kb,
                        conntrack_count, conntrack_max, cpu_pct
                    )
                    VALUES (?, 0.65, 0.50, 0.40, 8192000, 2048000, 6144000, 512, 131072, 28.75)
                    """,
                    (legacy_ts,),
                )
                conn.commit()
            finally:
                conn.close()

            with MetricsDB(db_path) as db:
                cols = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(system_points)").fetchall()
                }
                for col in net_cols:
                    self.assertIn(col, cols)

                hist_before = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_before), 1)
                self.assertEqual(hist_before[0]["ts"], legacy_ts)
                self.assertEqual(hist_before[0]["cpu_pct"], 28.75)
                self.assertEqual(hist_before[0]["conntrack_count"], 512)
                for col in net_cols:
                    self.assertIsNone(hist_before[0][col])

                db.record_system_sample(
                    new_ts,
                    load1=1.10,
                    load5=0.95,
                    load15=0.80,
                    mem_total_kb=8192000,
                    mem_used_kb=2500000,
                    mem_available_kb=5692000,
                    conntrack_count=640,
                    conntrack_max=131072,
                    cpu_pct=33.5,
                    net_rx_mbps=215.75,
                    net_tx_mbps=210.25,
                    net_rx_bytes_delta=404_531_250,
                    net_tx_bytes_delta=394_218_750,
                )

                hist_after = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_after), 2)
                self.assertEqual(hist_after[0]["cpu_pct"], 28.75)
                for col in net_cols:
                    self.assertIsNone(hist_after[0][col])
                self.assertEqual(hist_after[1]["net_rx_mbps"], 215.75)
                self.assertEqual(hist_after[1]["net_tx_mbps"], 210.25)
                self.assertEqual(hist_after[1]["net_rx_bytes_delta"], 404_531_250)
                self.assertEqual(hist_after[1]["net_tx_bytes_delta"], 394_218_750)

            with MetricsDB(db_path) as db2:
                db2._init_schema()
                db2._migrate_system_points_network()
                hist_reopen = db2.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist_reopen), 2)
                self.assertEqual(hist_reopen[0]["cpu_pct"], 28.75)
                for col in net_cols:
                    self.assertIsNone(hist_reopen[0][col])
                self.assertEqual(hist_reopen[1]["net_rx_mbps"], 215.75)
                self.assertEqual(hist_reopen[1]["net_tx_mbps"], 210.25)

        # Case C: partially migrated DB (only net_rx_mbps already present)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_partial_net.db"
            legacy_ts = self.base_ts - 300

            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE system_points (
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
                        net_rx_mbps REAL
                    );
                    """
                )
                conn.execute(
                    """
                    INSERT INTO system_points (
                        ts, load1, load5, load15,
                        mem_total_kb, mem_used_kb, mem_available_kb,
                        conntrack_count, conntrack_max, cpu_pct, net_rx_mbps
                    )
                    VALUES (?, 0.1, 0.1, 0.1, 1000, 500, 500, 10, 100, 5.0, 12.34)
                    """,
                    (legacy_ts,),
                )
                conn.commit()
            finally:
                conn.close()

            with MetricsDB(db_path) as db:
                hist = db.get_system_history(hours=24, now_ts=self.base_ts)
                self.assertEqual(len(hist), 1)
                self.assertEqual(hist[0]["net_rx_mbps"], 12.34)
                self.assertIsNone(hist[0]["net_tx_mbps"])
                self.assertIsNone(hist[0]["net_rx_bytes_delta"])
                self.assertIsNone(hist[0]["net_tx_bytes_delta"])

    def test_get_totals_by_entity_sliding_hours_and_clamping(self) -> None:
        with MetricsDB(":memory:") as db:
            # 06:00 UTC so that now-12h falls on the previous UTC day while still inside 24h
            now = int(datetime(2026, 6, 15, 6, 0, 0, tzinfo=timezone.utc).timestamp())
            t_30m = now - 30 * 60
            t_3h = now - 3 * 3600
            t_12h = now - 12 * 3600
            t_30h = now - 30 * 3600
            t_too_old = now - (DETAIL_RETENTION_HOURS + 10) * 3600

            # Client samples
            db.record_client_sample(
                t_30m, "cli_1", online=True, handshake_age_sec=5,
                rx_bytes_delta=100, tx_bytes_delta=20,
            )
            db.record_client_sample(
                t_3h, "cli_1", online=True, handshake_age_sec=5,
                rx_bytes_delta=200, tx_bytes_delta=40,
            )
            db.record_client_sample(
                t_3h, "cli_2", online=True, handshake_age_sec=5,
                rx_bytes_delta=50, tx_bytes_delta=10,
            )
            db.record_client_sample(
                t_12h, "cli_1", online=True, handshake_age_sec=5,
                rx_bytes_delta=400, tx_bytes_delta=80,
            )
            db.record_client_sample(
                t_30h, "cli_1", online=True, handshake_age_sec=5,
                rx_bytes_delta=800, tx_bytes_delta=160,
            )
            db.record_client_sample(
                t_too_old, "cli_1", online=True, handshake_age_sec=5,
                rx_bytes_delta=1600, tx_bytes_delta=320,
            )

            # Tunnel samples
            db.record_tunnel_sample(
                t_30m, "if_1", status="ONLINE", handshake_age_sec=5,
                rtt_ms=10.0, packet_loss_pct=0.0, rx_bytes_delta=1000, tx_bytes_delta=100,
            )
            db.record_tunnel_sample(
                t_3h, "if_1", status="ONLINE", handshake_age_sec=5,
                rtt_ms=10.0, packet_loss_pct=0.0, rx_bytes_delta=2000, tx_bytes_delta=200,
            )
            db.record_tunnel_sample(
                t_3h, "if_2", status="ONLINE", handshake_age_sec=5,
                rtt_ms=15.0, packet_loss_pct=0.0, rx_bytes_delta=500, tx_bytes_delta=50,
            )
            db.record_tunnel_sample(
                t_12h, "if_1", status="ONLINE", handshake_age_sec=5,
                rtt_ms=10.0, packet_loss_pct=0.0, rx_bytes_delta=4000, tx_bytes_delta=400,
            )
            db.record_tunnel_sample(
                t_30h, "if_1", status="ONLINE", handshake_age_sec=5,
                rtt_ms=10.0, packet_loss_pct=0.0, rx_bytes_delta=8000, tx_bytes_delta=800,
            )
            db.record_tunnel_sample(
                t_too_old, "if_1", status="ONLINE", handshake_age_sec=5,
                rtt_ms=10.0, packet_loss_pct=0.0, rx_bytes_delta=16000, tx_bytes_delta=1600,
            )

            # Route samples (including a daily-only write_point=False sample)
            db.record_route_sample(t_30m, "route_yt", packets_delta=10, bytes_delta=10_000)
            db.record_route_sample(
                t_30m, "direct", packets_delta=5, bytes_delta=5_000, write_point=False,
            )
            db.record_route_sample(t_3h, "route_yt", packets_delta=20, bytes_delta=20_000)
            db.record_route_sample(t_12h, "route_yt", packets_delta=40, bytes_delta=40_000)
            db.record_route_sample(t_30h, "route_yt", packets_delta=80, bytes_delta=80_000)
            db.record_route_sample(t_too_old, "route_yt", packets_delta=160, bytes_delta=160_000)

            # Invalid entity_type must still raise ValueError with hours set
            with self.assertRaises(ValueError):
                db.get_totals_by_entity("invalid", hours=1, now_ts=now)

            # --- client ---
            c_1h = db.get_totals_by_entity("client", hours=1, now_ts=now)
            self.assertEqual(
                c_1h,
                {"cli_1": {"rx_bytes": 100, "tx_bytes": 20, "total_bytes": 120, "packets": 0}},
            )
            # hours=0 clamps to 1
            self.assertEqual(db.get_totals_by_entity("client", hours=0, now_ts=now), c_1h)

            c_6h = db.get_totals_by_entity("client", hours=6, now_ts=now)
            self.assertEqual(
                c_6h,
                {
                    "cli_1": {"rx_bytes": 300, "tx_bytes": 60, "total_bytes": 360, "packets": 0},
                    "cli_2": {"rx_bytes": 50, "tx_bytes": 10, "total_bytes": 60, "packets": 0},
                },
            )
            # get_client_totals_for_days forwards hours
            self.assertEqual(db.get_client_totals_for_days(hours=6, now_ts=now), c_6h)

            c_24h = db.get_totals_by_entity("client", hours=24, now_ts=now)
            self.assertEqual(
                c_24h,
                {
                    "cli_1": {"rx_bytes": 700, "tx_bytes": 140, "total_bytes": 840, "packets": 0},
                    "cli_2": {"rx_bytes": 50, "tx_bytes": 10, "total_bytes": 60, "packets": 0},
                },
            )

            # hours=9999 clamps to DETAIL_RETENTION_HOURS (includes t_30h, excludes t_too_old)
            c_max = db.get_totals_by_entity("client", hours=9999, now_ts=now)
            self.assertEqual(c_max["cli_1"]["rx_bytes"], 1500)
            self.assertEqual(c_max["cli_1"]["tx_bytes"], 300)
            self.assertEqual(c_max["cli_1"]["total_bytes"], 1800)

            # hours=None preserves daily_traffic behavior (days=1 = today UTC only; days=30 includes t_too_old)
            c_day1 = db.get_totals_by_entity("client", days=1, now_ts=now)
            self.assertEqual(c_day1["cli_1"]["total_bytes"], 360)
            c_day30 = db.get_totals_by_entity("client", days=30, now_ts=now)
            self.assertEqual(c_day30["cli_1"]["total_bytes"], 3720)
            self.assertEqual(db.get_client_totals_for_days(days=30, now_ts=now), c_day30)

            # --- tunnel ---
            t_1h = db.get_totals_by_entity("tunnel", hours=1, now_ts=now)
            self.assertEqual(
                t_1h,
                {"if_1": {"rx_bytes": 1000, "tx_bytes": 100, "total_bytes": 1100, "packets": 0}},
            )
            self.assertEqual(db.get_totals_by_entity("tunnel", hours=0, now_ts=now), t_1h)

            t_6h = db.get_totals_by_entity("tunnel", hours=6, now_ts=now)
            self.assertEqual(
                t_6h,
                {
                    "if_1": {"rx_bytes": 3000, "tx_bytes": 300, "total_bytes": 3300, "packets": 0},
                    "if_2": {"rx_bytes": 500, "tx_bytes": 50, "total_bytes": 550, "packets": 0},
                },
            )

            t_24h = db.get_totals_by_entity("tunnel", hours=24, now_ts=now)
            self.assertEqual(t_24h["if_1"]["total_bytes"], 7700)
            self.assertEqual(t_24h["if_2"]["total_bytes"], 550)

            t_max = db.get_totals_by_entity("tunnel", hours=9999, now_ts=now)
            self.assertEqual(t_max["if_1"]["total_bytes"], 16500)

            t_day30 = db.get_totals_by_entity("tunnel", days=30, now_ts=now)
            self.assertEqual(t_day30["if_1"]["total_bytes"], 34100)

            # --- route ---
            r_1h = db.get_totals_by_entity("route", hours=1, now_ts=now)
            self.assertEqual(
                r_1h,
                {"route_yt": {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 10_000, "packets": 10}},
            )
            self.assertEqual(db.get_totals_by_entity("route", hours=0, now_ts=now), r_1h)

            r_6h = db.get_totals_by_entity("route", hours=6, now_ts=now)
            self.assertEqual(r_6h["route_yt"]["total_bytes"], 30_000)
            self.assertEqual(r_6h["route_yt"]["packets"], 30)

            r_24h = db.get_totals_by_entity("route", hours=24, now_ts=now)
            self.assertEqual(r_24h["route_yt"]["total_bytes"], 70_000)
            self.assertEqual(r_24h["route_yt"]["packets"], 70)

            r_max = db.get_totals_by_entity("route", hours=9999, now_ts=now)
            self.assertEqual(r_max["route_yt"]["total_bytes"], 150_000)
            self.assertEqual(r_max["route_yt"]["packets"], 150)

            # hours=None reads daily_traffic (includes write_point=False "direct" and t_too_old)
            r_day1 = db.get_totals_by_entity("route", days=1, now_ts=now)
            self.assertEqual(r_day1["route_yt"]["total_bytes"], 30_000)
            self.assertEqual(r_day1["direct"], {"rx_bytes": 0, "tx_bytes": 0, "total_bytes": 5_000, "packets": 5})
            r_day30 = db.get_totals_by_entity("route", days=30, now_ts=now)
            self.assertEqual(r_day30["route_yt"]["total_bytes"], 310_000)
            self.assertEqual(r_day30["route_yt"]["packets"], 310)

    def test_get_client_route_totals_sliding_hours_and_hourly_fallback(self) -> None:
        with MetricsDB(":memory:") as db:
            now = int(datetime(2026, 6, 15, 6, 0, 0, tzinfo=timezone.utc).timestamp())
            t_30m = now - 30 * 60
            t_3h = now - 3 * 3600
            t_12h = now - 12 * 3600
            t_30h = now - 30 * 3600
            t_60h = now - 60 * 3600
            t_100h = now - 100 * 3600

            db.record_client_route_samples_batch(
                [
                    (t_30m, "c1", "route_yt", "if_eu_1", 100, 10, 1.5, 0.2),
                    (t_30m, "c2", "route_yt", "if_eu_1", 50, 5, 0.8, 0.1),
                    (t_3h, "c1", "route_yt", "if_eu_1", 200, 20, 4.0, 0.5),
                    (t_12h, "c1", "route_yt", "if_eu_2", 400, 40, 6.0, 0.7),
                    (t_12h, "c1", "direct", "", 300, 30, 2.0, 0.3),
                    (t_30h, "c1", "route_yt", "if_eu_1", 800, 80, 7.5, 0.9),
                ],
                write_point=True,
            )
            # Pre-flush (hourly + daily only) and points older than 48h detail retention
            db.record_client_route_samples_batch(
                [
                    (t_3h, "c1", "route_yt", "if_eu_1", 500, 50, 9.0, 1.2),
                    (t_60h, "c1", "route_yt", "if_eu_1", 1600, 160, 12.0, 2.5),
                    (t_60h, "c2", "route_ai", "if_us_1", 2000, 200, 15.0, 3.0),
                    (t_100h, "c1", "route_yt", "if_eu_1", 3200, 320, 20.0, 4.0),
                ],
                write_point=False,
            )

            # hours=1 and hours=0 (clamped to 1): only t_30m from client_route_points
            h1 = db.get_client_route_totals(hours=1, now_ts=now)
            self.assertEqual(
                h1,
                [
                    {
                        "client_id": "c1",
                        "direction_id": "route_yt",
                        "rx_bytes": 100,
                        "tx_bytes": 10,
                        "total_bytes": 110,
                        "max_rx_mbps": 1.5,
                        "max_tx_mbps": 0.2,
                    },
                    {
                        "client_id": "c2",
                        "direction_id": "route_yt",
                        "rx_bytes": 50,
                        "tx_bytes": 5,
                        "total_bytes": 55,
                        "max_rx_mbps": 0.8,
                        "max_tx_mbps": 0.1,
                    },
                ],
            )
            self.assertEqual(db.get_client_route_totals(hours=0, now_ts=now), h1)

            # hours=6: t_30m + t_3h from client_route_points (excludes write_point=False)
            h6 = db.get_client_route_totals(hours=6, now_ts=now)
            h6_map = {(r["client_id"], r["direction_id"]): r for r in h6}
            self.assertEqual(h6_map[("c1", "route_yt")]["rx_bytes"], 300)
            self.assertEqual(h6_map[("c1", "route_yt")]["tx_bytes"], 30)
            self.assertEqual(h6_map[("c1", "route_yt")]["total_bytes"], 330)
            self.assertAlmostEqual(h6_map[("c1", "route_yt")]["max_rx_mbps"], 4.0)
            self.assertAlmostEqual(h6_map[("c1", "route_yt")]["max_tx_mbps"], 0.5)
            self.assertEqual(h6_map[("c2", "route_yt")]["total_bytes"], 55)

            # client_id filter in raw window
            h6_c1 = db.get_client_route_totals(client_id="c1", hours=6, now_ts=now)
            self.assertEqual([r["client_id"] for r in h6_c1], ["c1"])

            # hours=24: includes t_12h (previous UTC day) but excludes t_30h
            h24 = db.get_client_route_totals(hours=24, now_ts=now)
            h24_map = {(r["client_id"], r["direction_id"]): r for r in h24}
            self.assertEqual(h24_map[("c1", "direct")]["total_bytes"], 330)
            self.assertEqual(h24_map[("c1", "route_yt")]["rx_bytes"], 700)
            self.assertEqual(h24_map[("c1", "route_yt")]["total_bytes"], 770)
            self.assertAlmostEqual(h24_map[("c1", "route_yt")]["max_rx_mbps"], 6.0)
            self.assertEqual(h24_map[("c2", "route_yt")]["total_bytes"], 55)

            # hours=48: still reads client_route_points, now includes t_30h
            h48 = db.get_client_route_totals(hours=48, now_ts=now)
            h48_map = {(r["client_id"], r["direction_id"]): r for r in h48}
            self.assertEqual(h48_map[("c1", "route_yt")]["rx_bytes"], 1500)
            self.assertAlmostEqual(h48_map[("c1", "route_yt")]["max_rx_mbps"], 7.5)

            # hours=72 (> 48h): reads client_route_hourly (includes write_point=False + t_60h, excludes t_100h)
            h72 = db.get_client_route_totals(hours=72, now_ts=now)
            h72_map = {(r["client_id"], r["direction_id"]): r for r in h72}
            self.assertEqual(h72_map[("c1", "route_yt")]["rx_bytes"], 3600)
            self.assertEqual(h72_map[("c1", "route_yt")]["tx_bytes"], 360)
            self.assertEqual(h72_map[("c1", "route_yt")]["total_bytes"], 3960)
            self.assertAlmostEqual(h72_map[("c1", "route_yt")]["max_rx_mbps"], 12.0)
            self.assertAlmostEqual(h72_map[("c1", "route_yt")]["max_tx_mbps"], 2.5)
            self.assertEqual(h72_map[("c1", "direct")]["total_bytes"], 330)
            self.assertEqual(h72_map[("c2", "route_ai")]["total_bytes"], 2200)
            self.assertEqual(h72_map[("c2", "route_yt")]["total_bytes"], 55)

            # client_id filter in hourly window (> 48h)
            h72_c2 = db.get_client_route_totals(client_id="c2", hours=72, now_ts=now)
            self.assertEqual(
                [(r["client_id"], r["direction_id"]) for r in h72_c2],
                [("c2", "route_ai"), ("c2", "route_yt")],
            )

            # hours=None preserves client_route_daily behavior (includes t_100h)
            d30 = db.get_client_route_totals(days=30, now_ts=now)
            d30_map = {(r["client_id"], r["direction_id"]): r for r in d30}
            self.assertEqual(d30_map[("c1", "route_yt")]["rx_bytes"], 6800)
            self.assertEqual(d30_map[("c1", "route_yt")]["total_bytes"], 7480)
            self.assertAlmostEqual(d30_map[("c1", "route_yt")]["max_rx_mbps"], 20.0)

    def test_get_client_route_interface_totals_sliding_hours_and_filters(self) -> None:
        with MetricsDB(":memory:") as db:
            now = int(datetime(2026, 6, 15, 6, 0, 0, tzinfo=timezone.utc).timestamp())
            t_30m = now - 30 * 60
            t_3h = now - 3 * 3600
            t_12h = now - 12 * 3600
            t_30h = now - 30 * 3600
            t_60h = now - 60 * 3600
            t_100h = now - 100 * 3600
            t_too_old = now - (CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24 + 10) * 3600

            db.record_client_route_samples_batch(
                [
                    (t_30m, "c1", "route_yt", "if_eu_1", 100, 10, 1.5, 0.2),
                    (t_30m, "c2", "route_yt", "if_eu_1", 50, 5, 0.8, 0.1),
                    (t_30m, "c1", "direct", "", 25, 5, 0.5, 0.1),
                    (t_3h, "c1", "route_yt", "if_eu_1", 200, 20, 4.0, 0.5),
                    (t_3h, "c1", "route_yt", "if_eu_2", 300, 30, 5.0, 0.6),
                    (t_12h, "c2", "route_ai", "if_eu_1", 400, 40, 6.0, 0.7),
                    (t_30h, "c1", "route_yt", "if_eu_1", 800, 80, 7.0, 0.8),
                ],
                write_point=True,
            )
            db.record_client_route_samples_batch(
                [
                    (t_3h, "c1", "route_yt", "if_eu_1", 500, 50, 9.5, 1.1),
                    (t_60h, "c1", "route_yt", "if_eu_1", 1600, 160, 12.0, 2.0),
                    (t_60h, "c2", "route_ai", "if_us_1", 2000, 200, 14.0, 2.5),
                    (t_100h, "c1", "route_yt", "if_eu_1", 3200, 320, 22.0, 4.5),
                    (t_too_old, "c1", "route_yt", "if_eu_1", 9999, 999, 50.0, 10.0),
                ],
                write_point=False,
            )

            # hours=1 with and without exclude_empty_interface
            h1_all = db.get_client_route_interface_totals(
                hours=1,
                exclude_empty_interface=False,
                now_ts=now,
            )
            self.assertEqual(
                [(r["direction_id"], r["interface_id"]) for r in h1_all],
                [("direct", ""), ("route_yt", "if_eu_1")],
            )
            h1_all_map = {(r["direction_id"], r["interface_id"]): r for r in h1_all}
            self.assertEqual(h1_all_map[("direct", "")]["total_bytes"], 30)
            self.assertEqual(h1_all_map[("route_yt", "if_eu_1")]["rx_bytes"], 150)
            self.assertEqual(h1_all_map[("route_yt", "if_eu_1")]["tx_bytes"], 15)
            self.assertEqual(h1_all_map[("route_yt", "if_eu_1")]["total_bytes"], 165)
            self.assertAlmostEqual(h1_all_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 1.5)

            h1_no_empty = db.get_client_route_interface_totals(
                hours=1,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(
                [(r["direction_id"], r["interface_id"]) for r in h1_no_empty],
                [("route_yt", "if_eu_1")],
            )
            # hours=0 clamps to 1
            self.assertEqual(
                db.get_client_route_interface_totals(
                    hours=0,
                    exclude_empty_interface=True,
                    now_ts=now,
                ),
                h1_no_empty,
            )

            # hours=6: t_30m + t_3h (points only)
            h6 = db.get_client_route_interface_totals(
                hours=6,
                exclude_empty_interface=True,
                now_ts=now,
            )
            h6_map = {(r["direction_id"], r["interface_id"]): r for r in h6}
            self.assertEqual(h6_map[("route_yt", "if_eu_1")]["rx_bytes"], 350)
            self.assertEqual(h6_map[("route_yt", "if_eu_1")]["total_bytes"], 385)
            self.assertAlmostEqual(h6_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 4.0)
            self.assertEqual(h6_map[("route_yt", "if_eu_2")]["rx_bytes"], 300)

            # hours=24 with client_ids / direction_ids / interface_ids filters
            h24 = db.get_client_route_interface_totals(
                hours=24,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(
                [(r["direction_id"], r["interface_id"]) for r in h24],
                [("route_ai", "if_eu_1"), ("route_yt", "if_eu_1"), ("route_yt", "if_eu_2")],
            )
            h24_c2 = db.get_client_route_interface_totals(
                client_ids=["c2"],
                hours=24,
                exclude_empty_interface=True,
                now_ts=now,
            )
            h24_c2_map = {(r["direction_id"], r["interface_id"]): r for r in h24_c2}
            self.assertEqual(h24_c2_map[("route_ai", "if_eu_1")]["rx_bytes"], 400)
            self.assertEqual(h24_c2_map[("route_yt", "if_eu_1")]["rx_bytes"], 50)

            h24_filtered = db.get_client_route_interface_totals(
                client_ids=["c1"],
                direction_ids=["route_yt"],
                interface_ids=["if_eu_2"],
                hours=24,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(len(h24_filtered), 1)
            self.assertEqual(h24_filtered[0]["direction_id"], "route_yt")
            self.assertEqual(h24_filtered[0]["interface_id"], "if_eu_2")
            self.assertEqual(h24_filtered[0]["rx_bytes"], 300)

            # hours=72 (> 48h): reads client_route_hourly (includes write_point=False & t_60h, excludes t_100h)
            h72 = db.get_client_route_interface_totals(
                hours=72,
                exclude_empty_interface=True,
                now_ts=now,
            )
            h72_map = {(r["direction_id"], r["interface_id"]): r for r in h72}
            self.assertEqual(
                set(h72_map.keys()),
                {
                    ("route_ai", "if_eu_1"),
                    ("route_ai", "if_us_1"),
                    ("route_yt", "if_eu_1"),
                    ("route_yt", "if_eu_2"),
                },
            )
            self.assertEqual(h72_map[("route_yt", "if_eu_1")]["rx_bytes"], 3250)
            self.assertEqual(h72_map[("route_yt", "if_eu_1")]["tx_bytes"], 325)
            self.assertEqual(h72_map[("route_yt", "if_eu_1")]["total_bytes"], 3575)
            self.assertAlmostEqual(h72_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 12.0)
            self.assertAlmostEqual(h72_map[("route_yt", "if_eu_1")]["max_tx_mbps"], 2.0)
            self.assertEqual(h72_map[("route_ai", "if_us_1")]["rx_bytes"], 2000)

            # Filters also apply in hourly branch (> 48h)
            h72_filtered = db.get_client_route_interface_totals(
                client_ids=["c2"],
                interface_ids=["if_us_1"],
                hours=72,
                exclude_empty_interface=True,
                now_ts=now,
            )
            self.assertEqual(len(h72_filtered), 1)
            self.assertEqual(h72_filtered[0]["direction_id"], "route_ai")
            self.assertEqual(h72_filtered[0]["interface_id"], "if_us_1")
            self.assertEqual(h72_filtered[0]["rx_bytes"], 2000)

            # Upper clamping at CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24 excludes t_too_old
            h_max = db.get_client_route_interface_totals(
                hours=999999,
                exclude_empty_interface=True,
                now_ts=now,
            )
            h_max_map = {(r["direction_id"], r["interface_id"]): r for r in h_max}
            self.assertEqual(h_max_map[("route_yt", "if_eu_1")]["rx_bytes"], 6450)

            # hours=None preserves client_route_daily behavior
            d30 = db.get_client_route_interface_totals(
                days=30,
                exclude_empty_interface=True,
                now_ts=now,
            )
            d30_map = {(r["direction_id"], r["interface_id"]): r for r in d30}
            self.assertEqual(d30_map[("route_yt", "if_eu_1")]["rx_bytes"], 6450)
            self.assertEqual(d30_map[("route_yt", "if_eu_1")]["total_bytes"], 7095)
            self.assertAlmostEqual(d30_map[("route_yt", "if_eu_1")]["max_rx_mbps"], 22.0)


class SiteUsageMetricsDBTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base_ts = int(datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc).timestamp())

    def test_constants_schema_and_idempotent_reinit(self) -> None:
        self.assertEqual(SITE_USAGE_HOURLY_RETENTION_HOURS, 48)
        self.assertEqual(SITE_USAGE_DAILY_RETENTION_DAYS, 90)
        self.assertEqual(VALID_SITE_USAGE_GRANULARITIES, ("auto", "hourly", "daily"))
        self.assertEqual(
            VALID_SITE_USAGE_SORT_BY,
            ("date", "client", "site", "hits", "bytes", "route", "table", "tunnel"),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "site_usage.db"
            with MetricsDB(db_path) as db:
                tables = {
                    row["name"]
                    for row in db._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertIn("site_usage_hourly", tables)
                self.assertIn("site_usage_daily", tables)

                indexes = {
                    row["name"]
                    for row in db._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index'"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "idx_site_usage_hourly_hour",
                        "idx_site_usage_hourly_client_hour",
                        "idx_site_usage_hourly_site_hour",
                        "idx_site_usage_daily_day",
                        "idx_site_usage_daily_client_day",
                        "idx_site_usage_daily_site_day",
                    }.issubset(indexes)
                )

                written = db.record_site_usage_batch(
                    [
                        {
                            "ts": self.base_ts + 120,
                            "client_id": "cli_1",
                            "site": "Example.COM",
                            "direction_id": "route_eu",
                            "table_id": "tbl_eu",
                            "interface_id": "mynet1",
                            "hits": 3,
                            "rx_bytes": 1000,
                            "tx_bytes": 250,
                        }
                    ]
                )
                self.assertEqual(written, 1)

            # Re-opening DB must be idempotent and preserve site usage data
            with MetricsDB(db_path) as db2:
                counts = db2.get_site_usage_counts()
                self.assertEqual(counts, {"hourly_rows": 1, "daily_rows": 1})
                res = db2.query_site_usage(hours=24, now_ts=self.base_ts + 600)
                self.assertEqual(res["total_count"], 1)
                self.assertEqual(res["items"][0]["site"], "example.com")

    def test_record_site_usage_batch_upsert_validation_and_defaults(self) -> None:
        with MetricsDB(":memory:") as db:
            h0 = utc_hour_ts(self.base_ts)
            h1 = h0 + 3600

            # Empty batch and invalid/zero rows must be skipped
            self.assertEqual(db.record_site_usage_batch([]), 0)
            skipped = db.record_site_usage_batch(
                [
                    {"ts": h0 + 10, "client_id": "", "site": "youtube.com", "hits": 1},
                    {"ts": h0 + 10, "client_id": "   ", "site": "youtube.com", "hits": 1},
                    {"ts": h0 + 10, "client_id": "cli_1", "site": "", "hits": 1},
                    {"ts": h0 + 10, "client_id": "cli_1", "site": "   ", "hits": 1},
                    {
                        "ts": h0 + 10,
                        "client_id": "cli_1",
                        "site": "youtube.com",
                        "hits": 0,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                    },
                    {
                        "ts": h0 + 10,
                        "client_id": "cli_1",
                        "site": "youtube.com",
                        "hits": -2,
                        "rx_bytes": -100,
                        "tx_bytes": -50,
                    },
                ]
            )
            self.assertEqual(skipped, 0)
            self.assertEqual(db.get_site_usage_counts(), {"hourly_rows": 0, "daily_rows": 0})

            # First write (is_ip=1, defaults for direction_id/table_id/interface_id)
            written1 = db.record_site_usage_batch(
                [
                    {
                        "ts": h0 + 300,
                        "client_id": " cli_1 ",
                        "site": "  YouTube.COM  ",
                        "is_ip": 1,
                        "hits": 2,
                        "rx_bytes": 1000,
                        "tx_bytes": 200,
                    },
                    # Hit-only entry (0 bytes, e.g. dropped connection) must be accepted
                    {
                        "ts": h0 + 400,
                        "client_id": "cli_2",
                        "site": "blocked.example",
                        "direction_id": "drop_ads",
                        "interface_id": "__drop__",
                        "hits": 1,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                    },
                ]
            )
            self.assertEqual(written1, 2)

            # Second batch: same PK in same hour with newer last_seen_ts and is_ip=0,
            # plus out-of-order older timestamp to verify MAX(last_seen_ts),
            # plus another hour on the same day to verify daily rollup merges hours.
            written2 = db.record_site_usage_batch(
                [
                    {
                        "ts": h0 + 900,
                        "client_id": "cli_1",
                        "site": "youtube.com",
                        "is_ip": False,
                        "direction_id": "direct",
                        "table_id": "",
                        "interface_id": "",
                        "hits": 3,
                        "rx_bytes": 2500,
                        "tx_bytes": 500,
                    },
                    {
                        "ts": h0 + 100,
                        "client_id": "cli_1",
                        "site": "youtube.com",
                        "is_ip": True,
                        "hits": 1,
                        "rx_bytes": 400,
                        "tx_bytes": 100,
                        "last_seen_ts": h0 + 150,
                    },
                    {
                        "ts": h1 + 50,
                        "client_id": "cli_1",
                        "site": "youtube.com",
                        "is_ip": 0,
                        "hits": 4,
                        "rx_bytes": 1000,
                        "tx_bytes": 500,
                        "total_bytes": 1600,
                    },
                ]
            )
            self.assertEqual(written2, 3)

            # Explicit hour_ts / day override test
            explicit_day = "2026-06-14"
            explicit_hour = h0 - 24 * 3600
            written3 = db.record_site_usage_batch(
                [
                    {
                        "ts": h0 + 10,
                        "hour_ts": explicit_hour,
                        "day": explicit_day,
                        "client_id": "cli_explicit",
                        "site": "explicit.org",
                        "hits": 1,
                        "rx_bytes": 100,
                        "tx_bytes": 50,
                    }
                ]
            )
            self.assertEqual(written3, 1)

            # Verify hourly UPSERT results for h0/cli_1/youtube.com
            res_hourly = db.query_site_usage(
                hours=24,
                client_ids=["cli_1"],
                site_query="youtube.com",
                sort_by="date",
                sort_dir="asc",
                now_ts=h1 + 600,
            )
            self.assertEqual(res_hourly["granularity"], "hourly")
            self.assertEqual(res_hourly["total_count"], 2)
            row_h0, row_h1 = res_hourly["items"]

            self.assertEqual(row_h0["hour_ts"], h0)
            self.assertEqual(row_h0["date"], utc_day_from_ts(h0))
            self.assertEqual(row_h0["hits"], 6)
            self.assertEqual(row_h0["rx_bytes"], 3900)
            self.assertEqual(row_h0["tx_bytes"], 800)
            self.assertEqual(row_h0["total_bytes"], 4700)
            self.assertEqual(row_h0["last_seen_ts"], h0 + 900)
            self.assertIs(row_h0["is_ip"], False)  # MIN(1, 0) -> 0
            self.assertEqual(row_h0["direction_id"], "direct")
            self.assertEqual(row_h0["table_id"], "")
            self.assertEqual(row_h0["interface_id"], "")

            self.assertEqual(row_h1["hour_ts"], h1)
            self.assertEqual(row_h1["hits"], 4)
            self.assertEqual(row_h1["total_bytes"], 1600)

            # Verify daily rollup combined h0 and h1 into a single day row
            res_daily = db.query_site_usage(
                days=7,
                client_ids=["cli_1"],
                site_query="youtube.com",
                now_ts=h1 + 600,
            )
            self.assertEqual(res_daily["granularity"], "daily")
            self.assertEqual(res_daily["total_count"], 1)
            d_row = res_daily["items"][0]
            self.assertEqual(d_row["date"], utc_day_from_ts(h0))
            self.assertIsNone(d_row["hour_ts"])
            self.assertEqual(d_row["hits"], 10)
            self.assertEqual(d_row["rx_bytes"], 4900)
            self.assertEqual(d_row["tx_bytes"], 1300)
            self.assertEqual(d_row["total_bytes"], 6300)
            self.assertEqual(d_row["last_seen_ts"], h1 + 50)
            self.assertIs(d_row["is_ip"], False)

            # Verify explicit hour_ts/day row was stored on explicit_day/explicit_hour
            res_exp = db.query_site_usage(
                days=7,
                client_ids=["cli_explicit"],
                now_ts=h1 + 600,
            )
            self.assertEqual(res_exp["total_count"], 1)
            self.assertEqual(res_exp["items"][0]["date"], explicit_day)
            self.assertEqual(res_exp["items"][0]["last_seen_ts"], h0 + 10)

            res_exp_h = db.query_site_usage(
                hours=48,
                client_ids=["cli_explicit"],
                now_ts=h1 + 600,
            )
            self.assertEqual(res_exp_h["items"][0]["hour_ts"], explicit_hour)

    def test_query_site_usage_granularities_and_windows(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t_1h = now - 3600
            t_10h = now - 10 * 3600
            t_36h = now - 36 * 3600
            t_50h = now - 50 * 3600
            t_10d = now - 10 * 86400
            t_45d = now - 45 * 86400
            t_100d = now - 100 * 86400

            db.record_site_usage_batch(
                [
                    {"ts": t_1h, "client_id": "c1", "site": "s1h.com", "hits": 1, "rx_bytes": 100, "tx_bytes": 10},
                    {"ts": t_10h, "client_id": "c1", "site": "s10h.com", "hits": 1, "rx_bytes": 200, "tx_bytes": 20},
                    {"ts": t_36h, "client_id": "c1", "site": "s36h.com", "hits": 1, "rx_bytes": 300, "tx_bytes": 30},
                    {"ts": t_50h, "client_id": "c1", "site": "s50h.com", "hits": 1, "rx_bytes": 400, "tx_bytes": 40},
                    {"ts": t_10d, "client_id": "c1", "site": "s10d.com", "hits": 1, "rx_bytes": 500, "tx_bytes": 50},
                    {"ts": t_45d, "client_id": "c1", "site": "s45d.com", "hits": 1, "rx_bytes": 600, "tx_bytes": 60},
                    {"ts": t_100d, "client_id": "c1", "site": "s100d.com", "hits": 1, "rx_bytes": 700, "tx_bytes": 70},
                ]
            )

            with self.assertRaises(ValueError):
                db.query_site_usage(granularity="raw", now_ts=now)

            # hours=1 -> auto selects hourly, only t_1h
            r_1h = db.query_site_usage(hours=1, now_ts=now)
            self.assertEqual(r_1h["granularity"], "hourly")
            self.assertEqual({x["site"] for x in r_1h["items"]}, {"s1h.com"})

            # hours=48 -> auto selects hourly, includes t_1h, t_10h, t_36h (excludes t_50h)
            r_48h = db.query_site_usage(hours=48, now_ts=now)
            self.assertEqual(r_48h["granularity"], "hourly")
            self.assertEqual({x["site"] for x in r_48h["items"]}, {"s1h.com", "s10h.com", "s36h.com"})

            # hours=100 -> clamped to 48h, still excludes t_50h
            r_100h = db.query_site_usage(hours=100, now_ts=now)
            self.assertEqual(r_100h["granularity"], "hourly")
            self.assertEqual({x["site"] for x in r_100h["items"]}, {"s1h.com", "s10h.com", "s36h.com"})

            # Forced granularity="daily" with hours=48 -> 2 days (now and yesterday: 2026-06-14, 2026-06-15)
            r_48h_daily = db.query_site_usage(hours=48, granularity="daily", now_ts=now)
            self.assertEqual(r_48h_daily["granularity"], "daily")
            self.assertTrue(all(x["hour_ts"] is None for x in r_48h_daily["items"]))
            # t_1h (Jun 15 11:00), t_10h (Jun 15 02:00), t_36h (Jun 14 00:00) are in [Jun 14, Jun 15]
            # t_50h (Jun 13 10:00) is outside 2 calendar days
            self.assertEqual(
                {x["site"] for x in r_48h_daily["items"]},
                {"s1h.com", "s10h.com", "s36h.com"},
            )

            # Forced granularity="hourly" with days=1 -> 24h window
            r_1d_hourly = db.query_site_usage(days=1, granularity="hourly", now_ts=now)
            self.assertEqual(r_1d_hourly["granularity"], "hourly")
            self.assertEqual({x["site"] for x in r_1d_hourly["items"]}, {"s1h.com", "s10h.com"})

            # Default (hours=None, days=None, granularity="auto") -> daily 7d
            r_default = db.query_site_usage(now_ts=now)
            self.assertEqual(r_default["granularity"], "daily")
            self.assertEqual(
                {x["site"] for x in r_default["items"]},
                {"s1h.com", "s10h.com", "s36h.com", "s50h.com"},
            )

            # days=7 / days=30 / days=90 / days=999 (clamped to 90)
            r_7d = db.query_site_usage(days=7, now_ts=now)
            self.assertEqual(
                {x["site"] for x in r_7d["items"]},
                {"s1h.com", "s10h.com", "s36h.com", "s50h.com"},
            )

            r_30d = db.query_site_usage(days=30, now_ts=now)
            self.assertEqual(
                {x["site"] for x in r_30d["items"]},
                {"s1h.com", "s10h.com", "s36h.com", "s50h.com", "s10d.com"},
            )

            r_90d = db.query_site_usage(days=90, now_ts=now)
            self.assertEqual(
                {x["site"] for x in r_90d["items"]},
                {"s1h.com", "s10h.com", "s36h.com", "s50h.com", "s10d.com", "s45d.com"},
            )

            r_999d = db.query_site_usage(days=999, now_ts=now)
            self.assertEqual(
                {x["site"] for x in r_999d["items"]},
                {"s1h.com", "s10h.com", "s36h.com", "s50h.com", "s10d.com", "s45d.com"},
            )

    def test_query_site_usage_all_filters_and_like_escaping(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t0 = now - 3600

            db.record_site_usage_batch(
                [
                    {
                        "ts": t0,
                        "client_id": "cli_alice",
                        "site": "youtube.com",
                        "is_ip": 0,
                        "direction_id": "route_eu",
                        "table_id": "tbl_eu",
                        "interface_id": "mynet1",
                        "hits": 10,
                        "rx_bytes": 5000,
                        "tx_bytes": 1000,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_bob",
                        "site": "1.1.1.1",
                        "is_ip": 1,
                        "direction_id": "direct",
                        "table_id": "",
                        "interface_id": "",
                        "hits": 2,
                        "rx_bytes": 200,
                        "tx_bytes": 100,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_bob",
                        "site": "ads.bad.com",
                        "is_ip": 0,
                        "direction_id": "route_drop",
                        "table_id": "",
                        "interface_id": "__drop__",
                        "hits": 5,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_charlie",
                        "site": "a_b%100.example.com",
                        "is_ip": 0,
                        "direction_id": "route_us",
                        "table_id": "tbl_us",
                        "interface_id": "mynet2",
                        "hits": 3,
                        "rx_bytes": 900,
                        "tx_bytes": 300,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_charlie",
                        "site": "axb99100.example.com",
                        "is_ip": 0,
                        "direction_id": "route_us",
                        "table_id": "tbl_us",
                        "interface_id": "mynet2",
                        "hits": 4,
                        "rx_bytes": 800,
                        "tx_bytes": 200,
                    },
                ]
            )

            # client_ids filter (multiple)
            r_clients = db.query_site_usage(
                hours=24,
                client_ids=["cli_alice", "cli_bob"],
                now_ts=now,
            )
            self.assertEqual(r_clients["total_count"], 3)
            self.assertEqual({x["client_id"] for x in r_clients["items"]}, {"cli_alice", "cli_bob"})

            # direction_ids filter
            r_dirs = db.query_site_usage(
                hours=24,
                direction_ids=["route_eu", "route_drop"],
                now_ts=now,
            )
            self.assertEqual({x["site"] for x in r_dirs["items"]}, {"youtube.com", "ads.bad.com"})

            # site_query escaping %, _, and \ (must match literal a_b%100, NOT axb99100)
            r_like = db.query_site_usage(hours=24, site_query="A_B%100", now_ts=now)
            self.assertEqual(r_like["total_count"], 1)
            self.assertEqual(r_like["items"][0]["site"], "a_b%100.example.com")

            r_like_backslash = db.query_site_usage(hours=24, site_query="a_b\\", now_ts=now)
            self.assertEqual(r_like_backslash["total_count"], 0)
            self.assertEqual(
                r_like_backslash["summary"],
                {
                    "total_hits": 0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "total_bytes": 0,
                    "unique_sites": 0,
                },
            )
            self.assertEqual(r_like_backslash["items"], [])

            # table_id specific and "__none__"
            r_tbl = db.query_site_usage(hours=24, table_id="tbl_eu", now_ts=now)
            self.assertEqual([x["site"] for x in r_tbl["items"]], ["youtube.com"])

            r_tbl_none = db.query_site_usage(hours=24, table_id="__none__", now_ts=now)
            self.assertEqual({x["site"] for x in r_tbl_none["items"]}, {"1.1.1.1", "ads.bad.com"})

            # interface_id specific, "__direct__", and "__drop__"
            r_iface = db.query_site_usage(hours=24, interface_id="mynet1", now_ts=now)
            self.assertEqual([x["site"] for x in r_iface["items"]], ["youtube.com"])

            r_direct = db.query_site_usage(hours=24, interface_id="__direct__", now_ts=now)
            self.assertEqual([x["site"] for x in r_direct["items"]], ["1.1.1.1"])

            r_drop = db.query_site_usage(hours=24, interface_id="__drop__", now_ts=now)
            self.assertEqual([x["site"] for x in r_drop["items"]], ["ads.bad.com"])

            # hide_ip_only
            r_no_ip = db.query_site_usage(hours=24, hide_ip_only=True, now_ts=now)
            self.assertEqual(r_no_ip["total_count"], 4)
            self.assertNotIn("1.1.1.1", {x["site"] for x in r_no_ip["items"]})
            self.assertTrue(all(x["is_ip"] is False for x in r_no_ip["items"]))

    def test_query_site_usage_multiple_table_and_interface_filters(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            t0 = now - 3600

            db.record_site_usage_batch(
                [
                    {
                        "ts": t0,
                        "client_id": "cli_1",
                        "site": "alpha.example.com",
                        "is_ip": 0,
                        "direction_id": "dir_a",
                        "table_id": "tbl_a",
                        "interface_id": "if_a",
                        "hits": 10,
                        "rx_bytes": 1000,
                        "tx_bytes": 200,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_1",
                        "site": "beta.example.com",
                        "is_ip": 0,
                        "direction_id": "dir_b",
                        "table_id": "tbl_b",
                        "interface_id": "if_b",
                        "hits": 20,
                        "rx_bytes": 2000,
                        "tx_bytes": 400,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_2",
                        "site": "gamma.example.com",
                        "is_ip": 0,
                        "direction_id": "dir_c",
                        "table_id": "tbl_c",
                        "interface_id": "if_c",
                        "hits": 30,
                        "rx_bytes": 3000,
                        "tx_bytes": 600,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_2",
                        "site": "direct.example.com",
                        "is_ip": 0,
                        "direction_id": "dir_direct",
                        "table_id": "",
                        "interface_id": "",
                        "hits": 4,
                        "rx_bytes": 400,
                        "tx_bytes": 100,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_1",
                        "site": "198.51.100.10",
                        "is_ip": 1,
                        "direction_id": "dir_direct",
                        "table_id": "",
                        "interface_id": "",
                        "hits": 5,
                        "rx_bytes": 500,
                        "tx_bytes": 50,
                    },
                    {
                        "ts": t0,
                        "client_id": "cli_2",
                        "site": "blocked.example.com",
                        "is_ip": 0,
                        "direction_id": "dir_drop",
                        "table_id": "",
                        "interface_id": "__drop__",
                        "hits": 7,
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                    },
                ]
            )

            # Multiple table_ids
            r_tbl_multi = db.query_site_usage(
                hours=24,
                table_ids=["tbl_a", "tbl_b"],
                now_ts=now,
            )
            self.assertEqual(r_tbl_multi["total_count"], 2)
            self.assertEqual(
                {x["site"] for x in r_tbl_multi["items"]},
                {"alpha.example.com", "beta.example.com"},
            )
            self.assertEqual(
                r_tbl_multi["summary"],
                {
                    "total_hits": 30,
                    "rx_bytes": 3000,
                    "tx_bytes": 600,
                    "total_bytes": 3600,
                    "unique_sites": 2,
                },
            )

            # table_ids with "__none__" + named table
            r_tbl_none_and_a = db.query_site_usage(
                hours=24,
                table_ids=["__none__", "tbl_a"],
                now_ts=now,
            )
            self.assertEqual(r_tbl_none_and_a["total_count"], 4)
            self.assertEqual(
                {x["site"] for x in r_tbl_none_and_a["items"]},
                {
                    "alpha.example.com",
                    "direct.example.com",
                    "198.51.100.10",
                    "blocked.example.com",
                },
            )
            self.assertEqual(
                r_tbl_none_and_a["summary"],
                {
                    "total_hits": 26,
                    "rx_bytes": 1900,
                    "tx_bytes": 350,
                    "total_bytes": 2250,
                    "unique_sites": 4,
                },
            )

            # Multiple interface_ids
            r_if_multi = db.query_site_usage(
                hours=24,
                interface_ids=["if_a", "if_b"],
                now_ts=now,
            )
            self.assertEqual(r_if_multi["total_count"], 2)
            self.assertEqual(
                {x["site"] for x in r_if_multi["items"]},
                {"alpha.example.com", "beta.example.com"},
            )
            self.assertEqual(
                r_if_multi["summary"],
                {
                    "total_hits": 30,
                    "rx_bytes": 3000,
                    "tx_bytes": 600,
                    "total_bytes": 3600,
                    "unique_sites": 2,
                },
            )

            # interface_ids combining "__direct__" and "__drop__"
            r_if_direct_drop = db.query_site_usage(
                hours=24,
                interface_ids=["__direct__", "__drop__"],
                now_ts=now,
            )
            self.assertEqual(r_if_direct_drop["total_count"], 3)
            self.assertEqual(
                {x["site"] for x in r_if_direct_drop["items"]},
                {"direct.example.com", "198.51.100.10", "blocked.example.com"},
            )
            self.assertEqual(
                r_if_direct_drop["summary"],
                {
                    "total_hits": 16,
                    "rx_bytes": 900,
                    "tx_bytes": 150,
                    "total_bytes": 1050,
                    "unique_sites": 3,
                },
            )

            # interface_ids combining "__direct__" and named tunnel
            r_if_direct_a = db.query_site_usage(
                hours=24,
                interface_ids=["__direct__", "if_a"],
                now_ts=now,
            )
            self.assertEqual(r_if_direct_a["total_count"], 3)
            self.assertEqual(
                {x["site"] for x in r_if_direct_a["items"]},
                {"alpha.example.com", "direct.example.com", "198.51.100.10"},
            )
            self.assertEqual(
                r_if_direct_a["summary"],
                {
                    "total_hits": 19,
                    "rx_bytes": 1900,
                    "tx_bytes": 350,
                    "total_bytes": 2250,
                    "unique_sites": 3,
                },
            )

            # All 4 multi-filters together (without and with hide_ip_only)
            r_all_four = db.query_site_usage(
                hours=24,
                client_ids=["cli_1", "cli_2"],
                direction_ids=["dir_a", "dir_direct", "dir_drop"],
                table_ids=["__none__", "tbl_a"],
                interface_ids=["__direct__", "if_a"],
                hide_ip_only=False,
                now_ts=now,
            )
            self.assertEqual(r_all_four["total_count"], 3)
            self.assertEqual(
                {x["site"] for x in r_all_four["items"]},
                {"alpha.example.com", "direct.example.com", "198.51.100.10"},
            )

            r_all_four_no_ip = db.query_site_usage(
                hours=24,
                client_ids=["cli_1", "cli_2"],
                direction_ids=["dir_a", "dir_direct", "dir_drop"],
                table_ids=["__none__", "tbl_a"],
                interface_ids=["__direct__", "if_a"],
                hide_ip_only=True,
                now_ts=now,
            )
            self.assertEqual(r_all_four_no_ip["total_count"], 2)
            self.assertEqual(
                {x["site"] for x in r_all_four_no_ip["items"]},
                {"alpha.example.com", "direct.example.com"},
            )
            self.assertEqual(
                r_all_four_no_ip["summary"],
                {
                    "total_hits": 14,
                    "rx_bytes": 1400,
                    "tx_bytes": 300,
                    "total_bytes": 1700,
                    "unique_sites": 2,
                },
            )

            r_all_four_single_client = db.query_site_usage(
                hours=24,
                client_ids=["cli_1"],
                direction_ids=["dir_a", "dir_direct"],
                table_ids=["__none__", "tbl_a"],
                interface_ids=["__direct__", "if_a"],
                hide_ip_only=True,
                now_ts=now,
            )
            self.assertEqual(r_all_four_single_client["total_count"], 1)
            self.assertEqual(
                [x["site"] for x in r_all_four_single_client["items"]],
                ["alpha.example.com"],
            )

            # Backward compatibility with single table_id / interface_id
            self.assertEqual(
                {x["site"] for x in db.query_site_usage(hours=24, table_id="__none__", now_ts=now)["items"]},
                {"direct.example.com", "198.51.100.10", "blocked.example.com"},
            )
            self.assertEqual(
                [x["site"] for x in db.query_site_usage(hours=24, table_id="tbl_c", now_ts=now)["items"]],
                ["gamma.example.com"],
            )
            self.assertEqual(
                {x["site"] for x in db.query_site_usage(hours=24, interface_id="__direct__", now_ts=now)["items"]},
                {"direct.example.com", "198.51.100.10"},
            )
            self.assertEqual(
                [x["site"] for x in db.query_site_usage(hours=24, interface_id="__drop__", now_ts=now)["items"]],
                ["blocked.example.com"],
            )
            self.assertEqual(
                [x["site"] for x in db.query_site_usage(hours=24, interface_id="if_c", now_ts=now)["items"]],
                ["gamma.example.com"],
            )

            # Merging and deduplication of single + multiple (with whitespace/empty entries)
            r_tbl_merged = db.query_site_usage(
                hours=24,
                table_id=" __none__ ",
                table_ids=["__none__", " tbl_b ", "", "   ", "tbl_b"],
                now_ts=now,
            )
            self.assertEqual(r_tbl_merged["total_count"], 4)
            self.assertEqual(
                {x["site"] for x in r_tbl_merged["items"]},
                {
                    "beta.example.com",
                    "direct.example.com",
                    "198.51.100.10",
                    "blocked.example.com",
                },
            )

            r_if_merged = db.query_site_usage(
                hours=24,
                interface_id=" __direct__ ",
                interface_ids=["__direct__", " if_c ", "", "   ", "if_c"],
                now_ts=now,
            )
            self.assertEqual(r_if_merged["total_count"], 3)
            self.assertEqual(
                {x["site"] for x in r_if_merged["items"]},
                {"gamma.example.com", "direct.example.com", "198.51.100.10"},
            )

            # Empty / blank-only filter lists do not restrict results
            r_empty_lists = db.query_site_usage(
                hours=24,
                table_ids=["", "   "],
                interface_ids=[],
                now_ts=now,
            )
            self.assertEqual(r_empty_lists["total_count"], 6)

            # Daily granularity respects the same multi-filters
            r_daily = db.query_site_usage(
                days=7,
                table_ids=["__none__", "tbl_a"],
                interface_ids=["__drop__", "if_a"],
                now_ts=now,
            )
            self.assertEqual(r_daily["granularity"], "daily")
            self.assertEqual(r_daily["total_count"], 2)
            self.assertEqual(
                {x["site"] for x in r_daily["items"]},
                {"alpha.example.com", "blocked.example.com"},
            )

    def test_query_site_usage_sorting_pagination_and_summary(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            h_old = now - 2 * 3600
            h_new = now - 3600

            db.record_site_usage_batch(
                [
                    {
                        "ts": h_old,
                        "client_id": "cli_b",
                        "site": "gamma.com",
                        "direction_id": "r_2",
                        "table_id": "t_b",
                        "interface_id": "mynet2",
                        "hits": 5,
                        "rx_bytes": 1000,
                        "tx_bytes": 200,
                    },
                    {
                        "ts": h_new,
                        "client_id": "cli_a",
                        "site": "alpha.com",
                        "direction_id": "r_1",
                        "table_id": "t_a",
                        "interface_id": "mynet1",
                        "hits": 20,
                        "rx_bytes": 300,
                        "tx_bytes": 100,
                    },
                    {
                        "ts": h_new,
                        "client_id": "cli_c",
                        "site": "beta.com",
                        "direction_id": "r_3",
                        "table_id": "t_c",
                        "interface_id": "mynet3",
                        "hits": 2,
                        "rx_bytes": 5000,
                        "tx_bytes": 500,
                    },
                    {
                        # Duplicate site name on another client to verify unique_sites count
                        "ts": h_old,
                        "client_id": "cli_a",
                        "site": "alpha.com",
                        "direction_id": "r_1",
                        "table_id": "t_a",
                        "interface_id": "mynet1",
                        "hits": 8,
                        "rx_bytes": 2000,
                        "tx_bytes": 400,
                    },
                ]
            )

            # Default sort: date DESC, secondary total_bytes DESC
            r_date = db.query_site_usage(hours=24, sort_by="date", sort_dir="desc", now_ts=now)
            self.assertEqual(
                [(x["hour_ts"], x["site"]) for x in r_date["items"]],
                [
                    (h_new, "beta.com"),   # 5500 bytes
                    (h_new, "alpha.com"),  # 400 bytes
                    (h_old, "alpha.com"),  # 2400 bytes
                    (h_old, "gamma.com"),  # 1200 bytes
                ],
            )

            # Sort by every whitelisted column
            r_hits_asc = db.query_site_usage(hours=24, sort_by="hits", sort_dir="asc", now_ts=now)
            self.assertEqual([x["hits"] for x in r_hits_asc["items"]], [2, 5, 8, 20])

            r_bytes_desc = db.query_site_usage(hours=24, sort_by="bytes", sort_dir="desc", now_ts=now)
            self.assertEqual([x["total_bytes"] for x in r_bytes_desc["items"]], [5500, 2400, 1200, 400])

            r_site_asc = db.query_site_usage(hours=24, sort_by="site", sort_dir="asc", now_ts=now)
            self.assertEqual(
                [x["site"] for x in r_site_asc["items"]],
                ["alpha.com", "alpha.com", "beta.com", "gamma.com"],
            )

            r_client_desc = db.query_site_usage(hours=24, sort_by="client", sort_dir="desc", now_ts=now)
            self.assertEqual(
                [x["client_id"] for x in r_client_desc["items"]],
                ["cli_c", "cli_b", "cli_a", "cli_a"],
            )

            r_route_asc = db.query_site_usage(hours=24, sort_by="route", sort_dir="asc", now_ts=now)
            self.assertEqual(
                [x["direction_id"] for x in r_route_asc["items"]],
                ["r_1", "r_1", "r_2", "r_3"],
            )

            r_table_desc = db.query_site_usage(hours=24, sort_by="table", sort_dir="desc", now_ts=now)
            self.assertEqual(
                [x["table_id"] for x in r_table_desc["items"]],
                ["t_c", "t_b", "t_a", "t_a"],
            )

            r_tunnel_asc = db.query_site_usage(hours=24, sort_by="tunnel", sort_dir="asc", now_ts=now)
            self.assertEqual(
                [x["interface_id"] for x in r_tunnel_asc["items"]],
                ["mynet1", "mynet1", "mynet2", "mynet3"],
            )

            # Unknown sort_by / sort_dir fall back safely to date DESC (SQL injection safe)
            r_fallback = db.query_site_usage(
                hours=24,
                sort_by="site; DROP TABLE site_usage_hourly; --",
                sort_dir="SIDEWAYS",
                now_ts=now,
            )
            self.assertEqual(
                [(x["hour_ts"], x["site"]) for x in r_fallback["items"]],
                [(x["hour_ts"], x["site"]) for x in r_date["items"]],
            )

            # Pagination: summary and total_count reflect ALL filtered rows before LIMIT/OFFSET
            expected_summary = {
                "total_hits": 35,
                "rx_bytes": 8300,
                "tx_bytes": 1200,
                "total_bytes": 9500,
                "unique_sites": 3,  # alpha.com, beta.com, gamma.com
            }
            page1 = db.query_site_usage(
                hours=24,
                sort_by="bytes",
                sort_dir="desc",
                limit=2,
                offset=0,
                now_ts=now,
            )
            self.assertEqual(page1["total_count"], 4)
            self.assertEqual(page1["limit"], 2)
            self.assertEqual(page1["offset"], 0)
            self.assertEqual(page1["summary"], expected_summary)
            self.assertEqual([x["total_bytes"] for x in page1["items"]], [5500, 2400])

            page2 = db.query_site_usage(
                hours=24,
                sort_by="bytes",
                sort_dir="desc",
                limit=2,
                offset=2,
                now_ts=now,
            )
            self.assertEqual(page2["total_count"], 4)
            self.assertEqual(page2["summary"], expected_summary)
            self.assertEqual([x["total_bytes"] for x in page2["items"]], [1200, 400])

            # Limit/offset clamping and empty page beyond offset
            page_end = db.query_site_usage(
                hours=24,
                limit=0,
                offset=50,
                now_ts=now,
            )
            self.assertEqual(page_end["limit"], 1)
            self.assertEqual(page_end["offset"], 50)
            self.assertEqual(page_end["total_count"], 4)
            self.assertEqual(page_end["summary"], expected_summary)
            self.assertEqual(page_end["items"], [])

            page_neg = db.query_site_usage(hours=24, limit=999999, offset=-10, now_ts=now)
            self.assertEqual(page_neg["limit"], 10000)
            self.assertEqual(page_neg["offset"], 0)

    def test_prune_old_data_site_usage_48h_and_90d(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)
            h_cutoff = now - SITE_USAGE_HOURLY_RETENTION_HOURS * 3600
            d_keep_ts = now - (SITE_USAGE_DAILY_RETENTION_DAYS - 2) * 86400
            d_old_ts = now - (SITE_USAGE_DAILY_RETENTION_DAYS + 2) * 86400

            db.record_site_usage_batch(
                [
                    # Hourly boundary: h_cutoff - 3600 deleted from hourly, kept in daily
                    {"ts": h_cutoff - 3600, "client_id": "c1", "site": "h_old.com", "hits": 1, "rx_bytes": 100},
                    # Hourly boundary: exact h_cutoff kept in both hourly and daily
                    {"ts": h_cutoff, "client_id": "c1", "site": "h_keep.com", "hits": 1, "rx_bytes": 200},
                    # 88 days ago: deleted from hourly, kept in daily
                    {"ts": d_keep_ts, "client_id": "c1", "site": "d_keep.com", "hits": 1, "rx_bytes": 300},
                    # 92 days ago: deleted from both hourly and daily
                    {"ts": d_old_ts, "client_id": "c1", "site": "d_old.com", "hits": 1, "rx_bytes": 400},
                ]
            )

            self.assertEqual(db.get_site_usage_counts(), {"hourly_rows": 4, "daily_rows": 4})

            deleted = db.prune_old_data(now_ts=now)
            self.assertEqual(deleted["site_usage_hourly"], 3)  # h_old, d_keep, d_old
            self.assertEqual(deleted["site_usage_daily"], 1)   # d_old only
            # Existing keys remain intact
            self.assertIn("daily_traffic", deleted)
            self.assertIn("client_route_daily", deleted)

            self.assertEqual(db.get_site_usage_counts(), {"hourly_rows": 1, "daily_rows": 3})

            rem_hourly = db.query_site_usage(hours=48, now_ts=now)
            self.assertEqual([x["site"] for x in rem_hourly["items"]], ["h_keep.com"])

            rem_daily = db.query_site_usage(days=90, now_ts=now)
            self.assertEqual(
                {x["site"] for x in rem_daily["items"]},
                {"h_old.com", "h_keep.com", "d_keep.com"},
            )

    def test_get_site_usage_counts_and_clear_site_usage_isolated(self) -> None:
        with MetricsDB(":memory:") as db:
            now = utc_hour_ts(self.base_ts)

            # Seed other tables to verify clear_site_usage does not touch them
            db.record_tunnel_sample(
                now,
                "mynet1",
                status="ONLINE",
                handshake_age_sec=5,
                rtt_ms=12.0,
                packet_loss_pct=0.0,
                rx_bytes_delta=1000,
                tx_bytes_delta=500,
            )
            db.record_client_route_sample(
                now,
                "cli_1",
                "route_eu",
                interface_id="mynet1",
                rx_bytes_delta=2000,
                tx_bytes_delta=400,
                rx_mbps=1.0,
                tx_mbps=0.2,
            )

            # Seed site usage across 2 hours on the same day -> 2 hourly rows, 1 daily row
            db.record_site_usage_batch(
                [
                    {"ts": now - 3600, "client_id": "cli_1", "site": "ozon.ru", "hits": 2, "rx_bytes": 500},
                    {"ts": now, "client_id": "cli_1", "site": "ozon.ru", "hits": 3, "rx_bytes": 700},
                ]
            )
            self.assertEqual(db.get_site_usage_counts(), {"hourly_rows": 2, "daily_rows": 1})

            cleared = db.clear_site_usage()
            self.assertEqual(cleared, {"deleted_hourly": 2, "deleted_daily": 1})
            self.assertEqual(db.get_site_usage_counts(), {"hourly_rows": 0, "daily_rows": 0})
            self.assertEqual(db.query_site_usage(hours=24, now_ts=now)["total_count"], 0)
            self.assertEqual(db.query_site_usage(days=7, now_ts=now)["total_count"], 0)

            # Idempotent second clear
            self.assertEqual(db.clear_site_usage(), {"deleted_hourly": 0, "deleted_daily": 0})

            # daily_traffic and client_route_daily must remain untouched
            self.assertEqual(
                db.get_totals_by_entity("tunnel", days=1, now_ts=now)["mynet1"]["total_bytes"],
                1500,
            )
            cr_totals = db.get_client_route_totals(days=1, now_ts=now)
            self.assertEqual(len(cr_totals), 1)
            self.assertEqual(cr_totals[0]["total_bytes"], 2400)


if __name__ == "__main__":
    unittest.main()
