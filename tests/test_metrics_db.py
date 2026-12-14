"""Unit tests for mynet.metrics_db."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from mynet.metrics_db import (
    DAILY_RETENTION_DAYS,
    DETAIL_RETENTION_HOURS,
    INCIDENT_RETENTION_DAYS,
    MetricsDB,
    bytes_delta_to_mbps,
    compute_counter_delta,
    utc_day_from_ts,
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


if __name__ == "__main__":
    unittest.main()
