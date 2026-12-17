"""Unit tests for mynet.healthcheck."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import threading
import time
from typing import Any
import unittest

from mynet.constants import CLIENT_OTHER_ID, MyNetError
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.env import EnvConfig
from mynet.healthcheck import (
    CLIENT_NAME_SYNC_INTERVAL_SECONDS,
    CLIENT_ONLINE_THRESHOLD_SECONDS,
    GRACE_PERIOD_SECONDS,
    HANDSHAKE_TIMEOUT_SECONDS,
    OFFLINE_CONSECUTIVE_PING_FAILURES,
    PING_LOSS_WINDOW_SIZE,
    PRUNE_INTERVAL_SECONDS,
    HealthMonitor,
    PingResult,
    compute_cpu_usage_pct,
    compute_network_used_pct,
    parse_awg_all_dump,
    parse_default_route_iface,
    parse_ping_output,
    parse_proc_loadavg,
    parse_proc_meminfo,
    parse_proc_net_dev,
    parse_proc_stat_cpu,
    read_host_sys_net_sample,
    resolve_network_capacity,
)
from mynet.metrics_db import MetricsDB, bytes_delta_to_mbps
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


BUSYBOX_PING_0_LOSS = """\
PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: seq=0 ttl=57 time=12.100 ms
64 bytes from 1.1.1.1: seq=1 ttl=57 time=15.400 ms
64 bytes from 1.1.1.1: seq=2 ttl=57 time=18.200 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 12.100/15.400/18.200 ms
"""

BUSYBOX_PING_33_LOSS = """\
PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: seq=0 ttl=57 time=12.100 ms
64 bytes from 1.1.1.1: seq=2 ttl=57 time=15.900 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 2 packets received, 33% packet loss
round-trip min/avg/max = 12.100/14.000/15.900 ms
"""

BUSYBOX_PING_100_LOSS = """\
PING 1.1.1.1 (1.1.1.1): 56 data bytes

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 0 packets received, 100% packet loss
"""

IPUTILS_PING_0_LOSS = """\
PING 1.1.1.1 (1.1.1.1) from 10.9.0.2 mynet0: 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.1 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=15.4 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=57 time=18.2 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 12.100/15.400/18.200/2.100 ms
"""

IPUTILS_PING_100_LOSS = """\
PING 1.1.1.1 (1.1.1.1) from 10.9.0.2 mynet0: 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 0 received, +3 errors, 100% packet loss, time 2045ms
"""


class FakeClock:
    """Deterministic controllable clock for HealthMonitor tests."""

    def __init__(self, initial: float) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class FakeApplyEngine:
    """Minimal ApplyEngine double recording apply_routing_only calls."""

    def __init__(
        self,
        *,
        direction_marks: dict[str, int] | None = None,
        client_stats_map: dict[str, str] | None = None,
        interface_stats_map: dict[str, str] | None = None,
        fail_apply: bool = False,
        pre_flush_counters_fn: Any = None,
    ) -> None:
        self.lock = threading.RLock()
        self.direction_marks = dict(direction_marks) if direction_marks else {}
        self.client_stats_map = dict(client_stats_map) if client_stats_map else {}
        self.interface_stats_map = dict(interface_stats_map) if interface_stats_map else {}
        self.fail_apply = fail_apply
        self.pre_flush_counters_fn = pre_flush_counters_fn
        self.calls: list[dict[str, Any]] = []
        self.full_apply_calls: list[dict[str, Any]] = []

    def get_last_apply_result(self) -> dict[str, Any] | None:
        if not self.direction_marks and not self.client_stats_map and not self.interface_stats_map:
            return None
        result: dict[str, Any] = {}
        if self.direction_marks:
            result["direction_marks"] = dict(self.direction_marks)
        if self.client_stats_map:
            result["client_stats_map"] = dict(self.client_stats_map)
        if self.interface_stats_map:
            result["interface_stats_map"] = dict(self.interface_stats_map)
        return result

    def apply(
        self,
        *,
        tunnel_online_map: dict[str, bool] | None = None,
        mynet_docker_ip: str | None = None,
        on_before_iptables_flush: Any = None,
        container_name: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            self.full_apply_calls.append(
                {
                    "tunnel_online_map": dict(tunnel_online_map or {}),
                    "mynet_docker_ip": mynet_docker_ip,
                    "has_callback": on_before_iptables_flush is not None,
                    "container_name": container_name,
                }
            )
            if on_before_iptables_flush is not None and self.pre_flush_counters_fn is not None:
                on_before_iptables_flush(self.pre_flush_counters_fn())
            if self.fail_apply:
                raise RuntimeError("simulated full apply failure")
            return {"ok": True}

    def apply_routing_only(
        self,
        *,
        tunnel_online_map: dict[str, bool] | None = None,
        mynet_docker_ip: str | None = None,
        on_before_iptables_flush: Any = None,
    ) -> dict[str, Any]:
        with self.lock:
            self.calls.append(
                {
                    "tunnel_online_map": dict(tunnel_online_map or {}),
                    "mynet_docker_ip": mynet_docker_ip,
                    "has_callback": on_before_iptables_flush is not None,
                }
            )
            if on_before_iptables_flush is not None and self.pre_flush_counters_fn is not None:
                on_before_iptables_flush(self.pre_flush_counters_fn())
            if self.fail_apply:
                raise RuntimeError("simulated apply failure")
            return {"ok": True}


def _make_mynet_stats_output(
    direction_marks: dict[str, int],
    counters: dict[str, tuple[int, int]],
) -> str:
    lines = [
        "Chain MYNET_STATS (3 references)",
        "    pkts      bytes target     prot opt in     out     source               destination",
    ]
    for direction_id, (pkts, byte_count) in counters.items():
        mark = direction_marks[direction_id]
        lines.append(
            f"{pkts:>8d} {byte_count:>10d}            all  --  *      *       0.0.0.0/0            "
            f"0.0.0.0/0            connmark match  0x{mark:08x}/0xffff0000"
        )
    return "\n".join(lines) + "\n"


def _make_mangle_tree_stats_output(
    direction_marks: dict[str, int],
    client_stats_map: dict[str, str],
    cr_counters: dict[tuple[str, str], tuple[int, int, int, int]],
) -> str:
    """Build two-level MYNET_SCI_*/MYNET_SCO_* iptables -t mangle -L -vnx output.

    Each value in ``cr_counters`` is ``(rx_pkts, rx_bytes, tx_pkts, tx_bytes)``.
    """
    cid_to_idx = {cid: idx for idx, cid in client_stats_map.items()}
    chains: dict[str, list[tuple[str, int, int]]] = {}
    for (cid, did), (rx_p, rx_b, tx_p, tx_b) in cr_counters.items():
        if cid == CLIENT_OTHER_ID:
            in_chain = "MYNET_SCI_OTHER"
            out_chain = "MYNET_SCO_OTHER"
        else:
            idx = cid_to_idx[cid]
            in_chain = f"MYNET_SCI_{idx}"
            out_chain = f"MYNET_SCO_{idx}"
        chains.setdefault(in_chain, []).append((did, rx_p, rx_b))
        chains.setdefault(out_chain, []).append((did, tx_p, tx_b))

    lines: list[str] = []
    for chain_name in sorted(chains):
        lines.append(f"Chain {chain_name} (1 references)")
        lines.append(
            "    pkts      bytes target     prot opt in     out     source               destination"
        )
        for did, pkts, byte_count in chains[chain_name]:
            mark = direction_marks[did]
            lines.append(
                f"{pkts:>8d} {byte_count:>10d} RETURN     all  --  *      *       0.0.0.0/0            "
                f"0.0.0.0/0            connmark match  0x{mark:08x}/0xffff0000"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def _make_mangle_3d_stats_output(
    direction_marks: dict[str, int],
    client_stats_map: dict[str, str],
    iface_fwmarks: dict[str, int],
    cri_counters: dict[tuple[str, str, str], tuple[int, int, int, int]],
) -> str:
    """Build 32-bit MYNET_SCI_*/MYNET_SCO_* iptables -t mangle -L -vnx output.

    Each value in ``cri_counters`` is ``(rx_pkts, rx_bytes, tx_pkts, tx_bytes)``.
    """
    cid_to_idx = {cid: idx for idx, cid in client_stats_map.items()}
    chains: dict[str, list[tuple[str, str, int, int]]] = {}
    for (cid, did, iface_id), (rx_p, rx_b, tx_p, tx_b) in cri_counters.items():
        if cid == CLIENT_OTHER_ID:
            in_chain = "MYNET_SCI_OTHER"
            out_chain = "MYNET_SCO_OTHER"
        else:
            idx = cid_to_idx[cid]
            in_chain = f"MYNET_SCI_{idx}"
            out_chain = f"MYNET_SCO_{idx}"
        chains.setdefault(in_chain, []).append((did, iface_id, rx_p, rx_b))
        chains.setdefault(out_chain, []).append((did, iface_id, tx_p, tx_b))

    lines: list[str] = []
    for chain_name in sorted(chains):
        lines.append(f"Chain {chain_name} (1 references)")
        lines.append(
            "    pkts      bytes target     prot opt in     out     source               destination"
        )
        for did, iface_id, pkts, byte_count in chains[chain_name]:
            dir_mark = direction_marks[did]
            if iface_id:
                full_mark = dir_mark | iface_fwmarks[iface_id]
                mask_str = "0xffffffff"
            else:
                full_mark = dir_mark
                mask_str = "0xffff0000"
            lines.append(
                f"{pkts:>8d} {byte_count:>10d} RETURN     all  --  *      *       0.0.0.0/0            "
                f"0.0.0.0/0            connmark match  0x{full_mark:08x}/{mask_str}"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def _make_store_with_config(tmpdir: str, *, include_disabled: bool = False) -> SettingsStore:
    settings_path = Path(tmpdir) / "settings.json"
    interfaces: list[dict[str, Any]] = [
        {
            "id": "if_eu_1",
            "name": "Сервер EU-1",
            "linux_iface": "mynet0",
            "enabled": True,
            "protocol": "awg2",
            "ping_target": "8.8.8.8",
            "config": {
                "address": "10.9.0.2/32",
                "private_key": "A" * 43 + "=",
                "public_key": "PEER_EU_1_PUBKEY",
                "preshared_key": "",
                "endpoint_host": "203.0.113.10",
                "endpoint_port": 51820,
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": {},
            },
        }
    ]
    if include_disabled:
        interfaces.append(
            {
                "id": "if_us_2",
                "name": "Сервер US-2",
                "linux_iface": "mynet1",
                "enabled": False,
                "protocol": "awg1",
                "ping_target": None,
                "config": {
                    "address": "10.9.1.2/32",
                    "private_key": "B" * 43 + "=",
                    "public_key": "PEER_US_2_PUBKEY",
                    "preshared_key": "",
                    "endpoint_host": "203.0.113.20",
                    "endpoint_port": 51820,
                    "persistent_keepalive": 25,
                    "mtu": 1280,
                    "awg_params": {},
                },
            }
        )

    payload = {
        "schema_version": 1,
        "amnezia": {
            "container_name": "amnezia-awg2",
            "interface": "awg0",
            "gateway_ip": "10.8.1.1",
            "subnet": "10.8.1.0/24",
            "dns_ip": "10.8.1.1",
            "config_dir": "/opt/amnezia/awg",
            "last_sync_at": "2026-06-15T12:00:00Z",
        },
        "clients": [
            {
                "id": "cli_phone",
                "public_key": "CLIENT_PHONE_PUBKEY",
                "name": "Смартфон",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_laptop",
                "public_key": "CLIENT_LAPTOP_PUBKEY",
                "name": "Ноутбук",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
            },
        ],
        "interfaces": interfaces,
        "tables": [
            {
                "id": "tbl_main",
                "name": "Основной пул",
                "interface_ids": ["if_eu_1"],
            }
        ],
        "ipsets": [],
        "routes": [
            {
                "id": "route_main",
                "name": "Весь трафик",
                "priority": 10.0,
                "enabled": True,
                "client_ids": [],
                "ipset_ids": [],
                "action": "table",
                "table_id": "tbl_main",
            }
        ],
    }
    settings_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return SettingsStore(settings_path)


def _create_fake_proc(tmpdir: str, *, loadavg: str, meminfo: str) -> Path:
    proc_dir = Path(tmpdir) / "proc"
    proc_dir.mkdir(parents=True, exist_ok=True)
    (proc_dir / "loadavg").write_text(loadavg, encoding="utf-8")
    (proc_dir / "meminfo").write_text(meminfo, encoding="utf-8")
    return proc_dir


def _create_fake_sys_net_iface(
    sys_net_root: Path,
    name: str,
    *,
    rx_bytes: int,
    tx_bytes: int,
    operstate: str | None = "up",
    speed: str | int | None = None,
    has_device: bool = False,
) -> Path:
    iface_dir = sys_net_root / name
    stats_dir = iface_dir / "statistics"
    stats_dir.mkdir(parents=True, exist_ok=True)
    (stats_dir / "rx_bytes").write_text(f"{rx_bytes}\n", encoding="utf-8")
    (stats_dir / "tx_bytes").write_text(f"{tx_bytes}\n", encoding="utf-8")
    if operstate is not None:
        (iface_dir / "operstate").write_text(f"{operstate}\n", encoding="utf-8")
    if speed is not None:
        (iface_dir / "speed").write_text(f"{speed}\n", encoding="utf-8")
    if has_device:
        (iface_dir / "device").mkdir(exist_ok=True)
    return iface_dir


class PureParsersTests(unittest.TestCase):
    def test_parse_awg_all_dump_multiple_interfaces_and_edge_cases(self) -> None:
        raw = "\n".join(
            [
                "awg0\tPRIV_AWG0\tPUB_AWG0\t51820\toff",
                "awg0\tCLI_PUB_1\t(none)\t198.51.100.5:41234\t10.8.1.2/32\t1700000100\t12000\t34000\toff",
                "awg0\tCLI_PUB_2\tPSK_VAL\t(none)\t10.8.1.3/32\t0\t0\t0\t(none)",
                "mynet0\tPRIV_M0\tPUB_M0\t0\toff",
                "mynet0\tUPSTREAM_PUB_0\t(none)\t203.0.113.10:51820\t0.0.0.0/0\t1700000150\t500000\t250000\t25",
                "mynet1\tPRIV_M1\tPUB_M1\t0\toff",
                "malformed\tline\tonly\t4cols",
            ]
        )
        parsed = parse_awg_all_dump(raw)
        self.assertEqual(set(parsed.keys()), {"awg0", "mynet0", "mynet1"})
        self.assertEqual(len(parsed["awg0"]), 2)
        self.assertEqual(len(parsed["mynet0"]), 1)
        self.assertEqual(parsed["mynet1"], [])

        cli1 = parsed["awg0"][0]
        self.assertEqual(cli1["iface"], "awg0")
        self.assertEqual(cli1["public_key"], "CLI_PUB_1")
        self.assertIsNone(cli1["preshared_key"])
        self.assertEqual(cli1["endpoint"], "198.51.100.5:41234")
        self.assertEqual(cli1["allowed_ips"], "10.8.1.2/32")
        self.assertEqual(cli1["latest_handshake"], 1700000100)
        self.assertEqual(cli1["rx_bytes"], 12000)
        self.assertEqual(cli1["tx_bytes"], 34000)
        self.assertEqual(cli1["persistent_keepalive"], 0)

        cli2 = parsed["awg0"][1]
        self.assertEqual(cli2["preshared_key"], "PSK_VAL")
        self.assertIsNone(cli2["endpoint"])
        self.assertEqual(cli2["latest_handshake"], 0)
        self.assertEqual(cli2["persistent_keepalive"], 0)

        up0 = parsed["mynet0"][0]
        self.assertEqual(up0["public_key"], "UPSTREAM_PUB_0")
        self.assertEqual(up0["rx_bytes"], 500000)
        self.assertEqual(up0["tx_bytes"], 250000)
        self.assertEqual(up0["persistent_keepalive"], 25)

        self.assertEqual(parse_awg_all_dump(""), {})

    def test_parse_ping_output_busybox_and_iputils(self) -> None:
        res_bb_ok = parse_ping_output(BUSYBOX_PING_0_LOSS, returncode=0)
        self.assertEqual(
            res_bb_ok,
            PingResult(
                transmitted=3,
                received=3,
                packet_loss_pct=0.0,
                avg_rtt_ms=15.4,
                ok=True,
            ),
        )

        res_bb_partial = parse_ping_output(BUSYBOX_PING_33_LOSS, returncode=0)
        self.assertEqual(res_bb_partial.transmitted, 3)
        self.assertEqual(res_bb_partial.received, 2)
        self.assertEqual(res_bb_partial.packet_loss_pct, 33.0)
        self.assertEqual(res_bb_partial.avg_rtt_ms, 14.0)
        self.assertTrue(res_bb_partial.ok)

        res_bb_loss = parse_ping_output(BUSYBOX_PING_100_LOSS, returncode=1)
        self.assertEqual(
            res_bb_loss,
            PingResult(
                transmitted=3,
                received=0,
                packet_loss_pct=100.0,
                avg_rtt_ms=None,
                ok=False,
            ),
        )

        res_ip_ok = parse_ping_output(IPUTILS_PING_0_LOSS, returncode=0)
        self.assertEqual(
            res_ip_ok,
            PingResult(
                transmitted=3,
                received=3,
                packet_loss_pct=0.0,
                avg_rtt_ms=15.4,
                ok=True,
            ),
        )

        res_ip_loss = parse_ping_output(IPUTILS_PING_100_LOSS, returncode=1)
        self.assertEqual(
            res_ip_loss,
            PingResult(
                transmitted=3,
                received=0,
                packet_loss_pct=100.0,
                avg_rtt_ms=None,
                ok=False,
            ),
        )

        res_err = parse_ping_output("", stderr="ping: bad address 'invalid'", returncode=1)
        self.assertEqual(
            res_err,
            PingResult(
                transmitted=0,
                received=0,
                packet_loss_pct=100.0,
                avg_rtt_ms=None,
                ok=False,
            ),
        )

    def test_parse_proc_loadavg_and_meminfo(self) -> None:
        self.assertEqual(
            parse_proc_loadavg("0.15 0.42 1.08 2/194 9876\n"),
            (0.15, 0.42, 1.08),
        )
        with self.assertRaises(ValueError):
            parse_proc_loadavg("")
        with self.assertRaises(ValueError):
            parse_proc_loadavg("0.15 only_two")

        mem_with_avail = parse_proc_meminfo(
            "MemTotal:        2048000 kB\n"
            "MemFree:          300000 kB\n"
            "MemAvailable:    1248000 kB\n"
            "Buffers:          100000 kB\n"
            "Cached:           500000 kB\n"
        )
        self.assertEqual(
            mem_with_avail,
            {
                "mem_total_kb": 2048000,
                "mem_used_kb": 800000,
                "mem_available_kb": 1248000,
            },
        )

        mem_fallback = parse_proc_meminfo(
            "MemTotal:        1000000 kB\n"
            "MemFree:          200000 kB\n"
            "Buffers:          100000 kB\n"
            "Cached:           250000 kB\n"
        )
        self.assertEqual(
            mem_fallback,
            {
                "mem_total_kb": 1000000,
                "mem_used_kb": 450000,
                "mem_available_kb": 550000,
            },
        )

        with self.assertRaises(ValueError):
            parse_proc_meminfo("MemFree: 1000 kB\n")

    def test_parse_proc_stat_cpu(self) -> None:
        # 10 fields: user nice system idle iowait irq softirq steal guest guest_nice
        # total_ticks must sum only first 8 fields (guest=500, guest_nice=100 not double-counted)
        # idle_ticks = idle(4000) + iowait(250) = 4250
        raw_multicore = (
            "cpu  1000 100 500 4000 250 50 100 0 500 100\n"
            "cpu0 500 50 250 2000 125 25 50 0 250 50\n"
            "cpu1 500 50 250 2000 125 25 50 0 250 50\n"
            "intr 12345 0 0\n"
            "ctxt 67890\n"
        )
        total, idle, cores = parse_proc_stat_cpu(raw_multicore)
        self.assertEqual(total, 1000 + 100 + 500 + 4000 + 250 + 50 + 100 + 0)
        self.assertEqual(idle, 4000 + 250)
        self.assertEqual(cores, 2)

        # Minimal 4 fields without iowait and without per-core lines -> cores is None
        total_min, idle_min, cores_min = parse_proc_stat_cpu("cpu  10 20 30 40\n")
        self.assertEqual(total_min, 100)
        self.assertEqual(idle_min, 40)
        self.assertIsNone(cores_min)

        for bad_raw in (
            "",
            "intr 123 456\n",
            "cpu0 10 20 30 40\n",
            "cpu 10 20 30\n",
            "cpu 10 20 abc 40\n",
            "cpu 10 -1 30 40\n",
        ):
            with self.subTest(bad_raw=bad_raw):
                with self.assertRaises(ValueError):
                    parse_proc_stat_cpu(bad_raw)

    def test_compute_cpu_usage_pct(self) -> None:
        self.assertIsNone(compute_cpu_usage_pct(None, (1000, 800)))
        # 25% busy: total_delta=400, idle_delta=300 -> busy=100
        self.assertEqual(compute_cpu_usage_pct((1000, 800), (1400, 1100)), 25.0)
        # 0% busy: total_delta=400, idle_delta=400 -> busy=0
        self.assertEqual(compute_cpu_usage_pct((1000, 800), (1400, 1200)), 0.0)
        # 100% busy: total_delta=400, idle_delta=0 -> busy=400
        self.assertEqual(compute_cpu_usage_pct((1000, 800), (1400, 800)), 100.0)
        # Counter stall or rollback -> None
        self.assertIsNone(compute_cpu_usage_pct((1000, 800), (1000, 800)))
        self.assertIsNone(compute_cpu_usage_pct((1000, 800), (900, 700)))
        # Clamping edge cases: negative idle_delta -> 100.0; idle_delta > total_delta -> 0.0
        self.assertEqual(compute_cpu_usage_pct((1000, 800), (1100, 750)), 100.0)
        self.assertEqual(compute_cpu_usage_pct((1000, 800), (1100, 950)), 0.0)

    def test_parse_proc_net_dev(self) -> None:
        raw = (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo:   12345     100    0    0    0     0          0         0    12345     100    0    0    0     0       0          0\n"
            "  eth0: 1000000    1000    0    0    0     0          0         0  2500000    2000    0    0    0     0       0          0\n"
            "  eth1:1234567890123 9999 0 0 0 0 0 0 9876543210987 8888 0 0 0 0 0 0\n"
            "broken_no_colon 100 200\n"
            "  bad1: 100 200 300\n"
            "  bad2: abc 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n"
            "  neg0: -10 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n"
        )
        parsed = parse_proc_net_dev(raw)
        self.assertEqual(
            parsed,
            {
                "lo": (12345, 12345),
                "eth0": (1000000, 2500000),
                "eth1": (1234567890123, 9876543210987),
            },
        )
        self.assertEqual(parse_proc_net_dev(""), {})

    def test_parse_default_route_iface(self) -> None:
        self.assertEqual(
            parse_default_route_iface("default via 172.29.172.1 dev eth1\n"),
            "eth1",
        )
        self.assertEqual(
            parse_default_route_iface("default via 10.0.0.1 dev ens3 proto dhcp metric 100\n"),
            "ens3",
        )
        self.assertEqual(
            parse_default_route_iface("default dev venet0 scope link\n"),
            "venet0",
        )
        self.assertIsNone(parse_default_route_iface(""))
        self.assertIsNone(parse_default_route_iface("default via 172.29.172.1 dev\n"))
        self.assertIsNone(parse_default_route_iface("10.8.1.0/24 proto kernel\n"))

    def test_read_host_sys_net_sample_selection_and_speed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(read_host_sys_net_sample(root / "does-not-exist"))

            # Case 1: Physical/virtio eth0 (has device + up) beats lo/docker0/amn0/veth and down eth1
            sys_net = root / "sys_net_phys"
            _create_fake_sys_net_iface(sys_net, "lo", rx_bytes=999_999_999, tx_bytes=999_999_999, operstate="unknown", has_device=True)
            _create_fake_sys_net_iface(sys_net, "docker0", rx_bytes=500_000_000, tx_bytes=500_000_000, operstate="up", speed=10000)
            _create_fake_sys_net_iface(sys_net, "amn0", rx_bytes=400_000_000, tx_bytes=400_000_000, operstate="up")
            _create_fake_sys_net_iface(sys_net, "veth9ab1", rx_bytes=300_000_000, tx_bytes=300_000_000, operstate="up", speed=10000)
            _create_fake_sys_net_iface(sys_net, "eth1", rx_bytes=900_000_000, tx_bytes=900_000_000, operstate="down", speed=1000, has_device=True)
            _create_fake_sys_net_iface(sys_net, "eth0", rx_bytes=12_000, tx_bytes=8_000, operstate="up", speed=1000, has_device=True)

            sample = read_host_sys_net_sample(sys_net)
            self.assertEqual(
                sample,
                {
                    "iface": "eth0",
                    "source": "host",
                    "rx_bytes": 12_000,
                    "tx_bytes": 8_000,
                    "link_speed_mbps": 1000.0,
                },
            )

            # Speed edge cases: -1, 0, 4294967295 (0xFFFFFFFF) -> link_speed_mbps is None
            for bad_speed in ("-1", "0", "4294967295", "unknown"):
                with self.subTest(bad_speed=bad_speed):
                    (sys_net / "eth0" / "speed").write_text(f"{bad_speed}\n", encoding="utf-8")
                    s_bad = read_host_sys_net_sample(sys_net)
                    assert s_bad is not None
                    self.assertIsNone(s_bad["link_speed_mbps"])

            # Tie-breaker among two UP physical NICs: max traffic, then lexicographic min name
            _create_fake_sys_net_iface(sys_net, "eth2", rx_bytes=12_000, tx_bytes=8_000, operstate="up", speed=2500, has_device=True)
            sample_tie = read_host_sys_net_sample(sys_net)
            assert sample_tie is not None
            self.assertEqual(sample_tie["iface"], "eth0")

            (sys_net / "eth2" / "statistics" / "rx_bytes").write_text("50000\n", encoding="utf-8")
            sample_max = read_host_sys_net_sample(sys_net)
            assert sample_max is not None
            self.assertEqual(sample_max["iface"], "eth2")
            self.assertEqual(sample_max["link_speed_mbps"], 2500.0)

            # Case 2: OpenVZ / container host without `device` -> fallback to venet0 excluding virtual prefixes
            sys_net_ovz = root / "sys_net_ovz"
            for excluded in (
                "lo",
                "docker0",
                "br-abc123",
                "veth1234",
                "amn0",
                "wg0",
                "awg0",
                "mynet0",
                "tun0",
                "tap0",
                "virbr0",
                "cni0",
                "flannel.1",
                "tailscale0",
                "zt12345",
            ):
                _create_fake_sys_net_iface(
                    sys_net_ovz,
                    excluded,
                    rx_bytes=99_999_999,
                    tx_bytes=99_999_999,
                    operstate="up",
                )
            # Only excluded interfaces -> None
            self.assertIsNone(read_host_sys_net_sample(sys_net_ovz))

            # Add venet0 without `device` and operstate=unknown -> selected
            _create_fake_sys_net_iface(
                sys_net_ovz,
                "venet0",
                rx_bytes=40_000,
                tx_bytes=60_000,
                operstate="unknown",
                speed="-1",
            )
            ovz_sample = read_host_sys_net_sample(sys_net_ovz)
            self.assertEqual(
                ovz_sample,
                {
                    "iface": "venet0",
                    "source": "host",
                    "rx_bytes": 40_000,
                    "tx_bytes": 60_000,
                    "link_speed_mbps": None,
                },
            )

    def test_resolve_network_capacity_and_compute_used_pct(self) -> None:
        # Priority: manual -> env -> detected -> unknown
        self.assertEqual(resolve_network_capacity(500, 200, 1000), (500.0, "manual"))
        self.assertEqual(resolve_network_capacity(None, 200, 1000), (200.0, "env"))
        self.assertEqual(resolve_network_capacity(None, None, 1000), (1000.0, "detected"))
        self.assertEqual(resolve_network_capacity(None, None, None), (None, "unknown"))
        self.assertEqual(resolve_network_capacity(0, -5, 250.555), (250.56, "detected"))
        self.assertEqual(resolve_network_capacity(0, 0, -1), (None, "unknown"))

        # Full-Duplex formula: max(rx, tx) / capacity * 100
        self.assertEqual(compute_network_used_pct(50.0, 48.0, 100.0), 50.0)
        self.assertEqual(compute_network_used_pct(15.0, 62.5, 100.0), 62.5)
        self.assertEqual(compute_network_used_pct(120.0, 10.0, 100.0), 120.0)
        self.assertEqual(compute_network_used_pct(0.0, 0.0, 100.0), 0.0)
        self.assertEqual(compute_network_used_pct(25.0, None, 100.0), 25.0)
        self.assertIsNone(compute_network_used_pct(None, None, 100.0))
        self.assertIsNone(compute_network_used_pct(50.0, 50.0, None))
        self.assertIsNone(compute_network_used_pct(50.0, 50.0, 0.0))
        self.assertIsNone(compute_network_used_pct(50.0, 50.0, -10.0))


class HealthMonitorStateMachineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.base_ts = float(
            int(datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc).timestamp())
        )
        self.clock = FakeClock(self.base_ts)
        self.store = _make_store_with_config(self.tmpdir.name, include_disabled=True)
        self.db = MetricsDB(":memory:")
        self.proc_dir = _create_fake_proc(
            self.tmpdir.name,
            loadavg="0.25 0.50 0.75 1/120 1234\n",
            meminfo=(
                "MemTotal:        4096000 kB\n"
                "MemAvailable:    2048000 kB\n"
            ),
        )
        self.direction_marks = allocate_direction_marks(
            self.store.get_snapshot()["routes"]
        )
        self.apply_engine = FakeApplyEngine(direction_marks=self.direction_marks)

        # Mutable mock state inspected by command runner
        self.mock_awg_handshake = int(self.base_ts)
        self.mock_awg_rx = 100_000
        self.mock_awg_tx = 50_000
        self.mock_client_phone_rx = 200_000
        self.mock_client_phone_tx = 100_000
        self.mock_ping_stdout = BUSYBOX_PING_0_LOSS
        self.mock_ping_rc = 0
        self.mock_stats: dict[str, tuple[int, int]] = {
            "route_main": (10, 10_000),
            "direct": (5, 5_000),
            "local": (2, 2_000),
        }
        self.mock_mangle_stdout: str | None = None
        self.mock_awg_client_rows: list[tuple[str, str, int, int, int]] | None = None
        self.mock_conntrack_stdout = "412\n65536\n"
        self.executed_cmds: list[list[str]] = []

        def runner(cmd: list[str], timeout: float = 15.0, **kwargs: Any) -> CommandResult:
            self.executed_cmds.append(list(cmd))
            # docker exec <container> <args...>
            if len(cmd) >= 4 and cmd[0] == "docker" and cmd[1] == "exec":
                args = cmd[3:]
                if args[:4] == ["awg", "show", "all", "dump"]:
                    lines = ["awg0\tPRIV_A\tPUB_A\t51820\toff"]
                    if self.mock_awg_client_rows is not None:
                        for pub, allowed, hs, rx_b, tx_b in self.mock_awg_client_rows:
                            lines.append(
                                f"awg0\t{pub}\t(none)\t198.51.100.1:1234\t{allowed}\t{hs}\t{rx_b}\t{tx_b}\toff"
                            )
                    else:
                        lines.extend(
                            [
                                f"awg0\tCLIENT_PHONE_PUBKEY\t(none)\t198.51.100.1:1234\t10.8.1.2/32\t{int(self.clock.now) - 10}\t{self.mock_client_phone_rx}\t{self.mock_client_phone_tx}\toff",
                                f"awg0\tCLIENT_LAPTOP_PUBKEY\t(none)\t198.51.100.2:1234\t10.8.1.3/32\t{int(self.clock.now) - 300}\t50000\t25000\toff",
                            ]
                        )
                    lines.extend(
                        [
                            "mynet0\tPRIV_0\tPUB_0\t0\toff",
                            f"mynet0\tPEER_EU_1_PUBKEY\t(none)\t203.0.113.10:51820\t0.0.0.0/0\t{self.mock_awg_handshake}\t{self.mock_awg_rx}\t{self.mock_awg_tx}\t25",
                        ]
                    )
                    return CommandResult(0, "\n".join(lines) + "\n", "")
                if args == ["awg", "show", "awg0", "dump"]:
                    return CommandResult(
                        0,
                        "PRIV_A\tPUB_A\t51820\toff\n"
                        f"CLIENT_PHONE_PUBKEY\t(none)\t198.51.100.1:1234\t10.8.1.2/32\t{int(self.clock.now) - 10}\t{self.mock_client_phone_rx}\t{self.mock_client_phone_tx}\toff\n"
                        f"CLIENT_LAPTOP_PUBKEY\t(none)\t198.51.100.2:1234\t10.8.1.3/32\t{int(self.clock.now) - 300}\t50000\t25000\toff\n",
                        "",
                    )
                if args[:1] == ["cat"] and len(args) >= 2 and args[1].endswith("/clientsTable"):
                    return CommandResult(
                        0,
                        json.dumps(
                            [
                                {"clientId": "CLIENT_PHONE_PUBKEY", "userData": {"clientName": "Смартфон"}},
                                {"clientId": "CLIENT_LAPTOP_PUBKEY", "userData": {"clientName": "Ноутбук"}},
                            ]
                        ),
                        "",
                    )
                if args[0] == "ping":
                    return CommandResult(self.mock_ping_rc, self.mock_ping_stdout, "")
                if args[0] == "iptables" and "-L" in args and "mangle" in args:
                    if self.mock_mangle_stdout is not None:
                        return CommandResult(0, self.mock_mangle_stdout, "")
                    return CommandResult(
                        0,
                        _make_mynet_stats_output(self.direction_marks, self.mock_stats),
                        "",
                    )
                if args[0] == "sh" and "nf_conntrack_count" in args[-1]:
                    return CommandResult(0, self.mock_conntrack_stdout, "")
            return CommandResult(0, "", "")

        self.docker = AmneziaDockerClient(runner=runner)
        self.monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(healthcheck_interval=15, healthcheck_ping_target="1.1.1.1"),
            rules_executor=NetRulesExecutor(self.docker),
            proc_root=self.proc_dir,
            time_fn=self.clock,
        )

    def tearDown(self) -> None:
        self.monitor.stop()
        self.db.close()
        self.tmpdir.cleanup()

    def test_grace_period_prevents_offline_during_first_30s(self) -> None:
        self.mock_awg_handshake = 0  # no handshake yet
        self.mock_ping_stdout = BUSYBOX_PING_100_LOSS
        self.mock_ping_rc = 1

        # t = 0: started_at initialized, grace period active
        res1 = self.monitor.run_once()
        self.assertFalse(res1["status_changed"])
        self.assertEqual(self.monitor.get_tunnel_online_map()["if_eu_1"], True)
        self.assertEqual(self.monitor.get_tunnel_online_map()["if_us_2"], False)
        self.assertEqual(len(self.apply_engine.calls), 0)
        self.assertEqual(self.db.get_incidents(), [])

        # t = 15s (still < 30s grace): remains ONLINE despite 0 handshake and 100% loss
        self.clock.advance(15)
        res2 = self.monitor.run_once()
        self.assertFalse(res2["status_changed"])
        self.assertEqual(self.monitor.get_tunnel_online_map()["if_eu_1"], True)
        self.assertEqual(len(self.apply_engine.calls), 0)

        # t = 29s (still < 30s grace): remains ONLINE
        self.clock.advance(14)
        res3 = self.monitor.run_once()
        self.assertFalse(res3["status_changed"])
        self.assertEqual(self.monitor.get_tunnel_online_map()["if_eu_1"], True)
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Verify ping target override ("8.8.8.8" from interface config, not global "1.1.1.1")
        ping_cmds = [c for c in self.executed_cmds if len(c) >= 4 and c[3] == "ping"]
        self.assertTrue(ping_cmds)
        self.assertEqual(ping_cmds[0][3:], ["ping", "-I", "mynet0", "-c", "3", "-W", "2", "8.8.8.8"])

    def test_offline_by_handshake_timeout_and_recovery(self) -> None:
        # Start healthy
        self.mock_awg_handshake = int(self.clock.now)
        self.mock_ping_stdout = BUSYBOX_PING_0_LOSS
        self.mock_ping_rc = 0
        self.monitor.run_once()
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])

        # Advance past grace period and make handshake stale (> 180s) while ping still succeeds
        self.clock.advance(GRACE_PERIOD_SECONDS + 10)
        self.mock_awg_handshake = int(self.clock.now) - (HANDSHAKE_TIMEOUT_SECONDS + 1)
        res = self.monitor.run_once()
        self.assertTrue(res["status_changed"])
        self.assertFalse(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 1)
        self.assertFalse(self.apply_engine.calls[0]["tunnel_online_map"]["if_eu_1"])
        self.assertTrue(self.apply_engine.calls[0]["has_callback"])

        incidents = self.db.get_incidents(interface_id="if_eu_1")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["reason"], "handshake_timeout")
        self.assertIsNone(incidents[0]["recovered_at"])

        # Recovery attempt 1: handshake still stale, ping OK -> must stay OFFLINE
        self.clock.advance(15)
        res_still_down = self.monitor.run_once()
        self.assertFalse(res_still_down["status_changed"])
        self.assertFalse(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 1)

        # Recovery attempt 2: handshake fresh (<= 180s), but ping FAILS -> must stay OFFLINE
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 5
        self.mock_ping_stdout = BUSYBOX_PING_100_LOSS
        self.mock_ping_rc = 1
        res_ping_bad = self.monitor.run_once()
        self.assertFalse(res_ping_bad["status_changed"])
        self.assertFalse(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 1)

        # Recovery attempt 3: BOTH handshake <= 180s AND ping OK -> ONLINE!
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 10
        self.mock_ping_stdout = BUSYBOX_PING_0_LOSS
        self.mock_ping_rc = 0
        res_recovered = self.monitor.run_once()
        self.assertTrue(res_recovered["status_changed"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 2)
        self.assertTrue(self.apply_engine.calls[1]["tunnel_online_map"]["if_eu_1"])

        incidents = self.db.get_incidents(interface_id="if_eu_1")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["recovered_at"], int(self.clock.now))

        # Snapshot includes outages_24h == 1
        tunnels_snap = {t["id"]: t for t in self.monitor.get_tunnels_snapshot()}
        self.assertEqual(tunnels_snap["if_eu_1"]["outages_24h"], 1)
        self.assertEqual(tunnels_snap["if_eu_1"]["status"], "ONLINE")
        self.assertEqual(tunnels_snap["if_us_2"]["status"], "DISABLED")

    def test_offline_by_three_consecutive_ping_failures(self) -> None:
        # Initial tick + pass grace period
        self.mock_awg_handshake = int(self.clock.now)
        self.monitor.run_once()
        self.clock.advance(GRACE_PERIOD_SECONDS + 5)

        # Keep handshake fresh, fail ping 3 times in a row
        self.mock_ping_stdout = IPUTILS_PING_100_LOSS
        self.mock_ping_rc = 1

        # Failure #1: still ONLINE
        self.mock_awg_handshake = int(self.clock.now) - 5
        res1 = self.monitor.run_once()
        self.assertFalse(res1["status_changed"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Failure #2: still ONLINE
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 5
        res2 = self.monitor.run_once()
        self.assertFalse(res2["status_changed"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Failure #3: transitions to OFFLINE with reason "ping_loss"
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 5
        res3 = self.monitor.run_once()
        self.assertTrue(res3["status_changed"])
        self.assertFalse(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 1)

        incidents = self.db.get_incidents(interface_id="if_eu_1")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["reason"], "ping_loss")

        # Partial loss (33%, received > 0) counts as successful ping and recovers tunnel
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 5
        self.mock_ping_stdout = BUSYBOX_PING_33_LOSS
        self.mock_ping_rc = 0
        res4 = self.monitor.run_once()
        self.assertTrue(res4["status_changed"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])
        self.assertEqual(len(self.apply_engine.calls), 2)

    def test_notify_tunnels_started_resets_grace_period_and_failures(self) -> None:
        # Drive tunnel OFFLINE
        self.mock_awg_handshake = int(self.clock.now)
        self.monitor.run_once()
        self.clock.advance(GRACE_PERIOD_SECONDS + 10)
        self.mock_awg_handshake = 0
        self.mock_ping_stdout = BUSYBOX_PING_100_LOSS
        self.mock_ping_rc = 1
        self.monitor.run_once()
        self.assertFalse(self.monitor.get_tunnel_online_map()["if_eu_1"])

        # Notify tunnel restarted -> immediately ONLINE + fresh 30s grace period
        self.monitor.notify_tunnels_started(["if_eu_1"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])

        # 10 seconds later, still in grace period despite bad ping/handshake
        self.clock.advance(10)
        res = self.monitor.run_once()
        self.assertFalse(res["status_changed"])
        self.assertTrue(self.monitor.get_tunnel_online_map()["if_eu_1"])

    def test_pre_flush_stats_preserves_daily_traffic_without_loss_or_doubling(self) -> None:
        # Tick 1: establishes baseline MYNET_STATS (route_main=10000, direct=5000, local=2000)
        self.monitor.run_once()
        totals_after_t1 = self.db.get_totals_by_entity("route", now_ts=int(self.clock.now))
        self.assertEqual(totals_after_t1, {})

        # Traffic arrives before iptables flush
        self.clock.advance(5)
        pre_flush_counters = {
            "route_main": TrafficCounter(packets=25, bytes=25_000),  # +15 pkts, +15_000 bytes
            "direct": TrafficCounter(packets=15, bytes=15_000),      # +10 pkts, +10_000 bytes
            "local": TrafficCounter(packets=2, bytes=2_000),         # +0
        }
        self.monitor.handle_pre_flush_stats(pre_flush_counters)

        # Daily traffic must immediately contain pre-flush delta, without extra route_points yet
        totals_mid = self.db.get_totals_by_entity("route", now_ts=int(self.clock.now))
        self.assertEqual(totals_mid["route_main"]["total_bytes"], 15_000)
        self.assertEqual(totals_mid["route_main"]["packets"], 15)
        self.assertEqual(totals_mid["direct"]["total_bytes"], 10_000)
        self.assertEqual(totals_mid["direct"]["packets"], 10)
        # Only 1 route_point per direction from Tick 1 so far (write_point=False on pre-flush)
        pts_mid = self.db.get_route_history(direction_id="route_main", now_ts=int(self.clock.now))
        self.assertEqual(len(pts_mid), 1)

        # iptables flushed -> kernel counters reset to 0 and accumulate new traffic before Tick 2
        self.clock.advance(10)  # total elapsed since Tick 1 = 15s
        self.mock_stats = {
            "route_main": (8, 8_000),  # +8 pkts, +8_000 bytes since flush
            "direct": (0, 0),          # +0 since flush
            "local": (3, 3_000),       # +3 pkts, +3_000 bytes since flush
        }
        res = self.monitor.run_once()

        # Verify exact totals in daily_traffic: no loss and no doubling!
        totals_final = self.db.get_totals_by_entity("route", now_ts=int(self.clock.now))
        self.assertEqual(totals_final["route_main"]["total_bytes"], 23_000)
        self.assertEqual(totals_final["route_main"]["packets"], 23)
        self.assertEqual(totals_final["direct"]["total_bytes"], 10_000)
        self.assertEqual(totals_final["direct"]["packets"], 10)
        self.assertEqual(totals_final["local"]["total_bytes"], 3_000)
        self.assertEqual(totals_final["local"]["packets"], 3)

        # Verify speed calculation includes BOTH pre-flush + post-flush bytes over the 15s interval
        routes_snap = {r["id"]: r for r in res["routes"]}
        self.assertEqual(
            routes_snap["route_main"]["mbps"],
            bytes_delta_to_mbps(23_000, 15.0),
        )
        self.assertEqual(
            routes_snap["direct"]["mbps"],
            bytes_delta_to_mbps(10_000, 15.0),
        )
        self.assertEqual(
            routes_snap["local"]["mbps"],
            bytes_delta_to_mbps(3_000, 15.0),
        )
        self.assertEqual(routes_snap["route_main"]["total_bytes"], 23_000)

        # Verify Tick 3 with steady post-flush traffic adds only new delta
        self.clock.advance(15)
        self.mock_stats = {
            "route_main": (12, 12_000),  # +4 pkts, +4_000 bytes
            "direct": (2, 2_000),        # +2 pkts, +2_000 bytes
            "local": (3, 3_000),         # +0
        }
        self.monitor.run_once()
        totals_t3 = self.db.get_totals_by_entity("route", now_ts=int(self.clock.now))
        self.assertEqual(totals_t3["route_main"]["total_bytes"], 27_000)
        self.assertEqual(totals_t3["direct"]["total_bytes"], 12_000)
        self.assertEqual(totals_t3["local"]["total_bytes"], 3_000)

    def test_client_and_system_metrics_collection(self) -> None:
        # Tick 1: baseline
        res1 = self.monitor.run_once()
        clients1 = {c["id"]: c for c in res1["clients"]}
        self.assertTrue(clients1["cli_phone"]["online"])
        self.assertEqual(clients1["cli_phone"]["handshake_age_sec"], 10)
        # Laptop handshake is 300s old > 180s -> offline
        self.assertFalse(clients1["cli_laptop"]["online"])
        self.assertEqual(clients1["cli_laptop"]["handshake_age_sec"], 300)

        # System snapshot from fake proc_root + mocked Amnezia conntrack
        sys_snap = self.monitor.get_system_snapshot()
        self.assertEqual(sys_snap["load1"], 0.25)
        self.assertEqual(sys_snap["load5"], 0.50)
        self.assertEqual(sys_snap["load15"], 0.75)
        self.assertEqual(sys_snap["mem_total_kb"], 4096000)
        self.assertEqual(sys_snap["mem_used_kb"], 2048000)
        self.assertEqual(sys_snap["mem_available_kb"], 2048000)
        self.assertEqual(sys_snap["conntrack_count"], 412)
        self.assertEqual(sys_snap["conntrack_max"], 65536)
        # No /proc/stat file created in default fixture -> cpu fields gracefully None
        self.assertIsNone(sys_snap["cpu_pct"])
        self.assertIsNone(sys_snap["cpu_cores"])

        sys_hist = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(len(sys_hist), 1)
        self.assertEqual(sys_hist[0]["conntrack_count"], 412)

        # Tick 2: tunnel and client rx/tx delta & mbps calculation
        self.clock.advance(15)
        self.mock_awg_rx += 1_500_000  # 1.5 MB over 15s = 0.8 Mbps
        self.mock_awg_tx += 750_000    # 0.75 MB over 15s = 0.4 Mbps
        self.mock_client_phone_rx += 900_000  # 0.9 MB over 15s = 0.48 Mbps
        self.mock_client_phone_tx += 300_000  # 0.3 MB over 15s = 0.16 Mbps
        self.mock_awg_handshake = int(self.clock.now) - 2
        res2 = self.monitor.run_once()
        tunnels2 = {t["id"]: t for t in res2["tunnels"]}
        self.assertEqual(tunnels2["if_eu_1"]["rx_mbps"], bytes_delta_to_mbps(1_500_000, 15.0))
        self.assertEqual(tunnels2["if_eu_1"]["tx_mbps"], bytes_delta_to_mbps(750_000, 15.0))
        self.assertEqual(tunnels2["if_eu_1"]["total_rx_bytes"], 1_500_000)
        self.assertEqual(tunnels2["if_eu_1"]["total_tx_bytes"], 750_000)

        clients2 = {c["id"]: c for c in res2["clients"]}
        self.assertEqual(clients2["cli_phone"]["rx_mbps"], bytes_delta_to_mbps(900_000, 15.0))
        self.assertEqual(clients2["cli_phone"]["tx_mbps"], bytes_delta_to_mbps(300_000, 15.0))
        self.assertEqual(clients2["cli_phone"]["total_rx_bytes"], 900_000)
        self.assertEqual(clients2["cli_phone"]["total_tx_bytes"], 300_000)
        client_hist = self.db.get_client_history(client_id="cli_phone", now_ts=int(self.clock.now))
        self.assertEqual(len(client_hist), 2)
        self.assertEqual(client_hist[-1]["rx_bytes_delta"], 900_000)
        self.assertEqual(client_hist[-1]["tx_bytes_delta"], 300_000)

    def test_status_change_triggers_pre_flush_and_preserves_stats_in_same_tick(self) -> None:
        # Tick 1: healthy baseline
        self.mock_awg_handshake = int(self.clock.now)
        self.monitor.run_once()

        # Simulate apply_routing_only invoking on_before_iptables_flush and resetting kernel stats
        def pre_flush_provider() -> dict[str, TrafficCounter]:
            snapshot = {
                "route_main": TrafficCounter(packets=30, bytes=30_000),  # +20 pkts, +20_000 bytes
                "direct": TrafficCounter(packets=5, bytes=5_000),
                "local": TrafficCounter(packets=2, bytes=2_000),
            }
            # After flush, kernel counters restart from 0 and receive small new traffic
            self.mock_stats = {
                "route_main": (4, 4_000),
                "direct": (1, 1_000),
                "local": (0, 0),
            }
            return snapshot

        self.apply_engine.pre_flush_counters_fn = pre_flush_provider

        # Advance past grace period and fail handshake to trigger Step C apply_routing_only
        self.clock.advance(GRACE_PERIOD_SECONDS + 10)  # elapsed = 40s
        self.mock_awg_handshake = 0
        res = self.monitor.run_once()

        self.assertTrue(res["status_changed"])
        self.assertEqual(len(self.apply_engine.calls), 1)

        totals = self.db.get_totals_by_entity("route", now_ts=int(self.clock.now))
        self.assertEqual(totals["route_main"]["total_bytes"], 24_000)
        self.assertEqual(totals["route_main"]["packets"], 24)
        self.assertEqual(totals["direct"]["total_bytes"], 1_000)
        routes_snap = {r["id"]: r for r in res["routes"]}
        self.assertEqual(
            routes_snap["route_main"]["mbps"],
            bytes_delta_to_mbps(24_000, 40.0),
        )

    def test_rolling_packet_loss_window_and_pruning_interval(self) -> None:
        # Insert an expired system point (> 240h old) before first tick
        expired_ts = int(self.clock.now) - (250 * 3600)
        self.db.record_system_sample(
            expired_ts,
            load1=1.0,
            load5=1.0,
            load15=1.0,
            mem_total_kb=1000,
            mem_used_kb=500,
            mem_available_kb=500,
            conntrack_count=10,
            conntrack_max=100,
        )

        # First tick triggers initial pruning
        res1 = self.monitor.run_once()
        self.assertIsNotNone(res1["pruned"])
        self.assertEqual(res1["pruned"]["system_points"], 1)

        # Next tick within PRUNE_INTERVAL_SECONDS does NOT prune
        self.clock.advance(15)
        res2 = self.monitor.run_once()
        self.assertIsNone(res2["pruned"])

        # Advance >= PRUNE_INTERVAL_SECONDS -> prunes again
        self.clock.advance(PRUNE_INTERVAL_SECONDS)
        self.mock_awg_handshake = int(self.clock.now)
        res3 = self.monitor.run_once()
        self.assertIsNotNone(res3["pruned"])

        # Verify rolling window caps at PING_LOSS_WINDOW_SIZE (20)
        self.mock_ping_stdout = BUSYBOX_PING_33_LOSS
        self.mock_ping_rc = 0
        for _ in range(PING_LOSS_WINDOW_SIZE):
            self.clock.advance(15)
            self.mock_awg_handshake = int(self.clock.now)
            self.monitor.run_once()
        tunnels_snap = {t["id"]: t for t in self.monitor.get_tunnels_snapshot()}
        self.assertEqual(tunnels_snap["if_eu_1"]["packet_loss_pct"], 33.0)

    def test_container_unavailable_collects_local_proc_without_crashing(self) -> None:
        # Clear configured container name and make docker ps fail
        snap = self.store.get_snapshot()
        snap["amnezia"]["container_name"] = ""
        self.store.update_amnezia_and_clients(snap["amnezia"], snap["clients"])

        def failing_runner(cmd: list[str], timeout: float = 15.0, **kwargs: Any) -> CommandResult:
            return CommandResult(1, "", "Cannot connect to the Docker daemon")

        docker = AmneziaDockerClient(runner=failing_runner)
        monitor = HealthMonitor(
            self.store,
            docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(),
            proc_root=self.proc_dir,
            time_fn=self.clock,
        )
        res = monitor.run_once()
        self.assertFalse(res["container_available"])
        self.assertIsNone(res["container_name"])
        self.assertEqual(res["system"]["load1"], 0.25)
        self.assertEqual(res["system"]["mem_total_kb"], 4096000)
        self.assertIsNone(res["system"]["conntrack_count"])
        self.assertIsNone(res["system"]["conntrack_max"])

    def test_apply_routing_only_exception_is_caught_and_logged(self) -> None:
        self.apply_engine.fail_apply = True
        self.mock_awg_handshake = int(self.clock.now)
        self.monitor.run_once()
        self.clock.advance(GRACE_PERIOD_SECONDS + 10)
        self.mock_awg_handshake = 0
        res = self.monitor.run_once()
        self.assertTrue(res["status_changed"])
        self.assertIn("simulated apply failure", res["reapply_error"])
        # System metrics still collected despite apply failure
        self.assertEqual(res["system"]["load1"], 0.25)

    def test_background_thread_start_and_stop(self) -> None:
        tick_event = threading.Event()
        original_run_once = self.monitor.run_once

        def wrapped_run_once(*args: Any, **kwargs: Any) -> dict[str, Any]:
            result = original_run_once(*args, **kwargs)
            tick_event.set()
            return result

        self.monitor.run_once = wrapped_run_once  # type: ignore[method-assign]
        self.assertFalse(self.monitor.is_running)
        self.monitor.start()
        self.assertTrue(self.monitor.is_running)
        # Idempotent second start
        self.monitor.start()
        self.assertTrue(tick_event.wait(timeout=3.0))
        self.monitor.stop(timeout=3.0)
        self.assertFalse(self.monitor.is_running)

    def test_amnezia_subnet_drift_triggers_sync_and_full_apply(self) -> None:
        # Store currently has gateway_ip="10.8.1.0", subnet="10.8.1.0/24"
        snap = self.store.get_snapshot()
        snap["amnezia"]["gateway_ip"] = "10.8.1.0"
        snap["amnezia"]["subnet"] = "10.8.1.0/24"
        self.store.update_amnezia_and_clients(snap["amnezia"], snap["clients"])

        sync_calls: list[tuple[list[dict[str, Any]], str | None]] = []

        def fake_probe(container: str, interface: str | None = None) -> tuple[str, str, str]:
            return ("awg0", "10.8.3.0", "10.8.3.0/24")

        def fake_sync(
            existing_clients: Any,
            *,
            container_name: str | None = None,
        ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            sync_calls.append((list(existing_clients), container_name))
            return (
                {
                    "container_name": container_name or "amnezia-awg2",
                    "interface": "awg0",
                    "gateway_ip": "10.8.3.0",
                    "subnet": "10.8.3.0/24",
                    "dns_ip": "10.8.3.0",
                    "config_dir": "/opt/amnezia/awg",
                    "last_sync_at": "2026-06-15T12:01:00Z",
                },
                [
                    {
                        "id": "cli_phone",
                        "public_key": "CLIENT_PHONE_PUBKEY",
                        "name": "Смартфон",
                        "ip": "10.8.3.2",
                        "present_in_amnezia": True,
                    },
                ],
            )

        self.docker.probe_live_gateway_and_subnet = fake_probe  # type: ignore[method-assign]
        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]

        res = self.monitor.run_once()

        self.assertIsNone(res["reapply_error"])
        self.assertEqual(len(sync_calls), 1)
        self.assertEqual(sync_calls[0][1], "amnezia-awg2")
        self.assertEqual(len(self.apply_engine.full_apply_calls), 1)
        self.assertEqual(self.apply_engine.full_apply_calls[0]["container_name"], "amnezia-awg2")
        self.assertTrue(self.apply_engine.full_apply_calls[0]["has_callback"])

        updated_amz = self.store.get_amnezia()
        self.assertEqual(updated_amz["gateway_ip"], "10.8.3.0")
        self.assertEqual(updated_amz["subnet"], "10.8.3.0/24")
        # Step D on the same tick used refreshed client list from updated settings
        clients_by_id = {c["id"]: c for c in res["clients"]}
        self.assertEqual(clients_by_id["cli_phone"]["ip"], "10.8.3.2")

    def test_amnezia_no_drift_skips_sync_and_full_apply(self) -> None:
        sync_called = False

        def fake_probe(container: str, interface: str | None = None) -> tuple[str, str, str]:
            return ("awg0", "10.8.1.1", "10.8.1.0/24")

        def fake_sync(*args: Any, **kwargs: Any) -> Any:
            nonlocal sync_called
            sync_called = True
            raise AssertionError("sync_with_amnezia should not be called when subnet matches")

        self.docker.probe_live_gateway_and_subnet = fake_probe  # type: ignore[method-assign]
        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]

        res = self.monitor.run_once()

        self.assertIsNone(res["reapply_error"])
        self.assertFalse(sync_called)
        self.assertEqual(len(self.apply_engine.full_apply_calls), 0)

    def test_amnezia_probe_none_does_not_overwrite_settings_or_apply(self) -> None:
        sync_called = False
        before_amz = self.store.get_amnezia()

        def fake_probe(container: str, interface: str | None = None) -> None:
            return None

        def fake_sync(*args: Any, **kwargs: Any) -> Any:
            nonlocal sync_called
            sync_called = True
            raise AssertionError("sync_with_amnezia should not be called when probe returns None")

        self.docker.probe_live_gateway_and_subnet = fake_probe  # type: ignore[method-assign]
        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]

        res = self.monitor.run_once()

        self.assertIsNone(res["reapply_error"])
        self.assertFalse(sync_called)
        self.assertEqual(len(self.apply_engine.full_apply_calls), 0)
        self.assertEqual(self.store.get_amnezia(), before_amz)

    def test_client_auto_sync_on_add_delete_and_ip_change(self) -> None:
        sync_calls: list[list[dict[str, Any]]] = []
        target_synced_clients: list[dict[str, Any]] = []

        def fake_sync(
            existing_clients: Any,
            *,
            container_name: str | None = None,
        ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            sync_calls.append(list(existing_clients))
            return (
                dict(self.store.get_amnezia()),
                list(target_synced_clients),
            )

        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]

        # Tick 1: peers match saved_active -> 0 sync calls, 0 apply_routing_only calls
        self.monitor.run_once()
        self.assertEqual(len(sync_calls), 0)
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Case 1: New client appears in awg show all dump
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_awg_client_rows = [
            ("CLIENT_PHONE_PUBKEY", "10.8.1.2/32", int(self.clock.now) - 5, 1000, 1000),
            ("CLIENT_LAPTOP_PUBKEY", "10.8.1.3/32", int(self.clock.now) - 5, 1000, 1000),
            ("CLIENT_TABLET_PUBKEY", "10.8.1.4/32, fd00::4/128", int(self.clock.now) - 5, 500, 500),
        ]
        target_synced_clients = [
            {
                "id": "cli_phone",
                "public_key": "CLIENT_PHONE_PUBKEY",
                "name": "Смартфон",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_laptop",
                "public_key": "CLIENT_LAPTOP_PUBKEY",
                "name": "Ноутбук",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_tablet",
                "public_key": "CLIENT_TABLET_PUBKEY",
                "name": "Планшет",
                "ip": "10.8.1.4",
                "present_in_amnezia": True,
            },
        ]
        res_add = self.monitor.run_once()
        self.assertEqual(len(sync_calls), 1)
        self.assertEqual(len(self.apply_engine.calls), 1)
        self.assertTrue(self.apply_engine.calls[-1]["has_callback"])
        self.assertIn("cli_tablet", {c["id"] for c in res_add["clients"]})

        # Case 2: Client removed in awg show all dump
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_awg_client_rows = [
            ("CLIENT_PHONE_PUBKEY", "10.8.1.2/32", int(self.clock.now) - 5, 1000, 1000),
            ("CLIENT_TABLET_PUBKEY", "10.8.1.4/32", int(self.clock.now) - 5, 500, 500),
        ]
        target_synced_clients = [
            {
                "id": "cli_phone",
                "public_key": "CLIENT_PHONE_PUBKEY",
                "name": "Смартфон",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_laptop",
                "public_key": "CLIENT_LAPTOP_PUBKEY",
                "name": "Ноутбук",
                "ip": "10.8.1.3",
                "present_in_amnezia": False,
            },
            {
                "id": "cli_tablet",
                "public_key": "CLIENT_TABLET_PUBKEY",
                "name": "Планшет",
                "ip": "10.8.1.4",
                "present_in_amnezia": True,
            },
        ]
        self.monitor.run_once()
        self.assertEqual(len(sync_calls), 2)
        self.assertEqual(len(self.apply_engine.calls), 2)
        by_id_after_del = {c["id"]: c for c in self.store.list_clients()}
        self.assertFalse(by_id_after_del["cli_laptop"]["present_in_amnezia"])

        # Case 3: Client IP changed in awg show all dump
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_awg_client_rows = [
            ("CLIENT_PHONE_PUBKEY", "10.8.1.2/32", int(self.clock.now) - 5, 1000, 1000),
            ("CLIENT_TABLET_PUBKEY", "10.8.1.44/32", int(self.clock.now) - 5, 500, 500),
        ]
        target_synced_clients[2] = {
            **target_synced_clients[2],
            "ip": "10.8.1.44",
        }
        self.monitor.run_once()
        self.assertEqual(len(sync_calls), 3)
        self.assertEqual(len(self.apply_engine.calls), 3)
        by_id_after_ip = {c["id"]: c for c in self.store.list_clients()}
        self.assertEqual(by_id_after_ip["cli_tablet"]["ip"], "10.8.1.44")

        # Next tick with unchanged peers: no extra sync_with_amnezia or apply_routing_only
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.monitor.run_once()
        self.assertEqual(len(sync_calls), 3)
        self.assertEqual(len(self.apply_engine.calls), 3)

    def test_client_periodic_rename_sync_after_300s_without_iptables_reapply(self) -> None:
        sync_calls = 0

        def fake_sync(
            existing_clients: Any,
            *,
            container_name: str | None = None,
        ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            nonlocal sync_calls
            sync_calls += 1
            return (
                dict(self.store.get_amnezia()),
                [
                    {
                        "id": "cli_phone",
                        "public_key": "CLIENT_PHONE_PUBKEY",
                        "name": "iPhone Александра",
                        "ip": "10.8.1.2",
                        "present_in_amnezia": True,
                    },
                    {
                        "id": "cli_laptop",
                        "public_key": "CLIENT_LAPTOP_PUBKEY",
                        "name": "Ноутбук",
                        "ip": "10.8.1.3",
                        "present_in_amnezia": True,
                    },
                ],
            )

        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]

        # Tick 1 (t=0): peers unchanged -> 0 sync calls
        self.monitor.run_once()
        self.assertEqual(sync_calls, 0)
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Tick 2 (t=150s < 300s): still 0 sync calls
        self.clock.advance(150)
        self.mock_awg_handshake = int(self.clock.now) - 5
        self.monitor.run_once()
        self.assertEqual(sync_calls, 0)
        self.assertEqual(len(self.apply_engine.calls), 0)

        # Tick 3 (t=300s >= CLIENT_NAME_SYNC_INTERVAL_SECONDS): picks up rename WITHOUT apply_routing_only
        self.clock.advance(CLIENT_NAME_SYNC_INTERVAL_SECONDS - 150)
        self.mock_awg_handshake = int(self.clock.now) - 5
        res = self.monitor.run_once()
        self.assertEqual(sync_calls, 1)
        self.assertEqual(len(self.apply_engine.calls), 0)
        clients_by_id = {c["id"]: c for c in self.store.list_clients()}
        self.assertEqual(clients_by_id["cli_phone"]["name"], "iPhone Александра")
        snap_by_id = {c["id"]: c for c in res["clients"]}
        self.assertEqual(snap_by_id["cli_phone"]["name"], "iPhone Александра")

        # Tick 4 (t=315s): does not call sync_with_amnezia again until next 300s window
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 5
        self.monitor.run_once()
        self.assertEqual(sync_calls, 1)
        self.assertEqual(len(self.apply_engine.calls), 0)

    def test_client_routes_matrix_collection_and_pre_flush_without_doubling(self) -> None:
        self.apply_engine.client_stats_map = {"0": "cli_phone", "1": "cli_laptop"}

        # Tick 1: baseline counters in tree chains
        self.mock_mangle_stdout = _make_mangle_tree_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            {
                ("cli_phone", "route_main"): (10, 10_000, 5, 4_000),
                ("cli_phone", "direct"): (2, 2_000, 1, 1_000),
                ("cli_laptop", "route_main"): (4, 8_000, 2, 2_000),
                (CLIENT_OTHER_ID, "local"): (1, 500, 1, 500),
            },
        )
        self.monitor.run_once()
        # Tick 1 only establishes baseline -> no client_route totals in DB yet
        self.assertEqual(
            self.db.get_client_route_totals(now_ts=int(self.clock.now)),
            [],
        )

        # Pre-flush at t+5s: cli_phone accumulated +20_000 RX / +6_000 TX on route_main
        self.clock.advance(5)
        pre_flush_snap = StatsSnapshot(
            {
                "route_main": TrafficCounter(packets=40, bytes=44_000),
                "direct": TrafficCounter(packets=3, bytes=3_000),
                "local": TrafficCounter(packets=2, bytes=1_000),
            },
            client_routes={
                ("cli_phone", "route_main"): ClientRouteCounter(
                    rx_packets=25, rx_bytes=30_000, tx_packets=11, tx_bytes=10_000
                ),
                ("cli_phone", "direct"): ClientRouteCounter(
                    rx_packets=2, rx_bytes=2_000, tx_packets=1, tx_bytes=1_000
                ),
                ("cli_laptop", "route_main"): ClientRouteCounter(
                    rx_packets=4, rx_bytes=8_000, tx_packets=2, tx_bytes=2_000
                ),
                (CLIENT_OTHER_ID, "local"): ClientRouteCounter(
                    rx_packets=1, rx_bytes=500, tx_packets=1, tx_bytes=500
                ),
            },
        )
        self.monitor.handle_pre_flush_stats(pre_flush_snap)

        # Daily totals immediately reflect pre-flush delta; no raw points yet
        mid_totals = self.db.get_client_route_totals(
            client_id="cli_phone",
            now_ts=int(self.clock.now),
        )
        self.assertEqual(len(mid_totals), 1)
        self.assertEqual(mid_totals[0]["direction_id"], "route_main")
        self.assertEqual(mid_totals[0]["rx_bytes"], 20_000)
        self.assertEqual(mid_totals[0]["tx_bytes"], 6_000)
        self.assertEqual(mid_totals[0]["total_bytes"], 26_000)
        gran_mid, pts_mid = self.db.get_client_route_history(
            client_id="cli_phone",
            granularity="raw",
            now_ts=int(self.clock.now),
        )
        self.assertEqual(gran_mid, "raw")
        self.assertEqual(pts_mid, [])

        # Flush resets kernel counters to 0; post-flush traffic arrives before Tick 2 (elapsed = 15s)
        self.clock.advance(10)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_mangle_stdout = _make_mangle_tree_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            {
                ("cli_phone", "route_main"): (10, 10_000, 4, 4_000),  # +10k RX, +4k TX
                ("cli_phone", "direct"): (3, 3_000, 1, 1_500),        # +3k RX, +1.5k TX
                ("cli_laptop", "route_main"): (6, 12_000, 3, 6_000),  # +12k RX, +6k TX
                (CLIENT_OTHER_ID, "local"): (0, 0, 0, 0),
            },
        )
        self.monitor.run_once()

        # Verify totals: pre-flush (20k/6k) + post-flush (10k/4k) = 30k RX / 10k TX (no doubling!)
        phone_snap = {
            item["direction_id"]: item
            for item in self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30)
        }
        self.assertIn("route_main", phone_snap)
        self.assertIn("direct", phone_snap)
        self.assertIn("local", phone_snap)
        self.assertEqual(phone_snap["route_main"]["rx_bytes"], 30_000)
        self.assertEqual(phone_snap["route_main"]["tx_bytes"], 10_000)
        self.assertEqual(phone_snap["route_main"]["total_bytes"], 40_000)
        self.assertEqual(phone_snap["route_main"]["rx_mbps"], bytes_delta_to_mbps(30_000, 15.0))
        self.assertEqual(phone_snap["route_main"]["tx_mbps"], bytes_delta_to_mbps(10_000, 15.0))
        self.assertEqual(phone_snap["route_main"]["direction_name"], "Весь трафик")
        self.assertEqual(phone_snap["route_main"]["kind"], "route")
        self.assertEqual(phone_snap["route_main"]["action"], "table")
        self.assertEqual(phone_snap["direct"]["rx_bytes"], 3_000)
        self.assertEqual(phone_snap["direct"]["tx_bytes"], 1_500)

        # Full matrix (client_id=None) contains both clients with client_name
        full_matrix = self.monitor.get_client_routes_snapshot(client_id=None, days=30)
        by_pair = {(item["client_id"], item["direction_id"]): item for item in full_matrix}
        self.assertEqual(by_pair[("cli_phone", "route_main")]["client_name"], "Смартфон")
        self.assertEqual(by_pair[("cli_laptop", "route_main")]["client_name"], "Ноутбук")
        self.assertEqual(by_pair[("cli_laptop", "route_main")]["rx_bytes"], 12_000)
        self.assertEqual(by_pair[("cli_laptop", "route_main")]["tx_bytes"], 6_000)

        # Tick 3: steady post-flush traffic (+5k RX, +2k TX)
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_mangle_stdout = _make_mangle_tree_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            {
                ("cli_phone", "route_main"): (15, 15_000, 6, 6_000),
                ("cli_phone", "direct"): (3, 3_000, 1, 1_500),
                ("cli_laptop", "route_main"): (6, 12_000, 3, 6_000),
                (CLIENT_OTHER_ID, "local"): (0, 0, 0, 0),
            },
        )
        self.monitor.run_once()
        phone_t3 = {
            item["direction_id"]: item
            for item in self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30)
        }
        self.assertEqual(phone_t3["route_main"]["rx_bytes"], 35_000)
        self.assertEqual(phone_t3["route_main"]["tx_bytes"], 12_000)
        self.assertEqual(phone_t3["route_main"]["rx_mbps"], bytes_delta_to_mbps(5_000, 15.0))
        self.assertEqual(phone_t3["route_main"]["tx_mbps"], bytes_delta_to_mbps(2_000, 15.0))

    def test_get_clients_snapshot_respects_days_window(self) -> None:
        now_ts = int(self.clock.now)
        # Today: 1000 RX / 500 TX; 10 days ago: 5000 RX / 2500 TX
        self.db.record_client_sample(
            now_ts,
            "cli_phone",
            online=True,
            handshake_age_sec=5,
            rx_bytes_delta=1_000,
            tx_bytes_delta=500,
        )
        self.db.record_client_sample(
            now_ts - 10 * 86400,
            "cli_phone",
            online=True,
            handshake_age_sec=5,
            rx_bytes_delta=5_000,
            tx_bytes_delta=2_500,
        )

        snap_1d = {c["id"]: c for c in self.monitor.get_clients_snapshot(days=1)}
        snap_30d = {c["id"]: c for c in self.monitor.get_clients_snapshot(days=30)}
        self.assertEqual(snap_1d["cli_phone"]["total_rx_bytes"], 1_000)
        self.assertEqual(snap_1d["cli_phone"]["total_tx_bytes"], 500)
        self.assertEqual(snap_30d["cli_phone"]["total_rx_bytes"], 6_000)
        self.assertEqual(snap_30d["cli_phone"]["total_tx_bytes"], 3_000)

    def test_client_auto_sync_skips_when_local_iface_missing_from_awg_dump(self) -> None:
        sync_called = False

        def fake_sync(*args: Any, **kwargs: Any) -> Any:
            nonlocal sync_called
            sync_called = True
            raise AssertionError("sync_with_amnezia must not run when awg0 is absent from awg_dump")

        self.docker.sync_with_amnezia = fake_sync  # type: ignore[method-assign]
        settings = self.store.get_snapshot()
        updated_settings, err = self.monitor._sync_clients_if_drifted(
            "amnezia-awg2",
            settings,
            {},  # empty awg_dump
            self.clock.now,
        )
        self.assertIsNone(err)
        self.assertFalse(sync_called)
        self.assertEqual(len(self.apply_engine.calls), 0)
        self.assertEqual(updated_settings, settings)

    def test_3d_client_route_interface_collection_and_2d_snapshot_match(self) -> None:
        # Configure 2 enabled tunnels in tbl_main, 2 routes (route_main, route_ai), 2 clients
        self.store.toggle_interface("if_us_2", True)
        self.store.update_table(
            "tbl_main",
            name="Европа",
            interface_ids=["if_eu_1", "if_us_2"],
        )
        route_ai, _ = self.store.create_route(
            name="AI",
            priority=20.0,
            enabled=True,
            client_ids=[],
            ipset_ids=[],
            action="table",
            table_id="tbl_main",
        )
        self.direction_marks = allocate_direction_marks(
            self.store.get_snapshot()["routes"],
            existing_map=self.direction_marks,
        )
        self.apply_engine.direction_marks = dict(self.direction_marks)
        self.apply_engine.client_stats_map = {"0": "cli_phone", "1": "cli_laptop"}
        iface_fwmarks = {
            "if_eu_1": tunnel_fwmark(parse_mynet_iface_index("mynet0")),
            "if_us_2": tunnel_fwmark(parse_mynet_iface_index("mynet1")),
        }

        # Verify _get_existing_interface_stats_map merges settings + last_apply_result
        self.apply_engine.interface_stats_map = {"0x0109": "if_deleted_old"}
        iface_map = self.monitor._get_existing_interface_stats_map()
        self.assertEqual(iface_map[f"0x{iface_fwmarks['if_eu_1']:04x}"], "if_eu_1")
        self.assertEqual(iface_map[f"0x{iface_fwmarks['if_us_2']:04x}"], "if_us_2")
        self.assertEqual(iface_map["0x0109"], "if_deleted_old")

        # Tick 1: baseline 3D counters
        self.mock_mangle_stdout = _make_mangle_3d_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            iface_fwmarks,
            {
                ("cli_phone", "route_main", "if_eu_1"): (10, 10_000, 5, 2_000),
                ("cli_phone", "route_main", "if_us_2"): (8, 8_000, 4, 1_000),
                ("cli_phone", route_ai["id"], "if_eu_1"): (2, 2_000, 1, 500),
                ("cli_laptop", "route_main", "if_us_2"): (6, 6_000, 3, 1_500),
                ("cli_phone", "direct", ""): (1, 1_000, 1, 500),
            },
        )
        self.monitor.run_once()
        self.assertEqual(
            self.db.get_client_route_interface_totals(now_ts=int(self.clock.now)),
            [],
        )

        # Tick 2 (+15s): traffic across both tunnels, both clients, both routes
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_mangle_stdout = _make_mangle_3d_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            iface_fwmarks,
            {
                ("cli_phone", "route_main", "if_eu_1"): (40, 40_000, 15, 12_000),  # +30k RX, +10k TX
                ("cli_phone", "route_main", "if_us_2"): (28, 28_000, 9, 6_000),    # +20k RX, +5k TX
                ("cli_phone", route_ai["id"], "if_eu_1"): (12, 17_000, 6, 4_500),  # +15k RX, +4k TX
                ("cli_laptop", "route_main", "if_us_2"): (16, 18_000, 8, 5_500),   # +12k RX, +4k TX
                ("cli_phone", "direct", ""): (5, 6_000, 3, 2_500),                 # +5k RX, +2k TX
            },
        )
        self.monitor.run_once()

        # Verify 3D totals in MetricsDB
        totals_3d = {
            (row["direction_id"], row["interface_id"]): row
            for row in self.db.get_client_route_interface_totals(
                exclude_empty_interface=True,
                now_ts=int(self.clock.now),
            )
        }
        self.assertEqual(totals_3d[("route_main", "if_eu_1")]["rx_bytes"], 30_000)
        self.assertEqual(totals_3d[("route_main", "if_eu_1")]["tx_bytes"], 10_000)
        self.assertEqual(totals_3d[("route_main", "if_us_2")]["rx_bytes"], 32_000)  # 20k + 12k
        self.assertEqual(totals_3d[("route_main", "if_us_2")]["tx_bytes"], 9_000)   # 5k + 4k
        self.assertEqual(totals_3d[(route_ai["id"], "if_eu_1")]["rx_bytes"], 15_000)
        self.assertEqual(totals_3d[(route_ai["id"], "if_eu_1")]["tx_bytes"], 4_000)

        # Verify 2D get_client_routes_snapshot aggregates across both interfaces accurately
        phone_2d = {
            item["direction_id"]: item
            for item in self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30)
        }
        self.assertEqual(phone_2d["route_main"]["rx_bytes"], 50_000)
        self.assertEqual(phone_2d["route_main"]["tx_bytes"], 15_000)
        self.assertEqual(phone_2d["route_main"]["total_bytes"], 65_000)
        expected_rx_mbps = round(
            bytes_delta_to_mbps(30_000, 15.0) + bytes_delta_to_mbps(20_000, 15.0),
            4,
        )
        expected_tx_mbps = round(
            bytes_delta_to_mbps(10_000, 15.0) + bytes_delta_to_mbps(5_000, 15.0),
            4,
        )
        self.assertEqual(phone_2d["route_main"]["rx_mbps"], expected_rx_mbps)
        self.assertEqual(phone_2d["route_main"]["tx_mbps"], expected_tx_mbps)
        self.assertEqual(phone_2d["direct"]["rx_bytes"], 5_000)
        self.assertEqual(phone_2d["direct"]["tx_bytes"], 2_000)

    def test_pre_flush_3d_stats_no_doubling_and_preserves_interface_attribution(self) -> None:
        self.store.toggle_interface("if_us_2", True)
        self.store.update_table(
            "tbl_main",
            name="Основной пул",
            interface_ids=["if_eu_1", "if_us_2"],
        )
        self.apply_engine.client_stats_map = {"0": "cli_phone"}
        iface_fwmarks = {
            "if_eu_1": tunnel_fwmark(parse_mynet_iface_index("mynet0")),
            "if_us_2": tunnel_fwmark(parse_mynet_iface_index("mynet1")),
        }

        # Tick 1: baseline
        self.mock_mangle_stdout = _make_mangle_3d_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            iface_fwmarks,
            {
                ("cli_phone", "route_main", "if_eu_1"): (10, 10_000, 5, 4_000),
                ("cli_phone", "route_main", "if_us_2"): (5, 5_000, 2, 2_000),
            },
        )
        self.monitor.run_once()

        # Pre-flush at t+5s with BOTH client_routes (2D) and client_route_interfaces (3D) populated
        self.clock.advance(5)
        pre_flush_3d = {
            ("cli_phone", "route_main", "if_eu_1"): ClientRouteCounter(
                rx_packets=30, rx_bytes=30_000, tx_packets=15, tx_bytes=10_000
            ),  # +20k RX, +6k TX
            ("cli_phone", "route_main", "if_us_2"): ClientRouteCounter(
                rx_packets=15, rx_bytes=15_000, tx_packets=6, tx_bytes=5_000
            ),  # +10k RX, +3k TX
        }
        pre_flush_2d = {
            ("cli_phone", "route_main"): ClientRouteCounter(
                rx_packets=45, rx_bytes=45_000, tx_packets=21, tx_bytes=15_000
            ),
        }
        self.monitor.handle_pre_flush_stats(
            StatsSnapshot(
                {"route_main": TrafficCounter(packets=66, bytes=60_000)},
                client_routes=pre_flush_2d,
                client_route_interfaces=pre_flush_3d,
            )
        )

        # Verify NO doubling in DB (must write 3D only, not 3D + 2D!)
        mid_3d = {
            row["interface_id"]: row
            for row in self.db.get_client_route_interface_totals(
                client_ids=["cli_phone"],
                direction_ids=["route_main"],
                now_ts=int(self.clock.now),
            )
        }
        self.assertEqual(set(mid_3d.keys()), {"if_eu_1", "if_us_2"})
        self.assertEqual(mid_3d["if_eu_1"]["rx_bytes"], 20_000)
        self.assertEqual(mid_3d["if_eu_1"]["tx_bytes"], 6_000)
        self.assertEqual(mid_3d["if_us_2"]["rx_bytes"], 10_000)
        self.assertEqual(mid_3d["if_us_2"]["tx_bytes"], 3_000)

        mid_2d = self.db.get_client_route_totals(
            client_id="cli_phone",
            now_ts=int(self.clock.now),
        )
        self.assertEqual(len(mid_2d), 1)
        self.assertEqual(mid_2d[0]["rx_bytes"], 30_000)
        self.assertEqual(mid_2d[0]["tx_bytes"], 9_000)

        # Post-flush traffic arrives before Tick 2 (elapsed = 15s)
        self.clock.advance(10)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_mangle_stdout = _make_mangle_3d_stats_output(
            self.direction_marks,
            self.apply_engine.client_stats_map,
            iface_fwmarks,
            {
                ("cli_phone", "route_main", "if_eu_1"): (8, 10_000, 3, 4_000),  # +10k RX, +4k TX
                ("cli_phone", "route_main", "if_us_2"): (4, 5_000, 1, 2_000),   # +5k RX, +2k TX
            },
        )
        self.monitor.run_once()

        # Verify final 3D totals: pre + post without doubling
        final_3d = {
            row["interface_id"]: row
            for row in self.db.get_client_route_interface_totals(
                client_ids=["cli_phone"],
                direction_ids=["route_main"],
                exclude_empty_interface=True,
                now_ts=int(self.clock.now),
            )
        }
        self.assertEqual(final_3d["if_eu_1"]["rx_bytes"], 30_000)
        self.assertEqual(final_3d["if_eu_1"]["tx_bytes"], 10_000)
        self.assertEqual(final_3d["if_us_2"]["rx_bytes"], 15_000)
        self.assertEqual(final_3d["if_us_2"]["tx_bytes"], 5_000)

        # Verify tree live speed reflects (pre + post) / 15s
        tree = self.monitor.get_tunnels_tree_snapshot(days=30)
        tbl_main = {t["id"]: t for t in tree["tables"]}["tbl_main"]
        children = {t["id"]: t for t in tbl_main["tunnels"]}
        self.assertEqual(children["if_eu_1"]["rx_mbps"], bytes_delta_to_mbps(30_000, 15.0))
        self.assertEqual(children["if_eu_1"]["tx_mbps"], bytes_delta_to_mbps(10_000, 15.0))
        self.assertEqual(children["if_us_2"]["rx_mbps"], bytes_delta_to_mbps(15_000, 15.0))
        self.assertEqual(children["if_us_2"]["tx_mbps"], bytes_delta_to_mbps(5_000, 15.0))

    def test_get_tunnels_tree_snapshot_aggregates_shared_tunnel_and_unassigned(self) -> None:
        # Setup:
        # - if_eu_1 (mynet0): ONLINE (rtt=20.0, loss=0.0, outages=1) — shared between tbl_main and tbl_de!
        # - if_us_2 (mynet1): enabled -> OFFLINE (loss=100.0, outages=1) — only in tbl_main
        # - if_free (mynet2): enabled -> ONLINE, NOT in any table ("Без таблицы")
        self.store.toggle_interface("if_us_2", True)
        iface_free, _ = self.store.create_interface(
            name="Свободный сервер",
            protocol="awg1",
            ping_target="1.1.1.1",
            enabled=True,
            config={
                "address": "10.9.2.2/32",
                "private_key": "C" * 43 + "=",
                "public_key": "D" * 43 + "=",
                "preshared_key": "",
                "endpoint_host": "203.0.113.30",
                "endpoint_port": 51820,
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": {
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 70,
                    "s1": 15,
                    "s2": 20,
                    "s3": 0,
                    "s4": 0,
                    "h1": "100001",
                    "h2": "100002",
                    "h3": "100003",
                    "h4": "100004",
                    "i1": "",
                    "i2": "",
                    "i3": "",
                    "i4": "",
                    "i5": "",
                },
            },
        )
        if_free_id = iface_free["id"]
        # Replace tables: tbl_main = [if_eu_1, if_us_2], tbl_de = [if_eu_1] (if_eu_1 is shared!)
        self.store.update_table(
            "tbl_main",
            name="Нидерланды",
            interface_ids=["if_eu_1", "if_us_2"],
        )
        tbl_de_rec = self.store.create_table(
            name="Германия",
            interface_ids=["if_eu_1"],
        )
        tbl_de_id = tbl_de_rec["id"]
        # Route route_main -> tbl_main, route_ai -> tbl_de
        route_ai_rec, _ = self.store.create_route(
            name="AI",
            priority=20.0,
            enabled=True,
            client_ids=[],
            ipset_ids=[],
            action="table",
            table_id=tbl_de_id,
        )
        route_ai_id = route_ai_rec["id"]

        now_ts = int(self.clock.now)
        # Run once first to populate _tunnel_states cleanly, then set exact snapshots
        self.monitor.run_once()
        with self.monitor._state_lock:
            self.monitor._tunnel_states["if_eu_1"].status = "ONLINE"
            self.monitor._tunnel_states["if_eu_1"].snapshot.update(
                {
                    "status": "ONLINE",
                    "rtt_ms": 20.0,
                    "packet_loss_pct": 0.0,
                    "handshake_age_sec": 5,
                    "rx_mbps": 9.9,
                    "tx_mbps": 4.4,
                }
            )
            self.monitor._tunnel_states["if_us_2"].status = "OFFLINE"
            self.monitor._tunnel_states["if_us_2"].snapshot.update(
                {
                    "status": "OFFLINE",
                    "rtt_ms": None,
                    "packet_loss_pct": 100.0,
                    "handshake_age_sec": 300,
                    "rx_mbps": 0.0,
                    "tx_mbps": 0.0,
                }
            )
            self.monitor._tunnel_states[if_free_id].status = "ONLINE"
            self.monitor._tunnel_states[if_free_id].snapshot.update(
                {
                    "status": "ONLINE",
                    "rtt_ms": 35.2,
                    "packet_loss_pct": 2.0,
                    "handshake_age_sec": 12,
                    "rx_mbps": 1.25,
                    "tx_mbps": 0.75,
                }
            )
            # Live 3D speeds: if_eu_1 carries BOTH route_main (tbl_main) and route_ai (tbl_de)
            self.monitor._cri_snapshot = {
                ("cli_phone", "route_main", "if_eu_1"): {"rx_mbps": 2.0, "tx_mbps": 0.5, "updated_at": now_ts},
                ("cli_laptop", "route_main", "if_eu_1"): {"rx_mbps": 1.0, "tx_mbps": 0.25, "updated_at": now_ts},
                ("cli_phone", "route_main", "if_us_2"): {"rx_mbps": 0.5, "tx_mbps": 0.1, "updated_at": now_ts},
                ("cli_phone", route_ai_id, "if_eu_1"): {"rx_mbps": 4.0, "tx_mbps": 1.0, "updated_at": now_ts},
                ("cli_phone", "direct", ""): {"rx_mbps": 99.0, "tx_mbps": 99.0, "updated_at": now_ts},
            }

        # Seed DB incidents, physical tunnel traffic for if_free, and 3D traffic for tables
        self.db.open_tunnel_incident("if_eu_1", started_at=now_ts - 600, reason="ping_loss")
        self.db.close_tunnel_incident("if_eu_1", recovered_at=now_ts - 300)
        self.db.open_tunnel_incident("if_us_2", started_at=now_ts - 120, reason="handshake_timeout")

        self.db.record_tunnel_sample(
            now_ts,
            if_free_id,
            status="ONLINE",
            handshake_age_sec=12,
            rtt_ms=35.2,
            packet_loss_pct=2.0,
            rx_bytes_delta=500_000,
            tx_bytes_delta=200_000,
            rx_mbps=1.25,
            tx_mbps=0.75,
        )
        self.db.record_client_route_samples_batch(
            [
                (now_ts, "cli_phone", "route_main", "if_eu_1", 100_000, 20_000, 2.0, 0.5),
                (now_ts, "cli_laptop", "route_main", "if_eu_1", 50_000, 10_000, 1.0, 0.25),
                (now_ts, "cli_phone", "route_main", "if_us_2", 30_000, 5_000, 0.5, 0.1),
                (now_ts, "cli_phone", route_ai_id, "if_eu_1", 400_000, 80_000, 4.0, 1.0),
                (now_ts, "cli_phone", "direct", "", 999_999, 999_999, 99.0, 99.0),
            ],
            write_point=True,
        )

        # 1. Unfiltered snapshot: NO double-counting of shared tunnel if_eu_1!
        tree_all = self.monitor.get_tunnels_tree_snapshot(days=30)
        self.assertEqual(tree_all["days"], 30)
        self.assertFalse(tree_all["has_filter"])
        self.assertEqual(tree_all["client_ids"], [])
        self.assertEqual(tree_all["direction_ids"], [])

        tables_by_id = {t["id"]: t for t in tree_all["tables"]}
        tbl_nl = tables_by_id["tbl_main"]
        tbl_de = tables_by_id[tbl_de_id]

        # tbl_main: 1 ONLINE + 1 OFFLINE, avg_rtt_ms = 20.0 (only ONLINE), packet_loss = 50.0, outages = 2
        self.assertEqual(tbl_nl["online_count"], 1)
        self.assertEqual(tbl_nl["offline_count"], 1)
        self.assertEqual(tbl_nl["disabled_count"], 0)
        self.assertEqual(tbl_nl["total_count"], 2)
        self.assertFalse(tbl_nl["kill_switch_active"])
        self.assertEqual(tbl_nl["avg_rtt_ms"], 20.0)
        self.assertEqual(tbl_nl["packet_loss_pct"], 50.0)
        self.assertEqual(tbl_nl["outages_24h"], 2)

        nl_children = {t["id"]: t for t in tbl_nl["tunnels"]}
        # if_eu_1 inside tbl_main gets ONLY route_main traffic (150k RX, 30k TX), NOT route_ai!
        self.assertEqual(nl_children["if_eu_1"]["rx_bytes"], 150_000)
        self.assertEqual(nl_children["if_eu_1"]["tx_bytes"], 30_000)
        self.assertEqual(nl_children["if_eu_1"]["total_bytes"], 180_000)
        self.assertEqual(nl_children["if_eu_1"]["rx_mbps"], 3.0)
        self.assertEqual(nl_children["if_eu_1"]["tx_mbps"], 0.75)
        self.assertEqual(nl_children["if_us_2"]["rx_bytes"], 30_000)
        self.assertEqual(nl_children["if_us_2"]["tx_bytes"], 5_000)
        # Parent tbl_main is exact sum of its children
        self.assertEqual(tbl_nl["rx_bytes"], 180_000)
        self.assertEqual(tbl_nl["tx_bytes"], 35_000)
        self.assertEqual(tbl_nl["total_bytes"], 215_000)
        self.assertEqual(tbl_nl["rx_mbps"], 3.5)
        self.assertEqual(tbl_nl["tx_mbps"], 0.85)
        self.assertEqual(tbl_nl["total_mbps"], 4.35)

        # tbl_de: if_eu_1 gets ONLY route_ai traffic (400k RX, 80k TX)
        self.assertEqual(tbl_de["online_count"], 1)
        self.assertEqual(tbl_de["total_count"], 1)
        self.assertEqual(tbl_de["rx_bytes"], 400_000)
        self.assertEqual(tbl_de["tx_bytes"], 80_000)
        self.assertEqual(tbl_de["total_bytes"], 480_000)
        self.assertEqual(tbl_de["rx_mbps"], 4.0)
        self.assertEqual(tbl_de["tx_mbps"], 1.0)
        self.assertEqual(tbl_de["tunnels"][0]["rx_bytes"], 400_000)

        # Unassigned group ("Без таблицы") shows physical traffic when unfiltered
        unassigned = tree_all["unassigned"]
        self.assertIsNotNone(unassigned)
        self.assertEqual(unassigned["id"], "__unassigned__")
        self.assertEqual(unassigned["name"], "Без таблицы")
        self.assertEqual(unassigned["online_count"], 1)
        self.assertEqual(unassigned["total_count"], 1)
        self.assertEqual(unassigned["avg_rtt_ms"], 35.2)
        self.assertEqual(unassigned["rx_bytes"], 500_000)
        self.assertEqual(unassigned["tx_bytes"], 200_000)
        self.assertEqual(unassigned["total_bytes"], 700_000)
        self.assertEqual(unassigned["rx_mbps"], 1.25)
        self.assertEqual(unassigned["tx_mbps"], 0.75)

        # 2. Filtered by client_ids=["cli_phone"] and direction_ids=["route_main"]:
        tree_filt = self.monitor.get_tunnels_tree_snapshot(
            client_ids=["cli_phone"],
            direction_ids=["route_main"],
            days=30,
        )
        self.assertTrue(tree_filt["has_filter"])
        self.assertEqual(tree_filt["client_ids"], ["cli_phone"])
        self.assertEqual(tree_filt["direction_ids"], ["route_main"])
        filt_tables = {t["id"]: t for t in tree_filt["tables"]}
        # tbl_main gets ONLY cli_phone on route_main (100k+30k = 130k RX, 20k+5k = 25k TX)
        self.assertEqual(filt_tables["tbl_main"]["rx_bytes"], 130_000)
        self.assertEqual(filt_tables["tbl_main"]["tx_bytes"], 25_000)
        self.assertEqual(filt_tables["tbl_main"]["rx_mbps"], 2.5)
        self.assertEqual(filt_tables["tbl_main"]["tx_mbps"], 0.6)
        # tbl_de has NO matching route in direction_ids -> all zeros
        self.assertEqual(filt_tables[tbl_de_id]["rx_bytes"], 0)
        self.assertEqual(filt_tables[tbl_de_id]["tx_bytes"], 0)
        self.assertEqual(filt_tables[tbl_de_id]["rx_mbps"], 0.0)
        self.assertEqual(filt_tables[tbl_de_id]["tx_mbps"], 0.0)
        # Unassigned shows zeros when any filter is active
        self.assertIsNotNone(tree_filt["unassigned"])
        self.assertEqual(tree_filt["unassigned"]["rx_bytes"], 0)
        self.assertEqual(tree_filt["unassigned"]["tx_bytes"], 0)
        self.assertEqual(tree_filt["unassigned"]["total_bytes"], 0)
        self.assertEqual(tree_filt["unassigned"]["rx_mbps"], 0.0)
        self.assertEqual(tree_filt["unassigned"]["tx_mbps"], 0.0)
        self.assertEqual(tree_filt["unassigned"]["tunnels"][0]["rx_bytes"], 0)
        self.assertEqual(tree_filt["unassigned"]["tunnels"][0]["rx_mbps"], 0.0)

        # 3. When all tunnels are assigned to tables, unassigned is None
        self.store.update_table(
            tbl_de_id,
            name="Германия",
            interface_ids=["if_eu_1", if_free_id],
        )
        tree_no_unassigned = self.monitor.get_tunnels_tree_snapshot(days=30)
        self.assertIsNone(tree_no_unassigned["unassigned"])

    def test_cpu_metrics_collection_from_proc_stat(self) -> None:
        stat_path = self.proc_dir / "stat"
        # Tick 1: baseline ticks (total=6000, idle+iowait=4250, 2 cores)
        stat_path.write_text(
            "cpu  1000 100 500 4000 250 50 100 0 20 5\n"
            "cpu0 500 50 250 2000 125 25 50 0 10 2\n"
            "cpu1 500 50 250 2000 125 25 50 0 10 3\n",
            encoding="utf-8",
        )
        res1 = self.monitor.run_once()
        self.assertIsNone(res1["system"]["cpu_pct"])
        self.assertEqual(res1["system"]["cpu_cores"], 2)

        hist1 = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(len(hist1), 1)
        self.assertIsNone(hist1[0]["cpu_pct"])

        # Tick 2: +100 user, +50 system, +200 idle, +50 iowait -> d_total=400, d_idle=250 -> 37.5%
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        stat_path.write_text(
            "cpu  1100 100 550 4200 300 50 100 0 40 10\n"
            "cpu0 550 50 275 2100 150 25 50 0 20 5\n"
            "cpu1 550 50 275 2100 150 25 50 0 20 5\n",
            encoding="utf-8",
        )
        res2 = self.monitor.run_once()
        self.assertEqual(res2["system"]["cpu_pct"], 37.5)
        self.assertEqual(res2["system"]["cpu_cores"], 2)

        snap2 = self.monitor.get_system_snapshot()
        self.assertEqual(snap2["cpu_pct"], 37.5)
        self.assertEqual(snap2["cpu_cores"], 2)

        hist2 = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(len(hist2), 2)
        self.assertEqual(hist2[-1]["cpu_pct"], 37.5)

        # Tick 3: malformed /proc/stat does not break other system metrics
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        stat_path.write_text("malformed content\n", encoding="utf-8")
        res3 = self.monitor.run_once()
        self.assertIsNone(res3["system"]["cpu_pct"])
        self.assertIsNone(res3["system"]["cpu_cores"])
        self.assertEqual(res3["system"]["load1"], 0.25)
        self.assertEqual(res3["system"]["mem_total_kb"], 4096000)

    def test_tunnels_tree_snapshot_hours_windows_and_clamping(self) -> None:
        # Setup: if_eu_1 in tbl_main (via route_main), if_us_2 unassigned ("Без таблицы")
        now_ts = int(self.clock.now)
        self.monitor.run_once()

        t_30m = now_ts - 30 * 60
        t_3h = now_ts - 3 * 3600
        t_12h = now_ts - 12 * 3600
        t_5d = now_ts - 5 * 86400
        t_20d = now_ts - 20 * 86400

        # Unassigned tunnel physical samples across windows
        for ts_val, rx_b, tx_b in (
            (t_30m, 1_000, 200),
            (t_3h, 2_000, 400),
            (t_12h, 4_000, 800),
            (t_5d, 8_000, 1_600),
            (t_20d, 16_000, 3_200),
        ):
            self.db.record_tunnel_sample(
                ts_val,
                "if_us_2",
                status="DISABLED",
                handshake_age_sec=None,
                rtt_ms=None,
                packet_loss_pct=None,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
            )

        # Assigned tunnel 3D route samples across windows
        self.db.record_client_route_samples_batch(
            [
                (t_30m, "cli_phone", "route_main", "if_eu_1", 10_000, 1_000, 1.0, 0.1),
                (t_3h, "cli_phone", "route_main", "if_eu_1", 20_000, 2_000, 1.0, 0.1),
                (t_12h, "cli_phone", "route_main", "if_eu_1", 40_000, 4_000, 1.0, 0.1),
                (t_5d, "cli_phone", "route_main", "if_eu_1", 80_000, 8_000, 1.0, 0.1),
                (t_20d, "cli_phone", "route_main", "if_eu_1", 160_000, 16_000, 1.0, 0.1),
            ],
            write_point=True,
        )

        # 1h window
        tree_1h = self.monitor.get_tunnels_tree_snapshot(hours=1)
        self.assertEqual(tree_1h["hours"], 1)
        self.assertIsNone(tree_1h["days"])
        tbl_1h = {t["id"]: t for t in tree_1h["tables"]}["tbl_main"]
        self.assertEqual(tbl_1h["rx_bytes"], 10_000)
        self.assertEqual(tbl_1h["tx_bytes"], 1_000)
        self.assertEqual(tbl_1h["total_bytes"], 11_000)
        self.assertEqual(tbl_1h["tunnels"][0]["rx_bytes"], 10_000)
        self.assertEqual(tbl_1h["tunnels"][0]["tx_bytes"], 1_000)
        self.assertIsNotNone(tree_1h["unassigned"])
        self.assertEqual(tree_1h["unassigned"]["rx_bytes"], 1_000)
        self.assertEqual(tree_1h["unassigned"]["tx_bytes"], 200)
        self.assertEqual(tree_1h["unassigned"]["total_bytes"], 1_200)

        # 6h window (t_30m + t_3h)
        tree_6h = self.monitor.get_tunnels_tree_snapshot(hours=6)
        self.assertEqual(tree_6h["hours"], 6)
        self.assertIsNone(tree_6h["days"])
        tbl_6h = {t["id"]: t for t in tree_6h["tables"]}["tbl_main"]
        self.assertEqual(tbl_6h["rx_bytes"], 30_000)
        self.assertEqual(tbl_6h["tx_bytes"], 3_000)
        self.assertEqual(tbl_6h["total_bytes"], 33_000)
        self.assertEqual(tree_6h["unassigned"]["rx_bytes"], 3_000)
        self.assertEqual(tree_6h["unassigned"]["tx_bytes"], 600)

        # 24h window (t_30m + t_3h + t_12h)
        tree_24h = self.monitor.get_tunnels_tree_snapshot(hours=24)
        self.assertEqual(tree_24h["hours"], 24)
        self.assertIsNone(tree_24h["days"])
        tbl_24h = {t["id"]: t for t in tree_24h["tables"]}["tbl_main"]
        self.assertEqual(tbl_24h["rx_bytes"], 70_000)
        self.assertEqual(tbl_24h["tx_bytes"], 7_000)
        self.assertEqual(tree_24h["unassigned"]["rx_bytes"], 7_000)
        self.assertEqual(tree_24h["unassigned"]["tx_bytes"], 1_400)

        # Clamping hours=9999 -> 240 (includes t_5d, excludes t_20d)
        tree_max_h = self.monitor.get_tunnels_tree_snapshot(hours=9999)
        self.assertEqual(tree_max_h["hours"], 240)
        self.assertIsNone(tree_max_h["days"])
        tbl_max_h = {t["id"]: t for t in tree_max_h["tables"]}["tbl_main"]
        self.assertEqual(tbl_max_h["rx_bytes"], 150_000)
        self.assertEqual(tbl_max_h["tx_bytes"], 15_000)
        self.assertEqual(tree_max_h["unassigned"]["rx_bytes"], 15_000)
        self.assertEqual(tree_max_h["unassigned"]["tx_bytes"], 3_000)

        # Clamping hours=0 -> 1
        tree_min_h = self.monitor.get_tunnels_tree_snapshot(hours=0)
        self.assertEqual(tree_min_h["hours"], 1)
        self.assertIsNone(tree_min_h["days"])

        # days=30 (includes all 5 samples; hours is None)
        tree_30d = self.monitor.get_tunnels_tree_snapshot(days=30)
        self.assertEqual(tree_30d["days"], 30)
        self.assertIsNone(tree_30d["hours"])
        tbl_30d = {t["id"]: t for t in tree_30d["tables"]}["tbl_main"]
        self.assertEqual(tbl_30d["rx_bytes"], 310_000)
        self.assertEqual(tbl_30d["tx_bytes"], 31_000)
        self.assertEqual(tree_30d["unassigned"]["rx_bytes"], 31_000)
        self.assertEqual(tree_30d["unassigned"]["tx_bytes"], 6_200)

    def test_clients_snapshot_hours_windows(self) -> None:
        now_ts = int(self.clock.now)
        self.monitor.run_once()

        for ts_val, rx_b, tx_b in (
            (now_ts - 30 * 60, 1_000, 500),
            (now_ts - 3 * 3600, 2_000, 1_000),
            (now_ts - 12 * 3600, 4_000, 2_000),
            (now_ts - 20 * 86400, 8_000, 4_000),
        ):
            self.db.record_client_sample(
                ts_val,
                "cli_phone",
                online=True,
                handshake_age_sec=10,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
            )

        snap_1h = {c["id"]: c for c in self.monitor.get_clients_snapshot(hours=1)}["cli_phone"]
        self.assertEqual(snap_1h["total_rx_bytes"], 1_000)
        self.assertEqual(snap_1h["total_tx_bytes"], 500)
        self.assertEqual(snap_1h["total_bytes"], 1_500)

        snap_6h = {c["id"]: c for c in self.monitor.get_clients_snapshot(hours=6)}["cli_phone"]
        self.assertEqual(snap_6h["total_rx_bytes"], 3_000)
        self.assertEqual(snap_6h["total_tx_bytes"], 1_500)
        self.assertEqual(snap_6h["total_bytes"], 4_500)

        snap_24h = {c["id"]: c for c in self.monitor.get_clients_snapshot(hours=24)}["cli_phone"]
        self.assertEqual(snap_24h["total_rx_bytes"], 7_000)
        self.assertEqual(snap_24h["total_tx_bytes"], 3_500)
        self.assertEqual(snap_24h["total_bytes"], 10_500)

        # Clamped at 240h (excludes 20d sample)
        snap_clamped = {c["id"]: c for c in self.monitor.get_clients_snapshot(hours=9999)}["cli_phone"]
        self.assertEqual(snap_clamped["total_rx_bytes"], 7_000)
        self.assertEqual(snap_clamped["total_tx_bytes"], 3_500)
        self.assertEqual(snap_clamped["total_bytes"], 10_500)

        snap_30d = {c["id"]: c for c in self.monitor.get_clients_snapshot(days=30)}["cli_phone"]
        self.assertEqual(snap_30d["total_rx_bytes"], 15_000)
        self.assertEqual(snap_30d["total_tx_bytes"], 7_500)
        self.assertEqual(snap_30d["total_bytes"], 22_500)

    def test_client_routes_snapshot_hours_windows(self) -> None:
        now_ts = int(self.clock.now)
        self.monitor.run_once()

        self.db.record_client_route_samples_batch(
            [
                (now_ts - 30 * 60, "cli_phone", "route_main", "if_eu_1", 1_000, 100, 0.5, 0.05),
                (now_ts - 3 * 3600, "cli_phone", "route_main", "if_eu_1", 2_000, 200, 1.0, 0.1),
                (now_ts - 12 * 3600, "cli_phone", "route_main", "if_eu_1", 4_000, 400, 1.5, 0.15),
                (now_ts - 10 * 86400, "cli_phone", "route_main", "if_eu_1", 8_000, 800, 2.0, 0.2),
            ],
            write_point=True,
        )

        def _row(items: list[dict[str, Any]]) -> dict[str, Any]:
            return {r["direction_id"]: r for r in items}["route_main"]

        row_1h = _row(self.monitor.get_client_routes_snapshot(client_id="cli_phone", hours=1))
        self.assertEqual(row_1h["rx_bytes"], 1_000)
        self.assertEqual(row_1h["tx_bytes"], 100)
        self.assertEqual(row_1h["total_bytes"], 1_100)

        row_6h = _row(self.monitor.get_client_routes_snapshot(client_id="cli_phone", hours=6))
        self.assertEqual(row_6h["rx_bytes"], 3_000)
        self.assertEqual(row_6h["tx_bytes"], 300)
        self.assertEqual(row_6h["total_bytes"], 3_300)

        row_24h = _row(self.monitor.get_client_routes_snapshot(client_id="cli_phone", hours=24))
        self.assertEqual(row_24h["rx_bytes"], 7_000)
        self.assertEqual(row_24h["tx_bytes"], 700)
        self.assertEqual(row_24h["total_bytes"], 7_700)

        row_30d = _row(self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30))
        self.assertEqual(row_30d["rx_bytes"], 15_000)
        self.assertEqual(row_30d["tx_bytes"], 1_500)
        self.assertEqual(row_30d["total_bytes"], 16_500)

        # Full matrix (client_id=None) also respects hours
        all_1h = {
            (r["client_id"], r["direction_id"]): r
            for r in self.monitor.get_client_routes_snapshot(hours=1)
        }
        self.assertEqual(all_1h[("cli_phone", "route_main")]["total_bytes"], 1_100)

    def test_host_sys_net_two_ticks_capacity_priority_and_history(self) -> None:
        sys_net = Path(self.tmpdir.name) / "host_sys_net"
        _create_fake_sys_net_iface(
            sys_net,
            "lo",
            rx_bytes=9_999_999,
            tx_bytes=9_999_999,
            operstate="unknown",
        )
        _create_fake_sys_net_iface(
            sys_net,
            "docker0",
            rx_bytes=5_000_000,
            tx_bytes=5_000_000,
            operstate="up",
            speed=10000,
        )
        _create_fake_sys_net_iface(
            sys_net,
            "eth0",
            rx_bytes=10_000_000,
            tx_bytes=5_000_000,
            operstate="up",
            speed=1000,
            has_device=True,
        )

        monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(healthcheck_interval=15),
            rules_executor=NetRulesExecutor(self.docker),
            proc_root=self.proc_dir,
            host_sys_net_root=sys_net,
            time_fn=self.clock,
        )

        # Tick 1: baseline only -> rates and deltas are None, capacity detected from link speed
        self.executed_cmds.clear()
        res1 = monitor.run_once()
        sys1 = res1["system"]
        self.assertEqual(sys1["net_iface"], "eth0")
        self.assertEqual(sys1["net_source"], "host")
        self.assertEqual(sys1["net_link_speed_mbps"], 1000.0)
        self.assertEqual(sys1["net_capacity_mbps"], 1000.0)
        self.assertEqual(sys1["net_capacity_source"], "detected")
        self.assertIsNone(sys1["net_rx_mbps"])
        self.assertIsNone(sys1["net_tx_mbps"])
        self.assertIsNone(sys1["net_total_mbps"])
        self.assertIsNone(sys1["net_used_pct"])
        self.assertEqual(sys1["conntrack_count"], 412)
        self.assertEqual(sys1["conntrack_max"], 65536)

        # Verify lightweight conntrack-only exec was used (no ---ROUTE--- fallback query)
        ct_cmds = [c for c in self.executed_cmds if len(c) >= 6 and "nf_conntrack_count" in c[-1]]
        self.assertEqual(len(ct_cmds), 1)
        self.assertNotIn("---ROUTE---", ct_cmds[0][-1])

        hist1 = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(len(hist1), 1)
        self.assertIsNone(hist1[0]["net_rx_mbps"])
        self.assertIsNone(hist1[0]["net_tx_mbps"])
        self.assertIsNone(hist1[0]["net_rx_bytes_delta"])
        self.assertIsNone(hist1[0]["net_tx_bytes_delta"])

        # Tick 2 (+15s): +150 MB RX (= 80 Mbps), +75 MB TX (= 40 Mbps)
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        (sys_net / "eth0" / "statistics" / "rx_bytes").write_text("160000000\n", encoding="utf-8")
        (sys_net / "eth0" / "statistics" / "tx_bytes").write_text("80000000\n", encoding="utf-8")

        res2 = monitor.run_once()
        sys2 = res2["system"]
        self.assertEqual(sys2["net_iface"], "eth0")
        self.assertEqual(sys2["net_source"], "host")
        self.assertEqual(sys2["net_rx_mbps"], 80.0)
        self.assertEqual(sys2["net_tx_mbps"], 40.0)
        self.assertEqual(sys2["net_total_mbps"], 120.0)
        self.assertEqual(sys2["net_capacity_mbps"], 1000.0)
        self.assertEqual(sys2["net_capacity_source"], "detected")
        # Full-Duplex: max(80.0, 40.0) / 1000.0 * 100 = 8.0%
        self.assertEqual(sys2["net_used_pct"], 8.0)

        hist2 = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(len(hist2), 2)
        self.assertEqual(hist2[-1]["net_rx_mbps"], 80.0)
        self.assertEqual(hist2[-1]["net_tx_mbps"], 40.0)
        self.assertEqual(hist2[-1]["net_rx_bytes_delta"], 150_000_000)
        self.assertEqual(hist2[-1]["net_tx_bytes_delta"], 75_000_000)

    def test_amnezia_fallback_network_metrics_when_host_sys_net_missing(self) -> None:
        missing_sys_net = Path(self.tmpdir.name) / "nonexistent_sys_net"
        self.mock_conntrack_stdout = (
            "412\n"
            "65536\n"
            "---ROUTE---\n"
            "default via 172.29.172.1 dev eth1\n"
            "---DEV---\n"
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0\n"
            "  eth0:   50000     500    0    0    0     0          0         0    60000     600    0    0    0     0       0          0\n"
            "  eth1: 1000000    1000    0    0    0     0          0         0  2000000    2000    0    0    0     0       0          0\n"
        )

        monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(healthcheck_interval=15, server_network_capacity_mbps=200.0),
            rules_executor=NetRulesExecutor(self.docker),
            proc_root=self.proc_dir,
            host_sys_net_root=missing_sys_net,
            time_fn=self.clock,
        )

        # Tick 1: baseline via combined single docker exec
        self.executed_cmds.clear()
        res1 = monitor.run_once()
        sys1 = res1["system"]
        self.assertEqual(sys1["conntrack_count"], 412)
        self.assertEqual(sys1["conntrack_max"], 65536)
        self.assertEqual(sys1["net_iface"], "eth1")
        self.assertEqual(sys1["net_source"], "amnezia")
        self.assertIsNone(sys1["net_link_speed_mbps"])
        self.assertEqual(sys1["net_capacity_mbps"], 200.0)
        self.assertEqual(sys1["net_capacity_source"], "env")
        self.assertIsNone(sys1["net_rx_mbps"])
        self.assertIsNone(sys1["net_tx_mbps"])
        self.assertIsNone(sys1["net_used_pct"])

        ct_cmds = [c for c in self.executed_cmds if len(c) >= 6 and "nf_conntrack_count" in c[-1]]
        self.assertEqual(len(ct_cmds), 1)
        self.assertIn("---ROUTE---", ct_cmds[0][-1])
        self.assertIn("---DEV---", ct_cmds[0][-1])

        # Tick 2 (+15s): eth1 RX +37.5 MB (= 20 Mbps), TX +93.75 MB (= 50 Mbps)
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        self.mock_conntrack_stdout = (
            "500\n"
            "65536\n"
            "---ROUTE---\n"
            "default via 172.29.172.1 dev eth1\n"
            "---DEV---\n"
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0\n"
            "  eth0:   50000     500    0    0    0     0          0         0    60000     600    0    0    0     0       0          0\n"
            "  eth1: 38500000   2000    0    0    0     0          0         0 95750000    4000    0    0    0     0       0          0\n"
        )
        res2 = monitor.run_once()
        sys2 = res2["system"]
        self.assertEqual(sys2["conntrack_count"], 500)
        self.assertEqual(sys2["net_iface"], "eth1")
        self.assertEqual(sys2["net_source"], "amnezia")
        self.assertIsNone(sys2["net_link_speed_mbps"])
        self.assertEqual(sys2["net_rx_mbps"], 20.0)
        self.assertEqual(sys2["net_tx_mbps"], 50.0)
        self.assertEqual(sys2["net_total_mbps"], 70.0)
        self.assertEqual(sys2["net_capacity_mbps"], 200.0)
        self.assertEqual(sys2["net_capacity_source"], "env")
        # Full-Duplex: max(20.0, 50.0) / 200.0 * 100 = 25.0%
        self.assertEqual(sys2["net_used_pct"], 25.0)

        hist = self.db.get_system_history(hours=24, now_ts=int(self.clock.now))
        self.assertEqual(hist[-1]["net_rx_mbps"], 20.0)
        self.assertEqual(hist[-1]["net_tx_mbps"], 50.0)
        self.assertEqual(hist[-1]["net_rx_bytes_delta"], 37_500_000)
        self.assertEqual(hist[-1]["net_tx_bytes_delta"], 93_750_000)

    def test_network_interface_change_resets_baseline_without_spike(self) -> None:
        sys_net = Path(self.tmpdir.name) / "host_sys_net_switch"
        _create_fake_sys_net_iface(
            sys_net,
            "eth0",
            rx_bytes=10_000_000,
            tx_bytes=10_000_000,
            operstate="up",
            speed=1000,
            has_device=True,
        )
        _create_fake_sys_net_iface(
            sys_net,
            "eth1",
            rx_bytes=500_000_000,
            tx_bytes=500_000_000,
            operstate="down",
            speed=1000,
            has_device=True,
        )
        monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(healthcheck_interval=15),
            rules_executor=NetRulesExecutor(self.docker),
            proc_root=self.proc_dir,
            host_sys_net_root=sys_net,
            time_fn=self.clock,
        )

        # Tick 1 & Tick 2 on eth0
        monitor.run_once()
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        (sys_net / "eth0" / "statistics" / "rx_bytes").write_text("28750000\n", encoding="utf-8")
        res2 = monitor.run_once()
        self.assertEqual(res2["system"]["net_iface"], "eth0")
        self.assertEqual(res2["system"]["net_rx_mbps"], 10.0)

        # Switch active NIC: eth0 goes down, eth1 comes up with huge absolute counters
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        (sys_net / "eth0" / "operstate").write_text("down\n", encoding="utf-8")
        (sys_net / "eth1" / "operstate").write_text("up\n", encoding="utf-8")
        res3 = monitor.run_once()
        self.assertEqual(res3["system"]["net_iface"], "eth1")
        self.assertIsNone(res3["system"]["net_rx_mbps"])
        self.assertIsNone(res3["system"]["net_tx_mbps"])
        self.assertIsNone(res3["system"]["net_total_mbps"])
        self.assertIsNone(res3["system"]["net_used_pct"])

        # Tick 4 on eth1 (+18.75 MB RX = 10 Mbps)
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        (sys_net / "eth1" / "statistics" / "rx_bytes").write_text("518750000\n", encoding="utf-8")
        res4 = monitor.run_once()
        self.assertEqual(res4["system"]["net_iface"], "eth1")
        self.assertEqual(res4["system"]["net_rx_mbps"], 10.0)
        self.assertEqual(res4["system"]["net_tx_mbps"], 0.0)

    def test_refresh_system_network_capacity_and_runtime(self) -> None:
        sys_net = Path(self.tmpdir.name) / "host_sys_net_refresh"
        _create_fake_sys_net_iface(
            sys_net,
            "eth0",
            rx_bytes=1_000_000,
            tx_bytes=1_000_000,
            operstate="up",
            speed=1000,
            has_device=True,
        )
        monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,  # type: ignore[arg-type]
            self.db,
            env=EnvConfig(healthcheck_interval=15, server_network_capacity_mbps=500.0),
            rules_executor=NetRulesExecutor(self.docker),
            proc_root=self.proc_dir,
            host_sys_net_root=sys_net,
            time_fn=self.clock,
        )

        # Before first tick: probes host sysfs once and resolves ENV priority over detected speed
        rt_pre = monitor.get_system_network_runtime()
        self.assertEqual(rt_pre["net_iface"], "eth0")
        self.assertEqual(rt_pre["net_source"], "host")
        self.assertEqual(rt_pre["net_link_speed_mbps"], 1000.0)
        self.assertEqual(rt_pre["env_capacity_mbps"], 500.0)
        self.assertEqual(rt_pre["net_capacity_mbps"], 500.0)
        self.assertEqual(rt_pre["net_capacity_source"], "env")
        self.assertIsNone(rt_pre["net_rx_mbps"])
        self.assertIsNone(rt_pre["net_used_pct"])
        self.assertEqual(monitor.get_system_snapshot(), {})

        # Run 2 ticks: RX +187.5 MB (= 100 Mbps), TX +93.75 MB (= 50 Mbps)
        monitor.run_once()
        self.clock.advance(15)
        self.mock_awg_handshake = int(self.clock.now) - 2
        (sys_net / "eth0" / "statistics" / "rx_bytes").write_text("188500000\n", encoding="utf-8")
        (sys_net / "eth0" / "statistics" / "tx_bytes").write_text("94750000\n", encoding="utf-8")
        monitor.run_once()

        snap_env = monitor.get_system_snapshot()
        self.assertEqual(snap_env["net_rx_mbps"], 100.0)
        self.assertEqual(snap_env["net_tx_mbps"], 50.0)
        self.assertEqual(snap_env["net_capacity_mbps"], 500.0)
        self.assertEqual(snap_env["net_capacity_source"], "env")
        self.assertEqual(snap_env["net_used_pct"], 20.0)

        # Apply manual override in SettingsStore and refresh immediately without waiting for next tick
        self.store.update_server_settings({"network_capacity_mbps": 200})
        rt_manual = monitor.refresh_system_network_capacity()
        self.assertEqual(rt_manual["net_capacity_mbps"], 200.0)
        self.assertEqual(rt_manual["net_capacity_source"], "manual")
        self.assertEqual(rt_manual["net_used_pct"], 50.0)
        self.assertEqual(rt_manual["env_capacity_mbps"], 500.0)

        snap_manual = monitor.get_system_snapshot()
        self.assertEqual(snap_manual["net_capacity_mbps"], 200.0)
        self.assertEqual(snap_manual["net_capacity_source"], "manual")
        self.assertEqual(snap_manual["net_used_pct"], 50.0)

        # Clear manual override -> immediately falls back to ENV (500 Mbps)
        self.store.update_server_settings({"network_capacity_mbps": None})
        rt_back = monitor.refresh_system_network_capacity()
        self.assertEqual(rt_back["net_capacity_mbps"], 500.0)
        self.assertEqual(rt_back["net_capacity_source"], "env")
        self.assertEqual(rt_back["net_used_pct"], 20.0)
        self.assertEqual(monitor.get_system_snapshot()["net_capacity_source"], "env")

    def test_tunnels_tree_snapshot_separates_manual_and_cascade_pause_from_kill_switch(self) -> None:
        # Setup 3 tables:
        # - tbl_main (enabled=True, [if_eu_1 enabled=True]): tests Kill-Switch when if_eu_1 is OFFLINE
        # - tbl_manual_off (enabled=False, [if_eu_1 enabled=True]): manually disabled -> NEVER Kill-Switch
        # - tbl_cascade_paused (enabled=True, [if_us_2 enabled=False]): all tunnels disabled -> cascade pause, NEVER Kill-Switch
        tbl_manual_off = self.store.create_table(
            name="Отключённая таблица",
            interface_ids=["if_eu_1"],
            enabled=False,
        )
        tbl_cascade_paused = self.store.create_table(
            name="На паузе по туннелям",
            interface_ids=["if_us_2"],
            enabled=True,
        )

        # Populate runtime tunnel states and simulate if_eu_1 failing to OFFLINE while if_us_2 is DISABLED
        self.monitor.run_once()
        with self.monitor._state_lock:
            self.monitor._tunnel_states["if_eu_1"].status = "OFFLINE"
            self.monitor._tunnel_states["if_eu_1"].snapshot["status"] = "OFFLINE"
            self.monitor._tunnel_states["if_us_2"].status = "DISABLED"
            self.monitor._tunnel_states["if_us_2"].snapshot["status"] = "DISABLED"

        tree_offline = self.monitor.get_tunnels_tree_snapshot(days=30)
        by_id = {t["id"]: t for t in tree_offline["tables"]}

        # 1. Manually disabled table -> kill_switch_active=False even with OFFLINE tunnel
        t_manual = by_id[tbl_manual_off["id"]]
        self.assertFalse(t_manual["enabled"])
        self.assertFalse(t_manual["effective_enabled"])
        self.assertFalse(t_manual["cascade_disabled"])
        self.assertEqual(t_manual["disabled_reasons"], ["manual"])
        self.assertFalse(t_manual["kill_switch_active"])

        # 2. Cascade-paused table (all tunnels disabled) -> kill_switch_active=False
        t_paused = by_id[tbl_cascade_paused["id"]]
        self.assertTrue(t_paused["enabled"])
        self.assertFalse(t_paused["effective_enabled"])
        self.assertTrue(t_paused["cascade_disabled"])
        self.assertEqual(t_paused["disabled_reasons"], ["no_enabled_interfaces"])
        self.assertFalse(t_paused["kill_switch_active"])

        # 3. Active table with enabled OFFLINE tunnel -> kill_switch_active=True
        t_ks = by_id["tbl_main"]
        self.assertTrue(t_ks["enabled"])
        self.assertTrue(t_ks["effective_enabled"])
        self.assertFalse(t_ks["cascade_disabled"])
        self.assertEqual(t_ks["disabled_reasons"], [])
        self.assertTrue(t_ks["kill_switch_active"])

        # 4. When if_eu_1 recovers to ONLINE -> tbl_main kill_switch_active becomes False
        with self.monitor._state_lock:
            self.monitor._tunnel_states["if_eu_1"].status = "ONLINE"
            self.monitor._tunnel_states["if_eu_1"].snapshot["status"] = "ONLINE"
        tree_online = self.monitor.get_tunnels_tree_snapshot(days=30)
        by_id_online = {t["id"]: t for t in tree_online["tables"]}
        self.assertFalse(by_id_online["tbl_main"]["kill_switch_active"])
        self.assertTrue(by_id_online["tbl_main"]["effective_enabled"])
        self.assertFalse(by_id_online[tbl_manual_off["id"]]["kill_switch_active"])
        self.assertFalse(by_id_online[tbl_manual_off["id"]]["effective_enabled"])

    def test_get_clients_snapshot_returns_live_enabled_and_is_admin_and_signatures(self) -> None:
        # 1. Fallback path (before first run_once): reads enabled and is_admin directly from store
        self.store.set_client_admin("cli_phone", True)
        self.store.toggle_client("cli_laptop", False)

        fallback_snap = {c["id"]: c for c in self.monitor.get_clients_snapshot()}
        self.assertTrue(fallback_snap["cli_phone"]["enabled"])
        self.assertTrue(fallback_snap["cli_phone"]["is_admin"])
        self.assertFalse(fallback_snap["cli_laptop"]["enabled"])
        self.assertFalse(fallback_snap["cli_laptop"]["is_admin"])

        # 2. After run_once (Step D): snapshot includes enabled and is_admin
        res = self.monitor.run_once()
        tick_snap = {c["id"]: c for c in res["clients"]}
        self.assertTrue(tick_snap["cli_phone"]["enabled"])
        self.assertTrue(tick_snap["cli_phone"]["is_admin"])
        self.assertFalse(tick_snap["cli_laptop"]["enabled"])
        self.assertFalse(tick_snap["cli_laptop"]["is_admin"])

        # 3. Immediate reflection after toggle/admin mutation WITHOUT waiting for next tick
        self.store.toggle_client("cli_laptop", True)
        self.store.set_client_admin("cli_laptop", True)
        self.store.toggle_client("cli_phone", False)

        live_snap = {c["id"]: c for c in self.monitor.get_clients_snapshot()}
        self.assertFalse(live_snap["cli_phone"]["enabled"])
        self.assertFalse(live_snap["cli_phone"]["is_admin"])
        self.assertTrue(live_snap["cli_laptop"]["enabled"])
        self.assertTrue(live_snap["cli_laptop"]["is_admin"])

        # 4. Client signatures: enabled affects topology+full; is_admin affects full only
        base_clients = [
            {
                "id": "cli_1",
                "public_key": "PK1",
                "name": "Alice",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": False,
            }
        ]
        admin_only_changed = [{**base_clients[0], "is_admin": True}]
        enabled_changed = [{**base_clients[0], "enabled": False}]

        self.assertEqual(
            HealthMonitor._client_topology_signature(base_clients),
            HealthMonitor._client_topology_signature(admin_only_changed),
        )
        self.assertNotEqual(
            HealthMonitor._client_full_signature(base_clients),
            HealthMonitor._client_full_signature(admin_only_changed),
        )
        self.assertNotEqual(
            HealthMonitor._client_topology_signature(base_clients),
            HealthMonitor._client_topology_signature(enabled_changed),
        )
        self.assertNotEqual(
            HealthMonitor._client_full_signature(base_clients),
            HealthMonitor._client_full_signature(enabled_changed),
        )

    def test_route_stats_exclude_cascade_paused_routes_while_preserving_history(self) -> None:
        tbl_off = self.store.create_table(
            name="Отключённая таблица",
            interface_ids=["if_eu_1"],
            enabled=False,
        )
        ipset_off = self.store.create_ipset(
            name="Отключённый список",
            ipset_id="disabled_set",
            manual_entries=["1.1.1.1/32"],
            enabled=False,
        )
        route_paused_tbl, _ = self.store.create_route(
            name="Пауза по таблице",
            priority=20.0,
            enabled=True,
            client_ids=[],
            ipset_ids=[],
            action="table",
            table_id=tbl_off["id"],
        )
        route_paused_ipset, _ = self.store.create_route(
            name="Пауза по списку",
            priority=30.0,
            enabled=True,
            client_ids=[],
            ipset_ids=[ipset_off["id"]],
            action="table",
            table_id="tbl_main",
        )

        self.direction_marks = allocate_direction_marks(
            self.store.get_snapshot()["routes"],
            existing_map=self.direction_marks,
        )
        self.apply_engine.direction_marks = dict(self.direction_marks)

        res = self.monitor.run_once()
        active_route_ids = [r["id"] for r in res["routes"]]
        self.assertIn("route_main", active_route_ids)
        self.assertIn("direct", active_route_ids)
        self.assertIn("local", active_route_ids)
        self.assertNotIn(route_paused_tbl["id"], active_route_ids)
        self.assertNotIn(route_paused_ipset["id"], active_route_ids)

        # Without historical DB traffic, cascade-paused routes are omitted from per-client breakdown
        client_dirs_no_hist = [
            item["direction_id"]
            for item in self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30)
        ]
        self.assertIn("route_main", client_dirs_no_hist)
        self.assertNotIn(route_paused_tbl["id"], client_dirs_no_hist)
        self.assertNotIn(route_paused_ipset["id"], client_dirs_no_hist)

        # Historical traffic for a paused route is still returned via extra_dirs
        self.db.record_client_route_samples_batch(
            [(int(self.clock.now), "cli_phone", route_paused_tbl["id"], 12_000, 3_000, 0.0, 0.0)],
            write_point=True,
        )
        client_snap_with_hist = {
            item["direction_id"]: item
            for item in self.monitor.get_client_routes_snapshot(client_id="cli_phone", days=30)
        }
        self.assertIn(route_paused_tbl["id"], client_snap_with_hist)
        self.assertEqual(client_snap_with_hist[route_paused_tbl["id"]]["rx_bytes"], 12_000)
        self.assertEqual(client_snap_with_hist[route_paused_tbl["id"]]["tx_bytes"], 3_000)
        self.assertEqual(
            client_snap_with_hist[route_paused_tbl["id"]]["direction_name"],
            "Пауза по таблице",
        )


if __name__ == "__main__":
    unittest.main()
