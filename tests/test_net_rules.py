"""Comprehensive unit tests for `mynet.net_rules`."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
import unittest

from mynet.constants import (
    BLACKHOLE_ROUTE_TABLE,
    CLIENT_OTHER_ID,
    CONNMARK_FULL_MASK,
    CONNMARK_HIGH_MASK,
    CONNMARK_LOW_MASK,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DIR_ROUTE_MAX_INDEX,
    DIR_ROUTE_MIN_INDEX,
    DROP_MARK,
    IP_RULE_BASE_PRIORITY,
    IP_RULE_BLOCK_SIZE,
    IP_RULE_FWMARK_OFFSET,
    IP_RULE_MAX_PRIORITY,
    IP_RULE_OIF_OFFSET,
    IPTABLES_CLASSIFY_CHAIN,
    IPTABLES_FILTER_FORWARD_CHAIN,
    IPTABLES_MANGLE_FORWARD_CHAIN,
    IPTABLES_MANGLE_INPUT_CHAIN,
    IPTABLES_MANGLE_OUTPUT_CHAIN,
    IPTABLES_MANGLE_PREROUTING_CHAIN,
    IPTABLES_NAT_POSTROUTING_CHAIN,
    IPTABLES_NAT_PREROUTING_CHAIN,
    IPTABLES_RECLASSIFY_CHAIN,
    IPTABLES_SNI_CHAIN,
    IPTABLES_STATS_CHAIN,
    IPTABLES_STATS_CLIENT_IN_PREFIX,
    IPTABLES_STATS_CLIENT_OUT_PREFIX,
    IPTABLES_STATS_IN_CHAIN,
    IPTABLES_STATS_OTHER_IN_CHAIN,
    IPTABLES_STATS_OTHER_OUT_CHAIN,
    IPTABLES_STATS_OUT_CHAIN,
    IPTABLES_WAIT_SECONDS,
    ROUTE_TABLE_MIN,
    TRAFFIC_LOG_NFLOG_GROUP,
    TUNNEL_MARK_BASE,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.net_rules import (
    ClientRouteCounter,
    IpRuleEntry,
    NetRulesExecutor,
    StatsSnapshot,
    TrafficCounter,
    allocate_direction_marks,
    build_network_plan,
    parse_ip_rule_list,
    parse_mynet_iface_index,
    parse_mynet_mangle_stats_output,
    parse_mynet_stats_output,
    select_ip_rule_base_priority,
    tunnel_fwmark,
    tunnel_route_table,
)


def _sample_settings(
    *,
    interfaces: list[dict[str, Any]] | None = None,
    tables: list[dict[str, Any]] | None = None,
    routes: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
    ipsets: list[dict[str, Any]] | None = None,
    domain_groups: list[dict[str, Any]] | None = None,
    amnezia: dict[str, Any] | None = None,
    dns: dict[str, Any] | None = None,
    traffic_log: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "schema_version": 1,
        "amnezia": amnezia
        if amnezia is not None
        else {
            "container_name": "amnezia-awg2",
            "interface": "awg0",
            "gateway_ip": "10.8.1.1",
            "subnet": "10.8.1.0/24",
            "dns_ip": "10.8.1.1",
        },
        "clients": clients
        if clients is not None
        else [
            {
                "id": "cli_1",
                "public_key": "pk1",
                "name": "Phone",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_2",
                "public_key": "pk2",
                "name": "Laptop",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
            },
            {
                "id": "cli_gone",
                "public_key": "pk3",
                "name": "Deleted",
                "ip": "10.8.1.4",
                "present_in_amnezia": False,
            },
        ],
        "interfaces": interfaces
        if interfaces is not None
        else [
            {"id": "if_0", "name": "EU-0", "linux_iface": "mynet0", "enabled": True},
            {"id": "if_1", "name": "EU-1", "linux_iface": "mynet1", "enabled": True},
            {"id": "if_2", "name": "EU-2", "linux_iface": "mynet2", "enabled": True},
        ],
        "tables": tables
        if tables is not None
        else [
            {"id": "tbl_1", "name": "Single", "interface_ids": ["if_0"]},
            {"id": "tbl_2", "name": "Pair", "interface_ids": ["if_0", "if_1"]},
            {"id": "tbl_3", "name": "Triple", "interface_ids": ["if_0", "if_1", "if_2"]},
        ],
        "ipsets": ipsets
        if ipsets is not None
        else [
            {"id": "set_a", "name": "Set A", "urls": [], "manual_entries": ["1.1.1.1"]},
            {"id": "set_b", "name": "Set B", "urls": [], "manual_entries": ["8.8.8.8"]},
        ],
        "routes": routes if routes is not None else [],
    }
    if domain_groups is not None:
        cfg["domain_groups"] = domain_groups
    if dns is not None:
        cfg["dns"] = dns
    if traffic_log is not None:
        cfg["traffic_log"] = traffic_log
    return cfg


class HelperFunctionsTests(unittest.TestCase):
    def test_iface_index_fwmark_and_table(self) -> None:
        self.assertEqual(parse_mynet_iface_index("mynet0"), 0)
        self.assertEqual(parse_mynet_iface_index("mynet1"), 1)
        self.assertEqual(parse_mynet_iface_index("mynet98"), 98)
        self.assertEqual(tunnel_fwmark(0), TUNNEL_MARK_BASE)
        self.assertEqual(tunnel_fwmark(5), TUNNEL_MARK_BASE + 5)
        self.assertEqual(tunnel_route_table(0), ROUTE_TABLE_MIN)
        self.assertEqual(tunnel_route_table(98), ROUTE_TABLE_MIN + 98)

        for bad_name in ("mynet00", "mynet01", "mynet99", "mynet-1", "awg0", "mynet", ""):
            with self.assertRaises(ValueError):
                parse_mynet_iface_index(bad_name)

        for bad_idx in (-1, 99, 100, True, False):
            with self.assertRaises(ValueError):
                tunnel_fwmark(bad_idx)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                tunnel_route_table(bad_idx)  # type: ignore[arg-type]

    def test_allocate_direction_marks_deterministic_and_preserves_existing(self) -> None:
        routes_a = [
            {"id": "route_alpha", "priority": 10},
            {"id": "route_beta", "priority": 20},
            {"id": "route_gamma", "priority": 30},
        ]
        routes_reordered = list(reversed(routes_a))

        marks_1 = allocate_direction_marks(routes_a)
        marks_2 = allocate_direction_marks(routes_reordered)

        self.assertEqual(marks_1["local"], DIR_LOCAL_MARK)
        self.assertEqual(marks_1["direct"], DIR_DIRECT_MARK)
        self.assertEqual(marks_1, marks_2)

        # Every route mark has zero low bits and valid high index
        for key in ("route_alpha", "route_beta", "route_gamma"):
            mark = marks_1[key]
            self.assertEqual(mark & CONNMARK_LOW_MASK, 0)
            high_idx = (mark >> 16) & 0xFFFF
            self.assertGreaterEqual(high_idx, DIR_ROUTE_MIN_INDEX)
            self.assertLessEqual(high_idx, DIR_ROUTE_MAX_INDEX)

        # Preserve valid existing marks even when routes are reordered and new ones added
        custom_existing = {
            "route_alpha": 0x00420000,
            "route_beta": 0x00010000,  # invalid (reserved for local)
            "route_gamma": 0x00550001,  # invalid (non-zero low bits)
        }
        preserved = allocate_direction_marks(
            routes_reordered + [{"id": "route_delta", "priority": 5}],
            existing_map=custom_existing,
        )
        self.assertEqual(preserved["route_alpha"], 0x00420000)
        self.assertNotEqual(preserved["route_beta"], DIR_LOCAL_MARK)
        self.assertEqual(preserved["route_gamma"] & CONNMARK_LOW_MASK, 0)
        self.assertEqual(len(set(preserved.values())), len(preserved))

    def test_allocate_direction_marks_collision_linear_probing(self) -> None:
        # Find natural mark for route_b, assign it to route_a via existing_map -> route_b must probe +1
        natural = allocate_direction_marks([{"id": "route_b"}])["route_b"]
        natural_high = (natural >> 16) & 0xFFFF
        expected_next_high = (
            DIR_ROUTE_MIN_INDEX if natural_high == DIR_ROUTE_MAX_INDEX else natural_high + 1
        )

        marks = allocate_direction_marks(
            [{"id": "route_a"}, {"id": "route_b"}],
            existing_map={"route_a": natural},
        )
        self.assertEqual(marks["route_a"], natural)
        self.assertEqual(marks["route_b"], expected_next_high << 16)


class IpRuleParsingAndPriorityTests(unittest.TestCase):
    def test_parse_ip_rule_list_classification(self) -> None:
        raw = "\n".join(
            [
                "0:\tfrom all lookup local",
                "5000:\tfrom all fwmark 0xca6c lookup 51820",
                "10000:\tfrom all to 10.8.1.0/24 lookup main",
                "10010:\tfrom all fwmark 0x100/0xffff lookup 100",
                "10011:\tfrom all fwmark 0x0101/0x0000ffff lookup 199",
                "10012:\tfrom all fwmark 0x102/0xffff blackhole",
                "10200:\tfrom all oif mynet0 lookup 100",
                "10500:\tfrom 192.168.10.0/24 lookup 200",
                "32766:\tfrom all lookup main",
                "32767:\tfrom all lookup default",
            ]
        )
        entries = parse_ip_rule_list(raw, managed_base_priority=10000, amnezia_subnet="10.8.1.0/24")
        by_prio = {e.priority: e.is_mynet for e in entries}

        self.assertFalse(by_prio[0])
        self.assertFalse(by_prio[5000])
        self.assertTrue(by_prio[10000])
        self.assertTrue(by_prio[10010])
        self.assertTrue(by_prio[10011])
        self.assertTrue(by_prio[10012])
        self.assertTrue(by_prio[10200])
        self.assertFalse(by_prio[10500])
        self.assertFalse(by_prio[32766])
        self.assertFalse(by_prio[32767])

    def test_select_ip_rule_base_priority_default_and_shift(self) -> None:
        # Empty or only MyNet rules -> chooses 10000
        only_mynet = [
            IpRuleEntry(priority=0, raw_line="0: from all lookup local", is_mynet=False),
            IpRuleEntry(priority=10000, raw_line="10000: from all to 10.8.1.0/24 lookup main", is_mynet=True),
            IpRuleEntry(priority=10010, raw_line="10010: from all fwmark 0x100/0xffff lookup 100", is_mynet=True),
            IpRuleEntry(priority=32766, raw_line="32766: from all lookup main", is_mynet=False),
        ]
        self.assertEqual(select_ip_rule_base_priority(only_mynet), IP_RULE_BASE_PRIORITY)

        # Foreign rule inside [10000, 10299] -> shifts up by IP_RULE_BLOCK_SIZE (10300)
        with_conflict = only_mynet + [
            IpRuleEntry(priority=10050, raw_line="10050: from 192.168.0.0/16 lookup 250", is_mynet=False)
        ]
        shifted = select_ip_rule_base_priority(with_conflict)
        self.assertEqual(shifted, IP_RULE_BASE_PRIORITY + IP_RULE_BLOCK_SIZE)
        self.assertLessEqual(shifted + IP_RULE_BLOCK_SIZE - 1, IP_RULE_MAX_PRIORITY)

    def test_select_ip_rule_base_priority_exhausted(self) -> None:
        # Place a non-MyNet rule every 150 priorities across 1..32765 so no 300-wide block exists
        dense_rules = [
            IpRuleEntry(priority=p, raw_line=f"{p}: from all lookup 250", is_mynet=False)
            for p in range(1, IP_RULE_MAX_PRIORITY + 1, 150)
        ]
        with self.assertRaises(MyNetError) as ctx:
            select_ip_rule_base_priority(dense_rules)
        self.assertEqual(ctx.exception.code, "IP_RULE_PRIORITY_EXHAUSTED")


class BuildNetworkPlanTests(unittest.TestCase):
    def test_local_exceptions_before_routes_and_restore_mark_only_on_amz_iface(self) -> None:
        settings = _sample_settings(
            amnezia={
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "1.1.1.2",  # DNS outside subnet -> separate local rule
            },
            routes=[
                {
                    "id": "r_all",
                    "name": "All to drop",
                    "priority": 0,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "drop",
                    "table_id": None,
                }
            ],
        )
        plan = build_network_plan(settings)

        # --restore-mark MUST strictly include -i awg0
        restore_rules = [r for r in plan.iptables_mangle if "--restore-mark" in r]
        self.assertEqual(len(restore_rules), 1)
        self.assertEqual(
            restore_rules[0],
            [
                "-A",
                IPTABLES_MANGLE_PREROUTING_CHAIN,
                "-i",
                "awg0",
                "-j",
                "CONNMARK",
                "--restore-mark",
                "--nfmask",
                "0x0000ffff",
                "--ctmask",
                "0x0000ffff",
            ],
        )

        # Local exceptions (subnet, gateway_ip, external dns_ip) precede user routes in MYNET_CLASSIFY
        classify_rules = [
            r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN]
        ]
        local_dests = [
            r[r.index("-d") + 1]
            for r in classify_rules
            if "-d" in r and "0x00010000/0xffffffff" in r
        ]
        self.assertEqual(local_dests, ["10.8.1.0/24", "10.8.1.1/32", "1.1.1.2/32"])

        last_local_idx = max(
            i for i, r in enumerate(classify_rules) if "0x00010000/0xffffffff" in r
        )
        first_route_idx = min(
            i for i, r in enumerate(classify_rules) if "-j" in r and r[r.index("-j") + 1].startswith("MYNET_R_")
        )
        self.assertLess(last_local_idx, first_route_idx)

        # Fallback direct at very end of MYNET_CLASSIFY
        self.assertEqual(
            classify_rules[-1],
            [
                "-A",
                IPTABLES_CLASSIFY_CHAIN,
                "-j",
                "CONNMARK",
                "--set-xmark",
                "0x00020000/0xffffffff",
            ],
        )

    def test_route_sorting_deleted_clients_and_ipset_or_logic(self) -> None:
        settings = _sample_settings(
            routes=[
                {
                    "id": "r_low_prio",
                    "name": "Low prio",
                    "priority": 20.5,
                    "enabled": True,
                    "client_ids": ["cli_1", "cli_2"],
                    "ipset_ids": ["set_a", "set_b"],
                    "action": "direct",
                    "table_id": None,
                },
                {
                    "id": "r_disabled",
                    "name": "Disabled",
                    "priority": 1.0,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "drop",
                    "table_id": None,
                },
                {
                    "id": "r_dead_only",
                    "name": "Only dead client",
                    "priority": 5.0,
                    "enabled": True,
                    "client_ids": ["cli_gone"],
                    "ipset_ids": [],
                    "action": "drop",
                    "table_id": None,
                },
                {
                    "id": "r_high_prio",
                    "name": "High prio",
                    "priority": 10.0,
                    "enabled": True,
                    "client_ids": ["cli_1", "cli_gone"],
                    "ipset_ids": ["set_a", "set_b"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
            ]
        )
        plan = build_network_plan(settings)

        # Route with 0 live clients must be skipped with warning and NOT turned into catch-all
        self.assertTrue(any("r_dead_only" in w for w in plan.warnings))

        # Only r_high_prio (MYNET_R_0) and r_low_prio (MYNET_R_1) are active, in priority order
        self.assertIn("MYNET_R_0", plan.custom_chains["mangle"])
        self.assertIn("MYNET_R_1", plan.custom_chains["mangle"])
        self.assertNotIn("MYNET_R_2", plan.custom_chains["mangle"])

        # MYNET_R_0 corresponds to r_high_prio (priority 10.0)
        r0_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        r1_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_1"]]
        self.assertIn(f"0x{plan.direction_marks['r_high_prio']:08x}/0xffff0000", r0_rules[0])
        self.assertIn(f"0x{plan.direction_marks['r_low_prio']:08x}/0xffff0000", r1_rules[0])

        # r_high_prio had cli_1 (alive) + cli_gone (deleted): only 10.8.1.2/32 matched, OR across set_a & set_b
        classify_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN]]
        r0_matches = [r for r in classify_rules if r[-2:] == ["-j", "MYNET_R_0"]]
        self.assertEqual(len(r0_matches), 2)
        self.assertEqual(r0_matches[0][r0_matches[0].index("-s") + 1], "10.8.1.2/32")
        self.assertEqual(r0_matches[0][r0_matches[0].index("--match-set") + 1], "mynet_set_a")
        self.assertEqual(r0_matches[1][r0_matches[1].index("--match-set") + 1], "mynet_set_b")
        # Deleted client IP 10.8.1.4 must never appear anywhere
        for rule in plan.iptables_mangle:
            self.assertNotIn("10.8.1.4/32", rule)
            self.assertNotIn("10.8.1.4", rule)

        # r_low_prio had 2 live clients and 2 ipsets -> uses MYNET_RM_1 helper chain
        self.assertIn("MYNET_RM_1", plan.custom_chains["mangle"])
        rm1_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_RM_1"]]
        rm1_sets = [r[r.index("--match-set") + 1] for r in rm1_rules if "--match-set" in r]
        self.assertEqual(rm1_sets, ["mynet_set_a", "mynet_set_b"])

        # MYNET_STATS dispatches to MYNET_SC_OUT (-i awg0) and MYNET_SC_IN (-o awg0)
        stats_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_STATS_CHAIN]]
        self.assertEqual(
            stats_rules,
            [
                ["-A", IPTABLES_STATS_CHAIN, "-i", "awg0", "-g", IPTABLES_STATS_OUT_CHAIN],
                ["-A", IPTABLES_STATS_CHAIN, "-o", "awg0", "-g", IPTABLES_STATS_IN_CHAIN],
            ],
        )

        # Client 0 (cli_1) gets both r_high_prio (action=table -> 32-bit tunnel + DROP + fallback)
        # and r_low_prio (action=direct -> /0xffff0000) + direct + local
        self.assertEqual(plan.client_stats_map, {"0": "cli_1", "1": "cli_2"})
        self.assertEqual(
            plan.interface_stats_map,
            {"0x0100": "if_0", "0x0101": "if_1", "0x0102": "if_2"},
        )
        c0_out_marks = [
            r[r.index("--mark") + 1]
            for r in plan.iptables_mangle
            if r[:2] == ["-A", f"{IPTABLES_STATS_CLIENT_OUT_PREFIX}0"]
        ]
        r_high_mark = plan.direction_marks["r_high_prio"]
        self.assertEqual(
            c0_out_marks,
            [
                f"0x{(r_high_mark | 0x0100):08x}/0xffffffff",
                f"0x{(r_high_mark | DROP_MARK):08x}/0xffffffff",
                f"0x{r_high_mark:08x}/0xffff0000",
                f"0x{plan.direction_marks['r_low_prio']:08x}/0xffff0000",
                "0x00020000/0xffff0000",
                "0x00010000/0xffff0000",
            ],
        )
        # Client 1 (cli_2) gets only r_low_prio + direct + local (NOT r_high_prio!)
        c1_in_marks = [
            r[r.index("--mark") + 1]
            for r in plan.iptables_mangle
            if r[:2] == ["-A", f"{IPTABLES_STATS_CLIENT_IN_PREFIX}1"]
        ]
        self.assertEqual(
            c1_in_marks,
            [
                f"0x{plan.direction_marks['r_low_prio']:08x}/0xffff0000",
                "0x00020000/0xffff0000",
                "0x00010000/0xffff0000",
            ],
        )
        # OTHER gets only global routes (none here) + direct + local
        other_out_marks = [
            r[r.index("--mark") + 1]
            for r in plan.iptables_mangle
            if r[:2] == ["-A", IPTABLES_STATS_OTHER_OUT_CHAIN]
        ]
        self.assertEqual(
            other_out_marks,
            [
                "0x00020000/0xffff0000",
                "0x00010000/0xffff0000",
            ],
        )

        # Both r_disabled (enabled=False, action=drop) and r_dead_only (0 live clients, action=drop)
        # trigger MYNET_RECLASSIFY in MYNET_PREROUTING
        self.assertIn(IPTABLES_RECLASSIFY_CHAIN, plan.custom_chains["mangle"])
        prerouting_rules = [
            r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_MANGLE_PREROUTING_CHAIN]
        ]
        self.assertEqual(
            prerouting_rules,
            [
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "NEW",
                    "-j",
                    IPTABLES_CLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{plan.direction_marks['r_disabled']:08x}/0xffff0000",
                    "-j",
                    IPTABLES_RECLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{plan.direction_marks['r_dead_only']:08x}/0xffff0000",
                    "-j",
                    IPTABLES_RECLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-j",
                    "CONNMARK",
                    "--restore-mark",
                    "--nfmask",
                    "0x0000ffff",
                    "--ctmask",
                    "0x0000ffff",
                ],
            ],
        )

    def test_round_robin_m1_m2_m3(self) -> None:
        # M=1: direct CONNMARK without MYNET_TBL_*
        s1 = _sample_settings(
            routes=[
                {
                    "id": "r1",
                    "name": "Single",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_1",
                }
            ]
        )
        p1 = build_network_plan(s1)
        self.assertFalse(any(c.startswith("MYNET_TBL_") for c in p1.custom_chains["mangle"]))
        r0_m1 = [r for r in p1.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        self.assertEqual(
            r0_m1[1],
            ["-A", "MYNET_R_0", "-j", "CONNMARK", "--set-xmark", "0x0100/0x0000ffff"],
        )

        # M=2: --every 2 --packet 0 -> mark0, RETURN, fallback mark1
        s2 = _sample_settings(
            routes=[
                {
                    "id": "r2",
                    "name": "Pair",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_2",
                }
            ]
        )
        p2 = build_network_plan(s2)
        tbl2 = [r for r in p2.iptables_mangle if r[:2] == ["-A", "MYNET_TBL_0"]]
        self.assertEqual(
            tbl2,
            [
                [
                    "-A", "MYNET_TBL_0", "-m", "statistic", "--mode", "nth",
                    "--every", "2", "--packet", "0",
                    "-j", "CONNMARK", "--set-xmark", "0x0100/0x0000ffff",
                ],
                [
                    "-A", "MYNET_TBL_0", "-m", "connmark", "!", "--mark", "0x0/0x0000ffff",
                    "-j", "RETURN",
                ],
                [
                    "-A", "MYNET_TBL_0", "-j", "CONNMARK", "--set-xmark", "0x0101/0x0000ffff",
                ],
            ],
        )

        # M=3: --every 3 --packet 0 -> mark0, RETURN, --every 2 --packet 0 -> mark1, RETURN, fallback mark2
        s3 = _sample_settings(
            routes=[
                {
                    "id": "r3",
                    "name": "Triple",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_3",
                }
            ]
        )
        p3 = build_network_plan(s3)
        tbl3 = [r for r in p3.iptables_mangle if r[:2] == ["-A", "MYNET_TBL_0"]]
        self.assertEqual(
            tbl3,
            [
                [
                    "-A", "MYNET_TBL_0", "-m", "statistic", "--mode", "nth",
                    "--every", "3", "--packet", "0",
                    "-j", "CONNMARK", "--set-xmark", "0x0100/0x0000ffff",
                ],
                [
                    "-A", "MYNET_TBL_0", "-m", "connmark", "!", "--mark", "0x0/0x0000ffff",
                    "-j", "RETURN",
                ],
                [
                    "-A", "MYNET_TBL_0", "-m", "statistic", "--mode", "nth",
                    "--every", "2", "--packet", "0",
                    "-j", "CONNMARK", "--set-xmark", "0x0101/0x0000ffff",
                ],
                [
                    "-A", "MYNET_TBL_0", "-m", "connmark", "!", "--mark", "0x0/0x0000ffff",
                    "-j", "RETURN",
                ],
                [
                    "-A", "MYNET_TBL_0", "-j", "CONNMARK", "--set-xmark", "0x0102/0x0000ffff",
                ],
            ],
        )

        # Simulate 60 new connections through M=3 cascade to prove exact 20/20/20 distribution
        counters = [0, 0]
        picks: dict[str, int] = {"0x0100": 0, "0x0101": 0, "0x0102": 0}
        for _ in range(60):
            if counters[0] % 3 == 0:
                counters[0] += 1
                picks["0x0100"] += 1
                continue
            counters[0] += 1
            if counters[1] % 2 == 0:
                counters[1] += 1
                picks["0x0101"] += 1
                continue
            counters[1] += 1
            picks["0x0102"] += 1
        self.assertEqual(picks, {"0x0100": 20, "0x0101": 20, "0x0102": 20})

    def test_kill_switch_offline_and_disabled_invariants(self) -> None:
        # if_0: enabled & ONLINE
        # if_1: enabled & OFFLINE  -> keeps table 101, oif mynet1, NAT MASQUERADE; fwmark -> 199 + filter DROP
        # if_2: disabled           -> NO table 102, NO oif mynet2, NO NAT MASQUERADE; fwmark -> 199 + filter DROP
        settings = _sample_settings(
            interfaces=[
                {"id": "if_0", "name": "Online", "linux_iface": "mynet0", "enabled": True},
                {"id": "if_1", "name": "Offline", "linux_iface": "mynet1", "enabled": True},
                {"id": "if_2", "name": "Disabled", "linux_iface": "mynet2", "enabled": False},
            ],
            tables=[
                {"id": "tbl_dead", "name": "Dead Pool", "interface_ids": ["if_1", "if_2"]},
            ],
            routes=[
                {
                    "id": "r_dead_tbl",
                    "name": "To Dead Pool",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_dead",
                }
            ],
        )
        plan = build_network_plan(
            settings,
            tunnel_online_map={"if_0": True, "if_1": False},
            active_linux_ifaces={"mynet0", "mynet1"},
        )

        # Route tables: 199 (blackhole), 100 (mynet0 ONLINE), 101 (mynet1 OFFLINE preserved!), NO 102
        self.assertEqual(set(plan.route_tables.keys()), {100, 101, BLACKHOLE_ROUTE_TABLE})
        self.assertEqual(
            plan.route_tables[BLACKHOLE_ROUTE_TABLE],
            [["replace", "blackhole", "default", "table", "199"]],
        )
        self.assertEqual(
            plan.route_tables[100],
            [["replace", "default", "dev", "mynet0", "table", "100"]],
        )
        self.assertEqual(
            plan.route_tables[101],
            [["replace", "default", "dev", "mynet1", "table", "101"]],
        )

        # ip rules: strictly ascending priority order: subnet < fwmark < oif < 32766
        base = plan.base_priority
        expected_ip_rules = [
            ["add", "pref", str(base), "to", "10.8.1.0/24", "lookup", "main"],
            ["add", "pref", str(base + IP_RULE_FWMARK_OFFSET + 0), "fwmark", "0x0100/0xffff", "lookup", "100"],
            ["add", "pref", str(base + IP_RULE_FWMARK_OFFSET + 1), "fwmark", "0x0101/0xffff", "lookup", "199"],
            ["add", "pref", str(base + IP_RULE_FWMARK_OFFSET + 2), "fwmark", "0x0102/0xffff", "lookup", "199"],
            ["add", "pref", str(base + IP_RULE_OIF_OFFSET + 0), "oif", "mynet0", "lookup", "100"],
            ["add", "pref", str(base + IP_RULE_OIF_OFFSET + 1), "oif", "mynet1", "lookup", "101"],
        ]
        self.assertEqual(plan.ip_rules, expected_ip_rules)
        priorities = [int(r[2]) for r in plan.ip_rules]
        self.assertEqual(priorities, sorted(priorities))
        self.assertTrue(all(0 < p < 32766 for p in priorities))

        # Kill-Switch for 0 ONLINE interfaces in tbl_dead -> DROP_MARK + warning
        r0_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        self.assertEqual(
            r0_rules[1],
            ["-A", "MYNET_R_0", "-j", "CONNMARK", "--set-xmark", f"0x{DROP_MARK:04x}/0x0000ffff"],
        )
        self.assertTrue(any("Kill-Switch" in w for w in plan.warnings))

        # filter FORWARD: local RETURN, DROP_MARK DROP, established conntrack DROP for mynet1 (0x0101) & mynet2 (0x0102), NOT mynet0
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x00010000/0xffff0000", "-j", "RETURN"],
            plan.iptables_filter,
        )
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0200/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0101/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0102/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )
        self.assertNotIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0100/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )

        # nat POSTROUTING: MASQUERADE for mynet0 and mynet1 (is_up), NOT mynet2 (disabled)
        self.assertIn(
            ["-A", IPTABLES_NAT_POSTROUTING_CHAIN, "-o", "mynet0", "-j", "MASQUERADE"],
            plan.iptables_nat,
        )
        self.assertIn(
            ["-A", IPTABLES_NAT_POSTROUTING_CHAIN, "-o", "mynet1", "-j", "MASQUERADE"],
            plan.iptables_nat,
        )
        self.assertNotIn(
            ["-A", IPTABLES_NAT_POSTROUTING_CHAIN, "-o", "mynet2", "-j", "MASQUERADE"],
            plan.iptables_nat,
        )

    def test_tcpmss_mynet_stats_hooks_webui_rules_and_insert_pos_1(self) -> None:
        settings = _sample_settings(interfaces=[])
        plan = build_network_plan(
            settings,
            mynet_docker_ip="172.29.172.5",
            webui_port=8080,
        )

        # TCPMSS in MYNET_MANGLE_FORWARD
        self.assertIn(
            [
                "-A",
                IPTABLES_MANGLE_FORWARD_CHAIN,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
            plan.iptables_mangle,
        )
        # MYNET_STATS hooked in FORWARD, and strictly with local connmark filter in INPUT & OUTPUT
        self.assertIn(
            ["-A", IPTABLES_MANGLE_FORWARD_CHAIN, "-j", IPTABLES_STATS_CHAIN],
            plan.iptables_mangle,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_MANGLE_INPUT_CHAIN,
                "-m",
                "connmark",
                "--mark",
                "0x00010000/0xffff0000",
                "-j",
                IPTABLES_STATS_CHAIN,
            ],
            plan.iptables_mangle,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_MANGLE_OUTPUT_CHAIN,
                "-m",
                "connmark",
                "--mark",
                "0x00010000/0xffff0000",
                "-j",
                IPTABLES_STATS_CHAIN,
            ],
            plan.iptables_mangle,
        )

        # Web-UI NAT DNAT (-i awg0), reverse MASQUERADE, filter ACCEPT & external DROP
        self.assertIn(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                "awg0",
                "-d",
                "10.8.1.1/32",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "DNAT",
                "--to-destination",
                "172.29.172.5:8080",
            ],
            plan.iptables_nat,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_NAT_POSTROUTING_CHAIN,
                "-d",
                "172.29.172.5/32",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "MASQUERADE",
            ],
            plan.iptables_nat,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                "awg0",
                "-d",
                "172.29.172.5/32",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "ACCEPT",
            ],
            plan.iptables_filter,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-s",
                "172.29.172.5/32",
                "-o",
                "awg0",
                "-p",
                "tcp",
                "--sport",
                "8080",
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ],
            plan.iptables_filter,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "!",
                "-i",
                "awg0",
                "-d",
                "172.29.172.5/32",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "DROP",
            ],
            plan.iptables_filter,
        )

        # Every built-in chain hook uses -I <CHAIN> 1 and appears strictly at the end of its table
        for rules, expected_hooks in (
            (
                plan.iptables_mangle,
                [
                    ["-I", "PREROUTING", "1", "-j", IPTABLES_MANGLE_PREROUTING_CHAIN],
                    ["-I", "FORWARD", "1", "-j", IPTABLES_MANGLE_FORWARD_CHAIN],
                    ["-I", "INPUT", "1", "-j", IPTABLES_MANGLE_INPUT_CHAIN],
                    ["-I", "OUTPUT", "1", "-j", IPTABLES_MANGLE_OUTPUT_CHAIN],
                ],
            ),
            (
                plan.iptables_filter,
                [["-I", "FORWARD", "1", "-j", IPTABLES_FILTER_FORWARD_CHAIN]],
            ),
            (
                plan.iptables_nat,
                [
                    ["-I", "PREROUTING", "1", "-j", IPTABLES_NAT_PREROUTING_CHAIN],
                    ["-I", "POSTROUTING", "1", "-j", IPTABLES_NAT_POSTROUTING_CHAIN],
                ],
            ),
        ):
            self.assertEqual(rules[-len(expected_hooks) :], expected_hooks)
            self.assertFalse(any(r[0] == "-I" for r in rules[: -len(expected_hooks)]))

    def test_no_webui_rules_without_docker_ip_and_grace_period_and_failed_up(self) -> None:
        settings = _sample_settings(
            interfaces=[
                {"id": "if_0", "name": "Fresh Grace", "linux_iface": "mynet0", "enabled": True},
                {"id": "if_1", "name": "Failed To Start", "linux_iface": "mynet1", "enabled": True},
            ],
            tables=[
                {"id": "tbl_mix", "name": "Mix", "interface_ids": ["if_0", "if_1"]},
            ],
            routes=[
                {
                    "id": "r_mix",
                    "name": "Mix route",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_mix",
                }
            ],
        )
        # if_0 is NOT in tunnel_online_map -> grace period defaults to ONLINE (True)
        # if_1 is NOT in active_linux_ifaces -> treated as not up (no table 101, no oif, fwmark -> 199, filter DROP)
        plan = build_network_plan(
            settings,
            tunnel_online_map={"if_1": True},
            active_linux_ifaces={"mynet0"},
            mynet_docker_ip=None,
        )

        # No DNAT or Web-UI rules when mynet_docker_ip is None
        self.assertFalse(any("DNAT" in r for r in plan.iptables_nat))
        self.assertFalse(any("--dport" in r for r in plan.iptables_filter))

        # dns_ip == gateway_ip -> only 2 local destinations (subnet + gateway_ip), no duplicate
        local_dests = [
            r[r.index("-d") + 1]
            for r in plan.iptables_mangle
            if r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN] and "0x00010000/0xffffffff" in r
        ]
        self.assertEqual(local_dests, ["10.8.1.0/24", "10.8.1.1/32"])

        # if_0 is routable (grace period), if_1 is not up
        self.assertIn(100, plan.route_tables)
        self.assertNotIn(101, plan.route_tables)
        self.assertIn(
            ["add", "pref", str(plan.base_priority + IP_RULE_FWMARK_OFFSET + 0), "fwmark", "0x0100/0xffff", "lookup", "100"],
            plan.ip_rules,
        )
        self.assertIn(
            ["add", "pref", str(plan.base_priority + IP_RULE_FWMARK_OFFSET + 1), "fwmark", "0x0101/0xffff", "lookup", "199"],
            plan.ip_rules,
        )
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0101/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )
        # tbl_mix has only 1 routable member (if_0) -> direct mark 0x0100 without MYNET_TBL_*
        self.assertFalse(any(c.startswith("MYNET_TBL_") for c in plan.custom_chains["mangle"]))
        r0_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        self.assertEqual(
            r0_rules[1],
            ["-A", "MYNET_R_0", "-j", "CONNMARK", "--set-xmark", "0x0100/0x0000ffff"],
        )

    def test_dns_redirect_rules_added_when_enabled(self) -> None:
        settings = _sample_settings(
            interfaces=[],
            dns={"enabled": True, "listen_port": 5353},
        )
        plan = build_network_plan(settings)

        udp_rule = [
            "-A",
            IPTABLES_NAT_PREROUTING_CHAIN,
            "-i",
            "awg0",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "5353",
        ]
        tcp_rule = [
            "-A",
            IPTABLES_NAT_PREROUTING_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "5353",
        ]
        self.assertIn(udp_rule, plan.iptables_nat)
        self.assertIn(tcp_rule, plan.iptables_nat)

        # Must still precede the -I PREROUTING/POSTROUTING 1 hooks at the end
        self.assertEqual(
            plan.iptables_nat[-2:],
            [
                ["-I", "PREROUTING", "1", "-j", IPTABLES_NAT_PREROUTING_CHAIN],
                ["-I", "POSTROUTING", "1", "-j", IPTABLES_NAT_POSTROUTING_CHAIN],
            ],
        )

        # Custom interface and custom listen_port
        custom_settings = _sample_settings(
            interfaces=[],
            amnezia={
                "interface": "awg1",
                "gateway_ip": "10.8.2.1",
                "subnet": "10.8.2.0/24",
                "dns_ip": "10.8.2.1",
            },
            dns={"enabled": True, "listen_port": 15353},
        )
        custom_plan = build_network_plan(custom_settings)
        self.assertIn(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                "awg1",
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                "15353",
            ],
            custom_plan.iptables_nat,
        )
        self.assertIn(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                "awg1",
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                "15353",
            ],
            custom_plan.iptables_nat,
        )

    def test_dns_redirect_rules_absent_when_disabled_or_missing(self) -> None:
        plan_missing = build_network_plan(_sample_settings(interfaces=[]))
        self.assertFalse(any("REDIRECT" in r for r in plan_missing.iptables_nat))

        plan_disabled = build_network_plan(
            _sample_settings(interfaces=[], dns={"enabled": False, "listen_port": 5353})
        )
        self.assertFalse(any("REDIRECT" in r for r in plan_disabled.iptables_nat))

    def test_sni_chain_absent_when_traffic_log_missing_or_disabled(self) -> None:
        for settings in (
            _sample_settings(interfaces=[]),
            _sample_settings(interfaces=[], traffic_log={"enabled": False, "sni_enabled": True}),
            _sample_settings(interfaces=[], traffic_log={"enabled": False, "sni_enabled": False}),
        ):
            plan = build_network_plan(settings)
            self.assertNotIn(IPTABLES_SNI_CHAIN, plan.custom_chains["mangle"])
            self.assertFalse(
                any(IPTABLES_SNI_CHAIN in r for r in plan.iptables_mangle),
                f"Unexpected {IPTABLES_SNI_CHAIN} rule in plan: {plan.iptables_mangle}",
            )

    def test_sni_chain_absent_when_sni_disabled(self) -> None:
        plan = build_network_plan(
            _sample_settings(interfaces=[], traffic_log={"enabled": True, "sni_enabled": False})
        )
        self.assertNotIn(IPTABLES_SNI_CHAIN, plan.custom_chains["mangle"])
        self.assertFalse(any(IPTABLES_SNI_CHAIN in r for r in plan.iptables_mangle))

    def test_sni_chain_created_when_traffic_log_and_sni_enabled(self) -> None:
        for tlog_cfg in (
            {"enabled": True, "sni_enabled": True},
            {"enabled": True},  # sni_enabled defaults to True
        ):
            plan = build_network_plan(
                _sample_settings(interfaces=[], traffic_log=tlog_cfg)
            )
            self.assertIn(IPTABLES_SNI_CHAIN, plan.custom_chains["mangle"])

            sni_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_SNI_CHAIN]]
            self.assertEqual(
                sni_rules,
                [
                    [
                        "-A",
                        IPTABLES_SNI_CHAIN,
                        "-i",
                        "awg0",
                        "-p",
                        "tcp",
                        "--dport",
                        "443",
                        "-m",
                        "connbytes",
                        "--connbytes",
                        "1:6",
                        "--connbytes-dir",
                        "original",
                        "--connbytes-mode",
                        "packets",
                        "-j",
                        "NFLOG",
                        "--nflog-group",
                        str(TRAFFIC_LOG_NFLOG_GROUP),
                        "--nflog-range",
                        "1600",
                    ],
                    [
                        "-A",
                        IPTABLES_SNI_CHAIN,
                        "-i",
                        "awg0",
                        "-p",
                        "tcp",
                        "--dport",
                        "80",
                        "-m",
                        "connbytes",
                        "--connbytes",
                        "1:4",
                        "--connbytes-dir",
                        "original",
                        "--connbytes-mode",
                        "packets",
                        "-j",
                        "NFLOG",
                        "--nflog-group",
                        str(TRAFFIC_LOG_NFLOG_GROUP),
                        "--nflog-range",
                        "1024",
                    ],
                ],
            )

            fwd_rules = [
                r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_MANGLE_FORWARD_CHAIN]
            ]
            sni_jump = [
                "-A",
                IPTABLES_MANGLE_FORWARD_CHAIN,
                "-i",
                "awg0",
                "-j",
                IPTABLES_SNI_CHAIN,
            ]
            stats_jump = ["-A", IPTABLES_MANGLE_FORWARD_CHAIN, "-j", IPTABLES_STATS_CHAIN]
            self.assertIn(sni_jump, fwd_rules)
            self.assertLess(fwd_rules.index(stats_jump), fwd_rules.index(sni_jump))

            # Built-in -I hooks remain strictly at the end of mangle rules
            self.assertEqual(
                plan.iptables_mangle[-4:],
                [
                    ["-I", "PREROUTING", "1", "-j", IPTABLES_MANGLE_PREROUTING_CHAIN],
                    ["-I", "FORWARD", "1", "-j", IPTABLES_MANGLE_FORWARD_CHAIN],
                    ["-I", "INPUT", "1", "-j", IPTABLES_MANGLE_INPUT_CHAIN],
                    ["-I", "OUTPUT", "1", "-j", IPTABLES_MANGLE_OUTPUT_CHAIN],
                ],
            )

        # Custom Amnezia interface is respected in MYNET_SNI and MYNET_MANGLE_FORWARD
        custom_plan = build_network_plan(
            _sample_settings(
                interfaces=[],
                amnezia={
                    "interface": "awg1",
                    "gateway_ip": "10.8.2.1",
                    "subnet": "10.8.2.0/24",
                    "dns_ip": "10.8.2.1",
                },
                traffic_log={"enabled": True, "sni_enabled": True},
            )
        )
        self.assertIn(
            ["-A", IPTABLES_MANGLE_FORWARD_CHAIN, "-i", "awg1", "-j", IPTABLES_SNI_CHAIN],
            custom_plan.iptables_mangle,
        )
        custom_sni = [r for r in custom_plan.iptables_mangle if r[:2] == ["-A", IPTABLES_SNI_CHAIN]]
        self.assertEqual(len(custom_sni), 2)
        self.assertTrue(all(r[2:4] == ["-i", "awg1"] for r in custom_sni))

    def test_two_level_stats_tree_structure_route_scoping_and_stable_indices(self) -> None:
        settings = _sample_settings(
            routes=[
                {
                    "id": "r_global",
                    "name": "Global",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_cli1_only",
                    "name": "Only Phone",
                    "priority": 20,
                    "enabled": True,
                    "client_ids": ["cli_1"],
                    "ipset_ids": ["set_b"],
                    "action": "direct",
                    "table_id": None,
                },
                {
                    "id": "r_cli2_only",
                    "name": "Only Laptop",
                    "priority": 30,
                    "enabled": True,
                    "client_ids": ["cli_2"],
                    "ipset_ids": [],
                    "action": "drop",
                    "table_id": None,
                },
            ]
        )
        plan = build_network_plan(settings)

        # Verify custom chains exist and all names <= 20 chars with MYNET_ prefix
        mangle_chains = plan.custom_chains["mangle"]
        for expected_chain in (
            IPTABLES_STATS_CHAIN,
            IPTABLES_STATS_OUT_CHAIN,
            IPTABLES_STATS_IN_CHAIN,
            IPTABLES_STATS_OTHER_OUT_CHAIN,
            IPTABLES_STATS_OTHER_IN_CHAIN,
            "MYNET_SCO_0",
            "MYNET_SCI_0",
            "MYNET_SCO_1",
            "MYNET_SCI_1",
        ):
            self.assertIn(expected_chain, mangle_chains)
        for chain in mangle_chains:
            self.assertTrue(chain.startswith("MYNET_"))
            self.assertLessEqual(len(chain), 20)

        # Root MYNET_STATS: -i awg0 FIRST (OUT), then -o awg0 (IN), both with -g
        stats_root = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_STATS_CHAIN]]
        self.assertEqual(
            stats_root,
            [
                ["-A", IPTABLES_STATS_CHAIN, "-i", "awg0", "-g", IPTABLES_STATS_OUT_CHAIN],
                ["-A", IPTABLES_STATS_CHAIN, "-o", "awg0", "-g", IPTABLES_STATS_IN_CHAIN],
            ],
        )

        # MYNET_SC_OUT and MYNET_SC_IN dispatch by -s / -d with -g and end with OTHER fallback
        sc_out = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_STATS_OUT_CHAIN]]
        sc_in = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_STATS_IN_CHAIN]]
        self.assertEqual(
            sc_out,
            [
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.2/32", "-g", "MYNET_SCO_0"],
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.3/32", "-g", "MYNET_SCO_1"],
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-g", IPTABLES_STATS_OTHER_OUT_CHAIN],
            ],
        )
        self.assertEqual(
            sc_in,
            [
                ["-A", IPTABLES_STATS_IN_CHAIN, "-d", "10.8.1.2/32", "-g", "MYNET_SCI_0"],
                ["-A", IPTABLES_STATS_IN_CHAIN, "-d", "10.8.1.3/32", "-g", "MYNET_SCI_1"],
                ["-A", IPTABLES_STATS_IN_CHAIN, "-g", IPTABLES_STATS_OTHER_IN_CHAIN],
            ],
        )

        # Every leaf counter rule MUST end with -j RETURN and include only applicable routes.
        # r_global has action="table" (tbl_1 -> if_0=0x0100), so it expands to tunnel + DROP + fallback.
        r_global_mark = plan.direction_marks["r_global"]
        m_global_block = [
            f"0x{(r_global_mark | 0x0100):08x}/0xffffffff",
            f"0x{(r_global_mark | DROP_MARK):08x}/0xffffffff",
            f"0x{r_global_mark:08x}/0xffff0000",
        ]
        m_c1 = f"0x{plan.direction_marks['r_cli1_only']:08x}/0xffff0000"
        m_c2 = f"0x{plan.direction_marks['r_cli2_only']:08x}/0xffff0000"
        m_direct = "0x00020000/0xffff0000"
        m_local = "0x00010000/0xffff0000"

        for chain_name, expected_marks in (
            ("MYNET_SCO_0", [*m_global_block, m_c1, m_direct, m_local]),
            ("MYNET_SCI_0", [*m_global_block, m_c1, m_direct, m_local]),
            ("MYNET_SCO_1", [*m_global_block, m_c2, m_direct, m_local]),
            ("MYNET_SCI_1", [*m_global_block, m_c2, m_direct, m_local]),
            (IPTABLES_STATS_OTHER_OUT_CHAIN, [*m_global_block, m_direct, m_local]),
            (IPTABLES_STATS_OTHER_IN_CHAIN, [*m_global_block, m_direct, m_local]),
        ):
            rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", chain_name]]
            self.assertEqual(
                rules,
                [
                    ["-A", chain_name, "-m", "connmark", "--mark", mark, "-j", "RETURN"]
                    for mark in expected_marks
                ],
            )

        # All MYNET_SC_* rules MUST precede the built-in -I hooks at the end
        first_hook_idx = min(i for i, r in enumerate(plan.iptables_mangle) if r[0] == "-I")
        last_stats_idx = max(
            i
            for i, r in enumerate(plan.iptables_mangle)
            if len(r) >= 2 and r[1].startswith(("MYNET_STATS", "MYNET_SC_"))
        )
        self.assertLess(last_stats_idx, first_hook_idx)

        # Stable client_stats_map reuse when clients are removed/added
        updated_settings = _sample_settings(
            clients=[
                {
                    "id": "cli_1",
                    "public_key": "pk1",
                    "name": "Phone",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": False,  # removed
                },
                {
                    "id": "cli_2",
                    "public_key": "pk2",
                    "name": "Laptop",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,  # stays -> keeps index 1
                },
                {
                    "id": "cli_3",
                    "public_key": "pk3",
                    "name": "Tablet",
                    "ip": "10.8.1.5",
                    "present_in_amnezia": True,  # new -> gets lowest free index 0
                },
                {
                    "id": "cli_4",
                    "public_key": "pk4",
                    "name": "TV",
                    "ip": "10.8.1.6",
                    "present_in_amnezia": True,  # new -> gets index 2
                },
            ]
        )
        plan2 = build_network_plan(
            updated_settings,
            existing_client_stats_map=plan.client_stats_map,
        )
        self.assertEqual(plan2.client_stats_map, {"0": "cli_3", "1": "cli_2", "2": "cli_4"})
        sc_out_2 = [r for r in plan2.iptables_mangle if r[:2] == ["-A", IPTABLES_STATS_OUT_CHAIN]]
        self.assertEqual(
            sc_out_2,
            [
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.5/32", "-g", "MYNET_SCO_0"],
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.3/32", "-g", "MYNET_SCO_1"],
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.6/32", "-g", "MYNET_SCO_2"],
                ["-A", IPTABLES_STATS_OUT_CHAIN, "-g", IPTABLES_STATS_OTHER_OUT_CHAIN],
            ],
        )

    def test_32bit_stats_rules_for_table_routes_including_offline_and_disabled(self) -> None:
        self.assertEqual(CONNMARK_FULL_MASK, 0xFFFFFFFF)
        settings = _sample_settings(
            interfaces=[
                {"id": "if_nl1", "name": "NL-1", "linux_iface": "mynet0", "enabled": True},
                {"id": "if_nl2", "name": "NL-2", "linux_iface": "mynet1", "enabled": True},
                {"id": "if_de1", "name": "DE-1", "linux_iface": "mynet2", "enabled": False},
            ],
            tables=[
                {
                    "id": "tbl_mix",
                    "name": "Mix Pool",
                    "interface_ids": ["if_nl1", "if_nl2", "if_de1", "if_nl1"],
                }
            ],
            routes=[
                {
                    "id": "r_tbl",
                    "name": "Table Route",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_mix",
                },
                {
                    "id": "r_dir",
                    "name": "Direct Route",
                    "priority": 20,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_b"],
                    "action": "direct",
                    "table_id": None,
                },
                {
                    "id": "r_drp",
                    "name": "Drop Route",
                    "priority": 30,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "drop",
                    "table_id": None,
                },
            ],
        )
        # if_nl1 ONLINE, if_nl2 OFFLINE, if_de1 disabled -> ALL 3 must still get 32-bit stats rules
        plan = build_network_plan(
            settings,
            tunnel_online_map={"if_nl1": True, "if_nl2": False},
            active_linux_ifaces={"mynet0", "mynet1"},
        )

        self.assertEqual(
            plan.interface_stats_map,
            {"0x0100": "if_nl1", "0x0101": "if_nl2", "0x0102": "if_de1"},
        )
        # Only if_nl1 is routable -> MYNET_CLASSIFY/MYNET_R_0 routes directly to 0x0100 without MYNET_TBL_0
        self.assertFalse(any(c.startswith("MYNET_TBL_") for c in plan.custom_chains["mangle"]))

        r_tbl_mark = plan.direction_marks["r_tbl"]
        r_dir_mark = plan.direction_marks["r_dir"]
        r_drp_mark = plan.direction_marks["r_drp"]
        expected_marks = [
            f"0x{(r_tbl_mark | 0x0100):08x}/0xffffffff",
            f"0x{(r_tbl_mark | 0x0101):08x}/0xffffffff",
            f"0x{(r_tbl_mark | 0x0102):08x}/0xffffffff",
            f"0x{(r_tbl_mark | DROP_MARK):08x}/0xffffffff",
            f"0x{r_tbl_mark:08x}/0xffff0000",
            f"0x{r_dir_mark:08x}/0xffff0000",
            f"0x{r_drp_mark:08x}/0xffff0000",
            "0x00020000/0xffff0000",
            "0x00010000/0xffff0000",
        ]
        for chain_name in (
            "MYNET_SCO_0",
            "MYNET_SCI_0",
            IPTABLES_STATS_OTHER_OUT_CHAIN,
            IPTABLES_STATS_OTHER_IN_CHAIN,
        ):
            rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", chain_name]]
            self.assertEqual(
                rules,
                [
                    ["-A", chain_name, "-m", "connmark", "--mark", mark, "-j", "RETURN"]
                    for mark in expected_marks
                ],
            )

    def test_disabled_and_cascade_paused_table_excludes_routes_without_kill_switch_and_resets_conntrack(
        self,
    ) -> None:
        settings = _sample_settings(
            interfaces=[
                {"id": "if_0", "name": "Online Shared", "linux_iface": "mynet0", "enabled": True},
                {"id": "if_1", "name": "Disabled-1", "linux_iface": "mynet1", "enabled": False},
                {"id": "if_2", "name": "Disabled-2", "linux_iface": "mynet2", "enabled": False},
            ],
            tables=[
                {
                    "id": "tbl_manual_off",
                    "name": "Manually Disabled",
                    "interface_ids": ["if_0"],
                    "enabled": False,
                },
                {
                    "id": "tbl_cascade_off",
                    "name": "All Tunnels Disabled",
                    "interface_ids": ["if_1", "if_2"],
                    "enabled": True,
                },
                {
                    "id": "tbl_shared_on",
                    "name": "Shared Active",
                    "interface_ids": ["if_0"],
                    "enabled": True,
                },
            ],
            routes=[
                {
                    "id": "r_manual_off",
                    "name": "Via disabled table",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_manual_off",
                },
                {
                    "id": "r_cascade_off",
                    "name": "Via cascade paused table",
                    "priority": 20,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_b"],
                    "action": "table",
                    "table_id": "tbl_cascade_off",
                },
                {
                    "id": "r_direct_off",
                    "name": "Disabled direct",
                    "priority": 25,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "direct",
                    "table_id": None,
                },
                {
                    "id": "r_shared_on",
                    "name": "Active fallback VPN",
                    "priority": 30,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_shared_on",
                },
            ],
        )
        plan = build_network_plan(
            settings,
            tunnel_online_map={"if_0": True},
            active_linux_ifaces={"mynet0"},
        )

        # No Kill-Switch warnings: manual/cascade table stop is NOT an emergency Kill-Switch
        self.assertFalse(any("Kill-Switch" in w for w in plan.warnings))
        # No inactive drop routes -> MYNET_RECLASSIFY is not created
        self.assertNotIn(IPTABLES_RECLASSIFY_CHAIN, plan.custom_chains["mangle"])

        # Only r_shared_on is active in MYNET_CLASSIFY (MYNET_R_0)
        self.assertIn("MYNET_R_0", plan.custom_chains["mangle"])
        self.assertNotIn("MYNET_R_1", plan.custom_chains["mangle"])
        r0_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        self.assertIn(f"0x{plan.direction_marks['r_shared_on']:08x}/0xffff0000", r0_rules[0])
        self.assertEqual(
            r0_rules[1],
            ["-A", "MYNET_R_0", "-j", "CONNMARK", "--set-xmark", "0x0100/0x0000ffff"],
        )

        # Shared tunnel mynet0 stays UP and routable for tbl_shared_on
        self.assertIn(100, plan.route_tables)
        self.assertIn(
            ["-A", IPTABLES_NAT_POSTROUTING_CHAIN, "-o", "mynet0", "-j", "MASQUERADE"],
            plan.iptables_nat,
        )

        # Disabled/paused routes get conntrack reset rules (TCP REJECT tcp-reset + general DROP)
        # in MYNET_FILTER_FORWARD strictly after DIR_LOCAL_MARK RETURN and before DROP_MARK
        local_ret = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            "0x00010000/0xffff0000",
            "-j",
            "RETURN",
        ]
        drop_mark_rule = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            f"0x{DROP_MARK:04x}/0x0000ffff",
            "-j",
            "DROP",
        ]
        local_idx = plan.iptables_filter.index(local_ret)
        drop_idx = plan.iptables_filter.index(drop_mark_rule)

        for rid in ("r_manual_off", "r_cascade_off", "r_direct_off"):
            dmark = plan.direction_marks[rid]
            tcp_reset = [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "connmark",
                "--mark",
                f"0x{dmark:08x}/0xffff0000",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]
            gen_drop = [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-m",
                "connmark",
                "--mark",
                f"0x{dmark:08x}/0xffff0000",
                "-j",
                "DROP",
            ]
            self.assertIn(tcp_reset, plan.iptables_filter)
            self.assertIn(gen_drop, plan.iptables_filter)
            tcp_idx = plan.iptables_filter.index(tcp_reset)
            gen_idx = plan.iptables_filter.index(gen_drop)
            self.assertGreater(tcp_idx, local_idx)
            self.assertLess(tcp_idx, gen_idx)
            self.assertLess(gen_idx, drop_idx)

        # Active route r_shared_on must NOT have a conntrack reset rule in MYNET_FILTER_FORWARD
        shared_mark_spec = f"0x{plan.direction_marks['r_shared_on']:08x}/0xffff0000"
        self.assertFalse(any(shared_mark_spec in r for r in plan.iptables_filter))

        # Inactive routes must NOT appear in MYNET_STATS
        for rid in ("r_manual_off", "r_cascade_off", "r_direct_off"):
            dmark_hex = f"0x{plan.direction_marks[rid]:08x}"
            self.assertFalse(
                any(
                    r[:2] == ["-A", "MYNET_SCO_0"] and any(dmark_hex in tok for tok in r)
                    for r in plan.iptables_mangle
                )
            )

    def test_emergency_offline_enabled_tunnel_preserves_kill_switch(self) -> None:
        settings = _sample_settings(
            interfaces=[
                {"id": "if_0", "name": "Emergency Offline", "linux_iface": "mynet0", "enabled": True},
            ],
            tables=[
                {
                    "id": "tbl_emerg",
                    "name": "Enabled Table",
                    "interface_ids": ["if_0"],
                    "enabled": True,
                },
            ],
            routes=[
                {
                    "id": "r_emerg",
                    "name": "Protected VPN Route",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_emerg",
                },
            ],
        )
        plan = build_network_plan(
            settings,
            tunnel_online_map={"if_0": False},
            active_linux_ifaces={"mynet0"},
        )

        # Emergency OFFLINE of an enabled tunnel MUST keep Kill-Switch active (no leak to direct!)
        self.assertTrue(any("Kill-Switch" in w for w in plan.warnings))
        self.assertIn("MYNET_R_0", plan.custom_chains["mangle"])
        r0_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_R_0"]]
        self.assertEqual(
            r0_rules,
            [
                [
                    "-A",
                    "MYNET_R_0",
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    f"0x{plan.direction_marks['r_emerg']:08x}/0xffff0000",
                ],
                [
                    "-A",
                    "MYNET_R_0",
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    f"0x{DROP_MARK:04x}/0x0000ffff",
                ],
            ],
        )
        # Route itself is active (in Kill-Switch), so no tcp-reset rule for its dir_mark
        emerg_mark_spec = f"0x{plan.direction_marks['r_emerg']:08x}/0xffff0000"
        self.assertFalse(any(emerg_mark_spec in r for r in plan.iptables_filter))
        # Tunnel fwmark 0x0100 is still dropped in filter FORWARD and routed to blackhole 199
        self.assertIn(
            ["-A", IPTABLES_FILTER_FORWARD_CHAIN, "-m", "connmark", "--mark", "0x0100/0x0000ffff", "-j", "DROP"],
            plan.iptables_filter,
        )

    def test_left_cascade_branch_ipsets_and_domain_groups(self) -> None:
        settings = _sample_settings(
            domain_groups=[
                {"id": "dg_off_1", "name": "DG Off 1", "enabled": False},
                {"id": "dg_off_2", "name": "DG Off 2", "enabled": False},
                {"id": "dg_on", "name": "DG On", "enabled": True},
            ],
            ipsets=[
                {"id": "set_on_1", "name": "Static On 1", "mode": "static", "enabled": True},
                {"id": "set_on_2", "name": "Static On 2", "mode": "static", "enabled": True},
                {"id": "set_off", "name": "Static Off", "mode": "static", "enabled": False},
                {
                    "id": "dyn_paused",
                    "name": "Dynamic All DGs Off",
                    "mode": "dynamic",
                    "enabled": True,
                    "domain_group_ids": ["dg_off_1", "dg_off_2"],
                },
                {
                    "id": "dyn_active",
                    "name": "Dynamic Partial DG On",
                    "mode": "dynamic",
                    "enabled": True,
                    "domain_group_ids": ["dg_off_1", "dg_on"],
                },
            ],
            routes=[
                {
                    "id": "r_partial_single",
                    "name": "1 of 2 ipsets disabled",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_on_1", "set_off"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_partial_multi_clients",
                    "name": "2 active + 1 disabled ipset with 2 clients",
                    "priority": 15,
                    "enabled": True,
                    "client_ids": ["cli_1", "cli_2"],
                    "ipset_ids": ["set_on_1", "set_off", "set_on_2"],
                    "action": "direct",
                    "table_id": None,
                },
                {
                    "id": "r_all_static_off",
                    "name": "All static ipsets disabled",
                    "priority": 20,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_off"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_dyn_all_dg_off",
                    "name": "Dynamic ipset cascade paused",
                    "priority": 30,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["dyn_paused"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_dyn_active",
                    "name": "Dynamic ipset with active DG",
                    "priority": 40,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["dyn_active"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
            ],
        )
        plan = build_network_plan(settings)

        # Exactly 3 active routes: r_partial_single (R_0), r_partial_multi_clients (R_1), r_dyn_active (R_2)
        self.assertIn("MYNET_R_0", plan.custom_chains["mangle"])
        self.assertIn("MYNET_R_1", plan.custom_chains["mangle"])
        self.assertIn("MYNET_R_2", plan.custom_chains["mangle"])
        self.assertNotIn("MYNET_R_3", plan.custom_chains["mangle"])

        classify_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN]]
        # r_partial_single matches ONLY mynet_set_on_1 (NOT mynet_set_off)
        r0_matches = [r for r in classify_rules if r[-2:] == ["-j", "MYNET_R_0"]]
        self.assertEqual(
            [r[r.index("--match-set") + 1] for r in r0_matches],
            ["mynet_set_on_1"],
        )
        # r_partial_multi_clients uses MYNET_RM_1 with ONLY mynet_set_on_1 and mynet_set_on_2
        rm1_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", "MYNET_RM_1"]]
        self.assertEqual(
            [r[r.index("--match-set") + 1] for r in rm1_rules if "--match-set" in r],
            ["mynet_set_on_1", "mynet_set_on_2"],
        )
        # r_dyn_active matches mynet_dyn_active
        r2_matches = [r for r in classify_rules if r[-2:] == ["-j", "MYNET_R_2"]]
        self.assertEqual(
            [r[r.index("--match-set") + 1] for r in r2_matches],
            ["mynet_dyn_active"],
        )

        # Disabled/paused ipsets never appear in mangle rules, and no catch-all jump to any MYNET_R_* was emitted
        self.assertFalse(any("mynet_set_off" in r for r in plan.iptables_mangle))
        self.assertFalse(any("mynet_dyn_paused" in r for r in plan.iptables_mangle))
        self.assertFalse(
            any(
                len(r) == 4 and r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN] and r[2] == "-j" and r[3].startswith("MYNET_R_")
                for r in classify_rules
            )
        )

        # Cascade-paused routes r_all_static_off and r_dyn_all_dg_off get conntrack reset rules in filter FORWARD
        for rid in ("r_all_static_off", "r_dyn_all_dg_off"):
            dmark = plan.direction_marks[rid]
            self.assertIn(
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "-i",
                    "awg0",
                    "-p",
                    "tcp",
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{dmark:08x}/0xffff0000",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ],
                plan.iptables_filter,
            )
            self.assertIn(
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{dmark:08x}/0xffff0000",
                    "-j",
                    "DROP",
                ],
                plan.iptables_filter,
            )

        # Active routes must NOT have conntrack reset rules
        for rid in ("r_partial_single", "r_partial_multi_clients", "r_dyn_active"):
            mark_spec = f"0x{plan.direction_marks[rid]:08x}/0xffff0000"
            self.assertFalse(any(mark_spec in r for r in plan.iptables_filter))

    def test_inactive_drop_route_creates_mynet_reclassify_in_prerouting_order(self) -> None:
        # 1. Without inactive drop routes (only active drop + inactive table) -> no MYNET_RECLASSIFY
        settings_no_reclassify = _sample_settings(
            routes=[
                {
                    "id": "r_drop_on",
                    "name": "Active drop",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "drop",
                    "table_id": None,
                },
                {
                    "id": "r_tbl_off",
                    "name": "Disabled table route",
                    "priority": 20,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_1",
                },
            ]
        )
        plan_no_reclassify = build_network_plan(settings_no_reclassify)
        self.assertNotIn(IPTABLES_RECLASSIFY_CHAIN, plan_no_reclassify.custom_chains["mangle"])
        self.assertFalse(any(IPTABLES_RECLASSIFY_CHAIN in r for r in plan_no_reclassify.iptables_mangle))

        # 2. Manually disabled drop route + cascade-paused drop route -> MYNET_RECLASSIFY created & wired
        settings_with_reclassify = _sample_settings(
            ipsets=[
                {"id": "set_a", "name": "Set A", "enabled": True},
                {"id": "set_off", "name": "Set Off", "enabled": False},
            ],
            routes=[
                {
                    "id": "r_drop_cascade",
                    "name": "Cascade paused drop",
                    "priority": 15,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": ["set_off"],
                    "action": "drop",
                    "table_id": None,
                },
                {
                    "id": "r_drop_manual",
                    "name": "Manual disabled drop",
                    "priority": 5,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "drop",
                    "table_id": None,
                },
            ],
        )
        plan = build_network_plan(settings_with_reclassify)

        self.assertIn(IPTABLES_RECLASSIFY_CHAIN, plan.custom_chains["mangle"])
        self.assertLessEqual(len(IPTABLES_RECLASSIFY_CHAIN), 20)

        reclassify_rules = [
            r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_RECLASSIFY_CHAIN]
        ]
        self.assertEqual(
            reclassify_rules,
            [
                [
                    "-A",
                    IPTABLES_RECLASSIFY_CHAIN,
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    "0x0/0xffffffff",
                ],
                [
                    "-A",
                    IPTABLES_RECLASSIFY_CHAIN,
                    "-j",
                    IPTABLES_CLASSIFY_CHAIN,
                ],
            ],
        )

        # MYNET_PREROUTING order: NEW -> MYNET_CLASSIFY, then inactive drop marks (by priority) -> MYNET_RECLASSIFY, then --restore-mark
        prerouting_rules = [
            r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_MANGLE_PREROUTING_CHAIN]
        ]
        self.assertEqual(
            prerouting_rules,
            [
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "NEW",
                    "-j",
                    IPTABLES_CLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{plan.direction_marks['r_drop_manual']:08x}/0xffff0000",
                    "-j",
                    IPTABLES_RECLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{plan.direction_marks['r_drop_cascade']:08x}/0xffff0000",
                    "-j",
                    IPTABLES_RECLASSIFY_CHAIN,
                ],
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    "awg0",
                    "-j",
                    "CONNMARK",
                    "--restore-mark",
                    "--nfmask",
                    "0x0000ffff",
                    "--ctmask",
                    "0x0000ffff",
                ],
            ],
        )

        # Inactive drop routes must NOT generate tcp-reset REJECT rules in filter FORWARD
        for rid in ("r_drop_manual", "r_drop_cascade"):
            mark_spec = f"0x{plan.direction_marks[rid]:08x}/0xffff0000"
            self.assertFalse(any(mark_spec in r for r in plan.iptables_filter))

        # Built-in -I hooks remain strictly at the end
        self.assertEqual(
            plan.iptables_mangle[-4:],
            [
                ["-I", "PREROUTING", "1", "-j", IPTABLES_MANGLE_PREROUTING_CHAIN],
                ["-I", "FORWARD", "1", "-j", IPTABLES_MANGLE_FORWARD_CHAIN],
                ["-I", "INPUT", "1", "-j", IPTABLES_MANGLE_INPUT_CHAIN],
                ["-I", "OUTPUT", "1", "-j", IPTABLES_MANGLE_OUTPUT_CHAIN],
            ],
        )

    def test_disabled_live_client_isolation_ordering_and_route_filtering(self) -> None:
        settings = _sample_settings(
            clients=[
                {
                    "id": "cli_off",
                    "public_key": "pk1",
                    "name": "Disabled Live",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": False,
                },
                {
                    "id": "cli_on",
                    "public_key": "pk2",
                    "name": "Enabled Live",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                    "enabled": True,
                },
                {
                    "id": "cli_gone_off",
                    "public_key": "pk3",
                    "name": "Deleted Disabled",
                    "ip": "10.8.1.4",
                    "present_in_amnezia": False,
                    "enabled": False,
                },
            ],
            routes=[
                {
                    "id": "r_only_disabled_client",
                    "name": "Only disabled client",
                    "priority": 5,
                    "enabled": True,
                    "client_ids": ["cli_off"],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_mixed_clients",
                    "name": "Mixed clients",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": ["cli_off", "cli_on"],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_global_direct",
                    "name": "Global direct",
                    "priority": 20,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "direct",
                    "table_id": None,
                },
            ],
        )
        plan = build_network_plan(
            settings,
            mynet_docker_ip="172.29.172.5",
            webui_port=8080,
        )

        # Route with only disabled client is skipped with warning, NEVER turned into "All clients"
        self.assertTrue(any("r_only_disabled_client" in w for w in plan.warnings))
        self.assertIn("MYNET_R_0", plan.custom_chains["mangle"])
        self.assertIn("MYNET_R_1", plan.custom_chains["mangle"])
        self.assertNotIn("MYNET_R_2", plan.custom_chains["mangle"])

        # MYNET_CLASSIFY strict order: local exceptions -> disabled live client DROP_MARK+RETURN -> routes -> direct fallback
        classify_rules = [r for r in plan.iptables_mangle if r[:2] == ["-A", IPTABLES_CLASSIFY_CHAIN]]
        last_local_idx = max(
            i for i, r in enumerate(classify_rules) if "0x00010000/0xffffffff" in r
        )
        client_mark_rule = [
            "-A",
            IPTABLES_CLASSIFY_CHAIN,
            "-s",
            "10.8.1.2/32",
            "-j",
            "CONNMARK",
            "--set-xmark",
            "0x00000200/0xffffffff",
        ]
        client_ret_rule = [
            "-A",
            IPTABLES_CLASSIFY_CHAIN,
            "-s",
            "10.8.1.2/32",
            "-j",
            "RETURN",
        ]
        first_route_idx = min(
            i for i, r in enumerate(classify_rules) if "-j" in r and r[r.index("-j") + 1].startswith("MYNET_R_")
        )
        self.assertIn(client_mark_rule, classify_rules)
        self.assertIn(client_ret_rule, classify_rules)
        mark_idx = classify_rules.index(client_mark_rule)
        ret_idx = classify_rules.index(client_ret_rule)
        self.assertGreater(mark_idx, last_local_idx)
        self.assertEqual(ret_idx, mark_idx + 1)
        self.assertLess(ret_idx, first_route_idx)

        # r_mixed_clients (MYNET_R_0) matches ONLY cli_on (10.8.1.3/32), NOT cli_off (10.8.1.2/32)
        r0_matches = [r for r in classify_rules if r[-2:] == ["-j", "MYNET_R_0"]]
        self.assertEqual(len(r0_matches), 1)
        self.assertEqual(r0_matches[0][r0_matches[0].index("-s") + 1], "10.8.1.3/32")

        # Deleted disabled client 10.8.1.4 must NOT appear anywhere
        for rule in (*plan.iptables_mangle, *plan.iptables_filter):
            self.assertNotIn("10.8.1.4/32", rule)
            self.assertNotIn("10.8.1.4", rule)

        # MYNET_FILTER_FORWARD strict order:
        # Web-UI rules -> DIR_LOCAL_MARK RETURN -> disabled client -i/-o DROP -> inactive route reset -> DROP_MARK -> -I FORWARD 1
        webui_drop_rule = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "!",
            "-i",
            "awg0",
            "-d",
            "172.29.172.5/32",
            "-p",
            "tcp",
            "--dport",
            "8080",
            "-j",
            "DROP",
        ]
        local_return = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            "0x00010000/0xffff0000",
            "-j",
            "RETURN",
        ]
        cli_out_drop = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-s",
            "10.8.1.2/32",
            "-j",
            "DROP",
        ]
        cli_in_drop = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-o",
            "awg0",
            "-d",
            "10.8.1.2/32",
            "-j",
            "DROP",
        ]
        r_skipped_mark = plan.direction_marks["r_only_disabled_client"]
        r_skipped_tcp_reset = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "-m",
            "connmark",
            "--mark",
            f"0x{r_skipped_mark:08x}/0xffff0000",
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        ]
        r_skipped_drop = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            f"0x{r_skipped_mark:08x}/0xffff0000",
            "-j",
            "DROP",
        ]
        drop_mark_rule = [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            f"0x{DROP_MARK:04x}/0x0000ffff",
            "-j",
            "DROP",
        ]
        fwd_hook = ["-I", "FORWARD", "1", "-j", IPTABLES_FILTER_FORWARD_CHAIN]

        indices = [
            plan.iptables_filter.index(rule)
            for rule in (
                webui_drop_rule,
                local_return,
                cli_out_drop,
                cli_in_drop,
                r_skipped_tcp_reset,
                r_skipped_drop,
                drop_mark_rule,
                fwd_hook,
            )
        ]
        self.assertEqual(indices, sorted(indices))
        self.assertEqual(len(set(indices)), len(indices))

        # Disabled live client remains in MYNET_STATS (client_stats_map) so local VPN traffic is still counted
        self.assertEqual(plan.client_stats_map, {"0": "cli_off", "1": "cli_on"})
        self.assertIn(
            ["-A", IPTABLES_STATS_OUT_CHAIN, "-s", "10.8.1.2/32", "-g", "MYNET_SCO_0"],
            plan.iptables_mangle,
        )


class ParseMynetStatsTests(unittest.TestCase):
    def test_parse_real_iptables_vnx_output(self) -> None:
        raw = "\n".join(
            [
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "    1234    5678900            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
                "     500     120000            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x00020000/0xffff0000",
                "      42       8400            0    --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match 0x12340000/0xffff0000",
                "      10       1600            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match 0x12340000/0xffff0000",
                "       7        700            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match 0xabcd0000/0xffff0000",
                "       9        900            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match 0x100/0xffff",
            ]
        )
        direction_marks = {
            "local": DIR_LOCAL_MARK,
            "direct": DIR_DIRECT_MARK,
            "route_streaming": 0x12340000,
        }
        parsed = parse_mynet_stats_output(raw, direction_marks)
        self.assertEqual(parsed["local"], TrafficCounter(packets=1234, bytes=5678900))
        self.assertEqual(parsed["direct"], TrafficCounter(packets=500, bytes=120000))
        self.assertEqual(parsed["route_streaming"], TrafficCounter(packets=52, bytes=10000))
        self.assertEqual(parsed["mark_0xabcd0000"], TrafficCounter(packets=7, bytes=700))
        # Row with low mask 0xffff must be ignored
        self.assertNotIn("mark_0x00000100", parsed)

    def test_parse_mynet_mangle_stats_output_two_level_tree_and_rx_tx(self) -> None:
        raw = "\n".join(
            [
                "Chain PREROUTING (policy ACCEPT 999 packets, 999999 bytes)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     999     999999 MYNET_PREROUTING  all  --  *      *       0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_MANGLE_INPUT (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     888     888888 MYNET_STATS  all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
                "",
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     200     300000 MYNET_SC_OUT  all  --  awg0   *       0.0.0.0/0            0.0.0.0/0",
                "     400     900000 MYNET_SC_IN   all  --  *      awg0    0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_SCI_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     100     500000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "      20      10000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "       5        500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
                "",
                "Chain MYNET_SCO_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      30      15000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "      10       2000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "       4        400 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
                "",
                "Chain MYNET_SCI_1 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      50     250000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "",
                "Chain MYNET_SCO_9 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "       7       7000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "",
                "Chain MYNET_SCI_OTHER (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      12      12000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "",
                "Chain MYNET_SCO_OTHER (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "       3       3000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
            ]
        )
        direction_marks = {
            "local": DIR_LOCAL_MARK,
            "direct": DIR_DIRECT_MARK,
            "route_yt": 0x12340000,
        }
        client_stats_map = {"0": "cli_1", "1": "cli_2"}

        snapshot = parse_mynet_mangle_stats_output(
            raw,
            direction_marks,
            client_stats_map=client_stats_map,
        )
        self.assertIsInstance(snapshot, StatsSnapshot)
        self.assertIsInstance(snapshot, dict)

        # Per-client RX/TX counters
        self.assertEqual(
            snapshot.client_routes[("cli_1", "route_yt")],
            ClientRouteCounter(rx_packets=100, rx_bytes=500000, tx_packets=30, tx_bytes=15000),
        )
        self.assertEqual(snapshot.client_routes[("cli_1", "route_yt")].total_packets, 130)
        self.assertEqual(snapshot.client_routes[("cli_1", "route_yt")].total_bytes, 515000)

        self.assertEqual(
            snapshot.client_routes[("cli_2", "route_yt")],
            ClientRouteCounter(rx_packets=50, rx_bytes=250000, tx_packets=0, tx_bytes=0),
        )
        # Unmapped index 9 (MYNET_SCO_9) + MYNET_SCI_OTHER + MYNET_SCO_OTHER all roll up into CLIENT_OTHER_ID
        self.assertEqual(
            snapshot.client_routes[(CLIENT_OTHER_ID, "direct")],
            ClientRouteCounter(rx_packets=12, rx_bytes=12000, tx_packets=10, tx_bytes=10000),
        )

        # Direction totals MUST equal exact sum across all clients including CLIENT_OTHER_ID,
        # and MUST NOT count MYNET_MANGLE_INPUT (888/888888)
        self.assertEqual(snapshot["route_yt"], TrafficCounter(packets=180, bytes=765000))
        self.assertEqual(snapshot["direct"], TrafficCounter(packets=52, bytes=34000))
        self.assertEqual(snapshot["local"], TrafficCounter(packets=9, bytes=900))

    def test_parse_mynet_mangle_stats_output_legacy_flat_fallback(self) -> None:
        raw = "\n".join(
            [
                "Chain MYNET_MANGLE_INPUT (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     999     999999 MYNET_STATS  all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
                "",
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     100      50000            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "      20       1000            all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x10000/0xffff0000",
            ]
        )
        snapshot = parse_mynet_mangle_stats_output(
            raw,
            {"local": DIR_LOCAL_MARK, "direct": DIR_DIRECT_MARK, "r_legacy": 0x12340000},
            client_stats_map={"0": "cli_1"},
        )
        self.assertIsInstance(snapshot, StatsSnapshot)
        self.assertEqual(snapshot.client_routes, {})
        self.assertEqual(snapshot.client_route_interfaces, {})
        self.assertEqual(snapshot["r_legacy"], TrafficCounter(packets=100, bytes=50000))
        self.assertEqual(snapshot["local"], TrafficCounter(packets=20, bytes=1000))

    def test_parse_mynet_mangle_stats_output_32bit_mixed_masks_and_snapshot_compat(self) -> None:
        raw = "\n".join(
            [
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      80      40000 MYNET_SC_OUT  all  --  awg0   *       0.0.0.0/0            0.0.0.0/0",
                "     200     800000 MYNET_SC_IN   all  --  *      awg0    0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_SCI_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     100     500000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340100/0xffffffff",
                "      60     240000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340101/0xffffffff",
                "       5       1500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340200/0xffffffff",
                "       7       2100 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340199/0xffffffff",
                "       8       2400 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "      20      10000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "       9       9000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x100/0xffff",
                "",
                "Chain MYNET_SCO_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      40      20000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340100/0xffffffff",
                "      30      15000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340101/0xffffffff",
                "       2        600 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340200/0xffffffff",
                "       3        900 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340000/0xffff0000",
                "       5       2500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "",
                "Chain MYNET_SCI_OTHER (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      11      11000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x12340102/0xffffffff",
            ]
        )
        direction_marks = {
            "local": DIR_LOCAL_MARK,
            "direct": DIR_DIRECT_MARK,
            "route_eu": 0x12340000,
        }
        client_stats_map = {"0": "cli_1"}
        # Mix canonical 4-digit hex, short hex, and decimal string keys
        interface_stats_map = {
            "0x0100": "if_nl1",
            "0x101": "if_nl2",
            "258": "if_de1",
        }

        snapshot = parse_mynet_mangle_stats_output(
            raw,
            direction_marks,
            client_stats_map=client_stats_map,
            interface_stats_map=interface_stats_map,
        )

        # 3D matrix entries
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_eu", "if_nl1")],
            ClientRouteCounter(rx_packets=100, rx_bytes=500000, tx_packets=40, tx_bytes=20000),
        )
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_eu", "if_nl2")],
            ClientRouteCounter(rx_packets=60, rx_bytes=240000, tx_packets=30, tx_bytes=15000),
        )
        # DROP_MARK (5/1500 RX, 2/600 TX) + unknown 0x0199 (7/2100 RX) + fallback 0xffff0000 (8/2400 RX, 3/900 TX)
        # all land in interface_id == ""
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_eu", "")],
            ClientRouteCounter(rx_packets=20, rx_bytes=6000, tx_packets=5, tx_bytes=1500),
        )
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "direct", "")],
            ClientRouteCounter(rx_packets=20, rx_bytes=10000, tx_packets=5, tx_bytes=2500),
        )
        self.assertEqual(
            snapshot.client_route_interfaces[(CLIENT_OTHER_ID, "route_eu", "if_de1")],
            ClientRouteCounter(rx_packets=11, rx_bytes=11000, tx_packets=0, tx_bytes=0),
        )

        # 2D client_routes is exact sum across all interface_id
        self.assertEqual(
            snapshot.client_routes[("cli_1", "route_eu")],
            ClientRouteCounter(rx_packets=180, rx_bytes=746000, tx_packets=75, tx_bytes=36500),
        )
        self.assertEqual(
            snapshot.client_routes[(CLIENT_OTHER_ID, "route_eu")],
            ClientRouteCounter(rx_packets=11, rx_bytes=11000, tx_packets=0, tx_bytes=0),
        )
        self.assertEqual(
            snapshot.client_routes[("cli_1", "direct")],
            ClientRouteCounter(rx_packets=20, rx_bytes=10000, tx_packets=5, tx_bytes=2500),
        )

        # 1D directions is exact sum across all clients and interfaces (and ignores 0xffff mask row)
        self.assertEqual(
            snapshot["route_eu"],
            TrafficCounter(packets=180 + 75 + 11, bytes=746000 + 36500 + 11000),
        )
        self.assertEqual(snapshot["direct"], TrafficCounter(packets=25, bytes=12500))
        self.assertNotIn("mark_0x00000100", snapshot)

        # Backward compatibility: constructing StatsSnapshot with only client_routes auto-populates 3D fallback
        legacy_snap = StatsSnapshot(
            {"route_eu": TrafficCounter(packets=10, bytes=1000)},
            client_routes={
                ("cli_1", "route_eu"): ClientRouteCounter(
                    rx_packets=6, rx_bytes=600, tx_packets=4, tx_bytes=400
                )
            },
        )
        self.assertEqual(
            legacy_snap.client_route_interfaces,
            {
                ("cli_1", "route_eu", ""): ClientRouteCounter(
                    rx_packets=6, rx_bytes=600, tx_packets=4, tx_bytes=400
                )
            },
        )

    def test_parse_mynet_mangle_stats_output_omitted_full_mask_real_iptables(self) -> None:
        raw = "\n".join(
            [
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      39       6687 MYNET_SC_OUT  all  --  awg0   *       0.0.0.0/0            0.0.0.0/0",
                "      54      16500 MYNET_SC_IN   all  --  *      awg0    0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_SCO_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "   19     3767 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0100",
                "   10     2000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0101",
                "    2      120 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0200",
                "    5      500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0000/0xffff0000",
                "    3      300 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "",
                "Chain MYNET_SCI_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "   40    12000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0100",
                "   14     4500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0101/0xffffffff",
            ]
        )
        direction_marks = {
            "local": DIR_LOCAL_MARK,
            "direct": DIR_DIRECT_MARK,
            "route_vpn": 0x7A3E0000,
        }
        client_stats_map = {"0": "cli_1"}
        interface_stats_map = {
            "0x0100": "if_tun0",
            "0x0101": "if_tun1",
        }

        snapshot = parse_mynet_mangle_stats_output(
            raw,
            direction_marks,
            client_stats_map=client_stats_map,
            interface_stats_map=interface_stats_map,
        )

        # 3D matrix entries: omitted /0xffffffff and explicit /0xffffffff both resolve to CONNMARK_FULL_MASK
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_vpn", "if_tun0")],
            ClientRouteCounter(rx_packets=40, rx_bytes=12000, tx_packets=19, tx_bytes=3767),
        )
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_vpn", "if_tun1")],
            ClientRouteCounter(rx_packets=14, rx_bytes=4500, tx_packets=10, tx_bytes=2000),
        )
        # DROP_MARK (0x7a3e0200 without mask -> 2/120 TX) + fallback 0x7a3e0000/0xffff0000 (5/500 TX) -> interface_id == ""
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "route_vpn", "")],
            ClientRouteCounter(rx_packets=0, rx_bytes=0, tx_packets=7, tx_bytes=620),
        )
        # Short hex 0x20000/0xffff0000 -> direct
        self.assertEqual(
            snapshot.client_route_interfaces[("cli_1", "direct", "")],
            ClientRouteCounter(rx_packets=0, rx_bytes=0, tx_packets=3, tx_bytes=300),
        )

        # 2D client_routes aggregation
        self.assertEqual(
            snapshot.client_routes[("cli_1", "route_vpn")],
            ClientRouteCounter(rx_packets=54, rx_bytes=16500, tx_packets=36, tx_bytes=6387),
        )
        self.assertEqual(
            snapshot.client_routes[("cli_1", "direct")],
            ClientRouteCounter(rx_packets=0, rx_bytes=0, tx_packets=3, tx_bytes=300),
        )

        # 1D direction totals
        self.assertEqual(
            snapshot["route_vpn"],
            TrafficCounter(packets=54 + 36, bytes=16500 + 6387),
        )
        self.assertEqual(
            snapshot["direct"],
            TrafficCounter(packets=3, bytes=300),
        )

        # Legacy flat parser must not fail on omitted full-mask lines and must only count /0xffff0000
        flat_raw = "\n".join(
            [
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "   19     3767 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0100",
                "    5      500 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x7a3e0000/0xffff0000",
                "    3      300 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
            ]
        )
        flat_counters = parse_mynet_stats_output(flat_raw, direction_marks)
        self.assertEqual(
            flat_counters,
            {
                "route_vpn": TrafficCounter(packets=5, bytes=500),
                "direct": TrafficCounter(packets=3, bytes=300),
            },
        )

    def test_parse_mynet_mangle_stats_output_ignores_mynet_sni_chain(self) -> None:
        raw = "\n".join(
            [
                "Chain MYNET_MANGLE_FORWARD (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "     100     100000 MYNET_STATS  all  --  *      *       0.0.0.0/0            0.0.0.0/0",
                "      12       9600 MYNET_SNI    all  --  awg0   *       0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_SNI (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      10       8000 NFLOG      tcp  --  awg0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:443 connbytes 1:6 connbytes mode packets connbytes direction original nflog-range 1600 nflog-group 42",
                "       2       1600 NFLOG      tcp  --  awg0   *       0.0.0.0/0            0.0.0.0/0            tcp dpt:80 connbytes 1:4 connbytes mode packets connbytes direction original nflog-range 1024 nflog-group 42",
                "",
                "Chain MYNET_STATS (3 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      20      10000 MYNET_SC_OUT  all  --  awg0   *       0.0.0.0/0            0.0.0.0/0",
                "      80      90000 MYNET_SC_IN   all  --  *      awg0    0.0.0.0/0            0.0.0.0/0",
                "",
                "Chain MYNET_SCI_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      80      90000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
                "",
                "Chain MYNET_SCO_0 (1 references)",
                "    pkts      bytes target     prot opt in     out     source               destination",
                "      20      10000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match  0x20000/0xffff0000",
            ]
        )
        snapshot = parse_mynet_mangle_stats_output(
            raw,
            {"local": DIR_LOCAL_MARK, "direct": DIR_DIRECT_MARK},
            client_stats_map={"0": "cli_1"},
        )
        self.assertEqual(
            snapshot.client_routes[("cli_1", "direct")],
            ClientRouteCounter(rx_packets=80, rx_bytes=90000, tx_packets=20, tx_bytes=10000),
        )
        self.assertEqual(snapshot["direct"], TrafficCounter(packets=100, bytes=100000))
        self.assertEqual(set(snapshot.keys()), {"direct"})


class NetRulesExecutorTests(unittest.TestCase):
    def _make_fake_runner(
        self,
        responses: dict[tuple[str, ...], CommandResult],
        recorded: list[list[str]],
    ):
        def _runner(
            cmd: Sequence[str],
            timeout: float = 15.0,
            *,
            input_text: str | None = None,
        ) -> CommandResult:
            cmd_list = [str(x) for x in cmd]
            recorded.append(cmd_list)
            # Strip ["docker", "exec", "<container>"] prefix for lookup
            inner = tuple(cmd_list[3:]) if cmd_list[:2] == ["docker", "exec"] else tuple(cmd_list)
            return responses.get(inner, CommandResult(returncode=0, stdout="", stderr=""))

        return _runner

    def test_snapshot_stats_missing_chain_returns_empty(self) -> None:
        recorded: list[list[str]] = []
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(
                returncode=1, stdout="", stderr="iptables: can't initialize iptables table `mangle'"
            )
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)
        snap = executor.snapshot_stats("amnezia-awg2", {"local": DIR_LOCAL_MARK})
        self.assertIsInstance(snap, StatsSnapshot)
        self.assertEqual(snap, {})
        self.assertEqual(snap.client_routes, {})

        # Empty / built-in chains only (before first apply) also returns empty StatsSnapshot
        recorded_empty: list[list[str]] = []
        responses_empty = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(
                returncode=0,
                stdout="Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n pkts bytes target\n",
                stderr="",
            )
        }
        docker_empty = AmneziaDockerClient(
            runner=self._make_fake_runner(responses_empty, recorded_empty)
        )
        executor_empty = NetRulesExecutor(docker_empty)
        snap_empty = executor_empty.snapshot_stats("amnezia-awg2", {"local": DIR_LOCAL_MARK})
        self.assertIsInstance(snap_empty, StatsSnapshot)
        self.assertEqual(snap_empty, {})
        self.assertEqual(snap_empty.client_routes, {})

    def test_cleanup_iptables_preserves_amnezia_rules(self) -> None:
        recorded: list[list[str]] = []
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-S"): CommandResult(
                0,
                "\n".join(
                    [
                        "-P PREROUTING ACCEPT",
                        "-P FORWARD ACCEPT",
                        "-N MYNET_PREROUTING",
                        "-N MYNET_RECLASSIFY",
                        "-N MYNET_STATS",
                        "-N MYNET_SNI",
                        "-A PREROUTING -j MYNET_PREROUTING",
                        "-A FORWARD -j MYNET_MANGLE_FORWARD",
                        "-A MYNET_PREROUTING -i awg0 -j MYNET_STATS",
                        "-A MYNET_RECLASSIFY -j CONNMARK --set-xmark 0x0/0xffffffff",
                        "-A MYNET_SNI -i awg0 -p tcp --dport 443 -j NFLOG --nflog-group 42 --nflog-range 1600",
                    ]
                ),
                "",
            ),
            ("iptables", "-w", "5", "-t", "filter", "-S"): CommandResult(
                0,
                "\n".join(
                    [
                        "-P FORWARD ACCEPT",
                        "-N MYNET_FILTER_FORWARD",
                        "-A FORWARD -j MYNET_FILTER_FORWARD",
                        "-A FORWARD -i awg0 -j ACCEPT",
                    ]
                ),
                "",
            ),
            ("iptables", "-w", "5", "-t", "nat", "-S"): CommandResult(
                0,
                "\n".join(
                    [
                        "-P POSTROUTING ACCEPT",
                        "-N MYNET_NAT_POSTROUTING",
                        "-A POSTROUTING -j MYNET_NAT_POSTROUTING",
                        "-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE",
                    ]
                ),
                "",
            ),
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)
        executor.cleanup_iptables("amnezia-awg2")

        inner_cmds = [cmd[3:] for cmd in recorded]
        # Every iptables call uses -w 5
        for cmd in inner_cmds:
            self.assertEqual(cmd[:3], ["iptables", "-w", str(IPTABLES_WAIT_SECONDS)])

        # Amnezia native rules are NEVER deleted or flushed
        for cmd in inner_cmds:
            self.assertNotIn("awg0", cmd)
            self.assertNotIn("eth0", cmd)
            self.assertFalse(cmd[-2:] == ["-F", "FORWARD"])
            self.assertFalse(cmd[-2:] == ["-F", "POSTROUTING"])
            self.assertFalse(cmd[-2:] == ["-F", "PREROUTING"])

        # MyNet jumps deleted, custom chains flushed then deleted
        self.assertIn(
            ["iptables", "-w", "5", "-t", "filter", "-D", "FORWARD", "-j", "MYNET_FILTER_FORWARD"],
            inner_cmds,
        )
        self.assertIn(
            ["iptables", "-w", "5", "-t", "filter", "-F", "MYNET_FILTER_FORWARD"],
            inner_cmds,
        )
        self.assertIn(
            ["iptables", "-w", "5", "-t", "filter", "-X", "MYNET_FILTER_FORWARD"],
            inner_cmds,
        )
        # Flush precedes delete for mangle chains (including MYNET_SNI)
        flush_idx = inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-F", "MYNET_STATS"])
        delete_idx = inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-X", "MYNET_PREROUTING"])
        self.assertLess(flush_idx, delete_idx)
        self.assertIn(["iptables", "-w", "5", "-t", "mangle", "-F", IPTABLES_SNI_CHAIN], inner_cmds)
        self.assertIn(["iptables", "-w", "5", "-t", "mangle", "-X", IPTABLES_SNI_CHAIN], inner_cmds)
        self.assertLess(
            inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-F", IPTABLES_SNI_CHAIN]),
            inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-X", IPTABLES_SNI_CHAIN]),
        )
        self.assertIn(["iptables", "-w", "5", "-t", "mangle", "-F", IPTABLES_RECLASSIFY_CHAIN], inner_cmds)
        self.assertIn(["iptables", "-w", "5", "-t", "mangle", "-X", IPTABLES_RECLASSIFY_CHAIN], inner_cmds)
        self.assertLess(
            inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-F", IPTABLES_RECLASSIFY_CHAIN]),
            inner_cmds.index(["iptables", "-w", "5", "-t", "mangle", "-X", IPTABLES_RECLASSIFY_CHAIN]),
        )

    def test_cleanup_ip_rules_and_routes_preserves_system_and_foreign(self) -> None:
        recorded: list[list[str]] = []
        responses = {
            ("ip", "-4", "rule", "show"): CommandResult(
                0,
                "\n".join(
                    [
                        "0:\tfrom all lookup local",
                        "5000:\tfrom all fwmark 0xca6c lookup 51820",
                        "10000:\tfrom all to 10.8.1.0/24 lookup main",
                        "10010:\tfrom all fwmark 0x100/0xffff lookup 100",
                        "10200:\tfrom all oif mynet0 lookup 100",
                        "32766:\tfrom all lookup main",
                        "32767:\tfrom all lookup default",
                    ]
                ),
                "",
            ),
            ("ip", "-4", "route", "show", "table", "all"): CommandResult(
                0,
                "\n".join(
                    [
                        "default dev mynet0 table 100 scope link",
                        "blackhole default table 199",
                        "default via 172.17.0.1 dev eth0",
                        "default dev wg99 table 200",
                    ]
                ),
                "",
            ),
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)
        executor.cleanup_ip_rules_and_routes(
            "amnezia-awg2",
            managed_base_priority=10000,
            amnezia_subnet="10.8.1.0/24",
        )

        inner_cmds = [cmd[3:] for cmd in recorded]
        self.assertIn(["ip", "-4", "rule", "del", "pref", "10000"], inner_cmds)
        self.assertIn(["ip", "-4", "rule", "del", "pref", "10010"], inner_cmds)
        self.assertIn(["ip", "-4", "rule", "del", "pref", "10200"], inner_cmds)
        self.assertNotIn(["ip", "-4", "rule", "del", "pref", "0"], inner_cmds)
        self.assertNotIn(["ip", "-4", "rule", "del", "pref", "5000"], inner_cmds)
        self.assertNotIn(["ip", "-4", "rule", "del", "pref", "32766"], inner_cmds)
        self.assertNotIn(["ip", "-4", "rule", "del", "pref", "32767"], inner_cmds)

        # Only MyNet tables 100 and 199 flushed (not 200 or main)
        self.assertIn(["ip", "-4", "route", "flush", "table", "100"], inner_cmds)
        self.assertIn(["ip", "-4", "route", "flush", "table", "199"], inner_cmds)
        self.assertNotIn(["ip", "-4", "route", "flush", "table", "200"], inner_cmds)
        self.assertNotIn(["ip", "-4", "route", "flush", "table", "main"], inner_cmds)

    def test_apply_plan_snapshots_stats_and_invokes_callback_before_cleanup(self) -> None:
        settings = _sample_settings(
            interfaces=[{"id": "if_0", "name": "EU-0", "linux_iface": "mynet0", "enabled": True}],
            tables=[{"id": "tbl_1", "name": "Single", "interface_ids": ["if_0"]}],
            routes=[
                {
                    "id": "r_test",
                    "name": "Test",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_1",
                }
            ],
        )
        plan = build_network_plan(settings, mynet_docker_ip="172.29.172.5")
        route_mark = plan.direction_marks["r_test"]

        events: list[str] = []
        recorded: list[list[str]] = []

        stats_stdout = "\n".join(
            [
                "Chain MYNET_STATS (3 references)",
                " pkts bytes target prot opt in out source destination",
                " 20 10000 MYNET_SC_OUT all -- awg0 * 0.0.0.0/0 0.0.0.0/0",
                " 100 41000 MYNET_SC_IN all -- * awg0 0.0.0.0/0 0.0.0.0/0",
                "",
                "Chain MYNET_SCI_0 (1 references)",
                " pkts bytes target prot opt in out source destination",
                f" 80 40000 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x{route_mark:x}/0xffff0000",
                " 15 700 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x10000/0xffff0000",
                "",
                "Chain MYNET_SCO_0 (1 references)",
                " pkts bytes target prot opt in out source destination",
                f" 20 10000 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x{route_mark:x}/0xffff0000",
                " 5 300 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x10000/0xffff0000",
            ]
        )
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(
                0, stats_stdout, ""
            ),
            ("iptables", "-w", "5", "-t", "mangle", "-S"): CommandResult(
                0, "-N MYNET_STATS\n-A FORWARD -j MYNET_MANGLE_FORWARD\n", ""
            ),
            ("iptables", "-w", "5", "-t", "filter", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "nat", "-S"): CommandResult(0, "", ""),
            ("ip", "-4", "rule", "show"): CommandResult(0, "0:\tfrom all lookup local\n", ""),
            ("ip", "-4", "route", "show", "table", "all"): CommandResult(0, "", ""),
        }

        def _runner(cmd: Sequence[str], timeout: float = 15.0, *, input_text: str | None = None) -> CommandResult:
            cmd_list = [str(x) for x in cmd]
            recorded.append(cmd_list)
            inner = tuple(cmd_list[3:])
            if inner == ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"):
                events.append("snapshot")
            elif inner[:6] == ("iptables", "-w", "5", "-t", "mangle", "-S"):
                events.append("cleanup_iptables")
            elif inner[:6] == ("iptables", "-w", "5", "-t", "mangle", "-N"):
                events.append("create_mangle_chain")
            elif inner[:4] == ("ip", "-4", "route", "replace"):
                events.append("apply_route")
            elif inner[:4] == ("ip", "-4", "rule", "add"):
                events.append("apply_rule")
            elif inner[:6] == ("iptables", "-w", "5", "-t", "mangle", "-I"):
                events.append("hook_mangle_builtin")
            return responses.get(inner, CommandResult(0, "", ""))

        captured_callback_stats: list[StatsSnapshot] = []

        def _on_before_flush(stats: StatsSnapshot) -> None:
            events.append("callback")
            captured_callback_stats.append(stats)

        docker = AmneziaDockerClient(runner=_runner)
        executor = NetRulesExecutor(docker)
        returned_stats = executor.apply_plan(
            "amnezia-awg2",
            plan,
            amnezia_subnet="10.8.1.0/24",
            on_before_iptables_flush=_on_before_flush,
        )

        # Strict ordering: snapshot -> callback -> cleanup_iptables -> routes -> rules -> chains -> hooks
        self.assertLess(events.index("snapshot"), events.index("callback"))
        self.assertLess(events.index("callback"), events.index("cleanup_iptables"))
        self.assertLess(events.index("cleanup_iptables"), events.index("apply_route"))
        self.assertLess(events.index("apply_route"), events.index("apply_rule"))
        self.assertLess(events.index("apply_rule"), events.index("create_mangle_chain"))
        self.assertLess(events.index("create_mangle_chain"), events.index("hook_mangle_builtin"))

        expected_stats = {
            "r_test": TrafficCounter(packets=100, bytes=50000),
            "local": TrafficCounter(packets=20, bytes=1000),
        }
        self.assertIsInstance(returned_stats, StatsSnapshot)
        self.assertEqual(returned_stats, expected_stats)
        self.assertEqual(
            returned_stats.client_routes[("cli_1", "r_test")],
            ClientRouteCounter(rx_packets=80, rx_bytes=40000, tx_packets=20, tx_bytes=10000),
        )
        self.assertEqual(len(captured_callback_stats), 1)
        self.assertIsInstance(captured_callback_stats[0], StatsSnapshot)
        self.assertEqual(captured_callback_stats[0], expected_stats)
        self.assertEqual(captured_callback_stats[0].client_routes, returned_stats.client_routes)

        # Every iptables invocation uses -w 5
        iptables_calls = [cmd[3:] for cmd in recorded if len(cmd) > 3 and cmd[3] == "iptables"]
        self.assertTrue(iptables_calls)
        for call in iptables_calls:
            self.assertEqual(call[:3], ["iptables", "-w", "5"])

    def test_apply_plan_merges_previous_interface_stats_map_for_pre_flush(self) -> None:
        settings = _sample_settings(
            interfaces=[{"id": "if_new", "name": "New", "linux_iface": "mynet0", "enabled": True}],
            tables=[{"id": "tbl_1", "name": "Single", "interface_ids": ["if_new"]}],
            routes=[
                {
                    "id": "r_test",
                    "name": "Test",
                    "priority": 10,
                    "enabled": True,
                    "client_ids": [],
                    "ipset_ids": [],
                    "action": "table",
                    "table_id": "tbl_1",
                }
            ],
        )
        plan = build_network_plan(settings)
        route_mark = plan.direction_marks["r_test"]
        # Old iptables had 0x0100 -> if_old (reassigned) and 0x0101 -> if_removed (deleted)
        stats_stdout = "\n".join(
            [
                "Chain MYNET_SCI_0 (1 references)",
                " pkts bytes target prot opt in out source destination",
                f" 50 50000 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x{(route_mark | 0x0100):08x}/0xffffffff",
                f" 20 20000 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 connmark match 0x{(route_mark | 0x0101):08x}/0xffffffff",
            ]
        )
        recorded: list[list[str]] = []
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(0, stats_stdout, ""),
            ("iptables", "-w", "5", "-t", "mangle", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "filter", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "nat", "-S"): CommandResult(0, "", ""),
            ("ip", "-4", "rule", "show"): CommandResult(0, "0:\tfrom all lookup local\n", ""),
            ("ip", "-4", "route", "show", "table", "all"): CommandResult(0, "", ""),
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)

        returned = executor.apply_plan(
            "amnezia-awg2",
            plan,
            previous_interface_stats_map={"0x0100": "if_old", "0x0101": "if_removed"},
        )
        self.assertEqual(
            returned.client_route_interfaces[("cli_1", "r_test", "if_old")],
            ClientRouteCounter(rx_packets=50, rx_bytes=50000),
        )
        self.assertEqual(
            returned.client_route_interfaces[("cli_1", "r_test", "if_removed")],
            ClientRouteCounter(rx_packets=20, rx_bytes=20000),
        )
        self.assertEqual(
            returned.client_routes[("cli_1", "r_test")],
            ClientRouteCounter(rx_packets=70, rx_bytes=70000),
        )

    def test_apply_plan_tcp_reset_reject_fallback_to_drop_when_xt_reject_missing(self) -> None:
        settings = _sample_settings(
            routes=[
                {
                    "id": "r_off_1",
                    "name": "Disabled Table Route 1",
                    "priority": 10,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
                {
                    "id": "r_off_2",
                    "name": "Disabled Direct Route 2",
                    "priority": 20,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": ["set_b"],
                    "action": "direct",
                    "table_id": None,
                },
            ]
        )
        plan = build_network_plan(settings)
        mark1 = plan.direction_marks["r_off_1"]
        mark2 = plan.direction_marks["r_off_2"]

        reject_cmd_1 = (
            "iptables",
            "-w",
            "5",
            "-t",
            "filter",
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "-m",
            "connmark",
            "--mark",
            f"0x{mark1:08x}/0xffff0000",
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        )
        reject_cmd_2 = (
            "iptables",
            "-w",
            "5",
            "-t",
            "filter",
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "-m",
            "connmark",
            "--mark",
            f"0x{mark2:08x}/0xffff0000",
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        )
        fallback_cmd_1 = [
            "iptables",
            "-w",
            "5",
            "-t",
            "filter",
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "-m",
            "connmark",
            "--mark",
            f"0x{mark1:08x}/0xffff0000",
            "-j",
            "DROP",
        ]
        fallback_cmd_2 = [
            "iptables",
            "-w",
            "5",
            "-t",
            "filter",
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-i",
            "awg0",
            "-p",
            "tcp",
            "-m",
            "connmark",
            "--mark",
            f"0x{mark2:08x}/0xffff0000",
            "-j",
            "DROP",
        ]

        recorded: list[list[str]] = []
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "mangle", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "filter", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "nat", "-S"): CommandResult(0, "", ""),
            ("ip", "-4", "rule", "show"): CommandResult(0, "0:\tfrom all lookup local\n", ""),
            ("ip", "-4", "route", "show", "table", "all"): CommandResult(0, "", ""),
            reject_cmd_1: CommandResult(
                1,
                "",
                "iptables: No chain/target/match by that name.",
            ),
            reject_cmd_2: CommandResult(
                1,
                "",
                "iptables: No chain/target/match by that name.",
            ),
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)

        with self.assertLogs("mynet.net_rules", level="WARNING") as log_ctx:
            executor.apply_plan("amnezia-awg2", plan)

        self.assertEqual(len(log_ctx.output), 1)
        self.assertIn("xt_REJECT", log_ctx.output[0])
        self.assertIn("DROP", log_ctx.output[0])

        inner_cmds = [cmd[3:] for cmd in recorded]
        # First REJECT was tried once, failed, and fell back to DROP; second went straight to DROP
        self.assertIn(list(reject_cmd_1), inner_cmds)
        self.assertIn(fallback_cmd_1, inner_cmds)
        self.assertLess(inner_cmds.index(list(reject_cmd_1)), inner_cmds.index(fallback_cmd_1))
        self.assertNotIn(list(reject_cmd_2), inner_cmds)
        self.assertIn(fallback_cmd_2, inner_cmds)
        self.assertIn(
            ["iptables", "-w", "5", "-t", "filter", "-I", "FORWARD", "1", "-j", IPTABLES_FILTER_FORWARD_CHAIN],
            inner_cmds,
        )

    def test_apply_plan_tcp_reset_reject_runs_normally_when_xt_reject_available(self) -> None:
        settings = _sample_settings(
            routes=[
                {
                    "id": "r_off_1",
                    "name": "Disabled Table Route",
                    "priority": 10,
                    "enabled": False,
                    "client_ids": [],
                    "ipset_ids": ["set_a"],
                    "action": "table",
                    "table_id": "tbl_1",
                },
            ]
        )
        plan = build_network_plan(settings)
        mark1 = plan.direction_marks["r_off_1"]

        recorded: list[list[str]] = []
        responses = {
            ("iptables", "-w", "5", "-t", "mangle", "-L", "-vnx"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "mangle", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "filter", "-S"): CommandResult(0, "", ""),
            ("iptables", "-w", "5", "-t", "nat", "-S"): CommandResult(0, "", ""),
            ("ip", "-4", "rule", "show"): CommandResult(0, "0:\tfrom all lookup local\n", ""),
            ("ip", "-4", "route", "show", "table", "all"): CommandResult(0, "", ""),
        }
        docker = AmneziaDockerClient(runner=self._make_fake_runner(responses, recorded))
        executor = NetRulesExecutor(docker)
        executor.apply_plan("amnezia-awg2", plan)

        inner_cmds = [cmd[3:] for cmd in recorded]
        self.assertIn(
            [
                "iptables",
                "-w",
                "5",
                "-t",
                "filter",
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "connmark",
                "--mark",
                f"0x{mark1:08x}/0xffff0000",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
            inner_cmds,
        )
        self.assertNotIn(
            [
                "iptables",
                "-w",
                "5",
                "-t",
                "filter",
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                "awg0",
                "-p",
                "tcp",
                "-m",
                "connmark",
                "--mark",
                f"0x{mark1:08x}/0xffff0000",
                "-j",
                "DROP",
            ],
            inner_cmds,
        )


if __name__ == "__main__":
    unittest.main()
