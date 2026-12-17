"""End-to-end unit and integration tests for `mynet.apply_engine`."""

from __future__ import annotations

import base64
from collections.abc import Sequence
import io
import json
from pathlib import Path
import re
import shlex
import tempfile
from typing import Any
import unittest
from unittest import mock

from mynet.apply_engine import ApplyEngine, ApplyResult, RuntimeState, UninstallResult, main
from mynet.constants import (
    BLACKHOLE_ROUTE_TABLE,
    CLIENT_OTHER_ID,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DNSMASQ_CONF_PATH,
    DNSMASQ_PID_PATH,
    DROP_MARK,
    IPTABLES_SNI_CHAIN,
    IPTABLES_STATS_CHAIN,
    TRAFFIC_LOG_DNS_LOG_PATH,
    TRAFFIC_LOG_NFLOG_GROUP,
    MyNetError,
)
from mynet.dns_manager import DnsManager
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig
from mynet.ipset_manager import IPSetManager
from mynet.net_rules import ClientRouteCounter, StatsSnapshot, TrafficCounter
from mynet.store import SettingsStore
from mynet.tunnels import TunnelManager


def _valid_awg_key(seed_char: str) -> str:
    return base64.b64encode(bytes([ord(seed_char)]) * 32).decode("ascii")


def _sample_interface_config(
    address: str,
    endpoint_host: str,
    *,
    key_seed: str = "A",
) -> dict[str, Any]:
    return {
        "address": address,
        "private_key": _valid_awg_key(key_seed),
        "public_key": _valid_awg_key("P"),
        "preshared_key": "",
        "endpoint_host": endpoint_host,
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
    }


class FakeAmneziaEnvironment:
    """Stateful fake Docker/Amnezia container runner for full-stack ApplyEngine tests."""

    def __init__(
        self,
        *,
        amnezia_container: str = "amnezia-awg2",
        mynet_docker_ip: str | None = "172.29.172.10",
        ipset_installed: bool = False,
        fail_network_connect: bool = False,
    ) -> None:
        self.amnezia_container = amnezia_container
        self.mynet_docker_ip = mynet_docker_ip
        self.ipset_installed = ipset_installed
        self.dnsmasq_installed = False
        self.dnsmasq_pid: int | None = None
        self.dnsmasq_fail_start = False
        self.conntrack_installed = False
        self.tcpdump_installed = False
        self.fail_conntrack_install = False
        self.fail_tcpdump_install = False
        self.fail_conntrack_acct = False
        self.fail_network_connect = fail_network_connect
        self.mynet_attached = mynet_docker_ip is not None

        self.commands: list[tuple[list[str], str | None]] = []

        # Kernel-like state inside the Amnezia container
        self.links: dict[str, dict[str, Any]] = {
            "lo": {"addrs": ["127.0.0.1/8"], "up": True},
            "eth0": {"addrs": ["172.29.172.2/24"], "up": True},
            "awg0": {"addrs": ["10.8.1.1/24"], "up": True},
        }
        self.sockets: set[str] = set()
        self.ipsets: dict[str, set[str]] = {
            "foreign_set": {"203.0.113.1/32"},
            "mynet_stale_old": {"198.51.100.99/32"},
        }
        self.main_routes: list[str] = [
            "default via 172.29.172.1 dev eth0",
            "10.8.1.0/24 dev awg0 proto kernel scope link src 10.8.1.1",
            "172.29.172.0/24 dev eth0 proto kernel scope link src 172.29.172.2",
        ]
        self.route_tables: dict[int, list[str]] = {}
        self.ip_rules: list[tuple[int, str]] = [
            (0, "from all lookup local"),
            (32766, "from all lookup main"),
            (32767, "from all lookup default"),
        ]
        # iptables: table -> list of lines from `iptables -t <table> -S`
        self.iptables: dict[str, list[str]] = {
            "mangle": [
                "-P PREROUTING ACCEPT",
                "-P INPUT ACCEPT",
                "-P FORWARD ACCEPT",
                "-P OUTPUT ACCEPT",
                "-P POSTROUTING ACCEPT",
            ],
            "filter": [
                "-P INPUT ACCEPT",
                "-P FORWARD ACCEPT",
                "-P OUTPUT ACCEPT",
                "-A FORWARD -i awg0 -j ACCEPT",
            ],
            "nat": [
                "-P PREROUTING ACCEPT",
                "-P INPUT ACCEPT",
                "-P OUTPUT ACCEPT",
                "-P POSTROUTING ACCEPT",
                "-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE",
            ],
        }
        # Counters keyed by connmark hex (e.g., "0x00010000") -> (packets, bytes)
        self.stats_counters: dict[str, tuple[int, int]] = {}
        # Counters keyed by (chain_name, connmark_hex) -> (packets, bytes)
        self.chain_stats_counters: dict[tuple[str, str], tuple[int, int]] = {}
        self.tmp_files: dict[str, str] = {}
        self.awg_confs: dict[str, str] = {}
        self.sysctls: dict[str, str] = {}

    def clear_command_log(self) -> None:
        self.commands.clear()

    def set_stats_counter(self, mark_int: int, packets: int, byte_count: int) -> None:
        self.stats_counters[f"0x{mark_int:08x}"] = (packets, byte_count)

    def set_chain_stats_counter(
        self,
        chain_name: str,
        mark_int: int,
        packets: int,
        byte_count: int,
    ) -> None:
        self.chain_stats_counters[(chain_name, f"0x{mark_int:08x}")] = (packets, byte_count)

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        self.commands.append((cmd_list, input_text))

        if cmd_list[:2] == ["docker", "ps"]:
            return CommandResult(0, f"{self.amnezia_container}\nmynet\n", "")

        if cmd_list[:2] == ["docker", "inspect"]:
            target = cmd_list[2]
            if target == self.amnezia_container:
                payload = [
                    {
                        "State": {"Running": True},
                        "NetworkSettings": {
                            "Networks": {
                                "amnezia-dns-net": {
                                    "IPAddress": "172.29.172.2",
                                    "Gateway": "172.29.172.1",
                                }
                            }
                        },
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")
            if target == "mynet":
                if self.mynet_docker_ip is None and not self.fail_network_connect:
                    return CommandResult(1, "", "Error: No such object: mynet")
                networks: dict[str, Any] = {}
                if self.mynet_attached and self.mynet_docker_ip:
                    networks["amnezia-dns-net"] = {
                        "IPAddress": self.mynet_docker_ip,
                        "Gateway": "172.29.172.1",
                    }
                payload = [
                    {
                        "State": {"Running": True},
                        "NetworkSettings": {"Networks": networks},
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")
            return CommandResult(1, "", f"Error: No such object: {target}")

        if cmd_list[:3] == ["docker", "network", "connect"]:
            if self.fail_network_connect:
                return CommandResult(1, "", "network connect denied")
            self.mynet_attached = True
            return CommandResult(0, "", "")

        if cmd_list[:2] == ["docker", "exec"]:
            idx = 2
            if idx < len(cmd_list) and cmd_list[idx] == "-i":
                idx += 1
            # container = cmd_list[idx]
            inner = cmd_list[idx + 1 :]
            return self._exec_inner(inner, input_text)

        return CommandResult(1, "", f"Unsupported command: {cmd_list}")

    def _exec_inner(self, args: list[str], stdin: str | None) -> CommandResult:
        if not args:
            return CommandResult(1, "", "empty command")

        prog = args[0]

        # Shell helpers
        if prog == "sh" and len(args) >= 3 and args[1] == "-c":
            script = args[2]
            if "command -v ipset" in script:
                return CommandResult(0 if self.ipset_installed else 1, "", "")
            if "command -v dnsmasq" in script:
                return CommandResult(0 if self.dnsmasq_installed else 1, "", "")
            if "command -v conntrack" in script:
                return CommandResult(0 if self.conntrack_installed else 1, "", "")
            if "command -v tcpdump" in script:
                return CommandResult(0 if self.tcpdump_installed else 1, "", "")
            if "nf_conntrack_acct=1" in script:
                if self.fail_conntrack_acct:
                    return CommandResult(1, "", "sysctl: permission denied on key 'net.netfilter.nf_conntrack_acct'")
                self.sysctls["net.netfilter.nf_conntrack_acct"] = "1"
                if "nf_conntrack_timestamp=1" in script:
                    self.sysctls["net.netfilter.nf_conntrack_timestamp"] = "1"
                return CommandResult(0, "", "")
            if "cat >" in script and DNSMASQ_CONF_PATH in script:
                self.tmp_files[DNSMASQ_CONF_PATH] = stdin or ""
                return CommandResult(0, "", "")
            if "status=running" in script and DNSMASQ_PID_PATH in script:
                out_lines: list[str] = []
                if self.dnsmasq_pid is not None:
                    out_lines.append(f"status=running pid={self.dnsmasq_pid}")
                else:
                    out_lines.append("status=stopped")
                if DNSMASQ_CONF_PATH in self.tmp_files:
                    out_lines.append(f"--- {DNSMASQ_CONF_PATH} ---")
                    out_lines.extend(self.tmp_files[DNSMASQ_CONF_PATH].splitlines()[:40])
                return CommandResult(0, "\n".join(out_lines) + "\n", "")
            if DNSMASQ_PID_PATH in script and "rm -f" in script:
                self.dnsmasq_pid = None
                self.tmp_files.pop(DNSMASQ_PID_PATH, None)
                self.tmp_files.pop(DNSMASQ_CONF_PATH, None)
                self.tmp_files.pop(TRAFFIC_LOG_DNS_LOG_PATH, None)
                return CommandResult(0, "", "")
            if DNSMASQ_PID_PATH in script and "kill -0" in script:
                if self.dnsmasq_pid is not None:
                    return CommandResult(0, f"{self.dnsmasq_pid}\n", "")
                return CommandResult(0, "", "")
            if "umask 077" in script and len(args) >= 5:
                path = args[4]
                self.tmp_files[path] = stdin or ""
                return CommandResult(0, "", "")
            if "/var/run/amneziawg/mynet*.sock" in script:
                return CommandResult(0, "\n".join(sorted(self.sockets)) + ("\n" if self.sockets else ""), "")
            if "amneziawg-go" in script:
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        if prog == "apk":
            if "ipset" in args:
                self.ipset_installed = True
                return CommandResult(0, "OK: ipset installed\n", "")
            if "dnsmasq" in args:
                self.dnsmasq_installed = True
                return CommandResult(0, "OK: dnsmasq installed\n", "")
            if "conntrack-tools" in args:
                if self.fail_conntrack_install:
                    return CommandResult(1, "", "ERROR: unable to fetch conntrack-tools")
                self.conntrack_installed = True
                return CommandResult(0, "OK: conntrack-tools installed\n", "")
            if "tcpdump" in args:
                if self.fail_tcpdump_install:
                    return CommandResult(1, "", "ERROR: unable to fetch tcpdump")
                self.tcpdump_installed = True
                return CommandResult(0, "OK: tcpdump installed\n", "")
            return CommandResult(0, "", "")

        if prog == "dnsmasq":
            if not self.dnsmasq_installed:
                return CommandResult(127, "", "sh: dnsmasq: not found")
            if self.dnsmasq_fail_start:
                return CommandResult(1, "", "dnsmasq: failed to bind port 5353")
            self.dnsmasq_pid = 4321
            self.tmp_files[DNSMASQ_PID_PATH] = "4321\n"
            return CommandResult(0, "", "")

        if prog == "ipset":
            if not self.ipset_installed:
                return CommandResult(127, "", "sh: ipset: not found")
            return self._handle_ipset(args[1:], stdin)

        if prog == "ip":
            return self._handle_ip(args[1:])

        if prog == "iptables":
            return self._handle_iptables(args[1:])

        if prog == "awg":
            if args[1:2] == ["setconf"] and len(args) >= 4:
                iface = args[2]
                conf_path = args[3]
                self.awg_confs[iface] = self.tmp_files.get(conf_path, "")
                return CommandResult(0, "", "")
            if args[1:2] == ["show"]:
                out_lines = [f"interface: {name}" for name in sorted(self.links) if name.startswith(("awg", "mynet"))]
                return CommandResult(0, "\n".join(out_lines) + "\n", "")
            return CommandResult(0, "", "")

        if prog == "amneziawg-go":
            iface = args[1]
            self.links[iface] = {"addrs": [], "up": False}
            self.sockets.add(f"/var/run/amneziawg/{iface}.sock")
            return CommandResult(0, "", "")

        if prog == "rm":
            for token in args[1:]:
                if token.startswith("-"):
                    continue
                self.tmp_files.pop(token, None)
                self.sockets.discard(token)
            return CommandResult(0, "", "")

        if prog == "sysctl":
            if len(args) >= 3 and args[1] == "-w" and "=" in args[2]:
                key, val = args[2].split("=", 1)
                self.sysctls[key] = val
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")

    def _handle_ipset(self, args: list[str], stdin: str | None) -> CommandResult:
        if not args:
            return CommandResult(1, "", "ipset: missing subcommand")
        sub = args[0]
        if sub == "list":
            if "-n" in args:
                return CommandResult(0, "\n".join(sorted(self.ipsets)) + ("\n" if self.ipsets else ""), "")
            if "-t" in args:
                blocks = [
                    f"Name: {name}\nType: hash:net\nNumber of entries: {len(entries)}\n"
                    for name, entries in sorted(self.ipsets.items())
                ]
                return CommandResult(0, "\n".join(blocks), "")
            return CommandResult(0, "", "")
        if sub == "create" and len(args) >= 2:
            name = args[1]
            self.ipsets.setdefault(name, set())
            return CommandResult(0, "", "")
        if sub == "flush" and len(args) >= 2:
            name = args[1]
            if name in self.ipsets:
                self.ipsets[name].clear()
                return CommandResult(0, "", "")
            return CommandResult(1, "", f"ipset v7.19: The set with the given name does not exist")
        if sub == "destroy" and len(args) >= 2:
            name = args[1]
            if name in self.ipsets:
                # Simulate Linux kernel refusal if set is still referenced by iptables mangle
                mangle_blob = "\n".join(self.iptables["mangle"])
                if f"--match-set {name} " in mangle_blob:
                    return CommandResult(1, "", f"ipset v7.19: Set cannot be destroyed: it is in use by a kernel component")
                del self.ipsets[name]
                return CommandResult(0, "", "")
            return CommandResult(1, "", f"ipset v7.19: The set with the given name does not exist")
        if sub == "restore":
            for raw_line in (stdin or "").splitlines():
                tokens = raw_line.strip().split()
                if not tokens:
                    continue
                op = tokens[0]
                if op == "create":
                    set_name = tokens[1]
                    if set_name not in self.ipsets:
                        self.ipsets[set_name] = set()
                elif op == "add":
                    set_name = tokens[1]
                    entry = tokens[2]
                    self.ipsets.setdefault(set_name, set()).add(entry)
                elif op == "swap":
                    src, dst = tokens[1], tokens[2]
                    self.ipsets[src], self.ipsets[dst] = self.ipsets.get(dst, set()), self.ipsets.get(src, set())
                elif op == "destroy":
                    self.ipsets.pop(tokens[1], None)
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    def _handle_ip(self, args: list[str]) -> CommandResult:
        # Strip optional -4 / -o flags
        filtered = [a for a in args if a not in ("-4", "-o")]
        if not filtered:
            return CommandResult(1, "", "ip: empty")
        obj = filtered[0]
        rest = filtered[1:]

        if obj == "link":
            if rest[:1] == ["show"]:
                if "dev" in rest:
                    dev = rest[rest.index("dev") + 1]
                    if dev in self.links:
                        return CommandResult(0, f"10: {dev}: <POINTOPOINT,NOARP,UP> mtu 1280\n", "")
                    return CommandResult(1, "", f'Device "{dev}" does not exist.')
                lines = [
                    f"{i}: {name}: <POINTOPOINT,NOARP,UP> mtu 1280"
                    for i, name in enumerate(sorted(self.links), start=1)
                ]
                return CommandResult(0, "\n".join(lines) + "\n", "")
            if rest[:1] == ["add"] and "dev" in rest:
                dev = rest[rest.index("dev") + 1]
                self.links[dev] = {"addrs": [], "up": False}
                return CommandResult(0, "", "")
            if rest[:1] == ["set"] and "dev" in rest:
                dev = rest[rest.index("dev") + 1]
                if dev not in self.links:
                    return CommandResult(1, "", f'Cannot find device "{dev}"')
                if "up" in rest:
                    self.links[dev]["up"] = True
                if "down" in rest:
                    self.links[dev]["up"] = False
                return CommandResult(0, "", "")
            if rest[:1] == ["delete"] and "dev" in rest:
                dev = rest[rest.index("dev") + 1]
                self.links.pop(dev, None)
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        if obj == "addr":
            if rest[:1] == ["flush"] and "dev" in rest:
                dev = rest[rest.index("dev") + 1]
                if dev in self.links:
                    self.links[dev]["addrs"] = []
                return CommandResult(0, "", "")
            if rest[:1] == ["add"] and len(rest) >= 4 and rest[2] == "dev":
                dev = rest[3]
                if dev not in self.links:
                    return CommandResult(1, "", f'Cannot find device "{dev}"')
                self.links[dev]["addrs"].append(rest[1])
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        if obj == "route":
            if rest[:2] == ["show", "default"]:
                defaults = [r for r in self.main_routes if r.startswith("default ")]
                return CommandResult(0, "\n".join(defaults) + ("\n" if defaults else ""), "")
            if rest[:3] == ["show", "table", "all"]:
                lines = list(self.main_routes)
                for tid, routes in sorted(self.route_tables.items()):
                    for r in routes:
                        lines.append(f"{r} table {tid}")
                lines.append("local 127.0.0.1 dev lo table local proto kernel scope host")
                return CommandResult(0, "\n".join(lines) + "\n", "")
            if rest[:1] == ["show"]:
                return CommandResult(0, "\n".join(self.main_routes) + "\n", "")
            if rest[:1] == ["replace"]:
                if "table" in rest:
                    t_idx = rest.index("table")
                    table_id = int(rest[t_idx + 1])
                    route_spec = " ".join(rest[1:t_idx])
                    self.route_tables[table_id] = [route_spec]
                else:
                    dest = rest[1]
                    route_spec = " ".join(rest[1:])
                    self.main_routes = [r for r in self.main_routes if not r.startswith(f"{dest} ")]
                    self.main_routes.append(route_spec)
                return CommandResult(0, "", "")
            if rest[:1] == ["del"]:
                dest = rest[1]
                self.main_routes = [r for r in self.main_routes if not r.startswith(f"{dest} ")]
                return CommandResult(0, "", "")
            if rest[:2] == ["flush", "table"] and len(rest) >= 3:
                table_id = int(rest[2])
                self.route_tables.pop(table_id, None)
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        if obj == "rule":
            if rest[:1] == ["show"]:
                ordered = sorted(self.ip_rules, key=lambda pair: pair[0])
                text = "\n".join(f"{prio}:\t{desc}" for prio, desc in ordered) + "\n"
                return CommandResult(0, text, "")
            if rest[:1] == ["add"]:
                # e.g., add pref 10010 fwmark 0x0100/0xffff lookup 100
                p_idx = rest.index("pref")
                prio = int(rest[p_idx + 1])
                body = "from all " + " ".join(rest[p_idx + 2 :])
                self.ip_rules.append((prio, body))
                return CommandResult(0, "", "")
            if rest[:1] == ["del"] and "pref" in rest:
                prio = int(rest[rest.index("pref") + 1])
                self.ip_rules = [pair for pair in self.ip_rules if pair[0] != prio]
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")

    def _handle_iptables(self, args: list[str]) -> CommandResult:
        # Parse `-w <sec> -t <table> <op...>`
        idx = 0
        table = "filter"
        while idx < len(args):
            if args[idx] == "-w":
                idx += 2
            elif args[idx] == "-t":
                table = args[idx + 1]
                idx += 2
            else:
                break
        op_args = args[idx:]
        if not op_args:
            return CommandResult(1, "", "iptables: missing operation")

        lines = self.iptables.setdefault(table, [])
        op = op_args[0]

        if op == "-S":
            return CommandResult(0, "\n".join(lines) + "\n", "")

        if op == "-L":
            if len(op_args) >= 2 and not op_args[1].startswith("-"):
                chain = op_args[1]
                if f"-N {chain}" not in lines:
                    return CommandResult(1, "", f"iptables: No chain/target/match by that name.")
                out_lines = [
                    f"Chain {chain} (1 references)",
                    "    pkts      bytes target     prot opt in     out     source               destination",
                ]
                for line in lines:
                    if not line.startswith(f"-A {chain} "):
                        continue
                    m = re.search(r"--mark\s+0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)", line)
                    if not m:
                        continue
                    mark_hex = f"0x{int(m.group(1), 16):08x}"
                    mask_hex = f"0x{int(m.group(2), 16):08x}"
                    pkts, nbytes = self.stats_counters.get(mark_hex, (0, 0))
                    out_lines.append(
                        f"    {pkts:4d}     {nbytes:6d}            0    --  *      *       "
                        f"0.0.0.0/0            0.0.0.0/0            connmark match  {mark_hex}/{mask_hex}"
                    )
                return CommandResult(0, "\n".join(out_lines) + "\n", "")

            chain_headers: list[tuple[str, str]] = []
            seen_chains: set[str] = set()
            for line in lines:
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "-P" and parts[1] not in seen_chains:
                    seen_chains.add(parts[1])
                    chain_headers.append(
                        (parts[1], f"Chain {parts[1]} (policy {parts[2]} 0 packets, 0 bytes)")
                    )
                elif len(parts) >= 2 and parts[0] == "-N" and parts[1] not in seen_chains:
                    seen_chains.add(parts[1])
                    chain_headers.append((parts[1], f"Chain {parts[1]} (1 references)"))

            out_blocks: list[str] = []
            consumed_legacy_marks: set[str] = set()
            for chain_name, header in chain_headers:
                block = [
                    header,
                    " pkts bytes target     prot opt in     out     source               destination",
                ]
                prefix = f"-A {chain_name} "
                is_stats_leaf = chain_name.startswith(("MYNET_SCI_", "MYNET_SCO_")) or (
                    chain_name == IPTABLES_STATS_CHAIN
                )
                for line in lines:
                    if not line.startswith(prefix):
                        continue
                    m = re.search(r"--mark\s+0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)", line)
                    if m is not None and is_stats_leaf:
                        mark_hex = f"0x{int(m.group(1), 16):08x}"
                        mask_hex = f"0x{int(m.group(2), 16):08x}"
                        if (chain_name, mark_hex) in self.chain_stats_counters:
                            pkts, nbytes = self.chain_stats_counters[(chain_name, mark_hex)]
                        elif mark_hex in self.stats_counters and mark_hex not in consumed_legacy_marks:
                            pkts, nbytes = self.stats_counters[mark_hex]
                            consumed_legacy_marks.add(mark_hex)
                        else:
                            pkts, nbytes = (0, 0)
                        target_match = re.search(r"-j\s+(\S+)", line)
                        target_name = target_match.group(1) if target_match else ""
                        block.append(
                            f"    {pkts:4d}     {nbytes:6d} {target_name:<10s} 0    --  *      *       "
                            f"0.0.0.0/0            0.0.0.0/0            connmark match  {mark_hex}/{mask_hex}"
                        )
                    else:
                        block.append(f"    0     0 {line[len(prefix):]}")
                out_blocks.append("\n".join(block))
            return CommandResult(0, "\n\n".join(out_blocks) + ("\n" if out_blocks else ""), "")

        if op == "-N" and len(op_args) >= 2:
            chain = op_args[1]
            decl = f"-N {chain}"
            if decl in lines:
                return CommandResult(1, "", "iptables: Chain already exists.")
            lines.append(decl)
            return CommandResult(0, "", "")

        if op == "-A":
            lines.append(" ".join(op_args))
            return CommandResult(0, "", "")

        if op == "-I" and len(op_args) >= 3:
            # Convert `-I CHAIN 1 ...` into `-A CHAIN ...` at the front of that chain's rules
            chain = op_args[1]
            rest_rule = op_args[3:] if op_args[2].isdigit() else op_args[2:]
            lines.append(f"-A {chain} " + " ".join(rest_rule))
            return CommandResult(0, "", "")

        if op == "-D":
            target_tokens = op_args[1:]
            new_lines: list[str] = []
            removed = False
            for line in lines:
                if not removed and line.startswith("-A "):
                    if shlex.split(line)[1:] == target_tokens:
                        removed = True
                        continue
                new_lines.append(line)
            self.iptables[table] = new_lines
            return CommandResult(0 if removed else 1, "", "")

        if op == "-F" and len(op_args) >= 2:
            chain = op_args[1]
            self.iptables[table] = [l for l in lines if not l.startswith(f"-A {chain} ")]
            return CommandResult(0, "", "")

        if op == "-X" and len(op_args) >= 2:
            chain = op_args[1]
            decl = f"-N {chain}"
            self.iptables[table] = [l for l in lines if l != decl]
            return CommandResult(0, "", "")

        return CommandResult(0, "", "")


class TestApplyEngineIntegration(unittest.TestCase):
    """Full-stack integration tests for ApplyEngine, runtime_state, uninstall, diagnostics, and CLI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.settings_path = self.tmp_dir / "configs" / "settings.json"
        self.ipsets_dir = self.tmp_dir / "data" / "ipsets"
        self.runtime_state_path = self.tmp_dir / "data" / "runtime_state.json"

        self.store = SettingsStore(self.settings_path)
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
                "config_dir": "/opt/amnezia/awg2",
                "last_sync_at": "2026-01-01T00:00:00Z",
            },
            [
                {
                    "id": "cli_live",
                    "public_key": _valid_awg_key("L"),
                    "name": "Laptop",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cli_removed",
                    "public_key": _valid_awg_key("R"),
                    "name": "OldPhone",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": False,
                },
            ],
        )

        self.iface0, _ = self.store.create_interface(
            name="NL-1",
            protocol="awg1",
            config=_sample_interface_config("10.99.0.2/32", "198.51.100.10", key_seed="A"),
        )
        self.iface1, _ = self.store.create_interface(
            name="DE-1",
            protocol="awg1",
            config=_sample_interface_config("10.99.1.2/32", "198.51.100.20", key_seed="B"),
        )
        self.table = self.store.create_table(
            name="EU-Pool",
            interface_ids=[self.iface0["id"], self.iface1["id"]],
        )
        self.ipset = self.store.create_ipset(
            name="Services",
            urls=["https://example.test/services.zone"],
            manual_entries=["1.1.1.1/32"],
            ipset_id="services",
        )
        self.route_table, _ = self.store.create_route(
            name="Route-EU",
            priority=10,
            action="table",
            table_id=self.table["id"],
            client_ids=["cli_live", "cli_removed"],
            ipset_ids=["services"],
            enabled=True,
        )
        self.route_drop, _ = self.store.create_route(
            name="Block-Ads",
            priority=20,
            action="drop",
            client_ids=["cli_live"],
            ipset_ids=["services"],
            enabled=True,
        )

        self.fake_env = FakeAmneziaEnvironment(
            amnezia_container="amnezia-awg2",
            mynet_docker_ip="172.29.172.10",
            ipset_installed=False,
        )
        self.docker = AmneziaDockerClient(runner=self.fake_env)
        self.env_cfg = EnvConfig(webui_port=8080)

        self.fetched_urls: list[str] = []

        def fake_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            self.fetched_urls.append(url)
            return "8.8.8.0/24\n9.9.9.9\n"

        self.ipset_manager = IPSetManager(
            self.docker,
            ipsets_dir=self.ipsets_dir,
            env=self.env_cfg,
            fetcher=fake_fetcher,
            lock=self.store.lock,
        )
        self.tunnel_manager = TunnelManager(
            self.docker,
            sleep_fn=lambda _: None,
        )
        self.engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            runtime_state_path=self.runtime_state_path,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_shared_rlock_with_store(self) -> None:
        self.assertIs(self.engine.lock, self.store.lock)

    def test_full_apply_order_state_and_rules(self) -> None:
        result = self.engine.apply()

        self.assertIsInstance(result, ApplyResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.container_name, "amnezia-awg2")
        self.assertEqual(result.mynet_docker_ip, "172.29.172.10")
        self.assertEqual(result.active_interfaces, ("mynet0", "mynet1"))
        self.assertEqual(result.skipped_interfaces, {})
        self.assertEqual(result.ip_rule_base_priority, 10000)
        self.assertEqual(result.errors, ())
        self.assertIn("services", result.ipset_statuses)
        self.assertEqual(result.ipset_statuses["services"]["entry_count"], 3)
        self.assertEqual(len(self.fetched_urls), 1)

        # Verify strict execution order across subsystems
        cmds = [c for c, _ in self.fake_env.commands]

        def find_cmd_idx(predicate: Any) -> int:
            for idx, cmd in enumerate(cmds):
                if predicate(cmd):
                    return idx
            self.fail(f"Expected command not found in command log")

        idx_ipset_install = find_cmd_idx(lambda c: "apk" in c and "ipset" in c)
        idx_ipset_restore = find_cmd_idx(lambda c: "ipset" in c and "restore" in c)
        idx_tunnel_up = find_cmd_idx(lambda c: "awg" in c and "setconf" in c)
        idx_stats_snapshot = find_cmd_idx(
            lambda c: "iptables" in c and "-t" in c and "mangle" in c and "-L" in c and "-vnx" in c
        )
        idx_iptables_cleanup = find_cmd_idx(
            lambda c: "iptables" in c and "-t" in c and "mangle" in c and "-S" in c
        )
        idx_ip_route_add = find_cmd_idx(
            lambda c: "ip" in c and "route" in c and "replace" in c and "table" in c
        )
        idx_ip_rule_add = find_cmd_idx(
            lambda c: "ip" in c and "rule" in c and "add" in c
        )
        idx_iptables_create = find_cmd_idx(
            lambda c: "iptables" in c and "-N" in c and "MYNET_STATS" in c
        )
        idx_cleanup_unused_ipsets = find_cmd_idx(
            lambda c: "ipset" in c and "destroy" in c and "mynet_stale_old" in c
        )

        self.assertLess(idx_ipset_install, idx_ipset_restore)
        self.assertLess(idx_ipset_restore, idx_tunnel_up)
        self.assertLess(idx_tunnel_up, idx_stats_snapshot)
        self.assertLess(idx_stats_snapshot, idx_iptables_cleanup)
        self.assertLess(idx_iptables_cleanup, idx_ip_route_add)
        self.assertLess(idx_ip_route_add, idx_ip_rule_add)
        self.assertLess(idx_ip_rule_add, idx_iptables_create)
        self.assertLess(idx_iptables_create, idx_cleanup_unused_ipsets)

        # Orphan mynet_stale_old destroyed AFTER iptables update; foreign_set preserved
        self.assertIn("mynet_services", self.fake_env.ipsets)
        self.assertIn("foreign_set", self.fake_env.ipsets)
        self.assertNotIn("mynet_stale_old", self.fake_env.ipsets)

        # Live client 10.8.1.2 is present in MYNET_CLASSIFY; deleted client 10.8.1.3 is excluded
        mangle_text = "\n".join(self.fake_env.iptables["mangle"])
        self.assertIn("-s 10.8.1.2/32", mangle_text)
        self.assertNotIn("10.8.1.3", mangle_text)
        # Round-Robin table chain for 2 active ONLINE tunnels
        self.assertIn("-N MYNET_TBL_0", mangle_text)
        self.assertIn("--every 2 --packet 0", mangle_text)

        # Web-UI DNAT, return MASQUERADE, and filter FORWARD rules
        nat_text = "\n".join(self.fake_env.iptables["nat"])
        filter_text = "\n".join(self.fake_env.iptables["filter"])
        self.assertIn("--to-destination 172.29.172.10:8080", nat_text)
        self.assertIn("-d 172.29.172.10/32 -p tcp --dport 8080 -j MASQUERADE", nat_text)
        self.assertIn("-i awg0 -d 172.29.172.10/32 -p tcp --dport 8080 -j ACCEPT", filter_text)

        # Anti-loop /32 endpoint routes installed
        self.assertIn("198.51.100.10/32 via 172.29.172.1 dev eth0", self.fake_env.main_routes)
        self.assertIn("198.51.100.20/32 via 172.29.172.1 dev eth0", self.fake_env.main_routes)

        # Verify persisted runtime_state.json and get_last_apply_result()
        self.assertTrue(self.runtime_state_path.exists())
        saved_state = json.loads(self.runtime_state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_state["ip_rule_base_priority"], 10000)
        self.assertEqual(saved_state["amnezia_subnet"], "10.8.1.0/24")
        self.assertEqual(saved_state["endpoint_ips"], ["198.51.100.10", "198.51.100.20"])
        self.assertEqual(saved_state["active_linux_ifaces"], ["mynet0", "mynet1"])
        self.assertEqual(saved_state["direction_marks"]["local"], DIR_LOCAL_MARK)
        self.assertEqual(saved_state["direction_marks"]["direct"], DIR_DIRECT_MARK)
        self.assertIn(self.route_table["id"], saved_state["direction_marks"])
        self.assertEqual(result.client_stats_map, {"0": "cli_live"})
        self.assertEqual(result.to_dict()["client_stats_map"], {"0": "cli_live"})
        self.assertEqual(saved_state["client_stats_map"], {"0": "cli_live"})
        expected_iface_map = {"0x0100": self.iface0["id"], "0x0101": self.iface1["id"]}
        self.assertEqual(result.interface_stats_map, expected_iface_map)
        self.assertEqual(result.to_dict()["interface_stats_map"], expected_iface_map)
        self.assertEqual(saved_state["interface_stats_map"], expected_iface_map)
        self.assertEqual(saved_state["last_apply_result"], result.to_dict())
        self.assertEqual(self.engine.get_last_apply_result(), result.to_dict())

    def test_idempotent_reapply_preserves_stats_marks_tunnels_and_cache(self) -> None:
        first = self.engine.apply()
        route_mark = first.direction_marks[self.route_table["id"]]

        # Simulate traffic accumulated in MYNET_STATS before second apply
        self.fake_env.set_stats_counter(DIR_LOCAL_MARK, 12, 1200)
        self.fake_env.set_stats_counter(DIR_DIRECT_MARK, 34, 34000)
        self.fake_env.set_stats_counter(route_mark, 56, 560000)

        # Recreate ApplyEngine to verify runtime_state.json reloads direction_marks across restarts
        restarted_engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            runtime_state_path=self.runtime_state_path,
        )
        self.assertEqual(restarted_engine.get_last_apply_result(), first.to_dict())

        self.fake_env.clear_command_log()
        callback_events: list[tuple[dict[str, TrafficCounter], bool]] = []

        def on_before_flush(counters: dict[str, TrafficCounter]) -> None:
            # At callback time, MYNET_STATS must NOT have been flushed/deleted yet
            still_present = "-N MYNET_STATS" in self.fake_env.iptables["mangle"]
            callback_events.append((dict(counters), still_present))

        second = restarted_engine.apply(on_before_iptables_flush=on_before_flush)

        self.assertTrue(second.ok)
        self.assertEqual(second.direction_marks, first.direction_marks)
        self.assertEqual(len(callback_events), 1)
        captured_counters, was_present = callback_events[0]
        self.assertTrue(was_present)
        self.assertEqual(captured_counters["local"], TrafficCounter(12, 1200))
        self.assertEqual(captured_counters["direct"], TrafficCounter(34, 34000))
        self.assertEqual(captured_counters[self.route_table["id"]], TrafficCounter(56, 560000))
        self.assertEqual(
            second.pre_flush_stats[self.route_table["id"]],
            {"packets": 56, "bytes": 560000},
        )

        # Verify tunnels were NOT recreated (`ip link add` / `amneziawg-go` NOT invoked)
        cmds = [c for c, _ in self.fake_env.commands]
        self.assertFalse(any("link" in c and "add" in c for c in cmds))
        self.assertFalse(any("amneziawg-go" in c for c in cmds))
        # Verify cached .zone/.urls.cache reused (no second HTTP fetch)
        self.assertEqual(len(self.fetched_urls), 1)

    def test_apply_routing_only_offline_and_back_online(self) -> None:
        self.engine.apply()
        self.fake_env.clear_command_log()

        # Transition mynet0 -> OFFLINE, mynet1 -> ONLINE
        res_offline = self.engine.apply_routing_only(
            tunnel_online_map={self.iface0["id"]: False, self.iface1["id"]: True},
            mynet_docker_ip="172.29.172.10",
        )
        self.assertTrue(res_offline.ok)
        self.assertEqual(res_offline.active_interfaces, ("mynet0", "mynet1"))

        # No URL downloads, no ipset restore, no tunnel reconfiguration
        self.assertEqual(len(self.fetched_urls), 1)
        cmds = [c for c, _ in self.fake_env.commands]
        self.assertFalse(any("ipset" in c for c in cmds))
        self.assertFalse(any("awg" in c for c in cmds))
        self.assertFalse(any("amneziawg-go" in c for c in cmds))
        self.assertFalse(any("link" in c and "add" in c for c in cmds))

        # Table 100 still has `default dev mynet0` for healthcheck pings
        self.assertEqual(self.fake_env.route_tables.get(100), ["default dev mynet0"])
        self.assertEqual(self.fake_env.route_tables.get(101), ["default dev mynet1"])
        self.assertEqual(self.fake_env.route_tables.get(BLACKHOLE_ROUTE_TABLE), ["blackhole default"])

        # ip rule: fwmark 0x0100 -> lookup 199 (Kill-Switch), oif mynet0 -> lookup 100 (healthcheck)
        rules_by_prio = dict(self.fake_env.ip_rules)
        self.assertIn("fwmark 0x0100/0xffff lookup 199", rules_by_prio[10010])
        self.assertIn("fwmark 0x0101/0xffff lookup 101", rules_by_prio[10011])
        self.assertIn("oif mynet0 lookup 100", rules_by_prio[10200])
        self.assertIn("oif mynet1 lookup 101", rules_by_prio[10201])

        # filter FORWARD drops established connections pinned to OFFLINE mynet0 (0x0100)
        filter_text = "\n".join(self.fake_env.iptables["filter"])
        self.assertIn("-m connmark --mark 0x0100/0x0000ffff -j DROP", filter_text)
        self.assertNotIn("-m connmark --mark 0x0101/0x0000ffff -j DROP", filter_text)

        # Single ONLINE tunnel -> no Round-Robin MYNET_TBL_0
        mangle_text = "\n".join(self.fake_env.iptables["mangle"])
        self.assertNotIn("-N MYNET_TBL_0", mangle_text)
        self.assertIn("--set-xmark 0x0101/0x0000ffff", mangle_text)

        # Transition mynet0 back -> ONLINE
        self.fake_env.clear_command_log()
        res_online = self.engine.apply_routing_only(
            tunnel_online_map={self.iface0["id"]: True, self.iface1["id"]: True},
            mynet_docker_ip="172.29.172.10",
        )
        self.assertTrue(res_online.ok)

        rules_by_prio_after = dict(self.fake_env.ip_rules)
        self.assertIn("fwmark 0x0100/0xffff lookup 100", rules_by_prio_after[10010])
        self.assertIn("fwmark 0x0101/0xffff lookup 101", rules_by_prio_after[10011])

        filter_text_after = "\n".join(self.fake_env.iptables["filter"])
        self.assertNotIn("-m connmark --mark 0x0100/0x0000ffff -j DROP", filter_text_after)

        mangle_text_after = "\n".join(self.fake_env.iptables["mangle"])
        self.assertIn("-N MYNET_TBL_0", mangle_text_after)
        self.assertIn("--every 2 --packet 0", mangle_text_after)

    def test_disabled_interface_stopped_and_kill_switched(self) -> None:
        self.engine.apply()
        self.store.toggle_interface(self.iface0["id"], False)

        res = self.engine.apply()
        self.assertTrue(res.ok)
        self.assertEqual(res.active_interfaces, ("mynet1",))
        self.assertNotIn("mynet0", self.fake_env.links)
        self.assertIn("mynet1", self.fake_env.links)
        # Stale endpoint route for disabled mynet0 is removed; mynet1 remains
        self.assertNotIn("198.51.100.10/32 via 172.29.172.1 dev eth0", self.fake_env.main_routes)
        self.assertIn("198.51.100.20/32 via 172.29.172.1 dev eth0", self.fake_env.main_routes)
        # Kill-Switch for disabled mynet0
        rules_by_prio = dict(self.fake_env.ip_rules)
        self.assertIn("fwmark 0x0100/0xffff lookup 199", rules_by_prio[10010])
        self.assertNotIn(10200, rules_by_prio)
        filter_text = "\n".join(self.fake_env.iptables["filter"])
        self.assertIn("-m connmark --mark 0x0100/0x0000ffff -j DROP", filter_text)

    def test_full_uninstall_preserves_amnezia_and_captures_final_stats(self) -> None:
        applied = self.engine.apply()
        route_mark = applied.direction_marks[self.route_table["id"]]
        self.fake_env.set_stats_counter(route_mark, 77, 77000)
        self.fake_env.set_stats_counter(DIR_DIRECT_MARK, 11, 11000)
        # Simulate leftover socket for amneziawg-go
        self.fake_env.sockets.add("/var/run/amneziawg/mynet0.sock")

        callback_stats: list[dict[str, TrafficCounter]] = []
        uninstall_res = self.engine.uninstall(
            on_before_iptables_flush=lambda stats: callback_stats.append(dict(stats))
        )

        self.assertIsInstance(uninstall_res, UninstallResult)
        self.assertTrue(uninstall_res.ok)
        self.assertEqual(uninstall_res.container_name, "amnezia-awg2")
        self.assertEqual(uninstall_res.removed_interfaces, ("mynet0", "mynet1"))
        self.assertEqual(uninstall_res.removed_ipsets, ("mynet_services",))
        self.assertEqual(
            uninstall_res.removed_endpoint_routes,
            ("198.51.100.10", "198.51.100.20"),
        )
        self.assertEqual(uninstall_res.errors, ())
        self.assertEqual(len(callback_stats), 1)
        self.assertEqual(callback_stats[0][self.route_table["id"]], TrafficCounter(77, 77000))
        self.assertEqual(
            uninstall_res.pre_flush_stats[self.route_table["id"]],
            {"packets": 77, "bytes": 77000},
        )

        # Verify zero MYNET_* artifacts remain while Amnezia native objects stay intact
        for table_name, table_lines in self.fake_env.iptables.items():
            blob = "\n".join(table_lines)
            self.assertNotIn("MYNET_", blob, f"Leftover MYNET_ in {table_name}: {blob}")
        self.assertIn(
            "-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE",
            self.fake_env.iptables["nat"],
        )
        self.assertIn("-A FORWARD -i awg0 -j ACCEPT", self.fake_env.iptables["filter"])

        # Only system ip rules remain
        self.assertEqual([prio for prio, _ in self.fake_env.ip_rules], [0, 32766, 32767])
        # MyNet routing tables flushed
        self.assertEqual(self.fake_env.route_tables, {})
        # mynet* interfaces and sockets removed, awg0 intact
        self.assertIn("awg0", self.fake_env.links)
        self.assertNotIn("mynet0", self.fake_env.links)
        self.assertNotIn("mynet1", self.fake_env.links)
        self.assertEqual(self.fake_env.sockets, set())
        # Anti-loop /32 routes removed, default route intact
        self.assertIn("default via 172.29.172.1 dev eth0", self.fake_env.main_routes)
        self.assertFalse(any("198.51.100." in r for r in self.fake_env.main_routes))
        # mynet_* ipsets removed, foreign_set intact
        self.assertEqual(list(self.fake_env.ipsets.keys()), ["foreign_set"])

        # runtime_state.json cleaned
        saved_state = json.loads(self.runtime_state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_state["endpoint_ips"], [])
        self.assertEqual(saved_state["active_linux_ifaces"], [])
        self.assertIsNone(saved_state["ip_rule_base_priority"])

    def test_uninstall_best_effort_continues_on_subsystem_error(self) -> None:
        self.engine.apply()
        # Simulate failure on iptables cleanup only; other steps must still execute
        with mock.patch.object(
            self.engine._rules_executor,
            "cleanup_iptables",
            side_effect=MyNetError("iptables busy", code="DOCKER_EXEC_FAILED"),
        ):
            res = self.engine.uninstall()

        self.assertFalse(res.ok)
        self.assertEqual(len(res.errors), 1)
        self.assertIn("iptables busy", res.errors[0])
        # Tunnels and ipsets were still cleaned up
        self.assertEqual(res.removed_interfaces, ("mynet0", "mynet1"))
        self.assertNotIn("mynet0", self.fake_env.links)
        self.assertEqual([prio for prio, _ in self.fake_env.ip_rules], [0, 32766, 32767])

    def test_collect_diagnostics_read_only_and_handles_missing_stats_or_ipset(self) -> None:
        # Before apply: ipset is NOT installed and MYNET_STATS does NOT exist
        self.fake_env.clear_command_log()
        diag = self.engine.collect_diagnostics()

        self.assertEqual(diag["container_name"], "amnezia-awg2")
        self.assertIn("collected_at", diag)
        sections = diag["sections"]
        expected_sections = {
            "awg_show",
            "ipset_summary",
            "iptables_mangle",
            "iptables_mangle_stats",
            "iptables_filter",
            "iptables_nat",
            "ip_rule",
            "ip_route_main",
            "ip_route_mynet_tables",
            "dnsmasq",
        }
        self.assertEqual(set(sections.keys()), expected_sections)
        self.assertFalse(sections["ipset_summary"]["ok"])
        self.assertEqual(
            sections["iptables_mangle_stats"]["command"],
            "iptables -w 5 -t mangle -L -n -v",
        )
        self.assertTrue(sections["iptables_mangle_stats"]["ok"])
        self.assertIn("Chain PREROUTING", sections["iptables_mangle_stats"]["stdout"])
        self.assertNotIn("Chain MYNET_STATS", sections["iptables_mangle_stats"]["stdout"])
        self.assertTrue(sections["awg_show"]["ok"])
        self.assertTrue(sections["ip_rule"]["ok"])
        self.assertEqual(sections["ip_route_mynet_tables"]["stdout"], "")

        # Verify JSON serializable and strictly read-only commands
        json.dumps(diag, ensure_ascii=False)
        for cmd, stdin in self.fake_env.commands:
            self.assertIsNone(stdin)
            for forbidden in ("add", "del", "replace", "flush", "destroy", "restore", "-A", "-I", "-D", "-F", "-X", "-N"):
                self.assertNotIn(forbidden, cmd, f"Non read-only command executed: {cmd}")

        # After apply: ipset summary, MYNET_STATS, and filtered tables 100..199 appear
        self.engine.apply()
        diag_after = self.engine.collect_diagnostics()
        self.assertTrue(diag_after["sections"]["ipset_summary"]["ok"])
        self.assertIn("mynet_services", diag_after["sections"]["ipset_summary"]["stdout"])
        self.assertEqual(
            diag_after["sections"]["iptables_mangle_stats"]["command"],
            "iptables -w 5 -t mangle -L -n -v",
        )
        self.assertTrue(diag_after["sections"]["iptables_mangle_stats"]["ok"])
        mangle_stats_out = diag_after["sections"]["iptables_mangle_stats"]["stdout"]
        self.assertIn("Chain PREROUTING", mangle_stats_out)
        self.assertIn("Chain MYNET_PREROUTING", mangle_stats_out)
        self.assertIn("Chain MYNET_STATS", mangle_stats_out)
        mynet_routes_out = diag_after["sections"]["ip_route_mynet_tables"]["stdout"]
        self.assertIn("table 100", mynet_routes_out)
        self.assertIn("table 101", mynet_routes_out)
        self.assertIn("table 199", mynet_routes_out)
        self.assertNotIn("table local", mynet_routes_out)
        self.assertNotIn("172.29.172.0/24", mynet_routes_out)

    def test_network_connect_warning_vs_critical_error(self) -> None:
        self.fake_env.mynet_attached = False
        self.fake_env.fail_network_connect = True

        res = self.engine.apply()
        self.assertTrue(res.ok)
        self.assertIsNone(res.mynet_docker_ip)
        self.assertTrue(any("подключить контейнер" in w for w in res.warnings))

        # Critical Docker error must propagate
        with mock.patch.object(
            self.docker,
            "ensure_shared_network",
            side_effect=MyNetError("docker daemon down", code="DOCKER_INSPECT_FAILED"),
        ):
            with self.assertRaises(MyNetError) as ctx:
                self.engine.apply()
            self.assertEqual(ctx.exception.code, "DOCKER_INSPECT_FAILED")

    def test_corrupted_runtime_state_file_recovers_gracefully(self) -> None:
        self.runtime_state_path.parent.mkdir(parents=True, exist_ok=True)
        self.runtime_state_path.write_text("{not valid json", encoding="utf-8")

        engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            runtime_state_path=self.runtime_state_path,
        )
        self.assertIsNone(engine.get_last_apply_result())
        res = engine.apply()
        self.assertTrue(res.ok)

    def test_cli_diagnostics_apply_uninstall_and_error(self) -> None:
        common_args = [
            "--settings",
            str(self.settings_path),
            "--ipsets-dir",
            str(self.ipsets_dir),
            "--runtime-state",
            str(self.runtime_state_path),
        ]

        def make_fake_docker() -> AmneziaDockerClient:
            return AmneziaDockerClient(runner=self.fake_env)

        # 1. --diagnostics
        stdout_buf = io.StringIO()
        with (
            mock.patch("mynet.apply_engine.AmneziaDockerClient", side_effect=make_fake_docker),
            mock.patch("sys.stdout", stdout_buf),
        ):
            rc = main(["--diagnostics", *common_args])
        self.assertEqual(rc, 0)
        diag_payload = json.loads(stdout_buf.getvalue())
        self.assertEqual(diag_payload["container_name"], "amnezia-awg2")
        self.assertIn("sections", diag_payload)

        # 2. --apply
        stdout_buf = io.StringIO()
        real_ipset_mgr_cls = IPSetManager

        def make_fake_ipset_manager(*args: Any, **kwargs: Any) -> IPSetManager:
            kwargs["fetcher"] = lambda url, timeout, max_bytes: "8.8.8.0/24\n"
            return real_ipset_mgr_cls(*args, **kwargs)

        with (
            mock.patch("mynet.apply_engine.AmneziaDockerClient", side_effect=make_fake_docker),
            mock.patch("mynet.apply_engine.IPSetManager", side_effect=make_fake_ipset_manager),
            mock.patch("sys.stdout", stdout_buf),
        ):
            rc = main(["--apply", "--mynet-ip", "172.29.172.10", *common_args])
        self.assertEqual(rc, 0)
        apply_payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(apply_payload["ok"])
        self.assertEqual(apply_payload["active_interfaces"], ["mynet0", "mynet1"])
        self.assertEqual(apply_payload["ipset_statuses"]["services"]["entry_count"], 2)
        self.assertEqual(apply_payload["warnings"], [])

        # 3. --uninstall
        stdout_buf = io.StringIO()
        with (
            mock.patch("mynet.apply_engine.AmneziaDockerClient", side_effect=make_fake_docker),
            mock.patch("sys.stdout", stdout_buf),
        ):
            rc = main(["--uninstall", *common_args])
        self.assertEqual(rc, 0)
        uninstall_payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(uninstall_payload["ok"])
        self.assertEqual(uninstall_payload["removed_interfaces"], ["mynet0", "mynet1"])

        # 4. Error handling returns exit code 1 with structured JSON
        stdout_buf = io.StringIO()
        broken_docker = mock.MagicMock(spec=AmneziaDockerClient)
        broken_docker.find_amnezia_container.side_effect = MyNetError(
            "Контейнер не найден",
            code="AMNEZIA_CONTAINER_NOT_FOUND",
            http_status=503,
        )
        # Clear configured container_name so find_amnezia_container is called
        self.store.update_amnezia_and_clients({"container_name": ""}, self.store.list_clients())
        with (
            mock.patch("mynet.apply_engine.AmneziaDockerClient", return_value=broken_docker),
            mock.patch("sys.stdout", stdout_buf),
        ):
            rc = main(["--diagnostics", *common_args])
        self.assertEqual(rc, 1)
        err_payload = json.loads(stdout_buf.getvalue())
        self.assertFalse(err_payload["ok"])
        self.assertEqual(err_payload["code"], "AMNEZIA_CONTAINER_NOT_FOUND")

    def test_apply_with_domain_groups_dynamic_ipset_dns_and_uninstall(self) -> None:
        dg_dir = Path(self._tmp.name) / "data" / "domain_groups"
        fetched_dg_urls: list[str] = []

        def fake_dg_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetched_dg_urls.append(url)
            return "*.googlevideo.com\nyoutu.be\n"

        dg_manager = DomainGroupManager(
            groups_dir=dg_dir,
            env=self.env_cfg,
            fetcher=fake_dg_fetcher,
            lock=self.store.lock,
        )
        dns_manager = DnsManager(self.docker)
        engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            domain_group_manager=dg_manager,
            dns_manager=dns_manager,
            runtime_state_path=self.runtime_state_path,
        )

        dg = self.store.create_domain_group(
            {
                "id": "youtube",
                "name": "YouTube",
                "urls": ["https://example.invalid/youtube.txt"],
                "manual_domains": ["youtube.com"],
            }
        )
        dyn_set = self.store.create_ipset(
            name="YouTube Dynamic",
            ipset_id="yt_dyn",
            mode="dynamic",
            domain_group_ids=[dg["id"]],
            dynamic_ttl=3600,
        )
        self.store.update_dns({"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353})

        res = engine.apply()
        self.assertTrue(res.ok)
        self.assertEqual(fetched_dg_urls, ["https://example.invalid/youtube.txt"])
        self.assertIn(f"mynet_{dyn_set['id']}", self.fake_env.ipsets)
        self.assertTrue(self.fake_env.dnsmasq_installed)
        self.assertEqual(self.fake_env.dnsmasq_pid, 4321)
        conf_text = self.fake_env.tmp_files.get(DNSMASQ_CONF_PATH, "")
        self.assertIn("googlevideo.com", conf_text)
        self.assertIn("youtube.com", conf_text)
        self.assertIn("mynet_yt_dyn", conf_text)
        nat_text = "\n".join(self.fake_env.iptables["nat"])
        self.assertIn("--dport 53 -j REDIRECT --to-ports 5353", nat_text)

        # Diagnostics includes dnsmasq status and config preview
        diag = engine.collect_diagnostics()
        self.assertIn("dnsmasq", diag["sections"])
        self.assertTrue(diag["sections"]["dnsmasq"]["ok"])
        self.assertIn("status=running pid=4321", diag["sections"]["dnsmasq"]["stdout"])
        self.assertIn("mynet_yt_dyn", diag["sections"]["dnsmasq"]["stdout"])

        # Disabling DNS stops dnsmasq
        self.store.update_dns({"enabled": False})
        res_off = engine.apply()
        self.assertTrue(res_off.ok)
        self.assertIsNone(self.fake_env.dnsmasq_pid)
        self.assertNotIn(DNSMASQ_CONF_PATH, self.fake_env.tmp_files)

        # Re-enable and verify uninstall stops dnsmasq and cleans config/PID
        self.store.update_dns({"enabled": True})
        engine.apply()
        self.assertEqual(self.fake_env.dnsmasq_pid, 4321)
        unres = engine.uninstall()
        self.assertTrue(unres.ok)
        self.assertIsNone(self.fake_env.dnsmasq_pid)
        self.assertNotIn(DNSMASQ_CONF_PATH, self.fake_env.tmp_files)

    def test_apply_handles_domain_group_fetch_error_and_dnsmasq_failure(self) -> None:
        dg_dir = Path(self._tmp.name) / "data" / "domain_groups"

        def failing_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            raise RuntimeError("network timeout")

        dg_manager = DomainGroupManager(
            groups_dir=dg_dir,
            env=self.env_cfg,
            fetcher=failing_fetcher,
            lock=self.store.lock,
        )
        dns_manager = DnsManager(self.docker)
        engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            domain_group_manager=dg_manager,
            dns_manager=dns_manager,
            runtime_state_path=self.runtime_state_path,
        )

        self.store.create_domain_group(
            {
                "id": "broken_dg",
                "name": "Broken DG",
                "urls": ["https://example.invalid/down.txt"],
                "manual_domains": ["example.com"],
            }
        )
        # With dns.enabled=False, URL fetch failure produces a warning but apply still succeeds
        res = engine.apply()
        self.assertTrue(res.ok)
        self.assertTrue(any("broken_dg" in w for w in res.warnings))

        # With dns.enabled=True and dnsmasq failing to start, apply records error and cleans up
        self.store.update_dns({"enabled": True})
        self.fake_env.dnsmasq_fail_start = True
        res_fail = engine.apply()
        self.assertFalse(res_fail.ok)
        self.assertTrue(any("DNS (dnsmasq)" in e for e in res_fail.errors))
        self.assertIsNone(self.fake_env.dnsmasq_pid)
        self.assertNotIn(DNSMASQ_CONF_PATH, self.fake_env.tmp_files)

    def test_runtime_state_client_stats_map_serialization_and_validation(self) -> None:
        state = RuntimeState(
            direction_marks={"local": DIR_LOCAL_MARK},
            client_stats_map={"0": "cli_a", "2": "cli_b"},
            ip_rule_base_priority=10000,
        )
        as_dict = state.to_dict()
        self.assertEqual(as_dict["client_stats_map"], {"0": "cli_a", "2": "cli_b"})

        # Valid + invalid entries in raw JSON payload
        raw_payload: dict[str, Any] = {
            "direction_marks": {"local": DIR_LOCAL_MARK},
            "client_stats_map": {
                " 0 ": " cli_a ",
                "1": "cli_b",
                "": "empty_key",
                "2": "   ",
                "3": 12345,
                4: "non_str_key",
            },
        }
        restored = RuntimeState.from_dict(raw_payload)
        self.assertEqual(restored.client_stats_map, {"0": "cli_a", "1": "cli_b"})

        # Missing or non-mapping client_stats_map gracefully defaults to empty dict
        self.assertEqual(RuntimeState.from_dict({}).client_stats_map, {})
        self.assertEqual(RuntimeState.from_dict({"client_stats_map": ["bad"]}).client_stats_map, {})

    def test_runtime_state_interface_stats_map_serialization_and_validation(self) -> None:
        state = RuntimeState(
            direction_marks={"local": DIR_LOCAL_MARK},
            interface_stats_map={"0x0100": "if_nl1", "0x0101": "if_de1"},
            ip_rule_base_priority=10000,
        )
        as_dict = state.to_dict()
        self.assertEqual(
            as_dict["interface_stats_map"],
            {"0x0100": "if_nl1", "0x0101": "if_de1"},
        )

        raw_payload: dict[str, Any] = {
            "direction_marks": {"local": DIR_LOCAL_MARK},
            "interface_stats_map": {
                " 0x0100 ": " if_nl1 ",
                "0x0101": "if_de1",
                "": "empty_key",
                "0x0102": "   ",
                "0x0103": 12345,
                260: "non_str_key",
            },
        }
        restored = RuntimeState.from_dict(raw_payload)
        self.assertEqual(
            restored.interface_stats_map,
            {"0x0100": "if_nl1", "0x0101": "if_de1"},
        )

        self.assertEqual(RuntimeState.from_dict({}).interface_stats_map, {})
        self.assertEqual(
            RuntimeState.from_dict({"interface_stats_map": ["bad"]}).interface_stats_map,
            {},
        )

    def test_interface_stats_map_persistence_and_3d_pre_flush_snapshot(self) -> None:
        first = self.engine.apply()
        self.assertTrue(first.ok)
        expected_iface_map = {"0x0100": self.iface0["id"], "0x0101": self.iface1["id"]}
        self.assertEqual(first.interface_stats_map, expected_iface_map)
        route_mark = first.direction_marks[self.route_table["id"]]

        # Populate 32-bit per-tunnel counters + DROP_MARK + fallback in MYNET_SCI_0 / MYNET_SCO_0
        self.fake_env.set_chain_stats_counter("MYNET_SCI_0", route_mark | 0x0100, 100, 500000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_0", route_mark | 0x0100, 20, 10000)
        self.fake_env.set_chain_stats_counter("MYNET_SCI_0", route_mark | 0x0101, 50, 250000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_0", route_mark | 0x0101, 10, 5000)
        self.fake_env.set_chain_stats_counter("MYNET_SCI_0", route_mark | DROP_MARK, 3, 900)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_0", route_mark, 2, 600)

        # Remove iface1 from table & delete it before re-apply to prove pre-flush uses saved interface_stats_map
        self.store.update_table(
            self.table["id"],
            name=self.table["name"],
            interface_ids=[self.iface0["id"]],
        )
        self.store.delete_interface(self.iface1["id"])

        reloaded_engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            runtime_state_path=self.runtime_state_path,
        )

        captured: list[StatsSnapshot] = []
        second = reloaded_engine.apply(on_before_iptables_flush=lambda snap: captured.append(snap))
        self.assertTrue(second.ok)
        self.assertEqual(second.interface_stats_map, {"0x0100": self.iface0["id"]})
        self.assertEqual(len(captured), 1)

        snap = captured[0]
        self.assertIsInstance(snap, StatsSnapshot)
        self.assertEqual(
            snap.client_route_interfaces[("cli_live", self.route_table["id"], self.iface0["id"])],
            ClientRouteCounter(rx_packets=100, rx_bytes=500000, tx_packets=20, tx_bytes=10000),
        )
        self.assertEqual(
            snap.client_route_interfaces[("cli_live", self.route_table["id"], self.iface1["id"])],
            ClientRouteCounter(rx_packets=50, rx_bytes=250000, tx_packets=10, tx_bytes=5000),
        )
        self.assertEqual(
            snap.client_route_interfaces[("cli_live", self.route_table["id"], "")],
            ClientRouteCounter(rx_packets=3, rx_bytes=900, tx_packets=2, tx_bytes=600),
        )
        self.assertEqual(
            snap.client_routes[("cli_live", self.route_table["id"])],
            ClientRouteCounter(rx_packets=153, rx_bytes=750900, tx_packets=32, tx_bytes=15600),
        )
        self.assertEqual(snap[self.route_table["id"]], TrafficCounter(185, 766500))

        # Verify uninstall passes interface_stats_map to snapshot_stats and delivers 3D StatsSnapshot
        self.fake_env.chain_stats_counters.clear()
        self.fake_env.set_chain_stats_counter("MYNET_SCI_0", route_mark | 0x0100, 40, 80000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_0", route_mark | 0x0100, 10, 5000)

        uninstall_captured: list[StatsSnapshot] = []
        unres = reloaded_engine.uninstall(
            on_before_iptables_flush=lambda snap: uninstall_captured.append(snap)
        )
        self.assertTrue(unres.ok)
        self.assertEqual(len(uninstall_captured), 1)
        un_snap = uninstall_captured[0]
        self.assertEqual(
            un_snap.client_route_interfaces[("cli_live", self.route_table["id"], self.iface0["id"])],
            ClientRouteCounter(rx_packets=40, rx_bytes=80000, tx_packets=10, tx_bytes=5000),
        )
        self.assertEqual(un_snap[self.route_table["id"]], TrafficCounter(50, 85000))
        saved_after_uninstall = json.loads(self.runtime_state_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_after_uninstall["interface_stats_map"], {"0x0100": self.iface0["id"]})

    def test_client_stats_map_persistence_and_stats_snapshot_pre_flush(self) -> None:
        first = self.engine.apply()
        self.assertTrue(first.ok)
        self.assertEqual(first.client_stats_map, {"0": "cli_live"})
        route_mark = first.direction_marks[self.route_table["id"]]

        # Populate per-chain RX/TX counters for cli_live (idx 0) and OTHER
        self.fake_env.set_chain_stats_counter("MYNET_SCI_0", route_mark, 100, 500000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_0", route_mark, 25, 25000)
        self.fake_env.set_chain_stats_counter("MYNET_SCI_OTHER", DIR_DIRECT_MARK, 10, 4000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_OTHER", DIR_DIRECT_MARK, 5, 1000)

        # Add a second live client and recreate engine from disk to verify persistence + stability
        self.store.update_amnezia_and_clients(
            self.store.get_snapshot()["amnezia"],
            [
                {
                    "id": "cli_live",
                    "public_key": _valid_awg_key("L"),
                    "name": "Laptop",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cli_second",
                    "public_key": _valid_awg_key("S"),
                    "name": "Phone",
                    "ip": "10.8.1.5",
                    "present_in_amnezia": True,
                },
            ],
        )
        reloaded_engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            runtime_state_path=self.runtime_state_path,
        )

        captured: list[StatsSnapshot] = []
        second = reloaded_engine.apply(on_before_iptables_flush=lambda snap: captured.append(snap))
        self.assertTrue(second.ok)
        self.assertEqual(second.client_stats_map, {"0": "cli_live", "1": "cli_second"})
        self.assertEqual(len(captured), 1)

        snap = captured[0]
        self.assertIsInstance(snap, StatsSnapshot)
        self.assertEqual(
            snap.client_routes[("cli_live", self.route_table["id"])],
            ClientRouteCounter(rx_packets=100, rx_bytes=500000, tx_packets=25, tx_bytes=25000),
        )
        self.assertEqual(
            snap.client_routes[(CLIENT_OTHER_ID, "direct")],
            ClientRouteCounter(rx_packets=10, rx_bytes=4000, tx_packets=5, tx_bytes=1000),
        )
        self.assertEqual(snap[self.route_table["id"]], TrafficCounter(125, 525000))
        self.assertEqual(snap["direct"], TrafficCounter(15, 5000))
        self.assertEqual(
            second.pre_flush_stats[self.route_table["id"]],
            {"packets": 125, "bytes": 525000},
        )

        # Verify uninstall also passes client_stats_map to snapshot_stats and delivers StatsSnapshot
        self.fake_env.chain_stats_counters.clear()
        self.fake_env.set_chain_stats_counter("MYNET_SCI_1", DIR_DIRECT_MARK, 40, 80000)
        self.fake_env.set_chain_stats_counter("MYNET_SCO_1", DIR_DIRECT_MARK, 10, 5000)

        uninstall_captured: list[StatsSnapshot] = []
        unres = reloaded_engine.uninstall(
            on_before_iptables_flush=lambda snap: uninstall_captured.append(snap)
        )
        self.assertTrue(unres.ok)
        self.assertEqual(len(uninstall_captured), 1)
        un_snap = uninstall_captured[0]
        self.assertIsInstance(un_snap, StatsSnapshot)
        self.assertEqual(
            un_snap.client_routes[("cli_second", "direct")],
            ClientRouteCounter(rx_packets=40, rx_bytes=80000, tx_packets=10, tx_bytes=5000),
        )
        self.assertEqual(un_snap["direct"], TrafficCounter(50, 85000))

    def test_traffic_log_prepare_tools_sysctl_sni_dns_and_routing_only(self) -> None:
        # 1. By default traffic_log.enabled is False: no conntrack/tcpdump install, no sysctl acct, no MYNET_SNI
        self.fake_env.clear_command_log()
        res_off = self.engine.apply()
        self.assertTrue(res_off.ok)
        self.assertFalse(self.fake_env.conntrack_installed)
        self.assertFalse(self.fake_env.tcpdump_installed)
        self.assertNotIn("net.netfilter.nf_conntrack_acct", self.fake_env.sysctls)
        self.assertNotIn(IPTABLES_SNI_CHAIN, "\n".join(self.fake_env.iptables["mangle"]))
        off_cmds = [" ".join(cmd) for cmd, _ in self.fake_env.commands]
        self.assertFalse(any("command -v conntrack" in c or "conntrack-tools" in c for c in off_cmds))
        self.assertFalse(any("command -v tcpdump" in c or "tcpdump" in c for c in off_cmds))
        self.assertFalse(any("nf_conntrack_acct" in c for c in off_cmds))

        # 2. Enable traffic_log (sni_enabled=True) + DNS -> installs conntrack & tcpdump, enables sysctl,
        #    creates MYNET_SNI, and enables log-queries in dnsmasq
        self.store.update_dns({"enabled": True})
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})
        self.fake_env.clear_command_log()

        res_on = self.engine.apply()
        self.assertTrue(res_on.ok)
        self.assertEqual(res_on.warnings, ())
        self.assertEqual(res_on.errors, ())
        self.assertTrue(self.fake_env.conntrack_installed)
        self.assertTrue(self.fake_env.tcpdump_installed)
        self.assertEqual(self.fake_env.sysctls.get("net.netfilter.nf_conntrack_acct"), "1")
        self.assertEqual(self.fake_env.sysctls.get("net.netfilter.nf_conntrack_timestamp"), "1")

        mangle_blob = "\n".join(self.fake_env.iptables["mangle"])
        self.assertIn(f"-N {IPTABLES_SNI_CHAIN}", mangle_blob)
        self.assertIn(
            f"-A MYNET_MANGLE_FORWARD -i awg0 -j {IPTABLES_SNI_CHAIN}",
            mangle_blob,
        )
        self.assertIn(
            f"--dport 443 -m connbytes --connbytes 1:6 --connbytes-dir original "
            f"--connbytes-mode packets -j NFLOG --nflog-group {TRAFFIC_LOG_NFLOG_GROUP} --nflog-range 1600",
            mangle_blob,
        )
        self.assertIn(
            f"--dport 80 -m connbytes --connbytes 1:4 --connbytes-dir original "
            f"--connbytes-mode packets -j NFLOG --nflog-group {TRAFFIC_LOG_NFLOG_GROUP} --nflog-range 1024",
            mangle_blob,
        )

        dns_conf = self.fake_env.tmp_files.get(DNSMASQ_CONF_PATH, "")
        self.assertIn("log-queries", dns_conf.splitlines())
        self.assertIn(f"log-facility={TRAFFIC_LOG_DNS_LOG_PATH}", dns_conf.splitlines())

        # 3. apply_routing_only (reconcile_tunnels=False) skips apk/sysctl but keeps MYNET_SNI intact
        self.fake_env.clear_command_log()
        res_fast = self.engine.apply_routing_only(mynet_docker_ip="172.29.172.10")
        self.assertTrue(res_fast.ok)
        fast_cmds = [" ".join(cmd) for cmd, _ in self.fake_env.commands]
        self.assertFalse(any("apk " in c for c in fast_cmds))
        self.assertFalse(any("command -v conntrack" in c or "conntrack-tools" in c for c in fast_cmds))
        self.assertFalse(any("command -v tcpdump" in c or "tcpdump" in c for c in fast_cmds))
        self.assertFalse(any("nf_conntrack_acct" in c for c in fast_cmds))
        self.assertIn(f"-N {IPTABLES_SNI_CHAIN}", "\n".join(self.fake_env.iptables["mangle"]))

        # 4. traffic_log.enabled=True with sni_enabled=False skips tcpdump and removes MYNET_SNI
        self.fake_env.tcpdump_installed = False
        self.store.update_traffic_log({"enabled": True, "sni_enabled": False})
        self.fake_env.clear_command_log()
        res_no_sni = self.engine.apply()
        self.assertTrue(res_no_sni.ok)
        self.assertFalse(self.fake_env.tcpdump_installed)
        self.assertNotIn(IPTABLES_SNI_CHAIN, "\n".join(self.fake_env.iptables["mangle"]))
        no_sni_cmds = [cmd for cmd, _ in self.fake_env.commands]
        self.assertFalse(any("tcpdump" in " ".join(c) for c in no_sni_cmds))

        # 5. Re-enable SNI, create dummy DNS log, verify uninstall removes MYNET_SNI and DNS log
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})
        self.engine.apply()
        self.fake_env.tmp_files[TRAFFIC_LOG_DNS_LOG_PATH] = "query[A] example.com from 10.8.1.2\n"
        unres = self.engine.uninstall()
        self.assertTrue(unres.ok)
        self.assertNotIn(IPTABLES_SNI_CHAIN, "\n".join(self.fake_env.iptables["mangle"]))
        self.assertNotIn(TRAFFIC_LOG_DNS_LOG_PATH, self.fake_env.tmp_files)

    def test_traffic_log_install_and_sysctl_failures_are_non_blocking_warnings(self) -> None:
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})
        self.fake_env.fail_conntrack_install = True
        self.fake_env.fail_conntrack_acct = True
        self.fake_env.fail_tcpdump_install = True

        res = self.engine.apply()
        self.assertTrue(res.ok)
        self.assertEqual(res.errors, ())
        self.assertEqual(res.active_interfaces, ("mynet0", "mynet1"))
        # Main routing and MYNET_SNI still applied despite non-blocking preparation failures
        self.assertIn(f"-N {IPTABLES_SNI_CHAIN}", "\n".join(self.fake_env.iptables["mangle"]))
        self.assertTrue(any("conntrack-tools" in w for w in res.warnings))
        self.assertTrue(any("nf_conntrack_acct" in w for w in res.warnings))
        self.assertTrue(any("tcpdump" in w for w in res.warnings))

    def test_apply_skips_inactive_domain_groups_and_ipsets_and_unloads_kernel_sets(self) -> None:
        dg_dir = Path(self._tmp.name) / "data" / "domain_groups"
        fetched_dg_urls: list[str] = []

        def fake_dg_fetcher(url: str, timeout: float, max_bytes: int) -> str:
            fetched_dg_urls.append(url)
            if "active" in url:
                return "active-url.example\n"
            if "paused" in url:
                return "paused-url.example\n"
            return "never-url.example\n"

        dg_manager = DomainGroupManager(
            groups_dir=dg_dir,
            env=self.env_cfg,
            fetcher=fake_dg_fetcher,
            lock=self.store.lock,
        )
        dns_manager = DnsManager(self.docker)
        engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env_cfg,
            tunnel_manager=self.tunnel_manager,
            domain_group_manager=dg_manager,
            dns_manager=dns_manager,
            runtime_state_path=self.runtime_state_path,
        )

        self.store.create_domain_group(
            {
                "id": "dg_active",
                "name": "Active DG",
                "enabled": True,
                "urls": ["https://example.invalid/active.domains"],
                "manual_domains": ["active.example"],
            }
        )
        self.store.create_domain_group(
            {
                "id": "dg_paused",
                "name": "To Pause DG",
                "enabled": True,
                "urls": ["https://example.invalid/paused.domains"],
                "manual_domains": ["paused.example"],
            }
        )
        self.store.create_domain_group(
            {
                "id": "dg_off",
                "name": "Disabled DG",
                "enabled": False,
                "urls": ["https://example.invalid/never.domains"],
                "manual_domains": ["never.example"],
            }
        )
        self.store.create_ipset(
            name="Disabled Static",
            ipset_id="static_off",
            urls=["https://example.test/static_off.zone"],
            manual_entries=["203.0.113.50/32"],
            enabled=False,
        )
        self.store.create_ipset(
            name="Dynamic Active",
            ipset_id="dyn_active",
            mode="dynamic",
            domain_group_ids=["dg_active"],
            dynamic_ttl=3600,
        )
        self.store.create_ipset(
            name="Dynamic Cascade",
            ipset_id="dyn_cascade",
            mode="dynamic",
            domain_group_ids=["dg_paused"],
            dynamic_ttl=3600,
        )
        self.store.update_dns({"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353})

        # 1. Initial apply: skips manually disabled dg_off and static_off
        with (
            mock.patch.object(
                dg_manager,
                "ensure_all_groups",
                wraps=dg_manager.ensure_all_groups,
            ) as spy_ensure_groups,
            mock.patch.object(
                dg_manager,
                "get_all_domains_map",
                wraps=dg_manager.get_all_domains_map,
            ) as spy_domains_map,
            mock.patch.object(
                self.ipset_manager,
                "ensure_all_ipsets",
                wraps=self.ipset_manager.ensure_all_ipsets,
            ) as spy_ensure_ipsets,
            mock.patch.object(
                self.ipset_manager,
                "cleanup_unused_ipsets",
                wraps=self.ipset_manager.cleanup_unused_ipsets,
            ) as spy_cleanup_ipsets,
        ):
            res1 = engine.apply()

        self.assertTrue(res1.ok)
        self.assertEqual(
            [g["id"] for g in spy_ensure_groups.call_args.args[0]],
            ["dg_active", "dg_paused"],
        )
        self.assertEqual(
            [g["id"] for g in spy_domains_map.call_args.args[0]],
            ["dg_active", "dg_paused"],
        )
        self.assertEqual(
            [s["id"] for s in spy_ensure_ipsets.call_args.args[1]],
            ["services", "dyn_active", "dyn_cascade"],
        )
        self.assertEqual(
            spy_cleanup_ipsets.call_args.args[1],
            ["services", "dyn_active", "dyn_cascade"],
        )
        self.assertNotIn("https://example.invalid/never.domains", fetched_dg_urls)
        self.assertNotIn("https://example.test/static_off.zone", self.fetched_urls)
        self.assertIn("mynet_services", self.fake_env.ipsets)
        self.assertIn("mynet_dyn_active", self.fake_env.ipsets)
        self.assertIn("mynet_dyn_cascade", self.fake_env.ipsets)
        self.assertNotIn("mynet_static_off", self.fake_env.ipsets)
        self.assertTrue((self.ipsets_dir / "services.zone").exists())
        self.assertTrue((self.ipsets_dir / "services.urls.cache").exists())
        self.assertTrue((dg_dir / "dg_paused.domains").exists())
        self.assertTrue((dg_dir / "dg_paused.urls.cache").exists())

        # 2. Disable static ipset 'services' and domain group 'dg_paused' (cascades to 'dyn_cascade')
        self.store.toggle_ipset("services", False)
        self.store.toggle_domain_group("dg_paused", False)

        with (
            mock.patch.object(
                dg_manager,
                "ensure_all_groups",
                wraps=dg_manager.ensure_all_groups,
            ) as spy_ensure_groups_2,
            mock.patch.object(
                dg_manager,
                "get_all_domains_map",
                wraps=dg_manager.get_all_domains_map,
            ) as spy_domains_map_2,
            mock.patch.object(
                self.ipset_manager,
                "ensure_all_ipsets",
                wraps=self.ipset_manager.ensure_all_ipsets,
            ) as spy_ensure_ipsets_2,
            mock.patch.object(
                self.ipset_manager,
                "cleanup_unused_ipsets",
                wraps=self.ipset_manager.cleanup_unused_ipsets,
            ) as spy_cleanup_ipsets_2,
        ):
            res2 = engine.apply()

        self.assertTrue(res2.ok)
        self.assertEqual(
            [g["id"] for g in spy_ensure_groups_2.call_args.args[0]],
            ["dg_active"],
        )
        self.assertEqual(
            [g["id"] for g in spy_domains_map_2.call_args.args[0]],
            ["dg_active"],
        )
        self.assertEqual(
            [s["id"] for s in spy_ensure_ipsets_2.call_args.args[1]],
            ["dyn_active"],
        )
        self.assertEqual(
            spy_cleanup_ipsets_2.call_args.args[1],
            ["dyn_active"],
        )

        # Kernel unloads disabled/paused sets while keeping active & foreign sets
        self.assertNotIn("mynet_services", self.fake_env.ipsets)
        self.assertNotIn("mynet_dyn_cascade", self.fake_env.ipsets)
        self.assertIn("mynet_dyn_active", self.fake_env.ipsets)
        self.assertIn("foreign_set", self.fake_env.ipsets)

        # Local disk caches and cached status for disabled sets remain untouched
        self.assertTrue((self.ipsets_dir / "services.zone").exists())
        self.assertTrue((self.ipsets_dir / "services.urls.cache").exists())
        self.assertTrue((dg_dir / "dg_paused.domains").exists())
        self.assertTrue((dg_dir / "dg_paused.urls.cache").exists())
        self.assertIn("services", res2.ipset_statuses)
        self.assertEqual(res2.ipset_statuses["services"]["entry_count"], 3)
        self.assertIn("dyn_active", res2.ipset_statuses)

        # dnsmasq config excludes disabled group and cascade-paused dynamic ipset
        conf_after = self.fake_env.tmp_files.get(DNSMASQ_CONF_PATH, "")
        self.assertIn("active.example", conf_after)
        self.assertIn("mynet_dyn_active", conf_after)
        self.assertNotIn("paused.example", conf_after)
        self.assertNotIn("mynet_dyn_cascade", conf_after)

        # 3. Re-enabling restores kernel sets from disk cache without re-fetching URLs
        url_fetches_before = len(self.fetched_urls)
        dg_fetches_before = len(fetched_dg_urls)
        self.store.toggle_ipset("services", True)
        self.store.toggle_domain_group("dg_paused", True)
        res3 = engine.apply()
        self.assertTrue(res3.ok)
        self.assertIn("mynet_services", self.fake_env.ipsets)
        self.assertIn("mynet_dyn_cascade", self.fake_env.ipsets)
        self.assertEqual(len(self.fetched_urls), url_fetches_before)
        self.assertEqual(len(fetched_dg_urls), dg_fetches_before)


if __name__ == "__main__":
    unittest.main()
