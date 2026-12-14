"""Unit tests for upstream AmneziaWG tunnel lifecycle manager (mynet/tunnels.py)."""

from __future__ import annotations

import base64
from collections.abc import Callable, Sequence
import socket
from typing import Any
import unittest
from unittest import mock

from mynet.constants import MyNetError
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.tunnels import (
    TunnelManager,
    TunnelReconcileResult,
    check_tunnel_apply_safety,
    default_endpoint_resolver,
    parse_interface_index,
)


def _make_b64_key(seed: int) -> str:
    raw = bytes([(seed + i) % 256 for i in range(32)])
    return base64.b64encode(raw).decode("ascii")


PRIV_KEY = _make_b64_key(11)
PUB_KEY = _make_b64_key(77)
PSK_KEY = _make_b64_key(144)


def _make_iface_cfg(
    *,
    iface_id: str = "if_eu_1",
    linux_iface: str = "mynet0",
    enabled: bool = True,
    protocol: str = "awg1",
    address: str = "10.9.0.2/32",
    endpoint_host: str = "203.0.113.10",
    endpoint_port: int = 51820,
    mtu: int = 1280,
    keepalive: int = 25,
    preshared_key: str = "",
    awg_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    params = {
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
    }
    if awg_params:
        params.update(awg_params)

    return {
        "id": iface_id,
        "name": f"Tunnel {iface_id}",
        "linux_iface": linux_iface,
        "enabled": enabled,
        "protocol": protocol,
        "ping_target": None,
        "config": {
            "address": address,
            "private_key": PRIV_KEY,
            "public_key": PUB_KEY,
            "preshared_key": preshared_key,
            "endpoint_host": endpoint_host,
            "endpoint_port": endpoint_port,
            "persistent_keepalive": keepalive,
            "mtu": mtu,
            "awg_params": params,
        },
    }


class RecordingRunner:
    """Mock CLI runner for AmneziaDockerClient that records commands and stdin."""

    def __init__(
        self,
        handler: Callable[[list[str], str | None], CommandResult] | None = None,
    ) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        self.calls.append(
            {
                "cmd": cmd_list,
                "inner": self._extract_inner(cmd_list),
                "timeout": timeout,
                "stdin": input_text,
            }
        )
        if self._handler is not None:
            return self._handler(cmd_list, input_text)
        return CommandResult(returncode=0, stdout="", stderr="")

    @staticmethod
    def _extract_inner(cmd_list: list[str]) -> list[str]:
        if len(cmd_list) >= 4 and cmd_list[:2] == ["docker", "exec"]:
            if cmd_list[2] == "-i":
                return cmd_list[4:]
            return cmd_list[3:]
        return cmd_list

    @property
    def inner_commands(self) -> list[list[str]]:
        return [entry["inner"] for entry in self.calls]


class TestPureHelpers(unittest.TestCase):
    """Tests for parse_interface_index, default_endpoint_resolver, and check_tunnel_apply_safety."""

    def test_parse_interface_index_valid(self) -> None:
        self.assertEqual(parse_interface_index("mynet0"), 0)
        self.assertEqual(parse_interface_index("mynet1"), 1)
        self.assertEqual(parse_interface_index("mynet12"), 12)
        self.assertEqual(parse_interface_index("mynet98"), 98)

    def test_parse_interface_index_invalid(self) -> None:
        invalid_names: list[Any] = [
            "awg0",
            "wg0",
            "eth0",
            "mynet",
            "mynet99",
            "mynet100",
            "mynet01",
            "mynet-1",
            "mynet0; rm -rf /",
            "mynet0\n",
            " mynet0",
            "mynet0 ",
            "",
            None,
            0,
        ]
        for bad in invalid_names:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_interface_index(bad)

    def test_default_endpoint_resolver_ipv4_literal(self) -> None:
        with mock.patch("mynet.tunnels.socket.getaddrinfo") as getaddrinfo_mock:
            resolved = default_endpoint_resolver(" 203.0.113.10 ")
        self.assertEqual(resolved, "203.0.113.10")
        getaddrinfo_mock.assert_not_called()

    def test_default_endpoint_resolver_rejects_ipv6(self) -> None:
        for ipv6 in ("2001:db8::1", "[2001:db8::1]", "fe80::1%eth0"):
            with self.subTest(ipv6=ipv6):
                with self.assertRaises(MyNetError) as ctx:
                    default_endpoint_resolver(ipv6)
                self.assertEqual(ctx.exception.code, "IPV6_ENDPOINT_UNSUPPORTED")
                self.assertEqual(ctx.exception.http_status, 400)

    def test_default_endpoint_resolver_dns_ipv4(self) -> None:
        fake_records = [
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("198.51.100.42", 0)),
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("198.51.100.43", 0)),
        ]
        with mock.patch("mynet.tunnels.socket.getaddrinfo", return_value=fake_records) as mocked:
            resolved = default_endpoint_resolver("vpn.example.com")
        self.assertEqual(resolved, "198.51.100.42")
        mocked.assert_called_once_with(
            "vpn.example.com",
            None,
            socket.AF_INET,
            socket.SOCK_DGRAM,
        )

    def test_default_endpoint_resolver_dns_failure(self) -> None:
        with mock.patch("mynet.tunnels.socket.getaddrinfo", side_effect=OSError("NXDOMAIN")):
            with self.assertRaises(MyNetError) as ctx:
                default_endpoint_resolver("missing.example.invalid")
        self.assertEqual(ctx.exception.code, "ENDPOINT_RESOLVE_FAILED")

        with mock.patch("mynet.tunnels.socket.getaddrinfo", return_value=[]):
            with self.assertRaises(MyNetError) as ctx_empty:
                default_endpoint_resolver("empty.example.invalid")
        self.assertEqual(ctx_empty.exception.code, "ENDPOINT_RESOLVE_FAILED")

    def test_check_tunnel_apply_safety_awg2_on_v1_container(self) -> None:
        iface = _make_iface_cfg(
            protocol="awg2",
            awg_params={"s3": 10, "s4": 12, "h1": "100-200"},
        )
        amnezia = {"container_name": "amnezia-awg", "subnet": "10.8.1.0/24"}

        err = check_tunnel_apply_safety(iface, amnezia)
        self.assertIsNotNone(err)
        assert err is not None
        self.assertIn("amnezia-awg", err)
        self.assertIn("AmneziaWG v2", err)

    def test_check_tunnel_apply_safety_awg1_with_awg2_features_on_v1_container(self) -> None:
        iface = _make_iface_cfg(
            protocol="awg1",
            awg_params={"i1": "<b 0x1234>"},
        )
        amnezia = {"container_name": "amnezia-awg", "subnet": "10.8.1.0/24"}

        err = check_tunnel_apply_safety(iface, amnezia)
        self.assertIsNotNone(err)

    def test_check_tunnel_apply_safety_subnet_overlap(self) -> None:
        amnezia = {"container_name": "amnezia-awg2", "subnet": "10.8.1.0/24"}

        for conflicting_addr in ("10.8.1.2/32", "10.8.1.50/24", "10.8.0.2/16"):
            with self.subTest(address=conflicting_addr):
                iface = _make_iface_cfg(address=conflicting_addr, protocol="awg2")
                err = check_tunnel_apply_safety(iface, amnezia)
                self.assertIsNotNone(err)
                assert err is not None
                self.assertIn("amnezia.subnet", err)
                self.assertIn("10.8.2.0/24", err)

    def test_check_tunnel_apply_safety_valid_awg1_and_awg2(self) -> None:
        iface_v1 = _make_iface_cfg(protocol="awg1", address="10.9.0.2/32")
        self.assertIsNone(
            check_tunnel_apply_safety(
                iface_v1,
                {"container_name": "amnezia-awg", "subnet": "10.8.1.0/24"},
            )
        )

        iface_v2 = _make_iface_cfg(
            protocol="awg2",
            address="10.10.0.2/32",
            awg_params={"s3": 8, "s4": 10, "i1": "<b 0xabcd>"},
        )
        self.assertIsNone(
            check_tunnel_apply_safety(
                iface_v2,
                {"container_name": "amnezia-awg2", "subnet": "10.8.1.0/24"},
            )
        )

    def test_check_tunnel_apply_safety_invalid_linux_iface(self) -> None:
        iface = _make_iface_cfg(linux_iface="awg0")
        err = check_tunnel_apply_safety(
            iface,
            {"container_name": "amnezia-awg2", "subnet": "10.8.1.0/24"},
        )
        self.assertIsNotNone(err)


class TestTunnelManager(unittest.TestCase):
    """Tests for TunnelManager lifecycle, fallback, idempotency, teardown, and reconcile."""

    def test_list_existing_mynet_interfaces_filters_and_sorts(self) -> None:
        ip_link_output = "\n".join(
            [
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN",
                "2: eth0@if17: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
                "3: awg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 state UNKNOWN",
                "4: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 state UNKNOWN",
                "5: mynet10@NONE: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN",
                "6: mynet2: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN",
                "7: mynet0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN",
                "8: mynet01: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN",
                "9: mynet99: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1280 state UNKNOWN",
            ]
        )

        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            if cmd[3:] == ["ip", "-o", "link", "show"]:
                return CommandResult(0, ip_link_output, "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        manager = TunnelManager(AmneziaDockerClient(runner))
        result = manager.list_existing_mynet_interfaces("amnezia-awg2")
        self.assertEqual(result, ["mynet0", "mynet2", "mynet10"])

    def test_bring_up_kernel_module_success_no_userspace_fallback(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "link", "show", "dev", "mynet0"]:
                return CommandResult(1, "", 'Device "mynet0" does not exist.')
            if inner == ["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"]:
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        sleeps: list[float] = []
        manager = TunnelManager(
            AmneziaDockerClient(runner),
            resolver=lambda host: "203.0.113.10",
            sleep_fn=sleeps.append,
        )

        iface = _make_iface_cfg(linux_iface="mynet0", address="10.9.0.2/32", mtu=1360)
        endpoint_ip = manager.bring_up_interface(
            "amnezia-awg2",
            iface,
            default_gateway=("172.17.0.1", "eth0"),
        )

        self.assertEqual(endpoint_ip, "203.0.113.10")
        self.assertEqual(sleeps, [])

        inner_cmds = runner.inner_commands
        self.assertIn(
            ["ip", "route", "replace", "203.0.113.10/32", "via", "172.17.0.1", "dev", "eth0"],
            inner_cmds,
        )
        self.assertIn(["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"], inner_cmds)
        self.assertNotIn(["amneziawg-go", "mynet0"], inner_cmds)
        self.assertIn(["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"], inner_cmds)
        self.assertIn(["rm", "-f", "/tmp/mynet_mynet0.conf"], inner_cmds)
        self.assertIn(["ip", "addr", "flush", "dev", "mynet0"], inner_cmds)
        self.assertIn(["ip", "addr", "add", "10.9.0.2/32", "dev", "mynet0"], inner_cmds)
        self.assertIn(["ip", "link", "set", "dev", "mynet0", "mtu", "1360", "up"], inner_cmds)
        self.assertIn(["sysctl", "-w", "net.ipv4.conf.mynet0.rp_filter=2"], inner_cmds)

    def test_bring_up_fallback_to_amneziawg_go_and_full_sequence(self) -> None:
        probe_count = {"n": 0}

        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "link", "show", "dev", "mynet0"]:
                probe_count["n"] += 1
                # 1st probe: missing; 2nd (wait #1): still starting; 3rd (wait #2): ready
                if probe_count["n"] < 3:
                    return CommandResult(1, "", 'Device "mynet0" does not exist.')
                return CommandResult(0, "10: mynet0: <POINTOPOINT,NOARP> mtu 1420\n", "")
            if inner == ["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"]:
                return CommandResult(2, "", "RTNETLINK answers: Operation not supported")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        sleeps: list[float] = []
        manager = TunnelManager(
            AmneziaDockerClient(runner),
            resolver=lambda host: "198.51.100.55" if host == "eu1.example.com" else host,
            sleep_fn=sleeps.append,
            iface_wait_attempts=5,
            iface_wait_interval=0.1,
        )

        iface = _make_iface_cfg(
            linux_iface="mynet0",
            address="10.9.0.2/32",
            endpoint_host="eu1.example.com",
            endpoint_port=51820,
            mtu=1280,
            keepalive=0,
            preshared_key=PSK_KEY,
        )
        endpoint_ip = manager.bring_up_interface(
            "amnezia-awg2",
            iface,
            default_gateway=("172.17.0.1", "eth0"),
        )

        self.assertEqual(endpoint_ip, "198.51.100.55")
        self.assertEqual(sleeps, [0.1])

        inner_cmds = runner.inner_commands
        expected_prefix = [
            ["ip", "route", "replace", "198.51.100.55/32", "via", "172.17.0.1", "dev", "eth0"],
            ["ip", "link", "show", "dev", "mynet0"],
            ["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"],
            ["amneziawg-go", "mynet0"],
            ["ip", "link", "show", "dev", "mynet0"],
            ["ip", "link", "show", "dev", "mynet0"],
            ["sh", "-c", 'umask 077 && cat > "$1"', "--", "/tmp/mynet_mynet0.conf"],
            ["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"],
            ["rm", "-f", "/tmp/mynet_mynet0.conf"],
            ["ip", "addr", "flush", "dev", "mynet0"],
            ["ip", "addr", "add", "10.9.0.2/32", "dev", "mynet0"],
            ["ip", "link", "set", "dev", "mynet0", "mtu", "1280", "up"],
            ["sysctl", "-w", "net.ipv4.conf.mynet0.rp_filter=2"],
        ]
        self.assertEqual(inner_cmds, expected_prefix)

        write_call = runner.calls[6]
        self.assertEqual(write_call["cmd"][:3], ["docker", "exec", "-i"])
        conf_stdin = write_call["stdin"]
        self.assertIsNotNone(conf_stdin)
        assert conf_stdin is not None
        self.assertIn("Endpoint = 198.51.100.55:51820", conf_stdin)
        self.assertIn("AllowedIPs = 0.0.0.0/0", conf_stdin)
        self.assertIn("PersistentKeepalive = 25", conf_stdin)
        self.assertIn(f"PresharedKey = {PSK_KEY}", conf_stdin)
        self.assertNotIn("Address =", conf_stdin)
        self.assertNotIn("MTU =", conf_stdin)

    def test_bring_up_timeout_raises_tunnel_interface_timeout(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "link", "show", "dev", "mynet0"]:
                return CommandResult(1, "", "does not exist")
            if inner == ["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"]:
                return CommandResult(2, "", "not supported")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        sleeps: list[float] = []
        manager = TunnelManager(
            AmneziaDockerClient(runner),
            sleep_fn=sleeps.append,
            iface_wait_attempts=3,
            iface_wait_interval=0.05,
        )

        with self.assertRaises(MyNetError) as ctx:
            manager.bring_up_interface("amnezia-awg2", _make_iface_cfg())
        self.assertEqual(ctx.exception.code, "TUNNEL_INTERFACE_TIMEOUT")
        self.assertEqual(len(sleeps), 2)

    def test_bring_up_existing_interface_is_idempotent_without_restart(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "link", "show", "dev", "mynet0"]:
                return CommandResult(0, "4: mynet0: <POINTOPOINT,NOARP,UP> mtu 1280\n", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        manager = TunnelManager(AmneziaDockerClient(runner))

        endpoint_ip = manager.bring_up_interface(
            "amnezia-awg2",
            _make_iface_cfg(linux_iface="mynet0"),
            default_gateway=("172.17.0.1", "eth0"),
        )
        self.assertEqual(endpoint_ip, "203.0.113.10")

        inner_cmds = runner.inner_commands
        self.assertNotIn(["ip", "link", "add", "dev", "mynet0", "type", "amneziawg"], inner_cmds)
        self.assertNotIn(["amneziawg-go", "mynet0"], inner_cmds)
        self.assertIn(["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"], inner_cmds)
        self.assertIn(["rm", "-f", "/tmp/mynet_mynet0.conf"], inner_cmds)
        self.assertIn(["sysctl", "-w", "net.ipv4.conf.mynet0.rp_filter=2"], inner_cmds)

    def test_bring_up_removes_tmp_conf_in_finally_when_setconf_fails(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "link", "show", "dev", "mynet0"]:
                return CommandResult(0, "4: mynet0: <UP>\n", "")
            if inner == ["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"]:
                return CommandResult(1, "", "Configuration parsing error")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        manager = TunnelManager(AmneziaDockerClient(runner))

        with self.assertRaises(MyNetError) as ctx:
            manager.bring_up_interface("amnezia-awg2", _make_iface_cfg(linux_iface="mynet0"))
        self.assertEqual(ctx.exception.code, "DOCKER_EXEC_FAILED")

        inner_cmds = runner.inner_commands
        setconf_idx = inner_cmds.index(["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"])
        rm_idx = inner_cmds.index(["rm", "-f", "/tmp/mynet_mynet0.conf"])
        self.assertGreater(rm_idx, setconf_idx)
        self.assertNotIn(["sysctl", "-w", "net.ipv4.conf.mynet0.rp_filter=2"], inner_cmds)

    def test_teardown_interface_refuses_non_mynet_names(self) -> None:
        runner = RecordingRunner()
        manager = TunnelManager(AmneziaDockerClient(runner))

        for forbidden in ("awg0", "wg0", "eth0", "mynet99", "mynet01", "mynet0;id"):
            with self.subTest(iface=forbidden):
                with self.assertRaises(ValueError):
                    manager.teardown_interface("amnezia-awg2", forbidden)
        self.assertEqual(runner.calls, [])

    def test_teardown_interface_sequence_and_exact_proc_match(self) -> None:
        runner = RecordingRunner()
        manager = TunnelManager(AmneziaDockerClient(runner))

        manager.teardown_interface("amnezia-awg2", "mynet1")

        inner_cmds = runner.inner_commands
        self.assertEqual(len(inner_cmds), 4)
        self.assertEqual(inner_cmds[0], ["ip", "link", "set", "dev", "mynet1", "down"])
        self.assertEqual(inner_cmds[1], ["ip", "link", "delete", "dev", "mynet1"])
        self.assertEqual(inner_cmds[2][:2], ["sh", "-c"])
        self.assertEqual(inner_cmds[2][3:], ["--", "mynet1"])
        kill_script = inner_cmds[2][2]
        self.assertIn("/proc/[0-9]*/cmdline", kill_script)
        self.assertIn("amneziawg-go", kill_script)
        self.assertIn('[ "$arg" = "$iface" ]', kill_script)
        self.assertIn("kill -TERM", kill_script)
        self.assertIn("kill -KILL", kill_script)
        self.assertEqual(
            inner_cmds[3],
            [
                "rm",
                "-f",
                "/var/run/amneziawg/mynet1.sock",
                "/var/run/wireguard/mynet1.sock",
            ],
        )

    def test_remove_endpoint_routes_filters_invalid_and_deduplicates(self) -> None:
        runner = RecordingRunner()
        manager = TunnelManager(AmneziaDockerClient(runner))

        removed = manager.remove_endpoint_routes(
            "amnezia-awg2",
            ["203.0.113.10", "203.0.113.10", "2001:db8::1", "not-an-ip", "198.51.100.7"],
            default_gateway=("172.17.0.1", "eth0"),
        )
        self.assertEqual(removed, ["203.0.113.10", "198.51.100.7"])
        self.assertEqual(
            runner.inner_commands,
            [
                ["ip", "route", "del", "203.0.113.10/32", "via", "172.17.0.1", "dev", "eth0"],
                ["ip", "route", "del", "198.51.100.7/32", "via", "172.17.0.1", "dev", "eth0"],
            ],
        )

    def test_reconcile_mixed_scenario(self) -> None:
        existing_links = {
            "awg0",
            "mynet1",  # configured enabled=False -> must be torn down
            "mynet2",  # configured awg2 on amnezia-awg -> safety skip + teardown
            "mynet5",  # orphan not in interfaces -> must be torn down
        }

        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "-o", "link", "show"]:
                lines = [
                    f"{i}: {name}: <POINTOPOINT,NOARP,UP> mtu 1280"
                    for i, name in enumerate(sorted(existing_links), start=1)
                ]
                return CommandResult(0, "\n".join(lines) + "\n", "")
            if len(inner) == 5 and inner[:4] == ["ip", "link", "show", "dev"]:
                name = inner[4]
                if name in existing_links:
                    return CommandResult(0, f"9: {name}: <UP>\n", "")
                return CommandResult(1, "", f'Device "{name}" does not exist.')
            if len(inner) == 7 and inner[:4] == ["ip", "link", "add", "dev"]:
                existing_links.add(inner[4])
                return CommandResult(0, "", "")
            if len(inner) == 5 and inner[:4] == ["ip", "link", "delete", "dev"]:
                existing_links.discard(inner[4])
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        manager = TunnelManager(
            AmneziaDockerClient(runner),
            resolver=lambda host: "198.51.100.10" if host == "ok.example.com" else host,
        )

        interfaces = [
            _make_iface_cfg(
                iface_id="if_ok",
                linux_iface="mynet0",
                enabled=True,
                protocol="awg1",
                address="10.9.0.2/32",
                endpoint_host="ok.example.com",
            ),
            _make_iface_cfg(
                iface_id="if_off",
                linux_iface="mynet1",
                enabled=False,
                protocol="awg1",
                address="10.9.1.2/32",
                endpoint_host="198.51.100.11",
            ),
            _make_iface_cfg(
                iface_id="if_awg2_bad",
                linux_iface="mynet2",
                enabled=True,
                protocol="awg2",
                address="10.9.2.2/32",
                endpoint_host="198.51.100.12",
                awg_params={"s3": 10, "s4": 12},
            ),
            _make_iface_cfg(
                iface_id="if_subnet_bad",
                linux_iface="mynet3",
                enabled=True,
                protocol="awg1",
                address="10.8.1.5/32",
                endpoint_host="198.51.100.13",
            ),
        ]
        amnezia = {"container_name": "amnezia-awg", "subnet": "10.8.1.0/24"}

        result = manager.reconcile(
            "amnezia-awg",
            interfaces,
            amnezia,
            default_gateway=("172.17.0.1", "eth0"),
            previous_endpoint_ips=("198.51.100.10", "203.0.113.99"),
        )

        self.assertIsInstance(result, TunnelReconcileResult)
        self.assertEqual(result.active_ifaces, ("mynet0",))
        self.assertEqual(result.endpoint_ips, {"if_ok": "198.51.100.10"})
        self.assertEqual(set(result.skipped_interfaces.keys()), {"if_awg2_bad", "if_subnet_bad"})
        self.assertIn("amnezia-awg", result.skipped_interfaces["if_awg2_bad"])
        self.assertIn("amnezia.subnet", result.skipped_interfaces["if_subnet_bad"])
        self.assertEqual(result.removed_ifaces, ("mynet1", "mynet2", "mynet5"))

        inner_cmds = runner.inner_commands
        # Stale endpoint route removed, active endpoint route NOT deleted
        self.assertIn(
            ["ip", "route", "del", "203.0.113.99/32", "via", "172.17.0.1", "dev", "eth0"],
            inner_cmds,
        )
        self.assertNotIn(
            ["ip", "route", "del", "198.51.100.10/32", "via", "172.17.0.1", "dev", "eth0"],
            inner_cmds,
        )
        # awg0 must NEVER be touched by teardown
        for cmd in inner_cmds:
            self.assertNotIn("awg0", cmd)

    def test_reconcile_handles_bring_up_error_and_cleans_half_created_interface(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "-o", "link", "show"]:
                return CommandResult(0, "1: awg0: <UP> mtu 1420\n", "")
            if len(inner) == 5 and inner[:4] == ["ip", "link", "show", "dev"]:
                return CommandResult(1, "", "does not exist")
            if inner == ["awg", "setconf", "mynet0", "/tmp/mynet_mynet0.conf"]:
                return CommandResult(1, "", "invalid key")
            return CommandResult(0, "", "")

        def resolver(host: str) -> str:
            if host == "broken.example.invalid":
                raise MyNetError("DNS lookup failed", code="ENDPOINT_RESOLVE_FAILED")
            return host

        runner = RecordingRunner(handler)
        manager = TunnelManager(AmneziaDockerClient(runner), resolver=resolver)

        interfaces = [
            _make_iface_cfg(
                iface_id="if_setconf_fail",
                linux_iface="mynet0",
                address="10.9.0.2/32",
                endpoint_host="203.0.113.10",
            ),
            _make_iface_cfg(
                iface_id="if_dns_fail",
                linux_iface="mynet1",
                address="10.9.1.2/32",
                endpoint_host="broken.example.invalid",
            ),
            _make_iface_cfg(
                iface_id="if_good",
                linux_iface="mynet2",
                address="10.9.2.2/32",
                endpoint_host="203.0.113.20",
            ),
        ]
        result = manager.reconcile(
            "amnezia-awg2",
            interfaces,
            {"container_name": "amnezia-awg2", "subnet": "10.8.1.0/24"},
            default_gateway=("172.17.0.1", "eth0"),
        )

        self.assertEqual(result.active_ifaces, ("mynet2",))
        self.assertEqual(result.endpoint_ips, {"if_good": "203.0.113.20"})
        self.assertIn("if_setconf_fail", result.skipped_interfaces)
        self.assertIn("if_dns_fail", result.skipped_interfaces)

        # Half-created mynet0 must have been cleaned up by teardown_interface
        self.assertIn(["ip", "link", "delete", "dev", "mynet0"], runner.inner_commands)
        # DNS-failed mynet1 never created a link, so no teardown needed
        self.assertNotIn(["ip", "link", "delete", "dev", "mynet1"], runner.inner_commands)

    def test_reconcile_warns_on_duplicate_upstream_ip(self) -> None:
        runner = RecordingRunner()
        manager = TunnelManager(AmneziaDockerClient(runner))

        interfaces = [
            _make_iface_cfg(
                iface_id="if_1",
                linux_iface="mynet0",
                address="10.9.0.2/32",
                endpoint_host="203.0.113.10",
            ),
            _make_iface_cfg(
                iface_id="if_2",
                linux_iface="mynet1",
                address="10.9.0.2/32",
                endpoint_host="203.0.113.11",
            ),
        ]
        result = manager.reconcile(
            "amnezia-awg2",
            interfaces,
            {"container_name": "amnezia-awg2", "subnet": "10.8.1.0/24"},
            default_gateway=("172.17.0.1", "eth0"),
        )

        self.assertEqual(result.active_ifaces, ("mynet0", "mynet1"))
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("10.9.0.2", result.warnings[0])

    def test_teardown_all_removes_links_and_orphan_sockets_without_touching_awg0(self) -> None:
        def handler(cmd: list[str], stdin: str | None) -> CommandResult:
            inner = RecordingRunner._extract_inner(cmd)
            if inner == ["ip", "-o", "link", "show"]:
                stdout = "\n".join(
                    [
                        "1: lo: <LOOPBACK,UP> mtu 65536",
                        "2: eth0@if9: <UP> mtu 1500",
                        "3: awg0: <UP> mtu 1420",
                        "4: wg0: <UP> mtu 1420",
                        "5: mynet2: <UP> mtu 1280",
                        "6: mynet0: <UP> mtu 1280",
                    ]
                )
                return CommandResult(0, stdout, "")
            if len(inner) == 3 and inner[:2] == ["sh", "-c"] and "/var/run/amneziawg/mynet*.sock" in inner[2]:
                stdout = "\n".join(
                    [
                        "/var/run/amneziawg/mynet0.sock",
                        "/var/run/amneziawg/mynet7.sock",
                        "/var/run/wireguard/mynet4.sock",
                        "/var/run/amneziawg/awg0.sock",
                        "/var/run/amneziawg/mynet99.sock",
                    ]
                )
                return CommandResult(0, stdout, "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        manager = TunnelManager(AmneziaDockerClient(runner))

        removed = manager.teardown_all(
            "amnezia-awg2",
            endpoint_ips=("203.0.113.10", "198.51.100.20"),
            default_gateway=("172.17.0.1", "eth0"),
        )

        self.assertEqual(removed, ["mynet0", "mynet2", "mynet4", "mynet7"])
        inner_cmds = runner.inner_commands
        for iface in ("mynet0", "mynet2", "mynet4", "mynet7"):
            self.assertIn(["ip", "link", "set", "dev", iface, "down"], inner_cmds)
            self.assertIn(["ip", "link", "delete", "dev", iface], inner_cmds)
            self.assertIn(
                ["rm", "-f", f"/var/run/amneziawg/{iface}.sock", f"/var/run/wireguard/{iface}.sock"],
                inner_cmds,
            )

        self.assertIn(
            ["ip", "route", "del", "203.0.113.10/32", "via", "172.17.0.1", "dev", "eth0"],
            inner_cmds,
        )
        self.assertIn(
            ["ip", "route", "del", "198.51.100.20/32", "via", "172.17.0.1", "dev", "eth0"],
            inner_cmds,
        )

        # Ensure awg0 and wg0 are never passed to any teardown command
        for cmd in inner_cmds:
            self.assertNotIn("awg0", cmd)
            self.assertNotIn("wg0", cmd)


if __name__ == "__main__":
    unittest.main()
