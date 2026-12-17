"""Unit tests for `render_dnsmasq_config` and `DnsManager`."""

from __future__ import annotations

from collections.abc import Sequence
import unittest

from mynet.constants import (
    DEFAULT_DNS_LISTEN_PORT,
    DNSMASQ_CONF_PATH,
    DNSMASQ_PID_PATH,
    DOH_CANARY_DOMAINS,
    TRAFFIC_LOG_DNS_LOG_PATH,
    MyNetError,
)
from mynet.dns_manager import DnsManager, DnsRuntimeStatus, render_dnsmasq_config
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult


class RecordingRunner:
    """Mock command runner supporting optional `input_text` and predicate-based responses."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[tuple[tuple[str, ...], float, str | None]] = []

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        key = tuple(str(part) for part in cmd)
        self.calls.append((key, timeout, input_text))
        return self._handler(key, input_text)


class TestRenderDnsmasqConfig(unittest.TestCase):
    """Tests for pure `render_dnsmasq_config` directives, syntax, and chunking."""

    def test_basic_directives_canaries_and_multi_set_comma_syntax(self) -> None:
        dns_cfg = {
            "enabled": True,
            "upstream_servers": ["1.1.1.1", "9.9.9.9", "1.1.1.1"],
            "listen_port": 5353,
            "block_doh_canaries": True,
        }
        ipsets = [
            {
                "id": "static_set",
                "mode": "static",
                "urls": [],
                "manual_entries": ["1.2.3.4"],
            },
            {
                "id": "set_b",
                "mode": "dynamic",
                "domain_group_ids": ["dg_shared", "dg_b"],
                "dynamic_ttl": 3600,
            },
            {
                "id": "set_a",
                "mode": "dynamic",
                "domain_group_ids": ["dg_shared", "dg_a"],
                "dynamic_ttl": 86400,
            },
        ]
        domains_by_group = {
            "dg_shared": ["youtube.com", "googlevideo.com"],
            "dg_a": ["openai.com"],
            "dg_b": ["discord.com"],
        }

        config_text, bound_count, dyn_count = render_dnsmasq_config(
            dns_cfg,
            listen_ips=["10.8.1.1", "not-an-ip", "10.8.1.1"],
            ipsets=ipsets,
            domains_by_group=domains_by_group,
        )

        self.assertEqual(bound_count, 4)
        self.assertEqual(dyn_count, 2)

        lines = config_text.splitlines()
        self.assertIn("port=5353", lines)
        self.assertIn("listen-address=127.0.0.1", lines)
        self.assertIn("listen-address=10.8.1.1", lines)
        self.assertEqual(lines.count("listen-address=10.8.1.1"), 1)
        self.assertIn("bind-dynamic", lines)
        self.assertNotIn("bind-interfaces", lines)
        self.assertIn("no-resolv", lines)
        self.assertIn("no-hosts", lines)
        self.assertIn("cache-size=4096", lines)
        self.assertIn("server=1.1.1.1", lines)
        self.assertIn("server=9.9.9.9", lines)
        self.assertEqual(lines.count("server=1.1.1.1"), 1)

        for canary in DOH_CANARY_DOMAINS:
            self.assertIn(f"address=/{canary}/", lines)

        # Shared domains must map to comma-separated sorted set names (NOT slash-separated)
        self.assertIn("ipset=/googlevideo.com/youtube.com/mynet_set_a,mynet_set_b", lines)
        self.assertIn("ipset=/openai.com/mynet_set_a", lines)
        self.assertIn("ipset=/discord.com/mynet_set_b", lines)
        self.assertNotIn("mynet_static_set", config_text)

    def test_block_doh_canaries_disabled(self) -> None:
        config_text, bound_count, dyn_count = render_dnsmasq_config(
            {
                "enabled": True,
                "upstream_servers": ["8.8.8.8"],
                "listen_port": 5454,
                "block_doh_canaries": False,
            },
            listen_ips=["127.0.0.1"],
            ipsets=[],
            domains_by_group={},
        )
        self.assertEqual(bound_count, 0)
        self.assertEqual(dyn_count, 0)
        self.assertIn("port=5454", config_text)
        self.assertIn("server=8.8.8.8", config_text)
        for canary in DOH_CANARY_DOMAINS:
            self.assertNotIn(f"address=/{canary}/", config_text)

    def test_chunks_more_than_20_domains_per_ipset_line(self) -> None:
        domains = [f"d{i:02d}.example.com" for i in range(45)]
        config_text, bound_count, dyn_count = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            listen_ips=["127.0.0.1", "10.8.1.1"],
            ipsets=[{"id": "big_dyn", "mode": "dynamic", "domain_group_ids": ["dg_big"]}],
            domains_by_group={"dg_big": domains},
        )
        self.assertEqual(bound_count, 45)
        self.assertEqual(dyn_count, 1)

        ipset_lines = [line for line in config_text.splitlines() if line.startswith("ipset=/")]
        self.assertEqual(len(ipset_lines), 3)

        reconstructed: list[str] = []
        for line in ipset_lines:
            self.assertTrue(line.endswith("/mynet_big_dyn"))
            middle = line[len("ipset=/") : -len("/mynet_big_dyn")]
            parts = middle.split("/")
            self.assertLessEqual(len(parts), 20)
            reconstructed.extend(parts)

        self.assertEqual(reconstructed, sorted(domains))

    def test_listen_interfaces_uses_bind_dynamic_without_gateway_ip(self) -> None:
        config_text, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            listen_interfaces=["awg0"],
            ipsets=[],
            domains_by_group={},
        )
        lines = config_text.splitlines()
        self.assertIn("listen-address=127.0.0.1", lines)
        self.assertIn("interface=awg0", lines)
        self.assertIn("bind-dynamic", lines)
        self.assertNotIn("bind-interfaces", lines)
        listen_addr_lines = [line for line in lines if line.startswith("listen-address=")]
        self.assertEqual(listen_addr_lines, ["listen-address=127.0.0.1"])

    def test_listen_interfaces_deduplicates_and_filters_invalid_names(self) -> None:
        config_text, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            listen_interfaces=[
                "awg0",
                " awg0 ",
                "wg0",
                "",
                "   ",
                "bad iface",
                "awg0\nport=53",
                "mynet0",
                "mynet12",
                "eth0;rm -rf /",
            ],
            ipsets=[],
            domains_by_group={},
        )
        lines = config_text.splitlines()
        iface_lines = [line for line in lines if line.startswith("interface=")]
        self.assertEqual(iface_lines, ["interface=awg0", "interface=wg0"])
        self.assertIn("bind-dynamic", lines)
        self.assertNotIn("bind-interfaces", lines)

    def test_log_queries_disabled_by_default_and_when_false(self) -> None:
        cfg_default, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            ipsets=[],
            domains_by_group={},
        )
        self.assertNotIn("log-queries", cfg_default)
        self.assertNotIn("log-facility=", cfg_default)

        cfg_false, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            ipsets=[],
            domains_by_group={},
            log_queries=False,
            log_facility_path=TRAFFIC_LOG_DNS_LOG_PATH,
        )
        self.assertNotIn("log-queries", cfg_false)
        self.assertNotIn("log-facility=", cfg_false)

    def test_log_queries_enabled_writes_directives(self) -> None:
        cfg_with_path, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            ipsets=[],
            domains_by_group={},
            log_queries=True,
            log_facility_path=TRAFFIC_LOG_DNS_LOG_PATH,
        )
        lines = cfg_with_path.splitlines()
        self.assertIn("log-queries", lines)
        self.assertIn(f"log-facility={TRAFFIC_LOG_DNS_LOG_PATH}", lines)

        cfg_no_path, _, _ = render_dnsmasq_config(
            {"enabled": True, "upstream_servers": ["1.1.1.1"], "listen_port": 5353},
            ipsets=[],
            domains_by_group={},
            log_queries=True,
            log_facility_path=None,
        )
        lines_no_path = cfg_no_path.splitlines()
        self.assertIn("log-queries", lines_no_path)
        self.assertFalse(any(line.startswith("log-facility=") for line in lines_no_path))

    def test_disabled_domain_group_excluded_while_shared_domain_kept(self) -> None:
        dns_cfg = {
            "enabled": True,
            "upstream_servers": ["1.1.1.1"],
            "listen_port": 5353,
        }
        domain_groups = [
            {"id": "dg1", "enabled": False},
            {"id": "dg2", "enabled": True},
        ]
        ipsets = [
            {
                "id": "dyn_mixed",
                "mode": "dynamic",
                "enabled": True,
                "domain_group_ids": ["dg1", "dg2"],
            }
        ]
        domains_by_group = {
            "dg1": ["only-disabled.example", "shared.example"],
            "dg2": ["shared.example", "active.example"],
        }

        config_text, bound_count, dyn_count = render_dnsmasq_config(
            dns_cfg,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
        )

        self.assertEqual(bound_count, 2)
        self.assertEqual(dyn_count, 1)
        lines = config_text.splitlines()
        self.assertIn("server=1.1.1.1", lines)
        self.assertIn("ipset=/active.example/shared.example/mynet_dyn_mixed", lines)
        self.assertNotIn("only-disabled.example", config_text)

    def test_disabled_dynamic_ipset_excluded_from_config_and_counter(self) -> None:
        dns_cfg = {
            "enabled": True,
            "upstream_servers": ["1.1.1.1"],
            "listen_port": 5353,
        }
        domain_groups = [{"id": "dg_on", "enabled": True}]
        ipsets = [
            {
                "id": "set_off",
                "mode": "dynamic",
                "enabled": False,
                "domain_group_ids": ["dg_on"],
            },
            {
                "id": "set_on",
                "mode": "dynamic",
                "enabled": True,
                "domain_group_ids": ["dg_on"],
            },
        ]
        domains_by_group = {"dg_on": ["youtube.com"]}

        # With domain_groups (cascade mode)
        cfg_cascade, bound_cascade, dyn_cascade = render_dnsmasq_config(
            dns_cfg,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
        )
        self.assertEqual(bound_cascade, 1)
        self.assertEqual(dyn_cascade, 1)
        self.assertIn("ipset=/youtube.com/mynet_set_on", cfg_cascade.splitlines())
        self.assertNotIn("mynet_set_off", cfg_cascade)

        # Without domain_groups (backward-compatible mode)
        cfg_compat, bound_compat, dyn_compat = render_dnsmasq_config(
            dns_cfg,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
        )
        self.assertEqual(bound_compat, 1)
        self.assertEqual(dyn_compat, 1)
        self.assertIn("ipset=/youtube.com/mynet_set_on", cfg_compat.splitlines())
        self.assertNotIn("mynet_set_off", cfg_compat)

    def test_cascade_paused_dynamic_ipset_excluded_when_all_groups_disabled(self) -> None:
        dns_cfg = {
            "enabled": True,
            "upstream_servers": ["1.1.1.1"],
            "listen_port": 5353,
        }
        domain_groups = [
            {"id": "dg_off_1", "enabled": False},
            {"id": "dg_off_2", "enabled": False},
            {"id": "dg_on", "enabled": True},
        ]
        ipsets = [
            {
                "id": "set_paused",
                "mode": "dynamic",
                "enabled": True,
                "domain_group_ids": ["dg_off_1", "dg_off_2"],
            },
            {
                "id": "set_active",
                "mode": "dynamic",
                "enabled": True,
                "domain_group_ids": ["dg_on"],
            },
        ]
        domains_by_group = {
            "dg_off_1": ["paused1.example"],
            "dg_off_2": ["paused2.example"],
            "dg_on": ["active.example"],
        }

        config_text, bound_count, dyn_count = render_dnsmasq_config(
            dns_cfg,
            ipsets=ipsets,
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
        )
        self.assertEqual(bound_count, 1)
        self.assertEqual(dyn_count, 1)
        self.assertIn("ipset=/active.example/mynet_set_active", config_text.splitlines())
        self.assertNotIn("mynet_set_paused", config_text)
        self.assertNotIn("paused1.example", config_text)
        self.assertNotIn("paused2.example", config_text)

        # When only the cascade-paused ipset exists, no ipset directives are emitted
        cfg_only_paused, bound_zero, dyn_zero = render_dnsmasq_config(
            dns_cfg,
            ipsets=[ipsets[0]],
            domains_by_group=domains_by_group,
            domain_groups=domain_groups,
        )
        self.assertEqual(bound_zero, 0)
        self.assertEqual(dyn_zero, 0)
        self.assertIn("server=1.1.1.1", cfg_only_paused.splitlines())
        self.assertNotIn("ipset=/", cfg_only_paused)


class TestDnsManager(unittest.TestCase):
    """Tests for `DnsManager.apply_dns`, `stop_dns`, and `get_status`."""

    def _base_settings(self, *, enabled: bool) -> dict:
        return {
            "amnezia": {
                "container_name": "amnezia-awg2",
                "gateway_ip": "10.8.1.1",
                "interface": "awg0",
            },
            "dns": {
                "enabled": enabled,
                "upstream_servers": ["1.1.1.1", "8.8.8.8"],
                "listen_port": 5353,
                "block_doh_canaries": True,
            },
            "domain_groups": [
                {
                    "id": "dg_yt",
                    "enabled": True,
                }
            ],
            "ipsets": [
                {
                    "id": "yt_dyn",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_yt"],
                    "dynamic_ttl": 86400,
                }
            ],
        }

    def test_apply_dns_enabled_installs_writes_config_starts_as_root_and_checks_pid(self) -> None:
        written_configs: list[str] = []

        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if cmd[:4] == ("docker", "exec", "-i", "amnezia-awg2") and f"cat > {DNSMASQ_CONF_PATH}" in cmd[-1]:
                assert input_text is not None
                written_configs.append(input_text)
                return CommandResult(0, "", "")
            if cmd == (
                "docker",
                "exec",
                "amnezia-awg2",
                "dnsmasq",
                f"--conf-file={DNSMASQ_CONF_PATH}",
                f"--pid-file={DNSMASQ_PID_PATH}",
                "--user=root",
            ):
                return CommandResult(0, "", "")
            if "echo \"$pid\"" in cmd[-1]:
                return CommandResult(0, "4321\n", "")
            # stop_dns shell cleanup
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        docker = AmneziaDockerClient(runner=runner)
        mgr = DnsManager(docker)

        status = mgr.apply_dns(
            "amnezia-awg2",
            self._base_settings(enabled=True),
            {"dg_yt": ["youtube.com", "googlevideo.com"]},
        )

        self.assertIsInstance(status, DnsRuntimeStatus)
        self.assertTrue(status.enabled)
        self.assertTrue(status.running)
        self.assertEqual(status.pid, 4321)
        self.assertEqual(status.listen_port, DEFAULT_DNS_LISTEN_PORT)
        self.assertEqual(status.bound_domains_count, 2)
        self.assertEqual(status.dynamic_ipsets_count, 1)
        self.assertIsNone(status.last_error)

        self.assertEqual(len(written_configs), 1)
        written_lines = written_configs[0].splitlines()
        self.assertIn("listen-address=127.0.0.1", written_lines)
        self.assertIn("interface=awg0", written_lines)
        self.assertIn("bind-dynamic", written_lines)
        self.assertNotIn("bind-interfaces", written_lines)
        self.assertNotIn("listen-address=10.8.1.1", written_lines)
        self.assertIn("ipset=/googlevideo.com/youtube.com/mynet_yt_dyn", written_lines)

        # Verify `--user=root` was passed to dnsmasq
        dnsmasq_cmds = [c[0] for c in runner.calls if "dnsmasq" in c[0] and "--user=root" in c[0]]
        self.assertEqual(len(dnsmasq_cmds), 1)

    def test_apply_dns_does_not_hardcode_gateway_ip_and_binds_dynamic_interface(self) -> None:
        written_configs: list[str] = []

        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if cmd[:4] == ("docker", "exec", "-i", "amnezia-awg2") and f"cat > {DNSMASQ_CONF_PATH}" in cmd[-1]:
                assert input_text is not None
                written_configs.append(input_text)
                return CommandResult(0, "", "")
            if len(cmd) >= 4 and cmd[3] == "dnsmasq":
                return CommandResult(0, "", "")
            if "echo \"$pid\"" in cmd[-1]:
                return CommandResult(0, "5555\n", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        settings = self._base_settings(enabled=True)
        settings["amnezia"] = {
            "container_name": "amnezia-awg2",
            "interface": "awg0",
            "gateway_ip": "10.8.5.0",
        }

        status = mgr.apply_dns("amnezia-awg2", settings, {"dg_yt": ["youtube.com"]})
        self.assertTrue(status.running)
        self.assertEqual(status.pid, 5555)
        self.assertEqual(len(written_configs), 1)

        written_lines = written_configs[0].splitlines()
        self.assertIn("interface=awg0", written_lines)
        self.assertIn("listen-address=127.0.0.1", written_lines)
        self.assertIn("bind-dynamic", written_lines)
        self.assertNotIn("bind-interfaces", written_lines)
        self.assertNotIn("listen-address=10.8.5.0", written_lines)

    def test_apply_dns_falls_back_to_default_interface_when_invalid(self) -> None:
        written_configs: list[str] = []

        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if cmd[:4] == ("docker", "exec", "-i", "amnezia-awg2") and f"cat > {DNSMASQ_CONF_PATH}" in cmd[-1]:
                assert input_text is not None
                written_configs.append(input_text)
                return CommandResult(0, "", "")
            if len(cmd) >= 4 and cmd[3] == "dnsmasq":
                return CommandResult(0, "", "")
            if "echo \"$pid\"" in cmd[-1]:
                return CommandResult(0, "5556\n", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        settings = self._base_settings(enabled=True)
        settings["amnezia"]["interface"] = "mynet0"

        mgr.apply_dns("amnezia-awg2", settings, {"dg_yt": ["youtube.com"]})
        self.assertEqual(len(written_configs), 1)
        written_lines = written_configs[0].splitlines()
        self.assertIn("interface=awg0", written_lines)
        self.assertNotIn("interface=mynet0", written_lines)

    def test_apply_dns_disabled_stops_and_cleans_files(self) -> None:
        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))

        status = mgr.apply_dns(
            "amnezia-awg2",
            self._base_settings(enabled=False),
            {"dg_yt": ["youtube.com"]},
        )
        self.assertFalse(status.enabled)
        self.assertFalse(status.running)
        self.assertIsNone(status.pid)
        self.assertEqual(status.bound_domains_count, 1)
        self.assertEqual(status.dynamic_ipsets_count, 1)
        self.assertIsNone(status.last_error)

        # Must only invoke stop/cleanup, never install or start dnsmasq
        self.assertEqual(len(runner.calls), 1)
        stop_shell_cmd = runner.calls[0][0][-1]
        self.assertIn("rm -f", stop_shell_cmd)
        self.assertIn(DNSMASQ_PID_PATH, stop_shell_cmd)
        self.assertIn(DNSMASQ_CONF_PATH, stop_shell_cmd)
        self.assertIn(TRAFFIC_LOG_DNS_LOG_PATH, stop_shell_cmd)

    def test_apply_dns_traffic_log_enables_log_queries_and_stop_cleans_log_file(self) -> None:
        written_configs: list[str] = []

        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if cmd[:4] == ("docker", "exec", "-i", "amnezia-awg2") and f"cat > {DNSMASQ_CONF_PATH}" in cmd[-1]:
                assert input_text is not None
                written_configs.append(input_text)
                return CommandResult(0, "", "")
            if len(cmd) >= 4 and cmd[3] == "dnsmasq":
                return CommandResult(0, "", "")
            if 'echo "$pid"' in cmd[-1]:
                return CommandResult(0, "7777\n", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        self.assertEqual(mgr.dns_log_path, TRAFFIC_LOG_DNS_LOG_PATH)

        # 1. dns.enabled=True + traffic_log.enabled=True -> log-queries + log-facility written
        settings_on = self._base_settings(enabled=True)
        settings_on["traffic_log"] = {"enabled": True, "sni_enabled": True}
        status_on = mgr.apply_dns("amnezia-awg2", settings_on, {"dg_yt": ["youtube.com"]})
        self.assertTrue(status_on.running)
        self.assertEqual(len(written_configs), 1)
        lines_on = written_configs[0].splitlines()
        self.assertIn("log-queries", lines_on)
        self.assertIn(f"log-facility={TRAFFIC_LOG_DNS_LOG_PATH}", lines_on)

        # 2. dns.enabled=True + traffic_log.enabled=False -> log-queries omitted, old log cleaned by stop_dns
        runner.calls.clear()
        settings_off = self._base_settings(enabled=True)
        settings_off["traffic_log"] = {"enabled": False, "sni_enabled": True}
        status_off = mgr.apply_dns("amnezia-awg2", settings_off, {"dg_yt": ["youtube.com"]})
        self.assertTrue(status_off.running)
        self.assertEqual(len(written_configs), 2)
        lines_off = written_configs[1].splitlines()
        self.assertNotIn("log-queries", lines_off)
        self.assertFalse(any(line.startswith("log-facility=") for line in lines_off))
        stop_calls = [c[0][-1] for c in runner.calls if "rm -f" in c[0][-1]]
        self.assertEqual(len(stop_calls), 1)
        self.assertIn(TRAFFIC_LOG_DNS_LOG_PATH, stop_calls[0])

        # 3. Direct stop_dns with custom dns_log_path removes that log path
        custom_runner = RecordingRunner(handler)
        custom_mgr = DnsManager(
            AmneziaDockerClient(runner=custom_runner),
            dns_log_path="/tmp/custom-dns.log",
        )
        self.assertEqual(custom_mgr.dns_log_path, "/tmp/custom-dns.log")
        custom_mgr.stop_dns("amnezia-awg2")
        self.assertIn("/tmp/custom-dns.log", custom_runner.calls[0][0][-1])

    def test_apply_dns_raises_on_start_failure_and_get_status_reports_last_error(self) -> None:
        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if len(cmd) >= 4 and cmd[3] == "dnsmasq":
                return CommandResult(2, "", "dnsmasq: failed to bind port 5353\n")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        settings = self._base_settings(enabled=True)

        with self.assertRaises(MyNetError) as ctx:
            mgr.apply_dns("amnezia-awg2", settings, {"dg_yt": ["youtube.com"]})
        self.assertEqual(ctx.exception.code, "DNSMASQ_START_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)

        status = mgr.get_status("amnezia-awg2", settings, {"dg_yt": ["youtube.com"]})
        self.assertTrue(status.enabled)
        self.assertFalse(status.running)
        self.assertIsNone(status.pid)
        self.assertIsNotNone(status.last_error)
        self.assertIn("5353", status.last_error or "")

    def test_get_status_running_and_to_dict(self) -> None:
        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            return CommandResult(0, "9876\n", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        status = mgr.get_status(
            "amnezia-awg2",
            self._base_settings(enabled=True),
            {"dg_yt": ["youtube.com"]},
        )
        self.assertTrue(status.running)
        self.assertEqual(status.pid, 9876)
        self.assertEqual(
            status.to_dict(),
            {
                "enabled": True,
                "running": True,
                "pid": 9876,
                "listen_port": 5353,
                "bound_domains_count": 1,
                "dynamic_ipsets_count": 1,
                "last_error": None,
            },
        )

    def test_apply_dns_and_get_status_pass_domain_groups_and_filter_inactive(self) -> None:
        written_configs: list[str] = []

        def handler(cmd: tuple[str, ...], input_text: str | None) -> CommandResult:
            if cmd == ("docker", "exec", "amnezia-awg2", "sh", "-c", "command -v dnsmasq >/dev/null 2>&1"):
                return CommandResult(0, "", "")
            if cmd[:4] == ("docker", "exec", "-i", "amnezia-awg2") and f"cat > {DNSMASQ_CONF_PATH}" in cmd[-1]:
                assert input_text is not None
                written_configs.append(input_text)
                return CommandResult(0, "", "")
            if len(cmd) >= 4 and cmd[3] == "dnsmasq":
                return CommandResult(0, "", "")
            if 'echo "$pid"' in cmd[-1]:
                return CommandResult(0, "6543\n", "")
            return CommandResult(0, "", "")

        runner = RecordingRunner(handler)
        mgr = DnsManager(AmneziaDockerClient(runner=runner))
        settings = {
            "amnezia": {
                "container_name": "amnezia-awg2",
                "gateway_ip": "10.8.1.1",
                "interface": "awg0",
            },
            "dns": {
                "enabled": True,
                "upstream_servers": ["1.1.1.1"],
                "listen_port": 5353,
                "block_doh_canaries": True,
            },
            "domain_groups": [
                {"id": "dg_on", "enabled": True},
                {"id": "dg_off", "enabled": False},
                {"id": "dg_paused", "enabled": False},
            ],
            "ipsets": [
                {
                    "id": "set_active",
                    "mode": "dynamic",
                    "enabled": True,
                    "domain_group_ids": ["dg_on", "dg_off"],
                },
                {
                    "id": "set_manual_off",
                    "mode": "dynamic",
                    "enabled": False,
                    "domain_group_ids": ["dg_on"],
                },
                {
                    "id": "set_cascade_paused",
                    "mode": "dynamic",
                    "enabled": True,
                    "domain_group_ids": ["dg_paused"],
                },
                {
                    "id": "set_static",
                    "mode": "static",
                    "enabled": True,
                },
            ],
        }
        domains_by_group = {
            "dg_on": ["youtube.com", "shared.example"],
            "dg_off": ["shared.example", "disabled-only.example"],
            "dg_paused": ["paused.example"],
        }

        apply_status = mgr.apply_dns("amnezia-awg2", settings, domains_by_group)
        self.assertTrue(apply_status.running)
        self.assertEqual(apply_status.pid, 6543)
        self.assertEqual(apply_status.bound_domains_count, 2)
        self.assertEqual(apply_status.dynamic_ipsets_count, 1)

        self.assertEqual(len(written_configs), 1)
        written = written_configs[0]
        self.assertIn("ipset=/shared.example/youtube.com/mynet_set_active", written.splitlines())
        self.assertNotIn("disabled-only.example", written)
        self.assertNotIn("paused.example", written)
        self.assertNotIn("mynet_set_manual_off", written)
        self.assertNotIn("mynet_set_cascade_paused", written)
        self.assertNotIn("mynet_set_static", written)

        live_status = mgr.get_status("amnezia-awg2", settings, domains_by_group)
        self.assertTrue(live_status.running)
        self.assertEqual(live_status.bound_domains_count, 2)
        self.assertEqual(live_status.dynamic_ipsets_count, 1)


if __name__ == "__main__":
    unittest.main()
