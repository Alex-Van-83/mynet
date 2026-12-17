"""Unit tests for Docker/Amnezia auto-discovery and client synchronization."""

from __future__ import annotations

from collections.abc import Sequence
import json
import re
import sys
import threading
import unittest

from mynet.constants import (
    CONNMARK_HIGH_MASK,
    CONNMARK_LOW_MASK,
    DEFAULT_DATA_DIR,
    DEFAULT_IPSETS_STATUS_PATH,
    DEFAULT_RUNTIME_STATE_PATH,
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
    IPTABLES_CHAIN_PREFIX,
    IPTABLES_CLASSIFY_CHAIN,
    IPTABLES_FILTER_FORWARD_CHAIN,
    IPTABLES_MANGLE_FORWARD_CHAIN,
    IPTABLES_MANGLE_INPUT_CHAIN,
    IPTABLES_MANGLE_OUTPUT_CHAIN,
    IPTABLES_MANGLE_PREROUTING_CHAIN,
    IPTABLES_NAT_POSTROUTING_CHAIN,
    IPTABLES_NAT_PREROUTING_CHAIN,
    IPTABLES_SNI_CHAIN,
    IPTABLES_STATS_CHAIN,
    MAX_INTERFACES,
    TRAFFIC_LOG_DNS_LOG_MAX_BYTES,
    TRAFFIC_LOG_DNS_LOG_PATH,
    TRAFFIC_LOG_DROP_INTERFACE_ID,
    TRAFFIC_LOG_FLUSH_INTERVAL_SECONDS,
    TRAFFIC_LOG_NFLOG_GROUP,
    TUNNEL_MARK_BASE,
    MyNetError,
)
from mynet.docker_amnezia import (
    AmneziaDockerClient,
    CommandResult,
    default_command_runner,
    make_client_id,
    merge_clients,
    parse_awg_dump_peers,
    parse_clients_table,
    parse_default_route,
    parse_server_conf_peers,
)

PUBKEY_PC = "PcClientPublicKey0123456789abcdefABCDEF0001="
PUBKEY_PHONE = "PhoneClientPubKey0123456789abcdefABCDEF0002="
PUBKEY_UNLISTED = "UnlistedPeerPubKey0123456789abcdefABCDE0003="
PUBKEY_IPV6_ONLY = "IPv6OnlyPeerPubKey0123456789abcdefABCDE0004="
SERVER_PRIVKEY = "ServerPrivateKey0123456789abcdefABCDEF00000="
SERVER_PUBKEY = "ServerPublicKey0123456789abcdefABCDEF000000="


class FakeRunner:
    """Deterministic mock command runner keyed by command tuple or custom handler."""

    def __init__(self, responses: dict[tuple[str, ...], list[CommandResult] | CommandResult]) -> None:
        self._responses = {
            tuple(cmd): (list(val) if isinstance(val, list) else [val])
            for cmd, val in responses.items()
        }
        self.calls: list[tuple[tuple[str, ...], float]] = []

    def __call__(self, cmd: Sequence[str], timeout: float = 15.0) -> CommandResult:
        key = tuple(str(part) for part in cmd)
        self.calls.append((key, timeout))
        queue = self._responses.get(key)
        if not queue:
            return CommandResult(returncode=1, stdout="", stderr=f"unmocked command: {' '.join(key)}")
        if len(queue) > 1:
            return queue.pop(0)
        return queue[0]


class StdinFakeRunner:
    """Mock command runner that records `input_text` alongside command and timeout."""

    def __init__(self, responses: dict[tuple[str, ...], CommandResult]) -> None:
        self._responses = {tuple(cmd): val for cmd, val in responses.items()}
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
        return self._responses.get(
            key,
            CommandResult(returncode=1, stdout="", stderr=f"unmocked command: {' '.join(key)}"),
        )


class TestContainerDiscoveryAndNetwork(unittest.TestCase):
    """Tests for container lookup, command execution, and shared Docker network setup."""

    def test_default_command_runner_executes_stdlib_python(self) -> None:
        res = default_command_runner([sys.executable, "-c", "print('mynet-ok')"], timeout=5.0)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "mynet-ok")
        self.assertEqual(res.stderr, "")

    def test_find_amnezia_container_prefers_awg2_over_awg(self) -> None:
        runner = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(
                    returncode=0,
                    stdout="amnezia-dns\namnezia-awg\namnezia-awg2\nmynet\n",
                    stderr="",
                )
            }
        )
        client = AmneziaDockerClient(runner=runner)
        self.assertEqual(client.find_amnezia_container(), "amnezia-awg2")

    def test_find_amnezia_container_detects_awg_v1_and_prefix_fallback(self) -> None:
        runner_v1 = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(
                    returncode=0,
                    stdout="amnezia-dns\namnezia-awg\n",
                    stderr="",
                )
            }
        )
        self.assertEqual(AmneziaDockerClient(runner=runner_v1).find_amnezia_container(), "amnezia-awg")

        runner_prefix = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(
                    returncode=0,
                    stdout="amnezia-dns\namnezia-xray\namnezia-awg-custom\n",
                    stderr="",
                )
            }
        )
        self.assertEqual(
            AmneziaDockerClient(runner=runner_prefix).find_amnezia_container(),
            "amnezia-awg-custom",
        )

    def test_find_amnezia_container_raises_503_when_missing(self) -> None:
        runner = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(
                    returncode=0,
                    stdout="amnezia-dns\nmynet\n",
                    stderr="",
                )
            }
        )
        client = AmneziaDockerClient(runner=runner)
        with self.assertRaises(MyNetError) as ctx:
            client.find_amnezia_container()
        self.assertEqual(ctx.exception.code, "AMNEZIA_CONTAINER_NOT_FOUND")
        self.assertEqual(ctx.exception.http_status, 503)

    def test_exec_in_container_check_behavior(self) -> None:
        runner = FakeRunner(
            {
                ("docker", "exec", "amnezia-awg2", "ipset", "--version"): CommandResult(
                    returncode=127,
                    stdout="",
                    stderr="ipset: not found\n",
                )
            }
        )
        client = AmneziaDockerClient(runner=runner)

        res = client.exec_in_container("amnezia-awg2", ["ipset", "--version"], check=False)
        self.assertEqual(res.returncode, 127)

        with self.assertRaises(MyNetError) as ctx:
            client.exec_in_container("amnezia-awg2", ["ipset", "--version"], check=True)
        self.assertEqual(ctx.exception.code, "DOCKER_EXEC_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertEqual(ctx.exception.details["container"], "amnezia-awg2")

    def test_ensure_shared_network_connects_mynet_and_handles_host_mode(self) -> None:
        amnezia_inspect = json.dumps(
            [
                {
                    "State": {"Running": True, "Status": "running"},
                    "NetworkSettings": {
                        "Networks": {
                            "bridge": {
                                "IPAddress": "172.17.0.2",
                                "Gateway": "172.17.0.1",
                            },
                            "amnezia-dns-net": {
                                "IPAddress": "172.29.172.2",
                                "Gateway": "172.29.172.1",
                            },
                        }
                    },
                }
            ]
        )
        mynet_before = json.dumps(
            [
                {
                    "State": {"Running": True, "Status": "running"},
                    "NetworkSettings": {
                        "Networks": {
                            "bridge": {
                                "IPAddress": "172.17.0.5",
                                "Gateway": "172.17.0.1",
                            }
                        }
                    },
                }
            ]
        )
        mynet_after = json.dumps(
            [
                {
                    "State": {"Running": True, "Status": "running"},
                    "NetworkSettings": {
                        "Networks": {
                            "bridge": {
                                "IPAddress": "172.17.0.5",
                                "Gateway": "172.17.0.1",
                            },
                            "amnezia-dns-net": {
                                "IPAddress": "172.29.172.10",
                                "Gateway": "172.29.172.1",
                            },
                        }
                    },
                }
            ]
        )

        runner = FakeRunner(
            {
                ("docker", "inspect", "amnezia-awg2"): CommandResult(0, amnezia_inspect, ""),
                ("docker", "inspect", "mynet"): [
                    CommandResult(0, mynet_before, ""),
                    CommandResult(0, mynet_after, ""),
                ],
                ("docker", "network", "connect", "amnezia-dns-net", "mynet"): CommandResult(0, "", ""),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        net_info = client.ensure_shared_network("amnezia-awg2", self_container="mynet")
        self.assertEqual(
            net_info,
            {
                "network_name": "amnezia-dns-net",
                "amnezia_docker_ip": "172.29.172.2",
                "docker_gateway": "172.29.172.1",
                "mynet_docker_ip": "172.29.172.10",
            },
        )
        self.assertIn(
            (("docker", "network", "connect", "amnezia-dns-net", "mynet"), 15.0),
            runner.calls,
        )

        # Second call when already attached should NOT invoke `docker network connect` again.
        runner_already = FakeRunner(
            {
                ("docker", "inspect", "amnezia-awg2"): CommandResult(0, amnezia_inspect, ""),
                ("docker", "inspect", "mynet"): CommandResult(0, mynet_after, ""),
            }
        )
        net_already = AmneziaDockerClient(runner=runner_already).ensure_shared_network("amnezia-awg2")
        self.assertEqual(net_already["mynet_docker_ip"], "172.29.172.10")
        self.assertNotIn(
            ("docker", "network", "connect", "amnezia-dns-net", "mynet"),
            [c[0] for c in runner_already.calls],
        )

        # Host-mode execution where `mynet` container does not exist.
        runner_host = FakeRunner(
            {
                ("docker", "inspect", "amnezia-awg2"): CommandResult(0, amnezia_inspect, ""),
                ("docker", "inspect", "mynet"): CommandResult(1, "", "Error: No such object: mynet"),
            }
        )
        net_host = AmneziaDockerClient(runner=runner_host).ensure_shared_network("amnezia-awg2")
        self.assertEqual(
            net_host,
            {
                "network_name": "amnezia-dns-net",
                "amnezia_docker_ip": "172.29.172.2",
                "docker_gateway": "172.29.172.1",
                "mynet_docker_ip": None,
            },
        )


class TestAmneziaParamsDiscovery(unittest.TestCase):
    """Tests for interface filtering, IP/subnet parsing, and DNS auto-discovery."""

    def test_discover_params_ignores_mynet_interfaces_and_detects_amnezia_dns(self) -> None:
        dns_inspect = json.dumps(
            [
                {
                    "State": {"Running": True, "Status": "running"},
                    "NetworkSettings": {
                        "Networks": {
                            "amnezia-dns-net": {
                                "IPAddress": "172.29.172.254",
                                "Gateway": "172.29.172.1",
                            }
                        }
                    },
                }
            ]
        )
        runner = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(
                    0, "amnezia-awg2\namnezia-dns\n", ""
                ),
                ("docker", "exec", "amnezia-awg2", "ls", "-1", "/opt/amnezia/awg2"): CommandResult(
                    2, "", "No such file or directory"
                ),
                ("docker", "exec", "amnezia-awg2", "ls", "-1", "/opt/amnezia/awg"): CommandResult(
                    0, "awg0.conf\nclientsTable\nwireguard_server_public_key.key\n", ""
                ),
                ("docker", "exec", "amnezia-awg2", "awg", "show", "interfaces"): CommandResult(
                    0, "mynet0 mynet1 awg0 mynet2\n", ""
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(
                    0,
                    "4: awg0    inet 10.8.2.1/24 scope global awg0\\       valid_lft forever\n",
                    "",
                ),
                ("docker", "inspect", "amnezia-dns"): CommandResult(0, dns_inspect, ""),
            }
        )

        params = AmneziaDockerClient(runner=runner).discover_amnezia_params()
        self.assertEqual(params["container_name"], "amnezia-awg2")
        self.assertEqual(params["interface"], "awg0")
        self.assertEqual(params["gateway_ip"], "10.8.2.1")
        self.assertEqual(params["subnet"], "10.8.2.0/24")
        self.assertEqual(params["dns_ip"], "172.29.172.254")
        self.assertEqual(params["config_dir"], "/opt/amnezia/awg")
        self.assertRegex(params["last_sync_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_discover_params_wg_fallback_conf_slash32_expansion_and_dnat_dns(self) -> None:
        # `awg show interfaces` returns only `mynet0`; `wg show interfaces` returns `mynet0 wg0`.
        # `ip addr` returns empty; `wg0.conf` has IPv6 + IPv4 /32 (must expand to /24).
        # `amnezia-dns` container is absent, but iptables PREROUTING has port 53 DNAT.
        wg0_conf = (
            "[Interface]\n"
            f"PrivateKey = {SERVER_PRIVKEY}\n"
            "Address = fd86:ea04:1115::1/64, 10.15.0.1/32\n"
            "ListenPort = 51820\n"
        )
        nat_rules = (
            "-P PREROUTING ACCEPT\n"
            "-A PREROUTING -i wg0 -p udp -m udp --dport 53 -j DNAT --to-destination 172.29.172.254:53\n"
        )
        runner = FakeRunner(
            {
                ("docker", "exec", "amnezia-awg", "ls", "-1", "/opt/amnezia/awg2"): CommandResult(
                    0, "wg0.conf\nclientsTable\n", ""
                ),
                ("docker", "exec", "amnezia-awg", "ls", "-1", "/opt/amnezia/awg"): CommandResult(
                    0, "", ""
                ),
                ("docker", "exec", "amnezia-awg", "awg", "show", "interfaces"): CommandResult(
                    0, "mynet0\n", ""
                ),
                ("docker", "exec", "amnezia-awg", "wg", "show", "interfaces"): CommandResult(
                    0, "mynet0 wg0\n", ""
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "wg0",
                ): CommandResult(0, "", ""),
                ("docker", "exec", "amnezia-awg", "cat", "/opt/amnezia/awg2/wg0.conf"): CommandResult(
                    0, wg0_conf, ""
                ),
                ("docker", "inspect", "amnezia-dns"): CommandResult(1, "", "No such object"),
                (
                    "docker",
                    "exec",
                    "amnezia-awg",
                    "iptables",
                    "-t",
                    "nat",
                    "-S",
                    "PREROUTING",
                ): CommandResult(0, nat_rules, ""),
            }
        )

        params = AmneziaDockerClient(runner=runner).discover_amnezia_params("amnezia-awg")
        self.assertEqual(params["config_dir"], "/opt/amnezia/awg2")
        self.assertEqual(params["interface"], "wg0")
        self.assertEqual(params["gateway_ip"], "10.15.0.1")
        self.assertEqual(params["subnet"], "10.15.0.0/24")
        self.assertEqual(params["dns_ip"], "172.29.172.254")

    def test_discover_params_full_fallbacks_to_10_8_1_1_and_gateway_dns(self) -> None:
        exited_dns = json.dumps(
            [
                {
                    "State": {"Running": False, "Status": "exited"},
                    "NetworkSettings": {"Networks": {"amnezia-dns-net": {"IPAddress": ""}}},
                }
            ]
        )
        runner = FakeRunner(
            {
                ("docker", "inspect", "amnezia-dns"): CommandResult(0, exited_dns, ""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "iptables",
                    "-t",
                    "nat",
                    "-S",
                    "PREROUTING",
                ): CommandResult(0, "-P PREROUTING ACCEPT\n", ""),
            }
        )
        params = AmneziaDockerClient(runner=runner).discover_amnezia_params("amnezia-awg2")
        self.assertEqual(params["container_name"], "amnezia-awg2")
        self.assertEqual(params["config_dir"], "/opt/amnezia/awg")
        self.assertEqual(params["interface"], "awg0")
        self.assertEqual(params["gateway_ip"], "10.8.1.1")
        self.assertEqual(params["subnet"], "10.8.1.0/24")
        self.assertEqual(params["dns_ip"], "10.8.1.1")


class TestParsersAndClientSync(unittest.TestCase):
    """Tests for `clientsTable`, `awg0.conf`, `awg show dump` parsers and `merge_clients`."""

    def test_parse_clients_table_real_format_and_empty_inputs(self) -> None:
        self.assertEqual(parse_clients_table(""), {})
        self.assertEqual(parse_clients_table("   \n  "), {})
        self.assertEqual(parse_clients_table("not-valid-json"), {})

        raw_table = json.dumps(
            [
                {
                    "clientId": PUBKEY_PC,
                    "userData": {
                        "clientName": "Домашний ПК",
                        "creationDate": "Thu Jan 15 10:20:30 2026",
                    },
                },
                {
                    "clientId": PUBKEY_PHONE,
                    "userData": {
                        "allowedIps": "fd86:ea04:1115::3/128, 10.8.1.3/32",
                        "clientName": "Смартфон",
                    },
                },
            ],
            ensure_ascii=False,
        )
        parsed = parse_clients_table(raw_table)
        self.assertEqual(
            parsed,
            {
                PUBKEY_PC: {"name": "Домашний ПК", "ip": None},
                PUBKEY_PHONE: {"name": "Смартфон", "ip": "10.8.1.3"},
            },
        )

    def test_parse_server_conf_peers_ignores_ipv6(self) -> None:
        raw_conf = f"""
[Interface]
PrivateKey = {SERVER_PRIVKEY}
Address = 10.8.1.1/24
ListenPort = 51820
Jc = 4
Jmin = 40
Jmax = 70

[Peer]
# Desktop client
PublicKey = {PUBKEY_PC}
PresharedKey = OptionalPsk0123456789abcdefABCDEF0000000000=
AllowedIPs = 10.8.1.2/32, fd86:ea04:1115::2/128

[Peer]
PublicKey = {PUBKEY_PHONE}
AllowedIPs = fd86:ea04:1115::3/128, 10.8.1.3/32

[Peer]
PublicKey = {PUBKEY_IPV6_ONLY}
AllowedIPs = fd86:ea04:1115::99/128
"""
        peers = parse_server_conf_peers(raw_conf)
        self.assertEqual(
            peers,
            {
                PUBKEY_PC: "10.8.1.2",
                PUBKEY_PHONE: "10.8.1.3",
            },
        )

    def test_parse_awg_dump_peers_8_columns(self) -> None:
        raw_dump = "\n".join(
            [
                f"{SERVER_PRIVKEY}\t{SERVER_PUBKEY}\t51820\toff",
                (
                    f"{PUBKEY_PC}\t(none)\t198.51.100.44:53210\t"
                    "10.8.1.2/32,fd86:ea04:1115::2/128\t1768478400\t104857600\t52428800\t25"
                ),
                (
                    f"{PUBKEY_PHONE}\tOptionalPsk=\t(none)\t"
                    "10.8.1.3/32\t0\t0\t0\toff"
                ),
            ]
        )
        parsed = parse_awg_dump_peers(raw_dump)
        self.assertEqual(set(parsed.keys()), {PUBKEY_PC, PUBKEY_PHONE})

        pc = parsed[PUBKEY_PC]
        self.assertEqual(pc["ip"], "10.8.1.2")
        self.assertEqual(pc["endpoint"], "198.51.100.44:53210")
        self.assertEqual(pc["latest_handshake"], 1768478400)
        self.assertEqual(pc["rx_bytes"], 104857600)
        self.assertEqual(pc["tx_bytes"], 52428800)
        self.assertEqual(pc["persistent_keepalive"], 25)

        phone = parsed[PUBKEY_PHONE]
        self.assertEqual(phone["ip"], "10.8.1.3")
        self.assertIsNone(phone["endpoint"])
        self.assertEqual(phone["latest_handshake"], 0)
        self.assertEqual(phone["rx_bytes"], 0)
        self.assertEqual(phone["tx_bytes"], 0)
        self.assertEqual(phone["persistent_keepalive"], 0)

    def test_merge_clients_lifecycle_add_rename_delete_reappear(self) -> None:
        # 1. Initial sync: add 2 clients (ПК and Смартфон).
        step1 = merge_clients(
            existing_clients=[],
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Домашний ПК", "ip": "10.8.1.2"},
                {"public_key": PUBKEY_PHONE, "name": "Смартфон", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(len(step1), 2)
        pc_id = make_client_id(PUBKEY_PC)
        phone_id = make_client_id(PUBKEY_PHONE)
        self.assertTrue(re.match(r"^cli_[0-9a-f]{12}$", pc_id))
        self.assertEqual(
            step1,
            [
                {
                    "id": pc_id,
                    "public_key": PUBKEY_PC,
                    "name": "Домашний ПК",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
                {
                    "id": phone_id,
                    "public_key": PUBKEY_PHONE,
                    "name": "Смартфон",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
            ],
        )

        # 2. Rename Смартфон -> iPhone 15 in Amnezia: IDs remain identical.
        step2 = merge_clients(
            existing_clients=step1,
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Домашний ПК", "ip": "10.8.1.2"},
                {"public_key": PUBKEY_PHONE, "name": "iPhone 15", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(step2[0]["id"], pc_id)
        self.assertEqual(step2[1]["id"], phone_id)
        self.assertEqual(step2[1]["name"], "iPhone 15")
        self.assertTrue(step2[1]["present_in_amnezia"])

        # 3. Delete Домашний ПК in Amnezia: record is kept with old id and present_in_amnezia=False.
        step3 = merge_clients(
            existing_clients=step2,
            active_peers=[
                {"public_key": PUBKEY_PHONE, "name": "iPhone 15", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(len(step3), 2)
        self.assertEqual(
            step3[0],
            {
                "id": pc_id,
                "public_key": PUBKEY_PC,
                "name": "Домашний ПК",
                "ip": "10.8.1.2",
                "present_in_amnezia": False,
                "enabled": True,
                "is_admin": False,
            },
        )
        self.assertTrue(step3[1]["present_in_amnezia"])

        # 4. Re-appearance of Домашний ПК in Amnezia: present_in_amnezia becomes True again with same id.
        step4 = merge_clients(
            existing_clients=step3,
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Рабочий ПК", "ip": "10.8.1.2"},
                {"public_key": PUBKEY_PHONE, "name": "iPhone 15", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(step4[0]["id"], pc_id)
        self.assertEqual(step4[0]["name"], "Рабочий ПК")
        self.assertTrue(step4[0]["present_in_amnezia"])
        self.assertEqual(step4[1]["id"], phone_id)
        self.assertTrue(step4[1]["present_in_amnezia"])

    def test_merge_clients_preserves_custom_id_and_resolves_id_collision(self) -> None:
        # Suppose an existing entry artificially occupies `make_client_id(PUBKEY_PHONE)` for another key.
        colliding_id = make_client_id(PUBKEY_PHONE)
        existing = [
            {
                "id": colliding_id,
                "public_key": PUBKEY_PC,
                "name": "ПК",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            }
        ]
        merged = merge_clients(
            existing_clients=existing,
            active_peers=[
                {"public_key": PUBKEY_PHONE, "name": "Смартфон", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(merged[0]["id"], colliding_id)
        self.assertFalse(merged[0]["present_in_amnezia"])
        self.assertEqual(merged[1]["id"], f"{colliding_id}_2")
        self.assertTrue(merged[1]["present_in_amnezia"])

    def test_merge_clients_preserves_enabled_and_is_admin_on_resync_rename_and_ip_change(
        self,
    ) -> None:
        pc_id = make_client_id(PUBKEY_PC)
        phone_id = make_client_id(PUBKEY_PHONE)
        existing = [
            {
                "id": pc_id,
                "public_key": PUBKEY_PC,
                "name": "Админ ПК",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": True,
            },
            {
                "id": phone_id,
                "public_key": PUBKEY_PHONE,
                "name": "Смартфон",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
                "enabled": False,
                "is_admin": False,
            },
        ]

        merged = merge_clients(
            existing_clients=existing,
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Главный ПК", "ip": "10.8.1.20"},
                {"public_key": PUBKEY_PHONE, "name": "Рабочий телефон", "ip": "10.8.1.30"},
            ],
        )

        self.assertEqual(
            merged,
            [
                {
                    "id": pc_id,
                    "public_key": PUBKEY_PC,
                    "name": "Главный ПК",
                    "ip": "10.8.1.20",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": phone_id,
                    "public_key": PUBKEY_PHONE,
                    "name": "Рабочий телефон",
                    "ip": "10.8.1.30",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": False,
                },
            ],
        )

    def test_merge_clients_preserves_enabled_and_is_admin_when_absent_and_reappearing(
        self,
    ) -> None:
        pc_id = make_client_id(PUBKEY_PC)
        phone_id = make_client_id(PUBKEY_PHONE)
        existing = [
            {
                "id": pc_id,
                "public_key": PUBKEY_PC,
                "name": "Админ ПК",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": True,
            },
            {
                "id": phone_id,
                "public_key": PUBKEY_PHONE,
                "name": "Смартфон",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
                "enabled": False,
                "is_admin": False,
            },
        ]

        # Both clients disappear from Amnezia: flags must stay intact with present_in_amnezia=False.
        absent = merge_clients(existing_clients=existing, active_peers=[])
        self.assertEqual(
            absent,
            [
                {
                    "id": pc_id,
                    "public_key": PUBKEY_PC,
                    "name": "Админ ПК",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": phone_id,
                    "public_key": PUBKEY_PHONE,
                    "name": "Смартфон",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": False,
                    "enabled": False,
                    "is_admin": False,
                },
            ],
        )

        # Both clients reappear in Amnezia: flags must remain preserved.
        reappeared = merge_clients(
            existing_clients=absent,
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Админ ПК (вернулся)", "ip": "10.8.1.2"},
                {"public_key": PUBKEY_PHONE, "name": "Смартфон (вернулся)", "ip": "10.8.1.3"},
            ],
        )
        self.assertEqual(
            reappeared,
            [
                {
                    "id": pc_id,
                    "public_key": PUBKEY_PC,
                    "name": "Админ ПК (вернулся)",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": True,
                },
                {
                    "id": phone_id,
                    "public_key": PUBKEY_PHONE,
                    "name": "Смартфон (вернулся)",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": True,
                    "enabled": False,
                    "is_admin": False,
                },
            ],
        )

    def test_merge_clients_defaults_for_legacy_existing_invalid_types_and_new_peers(
        self,
    ) -> None:
        existing = [
            {
                # Legacy client present in Amnezia without enabled/is_admin fields.
                "id": "cli_legacy_present",
                "public_key": PUBKEY_PC,
                "name": "Старый ПК",
                "ip": "10.8.1.2",
                "present_in_amnezia": True,
            },
            {
                # Legacy client absent from Amnezia with non-bool values (must fall back to defaults).
                "id": "cli_legacy_absent",
                "public_key": PUBKEY_PHONE,
                "name": "Старый телефон",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
                "enabled": 0,
                "is_admin": "true",
            },
        ]

        merged = merge_clients(
            existing_clients=existing,
            active_peers=[
                {"public_key": PUBKEY_PC, "name": "Старый ПК", "ip": "10.8.1.2"},
                {"public_key": PUBKEY_UNLISTED, "name": "Новый клиент", "ip": "10.8.1.4"},
            ],
        )

        self.assertEqual(
            merged,
            [
                {
                    "id": "cli_legacy_present",
                    "public_key": PUBKEY_PC,
                    "name": "Старый ПК",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
                {
                    "id": "cli_legacy_absent",
                    "public_key": PUBKEY_PHONE,
                    "name": "Старый телефон",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": False,
                },
                {
                    "id": make_client_id(PUBKEY_UNLISTED),
                    "public_key": PUBKEY_UNLISTED,
                    "name": "Новый клиент",
                    "ip": "10.8.1.4",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
            ],
        )

    def test_sync_with_amnezia_end_to_end(self) -> None:
        clients_table_json = json.dumps(
            [
                {"clientId": PUBKEY_PC, "userData": {"clientName": "ПК"}},
            ],
            ensure_ascii=False,
        )
        awg0_conf = (
            "[Interface]\n"
            f"PrivateKey = {SERVER_PRIVKEY}\n"
            "Address = 10.8.1.1/24\n\n"
            "[Peer]\n"
            f"PublicKey = {PUBKEY_PC}\n"
            "AllowedIPs = 10.8.1.2/32\n"
        )
        awg_dump = "\n".join(
            [
                f"{SERVER_PRIVKEY}\t{SERVER_PUBKEY}\t51820\toff",
                f"{PUBKEY_PC}\t(none)\t203.0.113.10:40123\t10.8.1.2/32\t1768478400\t1024\t2048\t25",
                f"{PUBKEY_UNLISTED}\t(none)\t(none)\t10.8.1.4/32\t0\t0\t0\t25",
            ]
        )
        runner = FakeRunner(
            {
                ("docker", "ps", "--format", "{{.Names}}"): CommandResult(0, "amnezia-awg2\n", ""),
                ("docker", "exec", "amnezia-awg2", "ls", "-1", "/opt/amnezia/awg2"): CommandResult(
                    2, "", ""
                ),
                ("docker", "exec", "amnezia-awg2", "ls", "-1", "/opt/amnezia/awg"): CommandResult(
                    0, "awg0.conf\nclientsTable\n", ""
                ),
                ("docker", "exec", "amnezia-awg2", "awg", "show", "interfaces"): CommandResult(
                    0, "awg0 mynet0\n", ""
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(0, "3: awg0    inet 10.8.1.1/24 scope global awg0\n", ""),
                ("docker", "inspect", "amnezia-dns"): CommandResult(1, "", ""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "iptables",
                    "-t",
                    "nat",
                    "-S",
                    "PREROUTING",
                ): CommandResult(0, "-P PREROUTING ACCEPT\n", ""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "cat",
                    "/opt/amnezia/awg/clientsTable",
                ): CommandResult(0, clients_table_json, ""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "cat",
                    "/opt/amnezia/awg/awg0.conf",
                ): CommandResult(0, awg0_conf, ""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "awg",
                    "show",
                    "awg0",
                    "dump",
                ): CommandResult(0, awg_dump, ""),
            }
        )

        existing = [
            {
                "id": "client_legacy_phone",
                "public_key": PUBKEY_PHONE,
                "name": "Старый телефон",
                "ip": "10.8.1.3",
                "present_in_amnezia": True,
            }
        ]
        amnezia_dict, merged = AmneziaDockerClient(runner=runner).sync_with_amnezia(existing)
        self.assertEqual(amnezia_dict["container_name"], "amnezia-awg2")
        self.assertEqual(amnezia_dict["interface"], "awg0")
        self.assertEqual(amnezia_dict["gateway_ip"], "10.8.1.1")
        self.assertEqual(amnezia_dict["subnet"], "10.8.1.0/24")
        self.assertEqual(amnezia_dict["dns_ip"], "10.8.1.1")
        self.assertEqual(amnezia_dict["config_dir"], "/opt/amnezia/awg")

        self.assertEqual(
            merged,
            [
                {
                    "id": "client_legacy_phone",
                    "public_key": PUBKEY_PHONE,
                    "name": "Старый телефон",
                    "ip": "10.8.1.3",
                    "present_in_amnezia": False,
                    "enabled": True,
                    "is_admin": False,
                },
                {
                    "id": make_client_id(PUBKEY_PC),
                    "public_key": PUBKEY_PC,
                    "name": "ПК",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
                {
                    "id": make_client_id(PUBKEY_UNLISTED),
                    "public_key": PUBKEY_UNLISTED,
                    "name": "Клиент 10.8.1.4",
                    "ip": "10.8.1.4",
                    "present_in_amnezia": True,
                    "enabled": True,
                    "is_admin": False,
                },
            ],
        )


class TestStdinIpsetGatewayAndConstants(unittest.TestCase):
    """Tests for stdin piping, ipset auto-install, default route parsing, and Sprint 2 constants."""

    def test_default_command_runner_passes_input_text(self) -> None:
        res = default_command_runner(
            [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"],
            timeout=5.0,
            input_text="mynet-secret-payload",
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "MYNET-SECRET-PAYLOAD")
        self.assertEqual(res.stderr, "")

    def test_exec_in_container_with_stdin_adds_i_flag_and_never_leaks_stdin_on_error(self) -> None:
        secret_payload = "PrivateKey = SuperSecretTunnelKey1234567890=\n"
        runner = StdinFakeRunner(
            {
                ("docker", "exec", "-i", "amnezia-awg2", "ipset", "restore", "-exist"): CommandResult(
                    returncode=0,
                    stdout="",
                    stderr="",
                ),
                ("docker", "exec", "-i", "amnezia-awg2", "sh", "-c", "cat > /tmp/mynet0.conf"): CommandResult(
                    returncode=1,
                    stdout="",
                    stderr="permission denied\n",
                ),
            }
        )
        client = AmneziaDockerClient(runner=runner)

        ok_res = client.exec_in_container(
            "amnezia-awg2",
            ["ipset", "restore", "-exist"],
            timeout=20.0,
            stdin="create mynet_tmp_test hash:net\n",
        )
        self.assertEqual(ok_res.returncode, 0)
        self.assertEqual(
            runner.calls[0],
            (
                ("docker", "exec", "-i", "amnezia-awg2", "ipset", "restore", "-exist"),
                20.0,
                "create mynet_tmp_test hash:net\n",
            ),
        )

        with self.assertRaises(MyNetError) as ctx:
            client.exec_in_container(
                "amnezia-awg2",
                ["sh", "-c", "cat > /tmp/mynet0.conf"],
                check=True,
                stdin=secret_payload,
            )

        err = ctx.exception
        self.assertEqual(err.code, "DOCKER_EXEC_FAILED")
        self.assertEqual(err.http_status, 500)
        self.assertNotIn(secret_payload.strip(), err.message)
        self.assertNotIn("SuperSecretTunnelKey", err.message)
        self.assertNotIn("SuperSecretTunnelKey", json.dumps(err.details))
        self.assertNotIn("stdin", err.details)

    def test_exec_in_container_without_stdin_preserves_two_arg_runner_compat(self) -> None:
        runner = FakeRunner(
            {
                ("docker", "exec", "amnezia-awg2", "echo", "ok"): CommandResult(
                    returncode=0,
                    stdout="ok\n",
                    stderr="",
                )
            }
        )
        client = AmneziaDockerClient(runner=runner)
        res = client.exec_in_container("amnezia-awg2", ["echo", "ok"], stdin=None)
        self.assertEqual(res.stdout.strip(), "ok")
        self.assertEqual(
            runner.calls,
            [(("docker", "exec", "amnezia-awg2", "echo", "ok"), 15.0)],
        )

    def test_ensure_ipset_installed_when_already_present(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v ipset >/dev/null 2>&1",
                ): CommandResult(returncode=0, stdout="", stderr="")
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_ipset_installed("amnezia-awg2")
        self.assertFalse(installed_now)
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("apk", [part for call in runner.calls for part in call[0]])

    def test_ensure_ipset_installed_installs_via_apk_when_missing(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v ipset >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "ipset",
                ): CommandResult(returncode=0, stdout="OK: 15 MiB in 20 packages\n", stderr=""),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_ipset_installed("amnezia-awg2")
        self.assertTrue(installed_now)
        self.assertEqual(
            runner.calls[1],
            (("docker", "exec", "amnezia-awg2", "apk", "add", "--no-cache", "ipset"), 60.0),
        )

    def test_ensure_dnsmasq_installed_when_already_present(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v dnsmasq >/dev/null 2>&1",
                ): CommandResult(returncode=0, stdout="", stderr="")
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_dnsmasq_installed("amnezia-awg2")
        self.assertFalse(installed_now)
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("apk", [part for call in runner.calls for part in call[0]])

    def test_ensure_dnsmasq_installed_installs_via_apk_when_missing(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v dnsmasq >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "dnsmasq",
                ): CommandResult(returncode=0, stdout="OK: 16 MiB in 21 packages\n", stderr=""),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_dnsmasq_installed("amnezia-awg2")
        self.assertTrue(installed_now)
        self.assertEqual(
            runner.calls[1],
            (("docker", "exec", "amnezia-awg2", "apk", "add", "--no-cache", "dnsmasq"), 60.0),
        )

    def test_ensure_dnsmasq_installed_raises_mynet_error_on_apk_failure(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v dnsmasq >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "dnsmasq",
                ): CommandResult(returncode=1, stdout="", stderr="ERROR: unsatisfiable constraints\n"),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        with self.assertRaises(MyNetError) as ctx:
            client.ensure_dnsmasq_installed("amnezia-awg2")
        self.assertEqual(ctx.exception.code, "DNSMASQ_INSTALL_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertEqual(ctx.exception.details["container"], "amnezia-awg2")
        self.assertEqual(ctx.exception.details["returncode"], 1)

    def test_ensure_conntrack_installed_when_already_present(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v conntrack >/dev/null 2>&1",
                ): CommandResult(returncode=0, stdout="", stderr="")
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_conntrack_installed("amnezia-awg2")
        self.assertFalse(installed_now)
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("apk", [part for call in runner.calls for part in call[0]])

    def test_ensure_conntrack_installed_installs_via_apk_when_missing(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v conntrack >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "conntrack-tools",
                ): CommandResult(returncode=0, stdout="OK: 17 MiB in 22 packages\n", stderr=""),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_conntrack_installed("amnezia-awg2")
        self.assertTrue(installed_now)
        self.assertEqual(
            runner.calls[1],
            (
                ("docker", "exec", "amnezia-awg2", "apk", "add", "--no-cache", "conntrack-tools"),
                60.0,
            ),
        )

    def test_ensure_conntrack_installed_raises_mynet_error_on_apk_failure(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v conntrack >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "conntrack-tools",
                ): CommandResult(returncode=1, stdout="", stderr="ERROR: temporary error\n"),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        with self.assertRaises(MyNetError) as ctx:
            client.ensure_conntrack_installed("amnezia-awg2")
        self.assertEqual(ctx.exception.code, "CONNTRACK_INSTALL_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertEqual(ctx.exception.details["container"], "amnezia-awg2")
        self.assertEqual(ctx.exception.details["returncode"], 1)
        self.assertEqual(ctx.exception.details["stderr"], "ERROR: temporary error")

    def test_ensure_tcpdump_installed_when_already_present(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v tcpdump >/dev/null 2>&1",
                ): CommandResult(returncode=0, stdout="", stderr="")
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_tcpdump_installed("amnezia-awg2")
        self.assertFalse(installed_now)
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("apk", [part for call in runner.calls for part in call[0]])

    def test_ensure_tcpdump_installed_installs_via_apk_when_missing(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v tcpdump >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "tcpdump",
                ): CommandResult(returncode=0, stdout="OK: 18 MiB in 23 packages\n", stderr=""),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        installed_now = client.ensure_tcpdump_installed("amnezia-awg2")
        self.assertTrue(installed_now)
        self.assertEqual(
            runner.calls[1],
            (("docker", "exec", "amnezia-awg2", "apk", "add", "--no-cache", "tcpdump"), 60.0),
        )

    def test_ensure_tcpdump_installed_raises_mynet_error_on_apk_failure(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "sh",
                    "-c",
                    "command -v tcpdump >/dev/null 2>&1",
                ): CommandResult(returncode=1, stdout="", stderr=""),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "apk",
                    "add",
                    "--no-cache",
                    "tcpdump",
                ): CommandResult(returncode=1, stdout="", stderr="ERROR: network unreachable\n"),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        with self.assertRaises(MyNetError) as ctx:
            client.ensure_tcpdump_installed("amnezia-awg2")
        self.assertEqual(ctx.exception.code, "TCPDUMP_INSTALL_FAILED")
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertEqual(ctx.exception.details["container"], "amnezia-awg2")
        self.assertEqual(ctx.exception.details["returncode"], 1)
        self.assertEqual(ctx.exception.details["stderr"], "ERROR: network unreachable")

    def test_parse_default_route_variants_and_filtering(self) -> None:
        self.assertEqual(
            parse_default_route("default via 172.29.172.1 dev eth0\n"),
            ("172.29.172.1", "eth0"),
        )
        self.assertEqual(
            parse_default_route("default via 172.29.172.1 dev eth0 proto dhcp metric 100\n"),
            ("172.29.172.1", "eth0"),
        )
        self.assertEqual(
            parse_default_route(
                "default via 10.9.0.1 dev mynet0 metric 50\n"
                "default via 0.0.0.0 dev eth1\n"
                "default via not-an-ip dev eth2\n"
                "default via 172.17.0.1 dev eth0 metric 100\n"
            ),
            ("172.17.0.1", "eth0"),
        )
        self.assertIsNone(parse_default_route(""))
        self.assertIsNone(parse_default_route("   \n"))
        self.assertIsNone(parse_default_route("default dev mynet0 scope link\n"))
        self.assertIsNone(parse_default_route("default via 10.9.0.1 dev mynet12\n"))
        self.assertIsNone(parse_default_route("10.8.1.0/24 dev awg0 proto kernel scope link\n"))

    def test_get_default_gateway_success_and_error(self) -> None:
        runner_ok = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "route",
                    "show",
                    "default",
                ): CommandResult(
                    returncode=0,
                    stdout="default via 172.29.172.1 dev eth0 proto dhcp metric 100\n",
                    stderr="",
                )
            }
        )
        self.assertEqual(
            AmneziaDockerClient(runner=runner_ok).get_default_gateway("amnezia-awg2"),
            ("172.29.172.1", "eth0"),
        )

        runner_err = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "route",
                    "show",
                    "default",
                ): CommandResult(returncode=2, stdout="", stderr="ip: error")
            }
        )
        self.assertIsNone(
            AmneziaDockerClient(runner=runner_err).get_default_gateway("amnezia-awg2")
        )

    def test_network_schema_constants_invariants(self) -> None:
        self.assertLessEqual(IP_RULE_FWMARK_OFFSET + MAX_INTERFACES, IP_RULE_OIF_OFFSET)
        self.assertLessEqual(IP_RULE_OIF_OFFSET + MAX_INTERFACES, IP_RULE_BLOCK_SIZE)
        self.assertLessEqual(IP_RULE_BASE_PRIORITY + IP_RULE_BLOCK_SIZE, IP_RULE_MAX_PRIORITY)
        self.assertLess(IP_RULE_MAX_PRIORITY, 32766)

        self.assertLess(TUNNEL_MARK_BASE + MAX_INTERFACES, DROP_MARK)
        self.assertEqual(TUNNEL_MARK_BASE & CONNMARK_LOW_MASK, TUNNEL_MARK_BASE)
        self.assertEqual(TUNNEL_MARK_BASE & CONNMARK_HIGH_MASK, 0)
        self.assertEqual(DROP_MARK & CONNMARK_LOW_MASK, DROP_MARK)
        self.assertEqual(DROP_MARK & CONNMARK_HIGH_MASK, 0)
        self.assertEqual(DIR_LOCAL_MARK & CONNMARK_HIGH_MASK, DIR_LOCAL_MARK)
        self.assertEqual(DIR_LOCAL_MARK & CONNMARK_LOW_MASK, 0)
        self.assertEqual(DIR_DIRECT_MARK & CONNMARK_HIGH_MASK, DIR_DIRECT_MARK)
        self.assertEqual(DIR_DIRECT_MARK & CONNMARK_LOW_MASK, 0)
        self.assertEqual(DIR_LOCAL_MARK, 0x00010000)
        self.assertEqual(DIR_DIRECT_MARK, 0x00020000)
        self.assertGreater(DIR_ROUTE_MIN_INDEX << 16, DIR_DIRECT_MARK)
        self.assertEqual(DIR_ROUTE_MAX_INDEX << 16, CONNMARK_HIGH_MASK)

        chain_names = (
            IPTABLES_STATS_CHAIN,
            IPTABLES_MANGLE_PREROUTING_CHAIN,
            IPTABLES_CLASSIFY_CHAIN,
            IPTABLES_MANGLE_FORWARD_CHAIN,
            IPTABLES_MANGLE_INPUT_CHAIN,
            IPTABLES_MANGLE_OUTPUT_CHAIN,
            IPTABLES_FILTER_FORWARD_CHAIN,
            IPTABLES_NAT_PREROUTING_CHAIN,
            IPTABLES_NAT_POSTROUTING_CHAIN,
            IPTABLES_SNI_CHAIN,
        )
        for chain in chain_names:
            with self.subTest(chain=chain):
                self.assertTrue(chain.startswith(IPTABLES_CHAIN_PREFIX))
        self.assertEqual(len(set(chain_names)), len(chain_names))

        self.assertEqual(IPTABLES_SNI_CHAIN, "MYNET_SNI")
        self.assertEqual(TRAFFIC_LOG_NFLOG_GROUP, 42)
        self.assertEqual(TRAFFIC_LOG_DNS_LOG_PATH, "/tmp/mynet-dns.log")
        self.assertEqual(TRAFFIC_LOG_DNS_LOG_MAX_BYTES, 2 * 1024 * 1024)
        self.assertEqual(TRAFFIC_LOG_DROP_INTERFACE_ID, "__drop__")
        self.assertEqual(TRAFFIC_LOG_FLUSH_INTERVAL_SECONDS, 10.0)

        self.assertTrue(DEFAULT_IPSETS_STATUS_PATH.startswith(f"{DEFAULT_DATA_DIR}/"))
        self.assertTrue(DEFAULT_RUNTIME_STATE_PATH.startswith(f"{DEFAULT_DATA_DIR}/"))


class TestLiveProbeAndWaitForAmneziaInterface(unittest.TestCase):
    """Tests for `probe_live_gateway_and_subnet` and `wait_for_amnezia_interface`."""

    def test_probe_live_awg0_single_exec_when_interface_passed(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(
                    returncode=0,
                    stdout="5: awg0    inet 10.8.3.1/24 scope global awg0\\       valid_lft forever\n",
                    stderr="",
                ),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        result = client.probe_live_gateway_and_subnet("amnezia-awg2", interface="awg0")
        self.assertEqual(result, ("awg0", "10.8.3.1", "10.8.3.0/24"))
        self.assertEqual(len(runner.calls), 1)

    def test_probe_live_returns_none_when_awg0_missing_without_default_fallback(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(
                    returncode=1,
                    stdout="",
                    stderr='Device "awg0" does not exist.\n',
                ),
                ("docker", "exec", "amnezia-awg2", "awg", "show", "interfaces"): CommandResult(
                    returncode=0,
                    stdout="mynet0\n",
                    stderr="",
                ),
                ("docker", "exec", "amnezia-awg2", "wg", "show", "interfaces"): CommandResult(
                    returncode=1,
                    stdout="",
                    stderr="wg: not found",
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "wg0",
                ): CommandResult(
                    returncode=1,
                    stdout="",
                    stderr='Device "wg0" does not exist.\n',
                ),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        result = client.probe_live_gateway_and_subnet("amnezia-awg2", interface="awg0")
        self.assertIsNone(result)
        # Must not read `.conf` or probe `mynet0`.
        for cmd, _ in runner.calls:
            self.assertNotIn("cat", cmd)
            self.assertNotIn("mynet0", cmd)

    def test_probe_live_discovers_wg0_and_strictly_ignores_mynet0(self) -> None:
        runner = FakeRunner(
            {
                ("docker", "exec", "amnezia-awg2", "awg", "show", "interfaces"): CommandResult(
                    returncode=0,
                    stdout="mynet0 mynet1\n",
                    stderr="",
                ),
                ("docker", "exec", "amnezia-awg2", "wg", "show", "interfaces"): CommandResult(
                    returncode=0,
                    stdout="mynet0 wg0\n",
                    stderr="",
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "wg0",
                ): CommandResult(
                    returncode=0,
                    stdout="6: wg0    inet 10.15.0.1/24 scope global wg0\n",
                    stderr="",
                ),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        # Passing `interface="mynet0"` must also be strictly ignored.
        result = client.probe_live_gateway_and_subnet("amnezia-awg2", interface="mynet0")
        self.assertEqual(result, ("wg0", "10.15.0.1", "10.15.0.0/24"))
        for cmd, _ in runner.calls:
            self.assertNotIn("mynet0", cmd)
            self.assertNotIn("mynet1", cmd)

    def test_probe_live_parses_10_8_2_0_slash_24(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(
                    returncode=0,
                    stdout="4: awg0    inet 10.8.2.0/24 scope global awg0\n",
                    stderr="",
                ),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        self.assertEqual(
            client.probe_live_gateway_and_subnet("amnezia-awg2", interface="awg0"),
            ("awg0", "10.8.2.0", "10.8.2.0/24"),
        )

    def test_wait_for_amnezia_interface_returns_immediately_without_sleep(self) -> None:
        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): CommandResult(
                    returncode=0,
                    stdout="4: awg0    inet 10.8.3.0/24 scope global awg0\n",
                    stderr="",
                ),
            }
        )
        sleeps: list[float] = []
        client = AmneziaDockerClient(runner=runner)
        found = client.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=10.0,
            poll_interval=2.0,
            monotonic_fn=lambda: 100.0,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(found, ("awg0", "10.8.3.0", "10.8.3.0/24"))
        self.assertEqual(sleeps, [])

    def test_wait_for_amnezia_interface_succeeds_on_third_attempt(self) -> None:
        now = [0.0]
        sleeps: list[float] = []

        def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            now[0] += delay

        runner = FakeRunner(
            {
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "awg0",
                ): [
                    CommandResult(1, "", 'Device "awg0" does not exist.\n'),
                    CommandResult(1, "", 'Device "awg0" does not exist.\n'),
                    CommandResult(0, "4: awg0    inet 10.8.3.1/24 scope global awg0\n", ""),
                ],
                ("docker", "exec", "amnezia-awg2", "awg", "show", "interfaces"): CommandResult(
                    1, "", ""
                ),
                ("docker", "exec", "amnezia-awg2", "wg", "show", "interfaces"): CommandResult(
                    1, "", ""
                ),
                (
                    "docker",
                    "exec",
                    "amnezia-awg2",
                    "ip",
                    "-4",
                    "-o",
                    "addr",
                    "show",
                    "dev",
                    "wg0",
                ): CommandResult(1, "", 'Device "wg0" does not exist.\n'),
            }
        )
        client = AmneziaDockerClient(runner=runner)
        found = client.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=10.0,
            poll_interval=2.0,
            monotonic_fn=lambda: now[0],
            sleep_fn=fake_sleep,
        )
        self.assertEqual(found, ("awg0", "10.8.3.1", "10.8.3.0/24"))
        self.assertEqual(sleeps, [2.0, 2.0])

    def test_wait_for_amnezia_interface_returns_none_on_timeout(self) -> None:
        now = [0.0]
        sleeps: list[float] = []

        def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            now[0] += delay

        runner = FakeRunner({})
        client = AmneziaDockerClient(runner=runner)
        found = client.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=5.0,
            poll_interval=2.0,
            monotonic_fn=lambda: now[0],
            sleep_fn=fake_sleep,
        )
        self.assertIsNone(found)
        self.assertEqual(sleeps, [2.0, 2.0, 1.0])

    def test_wait_for_amnezia_interface_interrupts_on_stop_event(self) -> None:
        # 1. Already set stop_event -> immediate None without probing.
        runner = FakeRunner({})
        client = AmneziaDockerClient(runner=runner)
        already_stopped = threading.Event()
        already_stopped.set()
        found = client.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=30.0,
            poll_interval=2.0,
            stop_event=already_stopped,
        )
        self.assertIsNone(found)
        self.assertEqual(runner.calls, [])

        # 2. stop_event triggered during wait -> immediate None.
        stop_during_wait = threading.Event()

        def trigger_after_probe(cmd: Sequence[str], timeout: float = 15.0) -> CommandResult:
            if tuple(cmd[-2:]) == ("dev", "wg0"):
                stop_during_wait.set()
            return CommandResult(1, "", "not ready")

        client2 = AmneziaDockerClient(runner=trigger_after_probe)
        found2 = client2.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=30.0,
            poll_interval=5.0,
            stop_event=stop_during_wait,
        )
        self.assertIsNone(found2)

    def test_wait_for_amnezia_interface_timeout_zero_probes_once_without_sleep(self) -> None:
        sleeps: list[float] = []
        probe_count = 0

        def counting_runner(cmd: Sequence[str], timeout: float = 15.0) -> CommandResult:
            nonlocal probe_count
            if tuple(cmd[-2:]) == ("dev", "awg0"):
                probe_count += 1
            return CommandResult(1, "", "not ready")

        client = AmneziaDockerClient(runner=counting_runner)
        found = client.wait_for_amnezia_interface(
            "amnezia-awg2",
            interface="awg0",
            timeout=0.0,
            poll_interval=2.0,
            sleep_fn=sleeps.append,
        )
        self.assertIsNone(found)
        self.assertEqual(probe_count, 1)
        self.assertEqual(sleeps, [])

    def test_wait_for_amnezia_interface_validates_timeout_and_poll_interval(self) -> None:
        client = AmneziaDockerClient(runner=FakeRunner({}))
        with self.assertRaises(ValueError):
            client.wait_for_amnezia_interface("amnezia-awg2", timeout=-1.0)
        with self.assertRaises(ValueError):
            client.wait_for_amnezia_interface("amnezia-awg2", timeout=5.0, poll_interval=0.0)


if __name__ == "__main__":
    unittest.main()
