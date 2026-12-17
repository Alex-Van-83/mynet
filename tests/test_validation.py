"""Unit tests for domain validation and referential integrity (mynet.validation)."""

from __future__ import annotations

import base64
from typing import Any
import unittest

from mynet.constants import (
    ALL_AWG_PARAM_KEYS,
    DEFAULT_AMNEZIA_SUBNET,
    DEFAULT_DYNAMIC_IPSET_TTL,
    FORCED_PERSISTENT_KEEPALIVE,
    IPSET_MIN_MAXELEM,
    SUGGESTED_ALT_SUBNET,
    BadRequestError,
    ConflictError,
)
from mynet.validation import (
    check_domain_group_not_in_use,
    check_interface_not_in_use,
    check_ipset_not_in_use,
    check_table_not_in_use,
    compute_ipset_maxelem,
    normalize_domain_entry,
    normalize_ipv4_entry,
    parse_domain_entries,
    parse_ipset_entries,
    validate_dns_payload,
    validate_domain_group_id,
    validate_domain_group_payload,
    validate_interface_payload,
    validate_ipset_id,
    validate_ipset_payload,
    validate_route_payload,
    validate_server_payload,
    validate_table_payload,
    validate_traffic_log_payload,
)

KEY_A: str = base64.b64encode(b"\x11" * 32).decode("ascii")
KEY_B: str = base64.b64encode(b"\x22" * 32).decode("ascii")
KEY_PSK: str = base64.b64encode(b"\x33" * 32).decode("ascii")


def _make_awg_params(**overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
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
    params.update(overrides)
    return params


def _make_interface_config(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "address": "10.9.0.2/32",
        "private_key": KEY_A,
        "public_key": KEY_B,
        "preshared_key": "",
        "endpoint_host": "203.0.113.10",
        "endpoint_port": 51820,
        "persistent_keepalive": 25,
        "mtu": 1280,
        "awg_params": _make_awg_params(),
    }
    cfg.update(overrides)
    return cfg


class IPv4AndIpsetEntriesTests(unittest.TestCase):
    """Tests for normalize_ipv4_entry, parse_ipset_entries, and compute_ipset_maxelem."""

    def test_normalize_ipv4_entry_valid_cases(self) -> None:
        self.assertEqual(normalize_ipv4_entry("203.0.113.10"), "203.0.113.10")
        self.assertEqual(normalize_ipv4_entry("  203.0.113.10 \n"), "203.0.113.10")
        self.assertEqual(normalize_ipv4_entry("203.0.113.10/32"), "203.0.113.10/32")
        self.assertEqual(normalize_ipv4_entry("198.51.100.5/24"), "198.51.100.0/24")
        self.assertEqual(normalize_ipv4_entry("0.0.0.0/0"), "0.0.0.0/0")

    def test_normalize_ipv4_entry_invalid_cases(self) -> None:
        invalid_entries: list[Any] = [
            "",
            "   ",
            None,
            12345,
            "2001:db8::1",
            "2001:db8::/32",
            "::1",
            "256.0.0.1",
            "198.51.100.0/33",
            "198.51.100.0/-1",
            "198.51.100.0/08",
            "198.51.100.01",
            "198.51.100.0/255.255.255.0",
            "198.51.100.0/24/1",
            "198.51.100.0/",
            "/24",
            "example.invalid",
        ]
        for bad in invalid_entries:
            with self.subTest(entry=bad):
                with self.assertRaises(ValueError):
                    normalize_ipv4_entry(bad)

    def test_parse_ipset_entries_comments_ipv6_normalization_and_dedup(self) -> None:
        lines = [
            "# Header comment",
            "   ",
            "2001:db8::1",
            "2001:db8::5/64   # IPv6 CIDR with host bits set -> ignored",
            "::1 # loopback v6",
            "203.0.113.42   # primary server",
            "198.51.100.7/24",
            "198.51.100.200/24 # normalizes to same /24",
            "203.0.113.42",
            "192.0.2.1/32",
        ]
        parsed = parse_ipset_entries(lines, strict_syntax=True)
        self.assertEqual(
            parsed,
            [
                "203.0.113.42",
                "198.51.100.0/24",
                "192.0.2.1/32",
            ],
        )

    def test_parse_ipset_entries_strict_raises_bad_request(self) -> None:
        bad_lines: list[Any] = [
            "not-an-ip # comment",
            "999.1.1.1",
            "198.51.100.0/33",
            "2001:db8::/999",
            "2001:db8:::malformed",
            123,
        ]
        for bad_line in bad_lines:
            with self.subTest(line=bad_line):
                with self.assertRaises(BadRequestError) as ctx:
                    parse_ipset_entries(["203.0.113.1", bad_line], strict_syntax=True)
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_IPV4_ENTRY")
                self.assertEqual(ctx.exception.details, {"entry": bad_line})

    def test_parse_ipset_entries_non_strict_skips_corrupted_lines(self) -> None:
        lines: list[Any] = [
            "203.0.113.1",
            "corrupted-line-from-remote-feed",
            "2001:db8::1",
            "2001:db8::/999",
            None,
            "198.51.100.9/24 # ok",
        ]
        parsed = parse_ipset_entries(lines, strict_syntax=False)
        self.assertEqual(parsed, ["203.0.113.1", "198.51.100.0/24"])

    def test_compute_ipset_maxelem(self) -> None:
        self.assertEqual(IPSET_MIN_MAXELEM, 262144)
        self.assertEqual(compute_ipset_maxelem(0), 262144)
        self.assertEqual(compute_ipset_maxelem(1000), 262144)
        self.assertEqual(compute_ipset_maxelem(174762), 262144)
        self.assertEqual(compute_ipset_maxelem(174763), 262145)
        self.assertEqual(compute_ipset_maxelem(200001), 300002)

        for bad in (-1, True, False, 10.5, "100"):
            with self.subTest(entry_count=bad):
                with self.assertRaises(ValueError):
                    compute_ipset_maxelem(bad)  # type: ignore[arg-type]


class InterfaceValidationTests(unittest.TestCase):
    """Tests for validate_interface_payload."""

    def test_valid_awg1_and_awg2_normalization(self) -> None:
        cfg = _make_interface_config(
            address="10.9.0.2",
            preshared_key=f"  {KEY_PSK}  ",
            endpoint_host="  01.vpn-eu.example.invalid.  ",
            persistent_keepalive=0,
            awg_params=_make_awg_params(
                s3=10,
                s4=12,
                h1=" 100001 - 200000 ",
                i1=" <b 0xc700000001><r 16> ",
            ),
        )
        normalized, warnings = validate_interface_payload(
            name="  Сервер EU-1  ",
            protocol="awg2",
            config=cfg,
            ping_target="  8.8.8.8 ",
            enabled=True,
            amnezia_subnet="10.8.1.0/24",
            amnezia_container_name="amnezia-awg2",
        )
        self.assertEqual(warnings, [])
        self.assertEqual(normalized["name"], "Сервер EU-1")
        self.assertIs(normalized["enabled"], True)
        self.assertEqual(normalized["protocol"], "awg2")
        self.assertEqual(normalized["ping_target"], "8.8.8.8")
        self.assertEqual(normalized["config"]["address"], "10.9.0.2/32")
        self.assertEqual(normalized["config"]["preshared_key"], KEY_PSK)
        self.assertEqual(
            normalized["config"]["endpoint_host"],
            "01.vpn-eu.example.invalid.",
        )
        self.assertEqual(
            normalized["config"]["persistent_keepalive"],
            FORCED_PERSISTENT_KEEPALIVE,
        )
        self.assertEqual(
            tuple(normalized["config"]["awg_params"].keys()),
            ALL_AWG_PARAM_KEYS,
        )
        self.assertEqual(
            normalized["config"]["awg_params"]["h1"],
            "100001-200000",
        )
        self.assertEqual(
            normalized["config"]["awg_params"]["i1"],
            "<b 0xc700000001><r 16>",
        )

    def test_keepalive_missing_or_negative_normalizes_to_25_and_positive_preserved(self) -> None:
        cfg_missing = _make_interface_config()
        del cfg_missing["persistent_keepalive"]
        normalized_missing, _ = validate_interface_payload(
            name="EU",
            protocol="awg1",
            config=cfg_missing,
            ping_target="",
        )
        self.assertIsNone(normalized_missing["ping_target"])
        self.assertEqual(normalized_missing["config"]["persistent_keepalive"], 25)

        normalized_neg, _ = validate_interface_payload(
            name="EU",
            protocol="awg1",
            config=_make_interface_config(persistent_keepalive=-5),
            ping_target="   ",
        )
        self.assertIsNone(normalized_neg["ping_target"])
        self.assertEqual(normalized_neg["config"]["persistent_keepalive"], 25)

        normalized_custom, _ = validate_interface_payload(
            name="EU",
            protocol="awg1",
            config=_make_interface_config(persistent_keepalive=45),
        )
        self.assertEqual(normalized_custom["config"]["persistent_keepalive"], 45)

    def test_invalid_ping_target_raises_bad_request(self) -> None:
        for bad_ping in ("1.1.1.1/32", "2001:4860:4860::8888", "example.invalid", 12345, True):
            with self.subTest(ping_target=bad_ping):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_interface_payload(
                        name="EU",
                        protocol="awg1",
                        config=_make_interface_config(),
                        ping_target=bad_ping,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_PING_TARGET")

    def test_awg2_incompatibility_with_amnezia_awg_v1_container(self) -> None:
        # Pure AWG1 on amnezia-awg v1 is allowed
        normalized, _ = validate_interface_payload(
            name="AWG1 Tunnel",
            protocol="awg1",
            config=_make_interface_config(),
            amnezia_container_name="amnezia-awg",
        )
        self.assertEqual(normalized["protocol"], "awg1")

        incompatible_cases: list[tuple[str, str, dict[str, Any]]] = [
            ("protocol=awg2", "awg2", _make_awg_params()),
            ("s3>0", "awg1", _make_awg_params(s3=10)),
            ("s4>0", "awg1", _make_awg_params(s4=12)),
            ("non-empty i2", "awg1", _make_awg_params(i2="<b 0x01>")),
            ("range in h4", "awg1", _make_awg_params(h4="100000-200000")),
        ]
        for label, proto, awg_params in incompatible_cases:
            with self.subTest(case=label):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_interface_payload(
                        name="Incompatible",
                        protocol=proto,
                        config=_make_interface_config(awg_params=awg_params),
                        amnezia_container_name="amnezia-awg",
                    )
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "AWG2_INCOMPATIBLE_CONTAINER")
                self.assertIn("amnezia-awg2", ctx.exception.message)

    def test_subnet_conflict_raises_400_with_amnezia_subnet_hint(self) -> None:
        conflict_addresses = ["10.8.1.2/32", "10.8.1.25/24", "10.8.0.5/16"]
        for addr in conflict_addresses:
            with self.subTest(address=addr):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_interface_payload(
                        name="Conflicting Tunnel",
                        protocol="awg2",
                        config=_make_interface_config(address=addr),
                        amnezia_subnet=DEFAULT_AMNEZIA_SUBNET,
                        amnezia_container_name="amnezia-awg2",
                    )
                err = ctx.exception
                self.assertEqual(err.http_status, 400)
                self.assertEqual(err.code, "SUBNET_CONFLICT")
                self.assertIn(DEFAULT_AMNEZIA_SUBNET, err.message)
                self.assertIn(SUGGESTED_ALT_SUBNET, err.message)
                self.assertEqual(err.details["amnezia_subnet"], DEFAULT_AMNEZIA_SUBNET)
                self.assertEqual(err.details["suggested_subnet"], SUGGESTED_ALT_SUBNET)
                self.assertEqual(err.details["address"], addr)

    def test_duplicate_upstream_ip_warning_and_current_id_exclusion(self) -> None:
        existing = [
            {
                "id": "if_eu_1",
                "name": "EU-1",
                "config": {"address": "10.9.0.2/32"},
            },
            {
                "id": "if_eu_2",
                "name": "EU-2",
                "config": {"address": "10.9.0.2/24"},
            },
            {
                "id": "if_us_1",
                "name": "US-1",
                "config": {"address": "10.10.0.2/32"},
            },
        ]
        _, warnings = validate_interface_payload(
            name="EU-3",
            protocol="awg2",
            config=_make_interface_config(address="10.9.0.2/32"),
            existing_interfaces=existing,
        )
        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0]["code"], "DUPLICATE_UPSTREAM_IP")
        self.assertEqual(
            warnings[0]["conflicting_interface_ids"],
            ["if_eu_1", "if_eu_2"],
        )

        # Updating if_eu_1 itself only warns about if_eu_2
        _, edit_warnings = validate_interface_payload(
            name="EU-1",
            protocol="awg2",
            config=_make_interface_config(address="10.9.0.2/32"),
            existing_interfaces=existing,
            current_id="if_eu_1",
        )
        self.assertEqual(len(edit_warnings), 1)
        self.assertEqual(
            edit_warnings[0]["conflicting_interface_ids"],
            ["if_eu_2"],
        )

        # Updating unique if_us_1 produces zero warnings
        _, no_warnings = validate_interface_payload(
            name="US-1",
            protocol="awg2",
            config=_make_interface_config(address="10.10.0.2/32"),
            existing_interfaces=existing,
            current_id="if_us_1",
        )
        self.assertEqual(no_warnings, [])

    def test_invalid_interface_config_fields(self) -> None:
        short_key = base64.b64encode(b"\x11" * 16).decode("ascii")
        missing_param = _make_awg_params()
        del missing_param["i5"]

        bad_cases: list[tuple[str, dict[str, Any]]] = [
            ("empty name", {"name": "   "}),
            ("non-bool enabled", {"enabled": 1}),
            ("bad protocol", {"protocol": "wireguard"}),
            ("non-mapping config", {"config": "invalid"}),
            ("missing config key", {"config": {"address": "10.9.0.2/32"}}),
            ("ipv6 address", {"config": _make_interface_config(address="fd00::2/64")}),
            ("bad cidr prefix", {"config": _make_interface_config(address="10.9.0.2/33")}),
            ("empty private_key", {"config": _make_interface_config(private_key="")}),
            ("short public_key", {"config": _make_interface_config(public_key=short_key)}),
            ("invalid base64 psk", {"config": _make_interface_config(preshared_key="not_base64!")}),
            ("ipv6 endpoint_host", {"config": _make_interface_config(endpoint_host="2001:db8::1")}),
            ("bracketed ipv6 host", {"config": _make_interface_config(endpoint_host="[2001:db8::1]")}),
            ("host with port", {"config": _make_interface_config(endpoint_host="example.invalid:51820")}),
            ("malformed ipv4 host", {"config": _make_interface_config(endpoint_host="999.1.1.1")}),
            ("numeric tld host", {"config": _make_interface_config(endpoint_host="vpn.123")}),
            ("leading hyphen host", {"config": _make_interface_config(endpoint_host="-bad.example.invalid")}),
            ("port 0", {"config": _make_interface_config(endpoint_port=0)}),
            ("port 65536", {"config": _make_interface_config(endpoint_port=65536)}),
            ("bool port", {"config": _make_interface_config(endpoint_port=True)}),
            ("bool keepalive", {"config": _make_interface_config(persistent_keepalive=True)}),
            ("mtu too low", {"config": _make_interface_config(mtu=575)}),
            ("mtu too high", {"config": _make_interface_config(mtu=9001)}),
            ("missing awg key", {"config": _make_interface_config(awg_params=missing_param)}),
            (
                "extra awg key",
                {"config": _make_interface_config(awg_params={**_make_awg_params(), "extra": 1})},
            ),
            (
                "negative awg int",
                {"config": _make_interface_config(awg_params=_make_awg_params(jc=-1))},
            ),
            (
                "jmin > jmax",
                {"config": _make_interface_config(awg_params=_make_awg_params(jmin=80, jmax=70))},
            ),
            (
                "inverted h1 range",
                {"config": _make_interface_config(awg_params=_make_awg_params(h1="200-100"))},
            ),
            (
                "negative h1",
                {"config": _make_interface_config(awg_params=_make_awg_params(h1="-5"))},
            ),
            (
                "uint32 overflow h1",
                {"config": _make_interface_config(awg_params=_make_awg_params(h1="4294967296"))},
            ),
            (
                "newline in i1",
                {"config": _make_interface_config(awg_params=_make_awg_params(i1="ok\nPostUp = bad"))},
            ),
        ]

        for label, overrides in bad_cases:
            with self.subTest(case=label):
                kwargs: dict[str, Any] = {
                    "name": "EU-1",
                    "protocol": "awg2",
                    "config": _make_interface_config(),
                }
                kwargs.update(overrides)
                with self.assertRaises(BadRequestError) as ctx:
                    validate_interface_payload(**kwargs)
                self.assertEqual(ctx.exception.http_status, 400)


class TableValidationTests(unittest.TestCase):
    """Tests for validate_table_payload."""

    def setUp(self) -> None:
        self.existing_interfaces = [
            {"id": "if_1", "name": "EU-1"},
            {"id": "if_2", "name": "EU-2"},
        ]

    def test_valid_table_payload(self) -> None:
        result = validate_table_payload(
            "  Основной пул  ",
            ["if_1", " if_2 "],
            existing_interfaces=self.existing_interfaces,
        )
        self.assertEqual(
            result,
            {"name": "Основной пул", "interface_ids": ["if_1", "if_2"], "enabled": True},
        )

        disabled = validate_table_payload(
            "Резерв",
            ["if_2"],
            existing_interfaces=self.existing_interfaces,
            enabled=False,
        )
        self.assertEqual(
            disabled,
            {"name": "Резерв", "interface_ids": ["if_2"], "enabled": False},
        )

    def test_invalid_table_enabled_raises_bad_request(self) -> None:
        for bad_enabled in ("yes", "true", 1, 0, None):
            with self.subTest(enabled=bad_enabled):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_table_payload(
                        "Пул",
                        ["if_1"],
                        existing_interfaces=self.existing_interfaces,
                        enabled=bad_enabled,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.details.get("field"), "enabled")

    def test_invalid_table_name_empty_or_duplicates(self) -> None:
        with self.assertRaises(BadRequestError):
            validate_table_payload(
                "   ",
                ["if_1"],
                existing_interfaces=self.existing_interfaces,
            )

        with self.assertRaises(BadRequestError):
            validate_table_payload(
                "Пул",
                [],
                existing_interfaces=self.existing_interfaces,
            )

        with self.assertRaises(BadRequestError):
            validate_table_payload(
                "Пул",
                "if_1",  # bare string instead of list
                existing_interfaces=self.existing_interfaces,
            )

        with self.assertRaises(BadRequestError):
            validate_table_payload(
                "Пул",
                ["if_1", "if_1"],
                existing_interfaces=self.existing_interfaces,
            )

    def test_unknown_interface_raises_unknown_interface_code(self) -> None:
        with self.assertRaises(BadRequestError) as ctx:
            validate_table_payload(
                "Пул",
                ["if_1", "if_missing"],
                existing_interfaces=self.existing_interfaces,
            )
        self.assertEqual(ctx.exception.http_status, 400)
        self.assertEqual(ctx.exception.code, "UNKNOWN_INTERFACE")
        self.assertEqual(ctx.exception.details, {"unknown_ids": ["if_missing"]})


class IpsetValidationTests(unittest.TestCase):
    """Tests for validate_ipset_id and validate_ipset_payload."""

    def test_validate_ipset_id(self) -> None:
        self.assertEqual(validate_ipset_id("set_services_01"), "set_services_01")
        self.assertEqual(validate_ipset_id("a" * 20), "a" * 20)

        invalid_ids: list[Any] = [
            "",
            "a" * 21,
            "Set_Services",
            "set-services",
            "550e8400-e29b-41d4-a716-446655440000",
            " set_1",
            "set 1",
            None,
            123,
        ]
        for bad_id in invalid_ids:
            with self.subTest(ipset_id=bad_id):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_ipset_id(bad_id)
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_IPSET_ID")

    def test_validate_ipset_payload_valid_combinations(self) -> None:
        with_id = validate_ipset_payload(
            "  Целевые сервисы ",
            [
                "  https://example.invalid/list1.txt ",
                "",
                "   ",
                "http://198.51.100.10:8080/list2.txt",
                "https://example.invalid/list1.txt",
            ],
            [
                "# comment",
                "2001:db8::/32",
                "198.51.100.42/24",
                "203.0.113.5",
            ],
            ipset_id="set_services",
        )
        self.assertEqual(
            with_id,
            {
                "id": "set_services",
                "name": "Целевые сервисы",
                "enabled": True,
                "mode": "static",
                "urls": [
                    "https://example.invalid/list1.txt",
                    "http://198.51.100.10:8080/list2.txt",
                ],
                "manual_entries": [
                    "198.51.100.0/24",
                    "203.0.113.5",
                ],
                "domain_group_ids": [],
                "dynamic_ttl": DEFAULT_DYNAMIC_IPSET_TTL,
            },
        )

        without_id = validate_ipset_payload(
            "Только ручной список",
            [],
            ["203.0.113.99"],
        )
        self.assertNotIn("id", without_id)
        self.assertIs(without_id["enabled"], True)
        self.assertEqual(without_id["urls"], [])
        self.assertEqual(without_id["manual_entries"], ["203.0.113.99"])

    def test_validate_ipset_payload_invalid_urls(self) -> None:
        bad_urls: list[Any] = [
            ["ftp://example.invalid/list.txt"],
            ["file:///etc/passwd"],
            ["https:///missing-netloc"],
            ["https://:8080/missing-host"],
            ["https://example.invalid:99999/bad-port"],
            ["https://example.invalid/with space.txt"],
            ["just_text"],
            "https://example.invalid/not-a-list.txt",
            [123],
        ]
        for urls in bad_urls:
            with self.subTest(urls=urls):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_ipset_payload("Список", urls, ["203.0.113.1"])
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_IPSET_URL")

    def test_validate_ipset_payload_empty_sources(self) -> None:
        with self.assertRaises(BadRequestError) as ctx:
            validate_ipset_payload(
                "Пустой список",
                ["", "   "],
                ["# только комментарий", "2001:db8::1"],
            )
        self.assertEqual(ctx.exception.http_status, 400)
        self.assertEqual(ctx.exception.code, "EMPTY_IPSET_SOURCES")

    def test_validate_ipset_payload_dict_static_and_dynamic(self) -> None:
        dgs = [
            {"id": "dg_youtube", "name": "YouTube"},
            {"id": "dg_openai", "name": "OpenAI"},
        ]

        # Mapping without mode defaults to static
        static_res = validate_ipset_payload(
            {
                "name": "Статический",
                "manual_entries": ["203.0.113.10"],
            },
            domain_groups=dgs,
        )
        self.assertEqual(static_res["mode"], "static")
        self.assertEqual(static_res["domain_group_ids"], [])
        self.assertEqual(static_res["dynamic_ttl"], DEFAULT_DYNAMIC_IPSET_TTL)

        # mode=None also defaults to static
        static_none = validate_ipset_payload(
            {
                "name": "Статический None",
                "mode": None,
                "manual_entries": ["203.0.113.11"],
            }
        )
        self.assertEqual(static_none["mode"], "static")

        # Static with non-empty domain_group_ids rejected
        with self.assertRaises(BadRequestError) as ctx_static_dg:
            validate_ipset_payload(
                {
                    "name": "Смешанный",
                    "mode": "static",
                    "manual_entries": ["203.0.113.10"],
                    "domain_group_ids": ["dg_youtube"],
                },
                domain_groups=dgs,
            )
        self.assertEqual(ctx_static_dg.exception.http_status, 400)

        # Valid dynamic ipset
        dyn_res = validate_ipset_payload(
            {
                "id": "set_yt_dyn",
                "name": "  YouTube Dynamic  ",
                "mode": "dynamic",
                "domain_group_ids": ["dg_youtube", "dg_openai"],
                "dynamic_ttl": 3600,
            },
            domain_groups=dgs,
        )
        self.assertEqual(
            dyn_res,
            {
                "id": "set_yt_dyn",
                "name": "YouTube Dynamic",
                "enabled": True,
                "mode": "dynamic",
                "urls": [],
                "manual_entries": [],
                "domain_group_ids": ["dg_youtube", "dg_openai"],
                "dynamic_ttl": 3600,
            },
        )

        # Dynamic with default TTL
        dyn_default_ttl = validate_ipset_payload(
            {
                "name": "Default TTL",
                "mode": "dynamic",
                "domain_group_ids": ["dg_youtube"],
            },
            domain_groups=dgs,
        )
        self.assertEqual(dyn_default_ttl["dynamic_ttl"], DEFAULT_DYNAMIC_IPSET_TTL)

        # Dynamic with urls or manual_entries rejected
        for bad_static in (
            {"urls": ["https://example.invalid/a.txt"]},
            {"manual_entries": ["203.0.113.1"]},
        ):
            with self.subTest(bad_static=bad_static):
                with self.assertRaises(BadRequestError):
                    validate_ipset_payload(
                        {
                            "name": "Bad Dyn",
                            "mode": "dynamic",
                            "domain_group_ids": ["dg_youtube"],
                            **bad_static,
                        },
                        domain_groups=dgs,
                    )

        # Dynamic with empty domain_group_ids rejected
        with self.assertRaises(BadRequestError):
            validate_ipset_payload(
                {
                    "name": "Empty DG",
                    "mode": "dynamic",
                    "domain_group_ids": [],
                },
                domain_groups=dgs,
            )

        # Dynamic with unknown domain_group_id rejected
        with self.assertRaises(BadRequestError) as ctx_unknown:
            validate_ipset_payload(
                {
                    "name": "Unknown DG",
                    "mode": "dynamic",
                    "domain_group_ids": ["dg_missing"],
                },
                domain_groups=dgs,
            )
        self.assertEqual(ctx_unknown.exception.code, "UNKNOWN_DOMAIN_GROUP")
        self.assertEqual(ctx_unknown.exception.details["unknown_ids"], ["dg_missing"])

        # Dynamic with invalid TTL or invalid mode rejected
        for bad_ttl in (59, 604801, True, "3600"):
            with self.subTest(dynamic_ttl=bad_ttl):
                with self.assertRaises(BadRequestError):
                    validate_ipset_payload(
                        {
                            "name": "Bad TTL",
                            "mode": "dynamic",
                            "domain_group_ids": ["dg_youtube"],
                            "dynamic_ttl": bad_ttl,
                        },
                        domain_groups=dgs,
                    )

        with self.assertRaises(BadRequestError) as ctx_mode:
            validate_ipset_payload(
                {
                    "name": "Bad Mode",
                    "mode": "hybrid",
                    "manual_entries": ["203.0.113.1"],
                }
            )
        self.assertEqual(ctx_mode.exception.code, "INVALID_IPSET_MODE")

    def test_validate_ipset_payload_enabled_flag(self) -> None:
        dgs = [{"id": "dg_youtube", "name": "YouTube"}]

        # Positional form: default True, explicit False, invalid type
        pos_default = validate_ipset_payload("Pos Default", [], ["203.0.113.1"])
        self.assertIs(pos_default["enabled"], True)

        pos_disabled = validate_ipset_payload(
            "Pos Disabled",
            [],
            ["203.0.113.1"],
            enabled=False,
        )
        self.assertIs(pos_disabled["enabled"], False)

        # Mapping form (static & dynamic): default True, None -> True, explicit False, kwarg override
        map_none = validate_ipset_payload(
            {"name": "Map None", "manual_entries": ["203.0.113.1"], "enabled": None}
        )
        self.assertIs(map_none["enabled"], True)

        map_disabled_static = validate_ipset_payload(
            {"name": "Map Static Off", "manual_entries": ["203.0.113.1"], "enabled": False}
        )
        self.assertIs(map_disabled_static["enabled"], False)

        map_disabled_dyn = validate_ipset_payload(
            {
                "name": "Map Dyn Off",
                "mode": "dynamic",
                "domain_group_ids": ["dg_youtube"],
                "enabled": False,
            },
            domain_groups=dgs,
        )
        self.assertIs(map_disabled_dyn["enabled"], False)

        kwarg_override = validate_ipset_payload(
            {"name": "Override", "manual_entries": ["203.0.113.1"], "enabled": True},
            enabled=False,
        )
        self.assertIs(kwarg_override["enabled"], False)

        # Invalid enabled values raise BadRequestError
        for bad_enabled in ("yes", "false", 1, 0):
            with self.subTest(source="mapping", enabled=bad_enabled):
                with self.assertRaises(BadRequestError) as ctx_map:
                    validate_ipset_payload(
                        {
                            "name": "Bad Enabled",
                            "manual_entries": ["203.0.113.1"],
                            "enabled": bad_enabled,
                        }
                    )
                self.assertEqual(ctx_map.exception.http_status, 400)
                self.assertEqual(ctx_map.exception.details.get("field"), "enabled")

            with self.subTest(source="kwarg", enabled=bad_enabled):
                with self.assertRaises(BadRequestError) as ctx_kw:
                    validate_ipset_payload(
                        "Bad Enabled",
                        [],
                        ["203.0.113.1"],
                        enabled=bad_enabled,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx_kw.exception.http_status, 400)
                self.assertEqual(ctx_kw.exception.details.get("field"), "enabled")


class RouteValidationTests(unittest.TestCase):
    """Tests for validate_route_payload."""

    def setUp(self) -> None:
        self.clients = [
            {"id": "c_active", "name": "Смартфон", "present_in_amnezia": True},
            {"id": "c_removed", "name": "Старый планшет", "present_in_amnezia": False},
        ]
        self.ipsets = [
            {"id": "set_1", "name": "Сервисы"},
            {"id": "set_2", "name": "Медиа"},
        ]
        self.tables = [
            {"id": "tbl_main", "name": "Основной пул"},
        ]

    def test_valid_route_actions_and_priorities(self) -> None:
        payload_tbl, warnings = validate_route_payload(
            name="  Маршрут через пул ",
            priority="10.25",
            action="table",
            table_id=" tbl_main ",
            client_ids=["c_active"],
            ipset_ids=["set_1", "set_2"],
            enabled=True,
            existing_clients=self.clients,
            existing_ipsets=self.ipsets,
            existing_tables=self.tables,
        )
        self.assertEqual(warnings, [])
        self.assertEqual(
            payload_tbl,
            {
                "name": "Маршрут через пул",
                "priority": 10.25,
                "enabled": True,
                "client_ids": ["c_active"],
                "ipset_ids": ["set_1", "set_2"],
                "action": "table",
                "table_id": "tbl_main",
            },
        )

        for act, raw_tbl in (("direct", None), ("drop", ""), ("direct", "   ")):
            with self.subTest(action=act, table_id=raw_tbl):
                payload, route_warnings = validate_route_payload(
                    name="Прямой или блок",
                    priority=0,
                    action=act,
                    table_id=raw_tbl,
                    client_ids=[],
                    ipset_ids=[],
                    enabled=False,
                    existing_clients=self.clients,
                    existing_ipsets=self.ipsets,
                    existing_tables=self.tables,
                )
                self.assertEqual(route_warnings, [])
                self.assertEqual(payload["priority"], 0.0)
                self.assertEqual(payload["action"], act)
                self.assertIsNone(payload["table_id"])
                self.assertEqual(payload["client_ids"], [])
                self.assertEqual(payload["ipset_ids"], [])
                self.assertIs(payload["enabled"], False)

    def test_invalid_priorities_rejected(self) -> None:
        bad_priorities: list[Any] = [
            True,
            False,
            -1,
            -0.01,
            "-5",
            10.125,
            "10.001",
            "10.500",
            float("nan"),
            float("inf"),
            float("-inf"),
            "NaN",
            "Infinity",
            "1e30",
            "1e500",
            "",
            "   ",
            "abc",
            None,
        ]
        for bad_prio in bad_priorities:
            with self.subTest(priority=bad_prio):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_route_payload(
                        name="Route",
                        priority=bad_prio,
                        action="direct",
                        existing_clients=self.clients,
                        existing_ipsets=self.ipsets,
                        existing_tables=self.tables,
                    )
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "INVALID_PRIORITY")

    def test_missing_client_in_amnezia_produces_warning(self) -> None:
        _, warnings = validate_route_payload(
            name="Маршрут со старым клиентом",
            priority=5.5,
            action="direct",
            client_ids=["c_active", "c_removed"],
            existing_clients=self.clients,
            existing_ipsets=self.ipsets,
            existing_tables=self.tables,
        )
        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0]["code"], "CLIENT_MISSING_IN_AMNEZIA")
        self.assertEqual(warnings[0]["missing_client_ids"], ["c_removed"])

    def test_unknown_entities_and_action_table_constraints(self) -> None:
        with self.assertRaises(BadRequestError) as ctx_client:
            validate_route_payload(
                name="R",
                priority=1,
                action="direct",
                client_ids=["c_unknown"],
                existing_clients=self.clients,
            )
        self.assertEqual(ctx_client.exception.code, "UNKNOWN_CLIENT")

        with self.assertRaises(BadRequestError) as ctx_ipset:
            validate_route_payload(
                name="R",
                priority=1,
                action="direct",
                ipset_ids=["set_unknown"],
                existing_ipsets=self.ipsets,
            )
        self.assertEqual(ctx_ipset.exception.code, "UNKNOWN_IPSET")

        with self.assertRaises(BadRequestError) as ctx_action:
            validate_route_payload(
                name="R",
                priority=1,
                action="reject",
            )
        self.assertEqual(ctx_action.exception.code, "INVALID_ROUTE_ACTION")

        for missing_tbl in (None, "", "tbl_nonexistent"):
            with self.subTest(table_id=missing_tbl):
                with self.assertRaises(BadRequestError) as ctx_tbl:
                    validate_route_payload(
                        name="R",
                        priority=1,
                        action="table",
                        table_id=missing_tbl,
                        existing_tables=self.tables,
                    )
                self.assertEqual(ctx_tbl.exception.code, "UNKNOWN_TABLE")

        for act in ("direct", "drop"):
            with self.subTest(action=act):
                with self.assertRaises(BadRequestError) as ctx_unexp:
                    validate_route_payload(
                        name="R",
                        priority=1,
                        action=act,
                        table_id="tbl_main",
                        existing_tables=self.tables,
                    )
                self.assertEqual(ctx_unexp.exception.code, "UNEXPECTED_TABLE_ID")


class ReferentialIntegrityTests(unittest.TestCase):
    """Tests for 409 Conflict referential integrity checks on delete."""

    def test_check_interface_not_in_use(self) -> None:
        tables = [
            {"id": "tbl_eu", "name": "Европа", "interface_ids": ["if_1", "if_2"]},
            {"id": "tbl_backup", "name": "Резерв", "interface_ids": ["if_2"]},
        ]
        # Unused interface passes silently
        check_interface_not_in_use("if_unused", tables)

        with self.assertRaises(ConflictError) as ctx:
            check_interface_not_in_use("if_2", tables)
        err = ctx.exception
        self.assertEqual(err.http_status, 409)
        self.assertEqual(err.code, "ENTITY_IN_USE")
        self.assertEqual(
            err.details,
            {
                "used_by": ["tbl_eu", "tbl_backup"],
                "used_by_names": ["Европа", "Резерв"],
            },
        )
        self.assertIn("Европа", err.message)
        self.assertIn("Резерв", err.message)

    def test_check_table_not_in_use_includes_disabled_routes(self) -> None:
        routes = [
            {
                "id": "r_active",
                "name": "Активный маршрут",
                "enabled": True,
                "action": "table",
                "table_id": "tbl_1",
            },
            {
                "id": "r_disabled",
                "name": "Отключённый маршрут",
                "enabled": False,
                "action": "table",
                "table_id": "tbl_1",
            },
            {
                "id": "r_direct",
                "name": "Прямой",
                "enabled": True,
                "action": "direct",
                "table_id": None,
            },
        ]
        check_table_not_in_use("tbl_unused", routes)

        with self.assertRaises(ConflictError) as ctx:
            check_table_not_in_use("tbl_1", routes)
        err = ctx.exception
        self.assertEqual(err.http_status, 409)
        self.assertEqual(err.code, "ENTITY_IN_USE")
        self.assertEqual(
            err.details,
            {
                "used_by": ["r_active", "r_disabled"],
                "used_by_names": ["Активный маршрут", "Отключённый маршрут"],
            },
        )
        self.assertIn("Отключённый маршрут", err.message)

    def test_check_ipset_not_in_use_includes_disabled_routes(self) -> None:
        routes = [
            {
                "id": "r_1",
                "name": "Правило 1",
                "enabled": False,
                "ipset_ids": ["set_a", "set_b"],
            },
            {
                "id": "r_2",
                "name": "Правило 2",
                "enabled": True,
                "ipset_ids": [],
            },
        ]
        check_ipset_not_in_use("set_unused", routes)

        with self.assertRaises(ConflictError) as ctx:
            check_ipset_not_in_use("set_b", routes)
        err = ctx.exception
        self.assertEqual(err.http_status, 409)
        self.assertEqual(err.code, "ENTITY_IN_USE")
        self.assertEqual(
            err.details,
            {
                "used_by": ["r_1"],
                "used_by_names": ["Правило 1"],
            },
        )
        self.assertIn("Правило 1", err.message)

    def test_check_domain_group_not_in_use(self) -> None:
        ipsets = [
            {
                "id": "set_yt",
                "name": "YouTube Dynamic",
                "mode": "dynamic",
                "domain_group_ids": ["dg_youtube", "dg_google"],
            },
            {
                "id": "set_static",
                "name": "Static",
                "mode": "static",
                "domain_group_ids": [],
            },
        ]
        check_domain_group_not_in_use("dg_unused", ipsets)

        with self.assertRaises(ConflictError) as ctx:
            check_domain_group_not_in_use("dg_youtube", ipsets)
        err = ctx.exception
        self.assertEqual(err.http_status, 409)
        self.assertEqual(err.code, "ENTITY_IN_USE")
        self.assertEqual(
            err.details,
            {
                "used_by": ["set_yt"],
                "used_by_names": ["YouTube Dynamic"],
            },
        )


class DomainGroupAndDnsValidationTests(unittest.TestCase):
    """Tests for domain normalization, domain groups, and DNS validation."""

    def test_normalize_domain_entry_valid_cases(self) -> None:
        cases = [
            ("youtube.com", "youtube.com"),
            ("  YouTube.COM.  ", "youtube.com"),
            ("*.googlevideo.com", "googlevideo.com"),
            (".ytimg.com", "ytimg.com"),
            ("domain:youtu.be", "youtu.be"),
            ("DOMAIN:API.OpenAI.com.", "api.openai.com"),
            ("full:www.example.org # inline comment", "www.example.org"),
            ("FULL:*.sub-1.example-test.io", "sub-1.example-test.io"),
            ("a.b.c.d.co", "a.b.c.d.co"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_domain_entry(raw), expected)

    def test_normalize_domain_entry_invalid_cases(self) -> None:
        invalid_entries: list[Any] = [
            "",
            "   ",
            "# just comment",
            None,
            123,
            "localhost",
            "regexp:.*youtube.*",
            "keyword:google",
            "include:other-list",
            "https://youtube.com",
            "youtube.com/watch",
            "youtube.com:443",
            "bad domain.com",
            "1.1.1.1",
            "192.168.1.1",
            "2001:db8::1",
            "example.123",
            "-bad.example.com",
            "bad-.example.com",
            "bad_underscore.example.com",
            "example..com",
            "example.com..",
            "a" * 64 + ".com",
            ("a." * 127) + "com",  # > 253 chars
            "пример.рф",
        ]
        for bad in invalid_entries:
            with self.subTest(entry=bad):
                with self.assertRaises(ValueError):
                    normalize_domain_entry(bad)

    def test_parse_domain_entries_strict_and_non_strict(self) -> None:
        lines = [
            "# header",
            "   ",
            "*.YouTube.com",
            "domain:youtube.com # duplicate after normalization",
            "full:googlevideo.com.",
            ".ytimg.com",
        ]
        self.assertEqual(
            parse_domain_entries(lines, strict_syntax=True),
            ["youtube.com", "googlevideo.com", "ytimg.com"],
        )

        with self.assertRaises(BadRequestError) as ctx:
            parse_domain_entries(["youtube.com", "regexp:^foo$"], strict_syntax=True)
        self.assertEqual(ctx.exception.http_status, 400)
        self.assertEqual(ctx.exception.code, "INVALID_DOMAIN_ENTRY")

        mixed: list[Any] = [
            "youtube.com",
            "regexp:^foo$",
            "1.1.1.1",
            "https://example.com/path",
            None,
            "*.openai.com # ok",
        ]
        self.assertEqual(
            parse_domain_entries(mixed, strict_syntax=False),
            ["youtube.com", "openai.com"],
        )

    def test_validate_domain_group_id_and_payload(self) -> None:
        self.assertEqual(validate_domain_group_id("dg_youtube"), "dg_youtube")
        self.assertEqual(validate_domain_group_id("a" * 20), "a" * 20)

        for bad_id in ("", "a" * 21, "DG_Upper", "dg-dash", "dg 1", None, 42):
            with self.subTest(dg_id=bad_id):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_domain_group_id(bad_id)
                self.assertEqual(ctx.exception.code, "INVALID_DOMAIN_GROUP_ID")

        valid = validate_domain_group_payload(
            {
                "id": "dg_youtube",
                "name": "  YouTube  ",
                "urls": [
                    "https://example.invalid/yt.txt",
                    "https://example.invalid/yt.txt",
                    "",
                ],
                "manual_domains": ["*.youtube.com", "domain:youtu.be"],
            }
        )
        self.assertEqual(
            valid,
            {
                "id": "dg_youtube",
                "name": "YouTube",
                "enabled": True,
                "urls": ["https://example.invalid/yt.txt"],
                "manual_domains": ["youtube.com", "youtu.be"],
            },
        )

        # Explicit enabled=False and enabled=None (defaults to True)
        dg_disabled = validate_domain_group_payload(
            {
                "name": "Disabled DG",
                "manual_domains": ["example.com"],
                "enabled": False,
            }
        )
        self.assertIs(dg_disabled["enabled"], False)

        dg_none_enabled = validate_domain_group_payload(
            {
                "name": "None Enabled DG",
                "manual_domains": ["example.com"],
                "enabled": None,
            }
        )
        self.assertIs(dg_none_enabled["enabled"], True)

        for bad_enabled in ("yes", "true", 1, 0):
            with self.subTest(enabled=bad_enabled):
                with self.assertRaises(BadRequestError) as ctx_en:
                    validate_domain_group_payload(
                        {
                            "name": "Bad Enabled DG",
                            "manual_domains": ["example.com"],
                            "enabled": bad_enabled,
                        }
                    )
                self.assertEqual(ctx_en.exception.http_status, 400)
                self.assertEqual(ctx_en.exception.details.get("field"), "enabled")

        with self.assertRaises(BadRequestError) as ctx_empty:
            validate_domain_group_payload(
                {
                    "name": "Пустая",
                    "urls": [],
                    "manual_domains": ["# only comment"],
                }
            )
        self.assertEqual(ctx_empty.exception.code, "EMPTY_DOMAIN_GROUP_SOURCES")

    def test_validate_dns_payload(self) -> None:
        defaults = validate_dns_payload({})
        self.assertEqual(
            defaults,
            {
                "enabled": False,
                "upstream_servers": ["1.1.1.1", "8.8.8.8"],
                "listen_port": 5353,
                "block_doh_canaries": True,
            },
        )

        custom = validate_dns_payload(
            {
                "enabled": True,
                "upstream_servers": [" 9.9.9.9 ", "1.0.0.1", "9.9.9.9"],
                "listen_port": 1053,
                "block_doh_canaries": False,
            }
        )
        self.assertEqual(
            custom,
            {
                "enabled": True,
                "upstream_servers": ["9.9.9.9", "1.0.0.1"],
                "listen_port": 1053,
                "block_doh_canaries": False,
            },
        )

        invalid_payloads: list[dict[str, Any]] = [
            {"enabled": "yes"},
            {"upstream_servers": []},
            {"upstream_servers": ["2606:4700:4700::1111"]},
            {"upstream_servers": ["1.1.1.1/32"]},
            {"upstream_servers": ["not-an-ip"]},
            {"upstream_servers": "1.1.1.1"},
            {"listen_port": 53},
            {"listen_port": 65536},
            {"listen_port": True},
            {"block_doh_canaries": 1},
        ]
        for bad in invalid_payloads:
            with self.subTest(payload=bad):
                with self.assertRaises(BadRequestError):
                    validate_dns_payload(bad)

    def test_validate_traffic_log_payload(self) -> None:
        # Empty payload -> defaults
        self.assertEqual(
            validate_traffic_log_payload({}),
            {"enabled": False, "sni_enabled": True},
        )

        # Full explicit payload + extra fields stripped
        self.assertEqual(
            validate_traffic_log_payload(
                {"enabled": True, "sni_enabled": False, "extra_key": "ignored"}
            ),
            {"enabled": True, "sni_enabled": False},
        )

        # Partial update preserving existing values
        existing = {"enabled": True, "sni_enabled": False}
        self.assertEqual(
            validate_traffic_log_payload({}, existing=existing),
            {"enabled": True, "sni_enabled": False},
        )
        self.assertEqual(
            validate_traffic_log_payload({"enabled": False}, existing=existing),
            {"enabled": False, "sni_enabled": False},
        )
        self.assertEqual(
            validate_traffic_log_payload({"sni_enabled": True}, existing=existing),
            {"enabled": True, "sni_enabled": True},
        )
        # Partial existing falls back to defaults for missing keys
        self.assertEqual(
            validate_traffic_log_payload({}, existing={"enabled": True}),
            {"enabled": True, "sni_enabled": True},
        )
        self.assertEqual(
            validate_traffic_log_payload({}, existing={"sni_enabled": False}),
            {"enabled": False, "sni_enabled": False},
        )

        # Non-mapping payload rejected
        for bad_payload in (None, [], "true", 123, True):
            with self.subTest(bad_payload=bad_payload):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_traffic_log_payload(bad_payload)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.http_status, 400)

        # Invalid types for enabled / sni_enabled rejected (including int, str, None)
        invalid_field_payloads: list[dict[str, Any]] = [
            {"enabled": "true"},
            {"enabled": "false"},
            {"enabled": 1},
            {"enabled": 0},
            {"enabled": None},
            {"enabled": []},
            {"sni_enabled": "true"},
            {"sni_enabled": 1},
            {"sni_enabled": 0},
            {"sni_enabled": None},
            {"sni_enabled": {}},
        ]
        for bad in invalid_field_payloads:
            with self.subTest(payload=bad):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_traffic_log_payload(bad, existing=existing)
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertTrue(ctx.exception.message)

    def test_validate_server_payload(self) -> None:
        # Missing key, None, empty/whitespace string -> None
        for payload in (
            {},
            {"network_capacity_mbps": None},
            {"network_capacity_mbps": ""},
            {"network_capacity_mbps": "   "},
            {"network_capacity_mbps": None, "extra": "ignored"},
        ):
            with self.subTest(payload=payload):
                self.assertEqual(
                    validate_server_payload(payload),
                    {"network_capacity_mbps": None},
                )

        # Valid numeric and string inputs, boundaries, and rounding/type normalization
        valid_cases: list[tuple[Any, int | float, type]] = [
            (1, 1, int),
            ("1", 1, int),
            (1.0, 1, int),
            (1000, 1000, int),
            (1000.0, 1000, int),
            ("500", 500, int),
            (" 500.00 ", 500, int),
            ("250.5", 250.5, float),
            (250.567, 250.57, float),
            (100000, 100000, int),
            ("100000", 100000, int),
            (100000.0, 100000, int),
        ]
        for raw_val, expected_val, expected_type in valid_cases:
            with self.subTest(raw_val=raw_val):
                res = validate_server_payload({"network_capacity_mbps": raw_val, "extra": 1})
                self.assertEqual(res, {"network_capacity_mbps": expected_val})
                self.assertIs(type(res["network_capacity_mbps"]), expected_type)

        # Non-mapping payload rejected
        for bad_payload in (None, [], "1000", 1000, True):
            with self.subTest(bad_payload=bad_payload):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_server_payload(bad_payload)
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "VALIDATION_ERROR")

        # Invalid network_capacity_mbps values rejected
        invalid_values: list[Any] = [
            True,
            False,
            0,
            0.5,
            0.999,
            -5,
            100000.01,
            100001,
            "0",
            "-5",
            "100001",
            "bad",
            "100,5",
            "1_000",
            float("nan"),
            float("inf"),
            float("-inf"),
            "NaN",
            "Infinity",
            "-Infinity",
            10**400,
            [],
            {},
        ]
        for bad_val in invalid_values:
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(BadRequestError) as ctx:
                    validate_server_payload({"network_capacity_mbps": bad_val})
                self.assertEqual(ctx.exception.http_status, 400)
                self.assertEqual(ctx.exception.code, "VALIDATION_ERROR")
                self.assertEqual(ctx.exception.details.get("field"), "server.network_capacity_mbps")
                self.assertTrue(ctx.exception.message)


if __name__ == "__main__":
    unittest.main()
