"""Unit tests for mynet.constants and mynet.env."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import os
import re
import unittest
from unittest.mock import patch

import mynet
from mynet import constants
from mynet.constants import (
    ALL_AWG_PARAM_KEYS,
    AWG1_INT_PARAM_KEYS,
    AWG2_INIT_PARAM_KEYS,
    AWG2_INT_PARAM_KEYS,
    AWG_HEADER_PARAM_KEYS,
    BLACKHOLE_ROUTE_TABLE,
    CONNMARK_HIGH_MASK,
    CONNMARK_LOW_MASK,
    IPSET_ID_MAX_LEN,
    IPSET_ID_REGEX,
    IPSET_MAXNAMELEN,
    IPSET_PREFIX,
    IPSET_TMP_PREFIX,
    ROUTE_TABLE_MAX,
    ROUTE_TABLE_MIN,
    BadRequestError,
    ConflictError,
    MyNetError,
    NotFoundError,
    UnauthorizedError,
)
from mynet.env import EnvConfig, load_env_config


class ConstantsAndErrorsTests(unittest.TestCase):
    """Tests for system constants, invariants, and MyNetError hierarchy."""

    def test_package_version(self) -> None:
        self.assertEqual(mynet.__version__, "0.1.0")

    def test_ipset_kernel_name_length_invariant(self) -> None:
        self.assertLessEqual(
            len(IPSET_PREFIX) + IPSET_ID_MAX_LEN,
            IPSET_MAXNAMELEN,
        )
        self.assertLessEqual(
            len(IPSET_TMP_PREFIX) + IPSET_ID_MAX_LEN,
            IPSET_MAXNAMELEN,
        )
        pattern = re.compile(IPSET_ID_REGEX)
        max_id = "a" * IPSET_ID_MAX_LEN
        self.assertIsNotNone(pattern.fullmatch(max_id))
        self.assertLessEqual(len(IPSET_TMP_PREFIX + max_id), IPSET_MAXNAMELEN)
        self.assertIsNone(pattern.fullmatch("a" * (IPSET_ID_MAX_LEN + 1)))
        self.assertIsNone(pattern.fullmatch("Bad-UUID-With-Dashes"))

    def test_network_and_awg_constants(self) -> None:
        self.assertEqual(constants.SCHEMA_VERSION, 1)
        self.assertLess(ROUTE_TABLE_MIN, ROUTE_TABLE_MAX)
        self.assertLess(ROUTE_TABLE_MAX, BLACKHOLE_ROUTE_TABLE)
        self.assertEqual(CONNMARK_LOW_MASK & CONNMARK_HIGH_MASK, 0)
        self.assertEqual(CONNMARK_LOW_MASK | CONNMARK_HIGH_MASK, 0xFFFFFFFF)
        self.assertEqual(
            ALL_AWG_PARAM_KEYS,
            AWG1_INT_PARAM_KEYS
            + AWG2_INT_PARAM_KEYS
            + AWG_HEADER_PARAM_KEYS
            + AWG2_INIT_PARAM_KEYS,
        )
        self.assertEqual(len(ALL_AWG_PARAM_KEYS), 16)

    def test_dns_and_domain_group_constants(self) -> None:
        self.assertEqual(constants.IPSET_MODES, ("static", "dynamic"))
        self.assertEqual(constants.DEFAULT_IPSET_MODE, "static")
        self.assertEqual(constants.DEFAULT_DYNAMIC_IPSET_TTL, 86400)
        self.assertEqual(constants.MIN_DYNAMIC_IPSET_TTL, 60)
        self.assertEqual(constants.MAX_DYNAMIC_IPSET_TTL, 604800)
        self.assertEqual(constants.DOMAIN_GROUP_ID_MAX_LEN, 20)
        self.assertEqual(constants.DOMAIN_GROUP_ID_REGEX, r"^[a-z0-9_]{1,20}$")
        self.assertEqual(constants.DEFAULT_DOMAIN_GROUPS_DIR, "data/domain_groups")
        self.assertEqual(
            constants.DEFAULT_DOMAIN_GROUPS_STATUS_PATH,
            "data/domain_groups/status.json",
        )
        self.assertEqual(constants.DEFAULT_DNS_UPSTREAM_SERVERS, ("1.1.1.1", "8.8.8.8"))
        self.assertEqual(constants.DEFAULT_DNS_LISTEN_PORT, 5353)
        self.assertEqual(constants.MIN_DNS_LISTEN_PORT, 1024)
        self.assertEqual(constants.MAX_DNS_LISTEN_PORT, 65535)
        self.assertEqual(constants.DNSMASQ_CONF_PATH, "/tmp/mynet-dnsmasq.conf")
        self.assertEqual(constants.DNSMASQ_PID_PATH, "/tmp/mynet-dnsmasq.pid")
        self.assertEqual(
            constants.DOH_CANARY_DOMAINS,
            ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"),
        )

    def test_server_network_metrics_constants(self) -> None:
        self.assertEqual(constants.DEFAULT_HOST_SYS_NET_ROOT, "/host/sys/class/net")
        self.assertEqual(constants.MIN_SERVER_NETWORK_CAPACITY_MBPS, 1.0)
        self.assertEqual(constants.MAX_SERVER_NETWORK_CAPACITY_MBPS, 100000.0)

    def test_base_mynet_error_defaults_and_overrides(self) -> None:
        err = MyNetError("Внутренняя ошибка")
        self.assertEqual(str(err), "Внутренняя ошибка")
        self.assertEqual(err.message, "Внутренняя ошибка")
        self.assertEqual(err.code, "INTERNAL_ERROR")
        self.assertEqual(err.http_status, 500)
        self.assertEqual(err.details, {})
        self.assertEqual(
            err.to_dict(),
            {
                "error": "Внутренняя ошибка",
                "code": "INTERNAL_ERROR",
                "details": {},
            },
        )

        source_details = {"step": "apply"}
        custom = MyNetError(
            "Ошибка применения",
            code="APPLY_FAILED",
            http_status=503,
            details=source_details,
        )
        source_details["step"] = "mutated"
        payload = custom.to_dict()
        payload["details"]["step"] = "mutated_again"
        self.assertEqual(custom.code, "APPLY_FAILED")
        self.assertEqual(custom.http_status, 503)
        self.assertEqual(custom.details, {"step": "apply"})

    def test_error_subclasses(self) -> None:
        cases = [
            (BadRequestError, 400, "VALIDATION_ERROR"),
            (UnauthorizedError, 401, "UNAUTHORIZED"),
            (NotFoundError, 404, "NOT_FOUND"),
            (ConflictError, 409, "ENTITY_IN_USE"),
        ]
        for cls, expected_status, expected_code in cases:
            with self.subTest(error_class=cls.__name__):
                err = cls("Описание ошибки", details={"id": "x1"})
                self.assertIsInstance(err, MyNetError)
                self.assertEqual(err.http_status, expected_status)
                self.assertEqual(err.code, expected_code)
                self.assertEqual(
                    err.to_dict(),
                    {
                        "error": "Описание ошибки",
                        "code": expected_code,
                        "details": {"id": "x1"},
                    },
                )

                overridden = cls("Кастомный код", code="CUSTOM_CODE")
                self.assertEqual(overridden.http_status, expected_status)
                self.assertEqual(overridden.code, "CUSTOM_CODE")


class EnvConfigTests(unittest.TestCase):
    """Tests for EnvConfig and load_env_config."""

    def test_defaults_and_to_env_dict(self) -> None:
        cfg = load_env_config({})
        self.assertEqual(cfg, EnvConfig())
        self.assertEqual(cfg.ipset_update_interval, 21600)
        self.assertEqual(cfg.ipset_fetch_timeout, 30)
        self.assertEqual(cfg.ipset_max_response_mb, 32)
        self.assertEqual(cfg.healthcheck_interval, 15)
        self.assertEqual(cfg.healthcheck_ping_target, "1.1.1.1")
        self.assertEqual(cfg.webui_port, 8080)
        self.assertEqual(cfg.session_ttl, 86400)
        self.assertEqual(cfg.dns_upstream_servers, ("1.1.1.1", "8.8.8.8"))
        self.assertEqual(cfg.dns_listen_port, 5353)
        self.assertEqual(cfg.dns_dynamic_default_ttl, 86400)
        self.assertIsNone(cfg.server_network_capacity_mbps)

        self.assertEqual(
            cfg.to_env_dict(),
            {
                "IPSET_UPDATE_INTERVAL": 21600,
                "IPSET_FETCH_TIMEOUT": 30,
                "IPSET_MAX_RESPONSE_MB": 32,
                "HEALTHCHECK_INTERVAL": 15,
                "HEALTHCHECK_PING_TARGET": "1.1.1.1",
                "WEBUI_PORT": 8080,
                "SESSION_TTL": 86400,
                "DNS_UPSTREAM_SERVERS": "1.1.1.1,8.8.8.8",
                "DNS_LISTEN_PORT": 5353,
                "DNS_DYNAMIC_DEFAULT_TTL": 86400,
                "SERVER_NETWORK_CAPACITY_MBPS": "",
            },
        )

    def test_frozen_and_slotted_dataclass(self) -> None:
        cfg = EnvConfig()
        self.assertFalse(hasattr(cfg, "__dict__"))
        with self.assertRaises(FrozenInstanceError):
            cfg.webui_port = 9090  # type: ignore[misc]

    def test_empty_and_whitespace_values_use_defaults_even_in_strict_mode(self) -> None:
        env = {
            "IPSET_UPDATE_INTERVAL": "",
            "IPSET_FETCH_TIMEOUT": "   ",
            "IPSET_MAX_RESPONSE_MB": "\t\n",
            "HEALTHCHECK_INTERVAL": "",
            "HEALTHCHECK_PING_TARGET": "   ",
            "WEBUI_PORT": "",
            "SESSION_TTL": "  ",
            "DNS_UPSTREAM_SERVERS": "   ",
            "DNS_LISTEN_PORT": "",
            "DNS_DYNAMIC_DEFAULT_TTL": "\t",
            "SERVER_NETWORK_CAPACITY_MBPS": "   ",
        }
        cfg = load_env_config(env, strict=True)
        self.assertEqual(cfg, EnvConfig())

    def test_valid_custom_values_and_boundary_minimums(self) -> None:
        env = {
            "IPSET_UPDATE_INTERVAL": "60",
            "IPSET_FETCH_TIMEOUT": "1",
            "IPSET_MAX_RESPONSE_MB": "1",
            "HEALTHCHECK_INTERVAL": "1",
            "HEALTHCHECK_PING_TARGET": " 8.8.4.4 ",
            "WEBUI_PORT": "65535",
            "SESSION_TTL": "60",
            "DNS_UPSTREAM_SERVERS": " 9.9.9.9, 1.0.0.1  9.9.9.9 ",
            "DNS_LISTEN_PORT": "1024",
            "DNS_DYNAMIC_DEFAULT_TTL": "604800",
        }
        cfg = load_env_config(env, strict=True)
        self.assertEqual(cfg.ipset_update_interval, 60)
        self.assertEqual(cfg.ipset_fetch_timeout, 1)
        self.assertEqual(cfg.ipset_max_response_mb, 1)
        self.assertEqual(cfg.healthcheck_interval, 1)
        self.assertEqual(cfg.healthcheck_ping_target, "8.8.4.4")
        self.assertEqual(cfg.webui_port, 65535)
        self.assertEqual(cfg.session_ttl, 60)
        self.assertEqual(cfg.dns_upstream_servers, ("9.9.9.9", "1.0.0.1"))
        self.assertEqual(cfg.dns_listen_port, 1024)
        self.assertEqual(cfg.dns_dynamic_default_ttl, 604800)
        self.assertEqual(cfg.to_env_dict()["DNS_UPSTREAM_SERVERS"], "9.9.9.9,1.0.0.1")

    def test_server_network_capacity_mbps_valid_and_boundary_values(self) -> None:
        cases = [
            ("1", 1.0, 1, int),
            ("1.0", 1.0, 1, int),
            (" 1000 ", 1000.0, 1000, int),
            ("250.5", 250.5, 250.5, float),
            ("250.567", 250.57, 250.57, float),
            ("100000", 100000.0, 100000, int),
            ("100000.0", 100000.0, 100000, int),
        ]
        for raw, expected_float, expected_dict_val, expected_dict_type in cases:
            with self.subTest(raw=raw):
                cfg = load_env_config({"SERVER_NETWORK_CAPACITY_MBPS": raw}, strict=True)
                self.assertEqual(cfg.server_network_capacity_mbps, expected_float)
                env_dict_val = cfg.to_env_dict()["SERVER_NETWORK_CAPACITY_MBPS"]
                self.assertEqual(env_dict_val, expected_dict_val)
                self.assertIs(type(env_dict_val), expected_dict_type)

    def test_server_network_capacity_mbps_invalid_non_strict_returns_none(self) -> None:
        for bad_val in ("0", "-10", "100001", "abc", "nan", "inf", "-inf", "100,5"):
            with self.subTest(bad_val=bad_val):
                with self.assertLogs("mynet.env", level="WARNING") as captured:
                    cfg = load_env_config({"SERVER_NETWORK_CAPACITY_MBPS": bad_val}, strict=False)
                self.assertIsNone(cfg.server_network_capacity_mbps)
                self.assertEqual(cfg.to_env_dict()["SERVER_NETWORK_CAPACITY_MBPS"], "")
                self.assertIn("SERVER_NETWORK_CAPACITY_MBPS", "\n".join(captured.output))

    def test_reads_os_environ_when_none(self) -> None:
        with patch.dict(
            os.environ,
            {"WEBUI_PORT": "18080", "HEALTHCHECK_PING_TARGET": "9.9.9.9"},
            clear=True,
        ):
            cfg = load_env_config()
        self.assertEqual(cfg.webui_port, 18080)
        self.assertEqual(cfg.healthcheck_ping_target, "9.9.9.9")
        self.assertEqual(cfg.session_ttl, 86400)

    def test_non_strict_fallback_logs_warning_and_uses_defaults(self) -> None:
        invalid_env = {
            "IPSET_UPDATE_INTERVAL": "59",
            "IPSET_FETCH_TIMEOUT": "-5",
            "IPSET_MAX_RESPONSE_MB": "garbage",
            "HEALTHCHECK_INTERVAL": "0",
            "HEALTHCHECK_PING_TARGET": "2606:4700:4700::1111",
            "WEBUI_PORT": "70000",
            "SESSION_TTL": "10",
            "DNS_UPSTREAM_SERVERS": "1.1.1.1,2606:4700:4700::1111",
            "DNS_LISTEN_PORT": "53",
            "DNS_DYNAMIC_DEFAULT_TTL": "30",
            "SERVER_NETWORK_CAPACITY_MBPS": "0",
        }
        with self.assertLogs("mynet.env", level="WARNING") as captured:
            cfg = load_env_config(invalid_env, strict=False)

        self.assertEqual(cfg, EnvConfig())
        self.assertEqual(len(captured.output), 11)
        combined_logs = "\n".join(captured.output)
        for var_name in invalid_env:
            self.assertIn(var_name, combined_logs)

    def test_strict_mode_raises_value_error_with_var_name_for_each_invalid_param(
        self,
    ) -> None:
        invalid_cases = [
            ("IPSET_UPDATE_INTERVAL", "59"),
            ("IPSET_UPDATE_INTERVAL", "not_a_number"),
            ("IPSET_FETCH_TIMEOUT", "0"),
            ("IPSET_FETCH_TIMEOUT", "-1"),
            ("IPSET_MAX_RESPONSE_MB", "0"),
            ("IPSET_MAX_RESPONSE_MB", "32.5"),
            ("HEALTHCHECK_INTERVAL", "0"),
            ("HEALTHCHECK_PING_TARGET", "2606:4700:4700::1111"),
            ("HEALTHCHECK_PING_TARGET", "1.1.1.1/32"),
            ("HEALTHCHECK_PING_TARGET", "example.com"),
            ("HEALTHCHECK_PING_TARGET", "999.1.1.1"),
            ("WEBUI_PORT", "0"),
            ("WEBUI_PORT", "70000"),
            ("WEBUI_PORT", "-80"),
            ("SESSION_TTL", "59"),
            ("SESSION_TTL", "abc"),
            ("DNS_UPSTREAM_SERVERS", ",,,"),
            ("DNS_UPSTREAM_SERVERS", "1.1.1.1,not-an-ip"),
            ("DNS_UPSTREAM_SERVERS", "2606:4700:4700::1111"),
            ("DNS_UPSTREAM_SERVERS", "1.1.1.1/32"),
            ("DNS_LISTEN_PORT", "53"),
            ("DNS_LISTEN_PORT", "1023"),
            ("DNS_LISTEN_PORT", "65536"),
            ("DNS_LISTEN_PORT", "abc"),
            ("DNS_DYNAMIC_DEFAULT_TTL", "59"),
            ("DNS_DYNAMIC_DEFAULT_TTL", "604801"),
            ("DNS_DYNAMIC_DEFAULT_TTL", "bad"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "0"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "0.999"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "-10"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "100000.01"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "100001"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "abc"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "nan"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "inf"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "-inf"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "100,5"),
            ("SERVER_NETWORK_CAPACITY_MBPS", "1_000"),
            ("SERVER_NETWORK_CAPACITY_MBPS", True),  # type: ignore[list-item]
        ]
        for var_name, bad_value in invalid_cases:
            with self.subTest(var_name=var_name, bad_value=bad_value):
                with self.assertRaises(ValueError) as ctx:
                    load_env_config({var_name: bad_value}, strict=True)
                self.assertIn(var_name, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
