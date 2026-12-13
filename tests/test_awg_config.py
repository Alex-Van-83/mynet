"""Unit tests for AmneziaWG v1/v2 parser, vpn:// decoder, and setconf renderer."""

from __future__ import annotations

import base64
import json
import struct
from typing import Any
import unittest
import zlib

from mynet.awg_config import (
    decode_vpn_uri,
    parse_awg_config,
    render_awg_conf,
    uses_awg2_features,
    validate_container_compatibility,
)
from mynet.constants import (
    ALL_AWG_PARAM_KEYS,
    BadRequestError,
    DEFAULT_AWG_MTU,
    FORCED_PERSISTENT_KEEPALIVE,
)


def _make_b64_key(fill_byte: int) -> str:
    """Create a deterministic 32-byte Base64 test key ending with '='."""
    raw = bytes([(fill_byte + idx) % 256 for idx in range(32)])
    encoded = base64.b64encode(raw).decode("ascii")
    assert len(encoded) == 44 and encoded.endswith("=")
    return encoded


PRIV_KEY = _make_b64_key(10)
PUB_KEY = _make_b64_key(80)
PSK_KEY = _make_b64_key(150)


def _pack_vpn_uri(
    payload: Any,
    *,
    mode: str = "qcompress",
    url_safe: bool = True,
    strip_padding: bool = True,
    prefix: str = "vpn://",
) -> str:
    """Encode a JSON payload into a test vpn:// URI."""
    raw_json = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if mode == "qcompress":
        packed = struct.pack(">I", len(raw_json)) + zlib.compress(raw_json)
    elif mode == "zlib":
        packed = zlib.compress(raw_json)
    elif mode == "raw":
        packed = raw_json
    else:
        raise ValueError(f"Unsupported pack mode: {mode}")

    b64 = (
        base64.urlsafe_b64encode(packed).decode("ascii")
        if url_safe
        else base64.b64encode(packed).decode("ascii")
    )
    if strip_padding:
        b64 = b64.rstrip("=")
    return f"{prefix}{b64}"


def _sample_awg1_conf(
    *,
    address: str = "10.9.0.2/32",
    endpoint: str = "203.0.113.10:51820",
    keepalive_line: str | None = "PersistentKeepalive = 25",
    mtu_line: str | None = "MTU = 1360",
    psk_line: str | None = f"PresharedKey = {PSK_KEY}",
    extra_iface: str = "",
) -> str:
    lines = [
        "# AmneziaWG v1 client configuration",
        "[Interface]",
        f"Address = {address}",
        "DNS = 1.1.1.1, 1.0.0.1",
        f"PrivateKey = {PRIV_KEY}",
    ]
    if mtu_line is not None:
        lines.append(mtu_line)
    lines.extend(
        [
            "Jc = 4",
            "Jmin = 40",
            "Jmax = 70",
            "S1 = 15",
            "S2 = 20",
            "H1 = 100001",
            "H2 = 100002",
            "H3 = 100003",
            "H4 = 100004",
        ]
    )
    if extra_iface:
        lines.append(extra_iface)
    lines.extend(
        [
            "",
            "; Upstream peer section",
            "[Peer]",
            f"PublicKey = {PUB_KEY}",
        ]
    )
    if psk_line is not None:
        lines.append(psk_line)
    lines.extend(
        [
            "AllowedIPs = 0.0.0.0/0, ::/0",
            f"Endpoint = {endpoint}",
        ]
    )
    if keepalive_line is not None:
        lines.append(keepalive_line)
    return "\n".join(lines) + "\n"


class TestAwgConfigParser(unittest.TestCase):
    """Tests for INI .conf parsing, IPv6 cleanup, and schema conformance."""

    def test_parse_reference_awg1_conf_matches_spec_schema(self) -> None:
        conf_text = "\ufeff" + _sample_awg1_conf()
        protocol, config = parse_awg_config(conf_text)

        self.assertEqual(protocol, "awg1")
        self.assertEqual(
            set(config.keys()),
            {
                "address",
                "private_key",
                "public_key",
                "preshared_key",
                "endpoint_host",
                "endpoint_port",
                "persistent_keepalive",
                "mtu",
                "awg_params",
            },
        )
        self.assertEqual(config["address"], "10.9.0.2/32")
        self.assertEqual(config["private_key"], PRIV_KEY)
        self.assertEqual(config["public_key"], PUB_KEY)
        self.assertEqual(config["preshared_key"], PSK_KEY)
        self.assertEqual(config["endpoint_host"], "203.0.113.10")
        self.assertEqual(config["endpoint_port"], 51820)
        self.assertEqual(config["persistent_keepalive"], 25)
        self.assertEqual(config["mtu"], 1360)

        awg_params = config["awg_params"]
        self.assertEqual(tuple(awg_params.keys()), ALL_AWG_PARAM_KEYS)
        self.assertEqual(
            awg_params,
            {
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
        )
        self.assertFalse(uses_awg2_features(awg_params))

    def test_parse_reference_awg2_conf_with_ranges_s3_s4_and_cps_tags(self) -> None:
        conf_text = f"""
        [interface]
        address = 10.9.1.5/24
        privatekey = {PRIV_KEY}
        jc = 5
        jmin = 50
        jmax = 100
        s1 = 24
        s2 = 32
        s3 = 10
        s4 = 12
        h1 = 100000-200000
        h2 = 300000 - 400000
        h3 = 500003
        h4 = 600000-600000
        I1 = <b 0xc700000001><r 16><c><t>
        I2 = <b 0x0102><r 8>
        I3 = tag_with_equals=abc=
        I4 =
        I5 = <t>

        [peer]
        publickey = {PUB_KEY}
        allowedips = 0.0.0.0/0, ::/0
        endpoint = eu-1.vpn.example.org:443
        """
        protocol, config = parse_awg_config(conf_text)

        self.assertEqual(protocol, "awg2")
        self.assertEqual(config["address"], "10.9.1.5/24")
        self.assertEqual(config["preshared_key"], "")
        self.assertEqual(config["endpoint_host"], "eu-1.vpn.example.org")
        self.assertEqual(config["endpoint_port"], 443)
        self.assertEqual(config["persistent_keepalive"], FORCED_PERSISTENT_KEEPALIVE)
        self.assertEqual(config["mtu"], DEFAULT_AWG_MTU)

        params = config["awg_params"]
        self.assertTrue(uses_awg2_features(params))
        self.assertEqual(params["s3"], 10)
        self.assertEqual(params["s4"], 12)
        self.assertEqual(params["h1"], "100000-200000")
        self.assertEqual(params["h2"], "300000-400000")
        self.assertEqual(params["h4"], "600000-600000")
        self.assertEqual(params["i1"], "<b 0xc700000001><r 16><c><t>")
        self.assertEqual(params["i2"], "<b 0x0102><r 8>")
        self.assertEqual(params["i3"], "tag_with_equals=abc=")
        self.assertEqual(params["i4"], "")
        self.assertEqual(params["i5"], "<t>")

    def test_each_awg2_feature_individually_switches_protocol_to_awg2(self) -> None:
        for extra_line in (
            "S3 = 8",
            "S4 = 4",
            "I1 = <b 0xabcd>",
            "I5 = <r 32>",
            "H2 = 1000-2000",
        ):
            with self.subTest(extra_line=extra_line):
                protocol, config = parse_awg_config(
                    _sample_awg1_conf(extra_iface=extra_line)
                )
                self.assertEqual(protocol, "awg2")
                self.assertTrue(uses_awg2_features(config["awg_params"]))

    def test_ipv6_filtering_in_address_and_allowedips(self) -> None:
        conf_dual = _sample_awg1_conf(address="fd00::2/128, 10.9.0.2/32, 2001:db8::5/64")
        _, config = parse_awg_config(conf_dual)
        self.assertEqual(config["address"], "10.9.0.2/32")

        conf_no_mask = _sample_awg1_conf(address="fd00::1, 10.10.20.3")
        _, config_no_mask = parse_awg_config(conf_no_mask)
        self.assertEqual(config_no_mask["address"], "10.10.20.3/32")

        conf_multiline = f"""
        [Interface]
        Address = fd00::2/128
        Address = 10.9.5.2/24
        PrivateKey = {PRIV_KEY}

        [Peer]
        PublicKey = {PUB_KEY}
        Endpoint = 198.51.100.10:51820
        """
        _, config_multi = parse_awg_config(conf_multiline)
        self.assertEqual(config_multi["address"], "10.9.5.2/24")

    def test_ipv6_only_address_is_rejected(self) -> None:
        conf_v6_only = _sample_awg1_conf(address="fd00::2/128, 2001:db8::2/64")
        with self.assertRaises(BadRequestError) as ctx:
            parse_awg_config(conf_v6_only)
        self.assertEqual(ctx.exception.code, "INVALID_AWG_CONFIG")
        self.assertEqual(ctx.exception.http_status, 400)

    def test_ipv6_endpoint_is_rejected_with_specific_code(self) -> None:
        for v6_endpoint in (
            "[2001:db8::1]:51820",
            "[::1]:51820",
            "[fe80::1%eth0]:51820",
            "2001:db8::1:51820",
            "2001:db8::1",
        ):
            with self.subTest(endpoint=v6_endpoint):
                conf = _sample_awg1_conf(endpoint=v6_endpoint)
                with self.assertRaises(BadRequestError) as ctx:
                    parse_awg_config(conf)
                self.assertEqual(ctx.exception.code, "IPV6_ENDPOINT_UNSUPPORTED")
                self.assertEqual(ctx.exception.http_status, 400)

    def test_persistent_keepalive_forcing_and_preservation(self) -> None:
        _, cfg_missing = parse_awg_config(_sample_awg1_conf(keepalive_line=None))
        self.assertEqual(
            cfg_missing["persistent_keepalive"], FORCED_PERSISTENT_KEEPALIVE
        )

        _, cfg_zero = parse_awg_config(
            _sample_awg1_conf(keepalive_line="PersistentKeepalive = 0")
        )
        self.assertEqual(cfg_zero["persistent_keepalive"], FORCED_PERSISTENT_KEEPALIVE)

        _, cfg_custom = parse_awg_config(
            _sample_awg1_conf(keepalive_line="PersistentKeepalive = 15")
        )
        self.assertEqual(cfg_custom["persistent_keepalive"], 15)

        for bad_ka in ("PersistentKeepalive = -1", "PersistentKeepalive = abc"):
            with self.subTest(bad_ka=bad_ka):
                with self.assertRaises(BadRequestError) as ctx:
                    parse_awg_config(_sample_awg1_conf(keepalive_line=bad_ka))
                self.assertEqual(ctx.exception.code, "INVALID_AWG_CONFIG")

    def test_validation_errors_for_keys_mtu_endpoint_and_awg_params(self) -> None:
        short_key = base64.b64encode(b"x" * 16).decode("ascii")

        invalid_cases = [
            _sample_awg1_conf().replace(PRIV_KEY, short_key),
            _sample_awg1_conf().replace(PUB_KEY, "not_valid_base64!!!"),
            _sample_awg1_conf(psk_line=f"PresharedKey = {short_key}"),
            _sample_awg1_conf(mtu_line="MTU = 575"),
            _sample_awg1_conf(mtu_line="MTU = 9001"),
            _sample_awg1_conf(endpoint="203.0.113.10:0"),
            _sample_awg1_conf(endpoint="203.0.113.10:65536"),
            _sample_awg1_conf(endpoint="203.0.113.10"),
            _sample_awg1_conf(endpoint="999.999.999.999:51820"),
            _sample_awg1_conf(endpoint="bad host.example.com:51820"),
            _sample_awg1_conf(extra_iface="Jmin = 90\nJmax = 40"),
            _sample_awg1_conf(extra_iface="Jmin = 50\nJmax = 0"),
            _sample_awg1_conf(extra_iface="Jc = -2"),
            _sample_awg1_conf(extra_iface="H1 = 200000-100000"),
            _sample_awg1_conf(extra_iface="H2 = invalid_header"),
            "Address = 10.9.0.2/32",
        ]

        for idx, bad_conf in enumerate(invalid_cases):
            with self.subTest(case=idx):
                with self.assertRaises(BadRequestError) as ctx:
                    parse_awg_config(bad_conf)
                self.assertEqual(ctx.exception.code, "INVALID_AWG_CONFIG")


class TestVpnUriDecoding(unittest.TestCase):
    """Tests for Amnezia vpn://... URI decoding and nested config extraction."""

    def test_decode_and_parse_qcompress_amnezia_vpn_uri_with_placeholder_dns(self) -> None:
        inner_ini = (
            "[Interface]\n"
            "Address = 10.8.2.2/32, fd00::2/128\n"
            "DNS = $PRIMARY_DNS, $SECONDARY_DNS\n"
            f"PrivateKey = {PRIV_KEY}\n"
            "Jc = 4\n"
            "Jmin = 40\n"
            "Jmax = 70\n"
            "S1 = 15\n"
            "S2 = 20\n"
            "S3 = 6\n"
            "H1 = 100000-200000\n"
            "H2 = 200002\n"
            "H3 = 300003\n"
            "H4 = 400004\n"
            "I1 = <b 0x1234><r 12>\n\n"
            "[Peer]\n"
            f"PublicKey = {PUB_KEY}\n"
            f"PresharedKey = {PSK_KEY}\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = 198.51.100.25:51820\n"
            "PersistentKeepalive = 0\n"
        )
        last_config_str = json.dumps(
            {
                "config": inner_ini,
                "hostName": "198.51.100.25",
                "port": 51820,
                "mtu": "1376",
            }
        )
        amnezia_payload = {
            "containers": [
                {
                    "container": "amnezia-xray",
                    "xray": {"last_config": "{}"},
                },
                {
                    "container": "amnezia-awg2",
                    "awg": {
                        "port": "51820",
                        "transport_proto": "udp",
                        "last_config": last_config_str,
                    },
                },
            ],
            "defaultContainer": "amnezia-awg2",
            "description": "EU Upstream",
            "dns1": "1.1.1.1",
            "dns2": "1.0.0.1",
            "hostName": "198.51.100.25",
        }

        vpn_uri = "  " + _pack_vpn_uri(amnezia_payload, mode="qcompress", prefix="VPN://") + "\n"
        decoded = decode_vpn_uri(vpn_uri)
        self.assertEqual(decoded["defaultContainer"], "amnezia-awg2")

        protocol, config = parse_awg_config(vpn_uri, container_name="amnezia-awg2")
        self.assertEqual(protocol, "awg2")
        self.assertEqual(config["address"], "10.8.2.2/32")
        self.assertEqual(config["endpoint_host"], "198.51.100.25")
        self.assertEqual(config["endpoint_port"], 51820)
        self.assertEqual(config["mtu"], 1376)
        self.assertEqual(config["persistent_keepalive"], FORCED_PERSISTENT_KEEPALIVE)
        self.assertEqual(config["awg_params"]["s3"], 6)
        self.assertEqual(config["awg_params"]["h1"], "100000-200000")
        self.assertEqual(config["awg_params"]["i1"], "<b 0x1234><r 12>")

    def test_vpn_uri_direct_zlib_and_missing_endpoint_fallback_to_hostname(self) -> None:
        ini_without_endpoint = (
            "[Interface]\n"
            "Address = 10.9.0.10/32\n"
            f"PrivateKey = {PRIV_KEY}\n\n"
            "[Peer]\n"
            f"PublicKey = {PUB_KEY}\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        payload = {
            "containers": [
                {
                    "container": "amnezia-awg",
                    "amnezia-awg": {
                        "port": "44300",
                        "last_config": {
                            "config": ini_without_endpoint,
                        },
                    },
                }
            ],
            "hostName": "vpn-node.example.net",
        }

        uri = _pack_vpn_uri(
            payload,
            mode="zlib",
            url_safe=False,
            strip_padding=False,
        )
        protocol, config = parse_awg_config(uri)
        self.assertEqual(protocol, "awg1")
        self.assertEqual(config["endpoint_host"], "vpn-node.example.net")
        self.assertEqual(config["endpoint_port"], 44300)
        self.assertEqual(config["persistent_keepalive"], FORCED_PERSISTENT_KEEPALIVE)

    def test_vpn_uri_structured_fields_without_ini_and_raw_json_fallback(self) -> None:
        payload = {
            "containers": [
                {
                    "container": "amnezia-awg2",
                    "amnezia-awg2": {
                        "last_config": {
                            "client_ip": "10.9.9.2",
                            "client_priv_key": PRIV_KEY,
                            "server_pub_key": PUB_KEY,
                            "psk_key": PSK_KEY,
                            "port": 51820,
                            "mtu": 1320,
                            "Jc": 3,
                            "Jmin": 20,
                            "Jmax": 60,
                            "S1": 10,
                            "S2": 15,
                            "S4": 5,
                            "H1": 111111,
                            "H2": "222222",
                            "H3": "333333",
                            "H4": "444444",
                            "I2": "<r 16>",
                        }
                    },
                }
            ],
            "hostName": "203.0.113.55",
        }
        uri = _pack_vpn_uri(payload, mode="raw")
        protocol, config = parse_awg_config(uri)
        self.assertEqual(protocol, "awg2")
        self.assertEqual(config["address"], "10.9.9.2/32")
        self.assertEqual(config["endpoint_host"], "203.0.113.55")
        self.assertEqual(config["endpoint_port"], 51820)
        self.assertEqual(config["mtu"], 1320)
        self.assertEqual(config["awg_params"]["s4"], 5)
        self.assertEqual(config["awg_params"]["h1"], "111111")
        self.assertEqual(config["awg_params"]["i2"], "<r 16>")

    def test_vpn_uri_simplified_top_level_config_field(self) -> None:
        uri = _pack_vpn_uri({"config": _sample_awg1_conf()}, mode="qcompress")
        protocol, config = parse_awg_config(uri)
        self.assertEqual(protocol, "awg1")
        self.assertEqual(config["address"], "10.9.0.2/32")

    def test_vpn_uri_wireguard_block_and_ipv6_hostname_rejection(self) -> None:
        wg_payload = {
            "containers": [
                {
                    "container": "amnezia-wireguard",
                    "wireguard": {
                        "port": 51820,
                        "last_config": {
                            "client_ip": "10.10.0.2/32",
                            "client_priv_key": PRIV_KEY,
                            "server_pub_key": PUB_KEY,
                        },
                    },
                }
            ],
            "hostName": "198.51.100.88",
        }
        protocol, config = parse_awg_config(_pack_vpn_uri(wg_payload))
        self.assertEqual(protocol, "awg1")
        self.assertEqual(config["endpoint_host"], "198.51.100.88")
        self.assertEqual(config["endpoint_port"], 51820)

        wg_v6_payload = dict(wg_payload, hostName="2001:db8::88")
        with self.assertRaises(BadRequestError) as ctx:
            parse_awg_config(_pack_vpn_uri(wg_v6_payload))
        self.assertEqual(ctx.exception.code, "IPV6_ENDPOINT_UNSUPPORTED")

    def test_vpn_uri_newline_injection_in_i1_is_rejected(self) -> None:
        payload = {
            "containers": [
                {
                    "awg": {
                        "last_config": {
                            "client_ip": "10.9.9.2/32",
                            "client_priv_key": PRIV_KEY,
                            "server_pub_key": PUB_KEY,
                            "hostName": "203.0.113.10",
                            "port": 51820,
                            "I1": "<r 4>\nAllowedIPs = 10.0.0.0/8",
                        }
                    }
                }
            ]
        }
        uri = _pack_vpn_uri(payload, mode="qcompress")
        with self.assertRaises(BadRequestError) as ctx:
            parse_awg_config(uri)
        self.assertEqual(ctx.exception.code, "INVALID_AWG_CONFIG")

    def test_decode_vpn_uri_rejects_malformed_inputs(self) -> None:
        bad_qcompress = struct.pack(">I", 99999) + zlib.compress(b'{"config": "x"}')
        bad_qcompress_uri = "vpn://" + base64.urlsafe_b64encode(bad_qcompress).decode(
            "ascii"
        )
        array_json_uri = "vpn://" + base64.urlsafe_b64encode(b"[1, 2, 3]").decode(
            "ascii"
        )
        garbage_bytes_uri = "vpn://" + base64.urlsafe_b64encode(
            b"\xff\xfe\xfd\xfc\x00\x01"
        ).decode("ascii")

        for bad_uri in (
            "http://example.com",
            "vpn://",
            "vpn://a",
            "vpn://***invalid***",
            bad_qcompress_uri,
            array_json_uri,
            garbage_bytes_uri,
        ):
            with self.subTest(bad_uri=bad_uri):
                with self.assertRaises(BadRequestError) as ctx:
                    decode_vpn_uri(bad_uri)
                self.assertEqual(ctx.exception.code, "INVALID_AWG_CONFIG")


class TestContainerCompatibility(unittest.TestCase):
    """Tests for AWG v1 vs AWG v2 container compatibility enforcement."""

    def test_awg2_config_compatibility_matrix(self) -> None:
        awg2_conf = _sample_awg1_conf(extra_iface="S3 = 10\nI1 = <b 0x01>")

        protocol_v2, cfg_v2 = parse_awg_config(awg2_conf, container_name="amnezia-awg2")
        self.assertEqual(protocol_v2, "awg2")

        protocol_none, _ = parse_awg_config(awg2_conf, container_name=None)
        self.assertEqual(protocol_none, "awg2")

        with self.assertRaises(BadRequestError) as ctx:
            parse_awg_config(awg2_conf, container_name="amnezia-awg")
        self.assertEqual(ctx.exception.code, "AWG2_INCOMPATIBLE_CONTAINER")
        self.assertEqual(ctx.exception.http_status, 400)

        # Even if caller passes protocol="awg1", awg_params with v2 features must fail
        with self.assertRaises(BadRequestError) as ctx2:
            validate_container_compatibility("awg1", cfg_v2["awg_params"], "amnezia-awg")
        self.assertEqual(ctx2.exception.code, "AWG2_INCOMPATIBLE_CONTAINER")

    def test_awg1_config_compatible_with_both_containers(self) -> None:
        awg1_conf = _sample_awg1_conf()
        for container in ("amnezia-awg", "amnezia-awg2", None):
            with self.subTest(container=container):
                protocol, cfg = parse_awg_config(awg1_conf, container_name=container)
                self.assertEqual(protocol, "awg1")
                validate_container_compatibility(protocol, cfg["awg_params"], container)


class TestRenderAwgConf(unittest.TestCase):
    """Tests for rendering low-level awg setconf files."""

    def test_render_awg1_conf_omits_address_mtu_dns_and_empty_optionals(self) -> None:
        _, config = parse_awg_config(
            _sample_awg1_conf(
                endpoint="vpn.example.com:51820",
                psk_line=None,
                keepalive_line="PersistentKeepalive = 15",
            )
        )

        rendered = render_awg_conf(config)

        for forbidden in (
            "Address",
            "MTU",
            "DNS",
            "PresharedKey",
            "S3",
            "S4",
            "I1",
            "I2",
            "I3",
            "I4",
            "I5",
        ):
            self.assertNotIn(forbidden, rendered)

        self.assertIn("[Interface]\n", rendered)
        self.assertIn(f"PrivateKey = {PRIV_KEY}\n", rendered)
        self.assertIn("Jc = 4\n", rendered)
        self.assertIn("Jmin = 40\n", rendered)
        self.assertIn("Jmax = 70\n", rendered)
        self.assertIn("S1 = 15\n", rendered)
        self.assertIn("S2 = 20\n", rendered)
        self.assertIn("H1 = 100001\n", rendered)
        self.assertIn("[Peer]\n", rendered)
        self.assertIn(f"PublicKey = {PUB_KEY}\n", rendered)
        self.assertIn("Endpoint = vpn.example.com:51820\n", rendered)
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", rendered)
        self.assertIn("PersistentKeepalive = 15\n", rendered)

    def test_render_awg2_conf_with_resolved_endpoint_ip_and_forced_keepalive(self) -> None:
        _, config = parse_awg_config(
            _sample_awg1_conf(
                endpoint="upstream.example.org:443",
                extra_iface="S3 = 12\nS4 = 0\nH1 = 100000-200000\nI1 = <b 0xdeadbeef><r 8>",
            )
        )
        config["persistent_keepalive"] = 0

        rendered = render_awg_conf(config, resolved_endpoint_ip="198.51.100.77")

        self.assertNotIn("Address", rendered)
        self.assertNotIn("MTU", rendered)
        self.assertNotIn("DNS", rendered)
        self.assertNotIn("S4", rendered)
        self.assertNotIn("I2", rendered)
        self.assertIn("S3 = 12\n", rendered)
        self.assertIn("H1 = 100000-200000\n", rendered)
        self.assertIn("I1 = <b 0xdeadbeef><r 8>\n", rendered)
        self.assertIn(f"PresharedKey = {PSK_KEY}\n", rendered)
        self.assertIn("Endpoint = 198.51.100.77:443\n", rendered)
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", rendered)
        self.assertIn(f"PersistentKeepalive = {FORCED_PERSISTENT_KEEPALIVE}\n", rendered)

    def test_render_plain_wg_conf_without_obfuscation_params(self) -> None:
        plain_conf = f"""
        [Interface]
        Address = 10.9.0.2/32
        PrivateKey = {PRIV_KEY}

        [Peer]
        PublicKey = {PUB_KEY}
        Endpoint = 203.0.113.10:51820
        """
        _, config = parse_awg_config(plain_conf)
        rendered = render_awg_conf(config)

        expected = (
            "[Interface]\n"
            f"PrivateKey = {PRIV_KEY}\n"
            "\n"
            "[Peer]\n"
            f"PublicKey = {PUB_KEY}\n"
            "Endpoint = 203.0.113.10:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
            f"PersistentKeepalive = {FORCED_PERSISTENT_KEEPALIVE}\n"
        )
        self.assertEqual(rendered, expected)

    def test_render_rejects_ipv6_resolved_endpoint_ip(self) -> None:
        _, config = parse_awg_config(_sample_awg1_conf())
        with self.assertRaises(BadRequestError) as ctx:
            render_awg_conf(config, resolved_endpoint_ip="2001:db8::1")
        self.assertEqual(ctx.exception.code, "IPV6_ENDPOINT_UNSUPPORTED")

    def test_render_writes_all_awg1_int_params_when_jc_positive_even_if_s1_s2_zero(self) -> None:
        _, config = parse_awg_config(_sample_awg1_conf())
        config["awg_params"]["s1"] = 0
        config["awg_params"]["s2"] = 0
        rendered = render_awg_conf(config)
        self.assertIn("Jc = 4\n", rendered)
        self.assertIn("Jmin = 40\n", rendered)
        self.assertIn("Jmax = 70\n", rendered)
        self.assertIn("S1 = 0\n", rendered)
        self.assertIn("S2 = 0\n", rendered)


if __name__ == "__main__":
    unittest.main()
