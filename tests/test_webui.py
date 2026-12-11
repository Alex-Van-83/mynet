"""End-to-end and unit tests for MyNet Web UI (pure Python unittest, zero external deps)."""
from __future__ import annotations

import http.cookiejar
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from webui.app import AppContext, make_handler
from webui.auth import AuthManager, hash_password, verify_password
from webui.dns_snooper import DNSSnooperProxy, build_dns_a_query, parse_dns_response_ipv4
from webui.docker_ctl import DockerController, EventLogger, parse_awg_dump
from webui.engine import CascadeEngine, is_within_schedule
from webui.metrics import MetricsStore
from webui.settings_store import SettingsStore, normalize_domain
from webui.share_parser import encode_vpn_url, parse_share_metadata


def _make_sample_vpn_share(ip: str = "198.51.100.10", port: int = 41234, desc: str = "EU Node") -> str:
    conf = f"""[Interface]
Address = 10.9.0.2/32
DNS = 1.1.1.1
PrivateKey = cHJpdktleVRlc3QxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
Jc = 4
Jmin = 40
Jmax = 70
I1 = <b 0xdeadbeef>
I2 =

[Peer]
PublicKey = cHViS2V5VGVzdDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=
Endpoint = {ip}:{port}
AllowedIPs = 0.0.0.0/0, ::/0
"""
    payload = {
        "description": desc,
        "defaultContainer": "amnezia-awg2",
        "hostName": ip,
        "containers": [
            {
                "container": "amnezia-awg2",
                "awg": {
                    "last_config": json.dumps({"config": conf, "hostName": ip, "port": port}),
                },
            }
        ],
    }
    return encode_vpn_url(payload)


class TestMyNetBackend(unittest.TestCase):
    def test_auth_and_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            am = AuthManager(Path(tmp))
            h = hash_password("SecretPass123")
            self.assertTrue(verify_password("SecretPass123", h))
            self.assertFalse(verify_password("WrongPass", h))

            tok = am.create_session_token("admin")
            self.assertEqual(am.verify_session_token(tok), "admin")
            csrf = am.csrf_token_for_session(tok)
            self.assertTrue(am.verify_csrf(tok, csrf))
            self.assertFalse(am.verify_csrf(tok, "bad"))

            am.invalidate_all_sessions()
            self.assertIsNone(am.verify_session_token(tok))

            for _ in range(8):
                am.record_failure("10.8.1.5")
            allowed, retry = am.check_rate_limit("10.8.1.5")
            self.assertFalse(allowed)
            self.assertGreater(retry, 0)

    def test_domain_normalization_and_dns_response_parser(self) -> None:
        self.assertEqual(normalize_domain("https://*.YouTube.com/watch?v=1"), "youtube.com")
        self.assertEqual(normalize_domain("пример.рф"), "xn--e1afmkfd.xn--p1ai")

        # Craft DNS response for sub.googlevideo.com with pointer compression + two A records
        query = build_dns_a_query("rr1.googlevideo.com", txid=0xABCD)
        resp_hdr = struct.pack(">HHHHHH", 0xABCD, 0x8180, 1, 2, 0, 0)
        question_part = query[12:]
        ans1 = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("142.250.74.10")
        ans2 = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("142.250.74.11")
        qname, ips = parse_dns_response_ipv4(resp_hdr + question_part + ans1 + ans2)
        self.assertEqual(qname, "rr1.googlevideo.com")
        self.assertEqual(ips, ["142.250.74.10", "142.250.74.11"])

        snooper = DNSSnooperProxy()
        snooper.update_config(
            [{"id": "youtube", "enabled": True, "domains": ["googlevideo.com", "youtube.com"]}],
            ["1.1.1.1"],
        )
        self.assertEqual(snooper.match_groups("rr1.googlevideo.com"), ["youtube"])
        self.assertEqual(snooper.match_groups("example.org"), [])

    def test_settings_migration_multinode_and_client_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "configs").mkdir()
            (root / "data").mkdir()
            # Write legacy cascade.env + awg1.conf to verify automatic migration
            (root / "cascade.env").write_text("CONTAINER_NAME=amnezia-awg2\nCLIENT_SUBNET=10.8.5.0/24\n", encoding="utf-8")
            s2_meta = parse_share_metadata(_make_sample_vpn_share("198.51.100.21", 51820, "LegacyS2"))
            (root / "configs" / "awg1.conf").write_text(s2_meta["conf"], encoding="utf-8")

            store = SettingsStore(root)
            gen_pw = store.ensure_initialized()
            self.assertTrue(gen_pw and len(gen_pw) == 16)

            cfg = store.get_raw()
            self.assertEqual(cfg["system"]["client_subnet"], "10.8.5.0/24")
            self.assertEqual(len(cfg["tunnels"][0]["nodes"]), 1)
            self.assertEqual(cfg["tunnels"][0]["nodes"][0]["endpoint_ip"], "198.51.100.21")

            # Add two more servers to the same tunnel for weighted load balancing
            n2 = store.import_node_into_tunnel("main", _make_sample_vpn_share("198.51.100.22", 51821, "Node2"), weight=30)
            n3 = store.import_node_into_tunnel("main", _make_sample_vpn_share("198.51.100.23", 51822, "Node3"), weight=20)
            self.assertEqual(n2["interface"], "awg2")
            self.assertEqual(n3["interface"], "awg3")

            # Merge discovered Amnezia clients and verify user custom names are preserved
            new_cnt, _ = store.merge_discovered_clients(
                [{"public_key": "pk_alice=", "ip": "10.8.5.2/32", "amnezia_name": "iPhone"}]
            )
            self.assertEqual(new_cnt, 1)
            raw2 = store.get_raw()
            raw2["clients"]["pk_alice="]["name"] = "Телефон Алисы"
            store.save(raw2)

            new_cnt2, merged = store.merge_discovered_clients(
                [{"public_key": "pk_alice=", "ip": "10.8.5.2/32", "amnezia_name": "iPhone-Renamed"}]
            )
            self.assertEqual(new_cnt2, 0)
            self.assertEqual(merged["pk_alice="]["name"], "Телефон Алисы")

    def test_metrics_counter_reset_and_engine_script_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = SettingsStore(root)
            store.ensure_initialized()
            # Fresh install starts with no pre-created placeholder tunnels or domain groups
            raw_init = store.get_raw()
            self.assertEqual(raw_init["tunnels"], [])
            self.assertEqual(raw_init["domain_groups"], [])
            raw_init["tunnels"].append(
                {
                    "id": "eu",
                    "name": "EU",
                    "enabled": True,
                    "mode": "weighted",
                    "is_default": True,
                    "nodes": [],
                }
            )
            store.save(raw_init)
            store.import_node_into_tunnel("eu", _make_sample_vpn_share("198.51.100.11", 51820, "N1"), weight=50)
            store.import_node_into_tunnel("eu", _make_sample_vpn_share("198.51.100.12", 51820, "N2"), weight=30)
            store.import_node_into_tunnel("eu", _make_sample_vpn_share("198.51.100.13", 51820, "N3"), weight=20)

            metrics = MetricsStore(root / "data" / "metrics.db")
            # First baseline snapshot
            metrics.record_snapshot(
                peers=[{"public_key": "pk1=", "ip": "10.8.1.2", "rx_bytes": 1000, "tx_bytes": 2000, "latest_handshake": 100}],
                nodes_state=[],
            )
            # Second snapshot (growth)
            metrics._last_sample_ts -= 10.0
            metrics.record_snapshot(
                peers=[{"public_key": "pk1=", "ip": "10.8.1.2", "rx_bytes": 1500, "tx_bytes": 5000, "latest_handshake": 110}],
                nodes_state=[],
            )
            # Third snapshot after Amnezia container recreate (counters reset back to 200 / 400!)
            metrics._last_sample_ts -= 10.0
            metrics.record_snapshot(
                peers=[{"public_key": "pk1=", "ip": "10.8.1.2", "rx_bytes": 200, "tx_bytes": 400, "latest_handshake": 120}],
                nodes_state=[],
            )
            live_c, _ = metrics.get_live_state()
            # Expected cumulative download = 2000 + 3000 + 400 = 5400; upload = 1000 + 500 + 200 = 1700
            self.assertEqual(live_c["pk1="]["download_bytes"], 5400)
            self.assertEqual(live_c["pk1="]["upload_bytes"], 1700)

            # Configure client restrictions (rate limit, blocked group, schedule) and verify generated shell script syntax
            raw = store.get_raw()
            raw["clients"]["pk1="] = {
                "public_key": "pk1=",
                "ip": "10.8.1.2",
                "name": "Laptop",
                "restrictions": {
                    "paused": False,
                    "default_route": "inherit",
                    "blocked_groups": ["youtube"],
                    "group_routes": {},
                    "rate_limit": {"download_mbps": 25.0, "upload_mbps": 10.0},
                    "quota": {"limit_gb": 50, "period": "monthly"},
                    "schedule": {"enabled": True, "days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "22:00"},
                },
            }
            store.save(raw)

            logger = EventLogger()
            dctl = DockerController(root, logger)
            snooper = DNSSnooperProxy()
            eng = CascadeEngine(root, store, dctl, metrics, logger, snooper)

            cfg = store.get_raw()
            all_nodes = []
            node_meta = {}
            for idx, n in enumerate(cfg["tunnels"][0]["nodes"], start=1):
                info = {
                    **n,
                    "table_id": 100 + idx,
                    "fwmark": f"0x{0x100 + idx:x}",
                    "fwmark_int": 0x100 + idx,
                    "rule_prio": 10000 + idx,
                }
                all_nodes.append(info)
                node_meta[n["id"]] = info

            script = eng._generate_full_apply_script(
                settings=cfg,
                awg0="awg0",
                subnet="10.8.1.0/24",
                gw_ip="10.8.1.1",
                ui_ip="172.29.172.10",
                ui_port=8080,
                intercept_dns=True,
                all_nodes=all_nodes,
                node_meta=node_meta,
                client_states={"pk1=": {"blocked": False, "reasons": []}},
                refresh_zones=True,
            )
            # Check conditional probabilities 50/100 = 0.500000 and 30/50 = 0.600000
            self.assertIn("--probability 0.500000", script)
            self.assertIn("--probability 0.600000", script)
            self.assertIn("tc qdisc add dev awg0 root handle 1: htb", script)

            # Validate POSIX sh syntax via `sh -n`
            chk = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True, check=False)
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)

            # Schedule overnight test (22:00 -> 07:00)
            sch_night = {"enabled": True, "days": ["mon"], "start": "22:00", "end": "07:00"}
            # 2026-12-07 is Monday; 23:00 UTC is Monday night -> True; Tuesday 03:00 UTC -> True (started Monday night!)
            self.assertTrue(is_within_schedule(sch_night, "UTC", 1796684400))  # Mon 2026-12-07 23:00 UTC
            self.assertTrue(is_within_schedule(sch_night, "UTC", 1796698800))  # Tue 2026-12-08 03:00 UTC
            self.assertFalse(is_within_schedule(sch_night, "UTC", 1796644800))  # Mon 2026-12-07 12:00 UTC

    def test_parse_awg_dump_wg_awg1_awg2(self) -> None:
        # 29-field AWG 2.0 interface header (matching real amnezia-awg2 output),
        # 14-field AWG 1.0 upstream header, and 5-field standard WG header.
        awg2_iface = "\t".join(
            [
                "awg0",
                "SERVER_PRIV_KEY_DO_NOT_LEAK=",
                "SERVER_PUB_KEY_AWG2=",
                "39458",
                "4",
                "10",
                "50",
                "44",
                "128",
                "21",
                "17",
                "1701704121-1796680374",
                "1910902649-1997096846",
                "2127757092-2146490772",
                "2146906118-2147381350",
                "(null)",
                "(null)",
                "(null)",
                "(null)",
                "(null)",
                "(none)",
                "0",
                "0",
                "0",
                "0",
                "0",
                "0",
                "off",
                "off",
                "off",
            ]
        )
        peer_active = "\t".join(
            ["awg0", "CLIENT_PK_1=", "PSK1=", "198.51.100.5:51088", "10.8.1.2/32", "1796650806", "27185576", "185090592", "off"]
        )
        peer_idle_v6_first = "\t".join(
            ["awg0", "CLIENT_PK_2=", "(none)", "(none)", "fd00::3/128, 10.8.1.3/32", "0", "0", "0", "25"]
        )
        peer_no_ips = "\t".join(
            ["awg0", "CLIENT_PK_3=", "(none)", "[2001:db8::1]:40000", "(none)", "1796650000", "100", "200", "off"]
        )
        awg1_iface = "\t".join(
            ["awg1", "UP1_PRIV=", "UP1_PUB=", "51820", "4", "40", "70", "10", "20", "1", "2", "3", "4", "off"]
        )
        awg1_peer = "\t".join(
            ["awg1", "UP1_REMOTE_PUB=", "(none)", "203.0.113.10:51820", "0.0.0.0/0, ::/0", "1796650900", "5000", "9000", "25"]
        )
        wg_iface = "\t".join(["wg2", "WG2_PRIV=", "WG2_PUB=", "51821", "0x102"])

        raw_dump = "\n".join([awg2_iface, peer_active, peer_idle_v6_first, peer_no_ips, awg1_iface, awg1_peer, wg_iface])
        interfaces, client_peers = parse_awg_dump(
            raw_dump,
            awg0_if="awg0",
            amz_names={"CLIENT_PK_1=": "Alex Phone"},
        )

        # All 3 interfaces recognized with correct listen_port and public_key
        self.assertEqual(set(interfaces.keys()), {"awg0", "awg1", "wg2"})
        self.assertEqual(interfaces["awg0"]["public_key"], "SERVER_PUB_KEY_AWG2=")
        self.assertEqual(interfaces["awg0"]["listen_port"], 39458)
        self.assertEqual(interfaces["awg1"]["listen_port"], 51820)
        self.assertEqual(interfaces["wg2"]["listen_port"], 51821)

        # Interface private key must never appear as a peer
        self.assertNotIn("SERVER_PRIV_KEY_DO_NOT_LEAK=", client_peers)
        self.assertEqual(set(client_peers.keys()), {"CLIENT_PK_1=", "CLIENT_PK_2=", "CLIENT_PK_3="})
        self.assertEqual(client_peers["CLIENT_PK_1="]["ip"], "10.8.1.2")
        self.assertEqual(client_peers["CLIENT_PK_1="]["amnezia_name"], "Alex Phone")
        self.assertEqual(client_peers["CLIENT_PK_2="]["ip"], "10.8.1.3")
        self.assertEqual(client_peers["CLIENT_PK_2="]["endpoint"], "")
        self.assertEqual(client_peers["CLIENT_PK_3="]["ip"], "")
        self.assertEqual(client_peers["CLIENT_PK_3="]["endpoint"], "[2001:db8::1]:40000")
        self.assertEqual(len(interfaces["awg1"]["peers"]), 1)

        # Merging discovered AWG 2.0 clients into SettingsStore must succeed cleanly
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp))
            store.ensure_initialized()
            new_cnt, merged = store.merge_discovered_clients(list(client_peers.values()))
            self.assertEqual(new_cnt, 3)
            self.assertEqual(merged["CLIENT_PK_1="]["ip"], "10.8.1.2")
            self.assertEqual(merged["CLIENT_PK_1="]["name"], "Alex Phone")
            self.assertEqual(merged["CLIENT_PK_2="]["ip"], "10.8.1.3")
            self.assertEqual(merged["CLIENT_PK_3="]["ip"], "")

    def test_http_api_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.environ["UI_PASSWORD"] = "TestAdminPass99"
            try:
                ctx = AppContext(root)
            finally:
                os.environ.pop("UI_PASSWORD", None)

            httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ctx))
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

            try:
                # 1. Static HTML loads without auth
                with opener.open(f"{base}/") as r:
                    html = r.read().decode("utf-8")
                    self.assertIn("MyNet Control", html)

                # 2. Protected endpoint rejects unauthenticated call with 401
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    opener.open(f"{base}/api/settings")
                self.assertEqual(cm.exception.code, 401)

                # 3. Login succeeds and returns CSRF token + session cookie
                req_login = urllib.request.Request(
                    f"{base}/api/auth/login",
                    data=json.dumps({"username": "admin", "password": "TestAdminPass99"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_login) as r:
                    login_resp = json.loads(r.read().decode("utf-8"))
                self.assertTrue(login_resp["ok"])
                csrf = login_resp["csrf_token"]

                # 4. Write without CSRF header fails with 403
                raw_cfg = ctx.store.get_raw()
                raw_cfg["tunnels"].append(
                    {
                        "id": "eu",
                        "name": "EU",
                        "enabled": True,
                        "mode": "weighted",
                        "is_default": True,
                        "nodes": [],
                    }
                )
                ctx.store.save(raw_cfg)
                req_no_csrf = urllib.request.Request(
                    f"{base}/api/tunnels/import-node",
                    data=json.dumps({"tunnel_id": "eu", "share": _make_sample_vpn_share()}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as cm2:
                    opener.open(req_no_csrf)
                self.assertEqual(cm2.exception.code, 403)

                # 5. Import node WITH CSRF succeeds
                req_imp = urllib.request.Request(
                    f"{base}/api/tunnels/import-node",
                    data=json.dumps(
                        {
                            "tunnel_id": "eu",
                            "share": _make_sample_vpn_share("203.0.113.55", 51820, "DE-Frankfurt"),
                            "weight": 80,
                            "apply": False,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
                    method="POST",
                )
                with opener.open(req_imp) as r:
                    imp_resp = json.loads(r.read().decode("utf-8"))
                self.assertEqual(imp_resp["node"]["endpoint_ip"], "203.0.113.55")

                # 6. Dashboard & History endpoints return valid JSON
                with opener.open(f"{base}/api/dashboard") as r:
                    dash = json.loads(r.read().decode("utf-8"))
                self.assertTrue(dash["ok"])
                self.assertEqual(len(dash["tunnels"][0]["nodes"]), 1)

                with opener.open(f"{base}/api/metrics/history?range=1h") as r:
                    hist = json.loads(r.read().decode("utf-8"))
                self.assertTrue(hist["ok"])
                self.assertEqual(len(hist["history"]["timestamps"]), 60)

                # 7. Zone editor write & read
                req_zone = urllib.request.Request(
                    f"{base}/api/zones/youtube.zone.fallback",
                    data=json.dumps({"content": "# test\n142.250.0.0/15\n", "apply": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
                    method="PUT",
                )
                with opener.open(req_zone) as r:
                    z_resp = json.loads(r.read().decode("utf-8"))
                self.assertEqual(z_resp["entries"], 1)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_diagnostics_parsers_validation_and_scripts(self) -> None:
        ctl = DockerController(Path(tempfile.gettempdir()), EventLogger())

        ipset_raw = (
            "Name: dg_ru\nType: hash:net\nRevision: 7\nHeader: family inet hashsize 1024\n"
            "Size in memory: 245000\nReferences: 2\nNumber of entries: 12345\n\n"
            "Name: dg_youtube\nType: hash:net\nSize in memory: 1200\nReferences: 0\nNumber of entries: 3\n"
        )
        sets = ctl.parse_ipset_headers_detailed(ipset_raw)
        self.assertEqual([s["name"] for s in sets], ["dg_ru", "dg_youtube"])
        self.assertEqual(sets[0]["entries"], 12345)
        self.assertEqual(sets[0]["references"], 2)
        self.assertEqual(sets[1]["type"], "hash:net")

        sections = ctl._parse_marker_sections("===A===\nline1\nline2\n===B===\nx\n")
        self.assertEqual(sections["A"], "line1\nline2")
        self.assertEqual(sections["B"], "x")

        # Generated shell scripts must be syntactically valid POSIX sh
        for script in (
            ctl.build_diagnostics_script("awg0"),
            ctl.build_probe_ip_script("77.88.55.242", ""),
            ctl.build_probe_ip_script("1.1.1.1", "0x101"),
        ):
            res = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True, check=False)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Untrusted query params must be rejected before reaching docker exec
        with self.assertRaises(ValueError):
            ctl.read_ipset_entries("c", "dg_ru; rm -rf /")
        with self.assertRaises(ValueError):
            ctl.probe_ip_routing("c", "1.1.1.1; reboot")
        with self.assertRaises(ValueError):
            ctl.probe_ip_routing("c", "::1")
        with self.assertRaises(ValueError):
            ctl.probe_ip_routing("c", "1.1.1.1", fwmark="0x1 && id")

        # ipset entries filtering with a stubbed exec
        class _Res:
            returncode = 0
            stderr = ""
            stdout = "Name: dg_ru\nType: hash:net\nNumber of entries: 3\nMembers:\n5.8.0.0/16\n77.88.0.0/18\n95.0.0.0/8\n"

        ctl.exec_in = lambda *a, **kw: _Res()  # type: ignore[method-assign]
        data = ctl.read_ipset_entries("c", "dg_ru", query="77.", limit=10)
        self.assertEqual(data["total_entries"], 3)
        self.assertEqual(data["entries"], ["77.88.0.0/18"])
        self.assertFalse(data["truncated"])


if __name__ == "__main__":
    unittest.main()
