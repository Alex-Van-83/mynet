#!/usr/bin/env python3
"""CLI wrapper around webui.share_parser for setup scripts and manual imports."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from webui.share_parser import (  # noqa: E402
    encode_vpn_url,
    endpoint_host,
    hop_address,
    parse_share_metadata,
    transform_awg_conf,
)


def load_input(value: str) -> str:
    p = Path(value)
    if p.is_file():
        return p.read_text(encoding="utf-8")
    return value


def self_test() -> int:
    sample = """[Interface]
Address = 10.9.1.4/32
DNS = 1.1.1.1, 1.0.0.1
PrivateKey = dGVzdA==
Jc = 6
I1 = <r 2><b 0xab>
I2 =
I3 =

[Peer]
PublicKey = cHVi
PresharedKey = cHNr
Endpoint = 203.0.113.10:37038
AllowedIPs = 0.0.0.0/0, ::/0
"""
    got = transform_awg_conf(sample)
    assert "Table = off" in got
    assert "DNS" not in got
    assert "I2" not in got
    assert "AllowedIPs = 0.0.0.0/0" in got
    assert "::/0" not in got
    assert "MTU = 1280" in got
    assert endpoint_host(got) == "203.0.113.10"

    import json

    share = {
        "description": "NL Exit 1",
        "containers": [
            {
                "container": "amnezia-awg2",
                "awg": {
                    "last_config": json.dumps(
                        {
                            "config": sample,
                            "hostName": "203.0.113.10",
                            "port": 37038,
                        }
                    )
                },
            }
        ],
        "defaultContainer": "amnezia-awg2",
        "hostName": "203.0.113.10",
    }
    url = encode_vpn_url(share)
    meta = parse_share_metadata(url)
    assert meta["endpoint_ip"] == "203.0.113.10"
    assert meta["endpoint_port"] == 37038
    assert meta["suggested_name"] == "NL Exit 1"
    assert "PrivateKey = dGVzdA==" in meta["conf"]
    print("self-test ok", file=sys.stderr)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", help="vpn:// URL, JSON, AWG conf, or path to file")
    parser.add_argument("--write-conf", metavar="PATH", help="write transformed .conf")
    parser.add_argument("--print-endpoint", action="store_true", help="print endpoint host only")
    parser.add_argument("--print-address", action="store_true", help="print hop Address")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    raw = sys.stdin.read() if not args.input else load_input(args.input)
    meta = parse_share_metadata(raw)
    conf = meta["conf"]

    if args.write_conf:
        path = Path(args.write_conf)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(conf, encoding="utf-8", newline="\n")
        path.chmod(0o600)
        print(f"wrote {path}", file=sys.stderr)
    elif not args.print_endpoint and not args.print_address:
        sys.stdout.write(conf)

    if args.print_endpoint:
        print(meta["endpoint_ip"])
    if args.print_address and meta["address"]:
        print(meta["address"])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
