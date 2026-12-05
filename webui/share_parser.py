"""Decode and normalize Amnezia vpn:// links, .vpn JSON files, and AWG/WG .conf configs."""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import struct
import zlib
from typing import Any


def _b64decode_url(data: str) -> bytes:
    s = data.strip().replace("-", "+").replace("_", "/")
    s += "=" * ((-len(s)) % 4)
    return base64.b64decode(s)


def decode_vpn_url(url: str) -> dict[str, Any]:
    payload = url.strip()
    if payload.lower().startswith("vpn://"):
        payload = payload[6:]
    raw = _b64decode_url(payload)
    candidates: list[bytes] = []
    if len(raw) > 4:
        try:
            candidates.append(zlib.decompress(raw[4:]))
        except zlib.error:
            pass
    try:
        candidates.append(zlib.decompress(raw))
    except zlib.error:
        pass
    for blob in candidates:
        text = blob.decode("utf-8")
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("Не удалось распаковать ссылку vpn:// (ожидался Qt/zlib JSON)")


def encode_vpn_url(data: dict[str, Any]) -> str:
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    raw = struct.pack(">I", len(payload)) + zlib.compress(payload)
    b64 = base64.b64encode(raw).decode("ascii").replace("+", "-").replace("/", "_").rstrip("=")
    return "vpn://" + b64


def _as_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return parsed
    return None


def pick_awg_block(data: dict[str, Any]) -> dict[str, Any]:
    containers = data.get("containers") or []
    default = data.get("defaultContainer")

    def awg_of(container: dict[str, Any]) -> dict[str, Any] | None:
        for key in ("awg", "awg2", "wireguard"):
            block = container.get(key)
            if isinstance(block, dict):
                return block
        return None

    if isinstance(containers, list):
        if default:
            for container in containers:
                if isinstance(container, dict) and container.get("container") == default:
                    found = awg_of(container)
                    if found:
                        return found
        for container in containers:
            if isinstance(container, dict):
                found = awg_of(container)
                if found:
                    return found

    for key in ("awg", "awg2", "wireguard"):
        block = data.get(key)
        if isinstance(block, dict):
            return block
    raise ValueError("В конфиге не найден блок AmneziaWG / WireGuard")


def conf_from_awg_block(awg: dict[str, Any], data: dict[str, Any]) -> str:
    last = _as_dict(awg.get("last_config"))
    if last and isinstance(last.get("config"), str) and "[Interface]" in last["config"]:
        return last["config"]
    if isinstance(awg.get("last_config"), str) and "[Interface]" in awg["last_config"]:
        return str(awg["last_config"])
    src = last or awg
    private = src.get("client_priv_key") or src.get("PrivateKey")
    address = src.get("client_ip") or src.get("Address")
    pub = src.get("server_pub_key") or src.get("PublicKey")
    psk = src.get("psk_key") or src.get("PresharedKey")
    host = src.get("hostName") or awg.get("hostName") or data.get("hostName")
    port = src.get("port") or awg.get("port")
    if not all([private, address, pub, host, port]):
        raise ValueError("В JSON-конфиге не хватает ключей для сборки AWG .conf")
    addr = str(address)
    if "/" not in addr:
        addr = f"{addr}/32"
    lines = [
        "[Interface]",
        f"Address = {addr}",
        f"PrivateKey = {private}",
    ]
    for key in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"):
        val = src.get(key, awg.get(key, ""))
        if val is not None and str(val) != "":
            lines.append(f"{key} = {val}")
    for key in ("I1", "I2", "I3", "I4", "I5"):
        val = src.get(key) or awg.get(key)
        if val:
            lines.append(f"{key} = {val}")
    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {pub}",
        ]
    )
    if psk:
        lines.append(f"PresharedKey = {psk}")
    lines.extend(
        [
            f"Endpoint = {host}:{port}",
            "AllowedIPs = 0.0.0.0/0",
            f"PersistentKeepalive = {src.get('persistent_keep_alive', '25')}",
        ]
    )
    return "\n".join(lines) + "\n"


def transform_awg_conf(text: str) -> str:
    """Normalize an AWG/WG client config into a server-hop config (Table=off, no DNS, MTU=1280)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    seen_table = False
    in_interface = False

    def flush_table_if_needed() -> None:
        nonlocal seen_table
        if in_interface and not seen_table:
            out.append("Table = off")
            seen_table = True

    for line in lines:
        stripped = line.strip()
        if stripped.lower() == "[interface]":
            flush_table_if_needed()
            in_interface = True
            seen_table = False
            out.append("[Interface]")
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            flush_table_if_needed()
            in_interface = False
            out.append(stripped)
            continue
        if re.match(r"(?i)^DNS\s*=", stripped):
            continue
        if re.match(r"(?i)^I[2-5]\s*=\s*$", stripped):
            continue
        if re.match(r"(?i)^AllowedIPs\s*=", stripped):
            out.append("AllowedIPs = 0.0.0.0/0")
            continue
        if re.match(r"(?i)^Table\s*=", stripped):
            out.append("Table = off")
            seen_table = True
            continue
        if re.match(r"(?i)^MTU\s*=", stripped):
            out.append("MTU = 1280")
            continue
        if re.match(r"(?i)^PersistentKeepalive\s*=", stripped):
            out.append(stripped)
            continue
        out.append(line.rstrip("\n"))

    flush_table_if_needed()

    if not any(re.match(r"(?i)^MTU\s*=", x.strip()) for x in out):
        inserted = False
        rebuilt: list[str] = []
        for line in out:
            rebuilt.append(line)
            if line.strip().lower() == "[interface]":
                rebuilt.append("MTU = 1280")
                inserted = True
        if inserted:
            out = rebuilt

    if not any(re.match(r"(?i)^PersistentKeepalive\s*=", x.strip()) for x in out):
        out.append("PersistentKeepalive = 25")

    text_out = "\n".join(out).strip() + "\n"
    if "Table = off" not in text_out:
        raise ValueError("Не удалось добавить Table = off в [Interface]")
    if re.search(r"(?im)^DNS\s*=", text_out):
        raise ValueError("Строка DNS осталась в конфиге")
    if "[Peer]" not in text_out:
        raise ValueError("В конфиге отсутствует секция [Peer]")
    return text_out


def parse_endpoint(conf: str) -> tuple[str, int]:
    match = re.search(r"(?im)^Endpoint\s*=\s*(\S+)", conf)
    if not match:
        raise ValueError("В конфиге не указан Endpoint")
    value = match.group(1).strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port_str = rest.lstrip(":") or "51820"
        return host, int(port_str)
    if ":" in value:
        host, port_str = value.rsplit(":", 1)
        return host, int(port_str)
    return value, 51820


def endpoint_host(conf: str) -> str:
    host, _ = parse_endpoint(conf)
    return host


def hop_address(conf: str) -> str | None:
    match = re.search(r"(?im)^Address\s*=\s*(\S+)", conf)
    if not match:
        return None
    return match.group(1).split(",", 1)[0].strip()


def peer_public_key(conf: str) -> str | None:
    in_peer = False
    for line in conf.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            in_peer = s.lower() == "[peer]"
            continue
        if in_peer:
            m = re.match(r"(?i)^PublicKey\s*=\s*(\S+)", s)
            if m:
                return m.group(1).strip()
    return None


def parse_share_metadata(raw: str) -> dict[str, Any]:
    """Parse vpn://, JSON, or .conf and return normalized conf + metadata."""
    text = raw.strip()
    description = ""
    if text.lower().startswith("vpn://"):
        data = decode_vpn_url(text)
        description = str(data.get("description") or data.get("name") or "").strip()
        raw_conf = conf_from_awg_block(pick_awg_block(data), data)
    elif text.startswith("{"):
        data = json.loads(text)
        description = str(data.get("description") or data.get("name") or "").strip()
        raw_conf = conf_from_awg_block(pick_awg_block(data), data)
    elif "[Interface]" in text:
        raw_conf = text
    else:
        raise ValueError("Входные данные не являются ссылкой vpn://, JSON или AWG/WG .conf")

    conf = transform_awg_conf(raw_conf)
    host, port = parse_endpoint(conf)
    addr = hop_address(conf) or ""
    pub = peer_public_key(conf) or ""

    # Validate IP or hostname sanity
    if not re.match(r"^[A-Za-z0-9._:-]+$", host):
        raise ValueError(f"Некорректный Endpoint хост: {host}")

    is_ipv4 = False
    try:
        ip_obj = ipaddress.ip_address(host)
        is_ipv4 = ip_obj.version == 4
    except ValueError:
        pass

    suggested_name = description or f"Server-{host}"
    return {
        "conf": conf,
        "endpoint_ip": host,
        "endpoint_port": port,
        "is_ipv4": is_ipv4,
        "address": addr,
        "server_public_key": pub,
        "suggested_name": suggested_name,
    }
