"""Passive hybrid Traffic Log collector (conntrack + dnsmasq + TCP SNI/HTTP Host) for MyNet."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import inspect
import ipaddress
import logging
import re
import shlex
import struct
import subprocess
import threading
import time
from typing import Any, BinaryIO

from mynet.constants import (
    CLIENT_OTHER_ID,
    CONNMARK_HIGH_MASK,
    CONNMARK_LOW_MASK,
    DEFAULT_AMNEZIA_GATEWAY_IP,
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_AMNEZIA_SUBNET,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DNSMASQ_PID_PATH,
    DROP_MARK,
    TRAFFIC_LOG_DNS_LOG_MAX_BYTES,
    TRAFFIC_LOG_DNS_LOG_PATH,
    TRAFFIC_LOG_DROP_INTERFACE_ID,
    TRAFFIC_LOG_FLUSH_INTERVAL_SECONDS,
    TRAFFIC_LOG_NFLOG_GROUP,
)
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.metrics_db import MetricsDB, utc_hour_ts
from mynet.net_rules import (
    allocate_direction_marks,
    parse_mynet_iface_index,
    tunnel_fwmark,
)
from mynet.store import SettingsStore

__all__ = [
    "ConntrackEvent",
    "DnsLogEvent",
    "RoutingLookupContext",
    "SNI_BPF_FILTER",
    "TcpPacket",
    "TrafficLogCollector",
    "TrafficLogCorrelator",
    "extract_root_domain",
    "iter_pcap_ipv4_tcp_packets",
    "parse_conntrack_event_line",
    "parse_dnsmasq_log_line",
    "parse_http_host",
    "parse_tls_client_hello_sni",
    "read_pcap_stream",
]

logger = logging.getLogger(__name__)

# Compact curated set of popular compound public suffixes (eTLD) for eTLD+1 collapsing
_COMPOUND_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "msk.ru",
        "spb.ru",
        "com.ru",
        "org.ru",
        "net.ru",
        "pp.ru",
        "gov.ru",
        "edu.ru",
        "com.ua",
        "org.ua",
        "kiev.ua",
        "com.tr",
        "com.br",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.kr",
        "com.cn",
        "com.hk",
        "com.tw",
        "com.sg",
        "com.kz",
        "com.by",
        "co.il",
        "co.za",
        "co.in",
        "com.mx",
        "com.ar",
        "com.pl",
        "github.io",
        "gitlab.io",
        "pages.dev",
        "workers.dev",
        "appspot.com",
        "cloudfront.net",
        "amazonaws.com",
        "azurewebsites.net",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "firebaseapp.com",
    }
)

# Correlator in-memory bounds & TTLs (safe for 1 vCPU / 2 GB RAM)
_DNS_CACHE_MAX_ENTRIES: int = 20_000
_DNS_CACHE_TTL_SECONDS: float = 86_400.0
_DNS_QUERY_CORRELATION_TTL_SECONDS: float = 10.0
_DNS_CNAME_CHAIN_TTL_SECONDS: float = 5.0
_DNS_RECENT_QUERIES_MAX_ENTRIES: int = 4_096
_FLOW_SNI_MAX_ENTRIES: int = 20_000
_FLOW_SNI_TTL_SECONDS: float = 3_600.0
_ACTIVE_FLOWS_MAX_ENTRIES: int = 20_000
_TCP_REASSEMBLY_MAX_FLOWS: int = 2_048
_TCP_REASSEMBLY_MAX_BYTES: int = 4_096
_TCP_REASSEMBLY_MAX_SEGMENTS: int = 3
_TCP_REASSEMBLY_TTL_SECONDS: float = 5.0

# Pcap link-layer types
_DLT_EN10MB: int = 1
_DLT_RAW: int = 101
_DLT_LINUX_SLL: int = 113
_DLT_IPV4: int = 228
_DLT_NFLOG: int = 239
_DLT_LINUX_SLL2: int = 276
_NFULA_PAYLOAD: int = 9
_AF_INET: int = 2
_MAX_PCAP_PACKET_BYTES: int = 262_144

# Kernel-level BPF fallback filter for tcpdump when NFLOG is unavailable
SNI_BPF_FILTER: str = (
    "(tcp dst port 443 and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)) or "
    "(tcp dst port 80 and ("
    "tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420 or "
    "tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x504f5354 or "
    "tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x48454144 or "
    "tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x50555420))"
)

_HTTP_METHOD_PREFIXES: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
)
_HOSTNAME_CHAR_RE: re.Pattern[str] = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$")

_CONNTRACK_HEAD_RE: re.Pattern[str] = re.compile(
    r"^\s*(?:\[\d+(?:\.\d+)?\]\s+)?\[(NEW|DESTROY)\]\s+"
    r"(?:(?:ipv4|ipv6)\s+\d+\s+)?([a-zA-Z][a-zA-Z0-9_-]*)\s+\d+\b(.*)$"
)
_CT_SRC_RE: re.Pattern[str] = re.compile(r"\bsrc=(\S+)")
_CT_DST_RE: re.Pattern[str] = re.compile(r"\bdst=(\S+)")
_CT_SPORT_RE: re.Pattern[str] = re.compile(r"\bsport=(\d+)\b")
_CT_DPORT_RE: re.Pattern[str] = re.compile(r"\bdport=(\d+)\b")
_CT_BYTES_RE: re.Pattern[str] = re.compile(r"\bbytes=(\d+)\b")
_CT_MARK_RE: re.Pattern[str] = re.compile(r"\bmark=(0x[0-9a-fA-F]+|\d+)\b")

_DNSMASQ_PREFIX_RE: re.Pattern[str] = re.compile(r"dnsmasq(?:\[\d+\])?:\s*(.+)$")
_DNSMASQ_QUERY_RE: re.Pattern[str] = re.compile(
    r"^query\[(A|HTTPS|AAAA|type=65)\]\s+(\S+)\s+from\s+(\S+)\s*$",
    re.IGNORECASE,
)
_DNSMASQ_CNAME_RE: re.Pattern[str] = re.compile(
    r"^(?:reply|cached)\s+(\S+)\s+is\s+<CNAME>\s*$",
    re.IGNORECASE,
)
_DNSMASQ_REPLY_RE: re.Pattern[str] = re.compile(
    r"^(?:reply|cached)\s+(\S+)\s+is\s+(\S+)\s*$",
    re.IGNORECASE,
)

_ZERO_IPV4 = ipaddress.IPv4Address("0.0.0.0")


# ---------------------------------------------------------------------------
# Pure data structures & parser functions
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ConntrackEvent:
    """Parsed `conntrack -E -e NEW,DESTROY -o extended` event."""

    event_type: str
    proto: str
    src_ip: str
    dst_ip: str
    sport: int = 0
    dport: int = 0
    orig_bytes: int = 0
    reply_bytes: int = 0
    mark: int = 0

    @property
    def src(self) -> str:
        """Alias for ``src_ip``."""
        return self.src_ip

    @property
    def dst(self) -> str:
        """Alias for ``dst_ip``."""
        return self.dst_ip


@dataclass(frozen=True, slots=True)
class DnsLogEvent:
    """Parsed `dnsmasq --log-queries` event."""

    kind: str  # "query" | "reply" | "cname"
    domain: str
    value: str = ""


@dataclass(frozen=True, slots=True)
class TcpPacket:
    """Parsed IPv4/TCP packet extracted from a pcap stream."""

    src_ip: str
    sport: int
    dst_ip: str
    dport: int
    seq: int
    payload: bytes


def extract_root_domain(host: str) -> tuple[str, bool]:
    """Normalize a hostname or IPv4 string to ``(root_site, is_ip)`` (eTLD+1 collapsing)."""
    if not isinstance(host, str):
        return ("", False)
    cleaned = host.strip().lower().strip(".")
    if not cleaned:
        return ("", False)

    try:
        canonical_ip = str(ipaddress.IPv4Address(cleaned))
        return (canonical_ip, True)
    except ValueError:
        pass

    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if not labels:
        return ("", False)

    if len(labels) >= 3:
        last_two = f"{labels[-2]}.{labels[-1]}"
        if last_two in _COMPOUND_PUBLIC_SUFFIXES:
            return (".".join(labels[-3:]), False)

    if len(labels) >= 2:
        return (".".join(labels[-2:]), False)

    return (labels[0], False)


def parse_conntrack_event_line(line: str) -> ConntrackEvent | None:
    """Parse a single line from ``conntrack -E -e NEW,DESTROY -o extended``."""
    if not isinstance(line, str) or not line.strip():
        return None

    head = _CONNTRACK_HEAD_RE.match(line)
    if head is None:
        return None

    event_type = head.group(1)
    proto = head.group(2).lower()
    rest = head.group(3)

    src_iter = list(_CT_SRC_RE.finditer(rest))
    if not src_iter:
        return None
    first_src = src_iter[0]
    src_ip = first_src.group(1)

    # Slice the original tuple segment (up to the reply `src=`, if present)
    orig_segment = rest[first_src.start() : src_iter[1].start()] if len(src_iter) >= 2 else rest[first_src.start() :]

    dst_match = _CT_DST_RE.search(orig_segment)
    if dst_match is None:
        return None
    dst_ip = dst_match.group(1)

    sport_match = _CT_SPORT_RE.search(orig_segment)
    dport_match = _CT_DPORT_RE.search(orig_segment)
    sport = int(sport_match.group(1)) if sport_match is not None else 0
    dport = int(dport_match.group(1)) if dport_match is not None else 0

    bytes_matches = _CT_BYTES_RE.findall(rest)
    orig_bytes = int(bytes_matches[0]) if len(bytes_matches) >= 1 else 0
    reply_bytes = int(bytes_matches[1]) if len(bytes_matches) >= 2 else 0

    mark_match = _CT_MARK_RE.search(rest)
    mark = int(mark_match.group(1), 0) if mark_match is not None else 0

    return ConntrackEvent(
        event_type=event_type,
        proto=proto,
        src_ip=src_ip,
        dst_ip=dst_ip,
        sport=sport,
        dport=dport,
        orig_bytes=orig_bytes,
        reply_bytes=reply_bytes,
        mark=mark,
    )


def parse_dnsmasq_log_line(line: str) -> DnsLogEvent | None:
    """Parse a single line from ``dnsmasq --log-queries`` log output."""
    if not isinstance(line, str):
        return None
    stripped = line.strip()
    if not stripped:
        return None

    prefix_match = _DNSMASQ_PREFIX_RE.search(stripped)
    body = prefix_match.group(1).strip() if prefix_match is not None else stripped

    query_match = _DNSMASQ_QUERY_RE.match(body)
    if query_match is not None:
        domain = query_match.group(2).strip().lower().rstrip(".")
        raw_client_ip = query_match.group(3).strip()
        if not domain:
            return None
        try:
            client_ip = str(ipaddress.IPv4Address(raw_client_ip))
        except ValueError:
            return None
        return DnsLogEvent(kind="query", domain=domain, value=client_ip)

    cname_match = _DNSMASQ_CNAME_RE.match(body)
    if cname_match is not None:
        domain = cname_match.group(1).strip().lower().rstrip(".")
        if not domain:
            return None
        return DnsLogEvent(kind="cname", domain=domain, value="")

    reply_match = _DNSMASQ_REPLY_RE.match(body)
    if reply_match is not None:
        domain = reply_match.group(1).strip().lower().rstrip(".")
        raw_val = reply_match.group(2).strip()
        if not domain:
            return None
        try:
            addr = ipaddress.IPv4Address(raw_val)
        except ValueError:
            return None
        if addr == _ZERO_IPV4:
            return None
        return DnsLogEvent(kind="reply", domain=domain, value=str(addr))

    return None


def _clean_hostname(raw: str) -> str | None:
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 255:
        return None
    if _HOSTNAME_CHAR_RE.match(cleaned) is None:
        return None
    return cleaned


def parse_tls_client_hello_sni(data: bytes) -> str | None:
    """Extract SNI hostname (extension ``0x0000``) from a TLS ClientHello payload.

    Safely handles truncated buffers and fragmented ClientHello payloads split
    either across multiple TCP segments inside one TLS record or across
    multiple TLS Handshake records.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    buf = bytes(data)
    total_len = len(buf)
    if total_len < 6:
        return None

    # Reassemble contiguous Handshake payload across one or more TLS records
    handshake_chunks: list[bytes] = []
    pos = 0
    while pos + 5 <= total_len:
        content_type = buf[pos]
        ver_major = buf[pos + 1]
        ver_minor = buf[pos + 2]
        if content_type != 0x16 or ver_major != 0x03 or ver_minor > 0x04:
            break
        rec_len = struct.unpack_from("!H", buf, pos + 3)[0]
        if rec_len == 0:
            break
        rec_start = pos + 5
        rec_end = rec_start + rec_len
        if rec_end <= total_len:
            handshake_chunks.append(buf[rec_start:rec_end])
            pos = rec_end
        else:
            # Partial TLS record (e.g., first TCP segment of a PQ ClientHello)
            handshake_chunks.append(buf[rec_start:total_len])
            break

    if not handshake_chunks:
        return None

    hs = handshake_chunks[0] if len(handshake_chunks) == 1 else b"".join(handshake_chunks)
    hs_total = len(hs)
    if hs_total < 4:
        return None

    # HandshakeType == 0x01 (ClientHello)
    if hs[0] != 0x01:
        return None
    hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    limit = min(hs_total, 4 + hs_len)

    # client_version (2) + random (32)
    idx = 4
    if idx + 34 > limit:
        return None
    if hs[idx] != 0x03:
        return None
    idx += 34

    # session_id
    if idx + 1 > limit:
        return None
    sid_len = hs[idx]
    idx += 1
    if idx + sid_len > limit:
        return None
    idx += sid_len

    # cipher_suites
    if idx + 2 > limit:
        return None
    cs_len = struct.unpack_from("!H", hs, idx)[0]
    idx += 2
    if idx + cs_len > limit:
        return None
    idx += cs_len

    # compression_methods
    if idx + 1 > limit:
        return None
    cm_len = hs[idx]
    idx += 1
    if idx + cm_len > limit:
        return None
    idx += cm_len

    # extensions
    if idx + 2 > limit:
        return None
    ext_total_len = struct.unpack_from("!H", hs, idx)[0]
    idx += 2
    ext_end = min(limit, idx + ext_total_len)

    while idx + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", hs, idx)
        idx += 4
        if idx + ext_len > ext_end:
            # Extension truncated (likely waiting for next TCP segment)
            return None

        if ext_type == 0x0000:
            if ext_len < 2:
                return None
            list_len = struct.unpack_from("!H", hs, idx)[0]
            sni_pos = idx + 2
            sni_end = min(idx + ext_len, sni_pos + list_len)
            while sni_pos + 3 <= sni_end:
                name_type = hs[sni_pos]
                name_len = struct.unpack_from("!H", hs, sni_pos + 1)[0]
                sni_pos += 3
                if sni_pos + name_len > sni_end:
                    return None
                if name_type == 0x00 and name_len > 0:
                    raw_host = hs[sni_pos : sni_pos + name_len]
                    try:
                        decoded = raw_host.decode("ascii")
                    except UnicodeDecodeError:
                        try:
                            decoded = raw_host.decode("utf-8")
                        except UnicodeDecodeError:
                            return None
                    cleaned = _clean_hostname(decoded)
                    if cleaned is not None:
                        return cleaned
                sni_pos += name_len

        idx += ext_len

    return None


def parse_http_host(data: bytes) -> str | None:
    """Extract normalized hostname from an HTTP/1.x request ``Host:`` header."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    buf = bytes(data)
    if not buf or not any(buf.startswith(prefix) for prefix in _HTTP_METHOD_PREFIXES):
        return None

    sep_idx = buf.find(b"\r\n\r\n")
    if sep_idx != -1:
        header_bytes = buf[:sep_idx]
    else:
        lf_idx = buf.find(b"\n\n")
        header_bytes = buf[:lf_idx] if lf_idx != -1 else buf[:4096]

    text = header_bytes.decode("latin-1", errors="replace")
    lines = text.splitlines()
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip().lower() != "host":
            continue
        host_raw = value.strip()
        if not host_raw or host_raw.startswith("["):
            return None
        if ":" in host_raw:
            host_raw = host_raw.split(":", 1)[0].strip()
        return _clean_hostname(host_raw)

    return None


def _read_exact(stream: BinaryIO, size: int) -> bytes | None:
    """Read exactly ``size`` bytes from ``stream``, returning ``None`` on EOF."""
    if size <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        try:
            chunk = stream.read(remaining)
        except (OSError, ValueError):
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _extract_nflog_ipv4_payload(pkt_data: bytes, primary_endian: str) -> bytes | None:
    """Extract raw IPv4 bytes from a ``DLT_NFLOG (239)`` frame (TLV ``NFULA_PAYLOAD = 9``)."""
    if len(pkt_data) < 8:
        return None
    if pkt_data[0] != _AF_INET:
        return None

    other_endian = ">" if primary_endian == "<" else "<"
    for bo in (primary_endian, other_endian):
        offset = 4
        valid = True
        while offset + 4 <= len(pkt_data):
            tlv_len, tlv_type = struct.unpack_from(f"{bo}HH", pkt_data, offset)
            if tlv_len < 4 or offset + tlv_len > len(pkt_data):
                valid = False
                break
            if (tlv_type & 0x3FFF) == _NFULA_PAYLOAD:
                payload = pkt_data[offset + 4 : offset + tlv_len]
                if len(payload) >= 20 and (payload[0] >> 4) == 4:
                    return payload
            padded_len = (tlv_len + 3) & ~3
            if padded_len <= 0:
                valid = False
                break
            offset += padded_len
        if valid:
            # Valid TLV chain without NFULA_PAYLOAD — no need to retry with wrong endian
            return None

    return None


def _extract_ipv4_from_linktype(
    pkt_data: bytes,
    linktype: int,
    endian: str,
) -> bytes | None:
    if linktype == _DLT_NFLOG:
        return _extract_nflog_ipv4_payload(pkt_data, endian)

    if linktype in (_DLT_RAW, _DLT_IPV4):
        return pkt_data

    if linktype == _DLT_EN10MB:
        if len(pkt_data) < 14:
            return None
        ethertype = struct.unpack_from("!H", pkt_data, 12)[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8) and offset + 4 <= len(pkt_data):
            ethertype = struct.unpack_from("!H", pkt_data, offset + 2)[0]
            offset += 4
        if ethertype != 0x0800:
            return None
        return pkt_data[offset:]

    if linktype == _DLT_LINUX_SLL:
        if len(pkt_data) < 16:
            return None
        proto = struct.unpack_from("!H", pkt_data, 14)[0]
        if proto != 0x0800:
            return None
        return pkt_data[16:]

    if linktype == _DLT_LINUX_SLL2:
        if len(pkt_data) < 20:
            return None
        proto = struct.unpack_from("!H", pkt_data, 0)[0]
        if proto != 0x0800:
            return None
        return pkt_data[20:]

    return None


def _parse_ipv4_tcp_packet(ip_data: bytes) -> TcpPacket | None:
    if len(ip_data) < 20:
        return None
    version = ip_data[0] >> 4
    if version != 4:
        return None
    ihl = (ip_data[0] & 0x0F) * 4
    if ihl < 20 or ihl > len(ip_data):
        return None

    total_len = struct.unpack_from("!H", ip_data, 2)[0]
    ip_end = min(len(ip_data), total_len) if total_len >= ihl else len(ip_data)

    frag_field = struct.unpack_from("!H", ip_data, 6)[0]
    if (frag_field & 0x1FFF) != 0:
        return None

    if ip_data[9] != 6:  # TCP
        return None

    src_ip = str(ipaddress.IPv4Address(ip_data[12:16]))
    dst_ip = str(ipaddress.IPv4Address(ip_data[16:20]))

    tcp_data = ip_data[ihl:ip_end]
    if len(tcp_data) < 20:
        return None

    sport, dport, seq = struct.unpack_from("!HHI", tcp_data, 0)
    data_offset = ((tcp_data[12] >> 4) & 0x0F) * 4
    if data_offset < 20 or data_offset > len(tcp_data):
        return None

    payload = tcp_data[data_offset:]
    return TcpPacket(
        src_ip=src_ip,
        sport=sport,
        dst_ip=dst_ip,
        dport=dport,
        seq=seq,
        payload=payload,
    )


def iter_pcap_ipv4_tcp_packets(stream: BinaryIO) -> Iterator[TcpPacket]:
    """Stream-decode a binary pcap stream and yield parsed IPv4/TCP packets."""
    global_hdr = _read_exact(stream, 24)
    if global_hdr is None:
        return

    magic = global_hdr[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return

    _ver_maj, _ver_min, _tz, _sigfigs, _snaplen, network = struct.unpack_from(
        f"{endian}HHiIII",
        global_hdr,
        4,
    )
    linktype = network & 0x0FFFFFFF

    pkt_hdr_struct = struct.Struct(f"{endian}IIII")
    while True:
        pkt_hdr = _read_exact(stream, 16)
        if pkt_hdr is None:
            break
        _ts_sec, _ts_usec, incl_len, _orig_len = pkt_hdr_struct.unpack(pkt_hdr)
        if incl_len > _MAX_PCAP_PACKET_BYTES:
            break
        pkt_data = _read_exact(stream, incl_len)
        if pkt_data is None:
            break
        if incl_len == 0:
            continue

        ip_data = _extract_ipv4_from_linktype(pkt_data, linktype, endian)
        if ip_data is None:
            continue

        tcp_pkt = _parse_ipv4_tcp_packet(ip_data)
        if tcp_pkt is not None:
            yield tcp_pkt


read_pcap_stream = iter_pcap_ipv4_tcp_packets


# ---------------------------------------------------------------------------
# Routing lookup context & in-memory correlator
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RoutingLookupContext:
    """Snapshot of client/route/table/tunnel metadata for decoding conntrack events."""

    amnezia_subnet: ipaddress.IPv4Network
    gateway_ip: str = DEFAULT_AMNEZIA_GATEWAY_IP
    dns_ip: str = DEFAULT_AMNEZIA_GATEWAY_IP
    ip_to_client: dict[str, str] = field(default_factory=dict)
    mark_to_direction: dict[int, str] = field(default_factory=dict)
    route_to_table: dict[str, str] = field(default_factory=dict)
    mark_to_interface: dict[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.amnezia_subnet, str):
            raw = self.amnezia_subnet.strip() or DEFAULT_AMNEZIA_SUBNET
            try:
                self.amnezia_subnet = ipaddress.IPv4Network(raw, strict=False)
            except ValueError:
                self.amnezia_subnet = ipaddress.IPv4Network(DEFAULT_AMNEZIA_SUBNET, strict=False)
        self.gateway_ip = str(self.gateway_ip or "").strip()
        self.dns_ip = str(self.dns_ip or "").strip()

    @classmethod
    def from_settings(
        cls,
        settings: Mapping[str, Any],
        *,
        direction_marks: Mapping[str, int] | None = None,
        interface_stats_map: Mapping[str, str] | None = None,
    ) -> RoutingLookupContext:
        """Build a lookup context from a ``settings.json`` snapshot and runtime mark maps."""
        amnezia_raw = settings.get("amnezia")
        amz = amnezia_raw if isinstance(amnezia_raw, Mapping) else {}

        subnet_str = str(amz.get("subnet") or DEFAULT_AMNEZIA_SUBNET).strip() or DEFAULT_AMNEZIA_SUBNET
        try:
            subnet = ipaddress.IPv4Network(subnet_str, strict=False)
        except ValueError:
            subnet = ipaddress.IPv4Network(DEFAULT_AMNEZIA_SUBNET, strict=False)

        gateway_ip = str(amz.get("gateway_ip") or DEFAULT_AMNEZIA_GATEWAY_IP).strip() or DEFAULT_AMNEZIA_GATEWAY_IP
        dns_ip = str(amz.get("dns_ip") or gateway_ip).strip() or gateway_ip

        ip_to_client: dict[str, str] = {}
        raw_clients = settings.get("clients")
        if isinstance(raw_clients, Sequence) and not isinstance(raw_clients, (str, bytes, bytearray)):
            # First pass: inactive/historical clients, second pass: active clients take priority
            for prefer_present in (False, True):
                for client in raw_clients:
                    if not isinstance(client, Mapping):
                        continue
                    is_present = client.get("present_in_amnezia") is True
                    if is_present != prefer_present:
                        continue
                    cid = str(client.get("id") or "").strip()
                    raw_ip = str(client.get("ip") or "").strip()
                    if not cid or not raw_ip:
                        continue
                    try:
                        canonical_ip = str(ipaddress.IPv4Address(raw_ip))
                    except ValueError:
                        continue
                    ip_to_client[canonical_ip] = cid

        raw_routes = settings.get("routes")
        routes_seq: Sequence[Mapping[str, Any]] = (
            raw_routes
            if isinstance(raw_routes, Sequence) and not isinstance(raw_routes, (str, bytes, bytearray))
            else ()
        )
        route_to_table: dict[str, str] = {}
        for route in routes_seq:
            if not isinstance(route, Mapping):
                continue
            rid = str(route.get("id") or "").strip()
            if not rid:
                continue
            action = str(route.get("action") or "direct").strip().lower()
            if action == "table":
                route_to_table[rid] = str(route.get("table_id") or "").strip()
            else:
                route_to_table[rid] = ""

        allocated_marks = allocate_direction_marks(routes_seq, existing_map=direction_marks)
        mark_to_direction: dict[int, str] = {
            DIR_LOCAL_MARK: "local",
            DIR_DIRECT_MARK: "direct",
        }
        for dir_id, raw_mark in allocated_marks.items():
            if isinstance(raw_mark, int) and not isinstance(raw_mark, bool):
                mark_to_direction[raw_mark & CONNMARK_HIGH_MASK] = str(dir_id).strip()
        if isinstance(direction_marks, Mapping):
            for dir_id, raw_mark in direction_marks.items():
                if isinstance(raw_mark, int) and not isinstance(raw_mark, bool):
                    clean_dir = str(dir_id).strip()
                    if clean_dir:
                        mark_to_direction[raw_mark & CONNMARK_HIGH_MASK] = clean_dir

        mark_to_interface: dict[int, str] = {}
        raw_interfaces = settings.get("interfaces")
        if isinstance(raw_interfaces, Sequence) and not isinstance(raw_interfaces, (str, bytes, bytearray)):
            for iface in raw_interfaces:
                if not isinstance(iface, Mapping):
                    continue
                iid = str(iface.get("id") or "").strip()
                linux_iface = str(iface.get("linux_iface") or "").strip()
                if not iid or not linux_iface:
                    continue
                try:
                    idx = parse_mynet_iface_index(linux_iface)
                    mark_to_interface[tunnel_fwmark(idx) & CONNMARK_LOW_MASK] = iid
                except ValueError:
                    continue

        if isinstance(interface_stats_map, Mapping):
            for raw_mark_key, raw_iface_id in interface_stats_map.items():
                iid = str(raw_iface_id or "").strip()
                if not iid:
                    continue
                try:
                    if isinstance(raw_mark_key, int) and not isinstance(raw_mark_key, bool):
                        low_val = raw_mark_key & CONNMARK_LOW_MASK
                    else:
                        low_val = int(str(raw_mark_key).strip(), 0) & CONNMARK_LOW_MASK
                except ValueError:
                    continue
                if low_val != 0:
                    mark_to_interface[low_val] = iid

        return cls(
            amnezia_subnet=subnet,
            gateway_ip=gateway_ip,
            dns_ip=dns_ip,
            ip_to_client=ip_to_client,
            mark_to_direction=mark_to_direction,
            route_to_table=route_to_table,
            mark_to_interface=mark_to_interface,
        )


@dataclass(slots=True)
class _TcpReassemblyBuffer:
    """Small per-flow TCP segment buffer for reassembling 2-3 segment PQ ClientHello."""

    segments: dict[int, bytes]
    total_bytes: int
    updated_ts: float


def _signed_seq_diff(a: int, b: int) -> int:
    """Compute signed 32-bit TCP sequence difference ``a - b``."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _assemble_tcp_segments(segments: Mapping[int, bytes]) -> bytes:
    """Assemble contiguous TCP payload starting from the earliest sequence number."""
    if not segments:
        return b""
    if len(segments) == 1:
        return next(iter(segments.values()))

    seqs = list(segments.keys())
    # Pick earliest seq using modular 32-bit comparison
    earliest = seqs[0]
    for candidate in seqs[1:]:
        if _signed_seq_diff(candidate, earliest) < 0:
            earliest = candidate

    ordered = sorted(seqs, key=lambda s: _signed_seq_diff(s, earliest))
    assembled = bytearray(segments[ordered[0]])
    cursor = (ordered[0] + len(assembled)) & 0xFFFFFFFF

    for seq in ordered[1:]:
        chunk = segments[seq]
        gap = _signed_seq_diff(seq, cursor)
        if gap == 0:
            assembled.extend(chunk)
            cursor = (cursor + len(chunk)) & 0xFFFFFFFF
        elif gap < 0:
            overlap = -gap
            if overlap < len(chunk):
                extra = chunk[overlap:]
                assembled.extend(extra)
                cursor = (cursor + len(extra)) & 0xFFFFFFFF
        else:
            # Missing intermediate segment; stop contiguous assembly here
            break
        if len(assembled) >= _TCP_REASSEMBLY_MAX_BYTES:
            break

    return bytes(assembled[:_TCP_REASSEMBLY_MAX_BYTES])


def _lru_put(cache: OrderedDict[Any, Any], key: Any, value: Any, max_size: int) -> None:
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > max_size:
        cache.popitem(last=False)


class TrafficLogCorrelator:
    """Thread-safe bounded in-memory correlator for DNS, TCP SNI/HTTP Host, and conntrack."""

    def __init__(
        self,
        *,
        dns_cache_max: int = _DNS_CACHE_MAX_ENTRIES,
        dns_cache_ttl: float = _DNS_CACHE_TTL_SECONDS,
        flow_sni_max: int = _FLOW_SNI_MAX_ENTRIES,
        flow_sni_ttl: float = _FLOW_SNI_TTL_SECONDS,
        active_flows_max: int = _ACTIVE_FLOWS_MAX_ENTRIES,
        reassembly_max: int = _TCP_REASSEMBLY_MAX_FLOWS,
        reassembly_ttl: float = _TCP_REASSEMBLY_TTL_SECONDS,
    ) -> None:
        self._lock: threading.Lock = threading.Lock()
        self._dns_cache_max: int = max(1, int(dns_cache_max))
        self._dns_cache_ttl: float = float(dns_cache_ttl)
        self._flow_sni_max: int = max(1, int(flow_sni_max))
        self._flow_sni_ttl: float = float(flow_sni_ttl)
        self._active_flows_max: int = max(1, int(active_flows_max))
        self._reassembly_max: int = max(1, int(reassembly_max))
        self._reassembly_ttl: float = float(reassembly_ttl)

        # DNS query/CNAME attribution state
        self._recent_queries_by_domain: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._last_dns_query_by_client: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._pending_cname: tuple[str, str, float] | None = None
        self._active_reply_alias: tuple[str, str, str, float] | None = None

        # Bounded caches
        self._dns_client_ip_cache: OrderedDict[tuple[str, str], tuple[str, float]] = OrderedDict()
        self._dns_global_ip_cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._flow_sni: OrderedDict[tuple[str, int, str, int], tuple[str, float]] = OrderedDict()
        self._tcp_reassembly: OrderedDict[tuple[str, int, str, int], _TcpReassemblyBuffer] = OrderedDict()
        self._active_flows: OrderedDict[tuple[str, str, int, str, int], tuple[str | None, float]] = OrderedDict()

        # Batch aggregation buffer matching site_usage_hourly PK
        self._pending_agg: dict[tuple[int, str, str, str, str, str], dict[str, Any]] = {}

    def on_dns_event(self, event: DnsLogEvent, now: float | None = None) -> None:
        """Ingest a parsed ``dnsmasq`` log event, tracking client attribution and CNAME chains."""
        ts = time.time() if now is None else float(now)
        domain = event.domain.strip().lower().rstrip(".")
        if not domain:
            return

        with self._lock:
            if event.kind == "query":
                client_ip = event.value.strip()
                if not client_ip:
                    return
                _lru_put(
                    self._recent_queries_by_domain,
                    domain,
                    (client_ip, ts),
                    _DNS_RECENT_QUERIES_MAX_ENTRIES,
                )
                _lru_put(
                    self._last_dns_query_by_client,
                    client_ip,
                    (domain, ts),
                    _DNS_RECENT_QUERIES_MAX_ENTRIES,
                )
                # dnsmasq is single-threaded: a new query means any previous reply chain finished
                self._pending_cname = None
                self._active_reply_alias = None
                return

            if event.kind == "cname":
                q_entry = self._recent_queries_by_domain.get(domain)
                if q_entry is not None and (ts - q_entry[1]) <= _DNS_QUERY_CORRELATION_TTL_SECONDS:
                    self._pending_cname = (q_entry[0], domain, ts)
                elif (
                    self._pending_cname is not None
                    and (ts - self._pending_cname[2]) <= _DNS_CNAME_CHAIN_TTL_SECONDS
                ):
                    # Multi-hop CNAME chain: preserve the original client-queried domain
                    self._pending_cname = (self._pending_cname[0], self._pending_cname[1], ts)
                else:
                    self._pending_cname = ("", domain, ts)
                self._active_reply_alias = None
                return

            if event.kind == "reply":
                resolved_ip = event.value.strip()
                if not resolved_ip:
                    return

                client_ip = ""
                effective_domain = domain

                if (
                    self._pending_cname is not None
                    and (ts - self._pending_cname[2]) <= _DNS_CNAME_CHAIN_TTL_SECONDS
                ):
                    client_ip = self._pending_cname[0]
                    effective_domain = self._pending_cname[1]
                    self._active_reply_alias = (domain, client_ip, effective_domain, ts)
                    self._pending_cname = None
                elif (
                    self._active_reply_alias is not None
                    and self._active_reply_alias[0] == domain
                    and (ts - self._active_reply_alias[3]) <= _DNS_CNAME_CHAIN_TTL_SECONDS
                ):
                    client_ip = self._active_reply_alias[1]
                    effective_domain = self._active_reply_alias[2]
                    self._active_reply_alias = (domain, client_ip, effective_domain, ts)
                else:
                    self._active_reply_alias = None
                    q_entry = self._recent_queries_by_domain.get(domain)
                    if q_entry is not None and (ts - q_entry[1]) <= _DNS_QUERY_CORRELATION_TTL_SECONDS:
                        client_ip = q_entry[0]

                if client_ip:
                    _lru_put(
                        self._dns_client_ip_cache,
                        (client_ip, resolved_ip),
                        (effective_domain, ts),
                        self._dns_cache_max,
                    )
                _lru_put(
                    self._dns_global_ip_cache,
                    resolved_ip,
                    (effective_domain, ts),
                    self._dns_cache_max,
                )

    def _prune_expired_reassembly_unlocked(self, ts: float) -> None:
        cutoff = ts - self._reassembly_ttl
        while self._tcp_reassembly:
            oldest_key, oldest_buf = next(iter(self._tcp_reassembly.items()))
            if oldest_buf.updated_ts < cutoff:
                self._tcp_reassembly.pop(oldest_key, None)
            else:
                break

    def _record_flow_sni_unlocked(
        self,
        flow4: tuple[str, int, str, int],
        domain: str,
        ts: float,
    ) -> None:
        _lru_put(self._flow_sni, flow4, (domain, ts), self._flow_sni_max)
        flow5 = ("tcp", flow4[0], flow4[1], flow4[2], flow4[3])
        if flow5 in self._active_flows:
            self._active_flows[flow5] = (domain, ts)
            self._active_flows.move_to_end(flow5)

    def on_tcp_packet(self, pkt: TcpPacket, now: float | None = None) -> str | None:
        """Inspect a captured IPv4/TCP packet for TLS SNI (port 443) or HTTP Host (port 80)."""
        if not pkt.payload:
            return None
        if pkt.dport not in (443, 80):
            return None

        ts = time.time() if now is None else float(now)
        flow4 = (pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport)

        with self._lock:
            self._prune_expired_reassembly_unlocked(ts)

            existing = self._flow_sni.get(flow4)
            if existing is not None and (ts - existing[1]) <= self._flow_sni_ttl:
                return existing[0]

            if pkt.dport == 80:
                host = parse_http_host(pkt.payload)
                if host is not None:
                    self._record_flow_sni_unlocked(flow4, host, ts)
                return host

            # Port 443: try direct single-segment parse first when no reassembly is in progress
            buf = self._tcp_reassembly.get(flow4)
            if buf is None:
                sni = parse_tls_client_hello_sni(pkt.payload)
                if sni is not None:
                    self._record_flow_sni_unlocked(flow4, sni, ts)
                    return sni

                # Buffer fragment for 2-3 segment Post-Quantum ClientHello reassembly
                payload_slice = pkt.payload[:_TCP_REASSEMBLY_MAX_BYTES]
                new_buf = _TcpReassemblyBuffer(
                    segments={pkt.seq: payload_slice},
                    total_bytes=len(payload_slice),
                    updated_ts=ts,
                )
                _lru_put(self._tcp_reassembly, flow4, new_buf, self._reassembly_max)
                return None

            # Existing reassembly buffer: merge new TCP segment and retry SNI parsing
            if pkt.seq not in buf.segments:
                remaining_budget = _TCP_REASSEMBLY_MAX_BYTES - buf.total_bytes
                if remaining_budget > 0:
                    addition = pkt.payload[:remaining_budget]
                    buf.segments[pkt.seq] = addition
                    buf.total_bytes += len(addition)
            buf.updated_ts = ts
            self._tcp_reassembly.move_to_end(flow4)

            assembled = _assemble_tcp_segments(buf.segments)
            sni = parse_tls_client_hello_sni(assembled)
            if sni is not None:
                self._tcp_reassembly.pop(flow4, None)
                self._record_flow_sni_unlocked(flow4, sni, ts)
                return sni

            if (
                len(buf.segments) >= _TCP_REASSEMBLY_MAX_SEGMENTS
                or buf.total_bytes >= _TCP_REASSEMBLY_MAX_BYTES
            ):
                self._tcp_reassembly.pop(flow4, None)
            return None

    def _get_dns_client_unlocked(self, src_ip: str, dst_ip: str, ts: float) -> str | None:
        key = (src_ip, dst_ip)
        entry = self._dns_client_ip_cache.get(key)
        if entry is None:
            return None
        domain, cached_ts = entry
        if (ts - cached_ts) > self._dns_cache_ttl:
            self._dns_client_ip_cache.pop(key, None)
            return None
        self._dns_client_ip_cache.move_to_end(key)
        return domain

    def _get_dns_global_unlocked(self, dst_ip: str, ts: float) -> str | None:
        entry = self._dns_global_ip_cache.get(dst_ip)
        if entry is None:
            return None
        domain, cached_ts = entry
        if (ts - cached_ts) > self._dns_cache_ttl:
            self._dns_global_ip_cache.pop(dst_ip, None)
            return None
        self._dns_global_ip_cache.move_to_end(dst_ip)
        return domain

    def _peek_flow_sni_unlocked(
        self,
        flow4: tuple[str, int, str, int],
        ts: float,
    ) -> str | None:
        entry = self._flow_sni.get(flow4)
        if entry is None:
            return None
        domain, cached_ts = entry
        if (ts - cached_ts) > self._flow_sni_ttl:
            self._flow_sni.pop(flow4, None)
            return None
        return domain

    def _pop_flow_sni_unlocked(
        self,
        flow4: tuple[str, int, str, int],
        ts: float,
    ) -> str | None:
        entry = self._flow_sni.pop(flow4, None)
        if entry is None:
            return None
        domain, cached_ts = entry
        if (ts - cached_ts) > self._flow_sni_ttl:
            return None
        return domain

    def on_conntrack_event(
        self,
        event: ConntrackEvent,
        *,
        context: RoutingLookupContext,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Process a ``NEW`` or ``DESTROY`` conntrack event and aggregate client site usage."""
        try:
            src_addr = ipaddress.IPv4Address(event.src_ip)
            dst_addr = ipaddress.IPv4Address(event.dst_ip)
        except ValueError:
            return None

        if src_addr not in context.amnezia_subnet:
            return None
        if dst_addr in context.amnezia_subnet:
            return None
        src_ip = str(src_addr)
        dst_ip = str(dst_addr)
        if dst_ip == context.gateway_ip or dst_ip == context.dns_ip:
            return None

        ts = time.time() if now is None else float(now)
        flow4 = (src_ip, event.sport, dst_ip, event.dport)
        flow5 = (event.proto, src_ip, event.sport, dst_ip, event.dport)

        with self._lock:
            if event.event_type == "NEW":
                domain_at_new: str | None = None
                if event.proto == "tcp":
                    domain_at_new = self._peek_flow_sni_unlocked(flow4, ts)
                if not domain_at_new:
                    domain_at_new = self._get_dns_client_unlocked(src_ip, dst_ip, ts)
                if not domain_at_new:
                    domain_at_new = self._get_dns_global_unlocked(dst_ip, ts)
                _lru_put(
                    self._active_flows,
                    flow5,
                    (domain_at_new, ts),
                    self._active_flows_max,
                )
                return None

            if event.event_type != "DESTROY":
                return None

            # Always pop per-flow state so ignored flows never leak memory
            sni_domain: str | None = None
            if event.proto == "tcp":
                sni_domain = self._pop_flow_sni_unlocked(flow4, ts)
                self._tcp_reassembly.pop(flow4, None)
            active_entry = self._active_flows.pop(flow5, None)
            domain_at_new = active_entry[0] if active_entry is not None else None

            high_mark = event.mark & CONNMARK_HIGH_MASK
            low_mark = event.mark & CONNMARK_LOW_MASK

            if high_mark == DIR_LOCAL_MARK:
                return None
            if high_mark == 0:
                direction_id = "direct"
            else:
                direction_id = context.mark_to_direction.get(high_mark, "direct")
            if direction_id == "local":
                return None

            table_id = context.route_to_table.get(direction_id, "")

            if low_mark == DROP_MARK:
                interface_id = TRAFFIC_LOG_DROP_INTERFACE_ID
            elif low_mark == 0:
                interface_id = ""
            else:
                interface_id = context.mark_to_interface.get(low_mark, "")

            client_id = context.ip_to_client.get(src_ip, CLIENT_OTHER_ID)

            # Strict domain attribution priority: SNI/Host > DNS-at-NEW > DNS-client > DNS-global > raw IPv4
            raw_domain: str = ""
            if sni_domain:
                raw_domain = sni_domain
            elif domain_at_new:
                raw_domain = domain_at_new
            else:
                client_dns = self._get_dns_client_unlocked(src_ip, dst_ip, ts)
                if client_dns:
                    raw_domain = client_dns
                else:
                    global_dns = self._get_dns_global_unlocked(dst_ip, ts)
                    raw_domain = global_dns if global_dns else dst_ip

            site, is_ip = extract_root_domain(raw_domain)
            if not site:
                site, is_ip = (dst_ip, True)

            rx_bytes = max(0, int(event.reply_bytes))
            tx_bytes = max(0, int(event.orig_bytes))
            total_bytes = rx_bytes + tx_bytes
            now_int = int(ts)
            hour_ts = utc_hour_ts(now_int)

            agg_key = (hour_ts, client_id, site, direction_id, table_id, interface_id)
            bucket = self._pending_agg.get(agg_key)
            if bucket is None:
                bucket = {
                    "hour_ts": hour_ts,
                    "client_id": client_id,
                    "site": site,
                    "is_ip": is_ip,
                    "direction_id": direction_id,
                    "table_id": table_id,
                    "interface_id": interface_id,
                    "hits": 1,
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "total_bytes": total_bytes,
                    "last_seen_ts": now_int,
                }
                self._pending_agg[agg_key] = bucket
            else:
                bucket["hits"] += 1
                bucket["rx_bytes"] += rx_bytes
                bucket["tx_bytes"] += tx_bytes
                bucket["total_bytes"] += total_bytes
                if now_int > bucket["last_seen_ts"]:
                    bucket["last_seen_ts"] = now_int
                if not is_ip:
                    bucket["is_ip"] = False

            return {
                "hour_ts": hour_ts,
                "client_id": client_id,
                "site": site,
                "is_ip": is_ip,
                "direction_id": direction_id,
                "table_id": table_id,
                "interface_id": interface_id,
                "hits": 1,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "total_bytes": total_bytes,
                "last_seen_ts": now_int,
            }

    def drain_pending(self) -> list[dict[str, Any]]:
        """Atomically drain and clear accumulated batch records for ``MetricsDB``."""
        with self._lock:
            if not self._pending_agg:
                return []
            items = list(self._pending_agg.values())
            self._pending_agg.clear()
            return items

    def clear_pending(self) -> None:
        """Discard all unflushed in-memory aggregation records."""
        with self._lock:
            self._pending_agg.clear()

    def clear_active_flows(self) -> None:
        """Clear transient per-connection state (used when Amnezia container restarts)."""
        with self._lock:
            self._active_flows.clear()
            self._flow_sni.clear()
            self._tcp_reassembly.clear()

    def get_stats(self) -> dict[str, int]:
        """Return diagnostic cache and buffer sizes."""
        with self._lock:
            return {
                "dns_cache_size": max(
                    len(self._dns_client_ip_cache),
                    len(self._dns_global_ip_cache),
                ),
                "active_flows": len(self._active_flows),
                "flow_sni_size": len(self._flow_sni),
                "pending_entries": len(self._pending_agg),
            }


# ---------------------------------------------------------------------------
# Subprocess & background stream collector orchestrator
# ---------------------------------------------------------------------------


def _default_process_factory(
    cmd: Sequence[str],
    *,
    binary: bool = False,
) -> subprocess.Popen[Any]:
    """Start a streaming subprocess for ``docker exec`` readers."""
    argv = [str(part) for part in cmd]
    if binary:
        return subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
    return subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )


def _factory_accepts_binary_kwarg(factory: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(factory)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if name == "binary" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _wait_process(proc: Any, timeout: float) -> int | None:
    wait_fn = getattr(proc, "wait", None)
    if not callable(wait_fn):
        poll_fn = getattr(proc, "poll", None)
        return poll_fn() if callable(poll_fn) else 0
    try:
        return wait_fn(timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    except TypeError:
        try:
            return wait_fn()
        except Exception:
            return None
    except OSError:
        return None


_STDERR_DRAIN_CHUNK_SIZE: int = 4096


def _normalize_stderr_snippet(text: str, max_len: int = 300) -> str:
    limit = max(0, int(max_len))
    if limit == 0 or not text:
        return ""
    cleaned = " ".join(text.strip().split())
    if len(cleaned) > limit:
        return cleaned[-limit:]
    return cleaned


class _StderrDrain:
    """Continuously drains a subprocess stderr pipe into a bounded tail buffer."""

    def __init__(
        self,
        stream: Any,
        *,
        worker_name: str,
        max_buffer_bytes: int = 4096,
        warn_interval_seconds: float = 60.0,
    ) -> None:
        self._stream: Any = stream
        self._read_fn: Callable[[int], Any] | None = (
            getattr(stream, "read", None) if stream is not None else None
        )
        if not callable(self._read_fn):
            self._read_fn = None
        self._worker_name: str = str(worker_name)
        self._max_buffer_bytes: int = max(0, int(max_buffer_bytes))
        self._warn_interval_seconds: float = max(0.0, float(warn_interval_seconds))
        self._lock: threading.Lock = threading.Lock()
        self._buffer: str = ""
        self._last_warn_monotonic: float | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background daemon thread if the stream is readable."""
        if self._read_fn is None:
            return
        with self._lock:
            if self._thread is not None:
                return
            thread = threading.Thread(
                target=self._drain_loop,
                name=f"mynet-tlog-{self._worker_name}-stderr",
                daemon=True,
            )
            self._thread = thread
        thread.start()

    def _drain_loop(self) -> None:
        read_fn = self._read_fn
        if read_fn is None:
            return
        while True:
            try:
                chunk = read_fn(_STDERR_DRAIN_CHUNK_SIZE)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            if isinstance(chunk, (bytes, bytearray, memoryview)):
                text_chunk = bytes(chunk).decode("utf-8", errors="replace")
            else:
                text_chunk = str(chunk)
            if not text_chunk:
                continue

            should_warn = False
            preview = _normalize_stderr_snippet(text_chunk, max_len=300)
            now_mono = time.monotonic()
            with self._lock:
                limit = self._max_buffer_bytes
                if limit > 0:
                    if len(text_chunk) >= limit:
                        self._buffer = text_chunk[-limit:]
                    else:
                        keep = limit - len(text_chunk)
                        self._buffer = self._buffer[-keep:] + text_chunk
                if preview and (
                    self._last_warn_monotonic is None
                    or (now_mono - self._last_warn_monotonic) >= self._warn_interval_seconds
                ):
                    self._last_warn_monotonic = now_mono
                    should_warn = True

            if should_warn:
                logger.warning(
                    "stderr воркера журнала трафика '%s': %s",
                    self._worker_name,
                    preview,
                )

    def join(self, timeout: float = 0.5) -> None:
        """Wait for the drain thread to exit without joining the current thread."""
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def snippet(self, max_len: int = 300) -> str:
        """Return a normalized tail snippet of collected stderr output."""
        with self._lock:
            text = self._buffer
        return _normalize_stderr_snippet(text, max_len=max_len)


def _worker_pkill_pattern(
    worker_name: str,
    amz_iface: str = DEFAULT_AMNEZIA_INTERFACE,
) -> str | None:
    """Return a BusyBox/Alpine-compatible anchored ERE pattern for ``pkill -f``."""
    if worker_name == "conntrack":
        return r"^conntrack -E"
    if worker_name == "dns":
        return rf"^tail -n 0 -F {re.escape(TRAFFIC_LOG_DNS_LOG_PATH)}"
    if worker_name == "sni":
        clean_iface = (amz_iface or DEFAULT_AMNEZIA_INTERFACE).strip() or DEFAULT_AMNEZIA_INTERFACE
        return rf"^tcpdump -i (nflog:{int(TRAFFIC_LOG_NFLOG_GROUP)}|{re.escape(clean_iface)}) -U -s 1600 -w -"
    return None


def _terminate_process(proc: Any) -> None:
    if proc is None:
        return

    poll_fn = getattr(proc, "poll", None)
    is_alive = True
    if callable(poll_fn):
        try:
            is_alive = poll_fn() is None
        except Exception:
            is_alive = True

    if is_alive:
        terminate_fn = getattr(proc, "terminate", None)
        if callable(terminate_fn):
            try:
                terminate_fn()
            except OSError:
                pass

        if _wait_process(proc, timeout=1.0) is None:
            kill_fn = getattr(proc, "kill", None)
            if callable(kill_fn):
                try:
                    kill_fn()
                except OSError:
                    pass
            _wait_process(proc, timeout=1.0)
    else:
        _wait_process(proc, timeout=0.5)

    for stream_name in ("stdout", "stderr"):
        stream = getattr(proc, stream_name, None)
        close_fn = getattr(stream, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass


@dataclass(slots=True)
class _StreamWorker:
    """State handle for one managed reader thread + child subprocess."""

    name: str
    config_key: tuple[Any, ...]
    stop_event: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    thread: threading.Thread | None = None
    process: Any | None = None
    container_name: str = ""

    def is_alive(self) -> bool:
        t = self.thread
        return t is not None and t.is_alive()

    def set_container_name(self, container_name: str) -> None:
        with self.lock:
            self.container_name = container_name

    def get_container_name(self) -> str:
        with self.lock:
            return self.container_name

    def set_process(self, proc: Any | None) -> bool:
        """Register active child process; returns False if stop was already requested."""
        with self.lock:
            if self.stop_event.is_set():
                return False
            self.process = proc
            return True

    def clear_process(self, proc: Any) -> None:
        with self.lock:
            if self.process is proc:
                self.process = None

    def signal_stop(self) -> None:
        self.stop_event.set()
        with self.lock:
            proc = self.process
        if proc is not None:
            _terminate_process(proc)

    def join(self, timeout: float) -> None:
        t = self.thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=timeout)


def _worker_amz_iface(worker: _StreamWorker) -> str:
    if worker.name == "sni" and len(worker.config_key) >= 2:
        return str(worker.config_key[1] or DEFAULT_AMNEZIA_INTERFACE)
    return DEFAULT_AMNEZIA_INTERFACE


def _finalize_worker_process(
    worker: _StreamWorker,
    proc: Any,
    stderr_drain: _StderrDrain,
) -> tuple[int | None, str]:
    """Wait/terminate subprocess and drain stderr without losing fast-exit messages."""
    stderr_msg = ""
    rc = _wait_process(proc, timeout=0.5)
    if rc is not None and not worker.stop_event.is_set():
        stderr_drain.join(timeout=0.5)
        stderr_msg = stderr_drain.snippet(300)
        worker.clear_process(proc)
        _terminate_process(proc)
    else:
        worker.clear_process(proc)
        _terminate_process(proc)
        stderr_drain.join(timeout=0.5)
        if not worker.stop_event.is_set():
            stderr_msg = stderr_drain.snippet(300)
    return rc, stderr_msg


class TrafficLogCollector:
    """Background passive hybrid Traffic Log collector orchestrating 3 readers + SQLite flush."""

    def __init__(
        self,
        store: SettingsStore,
        docker: AmneziaDockerClient,
        metrics_db: MetricsDB,
        *,
        get_runtime_maps: Callable[[], tuple[Mapping[str, int], Mapping[str, str]]] | None = None,
        flush_interval_seconds: float = TRAFFIC_LOG_FLUSH_INTERVAL_SECONDS,
        process_factory: Callable[..., subprocess.Popen[Any]] | None = None,
        reconnect_backoff_base: float = 1.0,
        reconnect_backoff_max: float = 30.0,
        dns_log_rotate_interval_seconds: float = 300.0,
        context_refresh_interval_seconds: float = 5.0,
    ) -> None:
        if (
            isinstance(flush_interval_seconds, bool)
            or not isinstance(flush_interval_seconds, (int, float))
            or flush_interval_seconds <= 0
        ):
            raise ValueError(
                f"flush_interval_seconds must be positive, got {flush_interval_seconds!r}"
            )
        if (
            isinstance(reconnect_backoff_base, bool)
            or not isinstance(reconnect_backoff_base, (int, float))
            or reconnect_backoff_base <= 0
        ):
            raise ValueError(
                f"reconnect_backoff_base must be positive, got {reconnect_backoff_base!r}"
            )
        if (
            isinstance(reconnect_backoff_max, bool)
            or not isinstance(reconnect_backoff_max, (int, float))
            or reconnect_backoff_max < reconnect_backoff_base
        ):
            raise ValueError(
                f"reconnect_backoff_max must be >= reconnect_backoff_base, got {reconnect_backoff_max!r}"
            )

        self._store: SettingsStore = store
        self._docker: AmneziaDockerClient = docker
        self._metrics_db: MetricsDB = metrics_db
        self._get_runtime_maps: Callable[[], tuple[Mapping[str, int], Mapping[str, str]]] | None = (
            get_runtime_maps
        )
        self._flush_interval: float = float(flush_interval_seconds)
        self._custom_process_factory: Callable[..., Any] | None = process_factory
        self._factory_supports_binary: bool = (
            _factory_accepts_binary_kwarg(process_factory)
            if process_factory is not None
            else True
        )
        self._backoff_base: float = float(reconnect_backoff_base)
        self._backoff_max: float = float(reconnect_backoff_max)
        self._dns_rotate_interval: float = max(1.0, float(dns_log_rotate_interval_seconds))
        self._context_refresh_interval: float = max(0.1, float(context_refresh_interval_seconds))

        self._correlator: TrafficLogCorrelator = TrafficLogCorrelator()

        self._lifecycle_lock: threading.RLock = threading.RLock()
        self._status_lock: threading.Lock = threading.Lock()
        self._context_lock: threading.Lock = threading.Lock()

        self._started: bool = False
        self._container_override: str | None = None
        self._workers: dict[str, _StreamWorker] = {}
        self._flush_stop_event: threading.Event | None = None
        self._flush_thread: threading.Thread | None = None

        self._cached_context: RoutingLookupContext | None = None
        self._cached_context_monotonic: float = 0.0
        self._context_generation: int = 0
        self._cached_context_generation: int = -1

        self._conntrack_ok: bool = False
        self._dns_ok: bool = False
        self._sni_ok: bool = False
        self._sni_mode: str = "off"
        self._worker_errors: dict[str, str | None] = {
            "conntrack": None,
            "dns": None,
            "sni": None,
            "flush": None,
        }
        self._last_error: str | None = None
        self._last_dns_rotate_monotonic: float = 0.0

    @property
    def correlator(self) -> TrafficLogCorrelator:
        """Underlying in-memory event correlator."""
        return self._correlator

    def _spawn_process(self, cmd: Sequence[str], *, binary: bool = False) -> Any:
        if self._custom_process_factory is None:
            return _default_process_factory(cmd, binary=binary)
        if self._factory_supports_binary:
            return self._custom_process_factory(cmd, binary=binary)
        return self._custom_process_factory(cmd)

    def _set_worker_error(self, worker_name: str, message: str | None) -> None:
        with self._status_lock:
            self._worker_errors[worker_name] = message
            if message is not None:
                self._last_error = message
            else:
                remaining = [err for err in self._worker_errors.values() if err]
                self._last_error = remaining[-1] if remaining else None

    def _read_config_flags(
        self,
        snapshot: Mapping[str, Any] | None = None,
    ) -> tuple[bool, bool, bool, str, str]:
        """Return ``(enabled, sni_enabled, dns_enabled, amz_iface, configured_container)``."""
        snap = snapshot if snapshot is not None else self._store.get_snapshot()
        raw_tlog = snap.get("traffic_log")
        if isinstance(raw_tlog, Mapping):
            enabled = bool(raw_tlog.get("enabled", False))
            sni_enabled = bool(raw_tlog.get("sni_enabled", True))
        else:
            enabled = False
            sni_enabled = True

        raw_dns = snap.get("dns")
        dns_enabled = isinstance(raw_dns, Mapping) and bool(raw_dns.get("enabled", False))

        raw_amz = snap.get("amnezia")
        if isinstance(raw_amz, Mapping):
            amz_iface = (
                str(raw_amz.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip()
                or DEFAULT_AMNEZIA_INTERFACE
            )
            configured_container = str(raw_amz.get("container_name") or "").strip()
        else:
            amz_iface = DEFAULT_AMNEZIA_INTERFACE
            configured_container = ""

        return enabled, sni_enabled, dns_enabled, amz_iface, configured_container

    def _resolve_container_name(self, configured_container: str = "") -> str:
        override = self._container_override
        if isinstance(override, str) and override.strip():
            return override.strip()
        if configured_container.strip():
            return configured_container.strip()
        return self._docker.find_amnezia_container()

    def _cleanup_container_worker_process(
        self,
        container_name: str,
        worker_name: str,
        *,
        amz_iface: str = DEFAULT_AMNEZIA_INTERFACE,
    ) -> None:
        """Best-effort cleanup of orphaned streaming helper processes inside Amnezia container."""
        clean_container = container_name.strip() if isinstance(container_name, str) else ""
        if not clean_container:
            return
        pattern = _worker_pkill_pattern(worker_name, amz_iface=amz_iface)
        if pattern is None:
            return
        q_pat = shlex.quote(pattern)
        script = (
            f"pkill -TERM -f {q_pat} 2>/dev/null || true; "
            f"sleep 0.2; "
            f"pkill -KILL -f {q_pat} 2>/dev/null || true"
        )
        try:
            self._docker.exec_in_container(
                clean_container,
                ["sh", "-c", script],
                check=False,
            )
        except Exception as exc:
            logger.debug(
                "Не удалось очистить процесс воркера '%s' в контейнере '%s': %s",
                worker_name,
                clean_container,
                exc,
            )

    def _should_cleanup_stopped_worker(self, worker: _StreamWorker, container_name: str) -> bool:
        """Return False if an active replacement worker runs on the same container."""
        with self._lifecycle_lock:
            active = self._workers.get(worker.name)
            if active is None or active is worker:
                return True
            active_container = active.get_container_name()
            if not active_container and active.config_key:
                active_container = str(active.config_key[0] or "").strip()
            return bool(active_container) and active_container != container_name

    def _cleanup_stopped_workers(self, workers: Sequence[_StreamWorker]) -> None:
        for worker in workers:
            container_name = worker.get_container_name()
            if container_name and self._should_cleanup_stopped_worker(worker, container_name):
                self._cleanup_container_worker_process(
                    container_name,
                    worker.name,
                    amz_iface=_worker_amz_iface(worker),
                )

    def _invalidate_context(self) -> None:
        with self._context_lock:
            self._context_generation += 1

    def _get_routing_context(self, *, force_refresh: bool = False) -> RoutingLookupContext:
        now_mono = time.monotonic()
        with self._context_lock:
            if (
                not force_refresh
                and self._cached_context is not None
                and self._cached_context_generation == self._context_generation
                and (now_mono - self._cached_context_monotonic) < self._context_refresh_interval
            ):
                return self._cached_context
            gen = self._context_generation

        snapshot = self._store.get_snapshot()
        dir_marks: Mapping[str, int] | None = None
        iface_map: Mapping[str, str] | None = None
        if self._get_runtime_maps is not None:
            try:
                raw_maps = self._get_runtime_maps()
                if isinstance(raw_maps, tuple) and len(raw_maps) == 2:
                    dir_marks, iface_map = raw_maps
            except Exception as exc:
                logger.warning("Не удалось получить runtime-карты меток для журнала трафика: %s", exc)

        ctx = RoutingLookupContext.from_settings(
            snapshot,
            direction_marks=dir_marks,
            interface_stats_map=iface_map,
        )
        with self._context_lock:
            self._cached_context = ctx
            self._cached_context_monotonic = time.monotonic()
            self._cached_context_generation = gen
        return ctx

    def start(self) -> None:
        """Start the Traffic Log collector idempotently according to current settings."""
        with self._lifecycle_lock:
            if self._started:
                return
            self._started = True
            self._reconcile_workers_locked(force_restart=False)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop all reader threads and child processes cleanly, then flush buffered records."""
        workers_to_stop: list[_StreamWorker]
        flush_thread: threading.Thread | None
        flush_stop: threading.Event | None

        with self._lifecycle_lock:
            if not self._started and not self._workers and self._flush_thread is None:
                return
            self._started = False
            workers_to_stop = list(self._workers.values())
            self._workers.clear()
            flush_thread = self._flush_thread
            flush_stop = self._flush_stop_event
            self._flush_thread = None
            self._flush_stop_event = None

        # Signal all workers & flush loop in parallel first so joins don't serialize timeouts
        if flush_stop is not None:
            flush_stop.set()
        for worker in workers_to_stop:
            worker.signal_stop()

        deadline = time.monotonic() + max(0.1, float(timeout))
        for worker in workers_to_stop:
            remaining = max(0.05, deadline - time.monotonic())
            worker.join(timeout=remaining)
        self._cleanup_stopped_workers(workers_to_stop)
        if flush_thread is not None and flush_thread is not threading.current_thread():
            remaining = max(0.05, deadline - time.monotonic())
            flush_thread.join(timeout=remaining)

        with self._status_lock:
            self._conntrack_ok = False
            self._dns_ok = False
            self._sni_ok = False
            self._sni_mode = "off"

        # Final flush of all accumulated traffic events
        self.flush()

    def reconfigure(self) -> None:
        """Re-read settings and start, stop, or restart individual readers accordingly."""
        self._invalidate_context()
        should_flush = False
        workers_to_stop: list[_StreamWorker] = []
        flush_thread_to_join: threading.Thread | None = None

        with self._lifecycle_lock:
            if not self._started:
                return
            workers_to_stop, flush_thread_to_join, should_flush = self._reconcile_workers_locked(
                force_restart=False
            )

        self._finish_stopping_workers(
            workers_to_stop,
            flush_thread=flush_thread_to_join,
            timeout=3.0,
        )
        if should_flush:
            self.flush()

    def notify_amnezia_restarted(self, container_name: str | None = None) -> None:
        """Softly restart reader processes after Amnezia container recreation/restart."""
        cleaned = (
            container_name.strip()
            if isinstance(container_name, str) and container_name.strip()
            else None
        )
        self._correlator.clear_active_flows()
        self._invalidate_context()

        workers_to_stop: list[_StreamWorker] = []
        flush_thread_to_join: threading.Thread | None = None
        with self._lifecycle_lock:
            self._container_override = cleaned
            if not self._started:
                return
            workers_to_stop, flush_thread_to_join, _ = self._reconcile_workers_locked(
                force_restart=True
            )

        self._finish_stopping_workers(
            workers_to_stop,
            flush_thread=flush_thread_to_join,
            timeout=3.0,
        )

    def clear_buffer(self) -> None:
        """Clear all unflushed records from the correlator buffer."""
        self._correlator.clear_pending()

    def flush(self) -> int:
        """Drain pending aggregated site-usage records and write them into ``MetricsDB``."""
        entries = self._correlator.drain_pending()
        if not entries:
            return 0
        try:
            written = self._metrics_db.record_site_usage_batch(entries)
            self._set_worker_error("flush", None)
            return written
        except Exception as exc:
            logger.warning("Ошибка записи батча журнала трафика в MetricsDB: %s", exc)
            self._set_worker_error("flush", f"MetricsDB: {exc}")
            return 0

    def get_runtime_status(self) -> dict[str, Any]:
        """Return live collector health, active mode, cache sizes, and SQLite row counts."""
        enabled, sni_enabled, dns_enabled, _amz_iface, _cfg_cid = self._read_config_flags()
        stats = self._correlator.get_stats()

        hourly_rows = 0
        daily_rows = 0
        try:
            counts = self._metrics_db.get_site_usage_counts()
            hourly_rows = int(counts.get("hourly_rows", 0))
            daily_rows = int(counts.get("daily_rows", 0))
        except Exception:
            pass

        with self._lifecycle_lock:
            started = self._started
            any_worker_alive = any(w.is_alive() for w in self._workers.values())
            flush_alive = self._flush_thread is not None and self._flush_thread.is_alive()

        running = bool(started and enabled and (any_worker_alive or flush_alive))

        with self._status_lock:
            conntrack_ok = bool(running and self._conntrack_ok)
            dns_ok = bool(running and dns_enabled and self._dns_ok)
            sni_ok = bool(running and sni_enabled and self._sni_ok)
            sni_mode = (
                self._sni_mode
                if (running and sni_enabled and self._sni_mode in ("nflog", "bpf"))
                else "off"
            )
            last_error = self._last_error if running else None

        return {
            "enabled": enabled,
            "sni_enabled": sni_enabled,
            "running": running,
            "conntrack_ok": conntrack_ok,
            "dns_ok": dns_ok,
            "dns_enabled": dns_enabled,
            "sni_ok": sni_ok,
            "sni_mode": sni_mode,
            "dns_cache_size": int(stats["dns_cache_size"]),
            "active_flows": int(stats["active_flows"]),
            "hourly_rows": hourly_rows,
            "daily_rows": daily_rows,
            "last_error": last_error,
        }

    def _finish_stopping_workers(
        self,
        workers: Sequence[_StreamWorker],
        *,
        flush_thread: threading.Thread | None = None,
        timeout: float = 3.0,
    ) -> None:
        if not workers and flush_thread is None:
            return
        for worker in workers:
            worker.signal_stop()
        deadline = time.monotonic() + max(0.1, float(timeout))
        for worker in workers:
            remaining = max(0.05, deadline - time.monotonic())
            worker.join(timeout=remaining)
        self._cleanup_stopped_workers(workers)
        if flush_thread is not None and flush_thread is not threading.current_thread():
            remaining = max(0.05, deadline - time.monotonic())
            flush_thread.join(timeout=remaining)

    def _reconcile_workers_locked(
        self,
        *,
        force_restart: bool,
    ) -> tuple[list[_StreamWorker], threading.Thread | None, bool]:
        """Synchronize running reader threads with current settings (caller holds ``_lifecycle_lock``)."""
        enabled, sni_enabled, dns_enabled, amz_iface, configured_container = self._read_config_flags()
        workers_to_stop: list[_StreamWorker] = []

        if not enabled:
            workers_to_stop.extend(self._workers.values())
            self._workers.clear()
            if self._flush_stop_event is not None:
                self._flush_stop_event.set()
            old_flush_thread = self._flush_thread
            self._flush_thread = None
            self._flush_stop_event = None
            with self._status_lock:
                self._conntrack_ok = False
                self._dns_ok = False
                self._sni_ok = False
                self._sni_mode = "off"
                for k in self._worker_errors:
                    self._worker_errors[k] = None
                self._last_error = None
            return workers_to_stop, old_flush_thread, True

        effective_container_key = self._container_override or configured_container

        desired: dict[str, tuple[Any, ...]] = {
            "conntrack": (effective_container_key,),
        }
        if dns_enabled:
            desired["dns"] = (effective_container_key,)
        if sni_enabled:
            desired["sni"] = (effective_container_key, amz_iface)

        # Stop workers that are no longer desired or need restart
        for name in list(self._workers.keys()):
            worker = self._workers[name]
            target_key = desired.get(name)
            if (
                target_key is None
                or force_restart
                or worker.config_key != target_key
                or not worker.is_alive()
            ):
                workers_to_stop.append(self._workers.pop(name))
                with self._status_lock:
                    if name == "conntrack":
                        self._conntrack_ok = False
                    elif name == "dns":
                        self._dns_ok = False
                    elif name == "sni":
                        self._sni_ok = False
                        self._sni_mode = "off"
                    self._worker_errors[name] = None

        # Start missing desired workers
        for name, config_key in desired.items():
            if name in self._workers:
                continue
            worker = _StreamWorker(name=name, config_key=config_key)
            if name == "conntrack":
                target = self._run_conntrack_loop
            elif name == "dns":
                target = self._run_dns_loop
            else:
                target = self._run_sni_loop
            thread = threading.Thread(
                target=target,
                args=(worker,),
                name=f"mynet-tlog-{name}",
                daemon=True,
            )
            worker.thread = thread
            self._workers[name] = worker
            thread.start()

        # Ensure periodic flush thread is alive
        if self._flush_thread is None or not self._flush_thread.is_alive():
            stop_ev = threading.Event()
            self._flush_stop_event = stop_ev
            flush_thread = threading.Thread(
                target=self._run_flush_loop,
                args=(stop_ev,),
                name="mynet-tlog-flush",
                daemon=True,
            )
            self._flush_thread = flush_thread
            flush_thread.start()

        return workers_to_stop, None, False

    def _run_flush_loop(self, stop_event: threading.Event) -> None:
        while not stop_event.wait(timeout=self._flush_interval):
            if stop_event.is_set():
                break
            self.flush()
            self._maybe_rotate_dns_log()

    def _maybe_rotate_dns_log(self, *, force: bool = False) -> bool:
        """Truncate ``/tmp/mynet-dns.log`` and send ``SIGUSR2`` to ``dnsmasq`` when oversized."""
        now_mono = time.monotonic()
        if not force and (now_mono - self._last_dns_rotate_monotonic) < self._dns_rotate_interval:
            return False

        enabled, _sni_en, dns_enabled, _amz_iface, configured_container = self._read_config_flags()
        if not enabled or not dns_enabled:
            return False

        self._last_dns_rotate_monotonic = now_mono
        try:
            container_name = self._resolve_container_name(configured_container)
        except Exception:
            return False

        q_log = shlex.quote(TRAFFIC_LOG_DNS_LOG_PATH)
        q_pid = shlex.quote(DNSMASQ_PID_PATH)
        max_bytes = int(TRAFFIC_LOG_DNS_LOG_MAX_BYTES)
        rotate_script = (
            f"if [ -f {q_log} ]; then "
            f"size=$(wc -c < {q_log} 2>/dev/null | tr -d ' '); "
            f'if [ -n "$size" ] && [ "$size" -ge {max_bytes} ]; then '
            f": > {q_log}; "
            f"if [ -f {q_pid} ]; then "
            f"pid=$(cat {q_pid} 2>/dev/null); "
            f'[ -n "$pid" ] && kill -USR2 "$pid" 2>/dev/null || true; '
            f"fi; "
            f"echo rotated; "
            f"fi; "
            f"fi"
        )
        try:
            res = self._docker.exec_in_container(
                container_name,
                ["sh", "-c", rotate_script],
                check=False,
            )
            return res.returncode == 0 and "rotated" in res.stdout
        except Exception as exc:
            logger.debug("Не удалось проверить ротацию %s: %s", TRAFFIC_LOG_DNS_LOG_PATH, exc)
            return False

    def _run_conntrack_loop(self, worker: _StreamWorker) -> None:
        backoff = self._backoff_base
        configured_container = str(worker.config_key[0] or "")

        while not worker.stop_event.is_set():
            try:
                container_name = self._resolve_container_name(configured_container)
            except Exception as exc:
                with self._status_lock:
                    self._conntrack_ok = False
                self._set_worker_error("conntrack", f"conntrack: {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            worker.set_container_name(container_name)
            if worker.stop_event.is_set():
                break
            self._cleanup_container_worker_process(container_name, worker.name)
            if worker.stop_event.is_set():
                break

            cmd = [
                "docker",
                "exec",
                container_name,
                "conntrack",
                "-E",
                "-e",
                "NEW,DESTROY",
                "-o",
                "extended",
            ]
            try:
                proc = self._spawn_process(cmd, binary=False)
            except Exception as exc:
                if worker.stop_event.is_set():
                    break
                with self._status_lock:
                    self._conntrack_ok = False
                self._set_worker_error("conntrack", f"conntrack: {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            if not worker.set_process(proc):
                _terminate_process(proc)
                break

            stderr_drain = _StderrDrain(
                getattr(proc, "stderr", None),
                worker_name=worker.name,
            )
            stderr_drain.start()

            with self._status_lock:
                self._conntrack_ok = True
            self._set_worker_error("conntrack", None)

            had_events = False
            try:
                stdout = getattr(proc, "stdout", None)
                if stdout is not None:
                    while not worker.stop_event.is_set():
                        try:
                            raw_line = stdout.readline()
                        except (OSError, ValueError):
                            break
                        if not raw_line:
                            break
                        if isinstance(raw_line, bytes):
                            raw_line = raw_line.decode("utf-8", errors="replace")

                        event = parse_conntrack_event_line(raw_line)
                        if event is None:
                            continue
                        had_events = True
                        backoff = self._backoff_base
                        ctx = self._get_routing_context()
                        self._correlator.on_conntrack_event(event, context=ctx)
            finally:
                rc, stderr_msg = _finalize_worker_process(worker, proc, stderr_drain)

            if worker.stop_event.is_set():
                break

            if rc is not None and rc != 0:
                with self._status_lock:
                    self._conntrack_ok = False
                detail = stderr_msg or f"код выхода {rc}"
                self._set_worker_error("conntrack", f"conntrack: {detail}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
            else:
                if had_events:
                    backoff = self._backoff_base
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)

    def _run_dns_loop(self, worker: _StreamWorker) -> None:
        backoff = self._backoff_base
        configured_container = str(worker.config_key[0] or "")

        while not worker.stop_event.is_set():
            try:
                container_name = self._resolve_container_name(configured_container)
            except Exception as exc:
                with self._status_lock:
                    self._dns_ok = False
                self._set_worker_error("dns", f"DNS-лог: {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            worker.set_container_name(container_name)
            if worker.stop_event.is_set():
                break
            self._cleanup_container_worker_process(container_name, worker.name)
            if worker.stop_event.is_set():
                break

            cmd = [
                "docker",
                "exec",
                container_name,
                "tail",
                "-n",
                "0",
                "-F",
                TRAFFIC_LOG_DNS_LOG_PATH,
            ]
            try:
                proc = self._spawn_process(cmd, binary=False)
            except Exception as exc:
                if worker.stop_event.is_set():
                    break
                with self._status_lock:
                    self._dns_ok = False
                self._set_worker_error("dns", f"DNS-лог: {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            if not worker.set_process(proc):
                _terminate_process(proc)
                break

            stderr_drain = _StderrDrain(
                getattr(proc, "stderr", None),
                worker_name=worker.name,
            )
            stderr_drain.start()

            with self._status_lock:
                self._dns_ok = True
            self._set_worker_error("dns", None)

            had_events = False
            try:
                stdout = getattr(proc, "stdout", None)
                if stdout is not None:
                    while not worker.stop_event.is_set():
                        try:
                            raw_line = stdout.readline()
                        except (OSError, ValueError):
                            break
                        if not raw_line:
                            break
                        if isinstance(raw_line, bytes):
                            raw_line = raw_line.decode("utf-8", errors="replace")

                        event = parse_dnsmasq_log_line(raw_line)
                        if event is None:
                            continue
                        had_events = True
                        backoff = self._backoff_base
                        self._correlator.on_dns_event(event)
            finally:
                rc, stderr_msg = _finalize_worker_process(worker, proc, stderr_drain)

            if worker.stop_event.is_set():
                break

            if rc is not None and rc != 0:
                with self._status_lock:
                    self._dns_ok = False
                detail = stderr_msg or f"код выхода {rc}"
                self._set_worker_error("dns", f"DNS-лог: {detail}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
            else:
                if had_events:
                    backoff = self._backoff_base
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)

    def _run_sni_loop(self, worker: _StreamWorker) -> None:
        backoff = self._backoff_base
        configured_container = str(worker.config_key[0] or "")
        amz_iface = str(worker.config_key[1] or DEFAULT_AMNEZIA_INTERFACE)
        use_bpf_fallback = False

        while not worker.stop_event.is_set():
            try:
                container_name = self._resolve_container_name(configured_container)
            except Exception as exc:
                with self._status_lock:
                    self._sni_ok = False
                self._set_worker_error("sni", f"SNI: {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            worker.set_container_name(container_name)
            if worker.stop_event.is_set():
                break
            self._cleanup_container_worker_process(
                container_name,
                worker.name,
                amz_iface=amz_iface,
            )
            if worker.stop_event.is_set():
                break

            mode = "bpf" if use_bpf_fallback else "nflog"
            if use_bpf_fallback:
                cmd = [
                    "docker",
                    "exec",
                    container_name,
                    "tcpdump",
                    "-i",
                    amz_iface,
                    "-U",
                    "-s",
                    "1600",
                    "-w",
                    "-",
                    SNI_BPF_FILTER,
                ]
            else:
                cmd = [
                    "docker",
                    "exec",
                    container_name,
                    "tcpdump",
                    "-i",
                    f"nflog:{TRAFFIC_LOG_NFLOG_GROUP}",
                    "-U",
                    "-s",
                    "1600",
                    "-w",
                    "-",
                ]

            started_at = time.monotonic()
            try:
                proc = self._spawn_process(cmd, binary=True)
            except Exception as exc:
                if worker.stop_event.is_set():
                    break
                if not use_bpf_fallback:
                    logger.warning(
                        "SNI tcpdump (nflog:%s) не запустился (%s); переключение на BPF (%s)",
                        TRAFFIC_LOG_NFLOG_GROUP,
                        exc,
                        amz_iface,
                    )
                    use_bpf_fallback = True
                    continue
                with self._status_lock:
                    self._sni_ok = False
                    self._sni_mode = "off"
                self._set_worker_error("sni", f"SNI (tcpdump): {exc}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
                continue

            if not worker.set_process(proc):
                _terminate_process(proc)
                break

            stderr_drain = _StderrDrain(
                getattr(proc, "stderr", None),
                worker_name=worker.name,
            )
            stderr_drain.start()

            with self._status_lock:
                self._sni_ok = True
                self._sni_mode = mode
            self._set_worker_error("sni", None)

            had_packets = False
            try:
                stdout = getattr(proc, "stdout", None)
                if stdout is not None:
                    for pkt in iter_pcap_ipv4_tcp_packets(stdout):
                        if worker.stop_event.is_set():
                            break
                        had_packets = True
                        backoff = self._backoff_base
                        self._correlator.on_tcp_packet(pkt)
            finally:
                rc, stderr_msg = _finalize_worker_process(worker, proc, stderr_drain)

            if worker.stop_event.is_set():
                break

            elapsed = time.monotonic() - started_at
            if rc is not None and rc != 0:
                if not use_bpf_fallback and not had_packets and elapsed < 10.0:
                    logger.warning(
                        "SNI tcpdump (nflog:%s) завершился с кодом %s (%s); "
                        "автоматическое переключение на BPF (%s)",
                        TRAFFIC_LOG_NFLOG_GROUP,
                        rc,
                        stderr_msg or "без сообщения",
                        amz_iface,
                    )
                    use_bpf_fallback = True
                    continue

                with self._status_lock:
                    self._sni_ok = False
                detail = stderr_msg or f"код выхода {rc}"
                self._set_worker_error("sni", f"SNI (tcpdump {mode}): {detail}")
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
            else:
                if had_packets:
                    backoff = self._backoff_base
                if worker.stop_event.wait(timeout=backoff):
                    break
                backoff = min(backoff * 2.0, self._backoff_max)
