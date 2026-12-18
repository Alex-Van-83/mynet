"""Unit tests for `mynet.traffic_log` parsers, correlator, and background collector."""

from __future__ import annotations

from collections.abc import Sequence
import io
import ipaddress
import os
from pathlib import Path
import queue
import re
import struct
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

from mynet.constants import (
    CLIENT_OTHER_ID,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DNSMASQ_PID_PATH,
    DROP_MARK,
    TRAFFIC_LOG_DNS_LOG_PATH,
    TRAFFIC_LOG_DROP_INTERFACE_ID,
    TRAFFIC_LOG_NFLOG_GROUP,
    TUNNEL_MARK_BASE,
)
from mynet.docker_amnezia import CommandResult
from mynet.metrics_db import MetricsDB
from mynet.store import SettingsStore
from mynet.traffic_log import (
    ConntrackEvent,
    DnsLogEvent,
    RoutingLookupContext,
    SNI_BPF_FILTER,
    TcpPacket,
    TrafficLogCollector,
    TrafficLogCorrelator,
    _StderrDrain,
    _worker_pkill_pattern,
    extract_root_domain,
    iter_pcap_ipv4_tcp_packets,
    parse_conntrack_event_line,
    parse_dnsmasq_log_line,
    parse_http_host,
    parse_tls_client_hello_sni,
)


# ---------------------------------------------------------------------------
# Synthetic packet & TLS ClientHello builders for deterministic tests
# ---------------------------------------------------------------------------


def _build_sni_extension(hostname: str) -> bytes:
    name_bytes = hostname.encode("ascii")
    entry = struct.pack("!BH", 0x00, len(name_bytes)) + name_bytes
    sni_list = struct.pack("!H", len(entry)) + entry
    return struct.pack("!HH", 0x0000, len(sni_list)) + sni_list


def _build_tls_client_hello(
    hostname: str,
    *,
    leading_extensions: Sequence[tuple[int, bytes]] = (),
    trailing_extensions: Sequence[tuple[int, bytes]] = (),
    split_records_at: int | None = None,
) -> bytes:
    """Build a valid synthetic TLS 1.3 ClientHello (single or multi-record)."""
    extensions = bytearray()
    for ext_type, ext_body in leading_extensions:
        extensions.extend(struct.pack("!HH", ext_type, len(ext_body)))
        extensions.extend(ext_body)
    extensions.extend(_build_sni_extension(hostname))
    for ext_type, ext_body in trailing_extensions:
        extensions.extend(struct.pack("!HH", ext_type, len(ext_body)))
        extensions.extend(ext_body)

    client_version = b"\x03\x03"
    client_random = bytes(range(32))
    session_id = b"\x20" + (b"\xaa" * 32)
    cipher_suites = struct.pack("!HHH", 4, 0x1301, 0x1302)
    compression_methods = b"\x01\x00"
    ext_block = struct.pack("!H", len(extensions)) + bytes(extensions)

    body = (
        client_version
        + client_random
        + session_id
        + cipher_suites
        + compression_methods
        + ext_block
    )
    hs_len = len(body)
    handshake = (
        bytes([0x01, (hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF])
        + body
    )

    if split_records_at is None or split_records_at <= 0 or split_records_at >= len(handshake):
        return struct.pack("!BBBH", 0x16, 0x03, 0x01, len(handshake)) + handshake

    part1 = handshake[:split_records_at]
    part2 = handshake[split_records_at:]
    return (
        struct.pack("!BBBH", 0x16, 0x03, 0x01, len(part1))
        + part1
        + struct.pack("!BBBH", 0x16, 0x03, 0x01, len(part2))
        + part2
    )


def _build_ipv4_tcp_packet(
    src_ip: str,
    sport: int,
    dst_ip: str,
    dport: int,
    seq: int,
    payload: bytes,
    *,
    ip_proto: int = 6,
) -> bytes:
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        0,  # ack
        (5 << 4),  # data offset = 20 bytes
        0x18,  # PSH + ACK
        65535,
        0,
        0,
    )
    l4 = tcp_hdr + payload if ip_proto == 6 else payload
    total_len = 20 + len(l4)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        ip_proto,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return ip_hdr + l4


def _build_nflog_frame(
    ipv4_packet: bytes,
    *,
    endian: str = "<",
    af: int = 2,
    group_id: int = TRAFFIC_LOG_NFLOG_GROUP,
) -> bytes:
    # 4-byte nflog_hdr_t: af (1), version (1), res_id (BE uint16)
    hdr = struct.pack("!BBH", af, 0, group_id)
    # Preceding metadata TLV (e.g. NFULA_PACKET_HDR = 1, 4 bytes body -> 8 bytes total)
    meta_tlv = struct.pack(f"{endian}HH", 8, 1) + b"\x08\x00\x00\x00"
    # NFULA_PAYLOAD (9) TLV with 4-byte alignment padding
    payload_len = 4 + len(ipv4_packet)
    pad_len = ((payload_len + 3) & ~3) - payload_len
    payload_tlv = struct.pack(f"{endian}HH", payload_len, 9) + ipv4_packet + (b"\x00" * pad_len)
    return hdr + meta_tlv + payload_tlv


def _build_pcap_bytes(
    frames: Sequence[bytes],
    *,
    linktype: int,
    endian: str = "<",
    nanosecond: bool = False,
) -> bytes:
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = bytearray(
        struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    )
    for idx, frame in enumerate(frames):
        out.extend(struct.pack(f"{endian}IIII", 1700000000 + idx, 0, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


# ---------------------------------------------------------------------------
# Fake streaming subprocesses for TrafficLogCollector tests
# ---------------------------------------------------------------------------


class _BlockingTextStream:
    def __init__(self, initial_lines: Sequence[str] = ()) -> None:
        self._queue: queue.Queue[str | None] = queue.Queue()
        for line in initial_lines:
            self._queue.put(line)
        self._closed = False

    def push(self, line: str) -> None:
        if not self._closed:
            self._queue.put(line)

    def readline(self) -> str:
        if self._closed:
            return ""
        item = self._queue.get()
        return "" if item is None else item

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._queue.put(None)


class _BlockingBinaryStream:
    def __init__(self, initial_chunks: Sequence[bytes] = ()) -> None:
        self._queue: queue.Queue[bytes | None] = queue.Queue()
        self._buf = bytearray()
        for chunk in initial_chunks:
            if chunk:
                self._queue.put(chunk)
        self._closed = False

    def push(self, data: bytes) -> None:
        if not self._closed and data:
            self._queue.put(data)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        while not self._buf:
            if self._closed:
                return b""
            item = self._queue.get()
            if item is None:
                return b""
            self._buf.extend(item)
        if size < 0 or size >= len(self._buf):
            res = bytes(self._buf)
            self._buf.clear()
            return res
        res = bytes(self._buf[:size])
        del self._buf[:size]
        return res

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._queue.put(None)


class _FakeStreamPopen:
    def __init__(
        self,
        *,
        stdout: Any,
        stderr: Any = None,
        returncode: int | None = None,
    ) -> None:
        self.stdout = stdout
        self.stderr = stderr if stderr is not None else io.StringIO("")
        self._returncode = returncode
        self.terminated = False
        self.killed = False
        self._done = threading.Event()
        if returncode is not None:
            self._done.set()

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        if self._returncode is None:
            self._returncode = 0
        self._done.set()
        close_fn = getattr(self.stdout, "close", None)
        if callable(close_fn):
            close_fn()

    def kill(self) -> None:
        self.killed = True
        if self._returncode is None:
            self._returncode = -9
        self._done.set()
        close_fn = getattr(self.stdout, "close", None)
        if callable(close_fn):
            close_fn()

    def wait(self, timeout: float | None = None) -> int:
        if self._returncode is not None:
            return self._returncode
        self._done.wait(timeout=timeout)
        return 0 if self._returncode is None else self._returncode


def _wait_until(predicate: Any, timeout: float = 3.0, step: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


# ---------------------------------------------------------------------------
# 1. Pure parser tests
# ---------------------------------------------------------------------------


class TestExtractRootDomain(unittest.TestCase):
    def test_standard_subdomains(self) -> None:
        self.assertEqual(extract_root_domain("api.ozon.ru"), ("ozon.ru", False))
        self.assertEqual(
            extract_root_domain("rr3---sn-4g5e6nze.googlevideo.com"),
            ("googlevideo.com", False),
        )
        self.assertEqual(extract_root_domain("www.YouTube.COM."), ("youtube.com", False))
        self.assertEqual(extract_root_domain("  SUB.Example.Org.  "), ("example.org", False))

    def test_compound_public_suffixes(self) -> None:
        self.assertEqual(extract_root_domain("news.bbc.co.uk"), ("bbc.co.uk", False))
        self.assertEqual(extract_root_domain("portal.mos.gov.ru"), ("mos.gov.ru", False))
        self.assertEqual(extract_root_domain("app.github.io"), ("app.github.io", False))
        self.assertEqual(extract_root_domain("sub.app.github.io"), ("app.github.io", False))
        self.assertEqual(extract_root_domain("d111.cloudfront.net"), ("d111.cloudfront.net", False))
        self.assertEqual(extract_root_domain("a.b.msk.ru"), ("b.msk.ru", False))
        self.assertEqual(extract_root_domain("github.io"), ("github.io", False))

    def test_ipv4_and_edge_cases(self) -> None:
        self.assertEqual(extract_root_domain("142.250.74.78"), ("142.250.74.78", True))
        self.assertEqual(extract_root_domain("  1.1.1.1. "), ("1.1.1.1", True))
        self.assertEqual(extract_root_domain("localhost"), ("localhost", False))
        self.assertEqual(extract_root_domain(""), ("", False))
        self.assertEqual(extract_root_domain("   ...  "), ("", False))


class TestParseConntrackEventLine(unittest.TestCase):
    def test_new_event(self) -> None:
        line = (
            "[NEW] ipv4 2 tcp 6 120 SYN_SENT src=10.8.1.2 dst=142.250.74.78 "
            "sport=51234 dport=443 [UNREPLIED] src=142.250.74.78 dst=10.9.0.2 "
            "sport=443 dport=51234 mark=196864"
        )
        evt = parse_conntrack_event_line(line)
        self.assertIsNotNone(evt)
        assert evt is not None
        self.assertEqual(evt.event_type, "NEW")
        self.assertEqual(evt.proto, "tcp")
        self.assertEqual(evt.src_ip, "10.8.1.2")
        self.assertEqual(evt.dst_ip, "142.250.74.78")
        self.assertEqual(evt.sport, 51234)
        self.assertEqual(evt.dport, 443)
        self.assertEqual(evt.orig_bytes, 0)
        self.assertEqual(evt.reply_bytes, 0)
        self.assertEqual(evt.mark, 196864)

    def test_destroy_event_with_bytes_and_decimal_mark(self) -> None:
        line = (
            "[DESTROY] ipv4 2 tcp 6 src=10.8.1.2 dst=142.250.74.78 sport=51234 dport=443 "
            "packets=412 bytes=52400 src=142.250.74.78 dst=10.9.0.2 sport=443 dport=51234 "
            "packets=980 bytes=1420000 [ASSURED] mark=196864"
        )
        evt = parse_conntrack_event_line(line)
        self.assertIsNotNone(evt)
        assert evt is not None
        self.assertEqual(evt.event_type, "DESTROY")
        self.assertEqual(evt.proto, "tcp")
        self.assertEqual(evt.src_ip, "10.8.1.2")
        self.assertEqual(evt.dst_ip, "142.250.74.78")
        self.assertEqual(evt.orig_bytes, 52400)
        self.assertEqual(evt.reply_bytes, 1420000)
        self.assertEqual(evt.mark, 0x00030100)

    def test_timestamp_prefix_no_ipv4_and_hex_mark(self) -> None:
        line = (
            "[1797500000.123456] [DESTROY] udp 17 src=10.8.1.5 dst=8.8.4.4 "
            "sport=44444 dport=443 packets=10 bytes=1200 src=8.8.4.4 dst=10.8.1.5 "
            "sport=443 dport=44444 packets=20 bytes=9800 mark=0x00040101"
        )
        evt = parse_conntrack_event_line(line)
        self.assertIsNotNone(evt)
        assert evt is not None
        self.assertEqual(evt.event_type, "DESTROY")
        self.assertEqual(evt.proto, "udp")
        self.assertEqual(evt.src_ip, "10.8.1.5")
        self.assertEqual(evt.dst_ip, "8.8.4.4")
        self.assertEqual(evt.sport, 44444)
        self.assertEqual(evt.dport, 443)
        self.assertEqual(evt.orig_bytes, 1200)
        self.assertEqual(evt.reply_bytes, 9800)
        self.assertEqual(evt.mark, 0x00040101)

    def test_icmp_without_ports(self) -> None:
        line = (
            "[DESTROY] ipv4 2 icmp 1 src=10.8.1.2 dst=1.1.1.1 type=8 code=0 id=42 "
            "packets=4 bytes=336 src=1.1.1.1 dst=10.8.1.2 type=0 code=0 id=42 "
            "packets=4 bytes=336 mark=131072"
        )
        evt = parse_conntrack_event_line(line)
        self.assertIsNotNone(evt)
        assert evt is not None
        self.assertEqual(evt.proto, "icmp")
        self.assertEqual(evt.sport, 0)
        self.assertEqual(evt.dport, 0)
        self.assertEqual(evt.orig_bytes, 336)
        self.assertEqual(evt.reply_bytes, 336)
        self.assertEqual(evt.mark, DIR_DIRECT_MARK)

    def test_update_and_invalid_ignored(self) -> None:
        update_line = (
            "[UPDATE] ipv4 2 tcp 6 432000 ESTABLISHED src=10.8.1.2 dst=1.1.1.1 "
            "sport=50000 dport=443 src=1.1.1.1 dst=10.8.1.2 sport=443 dport=50000"
        )
        self.assertIsNone(parse_conntrack_event_line(update_line))
        self.assertIsNone(parse_conntrack_event_line(""))
        self.assertIsNone(parse_conntrack_event_line("garbage line"))


class TestParseDnsmasqLogLine(unittest.TestCase):
    def test_queries_replies_cnames(self) -> None:
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: query[A] YouTube.com from 10.8.1.2"),
            DnsLogEvent(kind="query", domain="youtube.com", value="10.8.1.2"),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: query[HTTPS] youtube.com from 10.8.1.2"),
            DnsLogEvent(kind="query", domain="youtube.com", value="10.8.1.2"),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: query[AAAA] youtube.com from 10.8.1.2"),
            DnsLogEvent(kind="query", domain="youtube.com", value="10.8.1.2"),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: reply habr.com is <CNAME>"),
            DnsLogEvent(kind="cname", domain="habr.com", value=""),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: cached api.site.com is <CNAME>"),
            DnsLogEvent(kind="cname", domain="api.site.com", value=""),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: reply habr.cdn.net is 178.248.237.68"),
            DnsLogEvent(kind="reply", domain="habr.cdn.net", value="178.248.237.68"),
        )
        self.assertEqual(
            parse_dnsmasq_log_line("Dec 17 12:30:01 dnsmasq[123]: cached youtube.com is 142.250.74.78"),
            DnsLogEvent(kind="reply", domain="youtube.com", value="142.250.74.78"),
        )

    def test_ignored_lines(self) -> None:
        ignored = [
            "Dec 17 12:30:01 dnsmasq[123]: forwarded youtube.com to 1.1.1.1",
            "Dec 17 12:30:01 dnsmasq[123]: reply nope.invalid is NXDOMAIN",
            "Dec 17 12:30:01 dnsmasq[123]: reply nope.invalid is NODATA-IPv4",
            "Dec 17 12:30:01 dnsmasq[123]: reply ipv6.example.com is 2606:4700:4700::1111",
            "Dec 17 12:30:01 dnsmasq[123]: reply youtube.com is <HTTPS>",
            "Dec 17 12:30:01 dnsmasq[123]: config use-application-dns.net is 0.0.0.0",
            "Dec 17 12:30:01 dnsmasq[123]: reply use-application-dns.net is 0.0.0.0",
            "Dec 17 12:30:01 dnsmasq[123]: query[TXT] example.com from 10.8.1.2",
            "",
        ]
        for line in ignored:
            self.assertIsNone(parse_dnsmasq_log_line(line), msg=f"Should ignore: {line!r}")


class TestTlsSniAndHttpHostParsers(unittest.TestCase):
    def test_standard_tls13_client_hello(self) -> None:
        payload = _build_tls_client_hello("WWW.YouTube.com")
        self.assertEqual(parse_tls_client_hello_sni(payload), "www.youtube.com")

    def test_post_quantum_large_key_share_split_two_tcp_segments(self) -> None:
        # Simulate PQ X25519MLKEM768 key_share (~1216 bytes) BEFORE server_name
        pq_key_share = b"\x55" * 1216
        full_hello = _build_tls_client_hello(
            "api.pq-example.co.uk",
            leading_extensions=[(0x0033, pq_key_share)],
        )
        self.assertGreater(len(full_hello), 1280)

        seg1 = full_hello[:1200]
        seg2 = full_hello[1200:]
        # Segment 1 alone must safely return None (SNI is in segment 2)
        self.assertIsNone(parse_tls_client_hello_sni(seg1))
        # Concatenated segments must cleanly extract SNI
        self.assertEqual(parse_tls_client_hello_sni(seg1 + seg2), "api.pq-example.co.uk")

    def test_client_hello_split_across_two_tls_records(self) -> None:
        pq_key_share = b"\x77" * 1000
        multi_record = _build_tls_client_hello(
            "multi-record.example.org",
            leading_extensions=[(0x0033, pq_key_share)],
            split_records_at=600,
        )
        self.assertEqual(parse_tls_client_hello_sni(multi_record), "multi-record.example.org")

    def test_truncated_and_garbage_never_crash(self) -> None:
        sample = _build_tls_client_hello("safe.example.com")
        for cut in range(len(sample) - 1):
            res = parse_tls_client_hello_sni(sample[:cut])
            self.assertIn(res, (None, "safe.example.com"))

        for bad in (b"", b"\x16", b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", b"\xff" * 200):
            self.assertIsNone(parse_tls_client_hello_sni(bad))

    def test_http_host_parser(self) -> None:
        req = b"GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHost: Example.ORG:80\r\n\r\n"
        self.assertEqual(parse_http_host(req), "example.org")

        post_req = b"POST /api HTTP/1.1\r\nhost: api.ozon.ru:8080\r\nContent-Length: 0\r\n\r\n"
        self.assertEqual(parse_http_host(post_req), "api.ozon.ru")

        self.assertIsNone(parse_http_host(b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"))
        self.assertIsNone(parse_http_host(b"SSH-2.0-OpenSSH_9.0\r\n"))
        self.assertIsNone(parse_http_host(b""))


class TestPcapStreamParser(unittest.TestCase):
    def test_dlt_nflog_little_and_big_endian(self) -> None:
        hello = _build_tls_client_hello("nflog.example.com")
        ip_pkt = _build_ipv4_tcp_packet("10.8.1.2", 52001, "104.21.10.20", 443, 1000, hello)

        for endian in ("<", ">"):
            nflog_frame = _build_nflog_frame(ip_pkt, endian=endian)
            pcap_bytes = _build_pcap_bytes([nflog_frame], linktype=239, endian=endian)
            packets = list(iter_pcap_ipv4_tcp_packets(io.BytesIO(pcap_bytes)))
            self.assertEqual(len(packets), 1)
            pkt = packets[0]
            self.assertEqual(pkt.src_ip, "10.8.1.2")
            self.assertEqual(pkt.sport, 52001)
            self.assertEqual(pkt.dst_ip, "104.21.10.20")
            self.assertEqual(pkt.dport, 443)
            self.assertEqual(pkt.seq, 1000)
            self.assertEqual(parse_tls_client_hello_sni(pkt.payload), "nflog.example.com")

    def test_dlt_raw_and_dlt_ipv4_and_udp_skipped(self) -> None:
        tcp_ip = _build_ipv4_tcp_packet(
            "10.8.1.3", 53000, "93.184.216.34", 80, 777, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        )
        udp_ip = _build_ipv4_tcp_packet(
            "10.8.1.3", 53001, "8.8.8.8", 53, 0, b"\x00" * 24, ip_proto=17
        )
        for linktype in (101, 228):
            pcap_bytes = _build_pcap_bytes([udp_ip, tcp_ip], linktype=linktype, nanosecond=True)
            packets = list(iter_pcap_ipv4_tcp_packets(io.BytesIO(pcap_bytes)))
            self.assertEqual(len(packets), 1)
            self.assertEqual(packets[0].src_ip, "10.8.1.3")
            self.assertEqual(packets[0].dport, 80)
            self.assertEqual(parse_http_host(packets[0].payload), "example.com")

    def test_dlt_en10mb_with_vlan_and_linux_sll(self) -> None:
        tcp_ip = _build_ipv4_tcp_packet("10.8.1.4", 54000, "1.2.3.4", 443, 42, b"hello")
        eth_vlan = (b"\x00" * 12) + struct.pack("!HHH", 0x8100, 100, 0x0800) + tcp_ip
        sll_frame = (b"\x00" * 14) + struct.pack("!H", 0x0800) + tcp_ip

        eth_pkts = list(iter_pcap_ipv4_tcp_packets(io.BytesIO(_build_pcap_bytes([eth_vlan], linktype=1))))
        self.assertEqual(len(eth_pkts), 1)
        self.assertEqual(eth_pkts[0].payload, b"hello")

        sll_pkts = list(iter_pcap_ipv4_tcp_packets(io.BytesIO(_build_pcap_bytes([sll_frame], linktype=113))))
        self.assertEqual(len(sll_pkts), 1)
        self.assertEqual(sll_pkts[0].payload, b"hello")


# ---------------------------------------------------------------------------
# 2. TrafficLogCorrelator tests
# ---------------------------------------------------------------------------


class TestTrafficLogCorrelator(unittest.TestCase):
    def setUp(self) -> None:
        self.route_mark = 0x00030000
        self.tunnel0_mark = TUNNEL_MARK_BASE  # 0x0100
        self.tunnel1_mark = TUNNEL_MARK_BASE + 1  # 0x0101
        self.ctx = RoutingLookupContext(
            amnezia_subnet=ipaddress.IPv4Network("10.8.1.0/24"),
            gateway_ip="10.8.1.1",
            dns_ip="10.8.1.1",
            ip_to_client={"10.8.1.2": "cl_phone", "10.8.1.3": "cl_laptop"},
            mark_to_direction={
                DIR_LOCAL_MARK: "local",
                DIR_DIRECT_MARK: "direct",
                self.route_mark: "rt_eu",
            },
            route_to_table={"rt_eu": "tbl_eu", "direct": ""},
            mark_to_interface={
                self.tunnel0_mark: "if_nl1",
                self.tunnel1_mark: "if_de1",
            },
        )
        self.correlator = TrafficLogCorrelator()

    def test_hybrid_dns_cname_new_destroy_with_connmark(self) -> None:
        t0 = 1765970000.0
        self.correlator.on_dns_event(DnsLogEvent("query", "sub.habr.com", "10.8.1.2"), now=t0)
        self.correlator.on_dns_event(DnsLogEvent("cname", "sub.habr.com"), now=t0 + 0.01)
        self.correlator.on_dns_event(DnsLogEvent("reply", "habr.cdn.net", "178.248.237.68"), now=t0 + 0.02)

        mark = self.route_mark | self.tunnel0_mark
        self.correlator.on_conntrack_event(
            ConntrackEvent("NEW", "tcp", "10.8.1.2", "178.248.237.68", 51000, 443, mark=mark),
            context=self.ctx,
            now=t0 + 0.05,
        )
        rec = self.correlator.on_conntrack_event(
            ConntrackEvent(
                "DESTROY",
                "tcp",
                "10.8.1.2",
                "178.248.237.68",
                51000,
                443,
                orig_bytes=4096,
                reply_bytes=120000,
                mark=mark,
            ),
            context=self.ctx,
            now=t0 + 10.0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["client_id"], "cl_phone")
        self.assertEqual(rec["site"], "habr.com")
        self.assertFalse(rec["is_ip"])
        self.assertEqual(rec["direction_id"], "rt_eu")
        self.assertEqual(rec["table_id"], "tbl_eu")
        self.assertEqual(rec["interface_id"], "if_nl1")
        self.assertEqual(rec["tx_bytes"], 4096)
        self.assertEqual(rec["rx_bytes"], 120000)
        self.assertEqual(rec["total_bytes"], 124096)

        pending = self.correlator.drain_pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["hits"], 1)
        self.assertEqual(self.correlator.drain_pending(), [])

    def test_sni_overrides_shared_cloudflare_ip_dns(self) -> None:
        t0 = 1765970000.0
        shared_ip = "104.21.10.20"
        # DNS cache gets overwritten by site-b.com for the same shared CDN IP
        self.correlator.on_dns_event(DnsLogEvent("query", "app.site-a.com", "10.8.1.2"), now=t0)
        self.correlator.on_dns_event(DnsLogEvent("reply", "app.site-a.com", shared_ip), now=t0 + 0.01)
        self.correlator.on_dns_event(DnsLogEvent("query", "www.site-b.com", "10.8.1.2"), now=t0 + 0.02)
        self.correlator.on_dns_event(DnsLogEvent("reply", "www.site-b.com", shared_ip), now=t0 + 0.03)

        # Two simultaneous connections to shared_ip with distinct source ports
        mark_a = self.route_mark | self.tunnel0_mark
        mark_b = self.route_mark | self.tunnel1_mark
        self.correlator.on_conntrack_event(
            ConntrackEvent("NEW", "tcp", "10.8.1.2", shared_ip, 50001, 443, mark=mark_a),
            context=self.ctx,
            now=t0 + 0.04,
        )
        self.correlator.on_conntrack_event(
            ConntrackEvent("NEW", "tcp", "10.8.1.2", shared_ip, 50002, 443, mark=mark_b),
            context=self.ctx,
            now=t0 + 0.05,
        )

        # SNI identifies each 4-tuple precisely despite shared IP
        self.correlator.on_tcp_packet(
            TcpPacket("10.8.1.2", 50001, shared_ip, 443, 100, _build_tls_client_hello("app.site-a.com")),
            now=t0 + 0.06,
        )
        self.correlator.on_tcp_packet(
            TcpPacket("10.8.1.2", 50002, shared_ip, 443, 200, _build_tls_client_hello("www.site-b.com")),
            now=t0 + 0.07,
        )

        self.correlator.on_conntrack_event(
            ConntrackEvent("DESTROY", "tcp", "10.8.1.2", shared_ip, 50001, 443, 1000, 50000, mark_a),
            context=self.ctx,
            now=t0 + 5.0,
        )
        self.correlator.on_conntrack_event(
            ConntrackEvent("DESTROY", "tcp", "10.8.1.2", shared_ip, 50002, 443, 2000, 90000, mark_b),
            context=self.ctx,
            now=t0 + 6.0,
        )

        by_site = {item["site"]: item for item in self.correlator.drain_pending()}
        self.assertEqual(set(by_site.keys()), {"site-a.com", "site-b.com"})
        self.assertEqual(by_site["site-a.com"]["rx_bytes"], 50000)
        self.assertEqual(by_site["site-a.com"]["interface_id"], "if_nl1")
        self.assertEqual(by_site["site-b.com"]["rx_bytes"], 90000)
        self.assertEqual(by_site["site-b.com"]["interface_id"], "if_de1")

    def test_doh_client_without_dns_resolved_by_sni(self) -> None:
        t0 = 1765970100.0
        # No DNS events at all
        self.correlator.on_conntrack_event(
            ConntrackEvent("NEW", "tcp", "10.8.1.3", "142.250.74.78", 60001, 443, mark=DIR_DIRECT_MARK),
            context=self.ctx,
            now=t0,
        )
        sni = self.correlator.on_tcp_packet(
            TcpPacket(
                "10.8.1.3",
                60001,
                "142.250.74.78",
                443,
                500,
                _build_tls_client_hello("m.youtube.com"),
            ),
            now=t0 + 0.02,
        )
        self.assertEqual(sni, "m.youtube.com")

        rec = self.correlator.on_conntrack_event(
            ConntrackEvent(
                "DESTROY",
                "tcp",
                "10.8.1.3",
                "142.250.74.78",
                60001,
                443,
                orig_bytes=500,
                reply_bytes=25000,
                mark=DIR_DIRECT_MARK,
            ),
            context=self.ctx,
            now=t0 + 2.0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["client_id"], "cl_laptop")
        self.assertEqual(rec["site"], "youtube.com")
        self.assertFalse(rec["is_ip"])
        self.assertEqual(rec["direction_id"], "direct")
        self.assertEqual(rec["interface_id"], "")

    def test_two_segment_pq_client_hello_reassembly(self) -> None:
        t0 = 1765970200.0
        pq_hello = _build_tls_client_hello(
            "cdn.pq-video.co.uk",
            leading_extensions=[(0x0033, b"\x99" * 1216)],
        )
        seg1 = pq_hello[:1200]
        seg2 = pq_hello[1200:]

        # Segment 1 buffered; SNI not yet available
        self.assertIsNone(
            self.correlator.on_tcp_packet(
                TcpPacket("10.8.1.2", 55555, "198.51.100.10", 443, 1000, seg1),
                now=t0,
            )
        )
        # Segment 2 completes reassembly
        extracted = self.correlator.on_tcp_packet(
            TcpPacket("10.8.1.2", 55555, "198.51.100.10", 443, 1000 + len(seg1), seg2),
            now=t0 + 0.01,
        )
        self.assertEqual(extracted, "cdn.pq-video.co.uk")
        self.assertEqual(len(self.correlator._tcp_reassembly), 0)

        rec = self.correlator.on_conntrack_event(
            ConntrackEvent(
                "DESTROY",
                "tcp",
                "10.8.1.2",
                "198.51.100.10",
                55555,
                443,
                orig_bytes=1800,
                reply_bytes=64000,
                mark=self.route_mark | self.tunnel0_mark,
            ),
            context=self.ctx,
            now=t0 + 3.0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["site"], "pq-video.co.uk")
        self.assertFalse(rec["is_ip"])

    def test_direct_ip_fallback_and_unknown_client(self) -> None:
        t0 = 1765970300.0
        rec = self.correlator.on_conntrack_event(
            ConntrackEvent(
                "DESTROY",
                "udp",
                "10.8.1.99",  # in subnet, not in ip_to_client
                "149.154.167.50",
                41000,
                443,
                orig_bytes=300,
                reply_bytes=1500,
                mark=0,
            ),
            context=self.ctx,
            now=t0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["client_id"], CLIENT_OTHER_ID)
        self.assertEqual(rec["site"], "149.154.167.50")
        self.assertTrue(rec["is_ip"])
        self.assertEqual(rec["direction_id"], "direct")
        self.assertEqual(rec["interface_id"], "")

    def test_local_and_non_client_filtered_out(self) -> None:
        t0 = 1765970400.0
        # 1. DIR_LOCAL_MARK
        self.assertIsNone(
            self.correlator.on_conntrack_event(
                ConntrackEvent("DESTROY", "tcp", "10.8.1.2", "1.1.1.1", 50000, 443, 100, 100, DIR_LOCAL_MARK),
                context=self.ctx,
                now=t0,
            )
        )
        # 2. src_ip outside amnezia subnet (e.g. Docker container / host)
        self.assertIsNone(
            self.correlator.on_conntrack_event(
                ConntrackEvent("DESTROY", "tcp", "172.29.172.10", "1.1.1.1", 50000, 443, 100, 100, DIR_DIRECT_MARK),
                context=self.ctx,
                now=t0,
            )
        )
        # 3. dst_ip inside amnezia subnet / gateway
        self.assertIsNone(
            self.correlator.on_conntrack_event(
                ConntrackEvent("DESTROY", "tcp", "10.8.1.2", "10.8.1.1", 50000, 8080, 100, 100, DIR_DIRECT_MARK),
                context=self.ctx,
                now=t0,
            )
        )
        self.assertIsNone(
            self.correlator.on_conntrack_event(
                ConntrackEvent("DESTROY", "tcp", "10.8.1.2", "10.8.1.3", 50000, 22, 100, 100, DIR_DIRECT_MARK),
                context=self.ctx,
                now=t0,
            )
        )
        self.assertEqual(self.correlator.drain_pending(), [])

    def test_drop_mark_maps_to_drop_interface_id(self) -> None:
        t0 = 1765970500.0
        rec = self.correlator.on_conntrack_event(
            ConntrackEvent(
                "DESTROY",
                "tcp",
                "10.8.1.2",
                "203.0.113.5",
                45000,
                443,
                orig_bytes=60,
                reply_bytes=0,
                mark=self.route_mark | DROP_MARK,
            ),
            context=self.ctx,
            now=t0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["direction_id"], "rt_eu")
        self.assertEqual(rec["table_id"], "tbl_eu")
        self.assertEqual(rec["interface_id"], TRAFFIC_LOG_DROP_INTERFACE_ID)

    def test_dns_at_new_preserves_original_domain_over_later_dns_overwrite(self) -> None:
        t0 = 1765970600.0
        shared_ip = "104.21.99.99"
        # QUIC/UDP flow (no SNI) opened while DNS maps shared_ip -> first.org
        self.correlator.on_dns_event(DnsLogEvent("query", "sub.first.org", "10.8.1.2"), now=t0)
        self.correlator.on_dns_event(DnsLogEvent("reply", "sub.first.org", shared_ip), now=t0 + 0.01)
        self.correlator.on_conntrack_event(
            ConntrackEvent("NEW", "udp", "10.8.1.2", shared_ip, 44001, 443, mark=DIR_DIRECT_MARK),
            context=self.ctx,
            now=t0 + 0.02,
        )
        # Later DNS query overwrites cache for shared_ip -> second.org
        self.correlator.on_dns_event(DnsLogEvent("query", "www.second.org", "10.8.1.2"), now=t0 + 1.0)
        self.correlator.on_dns_event(DnsLogEvent("reply", "www.second.org", shared_ip), now=t0 + 1.01)

        rec = self.correlator.on_conntrack_event(
            ConntrackEvent("DESTROY", "udp", "10.8.1.2", shared_ip, 44001, 443, 500, 5000, DIR_DIRECT_MARK),
            context=self.ctx,
            now=t0 + 5.0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["site"], "first.org")

    def test_out_of_order_pq_segments_and_http_host_without_dns(self) -> None:
        t0 = 1765970700.0
        pq_hello = _build_tls_client_hello(
            "ooo.pq-site.com",
            leading_extensions=[(0x0033, b"\x44" * 1216)],
        )
        seg1 = pq_hello[:1180]
        seg2 = pq_hello[1180:]

        # Segment 2 arrives BEFORE segment 1
        self.assertIsNone(
            self.correlator.on_tcp_packet(
                TcpPacket("10.8.1.2", 56000, "198.51.100.20", 443, 2000 + len(seg1), seg2),
                now=t0,
            )
        )
        self.assertEqual(
            self.correlator.on_tcp_packet(
                TcpPacket("10.8.1.2", 56000, "198.51.100.20", 443, 2000, seg1),
                now=t0 + 0.01,
            ),
            "ooo.pq-site.com",
        )

        # HTTP Host on port 80 without DNS
        host = self.correlator.on_tcp_packet(
            TcpPacket(
                "10.8.1.2",
                56001,
                "93.184.216.34",
                80,
                1,
                b"GET /news HTTP/1.1\r\nHost: Portal.Mos.Gov.Ru:80\r\n\r\n",
            ),
            now=t0 + 0.02,
        )
        self.assertEqual(host, "portal.mos.gov.ru")
        rec = self.correlator.on_conntrack_event(
            ConntrackEvent("DESTROY", "tcp", "10.8.1.2", "93.184.216.34", 56001, 80, 200, 1800, DIR_DIRECT_MARK),
            context=self.ctx,
            now=t0 + 1.0,
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["site"], "mos.gov.ru")

    def test_bounded_cache_eviction_and_batch_accumulation(self) -> None:
        small = TrafficLogCorrelator(dns_cache_max=3, active_flows_max=2, reassembly_max=2)
        t0 = 1765970800.0
        for i in range(5):
            small.on_dns_event(DnsLogEvent("query", f"s{i}.example.com", "10.8.1.2"), now=t0 + i)
            small.on_dns_event(DnsLogEvent("reply", f"s{i}.example.com", f"198.51.100.{i + 1}"), now=t0 + i + 0.1)
        self.assertLessEqual(small.get_stats()["dns_cache_size"], 3)

        # Two DESTROY events in the same hour for same site aggregate into 1 batch row
        for sport in (50010, 50011):
            small.on_conntrack_event(
                ConntrackEvent("DESTROY", "tcp", "10.8.1.2", "198.51.100.5", sport, 443, 100, 900, DIR_DIRECT_MARK),
                context=self.ctx,
                now=t0 + 10.0,
            )
        drained = small.drain_pending()
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["hits"], 2)
        self.assertEqual(drained[0]["tx_bytes"], 200)
        self.assertEqual(drained[0]["rx_bytes"], 1800)
        self.assertEqual(drained[0]["total_bytes"], 2000)

    def test_routing_context_from_settings_fallback_marks(self) -> None:
        settings = {
            "amnezia": {
                "subnet": "10.8.1.0/24",
                "gateway_ip": "10.8.1.1",
                "dns_ip": "10.8.1.1",
            },
            "clients": [
                {"id": "cl_1", "ip": "10.8.1.2", "present_in_amnezia": True},
            ],
            "interfaces": [
                {"id": "if_eu", "linux_iface": "mynet2"},
            ],
            "routes": [
                {"id": "rt_eu", "action": "table", "table_id": "tbl_eu"},
                {"id": "rt_drop", "action": "drop", "table_id": None},
            ],
        }
        ctx = RoutingLookupContext.from_settings(settings)
        self.assertEqual(ctx.ip_to_client["10.8.1.2"], "cl_1")
        self.assertEqual(ctx.mark_to_interface[TUNNEL_MARK_BASE + 2], "if_eu")
        self.assertEqual(ctx.route_to_table["rt_eu"], "tbl_eu")
        self.assertEqual(ctx.route_to_table["rt_drop"], "")
        self.assertIn("rt_eu", ctx.mark_to_direction.values())


# ---------------------------------------------------------------------------
# 3. TrafficLogCollector lifecycle & integration tests (with MetricsDB)
# ---------------------------------------------------------------------------


class TestTrafficLogCollector(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.settings_path = Path(self._tmpdir.name) / "settings.json"
        self.store = SettingsStore(self.settings_path)
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg2",
                "interface": "awg0",
                "gateway_ip": "10.8.1.1",
                "subnet": "10.8.1.0/24",
                "dns_ip": "10.8.1.1",
            },
            [
                {
                    "id": "cl_alice",
                    "public_key": "pk_alice",
                    "name": "Alice",
                    "ip": "10.8.1.2",
                    "present_in_amnezia": True,
                }
            ],
        )
        self.metrics_db = MetricsDB(":memory:")
        self.docker = mock.MagicMock()
        self.docker.find_amnezia_container.return_value = "amnezia-awg2"
        self.docker.exec_in_container.return_value = CommandResult(0, "rotated\n", "")

    def tearDown(self) -> None:
        self.metrics_db.close()
        self._tmpdir.cleanup()

    def test_disabled_spawns_no_processes_and_reports_off(self) -> None:
        spawned: list[list[str]] = []

        def factory(cmd: Sequence[str], *, binary: bool = False) -> Any:
            spawned.append(list(cmd))
            return _FakeStreamPopen(stdout=_BlockingTextStream())

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=0.1,
            process_factory=factory,
        )
        collector.start()
        try:
            status = collector.get_runtime_status()
            self.assertFalse(status["enabled"])
            self.assertFalse(status["running"])
            self.assertFalse(status["conntrack_ok"])
            self.assertFalse(status["dns_ok"])
            self.assertFalse(status["sni_ok"])
            self.assertEqual(status["sni_mode"], "off")
            self.assertEqual(spawned, [])
        finally:
            collector.stop()

    def test_full_lifecycle_start_reconfigure_flush_status_stop(self) -> None:
        self.store.update_dns({"enabled": True})
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})

        ct_stream = _BlockingTextStream()
        dns_stream = _BlockingTextStream()
        sni_stream = _BlockingBinaryStream()

        spawned_cmds: list[list[str]] = []
        created_procs: dict[str, _FakeStreamPopen] = {}
        factory_lock = threading.Lock()

        def factory(cmd: Sequence[str], *, binary: bool = False) -> _FakeStreamPopen:
            cmd_list = list(cmd)
            with factory_lock:
                spawned_cmds.append(cmd_list)
                if "conntrack" in cmd_list:
                    proc = _FakeStreamPopen(stdout=ct_stream)
                    created_procs["conntrack"] = proc
                    return proc
                if "tail" in cmd_list:
                    proc = _FakeStreamPopen(stdout=dns_stream)
                    created_procs["dns"] = proc
                    return proc
                proc = _FakeStreamPopen(stdout=sni_stream)
                created_procs["sni"] = proc
                return proc

        route_mark = 0x00030000
        iface_mark = TUNNEL_MARK_BASE

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            get_runtime_maps=lambda: (
                {"local": DIR_LOCAL_MARK, "direct": DIR_DIRECT_MARK, "rt_main": route_mark},
                {f"0x{iface_mark:04x}": "if_nl1"},
            ),
            flush_interval_seconds=0.15,
            process_factory=factory,
            reconnect_backoff_base=0.05,
            reconnect_backoff_max=0.2,
        )
        collector.start()
        try:
            self.assertTrue(
                _wait_until(
                    lambda: all(k in created_procs for k in ("conntrack", "dns", "sni")),
                    timeout=3.0,
                )
            )
            self.assertTrue(
                _wait_until(
                    lambda: (
                        collector.get_runtime_status()["conntrack_ok"]
                        and collector.get_runtime_status()["dns_ok"]
                        and collector.get_runtime_status()["sni_ok"]
                    ),
                    timeout=3.0,
                )
            )

            # 1. Push DNS event + NFLOG SNI packet + conntrack NEW/DESTROY
            dns_stream.push("Dec 17 12:30:01 dnsmasq[10]: query[A] habr.com from 10.8.1.2\n")
            dns_stream.push("Dec 17 12:30:01 dnsmasq[10]: reply habr.com is 178.248.237.68\n")

            hello_pkt = _build_ipv4_tcp_packet(
                "10.8.1.2", 52000, "104.21.10.20", 443, 1000, _build_tls_client_hello("cdn.sni-test.org")
            )
            sni_pcap = _build_pcap_bytes([_build_nflog_frame(hello_pkt)], linktype=239)
            sni_stream.push(sni_pcap)

            # Wait until DNS cache and SNI cache have ingested their events
            self.assertTrue(
                _wait_until(
                    lambda: (
                        collector.correlator.get_stats()["dns_cache_size"] >= 1
                        and collector.correlator.get_stats()["flow_sni_size"] >= 1
                    ),
                    timeout=3.0,
                )
            )

            full_mark = route_mark | iface_mark
            ct_stream.push(
                f"[NEW] ipv4 2 tcp 6 120 SYN_SENT src=10.8.1.2 dst=178.248.237.68 "
                f"sport=51000 dport=443 [UNREPLIED] src=178.248.237.68 dst=10.9.0.2 "
                f"sport=443 dport=51000 mark={full_mark}\n"
            )
            ct_stream.push(
                f"[DESTROY] ipv4 2 tcp 6 src=10.8.1.2 dst=178.248.237.68 sport=51000 dport=443 "
                f"packets=10 bytes=2000 src=178.248.237.68 dst=10.9.0.2 sport=443 dport=51000 "
                f"packets=50 bytes=40000 [ASSURED] mark={full_mark}\n"
            )
            ct_stream.push(
                f"[DESTROY] ipv4 2 tcp 6 src=10.8.1.2 dst=104.21.10.20 sport=52000 dport=443 "
                f"packets=5 bytes=1000 src=104.21.10.20 dst=10.9.0.2 sport=443 dport=52000 "
                f"packets=20 bytes=15000 [ASSURED] mark={DIR_DIRECT_MARK}\n"
            )

            # Wait for periodic flush into MetricsDB
            self.assertTrue(
                _wait_until(
                    lambda: self.metrics_db.get_site_usage_counts()["hourly_rows"] >= 2,
                    timeout=3.0,
                )
            )

            res = self.metrics_db.query_site_usage(hours=24, granularity="hourly")
            by_site = {item["site"]: item for item in res["items"]}
            self.assertIn("habr.com", by_site)
            self.assertEqual(by_site["habr.com"]["client_id"], "cl_alice")
            self.assertEqual(by_site["habr.com"]["direction_id"], "rt_main")
            self.assertEqual(by_site["habr.com"]["interface_id"], "if_nl1")
            self.assertEqual(by_site["habr.com"]["rx_bytes"], 40000)
            self.assertEqual(by_site["habr.com"]["tx_bytes"], 2000)

            self.assertIn("sni-test.org", by_site)
            self.assertEqual(by_site["sni-test.org"]["direction_id"], "direct")
            self.assertEqual(by_site["sni-test.org"]["rx_bytes"], 15000)

            status = collector.get_runtime_status()
            self.assertTrue(status["running"])
            self.assertEqual(status["sni_mode"], "nflog")
            self.assertEqual(status["hourly_rows"], 2)
            self.assertEqual(status["daily_rows"], 2)
            self.assertIsNone(status["last_error"])

            # 2. Reconfigure: disable SNI only -> SNI stops, conntrack & dns stay up
            self.store.update_traffic_log({"sni_enabled": False})
            collector.reconfigure()
            status_no_sni = collector.get_runtime_status()
            self.assertTrue(status_no_sni["running"])
            self.assertTrue(status_no_sni["conntrack_ok"])
            self.assertTrue(status_no_sni["dns_ok"])
            self.assertFalse(status_no_sni["sni_ok"])
            self.assertEqual(status_no_sni["sni_mode"], "off")
            self.assertTrue(created_procs["sni"].terminated)

            # 3. DNS log rotation check invokes docker exec with SIGUSR2
            rotated = collector._maybe_rotate_dns_log(force=True)
            self.assertTrue(rotated)
            rot_calls = [
                call
                for call in self.docker.exec_in_container.call_args_list
                if len(call.args) >= 2
                and len(call.args[1]) >= 3
                and "kill -USR2" in call.args[1][2]
            ]
            self.assertTrue(rot_calls)
            rot_args = rot_calls[-1].args
            self.assertEqual(rot_args[0], "amnezia-awg2")
            rot_script = rot_args[1][2]
            self.assertIn(TRAFFIC_LOG_DNS_LOG_PATH, rot_script)
            self.assertIn(DNSMASQ_PID_PATH, rot_script)
            self.assertIn("kill -USR2", rot_script)

            # 4. clear_buffer clears unflushed pending records
            collector.correlator.on_conntrack_event(
                ConntrackEvent("DESTROY", "udp", "10.8.1.2", "8.8.8.8", 40000, 443, 100, 200, 0),
                context=collector._get_routing_context(),
            )
            self.assertEqual(collector.correlator.get_stats()["pending_entries"], 1)
            collector.clear_buffer()
            self.assertEqual(collector.correlator.get_stats()["pending_entries"], 0)
        finally:
            collector.stop()

        final_status = collector.get_runtime_status()
        self.assertFalse(final_status["running"])
        self.assertEqual(final_status["sni_mode"], "off")
        self.assertTrue(created_procs["conntrack"].terminated)
        self.assertTrue(created_procs["dns"].terminated)

    def test_sni_auto_fallback_nflog_to_bpf(self) -> None:
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})

        ct_stream = _BlockingTextStream()
        bpf_stream = _BlockingBinaryStream()
        sni_cmds: list[list[str]] = []

        def factory(cmd: Sequence[str], *, binary: bool = False) -> _FakeStreamPopen:
            cmd_list = list(cmd)
            if "conntrack" in cmd_list:
                return _FakeStreamPopen(stdout=ct_stream)
            if "tcpdump" in cmd_list:
                sni_cmds.append(cmd_list)
                if f"nflog:{TRAFFIC_LOG_NFLOG_GROUP}" in cmd_list:
                    # Simulate kernel/container without NFLOG support
                    return _FakeStreamPopen(
                        stdout=io.BytesIO(b""),
                        stderr=io.BytesIO(b"tcpdump: nflog:42: No such device exists\n"),
                        returncode=1,
                    )
                return _FakeStreamPopen(stdout=bpf_stream)
            return _FakeStreamPopen(stdout=_BlockingTextStream())

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=0.2,
            process_factory=factory,
            reconnect_backoff_base=0.05,
        )
        collector.start()
        try:
            self.assertTrue(
                _wait_until(
                    lambda: (
                        collector.get_runtime_status()["sni_mode"] == "bpf"
                        and collector.get_runtime_status()["sni_ok"]
                    ),
                    timeout=3.0,
                )
            )
            self.assertGreaterEqual(len(sni_cmds), 2)
            self.assertIn(f"nflog:{TRAFFIC_LOG_NFLOG_GROUP}", sni_cmds[0])
            self.assertIn("awg0", sni_cmds[1])
            self.assertIn(SNI_BPF_FILTER, sni_cmds[1])
            self.assertIsNone(collector.get_runtime_status()["last_error"])

            # Push DLT_RAW packet through BPF fallback stream and verify SNI extraction
            raw_ip = _build_ipv4_tcp_packet(
                "10.8.1.2", 58000, "198.51.100.77", 443, 1, _build_tls_client_hello("bpf-fallback.example.net")
            )
            bpf_stream.push(_build_pcap_bytes([raw_ip], linktype=101))
            self.assertTrue(
                _wait_until(
                    lambda: collector.correlator.get_stats()["flow_sni_size"] >= 1,
                    timeout=3.0,
                )
            )
        finally:
            collector.stop()

    def test_notify_amnezia_restarted_restarts_readers(self) -> None:
        self.store.update_traffic_log({"enabled": True, "sni_enabled": False})
        conntrack_spawns: list[tuple[str, _FakeStreamPopen]] = []

        def factory(cmd: Sequence[str], *, binary: bool = False) -> _FakeStreamPopen:
            cmd_list = list(cmd)
            proc = _FakeStreamPopen(stdout=_BlockingTextStream())
            if "conntrack" in cmd_list:
                conntrack_spawns.append((cmd_list[2], proc))
            return proc

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=0.2,
            process_factory=factory,
            reconnect_backoff_base=0.05,
        )
        collector.start()
        try:
            self.assertTrue(_wait_until(lambda: len(conntrack_spawns) == 1, timeout=3.0))
            first_proc = conntrack_spawns[0][1]

            collector.notify_amnezia_restarted("amnezia-awg-new")
            self.assertTrue(_wait_until(lambda: len(conntrack_spawns) >= 2, timeout=3.0))
            self.assertTrue(first_proc.terminated)
            self.assertEqual(conntrack_spawns[-1][0], "amnezia-awg-new")
        finally:
            collector.stop()

    def test_reconfigure_enable_disable_and_stop_flushes_pending_and_error_reporting(self) -> None:
        # 1-argument process_factory (without `binary` kwarg)
        ct_stream = _BlockingTextStream()
        fail_conntrack = False

        def single_arg_factory(cmd: Sequence[str]) -> _FakeStreamPopen:
            if fail_conntrack and "conntrack" in cmd:
                return _FakeStreamPopen(
                    stdout=io.StringIO(""),
                    stderr=io.StringIO("conntrack: not found\n"),
                    returncode=127,
                )
            return _FakeStreamPopen(stdout=ct_stream)

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=60.0,  # long interval to verify stop() performs final flush
            process_factory=single_arg_factory,
            reconnect_backoff_base=0.05,
            reconnect_backoff_max=0.1,
        )
        collector.start()
        try:
            self.assertFalse(collector.get_runtime_status()["running"])

            # Enable dynamically via reconfigure()
            self.store.update_traffic_log({"enabled": True, "sni_enabled": False})
            collector.reconfigure()
            self.assertTrue(
                _wait_until(lambda: collector.get_runtime_status()["conntrack_ok"], timeout=3.0)
            )

            ct_stream.push(
                "[DESTROY] ipv4 2 tcp 6 src=10.8.1.2 dst=1.1.1.1 sport=55000 dport=443 "
                "packets=2 bytes=512 src=1.1.1.1 dst=10.8.1.2 sport=443 dport=55000 "
                f"packets=3 bytes=2048 [ASSURED] mark={DIR_DIRECT_MARK}\n"
            )
            self.assertTrue(
                _wait_until(
                    lambda: collector.correlator.get_stats()["pending_entries"] == 1,
                    timeout=3.0,
                )
            )

            # Disabling via reconfigure() stops workers and flushes buffered events
            self.store.update_traffic_log({"enabled": False})
            collector.reconfigure()
            self.assertFalse(collector.get_runtime_status()["running"])
            self.assertEqual(self.metrics_db.get_site_usage_counts()["hourly_rows"], 1)

            # Re-enable with failing conntrack -> reports conntrack_ok=False and last_error
            fail_conntrack = True
            self.store.update_traffic_log({"enabled": True, "sni_enabled": False})
            collector.reconfigure()
            self.assertTrue(
                _wait_until(
                    lambda: (
                        not collector.get_runtime_status()["conntrack_ok"]
                        and collector.get_runtime_status()["last_error"] is not None
                    ),
                    timeout=3.0,
                )
            )
            self.assertIn("conntrack: not found", collector.get_runtime_status()["last_error"] or "")
        finally:
            collector.stop()

    def test_conntrack_large_stderr_pipe_does_not_deadlock_stdout(self) -> None:
        self.store.update_traffic_log({"enabled": True, "sni_enabled": False})
        ct_stream = _BlockingTextStream()
        r_fd, w_fd = os.pipe()
        r_stream = os.fdopen(r_fd, "r", encoding="utf-8", errors="replace")
        w_stream = os.fdopen(w_fd, "w", encoding="utf-8")

        def factory(cmd: Sequence[str], *, binary: bool = False) -> _FakeStreamPopen:
            if "conntrack" in cmd:
                return _FakeStreamPopen(stdout=ct_stream, stderr=r_stream)
            return _FakeStreamPopen(stdout=_BlockingTextStream())

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=0.1,
            process_factory=factory,
            reconnect_backoff_base=0.05,
        )
        written_event = threading.Event()
        write_error: list[BaseException] = []

        def writer() -> None:
            try:
                line = "conntrack: ENOBUFS no buffer space available\n"
                for _ in range(3200):  # ~144 KB (> 128 KB)
                    w_stream.write(line)
                w_stream.flush()
                written_event.set()
            except BaseException as exc:  # pragma: no cover - diagnostic only
                write_error.append(exc)

        with mock.patch("mynet.traffic_log.logger.warning") as mock_warn:
            collector.start()
            try:
                self.assertTrue(
                    _wait_until(lambda: collector.get_runtime_status()["conntrack_ok"], timeout=3.0)
                )
                writer_thread = threading.Thread(target=writer, daemon=True)
                writer_thread.start()
                self.assertTrue(
                    written_event.wait(timeout=5.0),
                    msg=f"stderr pipe writer blocked (errors={write_error!r})",
                )
                writer_thread.join(timeout=2.0)
                self.assertEqual(write_error, [])

                ct_stream.push(
                    "[DESTROY] ipv4 2 tcp 6 src=10.8.1.2 dst=93.184.216.34 sport=54321 dport=443 "
                    "packets=4 bytes=1024 src=93.184.216.34 dst=10.8.1.2 sport=443 dport=54321 "
                    f"packets=8 bytes=8192 [ASSURED] mark={DIR_DIRECT_MARK}\n"
                )
                self.assertTrue(
                    _wait_until(
                        lambda: self.metrics_db.get_site_usage_counts()["hourly_rows"] >= 1,
                        timeout=3.0,
                    )
                )
                self.assertEqual(mock_warn.call_count, 1)
            finally:
                try:
                    w_stream.close()
                except OSError:
                    pass
                collector.stop()
                try:
                    r_stream.close()
                except OSError:
                    pass

    def test_cleanup_container_processes_on_start_stop_and_reconfigure_no_race(self) -> None:
        self.store.update_dns({"enabled": False})
        self.store.update_traffic_log({"enabled": True, "sni_enabled": True})

        events: list[tuple[str, str, str]] = []
        events_lock = threading.Lock()
        conntrack_spawns: list[tuple[str, _FakeStreamPopen]] = []

        def fake_exec(container: str, args: Sequence[str], *, check: bool = True, **kwargs: Any) -> CommandResult:
            script = args[2] if len(args) >= 3 else ""
            with events_lock:
                events.append(("exec", container, script))
            return CommandResult(0, "", "")

        self.docker.exec_in_container.side_effect = fake_exec

        def factory(cmd: Sequence[str], *, binary: bool = False) -> _FakeStreamPopen:
            cmd_list = list(cmd)
            container = cmd_list[2]
            if "conntrack" in cmd_list:
                proc = _FakeStreamPopen(stdout=_BlockingTextStream())
                with events_lock:
                    events.append(("spawn", container, "conntrack"))
                    conntrack_spawns.append((container, proc))
                return proc
            if "tcpdump" in cmd_list:
                with events_lock:
                    events.append(("spawn", container, "sni"))
                return _FakeStreamPopen(stdout=_BlockingBinaryStream())
            return _FakeStreamPopen(stdout=_BlockingTextStream())

        collector = TrafficLogCollector(
            self.store,
            self.docker,
            self.metrics_db,
            flush_interval_seconds=60.0,
            dns_log_rotate_interval_seconds=3600.0,
            process_factory=factory,
            reconnect_backoff_base=0.05,
        )
        collector.start()
        try:
            self.assertTrue(
                _wait_until(
                    lambda: (
                        collector.get_runtime_status()["conntrack_ok"]
                        and collector.get_runtime_status()["sni_ok"]
                    ),
                    timeout=3.0,
                )
            )
            with events_lock:
                start_events = list(events)

            ct_exec_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(start_events)
                if kind == "exec"
                and cid == "amnezia-awg2"
                and "pkill -TERM -f" in payload
                and "pkill -KILL -f" in payload
                and "^conntrack -E" in payload
            )
            ct_spawn_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(start_events)
                if kind == "spawn" and cid == "amnezia-awg2" and payload == "conntrack"
            )
            self.assertLess(ct_exec_idx, ct_spawn_idx)

            sni_exec_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(start_events)
                if kind == "exec" and cid == "amnezia-awg2" and "^tcpdump -i " in payload
            )
            sni_spawn_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(start_events)
                if kind == "spawn" and cid == "amnezia-awg2" and payload == "sni"
            )
            self.assertLess(sni_exec_idx, sni_spawn_idx)

            # 1. Disable SNI -> pkill called for sni, not for conntrack
            with events_lock:
                events.clear()
            self.store.update_traffic_log({"sni_enabled": False})
            collector.reconfigure()
            with events_lock:
                disable_sni_events = list(events)
            self.assertTrue(
                any(
                    kind == "exec" and cid == "amnezia-awg2" and "^tcpdump -i " in payload
                    for kind, cid, payload in disable_sni_events
                )
            )
            self.assertFalse(
                any(
                    kind == "exec" and "^conntrack -E" in payload
                    for kind, _cid, payload in disable_sni_events
                )
            )

            # 2. Restart on SAME container -> only 1 pkill (before new worker spawn), none from stopping old worker
            with events_lock:
                events.clear()
            collector.notify_amnezia_restarted("amnezia-awg2")
            self.assertTrue(_wait_until(lambda: len(conntrack_spawns) == 2, timeout=3.0))
            with events_lock:
                same_restart_events = list(events)
            same_pkill_indices = [
                i
                for i, (kind, cid, payload) in enumerate(same_restart_events)
                if kind == "exec" and cid == "amnezia-awg2" and "^conntrack -E" in payload
            ]
            same_spawn_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(same_restart_events)
                if kind == "spawn" and cid == "amnezia-awg2" and payload == "conntrack"
            )
            self.assertEqual(len(same_pkill_indices), 1)
            self.assertLess(same_pkill_indices[0], same_spawn_idx)

            # 3. Restart on DIFFERENT container -> old container cleaned AND new container cleaned before spawn
            with events_lock:
                events.clear()
            collector.notify_amnezia_restarted("amnezia-awg-new")
            self.assertTrue(_wait_until(lambda: len(conntrack_spawns) == 3, timeout=3.0))
            with events_lock:
                diff_restart_events = list(events)
            self.assertTrue(
                any(
                    kind == "exec" and cid == "amnezia-awg2" and "^conntrack -E" in payload
                    for kind, cid, payload in diff_restart_events
                )
            )
            new_pkill_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(diff_restart_events)
                if kind == "exec" and cid == "amnezia-awg-new" and "^conntrack -E" in payload
            )
            new_spawn_idx = next(
                i
                for i, (kind, cid, payload) in enumerate(diff_restart_events)
                if kind == "spawn" and cid == "amnezia-awg-new" and payload == "conntrack"
            )
            self.assertLess(new_pkill_idx, new_spawn_idx)

            # 4. stop() cleans up active worker container
            with events_lock:
                events.clear()
        finally:
            collector.stop()

        with events_lock:
            stop_events = list(events)
        self.assertTrue(
            any(
                kind == "exec" and cid == "amnezia-awg-new" and "^conntrack -E" in payload
                for kind, cid, payload in stop_events
            )
        )

    def test_cleanup_container_worker_process_ignores_errors(self) -> None:
        self.docker.exec_in_container.side_effect = RuntimeError("container stopped")
        collector = TrafficLogCollector(self.store, self.docker, self.metrics_db)
        collector._cleanup_container_worker_process("amnezia-awg2", "conntrack")
        collector._cleanup_container_worker_process("", "conntrack")
        collector._cleanup_container_worker_process("amnezia-awg2", "unknown")
        self.assertEqual(self.docker.exec_in_container.call_count, 1)


class TestStderrDrainAndCleanupHelpers(unittest.TestCase):
    def test_stderr_drain_large_pipe_text_and_binary_no_deadlock(self) -> None:
        for is_binary in (False, True):
            with self.subTest(binary=is_binary):
                r_fd, w_fd = os.pipe()
                if is_binary:
                    r_stream: Any = os.fdopen(r_fd, "rb")
                    w_stream: Any = os.fdopen(w_fd, "wb")
                else:
                    r_stream = os.fdopen(r_fd, "r", encoding="utf-8", errors="replace")
                    w_stream = os.fdopen(w_fd, "w", encoding="utf-8")

                drain = _StderrDrain(
                    r_stream,
                    worker_name="conntrack" if not is_binary else "sni",
                    max_buffer_bytes=512,
                    warn_interval_seconds=60.0,
                )
                marker = "FINAL_STDERR_MARKER_98765"
                write_errors: list[BaseException] = []

                def writer() -> None:
                    try:
                        chunk_str = ("W" * 4095) + "\n"
                        for _ in range(40):  # 160 KB (> 128 KB)
                            w_stream.write(chunk_str.encode("utf-8") if is_binary else chunk_str)
                        tail = f"last error:   {marker}\n"
                        w_stream.write(tail.encode("utf-8") if is_binary else tail)
                        w_stream.close()
                    except BaseException as exc:  # pragma: no cover - diagnostic only
                        write_errors.append(exc)

                with mock.patch("mynet.traffic_log.logger.warning") as mock_warn:
                    drain.start()
                    writer_thread = threading.Thread(target=writer, daemon=True)
                    writer_thread.start()
                    try:
                        writer_thread.join(timeout=5.0)
                        self.assertFalse(writer_thread.is_alive(), "stderr writer deadlocked")
                        self.assertEqual(write_errors, [])
                        drain.join(timeout=2.0)
                        self.assertLessEqual(len(drain._buffer), 512)
                        snip = drain.snippet(300)
                        self.assertLessEqual(len(snip), 300)
                        self.assertTrue(snip.endswith(marker), msg=f"Unexpected snippet: {snip!r}")
                        self.assertIn(f"last error: {marker}", snip)
                        self.assertEqual(mock_warn.call_count, 1)
                    finally:
                        try:
                            w_stream.close()
                        except OSError:
                            pass
                        drain.join(timeout=1.0)
                        try:
                            r_stream.close()
                        except OSError:
                            pass

    def test_stderr_drain_none_non_readable_and_rate_limit(self) -> None:
        drain_none = _StderrDrain(None, worker_name="none")
        drain_none.start()
        drain_none.join(timeout=0.5)
        self.assertEqual(drain_none.snippet(), "")

        drain_bad = _StderrDrain(object(), worker_name="bad")
        drain_bad.start()
        drain_bad.join(timeout=0.5)
        self.assertEqual(drain_bad.snippet(), "")

        stream = _BlockingBinaryStream()
        now_box = [100.0]

        def _wait_steps(predicate: Any, steps: int = 150) -> bool:
            for _ in range(steps):
                if predicate():
                    return True
                time.sleep(0.02)
            return bool(predicate())

        with mock.patch("mynet.traffic_log.logger.warning") as mock_warn:
            with mock.patch("mynet.traffic_log.time.monotonic", side_effect=lambda: now_box[0]):
                drain = _StderrDrain(stream, worker_name="sni", warn_interval_seconds=60.0)
                drain.start()
                stream.push(b"first warning\n")
                self.assertTrue(_wait_steps(lambda: mock_warn.call_count == 1))
                now_box[0] = 110.0
                stream.push(b"suppressed warning\n")
                self.assertTrue(_wait_steps(lambda: "suppressed warning" in drain.snippet(5000)))
                self.assertEqual(mock_warn.call_count, 1)
                now_box[0] = 165.0
                stream.push(b"third warning\n")
                stream.close()
                drain.join(timeout=2.0)
                self.assertEqual(mock_warn.call_count, 2)
                self.assertTrue(drain.snippet(300).endswith("third warning"))

    def test_worker_pkill_pattern_matches_only_collector_processes(self) -> None:
        ct_pat = _worker_pkill_pattern("conntrack")
        dns_pat = _worker_pkill_pattern("dns")
        sni_pat = _worker_pkill_pattern("sni", amz_iface="wg1")
        self.assertIsNone(_worker_pkill_pattern("other"))
        assert ct_pat is not None and dns_pat is not None and sni_pat is not None

        self.assertTrue(ct_pat.startswith("^"))
        self.assertTrue(dns_pat.startswith("^"))
        self.assertTrue(sni_pat.startswith("^"))

        self.assertIsNotNone(re.search(ct_pat, "conntrack -E -e NEW,DESTROY -o extended"))
        self.assertIsNone(re.search(ct_pat, "sh -c pkill -TERM -f '^conntrack -E'"))

        self.assertIsNotNone(re.search(dns_pat, f"tail -n 0 -F {TRAFFIC_LOG_DNS_LOG_PATH}"))
        self.assertIsNone(re.search(dns_pat, "tail -f /dev/null"))
        self.assertIsNone(re.search(dns_pat, "dnsmasq --no-daemon"))

        self.assertIsNotNone(
            re.search(sni_pat, f"tcpdump -i nflog:{TRAFFIC_LOG_NFLOG_GROUP} -U -s 1600 -w -")
        )
        self.assertIsNotNone(re.search(sni_pat, "tcpdump -i wg1 -U -s 1600 -w - (tcp dst port 443)"))
        self.assertIsNone(re.search(sni_pat, "tcpdump -i awg0 -U -s 1600 -w -"))
        self.assertIsNone(re.search(sni_pat, "amneziawg-go awg0"))


if __name__ == "__main__":
    unittest.main()
