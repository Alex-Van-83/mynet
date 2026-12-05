"""Lightweight RFC 1035 DNS proxy/snooper and domain-to-IPv4 resolver for domain groups."""
from __future__ import annotations

import socket
import socketserver
import struct
import threading
from typing import Any, Callable


def build_dns_a_query(domain: str, txid: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.strip(".").split(".")) + b"\x00"
    question = qname + struct.pack(">HH", 1, 1)  # QTYPE=A (1), QCLASS=IN (1)
    return header + question


def _read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    hops = 0
    while offset < len(buf):
        hops += 1
        if hops > 64:
            break
        length = buf[offset]
        if length == 0:
            offset += 1
            if not jumped:
                orig_next = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        end = offset + length
        if end > len(buf):
            break
        labels.append(buf[offset:end].decode("ascii", errors="ignore").lower())
        offset = end
        if not jumped:
            orig_next = offset
    return ".".join(labels), orig_next


def parse_dns_response_ipv4(buf: bytes) -> tuple[str, list[str]]:
    """Extract (question_domain, [ipv4_addresses]) from a raw DNS response packet."""
    if len(buf) < 12:
        return "", []
    _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", buf[:12])
    offset = 12
    qname = ""
    for _ in range(qdcount):
        name, offset = _read_dns_name(buf, offset)
        if not qname:
            qname = name
        if offset + 4 > len(buf):
            return qname, []
        offset += 4

    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(buf):
            break
        _aname, offset = _read_dns_name(buf, offset)
        if offset + 10 > len(buf):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", buf[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(buf):
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ip_str = socket.inet_ntoa(buf[offset : offset + 4])
            if ip_str not in ips:
                ips.append(ip_str)
        offset += rdlen

    return qname, ips


def query_dns_a_udp(domain: str, server_ip: str, port: int = 53, timeout: float = 2.0) -> list[str]:
    pkt = build_dns_a_query(domain)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(pkt, (server_ip, port))
        resp, _ = sock.recvfrom(4096)
    _q, ips = parse_dns_response_ipv4(resp)
    return ips


def resolve_domains_batch(domains: list[str], upstreams: list[str]) -> set[str]:
    """Resolve bare domains and www.<domain> across configured DNS upstreams."""
    resolved: set[str] = set()
    servers = [u for u in upstreams if u] or ["1.1.1.1", "8.8.8.8"]
    candidates: list[str] = []
    for d in domains:
        d = d.strip(".")
        if not d:
            continue
        candidates.append(d)
        if d.count(".") == 1 and not d.startswith("www."):
            candidates.append(f"www.{d}")

    for dom in candidates:
        got_any = False
        for srv in servers[:2]:
            try:
                ips = query_dns_a_udp(dom, srv, timeout=1.5)
                if ips:
                    resolved.update(ips)
                    got_any = True
            except Exception:  # noqa: BLE001
                continue
        if not got_any:
            try:
                for info in socket.getaddrinfo(dom, None, socket.AF_INET):
                    addr = info[4][0]
                    if addr:
                        resolved.add(addr)
            except Exception:  # noqa: BLE001
                pass
    return resolved


class DNSSnooperProxy:
    """Transparent UDP/TCP DNS forwarder on port 5353 that populates ipsets before returning answers."""

    def __init__(
        self,
        listen_host: str = "0.0.0.0",
        listen_port: int = 5353,
        on_domain_ips: Callable[[list[str], list[str]], None] | None = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.on_domain_ips = on_domain_ips
        self._lock = threading.RLock()
        self._domain_rules: list[tuple[str, str]] = []  # [(domain_suffix, group_id)]
        self._upstreams: list[str] = ["1.1.1.1", "8.8.8.8"]
        self._seen_cache: dict[str, set[str]] = {}
        self._udp_srv: socketserver.ThreadingUDPServer | None = None
        self._tcp_srv: socketserver.ThreadingTCPServer | None = None

    def update_config(
        self,
        domain_groups: list[dict[str, Any]],
        upstreams: list[str],
        amnezia_dns_ip: str | None = None,
    ) -> None:
        rules: list[tuple[str, str]] = []
        for g in domain_groups:
            if not g.get("enabled"):
                continue
            gid = g["id"]
            for dom in g.get("domains") or []:
                d = dom.strip(".").lower()
                if d:
                    rules.append((d, gid))

        ups: list[str] = []
        if amnezia_dns_ip:
            ups.append(amnezia_dns_ip)
        for u in upstreams:
            if u and u not in ups:
                ups.append(u)
        if not ups:
            ups = ["1.1.1.1", "8.8.8.8"]

        with self._lock:
            self._domain_rules = rules
            self._upstreams = ups

    def reset_cache(self) -> None:
        with self._lock:
            self._seen_cache.clear()

    def get_cached_ips(self, group_id: str) -> set[str]:
        with self._lock:
            return set(self._seen_cache.get(group_id, set()))

    def match_groups(self, qname: str) -> list[str]:
        q = qname.strip(".").lower()
        if not q:
            return []
        matched: list[str] = []
        with self._lock:
            for suffix, gid in self._domain_rules:
                if q == suffix or q.endswith("." + suffix):
                    if gid not in matched:
                        matched.append(gid)
        return matched

    def handle_dns_packet(self, query_bytes: bytes, use_tcp: bool = False) -> bytes | None:
        with self._lock:
            upstreams = list(self._upstreams)

        resp: bytes | None = None
        for srv in upstreams:
            try:
                if use_tcp:
                    with socket.create_connection((srv, 53), timeout=2.5) as tsock:
                        tsock.sendall(struct.pack(">H", len(query_bytes)) + query_bytes)
                        hdr = self._recv_exact(tsock, 2)
                        if not hdr:
                            continue
                        (rlen,) = struct.unpack(">H", hdr)
                        resp = self._recv_exact(tsock, rlen)
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as usock:
                        usock.settimeout(2.0)
                        usock.sendto(query_bytes, (srv, 53))
                        resp, _ = usock.recvfrom(4096)
                if resp:
                    break
            except Exception:  # noqa: BLE001
                continue

        if not resp:
            return None

        try:
            qname, ips = parse_dns_response_ipv4(resp)
            if qname and ips:
                gids = self.match_groups(qname)
                if gids:
                    to_push_gids: list[str] = []
                    with self._lock:
                        for gid in gids:
                            cache = self._seen_cache.setdefault(gid, set())
                            if any(ip not in cache for ip in ips):
                                cache.update(ips)
                                to_push_gids.append(gid)
                    if to_push_gids and self.on_domain_ips:
                        self.on_domain_ips(to_push_gids, ips)
        except Exception:  # noqa: BLE001
            pass

        return resp

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def start(self) -> None:
        proxy = self

        class UDPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                ans = proxy.handle_dns_packet(data, use_tcp=False)
                if ans:
                    sock.sendto(ans, self.client_address)

        class TCPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(4.0)
                hdr = proxy._recv_exact(self.request, 2)
                if not hdr:
                    return
                (qlen,) = struct.unpack(">H", hdr)
                qbytes = proxy._recv_exact(self.request, qlen)
                if not qbytes:
                    return
                ans = proxy.handle_dns_packet(qbytes, use_tcp=True)
                if ans:
                    self.request.sendall(struct.pack(">H", len(ans)) + ans)

        socketserver.ThreadingUDPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self._udp_srv = socketserver.ThreadingUDPServer((self.listen_host, self.listen_port), UDPHandler)
        self._tcp_srv = socketserver.ThreadingTCPServer((self.listen_host, self.listen_port), TCPHandler)
        self._udp_srv.daemon_threads = True
        self._tcp_srv.daemon_threads = True

        threading.Thread(target=self._udp_srv.serve_forever, name="dns-udp", daemon=True).start()
        threading.Thread(target=self._tcp_srv.serve_forever, name="dns-tcp", daemon=True).start()
