"""Docker CLI interaction, Amnezia container discovery, peer reading, and action logging."""
from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

AWG0_CONF_CANDIDATES = (
    "/opt/amnezia/awg/awg0.conf",
    "/opt/amnezia/amnezia-awg/awg0.conf",
    "/etc/amnezia/amneziawg/awg0.conf",
)

CLIENTS_TABLE_CANDIDATES = (
    "/opt/amnezia/awg/clientsTable",
    "/opt/amnezia/amnezia-awg/clientsTable",
)


def _extract_peer_ipv4(allowed_ips: str) -> str:
    """Return the first valid IPv4 address from a WireGuard/AWG AllowedIPs field, or empty string."""
    raw = (allowed_ips or "").strip()
    if not raw or raw == "(none)":
        return ""
    for token in raw.split(","):
        cand = token.strip().split("/", 1)[0].strip()
        if not cand:
            continue
        try:
            ip_obj = ipaddress.ip_address(cand)
            if ip_obj.version == 4:
                return str(ip_obj)
        except ValueError:
            continue
    return ""


def parse_awg_dump(
    raw_dump: str,
    awg0_if: str = "awg0",
    amz_names: dict[str, str] | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Parse `awg show all dump` / `wg show all dump` across WG, AWG 1.0, AWG 1.5, and AWG 2.0.

    Each interface begins with a header line (5 fields in WG; 14..29+ fields in AWG 1.0/1.5/2.0
    where parts[3] is the numeric listen_port), followed by peer lines (9 fields where parts[3]
    is the endpoint "(none)" or "host:port", and parts[5..7] are handshake/rx/tx integers).
    """
    names = amz_names or {}
    interfaces: dict[str, dict[str, Any]] = {}
    client_peers: dict[str, dict[str, Any]] = {}

    for line in raw_dump.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        ifname = parts[0].strip()
        if not ifname:
            continue

        is_peer_line = (
            len(parts) >= 9
            and (parts[3] == "(none)" or ":" in parts[3])
            and parts[5].isdigit()
            and parts[6].isdigit()
            and parts[7].isdigit()
        )
        if is_peer_line:
            pubkey = parts[1].strip()
            if not pubkey:
                continue
            endpoint = "" if parts[3] == "(none)" else parts[3]
            allowed_ips = parts[4]
            peer_obj = {
                "public_key": pubkey,
                "endpoint": endpoint,
                "allowed_ips": allowed_ips,
                "ip": _extract_peer_ipv4(allowed_ips),
                "latest_handshake": int(parts[5]),
                "rx_bytes": int(parts[6]),
                "tx_bytes": int(parts[7]),
                "amnezia_name": names.get(pubkey, ""),
            }
            interfaces.setdefault(ifname, {"interface": ifname, "peers": []})["peers"].append(peer_obj)
            if ifname == awg0_if:
                client_peers[pubkey] = peer_obj
        elif parts[3].isdigit() or parts[3] == "(none)":
            # Interface line: ifname, private_key, public_key, listen_port, [jc, jmin, ...,] fwmark, ...
            interfaces[ifname] = {
                "interface": ifname,
                "public_key": parts[2].strip(),
                "listen_port": int(parts[3]) if parts[3].isdigit() else 0,
                "peers": [],
            }

    return interfaces, client_peers


class EventLogger:
    """Thread-safe ringbuffer of system, watcher, failover, and apply events."""

    def __init__(self, max_entries: int = 400) -> None:
        self._lock = threading.Lock()
        self._entries: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_entries)
        self._seq = 0

    def log(self, level: str, source: str, message: str, details: str = "") -> dict[str, Any]:
        entry = {
            "ts": int(time.time()),
            "time_iso": time.strftime("%Y-%m-%d %H:%M:%S"),
            "level": level.upper(),
            "source": source,
            "message": message,
            "details": details[-12000:] if details else "",
        }
        with self._lock:
            self._seq += 1
            entry["id"] = self._seq
            self._entries.append(entry)
        print(f"[{entry['time_iso']}] [{entry['level']}] [{source}] {message}", flush=True)
        return entry

    def list_entries(self, limit: int = 150) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._entries)
        return list(reversed(items[-limit:]))


class DockerController:
    """Interacts with the AmneziaWG container via /var/run/docker.sock using docker CLI."""

    def __init__(self, root_dir: Path, logger: EventLogger) -> None:
        self.root_dir = root_dir
        self.logger = logger
        self._apply_lock = threading.RLock()

    @property
    def apply_lock(self) -> threading.RLock:
        return self._apply_lock

    @staticmethod
    def run_cmd(
        args: list[str],
        timeout: int = 30,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        return subprocess.run(
            args,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=merged_env,
            check=False,
        )

    def docker_available(self) -> bool:
        try:
            res = self.run_cmd(["docker", "version", "--format", "{{.Server.Version}}"], timeout=5)
            return res.returncode == 0 and bool(res.stdout.strip())
        except Exception:  # noqa: BLE001
            return False

    def find_amnezia_container(self, preferred: str = "auto") -> dict[str, Any] | None:
        """Locate running AmneziaWG container and return basic inspect info."""
        try:
            res = self.run_cmd(
                ["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"],
                timeout=8,
            )
        except Exception:  # noqa: BLE001
            return None
        if res.returncode != 0 or not res.stdout.strip():
            return None

        rows: list[dict[str, str]] = []
        for line in res.stdout.strip().splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                rows.append(
                    {
                        "id": parts[0].strip(),
                        "name": parts[1].strip(),
                        "image": parts[2].strip() if len(parts) > 2 else "",
                        "status": parts[3].strip() if len(parts) > 3 else "",
                    }
                )

        self_name = os.environ.get("SELF_CONTAINER_NAME", "mynet-ui")
        candidates = [r for r in rows if r["name"] != self_name and "mynet" not in r["name"]]
        if not candidates:
            return None

        chosen = None
        if preferred and preferred != "auto":
            chosen = next((r for r in candidates if r["name"] == preferred), None)

        if not chosen:
            for pattern in (r"^amnezia-awg2$", r"^amnezia-awg$", r"^amnezia-awg", r"(amnezia.*awg|awg)"):
                chosen = next((r for r in candidates if re.search(pattern, r["name"])), None)
                if chosen:
                    break

        if not chosen:
            return None

        insp = self.inspect_container(chosen["name"])
        if insp:
            chosen["full_id"] = insp.get("Id", chosen["id"])
            chosen["network_mode"] = insp.get("HostConfig", {}).get("NetworkMode", "")
            chosen["networks"] = insp.get("NetworkSettings", {}).get("Networks", {})
        return chosen

    def inspect_container(self, name_or_id: str) -> dict[str, Any] | None:
        res = self.run_cmd(["docker", "inspect", name_or_id], timeout=8)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        try:
            arr = json.loads(res.stdout)
            return arr[0] if isinstance(arr, list) and arr else None
        except Exception:  # noqa: BLE001
            return None

    def exec_in(
        self,
        container: str,
        shell_cmd: str,
        timeout: int = 30,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = ["docker", "exec"]
        if input_text is not None:
            cmd.append("-i")
        if env:
            for k, v in env.items():
                cmd.extend(["-e", f"{k}={v}"])
        cmd.extend([container, "sh", "-c", shell_cmd])
        return self.run_cmd(cmd, timeout=timeout, input_text=input_text)

    def copy_to(self, container: str, src: Path, dst_in_container: str) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(["docker", "cp", str(src), f"{container}:{dst_in_container}"], timeout=20)

    def discover_awg0_network(self, container: str, awg0_if: str = "awg0") -> dict[str, str]:
        """Discover awg0 gateway IP (e.g. 10.8.1.1) and client subnet (e.g. 10.8.1.0/24)."""
        # Try reading from awg0.conf first, then fallback to live `ip -4 addr show awg0`
        script = (
            "for p in /opt/amnezia/awg/awg0.conf /opt/amnezia/amnezia-awg/awg0.conf /etc/amnezia/amneziawg/awg0.conf; do "
            "  if [ -f \"$p\" ]; then grep -E '^[[:space:]]*Address[[:space:]]*=' \"$p\" | head -1; exit 0; fi; "
            "done; "
            f"ip -4 -o addr show dev '{awg0_if}' 2>/dev/null | awk '{{print \"Address = \"$4}}' | head -1"
        )
        res = self.exec_in(container, script, timeout=8)
        line = res.stdout.strip()
        if "=" in line:
            cidr_raw = line.split("=", 1)[1].split(",", 1)[0].strip()
            try:
                iface = ipaddress.ip_interface(cidr_raw)
                if iface.version == 4:
                    return {
                        "gateway_ip": str(iface.ip),
                        "client_subnet": str(iface.network),
                    }
            except ValueError:
                pass
        return {"gateway_ip": "10.8.1.1", "client_subnet": "10.8.1.0/24"}

    def find_self_container(self) -> dict[str, Any] | None:
        """Identify our own sidecar container if running inside Docker."""
        candidates = [
            os.environ.get("SELF_CONTAINER_NAME", ""),
            socket.gethostname(),
            "mynet-ui",
        ]
        for cand in candidates:
            cand = cand.strip()
            if not cand:
                continue
            insp = self.inspect_container(cand)
            if insp and insp.get("State", {}).get("Running"):
                return insp
        return None

    def ensure_shared_network_with_amnezia(self, amnezia_info: dict[str, Any]) -> tuple[str | None, str | None]:
        """Ensure mynet-ui container shares a Docker bridge with amnezia-awg* and return (ui_ip, amnezia_dns_ip)."""
        amz_nets: dict[str, Any] = amnezia_info.get("networks") or {}
        amz_dns_ip: str | None = None

        # Check if amnezia-dns exists on the host
        dns_insp = self.inspect_container("amnezia-dns")
        if dns_insp and dns_insp.get("State", {}).get("Running"):
            for net_obj in (dns_insp.get("NetworkSettings", {}).get("Networks") or {}).values():
                if net_obj.get("IPAddress"):
                    amz_dns_ip = net_obj["IPAddress"]
                    break

        if amnezia_info.get("network_mode") == "host":
            return "127.0.0.1", amz_dns_ip

        self_insp = self.find_self_container()
        if not self_insp:
            # Running directly on host outside Docker (e.g., dev/testing mode)
            for net_obj in amz_nets.values():
                gw = net_obj.get("Gateway")
                if gw:
                    return gw, amz_dns_ip
            return None, amz_dns_ip

        self_id = self_insp.get("Id", "")
        self_nets: dict[str, Any] = self_insp.get("NetworkSettings", {}).get("Networks") or {}

        # Prefer non-default user-defined network (e.g. amnezia-dns-net) if present, else bridge
        ordered_net_names = sorted(amz_nets.keys(), key=lambda n: (n == "bridge", n))
        for net_name in ordered_net_names:
            if net_name in ("host", "none"):
                continue
            if net_name not in self_nets or not self_nets[net_name].get("IPAddress"):
                self.run_cmd(["docker", "network", "connect", net_name, self_id], timeout=10)
                refreshed = self.inspect_container(self_id)
                if refreshed:
                    self_nets = refreshed.get("NetworkSettings", {}).get("Networks") or {}
            ui_ip = (self_nets.get(net_name) or {}).get("IPAddress")
            if ui_ip:
                return ui_ip, amz_dns_ip

        return None, amz_dns_ip

    def read_awg_dump_and_clients(self, container: str, awg0_if: str = "awg0") -> dict[str, Any]:
        """Single fast exec inside Amnezia container to fetch awg show all dump, clientsTable, ipsets, and rule counters."""
        probe_script = r"""
echo "===AWG_DUMP==="
awg show all dump 2>/dev/null || wg show all dump 2>/dev/null || true
echo "===CLIENTS_TABLE==="
for f in /opt/amnezia/awg/clientsTable /opt/amnezia/amnezia-awg/clientsTable; do
  if [ -f "$f" ]; then cat "$f"; break; fi
done
echo ""
echo "===AWG0_CONF_PEERS==="
for f in /opt/amnezia/awg/awg0.conf /opt/amnezia/amnezia-awg/awg0.conf /etc/amnezia/amneziawg/awg0.conf; do
  if [ -f "$f" ]; then
    grep -E '^[[:space:]]*(PublicKey|AllowedIPs|#)' "$f" || true
    break
  fi
done
echo "===IPSETS==="
ipset list -t 2>/dev/null || true
echo "===MANGLE_COUNTERS==="
iptables -t mangle -L MYNET_MANGLE -n -v -x 2>/dev/null || iptables -t mangle -L PREROUTING -n -v -x 2>/dev/null || true
"""
        res = self.exec_in(container, probe_script, timeout=10)
        if res.returncode != 0 and not res.stdout:
            return {"interfaces": {}, "peers": [], "ipsets": {}, "mangle_rules": []}

        sections: dict[str, str] = {}
        current = ""
        buf: list[str] = []
        for line in res.stdout.splitlines():
            if line.startswith("===") and line.endswith("==="):
                if current:
                    sections[current] = "\n".join(buf)
                current = line.strip("=")
                buf = []
            else:
                buf.append(line)
        if current:
            sections[current] = "\n".join(buf)

        # Parse clientsTable JSON for friendly names set in Amnezia app
        amz_names: dict[str, str] = {}
        ct_raw = sections.get("CLIENTS_TABLE", "").strip()
        if ct_raw.startswith("["):
            try:
                ct_arr = json.loads(ct_raw)
                for item in ct_arr:
                    if isinstance(item, dict):
                        cid = str(item.get("clientId") or "").strip()
                        ud = item.get("userData") or {}
                        cname = str(ud.get("clientName") or item.get("clientName") or "").strip()
                        if cid and cname:
                            amz_names[cid] = cname
            except Exception:  # noqa: BLE001
                pass

        # Parse awg0.conf peers in case a configured peer has not appeared in dump yet
        conf_ips: dict[str, str] = {}
        last_pk = ""
        for line in sections.get("AWG0_CONF_PEERS", "").splitlines():
            s = line.strip()
            m_pk = re.match(r"(?i)^PublicKey\s*=\s*(\S+)", s)
            if m_pk:
                last_pk = m_pk.group(1).strip()
                continue
            m_ip = re.match(r"(?i)^AllowedIPs\s*=\s*(.+)", s)
            if m_ip and last_pk:
                ip_v4 = _extract_peer_ipv4(m_ip.group(1))
                if ip_v4:
                    conf_ips[last_pk] = ip_v4

        interfaces, client_peers = parse_awg_dump(
            sections.get("AWG_DUMP", ""),
            awg0_if=awg0_if,
            amz_names=amz_names,
        )

        for pk, ip_addr in conf_ips.items():
            if pk not in client_peers:
                client_peers[pk] = {
                    "public_key": pk,
                    "endpoint": "",
                    "allowed_ips": f"{ip_addr}/32",
                    "ip": ip_addr,
                    "latest_handshake": 0,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "amnezia_name": amz_names.get(pk, ""),
                }

        # Parse ipset headers
        ipsets: dict[str, int] = {}
        cur_set = ""
        for line in sections.get("IPSETS", "").splitlines():
            if line.startswith("Name:"):
                cur_set = line.split(":", 1)[1].strip()
            elif line.startswith("Number of entries:") and cur_set:
                try:
                    ipsets[cur_set] = int(line.split(":", 1)[1].strip())
                except ValueError:
                    ipsets[cur_set] = 0

        # Parse mangle rules counters
        mangle_rules: list[dict[str, Any]] = []
        for line in sections.get("MANGLE_COUNTERS", "").splitlines():
            s = line.strip()
            if not s or s.startswith("Chain ") or s.startswith("pkts"):
                continue
            cols = s.split(None, 8)
            if len(cols) >= 8 and cols[0].isdigit() and cols[1].isdigit():
                mangle_rules.append(
                    {
                        "pkts": int(cols[0]),
                        "bytes": int(cols[1]),
                        "target": cols[2],
                        "extra": cols[8] if len(cols) > 8 else "",
                    }
                )

        return {
            "interfaces": interfaces,
            "peers": list(client_peers.values()),
            "ipsets": ipsets,
            "mangle_rules": mangle_rules,
        }

    @staticmethod
    def _parse_marker_sections(raw_text: str) -> dict[str, str]:
        sections: dict[str, str] = {}
        current = ""
        buf: list[str] = []
        for line in (raw_text or "").splitlines():
            if line.startswith("===") and line.endswith("==="):
                if current:
                    sections[current] = "\n".join(buf).strip()
                current = line.strip("=")
                buf = []
            else:
                buf.append(line)
        if current:
            sections[current] = "\n".join(buf).strip()
        return sections

    @staticmethod
    def parse_ipset_headers_detailed(raw_ipsets: str) -> list[dict[str, Any]]:
        """Parse `ipset list -t` output into structured metadata records."""
        items: list[dict[str, Any]] = []
        cur: dict[str, Any] | None = None
        for line in (raw_ipsets or "").splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith("Name:"):
                if cur:
                    items.append(cur)
                cur = {
                    "name": s.split(":", 1)[1].strip(),
                    "type": "",
                    "entries": 0,
                    "size_bytes": 0,
                    "references": 0,
                }
            elif cur is not None:
                if s.startswith("Type:"):
                    cur["type"] = s.split(":", 1)[1].strip()
                elif s.startswith("Number of entries:"):
                    try:
                        cur["entries"] = int(s.split(":", 1)[1].strip())
                    except ValueError:
                        cur["entries"] = 0
                elif s.startswith("Size in memory:"):
                    try:
                        cur["size_bytes"] = int(s.split(":", 1)[1].strip())
                    except ValueError:
                        cur["size_bytes"] = 0
                elif s.startswith("References:"):
                    try:
                        cur["references"] = int(s.split(":", 1)[1].strip())
                    except ValueError:
                        cur["references"] = 0
        if cur:
            items.append(cur)
        return items

    @staticmethod
    def build_diagnostics_script(awg0_if: str = "awg0") -> str:
        q_awg0 = shlex.quote((awg0_if or "awg0").strip() or "awg0")
        return f"""
echo "===IPSET==="
ipset list -t 2>/dev/null || true
echo "===IPTABLES_MANGLE==="
iptables -t mangle -L -n -v --line-numbers 2>/dev/null || true
echo "===IPTABLES_NAT==="
iptables -t nat -L -n -v --line-numbers 2>/dev/null || true
echo "===IPTABLES_FILTER==="
iptables -t filter -L -n -v --line-numbers 2>/dev/null || true
echo "===IPTABLES_SAVE==="
iptables-save -c 2>/dev/null || true
echo "===IP_RULE==="
ip rule show 2>/dev/null || true
echo "===IP_ROUTE==="
echo "--- table main ---"
ip route show table main 2>/dev/null || ip route show 2>/dev/null || true
for t in $(ip rule show 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i=="lookup" || $i=="table"){{tb=$(i+1); if(tb!="local" && tb!="main" && tb!="default") print tb}}}}' | sort -u); do
  echo ""
  echo "--- table $t ---"
  ip route show table "$t" 2>/dev/null || true
done
echo "===AWG_TC==="
echo "--- awg / wg ---"
awg show 2>/dev/null || wg show 2>/dev/null || true
echo ""
echo "--- ip -4 addr ---"
ip -4 -br addr show 2>/dev/null || ip -4 addr show 2>/dev/null || true
if command -v tc >/dev/null 2>&1; then
  echo ""
  echo "--- tc ({awg0_if}) ---"
  tc qdisc show dev {q_awg0} 2>/dev/null || true
  tc class show dev {q_awg0} 2>/dev/null || true
  tc filter show dev {q_awg0} 2>/dev/null || true
  tc filter show dev {q_awg0} parent ffff: 2>/dev/null || true
fi
""".strip()

    def collect_network_diagnostics(self, container: str, awg0_if: str = "awg0") -> dict[str, Any]:
        """Collect live ipset headers, iptables (mangle/nat/filter/save), ip rule, ip route, and awg/tc state."""
        script = self.build_diagnostics_script(awg0_if)
        res = self.exec_in(container, script, timeout=15)
        if res.returncode != 0 and not res.stdout:
            raise RuntimeError((res.stderr or "Не удалось получить диагностику контейнера").strip())
        sections = self._parse_marker_sections(res.stdout or "")
        ipset_raw = sections.get("IPSET", "")
        return {
            "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ipsets": self.parse_ipset_headers_detailed(ipset_raw),
            "sections": {
                "ipset": ipset_raw,
                "iptables_mangle": sections.get("IPTABLES_MANGLE", ""),
                "iptables_nat": sections.get("IPTABLES_NAT", ""),
                "iptables_filter": sections.get("IPTABLES_FILTER", ""),
                "iptables_save": sections.get("IPTABLES_SAVE", ""),
                "ip_rule": sections.get("IP_RULE", ""),
                "ip_route": sections.get("IP_ROUTE", ""),
                "awg_tc": sections.get("AWG_TC", ""),
            },
        }

    def read_ipset_entries(
        self,
        container: str,
        set_name: str,
        query: str = "",
        limit: int = 500,
    ) -> dict[str, Any]:
        """Read and filter entries of a specific ipset inside the Amnezia container."""
        clean_name = (set_name or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", clean_name):
            raise ValueError("Некорректное имя набора ipset")
        max_items = max(1, min(5000, int(limit or 500)))
        res = self.exec_in(container, f"ipset list {shlex.quote(clean_name)}", timeout=15)
        if res.returncode != 0:
            err_msg = (res.stderr or res.stdout or f"Набор ipset '{clean_name}' не найден").strip()
            raise ValueError(err_msg)

        header_lines: list[str] = []
        members: list[str] = []
        in_members = False
        for line in (res.stdout or "").splitlines():
            s = line.strip()
            if not in_members:
                if s == "Members:":
                    in_members = True
                elif s:
                    header_lines.append(line)
            else:
                if s:
                    members.append(s)

        q_low = (query or "").strip().lower()
        matched = [m for m in members if q_low in m.lower()] if q_low else members
        shown = matched[:max_items]
        return {
            "name": clean_name,
            "header": "\n".join(header_lines),
            "total_entries": len(members),
            "matched_entries": len(matched),
            "shown_entries": len(shown),
            "truncated": len(matched) > len(shown),
            "limit": max_items,
            "entries": shown,
        }

    @staticmethod
    def build_probe_ip_script(clean_ip: str, clean_mark: str = "") -> str:
        q_ip = shlex.quote(clean_ip)
        q_mark = shlex.quote(clean_mark)
        return f"""
echo "===MATCHED_IPSETS==="
for s in $(ipset list -n 2>/dev/null || true); do
  if ipset test "$s" {q_ip} >/dev/null 2>&1; then
    echo "$s"
  fi
done
echo "===ROUTE_DIRECT==="
ip -4 route get {q_ip} 2>&1 || true
echo "===ROUTE_MARKS==="
MARKS={q_mark}
if [ -z "$MARKS" ]; then
  MARKS=$(ip rule show 2>/dev/null | awk '{{for(i=1;i<=NF;i++) if($i=="fwmark"){{m=$(i+1); sub(/\\/.*/,"",m); print m}}}}' | sort -u)
fi
for m in $MARKS; do
  echo ">>> $m"
  ip -4 route get {q_ip} mark "$m" 2>&1 || true
done
""".strip()

    def probe_ip_routing(self, container: str, target_ip: str, fwmark: str = "") -> dict[str, Any]:
        """Test which ipsets contain target_ip and show kernel route resolution (unmarked and per fwmark)."""
        raw_ip = (target_ip or "").strip()
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError("Укажите корректный IPv4-адрес (например: 77.88.55.242)") from exc
        if ip_obj.version != 4:
            raise ValueError("Поддерживаются только IPv4-адреса")
        clean_ip = str(ip_obj)

        clean_mark = (fwmark or "").strip()
        if clean_mark and not re.fullmatch(r"0x[0-9a-fA-F]{1,8}|[0-9]{1,10}", clean_mark):
            raise ValueError("Некорректный формат fwmark (пример: 0x101)")

        script = self.build_probe_ip_script(clean_ip, clean_mark)
        res = self.exec_in(container, script, timeout=10)
        if res.returncode != 0 and not res.stdout:
            raise RuntimeError((res.stderr or "Не удалось выполнить проверку маршрута").strip())

        sections = self._parse_marker_sections(res.stdout or "")
        matched_ipsets = [s.strip() for s in sections.get("MATCHED_IPSETS", "").splitlines() if s.strip()]
        direct_route = sections.get("ROUTE_DIRECT", "").strip()

        marked_routes: list[dict[str, str]] = []
        cur_m = ""
        cur_lines: list[str] = []
        for line in sections.get("ROUTE_MARKS", "").splitlines():
            if line.startswith(">>> "):
                if cur_m:
                    marked_routes.append({"mark": cur_m, "route": "\n".join(cur_lines).strip()})
                cur_m = line[4:].strip()
                cur_lines = []
            elif cur_m:
                cur_lines.append(line)
        if cur_m:
            marked_routes.append({"mark": cur_m, "route": "\n".join(cur_lines).strip()})

        return {
            "ip": clean_ip,
            "matched_ipsets": matched_ipsets,
            "direct_route": direct_route,
            "marked_routes": marked_routes,
        }

