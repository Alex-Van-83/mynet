"""Deterministic Linux network planner, stats/rule parsers, and idempotent executor for MyNet."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import ipaddress
import logging
import re
import shlex
from typing import Any

from mynet.cascade import resolve_effective_states
from mynet.constants import (
    BLACKHOLE_ROUTE_TABLE,
    CLIENT_OTHER_ID,
    CONNMARK_FULL_MASK,
    CONNMARK_HIGH_MASK,
    CONNMARK_LOW_MASK,
    DEFAULT_AMNEZIA_GATEWAY_IP,
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_AMNEZIA_SUBNET,
    DEFAULT_DNS_LISTEN_PORT,
    DIR_DIRECT_MARK,
    DIR_LOCAL_MARK,
    DIR_ROUTE_MAX_INDEX,
    DIR_ROUTE_MIN_INDEX,
    DROP_MARK,
    INTERFACE_PREFIX,
    IPSET_PREFIX,
    IPTABLES_CHAIN_PREFIX,
    IPTABLES_CLASSIFY_CHAIN,
    IPTABLES_FILTER_FORWARD_CHAIN,
    IPTABLES_MANGLE_FORWARD_CHAIN,
    IPTABLES_MANGLE_INPUT_CHAIN,
    IPTABLES_MANGLE_OUTPUT_CHAIN,
    IPTABLES_MANGLE_PREROUTING_CHAIN,
    IPTABLES_NAT_POSTROUTING_CHAIN,
    IPTABLES_NAT_PREROUTING_CHAIN,
    IPTABLES_RECLASSIFY_CHAIN,
    IPTABLES_SNI_CHAIN,
    IPTABLES_STATS_CHAIN,
    IPTABLES_STATS_CLIENT_IN_PREFIX,
    IPTABLES_STATS_CLIENT_OUT_PREFIX,
    IPTABLES_STATS_IN_CHAIN,
    IPTABLES_STATS_OTHER_IN_CHAIN,
    IPTABLES_STATS_OTHER_OUT_CHAIN,
    IPTABLES_STATS_OUT_CHAIN,
    IPTABLES_WAIT_SECONDS,
    IP_RULE_BASE_PRIORITY,
    IP_RULE_BLOCK_SIZE,
    IP_RULE_FWMARK_OFFSET,
    IP_RULE_MAX_PRIORITY,
    IP_RULE_OIF_OFFSET,
    MAX_INTERFACES,
    ROUTE_TABLE_MIN,
    TRAFFIC_LOG_NFLOG_GROUP,
    TUNNEL_MARK_BASE,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient

__all__ = [
    "ClientRouteCounter",
    "IpRuleEntry",
    "NetRulesExecutor",
    "NetworkPlan",
    "StatsSnapshot",
    "TrafficCounter",
    "allocate_direction_marks",
    "build_network_plan",
    "parse_ip_rule_list",
    "parse_mynet_iface_index",
    "parse_mynet_mangle_stats_output",
    "parse_mynet_stats_output",
    "select_ip_rule_base_priority",
    "tunnel_fwmark",
    "tunnel_route_table",
]

_MYNET_IFACE_RE: re.Pattern[str] = re.compile(
    rf"^{re.escape(INTERFACE_PREFIX)}(0|[1-9][0-9]*)$"
)
_IP_RULE_LINE_RE: re.Pattern[str] = re.compile(r"^\s*(\d+):\s*(.+?)\s*$")
_IP_RULE_TABLE_RE: re.Pattern[str] = re.compile(r"\b(?:lookup|table)\s+(\d+)\b")
_IP_RULE_MAIN_TABLE_RE: re.Pattern[str] = re.compile(r"\b(?:lookup|table)\s+main\b")
_IP_RULE_OIF_MYNET_RE: re.Pattern[str] = re.compile(
    rf"\boif\s+{re.escape(INTERFACE_PREFIX)}(0|[1-9][0-9]*)\b"
)
_IP_RULE_FWMARK_RE: re.Pattern[str] = re.compile(
    r"\bfwmark\s+0x([0-9a-fA-F]+)(?:/0x([0-9a-fA-F]+))?\b"
)
_STATS_COUNTERS_RE: re.Pattern[str] = re.compile(r"^\s*(\d+)\s+(\d+)\b")
_STATS_CONNMARK_RE: re.Pattern[str] = re.compile(
    r"\bconnmark\s+match\s+0x([0-9a-fA-F]+)(?:/0x([0-9a-fA-F]+))?\b"
)
_CHAIN_HEADER_RE: re.Pattern[str] = re.compile(r"^Chain\s+(\S+)\b")
_ROUTE_TABLE_TOKEN_RE: re.Pattern[str] = re.compile(r"\btable\s+(\d+)\b")

_BUILTIN_IPTABLES_CHAINS: frozenset[str] = frozenset(
    {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}
)
_IPTABLES_TABLES: tuple[str, ...] = ("mangle", "filter", "nat")
_HIGH_MASK_HEX: str = f"0x{CONNMARK_HIGH_MASK:08x}"
_LOW_MASK_HEX: str = f"0x{CONNMARK_LOW_MASK:08x}"
_FULL_MASK_HEX: str = f"0x{CONNMARK_FULL_MASK:08x}"

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class IpRuleEntry:
    """Single parsed row from `ip -4 rule show`."""

    priority: int
    raw_line: str
    is_mynet: bool


@dataclass(frozen=True, slots=True)
class TrafficCounter:
    """Packet and byte counters extracted from `MYNET_STATS`."""

    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class ClientRouteCounter:
    """Directional RX/TX packet and byte counters for a `(client_id, direction_id)` pair."""

    rx_packets: int = 0
    rx_bytes: int = 0
    tx_packets: int = 0
    tx_bytes: int = 0

    @property
    def total_packets(self) -> int:
        return self.rx_packets + self.tx_packets

    @property
    def total_bytes(self) -> int:
        return self.rx_bytes + self.tx_bytes


class StatsSnapshot(dict[str, TrafficCounter]):
    """Per-direction total counters carrying 2D `(client, direction)` and 3D `(client, direction, interface)` RX/TX matrices."""

    def __init__(
        self,
        directions: Mapping[str, TrafficCounter] | None = None,
        *,
        client_routes: Mapping[tuple[str, str], ClientRouteCounter] | None = None,
        client_route_interfaces: Mapping[tuple[str, str, str], ClientRouteCounter] | None = None,
    ) -> None:
        super().__init__(directions or {})
        self.client_routes: dict[tuple[str, str], ClientRouteCounter] = (
            dict(client_routes) if client_routes is not None else {}
        )
        if client_route_interfaces is not None:
            self.client_route_interfaces: dict[tuple[str, str, str], ClientRouteCounter] = dict(
                client_route_interfaces
            )
        elif client_routes is not None:
            self.client_route_interfaces = {
                (cid, did, ""): cr for (cid, did), cr in client_routes.items()
            }
        else:
            self.client_route_interfaces = {}


@dataclass(frozen=True, slots=True)
class NetworkPlan:
    """Complete deterministic plan of ip route, ip rule, and iptables rules."""

    base_priority: int
    direction_marks: dict[str, int]
    route_tables: dict[int, list[list[str]]]
    ip_rules: list[list[str]]
    iptables_mangle: list[list[str]]
    iptables_filter: list[list[str]]
    iptables_nat: list[list[str]]
    custom_chains: dict[str, list[str]]
    warnings: tuple[str, ...]
    client_stats_map: dict[str, str] = field(default_factory=dict)
    interface_stats_map: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _ResolvedInterface:
    """Internal resolved runtime state of a configured upstream tunnel."""

    id: str
    linux_iface: str
    index: int
    fwmark: int
    route_table: int
    is_enabled: bool
    is_up: bool
    is_online: bool
    is_routable: bool


def parse_mynet_iface_index(linux_iface: str) -> int:
    """Validate `mynet<N>` name and return its integer index in `0..MAX_INTERFACES-1`."""
    if not isinstance(linux_iface, str):
        raise ValueError(f"Имя интерфейса должно быть строкой, получено: {type(linux_iface).__name__}")
    match = _MYNET_IFACE_RE.match(linux_iface.strip())
    if not match:
        raise ValueError(
            f"Некорректное имя интерфейса MyNet '{linux_iface}' (ожидается '{INTERFACE_PREFIX}0'.."
            f"'{INTERFACE_PREFIX}{MAX_INTERFACES - 1}')"
        )
    idx = int(match.group(1))
    if not (0 <= idx < MAX_INTERFACES):
        raise ValueError(
            f"Индекс интерфейса '{linux_iface}' вне допустимого диапазона 0..{MAX_INTERFACES - 1}"
        )
    return idx


def _validate_iface_index(index: int) -> int:
    if isinstance(index, bool) or not isinstance(index, int):
        raise ValueError(f"Индекс интерфейса должен быть int, получено: {type(index).__name__}")
    if not (0 <= index < MAX_INTERFACES):
        raise ValueError(
            f"Индекс интерфейса {index} вне допустимого диапазона 0..{MAX_INTERFACES - 1}"
        )
    return index


def tunnel_fwmark(index: int) -> int:
    """Return low-16-bit fwmark/CONNMARK value for tunnel index `0..MAX_INTERFACES-1`."""
    valid_index = _validate_iface_index(index)
    return TUNNEL_MARK_BASE + valid_index


def tunnel_route_table(index: int) -> int:
    """Return Linux routing table ID (`100..198`) for tunnel index `0..MAX_INTERFACES-1`."""
    valid_index = _validate_iface_index(index)
    return ROUTE_TABLE_MIN + valid_index


def _is_valid_route_direction_mark(mark: Any) -> bool:
    if isinstance(mark, bool) or not isinstance(mark, int):
        return False
    if mark < 0 or mark > 0xFFFFFFFF:
        return False
    if (mark & CONNMARK_LOW_MASK) != 0:
        return False
    high_index = (mark >> 16) & 0xFFFF
    return DIR_ROUTE_MIN_INDEX <= high_index <= DIR_ROUTE_MAX_INDEX


def allocate_direction_marks(
    routes: Sequence[Mapping[str, Any]],
    existing_map: Mapping[str, int] | None = None,
) -> dict[str, int]:
    """Deterministically allocate high-16-bit CONNMARK direction marks for routes + local/direct."""
    result: dict[str, int] = {
        "local": DIR_LOCAL_MARK,
        "direct": DIR_DIRECT_MARK,
    }
    used_marks: set[int] = {DIR_LOCAL_MARK, DIR_DIRECT_MARK}

    route_ids: list[str] = []
    seen_route_ids: set[str] = set()
    for route in routes:
        if not isinstance(route, Mapping):
            continue
        raw_id = route.get("id")
        if not isinstance(raw_id, str):
            continue
        route_id = raw_id.strip()
        if not route_id or route_id in ("local", "direct") or route_id in seen_route_ids:
            continue
        seen_route_ids.add(route_id)
        route_ids.append(route_id)

    # First pass: preserve valid non-colliding marks from existing_map.
    unassigned: list[str] = []
    if existing_map is not None:
        for route_id in route_ids:
            existing_mark = existing_map.get(route_id)
            if _is_valid_route_direction_mark(existing_mark) and existing_mark not in used_marks:
                assert isinstance(existing_mark, int)
                result[route_id] = existing_mark
                used_marks.add(existing_mark)
            else:
                unassigned.append(route_id)
    else:
        unassigned = list(route_ids)

    # Second pass: deterministic SHA-256 index with linear probing.
    # Sort unassigned IDs so collision resolution is order-independent.
    span = DIR_ROUTE_MAX_INDEX - DIR_ROUTE_MIN_INDEX + 1
    for route_id in sorted(unassigned):
        digest = hashlib.sha256(route_id.encode("utf-8")).digest()
        start_offset = int.from_bytes(digest[:4], "big") % span
        allocated: int | None = None
        for step in range(span):
            high_idx = DIR_ROUTE_MIN_INDEX + ((start_offset + step) % span)
            candidate = high_idx << 16
            if candidate not in used_marks:
                allocated = candidate
                break
        if allocated is None:
            raise MyNetError(
                "Исчерпан диапазон старших меток CONNMARK для маршрутов",
                code="DIRECTION_MARKS_EXHAUSTED",
                http_status=500,
            )
        result[route_id] = allocated
        used_marks.add(allocated)

    return result


def _line_matches_subnet_to(rest: str, subnet: str) -> bool:
    tokens = rest.split()
    for idx in range(len(tokens) - 1):
        if tokens[idx] == "to" and tokens[idx + 1] == subnet:
            return True
    return False


def _is_mynet_fwmark_line(rest: str) -> bool:
    for match in _IP_RULE_FWMARK_RE.finditer(rest):
        mark_val = int(match.group(1), 16)
        mask_str = match.group(2)
        if mask_str is None:
            continue
        mask_val = int(mask_str, 16)
        if mask_val != CONNMARK_LOW_MASK:
            continue
        if TUNNEL_MARK_BASE <= mark_val <= (TUNNEL_MARK_BASE + 0xFF) or mark_val == DROP_MARK:
            return True
    return False


def parse_ip_rule_list(
    raw_output: str,
    *,
    managed_base_priority: int | None = None,
    amnezia_subnet: str | None = None,
) -> list[IpRuleEntry]:
    """Parse `ip -4 rule show` output and classify entries owned by MyNet."""
    entries: list[IpRuleEntry] = []
    clean_subnet = amnezia_subnet.strip() if isinstance(amnezia_subnet, str) and amnezia_subnet.strip() else None

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _IP_RULE_LINE_RE.match(line)
        if not match:
            continue
        priority = int(match.group(1))
        rest = match.group(2)

        is_mynet = False

        # 1. Routing table in MyNet range 100..199
        for tbl_match in _IP_RULE_TABLE_RE.finditer(rest):
            table_id = int(tbl_match.group(1))
            if ROUTE_TABLE_MIN <= table_id <= BLACKHOLE_ROUTE_TABLE:
                is_mynet = True
                break

        # 2. Outgoing interface oif mynet<N>
        if not is_mynet:
            for oif_match in _IP_RULE_OIF_MYNET_RE.finditer(rest):
                oif_idx = int(oif_match.group(1))
                if 0 <= oif_idx < MAX_INTERFACES:
                    is_mynet = True
                    break

        # 3. MyNet low-16-bit fwmark (0x01../0xffff or 0x0200/0xffff)
        if not is_mynet and _is_mynet_fwmark_line(rest):
            is_mynet = True

        # 4. Managed base priority safety rule (`to <subnet> lookup main`)
        if (
            not is_mynet
            and managed_base_priority is not None
            and priority == managed_base_priority
            and _IP_RULE_MAIN_TABLE_RE.search(rest) is not None
        ):
            is_mynet = True

        # 5. Amnezia subnet safety rule inside default MyNet block or managed_base_priority
        if not is_mynet and clean_subnet is not None and _IP_RULE_MAIN_TABLE_RE.search(rest) is not None:
            in_default_block = (
                IP_RULE_BASE_PRIORITY <= priority < (IP_RULE_BASE_PRIORITY + IP_RULE_BLOCK_SIZE)
            )
            at_managed_base = managed_base_priority is not None and priority == managed_base_priority
            if (in_default_block or at_managed_base) and _line_matches_subnet_to(rest, clean_subnet):
                is_mynet = True

        entries.append(IpRuleEntry(priority=priority, raw_line=line, is_mynet=is_mynet))

    return entries


def select_ip_rule_base_priority(
    existing_rules: Sequence[IpRuleEntry],
    *,
    preferred_base: int = IP_RULE_BASE_PRIORITY,
) -> int:
    """Find a free contiguous block `[B, B + IP_RULE_BLOCK_SIZE - 1]` for MyNet `ip rule` priorities."""
    occupied: set[int] = {rule.priority for rule in existing_rules if not rule.is_mynet}
    max_base = IP_RULE_MAX_PRIORITY - IP_RULE_BLOCK_SIZE + 1

    def _is_block_free(base: int) -> bool:
        if base < 1 or base > max_base:
            return False
        end = base + IP_RULE_BLOCK_SIZE
        for prio in range(base, end):
            if prio in occupied:
                return False
        return True

    checked: set[int] = set()

    def _try_candidate(base: int) -> int | None:
        if base in checked:
            return None
        checked.add(base)
        return base if _is_block_free(base) else None

    # 1. Preferred base and upward steps of IP_RULE_BLOCK_SIZE
    start = max(1, preferred_base)
    for base in range(start, max_base + 1, IP_RULE_BLOCK_SIZE):
        found = _try_candidate(base)
        if found is not None:
            return found

    # 2. Scan from 1000 upward in steps of IP_RULE_BLOCK_SIZE
    for base in range(1000, max_base + 1, IP_RULE_BLOCK_SIZE):
        found = _try_candidate(base)
        if found is not None:
            return found

    # 3. Fine-grained fallback (step 1) in case non-MyNet rules fragment every aligned block
    for base in range(start, max_base + 1):
        found = _try_candidate(base)
        if found is not None:
            return found
    for base in range(1000, min(start, max_base + 1)):
        found = _try_candidate(base)
        if found is not None:
            return found
    for base in range(1, min(1000, max_base + 1)):
        found = _try_candidate(base)
        if found is not None:
            return found

    raise MyNetError(
        "Не удалось найти свободный диапазон приоритетов ip rule для MyNet",
        code="IP_RULE_PRIORITY_EXHAUSTED",
        http_status=500,
        details={
            "block_size": IP_RULE_BLOCK_SIZE,
            "max_priority": IP_RULE_MAX_PRIORITY,
            "occupied_count": len(occupied),
        },
    )


def parse_mynet_stats_output(
    raw_output: str,
    direction_marks: Mapping[str, int],
) -> dict[str, TrafficCounter]:
    """Parse `iptables -w 5 -t mangle -L MYNET_STATS -vnx` output into per-direction counters."""
    mark_to_direction: dict[int, str] = {}
    for direction_id, mark_val in direction_marks.items():
        if isinstance(mark_val, bool) or not isinstance(mark_val, int):
            continue
        mark_to_direction[mark_val & CONNMARK_HIGH_MASK] = str(direction_id)

    counters: dict[str, TrafficCounter] = {}
    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Chain ") or line.startswith("pkts "):
            continue
        cnt_match = _STATS_COUNTERS_RE.match(line)
        if not cnt_match:
            continue
        cm_match = _STATS_CONNMARK_RE.search(line)
        if not cm_match:
            continue

        mark_val = int(cm_match.group(1), 16)
        mask_val = CONNMARK_FULL_MASK if cm_match.group(2) is None else int(cm_match.group(2), 16)
        if mask_val != CONNMARK_HIGH_MASK:
            continue

        packets = int(cnt_match.group(1))
        byte_count = int(cnt_match.group(2))
        key = mark_to_direction.get(mark_val, f"mark_0x{mark_val:08x}")
        prev = counters.get(key)
        if prev is None:
            counters[key] = TrafficCounter(packets=packets, bytes=byte_count)
        else:
            counters[key] = TrafficCounter(
                packets=prev.packets + packets,
                bytes=prev.bytes + byte_count,
            )

    return counters


def parse_mynet_mangle_stats_output(
    raw_output: str,
    direction_marks: Mapping[str, int],
    client_stats_map: Mapping[str, str] | None = None,
    interface_stats_map: Mapping[str, str] | None = None,
) -> StatsSnapshot:
    """Parse full `iptables -w 5 -t mangle -L -vnx` output into a `StatsSnapshot`."""
    mark_to_direction: dict[int, str] = {}
    for direction_id, mark_val in direction_marks.items():
        if isinstance(mark_val, bool) or not isinstance(mark_val, int):
            continue
        mark_to_direction[mark_val & CONNMARK_HIGH_MASK] = str(direction_id)

    normalized_client_map: dict[str, str] = {}
    if client_stats_map is not None:
        for raw_idx, raw_cid in client_stats_map.items():
            idx_str = str(raw_idx).strip()
            cid_str = str(raw_cid).strip()
            if idx_str and cid_str:
                normalized_client_map[idx_str] = cid_str

    mark_to_iface: dict[int, str] = {}
    if interface_stats_map is not None:
        for raw_mark, raw_iface_id in interface_stats_map.items():
            if not isinstance(raw_iface_id, str):
                continue
            iface_id_clean = raw_iface_id.strip()
            if not iface_id_clean or isinstance(raw_mark, bool):
                continue
            parsed_mark: int | None = None
            if isinstance(raw_mark, int):
                parsed_mark = raw_mark
            elif isinstance(raw_mark, str):
                token = raw_mark.strip().lower()
                if not token:
                    continue
                try:
                    parsed_mark = int(token, 16) if token.startswith("0x") else int(token, 10)
                except ValueError:
                    continue
            if parsed_mark is None:
                continue
            low_mark = parsed_mark & CONNMARK_LOW_MASK
            if low_mark != 0:
                mark_to_iface[low_mark] = iface_id_clean

    client_route_interfaces: dict[tuple[str, str, str], ClientRouteCounter] = {}
    flat_stats_lines: list[str] = []
    found_tree_chains = False

    current_chain: str | None = None
    current_target: tuple[str, str] | None = None  # (client_id, "rx" | "tx")

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        header_match = _CHAIN_HEADER_RE.match(line)
        if header_match is not None:
            current_chain = header_match.group(1)
            current_target = None
            if current_chain == IPTABLES_STATS_OTHER_IN_CHAIN:
                found_tree_chains = True
                current_target = (CLIENT_OTHER_ID, "rx")
            elif current_chain == IPTABLES_STATS_OTHER_OUT_CHAIN:
                found_tree_chains = True
                current_target = (CLIENT_OTHER_ID, "tx")
            elif current_chain.startswith(IPTABLES_STATS_CLIENT_IN_PREFIX):
                found_tree_chains = True
                idx_suffix = current_chain[len(IPTABLES_STATS_CLIENT_IN_PREFIX) :]
                cid = normalized_client_map.get(idx_suffix, CLIENT_OTHER_ID)
                current_target = (cid, "rx")
            elif current_chain.startswith(IPTABLES_STATS_CLIENT_OUT_PREFIX):
                found_tree_chains = True
                idx_suffix = current_chain[len(IPTABLES_STATS_CLIENT_OUT_PREFIX) :]
                cid = normalized_client_map.get(idx_suffix, CLIENT_OTHER_ID)
                current_target = (cid, "tx")
            elif current_chain == IPTABLES_STATS_CHAIN:
                flat_stats_lines.append(line)
            continue

        if current_chain == IPTABLES_STATS_CHAIN:
            flat_stats_lines.append(line)
            continue

        if current_target is None or line.startswith("pkts "):
            continue

        cnt_match = _STATS_COUNTERS_RE.match(line)
        if not cnt_match:
            continue
        cm_match = _STATS_CONNMARK_RE.search(line)
        if not cm_match:
            continue

        mark_val = int(cm_match.group(1), 16)
        mask_val = CONNMARK_FULL_MASK if cm_match.group(2) is None else int(cm_match.group(2), 16)
        if mask_val == CONNMARK_FULL_MASK:
            high_mark = mark_val & CONNMARK_HIGH_MASK
            low_mark = mark_val & CONNMARK_LOW_MASK
            direction_id = mark_to_direction.get(high_mark, f"mark_0x{high_mark:08x}")
            interface_id = "" if low_mark in (0, DROP_MARK) else mark_to_iface.get(low_mark, "")
        elif mask_val == CONNMARK_HIGH_MASK:
            high_mark = mark_val & CONNMARK_HIGH_MASK
            direction_id = mark_to_direction.get(high_mark, f"mark_0x{high_mark:08x}")
            interface_id = ""
        else:
            continue

        packets = int(cnt_match.group(1))
        byte_count = int(cnt_match.group(2))
        client_id, flow_dir = current_target
        key_3d = (client_id, direction_id, interface_id)
        prev = client_route_interfaces.get(key_3d)
        if flow_dir == "rx":
            if prev is None:
                client_route_interfaces[key_3d] = ClientRouteCounter(
                    rx_packets=packets,
                    rx_bytes=byte_count,
                )
            else:
                client_route_interfaces[key_3d] = ClientRouteCounter(
                    rx_packets=prev.rx_packets + packets,
                    rx_bytes=prev.rx_bytes + byte_count,
                    tx_packets=prev.tx_packets,
                    tx_bytes=prev.tx_bytes,
                )
        else:
            if prev is None:
                client_route_interfaces[key_3d] = ClientRouteCounter(
                    tx_packets=packets,
                    tx_bytes=byte_count,
                )
            else:
                client_route_interfaces[key_3d] = ClientRouteCounter(
                    rx_packets=prev.rx_packets,
                    rx_bytes=prev.rx_bytes,
                    tx_packets=prev.tx_packets + packets,
                    tx_bytes=prev.tx_bytes + byte_count,
                )

    if not found_tree_chains:
        if flat_stats_lines:
            flat_directions = parse_mynet_stats_output(
                "\n".join(flat_stats_lines),
                direction_marks,
            )
            return StatsSnapshot(flat_directions, client_routes={}, client_route_interfaces={})
        return StatsSnapshot()

    client_routes: dict[tuple[str, str], ClientRouteCounter] = {}
    for (client_id, direction_id, _interface_id), cri in client_route_interfaces.items():
        key_2d = (client_id, direction_id)
        prev_2d = client_routes.get(key_2d)
        if prev_2d is None:
            client_routes[key_2d] = cri
        else:
            client_routes[key_2d] = ClientRouteCounter(
                rx_packets=prev_2d.rx_packets + cri.rx_packets,
                rx_bytes=prev_2d.rx_bytes + cri.rx_bytes,
                tx_packets=prev_2d.tx_packets + cri.tx_packets,
                tx_bytes=prev_2d.tx_bytes + cri.tx_bytes,
            )

    directions: dict[str, TrafficCounter] = {}
    for (_client_id, direction_id), cr in client_routes.items():
        prev_dir = directions.get(direction_id)
        if prev_dir is None:
            directions[direction_id] = TrafficCounter(
                packets=cr.total_packets,
                bytes=cr.total_bytes,
            )
        else:
            directions[direction_id] = TrafficCounter(
                packets=prev_dir.packets + cr.total_packets,
                bytes=prev_dir.bytes + cr.total_bytes,
            )

    return StatsSnapshot(
        directions,
        client_routes=client_routes,
        client_route_interfaces=client_route_interfaces,
    )


def _extract_ipv4_host(raw: Any) -> str | None:
    """Extract clean IPv4 host string without prefix length."""
    if not isinstance(raw, str):
        return None
    token = raw.strip()
    if not token:
        return None
    try:
        if "/" in token:
            addr = ipaddress.IPv4Interface(token).ip
        else:
            addr = ipaddress.IPv4Address(token)
    except ValueError:
        return None
    return str(addr)


def _normalize_ipv4_source(raw: Any) -> str | None:
    """Normalize client IPv4 address or CIDR into canonical `ip/32` or `net/prefix` form."""
    if not isinstance(raw, str):
        return None
    token = raw.strip()
    if not token:
        return None
    try:
        if "/" in token:
            net = ipaddress.IPv4Network(token, strict=False)
            return str(net)
        addr = ipaddress.IPv4Address(token)
        return f"{addr}/32"
    except ValueError:
        return None


def _is_client_enabled(client: Mapping[str, Any]) -> bool:
    """Return True if client is enabled (missing/None defaults to True)."""
    raw_enabled = client.get("enabled")
    if raw_enabled is None:
        return True
    return bool(raw_enabled)


def _resolve_interfaces(
    settings: Mapping[str, Any],
    *,
    tunnel_online_map: Mapping[str, bool] | None,
    active_linux_ifaces: Collection[str] | None,
    warnings: list[str],
) -> list[_ResolvedInterface]:
    raw_ifaces = settings.get("interfaces")
    if not isinstance(raw_ifaces, Sequence):
        return []

    active_set = set(active_linux_ifaces) if active_linux_ifaces is not None else None
    resolved: list[_ResolvedInterface] = []
    seen_indices: set[int] = set()

    for iface in raw_ifaces:
        if not isinstance(iface, Mapping):
            continue
        iface_id = str(iface.get("id") or "").strip()
        linux_iface = str(iface.get("linux_iface") or "").strip()
        try:
            idx = parse_mynet_iface_index(linux_iface)
        except ValueError as exc:
            warnings.append(f"Пропущен интерфейс '{iface_id or linux_iface}': {exc}")
            continue
        if idx in seen_indices:
            warnings.append(f"Дублирующийся linux_iface '{linux_iface}' (id='{iface_id}') пропущен")
            continue
        seen_indices.add(idx)

        is_enabled = bool(iface.get("enabled", False))
        is_up = is_enabled and (active_set is None or linux_iface in active_set)
        if tunnel_online_map is None:
            is_online = is_up
        elif iface_id in tunnel_online_map:
            is_online = bool(tunnel_online_map[iface_id])
        elif linux_iface in tunnel_online_map:
            is_online = bool(tunnel_online_map[linux_iface])
        else:
            # Default to True for freshly started tunnels in grace period
            is_online = True

        is_routable = is_up and is_online
        resolved.append(
            _ResolvedInterface(
                id=iface_id,
                linux_iface=linux_iface,
                index=idx,
                fwmark=tunnel_fwmark(idx),
                route_table=tunnel_route_table(idx),
                is_enabled=is_enabled,
                is_up=is_up,
                is_online=is_online,
                is_routable=is_routable,
            )
        )

    resolved.sort(key=lambda item: item.index)
    return resolved


def build_network_plan(
    settings: Mapping[str, Any],
    *,
    tunnel_online_map: Mapping[str, bool] | None = None,
    active_linux_ifaces: Collection[str] | None = None,
    mynet_docker_ip: str | None = None,
    webui_port: int = 8080,
    existing_ip_rules: Sequence[IpRuleEntry] = (),
    existing_direction_marks: Mapping[str, int] | None = None,
    existing_client_stats_map: Mapping[str, str] | None = None,
) -> NetworkPlan:
    """Build a complete deterministic plan of Linux routing and iptables rules for MyNet."""
    warnings: list[str] = []
    cascade = resolve_effective_states(settings)

    amnezia_cfg = settings.get("amnezia")
    amz = amnezia_cfg if isinstance(amnezia_cfg, Mapping) else {}
    amz_iface = str(amz.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip() or DEFAULT_AMNEZIA_INTERFACE
    amz_subnet = str(amz.get("subnet") or DEFAULT_AMNEZIA_SUBNET).strip() or DEFAULT_AMNEZIA_SUBNET
    amz_gateway = _extract_ipv4_host(amz.get("gateway_ip")) or DEFAULT_AMNEZIA_GATEWAY_IP
    amz_dns = _extract_ipv4_host(amz.get("dns_ip")) or amz_gateway
    docker_ip = _extract_ipv4_host(mynet_docker_ip)

    base_priority = select_ip_rule_base_priority(existing_ip_rules)

    resolved_ifaces = _resolve_interfaces(
        settings,
        tunnel_online_map=tunnel_online_map,
        active_linux_ifaces=active_linux_ifaces,
        warnings=warnings,
    )
    iface_by_id: dict[str, _ResolvedInterface] = {
        iface.id: iface for iface in resolved_ifaces if iface.id
    }

    # 1. ip route tables: blackhole table 199 + table <100+N> for every is_up interface
    route_tables: dict[int, list[list[str]]] = {
        BLACKHOLE_ROUTE_TABLE: [
            ["replace", "blackhole", "default", "table", str(BLACKHOLE_ROUTE_TABLE)]
        ]
    }
    for iface in resolved_ifaces:
        if iface.is_up:
            route_tables[iface.route_table] = [
                ["replace", "default", "dev", iface.linux_iface, "table", str(iface.route_table)]
            ]

    # 2. ip rules: strictly ascending priority order (subnet -> fwmark -> oif)
    ip_rules: list[list[str]] = [
        ["add", "pref", str(base_priority), "to", amz_subnet, "lookup", "main"]
    ]
    for iface in resolved_ifaces:
        prio = base_priority + IP_RULE_FWMARK_OFFSET + iface.index
        mark_spec = f"0x{iface.fwmark:04x}/0x{CONNMARK_LOW_MASK:04x}"
        target_table = iface.route_table if iface.is_routable else BLACKHOLE_ROUTE_TABLE
        ip_rules.append(["add", "pref", str(prio), "fwmark", mark_spec, "lookup", str(target_table)])

    for iface in resolved_ifaces:
        if iface.is_up:
            prio = base_priority + IP_RULE_OIF_OFFSET + iface.index
            ip_rules.append(
                ["add", "pref", str(prio), "oif", iface.linux_iface, "lookup", str(iface.route_table)]
            )

    # 3. Direction CONNMARK allocation
    raw_routes = settings.get("routes")
    routes_seq: Sequence[Mapping[str, Any]] = raw_routes if isinstance(raw_routes, Sequence) else ()
    direction_marks = allocate_direction_marks(routes_seq, existing_map=existing_direction_marks)

    # Build lookup maps for clients and tables, plus stable client index map for MYNET_STATS
    raw_clients = settings.get("clients")
    clients_by_id: dict[str, Mapping[str, Any]] = {}
    active_clients: list[tuple[str, str]] = []
    disabled_live_client_ips: list[str] = []
    seen_active_cids: set[str] = set()
    seen_active_ips: set[str] = set()
    seen_disabled_ips: set[str] = set()
    if isinstance(raw_clients, Sequence) and not isinstance(raw_clients, (str, bytes)):
        for client in raw_clients:
            if not isinstance(client, Mapping):
                continue
            cid = str(client.get("id") or "").strip()
            if not cid:
                continue
            clients_by_id[cid] = client
            if client.get("present_in_amnezia") is not True:
                continue
            norm_ip = _normalize_ipv4_source(client.get("ip"))
            if not norm_ip:
                continue
            if not _is_client_enabled(client) and norm_ip not in seen_disabled_ips:
                seen_disabled_ips.add(norm_ip)
                disabled_live_client_ips.append(norm_ip)
            if cid in seen_active_cids or norm_ip in seen_active_ips:
                continue
            seen_active_cids.add(cid)
            seen_active_ips.add(norm_ip)
            active_clients.append((cid, norm_ip))

    active_client_ip_by_id: dict[str, str] = {cid: ip for cid, ip in active_clients}
    cid_to_idx: dict[str, int] = {}
    used_client_indices: set[int] = set()
    if existing_client_stats_map is not None:
        parsed_existing: list[tuple[int, str]] = []
        for raw_idx, raw_cid in existing_client_stats_map.items():
            if not isinstance(raw_idx, str) or not isinstance(raw_cid, str):
                continue
            idx_str = raw_idx.strip()
            cid_clean = raw_cid.strip()
            if not cid_clean or cid_clean not in active_client_ip_by_id:
                continue
            if not (idx_str == "0" or (idx_str.isdigit() and not idx_str.startswith("0"))):
                continue
            parsed_existing.append((int(idx_str), cid_clean))
        parsed_existing.sort(key=lambda item: item[0])
        for idx_val, cid_clean in parsed_existing:
            if idx_val in used_client_indices or cid_clean in cid_to_idx:
                continue
            cid_to_idx[cid_clean] = idx_val
            used_client_indices.add(idx_val)

    next_client_idx = 0
    for cid, _ in active_clients:
        if cid in cid_to_idx:
            continue
        while next_client_idx in used_client_indices:
            next_client_idx += 1
        cid_to_idx[cid] = next_client_idx
        used_client_indices.add(next_client_idx)
        next_client_idx += 1

    indexed_active_clients: list[tuple[int, str, str]] = sorted(
        ((cid_to_idx[cid], cid, ip) for cid, ip in active_clients),
        key=lambda item: item[0],
    )
    client_stats_map: dict[str, str] = {
        str(idx_val): cid for idx_val, cid, _ in indexed_active_clients
    }

    raw_tables = settings.get("tables")
    tables_by_id: dict[str, Mapping[str, Any]] = {}
    if isinstance(raw_tables, Sequence):
        for tbl in raw_tables:
            if isinstance(tbl, Mapping):
                tid = str(tbl.get("id") or "").strip()
                if tid:
                    tables_by_id[tid] = tbl

    # 4. Table `mangle`
    mangle_chains: list[str] = [
        IPTABLES_STATS_CHAIN,
        IPTABLES_MANGLE_PREROUTING_CHAIN,
        IPTABLES_CLASSIFY_CHAIN,
        IPTABLES_MANGLE_FORWARD_CHAIN,
        IPTABLES_MANGLE_INPUT_CHAIN,
        IPTABLES_MANGLE_OUTPUT_CHAIN,
    ]
    mangle_rules: list[list[str]] = []
    classify_rules: list[list[str]] = []

    # 4.1 MYNET_CLASSIFY: unconditional local exceptions first
    local_mark_hex = f"0x{DIR_LOCAL_MARK:08x}"
    local_return_rule = [
        "-A",
        IPTABLES_CLASSIFY_CHAIN,
        "-m",
        "connmark",
        "!",
        "--mark",
        f"0x0/{_HIGH_MASK_HEX}",
        "-j",
        "RETURN",
    ]
    local_destinations: list[str] = [amz_subnet, f"{amz_gateway}/32"]
    if amz_dns != amz_gateway:
        local_destinations.append(f"{amz_dns}/32")

    for dest in local_destinations:
        classify_rules.append(
            [
                "-A",
                IPTABLES_CLASSIFY_CHAIN,
                "-d",
                dest,
                "-j",
                "CONNMARK",
                "--set-xmark",
                f"{local_mark_hex}/{_FULL_MASK_HEX}",
            ]
        )
        classify_rules.append(list(local_return_rule))

    # 4.2 MYNET_CLASSIFY: isolate external traffic of disabled live clients
    for client_ip in disabled_live_client_ips:
        classify_rules.append(
            [
                "-A",
                IPTABLES_CLASSIFY_CHAIN,
                "-s",
                client_ip,
                "-j",
                "CONNMARK",
                "--set-xmark",
                f"0x{DROP_MARK:08x}/{_FULL_MASK_HEX}",
            ]
        )
        classify_rules.append(
            [
                "-A",
                IPTABLES_CLASSIFY_CHAIN,
                "-s",
                client_ip,
                "-j",
                "RETURN",
            ]
        )

    # 4.3 Effective routes sorted by (float(priority), id) + inactive routes for conntrack reset
    sorted_routes: list[Mapping[str, Any]] = [
        r for r in routes_seq if isinstance(r, Mapping)
    ]
    sorted_routes.sort(
        key=lambda r: (float(r.get("priority", 0.0)), str(r.get("id") or ""))
    )

    table_chain_by_id: dict[str, str] = {}
    table_chain_rules: list[list[str]] = []
    route_action_rules: list[list[str]] = []
    route_match_helper_rules: list[list[str]] = []
    # (dir_mark, route_client_ids, is_table_action, tunnel_fwmarks)
    active_route_entries: list[tuple[int, frozenset[str], bool, tuple[int, ...]]] = []
    inactive_drop_marks: list[int] = []
    inactive_non_drop_marks: list[int] = []
    seen_inactive_drop_marks: set[int] = set()
    seen_inactive_non_drop_marks: set[int] = set()
    seen_route_ids: set[str] = set()
    route_chain_counter = 0

    def _record_inactive_route(dir_mark_val: int, route_action: str) -> None:
        if route_action == "drop":
            if dir_mark_val not in seen_inactive_drop_marks:
                seen_inactive_drop_marks.add(dir_mark_val)
                inactive_drop_marks.append(dir_mark_val)
        elif route_action in ("table", "direct"):
            if dir_mark_val not in seen_inactive_non_drop_marks:
                seen_inactive_non_drop_marks.add(dir_mark_val)
                inactive_non_drop_marks.append(dir_mark_val)

    for route in sorted_routes:
        route_id = str(route.get("id") or "").strip()
        if not route_id or route_id not in direction_marks or route_id in seen_route_ids:
            continue
        seen_route_ids.add(route_id)

        dir_mark = direction_marks[route_id]
        route_name = str(route.get("name") or route_id)
        action = str(route.get("action") or "direct").strip().lower()

        route_state = cascade.routes.get(route_id)
        if route_state is None or not route_state.effective_enabled:
            _record_inactive_route(dir_mark, action)
            continue

        if action not in ("table", "direct", "drop"):
            warnings.append(f"Маршрут '{route_name}' пропущен: неизвестное действие '{action}'")
            continue

        # Resolve clients (skip absent or disabled clients; never turn non-empty into "All clients")
        raw_client_ids = route.get("client_ids")
        client_ids: list[str] = (
            [str(cid).strip() for cid in raw_client_ids if str(cid).strip()]
            if isinstance(raw_client_ids, Sequence) and not isinstance(raw_client_ids, (str, bytes))
            else []
        )
        live_client_ips: list[str] | None = None
        if client_ids:
            ips: list[str] = []
            seen_ips: set[str] = set()
            for cid in client_ids:
                client = clients_by_id.get(cid)
                if (
                    client is None
                    or client.get("present_in_amnezia") is not True
                    or not _is_client_enabled(client)
                ):
                    continue
                norm_ip = _normalize_ipv4_source(client.get("ip"))
                if norm_ip and norm_ip not in seen_ips:
                    seen_ips.add(norm_ip)
                    ips.append(norm_ip)
            if not ips:
                warnings.append(
                    f"Маршрут '{route_name}' ({route_id}) пропущен: нет активных включённых клиентов в Amnezia"
                )
                _record_inactive_route(dir_mark, action)
                continue
            live_client_ips = ips

        # Resolve ipsets (OR semantics) strictly from cascade active_ipset_ids_by_route
        raw_ipset_ids = route.get("ipset_ids")
        configured_ipset_ids: list[str] = []
        if isinstance(raw_ipset_ids, Sequence) and not isinstance(raw_ipset_ids, (str, bytes)):
            seen_sets: set[str] = set()
            for sid_raw in raw_ipset_ids:
                sid = str(sid_raw).strip()
                if sid and sid not in seen_sets:
                    seen_sets.add(sid)
                    configured_ipset_ids.append(sid)

        effective_ipset_ids: list[str] = []
        if configured_ipset_ids:
            effective_ipset_ids = list(cascade.active_ipset_ids_by_route.get(route_id, ()))
            if not effective_ipset_ids:
                _record_inactive_route(dir_mark, action)
                continue

        # Build route action chain MYNET_R_<idx>
        idx = route_chain_counter
        route_chain_counter += 1
        route_chain = f"{IPTABLES_CHAIN_PREFIX}R_{idx}"
        mangle_chains.append(route_chain)

        tunnel_fwmarks: tuple[int, ...] = ()
        route_action_rules.append(
            [
                "-A",
                route_chain,
                "-j",
                "CONNMARK",
                "--set-xmark",
                f"0x{dir_mark:08x}/{_HIGH_MASK_HEX}",
            ]
        )

        if action == "direct":
            route_action_rules.append(
                [
                    "-A",
                    route_chain,
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    f"0x0000/{_LOW_MASK_HEX}",
                ]
            )
        elif action == "drop":
            route_action_rules.append(
                [
                    "-A",
                    route_chain,
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    f"0x{DROP_MARK:04x}/{_LOW_MASK_HEX}",
                ]
            )
        else:  # action == "table"
            table_id = str(route.get("table_id") or "").strip()
            table_obj = tables_by_id.get(table_id)
            routable_members: list[_ResolvedInterface] = []
            table_fwmarks: list[int] = []
            if table_obj is not None:
                raw_member_ids = table_obj.get("interface_ids")
                if isinstance(raw_member_ids, Sequence) and not isinstance(raw_member_ids, (str, bytes)):
                    seen_member_ids: set[str] = set()
                    seen_fwmarks: set[int] = set()
                    for member_id_raw in raw_member_ids:
                        member_id = str(member_id_raw).strip()
                        if not member_id or member_id in seen_member_ids:
                            continue
                        seen_member_ids.add(member_id)
                        iface_obj = iface_by_id.get(member_id)
                        if iface_obj is not None:
                            if iface_obj.fwmark not in seen_fwmarks:
                                seen_fwmarks.add(iface_obj.fwmark)
                                table_fwmarks.append(iface_obj.fwmark)
                            if iface_obj.is_routable:
                                routable_members.append(iface_obj)
            tunnel_fwmarks = tuple(table_fwmarks)

            if not routable_members:
                warnings.append(
                    f"Kill-Switch активен для маршрута '{route_name}' ({route_id}): "
                    f"в таблице '{table_id}' нет активных ONLINE интерфейсов"
                )
                route_action_rules.append(
                    [
                        "-A",
                        route_chain,
                        "-j",
                        "CONNMARK",
                        "--set-xmark",
                        f"0x{DROP_MARK:04x}/{_LOW_MASK_HEX}",
                    ]
                )
            elif len(routable_members) == 1:
                only_iface = routable_members[0]
                route_action_rules.append(
                    [
                        "-A",
                        route_chain,
                        "-j",
                        "CONNMARK",
                        "--set-xmark",
                        f"0x{only_iface.fwmark:04x}/{_LOW_MASK_HEX}",
                    ]
                )
            else:
                tbl_chain = table_chain_by_id.get(table_id)
                if tbl_chain is None:
                    tbl_chain = f"{IPTABLES_CHAIN_PREFIX}TBL_{len(table_chain_by_id)}"
                    table_chain_by_id[table_id] = tbl_chain
                    mangle_chains.append(tbl_chain)
                    member_count = len(routable_members)
                    for member_pos in range(member_count - 1):
                        member_iface = routable_members[member_pos]
                        table_chain_rules.append(
                            [
                                "-A",
                                tbl_chain,
                                "-m",
                                "statistic",
                                "--mode",
                                "nth",
                                "--every",
                                str(member_count - member_pos),
                                "--packet",
                                "0",
                                "-j",
                                "CONNMARK",
                                "--set-xmark",
                                f"0x{member_iface.fwmark:04x}/{_LOW_MASK_HEX}",
                            ]
                        )
                        table_chain_rules.append(
                            [
                                "-A",
                                tbl_chain,
                                "-m",
                                "connmark",
                                "!",
                                "--mark",
                                f"0x0/{_LOW_MASK_HEX}",
                                "-j",
                                "RETURN",
                            ]
                        )
                    last_iface = routable_members[-1]
                    table_chain_rules.append(
                        [
                            "-A",
                            tbl_chain,
                            "-j",
                            "CONNMARK",
                            "--set-xmark",
                            f"0x{last_iface.fwmark:04x}/{_LOW_MASK_HEX}",
                        ]
                    )
                route_action_rules.append(["-A", route_chain, "-j", tbl_chain])

        active_route_entries.append(
            (dir_mark, frozenset(client_ids), action == "table", tunnel_fwmarks)
        )

        # Wire route matching into MYNET_CLASSIFY (first match wins)
        if live_client_ips is None and not effective_ipset_ids:
            classify_rules.append(["-A", IPTABLES_CLASSIFY_CHAIN, "-j", route_chain])
            classify_rules.append(list(local_return_rule))
        elif live_client_ips is None and effective_ipset_ids:
            for sid in effective_ipset_ids:
                classify_rules.append(
                    [
                        "-A",
                        IPTABLES_CLASSIFY_CHAIN,
                        "-m",
                        "set",
                        "--match-set",
                        f"{IPSET_PREFIX}{sid}",
                        "dst",
                        "-j",
                        route_chain,
                    ]
                )
                classify_rules.append(list(local_return_rule))
        elif live_client_ips is not None and not effective_ipset_ids:
            for client_ip in live_client_ips:
                classify_rules.append(
                    ["-A", IPTABLES_CLASSIFY_CHAIN, "-s", client_ip, "-j", route_chain]
                )
            classify_rules.append(list(local_return_rule))
        else:
            assert live_client_ips is not None
            if len(live_client_ips) == 1:
                only_client = live_client_ips[0]
                for sid in effective_ipset_ids:
                    classify_rules.append(
                        [
                            "-A",
                            IPTABLES_CLASSIFY_CHAIN,
                            "-s",
                            only_client,
                            "-m",
                            "set",
                            "--match-set",
                            f"{IPSET_PREFIX}{sid}",
                            "dst",
                            "-j",
                            route_chain,
                        ]
                    )
                    classify_rules.append(list(local_return_rule))
            elif len(effective_ipset_ids) == 1:
                only_set = f"{IPSET_PREFIX}{effective_ipset_ids[0]}"
                for client_ip in live_client_ips:
                    classify_rules.append(
                        [
                            "-A",
                            IPTABLES_CLASSIFY_CHAIN,
                            "-s",
                            client_ip,
                            "-m",
                            "set",
                            "--match-set",
                            only_set,
                            "dst",
                            "-j",
                            route_chain,
                        ]
                    )
                classify_rules.append(list(local_return_rule))
            else:
                # Use intermediate MYNET_RM_<idx> chain to avoid N*K rule explosion
                rm_chain = f"{IPTABLES_CHAIN_PREFIX}RM_{idx}"
                mangle_chains.append(rm_chain)
                for sid in effective_ipset_ids:
                    route_match_helper_rules.append(
                        [
                            "-A",
                            rm_chain,
                            "-m",
                            "set",
                            "--match-set",
                            f"{IPSET_PREFIX}{sid}",
                            "dst",
                            "-j",
                            route_chain,
                        ]
                    )
                    route_match_helper_rules.append(
                        [
                            "-A",
                            rm_chain,
                            "-m",
                            "connmark",
                            "!",
                            "--mark",
                            f"0x0/{_HIGH_MASK_HEX}",
                            "-j",
                            "RETURN",
                        ]
                    )
                for client_ip in live_client_ips:
                    classify_rules.append(
                        ["-A", IPTABLES_CLASSIFY_CHAIN, "-s", client_ip, "-j", rm_chain]
                    )
                classify_rules.append(list(local_return_rule))

    # 4.4 Default fallback in MYNET_CLASSIFY -> direct (0x00020000)
    classify_rules.append(
        [
            "-A",
            IPTABLES_CLASSIFY_CHAIN,
            "-j",
            "CONNMARK",
            "--set-xmark",
            f"0x{DIR_DIRECT_MARK:08x}/{_FULL_MASK_HEX}",
        ]
    )

    # 4.4b MYNET_PREROUTING: classify NEW -> reclassify inactive drop routes -> restore low-16-bit fwmark ONLY on -i <amz_iface>
    mangle_rules.append(
        [
            "-A",
            IPTABLES_MANGLE_PREROUTING_CHAIN,
            "-i",
            amz_iface,
            "-m",
            "conntrack",
            "--ctstate",
            "NEW",
            "-j",
            IPTABLES_CLASSIFY_CHAIN,
        ]
    )
    reclassify_rules: list[list[str]] = []
    if inactive_drop_marks:
        mangle_chains.append(IPTABLES_RECLASSIFY_CHAIN)
        for dir_mark in inactive_drop_marks:
            mangle_rules.append(
                [
                    "-A",
                    IPTABLES_MANGLE_PREROUTING_CHAIN,
                    "-i",
                    amz_iface,
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{dir_mark:08x}/{_HIGH_MASK_HEX}",
                    "-j",
                    IPTABLES_RECLASSIFY_CHAIN,
                ]
            )
        reclassify_rules.extend(
            [
                [
                    "-A",
                    IPTABLES_RECLASSIFY_CHAIN,
                    "-j",
                    "CONNMARK",
                    "--set-xmark",
                    f"0x0/{_FULL_MASK_HEX}",
                ],
                [
                    "-A",
                    IPTABLES_RECLASSIFY_CHAIN,
                    "-j",
                    IPTABLES_CLASSIFY_CHAIN,
                ],
            ]
        )
    mangle_rules.append(
        [
            "-A",
            IPTABLES_MANGLE_PREROUTING_CHAIN,
            "-i",
            amz_iface,
            "-j",
            "CONNMARK",
            "--restore-mark",
            "--nfmask",
            _LOW_MASK_HEX,
            "--ctmask",
            _LOW_MASK_HEX,
        ]
    )

    # Append MYNET_RECLASSIFY (if present), MYNET_CLASSIFY, and helper chains rules
    mangle_rules.extend(reclassify_rules)
    mangle_rules.extend(classify_rules)
    mangle_rules.extend(table_chain_rules)
    mangle_rules.extend(route_action_rules)
    mangle_rules.extend(route_match_helper_rules)

    # 4.5 MYNET_STATS (two-level Client x Route tree with RX/TX split)
    mangle_chains.extend(
        [
            IPTABLES_STATS_OUT_CHAIN,
            IPTABLES_STATS_IN_CHAIN,
            IPTABLES_STATS_OTHER_OUT_CHAIN,
            IPTABLES_STATS_OTHER_IN_CHAIN,
        ]
    )
    for idx_val, _cid, _client_ip in indexed_active_clients:
        mangle_chains.append(f"{IPTABLES_STATS_CLIENT_OUT_PREFIX}{idx_val}")
        mangle_chains.append(f"{IPTABLES_STATS_CLIENT_IN_PREFIX}{idx_val}")

    # Root dispatch: `-i amz_iface` first so client-to-client awg0->awg0 traffic is counted once (OUT)
    mangle_rules.append(
        ["-A", IPTABLES_STATS_CHAIN, "-i", amz_iface, "-g", IPTABLES_STATS_OUT_CHAIN]
    )
    mangle_rules.append(
        ["-A", IPTABLES_STATS_CHAIN, "-o", amz_iface, "-g", IPTABLES_STATS_IN_CHAIN]
    )

    # Level 1: per-client dispatch in MYNET_SC_OUT (-s) and MYNET_SC_IN (-d) + OTHER fallback
    for idx_val, _cid, client_ip in indexed_active_clients:
        mangle_rules.append(
            [
                "-A",
                IPTABLES_STATS_OUT_CHAIN,
                "-s",
                client_ip,
                "-g",
                f"{IPTABLES_STATS_CLIENT_OUT_PREFIX}{idx_val}",
            ]
        )
    mangle_rules.append(
        ["-A", IPTABLES_STATS_OUT_CHAIN, "-g", IPTABLES_STATS_OTHER_OUT_CHAIN]
    )

    for idx_val, _cid, client_ip in indexed_active_clients:
        mangle_rules.append(
            [
                "-A",
                IPTABLES_STATS_IN_CHAIN,
                "-d",
                client_ip,
                "-g",
                f"{IPTABLES_STATS_CLIENT_IN_PREFIX}{idx_val}",
            ]
        )
    mangle_rules.append(
        ["-A", IPTABLES_STATS_IN_CHAIN, "-g", IPTABLES_STATS_OTHER_IN_CHAIN]
    )

    # Level 2: per-client route counters (applicable routes + direct + local), each ending in -j RETURN
    def _append_stats_counter_rules(
        chain_name: str,
        entries: Sequence[tuple[int, bool, tuple[int, ...]]],
    ) -> None:
        for mark, is_table_action, route_tunnel_fwmarks in entries:
            if is_table_action:
                for fwmark in route_tunnel_fwmarks:
                    mangle_rules.append(
                        [
                            "-A",
                            chain_name,
                            "-m",
                            "connmark",
                            "--mark",
                            f"0x{(mark | fwmark):08x}/{_FULL_MASK_HEX}",
                            "-j",
                            "RETURN",
                        ]
                    )
                mangle_rules.append(
                    [
                        "-A",
                        chain_name,
                        "-m",
                        "connmark",
                        "--mark",
                        f"0x{(mark | DROP_MARK):08x}/{_FULL_MASK_HEX}",
                        "-j",
                        "RETURN",
                    ]
                )
                mangle_rules.append(
                    [
                        "-A",
                        chain_name,
                        "-m",
                        "connmark",
                        "--mark",
                        f"0x{mark:08x}/{_HIGH_MASK_HEX}",
                        "-j",
                        "RETURN",
                    ]
                )
            else:
                mangle_rules.append(
                    [
                        "-A",
                        chain_name,
                        "-m",
                        "connmark",
                        "--mark",
                        f"0x{mark:08x}/{_HIGH_MASK_HEX}",
                        "-j",
                        "RETURN",
                    ]
                )

    for idx_val, cid, _client_ip in indexed_active_clients:
        applicable_entries: list[tuple[int, bool, tuple[int, ...]]] = [
            (mark, is_table_action, route_tunnel_fwmarks)
            for mark, route_cids, is_table_action, route_tunnel_fwmarks in active_route_entries
            if not route_cids or cid in route_cids
        ]
        applicable_entries.extend(
            ((DIR_DIRECT_MARK, False, ()), (DIR_LOCAL_MARK, False, ()))
        )
        for chain_name in (
            f"{IPTABLES_STATS_CLIENT_OUT_PREFIX}{idx_val}",
            f"{IPTABLES_STATS_CLIENT_IN_PREFIX}{idx_val}",
        ):
            _append_stats_counter_rules(chain_name, applicable_entries)

    other_entries: list[tuple[int, bool, tuple[int, ...]]] = [
        (mark, is_table_action, route_tunnel_fwmarks)
        for mark, route_cids, is_table_action, route_tunnel_fwmarks in active_route_entries
        if not route_cids
    ]
    other_entries.extend(
        ((DIR_DIRECT_MARK, False, ()), (DIR_LOCAL_MARK, False, ()))
    )
    for chain_name in (IPTABLES_STATS_OTHER_OUT_CHAIN, IPTABLES_STATS_OTHER_IN_CHAIN):
        _append_stats_counter_rules(chain_name, other_entries)

    # 4.5b Optional passive SNI / HTTP Host capture chain (MYNET_SNI)
    raw_traffic_log = settings.get("traffic_log")
    if isinstance(raw_traffic_log, Mapping):
        tlog_enabled = bool(raw_traffic_log.get("enabled", False))
        sni_enabled = bool(raw_traffic_log.get("sni_enabled", True))
    else:
        tlog_enabled = False
        sni_enabled = True

    sni_active = tlog_enabled and sni_enabled
    if sni_active:
        mangle_chains.append(IPTABLES_SNI_CHAIN)
        mangle_rules.extend(
            [
                [
                    "-A",
                    IPTABLES_SNI_CHAIN,
                    "-i",
                    amz_iface,
                    "-p",
                    "tcp",
                    "--dport",
                    "443",
                    "-m",
                    "connbytes",
                    "--connbytes",
                    "1:6",
                    "--connbytes-dir",
                    "original",
                    "--connbytes-mode",
                    "packets",
                    "-j",
                    "NFLOG",
                    "--nflog-group",
                    str(TRAFFIC_LOG_NFLOG_GROUP),
                    "--nflog-range",
                    "1600",
                ],
                [
                    "-A",
                    IPTABLES_SNI_CHAIN,
                    "-i",
                    amz_iface,
                    "-p",
                    "tcp",
                    "--dport",
                    "80",
                    "-m",
                    "connbytes",
                    "--connbytes",
                    "1:4",
                    "--connbytes-dir",
                    "original",
                    "--connbytes-mode",
                    "packets",
                    "-j",
                    "NFLOG",
                    "--nflog-group",
                    str(TRAFFIC_LOG_NFLOG_GROUP),
                    "--nflog-range",
                    "1024",
                ],
            ]
        )

    # 4.6 MYNET_MANGLE_FORWARD, MYNET_MANGLE_INPUT, MYNET_MANGLE_OUTPUT
    mangle_rules.append(["-A", IPTABLES_MANGLE_FORWARD_CHAIN, "-j", IPTABLES_STATS_CHAIN])
    if sni_active:
        mangle_rules.append(
            ["-A", IPTABLES_MANGLE_FORWARD_CHAIN, "-i", amz_iface, "-j", IPTABLES_SNI_CHAIN]
        )
    mangle_rules.extend(
        [
            [
                "-A",
                IPTABLES_MANGLE_FORWARD_CHAIN,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
            [
                "-A",
                IPTABLES_MANGLE_INPUT_CHAIN,
                "-m",
                "connmark",
                "--mark",
                f"{local_mark_hex}/{_HIGH_MASK_HEX}",
                "-j",
                IPTABLES_STATS_CHAIN,
            ],
            [
                "-A",
                IPTABLES_MANGLE_OUTPUT_CHAIN,
                "-m",
                "connmark",
                "--mark",
                f"{local_mark_hex}/{_HIGH_MASK_HEX}",
                "-j",
                IPTABLES_STATS_CHAIN,
            ],
        ]
    )

    # 4.7 Hook mangle custom chains at position 1 of built-in chains (always last!)
    mangle_rules.extend(
        [
            ["-I", "PREROUTING", "1", "-j", IPTABLES_MANGLE_PREROUTING_CHAIN],
            ["-I", "FORWARD", "1", "-j", IPTABLES_MANGLE_FORWARD_CHAIN],
            ["-I", "INPUT", "1", "-j", IPTABLES_MANGLE_INPUT_CHAIN],
            ["-I", "OUTPUT", "1", "-j", IPTABLES_MANGLE_OUTPUT_CHAIN],
        ]
    )

    # 5. Table `filter`
    filter_chains: list[str] = [IPTABLES_FILTER_FORWARD_CHAIN]
    filter_rules: list[list[str]] = []

    if docker_ip is not None:
        port_str = str(webui_port)
        filter_rules.extend(
            [
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "-i",
                    amz_iface,
                    "-d",
                    f"{docker_ip}/32",
                    "-p",
                    "tcp",
                    "--dport",
                    port_str,
                    "-j",
                    "ACCEPT",
                ],
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "-s",
                    f"{docker_ip}/32",
                    "-o",
                    amz_iface,
                    "-p",
                    "tcp",
                    "--sport",
                    port_str,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ],
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "!",
                    "-i",
                    amz_iface,
                    "-d",
                    f"{docker_ip}/32",
                    "-p",
                    "tcp",
                    "--dport",
                    port_str,
                    "-j",
                    "DROP",
                ],
            ]
        )

    # Local traffic exemption
    filter_rules.append(
        [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            f"{local_mark_hex}/{_HIGH_MASK_HEX}",
            "-j",
            "RETURN",
        ]
    )

    # Block all external traffic (new & established conntrack) for disabled live clients
    for client_ip in disabled_live_client_ips:
        filter_rules.append(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                amz_iface,
                "-s",
                client_ip,
                "-j",
                "DROP",
            ]
        )
        filter_rules.append(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-o",
                amz_iface,
                "-d",
                client_ip,
                "-j",
                "DROP",
            ]
        )

    # Reset established conntrack sessions of inactive (disabled/paused) table/direct routes
    for dir_mark in inactive_non_drop_marks:
        filter_rules.append(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-i",
                amz_iface,
                "-p",
                "tcp",
                "-m",
                "connmark",
                "--mark",
                f"0x{dir_mark:08x}/{_HIGH_MASK_HEX}",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]
        )
        filter_rules.append(
            [
                "-A",
                IPTABLES_FILTER_FORWARD_CHAIN,
                "-m",
                "connmark",
                "--mark",
                f"0x{dir_mark:08x}/{_HIGH_MASK_HEX}",
                "-j",
                "DROP",
            ]
        )

    # Drop/Kill-Switch + established-conntrack Kill-Switch for non-routable tunnels
    filter_rules.append(
        [
            "-A",
            IPTABLES_FILTER_FORWARD_CHAIN,
            "-m",
            "connmark",
            "--mark",
            f"0x{DROP_MARK:04x}/{_LOW_MASK_HEX}",
            "-j",
            "DROP",
        ]
    )
    for iface in resolved_ifaces:
        if not iface.is_routable:
            filter_rules.append(
                [
                    "-A",
                    IPTABLES_FILTER_FORWARD_CHAIN,
                    "-m",
                    "connmark",
                    "--mark",
                    f"0x{iface.fwmark:04x}/{_LOW_MASK_HEX}",
                    "-j",
                    "DROP",
                ]
            )

    filter_rules.append(["-I", "FORWARD", "1", "-j", IPTABLES_FILTER_FORWARD_CHAIN])

    # 6. Table `nat`
    nat_chains: list[str] = [
        IPTABLES_NAT_PREROUTING_CHAIN,
        IPTABLES_NAT_POSTROUTING_CHAIN,
    ]
    nat_rules: list[list[str]] = []

    if docker_ip is not None:
        port_str = str(webui_port)
        nat_rules.append(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                amz_iface,
                "-d",
                f"{amz_gateway}/32",
                "-p",
                "tcp",
                "--dport",
                port_str,
                "-j",
                "DNAT",
                "--to-destination",
                f"{docker_ip}:{port_str}",
            ]
        )
        nat_rules.append(
            [
                "-A",
                IPTABLES_NAT_POSTROUTING_CHAIN,
                "-d",
                f"{docker_ip}/32",
                "-p",
                "tcp",
                "--dport",
                port_str,
                "-j",
                "MASQUERADE",
            ]
        )

    dns_cfg = settings.get("dns")
    if isinstance(dns_cfg, Mapping) and dns_cfg.get("enabled") is True:
        listen_port = int(dns_cfg.get("listen_port") or DEFAULT_DNS_LISTEN_PORT)
        listen_port_str = str(listen_port)
        nat_rules.append(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                amz_iface,
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                listen_port_str,
            ]
        )
        nat_rules.append(
            [
                "-A",
                IPTABLES_NAT_PREROUTING_CHAIN,
                "-i",
                amz_iface,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "REDIRECT",
                "--to-ports",
                listen_port_str,
            ]
        )

    for iface in resolved_ifaces:
        if iface.is_up:
            nat_rules.append(
                [
                    "-A",
                    IPTABLES_NAT_POSTROUTING_CHAIN,
                    "-o",
                    iface.linux_iface,
                    "-j",
                    "MASQUERADE",
                ]
            )

    nat_rules.extend(
        [
            ["-I", "PREROUTING", "1", "-j", IPTABLES_NAT_PREROUTING_CHAIN],
            ["-I", "POSTROUTING", "1", "-j", IPTABLES_NAT_POSTROUTING_CHAIN],
        ]
    )

    interface_stats_map: dict[str, str] = {
        f"0x{iface.fwmark:04x}": iface.id for iface in resolved_ifaces if iface.id
    }

    return NetworkPlan(
        base_priority=base_priority,
        direction_marks=direction_marks,
        route_tables=route_tables,
        ip_rules=ip_rules,
        iptables_mangle=mangle_rules,
        iptables_filter=filter_rules,
        iptables_nat=nat_rules,
        custom_chains={
            "mangle": mangle_chains,
            "filter": filter_chains,
            "nat": nat_chains,
        },
        warnings=tuple(warnings),
        client_stats_map=client_stats_map,
        interface_stats_map=interface_stats_map,
    )


def _find_jump_target(tokens: Sequence[str]) -> str | None:
    for idx in range(len(tokens) - 1):
        if tokens[idx] in ("-j", "--jump"):
            return tokens[idx + 1]
    return None


def _is_tcp_reset_reject_rule(rule_args: Sequence[str]) -> bool:
    """Return True if iptables rule arguments specify `-j REJECT --reject-with tcp-reset`."""
    has_reject = False
    has_tcp_reset = False
    tokens = [str(arg) for arg in rule_args]
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-j", "--jump") and idx + 1 < len(tokens):
            if tokens[idx + 1] == "REJECT":
                has_reject = True
            idx += 2
            continue
        if tok == "--reject-with" and idx + 1 < len(tokens):
            if tokens[idx + 1] == "tcp-reset":
                has_tcp_reset = True
            idx += 2
            continue
        idx += 1
    return has_reject and has_tcp_reset


def _convert_reject_to_drop_rule(rule_args: Sequence[str]) -> list[str]:
    """Convert a `-j REJECT [--reject-with <val>]` iptables rule to `-j DROP`."""
    result: list[str] = []
    tokens = [str(arg) for arg in rule_args]
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-j", "--jump") and idx + 1 < len(tokens) and tokens[idx + 1] == "REJECT":
            result.extend([tok, "DROP"])
            idx += 2
            continue
        if tok == "--reject-with":
            idx += 2 if idx + 1 < len(tokens) else 1
            continue
        result.append(tok)
        idx += 1
    return result


class NetRulesExecutor:
    """Idempotent executor for MyNet `iptables`, `ip rule`, and `ip route` inside Amnezia container."""

    def __init__(self, docker: AmneziaDockerClient) -> None:
        self._docker: AmneziaDockerClient = docker

    @staticmethod
    def _iptables_cmd(table: str, args: Sequence[str]) -> list[str]:
        return [
            "iptables",
            "-w",
            str(IPTABLES_WAIT_SECONDS),
            "-t",
            table,
            *(str(arg) for arg in args),
        ]

    def snapshot_stats(
        self,
        container_name: str,
        direction_marks: Mapping[str, int],
        *,
        client_stats_map: Mapping[str, str] | None = None,
        interface_stats_map: Mapping[str, str] | None = None,
    ) -> StatsSnapshot:
        """Read all `mangle` counters in a single call without resetting them."""
        res = self._docker.exec_in_container(
            container_name,
            self._iptables_cmd("mangle", ["-L", "-vnx"]),
            check=False,
        )
        if res.returncode != 0:
            return StatsSnapshot()
        return parse_mynet_mangle_stats_output(
            res.stdout,
            direction_marks,
            client_stats_map=client_stats_map,
            interface_stats_map=interface_stats_map,
        )

    def list_ip_rules(
        self,
        container_name: str,
        *,
        managed_base_priority: int | None = None,
        amnezia_subnet: str | None = None,
    ) -> list[IpRuleEntry]:
        """List and classify current IPv4 policy routing rules inside the container."""
        res = self._docker.exec_in_container(
            container_name,
            ["ip", "-4", "rule", "show"],
            check=False,
        )
        if res.returncode != 0:
            return []
        return parse_ip_rule_list(
            res.stdout,
            managed_base_priority=managed_base_priority,
            amnezia_subnet=amnezia_subnet,
        )

    def cleanup_iptables(self, container_name: str) -> None:
        """Remove ONLY MyNet jumps from built-in chains and flush/delete `MYNET_*` chains."""
        for table in _IPTABLES_TABLES:
            res = self._docker.exec_in_container(
                container_name,
                self._iptables_cmd(table, ["-S"]),
                check=False,
            )
            if res.returncode != 0:
                continue

            mynet_chains: list[str] = []
            delete_jumps: list[list[str]] = []

            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    tokens = shlex.split(line)
                except ValueError:
                    tokens = line.split()
                if len(tokens) < 2:
                    continue

                if tokens[0] == "-N" and tokens[1].startswith(IPTABLES_CHAIN_PREFIX):
                    mynet_chains.append(tokens[1])
                elif tokens[0] == "-A" and tokens[1] in _BUILTIN_IPTABLES_CHAINS:
                    target = _find_jump_target(tokens[2:])
                    if target is not None and target.startswith(IPTABLES_CHAIN_PREFIX):
                        delete_jumps.append(["-D", *tokens[1:]])

            for del_args in delete_jumps:
                self._docker.exec_in_container(
                    container_name,
                    self._iptables_cmd(table, del_args),
                    check=False,
                )
            for chain in mynet_chains:
                self._docker.exec_in_container(
                    container_name,
                    self._iptables_cmd(table, ["-F", chain]),
                    check=False,
                )
            for chain in mynet_chains:
                self._docker.exec_in_container(
                    container_name,
                    self._iptables_cmd(table, ["-X", chain]),
                    check=False,
                )

    def cleanup_ip_rules_and_routes(
        self,
        container_name: str,
        *,
        managed_base_priority: int | None = None,
        amnezia_subnet: str | None = None,
    ) -> None:
        """Delete ONLY MyNet `ip rule` entries and flush MyNet routing tables (`100..199`)."""
        rules = self.list_ip_rules(
            container_name,
            managed_base_priority=managed_base_priority,
            amnezia_subnet=amnezia_subnet,
        )
        tables_to_flush: set[int] = set()

        for entry in rules:
            if not entry.is_mynet:
                continue
            for tbl_match in _IP_RULE_TABLE_RE.finditer(entry.raw_line):
                table_id = int(tbl_match.group(1))
                if ROUTE_TABLE_MIN <= table_id <= BLACKHOLE_ROUTE_TABLE:
                    tables_to_flush.add(table_id)
            self._docker.exec_in_container(
                container_name,
                ["ip", "-4", "rule", "del", "pref", str(entry.priority)],
                check=False,
            )

        route_all_res = self._docker.exec_in_container(
            container_name,
            ["ip", "-4", "route", "show", "table", "all"],
            check=False,
        )
        if route_all_res.returncode == 0:
            for tbl_match in _ROUTE_TABLE_TOKEN_RE.finditer(route_all_res.stdout):
                table_id = int(tbl_match.group(1))
                if ROUTE_TABLE_MIN <= table_id <= BLACKHOLE_ROUTE_TABLE:
                    tables_to_flush.add(table_id)

        for table_id in sorted(tables_to_flush):
            self._docker.exec_in_container(
                container_name,
                ["ip", "-4", "route", "flush", "table", str(table_id)],
                check=False,
            )

    def apply_plan(
        self,
        container_name: str,
        plan: NetworkPlan,
        *,
        previous_direction_marks: Mapping[str, int] | None = None,
        previous_client_stats_map: Mapping[str, str] | None = None,
        previous_interface_stats_map: Mapping[str, str] | None = None,
        previous_base_priority: int | None = None,
        amnezia_subnet: str | None = None,
        on_before_iptables_flush: Callable[[StatsSnapshot], None] | None = None,
    ) -> StatsSnapshot:
        """Snapshot stats, clean old MyNet objects, and idempotently apply `NetworkPlan`."""
        marks_for_snapshot = previous_direction_marks or plan.direction_marks
        clients_for_snapshot = previous_client_stats_map or plan.client_stats_map
        ifaces_for_snapshot = {
            **plan.interface_stats_map,
            **(previous_interface_stats_map or {}),
        }
        pre_flush_stats = self.snapshot_stats(
            container_name,
            marks_for_snapshot,
            client_stats_map=clients_for_snapshot,
            interface_stats_map=ifaces_for_snapshot,
        )

        if on_before_iptables_flush is not None:
            on_before_iptables_flush(pre_flush_stats)

        self.cleanup_iptables(container_name)
        cleanup_base_prio = (
            previous_base_priority if previous_base_priority is not None else plan.base_priority
        )
        self.cleanup_ip_rules_and_routes(
            container_name,
            managed_base_priority=cleanup_base_prio,
            amnezia_subnet=amnezia_subnet,
        )

        # Apply routing tables (100..199)
        for table_id in sorted(plan.route_tables):
            for route_args in plan.route_tables[table_id]:
                self._docker.exec_in_container(
                    container_name,
                    ["ip", "-4", "route", *route_args],
                    check=True,
                )

        # Apply policy routing rules
        for rule_args in plan.ip_rules:
            self._docker.exec_in_container(
                container_name,
                ["ip", "-4", "rule", *rule_args],
                check=True,
            )

        # Create custom chains and populate/hook iptables tables
        table_rules_map: dict[str, list[list[str]]] = {
            "mangle": plan.iptables_mangle,
            "filter": plan.iptables_filter,
            "nat": plan.iptables_nat,
        }
        reject_unavailable = False
        for table in _IPTABLES_TABLES:
            for chain in plan.custom_chains.get(table, ()):
                self._docker.exec_in_container(
                    container_name,
                    self._iptables_cmd(table, ["-N", chain]),
                    check=True,
                )
            for rule_args in table_rules_map[table]:
                if table == "filter" and _is_tcp_reset_reject_rule(rule_args):
                    if reject_unavailable:
                        fallback_args = _convert_reject_to_drop_rule(rule_args)
                        self._docker.exec_in_container(
                            container_name,
                            self._iptables_cmd(table, fallback_args),
                            check=True,
                        )
                        continue
                    res = self._docker.exec_in_container(
                        container_name,
                        self._iptables_cmd(table, rule_args),
                        check=False,
                    )
                    if res.returncode != 0:
                        reject_unavailable = True
                        logger.warning(
                            "Цель iptables REJECT (--reject-with tcp-reset) недоступна в ядре "
                            "(модуль xt_REJECT отсутствует или отключён, rc=%s, stderr=%r); "
                            "выполняется автофоллбэк на DROP для сброса conntrack-сессий",
                            res.returncode,
                            (res.stderr or "").strip(),
                        )
                        fallback_args = _convert_reject_to_drop_rule(rule_args)
                        self._docker.exec_in_container(
                            container_name,
                            self._iptables_cmd(table, fallback_args),
                            check=True,
                        )
                    continue

                self._docker.exec_in_container(
                    container_name,
                    self._iptables_cmd(table, rule_args),
                    check=True,
                )

        return pre_flush_stats
