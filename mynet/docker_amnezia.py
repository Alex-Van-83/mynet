"""Docker CLI client, Amnezia container auto-discovery, and non-destructive client sync."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import subprocess
import threading
import time
from typing import Any

from mynet.constants import (
    AMNEZIA_CONTAINER_CANDIDATES,
    AMNEZIA_CONTAINER_PREFIX,
    DEFAULT_AMNEZIA_CONFIG_DIR,
    DEFAULT_AMNEZIA_GATEWAY_IP,
    DEFAULT_AMNEZIA_INTERFACE,
    DEFAULT_AMNEZIA_SUBNET,
    INTERFACE_PREFIX,
    MyNetError,
)

__all__ = [
    "AmneziaDockerClient",
    "CommandResult",
    "CommandRunner",
    "default_command_runner",
    "make_client_id",
    "merge_clients",
    "parse_awg_dump_peers",
    "parse_clients_table",
    "parse_default_route",
    "parse_server_conf_peers",
]

_AMNEZIA_CONFIG_DIR_CANDIDATES: tuple[str, ...] = (
    "/opt/amnezia/awg2",
    "/opt/amnezia/awg",
)

_INET_ADDR_RE: re.Pattern[str] = re.compile(
    r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/(\d{1,2})|\s+peer\s+\d+\.\d+\.\d+\.\d+/(\d{1,2}))?"
)
_DNAT_TO_DEST_RE: re.Pattern[str] = re.compile(
    r"--to-destination\s+(\d+\.\d+\.\d+\.\d+)(?::\d+)?"
)


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured result of an external CLI command execution."""

    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[..., CommandResult]


def default_command_runner(
    cmd: Sequence[str],
    timeout: float = 15.0,
    *,
    input_text: str | None = None,
) -> CommandResult:
    """Execute a CLI command using subprocess.run without shell expansion."""
    cmd_list = [str(part) for part in cmd]
    try:
        completed = subprocess.run(
            cmd_list,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise MyNetError(
            f"Превышен таймаут ({timeout} с) при выполнении команды: {' '.join(cmd_list)}",
            code="DOCKER_COMMAND_TIMEOUT",
            http_status=500,
            details={"cmd": cmd_list, "timeout": timeout},
        ) from exc
    except OSError as exc:
        raise MyNetError(
            f"Не удалось запустить команду {cmd_list[0] if cmd_list else ''}: {exc}",
            code="DOCKER_CLI_UNAVAILABLE",
            http_status=500,
            details={"cmd": cmd_list, "error": str(exc)},
        ) from exc

    return CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )


def _extract_first_ipv4(value: Any) -> str | None:
    """Extract the first non-zero valid IPv4 host address (without mask) from raw input."""
    if value is None:
        return None
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            found = _extract_first_ipv4(item)
            if found is not None:
                return found
        return None
    if not isinstance(value, str):
        return None

    stripped = value.strip()
    if not stripped or stripped == "(none)":
        return None

    zero_addr = ipaddress.IPv4Address("0.0.0.0")
    for token in re.split(r"[\s,]+", stripped):
        if not token or token == "(none)":
            continue
        try:
            if "/" in token:
                addr = ipaddress.IPv4Interface(token).ip
            else:
                addr = ipaddress.IPv4Address(token)
        except ValueError:
            continue
        if addr != zero_addr:
            return str(addr)
    return None


def _parse_gateway_and_subnet(cidr_or_ip: str) -> tuple[str, str] | None:
    """Parse IPv4 address/CIDR into (gateway_ip, subnet_cidr), expanding /32 to /24."""
    token = cidr_or_ip.strip()
    if not token:
        return None
    try:
        iface = ipaddress.IPv4Interface(token)
    except ValueError:
        return None

    if iface.ip == ipaddress.IPv4Address("0.0.0.0"):
        return None

    gateway_ip = str(iface.ip)
    if "/" not in token or iface.network.prefixlen == 32:
        subnet = str(ipaddress.IPv4Interface(f"{gateway_ip}/24").network)
    else:
        subnet = str(iface.network)
    return gateway_ip, subnet


def _parse_ip_addr_output(raw_output: str) -> tuple[str, str] | None:
    """Parse `ip -4 -o addr show dev <iface>` output into (gateway_ip, subnet)."""
    for line in raw_output.splitlines():
        match = _INET_ADDR_RE.search(line)
        if not match:
            continue
        ip_str = match.group(1)
        prefix = match.group(2) or match.group(3)
        candidate = f"{ip_str}/{prefix}" if prefix else ip_str
        parsed = _parse_gateway_and_subnet(candidate)
        if parsed is not None:
            return parsed
    return None


def _parse_server_conf_interface_address(raw_conf: str) -> tuple[str, str] | None:
    """Extract IPv4 (gateway_ip, subnet) from `Address = ...` in `[Interface]`."""
    section = ""
    for raw_line in raw_conf.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section not in ("", "interface") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip().lower() != "address":
            continue
        for token in val.split(","):
            parsed = _parse_gateway_and_subnet(token)
            if parsed is not None:
                return parsed
    return None


def _is_container_running(inspect_obj: Mapping[str, Any]) -> bool:
    """Check whether a `docker inspect` object represents a running container."""
    state = inspect_obj.get("State")
    if not isinstance(state, Mapping):
        return True
    if "Running" in state:
        return bool(state.get("Running"))
    status = state.get("Status")
    if isinstance(status, str):
        return status.strip().lower() == "running"
    return True


def _select_primary_network(
    inspect_obj: Mapping[str, Any],
) -> tuple[str | None, str | None, str | None]:
    """Select primary Docker network (network_name, ipv4, gateway) from inspect payload."""
    net_settings = inspect_obj.get("NetworkSettings")
    if not isinstance(net_settings, Mapping):
        return None, None, None

    networks = net_settings.get("Networks")
    if isinstance(networks, Mapping) and networks:
        candidates: list[tuple[tuple[int, int, int, int], str, str | None, str | None]] = []
        for idx, (net_name_raw, net_info_raw) in enumerate(networks.items()):
            net_name = str(net_name_raw).strip()
            if not net_name:
                continue
            net_info = net_info_raw if isinstance(net_info_raw, Mapping) else {}
            ip_addr = _extract_first_ipv4(net_info.get("IPAddress"))
            gateway = _extract_first_ipv4(net_info.get("Gateway"))
            rank = (
                0 if ip_addr is not None else 1,
                0 if net_name.startswith("amnezia") else 1,
                0 if net_name not in ("bridge", "host", "none") else 1,
                idx,
            )
            candidates.append((rank, net_name, ip_addr, gateway))

        if candidates:
            candidates.sort(key=lambda item: item[0])
            _, best_name, best_ip, best_gw = candidates[0]
            return best_name, best_ip, best_gw

    legacy_ip = _extract_first_ipv4(net_settings.get("IPAddress"))
    legacy_gw = _extract_first_ipv4(net_settings.get("Gateway"))
    if legacy_ip is not None:
        return "bridge", legacy_ip, legacy_gw
    return None, None, None


def parse_clients_table(raw_json: str) -> dict[str, dict[str, Any]]:
    """Parse Amnezia `clientsTable` JSON into `public_key -> {"name": str, "ip": str | None}`."""
    if not raw_json or not raw_json.strip():
        return {}

    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return {}

    if not isinstance(payload, list):
        return {}

    result: dict[str, dict[str, Any]] = {}
    ip_keys = ("ip", "clientIp", "ipAddress", "address", "allowedIps", "AllowedIPs")

    for entry in payload:
        if not isinstance(entry, Mapping):
            continue
        client_id = entry.get("clientId")
        if not isinstance(client_id, str) or not client_id.strip():
            continue
        public_key = client_id.strip()

        raw_user_data = entry.get("userData")
        user_data: Mapping[str, Any]
        if isinstance(raw_user_data, Mapping):
            user_data = raw_user_data
        elif isinstance(raw_user_data, str) and raw_user_data.strip():
            try:
                decoded_ud = json.loads(raw_user_data)
                user_data = decoded_ud if isinstance(decoded_ud, Mapping) else {}
            except json.JSONDecodeError:
                user_data = {}
        else:
            user_data = {}

        raw_name = user_data.get("clientName")
        if not isinstance(raw_name, str) or not raw_name.strip():
            fallback_name = entry.get("clientName")
            raw_name = fallback_name if isinstance(fallback_name, str) else ""
        client_name = raw_name.strip()

        client_ip: str | None = None
        for key in ip_keys:
            if key in user_data:
                client_ip = _extract_first_ipv4(user_data.get(key))
                if client_ip is not None:
                    break
        if client_ip is None:
            for key in ip_keys:
                if key in entry:
                    client_ip = _extract_first_ipv4(entry.get(key))
                    if client_ip is not None:
                        break

        result[public_key] = {
            "name": client_name,
            "ip": client_ip,
        }

    return result


def parse_server_conf_peers(raw_conf: str) -> dict[str, str]:
    """Parse `[Peer]` sections of server `.conf` into `public_key -> client_ipv4`."""
    if not raw_conf or not raw_conf.strip():
        return {}

    peers: dict[str, str] = {}
    in_peer = False
    current_pubkey: str | None = None
    current_allowed: list[str] = []

    def _flush_peer() -> None:
        if in_peer and current_pubkey:
            ipv4 = _extract_first_ipv4(current_allowed)
            if ipv4 is not None:
                peers[current_pubkey] = ipv4

    for raw_line in raw_conf.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            _flush_peer()
            section_name = line[1:-1].strip().lower()
            in_peer = section_name == "peer"
            current_pubkey = None
            current_allowed = []
            continue

        if not in_peer or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key_lower = key.strip().lower()
        val_clean = value.strip()
        if key_lower == "publickey" and val_clean:
            current_pubkey = val_clean
        elif key_lower == "allowedips" and val_clean:
            current_allowed.append(val_clean)

    _flush_peer()
    return peers


def _safe_non_negative_int(raw: str) -> int:
    """Convert numeric string to non-negative integer, returning 0 on invalid values."""
    try:
        parsed = int(raw.strip())
    except ValueError:
        return 0
    return parsed if parsed >= 0 else 0


def parse_awg_dump_peers(raw_dump: str) -> dict[str, dict[str, Any]]:
    """Parse `awg show <iface> dump` output (4-col header + 8-col peer rows)."""
    if not raw_dump or not raw_dump.strip():
        return {}

    peers: dict[str, dict[str, Any]] = {}
    for raw_line in raw_dump.splitlines():
        line = raw_line.strip("\r\n")
        if not line.strip():
            continue
        cols = line.split("\t")
        # First line of `awg show <iface> dump` is the 4-column interface summary;
        # peer lines always have 8 tab-separated columns.
        if len(cols) != 8:
            continue

        public_key = cols[0].strip()
        if not public_key:
            continue

        endpoint_raw = cols[2].strip()
        allowed_ips_raw = cols[3].strip()
        latest_handshake = _safe_non_negative_int(cols[4])
        rx_bytes = _safe_non_negative_int(cols[5])
        tx_bytes = _safe_non_negative_int(cols[6])
        keepalive_raw = cols[7].strip()
        keepalive = (
            0
            if keepalive_raw.lower() in ("off", "(none)", "")
            else _safe_non_negative_int(keepalive_raw)
        )

        peers[public_key] = {
            "ip": _extract_first_ipv4(allowed_ips_raw),
            "endpoint": None if endpoint_raw in ("(none)", "") else endpoint_raw,
            "allowed_ips": allowed_ips_raw,
            "latest_handshake": latest_handshake,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "persistent_keepalive": keepalive,
        }

    return peers


def parse_default_route(raw_output: str) -> tuple[str, str] | None:
    """Parse `ip -4 route show default` output into `(gateway_ip, dev)`."""
    if not raw_output or not raw_output.strip():
        return None

    zero_addr = ipaddress.IPv4Address("0.0.0.0")
    for raw_line in raw_output.splitlines():
        tokens = raw_line.strip().split()
        if len(tokens) < 5 or tokens[0] not in ("default", "0.0.0.0/0"):
            continue

        via_token: str | None = None
        dev_token: str | None = None
        idx = 1
        while idx < len(tokens) - 1:
            key = tokens[idx]
            if key == "via" and via_token is None:
                via_token = tokens[idx + 1]
                idx += 2
            elif key == "dev" and dev_token is None:
                dev_token = tokens[idx + 1]
                idx += 2
            else:
                idx += 1

        if not via_token or not dev_token:
            continue
        if dev_token.startswith(INTERFACE_PREFIX):
            continue

        try:
            gateway_addr = ipaddress.IPv4Address(via_token)
        except ValueError:
            continue
        if gateway_addr == zero_addr:
            continue

        return str(gateway_addr), dev_token

    return None


def make_client_id(public_key: str) -> str:
    """Build deterministic MyNet client ID from AmneziaWG public key."""
    digest = hashlib.sha256(public_key.encode("utf-8")).hexdigest()[:12]
    return f"cli_{digest}"


def merge_clients(
    existing_clients: Sequence[Mapping[str, Any]],
    active_peers: Sequence[Mapping[str, str]],
) -> list[dict[str, Any]]:
    """Non-destructively merge active Amnezia peers with existing `settings.json` clients."""
    active_by_key: dict[str, dict[str, str]] = {}
    for peer in active_peers:
        pub_key = str(peer.get("public_key") or "").strip()
        if not pub_key:
            continue
        ip_str = str(peer.get("ip") or "").strip()
        name_str = str(peer.get("name") or "").strip()
        active_by_key[pub_key] = {
            "public_key": pub_key,
            "name": name_str,
            "ip": ip_str,
        }

    used_ids: set[str] = set()
    for existing in existing_clients:
        raw_id = existing.get("id")
        if isinstance(raw_id, str) and raw_id.strip():
            used_ids.add(raw_id.strip())

    def _allocate_unique_id(pub_key: str) -> str:
        base_id = make_client_id(pub_key)
        if base_id not in used_ids:
            used_ids.add(base_id)
            return base_id
        suffix = 2
        while f"{base_id}_{suffix}" in used_ids:
            suffix += 1
        allocated = f"{base_id}_{suffix}"
        used_ids.add(allocated)
        return allocated

    merged: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for existing in existing_clients:
        pub_key = str(existing.get("public_key") or "").strip()
        if not pub_key or pub_key in seen_keys:
            continue
        seen_keys.add(pub_key)

        raw_id = existing.get("id")
        if isinstance(raw_id, str) and raw_id.strip():
            client_id = raw_id.strip()
        else:
            client_id = _allocate_unique_id(pub_key)

        raw_enabled = existing.get("enabled")
        enabled_val = raw_enabled if isinstance(raw_enabled, bool) else True
        raw_admin = existing.get("is_admin")
        is_admin_val = raw_admin if isinstance(raw_admin, bool) else False

        if pub_key in active_by_key:
            peer_data = active_by_key[pub_key]
            ip_val = peer_data["ip"] or str(existing.get("ip") or "").strip()
            name_val = (
                peer_data["name"]
                or str(existing.get("name") or "").strip()
                or (f"Клиент {ip_val}" if ip_val else "Клиент")
            )
            merged.append(
                {
                    "id": client_id,
                    "public_key": pub_key,
                    "name": name_val,
                    "ip": ip_val,
                    "present_in_amnezia": True,
                    "enabled": enabled_val,
                    "is_admin": is_admin_val,
                }
            )
        else:
            merged.append(
                {
                    "id": client_id,
                    "public_key": pub_key,
                    "name": str(existing.get("name") or "").strip(),
                    "ip": str(existing.get("ip") or "").strip(),
                    "present_in_amnezia": False,
                    "enabled": enabled_val,
                    "is_admin": is_admin_val,
                }
            )

    for pub_key, peer_data in active_by_key.items():
        if pub_key in seen_keys:
            continue
        seen_keys.add(pub_key)
        client_id = _allocate_unique_id(pub_key)
        ip_val = peer_data["ip"]
        name_val = peer_data["name"] or (f"Клиент {ip_val}" if ip_val else "Клиент")
        merged.append(
            {
                "id": client_id,
                "public_key": pub_key,
                "name": name_val,
                "ip": ip_val,
                "present_in_amnezia": True,
                "enabled": True,
                "is_admin": False,
            }
        )

    return merged


class AmneziaDockerClient:
    """Docker CLI wrapper for AmneziaWG container discovery, network attachment, and client sync."""

    def __init__(self, runner: CommandRunner = default_command_runner) -> None:
        self._runner: CommandRunner = runner

    @property
    def runner(self) -> CommandRunner:
        """Return the injected command runner."""
        return self._runner

    def exec_in_container(
        self,
        container: str,
        args: Sequence[str],
        *,
        timeout: float = 15.0,
        check: bool = True,
        stdin: str | None = None,
    ) -> CommandResult:
        """Execute a command inside a running Docker container via `docker exec`."""
        if stdin is None:
            cmd = ["docker", "exec", container, *(str(arg) for arg in args)]
            result = self._runner(cmd, timeout)
        else:
            cmd = ["docker", "exec", "-i", container, *(str(arg) for arg in args)]
            result = self._runner(cmd, timeout, input_text=stdin)
        if check and result.returncode != 0:
            stderr_msg = result.stderr.strip() or result.stdout.strip()
            detail_suffix = f": {stderr_msg}" if stderr_msg else f" (код {result.returncode})"
            raise MyNetError(
                f"Ошибка выполнения команды в контейнере {container}{detail_suffix}",
                code="DOCKER_EXEC_FAILED",
                http_status=500,
                details={
                    "container": container,
                    "args": [str(arg) for arg in args],
                    "returncode": result.returncode,
                    "stderr": result.stderr.strip(),
                },
            )
        return result

    def ensure_ipset_installed(self, container: str) -> bool:
        """Ensure `ipset` is installed inside `container`, installing via `apk` if missing."""
        probe = self.exec_in_container(
            container,
            ["sh", "-c", "command -v ipset >/dev/null 2>&1"],
            check=False,
        )
        if probe.returncode == 0:
            return False

        self.exec_in_container(
            container,
            ["apk", "add", "--no-cache", "ipset"],
            timeout=60.0,
            check=True,
        )
        return True

    def ensure_dnsmasq_installed(self, container_name: str) -> bool:
        """Ensure `dnsmasq` is installed inside `container_name`, installing via `apk` if missing."""
        probe = self.exec_in_container(
            container_name,
            ["sh", "-c", "command -v dnsmasq >/dev/null 2>&1"],
            check=False,
        )
        if probe.returncode == 0:
            return False

        install_res = self.exec_in_container(
            container_name,
            ["apk", "add", "--no-cache", "dnsmasq"],
            timeout=60.0,
            check=False,
        )
        if install_res.returncode != 0:
            stderr_msg = install_res.stderr.strip() or install_res.stdout.strip()
            detail_suffix = (
                f": {stderr_msg}"
                if stderr_msg
                else f" (код {install_res.returncode})"
            )
            raise MyNetError(
                f"Не удалось установить dnsmasq в контейнере {container_name}{detail_suffix}",
                code="DNSMASQ_INSTALL_FAILED",
                http_status=500,
                details={
                    "container": container_name,
                    "returncode": install_res.returncode,
                    "stderr": install_res.stderr.strip(),
                },
            )
        return True

    def ensure_conntrack_installed(self, container_name: str) -> bool:
        """Ensure `conntrack` is installed inside `container_name`, installing via `apk` if missing."""
        probe = self.exec_in_container(
            container_name,
            ["sh", "-c", "command -v conntrack >/dev/null 2>&1"],
            check=False,
        )
        if probe.returncode == 0:
            return False

        install_res = self.exec_in_container(
            container_name,
            ["apk", "add", "--no-cache", "conntrack-tools"],
            timeout=60.0,
            check=False,
        )
        if install_res.returncode != 0:
            stderr_msg = install_res.stderr.strip() or install_res.stdout.strip()
            detail_suffix = (
                f": {stderr_msg}"
                if stderr_msg
                else f" (код {install_res.returncode})"
            )
            raise MyNetError(
                f"Не удалось установить conntrack-tools в контейнере {container_name}{detail_suffix}",
                code="CONNTRACK_INSTALL_FAILED",
                http_status=500,
                details={
                    "container": container_name,
                    "returncode": install_res.returncode,
                    "stderr": install_res.stderr.strip(),
                },
            )
        return True

    def ensure_tcpdump_installed(self, container_name: str) -> bool:
        """Ensure `tcpdump` is installed inside `container_name`, installing via `apk` if missing."""
        probe = self.exec_in_container(
            container_name,
            ["sh", "-c", "command -v tcpdump >/dev/null 2>&1"],
            check=False,
        )
        if probe.returncode == 0:
            return False

        install_res = self.exec_in_container(
            container_name,
            ["apk", "add", "--no-cache", "tcpdump"],
            timeout=60.0,
            check=False,
        )
        if install_res.returncode != 0:
            stderr_msg = install_res.stderr.strip() or install_res.stdout.strip()
            detail_suffix = (
                f": {stderr_msg}"
                if stderr_msg
                else f" (код {install_res.returncode})"
            )
            raise MyNetError(
                f"Не удалось установить tcpdump в контейнере {container_name}{detail_suffix}",
                code="TCPDUMP_INSTALL_FAILED",
                http_status=500,
                details={
                    "container": container_name,
                    "returncode": install_res.returncode,
                    "stderr": install_res.stderr.strip(),
                },
            )
        return True

    def get_default_gateway(self, container: str) -> tuple[str, str] | None:
        """Return `(gateway_ip, dev)` for the container's default IPv4 route, if available."""
        res = self.exec_in_container(
            container,
            ["ip", "-4", "route", "show", "default"],
            check=False,
        )
        if res.returncode != 0:
            return None
        return parse_default_route(res.stdout)

    def find_amnezia_container(self) -> str:
        """Find the active AmneziaWG container (`amnezia-awg2`, `amnezia-awg`, or `amnezia-awg*`)."""
        result = self._runner(["docker", "ps", "--format", "{{.Names}}"], 15.0)
        if result.returncode != 0:
            stderr_msg = result.stderr.strip() or "docker ps завершился с ошибкой"
            raise MyNetError(
                f"Не удалось получить список запущенных Docker-контейнеров: {stderr_msg}",
                code="DOCKER_PS_FAILED",
                http_status=503,
                details={"returncode": result.returncode, "stderr": result.stderr.strip()},
            )

        running_names = [
            line.strip().strip('"').strip("'")
            for line in result.stdout.splitlines()
            if line.strip()
        ]
        running_set = set(running_names)

        for candidate in AMNEZIA_CONTAINER_CANDIDATES:
            if candidate in running_set:
                return candidate

        for name in running_names:
            if name.startswith(AMNEZIA_CONTAINER_PREFIX):
                return name

        raise MyNetError(
            "Активный контейнер Amnezia (amnezia-awg / amnezia-awg2) не обнаружен",
            code="AMNEZIA_CONTAINER_NOT_FOUND",
            http_status=503,
        )

    def _inspect_container(
        self,
        container_name: str,
        *,
        timeout: float = 15.0,
        required: bool = False,
    ) -> dict[str, Any] | None:
        """Inspect a Docker container and return its parsed JSON dictionary if available."""
        res = self._runner(["docker", "inspect", container_name], timeout)
        if res.returncode != 0:
            if required:
                raise MyNetError(
                    f"Не удалось проинспектировать Docker-контейнер {container_name}: {res.stderr.strip()}",
                    code="DOCKER_INSPECT_FAILED",
                    http_status=500,
                    details={
                        "container": container_name,
                        "returncode": res.returncode,
                        "stderr": res.stderr.strip(),
                    },
                )
            return None

        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            if required:
                raise MyNetError(
                    f"Некорректный JSON от docker inspect {container_name}",
                    code="DOCKER_INSPECT_FAILED",
                    http_status=500,
                    details={"container": container_name},
                ) from exc
            return None

        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return parsed[0]
        if isinstance(parsed, dict):
            return parsed

        if required:
            raise MyNetError(
                f"Пустой ответ docker inspect для контейнера {container_name}",
                code="DOCKER_INSPECT_FAILED",
                http_status=500,
                details={"container": container_name},
            )
        return None

    def ensure_shared_network(
        self,
        amnezia_container: str,
        self_container: str = "mynet",
    ) -> dict[str, str | None]:
        """Ensure `self_container` is attached to `amnezia_container`'s Docker network."""
        amnezia_info = self._inspect_container(amnezia_container, required=True)
        assert amnezia_info is not None
        network_name, amnezia_docker_ip, docker_gateway = _select_primary_network(amnezia_info)

        self_info = self._inspect_container(self_container, required=False)
        if (
            self_info is None
            or not _is_container_running(self_info)
            or not network_name
            or network_name in ("host", "none")
        ):
            return {
                "network_name": network_name,
                "amnezia_docker_ip": amnezia_docker_ip,
                "docker_gateway": docker_gateway,
                "mynet_docker_ip": None,
            }

        self_nets = ((self_info.get("NetworkSettings") or {}).get("Networks")) or {}
        if isinstance(self_nets, Mapping) and network_name in self_nets:
            net_entry = self_nets.get(network_name)
            existing_ip = _extract_first_ipv4(
                net_entry.get("IPAddress") if isinstance(net_entry, Mapping) else None
            )
            if existing_ip is not None:
                return {
                    "network_name": network_name,
                    "amnezia_docker_ip": amnezia_docker_ip,
                    "docker_gateway": docker_gateway,
                    "mynet_docker_ip": existing_ip,
                }

        connect_res = self._runner(
            ["docker", "network", "connect", network_name, self_container],
            15.0,
        )
        if connect_res.returncode != 0 and "already exists" not in connect_res.stderr.lower():
            raise MyNetError(
                f"Не удалось подключить контейнер {self_container} к сети {network_name}: "
                f"{connect_res.stderr.strip()}",
                code="DOCKER_NETWORK_CONNECT_FAILED",
                http_status=500,
                details={
                    "network_name": network_name,
                    "container": self_container,
                    "returncode": connect_res.returncode,
                    "stderr": connect_res.stderr.strip(),
                },
            )

        refreshed_info = self._inspect_container(self_container, required=False)
        mynet_docker_ip: str | None = None
        if refreshed_info is not None:
            refreshed_nets = ((refreshed_info.get("NetworkSettings") or {}).get("Networks")) or {}
            if isinstance(refreshed_nets, Mapping) and network_name in refreshed_nets:
                ref_entry = refreshed_nets.get(network_name)
                mynet_docker_ip = _extract_first_ipv4(
                    ref_entry.get("IPAddress") if isinstance(ref_entry, Mapping) else None
                )

        return {
            "network_name": network_name,
            "amnezia_docker_ip": amnezia_docker_ip,
            "docker_gateway": docker_gateway,
            "mynet_docker_ip": mynet_docker_ip,
        }

    def _discover_config_dir(self, container_name: str) -> tuple[str, set[str]]:
        """Detect AmneziaWG configuration directory inside container (`/opt/amnezia/awg2` or `/opt/amnezia/awg`)."""
        existing_dirs: list[tuple[str, set[str]]] = []
        for candidate in _AMNEZIA_CONFIG_DIR_CANDIDATES:
            res = self.exec_in_container(container_name, ["ls", "-1", candidate], check=False)
            if res.returncode == 0:
                files = {line.strip() for line in res.stdout.splitlines() if line.strip()}
                existing_dirs.append((candidate, files))

        for candidate, files in existing_dirs:
            if "clientsTable" in files or any(name.endswith(".conf") for name in files):
                return candidate, files

        if existing_dirs:
            return existing_dirs[0]

        return DEFAULT_AMNEZIA_CONFIG_DIR, set()

    def _discover_interface(
        self,
        container_name: str,
        config_dir: str,
        config_files: set[str],
    ) -> str:
        """Detect Amnezia's local VPN interface (`awg0`/`wg0`), strictly ignoring `mynet*` interfaces."""
        for binary in ("awg", "wg"):
            res = self.exec_in_container(
                container_name,
                [binary, "show", "interfaces"],
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                local_ifaces = [
                    token.strip()
                    for token in res.stdout.split()
                    if token.strip() and not token.strip().startswith(INTERFACE_PREFIX)
                ]
                if local_ifaces:
                    if "awg0" in local_ifaces:
                        return "awg0"
                    if "wg0" in local_ifaces:
                        return "wg0"
                    return local_ifaces[0]

        for candidate_iface in ("awg0", "wg0"):
            conf_name = f"{candidate_iface}.conf"
            if conf_name in config_files:
                return candidate_iface
            if not config_files:
                test_res = self.exec_in_container(
                    container_name,
                    ["test", "-f", f"{config_dir}/{conf_name}"],
                    check=False,
                )
                if test_res.returncode == 0:
                    return candidate_iface

        return DEFAULT_AMNEZIA_INTERFACE

    def _discover_gateway_and_subnet(
        self,
        container_name: str,
        interface: str,
        config_dir: str,
    ) -> tuple[str, str]:
        """Detect VPN gateway IPv4 and client subnet CIDR from live interface or server `.conf`."""
        addr_res = self.exec_in_container(
            container_name,
            ["ip", "-4", "-o", "addr", "show", "dev", interface],
            check=False,
        )
        if addr_res.returncode == 0 and addr_res.stdout.strip():
            parsed = _parse_ip_addr_output(addr_res.stdout)
            if parsed is not None:
                return parsed

        conf_res = self.exec_in_container(
            container_name,
            ["cat", f"{config_dir}/{interface}.conf"],
            check=False,
        )
        if conf_res.returncode == 0 and conf_res.stdout.strip():
            parsed = _parse_server_conf_interface_address(conf_res.stdout)
            if parsed is not None:
                return parsed

        return DEFAULT_AMNEZIA_GATEWAY_IP, DEFAULT_AMNEZIA_SUBNET

    def probe_live_gateway_and_subnet(
        self,
        container_name: str,
        interface: str | None = None,
    ) -> tuple[str, str, str] | None:
        """Probe live local VPN interface (`awg0`/`wg0`) IPv4 without falling back to defaults."""
        checked: set[str] = set()

        def _try_candidate(candidate: str) -> tuple[str, str, str] | None:
            name = candidate.strip()
            if not name or name.startswith(INTERFACE_PREFIX) or name in checked:
                return None
            checked.add(name)
            addr_res = self.exec_in_container(
                container_name,
                ["ip", "-4", "-o", "addr", "show", "dev", name],
                check=False,
            )
            if addr_res.returncode == 0 and addr_res.stdout.strip():
                parsed = _parse_ip_addr_output(addr_res.stdout)
                if parsed is not None:
                    return name, parsed[0], parsed[1]
            return None

        if isinstance(interface, str) and interface.strip():
            found = _try_candidate(interface)
            if found is not None:
                return found

        for binary in ("awg", "wg"):
            res = self.exec_in_container(
                container_name,
                [binary, "show", "interfaces"],
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                continue
            local_ifaces = [
                token.strip()
                for token in res.stdout.split()
                if token.strip() and not token.strip().startswith(INTERFACE_PREFIX)
            ]
            prioritized: list[str] = []
            for preferred in ("awg0", "wg0"):
                if preferred in local_ifaces:
                    prioritized.append(preferred)
            for iface_name in local_ifaces:
                if iface_name not in prioritized:
                    prioritized.append(iface_name)
            for candidate in prioritized:
                found = _try_candidate(candidate)
                if found is not None:
                    return found

        for candidate in ("awg0", "wg0"):
            found = _try_candidate(candidate)
            if found is not None:
                return found

        return None

    def wait_for_amnezia_interface(
        self,
        container_name: str,
        *,
        interface: str | None = None,
        timeout: float = 45.0,
        poll_interval: float = 2.0,
        stop_event: threading.Event | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> tuple[str, str, str] | None:
        """Wait until a live Amnezia local interface with IPv4 appears or timeout expires."""
        if timeout < 0:
            raise ValueError("timeout must be >= 0")
        if timeout > 0 and poll_interval <= 0:
            raise ValueError("poll_interval must be > 0")

        clock = monotonic_fn or time.monotonic
        deadline = clock() + timeout
        sleeper = sleep_fn or time.sleep

        while True:
            if stop_event is not None and stop_event.is_set():
                return None

            found = self.probe_live_gateway_and_subnet(container_name, interface=interface)
            if found is not None:
                return found

            if timeout == 0:
                return None

            remaining = deadline - clock()
            if remaining <= 0:
                return None

            delay = min(poll_interval, remaining)
            if stop_event is not None:
                if stop_event.wait(timeout=delay):
                    return None
            else:
                sleeper(delay)

    def _discover_dns_ip(self, container_name: str, gateway_ip: str) -> str:
        """Detect internal DNS IPv4 (`amnezia-dns` container, NAT port-53 DNAT target, or `gateway_ip`)."""
        dns_info = self._inspect_container("amnezia-dns", required=False)
        if dns_info is not None and _is_container_running(dns_info):
            _, dns_container_ip, _ = _select_primary_network(dns_info)
            if dns_container_ip is not None:
                return dns_container_ip

        nat_res = self.exec_in_container(
            container_name,
            ["iptables", "-t", "nat", "-S", "PREROUTING"],
            check=False,
        )
        if nat_res.returncode == 0 and nat_res.stdout.strip():
            for line in nat_res.stdout.splitlines():
                if not re.search(r"--dport\s+53\b", line):
                    continue
                if not re.search(r"-j\s+DNAT\b", line):
                    continue
                dest_match = _DNAT_TO_DEST_RE.search(line)
                if dest_match:
                    dnat_ip = _extract_first_ipv4(dest_match.group(1))
                    if dnat_ip is not None:
                        return dnat_ip

        return gateway_ip

    def discover_amnezia_params(self, container_name: str | None = None) -> dict[str, Any]:
        """Auto-discover active Amnezia container configuration matching the `amnezia` schema."""
        resolved_container = (
            container_name.strip()
            if isinstance(container_name, str) and container_name.strip()
            else self.find_amnezia_container()
        )
        config_dir, config_files = self._discover_config_dir(resolved_container)
        interface = self._discover_interface(resolved_container, config_dir, config_files)
        gateway_ip, subnet = self._discover_gateway_and_subnet(
            resolved_container,
            interface,
            config_dir,
        )
        dns_ip = self._discover_dns_ip(resolved_container, gateway_ip)
        last_sync_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        return {
            "container_name": resolved_container,
            "interface": interface,
            "gateway_ip": gateway_ip,
            "subnet": subnet,
            "dns_ip": dns_ip,
            "config_dir": config_dir,
            "last_sync_at": last_sync_at,
        }

    def read_active_clients(self, amnezia_params: Mapping[str, Any]) -> list[dict[str, str]]:
        """Read active VPN clients from `clientsTable`, `<interface>.conf`, and `awg show dump`."""
        raw_container = amnezia_params.get("container_name")
        container_name = (
            raw_container.strip()
            if isinstance(raw_container, str) and raw_container.strip()
            else self.find_amnezia_container()
        )
        config_dir = (
            str(amnezia_params.get("config_dir") or DEFAULT_AMNEZIA_CONFIG_DIR).strip().rstrip("/")
            or DEFAULT_AMNEZIA_CONFIG_DIR
        )
        interface = (
            str(amnezia_params.get("interface") or DEFAULT_AMNEZIA_INTERFACE).strip()
            or DEFAULT_AMNEZIA_INTERFACE
        )

        table_res = self.exec_in_container(
            container_name,
            ["cat", f"{config_dir}/clientsTable"],
            check=False,
        )
        clients_table = (
            parse_clients_table(table_res.stdout) if table_res.returncode == 0 else {}
        )

        conf_res = self.exec_in_container(
            container_name,
            ["cat", f"{config_dir}/{interface}.conf"],
            check=False,
        )
        conf_peers = (
            parse_server_conf_peers(conf_res.stdout) if conf_res.returncode == 0 else {}
        )

        dump_res = self.exec_in_container(
            container_name,
            ["awg", "show", interface, "dump"],
            check=False,
        )
        if dump_res.returncode != 0:
            dump_res = self.exec_in_container(
                container_name,
                ["wg", "show", interface, "dump"],
                check=False,
            )
        dump_peers = (
            parse_awg_dump_peers(dump_res.stdout) if dump_res.returncode == 0 else {}
        )

        ordered_keys: list[str] = []
        seen_keys: set[str] = set()
        for source_keys in (conf_peers.keys(), dump_peers.keys(), clients_table.keys()):
            for pub_key in source_keys:
                if pub_key not in seen_keys:
                    seen_keys.add(pub_key)
                    ordered_keys.append(pub_key)

        active_clients: list[dict[str, str]] = []
        for pub_key in ordered_keys:
            ip_addr = (
                conf_peers.get(pub_key)
                or (dump_peers.get(pub_key) or {}).get("ip")
                or (clients_table.get(pub_key) or {}).get("ip")
            )
            if not isinstance(ip_addr, str) or not ip_addr.strip():
                continue
            ip_clean = ip_addr.strip()
            table_name = str((clients_table.get(pub_key) or {}).get("name") or "").strip()
            display_name = table_name if table_name else f"Клиент {ip_clean}"
            active_clients.append(
                {
                    "public_key": pub_key,
                    "name": display_name,
                    "ip": ip_clean,
                }
            )

        return active_clients

    def sync_with_amnezia(
        self,
        existing_clients: Sequence[Mapping[str, Any]] = (),
        *,
        container_name: str | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Discover Amnezia parameters, read active peers, and merge them with `existing_clients`."""
        amnezia_params = self.discover_amnezia_params(container_name=container_name)
        active_clients = self.read_active_clients(amnezia_params)
        merged_clients = merge_clients(existing_clients, active_clients)
        return amnezia_params, merged_clients
