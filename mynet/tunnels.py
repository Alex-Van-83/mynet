"""Upstream AmneziaWG tunnel lifecycle manager inside the Amnezia container."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import ipaddress
import re
import socket
import time
from typing import Any

from mynet.awg_config import render_awg_conf, validate_container_compatibility
from mynet.constants import (
    BadRequestError,
    DEFAULT_AWG_MTU,
    INTERFACE_PREFIX,
    MAX_INTERFACES,
    MyNetError,
    SUGGESTED_ALT_SUBNET,
)
from mynet.docker_amnezia import AmneziaDockerClient

__all__ = [
    "EndpointResolver",
    "TunnelManager",
    "TunnelReconcileResult",
    "check_tunnel_apply_safety",
    "default_endpoint_resolver",
    "parse_interface_index",
]

EndpointResolver = Callable[[str], str]

_MIN_MTU: int = 576
_MAX_MTU: int = 9000

_MYNET_IFACE_RE: re.Pattern[str] = re.compile(
    rf"\A{re.escape(INTERFACE_PREFIX)}(0|[1-9][0-9]*)\Z"
)
_IP_LINK_LINE_RE: re.Pattern[str] = re.compile(r"^\s*\d+:\s+([^:@\s]+)(?:@[^:\s]+)?:\s")

# POSIX sh script executed inside the Amnezia container to terminate only the
# `amneziawg-go` process whose argv contains an exact match for `<linux_iface>`.
_KILL_AMNEZIAWG_GO_SCRIPT: str = (
    'iface="$1"\n'
    'pids=""\n'
    'for f in /proc/[0-9]*/cmdline; do\n'
    '    [ -r "$f" ] || continue\n'
    '    pid="${f#/proc/}"\n'
    '    pid="${pid%/cmdline}"\n'
    '    [ "$pid" = "$$" ] && continue\n'
    "    if ( tr '\\0' '\\n' < \"$f\" 2>/dev/null; printf '\\n' ) | {\n"
    "        is_awg=0\n"
    "        is_iface=0\n"
    "        while IFS= read -r arg; do\n"
    '            case "$arg" in\n'
    "                amneziawg-go|*/amneziawg-go) is_awg=1 ;;\n"
    "            esac\n"
    '            [ "$arg" = "$iface" ] && is_iface=1\n'
    "        done\n"
    '        [ "$is_awg" -eq 1 ] && [ "$is_iface" -eq 1 ]\n'
    "    }; then\n"
    '        pids="$pids $pid"\n'
    "    fi\n"
    "done\n"
    'if [ -n "$pids" ]; then\n'
    "    kill -TERM $pids 2>/dev/null || true\n"
    "    sleep 0.2 2>/dev/null || sleep 1\n"
    '    still=""\n'
    "    for pid in $pids; do\n"
    '        if kill -0 "$pid" 2>/dev/null; then\n'
    '            still="$still $pid"\n'
    "        fi\n"
    "    done\n"
    '    if [ -n "$still" ]; then\n'
    "        kill -KILL $still 2>/dev/null || true\n"
    "    fi\n"
    "fi\n"
)

_LIST_MYNET_SOCKETS_SCRIPT: str = (
    "for p in /var/run/amneziawg/mynet*.sock /var/run/wireguard/mynet*.sock; do\n"
    '    if [ -e "$p" ] || [ -S "$p" ]; then\n'
    "        printf '%s\\n' \"$p\"\n"
    "    fi\n"
    "done\n"
)


def _is_ipv6_literal(host: str) -> bool:
    """Return True if `host` is an IPv6 literal (with optional brackets or zone index)."""
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1].strip()
    candidate = candidate.split("%", 1)[0]
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def default_endpoint_resolver(host: str) -> str:
    """Resolve an upstream endpoint host strictly to a canonical IPv4 address string."""
    if not isinstance(host, str) or not host.strip():
        raise MyNetError(
            "Пустой хост в поле Endpoint.",
            code="ENDPOINT_RESOLVE_FAILED",
            http_status=400,
        )

    clean_host = host.strip()

    try:
        return str(ipaddress.IPv4Address(clean_host))
    except (ipaddress.AddressValueError, ValueError):
        pass

    if _is_ipv6_literal(clean_host):
        raise MyNetError(
            f"IPv6-адрес '{clean_host}' в поле Endpoint не поддерживается; "
            "используйте IPv4-адрес или доменное имя с A-записью.",
            code="IPV6_ENDPOINT_UNSUPPORTED",
            http_status=400,
            details={"endpoint_host": clean_host},
        )

    try:
        addr_infos = socket.getaddrinfo(
            clean_host,
            None,
            socket.AF_INET,
            socket.SOCK_DGRAM,
        )
    except OSError as exc:
        raise MyNetError(
            f"Не удалось разрешить доменное имя Endpoint '{clean_host}' в IPv4: {exc}",
            code="ENDPOINT_RESOLVE_FAILED",
            http_status=500,
            details={"endpoint_host": clean_host, "error": str(exc)},
        ) from exc

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0])
        try:
            return str(ipaddress.IPv4Address(raw_ip))
        except (ipaddress.AddressValueError, ValueError):
            continue

    raise MyNetError(
        f"Для доменного имени Endpoint '{clean_host}' не найдено ни одной IPv4 (A) записи.",
        code="ENDPOINT_RESOLVE_FAILED",
        http_status=500,
        details={"endpoint_host": clean_host},
    )


def parse_interface_index(linux_iface: str) -> int:
    """Validate `mynet<N>` interface name and return its numeric index `0 <= N < MAX_INTERFACES`."""
    if not isinstance(linux_iface, str):
        raise ValueError(f"Имя интерфейса должно быть строкой, получено: {type(linux_iface).__name__}")

    match = _MYNET_IFACE_RE.fullmatch(linux_iface)
    if match is None:
        raise ValueError(
            f"Недопустимое имя upstream-интерфейса MyNet: {linux_iface!r} "
            f"(ожидается '{INTERFACE_PREFIX}0'..'{INTERFACE_PREFIX}{MAX_INTERFACES - 1}')."
        )

    idx = int(match.group(1))
    if not (0 <= idx < MAX_INTERFACES):
        raise ValueError(
            f"Индекс интерфейса {linux_iface!r} ({idx}) вне допустимого диапазона "
            f"0..{MAX_INTERFACES - 1}."
        )
    return idx


def check_tunnel_apply_safety(
    iface_cfg: Mapping[str, Any],
    amnezia: Mapping[str, Any],
) -> str | None:
    """Run defensive apply-time checks for AWG2 compatibility, subnet overlap, and iface name."""
    if not isinstance(iface_cfg, Mapping):
        return "Конфигурация интерфейса должна быть словарём."

    raw_linux_iface = iface_cfg.get("linux_iface")
    try:
        parse_interface_index(raw_linux_iface)  # type: ignore[arg-type]
    except ValueError as exc:
        return str(exc)

    config = iface_cfg.get("config")
    if not isinstance(config, Mapping):
        return f"У интерфейса '{raw_linux_iface}' отсутствует корректная секция config."

    protocol = iface_cfg.get("protocol", "awg1")
    awg_params = config.get("awg_params")
    if awg_params is None:
        awg_params = {}
    if not isinstance(awg_params, Mapping):
        return f"У интерфейса '{raw_linux_iface}' поле config.awg_params должно быть словарём."

    amnezia_map = amnezia if isinstance(amnezia, Mapping) else {}
    raw_container_name = amnezia_map.get("container_name")
    container_name = str(raw_container_name).strip() if raw_container_name else None

    try:
        validate_container_compatibility(str(protocol), awg_params, container_name)
    except BadRequestError as exc:
        return exc.message

    raw_address = config.get("address")
    if not isinstance(raw_address, str) or not raw_address.strip():
        return f"У интерфейса '{raw_linux_iface}' отсутствует обязательный IPv4-адрес config.address."

    try:
        iface_addr = ipaddress.IPv4Interface(raw_address.strip())
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        return (
            f"У интерфейса '{raw_linux_iface}' указан некорректный IPv4-адрес "
            f"config.address: '{raw_address}'."
        )

    raw_subnet = amnezia_map.get("subnet")
    if isinstance(raw_subnet, str) and raw_subnet.strip():
        try:
            local_subnet = ipaddress.IPv4Network(raw_subnet.strip(), strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            local_subnet = None

        if local_subnet is not None and (
            iface_addr.ip in local_subnet or iface_addr.network.overlaps(local_subnet)
        ):
            return (
                f"Адрес upstream-туннеля '{iface_addr}' пересекается с локальной VPN-подсетью "
                f"amnezia.subnet ('{local_subnet}'). Смените VPN-подсеть на одном из серверов "
                f"в настройках приложения Amnezia (например, на {SUGGESTED_ALT_SUBNET})."
            )

    return None


@dataclass(frozen=True, slots=True)
class TunnelReconcileResult:
    """Result of reconciling upstream AmneziaWG tunnels inside the Amnezia container."""

    active_ifaces: tuple[str, ...]
    skipped_interfaces: dict[str, str]
    endpoint_ips: dict[str, str]
    removed_ifaces: tuple[str, ...]
    warnings: tuple[str, ...]


def _parse_mtu_value(raw_mtu: Any) -> int:
    """Parse and validate tunnel MTU, defaulting to DEFAULT_AWG_MTU when omitted."""
    if raw_mtu is None or (isinstance(raw_mtu, str) and not raw_mtu.strip()):
        return DEFAULT_AWG_MTU
    if isinstance(raw_mtu, bool):
        raise BadRequestError("Некорректное значение MTU.", code="INVALID_AWG_CONFIG")
    try:
        mtu = int(raw_mtu)
    except (TypeError, ValueError) as exc:
        raise BadRequestError(
            f"Некорректное значение MTU: {raw_mtu!r}.",
            code="INVALID_AWG_CONFIG",
        ) from exc
    if not (_MIN_MTU <= mtu <= _MAX_MTU):
        raise BadRequestError(
            f"Значение MTU должно быть в диапазоне {_MIN_MTU}..{_MAX_MTU}.",
            code="INVALID_AWG_CONFIG",
        )
    return mtu


def _normalize_gateway(default_gateway: tuple[str, str]) -> tuple[str, str]:
    """Validate `(gw_ip, gw_dev)` pair for endpoint `/32` routing."""
    gw_ip_raw, gw_dev_raw = default_gateway
    try:
        gw_ip = str(ipaddress.IPv4Address(str(gw_ip_raw).strip()))
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise MyNetError(
            f"Некорректный IPv4-адрес шлюза по умолчанию: {gw_ip_raw!r}.",
            code="INVALID_DEFAULT_GATEWAY",
            http_status=500,
        ) from exc

    gw_dev = str(gw_dev_raw).strip()
    if not gw_dev or any(ch.isspace() for ch in gw_dev):
        raise MyNetError(
            f"Некорректное имя сетевого интерфейса шлюза по умолчанию: {gw_dev_raw!r}.",
            code="INVALID_DEFAULT_GATEWAY",
            http_status=500,
        )
    return gw_ip, gw_dev


class TunnelManager:
    """Manages upstream `mynetN` AmneziaWG interfaces inside the Amnezia container."""

    def __init__(
        self,
        docker: AmneziaDockerClient,
        *,
        resolver: EndpointResolver = default_endpoint_resolver,
        sleep_fn: Callable[[float], None] = time.sleep,
        iface_wait_attempts: int = 25,
        iface_wait_interval: float = 0.2,
    ) -> None:
        self._docker: AmneziaDockerClient = docker
        self._resolver: EndpointResolver = resolver
        self._sleep_fn: Callable[[float], None] = sleep_fn
        self._iface_wait_attempts: int = max(1, int(iface_wait_attempts))
        self._iface_wait_interval: float = max(0.0, float(iface_wait_interval))

    def list_existing_mynet_interfaces(self, container_name: str) -> list[str]:
        """List existing `mynetN` network interfaces in `container_name`, sorted by index."""
        res = self._docker.exec_in_container(
            container_name,
            ["ip", "-o", "link", "show"],
            check=False,
        )
        if res.returncode != 0:
            return []

        found: dict[int, str] = {}
        for line in res.stdout.splitlines():
            match = _IP_LINK_LINE_RE.match(line)
            if match is None:
                continue
            iface_name = match.group(1)
            try:
                idx = parse_interface_index(iface_name)
            except ValueError:
                continue
            found[idx] = iface_name

        return [found[idx] for idx in sorted(found)]

    def bring_up_interface(
        self,
        container_name: str,
        iface_cfg: Mapping[str, Any],
        *,
        default_gateway: tuple[str, str] | None = None,
    ) -> str:
        """Create or idempotently update an upstream `mynetN` interface and return resolved endpoint IPv4."""
        linux_iface = iface_cfg.get("linux_iface")
        parse_interface_index(linux_iface)  # type: ignore[arg-type]
        assert isinstance(linux_iface, str)

        config = iface_cfg.get("config")
        if not isinstance(config, Mapping):
            raise BadRequestError(
                f"У интерфейса {linux_iface} отсутствует секция config.",
                code="INVALID_AWG_CONFIG",
            )

        raw_endpoint_host = config.get("endpoint_host")
        if not isinstance(raw_endpoint_host, str) or not raw_endpoint_host.strip():
            raise BadRequestError(
                f"У интерфейса {linux_iface} отсутствует обязательное поле endpoint_host.",
                code="INVALID_AWG_CONFIG",
            )

        resolved_raw = self._resolver(raw_endpoint_host.strip())
        try:
            endpoint_ip = str(ipaddress.IPv4Address(str(resolved_raw).strip()))
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise MyNetError(
                f"Резолвер вернул некорректный IPv4-адрес для '{raw_endpoint_host}': {resolved_raw!r}",
                code="ENDPOINT_RESOLVE_FAILED",
                http_status=500,
                details={"endpoint_host": raw_endpoint_host, "resolved": resolved_raw},
            ) from exc

        raw_address = config.get("address")
        if not isinstance(raw_address, str) or not raw_address.strip():
            raise BadRequestError(
                f"У интерфейса {linux_iface} отсутствует обязательный IPv4-адрес config.address.",
                code="INVALID_AWG_CONFIG",
            )
        try:
            address_cidr = str(ipaddress.IPv4Interface(raw_address.strip()))
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
            raise BadRequestError(
                f"Некорректный IPv4-адрес config.address для {linux_iface}: '{raw_address}'.",
                code="INVALID_AWG_CONFIG",
            ) from exc

        mtu = _parse_mtu_value(config.get("mtu"))

        # Render and validate low-level awg setconf configuration before mutating container state
        conf_text = render_awg_conf(config, resolved_endpoint_ip=endpoint_ip)

        # 3. Anti-loop /32 route to upstream endpoint via Amnezia container's default gateway
        if default_gateway is not None:
            gw_ip, gw_dev = _normalize_gateway(default_gateway)
            self._docker.exec_in_container(
                container_name,
                [
                    "ip",
                    "route",
                    "replace",
                    f"{endpoint_ip}/32",
                    "via",
                    gw_ip,
                    "dev",
                    gw_dev,
                ],
                check=True,
            )

        # 4. Check existing link; create via kernel module or fall back to amneziawg-go
        probe = self._docker.exec_in_container(
            container_name,
            ["ip", "link", "show", "dev", linux_iface],
            check=False,
        )
        if probe.returncode != 0:
            add_res = self._docker.exec_in_container(
                container_name,
                ["ip", "link", "add", "dev", linux_iface, "type", "amneziawg"],
                check=False,
            )
            if add_res.returncode != 0:
                self._docker.exec_in_container(
                    container_name,
                    ["amneziawg-go", linux_iface],
                    timeout=15.0,
                    check=True,
                )
                appeared = False
                for attempt in range(self._iface_wait_attempts):
                    wait_probe = self._docker.exec_in_container(
                        container_name,
                        ["ip", "link", "show", "dev", linux_iface],
                        check=False,
                    )
                    if wait_probe.returncode == 0:
                        appeared = True
                        break
                    if attempt + 1 < self._iface_wait_attempts:
                        self._sleep_fn(self._iface_wait_interval)

                if not appeared:
                    raise MyNetError(
                        f"Интерфейс {linux_iface} не появился после запуска amneziawg-go.",
                        code="TUNNEL_INTERFACE_TIMEOUT",
                        http_status=500,
                        details={
                            "linux_iface": linux_iface,
                            "attempts": self._iface_wait_attempts,
                        },
                    )

        # 6. Securely write temporary config (mode 0600 via umask 077), apply, and always delete
        tmp_path = f"/tmp/mynet_{linux_iface}.conf"
        try:
            self._docker.exec_in_container(
                container_name,
                ["sh", "-c", 'umask 077 && cat > "$1"', "--", tmp_path],
                stdin=conf_text,
                check=True,
            )
            self._docker.exec_in_container(
                container_name,
                ["awg", "setconf", linux_iface, tmp_path],
                check=True,
            )
        finally:
            self._docker.exec_in_container(
                container_name,
                ["rm", "-f", tmp_path],
                check=False,
            )

        # 7. Configure IPv4 address, MTU, and bring link up
        self._docker.exec_in_container(
            container_name,
            ["ip", "addr", "flush", "dev", linux_iface],
            check=False,
        )
        self._docker.exec_in_container(
            container_name,
            ["ip", "addr", "add", address_cidr, "dev", linux_iface],
            check=True,
        )
        self._docker.exec_in_container(
            container_name,
            ["ip", "link", "set", "dev", linux_iface, "mtu", str(mtu), "up"],
            check=True,
        )

        # 8. Mandatory loose reverse-path filter (rp_filter=2) for asymmetric cascade routing
        self._docker.exec_in_container(
            container_name,
            ["sysctl", "-w", f"net.ipv4.conf.{linux_iface}.rp_filter=2"],
            check=True,
        )

        return endpoint_ip

    def teardown_interface(self, container_name: str, linux_iface: str) -> None:
        """Safely stop and remove a single `mynetN` interface, its `amneziawg-go` process, and sockets."""
        parse_interface_index(linux_iface)

        self._docker.exec_in_container(
            container_name,
            ["ip", "link", "set", "dev", linux_iface, "down"],
            check=False,
        )
        self._docker.exec_in_container(
            container_name,
            ["ip", "link", "delete", "dev", linux_iface],
            check=False,
        )
        self._docker.exec_in_container(
            container_name,
            ["sh", "-c", _KILL_AMNEZIAWG_GO_SCRIPT, "--", linux_iface],
            check=False,
        )
        self._docker.exec_in_container(
            container_name,
            [
                "rm",
                "-f",
                f"/var/run/amneziawg/{linux_iface}.sock",
                f"/var/run/wireguard/{linux_iface}.sock",
            ],
            check=False,
        )

    def remove_endpoint_routes(
        self,
        container_name: str,
        endpoint_ips: Sequence[str],
        *,
        default_gateway: tuple[str, str] | None = None,
    ) -> list[str]:
        """Remove `/32` anti-loop routes for valid IPv4 addresses in `endpoint_ips`."""
        gw_pair: tuple[str, str] | None = (
            _normalize_gateway(default_gateway) if default_gateway is not None else None
        )

        processed: list[str] = []
        seen: set[str] = set()
        for raw_ip in endpoint_ips:
            if not isinstance(raw_ip, str) or not raw_ip.strip():
                continue
            try:
                ip_str = str(ipaddress.IPv4Address(raw_ip.strip()))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if ip_str in seen:
                continue
            seen.add(ip_str)

            cmd = ["ip", "route", "del", f"{ip_str}/32"]
            if gw_pair is not None:
                cmd.extend(["via", gw_pair[0], "dev", gw_pair[1]])
            self._docker.exec_in_container(container_name, cmd, check=False)
            processed.append(ip_str)

        return processed

    def reconcile(
        self,
        container_name: str,
        interfaces: Sequence[Mapping[str, Any]],
        amnezia: Mapping[str, Any],
        *,
        default_gateway: tuple[str, str] | None = None,
        previous_endpoint_ips: Sequence[str] = (),
    ) -> TunnelReconcileResult:
        """Idempotently reconcile desired upstream interfaces against container runtime state."""
        existing_ifaces = self.list_existing_mynet_interfaces(container_name)
        existing_set: set[str] = set(existing_ifaces)

        configured_linux_ifaces: set[str] = set()
        for iface in interfaces:
            if not isinstance(iface, Mapping):
                continue
            raw_linux_iface = iface.get("linux_iface")
            try:
                parse_interface_index(raw_linux_iface)  # type: ignore[arg-type]
            except ValueError:
                continue
            assert isinstance(raw_linux_iface, str)
            configured_linux_ifaces.add(raw_linux_iface)

        removed_set: set[str] = set()
        active_ifaces: list[str] = []
        skipped_interfaces: dict[str, str] = {}
        endpoint_ips: dict[str, str] = {}
        warnings: list[str] = []

        # 1. Teardown orphan mynet* interfaces no longer present in `interfaces`
        for orphan_iface in existing_ifaces:
            if orphan_iface not in configured_linux_ifaces:
                self.teardown_interface(container_name, orphan_iface)
                removed_set.add(orphan_iface)
                existing_set.discard(orphan_iface)

        # 2. Teardown disabled interfaces (`enabled: false`)
        for iface in interfaces:
            if not isinstance(iface, Mapping):
                continue
            if bool(iface.get("enabled", True)):
                continue
            raw_linux_iface = iface.get("linux_iface")
            try:
                parse_interface_index(raw_linux_iface)  # type: ignore[arg-type]
            except ValueError:
                continue
            assert isinstance(raw_linux_iface, str)
            self.teardown_interface(container_name, raw_linux_iface)
            removed_set.add(raw_linux_iface)
            existing_set.discard(raw_linux_iface)

        # 3. Process enabled interfaces (`enabled: true`)
        active_ip_owners: dict[str, list[str]] = {}
        for idx_pos, iface in enumerate(interfaces):
            if not isinstance(iface, Mapping):
                continue
            if not bool(iface.get("enabled", True)):
                continue

            raw_id = iface.get("id")
            raw_linux_iface = iface.get("linux_iface")
            iface_id = (
                str(raw_id).strip()
                if isinstance(raw_id, str) and raw_id.strip()
                else (
                    str(raw_linux_iface).strip()
                    if isinstance(raw_linux_iface, str) and raw_linux_iface.strip()
                    else f"interface_{idx_pos}"
                )
            )

            valid_linux_iface: str | None = None
            try:
                parse_interface_index(raw_linux_iface)  # type: ignore[arg-type]
                assert isinstance(raw_linux_iface, str)
                valid_linux_iface = raw_linux_iface
            except ValueError:
                valid_linux_iface = None

            safety_error = check_tunnel_apply_safety(iface, amnezia)
            if safety_error is not None:
                skipped_interfaces[iface_id] = safety_error
                if valid_linux_iface is not None and valid_linux_iface in existing_set:
                    self.teardown_interface(container_name, valid_linux_iface)
                    removed_set.add(valid_linux_iface)
                    existing_set.discard(valid_linux_iface)
                continue

            assert valid_linux_iface is not None
            was_existing = valid_linux_iface in existing_set
            try:
                resolved_ip = self.bring_up_interface(
                    container_name,
                    iface,
                    default_gateway=default_gateway,
                )
            except (MyNetError, ValueError) as exc:
                err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
                skipped_interfaces[iface_id] = err_msg
                err_code = exc.code if isinstance(exc, MyNetError) else ""
                if not was_existing and err_code not in (
                    "ENDPOINT_RESOLVE_FAILED",
                    "IPV6_ENDPOINT_UNSUPPORTED",
                ):
                    try:
                        self.teardown_interface(container_name, valid_linux_iface)
                    except MyNetError as cleanup_exc:
                        warnings.append(
                            f"Не удалось очистить полусозданный интерфейс "
                            f"{valid_linux_iface}: {cleanup_exc.message}"
                        )
                continue

            active_ifaces.append(valid_linux_iface)
            endpoint_ips[iface_id] = resolved_ip
            existing_set.add(valid_linux_iface)

            raw_address = (iface.get("config") or {}).get("address")
            if isinstance(raw_address, str) and raw_address.strip():
                try:
                    ip_key = str(ipaddress.IPv4Interface(raw_address.strip()).ip)
                    active_ip_owners.setdefault(ip_key, []).append(valid_linux_iface)
                except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                    pass

        for shared_ip, owner_ifaces in active_ip_owners.items():
            if len(owner_ifaces) > 1:
                warnings.append(
                    f"Внутренний IPv4-адрес {shared_ip} совпадает у нескольких upstream-туннелей "
                    f"({', '.join(owner_ifaces)}). Изоляция поддерживается через fwmark и ip rule oif."
                )

        if active_ifaces and default_gateway is None:
            warnings.append(
                "Не передан шлюз по умолчанию контейнера Amnezia: антипетлевые маршруты /32 "
                "до Endpoint не установлены."
            )

        # 4. Remove stale endpoint /32 routes
        active_endpoint_set = set(endpoint_ips.values())
        stale_endpoints: list[str] = []
        seen_prev: set[str] = set()
        for raw_prev in previous_endpoint_ips:
            if not isinstance(raw_prev, str) or not raw_prev.strip():
                continue
            try:
                canonical = str(ipaddress.IPv4Address(raw_prev.strip()))
            except (ipaddress.AddressValueError, ValueError):
                continue
            if canonical in seen_prev or canonical in active_endpoint_set:
                continue
            seen_prev.add(canonical)
            stale_endpoints.append(canonical)

        if stale_endpoints:
            self.remove_endpoint_routes(
                container_name,
                stale_endpoints,
                default_gateway=default_gateway,
            )

        sorted_removed = tuple(sorted(removed_set, key=parse_interface_index))
        return TunnelReconcileResult(
            active_ifaces=tuple(active_ifaces),
            skipped_interfaces=skipped_interfaces,
            endpoint_ips=endpoint_ips,
            removed_ifaces=sorted_removed,
            warnings=tuple(warnings),
        )

    def teardown_all(
        self,
        container_name: str,
        *,
        endpoint_ips: Sequence[str] = (),
        default_gateway: tuple[str, str] | None = None,
    ) -> list[str]:
        """Stop and remove all `mynet*` interfaces and sockets without touching `awg0`/`wg0`."""
        discovered: dict[int, str] = {}

        for iface_name in self.list_existing_mynet_interfaces(container_name):
            discovered[parse_interface_index(iface_name)] = iface_name

        sock_res = self._docker.exec_in_container(
            container_name,
            ["sh", "-c", _LIST_MYNET_SOCKETS_SCRIPT],
            check=False,
        )
        if sock_res.returncode == 0:
            for raw_line in sock_res.stdout.splitlines():
                sock_path = raw_line.strip()
                if not sock_path:
                    continue
                basename = sock_path.rsplit("/", 1)[-1]
                if not basename.endswith(".sock"):
                    continue
                candidate = basename[: -len(".sock")]
                try:
                    idx = parse_interface_index(candidate)
                except ValueError:
                    continue
                discovered[idx] = candidate

        removed: list[str] = [discovered[idx] for idx in sorted(discovered)]
        for iface_name in removed:
            self.teardown_interface(container_name, iface_name)

        if endpoint_ips:
            self.remove_endpoint_routes(
                container_name,
                endpoint_ips,
                default_gateway=default_gateway,
            )

        return removed
