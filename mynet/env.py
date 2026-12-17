"""Environment variable configuration loader and validator for MyNet."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import logging
import math
import os
import re

from mynet.constants import (
    DEFAULT_DNS_LISTEN_PORT,
    DEFAULT_DNS_UPSTREAM_SERVERS,
    DEFAULT_DYNAMIC_IPSET_TTL,
    MAX_DNS_LISTEN_PORT,
    MAX_DYNAMIC_IPSET_TTL,
    MAX_SERVER_NETWORK_CAPACITY_MBPS,
    MIN_DNS_LISTEN_PORT,
    MIN_DYNAMIC_IPSET_TTL,
    MIN_SERVER_NETWORK_CAPACITY_MBPS,
)

logger = logging.getLogger(__name__)

DEFAULT_IPSET_UPDATE_INTERVAL: int = 21600
DEFAULT_IPSET_FETCH_TIMEOUT: int = 30
DEFAULT_IPSET_MAX_RESPONSE_MB: int = 32
DEFAULT_HEALTHCHECK_INTERVAL: int = 15
DEFAULT_HEALTHCHECK_PING_TARGET: str = "1.1.1.1"
DEFAULT_WEBUI_PORT: int = 8080
DEFAULT_SESSION_TTL: int = 86400


@dataclass(frozen=True, slots=True)
class EnvConfig:
    """Validated runtime environment parameters."""

    ipset_update_interval: int = DEFAULT_IPSET_UPDATE_INTERVAL
    ipset_fetch_timeout: int = DEFAULT_IPSET_FETCH_TIMEOUT
    ipset_max_response_mb: int = DEFAULT_IPSET_MAX_RESPONSE_MB
    healthcheck_interval: int = DEFAULT_HEALTHCHECK_INTERVAL
    healthcheck_ping_target: str = DEFAULT_HEALTHCHECK_PING_TARGET
    webui_port: int = DEFAULT_WEBUI_PORT
    session_ttl: int = DEFAULT_SESSION_TTL
    dns_upstream_servers: tuple[str, ...] = DEFAULT_DNS_UPSTREAM_SERVERS
    dns_listen_port: int = DEFAULT_DNS_LISTEN_PORT
    dns_dynamic_default_ttl: int = DEFAULT_DYNAMIC_IPSET_TTL
    server_network_capacity_mbps: float | None = None

    def to_env_dict(self) -> dict[str, int | float | str]:
        """Return uppercase environment variable mapping."""
        if self.server_network_capacity_mbps is None:
            capacity_value: int | float | str = ""
        else:
            val = float(self.server_network_capacity_mbps)
            capacity_value = int(val) if val.is_integer() else val
        return {
            "IPSET_UPDATE_INTERVAL": self.ipset_update_interval,
            "IPSET_FETCH_TIMEOUT": self.ipset_fetch_timeout,
            "IPSET_MAX_RESPONSE_MB": self.ipset_max_response_mb,
            "HEALTHCHECK_INTERVAL": self.healthcheck_interval,
            "HEALTHCHECK_PING_TARGET": self.healthcheck_ping_target,
            "WEBUI_PORT": self.webui_port,
            "SESSION_TTL": self.session_ttl,
            "DNS_UPSTREAM_SERVERS": ",".join(self.dns_upstream_servers),
            "DNS_LISTEN_PORT": self.dns_listen_port,
            "DNS_DYNAMIC_DEFAULT_TTL": self.dns_dynamic_default_ttl,
            "SERVER_NETWORK_CAPACITY_MBPS": capacity_value,
        }


def _parse_int(
    env: Mapping[str, str],
    var_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int | None = None,
    strict: bool,
) -> int:
    raw = env.get(var_name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        return default

    try:
        value = int(stripped, 10)
    except ValueError as exc:
        msg = f"Invalid integer value for {var_name}: {raw!r}"
        if strict:
            raise ValueError(msg) from exc
        logger.warning("%s; falling back to default %d", msg, default)
        return default

    if value < min_value or (max_value is not None and value > max_value):
        bounds = (
            f"{min_value}..{max_value}"
            if max_value is not None
            else f">= {min_value}"
        )
        msg = f"Out-of-range value for {var_name}: {raw!r} (expected {bounds})"
        if strict:
            raise ValueError(msg)
        logger.warning("%s; falling back to default %d", msg, default)
        return default

    return value


def _parse_ipv4(
    env: Mapping[str, str],
    var_name: str,
    default: str,
    *,
    strict: bool,
) -> str:
    raw = env.get(var_name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        return default

    try:
        addr = ipaddress.IPv4Address(stripped)
    except ValueError as exc:
        msg = (
            f"Invalid IPv4 address for {var_name}: {raw!r} "
            "(expected plain IPv4 address without subnet mask; IPv6 is forbidden)"
        )
        if strict:
            raise ValueError(msg) from exc
        logger.warning("%s; falling back to default %r", msg, default)
        return default

    return str(addr)


def _parse_ipv4_list(
    env: Mapping[str, str],
    var_name: str,
    default: tuple[str, ...],
    *,
    strict: bool,
) -> tuple[str, ...]:
    raw = env.get(var_name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        return default

    tokens = [tok for tok in re.split(r"[\s,]+", stripped) if tok]
    if not tokens:
        msg = f"Empty IPv4 list for {var_name}: {raw!r}"
        if strict:
            raise ValueError(msg)
        logger.warning("%s; falling back to default %r", msg, default)
        return default

    result: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        try:
            normalized = str(ipaddress.IPv4Address(token))
        except ValueError as exc:
            msg = (
                f"Invalid IPv4 address {token!r} in {var_name}: {raw!r} "
                "(expected comma/space-separated IPv4 addresses without subnet masks)"
            )
            if strict:
                raise ValueError(msg) from exc
            logger.warning("%s; falling back to default %r", msg, default)
            return default
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)

    return tuple(result)


def _parse_optional_positive_float(
    env: Mapping[str, str],
    var_name: str,
    *,
    min_value: float,
    max_value: float | None = None,
    strict: bool,
) -> float | None:
    raw = env.get(var_name)
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, str):
        msg = f"Invalid float value for {var_name}: {raw!r}"
        if strict:
            raise ValueError(msg)
        logger.warning("%s; falling back to None", msg)
        return None
    stripped = raw.strip()
    if not stripped:
        return None

    if "_" in stripped:
        msg = f"Invalid float value for {var_name}: {raw!r}"
        if strict:
            raise ValueError(msg)
        logger.warning("%s; falling back to None", msg)
        return None

    try:
        value = float(stripped)
    except ValueError as exc:
        msg = f"Invalid float value for {var_name}: {raw!r}"
        if strict:
            raise ValueError(msg) from exc
        logger.warning("%s; falling back to None", msg)
        return None

    if (
        not math.isfinite(value)
        or value <= 0
        or value < min_value
        or (max_value is not None and value > max_value)
    ):
        bounds = (
            f"{min_value:g}..{max_value:g}"
            if max_value is not None
            else f">= {min_value:g}"
        )
        msg = f"Out-of-range value for {var_name}: {raw!r} (expected {bounds})"
        if strict:
            raise ValueError(msg)
        logger.warning("%s; falling back to None", msg)
        return None

    return round(value, 2)


def load_env_config(
    environ: Mapping[str, str] | None = None,
    *,
    strict: bool = False,
) -> EnvConfig:
    """Load and validate MyNet environment configuration.

    Empty or whitespace-only values are treated as unset and use defaults.
    Invalid values either raise ``ValueError`` (when ``strict=True``) or log a
    warning and fall back to the variable's default (when ``strict=False``).
    """
    env: Mapping[str, str] = os.environ if environ is None else environ

    return EnvConfig(
        ipset_update_interval=_parse_int(
            env,
            "IPSET_UPDATE_INTERVAL",
            DEFAULT_IPSET_UPDATE_INTERVAL,
            min_value=60,
            strict=strict,
        ),
        ipset_fetch_timeout=_parse_int(
            env,
            "IPSET_FETCH_TIMEOUT",
            DEFAULT_IPSET_FETCH_TIMEOUT,
            min_value=1,
            strict=strict,
        ),
        ipset_max_response_mb=_parse_int(
            env,
            "IPSET_MAX_RESPONSE_MB",
            DEFAULT_IPSET_MAX_RESPONSE_MB,
            min_value=1,
            strict=strict,
        ),
        healthcheck_interval=_parse_int(
            env,
            "HEALTHCHECK_INTERVAL",
            DEFAULT_HEALTHCHECK_INTERVAL,
            min_value=1,
            strict=strict,
        ),
        healthcheck_ping_target=_parse_ipv4(
            env,
            "HEALTHCHECK_PING_TARGET",
            DEFAULT_HEALTHCHECK_PING_TARGET,
            strict=strict,
        ),
        webui_port=_parse_int(
            env,
            "WEBUI_PORT",
            DEFAULT_WEBUI_PORT,
            min_value=1,
            max_value=65535,
            strict=strict,
        ),
        session_ttl=_parse_int(
            env,
            "SESSION_TTL",
            DEFAULT_SESSION_TTL,
            min_value=60,
            strict=strict,
        ),
        dns_upstream_servers=_parse_ipv4_list(
            env,
            "DNS_UPSTREAM_SERVERS",
            DEFAULT_DNS_UPSTREAM_SERVERS,
            strict=strict,
        ),
        dns_listen_port=_parse_int(
            env,
            "DNS_LISTEN_PORT",
            DEFAULT_DNS_LISTEN_PORT,
            min_value=MIN_DNS_LISTEN_PORT,
            max_value=MAX_DNS_LISTEN_PORT,
            strict=strict,
        ),
        dns_dynamic_default_ttl=_parse_int(
            env,
            "DNS_DYNAMIC_DEFAULT_TTL",
            DEFAULT_DYNAMIC_IPSET_TTL,
            min_value=MIN_DYNAMIC_IPSET_TTL,
            max_value=MAX_DYNAMIC_IPSET_TTL,
            strict=strict,
        ),
        server_network_capacity_mbps=_parse_optional_positive_float(
            env,
            "SERVER_NETWORK_CAPACITY_MBPS",
            min_value=MIN_SERVER_NETWORK_CAPACITY_MBPS,
            max_value=MAX_SERVER_NETWORK_CAPACITY_MBPS,
            strict=strict,
        ),
    )
