"""Environment variable configuration loader and validator for MyNet."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import logging
import os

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

    def to_env_dict(self) -> dict[str, int | str]:
        """Return uppercase environment variable mapping."""
        return {
            "IPSET_UPDATE_INTERVAL": self.ipset_update_interval,
            "IPSET_FETCH_TIMEOUT": self.ipset_fetch_timeout,
            "IPSET_MAX_RESPONSE_MB": self.ipset_max_response_mb,
            "HEALTHCHECK_INTERVAL": self.healthcheck_interval,
            "HEALTHCHECK_PING_TARGET": self.healthcheck_ping_target,
            "WEBUI_PORT": self.webui_port,
            "SESSION_TTL": self.session_ttl,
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
    )
