"""Pure domain validation and referential integrity checks for MyNet entities."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Mapping, Sequence
from decimal import Decimal, InvalidOperation
import ipaddress
import math
import re
from typing import Any
import urllib.parse

from mynet.constants import (
    ALL_AWG_PARAM_KEYS,
    AWG1_INT_PARAM_KEYS,
    AWG2_INIT_PARAM_KEYS,
    AWG2_INT_PARAM_KEYS,
    AWG_HEADER_PARAM_KEYS,
    DEFAULT_AMNEZIA_SUBNET,
    FORCED_PERSISTENT_KEEPALIVE,
    IPSET_ID_REGEX,
    IPSET_MAXELEM_FACTOR,
    IPSET_MAXNAMELEN,
    IPSET_MIN_MAXELEM,
    IPSET_PREFIX,
    IPSET_TMP_PREFIX,
    PROTOCOLS,
    ROUTE_ACTIONS,
    SUGGESTED_ALT_SUBNET,
    BadRequestError,
    ConflictError,
)

__all__ = [
    "check_interface_not_in_use",
    "check_ipset_not_in_use",
    "check_table_not_in_use",
    "compute_ipset_maxelem",
    "normalize_ipv4_entry",
    "parse_ipset_entries",
    "validate_interface_payload",
    "validate_ipset_id",
    "validate_ipset_payload",
    "validate_route_payload",
    "validate_table_payload",
]

_IPSET_ID_PATTERN: re.Pattern[str] = re.compile(IPSET_ID_REGEX, re.ASCII)
_HOSTNAME_LABEL_PATTERN: re.Pattern[str] = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
    re.ASCII,
)
_UINT32_MAX: int = 0xFFFFFFFF
_MIN_MTU: int = 576
_MAX_MTU: int = 9000
_MAX_PORT: int = 65535
_KEY_BYTE_LENGTH: int = 32


def _is_strict_prefix_digits(prefix_str: str) -> bool:
    """Return True if prefix_str is an ASCII decimal integer without leading zeros."""
    if not prefix_str or not (prefix_str.isascii() and prefix_str.isdigit()):
        return False
    if len(prefix_str) > 1 and prefix_str.startswith("0"):
        return False
    return True


def _is_valid_ipv6_entry(text: str) -> bool:
    """Return True if text is a valid IPv6 address or IPv6 CIDR network."""
    if "/" in text:
        addr_str, _, prefix_str = text.partition("/")
        if not addr_str or "/" in prefix_str or not _is_strict_prefix_digits(prefix_str):
            return False
        try:
            ipaddress.IPv6Address(addr_str)
            ipaddress.IPv6Network(f"{addr_str}/{prefix_str}", strict=False)
            return True
        except ValueError:
            return False
    try:
        ipaddress.IPv6Address(text)
        return True
    except ValueError:
        return False


def normalize_ipv4_entry(entry: str) -> str:
    """Validate and normalize a single IPv4 address or IPv4 CIDR network.

    Plain IPv4 addresses are preserved without a ``/32`` suffix (e.g.
    ``"203.0.113.10"``), whereas CIDR entries normalize host bits via
    ``strict=False`` (e.g. ``"198.51.100.5/24"`` -> ``"198.51.100.0/24"`` and
    ``"203.0.113.10/32"`` -> ``"203.0.113.10/32"``).
    Raises ``ValueError`` on invalid input or IPv6 addresses/networks.
    """
    if not isinstance(entry, str):
        raise ValueError(f"Expected string IPv4/CIDR entry, got {type(entry).__name__}")

    cleaned = entry.strip()
    if not cleaned:
        raise ValueError("Empty IPv4/CIDR entry")

    if "/" in cleaned:
        addr_str, _, prefix_str = cleaned.partition("/")
        if not addr_str or "/" in prefix_str or not _is_strict_prefix_digits(prefix_str):
            raise ValueError(f"Invalid IPv4 CIDR entry: {entry!r}")
        ipaddress.IPv4Address(addr_str)
        net = ipaddress.IPv4Network(f"{addr_str}/{prefix_str}", strict=False)
        return str(net)

    addr = ipaddress.IPv4Address(cleaned)
    return str(addr)


def parse_ipset_entries(
    lines: Iterable[str],
    *,
    strict_syntax: bool = True,
) -> list[str]:
    """Parse, normalize, and deduplicate IPv4/CIDR lines for an ipset.

    Strips inline ``#`` comments and surrounding whitespace, skips blank lines,
    and silently ignores valid IPv6 addresses and IPv6 CIDR prefixes.
    When ``strict_syntax=True``, malformed lines raise ``BadRequestError`` with
    ``code="INVALID_IPV4_ENTRY"``; when ``strict_syntax=False``, malformed lines
    are skipped. Order of first appearance is preserved.
    """
    result: list[str] = []
    seen: set[str] = set()

    for raw_line in lines:
        if not isinstance(raw_line, str):
            if strict_syntax:
                raise BadRequestError(
                    f"Некорректная запись IPv4/CIDR: {raw_line!r}",
                    code="INVALID_IPV4_ENTRY",
                    details={"entry": raw_line},
                )
            continue

        body = raw_line.split("#", 1)[0].strip()
        if not body:
            continue

        if _is_valid_ipv6_entry(body):
            continue

        try:
            normalized = normalize_ipv4_entry(body)
        except ValueError as exc:
            if strict_syntax:
                raise BadRequestError(
                    f"Некорректный IPv4-адрес или CIDR-подсеть: {raw_line!r}",
                    code="INVALID_IPV4_ENTRY",
                    details={"entry": raw_line},
                ) from exc
            continue

        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)

    return result


def compute_ipset_maxelem(entry_count: int) -> int:
    """Compute safe kernel ipset ``maxelem`` size (minimum ``262144``)."""
    if isinstance(entry_count, bool) or not isinstance(entry_count, int) or entry_count < 0:
        raise ValueError(f"entry_count must be a non-negative integer, got {entry_count!r}")
    return max(IPSET_MIN_MAXELEM, math.ceil(entry_count * IPSET_MAXELEM_FACTOR))


def _require_non_empty_str(value: Any, field_label: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BadRequestError(
            f"Поле «{field_label}» не может быть пустым",
            details={"field": field_name},
        )
    return value.strip()


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise BadRequestError(
            f"Поле «{field_name}» должно быть булевым значением (true/false)",
            details={"field": field_name},
        )
    return value


def _require_int_in_range(
    value: Any,
    field_name: str,
    *,
    min_value: int,
    max_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadRequestError(
            f"Поле «{field_name}» должно быть целым числом",
            details={"field": field_name},
        )
    if value < min_value or (max_value is not None and value > max_value):
        bounds = f"{min_value}..{max_value}" if max_value is not None else f">= {min_value}"
        raise BadRequestError(
            f"Значение поля «{field_name}» вне допустимого диапазона ({bounds}): {value}",
            details={"field": field_name, "value": value},
        )
    return value


def _validate_wg_key_base64(value: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise BadRequestError(
            f"Поле «{field_name}» должно быть строкой Base64",
            details={"field": field_name},
        )
    cleaned = value.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise BadRequestError(
            f"Ключ «{field_name}» не может быть пустым",
            details={"field": field_name},
        )
    if not cleaned.isascii():
        raise BadRequestError(
            f"Ключ «{field_name}» содержит недопустимые символы Base64",
            details={"field": field_name},
        )
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadRequestError(
            f"Ключ «{field_name}» не является корректной строкой Base64",
            details={"field": field_name},
        ) from exc
    if len(decoded) != _KEY_BYTE_LENGTH:
        raise BadRequestError(
            f"Ключ «{field_name}» должен иметь длину {_KEY_BYTE_LENGTH} байта в Base64",
            details={"field": field_name, "decoded_length": len(decoded)},
        )
    return cleaned


def _validate_endpoint_host(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BadRequestError(
            "Поле «endpoint_host» не может быть пустым",
            details={"field": "config.endpoint_host"},
        )
    cleaned = value.strip()

    if ":" in cleaned or "/" in cleaned or any(ch.isspace() for ch in cleaned):
        raise BadRequestError(
            f"Некорректный адрес endpoint_host (ожидается IPv4 или домен, IPv6 запрещён): {value!r}",
            details={"field": "config.endpoint_host", "value": value},
        )

    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError:
        pass

    domain_body = cleaned[:-1] if cleaned.endswith(".") else cleaned
    if not domain_body or len(domain_body) > 253 or domain_body.endswith("."):
        raise BadRequestError(
            f"Некорректное доменное имя в endpoint_host: {value!r}",
            details={"field": "config.endpoint_host", "value": value},
        )

    labels = domain_body.split(".")
    if any(not _HOSTNAME_LABEL_PATTERN.fullmatch(label) for label in labels):
        raise BadRequestError(
            f"Некорректный IPv4-адрес или домен в endpoint_host: {value!r}",
            details={"field": "config.endpoint_host", "value": value},
        )
    if labels[-1].isdigit():
        raise BadRequestError(
            f"Некорректный IPv4-адрес или домен в endpoint_host: {value!r}",
            details={"field": "config.endpoint_host", "value": value},
        )

    return cleaned


def _validate_awg_header_value(value: Any, key: str) -> str:
    if not isinstance(value, str):
        raise BadRequestError(
            f"Параметр AmneziaWG «{key}» должен быть строкой",
            details={"field": f"config.awg_params.{key}"},
        )
    cleaned = value.strip()
    if not cleaned:
        return ""

    if "-" in cleaned:
        parts = cleaned.split("-")
        if len(parts) != 2:
            raise BadRequestError(
                f"Некорректный диапазон параметра «{key}»: {value!r}",
                details={"field": f"config.awg_params.{key}", "value": value},
            )
        low_str = parts[0].strip()
        high_str = parts[1].strip()
        if not (_is_strict_prefix_digits(low_str) and _is_strict_prefix_digits(high_str)):
            raise BadRequestError(
                f"Некорректные границы диапазона параметра «{key}»: {value!r}",
                details={"field": f"config.awg_params.{key}", "value": value},
            )
        low_val = int(low_str, 10)
        high_val = int(high_str, 10)
        if low_val > high_val or high_val > _UINT32_MAX:
            raise BadRequestError(
                f"Диапазон параметра «{key}» должен удовлетворять 0 <= min <= max <= {_UINT32_MAX}: {value!r}",
                details={"field": f"config.awg_params.{key}", "value": value},
            )
        return f"{low_val}-{high_val}"

    if not _is_strict_prefix_digits(cleaned):
        raise BadRequestError(
            f"Параметр «{key}» должен быть неотрицательным 32-битным числом или диапазоном: {value!r}",
            details={"field": f"config.awg_params.{key}", "value": value},
        )
    int_val = int(cleaned, 10)
    if int_val > _UINT32_MAX:
        raise BadRequestError(
            f"Параметр «{key}» превышает максимальное 32-битное значение ({_UINT32_MAX}): {value!r}",
            details={"field": f"config.awg_params.{key}", "value": value},
        )
    return str(int_val)


def _validate_awg_params(raw_params: Any) -> dict[str, Any]:
    if not isinstance(raw_params, Mapping):
        raise BadRequestError(
            "Поле «config.awg_params» должно быть объектом",
            details={"field": "config.awg_params"},
        )

    expected_keys = set(ALL_AWG_PARAM_KEYS)
    actual_keys = set(raw_params.keys())
    missing_keys = [k for k in ALL_AWG_PARAM_KEYS if k not in actual_keys]
    extra_keys = sorted(str(k) for k in (actual_keys - expected_keys))
    if missing_keys or extra_keys:
        raise BadRequestError(
            "Объект «config.awg_params» должен содержать полный набор параметров AmneziaWG",
            details={
                "field": "config.awg_params",
                "missing_keys": missing_keys,
                "extra_keys": extra_keys,
            },
        )

    normalized: dict[str, Any] = {}
    for key in AWG1_INT_PARAM_KEYS + AWG2_INT_PARAM_KEYS:
        normalized[key] = _require_int_in_range(
            raw_params[key],
            f"config.awg_params.{key}",
            min_value=0,
        )

    if normalized["jmin"] > normalized["jmax"]:
        raise BadRequestError(
            f"Параметр jmin ({normalized['jmin']}) не может быть больше jmax ({normalized['jmax']})",
            details={
                "field": "config.awg_params.jmin",
                "jmin": normalized["jmin"],
                "jmax": normalized["jmax"],
            },
        )

    for key in AWG_HEADER_PARAM_KEYS:
        normalized[key] = _validate_awg_header_value(raw_params[key], key)

    for key in AWG2_INIT_PARAM_KEYS:
        raw_init = raw_params[key]
        if not isinstance(raw_init, str):
            raise BadRequestError(
                f"Параметр AmneziaWG «{key}» должен быть строкой",
                details={"field": f"config.awg_params.{key}"},
            )
        if "\n" in raw_init or "\r" in raw_init or "\x00" in raw_init:
            raise BadRequestError(
                f"Параметр AmneziaWG «{key}» содержит недопустимые управляющие символы",
                details={"field": f"config.awg_params.{key}"},
            )
        normalized[key] = raw_init.strip()

    return {key: normalized[key] for key in ALL_AWG_PARAM_KEYS}


def _validate_interface_address(raw_address: Any) -> ipaddress.IPv4Interface:
    if not isinstance(raw_address, str) or not raw_address.strip():
        raise BadRequestError(
            "Поле «config.address» должно содержать валидный IPv4-адрес интерфейса",
            details={"field": "config.address"},
        )
    cleaned = raw_address.strip()
    if "/" in cleaned:
        addr_str, _, prefix_str = cleaned.partition("/")
        if not addr_str or "/" in prefix_str or not _is_strict_prefix_digits(prefix_str):
            raise BadRequestError(
                f"Некорректный IPv4-адрес интерфейса (IPv6 запрещён): {raw_address!r}",
                details={"field": "config.address", "address": raw_address},
            )
    try:
        return ipaddress.IPv4Interface(cleaned)
    except ValueError as exc:
        raise BadRequestError(
            f"Некорректный IPv4-адрес интерфейса (IPv6 запрещён): {raw_address!r}",
            details={"field": "config.address", "address": raw_address},
        ) from exc


def validate_interface_payload(
    *,
    name: str,
    protocol: str,
    config: Mapping[str, Any],
    ping_target: str | None = None,
    enabled: bool = True,
    amnezia_subnet: str | None = None,
    amnezia_container_name: str | None = None,
    existing_interfaces: Sequence[Mapping[str, Any]] = (),
    current_id: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate and normalize an upstream tunnel (``interface``) payload.

    Returns ``(normalized_payload, warnings)``.
    """
    normalized_name = _require_non_empty_str(name, "Название туннеля", "name")
    normalized_enabled = _require_bool(enabled, "enabled")

    if not isinstance(protocol, str) or protocol.strip() not in PROTOCOLS:
        raise BadRequestError(
            f"Неподдерживаемый протокол туннеля: {protocol!r} (ожидается 'awg1' или 'awg2')",
            details={"field": "protocol", "protocol": protocol},
        )
    normalized_protocol = protocol.strip()

    normalized_ping_target: str | None
    if ping_target is None:
        normalized_ping_target = None
    elif not isinstance(ping_target, str):
        raise BadRequestError(
            f"Некорректный IPv4-адрес ping_target: {ping_target!r}",
            code="INVALID_PING_TARGET",
            details={"ping_target": ping_target},
        )
    else:
        stripped_ping = ping_target.strip()
        if not stripped_ping:
            normalized_ping_target = None
        else:
            try:
                normalized_ping_target = str(ipaddress.IPv4Address(stripped_ping))
            except ValueError as exc:
                raise BadRequestError(
                    f"Поле «ping_target» должно быть одиночным IPv4-адресом без маски: {ping_target!r}",
                    code="INVALID_PING_TARGET",
                    details={"ping_target": ping_target},
                ) from exc

    if not isinstance(config, Mapping):
        raise BadRequestError(
            "Поле «config» должно быть объектом параметров туннеля",
            details={"field": "config"},
        )

    required_config_keys = (
        "address",
        "private_key",
        "public_key",
        "preshared_key",
        "endpoint_host",
        "endpoint_port",
        "mtu",
        "awg_params",
    )
    missing_config_keys = [k for k in required_config_keys if k not in config]
    if missing_config_keys:
        raise BadRequestError(
            f"В объекте «config» отсутствуют обязательные поля: {', '.join(missing_config_keys)}",
            details={"field": "config", "missing_keys": missing_config_keys},
        )

    iface_addr = _validate_interface_address(config["address"])
    normalized_address = str(iface_addr)
    private_key = _validate_wg_key_base64(config["private_key"], "config.private_key")
    public_key = _validate_wg_key_base64(config["public_key"], "config.public_key")
    preshared_key = _validate_wg_key_base64(
        config["preshared_key"],
        "config.preshared_key",
        allow_empty=True,
    )
    endpoint_host = _validate_endpoint_host(config["endpoint_host"])
    endpoint_port = _require_int_in_range(
        config["endpoint_port"],
        "config.endpoint_port",
        min_value=1,
        max_value=_MAX_PORT,
    )

    raw_keepalive = config.get("persistent_keepalive")
    if raw_keepalive is None:
        persistent_keepalive = FORCED_PERSISTENT_KEEPALIVE
    else:
        if isinstance(raw_keepalive, bool) or not isinstance(raw_keepalive, int):
            raise BadRequestError(
                "Поле «config.persistent_keepalive» должно быть целым числом",
                details={"field": "config.persistent_keepalive"},
            )
        if raw_keepalive > _MAX_PORT:
            raise BadRequestError(
                f"Значение «config.persistent_keepalive» превышает {_MAX_PORT}: {raw_keepalive}",
                details={"field": "config.persistent_keepalive", "value": raw_keepalive},
            )
        persistent_keepalive = (
            FORCED_PERSISTENT_KEEPALIVE if raw_keepalive <= 0 else raw_keepalive
        )

    mtu = _require_int_in_range(
        config["mtu"],
        "config.mtu",
        min_value=_MIN_MTU,
        max_value=_MAX_MTU,
    )
    awg_params = _validate_awg_params(config["awg_params"])

    if amnezia_container_name is not None and not isinstance(amnezia_container_name, str):
        raise BadRequestError(
            "Поле «amnezia_container_name» должно быть строкой или null",
            details={"field": "amnezia_container_name"},
        )
    if current_id is not None and not isinstance(current_id, str):
        raise BadRequestError(
            "Поле «current_id» должно быть строкой или null",
            details={"field": "current_id"},
        )

    has_awg2_params = (
        awg_params["s3"] > 0
        or awg_params["s4"] > 0
        or any(awg_params[k] != "" for k in AWG2_INIT_PARAM_KEYS)
        or any("-" in awg_params[k] for k in AWG_HEADER_PARAM_KEYS)
    )
    container_clean = (
        amnezia_container_name.strip() if isinstance(amnezia_container_name, str) else ""
    )
    if container_clean == "amnezia-awg" and (
        normalized_protocol == "awg2" or has_awg2_params
    ):
        raise BadRequestError(
            "На входном сервере запущен контейнер amnezia-awg (AmneziaWG v1), который "
            "не поддерживает параметры протокола AmneziaWG v2 (S3, S4, I1–I5 и диапазоны "
            "значений H1–H4). Обновите протокол входного сервера в приложении Amnezia "
            "до AmneziaWG v2 (контейнер amnezia-awg2).",
            code="AWG2_INCOMPATIBLE_CONTAINER",
            details={
                "container_name": container_clean,
                "protocol": normalized_protocol,
                "required_container": "amnezia-awg2",
            },
        )

    if amnezia_subnet is not None:
        if not isinstance(amnezia_subnet, str):
            raise BadRequestError(
                f"Некорректная локальная подсеть Amnezia: {amnezia_subnet!r}",
                details={"amnezia_subnet": amnezia_subnet},
            )
        subnet_raw = amnezia_subnet.strip()
        if subnet_raw:
            try:
                local_subnet = ipaddress.IPv4Network(subnet_raw, strict=False)
            except ValueError as exc:
                raise BadRequestError(
                    f"Некорректная локальная подсеть Amnezia: {amnezia_subnet!r}",
                    details={"amnezia_subnet": amnezia_subnet},
                ) from exc

            if iface_addr.ip in local_subnet or iface_addr.network.overlaps(local_subnet):
                raise BadRequestError(
                    f"Адрес upstream-туннеля ({normalized_address}) пересекается с локальной "
                    f"VPN-подсетью входного сервера ({subnet_raw}). По умолчанию приложение "
                    f"Amnezia назначает всем серверам подсеть {DEFAULT_AMNEZIA_SUBNET} — "
                    f"рекомендуется сменить VPN-подсеть на одном из серверов в настройках "
                    f"приложения Amnezia (например, с {DEFAULT_AMNEZIA_SUBNET} на "
                    f"{SUGGESTED_ALT_SUBNET}).",
                    code="SUBNET_CONFLICT",
                    details={
                        "address": normalized_address,
                        "amnezia_subnet": subnet_raw,
                        "suggested_subnet": SUGGESTED_ALT_SUBNET,
                    },
                )

    warnings: list[dict[str, Any]] = []
    conflicting_ids: list[str] = []
    conflicting_labels: list[str] = []
    for other in existing_interfaces:
        if not isinstance(other, Mapping):
            continue
        other_id = other.get("id")
        if current_id is not None and other_id == current_id:
            continue
        other_cfg = other.get("config")
        if not isinstance(other_cfg, Mapping):
            continue
        other_addr_raw = other_cfg.get("address")
        if not isinstance(other_addr_raw, str) or not other_addr_raw.strip():
            continue
        try:
            other_ip = ipaddress.IPv4Interface(other_addr_raw.strip()).ip
        except ValueError:
            continue
        if other_ip == iface_addr.ip:
            other_id_str = str(other_id) if other_id is not None else ""
            if other_id_str:
                conflicting_ids.append(other_id_str)
            other_name = other.get("name")
            label = (
                f"{other_name} ({other_id_str})"
                if isinstance(other_name, str) and other_name.strip() and other_id_str
                else (other_id_str or str(other_name or "unknown"))
            )
            conflicting_labels.append(label)

    if conflicting_ids:
        warnings.append(
            {
                "code": "DUPLICATE_UPSTREAM_IP",
                "message": (
                    f"Внутренний IPv4-адрес {iface_addr.ip} совпадает с другими "
                    f"upstream-туннелями: {', '.join(conflicting_labels)}."
                ),
                "conflicting_interface_ids": conflicting_ids,
            }
        )

    normalized_payload: dict[str, Any] = {
        "name": normalized_name,
        "enabled": normalized_enabled,
        "protocol": normalized_protocol,
        "ping_target": normalized_ping_target,
        "config": {
            "address": normalized_address,
            "private_key": private_key,
            "public_key": public_key,
            "preshared_key": preshared_key,
            "endpoint_host": endpoint_host,
            "endpoint_port": endpoint_port,
            "persistent_keepalive": persistent_keepalive,
            "mtu": mtu,
            "awg_params": awg_params,
        },
    }
    return normalized_payload, warnings


def _require_string_sequence(value: Any, field_name: str) -> Sequence[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise BadRequestError(
            f"Поле «{field_name}» должно быть списком строк",
            details={"field": field_name},
        )
    return value


def _validate_unique_id_list(
    raw_ids: Any,
    field_name: str,
    *,
    allow_empty: bool,
) -> list[str]:
    seq = _require_string_sequence(raw_ids, field_name)
    if not allow_empty and len(seq) == 0:
        raise BadRequestError(
            f"Список «{field_name}» не может быть пустым",
            details={"field": field_name},
        )

    normalized: list[str] = []
    seen: set[str] = set()
    duplicates: list[str] = []
    for item in seq:
        if not isinstance(item, str) or not item.strip():
            raise BadRequestError(
                f"Элементы списка «{field_name}» должны быть непустыми строками",
                details={"field": field_name, "item": item},
            )
        cleaned = item.strip()
        if cleaned in seen:
            if cleaned not in duplicates:
                duplicates.append(cleaned)
        else:
            seen.add(cleaned)
            normalized.append(cleaned)

    if duplicates:
        raise BadRequestError(
            f"Список «{field_name}» содержит дублирующиеся идентификаторы: {', '.join(duplicates)}",
            details={"field": field_name, "duplicate_ids": duplicates},
        )

    return normalized


def validate_table_payload(
    name: str,
    interface_ids: Sequence[str],
    *,
    existing_interfaces: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Validate and normalize a load-balancing table (``table``) payload."""
    normalized_name = _require_non_empty_str(name, "Название таблицы", "name")
    normalized_ids = _validate_unique_id_list(
        interface_ids,
        "interface_ids",
        allow_empty=False,
    )

    known_interfaces = {
        iface["id"]
        for iface in existing_interfaces
        if isinstance(iface, Mapping) and isinstance(iface.get("id"), str)
    }
    unknown_ids = [iid for iid in normalized_ids if iid not in known_interfaces]
    if unknown_ids:
        raise BadRequestError(
            f"Указаны несуществующие интерфейсы: {', '.join(unknown_ids)}",
            code="UNKNOWN_INTERFACE",
            details={"unknown_ids": unknown_ids},
        )

    return {
        "name": normalized_name,
        "interface_ids": normalized_ids,
    }


def validate_ipset_id(ipset_id: str) -> str:
    """Validate ipset identifier format against kernel ``IPSET_MAXNAMELEN`` constraints."""
    if (
        not isinstance(ipset_id, str)
        or not _IPSET_ID_PATTERN.fullmatch(ipset_id)
        or len(IPSET_PREFIX + ipset_id) > IPSET_MAXNAMELEN
        or len(IPSET_TMP_PREFIX + ipset_id) > IPSET_MAXNAMELEN
    ):
        raise BadRequestError(
            f"Некорректный идентификатор IP-списка: {ipset_id!r} "
            f"(допустим формат {IPSET_ID_REGEX}, чтобы имя набора с префиксом "
            f"{IPSET_TMP_PREFIX!r} не превышало {IPSET_MAXNAMELEN} символ ядра Linux)",
            code="INVALID_IPSET_ID",
            details={"ipset_id": ipset_id},
        )
    return ipset_id


def _validate_ipset_urls(urls: Any) -> list[str]:
    if not isinstance(urls, Sequence) or isinstance(urls, (str, bytes, bytearray)):
        raise BadRequestError(
            "Поле «urls» должно быть списком URL-строк",
            code="INVALID_IPSET_URL",
            details={"field": "urls"},
        )

    normalized: list[str] = []
    seen: set[str] = set()
    for raw_url in urls:
        if not isinstance(raw_url, str):
            raise BadRequestError(
                f"Некорректный URL списка IP: {raw_url!r}",
                code="INVALID_IPSET_URL",
                details={"url": raw_url},
            )
        cleaned = raw_url.strip()
        if not cleaned:
            continue

        if any(ch.isspace() for ch in cleaned):
            raise BadRequestError(
                f"URL списка IP не должен содержать пробельных символов: {raw_url!r}",
                code="INVALID_IPSET_URL",
                details={"url": raw_url},
            )

        try:
            parts = urllib.parse.urlsplit(cleaned)
            _ = parts.port
        except ValueError as exc:
            raise BadRequestError(
                f"Некорректный URL списка IP: {raw_url!r}",
                code="INVALID_IPSET_URL",
                details={"url": raw_url},
            ) from exc

        if parts.scheme.lower() not in ("http", "https") or not parts.netloc or not parts.hostname:
            raise BadRequestError(
                f"URL списка IP должен использовать схему http/https и содержать хост: {raw_url!r}",
                code="INVALID_IPSET_URL",
                details={"url": raw_url},
            )

        if cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)

    return normalized


def validate_ipset_payload(
    name: str,
    urls: Sequence[str],
    manual_entries: Sequence[str],
    *,
    ipset_id: str | None = None,
) -> dict[str, Any]:
    """Validate and normalize an IP list (``ipset``) payload."""
    validated_id = validate_ipset_id(ipset_id) if ipset_id is not None else None
    normalized_name = _require_non_empty_str(name, "Название IP-списка", "name")
    normalized_urls = _validate_ipset_urls(urls)

    manual_seq = _require_string_sequence(manual_entries, "manual_entries")
    normalized_entries = parse_ipset_entries(manual_seq, strict_syntax=True)

    if not normalized_urls and not normalized_entries:
        raise BadRequestError(
            "IP-список должен содержать хотя бы один URL или хотя бы одну валидную запись IPv4/CIDR",
            code="EMPTY_IPSET_SOURCES",
            details={"urls_count": 0, "manual_entries_count": 0},
        )

    payload: dict[str, Any] = {
        "name": normalized_name,
        "urls": normalized_urls,
        "manual_entries": normalized_entries,
    }
    if validated_id is not None:
        payload = {"id": validated_id, **payload}
    return payload


def _validate_route_priority(priority: Any) -> float:
    if isinstance(priority, bool) or not isinstance(priority, (int, float, str, Decimal)):
        raise BadRequestError(
            f"Некорректный приоритет маршрута: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        )

    raw_str = str(priority).strip()
    if not raw_str:
        raise BadRequestError(
            "Приоритет маршрута не может быть пустым",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        )

    try:
        dec = Decimal(raw_str)
    except (InvalidOperation, ValueError) as exc:
        raise BadRequestError(
            f"Приоритет маршрута должен быть числом: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        ) from exc

    if not dec.is_finite():
        raise BadRequestError(
            f"Приоритет маршрута должен быть конечным числом: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        )

    exponent = dec.as_tuple().exponent
    if not isinstance(exponent, int) or dec < 0 or exponent < -2:
        raise BadRequestError(
            f"Приоритет маршрута должен быть неотрицательным числом с точностью не более "
            f"2 знаков после запятой: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        )

    try:
        result = 0.0 if dec == 0 else float(round(dec, 2))
    except (InvalidOperation, OverflowError, ValueError) as exc:
        raise BadRequestError(
            f"Приоритет маршрута выходит за допустимые пределы: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        ) from exc

    if not math.isfinite(result):
        raise BadRequestError(
            f"Приоритет маршрута выходит за допустимые пределы: {priority!r}",
            code="INVALID_PRIORITY",
            details={"priority": priority},
        )
    return result


def validate_route_payload(
    *,
    name: str,
    priority: int | float | str,
    action: str,
    table_id: str | None = None,
    client_ids: Sequence[str] = (),
    ipset_ids: Sequence[str] = (),
    enabled: bool = True,
    existing_clients: Sequence[Mapping[str, Any]] = (),
    existing_ipsets: Sequence[Mapping[str, Any]] = (),
    existing_tables: Sequence[Mapping[str, Any]] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate and normalize a routing rule (``route``) payload.

    Returns ``(normalized_payload, warnings)``.
    """
    normalized_name = _require_non_empty_str(name, "Название маршрута", "name")
    normalized_priority = _validate_route_priority(priority)
    normalized_enabled = _require_bool(enabled, "enabled")

    normalized_client_ids = _validate_unique_id_list(
        client_ids,
        "client_ids",
        allow_empty=True,
    )
    clients_by_id: dict[str, Mapping[str, Any]] = {
        client["id"]: client
        for client in existing_clients
        if isinstance(client, Mapping) and isinstance(client.get("id"), str)
    }
    unknown_clients = [cid for cid in normalized_client_ids if cid not in clients_by_id]
    if unknown_clients:
        raise BadRequestError(
            f"Указаны несуществующие клиенты: {', '.join(unknown_clients)}",
            code="UNKNOWN_CLIENT",
            details={"unknown_ids": unknown_clients},
        )

    warnings: list[dict[str, Any]] = []
    missing_client_ids: list[str] = []
    missing_client_labels: list[str] = []
    for cid in normalized_client_ids:
        client_obj = clients_by_id[cid]
        if client_obj.get("present_in_amnezia") is False:
            missing_client_ids.append(cid)
            cname = client_obj.get("name")
            label = (
                f"{cname} ({cid})"
                if isinstance(cname, str) and cname.strip()
                else cid
            )
            missing_client_labels.append(label)

    if missing_client_ids:
        warnings.append(
            {
                "code": "CLIENT_MISSING_IN_AMNEZIA",
                "message": (
                    "Некоторые клиенты маршрута удалены из конфигурации Amnezia: "
                    f"{', '.join(missing_client_labels)}."
                ),
                "missing_client_ids": missing_client_ids,
            }
        )

    normalized_ipset_ids = _validate_unique_id_list(
        ipset_ids,
        "ipset_ids",
        allow_empty=True,
    )
    known_ipsets = {
        ipset["id"]
        for ipset in existing_ipsets
        if isinstance(ipset, Mapping) and isinstance(ipset.get("id"), str)
    }
    unknown_ipsets = [sid for sid in normalized_ipset_ids if sid not in known_ipsets]
    if unknown_ipsets:
        raise BadRequestError(
            f"Указаны несуществующие IP-списки: {', '.join(unknown_ipsets)}",
            code="UNKNOWN_IPSET",
            details={"unknown_ids": unknown_ipsets},
        )

    if not isinstance(action, str) or action.strip() not in ROUTE_ACTIONS:
        raise BadRequestError(
            f"Недопустимое действие маршрута: {action!r} (ожидается 'table', 'direct' или 'drop')",
            code="INVALID_ROUTE_ACTION",
            details={"action": action},
        )
    normalized_action = action.strip()

    if table_id is not None and not isinstance(table_id, str):
        raise BadRequestError(
            "Поле «table_id» должно быть строкой или null",
            details={"field": "table_id", "table_id": table_id},
        )
    cleaned_table_id = table_id.strip() if isinstance(table_id, str) else ""

    normalized_table_id: str | None
    if normalized_action == "table":
        known_tables = {
            tbl["id"]
            for tbl in existing_tables
            if isinstance(tbl, Mapping) and isinstance(tbl.get("id"), str)
        }
        if not cleaned_table_id or cleaned_table_id not in known_tables:
            raise BadRequestError(
                f"Для действия 'table' необходимо указать существующую таблицу балансировки "
                f"(получено: {table_id!r})",
                code="UNKNOWN_TABLE",
                details={"table_id": table_id},
            )
        normalized_table_id = cleaned_table_id
    else:
        if cleaned_table_id:
            raise BadRequestError(
                f"Поле «table_id» не должно указываться при действии {normalized_action!r}",
                code="UNEXPECTED_TABLE_ID",
                details={"action": normalized_action, "table_id": table_id},
            )
        normalized_table_id = None

    normalized_payload: dict[str, Any] = {
        "name": normalized_name,
        "priority": normalized_priority,
        "enabled": normalized_enabled,
        "client_ids": normalized_client_ids,
        "ipset_ids": normalized_ipset_ids,
        "action": normalized_action,
        "table_id": normalized_table_id,
    }
    return normalized_payload, warnings


def check_interface_not_in_use(
    interface_id: str,
    tables: Sequence[Mapping[str, Any]],
) -> None:
    """Raise ``ConflictError`` (409) if ``interface_id`` is referenced by any table."""
    used_by: list[str] = []
    used_by_names: list[str] = []

    for tbl in tables:
        if not isinstance(tbl, Mapping):
            continue
        iface_ids = tbl.get("interface_ids", ())
        if (
            isinstance(iface_ids, Sequence)
            and not isinstance(iface_ids, (str, bytes, bytearray))
            and interface_id in iface_ids
        ):
            tbl_id = str(tbl.get("id", ""))
            raw_name = tbl.get("name")
            tbl_name = (
                raw_name.strip()
                if isinstance(raw_name, str) and raw_name.strip()
                else tbl_id
            )
            used_by.append(tbl_id)
            used_by_names.append(tbl_name)

    if used_by:
        raise ConflictError(
            f"Невозможно удалить туннель «{interface_id}», так как он используется "
            f"в таблицах балансировки: {', '.join(used_by_names)}",
            code="ENTITY_IN_USE",
            details={
                "used_by": used_by,
                "used_by_names": used_by_names,
            },
        )


def check_table_not_in_use(
    table_id: str,
    routes: Sequence[Mapping[str, Any]],
) -> None:
    """Raise ``ConflictError`` (409) if ``table_id`` is referenced by any route (even disabled)."""
    used_by: list[str] = []
    used_by_names: list[str] = []

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        if route.get("table_id") == table_id:
            route_id = str(route.get("id", ""))
            raw_name = route.get("name")
            route_name = (
                raw_name.strip()
                if isinstance(raw_name, str) and raw_name.strip()
                else route_id
            )
            used_by.append(route_id)
            used_by_names.append(route_name)

    if used_by:
        raise ConflictError(
            f"Невозможно удалить таблицу балансировки «{table_id}», так как она используется "
            f"в правилах маршрутизации: {', '.join(used_by_names)}",
            code="ENTITY_IN_USE",
            details={
                "used_by": used_by,
                "used_by_names": used_by_names,
            },
        )


def check_ipset_not_in_use(
    ipset_id: str,
    routes: Sequence[Mapping[str, Any]],
) -> None:
    """Raise ``ConflictError`` (409) if ``ipset_id`` is referenced by any route (even disabled)."""
    used_by: list[str] = []
    used_by_names: list[str] = []

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        route_ipsets = route.get("ipset_ids", ())
        if (
            isinstance(route_ipsets, Sequence)
            and not isinstance(route_ipsets, (str, bytes, bytearray))
            and ipset_id in route_ipsets
        ):
            route_id = str(route.get("id", ""))
            raw_name = route.get("name")
            route_name = (
                raw_name.strip()
                if isinstance(raw_name, str) and raw_name.strip()
                else route_id
            )
            used_by.append(route_id)
            used_by_names.append(route_name)

    if used_by:
        raise ConflictError(
            f"Невозможно удалить IP-список «{ipset_id}», так как он используется "
            f"в правилах маршрутизации: {', '.join(used_by_names)}",
            code="ENTITY_IN_USE",
            details={
                "used_by": used_by,
                "used_by_names": used_by_names,
            },
        )
