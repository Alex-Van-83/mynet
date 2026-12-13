"""AmneziaWG v1/v2 configuration parser, vpn:// URI decoder, and setconf renderer."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
import ipaddress
import json
import re
import struct
from typing import Any
import zlib

from mynet.constants import (
    ALL_AWG_PARAM_KEYS,
    AWG1_INT_PARAM_KEYS,
    AWG2_INIT_PARAM_KEYS,
    AWG2_INT_PARAM_KEYS,
    AWG_HEADER_PARAM_KEYS,
    BadRequestError,
    DEFAULT_AWG_MTU,
    FORCED_PERSISTENT_KEEPALIVE,
    PROTOCOLS,
)

__all__ = [
    "decode_vpn_uri",
    "parse_awg_config",
    "render_awg_conf",
    "uses_awg2_features",
    "validate_container_compatibility",
]

_VPN_URI_PREFIX: str = "vpn://"
_MAX_VPN_PAYLOAD_BYTES: int = 8 * 1024 * 1024
_WG_KEY_BYTES_LEN: int = 32
_MIN_PORT: int = 1
_MAX_PORT: int = 65535
_MAX_KEEPALIVE: int = 65535
_MIN_MTU: int = 576
_MAX_MTU: int = 9000
_MAX_HOSTNAME_LEN: int = 253

_AWG_CONTAINER_BLOCK_KEYS: tuple[str, ...] = (
    "awg",
    "amnezia-awg2",
    "amnezia-awg",
    "wireguard",
)

_AWG_CONF_KEY_CASE: dict[str, str] = {
    "jc": "Jc",
    "jmin": "Jmin",
    "jmax": "Jmax",
    "s1": "S1",
    "s2": "S2",
    "s3": "S3",
    "s4": "S4",
    "h1": "H1",
    "h2": "H2",
    "h3": "H3",
    "h4": "H4",
    "i1": "I1",
    "i2": "I2",
    "i3": "I3",
    "i4": "I4",
    "i5": "I5",
}

_DIGITS_RE: re.Pattern[str] = re.compile(r"^[0-9]+$")
_SIGNED_DIGITS_RE: re.Pattern[str] = re.compile(r"^-?[0-9]+$")
_HEADER_RANGE_RE: re.Pattern[str] = re.compile(r"^([0-9]+)\s*-\s*([0-9]+)$")
_HOSTNAME_LABEL_RE: re.Pattern[str] = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_ASCII_LETTER_RE: re.Pattern[str] = re.compile(r"[A-Za-z]")


def _decompress_zlib_bounded(data: bytes) -> bytes | None:
    """Attempt bounded zlib decompression, returning None if not a valid stream."""
    decomp = zlib.decompressobj()
    try:
        output = decomp.decompress(data, _MAX_VPN_PAYLOAD_BYTES + 1)
        if len(output) <= _MAX_VPN_PAYLOAD_BYTES:
            output += decomp.flush(_MAX_VPN_PAYLOAD_BYTES + 1 - len(output))
    except zlib.error:
        return None

    if len(output) > _MAX_VPN_PAYLOAD_BYTES:
        raise BadRequestError(
            "Распакованные данные ссылки vpn:// превышают допустимый размер.",
            code="INVALID_AWG_CONFIG",
        )
    if not decomp.eof or decomp.unconsumed_tail:
        return None
    return output


def decode_vpn_uri(vpn_uri: str) -> dict[str, Any]:
    """Decode an AmneziaVPN ``vpn://...`` share URI into a JSON dictionary."""
    if not isinstance(vpn_uri, str):
        raise BadRequestError(
            "Конфигурация vpn:// должна быть строкой.",
            code="INVALID_AWG_CONFIG",
        )

    stripped = vpn_uri.strip()
    if len(stripped) < len(_VPN_URI_PREFIX) or (
        stripped[: len(_VPN_URI_PREFIX)].lower() != _VPN_URI_PREFIX
    ):
        raise BadRequestError(
            "Строка конфигурации должна начинаться с префикса 'vpn://'.",
            code="INVALID_AWG_CONFIG",
        )

    b64_body = "".join(stripped[len(_VPN_URI_PREFIX) :].split())
    if not b64_body or not b64_body.isascii():
        raise BadRequestError(
            "Ссылка vpn:// не содержит корректных Base64-данных.",
            code="INVALID_AWG_CONFIG",
        )

    b64_norm = b64_body.replace("-", "+").replace("_", "/")
    b64_unpadded = b64_norm.rstrip("=")
    if not b64_unpadded or len(b64_unpadded) % 4 == 1:
        raise BadRequestError(
            "Некорректная длина Base64-данных в ссылке vpn://.",
            code="INVALID_AWG_CONFIG",
        )

    pad_len = (4 - (len(b64_unpadded) % 4)) % 4
    b64_padded = b64_unpadded + ("=" * pad_len)

    try:
        raw_bytes = base64.b64decode(b64_padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadRequestError(
            "Не удалось декодировать Base64-данные в ссылке vpn://.",
            code="INVALID_AWG_CONFIG",
        ) from exc

    if not raw_bytes:
        raise BadRequestError(
            "Ссылка vpn:// содержит пустой payload.",
            code="INVALID_AWG_CONFIG",
        )

    json_bytes: bytes | None = None

    # 1. Qt qCompress format: 4-byte big-endian uint32 uncompressed size + zlib stream
    if len(raw_bytes) > 4:
        expected_size = struct.unpack(">I", raw_bytes[:4])[0]
        if expected_size > _MAX_VPN_PAYLOAD_BYTES:
            # Might still be direct zlib or raw UTF-8 JSON (e.g. starts with '{' = 0x7b...)
            pass
        elif expected_size > 0:
            qcompress_out = _decompress_zlib_bounded(raw_bytes[4:])
            if qcompress_out is not None and len(qcompress_out) == expected_size:
                json_bytes = qcompress_out

    # 2. Direct zlib stream
    if json_bytes is None:
        direct_zlib_out = _decompress_zlib_bounded(raw_bytes)
        if direct_zlib_out is not None:
            json_bytes = direct_zlib_out

    # 3. Uncompressed UTF-8 JSON fallback
    if json_bytes is None:
        if len(raw_bytes) > _MAX_VPN_PAYLOAD_BYTES:
            raise BadRequestError(
                "Данные ссылки vpn:// превышают допустимый размер.",
                code="INVALID_AWG_CONFIG",
            )
        json_bytes = raw_bytes

    try:
        decoded_text = json_bytes.decode("utf-8")
        payload = json.loads(decoded_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BadRequestError(
            "Не удалось распаковать или разобрать JSON конфигурации из ссылки vpn://.",
            code="INVALID_AWG_CONFIG",
        ) from exc

    if not isinstance(payload, dict):
        raise BadRequestError(
            "JSON конфигурации внутри ссылки vpn:// должен быть объектом.",
            code="INVALID_AWG_CONFIG",
        )

    return payload


def _is_non_empty_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _merge_ci_fields(target: dict[str, Any], source: Mapping[str, Any]) -> None:
    """Merge non-empty scalar fields into a lowercase-keyed dictionary."""
    for raw_key, value in source.items():
        if not isinstance(raw_key, str):
            continue
        if isinstance(value, (dict, list)):
            continue
        if _is_non_empty_value(value):
            target[raw_key.strip().lower()] = value


def _find_proto_block(
    container_item: Mapping[str, Any],
    allowed_keys: tuple[str, ...] = _AWG_CONTAINER_BLOCK_KEYS,
) -> Mapping[str, Any] | None:
    lower_map: dict[str, Mapping[str, Any]] = {}
    for key, val in container_item.items():
        if isinstance(key, str) and isinstance(val, Mapping):
            lower_map[key.strip().lower()] = val
    for candidate in allowed_keys:
        if candidate in lower_map:
            return lower_map[candidate]
    return None


def _extract_vpn_sources(
    payload: Mapping[str, Any],
) -> tuple[str | None, dict[str, Any]]:
    """Extract INI text (if any) and normalized fallback fields from Amnezia JSON."""
    fallback_fields: dict[str, Any] = {}
    _merge_ci_fields(fallback_fields, payload)

    if "containers" in payload:
        containers = payload["containers"]
        if not isinstance(containers, list) or not containers:
            raise BadRequestError(
                "Поле 'containers' в конфигурации vpn:// пусто или некорректно.",
                code="INVALID_AWG_CONFIG",
            )

        selected_container: Mapping[str, Any] | None = None
        selected_block: Mapping[str, Any] | None = None

        default_container = payload.get("defaultContainer")
        if isinstance(default_container, str) and default_container.strip():
            default_lower = default_container.strip().lower()
            for item in containers:
                if not isinstance(item, Mapping):
                    continue
                item_name = str(item.get("container", "")).strip().lower()
                if item_name == default_lower:
                    block = _find_proto_block(item)
                    if block is not None:
                        selected_container = item
                        selected_block = block
                        break

        if selected_block is None:
            # Prefer AWG blocks over plain WireGuard
            for key_group in (("awg", "amnezia-awg2", "amnezia-awg"), ("wireguard",)):
                for item in containers:
                    if not isinstance(item, Mapping):
                        continue
                    block = _find_proto_block(item, key_group)
                    if block is not None:
                        selected_container = item
                        selected_block = block
                        break
                if selected_block is not None:
                    break

        if selected_container is None or selected_block is None:
            raise BadRequestError(
                "В ссылке vpn:// не найден контейнер с протоколом AmneziaWG.",
                code="INVALID_AWG_CONFIG",
            )

        _merge_ci_fields(fallback_fields, selected_container)
        _merge_ci_fields(fallback_fields, selected_block)

        last_config_raw = selected_block.get("last_config")
        last_config_dict: dict[str, Any] = {}
        ini_text: str | None = None

        if isinstance(last_config_raw, str):
            lc_stripped = last_config_raw.strip()
            if not lc_stripped:
                raise BadRequestError(
                    "Поле 'last_config' в конфигурации vpn:// пусто.",
                    code="INVALID_AWG_CONFIG",
                )
            try:
                parsed_lc = json.loads(lc_stripped)
            except json.JSONDecodeError as exc:
                if lc_stripped.lstrip("\ufeff").lstrip().startswith("["):
                    ini_text = lc_stripped
                else:
                    raise BadRequestError(
                        "Поле 'last_config' в ссылке vpn:// содержит некорректный JSON.",
                        code="INVALID_AWG_CONFIG",
                    ) from exc
            else:
                if not isinstance(parsed_lc, dict):
                    raise BadRequestError(
                        "Поле 'last_config' в ссылке vpn:// должно быть JSON-объектом.",
                        code="INVALID_AWG_CONFIG",
                    )
                last_config_dict = parsed_lc
        elif isinstance(last_config_raw, Mapping):
            last_config_dict = dict(last_config_raw)
        elif last_config_raw is not None:
            raise BadRequestError(
                "Некорректный формат поля 'last_config' в ссылке vpn://.",
                code="INVALID_AWG_CONFIG",
            )

        _merge_ci_fields(fallback_fields, last_config_dict)

        if ini_text is None:
            raw_cfg = last_config_dict.get("config")
            if raw_cfg is None:
                raw_cfg = selected_block.get("config")
            if raw_cfg is not None:
                if not isinstance(raw_cfg, str):
                    raise BadRequestError(
                        "Поле 'config' в ссылке vpn:// должно быть строкой.",
                        code="INVALID_AWG_CONFIG",
                    )
                ini_text = raw_cfg

        if ini_text is None and not (
            fallback_fields.get("client_priv_key")
            or fallback_fields.get("private_key")
            or fallback_fields.get("privatekey")
        ):
            raise BadRequestError(
                "В блоке AmneziaWG ссылки vpn:// отсутствует конфигурация туннеля.",
                code="INVALID_AWG_CONFIG",
            )

        return ini_text, fallback_fields

    # Simplified JSON without "containers"
    if "config" in payload:
        raw_cfg = payload["config"]
        if not isinstance(raw_cfg, str) or not raw_cfg.strip():
            raise BadRequestError(
                "Верхнеуровневое поле 'config' в ссылке vpn:// должно быть непустой строкой.",
                code="INVALID_AWG_CONFIG",
            )
        return raw_cfg, fallback_fields

    if any(
        key in fallback_fields
        for key in ("client_priv_key", "private_key", "privatekey")
    ):
        return None, fallback_fields

    raise BadRequestError(
        "В JSON ссылки vpn:// отсутствуют поля 'containers' и 'config'.",
        code="INVALID_AWG_CONFIG",
    )


def _parse_ini_sections(raw_conf: str) -> tuple[dict[str, str], dict[str, str]]:
    """Parse an INI-formatted AmneziaWG .conf into lowercase [Interface] and [Peer] maps."""
    text = raw_conf.lstrip("\ufeff")
    iface_map: dict[str, str] = {}
    peer_map: dict[str, str] = {}

    current_section: str | None = None
    iface_sections = 0
    peer_sections = 0

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue

        if stripped.startswith("[") and stripped.endswith("]"):
            section_name = stripped[1:-1].strip().lower()
            if section_name == "interface":
                iface_sections += 1
                if iface_sections > 1:
                    raise BadRequestError(
                        "Конфигурация содержит более одной секции [Interface].",
                        code="INVALID_AWG_CONFIG",
                    )
                current_section = "interface"
            elif section_name == "peer":
                peer_sections += 1
                if peer_sections > 1:
                    raise BadRequestError(
                        "Конфигурация должна содержать ровно одну секцию [Peer] (клиентский туннель).",
                        code="INVALID_AWG_CONFIG",
                    )
                current_section = "peer"
            else:
                raise BadRequestError(
                    f"Неизвестная секция [{stripped[1:-1].strip()}] в строке {line_no}.",
                    code="INVALID_AWG_CONFIG",
                )
            continue

        if current_section is None:
            raise BadRequestError(
                f"Параметр вне секции [Interface]/[Peer] в строке {line_no}.",
                code="INVALID_AWG_CONFIG",
            )

        if "=" not in stripped:
            raise BadRequestError(
                f"Некорректная строка конфигурации без '=' в строке {line_no}.",
                code="INVALID_AWG_CONFIG",
            )

        raw_key, raw_val = stripped.split("=", 1)
        key = raw_key.strip().lower()
        val = raw_val.strip()
        if not key:
            raise BadRequestError(
                f"Пустое имя параметра в строке {line_no}.",
                code="INVALID_AWG_CONFIG",
            )

        target_map = iface_map if current_section == "interface" else peer_map
        if key in ("address", "dns", "allowedips") and key in target_map and val:
            target_map[key] = f"{target_map[key]}, {val}"
        else:
            target_map[key] = val

    if iface_sections != 1 or peer_sections != 1:
        raise BadRequestError(
            "Конфигурация .conf должна содержать секции [Interface] и [Peer].",
            code="INVALID_AWG_CONFIG",
        )

    return iface_map, peer_map


def _first_non_empty(mapping: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        val = mapping.get(key)
        if _is_non_empty_value(val):
            return val
    return None


def _parse_ipv4_address_field(raw_address: Any) -> str:
    """Filter out IPv6 entries from Address and return the first valid IPv4Interface."""
    if not isinstance(raw_address, str) or not raw_address.strip():
        raise BadRequestError(
            "В секции [Interface] отсутствует обязательное поле Address.",
            code="INVALID_AWG_CONFIG",
        )

    tokens = [part.strip() for part in raw_address.split(",") if part.strip()]
    if not tokens:
        raise BadRequestError(
            "Поле Address не содержит адресов.",
            code="INVALID_AWG_CONFIG",
        )

    ipv4_result: str | None = None
    for token in tokens:
        try:
            ipv4_iface = ipaddress.IPv4Interface(token)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            try:
                ipaddress.IPv6Interface(token)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
                raise BadRequestError(
                    f"Некорректный IP-адрес или подсеть в поле Address: '{token}'.",
                    code="INVALID_AWG_CONFIG",
                ) from exc
            # Valid IPv6 address/subnet -> ignore per strict IPv4 policy
            continue

        if ipv4_result is None:
            ipv4_result = str(ipv4_iface)

    if ipv4_result is None:
        raise BadRequestError(
            "Поле Address не содержит ни одного IPv4-адреса (IPv6 не поддерживается).",
            code="INVALID_AWG_CONFIG",
        )

    return ipv4_result


def _validate_wg_key(raw_key: Any, field_label: str, *, required: bool = True) -> str:
    """Validate a 32-byte Base64-encoded WireGuard key."""
    if raw_key is None or (isinstance(raw_key, str) and not raw_key.strip()):
        if not required:
            return ""
        raise BadRequestError(
            f"Отсутствует обязательный ключ {field_label}.",
            code="INVALID_AWG_CONFIG",
        )

    if not isinstance(raw_key, str):
        raise BadRequestError(
            f"Ключ {field_label} должен быть строкой Base64.",
            code="INVALID_AWG_CONFIG",
        )

    cleaned = raw_key.strip()
    if not cleaned.isascii():
        raise BadRequestError(
            f"Ключ {field_label} содержит недопустимые не-ASCII символы.",
            code="INVALID_AWG_CONFIG",
        )

    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadRequestError(
            f"Ключ {field_label} не является валидной строкой Base64.",
            code="INVALID_AWG_CONFIG",
        ) from exc

    if len(decoded) != _WG_KEY_BYTES_LEN:
        raise BadRequestError(
            f"Ключ {field_label} должен иметь длину ровно 32 байта.",
            code="INVALID_AWG_CONFIG",
        )

    return cleaned


def _is_ipv6_literal(candidate: str) -> bool:
    """Check whether a host string is an IPv6 address (with optional zone index)."""
    clean = candidate.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1].strip()
    clean = clean.split("%", 1)[0]
    try:
        ipaddress.IPv6Address(clean)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def _validate_endpoint_host(host: str) -> str:
    """Validate that endpoint host is either a valid IPv4 address or RFC-1123 hostname."""
    if not host or not host.isascii():
        raise BadRequestError(
            "Некорректный хост в поле Endpoint.",
            code="INVALID_AWG_CONFIG",
        )

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise BadRequestError(
            "Хост в поле Endpoint содержит пробелы или управляющие символы.",
            code="INVALID_AWG_CONFIG",
        )

    if _is_ipv6_literal(host):
        raise BadRequestError(
            "IPv6 в поле Endpoint не поддерживается; поддерживаются только IPv4 и доменные имена.",
            code="IPV6_ENDPOINT_UNSUPPORTED",
        )

    try:
        return str(ipaddress.IPv4Address(host))
    except (ipaddress.AddressValueError, ValueError):
        pass

    if len(host) > _MAX_HOSTNAME_LEN or host.startswith(".") or host.endswith("."):
        raise BadRequestError(
            f"Некорректное доменное имя в поле Endpoint: '{host}'.",
            code="INVALID_AWG_CONFIG",
        )

    labels = host.split(".")
    for label in labels:
        if not label or not _HOSTNAME_LABEL_RE.fullmatch(label):
            raise BadRequestError(
                f"Некорректное доменное имя в поле Endpoint: '{host}'.",
                code="INVALID_AWG_CONFIG",
            )

    if not _ASCII_LETTER_RE.search(labels[-1]):
        raise BadRequestError(
            f"Некорректный IPv4-адрес или домен верхнего уровня в Endpoint: '{host}'.",
            code="INVALID_AWG_CONFIG",
        )

    return host


def _parse_port(raw_port: Any, field_label: str = "Endpoint") -> int:
    if isinstance(raw_port, bool):
        raise BadRequestError(
            f"Некорректный порт в поле {field_label}.",
            code="INVALID_AWG_CONFIG",
        )
    if isinstance(raw_port, int):
        port = raw_port
    elif isinstance(raw_port, str):
        if not _DIGITS_RE.fullmatch(raw_port):
            raise BadRequestError(
                f"Некорректный порт в поле {field_label}: '{raw_port}'.",
                code="INVALID_AWG_CONFIG",
            )
        port = int(raw_port)
    else:
        raise BadRequestError(
            f"Некорректный порт в поле {field_label}.",
            code="INVALID_AWG_CONFIG",
        )

    if not (_MIN_PORT <= port <= _MAX_PORT):
        raise BadRequestError(
            f"Порт в поле {field_label} должен быть в диапазоне {_MIN_PORT}..{_MAX_PORT}.",
            code="INVALID_AWG_CONFIG",
        )
    return port


def _parse_endpoint(raw_endpoint: Any) -> tuple[str, int]:
    """Parse [Peer] Endpoint into (endpoint_host, endpoint_port)."""
    if not isinstance(raw_endpoint, str) or not raw_endpoint.strip():
        raise BadRequestError(
            "В секции [Peer] отсутствует обязательное поле Endpoint.",
            code="INVALID_AWG_CONFIG",
        )

    endpoint = raw_endpoint.strip()

    if endpoint.startswith("["):
        close_idx = endpoint.find("]")
        if close_idx == -1:
            raise BadRequestError(
                "Некорректный синтаксис скобок в поле Endpoint.",
                code="INVALID_AWG_CONFIG",
            )
        inner_host = endpoint[1:close_idx]
        if _is_ipv6_literal(inner_host) or ":" in inner_host:
            raise BadRequestError(
                "IPv6 в поле Endpoint не поддерживается; поддерживаются только IPv4 и доменные имена.",
                code="IPV6_ENDPOINT_UNSUPPORTED",
            )
        raise BadRequestError(
            "Квадратные скобки в поле Endpoint недопустимы для IPv4 и доменных имён.",
            code="INVALID_AWG_CONFIG",
        )

    colon_count = endpoint.count(":")
    if colon_count == 0:
        raise BadRequestError(
            "Поле Endpoint должно быть задано в формате 'host:port'.",
            code="INVALID_AWG_CONFIG",
        )

    if colon_count > 1:
        host_guess = endpoint.rsplit(":", 1)[0]
        if _is_ipv6_literal(endpoint) or _is_ipv6_literal(host_guess):
            raise BadRequestError(
                "IPv6 в поле Endpoint не поддерживается; поддерживаются только IPv4 и доменные имена.",
                code="IPV6_ENDPOINT_UNSUPPORTED",
            )
        raise BadRequestError(
            f"Некорректный формат поля Endpoint: '{endpoint}'.",
            code="INVALID_AWG_CONFIG",
        )

    host_part, port_part = endpoint.split(":", 1)
    validated_host = _validate_endpoint_host(host_part)
    validated_port = _parse_port(port_part)
    return validated_host, validated_port


def _parse_strict_int(raw_val: Any, field_label: str) -> int:
    if isinstance(raw_val, bool):
        raise BadRequestError(
            f"Параметр {field_label} должен быть целым числом.",
            code="INVALID_AWG_CONFIG",
        )
    if isinstance(raw_val, int):
        return raw_val
    if isinstance(raw_val, str):
        cleaned = raw_val.strip()
        if not _SIGNED_DIGITS_RE.fullmatch(cleaned):
            raise BadRequestError(
                f"Параметр {field_label} должен быть целым числом, получено: '{raw_val}'.",
                code="INVALID_AWG_CONFIG",
            )
        return int(cleaned)
    raise BadRequestError(
        f"Параметр {field_label} должен быть целым числом.",
        code="INVALID_AWG_CONFIG",
    )


def _parse_persistent_keepalive(raw_keepalive: Any) -> int:
    if raw_keepalive is None or (
        isinstance(raw_keepalive, str) and not raw_keepalive.strip()
    ):
        return FORCED_PERSISTENT_KEEPALIVE

    value = _parse_strict_int(raw_keepalive, "PersistentKeepalive")
    if value < 0 or value > _MAX_KEEPALIVE:
        raise BadRequestError(
            f"Параметр PersistentKeepalive должен быть в диапазоне 0..{_MAX_KEEPALIVE}.",
            code="INVALID_AWG_CONFIG",
        )
    if value == 0:
        return FORCED_PERSISTENT_KEEPALIVE
    return value


def _parse_mtu(raw_mtu: Any) -> int:
    if raw_mtu is None or (isinstance(raw_mtu, str) and not raw_mtu.strip()):
        return DEFAULT_AWG_MTU

    value = _parse_strict_int(raw_mtu, "MTU")
    if not (_MIN_MTU <= value <= _MAX_MTU):
        raise BadRequestError(
            f"Параметр MTU должен быть в диапазоне {_MIN_MTU}..{_MAX_MTU}.",
            code="INVALID_AWG_CONFIG",
        )
    return value


def _parse_awg_nonneg_int(raw_val: Any, param_name: str) -> int:
    if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
        return 0
    value = _parse_strict_int(raw_val, param_name)
    if value < 0:
        raise BadRequestError(
            f"Параметр AmneziaWG {param_name} не может быть отрицательным.",
            code="INVALID_AWG_CONFIG",
        )
    return value


def _parse_awg_header_param(raw_val: Any, param_name: str) -> str:
    if raw_val is None:
        return ""
    if isinstance(raw_val, bool):
        raise BadRequestError(
            f"Некорректное значение заголовка {param_name}.",
            code="INVALID_AWG_CONFIG",
        )
    if isinstance(raw_val, int):
        if raw_val < 0:
            raise BadRequestError(
                f"Значение заголовка {param_name} не может быть отрицательным.",
                code="INVALID_AWG_CONFIG",
            )
        return str(raw_val)
    if not isinstance(raw_val, str):
        raise BadRequestError(
            f"Некорректный тип заголовка {param_name}.",
            code="INVALID_AWG_CONFIG",
        )

    cleaned = raw_val.strip()
    if not cleaned:
        return ""

    if _DIGITS_RE.fullmatch(cleaned):
        return cleaned

    range_match = _HEADER_RANGE_RE.fullmatch(cleaned)
    if range_match is not None:
        low_str, high_str = range_match.group(1), range_match.group(2)
        low_val, high_val = int(low_str), int(high_str)
        if low_val > high_val:
            raise BadRequestError(
                f"В диапазоне заголовка {param_name} минимальное значение больше максимального: '{cleaned}'.",
                code="INVALID_AWG_CONFIG",
            )
        return f"{low_str}-{high_str}"

    raise BadRequestError(
        f"Некорректный формат заголовка {param_name}: '{cleaned}' (ожидается неотрицательное целое или диапазон 'min-max').",
        code="INVALID_AWG_CONFIG",
    )


def _parse_awg_init_tag(raw_val: Any, param_name: str) -> str:
    if raw_val is None:
        return ""
    if not isinstance(raw_val, str):
        raise BadRequestError(
            f"Параметр обфускации {param_name} должен быть строкой.",
            code="INVALID_AWG_CONFIG",
        )
    if "\n" in raw_val or "\r" in raw_val or "\x00" in raw_val:
        raise BadRequestError(
            f"Параметр обфускации {param_name} не должен содержать переносов строк или нулевых байтов.",
            code="INVALID_AWG_CONFIG",
        )
    return raw_val.strip()


def uses_awg2_features(awg_params: Mapping[str, Any]) -> bool:
    """Return True if awg_params uses any AmneziaWG v2 extensions (S3/S4, I1-I5, H1-H4 ranges)."""
    for key in AWG2_INT_PARAM_KEYS:
        raw_int = awg_params.get(key, 0)
        if raw_int is not None and raw_int != "" and _parse_awg_nonneg_int(raw_int, key.upper()) > 0:
            return True

    for key in AWG2_INIT_PARAM_KEYS:
        raw_tag = awg_params.get(key, "")
        if raw_tag is not None and str(raw_tag).strip():
            return True

    for key in AWG_HEADER_PARAM_KEYS:
        raw_hdr = awg_params.get(key, "")
        if raw_hdr is not None and "-" in str(raw_hdr).strip():
            return True

    return False


def validate_container_compatibility(
    protocol: str,
    awg_params: Mapping[str, Any],
    container_name: str | None,
) -> None:
    """Validate that the parsed AWG protocol/features are supported by the entry server container."""
    if protocol not in PROTOCOLS:
        raise BadRequestError(
            f"Неизвестная версия протокола AmneziaWG: '{protocol}'.",
            code="INVALID_AWG_CONFIG",
        )

    if not container_name:
        return

    normalized_container = container_name.strip()
    if normalized_container == "amnezia-awg" and (
        protocol == "awg2" or uses_awg2_features(awg_params)
    ):
        raise BadRequestError(
            "Контейнер входного сервера 'amnezia-awg' (AmneziaWG v1) не поддерживает "
            "параметры протокола AmneziaWG v2 (S3, S4, I1–I5, диапазоны значений в H1–H4). "
            "Обновите протокол на входном сервере до AmneziaWG v2 (amnezia-awg2).",
            code="AWG2_INCOMPATIBLE_CONTAINER",
            details={
                "container_name": normalized_container,
                "protocol": "awg2",
            },
        )


def parse_awg_config(
    raw_input: str,
    *,
    container_name: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Parse an AmneziaWG .conf text or vpn://... URI into (protocol, config_dict)."""
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise BadRequestError(
            "Передана пустая конфигурация AmneziaWG.",
            code="INVALID_AWG_CONFIG",
        )

    stripped_input = raw_input.strip()
    fallback_fields: dict[str, Any] = {}
    iface_map: dict[str, Any] = {}
    peer_map: dict[str, Any] = {}

    if stripped_input[: len(_VPN_URI_PREFIX)].lower() == _VPN_URI_PREFIX:
        payload = decode_vpn_uri(stripped_input)
        ini_text, fallback_fields = _extract_vpn_sources(payload)
        if ini_text is not None:
            iface_map, peer_map = _parse_ini_sections(ini_text)
    else:
        iface_map, peer_map = _parse_ini_sections(stripped_input)

    raw_address = _first_non_empty(iface_map, "address")
    if raw_address is None:
        raw_address = _first_non_empty(fallback_fields, "client_ip", "address")

    raw_priv_key = _first_non_empty(iface_map, "privatekey")
    if raw_priv_key is None:
        raw_priv_key = _first_non_empty(
            fallback_fields,
            "client_priv_key",
            "private_key",
            "privatekey",
        )

    raw_pub_key = _first_non_empty(peer_map, "publickey")
    if raw_pub_key is None:
        raw_pub_key = _first_non_empty(
            fallback_fields,
            "server_pub_key",
            "public_key",
            "publickey",
        )

    raw_psk = _first_non_empty(peer_map, "presharedkey")
    if raw_psk is None:
        raw_psk = _first_non_empty(
            fallback_fields,
            "psk_key",
            "preshared_key",
            "presharedkey",
        )

    raw_endpoint = _first_non_empty(peer_map, "endpoint")
    if raw_endpoint is None:
        raw_endpoint = _first_non_empty(fallback_fields, "endpoint")
    if raw_endpoint is None:
        host_fallback = _first_non_empty(
            fallback_fields,
            "hostname",
            "host_name",
            "endpoint_host",
        )
        port_fallback = _first_non_empty(
            fallback_fields,
            "port",
            "endpoint_port",
        )
        if host_fallback is not None:
            host_str = str(host_fallback).strip()
            if _is_ipv6_literal(host_str):
                raise BadRequestError(
                    "IPv6 в поле Endpoint не поддерживается; поддерживаются только IPv4 и доменные имена.",
                    code="IPV6_ENDPOINT_UNSUPPORTED",
                )
            if port_fallback is not None:
                port_str = str(port_fallback).strip()
                raw_endpoint = f"{host_str}:{port_str}"

    raw_keepalive = _first_non_empty(peer_map, "persistentkeepalive")
    if raw_keepalive is None:
        raw_keepalive = _first_non_empty(
            fallback_fields,
            "persistent_keepalive",
            "persistentkeepalive",
        )

    raw_mtu = _first_non_empty(iface_map, "mtu")
    if raw_mtu is None:
        raw_mtu = _first_non_empty(fallback_fields, "mtu")

    address = _parse_ipv4_address_field(raw_address)
    private_key = _validate_wg_key(raw_priv_key, "PrivateKey", required=True)
    public_key = _validate_wg_key(raw_pub_key, "PublicKey", required=True)
    preshared_key = _validate_wg_key(raw_psk, "PresharedKey", required=False)
    endpoint_host, endpoint_port = _parse_endpoint(raw_endpoint)
    persistent_keepalive = _parse_persistent_keepalive(raw_keepalive)
    mtu = _parse_mtu(raw_mtu)

    awg_params: dict[str, Any] = {}
    jmax_explicit = (
        _first_non_empty(iface_map, "jmax") is not None
        or _first_non_empty(fallback_fields, "jmax") is not None
    )

    for key in AWG1_INT_PARAM_KEYS + AWG2_INT_PARAM_KEYS:
        raw_param = _first_non_empty(iface_map, key)
        if raw_param is None:
            raw_param = _first_non_empty(fallback_fields, key)
        awg_params[key] = _parse_awg_nonneg_int(raw_param, _AWG_CONF_KEY_CASE[key])

    jmin_val: int = awg_params["jmin"]
    jmax_val: int = awg_params["jmax"]
    if jmin_val > 0 and (jmax_val > 0 or jmax_explicit) and jmin_val > jmax_val:
        raise BadRequestError(
            f"Параметр Jmin ({jmin_val}) не может быть больше Jmax ({jmax_val}).",
            code="INVALID_AWG_CONFIG",
        )

    for key in AWG_HEADER_PARAM_KEYS:
        raw_param = _first_non_empty(iface_map, key)
        if raw_param is None:
            raw_param = _first_non_empty(fallback_fields, key)
        awg_params[key] = _parse_awg_header_param(raw_param, _AWG_CONF_KEY_CASE[key])

    for key in AWG2_INIT_PARAM_KEYS:
        raw_param = _first_non_empty(iface_map, key)
        if raw_param is None:
            raw_param = _first_non_empty(fallback_fields, key)
        awg_params[key] = _parse_awg_init_tag(raw_param, _AWG_CONF_KEY_CASE[key])

    protocol = "awg2" if uses_awg2_features(awg_params) else "awg1"
    if container_name is not None:
        validate_container_compatibility(protocol, awg_params, container_name)

    ordered_awg_params = {key: awg_params[key] for key in ALL_AWG_PARAM_KEYS}
    config: dict[str, Any] = {
        "address": address,
        "private_key": private_key,
        "public_key": public_key,
        "preshared_key": preshared_key,
        "endpoint_host": endpoint_host,
        "endpoint_port": endpoint_port,
        "persistent_keepalive": persistent_keepalive,
        "mtu": mtu,
        "awg_params": ordered_awg_params,
    }
    return protocol, config


def render_awg_conf(
    config: Mapping[str, Any],
    *,
    resolved_endpoint_ip: str | None = None,
) -> str:
    """Render a low-level configuration file suitable for ``awg setconf mynetN <tmp.conf>``."""
    if not isinstance(config, Mapping):
        raise BadRequestError(
            "Конфигурация интерфейса должна быть словарём.",
            code="INVALID_AWG_CONFIG",
        )

    private_key = _validate_wg_key(config.get("private_key"), "PrivateKey", required=True)
    public_key = _validate_wg_key(config.get("public_key"), "PublicKey", required=True)
    preshared_key = _validate_wg_key(
        config.get("preshared_key", ""),
        "PresharedKey",
        required=False,
    )

    if resolved_endpoint_ip is not None:
        if not isinstance(resolved_endpoint_ip, str) or not resolved_endpoint_ip.strip():
            raise BadRequestError(
                "Передан пустой resolved_endpoint_ip.",
                code="INVALID_AWG_CONFIG",
            )
        resolved_clean = resolved_endpoint_ip.strip()
        if _is_ipv6_literal(resolved_clean):
            raise BadRequestError(
                "IPv6 в resolved_endpoint_ip не поддерживается.",
                code="IPV6_ENDPOINT_UNSUPPORTED",
            )
        try:
            endpoint_host = str(ipaddress.IPv4Address(resolved_clean))
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise BadRequestError(
                f"Некорректный IPv4-адрес в resolved_endpoint_ip: '{resolved_clean}'.",
                code="INVALID_AWG_CONFIG",
            ) from exc
    else:
        raw_host = config.get("endpoint_host")
        if not isinstance(raw_host, str) or not raw_host.strip():
            raise BadRequestError(
                "Отсутствует endpoint_host в конфигурации туннеля.",
                code="INVALID_AWG_CONFIG",
            )
        endpoint_host = _validate_endpoint_host(raw_host.strip())

    endpoint_port = _parse_port(config.get("endpoint_port"), "endpoint_port")

    raw_keepalive = config.get("persistent_keepalive")
    if raw_keepalive is None or raw_keepalive == "":
        keepalive = FORCED_PERSISTENT_KEEPALIVE
    else:
        parsed_ka = _parse_strict_int(raw_keepalive, "persistent_keepalive")
        if parsed_ka > _MAX_KEEPALIVE:
            raise BadRequestError(
                f"Параметр persistent_keepalive превышает {_MAX_KEEPALIVE}.",
                code="INVALID_AWG_CONFIG",
            )
        keepalive = parsed_ka if parsed_ka > 0 else FORCED_PERSISTENT_KEEPALIVE

    raw_awg_params = config.get("awg_params") or {}
    if not isinstance(raw_awg_params, Mapping):
        raise BadRequestError(
            "Поле awg_params должно быть словарём.",
            code="INVALID_AWG_CONFIG",
        )

    lines: list[str] = [
        "[Interface]",
        f"PrivateKey = {private_key}",
    ]

    awg1_ints: dict[str, int] = {
        key: _parse_awg_nonneg_int(raw_awg_params.get(key, 0), _AWG_CONF_KEY_CASE[key])
        for key in AWG1_INT_PARAM_KEYS
    }
    if (
        awg1_ints["jmin"] > 0
        and awg1_ints["jmax"] > 0
        and awg1_ints["jmin"] > awg1_ints["jmax"]
    ):
        raise BadRequestError(
            f"Параметр Jmin ({awg1_ints['jmin']}) не может быть больше Jmax ({awg1_ints['jmax']}).",
            code="INVALID_AWG_CONFIG",
        )
    jc_val = awg1_ints["jc"]
    for key in AWG1_INT_PARAM_KEYS:
        val = awg1_ints[key]
        if val > 0 or jc_val > 0:
            lines.append(f"{_AWG_CONF_KEY_CASE[key]} = {val}")

    for key in AWG2_INT_PARAM_KEYS:
        val = _parse_awg_nonneg_int(raw_awg_params.get(key, 0), _AWG_CONF_KEY_CASE[key])
        if val > 0:
            lines.append(f"{_AWG_CONF_KEY_CASE[key]} = {val}")

    for key in AWG_HEADER_PARAM_KEYS:
        hdr_val = _parse_awg_header_param(
            raw_awg_params.get(key, ""),
            _AWG_CONF_KEY_CASE[key],
        )
        if hdr_val:
            lines.append(f"{_AWG_CONF_KEY_CASE[key]} = {hdr_val}")

    for key in AWG2_INIT_PARAM_KEYS:
        tag_val = _parse_awg_init_tag(
            raw_awg_params.get(key, ""),
            _AWG_CONF_KEY_CASE[key],
        )
        if tag_val:
            lines.append(f"{_AWG_CONF_KEY_CASE[key]} = {tag_val}")

    lines.append("")
    lines.append("[Peer]")
    lines.append(f"PublicKey = {public_key}")
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines.append(f"Endpoint = {endpoint_host}:{endpoint_port}")
    lines.append("AllowedIPs = 0.0.0.0/0")
    lines.append(f"PersistentKeepalive = {keepalive}")

    return "\n".join(lines) + "\n"
