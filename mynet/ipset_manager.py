"""IP-list (ipset) manager: safe URL fetching, .zone caching, runtime statuses, and atomic swap."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
from typing import Any
import urllib.parse
import urllib.request

from mynet.constants import (
    DEFAULT_DYNAMIC_IPSET_TTL,
    DEFAULT_IPSET_MODE,
    DEFAULT_IPSETS_DIR,
    IPSET_MAXNAMELEN,
    IPSET_MIN_MAXELEM,
    IPSET_PREFIX,
    IPSET_TMP_PREFIX,
    BadRequestError,
    MyNetError,
)
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.env import EnvConfig
from mynet.validation import (
    compute_ipset_maxelem,
    parse_ipset_entries,
    validate_ipset_id,
)

__all__ = [
    "IPSetManager",
    "IPSetRuntimeStatus",
    "UrlFetcher",
    "default_url_fetcher",
    "parse_ipset_list_headers",
    "render_ipset_restore_script",
]

logger = logging.getLogger(__name__)

_FETCH_CHUNK_SIZE: int = 65536
_USER_AGENT: str = "MyNet-IPSet-Updater/1.0"
_ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})

UrlFetcher = Callable[[str, float, int], str]


def _utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text to ``path`` via temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _format_entries_file(entries: Sequence[str]) -> str:
    """Serialize deduplicated IPv4/CIDR entries into `.zone` / `.urls.cache` text."""
    if not entries:
        return ""
    return "\n".join(entries) + "\n"


def _read_entries_file(path: Path) -> list[str] | None:
    """Read and parse IPv4/CIDR entries from a cache file; return ``None`` if absent/unreadable."""
    if not path.exists():
        return None
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Не удалось прочитать кэш IP-списка %s: %s", path, exc)
        return None
    return parse_ipset_entries(raw_text.splitlines(), strict_syntax=False)


def default_url_fetcher(url: str, timeout: float, max_bytes: int) -> str:
    """Fetch a text IP-list over HTTP/HTTPS enforcing timeout and streaming size limits."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"Некорректный URL списка IP: {url!r}")
    cleaned_url = url.strip()

    parsed = urllib.parse.urlsplit(cleaned_url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        raise ValueError(
            f"Недопустимая схема URL {parsed.scheme!r}: разрешены только http и https"
        )
    if not parsed.netloc:
        raise ValueError(f"URL списка IP должен содержать хост: {cleaned_url!r}")

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError(f"Некорректный таймаут загрузки URL: {timeout!r}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError(f"Некорректный лимит размера ответа: {max_bytes!r}")

    request = urllib.request.Request(
        cleaned_url,
        headers={"User-Agent": _USER_AGENT},
    )

    with urllib.request.urlopen(request, timeout=timeout) as response:
        geturl = getattr(response, "geturl", None)
        if callable(geturl):
            final_url = geturl()
            if isinstance(final_url, str) and final_url.strip():
                final_scheme = urllib.parse.urlsplit(final_url.strip()).scheme.lower()
                if final_scheme and final_scheme not in _ALLOWED_URL_SCHEMES:
                    raise ValueError(
                        f"Недопустимая схема после редиректа {final_scheme!r}: "
                        "разрешены только http и https"
                    )

        headers = getattr(response, "headers", None)
        raw_content_length = headers.get("Content-Length") if headers is not None else None
        if raw_content_length is not None:
            try:
                declared_length = int(str(raw_content_length).strip(), 10)
            except ValueError:
                declared_length = None
            if declared_length is not None and declared_length > max_bytes:
                raise ValueError(
                    f"Размер ответа ({declared_length} байт) превышает лимит "
                    f"IPSET_MAX_RESPONSE_MB ({max_bytes} байт) для {cleaned_url}"
                )

        chunks: list[bytes] = []
        total_read = 0
        while True:
            remaining = max_bytes - total_read
            chunk_size = min(_FETCH_CHUNK_SIZE, remaining + 1)
            chunk = response.read(chunk_size)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk_bytes = chunk.encode("utf-8", errors="replace")
            else:
                chunk_bytes = bytes(chunk)
            total_read += len(chunk_bytes)
            if total_read > max_bytes:
                raise ValueError(
                    f"Размер ответа превысил лимит IPSET_MAX_RESPONSE_MB "
                    f"({max_bytes} байт) при чтении {cleaned_url}"
                )
            chunks.append(chunk_bytes)

    return b"".join(chunks).decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class IPSetRuntimeStatus:
    """Runtime status of an ipset stored separately from `configs/settings.json`."""

    ipset_id: str
    last_update_at: str | None = None
    entry_count: int = 0
    last_error: str | None = None
    maxelem: int = IPSET_MIN_MAXELEM

    def to_dict(self) -> dict[str, Any]:
        """Serialize runtime status into a JSON-ready dictionary."""
        return {
            "ipset_id": self.ipset_id,
            "last_update_at": self.last_update_at,
            "entry_count": self.entry_count,
            "last_error": self.last_error,
            "maxelem": self.maxelem,
        }


def parse_ipset_list_headers(raw_output: str) -> dict[str, int]:
    """Parse `ipset list -t` output into `{ipset_id: entry_count}` for `mynet_*` sets."""
    counts: dict[str, int] = {}
    current_name: str | None = None

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            current_name = None
            continue
        if line.startswith("Name:"):
            current_name = line.split(":", 1)[1].strip()
            continue
        if line.startswith("Number of entries:") and current_name is not None:
            raw_count = line.split(":", 1)[1].strip()
            try:
                entry_count = int(raw_count, 10)
            except ValueError:
                continue
            if (
                current_name.startswith(IPSET_PREFIX)
                and not current_name.startswith(IPSET_TMP_PREFIX)
            ):
                ipset_id = current_name[len(IPSET_PREFIX) :]
                if ipset_id:
                    counts[ipset_id] = max(0, entry_count)

    return counts


def render_ipset_restore_script(
    ipset_id: str,
    entries: Sequence[str],
    *,
    maxelem: int | None = None,
) -> tuple[str, int]:
    """Build an atomic `ipset restore -exist` script using a temporary swap set."""
    validated_id = validate_ipset_id(ipset_id)
    target_name = f"{IPSET_PREFIX}{validated_id}"
    tmp_name = f"{IPSET_TMP_PREFIX}{validated_id}"
    if len(target_name) > IPSET_MAXNAMELEN or len(tmp_name) > IPSET_MAXNAMELEN:
        raise BadRequestError(
            f"Имя набора ipset превышает лимит ядра Linux ({IPSET_MAXNAMELEN} символов): {validated_id!r}",
            code="INVALID_IPSET_ID",
            details={"ipset_id": validated_id},
        )

    min_required = compute_ipset_maxelem(len(entries))
    if maxelem is None:
        resolved_maxelem = min_required
    else:
        if isinstance(maxelem, bool) or not isinstance(maxelem, int) or maxelem < 0:
            raise ValueError(f"maxelem must be a non-negative integer, got {maxelem!r}")
        resolved_maxelem = max(maxelem, min_required)

    lines: list[str] = [
        f"create {target_name} hash:net family inet maxelem {resolved_maxelem} -exist",
        f"create {tmp_name} hash:net family inet maxelem {resolved_maxelem}",
    ]
    for raw_entry in entries:
        if not isinstance(raw_entry, str):
            raise ValueError(f"Expected string ipset entry, got {type(raw_entry).__name__}")
        cleaned_entry = raw_entry.strip()
        if not cleaned_entry or any(ch.isspace() for ch in cleaned_entry):
            raise ValueError(f"Invalid ipset entry for restore script: {raw_entry!r}")
        lines.append(f"add {tmp_name} {cleaned_entry} -exist")

    lines.append(f"swap {tmp_name} {target_name}")
    lines.append(f"destroy {tmp_name}")
    return "\n".join(lines) + "\n", resolved_maxelem


class IPSetManager:
    """Manages ipset URL downloads, `.zone` caches, runtime statuses, and atomic kernel swaps."""

    def __init__(
        self,
        docker: AmneziaDockerClient,
        *,
        ipsets_dir: str | Path = DEFAULT_IPSETS_DIR,
        status_path: str | Path | None = None,
        env: EnvConfig | None = None,
        fetcher: UrlFetcher = default_url_fetcher,
        lock: threading.RLock | None = None,
    ) -> None:
        self._docker: AmneziaDockerClient = docker
        self._ipsets_dir: Path = Path(ipsets_dir)
        self._status_path: Path = (
            Path(status_path) if status_path is not None else self._ipsets_dir / "status.json"
        )
        self._env: EnvConfig = env if env is not None else EnvConfig()
        self._fetcher: UrlFetcher = fetcher
        self._lock: threading.RLock = lock if lock is not None else threading.RLock()
        self._statuses: dict[str, IPSetRuntimeStatus] = self._load_statuses()

    @property
    def ipsets_dir(self) -> Path:
        """Directory containing `.zone` and `.urls.cache` files."""
        return self._ipsets_dir

    @property
    def status_path(self) -> Path:
        """Path to the runtime `status.json` file."""
        return self._status_path

    def _zone_path(self, ipset_id: str) -> Path:
        return self._ipsets_dir / f"{ipset_id}.zone"

    def _urls_cache_path(self, ipset_id: str) -> Path:
        return self._ipsets_dir / f"{ipset_id}.urls.cache"

    def _load_statuses(self) -> dict[str, IPSetRuntimeStatus]:
        if not self._status_path.exists():
            return {}
        try:
            raw_text = self._status_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "Не удалось загрузить %s (%s); запускаемся с пустыми статусами ipset",
                self._status_path,
                exc,
            )
            return {}

        if not isinstance(parsed, dict):
            logger.warning(
                "Некорректный формат %s (ожидался JSON-объект); запускаемся с пустыми статусами",
                self._status_path,
            )
            return {}

        loaded: dict[str, IPSetRuntimeStatus] = {}
        for ipset_id, raw_entry in parsed.items():
            if not isinstance(ipset_id, str) or not ipset_id or not isinstance(raw_entry, dict):
                continue

            raw_updated = raw_entry.get("last_update_at")
            last_update_at = (
                raw_updated.strip()
                if isinstance(raw_updated, str) and raw_updated.strip()
                else None
            )

            raw_count = raw_entry.get("entry_count", 0)
            entry_count = (
                raw_count
                if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count >= 0
                else 0
            )

            raw_error = raw_entry.get("last_error")
            last_error = (
                raw_error.strip()
                if isinstance(raw_error, str) and raw_error.strip()
                else None
            )

            raw_maxelem = raw_entry.get("maxelem", IPSET_MIN_MAXELEM)
            maxelem = (
                raw_maxelem
                if isinstance(raw_maxelem, int)
                and not isinstance(raw_maxelem, bool)
                and raw_maxelem >= IPSET_MIN_MAXELEM
                else IPSET_MIN_MAXELEM
            )

            loaded[ipset_id] = IPSetRuntimeStatus(
                ipset_id=ipset_id,
                last_update_at=last_update_at,
                entry_count=entry_count,
                last_error=last_error,
                maxelem=maxelem,
            )
        return loaded

    def _save_statuses(self) -> None:
        payload = {
            ipset_id: {
                "last_update_at": status.last_update_at,
                "entry_count": status.entry_count,
                "last_error": status.last_error,
                "maxelem": status.maxelem,
            }
            for ipset_id, status in sorted(self._statuses.items())
        }
        serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        _atomic_write_text(self._status_path, serialized)

    def get_status(self, ipset_id: str) -> IPSetRuntimeStatus:
        """Return runtime status for ``ipset_id`` (or a default status if not synced yet)."""
        with self._lock:
            return self._statuses.get(ipset_id, IPSetRuntimeStatus(ipset_id=ipset_id))

    def get_all_statuses(self) -> dict[str, IPSetRuntimeStatus]:
        """Return a shallow copy of all known ipset runtime statuses."""
        with self._lock:
            return dict(self._statuses)

    def enrich_ipsets_with_status(
        self,
        ipsets: Sequence[Mapping[str, Any]],
        *,
        live_counts: Mapping[str, int] | None = None,
    ) -> list[dict[str, Any]]:
        """Return deep copies of ipset configs enriched with runtime status fields."""
        with self._lock:
            enriched_list: list[dict[str, Any]] = []
            for item in ipsets:
                enriched = copy.deepcopy(dict(item))
                ipset_id = str(enriched.get("id") or "")
                mode = str(enriched.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
                status = self._statuses.get(
                    ipset_id,
                    IPSetRuntimeStatus(ipset_id=ipset_id),
                )
                entry_count = status.entry_count
                if mode == "dynamic" and live_counts is not None and ipset_id in live_counts:
                    entry_count = int(live_counts[ipset_id])
                enriched["last_update_at"] = status.last_update_at
                enriched["entry_count"] = entry_count
                enriched["last_error"] = status.last_error
                enriched_list.append(enriched)
            return enriched_list

    def read_kernel_entry_counts(self, container_name: str) -> dict[str, int]:
        """Read live entry counts for all `mynet_*` sets in kernel via `ipset list -t`."""
        res = self._docker.exec_in_container(
            container_name,
            ["ipset", "list", "-t"],
            check=False,
        )
        if res.returncode != 0:
            return {}
        return parse_ipset_list_headers(res.stdout)

    def _read_single_kernel_count(self, container_name: str, ipset_id: str) -> int:
        """Read live entry count for a single `mynet_<ipset_id>` set from kernel."""
        res = self._docker.exec_in_container(
            container_name,
            ["ipset", "list", f"{IPSET_PREFIX}{ipset_id}", "-t"],
            check=False,
        )
        if res.returncode != 0:
            return 0
        return parse_ipset_list_headers(res.stdout).get(ipset_id, 0)

    def flush_ipset(
        self,
        container_name: str,
        ipset_id: str,
        *,
        ignore_missing: bool = False,
    ) -> IPSetRuntimeStatus:
        """Flush all entries from `mynet_<ipset_id>` in kernel and reset its runtime count."""
        validated_id = validate_ipset_id(ipset_id)
        target_name = f"{IPSET_PREFIX}{validated_id}"
        flush_args = ["ipset", "flush", target_name]
        with self._lock:
            if not ignore_missing:
                self._docker.exec_in_container(
                    container_name,
                    flush_args,
                    check=True,
                )
            else:
                res = self._docker.exec_in_container(
                    container_name,
                    flush_args,
                    check=False,
                )
                if res.returncode != 0:
                    err_text = f"{res.stderr} {res.stdout}".lower()
                    if not any(
                        marker in err_text
                        for marker in (
                            "does not exist",
                            "not exist",
                            "cannot be found",
                            "no such",
                        )
                    ):
                        stderr_msg = res.stderr.strip() or res.stdout.strip()
                        detail_suffix = (
                            f": {stderr_msg}"
                            if stderr_msg
                            else f" (код {res.returncode})"
                        )
                        raise MyNetError(
                            f"Ошибка выполнения команды в контейнере {container_name}{detail_suffix}",
                            code="DOCKER_EXEC_FAILED",
                            http_status=500,
                            details={
                                "container": container_name,
                                "args": list(flush_args),
                                "returncode": res.returncode,
                                "stderr": res.stderr.strip(),
                            },
                        )

            prev_status = self._statuses.get(validated_id)
            maxelem = prev_status.maxelem if prev_status is not None else IPSET_MIN_MAXELEM
            status = IPSetRuntimeStatus(
                ipset_id=validated_id,
                last_update_at=_utc_now_iso(),
                entry_count=0,
                last_error=None,
                maxelem=maxelem,
            )
            self._statuses[validated_id] = status
            self._save_statuses()
            return status

    def sync_ipset(
        self,
        container_name: str,
        ipset_cfg: Mapping[str, Any],
        *,
        fetch_urls: bool = True,
        ensure_binary: bool = True,
    ) -> IPSetRuntimeStatus:
        """Fetch/cache entries, write `.zone`, atomically swap ipset in kernel, and save status."""
        raw_id = ipset_cfg.get("id")
        ipset_id = validate_ipset_id(raw_id)  # type: ignore[arg-type]
        mode = str(ipset_cfg.get("mode") or DEFAULT_IPSET_MODE).strip().lower()

        if mode == "dynamic":
            dynamic_ttl = int(ipset_cfg.get("dynamic_ttl") or DEFAULT_DYNAMIC_IPSET_TTL)
            target_name = f"{IPSET_PREFIX}{ipset_id}"
            create_cmd = [
                "ipset",
                "create",
                target_name,
                "hash:net",
                "family",
                "inet",
                "maxelem",
                str(IPSET_MIN_MAXELEM),
                "timeout",
                str(dynamic_ttl),
                "-exist",
            ]
            with self._lock:
                if ensure_binary:
                    self._docker.ensure_ipset_installed(container_name)
                try:
                    self._docker.exec_in_container(
                        container_name,
                        create_cmd,
                        check=True,
                    )
                except MyNetError as exc:
                    err_text = f"{exc.message} {exc.details.get('stderr', '')}".lower()
                    if any(
                        marker in err_text
                        for marker in ("timeout", "different", "already exists")
                    ):
                        destroy_res = self._docker.exec_in_container(
                            container_name,
                            ["ipset", "destroy", target_name],
                            check=False,
                        )
                        if destroy_res.returncode == 0:
                            self._docker.exec_in_container(
                                container_name,
                                create_cmd,
                                check=True,
                            )
                        else:
                            raise
                    else:
                        raise

                live_count = self._read_single_kernel_count(container_name, ipset_id)
                status = IPSetRuntimeStatus(
                    ipset_id=ipset_id,
                    last_update_at=_utc_now_iso(),
                    entry_count=live_count,
                    last_error=None,
                    maxelem=IPSET_MIN_MAXELEM,
                )
                self._statuses[ipset_id] = status
                self._save_statuses()
                return status

        raw_urls = ipset_cfg.get("urls") or ()
        urls = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()]
        manual_entries = parse_ipset_entries(
            ipset_cfg.get("manual_entries") or (),
            strict_syntax=False,
        )

        # Perform network downloads outside the manager lock so status reads stay responsive.
        fetched_raw_entries: list[str] = []
        fetch_errors: list[str] = []
        fetch_success_count = 0

        if urls and fetch_urls:
            timeout = float(self._env.ipset_fetch_timeout)
            max_bytes = self._env.ipset_max_response_mb * 1024 * 1024
            for url in urls:
                try:
                    response_text = self._fetcher(url, timeout, max_bytes)
                    parsed = parse_ipset_entries(
                        response_text.splitlines(),
                        strict_syntax=False,
                    )
                    fetched_raw_entries.extend(parsed)
                    fetch_success_count += 1
                except Exception as exc:
                    err_msg = f"{url}: {exc}"
                    fetch_errors.append(err_msg)
                    logger.warning("Ошибка загрузки IP-списка %s (%s)", ipset_id, err_msg)

        with self._lock:
            prev_status = self._statuses.get(ipset_id)
            zone_path = self._zone_path(ipset_id)
            urls_cache_path = self._urls_cache_path(ipset_id)
            now_iso = _utc_now_iso()

            url_entries: list[str]
            last_error: str | None
            last_update_at: str | None

            if not urls:
                url_entries = []
                last_error = None
                last_update_at = now_iso
                try:
                    urls_cache_path.unlink(missing_ok=True)
                except OSError:
                    pass
            elif not fetch_urls:
                cached = _read_entries_file(urls_cache_path)
                if cached is None:
                    cached = _read_entries_file(zone_path)
                url_entries = cached if cached is not None else []
                last_error = prev_status.last_error if prev_status is not None else None
                last_update_at = (
                    prev_status.last_update_at
                    if prev_status is not None and prev_status.last_update_at is not None
                    else now_iso
                )
            else:
                if not fetch_errors:
                    url_entries = parse_ipset_entries(fetched_raw_entries, strict_syntax=False)
                    _atomic_write_text(urls_cache_path, _format_entries_file(url_entries))
                    last_error = None
                    last_update_at = now_iso
                elif fetch_success_count == 0:
                    cached = _read_entries_file(urls_cache_path)
                    url_entries = cached if cached is not None else []
                    last_error = "; ".join(fetch_errors)
                    last_update_at = (
                        prev_status.last_update_at
                        if prev_status is not None and prev_status.last_update_at is not None
                        else now_iso
                    )
                else:
                    deduped_fetched = parse_ipset_entries(
                        fetched_raw_entries,
                        strict_syntax=False,
                    )
                    last_error = "; ".join(fetch_errors)
                    if deduped_fetched:
                        url_entries = deduped_fetched
                        if not urls_cache_path.exists():
                            _atomic_write_text(
                                urls_cache_path,
                                _format_entries_file(url_entries),
                            )
                    else:
                        cached = _read_entries_file(urls_cache_path)
                        url_entries = cached if cached is not None else []
                    last_update_at = (
                        prev_status.last_update_at
                        if prev_status is not None and prev_status.last_update_at is not None
                        else now_iso
                    )

            merged_entries = parse_ipset_entries(
                [*url_entries, *manual_entries],
                strict_syntax=False,
            )
            _atomic_write_text(zone_path, _format_entries_file(merged_entries))

            if ensure_binary:
                self._docker.ensure_ipset_installed(container_name)

            tmp_set_name = f"{IPSET_TMP_PREFIX}{ipset_id}"
            self._docker.exec_in_container(
                container_name,
                ["ipset", "destroy", tmp_set_name],
                check=False,
            )

            script, resolved_maxelem = render_ipset_restore_script(ipset_id, merged_entries)
            self._docker.exec_in_container(
                container_name,
                ["ipset", "restore", "-exist"],
                stdin=script,
                timeout=60.0,
                check=True,
            )

            status = IPSetRuntimeStatus(
                ipset_id=ipset_id,
                last_update_at=last_update_at,
                entry_count=len(merged_entries),
                last_error=last_error,
                maxelem=resolved_maxelem,
            )
            self._statuses[ipset_id] = status
            self._save_statuses()
            return status

    def ensure_all_ipsets(
        self,
        container_name: str,
        ipsets_cfg: Sequence[Mapping[str, Any]],
        *,
        fetch_missing: bool = True,
    ) -> dict[str, IPSetRuntimeStatus]:
        """Ensure `ipset` binary is installed once and synchronize every configured ipset."""
        self._docker.ensure_ipset_installed(container_name)
        results: dict[str, IPSetRuntimeStatus] = {}
        for ipset_cfg in ipsets_cfg:
            raw_id = ipset_cfg.get("id")
            ipset_id = validate_ipset_id(raw_id)  # type: ignore[arg-type]
            mode = str(ipset_cfg.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
            if mode == "dynamic":
                should_fetch = False
            else:
                raw_urls = ipset_cfg.get("urls") or ()
                has_urls = any(isinstance(u, str) and u.strip() for u in raw_urls)
                has_cache = (
                    self._urls_cache_path(ipset_id).exists()
                    or self._zone_path(ipset_id).exists()
                )
                should_fetch = bool(has_urls and not has_cache and fetch_missing)
            results[ipset_id] = self.sync_ipset(
                container_name,
                ipset_cfg,
                fetch_urls=should_fetch,
                ensure_binary=False,
            )
        return results

    def cleanup_unused_ipsets(
        self,
        container_name: str,
        active_ipset_ids: Sequence[str],
    ) -> list[str]:
        """Destroy unused `mynet_*` / `mynet_tmp_*` sets in kernel without touching foreign sets."""
        active_names = {
            f"{IPSET_PREFIX}{validate_ipset_id(sid)}"
            for sid in active_ipset_ids
        }
        list_res = self._docker.exec_in_container(
            container_name,
            ["ipset", "list", "-n"],
            check=False,
        )
        if list_res.returncode != 0:
            return []

        removed: list[str] = []
        for raw_line in list_res.stdout.splitlines():
            name = raw_line.strip()
            if not name:
                continue
            if not (name.startswith(IPSET_PREFIX) or name.startswith(IPSET_TMP_PREFIX)):
                continue
            if name in active_names:
                continue
            destroy_res = self._docker.exec_in_container(
                container_name,
                ["ipset", "destroy", name],
                check=False,
            )
            if destroy_res.returncode == 0:
                removed.append(name)
            else:
                logger.warning(
                    "Не удалось удалить неиспользуемый ipset %s в контейнере %s: %s",
                    name,
                    container_name,
                    destroy_res.stderr.strip() or f"код {destroy_res.returncode}",
                )
        return removed

    def destroy_all_mynet_ipsets(self, container_name: str) -> list[str]:
        """Destroy all `mynet_*` and `mynet_tmp_*` sets in kernel (used during uninstall)."""
        return self.cleanup_unused_ipsets(container_name, active_ipset_ids=())

    def remove_ipset_files(self, ipset_id: str) -> None:
        """Remove local `.zone`, `.urls.cache`, and `status.json` entry for ``ipset_id``."""
        validated_id = validate_ipset_id(ipset_id)
        with self._lock:
            for file_path in (
                self._zone_path(validated_id),
                self._urls_cache_path(validated_id),
            ):
                try:
                    file_path.unlink(missing_ok=True)
                except OSError as exc:
                    logger.warning("Не удалось удалить файл %s: %s", file_path, exc)

            if validated_id in self._statuses:
                del self._statuses[validated_id]
                self._save_statuses()
