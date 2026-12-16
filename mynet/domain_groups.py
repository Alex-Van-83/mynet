"""Domain group manager: safe URL fetching, `.domains` caching, and runtime statuses."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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

from mynet.constants import DEFAULT_DOMAIN_GROUPS_DIR
from mynet.env import EnvConfig
from mynet.ipset_manager import UrlFetcher, default_url_fetcher
from mynet.validation import parse_domain_entries, validate_domain_group_id

__all__ = [
    "DomainGroupManager",
    "DomainGroupRuntimeStatus",
]

logger = logging.getLogger(__name__)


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


def _format_domains_file(domains: Sequence[str]) -> str:
    """Serialize deduplicated domain entries into `.domains` / `.urls.cache` text."""
    if not domains:
        return ""
    return "\n".join(domains) + "\n"


def _read_domains_file(path: Path) -> list[str] | None:
    """Read and parse domain entries from a cache file; return ``None`` if absent/unreadable."""
    if not path.exists():
        return None
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Не удалось прочитать кэш доменной группы %s: %s", path, exc)
        return None
    return parse_domain_entries(raw_text.splitlines(), strict_syntax=False)


@dataclass(frozen=True, slots=True)
class DomainGroupRuntimeStatus:
    """Runtime status of a domain group stored separately from `configs/settings.json`."""

    group_id: str
    last_update_at: str | None = None
    domain_count: int = 0
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize runtime status into a JSON-ready dictionary."""
        return {
            "group_id": self.group_id,
            "last_update_at": self.last_update_at,
            "domain_count": self.domain_count,
            "last_error": self.last_error,
        }


class DomainGroupManager:
    """Manages domain group URL downloads, `.domains` caches, and runtime statuses."""

    def __init__(
        self,
        *,
        groups_dir: str | Path = DEFAULT_DOMAIN_GROUPS_DIR,
        status_path: str | Path | None = None,
        env: EnvConfig | None = None,
        fetcher: UrlFetcher = default_url_fetcher,
        lock: threading.RLock | None = None,
    ) -> None:
        self._groups_dir: Path = Path(groups_dir)
        self._status_path: Path = (
            Path(status_path) if status_path is not None else self._groups_dir / "status.json"
        )
        self._env: EnvConfig = env if env is not None else EnvConfig()
        self._fetcher: UrlFetcher = fetcher
        self._lock: threading.RLock = lock if lock is not None else threading.RLock()
        self._statuses: dict[str, DomainGroupRuntimeStatus] = self._load_statuses()

    @property
    def groups_dir(self) -> Path:
        """Directory containing `.domains` and `.urls.cache` files."""
        return self._groups_dir

    @property
    def status_path(self) -> Path:
        """Path to the runtime `status.json` file."""
        return self._status_path

    def _domains_path(self, group_id: str) -> Path:
        return self._groups_dir / f"{group_id}.domains"

    def _urls_cache_path(self, group_id: str) -> Path:
        return self._groups_dir / f"{group_id}.urls.cache"

    def _load_statuses(self) -> dict[str, DomainGroupRuntimeStatus]:
        if not self._status_path.exists():
            return {}
        try:
            raw_text = self._status_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "Не удалось загрузить %s (%s); запускаемся с пустыми статусами доменных групп",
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

        loaded: dict[str, DomainGroupRuntimeStatus] = {}
        for group_id, raw_entry in parsed.items():
            if not isinstance(group_id, str) or not group_id or not isinstance(raw_entry, dict):
                continue

            raw_updated = raw_entry.get("last_update_at")
            last_update_at = (
                raw_updated.strip()
                if isinstance(raw_updated, str) and raw_updated.strip()
                else None
            )

            raw_count = raw_entry.get("domain_count", 0)
            domain_count = (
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

            loaded[group_id] = DomainGroupRuntimeStatus(
                group_id=group_id,
                last_update_at=last_update_at,
                domain_count=domain_count,
                last_error=last_error,
            )
        return loaded

    def _save_statuses(self) -> None:
        payload = {
            group_id: {
                "last_update_at": status.last_update_at,
                "domain_count": status.domain_count,
                "last_error": status.last_error,
            }
            for group_id, status in sorted(self._statuses.items())
        }
        serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        _atomic_write_text(self._status_path, serialized)

    def get_status(self, group_id: str) -> DomainGroupRuntimeStatus:
        """Return runtime status for ``group_id`` (or a default status if not synced yet)."""
        with self._lock:
            return self._statuses.get(group_id, DomainGroupRuntimeStatus(group_id=group_id))

    def get_all_statuses(self) -> dict[str, DomainGroupRuntimeStatus]:
        """Return a shallow copy of all known domain group runtime statuses."""
        with self._lock:
            return dict(self._statuses)

    def enrich_groups_with_status(
        self,
        groups_cfg: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return deep copies of domain group configs enriched with runtime status fields."""
        with self._lock:
            enriched_list: list[dict[str, Any]] = []
            for item in groups_cfg:
                enriched = copy.deepcopy(dict(item))
                group_id = str(enriched.get("id") or "")
                status = self._statuses.get(
                    group_id,
                    DomainGroupRuntimeStatus(group_id=group_id),
                )
                enriched["last_update_at"] = status.last_update_at
                enriched["domain_count"] = status.domain_count
                enriched["last_error"] = status.last_error
                enriched_list.append(enriched)
            return enriched_list

    def sync_group(
        self,
        group_cfg: Mapping[str, Any],
        *,
        fetch_urls: bool = True,
    ) -> DomainGroupRuntimeStatus:
        """Fetch/cache domains, write `.domains`, and persist runtime status."""
        group_id = validate_domain_group_id(group_cfg.get("id"))

        raw_urls = group_cfg.get("urls") or ()
        urls = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()]
        manual_domains = parse_domain_entries(
            group_cfg.get("manual_domains") or (),
            strict_syntax=False,
        )

        # Perform network downloads outside the manager lock so status reads stay responsive.
        fetched_raw_domains: list[str] = []
        fetch_errors: list[str] = []
        fetch_success_count = 0

        if urls and fetch_urls:
            timeout = float(self._env.ipset_fetch_timeout)
            max_bytes = self._env.ipset_max_response_mb * 1024 * 1024
            for url in urls:
                try:
                    response_text = self._fetcher(url, timeout, max_bytes)
                    parsed = parse_domain_entries(
                        response_text.splitlines(),
                        strict_syntax=False,
                    )
                    fetched_raw_domains.extend(parsed)
                    fetch_success_count += 1
                except Exception as exc:
                    err_msg = f"{url}: {exc}"
                    fetch_errors.append(err_msg)
                    logger.warning("Ошибка загрузки доменной группы %s (%s)", group_id, err_msg)

        with self._lock:
            prev_status = self._statuses.get(group_id)
            domains_path = self._domains_path(group_id)
            urls_cache_path = self._urls_cache_path(group_id)
            now_iso = _utc_now_iso()

            url_domains: list[str]
            last_error: str | None
            last_update_at: str | None

            if not urls:
                url_domains = []
                last_error = None
                last_update_at = now_iso
                try:
                    urls_cache_path.unlink(missing_ok=True)
                except OSError:
                    pass
            elif not fetch_urls:
                cached = _read_domains_file(urls_cache_path)
                if cached is None:
                    cached = _read_domains_file(domains_path)
                url_domains = cached if cached is not None else []
                last_error = prev_status.last_error if prev_status is not None else None
                last_update_at = (
                    prev_status.last_update_at
                    if prev_status is not None and prev_status.last_update_at is not None
                    else now_iso
                )
            else:
                if not fetch_errors:
                    url_domains = parse_domain_entries(fetched_raw_domains, strict_syntax=False)
                    _atomic_write_text(urls_cache_path, _format_domains_file(url_domains))
                    last_error = None
                    last_update_at = now_iso
                elif fetch_success_count == 0:
                    cached = _read_domains_file(urls_cache_path)
                    url_domains = cached if cached is not None else []
                    last_error = "; ".join(fetch_errors)
                    last_update_at = (
                        prev_status.last_update_at
                        if prev_status is not None and prev_status.last_update_at is not None
                        else now_iso
                    )
                else:
                    deduped_fetched = parse_domain_entries(
                        fetched_raw_domains,
                        strict_syntax=False,
                    )
                    last_error = "; ".join(fetch_errors)
                    if deduped_fetched:
                        url_domains = deduped_fetched
                        if not urls_cache_path.exists():
                            _atomic_write_text(
                                urls_cache_path,
                                _format_domains_file(url_domains),
                            )
                    else:
                        cached = _read_domains_file(urls_cache_path)
                        url_domains = cached if cached is not None else []
                    last_update_at = (
                        prev_status.last_update_at
                        if prev_status is not None and prev_status.last_update_at is not None
                        else now_iso
                    )

            merged_domains = parse_domain_entries(
                [*url_domains, *manual_domains],
                strict_syntax=False,
            )
            _atomic_write_text(domains_path, _format_domains_file(merged_domains))

            status = DomainGroupRuntimeStatus(
                group_id=group_id,
                last_update_at=last_update_at,
                domain_count=len(merged_domains),
                last_error=last_error,
            )
            self._statuses[group_id] = status
            self._save_statuses()
            return status

    def ensure_all_groups(
        self,
        groups_cfg: Sequence[Mapping[str, Any]],
        *,
        fetch_missing: bool = True,
    ) -> dict[str, DomainGroupRuntimeStatus]:
        """Synchronize every configured domain group, fetching missing caches when allowed."""
        results: dict[str, DomainGroupRuntimeStatus] = {}
        for group_cfg in groups_cfg:
            group_id = validate_domain_group_id(group_cfg.get("id"))
            raw_urls = group_cfg.get("urls") or ()
            has_urls = any(isinstance(u, str) and u.strip() for u in raw_urls)
            has_cache = (
                self._urls_cache_path(group_id).exists()
                or self._domains_path(group_id).exists()
            )
            should_fetch = bool(has_urls and not has_cache and fetch_missing)
            results[group_id] = self.sync_group(
                group_cfg,
                fetch_urls=should_fetch,
            )
        return results

    def get_domains(
        self,
        group_id: str,
        group_cfg: Mapping[str, Any] | None = None,
    ) -> list[str]:
        """Read normalized domains for ``group_id`` from `.domains` cache (or manual fallback)."""
        validated_id = validate_domain_group_id(group_id)
        with self._lock:
            cached = _read_domains_file(self._domains_path(validated_id))
            if cached is not None:
                return cached
        if group_cfg is not None:
            return parse_domain_entries(
                group_cfg.get("manual_domains") or (),
                strict_syntax=False,
            )
        return []

    def get_all_domains_map(
        self,
        groups_cfg: Sequence[Mapping[str, Any]],
    ) -> dict[str, list[str]]:
        """Build a mapping `group_id -> list[str]` for all configured domain groups."""
        domains_map: dict[str, list[str]] = {}
        for group_cfg in groups_cfg:
            group_id = validate_domain_group_id(group_cfg.get("id"))
            domains_map[group_id] = self.get_domains(group_id, group_cfg=group_cfg)
        return domains_map

    def remove_group_files(self, group_id: str) -> None:
        """Remove local `.domains`, `.urls.cache`, and `status.json` entry for ``group_id``."""
        validated_id = validate_domain_group_id(group_id)
        with self._lock:
            for file_path in (
                self._domains_path(validated_id),
                self._urls_cache_path(validated_id),
            ):
                try:
                    file_path.unlink(missing_ok=True)
                except OSError as exc:
                    logger.warning("Не удалось удалить файл %s: %s", file_path, exc)

            if validated_id in self._statuses:
                del self._statuses[validated_id]
                self._save_statuses()
