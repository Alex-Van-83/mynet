"""HTTP server, cookie authentication middleware, static asset serving, and REST API for MyNet."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import copy
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import mimetypes
from pathlib import Path, PurePosixPath
import re
import time
from typing import Any
import urllib.parse

from mynet.apply_engine import ApplyEngine, ApplyResult
from mynet.auth import AuthManager
from mynet.awg_config import parse_awg_config, uses_awg2_features
from mynet.cascade import (
    EntityEffectiveState,
    get_active_admin_client_id,
    resolve_effective_states,
)
from mynet.constants import (
    CASCADE_REASON_MANUAL,
    CLIENT_OTHER_ID,
    DEFAULT_DNS_LISTEN_PORT,
    DEFAULT_IPSET_MODE,
    TRAFFIC_LOG_DROP_INTERFACE_ID,
    BadRequestError,
    MyNetError,
    NotFoundError,
)
from mynet.dns_manager import DnsManager, DnsRuntimeStatus, render_dnsmasq_config
from mynet.docker_amnezia import AmneziaDockerClient
from mynet.domain_groups import DomainGroupManager
from mynet.env import EnvConfig
from mynet.healthcheck import HealthMonitor
from mynet.ipset_manager import IPSetManager
from mynet.metrics_db import (
    CLIENT_ROUTE_DAILY_RETENTION_DAYS,
    CLIENT_ROUTE_HOURLY_RETENTION_DAYS,
    DAILY_RETENTION_DAYS,
    DETAIL_RETENTION_HOURS,
    INCIDENT_RETENTION_DAYS,
    SITE_USAGE_DAILY_RETENTION_DAYS,
    SITE_USAGE_HOURLY_RETENTION_HOURS,
    VALID_CLIENT_ROUTE_GRANULARITIES,
    VALID_CLIENT_ROUTE_GROUP_BY,
    VALID_ENTITY_TYPES,
    VALID_SITE_USAGE_GRANULARITIES,
    VALID_SITE_USAGE_SORT_BY,
    MetricsDB,
    bytes_delta_to_mbps,
)
from mynet.store import SettingsStore
from mynet.traffic_log import TrafficLogCollector

logger = logging.getLogger(__name__)

MAX_JSON_BODY_BYTES: int = 2 * 1024 * 1024

__all__ = [
    "APIResponse",
    "MAX_JSON_BODY_BYTES",
    "MyNetAPIService",
    "MyNetHTTPServer",
    "MyNetRequestHandler",
    "create_http_server",
    "sanitize_interface_for_api",
]

_VALID_HISTORY_TYPES: tuple[str, ...] = (
    "tunnels",
    "tunnels_traffic",
    "clients",
    "routes",
    "client_routes",
    "system",
    "daily",
    "incidents",
)
_VALID_TUNNELS_TRAFFIC_GROUP_BY: tuple[str, ...] = ("tunnel", "table")

_METHODS_WITH_JSON_BODY: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})
_PARAM_PLACEHOLDER_RE: re.Pattern[str] = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")

_STATIC_MIME_OVERRIDES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".map": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}

_TEXT_MIME_PREFIXES: tuple[str, ...] = ("text/",)
_TEXT_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/javascript",
        "application/json",
        "application/xml",
    }
)


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Normalized request metadata passed to registered API route handlers."""

    method: str
    path: str
    path_params: dict[str, str]
    query: dict[str, list[str]]
    body: dict[str, Any]
    session: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class APIResponse:
    """Structured JSON or raw binary/text response produced by an API route handler."""

    status: int = 200
    body: Any = None
    headers: tuple[tuple[str, str], ...] = ()
    raw_body: bytes | None = None
    content_type: str | None = None


@dataclass(frozen=True, slots=True)
class _RouteEntry:
    """Registered REST API route definition."""

    method: str
    template: str
    pattern: re.Pattern[str]
    handler: Callable[[RequestContext], APIResponse]
    require_auth: bool = True


def _compile_route_pattern(template: str) -> re.Pattern[str]:
    """Compile a path template such as `/api/interfaces/{id}` into a regex."""
    parts: list[str] = []
    last_end = 0
    for match in _PARAM_PLACEHOLDER_RE.finditer(template):
        parts.append(re.escape(template[last_end : match.start()]))
        param_name = match.group(1)
        parts.append(f"(?P<{param_name}>[^/]+)")
        last_end = match.end()
    parts.append(re.escape(template[last_end:]))
    return re.compile("^" + "".join(parts) + "$")


def _normalize_api_path(raw_path: str) -> str:
    """Normalize API request path by collapsing a trailing slash."""
    if len(raw_path) > 1 and raw_path.endswith("/"):
        return raw_path.rstrip("/")
    return raw_path


def _guess_static_content_type(file_path: Path) -> str:
    """Determine Content-Type header for a static asset file."""
    suffix = file_path.suffix.lower()
    if suffix in _STATIC_MIME_OVERRIDES:
        return _STATIC_MIME_OVERRIDES[suffix]
    guessed, _ = mimetypes.guess_type(file_path.name)
    if not guessed:
        return "application/octet-stream"
    if guessed.startswith(_TEXT_MIME_PREFIXES) or guessed in _TEXT_MIME_TYPES:
        return f"{guessed}; charset=utf-8"
    return guessed


def sanitize_interface_for_api(iface: Mapping[str, Any]) -> dict[str, Any]:
    """Deep-copy an upstream interface record and mask secret WireGuard keys.

    Removes ``private_key`` and ``preshared_key`` from ``config`` and replaces
    them with boolean flags ``has_private_key`` and ``has_preshared_key``.
    """
    sanitized: dict[str, Any] = copy.deepcopy(dict(iface))
    cfg = sanitized.get("config")
    if isinstance(cfg, dict):
        raw_priv = cfg.pop("private_key", None)
        raw_psk = cfg.pop("preshared_key", None)
        cfg["has_private_key"] = bool(
            raw_priv.strip() if isinstance(raw_priv, str) else raw_priv
        )
        cfg["has_preshared_key"] = bool(
            raw_psk.strip() if isinstance(raw_psk, str) else raw_psk
        )
    return sanitized


class MyNetAPIService:
    """Core REST API router, auth middleware, business handlers, and static file resolver."""

    def __init__(
        self,
        *,
        store: SettingsStore,
        docker: AmneziaDockerClient,
        ipset_manager: IPSetManager,
        apply_engine: ApplyEngine,
        metrics_db: MetricsDB,
        auth_manager: AuthManager,
        health_monitor: HealthMonitor,
        domain_group_manager: DomainGroupManager | None = None,
        dns_manager: DnsManager | None = None,
        traffic_log_collector: TrafficLogCollector | None = None,
        env: EnvConfig | None = None,
        static_dir: str | Path | None = None,
    ) -> None:
        self.store: SettingsStore = store
        self.docker: AmneziaDockerClient = docker
        self.ipset_manager: IPSetManager = ipset_manager
        self.apply_engine: ApplyEngine = apply_engine
        self.metrics_db: MetricsDB = metrics_db
        self.auth_manager: AuthManager = auth_manager
        self.health_monitor: HealthMonitor = health_monitor
        self.domain_group_manager: DomainGroupManager = (
            domain_group_manager
            if domain_group_manager is not None
            else apply_engine.domain_group_manager
        )
        self.dns_manager: DnsManager = (
            dns_manager if dns_manager is not None else apply_engine.dns_manager
        )
        self.traffic_log_collector: TrafficLogCollector | None = traffic_log_collector
        self.env: EnvConfig = env if env is not None else apply_engine.env
        self.static_dir: Path | None = Path(static_dir) if static_dir is not None else None

        self._routes: list[_RouteEntry] = []
        self._register_routes()

    def _register_route(
        self,
        method: str,
        template: str,
        handler: Callable[[RequestContext], APIResponse],
        *,
        require_auth: bool = True,
    ) -> None:
        self._routes.append(
            _RouteEntry(
                method=method.upper(),
                template=template,
                pattern=_compile_route_pattern(template),
                handler=handler,
                require_auth=require_auth,
            )
        )

    def _register_routes(self) -> None:
        """Register all REST API routes (Parts 1 & 2: full specification section 10 contract)."""
        # Public endpoints (no session cookie required)
        self._register_route("GET", "/api/health", self._handle_health, require_auth=False)
        self._register_route("POST", "/api/auth/login", self._handle_auth_login, require_auth=False)
        self._register_route("POST", "/api/auth/setup", self._handle_auth_setup, require_auth=False)

        # Authenticated session endpoints
        self._register_route("POST", "/api/auth/logout", self._handle_auth_logout)
        self._register_route("GET", "/api/auth/me", self._handle_auth_me)
        self._register_route("POST", "/api/auth/password", self._handle_auth_password)

        # Monitoring & metrics endpoints
        self._register_route("GET", "/api/dashboard", self._handle_dashboard)
        self._register_route("GET", "/api/metrics/tunnels", self._handle_metrics_tunnels)
        self._register_route(
            "GET",
            "/api/metrics/tunnels-tree",
            self._handle_metrics_tunnels_tree,
        )
        self._register_route("GET", "/api/metrics/clients", self._handle_metrics_clients)
        self._register_route("GET", "/api/metrics/routes", self._handle_metrics_routes)
        self._register_route(
            "GET",
            "/api/metrics/client-routes",
            self._handle_metrics_client_routes,
        )
        self._register_route("GET", "/api/metrics/system", self._handle_metrics_system)
        self._register_route("GET", "/api/metrics/history", self._handle_metrics_history)

        # Clients endpoints
        self._register_route("GET", "/api/clients", self._handle_clients_list)
        self._register_route("POST", "/api/clients/sync", self._handle_clients_sync)
        self._register_route(
            "PATCH",
            "/api/clients/{id}/toggle",
            self._handle_clients_toggle,
        )
        self._register_route(
            "PATCH",
            "/api/clients/{id}/admin",
            self._handle_clients_admin,
        )

        # Interfaces (upstream tunnels) CRUD endpoints
        self._register_route("GET", "/api/interfaces", self._handle_interfaces_list)
        self._register_route("POST", "/api/interfaces", self._handle_interfaces_create)
        self._register_route("PUT", "/api/interfaces/{id}", self._handle_interfaces_update)
        self._register_route(
            "PATCH",
            "/api/interfaces/{id}/toggle",
            self._handle_interfaces_toggle,
        )
        self._register_route("DELETE", "/api/interfaces/{id}", self._handle_interfaces_delete)

        # Load-balancing tables CRUD endpoints
        self._register_route("GET", "/api/tables", self._handle_tables_list)
        self._register_route("POST", "/api/tables", self._handle_tables_create)
        self._register_route("PUT", "/api/tables/{id}", self._handle_tables_update)
        self._register_route("PATCH", "/api/tables/{id}/toggle", self._handle_tables_toggle)
        self._register_route("DELETE", "/api/tables/{id}", self._handle_tables_delete)

        # Domain groups CRUD & manual refresh endpoints
        self._register_route("GET", "/api/domain-groups", self._handle_domain_groups_list)
        self._register_route("POST", "/api/domain-groups", self._handle_domain_groups_create)
        self._register_route(
            "PUT",
            "/api/domain-groups/{id}",
            self._handle_domain_groups_update,
        )
        self._register_route(
            "PATCH",
            "/api/domain-groups/{id}/toggle",
            self._handle_domain_groups_toggle,
        )
        self._register_route(
            "POST",
            "/api/domain-groups/{id}/refresh",
            self._handle_domain_groups_refresh,
        )
        self._register_route(
            "DELETE",
            "/api/domain-groups/{id}",
            self._handle_domain_groups_delete,
        )

        # DNS interception settings & status endpoints
        self._register_route("GET", "/api/dns", self._handle_dns_get)
        self._register_route("PUT", "/api/dns", self._handle_dns_update)

        # Traffic log (site usage) settings, query, CSV export & clear endpoints
        self._register_route(
            "GET",
            "/api/traffic-log/settings",
            self._handle_traffic_log_settings_get,
        )
        self._register_route(
            "PUT",
            "/api/traffic-log/settings",
            self._handle_traffic_log_settings_update,
        )
        self._register_route("GET", "/api/traffic-log", self._handle_traffic_log_query)
        self._register_route(
            "GET",
            "/api/traffic-log/export.csv",
            self._handle_traffic_log_export_csv,
        )
        self._register_route(
            "POST",
            "/api/traffic-log/clear",
            self._handle_traffic_log_clear,
        )

        # IP-lists (ipsets) CRUD, manual refresh & dynamic flush endpoints
        self._register_route("GET", "/api/ipsets", self._handle_ipsets_list)
        self._register_route("POST", "/api/ipsets", self._handle_ipsets_create)
        self._register_route("PUT", "/api/ipsets/{id}", self._handle_ipsets_update)
        self._register_route("PATCH", "/api/ipsets/{id}/toggle", self._handle_ipsets_toggle)
        self._register_route("POST", "/api/ipsets/{id}/refresh", self._handle_ipsets_refresh)
        self._register_route("POST", "/api/ipsets/{id}/flush", self._handle_ipsets_flush)
        self._register_route("DELETE", "/api/ipsets/{id}", self._handle_ipsets_delete)

        # Routing rules (routes) CRUD endpoints
        self._register_route("GET", "/api/routes", self._handle_routes_list)
        self._register_route("POST", "/api/routes", self._handle_routes_create)
        self._register_route("PUT", "/api/routes/{id}", self._handle_routes_update)
        self._register_route("PATCH", "/api/routes/{id}/toggle", self._handle_routes_toggle)
        self._register_route("DELETE", "/api/routes/{id}", self._handle_routes_delete)

        # System status, apply, diagnostics & server network endpoints
        self._register_route("GET", "/api/status", self._handle_status)
        self._register_route("POST", "/api/apply", self._handle_apply)
        self._register_route("GET", "/api/diagnostics", self._handle_diagnostics)
        self._register_route("GET", "/api/system/network", self._handle_system_network_get)
        self._register_route("PUT", "/api/system/network", self._handle_system_network_update)

    # ------------------------------------------------------------------
    # Shared helpers for Part 1 & Part 2 handlers
    # ------------------------------------------------------------------

    def _run_apply_locked(
        self,
        *,
        routing_only: bool = False,
        notify_tunnels: bool = False,
        notify_interface_ids: Sequence[str] | None = None,
    ) -> ApplyResult:
        """Execute ApplyEngine under its lock with live tunnel map and MYNET_STATS hook."""
        with self.apply_engine.lock:
            online_map = self.health_monitor.get_tunnel_online_map()
            if routing_only:
                result = self.apply_engine.apply_routing_only(
                    tunnel_online_map=online_map,
                    on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats,
                )
            else:
                result = self.apply_engine.apply(
                    tunnel_online_map=online_map,
                    on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats,
                )
        if notify_tunnels:
            self.health_monitor.notify_tunnels_started(notify_interface_ids)
        return result

    @staticmethod
    def _parse_int_query(
        query: Mapping[str, Sequence[str]],
        name: str,
        default: int,
        *,
        min_value: int | None = None,
        max_value: int | None = None,
    ) -> int:
        """Parse an integer query parameter and clamp it to optional bounds."""
        values = query.get(name)
        if not values:
            return default
        raw = str(values[0]).strip()
        if not raw:
            return default
        try:
            parsed = int(raw, 10)
        except ValueError as exc:
            raise BadRequestError(
                f"Параметр запроса «{name}» должен быть целым числом.",
                code="INVALID_QUERY_PARAM",
                details={"param": name, "value": raw},
            ) from exc

        if min_value is not None:
            parsed = max(min_value, parsed)
        if max_value is not None:
            parsed = min(max_value, parsed)
        return parsed

    @staticmethod
    def _parse_optional_str_query(
        query: Mapping[str, Sequence[str]],
        name: str,
    ) -> str | None:
        """Extract a trimmed non-empty string query parameter or return None."""
        values = query.get(name)
        if not values:
            return None
        cleaned = str(values[0]).strip()
        return cleaned if cleaned else None

    @staticmethod
    def _parse_str_list_query(
        query: Mapping[str, Sequence[str]],
        *names: str,
    ) -> list[str]:
        """Collect comma-separated and repeated query values, trimming and deduplicating in order."""
        result: list[str] = []
        seen: set[str] = set()
        for name in names:
            values = query.get(name)
            if not values:
                continue
            for raw in values:
                for part in str(raw).split(","):
                    cleaned = part.strip()
                    if cleaned and cleaned not in seen:
                        seen.add(cleaned)
                        result.append(cleaned)
        return result

    @staticmethod
    def _parse_bool_query(
        query: Mapping[str, Sequence[str]],
        name: str,
        default: bool = False,
    ) -> bool:
        """Parse a boolean query parameter (`1/true/yes/on` vs `0/false/no/off`)."""
        values = query.get(name)
        if not values:
            return default
        raw = str(values[0]).strip()
        if not raw:
            return default
        lowered = raw.lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
        raise BadRequestError(
            f"Параметр запроса «{name}» должен быть булевым значением (true/false/1/0).",
            code="INVALID_QUERY_PARAM",
            details={"param": name, "value": raw},
        )

    @staticmethod
    def _require_str_field(
        body: Mapping[str, Any],
        field_name: str,
        *,
        allow_empty: bool = False,
    ) -> str:
        """Extract a required string field from a JSON request body."""
        value = body.get(field_name)
        if not isinstance(value, str):
            raise BadRequestError(
                f"Поле «{field_name}» обязательно и должно быть строкой.",
                code="VALIDATION_ERROR",
                details={"field": field_name},
            )
        if not allow_empty and not value:
            raise BadRequestError(
                f"Поле «{field_name}» не может быть пустым.",
                code="VALIDATION_ERROR",
                details={"field": field_name},
            )
        return value

    def _is_public_endpoint(self, method: str, normalized_path: str) -> bool:
        """Return True ONLY for explicitly public API endpoints (`GET /api/health`, `POST /api/auth/login`, `POST /api/auth/setup`)."""
        return (
            (method == "GET" and normalized_path == "/api/health")
            or (method == "POST" and normalized_path == "/api/auth/login")
            or (method == "POST" and normalized_path == "/api/auth/setup")
        )

    def _route_dispatch(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Sequence[str]] | None = None,
        body: dict[str, Any] | None = None,
        body_reader: Callable[[], dict[str, Any]] | None = None,
        cookie_header: str | None = None,
    ) -> APIResponse:
        """Authenticate, match route, parse JSON body when required, and invoke handler."""
        method_upper = method.upper()
        normalized_path = _normalize_api_path(path)
        query_dict: dict[str, list[str]] = (
            {str(k): [str(item) for item in v] for k, v in query.items()}
            if query is not None
            else {}
        )

        # Middleware: enforce cookie auth for all /api/* except GET /api/health, POST /api/auth/login, and POST /api/auth/setup
        session_meta: dict[str, Any] | None = None
        if not self._is_public_endpoint(method_upper, normalized_path):
            token = self.auth_manager.extract_session_token_from_cookie_header(cookie_header)
            session_meta = self.auth_manager.verify_session_token(token)

        # Match registered routes by path and method
        matched_entry: _RouteEntry | None = None
        matched_params: dict[str, str] = {}
        allowed_methods: list[str] = []

        for entry in self._routes:
            match = entry.pattern.fullmatch(normalized_path)
            if match is None:
                continue
            if entry.method not in allowed_methods:
                allowed_methods.append(entry.method)
            if entry.method == method_upper and matched_entry is None:
                matched_entry = entry
                matched_params = {
                    key: urllib.parse.unquote(val)
                    for key, val in match.groupdict().items()
                }

        if matched_entry is None:
            if allowed_methods:
                allowed_sorted = sorted(allowed_methods)
                return APIResponse(
                    status=405,
                    body={
                        "error": f"Метод {method_upper} не поддерживается для {normalized_path}.",
                        "code": "METHOD_NOT_ALLOWED",
                        "details": {
                            "method": method_upper,
                            "allowed": allowed_sorted,
                        },
                    },
                    headers=(("Allow", ", ".join(allowed_sorted)),),
                )
            raise NotFoundError(
                f"Эндпоинт {normalized_path} не найден.",
                code="NOT_FOUND",
                details={"path": normalized_path},
            )

        # Parse JSON body lazily for POST/PUT/PATCH after auth & route matching
        parsed_body: dict[str, Any]
        if body is not None:
            parsed_body = body
        elif method_upper in _METHODS_WITH_JSON_BODY and body_reader is not None:
            parsed_body = body_reader()
        else:
            parsed_body = {}

        ctx = RequestContext(
            method=method_upper,
            path=normalized_path,
            path_params=matched_params,
            query=query_dict,
            body=parsed_body,
            session=session_meta,
        )
        return matched_entry.handler(ctx)

    def handle_api_request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Sequence[str]] | None = None,
        body: dict[str, Any] | None = None,
        body_reader: Callable[[], dict[str, Any]] | None = None,
        cookie_header: str | None = None,
    ) -> APIResponse:
        """Top-level API dispatcher with unified JSON error handling."""
        try:
            return self._route_dispatch(
                method,
                path,
                query=query,
                body=body,
                body_reader=body_reader,
                cookie_header=cookie_header,
            )
        except MyNetError as exc:
            return APIResponse(status=exc.http_status, body=exc.to_dict())
        except Exception:
            logger.exception("Необработанная ошибка при обработке %s %s", method, path)
            return APIResponse(
                status=500,
                body={
                    "error": "Внутренняя ошибка сервера.",
                    "code": "INTERNAL_ERROR",
                    "details": {},
                },
            )

    # ------------------------------------------------------------------
    # Part 1 endpoint handlers: health & auth
    # ------------------------------------------------------------------

    def _handle_health(self, ctx: RequestContext) -> APIResponse:
        return APIResponse(
            status=200,
            body={
                "status": "ok",
                "service": "mynet",
                "password_configured": self.auth_manager.is_password_configured(),
            },
        )

    def _handle_auth_setup(self, ctx: RequestContext) -> APIResponse:
        password = self._require_str_field(ctx.body, "password", allow_empty=True)
        token, session_meta = self.auth_manager.setup_initial_password(password)
        cookie_value = self.auth_manager.build_session_cookie(token)
        return APIResponse(
            status=200,
            body={
                "ok": True,
                "session": session_meta,
            },
            headers=(("Set-Cookie", cookie_value),),
        )

    def _handle_auth_login(self, ctx: RequestContext) -> APIResponse:
        password = self._require_str_field(ctx.body, "password", allow_empty=True)
        token, session_meta = self.auth_manager.login(password)
        cookie_value = self.auth_manager.build_session_cookie(token)
        return APIResponse(
            status=200,
            body={
                "ok": True,
                "session": session_meta,
            },
            headers=(("Set-Cookie", cookie_value),),
        )

    def _handle_auth_logout(self, ctx: RequestContext) -> APIResponse:
        cookie_value = self.auth_manager.build_logout_cookie()
        return APIResponse(
            status=200,
            body={"ok": True},
            headers=(("Set-Cookie", cookie_value),),
        )

    def _handle_auth_me(self, ctx: RequestContext) -> APIResponse:
        return APIResponse(
            status=200,
            body={
                "authenticated": True,
                "session": ctx.session,
            },
        )

    def _handle_auth_password(self, ctx: RequestContext) -> APIResponse:
        current_password = self._require_str_field(
            ctx.body,
            "current_password",
            allow_empty=True,
        )
        new_password = self._require_str_field(
            ctx.body,
            "new_password",
            allow_empty=True,
        )
        self.auth_manager.change_password(current_password, new_password)
        new_token, new_session_meta = self.auth_manager.create_session_token()
        cookie_value = self.auth_manager.build_session_cookie(new_token)
        return APIResponse(
            status=200,
            body={
                "ok": True,
                "session": new_session_meta,
            },
            headers=(("Set-Cookie", cookie_value),),
        )

    # ------------------------------------------------------------------
    # Part 1 endpoint handlers: monitoring & metrics
    # ------------------------------------------------------------------

    def _handle_dashboard(self, ctx: RequestContext) -> APIResponse:
        tunnels_snapshot = self.health_monitor.get_tunnels_snapshot()
        routes_snapshot = self.health_monitor.get_routes_snapshot()
        clients_snapshot = self.health_monitor.get_clients_snapshot()
        system_snapshot = self.health_monitor.get_system_snapshot()
        outages_24h = self.metrics_db.get_tunnel_outage_counts_24h()
        recent_incidents = self.metrics_db.get_incidents(limit=20)
        store_clients = self.store.list_clients()

        online_tunnels = sum(1 for t in tunnels_snapshot if t.get("status") == "ONLINE")
        offline_tunnels = sum(1 for t in tunnels_snapshot if t.get("status") == "OFFLINE")
        disabled_tunnels = sum(1 for t in tunnels_snapshot if t.get("status") == "DISABLED")

        online_clients_by_id: dict[str, bool] = {
            str(item["id"]): bool(item.get("online", False))
            for item in clients_snapshot
            if isinstance(item.get("id"), str)
        }
        total_clients = len(store_clients)
        present_clients = sum(
            1 for item in store_clients if bool(item.get("present_in_amnezia", True))
        )
        removed_clients = total_clients - present_clients
        online_clients = sum(
            1 for item in store_clients if online_clients_by_id.get(str(item.get("id")), False)
        )
        disabled_clients = sum(
            1 for item in store_clients if item.get("enabled") is False
        )

        return APIResponse(
            status=200,
            body={
                "tunnels": tunnels_snapshot,
                "tunnels_summary": {
                    "total": len(tunnels_snapshot),
                    "online": online_tunnels,
                    "offline": offline_tunnels,
                    "disabled": disabled_tunnels,
                },
                "routes": routes_snapshot,
                "clients": {
                    "total": total_clients,
                    "online": online_clients,
                    "present_in_amnezia": present_clients,
                    "removed_in_amnezia": removed_clients,
                    "disabled": disabled_clients,
                },
                "system": system_snapshot,
                "outages_24h": outages_24h,
                "total_outages_24h": sum(outages_24h.values()),
                "recent_incidents": recent_incidents,
            },
        )

    def _handle_metrics_tunnels(self, ctx: RequestContext) -> APIResponse:
        return APIResponse(
            status=200,
            body={"tunnels": self.health_monitor.get_tunnels_snapshot()},
        )

    def _handle_metrics_tunnels_tree(self, ctx: RequestContext) -> APIResponse:
        client_ids = self._parse_str_list_query(ctx.query, "client_id", "client_ids")
        direction_ids = self._parse_str_list_query(ctx.query, "direction_id", "direction_ids")
        days = self._parse_int_query(
            ctx.query,
            "days",
            30,
            min_value=1,
            max_value=CLIENT_ROUTE_DAILY_RETENTION_DAYS,
        )
        hours_opt: int | None = None
        if self._parse_optional_str_query(ctx.query, "hours") is not None:
            hours_opt = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
        snapshot = self.health_monitor.get_tunnels_tree_snapshot(
            client_ids=client_ids or None,
            direction_ids=direction_ids or None,
            days=days,
            hours=hours_opt,
        )
        return APIResponse(status=200, body=snapshot)

    def _handle_metrics_clients(self, ctx: RequestContext) -> APIResponse:
        days = self._parse_int_query(
            ctx.query,
            "days",
            30,
            min_value=1,
            max_value=DAILY_RETENTION_DAYS,
        )
        hours_opt: int | None = None
        if self._parse_optional_str_query(ctx.query, "hours") is not None:
            hours_opt = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
        return APIResponse(
            status=200,
            body={
                "clients": self.health_monitor.get_clients_snapshot(
                    days=days,
                    hours=hours_opt,
                )
            },
        )

    def _handle_metrics_routes(self, ctx: RequestContext) -> APIResponse:
        return APIResponse(
            status=200,
            body={"routes": self.health_monitor.get_routes_snapshot()},
        )

    def _handle_metrics_client_routes(self, ctx: RequestContext) -> APIResponse:
        client_ids = self._parse_str_list_query(ctx.query, "client_id", "client_ids")
        direction_ids = self._parse_str_list_query(ctx.query, "direction_id", "direction_ids")
        days = self._parse_int_query(
            ctx.query,
            "days",
            30,
            min_value=1,
            max_value=CLIENT_ROUTE_DAILY_RETENTION_DAYS,
        )
        hours_opt: int | None = None
        if self._parse_optional_str_query(ctx.query, "hours") is not None:
            hours_opt = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24,
            )
        single_client_id = client_ids[0] if len(client_ids) == 1 else None
        items = self.health_monitor.get_client_routes_snapshot(
            client_id=single_client_id,
            days=days,
            hours=hours_opt,
        )
        if len(client_ids) > 1:
            client_id_set = set(client_ids)
            items = [item for item in items if item.get("client_id") in client_id_set]
        if direction_ids:
            direction_id_set = set(direction_ids)
            items = [item for item in items if item.get("direction_id") in direction_id_set]
        return APIResponse(
            status=200,
            body={
                "client_id": single_client_id,
                "client_ids": client_ids,
                "direction_ids": direction_ids,
                "days": None if hours_opt is not None else days,
                "hours": hours_opt,
                "items": items,
            },
        )

    def _handle_metrics_system(self, ctx: RequestContext) -> APIResponse:
        return APIResponse(
            status=200,
            body={"system": self.health_monitor.get_system_snapshot()},
        )

    def _handle_metrics_history(self, ctx: RequestContext) -> APIResponse:
        history_type = self._parse_optional_str_query(ctx.query, "type") or "tunnels"
        if history_type not in _VALID_HISTORY_TYPES:
            raise BadRequestError(
                f"Неподдерживаемый тип истории метрик: {history_type!r}.",
                code="INVALID_QUERY_PARAM",
                details={
                    "param": "type",
                    "value": history_type,
                    "allowed": list(_VALID_HISTORY_TYPES),
                },
            )

        entity_id = self._parse_optional_str_query(ctx.query, "entity_id")

        if history_type == "tunnels":
            hours = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
            items = self.metrics_db.get_tunnel_history(
                interface_id=entity_id,
                hours=hours,
            )
            return APIResponse(
                status=200,
                body={
                    "type": "tunnels",
                    "hours": hours,
                    "entity_id": entity_id,
                    "items": items,
                },
            )

        if history_type == "clients":
            hours = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
            items = self.metrics_db.get_client_history(
                client_id=entity_id,
                hours=hours,
            )
            return APIResponse(
                status=200,
                body={
                    "type": "clients",
                    "hours": hours,
                    "entity_id": entity_id,
                    "items": items,
                },
            )

        if history_type == "routes":
            hours = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
            items = self.metrics_db.get_route_history(
                direction_id=entity_id,
                hours=hours,
            )
            return APIResponse(
                status=200,
                body={
                    "type": "routes",
                    "hours": hours,
                    "entity_id": entity_id,
                    "items": items,
                },
            )

        if history_type == "client_routes":
            client_ids = self._parse_str_list_query(ctx.query, "client_id", "client_ids")
            if not client_ids and entity_id is not None:
                client_ids = [entity_id]
            direction_ids = self._parse_str_list_query(ctx.query, "direction_id", "direction_ids")
            interface_ids = self._parse_str_list_query(ctx.query, "interface_id", "interface_ids")
            group_by = self._parse_optional_str_query(ctx.query, "group_by") or "route"
            if group_by not in VALID_CLIENT_ROUTE_GROUP_BY:
                raise BadRequestError(
                    f"Неподдерживаемый параметр group_by: {group_by!r}.",
                    code="INVALID_QUERY_PARAM",
                    details={
                        "param": "group_by",
                        "value": group_by,
                        "allowed": list(VALID_CLIENT_ROUTE_GROUP_BY),
                    },
                )

            granularity = self._parse_optional_str_query(ctx.query, "granularity") or "auto"
            if granularity not in VALID_CLIENT_ROUTE_GRANULARITIES:
                raise BadRequestError(
                    f"Неподдерживаемый параметр granularity: {granularity!r}.",
                    code="INVALID_QUERY_PARAM",
                    details={
                        "param": "granularity",
                        "value": granularity,
                        "allowed": list(VALID_CLIENT_ROUTE_GRANULARITIES),
                    },
                )

            hours_opt: int | None = None
            if self._parse_optional_str_query(ctx.query, "hours") is not None:
                hours_opt = self._parse_int_query(
                    ctx.query,
                    "hours",
                    24,
                    min_value=1,
                    max_value=CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24,
                )

            days_opt: int | None = None
            if self._parse_optional_str_query(ctx.query, "days") is not None:
                days_opt = self._parse_int_query(
                    ctx.query,
                    "days",
                    30,
                    min_value=1,
                    max_value=CLIENT_ROUTE_DAILY_RETENTION_DAYS,
                )

            effective_granularity, items = self.metrics_db.get_client_route_history(
                client_ids=client_ids or None,
                direction_ids=direction_ids or None,
                interface_ids=interface_ids or None,
                group_by=group_by,
                hours=hours_opt,
                days=days_opt,
                granularity=granularity,
            )
            return APIResponse(
                status=200,
                body={
                    "type": "client_routes",
                    "group_by": group_by,
                    "client_id": client_ids[0] if len(client_ids) == 1 else None,
                    "client_ids": client_ids,
                    "direction_id": direction_ids[0] if len(direction_ids) == 1 else None,
                    "direction_ids": direction_ids,
                    "interface_ids": interface_ids,
                    "hours": hours_opt,
                    "days": days_opt,
                    "granularity": effective_granularity,
                    "items": items,
                },
            )

        if history_type == "tunnels_traffic":
            client_ids = self._parse_str_list_query(ctx.query, "client_id", "client_ids")
            direction_ids = self._parse_str_list_query(ctx.query, "direction_id", "direction_ids")
            group_by = self._parse_optional_str_query(ctx.query, "group_by") or "tunnel"
            if group_by not in _VALID_TUNNELS_TRAFFIC_GROUP_BY:
                raise BadRequestError(
                    f"Неподдерживаемый параметр group_by: {group_by!r}.",
                    code="INVALID_QUERY_PARAM",
                    details={
                        "param": "group_by",
                        "value": group_by,
                        "allowed": list(_VALID_TUNNELS_TRAFFIC_GROUP_BY),
                    },
                )

            granularity = self._parse_optional_str_query(ctx.query, "granularity") or "auto"
            if granularity not in VALID_CLIENT_ROUTE_GRANULARITIES:
                raise BadRequestError(
                    f"Неподдерживаемый параметр granularity: {granularity!r}.",
                    code="INVALID_QUERY_PARAM",
                    details={
                        "param": "granularity",
                        "value": granularity,
                        "allowed": list(VALID_CLIENT_ROUTE_GRANULARITIES),
                    },
                )

            hours_opt = None
            if self._parse_optional_str_query(ctx.query, "hours") is not None:
                hours_opt = self._parse_int_query(
                    ctx.query,
                    "hours",
                    24,
                    min_value=1,
                    max_value=CLIENT_ROUTE_HOURLY_RETENTION_DAYS * 24,
                )

            days_opt = None
            if self._parse_optional_str_query(ctx.query, "days") is not None:
                days_opt = self._parse_int_query(
                    ctx.query,
                    "days",
                    30,
                    min_value=1,
                    max_value=CLIENT_ROUTE_DAILY_RETENTION_DAYS,
                )

            if group_by == "tunnel":
                effective_granularity, items = self.metrics_db.get_client_route_history(
                    client_ids=client_ids or None,
                    direction_ids=direction_ids or None,
                    group_by="interface",
                    exclude_empty_interface=True,
                    hours=hours_opt,
                    days=days_opt,
                    granularity=granularity,
                )
            else:
                route_to_table: dict[str, str] = {}
                for route in self.store.list_routes():
                    if not isinstance(route, Mapping):
                        continue
                    if str(route.get("action") or "").strip() != "table":
                        continue
                    rid = str(route.get("id") or "").strip()
                    tid = str(route.get("table_id") or "").strip()
                    if rid and tid:
                        route_to_table[rid] = tid

                effective_granularity, raw_items = self.metrics_db.get_direction_interface_history(
                    client_ids=client_ids or None,
                    direction_ids=direction_ids or None,
                    hours=hours_opt,
                    days=days_opt,
                    granularity=granularity,
                    exclude_empty_interface=True,
                )

                buckets: dict[tuple[int, str], dict[str, Any]] = {}
                for row in raw_items:
                    did = str(row.get("direction_id") or "")
                    table_id = route_to_table.get(did)
                    if not table_id:
                        continue
                    ts_val = int(row["ts"])
                    bucket_key = (ts_val, table_id)
                    acc = buckets.get(bucket_key)
                    if acc is None:
                        acc = {
                            "ts": ts_val,
                            "day": str(row.get("day") or ""),
                            "group_id": table_id,
                            "table_id": table_id,
                            "rx_bytes": 0,
                            "tx_bytes": 0,
                            "total_bytes": 0,
                            "rx_mbps": 0.0,
                            "tx_mbps": 0.0,
                            "max_rx_mbps": 0.0,
                            "max_tx_mbps": 0.0,
                        }
                        buckets[bucket_key] = acc
                    acc["rx_bytes"] += int(row.get("rx_bytes", 0))
                    acc["tx_bytes"] += int(row.get("tx_bytes", 0))
                    acc["total_bytes"] += int(row.get("total_bytes", 0))
                    acc["rx_mbps"] += float(row.get("rx_mbps", 0.0))
                    acc["tx_mbps"] += float(row.get("tx_mbps", 0.0))
                    acc["max_rx_mbps"] += float(row.get("max_rx_mbps", 0.0))
                    acc["max_tx_mbps"] += float(row.get("max_tx_mbps", 0.0))

                items = []
                for (_ts_val, _table_id), acc in sorted(buckets.items(), key=lambda pair: pair[0]):
                    if effective_granularity == "hourly":
                        rx_mbps = bytes_delta_to_mbps(acc["rx_bytes"], 3600.0)
                        tx_mbps = bytes_delta_to_mbps(acc["tx_bytes"], 3600.0)
                    elif effective_granularity == "daily":
                        rx_mbps = bytes_delta_to_mbps(acc["rx_bytes"], 86400.0)
                        tx_mbps = bytes_delta_to_mbps(acc["tx_bytes"], 86400.0)
                    else:
                        rx_mbps = round(acc["rx_mbps"], 4)
                        tx_mbps = round(acc["tx_mbps"], 4)
                    items.append(
                        {
                            "ts": acc["ts"],
                            "day": acc["day"],
                            "group_id": acc["group_id"],
                            "table_id": acc["table_id"],
                            "rx_bytes": acc["rx_bytes"],
                            "tx_bytes": acc["tx_bytes"],
                            "total_bytes": acc["total_bytes"],
                            "rx_mbps": rx_mbps,
                            "tx_mbps": tx_mbps,
                            "total_mbps": round(rx_mbps + tx_mbps, 4),
                            "max_rx_mbps": round(acc["max_rx_mbps"], 4),
                            "max_tx_mbps": round(acc["max_tx_mbps"], 4),
                        }
                    )

            return APIResponse(
                status=200,
                body={
                    "type": "tunnels_traffic",
                    "group_by": group_by,
                    "client_ids": client_ids,
                    "direction_ids": direction_ids,
                    "hours": hours_opt,
                    "days": days_opt,
                    "granularity": effective_granularity,
                    "items": items,
                },
            )

        if history_type == "system":
            hours = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
            items = self.metrics_db.get_system_history(hours=hours)
            net_runtime = self.health_monitor.get_system_network_runtime()
            return APIResponse(
                status=200,
                body={
                    "type": "system",
                    "hours": hours,
                    "net_iface": net_runtime.get("net_iface"),
                    "net_source": net_runtime.get("net_source"),
                    "net_capacity_mbps": net_runtime.get("net_capacity_mbps"),
                    "net_capacity_source": net_runtime.get("net_capacity_source"),
                    "items": items,
                },
            )

        if history_type == "daily":
            days = self._parse_int_query(
                ctx.query,
                "days",
                30,
                min_value=1,
                max_value=DAILY_RETENTION_DAYS,
            )
            entity_type = self._parse_optional_str_query(ctx.query, "entity_type")
            if entity_type is not None and entity_type not in VALID_ENTITY_TYPES:
                raise BadRequestError(
                    f"Неподдерживаемый параметр entity_type: {entity_type!r}.",
                    code="INVALID_QUERY_PARAM",
                    details={
                        "param": "entity_type",
                        "value": entity_type,
                        "allowed": list(VALID_ENTITY_TYPES),
                    },
                )
            items = self.metrics_db.get_daily_traffic(
                entity_type=entity_type,
                entity_id=entity_id,
                days=days,
            )
            return APIResponse(
                status=200,
                body={
                    "type": "daily",
                    "days": days,
                    "entity_type": entity_type,
                    "entity_id": entity_id,
                    "items": items,
                },
            )

        # history_type == "incidents"
        limit = self._parse_int_query(
            ctx.query,
            "limit",
            200,
            min_value=1,
            max_value=1000,
        )
        since_ts: int | None = None
        if self._parse_optional_str_query(ctx.query, "days") is not None:
            days = self._parse_int_query(
                ctx.query,
                "days",
                30,
                min_value=1,
                max_value=INCIDENT_RETENTION_DAYS,
            )
            since_ts = int(time.time()) - days * 86400
        elif self._parse_optional_str_query(ctx.query, "hours") is not None:
            hours = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
            since_ts = int(time.time()) - hours * 3600

        items = self.metrics_db.get_incidents(
            interface_id=entity_id,
            since_ts=since_ts,
            limit=limit,
        )
        return APIResponse(
            status=200,
            body={
                "type": "incidents",
                "limit": limit,
                "entity_id": entity_id,
                "items": items,
            },
        )

    # ------------------------------------------------------------------
    # Part 1 endpoint handlers: clients
    # ------------------------------------------------------------------

    @staticmethod
    def _client_topology_signature(
        clients: Sequence[Mapping[str, Any]],
    ) -> list[tuple[str, str, str, bool, bool]]:
        return [
            (
                str(c.get("id") or "").strip(),
                str(c.get("public_key") or "").strip(),
                str(c.get("ip") or "").strip(),
                bool(c.get("present_in_amnezia", True)),
                True if c.get("enabled") is None else bool(c.get("enabled")),
            )
            for c in clients
            if isinstance(c, Mapping)
        ]

    def _handle_clients_list(self, ctx: RequestContext) -> APIResponse:
        days = self._parse_int_query(
            ctx.query,
            "days",
            30,
            min_value=1,
            max_value=DAILY_RETENTION_DAYS,
        )
        hours_opt: int | None = None
        if self._parse_optional_str_query(ctx.query, "hours") is not None:
            hours_opt = self._parse_int_query(
                ctx.query,
                "hours",
                24,
                min_value=1,
                max_value=DETAIL_RETENTION_HOURS,
            )
        store_clients = self.store.list_clients()
        admin_client_id = get_active_admin_client_id(store_clients)
        metrics_by_id: dict[str, dict[str, Any]] = {
            str(item["id"]): item
            for item in self.health_monitor.get_clients_snapshot(days=days, hours=hours_opt)
            if isinstance(item.get("id"), str)
        }

        enriched: list[dict[str, Any]] = []
        for client in store_clients:
            cid = str(client.get("id") or "")
            metric = metrics_by_id.get(cid)
            enriched.append(
                {
                    **client,
                    "online": bool(metric.get("online", False)) if metric is not None else False,
                    "handshake_age_sec": (
                        metric.get("handshake_age_sec") if metric is not None else None
                    ),
                    "latest_handshake": (
                        int(metric.get("latest_handshake", 0)) if metric is not None else 0
                    ),
                    "endpoint": metric.get("endpoint") if metric is not None else None,
                    "rx_bytes": int(metric.get("rx_bytes", 0)) if metric is not None else 0,
                    "tx_bytes": int(metric.get("tx_bytes", 0)) if metric is not None else 0,
                    "rx_mbps": float(metric.get("rx_mbps", 0.0)) if metric is not None else 0.0,
                    "tx_mbps": float(metric.get("tx_mbps", 0.0)) if metric is not None else 0.0,
                    "total_rx_bytes": (
                        int(metric.get("total_rx_bytes", 0)) if metric is not None else 0
                    ),
                    "total_tx_bytes": (
                        int(metric.get("total_tx_bytes", 0)) if metric is not None else 0
                    ),
                    "total_bytes": int(metric.get("total_bytes", 0)) if metric is not None else 0,
                }
            )

        return APIResponse(
            status=200,
            body={
                "clients": enriched,
                "admin_client_id": admin_client_id,
            },
        )

    def _handle_clients_sync(self, ctx: RequestContext) -> APIResponse:
        apply_warning: str | None = None
        with self.apply_engine.lock:
            before_clients = self.store.list_clients()
            amnezia_params, merged_clients = self.docker.sync_with_amnezia(
                before_clients
            )
            updated = self.store.update_amnezia_and_clients(amnezia_params, merged_clients)
            topology_changed = (
                self._client_topology_signature(before_clients)
                != self._client_topology_signature(updated["clients"])
            )
            if topology_changed:
                try:
                    self._run_apply_locked(routing_only=True)
                except Exception as exc:
                    apply_warning = str(exc)
                    logger.warning(
                        "Синхронизация клиентов выполнена, но apply_routing_only завершился с ошибкой: %s",
                        exc,
                    )

        response_body: dict[str, Any] = {
            "ok": True,
            "amnezia": updated["amnezia"],
            "clients": updated["clients"],
            "admin_client_id": get_active_admin_client_id(updated["clients"]),
        }
        if apply_warning is not None:
            response_body["apply_warning"] = apply_warning

        return APIResponse(
            status=200,
            body=response_body,
        )

    def _handle_clients_toggle(self, ctx: RequestContext) -> APIResponse:
        client_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            record = self.store.toggle_client(client_id, enabled=enabled)
            apply_result = self._run_apply_locked(routing_only=True)
            admin_client_id = self.store.get_active_admin_client_id()

        return APIResponse(
            status=200,
            body={
                "client": record,
                "admin_client_id": admin_client_id,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_clients_admin(self, ctx: RequestContext) -> APIResponse:
        client_id = ctx.path_params["id"]
        if "is_admin" not in ctx.body or not isinstance(ctx.body["is_admin"], bool):
            raise BadRequestError(
                "Поле «is_admin» обязательно и должно быть булевым значением (true/false).",
                code="VALIDATION_ERROR",
                details={"field": "is_admin"},
            )

        record = self.store.set_client_admin(client_id, ctx.body["is_admin"])
        admin_client_id = self.store.get_active_admin_client_id()
        return APIResponse(
            status=200,
            body={
                "client": record,
                "admin_client_id": admin_client_id,
            },
        )

    # ------------------------------------------------------------------
    # Part 1 endpoint handlers: status, apply & diagnostics
    # ------------------------------------------------------------------

    def _check_amnezia_reachable(self, amnezia: Mapping[str, Any]) -> bool:
        configured = str(amnezia.get("container_name") or "").strip()
        try:
            if configured:
                res = self.docker.exec_in_container(
                    configured,
                    ["true"],
                    timeout=5.0,
                    check=False,
                )
                return res.returncode == 0
            self.docker.find_amnezia_container()
            return True
        except Exception:
            return False

    def _handle_status(self, ctx: RequestContext) -> APIResponse:
        amnezia = self.store.get_amnezia()
        amnezia_reachable = self._check_amnezia_reachable(amnezia)
        return APIResponse(
            status=200,
            body={
                "amnezia": amnezia,
                "amnezia_reachable": amnezia_reachable,
                "last_apply": self.apply_engine.get_last_apply_result(),
                "env": self.env.to_env_dict(),
                "warnings": self.store.collect_warnings(),
            },
        )

    def _handle_apply(self, ctx: RequestContext) -> APIResponse:
        result = self._run_apply_locked(routing_only=False)
        return APIResponse(
            status=200,
            body={
                "ok": result.ok,
                "apply": result.to_dict(),
            },
        )

    def _handle_diagnostics(self, ctx: RequestContext) -> APIResponse:
        diagnostics = self.apply_engine.collect_diagnostics()
        return APIResponse(status=200, body=diagnostics)

    def _handle_system_network_get(self, ctx: RequestContext) -> APIResponse:
        server_cfg = self.store.get_server_settings()
        runtime = self.health_monitor.get_system_network_runtime()
        return APIResponse(
            status=200,
            body={
                "server": server_cfg,
                "runtime": runtime,
            },
        )

    def _handle_system_network_update(self, ctx: RequestContext) -> APIResponse:
        raw_payload: Any = ctx.body["server"] if "server" in ctx.body else ctx.body
        updated_server = self.store.update_server_settings(raw_payload)
        runtime = self.health_monitor.refresh_system_network_capacity()
        return APIResponse(
            status=200,
            body={
                "ok": True,
                "server": updated_server,
                "runtime": runtime,
            },
        )

    # ------------------------------------------------------------------
    # Part 2 shared helpers
    # ------------------------------------------------------------------

    def _resolve_amnezia_container_name(self) -> str:
        """Resolve Amnezia container name from settings.json or Docker auto-discovery."""
        amnezia = self.store.get_amnezia()
        configured = str(amnezia.get("container_name") or "").strip()
        if configured:
            return configured
        return self.docker.find_amnezia_container()

    @staticmethod
    def _attach_cascade_fields(
        item: Mapping[str, Any],
        state: EntityEffectiveState | None,
        *,
        default_enabled: bool = True,
    ) -> dict[str, Any]:
        """Attach ADR-009 computed cascade fields onto a shallow copy of ``item``."""
        enriched = dict(item)
        if state is not None:
            enriched.update(state.to_api_fields())
            return enriched
        raw_enabled = item.get("enabled")
        enabled = default_enabled if raw_enabled is None else bool(raw_enabled)
        enriched["enabled"] = enabled
        enriched["effective_enabled"] = enabled
        enriched["cascade_disabled"] = False
        enriched["disabled_reasons"] = [] if enabled else [CASCADE_REASON_MANUAL]
        return enriched

    def _flush_dynamic_ipsets_locked(self, ipset_ids: Sequence[str]) -> list[str]:
        """Best-effort kernel flush for affected dynamic ipsets (caller holds apply lock)."""
        unique_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in ipset_ids:
            sid = str(raw_id or "").strip()
            if sid and sid not in seen:
                seen.add(sid)
                unique_ids.append(sid)
        if not unique_ids:
            return []

        try:
            container_name = self._resolve_amnezia_container_name()
        except Exception as exc:
            logger.warning(
                "Не удалось определить контейнер Amnezia для авто-очистки динамических ipset %s: %s",
                unique_ids,
                exc,
            )
            return []

        flushed: list[str] = []
        for sid in unique_ids:
            try:
                self.ipset_manager.flush_ipset(
                    container_name,
                    sid,
                    ignore_missing=True,
                )
                flushed.append(sid)
            except Exception as exc:
                logger.warning(
                    "Не удалось выполнить авто-очистку динамического ipset %s в контейнере %s: %s",
                    sid,
                    container_name,
                    exc,
                )
        return flushed

    def _find_dynamic_ipsets_referencing_domain_group(self, group_id: str) -> list[str]:
        """Return IDs of all dynamic ipsets referencing ``group_id``."""
        result: list[str] = []
        for item in self.store.list_ipsets():
            mode = str(item.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
            if mode != "dynamic":
                continue
            dg_ids = item.get("domain_group_ids") or ()
            if (
                isinstance(dg_ids, Sequence)
                and not isinstance(dg_ids, (str, bytes, bytearray))
                and group_id in dg_ids
            ):
                sid = str(item.get("id") or "").strip()
                if sid:
                    result.append(sid)
        return result

    @staticmethod
    def _resolve_interface_status(
        iface: Mapping[str, Any],
        metric: Mapping[str, Any] | None,
    ) -> str:
        """Compute effective runtime tunnel status (`ONLINE`, `OFFLINE`, `DISABLED`)."""
        if not bool(iface.get("enabled", False)):
            return "DISABLED"
        if metric is not None:
            raw_status = metric.get("status")
            if raw_status in ("ONLINE", "OFFLINE"):
                return str(raw_status)
        return "OFFLINE"

    @staticmethod
    def _extract_raw_awg_input(
        body: Mapping[str, Any],
        *,
        treat_empty_as_absent: bool = False,
    ) -> tuple[bool, str | None]:
        """Extract `raw_config` (or aliases `conf`, `vpn_uri`) from request body."""
        for key in ("raw_config", "conf", "vpn_uri"):
            if key not in body:
                continue
            val = body[key]
            if val is None:
                continue
            if not isinstance(val, str):
                raise BadRequestError(
                    f"Поле «{key}» должно быть строкой конфигурации .conf или vpn://.",
                    code="INVALID_AWG_CONFIG",
                    details={"field": key},
                )
            if not val.strip():
                if treat_empty_as_absent:
                    continue
                return True, val
            return True, val
        return False, None

    @staticmethod
    def _merge_interface_config_preserving_secrets(
        current_config: Mapping[str, Any],
        incoming_config: Any,
    ) -> dict[str, Any]:
        """Merge updated config fields onto current config while preserving omitted secret keys."""
        if not isinstance(incoming_config, Mapping):
            raise BadRequestError(
                "Поле «config» должно быть объектом параметров туннеля.",
                code="VALIDATION_ERROR",
                details={"field": "config"},
            )

        merged: dict[str, Any] = copy.deepcopy(dict(current_config))
        for key, value in incoming_config.items():
            if key in ("has_private_key", "has_preshared_key"):
                continue
            if key == "private_key":
                if value is None or (isinstance(value, str) and not value.strip()):
                    continue
                merged["private_key"] = value
            elif key == "preshared_key":
                if value is None:
                    continue
                merged["preshared_key"] = value
            elif key == "awg_params":
                if isinstance(value, Mapping) and isinstance(merged.get("awg_params"), Mapping):
                    merged_awg = copy.deepcopy(dict(merged["awg_params"]))
                    merged_awg.update(copy.deepcopy(dict(value)))
                    merged["awg_params"] = merged_awg
                else:
                    merged["awg_params"] = copy.deepcopy(value)
            else:
                merged[key] = copy.deepcopy(value)

        return merged

    # ------------------------------------------------------------------
    # Part 2 endpoint handlers: interfaces (upstream tunnels)
    # ------------------------------------------------------------------

    def _handle_interfaces_list(self, ctx: RequestContext) -> APIResponse:
        snapshot = self.store.get_snapshot()
        interfaces = snapshot.get("interfaces") or []
        cascade = resolve_effective_states(snapshot)
        metrics_by_id: dict[str, dict[str, Any]] = {
            str(item["id"]): item
            for item in self.health_monitor.get_tunnels_snapshot()
            if isinstance(item.get("id"), str)
        }
        outages_24h = self.metrics_db.get_tunnel_outage_counts_24h()

        enriched: list[dict[str, Any]] = []
        for iface in interfaces:
            iface_id = str(iface["id"])
            enabled = bool(iface.get("enabled", False))
            metric = metrics_by_id.get(iface_id)
            status = self._resolve_interface_status(iface, metric)

            sanitized = sanitize_interface_for_api(iface)
            sanitized.update(
                {
                    "status": status,
                    "handshake_age_sec": (
                        metric.get("handshake_age_sec")
                        if (metric is not None and enabled)
                        else None
                    ),
                    "latest_handshake": (
                        int(metric.get("latest_handshake", 0))
                        if (metric is not None and enabled)
                        else 0
                    ),
                    "rtt_ms": (
                        metric.get("rtt_ms") if (metric is not None and enabled) else None
                    ),
                    "packet_loss_pct": (
                        metric.get("packet_loss_pct")
                        if (metric is not None and enabled)
                        else None
                    ),
                    "rx_bytes": (
                        int(metric.get("rx_bytes", 0))
                        if (metric is not None and enabled)
                        else 0
                    ),
                    "tx_bytes": (
                        int(metric.get("tx_bytes", 0))
                        if (metric is not None and enabled)
                        else 0
                    ),
                    "rx_mbps": (
                        float(metric.get("rx_mbps", 0.0))
                        if (metric is not None and enabled)
                        else 0.0
                    ),
                    "tx_mbps": (
                        float(metric.get("tx_mbps", 0.0))
                        if (metric is not None and enabled)
                        else 0.0
                    ),
                    "outages_24h": (
                        int(metric.get("outages_24h", 0))
                        if metric is not None
                        else int(outages_24h.get(iface_id, 0))
                    ),
                    "warnings": self.store.get_interface_warnings(iface_id),
                }
            )
            enriched.append(
                self._attach_cascade_fields(
                    sanitized,
                    cascade.interfaces.get(iface_id),
                    default_enabled=False,
                )
            )

        return APIResponse(status=200, body={"interfaces": enriched})

    def _handle_interfaces_create(self, ctx: RequestContext) -> APIResponse:
        body = ctx.body
        has_raw, raw_str = self._extract_raw_awg_input(body, treat_empty_as_absent=False)

        with self.apply_engine.lock:
            amnezia = self.store.get_amnezia()
            amnezia_container_name = str(amnezia.get("container_name") or "").strip() or None

            if has_raw:
                protocol, config = parse_awg_config(
                    raw_str or "",
                    container_name=amnezia_container_name,
                )
            elif "config" in body and body["config"] is not None:
                raw_cfg = body["config"]
                if isinstance(raw_cfg, Mapping):
                    config = copy.deepcopy(dict(raw_cfg))
                    config.setdefault("preshared_key", "")
                else:
                    config = raw_cfg
                protocol = body.get("protocol")
            else:
                raise BadRequestError(
                    "Необходимо передать конфигурацию туннеля (`raw_config` / `conf` / `vpn_uri` или `config`).",
                    code="INVALID_AWG_CONFIG",
                    details={"field": "raw_config"},
                )

            name = body.get("name")
            ping_target = body.get("ping_target")
            enabled = body.get("enabled", True)

            record, warnings = self.store.create_interface(
                name=name,  # type: ignore[arg-type]
                protocol=protocol,  # type: ignore[arg-type]
                config=config,
                ping_target=ping_target,
                enabled=enabled,
            )
            if record.get("enabled"):
                self.health_monitor.notify_tunnels_started([record["id"]])
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=201,
            body={
                "interface": self._attach_cascade_fields(
                    sanitize_interface_for_api(record),
                    cascade.interfaces.get(str(record["id"])),
                    default_enabled=False,
                ),
                "warnings": warnings,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_interfaces_update(self, ctx: RequestContext) -> APIResponse:
        interface_id = ctx.path_params["id"]
        body = ctx.body
        has_raw, raw_str = self._extract_raw_awg_input(body, treat_empty_as_absent=True)

        with self.apply_engine.lock:
            current = self.store.get_interface(interface_id)
            amnezia = self.store.get_amnezia()
            amnezia_container_name = str(amnezia.get("container_name") or "").strip() or None

            config_changed = False
            if has_raw and raw_str is not None:
                protocol, config = parse_awg_config(
                    raw_str,
                    container_name=amnezia_container_name,
                )
                config_changed = True
            elif "config" in body and body["config"] is not None:
                config = self._merge_interface_config_preserving_secrets(
                    current["config"],
                    body["config"],
                )
                if "protocol" in body and body["protocol"] is not None:
                    protocol = body["protocol"]
                else:
                    protocol = current["protocol"]
                    awg_params = config.get("awg_params")
                    if protocol == "awg1" and isinstance(awg_params, Mapping):
                        try:
                            if uses_awg2_features(awg_params):
                                protocol = "awg2"
                        except BadRequestError:
                            pass
                config_changed = True
            else:
                protocol = (
                    body["protocol"]
                    if ("protocol" in body and body["protocol"] is not None)
                    else current["protocol"]
                )
                config = copy.deepcopy(current["config"])
                if "protocol" in body and body["protocol"] is not None:
                    config_changed = True

            name = body["name"] if "name" in body else current["name"]
            ping_target = (
                body["ping_target"] if "ping_target" in body else current.get("ping_target")
            )
            enabled = body["enabled"] if "enabled" in body else None

            record, warnings = self.store.update_interface(
                interface_id,
                name=name,
                protocol=protocol,
                config=config,
                ping_target=ping_target,
                enabled=enabled,
            )
            became_enabled = bool(record.get("enabled")) and not bool(current.get("enabled"))
            if bool(record.get("enabled")) and (config_changed or became_enabled):
                self.health_monitor.notify_tunnels_started([interface_id])
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "interface": self._attach_cascade_fields(
                    sanitize_interface_for_api(record),
                    cascade.interfaces.get(interface_id),
                    default_enabled=False,
                ),
                "warnings": warnings,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_interfaces_toggle(self, ctx: RequestContext) -> APIResponse:
        interface_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            record = self.store.toggle_interface(interface_id, enabled=enabled)
            if record.get("enabled"):
                self.health_monitor.notify_tunnels_started([interface_id])
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "interface": self._attach_cascade_fields(
                    sanitize_interface_for_api(record),
                    cascade.interfaces.get(interface_id),
                    default_enabled=False,
                ),
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_interfaces_delete(self, ctx: RequestContext) -> APIResponse:
        interface_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            self.store.delete_interface(interface_id)
            apply_result = self._run_apply_locked(routing_only=False)

        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_id": interface_id,
                "apply": apply_result.to_dict(),
            },
        )

    # ------------------------------------------------------------------
    # Part 2 endpoint handlers: tables (load-balancing groups)
    # ------------------------------------------------------------------

    def _handle_tables_list(self, ctx: RequestContext) -> APIResponse:
        snapshot = self.store.get_snapshot()
        cascade = resolve_effective_states(snapshot)
        tables = snapshot.get("tables") or []
        interfaces_by_id: dict[str, dict[str, Any]] = {
            str(item["id"]): item for item in (snapshot.get("interfaces") or [])
        }
        metrics_by_id: dict[str, dict[str, Any]] = {
            str(item["id"]): item
            for item in self.health_monitor.get_tunnels_snapshot()
            if isinstance(item.get("id"), str)
        }

        enriched_tables: list[dict[str, Any]] = []
        for table in tables:
            table_id = str(table["id"])
            tbl_state = cascade.tables.get(table_id)
            table_ifaces: list[dict[str, Any]] = []
            online_count = 0
            for iid in table.get("interface_ids", ()):
                iface = interfaces_by_id.get(iid)
                metric = metrics_by_id.get(iid)
                if iface is None:
                    table_ifaces.append(
                        {
                            "id": iid,
                            "name": iid,
                            "linux_iface": "",
                            "enabled": False,
                            "status": "OFFLINE",
                        }
                    )
                    continue
                enabled = bool(iface.get("enabled", False))
                status = self._resolve_interface_status(iface, metric)
                if enabled and status == "ONLINE":
                    online_count += 1
                table_ifaces.append(
                    {
                        "id": str(iface["id"]),
                        "name": str(iface.get("name") or iface["id"]),
                        "linux_iface": str(iface.get("linux_iface") or ""),
                        "enabled": enabled,
                        "status": status,
                    }
                )

            effective_enabled = (
                tbl_state.effective_enabled
                if tbl_state is not None
                else bool(table.get("enabled", True))
            )
            enriched_tables.append(
                self._attach_cascade_fields(
                    {
                        **table,
                        "interfaces": table_ifaces,
                        "online_count": online_count,
                        "kill_switch_active": bool(effective_enabled and online_count == 0),
                    },
                    tbl_state,
                    default_enabled=True,
                )
            )

        return APIResponse(status=200, body={"tables": enriched_tables})

    def _handle_tables_create(self, ctx: RequestContext) -> APIResponse:
        name = ctx.body.get("name")
        interface_ids = ctx.body.get("interface_ids")
        raw_enabled = ctx.body.get("enabled", True)
        enabled = True if raw_enabled is None else raw_enabled

        with self.apply_engine.lock:
            record = self.store.create_table(
                name=name,  # type: ignore[arg-type]
                interface_ids=interface_ids,  # type: ignore[arg-type]
                enabled=enabled,  # type: ignore[arg-type]
            )
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=201,
            body={
                "table": self._attach_cascade_fields(
                    record,
                    cascade.tables.get(str(record["id"])),
                ),
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_tables_update(self, ctx: RequestContext) -> APIResponse:
        table_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            current = self.store.get_table(table_id)
            name = ctx.body["name"] if "name" in ctx.body else current["name"]
            interface_ids = (
                ctx.body["interface_ids"]
                if "interface_ids" in ctx.body
                else current["interface_ids"]
            )
            enabled = ctx.body["enabled"] if "enabled" in ctx.body else None
            record = self.store.update_table(
                table_id,
                name=name,
                interface_ids=interface_ids,
                enabled=enabled,
            )
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "table": self._attach_cascade_fields(
                    record,
                    cascade.tables.get(table_id),
                ),
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_tables_toggle(self, ctx: RequestContext) -> APIResponse:
        table_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            record = self.store.toggle_table(table_id, enabled=enabled)
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "table": self._attach_cascade_fields(
                    record,
                    cascade.tables.get(table_id),
                ),
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_tables_delete(self, ctx: RequestContext) -> APIResponse:
        table_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            self.store.delete_table(table_id)
            apply_result = self._run_apply_locked(routing_only=False)

        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_id": table_id,
                "apply": apply_result.to_dict(),
            },
        )

    # ------------------------------------------------------------------
    # Part 2 endpoint handlers: domain groups & DNS interception
    # ------------------------------------------------------------------

    def _reapply_dns_if_enabled(self) -> dict[str, Any] | None:
        """Rebuild and softly restart `dnsmasq` when `dns.enabled` is true (caller holds lock)."""
        snapshot = self.store.get_snapshot()
        dns_cfg = snapshot.get("dns")
        if not (isinstance(dns_cfg, Mapping) and bool(dns_cfg.get("enabled", False))):
            return None
        container_name = self._resolve_amnezia_container_name()
        domains_map = self.domain_group_manager.get_all_domains_map(
            snapshot.get("domain_groups") or ()
        )
        dns_status = self.dns_manager.apply_dns(container_name, snapshot, domains_map)
        return dns_status.to_dict()

    def _read_dns_runtime_status(
        self,
        snapshot: Mapping[str, Any],
        *,
        container_name: str | None = None,
    ) -> DnsRuntimeStatus:
        """Read live `dnsmasq` runtime status with safe fallback if Amnezia is unreachable."""
        raw_dns = snapshot.get("dns")
        dns_cfg: Mapping[str, Any] = raw_dns if isinstance(raw_dns, Mapping) else {}
        domains_map = self.domain_group_manager.get_all_domains_map(
            snapshot.get("domain_groups") or ()
        )
        try:
            target = (
                container_name.strip()
                if isinstance(container_name, str) and container_name.strip()
                else self._resolve_amnezia_container_name()
            )
            return self.dns_manager.get_status(target, snapshot, domains_map)
        except Exception as exc:
            err_msg = exc.message if isinstance(exc, MyNetError) else str(exc)
            _, bound_domains_count, dynamic_ipsets_count = render_dnsmasq_config(
                dns_cfg,
                listen_ips=("127.0.0.1",),
                ipsets=snapshot.get("ipsets") or (),
                domains_by_group=domains_map,
                domain_groups=snapshot.get("domain_groups") or (),
            )
            raw_port = dns_cfg.get("listen_port", DEFAULT_DNS_LISTEN_PORT)
            listen_port = (
                raw_port
                if isinstance(raw_port, int) and not isinstance(raw_port, bool)
                else DEFAULT_DNS_LISTEN_PORT
            )
            return DnsRuntimeStatus(
                enabled=bool(dns_cfg.get("enabled", False)),
                running=False,
                pid=None,
                listen_port=listen_port,
                bound_domains_count=bound_domains_count,
                dynamic_ipsets_count=dynamic_ipsets_count,
                last_error=err_msg,
            )

    def _handle_domain_groups_list(self, ctx: RequestContext) -> APIResponse:
        snapshot = self.store.get_snapshot()
        groups = snapshot.get("domain_groups") or []
        cascade = resolve_effective_states(snapshot)
        enriched = [
            self._attach_cascade_fields(
                item,
                cascade.domain_groups.get(str(item.get("id") or "")),
            )
            for item in self.domain_group_manager.enrich_groups_with_status(groups)
        ]
        dns_cfg = snapshot.get("dns") or self.store.get_dns()
        return APIResponse(
            status=200,
            body={
                "domain_groups": enriched,
                "dns_enabled": bool(dns_cfg.get("enabled", False)),
            },
        )

    def _handle_domain_groups_create(self, ctx: RequestContext) -> APIResponse:
        with self.apply_engine.lock:
            record = self.store.create_domain_group(ctx.body)
            group_id = str(record["id"])
            if bool(record.get("enabled", True)):
                status = self.domain_group_manager.sync_group(record, fetch_urls=True)
                self._reapply_dns_if_enabled()
            else:
                status = self.domain_group_manager.get_status(group_id)
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=201,
            body={
                "domain_group": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.domain_groups.get(group_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_domain_groups_update(self, ctx: RequestContext) -> APIResponse:
        group_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            current = self.store.get_domain_group(group_id)
            payload: dict[str, Any] = {
                "name": ctx.body["name"] if "name" in ctx.body else current["name"],
                "urls": (
                    ([] if ctx.body["urls"] is None else ctx.body["urls"])
                    if "urls" in ctx.body
                    else current["urls"]
                ),
                "manual_domains": (
                    (
                        []
                        if ctx.body["manual_domains"] is None
                        else ctx.body["manual_domains"]
                    )
                    if "manual_domains" in ctx.body
                    else current["manual_domains"]
                ),
            }
            if "enabled" in ctx.body:
                payload["enabled"] = ctx.body["enabled"]

            was_enabled = bool(current.get("enabled", True))
            record = self.store.update_domain_group(group_id, payload)
            is_enabled = bool(record.get("enabled", True))

            flushed_ids: list[str] = []
            apply_result: ApplyResult | None = None
            if was_enabled and not is_enabled:
                affected = self._find_dynamic_ipsets_referencing_domain_group(group_id)
                flushed_ids = self._flush_dynamic_ipsets_locked(affected)
                apply_result = self._run_apply_locked(routing_only=False)
                status = self.domain_group_manager.get_status(group_id)
            elif not was_enabled and is_enabled:
                status = self.domain_group_manager.sync_group(record, fetch_urls=True)
                apply_result = self._run_apply_locked(routing_only=False)
            elif is_enabled:
                status = self.domain_group_manager.sync_group(record, fetch_urls=True)
                self._reapply_dns_if_enabled()
            else:
                status = self.domain_group_manager.get_status(group_id)

            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        response_body: dict[str, Any] = {
            "domain_group": self._attach_cascade_fields(
                {**record, **status_dict},
                cascade.domain_groups.get(group_id),
            ),
            "status": status_dict,
        }
        if is_enabled != was_enabled:
            response_body["flushed_ipset_ids"] = flushed_ids
        if apply_result is not None:
            response_body["apply"] = apply_result.to_dict()

        return APIResponse(status=200, body=response_body)

    def _handle_domain_groups_toggle(self, ctx: RequestContext) -> APIResponse:
        group_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            current = self.store.get_domain_group(group_id)
            was_enabled = bool(current.get("enabled", True))
            record = self.store.toggle_domain_group(group_id, enabled=enabled)
            is_enabled = bool(record.get("enabled", True))
            flushed_ids: list[str] = []
            if was_enabled and not is_enabled:
                affected = self._find_dynamic_ipsets_referencing_domain_group(group_id)
                flushed_ids = self._flush_dynamic_ipsets_locked(affected)
            apply_result = self._run_apply_locked(routing_only=False)
            status = self.domain_group_manager.get_status(group_id)
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "domain_group": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.domain_groups.get(group_id),
                ),
                "status": status_dict,
                "flushed_ipset_ids": flushed_ids,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_domain_groups_refresh(self, ctx: RequestContext) -> APIResponse:
        group_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            record = self.store.get_domain_group(group_id)
            status = self.domain_group_manager.sync_group(record, fetch_urls=True)
            self._reapply_dns_if_enabled()
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "domain_group": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.domain_groups.get(group_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_domain_groups_delete(self, ctx: RequestContext) -> APIResponse:
        group_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            self.store.delete_domain_group(group_id)
            self.domain_group_manager.remove_group_files(group_id)

        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_id": group_id,
            },
        )

    def _handle_dns_get(self, ctx: RequestContext) -> APIResponse:
        snapshot = self.store.get_snapshot()
        dns_cfg = snapshot.get("dns") or self.store.get_dns()
        dns_status = self._read_dns_runtime_status(snapshot)
        return APIResponse(
            status=200,
            body={
                "dns": dns_cfg,
                "status": dns_status.to_dict(),
            },
        )

    def _handle_dns_update(self, ctx: RequestContext) -> APIResponse:
        with self.apply_engine.lock:
            updated_dns = self.store.update_dns(ctx.body)
            apply_result = self._run_apply_locked(routing_only=False)
            snapshot = self.store.get_snapshot()
            dns_status = self._read_dns_runtime_status(
                snapshot,
                container_name=apply_result.container_name,
            )

        if self.traffic_log_collector is not None:
            try:
                self.traffic_log_collector.reconfigure()
            except Exception as exc:
                logger.warning(
                    "Не удалось переконфигурировать TrafficLogCollector после обновления DNS: %s",
                    exc,
                )

        return APIResponse(
            status=200,
            body={
                "dns": updated_dns,
                "status": dns_status.to_dict(),
                "apply": apply_result.to_dict(),
            },
        )

    # ------------------------------------------------------------------
    # Traffic log (site usage) endpoints
    # ------------------------------------------------------------------

    def _read_traffic_log_runtime_status(
        self,
        cfg: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return live TrafficLogCollector status or a safe fallback snapshot when detached."""
        if self.traffic_log_collector is not None:
            return self.traffic_log_collector.get_runtime_status()

        tlog_cfg = cfg if cfg is not None else self.store.get_traffic_log()
        dns_cfg = self.store.get_dns()
        hourly_rows = 0
        daily_rows = 0
        try:
            counts = self.metrics_db.get_site_usage_counts()
            hourly_rows = int(counts.get("hourly_rows", 0))
            daily_rows = int(counts.get("daily_rows", 0))
        except Exception:
            pass

        return {
            "enabled": bool(tlog_cfg.get("enabled", False)),
            "sni_enabled": bool(tlog_cfg.get("sni_enabled", True)),
            "running": False,
            "conntrack_ok": False,
            "dns_ok": False,
            "dns_enabled": bool(dns_cfg.get("enabled", False)),
            "sni_ok": False,
            "sni_mode": "off",
            "dns_cache_size": 0,
            "active_flows": 0,
            "hourly_rows": hourly_rows,
            "daily_rows": daily_rows,
            "last_error": None,
        }

    def _parse_traffic_log_query(
        self,
        query: Mapping[str, Sequence[str]],
        *,
        include_pagination: bool,
    ) -> dict[str, Any]:
        """Parse and validate query parameters shared by `/api/traffic-log` and CSV export."""
        hours_opt: int | None = None
        if self._parse_optional_str_query(query, "hours") is not None:
            hours_opt = self._parse_int_query(
                query,
                "hours",
                24,
                min_value=1,
                max_value=SITE_USAGE_HOURLY_RETENTION_HOURS,
            )

        days_opt: int | None = None
        if self._parse_optional_str_query(query, "days") is not None:
            days_opt = self._parse_int_query(
                query,
                "days",
                7,
                min_value=1,
                max_value=SITE_USAGE_DAILY_RETENTION_DAYS,
            )

        granularity_raw = self._parse_optional_str_query(query, "granularity") or "auto"
        granularity = granularity_raw.lower()
        if granularity not in VALID_SITE_USAGE_GRANULARITIES:
            raise BadRequestError(
                f"Неподдерживаемый параметр granularity: {granularity_raw!r}.",
                code="INVALID_QUERY_PARAM",
                details={
                    "param": "granularity",
                    "value": granularity_raw,
                    "allowed": list(VALID_SITE_USAGE_GRANULARITIES),
                },
            )

        client_ids = self._parse_str_list_query(query, "client_id", "client_ids")
        site_query = self._parse_optional_str_query(query, "site")
        direction_ids = self._parse_str_list_query(query, "direction_id", "direction_ids")
        table_ids = self._parse_str_list_query(query, "table_id", "table_ids")
        interface_ids = self._parse_str_list_query(query, "interface_id", "interface_ids")
        hide_ip_only = self._parse_bool_query(query, "hide_ip_only", default=False)

        sort_by_raw = self._parse_optional_str_query(query, "sort_by") or "date"
        sort_by = sort_by_raw.lower()
        if sort_by not in VALID_SITE_USAGE_SORT_BY:
            raise BadRequestError(
                f"Неподдерживаемый параметр sort_by: {sort_by_raw!r}.",
                code="INVALID_QUERY_PARAM",
                details={
                    "param": "sort_by",
                    "value": sort_by_raw,
                    "allowed": list(VALID_SITE_USAGE_SORT_BY),
                },
            )

        sort_dir_raw = self._parse_optional_str_query(query, "sort_dir") or "desc"
        sort_dir = sort_dir_raw.lower()
        if sort_dir not in ("asc", "desc"):
            raise BadRequestError(
                f"Неподдерживаемый параметр sort_dir: {sort_dir_raw!r}.",
                code="INVALID_QUERY_PARAM",
                details={
                    "param": "sort_dir",
                    "value": sort_dir_raw,
                    "allowed": ["asc", "desc"],
                },
            )

        params: dict[str, Any] = {
            "hours": hours_opt,
            "days": days_opt,
            "granularity": granularity,
            "client_ids": client_ids or None,
            "site_query": site_query,
            "direction_ids": direction_ids or None,
            "table_ids": table_ids or None,
            "interface_ids": interface_ids or None,
            "hide_ip_only": hide_ip_only,
            "sort_by": sort_by,
            "sort_dir": sort_dir,
        }
        if include_pagination:
            params["limit"] = self._parse_int_query(
                query,
                "limit",
                100,
                min_value=1,
                max_value=500,
            )
            params["offset"] = self._parse_int_query(
                query,
                "offset",
                0,
                min_value=0,
            )
        else:
            params["limit"] = 10000
            params["offset"] = 0

        return params

    @staticmethod
    def _enrich_traffic_log_items(
        items: Sequence[Mapping[str, Any]],
        settings: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Enrich site-usage rows with human-readable client/route/table/tunnel labels."""
        clients_by_id: dict[str, Mapping[str, Any]] = {
            str(client["id"]): client
            for client in (settings.get("clients") or ())
            if isinstance(client, Mapping) and isinstance(client.get("id"), str)
        }
        routes_by_id: dict[str, Mapping[str, Any]] = {
            str(route["id"]): route
            for route in (settings.get("routes") or ())
            if isinstance(route, Mapping) and isinstance(route.get("id"), str)
        }
        tables_by_id: dict[str, Mapping[str, Any]] = {
            str(table["id"]): table
            for table in (settings.get("tables") or ())
            if isinstance(table, Mapping) and isinstance(table.get("id"), str)
        }
        interfaces_by_id: dict[str, Mapping[str, Any]] = {
            str(iface["id"]): iface
            for iface in (settings.get("interfaces") or ())
            if isinstance(iface, Mapping) and isinstance(iface.get("id"), str)
        }

        enriched: list[dict[str, Any]] = []
        for row in items:
            cid = str(row.get("client_id") or "")
            if cid == CLIENT_OTHER_ID:
                client_name = "Прочие клиенты"
                client_ip = ""
            else:
                client_rec = clients_by_id.get(cid)
                if client_rec is not None:
                    client_name = str(client_rec.get("name") or cid)
                    client_ip = str(client_rec.get("ip") or "")
                else:
                    client_name = cid
                    client_ip = ""

            did = str(row.get("direction_id") or "")
            if did == "direct":
                route_name = "По умолчанию (direct)"
            elif did == "local":
                route_name = "Локальный (VPN)"
            else:
                route_rec = routes_by_id.get(did)
                route_name = str(route_rec.get("name") or did) if route_rec is not None else did

            tid = str(row.get("table_id") or "")
            if not tid:
                table_name = "—"
            else:
                table_rec = tables_by_id.get(tid)
                table_name = str(table_rec.get("name") or tid) if table_rec is not None else tid

            iid = str(row.get("interface_id") or "")
            if not iid:
                interface_name = "direct"
                linux_iface = "direct"
            elif iid == TRAFFIC_LOG_DROP_INTERFACE_ID:
                interface_name = "drop"
                linux_iface = "drop"
            else:
                iface_rec = interfaces_by_id.get(iid)
                if iface_rec is not None:
                    interface_name = str(iface_rec.get("name") or iid)
                    linux_iface = str(iface_rec.get("linux_iface") or "")
                else:
                    interface_name = iid
                    linux_iface = ""

            enriched.append(
                {
                    **row,
                    "client_name": client_name,
                    "client_ip": client_ip,
                    "route_name": route_name,
                    "table_name": table_name,
                    "interface_name": interface_name,
                    "linux_iface": linux_iface,
                }
            )
        return enriched

    def _handle_traffic_log_settings_get(self, ctx: RequestContext) -> APIResponse:
        cfg = self.store.get_traffic_log()
        runtime = self._read_traffic_log_runtime_status(cfg)
        return APIResponse(
            status=200,
            body={
                "traffic_log": cfg,
                "runtime": runtime,
            },
        )

    def _handle_traffic_log_settings_update(self, ctx: RequestContext) -> APIResponse:
        apply_res: ApplyResult | None = None
        apply_warning: str | None = None

        with self.apply_engine.lock:
            updated = self.store.update_traffic_log(ctx.body)
            try:
                apply_res = self._run_apply_locked(routing_only=False)
            except (MyNetError, OSError) as exc:
                apply_warning = exc.message if isinstance(exc, MyNetError) else str(exc)
                logger.warning(
                    "Настройки журнала трафика сохранены, но применение правил пропущено: %s",
                    apply_warning,
                )

        if self.traffic_log_collector is not None:
            try:
                self.traffic_log_collector.reconfigure()
            except Exception as exc:
                logger.warning(
                    "Не удалось переконфигурировать TrafficLogCollector: %s",
                    exc,
                )

        runtime = self._read_traffic_log_runtime_status(updated)
        if apply_warning is not None and not runtime.get("last_error"):
            runtime = {**runtime, "last_error": apply_warning}

        body: dict[str, Any] = {
            "traffic_log": updated,
            "runtime": runtime,
            "apply": apply_res.to_dict() if apply_res is not None else None,
        }
        if apply_warning is not None:
            body["apply_warning"] = apply_warning

        return APIResponse(status=200, body=body)

    def _handle_traffic_log_query(self, ctx: RequestContext) -> APIResponse:
        params = self._parse_traffic_log_query(ctx.query, include_pagination=True)
        result = self.metrics_db.query_site_usage(**params)
        settings = self.store.get_snapshot()
        enriched_items = self._enrich_traffic_log_items(result["items"], settings)
        return APIResponse(
            status=200,
            body={
                "granularity": result["granularity"],
                "total_count": result["total_count"],
                "limit": result["limit"],
                "offset": result["offset"],
                "summary": result["summary"],
                "items": enriched_items,
            },
        )

    def _handle_traffic_log_export_csv(self, ctx: RequestContext) -> APIResponse:
        params = self._parse_traffic_log_query(ctx.query, include_pagination=False)
        result = self.metrics_db.query_site_usage(**params)
        settings = self.store.get_snapshot()
        enriched_items = self._enrich_traffic_log_items(result["items"], settings)
        effective_granularity = str(result["granularity"])

        buf = io.StringIO(newline="")
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Дата",
                "Клиент",
                "Сайт",
                "Количество обращений",
                "Объём трафика (байт)",
                "Маршрут",
                "Таблица",
                "Тоннель",
            ]
        )
        for item in enriched_items:
            if effective_granularity == "hourly" and item.get("hour_ts") is not None:
                date_cell = datetime.fromtimestamp(
                    int(item["hour_ts"]),
                    tz=timezone.utc,
                ).strftime("%Y-%m-%d %H:00 UTC")
            else:
                date_cell = str(item.get("date") or "")

            writer.writerow(
                [
                    date_cell,
                    item["client_name"],
                    item["site"],
                    item["hits"],
                    item["total_bytes"],
                    item["route_name"],
                    item["table_name"],
                    item["interface_name"],
                ]
            )

        csv_bytes = buf.getvalue().encode("utf-8-sig")
        return APIResponse(
            status=200,
            raw_body=csv_bytes,
            content_type="text/csv; charset=utf-8",
            headers=(
                (
                    "Content-Disposition",
                    'attachment; filename="mynet-traffic-log.csv"',
                ),
            ),
        )

    def _handle_traffic_log_clear(self, ctx: RequestContext) -> APIResponse:
        if self.traffic_log_collector is not None:
            self.traffic_log_collector.clear_buffer()
        res = self.metrics_db.clear_site_usage()
        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_hourly": res["deleted_hourly"],
                "deleted_daily": res["deleted_daily"],
            },
        )

    # ------------------------------------------------------------------
    # Part 2 endpoint handlers: ipsets (IP lists)
    # ------------------------------------------------------------------

    def _handle_ipsets_list(self, ctx: RequestContext) -> APIResponse:
        snapshot = self.store.get_snapshot()
        ipsets = snapshot.get("ipsets") or []
        cascade = resolve_effective_states(snapshot)
        live_counts: dict[str, int] | None = None
        has_dynamic = any(
            str(item.get("mode") or DEFAULT_IPSET_MODE).strip().lower() == "dynamic"
            for item in ipsets
        )
        if has_dynamic:
            try:
                container_name = self._resolve_amnezia_container_name()
                live_counts = self.ipset_manager.read_kernel_entry_counts(container_name)
            except Exception:
                live_counts = {}

        enriched = self.ipset_manager.enrich_ipsets_with_status(
            ipsets,
            live_counts=live_counts,
        )
        result: list[dict[str, Any]] = []
        for item in enriched:
            ipset_id = str(item.get("id") or "")
            if "maxelem" not in item:
                item["maxelem"] = self.ipset_manager.get_status(ipset_id).maxelem
            result.append(
                self._attach_cascade_fields(
                    item,
                    cascade.ipsets.get(ipset_id),
                )
            )
        return APIResponse(status=200, body={"ipsets": result})

    def _handle_ipsets_create(self, ctx: RequestContext) -> APIResponse:
        name = ctx.body.get("name")
        raw_mode = ctx.body.get("mode")
        mode = DEFAULT_IPSET_MODE if raw_mode is None else raw_mode
        raw_urls = ctx.body.get("urls")
        urls = [] if raw_urls is None else raw_urls
        raw_manual = ctx.body.get("manual_entries")
        manual_entries = [] if raw_manual is None else raw_manual
        raw_dg = ctx.body.get("domain_group_ids")
        domain_group_ids = [] if raw_dg is None else raw_dg
        dynamic_ttl = ctx.body.get("dynamic_ttl")
        ipset_id = ctx.body.get("id")
        raw_enabled = ctx.body.get("enabled", True)
        enabled = True if raw_enabled is None else raw_enabled

        with self.apply_engine.lock:
            record = self.store.create_ipset(
                name=name,  # type: ignore[arg-type]
                urls=urls,
                manual_entries=manual_entries,
                ipset_id=ipset_id,
                mode=mode,  # type: ignore[arg-type]
                domain_group_ids=domain_group_ids,
                dynamic_ttl=dynamic_ttl,
                enabled=enabled,  # type: ignore[arg-type]
            )
            created_id = str(record["id"])
            if record.get("enabled", True) is False:
                status = self.ipset_manager.get_status(created_id)
                cascade = resolve_effective_states(self.store.get_snapshot())
                status_dict = status.to_dict()
                return APIResponse(
                    status=201,
                    body={
                        "ipset": self._attach_cascade_fields(
                            {**record, **status_dict},
                            cascade.ipsets.get(created_id),
                        ),
                        "status": status_dict,
                    },
                )

            if record.get("mode") == "dynamic":
                apply_result = self._run_apply_locked(routing_only=False)
                status = self.ipset_manager.get_status(created_id)
                cascade = resolve_effective_states(self.store.get_snapshot())
                status_dict = status.to_dict()
                return APIResponse(
                    status=201,
                    body={
                        "ipset": self._attach_cascade_fields(
                            {**record, **status_dict},
                            cascade.ipsets.get(created_id),
                        ),
                        "status": status_dict,
                        "apply": apply_result.to_dict(),
                    },
                )

            container_name = self._resolve_amnezia_container_name()
            status = self.ipset_manager.sync_ipset(
                container_name,
                record,
                fetch_urls=True,
            )
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=201,
            body={
                "ipset": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.ipsets.get(created_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_ipsets_update(self, ctx: RequestContext) -> APIResponse:
        ipset_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            current = self.store.get_ipset(ipset_id)
            was_enabled = bool(current.get("enabled", True))
            name = ctx.body["name"] if "name" in ctx.body else current["name"]
            mode = (
                ctx.body["mode"]
                if ("mode" in ctx.body and ctx.body["mode"] is not None)
                else current.get("mode", DEFAULT_IPSET_MODE)
            )
            if "urls" in ctx.body:
                urls = [] if ctx.body["urls"] is None else ctx.body["urls"]
            else:
                urls = current["urls"]
            if "manual_entries" in ctx.body:
                manual_entries = (
                    []
                    if ctx.body["manual_entries"] is None
                    else ctx.body["manual_entries"]
                )
            else:
                manual_entries = current["manual_entries"]
            if "domain_group_ids" in ctx.body:
                domain_group_ids = (
                    []
                    if ctx.body["domain_group_ids"] is None
                    else ctx.body["domain_group_ids"]
                )
            else:
                domain_group_ids = current.get("domain_group_ids", [])
            dynamic_ttl = (
                ctx.body["dynamic_ttl"]
                if "dynamic_ttl" in ctx.body
                else current.get("dynamic_ttl")
            )
            enabled = ctx.body["enabled"] if "enabled" in ctx.body else None

            record = self.store.update_ipset(
                ipset_id,
                name=name,
                urls=urls,
                manual_entries=manual_entries,
                mode=mode,
                domain_group_ids=domain_group_ids,
                dynamic_ttl=dynamic_ttl,
                enabled=enabled,
            )
            is_enabled = bool(record.get("enabled", True))
            record_mode = str(record.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
            current_mode = str(current.get("mode") or DEFAULT_IPSET_MODE).strip().lower()

            if was_enabled and not is_enabled and record_mode == "dynamic":
                self._flush_dynamic_ipsets_locked([ipset_id])

            if is_enabled != was_enabled or record_mode == "dynamic" or current_mode == "dynamic":
                apply_result = self._run_apply_locked(routing_only=False)
                status = self.ipset_manager.get_status(ipset_id)
                cascade = resolve_effective_states(self.store.get_snapshot())
                status_dict = status.to_dict()
                return APIResponse(
                    status=200,
                    body={
                        "ipset": self._attach_cascade_fields(
                            {**record, **status_dict},
                            cascade.ipsets.get(ipset_id),
                        ),
                        "status": status_dict,
                        "apply": apply_result.to_dict(),
                    },
                )

            if is_enabled:
                container_name = self._resolve_amnezia_container_name()
                status = self.ipset_manager.sync_ipset(
                    container_name,
                    record,
                    fetch_urls=True,
                )
            else:
                status = self.ipset_manager.get_status(ipset_id)
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "ipset": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.ipsets.get(ipset_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_ipsets_toggle(self, ctx: RequestContext) -> APIResponse:
        ipset_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            current = self.store.get_ipset(ipset_id)
            was_enabled = bool(current.get("enabled", True))
            record = self.store.toggle_ipset(ipset_id, enabled=enabled)
            is_enabled = bool(record.get("enabled", True))
            mode = str(record.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
            if was_enabled and not is_enabled and mode == "dynamic":
                self._flush_dynamic_ipsets_locked([ipset_id])
            apply_result = self._run_apply_locked(routing_only=False)
            status = self.ipset_manager.get_status(ipset_id)
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "ipset": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.ipsets.get(ipset_id),
                ),
                "status": status_dict,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_ipsets_refresh(self, ctx: RequestContext) -> APIResponse:
        ipset_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            record = self.store.get_ipset(ipset_id)
            if str(record.get("mode") or DEFAULT_IPSET_MODE).strip().lower() == "dynamic":
                raise BadRequestError(
                    "Динамический IP-список наполняется через DNS и не поддерживает обновление по URL; используйте /flush для очистки.",
                    code="INVALID_IPSET_MODE",
                    details={"id": ipset_id, "mode": "dynamic"},
                )
            container_name = self._resolve_amnezia_container_name()
            status = self.ipset_manager.sync_ipset(
                container_name,
                record,
                fetch_urls=True,
            )
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "ipset": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.ipsets.get(ipset_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_ipsets_flush(self, ctx: RequestContext) -> APIResponse:
        ipset_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            record = self.store.get_ipset(ipset_id)
            mode = str(record.get("mode") or DEFAULT_IPSET_MODE).strip().lower()
            if mode != "dynamic":
                raise BadRequestError(
                    "Очистка /flush доступна только для динамических IP-списков (mode: dynamic).",
                    code="INVALID_IPSET_MODE",
                    details={"id": ipset_id, "mode": mode},
                )
            container_name = self._resolve_amnezia_container_name()
            status = self.ipset_manager.flush_ipset(container_name, ipset_id)
            cascade = resolve_effective_states(self.store.get_snapshot())

        status_dict = status.to_dict()
        return APIResponse(
            status=200,
            body={
                "ipset": self._attach_cascade_fields(
                    {**record, **status_dict},
                    cascade.ipsets.get(ipset_id),
                ),
                "status": status_dict,
            },
        )

    def _handle_ipsets_delete(self, ctx: RequestContext) -> APIResponse:
        ipset_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            self.store.delete_ipset(ipset_id)
            self.ipset_manager.remove_ipset_files(ipset_id)
            apply_result = self._run_apply_locked(routing_only=False)

        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_id": ipset_id,
                "apply": apply_result.to_dict(),
            },
        )

    # ------------------------------------------------------------------
    # Part 2 endpoint handlers: routes (routing rules)
    # ------------------------------------------------------------------

    def _handle_routes_list(self, ctx: RequestContext) -> APIResponse:
        with self.store.lock:
            snapshot = self.store.get_snapshot()
            routes = self.store.list_routes()
        cascade = resolve_effective_states(snapshot)
        enriched = [
            self._attach_cascade_fields(
                {
                    **route,
                    "warnings": self.store.get_route_warnings(str(route["id"])),
                },
                cascade.routes.get(str(route["id"])),
                default_enabled=False,
            )
            for route in routes
        ]
        return APIResponse(status=200, body={"routes": enriched})

    def _handle_routes_create(self, ctx: RequestContext) -> APIResponse:
        body = ctx.body
        name = body.get("name")
        priority = body.get("priority")
        action = body.get("action")
        table_id = body.get("table_id")
        raw_clients = body.get("client_ids")
        client_ids = [] if raw_clients is None else raw_clients
        raw_ipsets = body.get("ipset_ids")
        ipset_ids = [] if raw_ipsets is None else raw_ipsets
        enabled = body.get("enabled", True)

        with self.apply_engine.lock:
            record, warnings = self.store.create_route(
                name=name,  # type: ignore[arg-type]
                priority=priority,  # type: ignore[arg-type]
                action=action,  # type: ignore[arg-type]
                table_id=table_id,
                client_ids=client_ids,
                ipset_ids=ipset_ids,
                enabled=enabled,
            )
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=201,
            body={
                "route": self._attach_cascade_fields(
                    {**record, "warnings": warnings},
                    cascade.routes.get(str(record["id"])),
                    default_enabled=False,
                ),
                "warnings": warnings,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_routes_update(self, ctx: RequestContext) -> APIResponse:
        route_id = ctx.path_params["id"]
        body = ctx.body

        with self.apply_engine.lock:
            current = self.store.get_route(route_id)
            name = body["name"] if "name" in body else current["name"]
            priority = body["priority"] if "priority" in body else current["priority"]
            action = body["action"] if "action" in body else current["action"]
            if "table_id" in body:
                table_id = body["table_id"]
            elif isinstance(action, str) and action.strip() != "table":
                table_id = None
            else:
                table_id = current.get("table_id")

            if "client_ids" in body:
                client_ids = [] if body["client_ids"] is None else body["client_ids"]
            else:
                client_ids = current["client_ids"]

            if "ipset_ids" in body:
                ipset_ids = [] if body["ipset_ids"] is None else body["ipset_ids"]
            else:
                ipset_ids = current["ipset_ids"]

            enabled = body["enabled"] if "enabled" in body else None

            record, warnings = self.store.update_route(
                route_id,
                name=name,
                priority=priority,
                action=action,
                table_id=table_id,
                client_ids=client_ids,
                ipset_ids=ipset_ids,
                enabled=enabled,
            )
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "route": self._attach_cascade_fields(
                    {**record, "warnings": warnings},
                    cascade.routes.get(route_id),
                    default_enabled=False,
                ),
                "warnings": warnings,
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_routes_toggle(self, ctx: RequestContext) -> APIResponse:
        route_id = ctx.path_params["id"]
        enabled = ctx.body.get("enabled") if "enabled" in ctx.body else None

        with self.apply_engine.lock:
            record = self.store.toggle_route(route_id, enabled=enabled)
            warnings = self.store.get_route_warnings(route_id)
            apply_result = self._run_apply_locked(routing_only=False)
            cascade = resolve_effective_states(self.store.get_snapshot())

        return APIResponse(
            status=200,
            body={
                "route": self._attach_cascade_fields(
                    {**record, "warnings": warnings},
                    cascade.routes.get(route_id),
                    default_enabled=False,
                ),
                "apply": apply_result.to_dict(),
            },
        )

    def _handle_routes_delete(self, ctx: RequestContext) -> APIResponse:
        route_id = ctx.path_params["id"]

        with self.apply_engine.lock:
            self.store.delete_route(route_id)
            apply_result = self._run_apply_locked(routing_only=False)

        return APIResponse(
            status=200,
            body={
                "ok": True,
                "deleted_id": route_id,
                "apply": apply_result.to_dict(),
            },
        )

    # ------------------------------------------------------------------
    # Static Web-UI asset resolution with strict path traversal protection
    # ------------------------------------------------------------------

    def resolve_static_asset(self, raw_path: str) -> tuple[int, str, bytes | None]:
        """Resolve a static Web-UI file safely inside `static_dir`.

        Returns `(http_status, content_type, content_bytes)`.
        When `content_bytes` is `None`, callers should treat it as an error status
        (`403` or `404`) and send a JSON error response.
        """
        if self.static_dir is None or not self.static_dir.is_dir():
            if raw_path in ("", "/"):
                payload = json.dumps(
                    {
                        "service": "mynet",
                        "ui_installed": False,
                        "message": "Web-UI ещё не установлен.",
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                return 200, "application/json; charset=utf-8", payload
            return 404, "application/json; charset=utf-8", None

        decoded = urllib.parse.unquote(raw_path)
        if "\x00" in decoded or "\\" in decoded:
            return 403, "application/json; charset=utf-8", None

        posix_parts = PurePosixPath(decoded).parts
        if any(part == ".." for part in posix_parts):
            return 403, "application/json; charset=utf-8", None

        base_dir = self.static_dir.resolve()
        rel_path = decoded.lstrip("/")

        def _is_within_base(target: Path) -> bool:
            try:
                target.relative_to(base_dir)
                return True
            except ValueError:
                return False

        index_file = (base_dir / "index.html").resolve()
        has_valid_index = _is_within_base(index_file) and index_file.is_file()

        if not rel_path:
            if has_valid_index:
                return (
                    200,
                    _guess_static_content_type(index_file),
                    index_file.read_bytes(),
                )
            return 404, "application/json; charset=utf-8", None

        candidate = (base_dir / rel_path).resolve()
        if not _is_within_base(candidate):
            return 403, "application/json; charset=utf-8", None

        if candidate.is_file():
            return (
                200,
                _guess_static_content_type(candidate),
                candidate.read_bytes(),
            )

        # SPA route fallback for extensionless paths (e.g. /tunnels, /clients)
        last_segment = rel_path.rstrip("/").rsplit("/", 1)[-1]
        if "." not in last_segment and has_valid_index:
            return (
                200,
                _guess_static_content_type(index_file),
                index_file.read_bytes(),
            )

        return 404, "application/json; charset=utf-8", None


class MyNetRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler bridging stdlib ThreadingHTTPServer and MyNetAPIService."""

    server_version = "MyNet"
    sys_version = ""
    server: MyNetHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s - %s", self.address_string(), format % args)

    def _read_json_body(self) -> dict[str, Any]:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding and transfer_encoding.strip():
            raise BadRequestError(
                "Заголовок Transfer-Encoding не поддерживается.",
                code="INVALID_REQUEST",
            )

        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.strip():
            return {}

        try:
            content_length = int(raw_length.strip(), 10)
        except ValueError as exc:
            raise BadRequestError(
                "Некорректный заголовок Content-Length.",
                code="INVALID_CONTENT_LENGTH",
            ) from exc

        if content_length < 0:
            raise BadRequestError(
                "Некорректный заголовок Content-Length.",
                code="INVALID_CONTENT_LENGTH",
            )
        if content_length == 0:
            return {}
        if content_length > MAX_JSON_BODY_BYTES:
            raise BadRequestError(
                f"Размер тела запроса превышает допустимый лимит ({MAX_JSON_BODY_BYTES} байт).",
                code="PAYLOAD_TOO_LARGE",
                details={"max_bytes": MAX_JSON_BODY_BYTES},
            )

        raw_bytes = self.rfile.read(content_length)
        try:
            decoded_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BadRequestError(
                "Некорректный JSON в теле запроса.",
                code="INVALID_JSON",
            ) from exc

        if not decoded_text.strip():
            return {}

        try:
            parsed = json.loads(decoded_text)
        except json.JSONDecodeError as exc:
            raise BadRequestError(
                "Некорректный JSON в теле запроса.",
                code="INVALID_JSON",
            ) from exc

        if not isinstance(parsed, dict):
            raise BadRequestError(
                "Некорректный JSON в теле запроса.",
                code="INVALID_JSON",
            )
        return parsed

    def _send_raw_response(
        self,
        status: int,
        *,
        content_type: str,
        payload: bytes,
        extra_headers: Sequence[tuple[str, str]] = (),
        cache_control: str | None = None,
        send_body: bool = True,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if cache_control is not None:
            self.send_header("Cache-Control", cache_control)
        for header_name, header_value in extra_headers:
            self.send_header(header_name, header_value)
        self.end_headers()
        if send_body and payload:
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                logger.debug("Соединение закрыто клиентом при отправке ответа (%s)", self.path)

    def _send_api_response(
        self,
        response: APIResponse,
        *,
        send_body: bool = True,
    ) -> None:
        if response.raw_body is not None:
            payload = response.raw_body
            content_type = response.content_type or "application/octet-stream"
        else:
            payload = json.dumps(response.body, ensure_ascii=False).encode("utf-8")
            content_type = response.content_type or "application/json; charset=utf-8"
        self._send_raw_response(
            response.status,
            content_type=content_type,
            payload=payload,
            extra_headers=response.headers,
            cache_control="no-store",
            send_body=send_body,
        )

    def _send_json_response(
        self,
        response: APIResponse,
        *,
        send_body: bool = True,
    ) -> None:
        self._send_api_response(response, send_body=send_body)

    def _handle_request(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        req_path = parsed.path or "/"
        service = self.server.api_service

        if req_path == "/api" or req_path.startswith("/api/"):
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            cookie_header = self.headers.get("Cookie")
            response = service.handle_api_request(
                method,
                req_path,
                query=query,
                body_reader=self._read_json_body,
                cookie_header=cookie_header,
            )
            self._send_api_response(response, send_body=(method != "HEAD"))
            return

        # Non-/api/* requests serve static Web-UI assets (GET / HEAD only)
        if method not in ("GET", "HEAD"):
            self._send_json_response(
                APIResponse(
                    status=405,
                    body={
                        "error": f"Метод {method} не поддерживается для статических ресурсов.",
                        "code": "METHOD_NOT_ALLOWED",
                        "details": {"method": method, "allowed": ["GET", "HEAD"]},
                    },
                    headers=(("Allow", "GET, HEAD"),),
                ),
                send_body=True,
            )
            return

        try:
            status, content_type, content_bytes = service.resolve_static_asset(req_path)
        except Exception:
            logger.exception("Ошибка при раздаче статического ресурса %s", req_path)
            self._send_json_response(
                APIResponse(
                    status=500,
                    body={
                        "error": "Внутренняя ошибка сервера.",
                        "code": "INTERNAL_ERROR",
                        "details": {},
                    },
                ),
                send_body=(method != "HEAD"),
            )
            return

        if content_bytes is None:
            if status == 403:
                self._send_json_response(
                    APIResponse(
                        status=403,
                        body={
                            "error": "Доступ к запрошенному пути запрещён.",
                            "code": "FORBIDDEN",
                            "details": {},
                        },
                    ),
                    send_body=(method != "HEAD"),
                )
            else:
                self._send_json_response(
                    APIResponse(
                        status=404,
                        body={
                            "error": "Ресурс не найден.",
                            "code": "NOT_FOUND",
                            "details": {},
                        },
                    ),
                    send_body=(method != "HEAD"),
                )
            return

        cache_control = (
            "no-store"
            if content_type.startswith("application/json")
            or content_type.startswith("text/html")
            else None
        )
        self._send_raw_response(
            status,
            content_type=content_type,
            payload=content_bytes,
            cache_control=cache_control,
            send_body=(method != "HEAD"),
        )

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_HEAD(self) -> None:
        self._handle_request("HEAD")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._handle_request("PUT")

    def do_PATCH(self) -> None:
        self._handle_request("PATCH")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle_request("OPTIONS")


class MyNetHTTPServer(ThreadingHTTPServer):
    """Multi-threaded stdlib HTTP server carrying a reference to MyNetAPIService."""

    allow_reuse_address: bool = True
    daemon_threads: bool = True

    def __init__(
        self,
        server_address: tuple[str, int],
        api_service: MyNetAPIService,
        handler_class: type[MyNetRequestHandler] = MyNetRequestHandler,
    ) -> None:
        self.api_service: MyNetAPIService = api_service
        super().__init__(server_address, handler_class)


def create_http_server(
    api_service: MyNetAPIService,
    *,
    host: str = "0.0.0.0",
    port: int | None = None,
) -> MyNetHTTPServer:
    """Create a configured MyNetHTTPServer bound to `(host, port)`."""
    bind_port = api_service.env.webui_port if port is None else int(port)
    return MyNetHTTPServer((host, bind_port), api_service)
