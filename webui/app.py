"""HTTP/REST server (pure Python stdlib http.server) and application entrypoint for MyNet Web UI."""
from __future__ import annotations

import http.cookies
import json
import mimetypes
import os
import time
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from webui import __version__
from webui.auth import AuthManager, SESSION_TTL_SEC, verify_password
from webui.dns_snooper import DNSSnooperProxy
from webui.docker_ctl import DockerController, EventLogger
from webui.engine import CascadeEngine
from webui.metrics import MetricsStore
from webui.settings_store import SettingsStore
from webui.share_parser import parse_share_metadata
from webui.watcher import BackgroundMonitor

SESSION_COOKIE = "mynet_session"


class AppContext:
    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.static_dir = Path(__file__).resolve().parent / "static"
        self.logger = EventLogger()
        self.auth = AuthManager(root_dir)
        self.store = SettingsStore(root_dir)
        generated_pw = self.store.ensure_initialized()
        if generated_pw:
            banner = (
                "\n" + "=" * 68 + "\n"
                "  MyNet Web UI — создана учетная запись администратора\n"
                f"  Логин:   {self.store.get_raw()['auth']['username']}\n"
                f"  Пароль:  {generated_pw}\n"
                "  (также сохранен в файле .admin_initial_password с правами 600)\n"
                + "=" * 68
            )
            print(banner, flush=True)
            self.logger.log("INFO", "auth", "Инициализирован начальный пароль администратора")

        self.docker = DockerController(root_dir, self.logger)
        self.metrics = MetricsStore(root_dir / "data" / "metrics.db")
        self.dns_snooper = DNSSnooperProxy(listen_host="0.0.0.0", listen_port=5353)
        self.engine = CascadeEngine(
            root_dir=root_dir,
            store=self.store,
            docker_ctl=self.docker,
            metrics=self.metrics,
            logger=self.logger,
            dns_snooper=self.dns_snooper,
        )
        self.dns_snooper.on_domain_ips = self.engine.push_dynamic_ips_to_ipset
        self.monitor = BackgroundMonitor(
            store=self.store,
            docker_ctl=self.docker,
            metrics=self.metrics,
            engine=self.engine,
            logger=self.logger,
        )

    def build_dashboard_payload(self) -> dict[str, Any]:
        settings = self.store.get_public_view()
        raw_settings = self.store.get_raw()
        live_clients, live_nodes = self.metrics.get_live_state()
        diag = self.monitor.get_cached_diagnostics()
        client_states = self.engine.evaluate_client_states(raw_settings)

        tunnels_view: list[dict[str, Any]] = []
        total_dl_bps = 0
        total_ul_bps = 0

        for tun in settings["tunnels"]:
            tid = tun["id"]
            nodes_view: list[dict[str, Any]] = []
            active_weight_sum = 0
            for n in tun["nodes"]:
                ln = live_nodes.get(n["id"], {})
                is_healthy = bool(ln.get("healthy", False))
                if tun.get("enabled") and n.get("enabled") and is_healthy:
                    active_weight_sum += int(n["weight"])
                nodes_view.append(
                    {
                        **n,
                        "present": bool(ln.get("present", False)),
                        "healthy": is_healthy,
                        "latest_handshake": int(ln.get("latest_handshake") or 0),
                        "handshake_age_sec": int(ln.get("handshake_age_sec", -1)),
                        "rx_bytes": int(ln.get("cum_rx_bytes") or 0),
                        "tx_bytes": int(ln.get("cum_tx_bytes") or 0),
                        "rx_bps": int(ln.get("rx_bps") or 0),
                        "tx_bps": int(ln.get("tx_bps") or 0),
                    }
                )

            # Calculate effective traffic share % for each node in the pool
            mode = tun.get("mode", "weighted")
            first_healthy_seen = False
            for nv in nodes_view:
                share_pct = 0.0
                if tun.get("enabled") and nv.get("enabled") and nv.get("healthy"):
                    if mode in ("failover", "single"):
                        if not first_healthy_seen:
                            share_pct = 100.0
                            first_healthy_seen = True
                    elif active_weight_sum > 0:
                        share_pct = round((int(nv["weight"]) / active_weight_sum) * 100.0, 1)
                nv["share_pct"] = share_pct

            tunnels_view.append(
                {
                    **tun,
                    "nodes": nodes_view,
                }
            )

        clients_view: list[dict[str, Any]] = []
        online_count = 0
        for pk, c in settings["clients"].items():
            lc = live_clients.get(pk, {})
            st = client_states.get(pk, {"blocked": False, "reasons": [], "quota_used_bytes": 0, "quota_limit_bytes": 0})
            if lc.get("online"):
                online_count += 1
            dl_bps = int(lc.get("download_bps") or 0)
            ul_bps = int(lc.get("upload_bps") or 0)
            total_dl_bps += dl_bps
            total_ul_bps += ul_bps
            clients_view.append(
                {
                    **c,
                    "online": bool(lc.get("online", False)),
                    "endpoint": lc.get("endpoint", ""),
                    "latest_handshake": int(lc.get("latest_handshake") or 0),
                    "handshake_age_sec": int(lc.get("handshake_age_sec", -1)),
                    "download_bytes": int(lc.get("download_bytes") or 0),
                    "upload_bytes": int(lc.get("upload_bytes") or 0),
                    "total_bytes": int(lc.get("total_bytes") or 0),
                    "download_bps": dl_bps,
                    "upload_bps": ul_bps,
                    "effective_blocked": st["blocked"],
                    "block_reasons": st["reasons"],
                    "quota_used_bytes": st["quota_used_bytes"],
                    "quota_limit_bytes": st["quota_limit_bytes"],
                }
            )

        clients_view.sort(key=lambda x: (not x["online"], x["ip"] or "zzz", x["name"]))

        ui_port = settings["system"]["ui_port"]
        gw_ip = self.engine.gateway_ip
        return {
            "version": __version__,
            "docker_available": self.docker.docker_available(),
            "container": diag["container"],
            "vpn_url": f"http://{gw_ip}:{ui_port}",
            "gateway_ip": gw_ip,
            "ui_port": ui_port,
            "summary": {
                "clients_total": len(clients_view),
                "clients_online": online_count,
                "download_bps": total_dl_bps,
                "upload_bps": total_ul_bps,
            },
            "tunnels": tunnels_view,
            "clients": clients_view,
            "domain_groups": settings["domain_groups"],
            "ipsets": diag["ipsets"],
            "mangle_rules": diag["mangle_rules"],
            "recent_logs": self.logger.list_entries(limit=25),
        }


def make_handler(ctx: AppContext) -> type[BaseHTTPRequestHandler]:
    class MyNetHandler(BaseHTTPRequestHandler):
        server_version = f"MyNet/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep stdout clean from per-poll static/status spam
            pass

        def _client_ip(self) -> str:
            return str(self.client_address[0]) if self.client_address else "unknown"

        def _read_session_cookie(self) -> str | None:
            raw_cookie = self.headers.get("Cookie")
            if not raw_cookie:
                return None
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw_cookie)
            except http.cookies.CookieError:
                return None
            morsel = jar.get(SESSION_COOKIE)
            return morsel.value if morsel else None

        def _require_auth(self, check_csrf: bool = False) -> tuple[str | None, str | None]:
            tok = self._read_session_cookie()
            user = ctx.auth.verify_session_token(tok)
            if not user:
                self._send_json({"ok": False, "error": "Требуется авторизация"}, status=HTTPStatus.UNAUTHORIZED)
                return None, None
            if check_csrf:
                csrf_hdr = self.headers.get("X-CSRF-Token")
                if not ctx.auth.verify_csrf(tok, csrf_hdr):
                    self._send_json({"ok": False, "error": "Недействительный CSRF-токен"}, status=HTTPStatus.FORBIDDEN)
                    return None, None
            return user, tok

        def _read_json_body(self, max_bytes: int = 4 * 1024 * 1024) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            if length > max_bytes:
                raise ValueError("Слишком большой размер запроса")
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Ожидался JSON-объект")
            return parsed

        def _send_json(
            self,
            payload: dict[str, Any],
            status: int = HTTPStatus.OK,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str) -> None:
            target = (ctx.static_dir / rel_path).resolve()
            if not str(target).startswith(str(ctx.static_dir.resolve())) or not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
                return
            ctype, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif target.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif target.suffix == ".html":
                ctype = "text/html; charset=utf-8"
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path in ("/", "/index.html"):
                    self._serve_static("index.html")
                    return
                if path.startswith("/static/"):
                    self._serve_static(path[len("/static/") :])
                    return

                if path == "/api/auth/status":
                    tok = self._read_session_cookie()
                    user = ctx.auth.verify_session_token(tok)
                    if user and tok:
                        self._send_json(
                            {
                                "ok": True,
                                "authenticated": True,
                                "username": user,
                                "csrf_token": ctx.auth.csrf_token_for_session(tok),
                                "version": __version__,
                            }
                        )
                    else:
                        self._send_json(
                            {
                                "ok": True,
                                "authenticated": False,
                                "default_username": ctx.store.get_raw()["auth"]["username"],
                                "version": __version__,
                            }
                        )
                    return

                user, _tok = self._require_auth(check_csrf=False)
                if not user:
                    return

                if path == "/api/dashboard":
                    self._send_json({"ok": True, **ctx.build_dashboard_payload()})
                    return

                if path == "/api/settings":
                    self._send_json({"ok": True, "settings": ctx.store.get_public_view()})
                    return

                if path.startswith("/api/nodes/") and path.endswith("/conf"):
                    node_id = path.split("/")[3]
                    conf_text = ctx.store.read_node_conf(node_id)
                    self._send_json({"ok": True, "node_id": node_id, "conf": conf_text})
                    return

                if path.startswith("/api/zones/"):
                    zname = path[len("/api/zones/") :]
                    content = ctx.store.read_zone_file(zname)
                    self._send_json({"ok": True, "zone": zname, "content": content})
                    return

                if path == "/api/metrics/history":
                    rkey = (qs.get("range") or ["24h"])[0]
                    pk = (qs.get("pubkey") or [""])[0] or None
                    ctx.monitor.sample_once(check_integrity=False)
                    hist = ctx.metrics.query_history(range_key=rkey, pubkey=pk)
                    self._send_json({"ok": True, "history": hist})
                    return

                if path == "/api/logs":
                    self._send_json({"ok": True, "logs": ctx.logger.list_entries(limit=200)})
                    return

                if path == "/api/diagnostics":
                    raw_cfg = ctx.store.get_raw()
                    sys_cfg = raw_cfg["system"]
                    amz = ctx.docker.find_amnezia_container(sys_cfg["container_name"])
                    if not amz:
                        self._send_json(
                            {
                                "ok": True,
                                "docker_available": ctx.docker.docker_available(),
                                "container": None,
                                "warning": "Контейнер AmneziaWG не найден или не запущен",
                                "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                "ipsets": [],
                                "sections": {
                                    "ipset": "",
                                    "iptables_mangle": "",
                                    "iptables_nat": "",
                                    "iptables_filter": "",
                                    "iptables_save": "",
                                    "ip_rule": "",
                                    "ip_route": "",
                                    "awg_tc": "",
                                },
                            }
                        )
                        return
                    diag_data = ctx.docker.collect_network_diagnostics(amz["name"], sys_cfg["awg0_if"])
                    self._send_json(
                        {
                            "ok": True,
                            "docker_available": True,
                            "container": {
                                "name": amz["name"],
                                "id": amz["id"],
                                "image": amz.get("image", ""),
                                "status": amz.get("status", ""),
                            },
                            **diag_data,
                        }
                    )
                    return

                if path == "/api/diagnostics/ipset":
                    set_name = (qs.get("name") or [""])[0]
                    q_filter = (qs.get("q") or [""])[0]
                    limit_raw = (qs.get("limit") or ["500"])[0]
                    limit_val = int(limit_raw) if str(limit_raw).isdigit() else 500
                    raw_cfg = ctx.store.get_raw()
                    amz = ctx.docker.find_amnezia_container(raw_cfg["system"]["container_name"])
                    if not amz:
                        self._send_json(
                            {"ok": False, "error": "Контейнер AmneziaWG не найден или не запущен"},
                            status=HTTPStatus.BAD_REQUEST,
                        )
                        return
                    data = ctx.docker.read_ipset_entries(amz["name"], set_name, query=q_filter, limit=limit_val)
                    self._send_json({"ok": True, "container": amz["name"], **data})
                    return

                if path == "/api/diagnostics/probe":
                    target_ip = (qs.get("ip") or [""])[0]
                    mark = (qs.get("mark") or [""])[0]
                    raw_cfg = ctx.store.get_raw()
                    amz = ctx.docker.find_amnezia_container(raw_cfg["system"]["container_name"])
                    if not amz:
                        self._send_json(
                            {"ok": False, "error": "Контейнер AmneziaWG не найден или не запущен"},
                            status=HTTPStatus.BAD_REQUEST,
                        )
                        return
                    data = ctx.docker.probe_ip_routing(amz["name"], target_ip, fwmark=mark)
                    self._send_json({"ok": True, "container": amz["name"], **data})
                    return

                self._send_json({"ok": False, "error": "Маршрут не найден"}, status=HTTPStatus.NOT_FOUND)
            except Exception as exc:  # noqa: BLE001
                self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

        def do_POST(self) -> None:  # noqa: N802
            self._handle_write("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._handle_write("PUT")

        def _handle_write(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                if path == "/api/auth/login" and method == "POST":
                    cip = self._client_ip()
                    allowed, retry_sec = ctx.auth.check_rate_limit(cip)
                    if not allowed:
                        self._send_json(
                            {"ok": False, "error": f"Слишком много попыток входа. Повторите через {retry_sec} с."},
                            status=HTTPStatus.TOO_MANY_REQUESTS,
                        )
                        return
                    body = self._read_json_body()
                    raw_cfg = ctx.store.get_raw()
                    auth_cfg = raw_cfg["auth"]
                    in_user = str(body.get("username") or "admin").strip()
                    in_pw = str(body.get("password") or "")
                    if in_user == auth_cfg["username"] and verify_password(in_pw, auth_cfg):
                        ctx.auth.clear_failures(cip)
                        tok = ctx.auth.create_session_token(in_user)
                        cookie = f"{SESSION_COOKIE}={tok}; Path=/; Max-Age={SESSION_TTL_SEC}; HttpOnly; SameSite=Lax"
                        ctx.logger.log("INFO", "auth", f"Успешный вход пользователя '{in_user}' ({cip})")
                        self._send_json(
                            {
                                "ok": True,
                                "username": in_user,
                                "csrf_token": ctx.auth.csrf_token_for_session(tok),
                            },
                            extra_headers={"Set-Cookie": cookie},
                        )
                    else:
                        ctx.auth.record_failure(cip)
                        ctx.logger.log("WARN", "auth", f"Неудачная попытка входа ({cip})")
                        self._send_json({"ok": False, "error": "Неверный логин или пароль"}, status=HTTPStatus.UNAUTHORIZED)
                    return

                if path == "/api/auth/logout" and method == "POST":
                    cookie = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
                    self._send_json({"ok": True}, extra_headers={"Set-Cookie": cookie})
                    return

                user, _tok = self._require_auth(check_csrf=True)
                if not user:
                    return

                if path == "/api/auth/password" and method == "POST":
                    body = self._read_json_body()
                    cur_pw = str(body.get("current_password") or "")
                    new_user = str(body.get("username") or user).strip() or "admin"
                    new_pw = str(body.get("new_password") or "")
                    if not verify_password(cur_pw, ctx.store.get_raw()["auth"]):
                        self._send_json({"ok": False, "error": "Текущий пароль указан неверно"}, status=HTTPStatus.BAD_REQUEST)
                        return
                    ctx.store.update_credentials(new_user, new_pw)
                    ctx.auth.invalidate_all_sessions()
                    new_tok = ctx.auth.create_session_token(new_user)
                    cookie = f"{SESSION_COOKIE}={new_tok}; Path=/; Max-Age={SESSION_TTL_SEC}; HttpOnly; SameSite=Lax"
                    ctx.logger.log("INFO", "auth", f"Обновлены учетные данные администратора ('{new_user}')")
                    self._send_json(
                        {
                            "ok": True,
                            "username": new_user,
                            "csrf_token": ctx.auth.csrf_token_for_session(new_tok),
                        },
                        extra_headers={"Set-Cookie": cookie},
                    )
                    return

                if path == "/api/settings" and method == "PUT":
                    body = self._read_json_body()
                    settings_in = body.get("settings") if "settings" in body else body
                    apply_now = bool(body.get("apply", False))
                    saved_view = ctx.store.save(settings_in)
                    ctx.store.delete_unused_upstream_confs()
                    ctx.logger.log("INFO", "settings", "Сохранен файл настроек configs/settings.json (+ cascade.env)")
                    apply_res = None
                    if apply_now and ctx.docker.docker_available():
                        apply_res = ctx.engine.apply_all(refresh_zones=False, reason="ui-save")
                        ctx.monitor.sample_once(check_integrity=False)
                    self._send_json({"ok": True, "settings": saved_view, "apply_result": apply_res})
                    return

                if path == "/api/share/preview" and method == "POST":
                    body = self._read_json_body()
                    meta = parse_share_metadata(str(body.get("share") or ""))
                    self._send_json({"ok": True, "meta": meta})
                    return

                if path == "/api/tunnels/import-node" and method == "POST":
                    body = self._read_json_body()
                    tid = str(body.get("tunnel_id") or "main")
                    raw_share = str(body.get("share") or "")
                    name = str(body.get("name") or "").strip() or None
                    weight = int(body.get("weight") or 100)
                    nid = str(body.get("node_id") or "").strip() or None
                    apply_now = bool(body.get("apply", False))

                    node = ctx.store.import_node_into_tunnel(
                        tunnel_id=tid,
                        raw_share=raw_share,
                        name=name,
                        weight=weight,
                        node_id=nid,
                        enabled=bool(body.get("enabled", True)),
                    )
                    ctx.logger.log("INFO", "tunnels", f"Импортирован сервер '{node['name']}' ({node['endpoint_ip']}) в туннель '{tid}'")
                    apply_res = None
                    if apply_now and ctx.docker.docker_available():
                        apply_res = ctx.engine.apply_all(refresh_zones=False, reason="import-node")
                        ctx.monitor.sample_once(check_integrity=False)
                    self._send_json({"ok": True, "node": node, "settings": ctx.store.get_public_view(), "apply_result": apply_res})
                    return

                if path.startswith("/api/nodes/") and path.endswith("/conf") and method == "PUT":
                    node_id = path.split("/")[3]
                    body = self._read_json_body()
                    node = ctx.store.save_node_conf(node_id, str(body.get("conf") or ""))
                    self._send_json({"ok": True, "node": node, "settings": ctx.store.get_public_view()})
                    return

                if path == "/api/clients/sync" and method == "POST":
                    raw_cfg = ctx.store.get_raw()
                    amz = ctx.docker.find_amnezia_container(raw_cfg["system"]["container_name"])
                    if not amz:
                        self._send_json({"ok": False, "error": "Контейнер AmneziaWG не найден"}, status=HTTPStatus.BAD_REQUEST)
                        return
                    probe = ctx.docker.read_awg_dump_and_clients(amz["name"], raw_cfg["system"]["awg0_if"])
                    new_cnt, _ = ctx.store.merge_discovered_clients(probe.get("peers", []))
                    ctx.monitor.sample_once(check_integrity=False)
                    ctx.logger.log("INFO", "clients", f"Синхронизация клиентов с Amnezia завершена (новых: {new_cnt})")
                    self._send_json({"ok": True, "new_clients": new_cnt, "settings": ctx.store.get_public_view()})
                    return

                if path == "/api/clients/reset-quota" and method == "POST":
                    body = self._read_json_body()
                    pk = str(body.get("public_key") or "").strip()
                    raw_cfg = ctx.store.get_raw()
                    if pk not in raw_cfg["clients"]:
                        self._send_json({"ok": False, "error": "Клиент не найден"}, status=HTTPStatus.NOT_FOUND)
                        return
                    c_obj = raw_cfg["clients"][pk]
                    period = c_obj["restrictions"]["quota"]["period"]
                    tz_name = raw_cfg["system"]["timezone"]
                    used_no_offset = ctx.metrics.get_client_period_usage(pk, period, tz_name, offset_bytes=0)
                    c_obj["restrictions"]["quota"]["offset_bytes"] = used_no_offset
                    saved = ctx.store.save(raw_cfg)
                    if ctx.docker.docker_available():
                        ctx.engine.reconcile_dynamic_policies()
                    ctx.logger.log("INFO", "clients", f"Сброшен счетчик квоты для клиента '{c_obj['name']}'")
                    self._send_json({"ok": True, "settings": saved})
                    return

                if path.startswith("/api/zones/") and method == "PUT":
                    zname = path[len("/api/zones/") :]
                    body = self._read_json_body()
                    cnt = ctx.store.write_zone_file(zname, str(body.get("content") or ""))
                    ctx.logger.log("INFO", "zones", f"Обновлен список префиксов {zname} ({cnt} записей)")
                    apply_res = None
                    if body.get("apply") and ctx.docker.docker_available():
                        apply_res = ctx.engine.apply_all(refresh_zones=True, reason=f"zone-{zname}")
                    self._send_json({"ok": True, "entries": cnt, "apply_result": apply_res})
                    return

                if path == "/api/actions/apply" and method == "POST":
                    body = self._read_json_body()
                    refresh = bool(body.get("refresh_zones", False))
                    res = ctx.engine.apply_all(refresh_zones=refresh, reason="manual-ui")
                    ctx.monitor.sample_once(check_integrity=False)
                    self._send_json(res, status=HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/actions/refresh-zones" and method == "POST":
                    ctx.dns_snooper.reset_cache()
                    res = ctx.engine.apply_all(refresh_zones=True, reason="refresh-zones")
                    ctx.monitor.sample_once(check_integrity=False)
                    self._send_json(res, status=HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST)
                    return

                if path == "/api/actions/verify" and method == "POST":
                    verify_sh = ctx.root_dir / "scripts" / "verify.sh"
                    proc = ctx.docker.run_cmd(["bash", str(verify_sh)], timeout=30)
                    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
                    self._send_json({"ok": proc.returncode == 0, "output": output.strip()})
                    return

                self._send_json({"ok": False, "error": "Маршрут не найден"}, status=HTTPStatus.NOT_FOUND)
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                self._send_json({"ok": False, "error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    return MyNetHandler


def main() -> int:
    root_dir = Path(os.environ.get("MYNET_ROOT") or Path(__file__).resolve().parent.parent).resolve()
    ctx = AppContext(root_dir)

    try:
        ctx.dns_snooper.start()
        ctx.logger.log("INFO", "dns", "Запущен прозрачный DNS-прокси доменных групп на порту 5353")
    except Exception as exc:  # noqa: BLE001
        ctx.logger.log("WARN", "dns", f"Не удалось занять порт 5353 для DNS-прокси: {exc}")

    ctx.monitor.start()

    host = os.environ.get("UI_HOST", "0.0.0.0")
    port = int(os.environ.get("UI_PORT") or ctx.store.get_raw()["system"]["ui_port"] or 8080)
    ThreadingHTTPServer.allow_reuse_address = True
    httpd = ThreadingHTTPServer((host, port), make_handler(ctx))
    ctx.logger.log("INFO", "server", f"Веб-интерфейс MyNet запущен на http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
