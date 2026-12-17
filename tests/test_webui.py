"""Static audit, ES-module integrity, and HTTP serving tests for MyNet Web-UI."""

from __future__ import annotations

from collections.abc import Sequence
import csv
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest

from mynet.api import MyNetAPIService, MyNetHTTPServer, create_http_server
from mynet.apply_engine import ApplyEngine
from mynet.auth import AuthManager
from mynet.docker_amnezia import AmneziaDockerClient, CommandResult
from mynet.env import EnvConfig
from mynet.healthcheck import HealthMonitor
from mynet.ipset_manager import IPSetManager
from mynet.metrics_db import MetricsDB
from mynet.store import SettingsStore


PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEBUI_DIR = PROJECT_ROOT / "webui"

REQUIRED_WEBUI_FILES: tuple[str, ...] = (
    "index.html",
    "favicon.svg",
    "css/styles.css",
    "js/main.js",
    "js/api.js",
    "js/ui.js",
    "js/icons.js",
    "js/charts.js",
    "js/route_priority.js",
    "js/views/login.js",
    "js/views/dashboard.js",
    "js/views/tunnels.js",
    "js/views/tables.js",
    "js/views/domain_groups.js",
    "js/views/ipsets.js",
    "js/views/routes.js",
    "js/views/clients.js",
    "js/views/traffic_log.js",
    "js/views/diagnostics.js",
)

FORBIDDEN_CDN_DOMAINS: tuple[str, ...] = (
    "cdn.tailwindcss.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "unpkg.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
    "esm.sh",
    "skypack.dev",
)

ALLOWED_SVG_XMLNS = "http://www.w3.org/2000/svg"

_JS_COMMENT_OR_STRING_RE = re.compile(
    r"""
    (?P<string>
        "(?:\\.|[^"\\])*"
        | '(?:\\.|[^'\\])*'
        | `(?:\\.|[^`\\])*`
    )
    | (?P<comment>
        //[^\n]*
        | /\*[\s\S]*?\*/
    )
    """,
    re.VERBOSE,
)

_IMPORT_STMT_RE = re.compile(
    r"""
    ^\s*import\s+
    (?:
        (?P<clause>[^;]+?)\s+from\s+
    )?
    ['"](?P<specifier>[^'"]+)['"]
    """,
    re.MULTILINE | re.VERBOSE,
)

_EXPORT_DECL_RE = re.compile(
    r"^\s*export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
    re.MULTILINE,
)

_EXPORT_BLOCK_RE = re.compile(
    r"^\s*export\s*\{([^}]+)\}",
    re.MULTILINE,
)

_EXPORT_DEFAULT_RE = re.compile(
    r"^\s*export\s+default\b",
    re.MULTILINE,
)


def _strip_js_comments(source: str) -> str:
    """Remove // and /* */ comments from JS source while preserving string literals."""

    def _replace(match: re.Match[str]) -> str:
        if match.group("comment") is not None:
            return "\n" * match.group("comment").count("\n")
        return match.group(0)

    return _JS_COMMENT_OR_STRING_RE.sub(_replace, source)


def _extract_js_exports(source: str) -> set[str]:
    """Return all exported symbol names (plus 'default' if present) from a JS module."""
    cleaned = _strip_js_comments(source)
    exports: set[str] = set(_EXPORT_DECL_RE.findall(cleaned))

    for block in _EXPORT_BLOCK_RE.findall(cleaned):
        for raw_item in block.split(","):
            item = raw_item.strip()
            if not item:
                continue
            if " as " in item:
                _, alias = item.rsplit(" as ", 1)
                exports.add(alias.strip())
            else:
                exports.add(item)

    if _EXPORT_DEFAULT_RE.search(cleaned):
        exports.add("default")

    return exports


def _parse_import_clause(clause: str) -> tuple[bool, list[str]]:
    """Parse an ES import clause into (needs_default, named_imported_symbols)."""
    clause = clause.strip()
    if not clause:
        return False, []

    needs_default = False
    named: list[str] = []

    # Namespace import: `* as foo` or `Default, * as foo`
    if "*" in clause:
        before_star = clause.split("*", 1)[0].strip().rstrip(",").strip()
        if before_star:
            needs_default = True
        return needs_default, named

    brace_start = clause.find("{")
    if brace_start == -1:
        # Pure default import: `import Foo from '...'`
        return True, []

    before_brace = clause[:brace_start].strip().rstrip(",").strip()
    if before_brace:
        needs_default = True

    brace_end = clause.find("}", brace_start)
    if brace_end != -1:
        inner = clause[brace_start + 1 : brace_end]
        for raw_item in inner.split(","):
            item = raw_item.strip()
            if not item:
                continue
            if " as " in item:
                orig_name, _ = item.split(" as ", 1)
                named.append(orig_name.strip())
            else:
                named.append(item)

    return needs_default, named


class _DummyDockerRunner:
    """Minimal fake runner so MyNetAPIService can run without a local Docker daemon."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def __call__(
        self,
        cmd: Sequence[str],
        timeout: float = 15.0,
        *,
        input_text: str | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        self.commands.append(cmd_list)

        if cmd_list[:2] == ["docker", "inspect"] and len(cmd_list) >= 3:
            target = cmd_list[2]
            if target == "amnezia-awg":
                payload = [
                    {
                        "State": {"Running": True, "Status": "running"},
                        "NetworkSettings": {
                            "Networks": {
                                "amnezia-dns-net": {
                                    "IPAddress": "172.29.172.2",
                                    "Gateway": "172.29.172.1",
                                }
                            }
                        },
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")
            if target == "mynet":
                payload = [
                    {
                        "State": {"Running": True, "Status": "running"},
                        "NetworkSettings": {
                            "Networks": {
                                "amnezia-dns-net": {
                                    "IPAddress": "172.29.172.10",
                                    "Gateway": "172.29.172.1",
                                }
                            }
                        },
                    }
                ]
                return CommandResult(0, json.dumps(payload), "")

        if cmd_list[:2] == ["docker", "exec"]:
            inner = (
                cmd_list[4:]
                if len(cmd_list) > 2 and cmd_list[2] == "-i"
                else cmd_list[3:]
            )
            if inner[:3] == ["ip", "-4", "route"] and (
                "default" in inner or "show" in inner
            ):
                return CommandResult(0, "default via 172.29.172.1 dev eth0\n", "")
            if inner[:2] == ["ip", "-o"] and "link" in inner:
                return CommandResult(
                    0,
                    "1: lo: <LOOPBACK,UP>\n2: eth0: <UP>\n3: awg0: <UP>\n",
                    "",
                )
            if inner[:4] == ["ip", "-4", "-o", "addr"]:
                return CommandResult(
                    0,
                    "3: awg0    inet 10.8.1.1/24 scope global awg0\n",
                    "",
                )

        return CommandResult(0, "", "")


class TestWebUIFilesAndCDN(unittest.TestCase):
    """Audit Web-UI files for completeness, 0 external CDN dependencies, and JS integrity."""

    def test_required_webui_files_exist_and_nonempty(self) -> None:
        self.assertTrue(WEBUI_DIR.is_dir(), f"Каталог Web-UI не найден: {WEBUI_DIR}")
        for rel_path in REQUIRED_WEBUI_FILES:
            file_path = WEBUI_DIR / rel_path
            with self.subTest(file=rel_path):
                self.assertTrue(file_path.is_file(), f"Отсутствует файл Web-UI: {rel_path}")
                content = file_path.read_text(encoding="utf-8")
                self.assertGreater(
                    len(content.strip()),
                    0,
                    f"Файл Web-UI пуст: {rel_path}",
                )

    def test_zero_external_cdn_links(self) -> None:
        audited_files = sorted(
            p
            for p in WEBUI_DIR.rglob("*")
            if p.is_file() and p.suffix.lower() in {".html", ".css", ".js", ".svg"}
        )
        self.assertGreaterEqual(len(audited_files), len(REQUIRED_WEBUI_FILES))

        external_tag_re = re.compile(
            r"""<(?:script|link)\b[^>]*\b(?:src|href)\s*=\s*['"](?:https?:)?//""",
            re.IGNORECASE,
        )
        remote_import_re = re.compile(
            r"""(?:import\s+[^;]*?from\s*|import\s*\(|@import\s+(?:url\s*\()?)\s*['"](?:https?:)?//""",
            re.IGNORECASE,
        )

        for file_path in audited_files:
            rel_path = file_path.relative_to(WEBUI_DIR).as_posix()
            text = file_path.read_text(encoding="utf-8")
            lower_text = text.lower()

            with self.subTest(file=rel_path):
                for domain in FORBIDDEN_CDN_DOMAINS:
                    self.assertNotIn(
                        domain,
                        lower_text,
                        f"Найден запрещённый CDN-домен '{domain}' в {rel_path}",
                    )

                self.assertIsNone(
                    external_tag_re.search(text),
                    f"Найдена внешняя ссылка <script>/<link> в {rel_path}",
                )
                self.assertIsNone(
                    remote_import_re.search(text),
                    f"Найден внешний import/@import в {rel_path}",
                )

                if file_path.suffix.lower() in {".html", ".css", ".svg"}:
                    sanitized = text
                    if file_path.suffix.lower() in {".svg", ".html"}:
                        sanitized = sanitized.replace(ALLOWED_SVG_XMLNS, "")

                    self.assertNotIn(
                        "http://",
                        sanitized.lower(),
                        f"Найдена внешняя ссылка http:// в {rel_path}",
                    )
                    self.assertNotIn(
                        "https://",
                        sanitized.lower(),
                        f"Найдена внешняя ссылка https:// в {rel_path}",
                    )
                    self.assertNotRegex(
                        sanitized,
                        r"(?:^|[\s\"'(=])//[A-Za-z0-9._-]+",
                        f"Найдена protocol-relative CDN-ссылка '//' в {rel_path}",
                    )

    def test_index_html_local_assets_exist(self) -> None:
        index_html = (WEBUI_DIR / "index.html").read_text(encoding="utf-8")
        refs = re.findall(r"""(?:href|src)\s*=\s*['"](/[^'"]+)['"]""", index_html)
        self.assertGreater(len(refs), 0, "В webui/index.html не найдено локальных ссылок href/src")
        self.assertIn("/favicon.svg", refs)
        self.assertIn("/css/styles.css", refs)
        self.assertIn("/js/main.js", refs)

        base_resolved = WEBUI_DIR.resolve()
        for ref in refs:
            clean_ref = ref.split("?", 1)[0].split("#", 1)[0]
            target = (base_resolved / clean_ref.lstrip("/")).resolve()
            with self.subTest(asset=ref):
                self.assertTrue(
                    target.is_relative_to(base_resolved),
                    f"Ссылка выходит за пределы webui/: {ref}",
                )
                self.assertTrue(
                    target.is_file(),
                    f"Локальный ресурс из index.html не существует: {ref}",
                )

    def test_es_module_imports_and_exports_integrity(self) -> None:
        js_files = sorted((WEBUI_DIR / "js").rglob("*.js"))
        self.assertGreaterEqual(len(js_files), 14)

        base_resolved = WEBUI_DIR.resolve()
        exports_cache: dict[Path, set[str]] = {
            p.resolve(): _extract_js_exports(p.read_text(encoding="utf-8"))
            for p in js_files
        }

        total_imports_checked = 0
        for js_file in js_files:
            rel_src = js_file.relative_to(WEBUI_DIR).as_posix()
            cleaned = _strip_js_comments(js_file.read_text(encoding="utf-8"))

            for match in _IMPORT_STMT_RE.finditer(cleaned):
                specifier = match.group("specifier").strip()
                clause = match.group("clause") or ""
                total_imports_checked += 1

                with self.subTest(source=rel_src, specifier=specifier):
                    self.assertTrue(
                        specifier.startswith("./") or specifier.startswith("../"),
                        f"Неотносительный ES-импорт '{specifier}' в {rel_src}",
                    )
                    target = (js_file.parent / specifier).resolve()
                    self.assertTrue(
                        target.is_relative_to(base_resolved),
                        f"Импорт выходит за пределы webui/: '{specifier}' в {rel_src}",
                    )
                    self.assertTrue(
                        target.is_file(),
                        f"Целевой модуль '{specifier}' из {rel_src} не найден",
                    )

                    target_exports = exports_cache.get(target)
                    if target_exports is None:
                        target_exports = _extract_js_exports(target.read_text(encoding="utf-8"))
                        exports_cache[target] = target_exports

                    needs_default, named_symbols = _parse_import_clause(clause)
                    if needs_default:
                        self.assertIn(
                            "default",
                            target_exports,
                            f"Модуль '{specifier}' не имеет default export (импорт в {rel_src})",
                        )
                    for sym in named_symbols:
                        self.assertIn(
                            sym,
                            target_exports,
                            f"Символ '{sym}' импортирован в {rel_src}, но не экспортируется из '{specifier}'",
                        )

        self.assertGreater(total_imports_checked, 0, "Не найдено ни одного ES-импорта в webui/js")

    def test_main_js_element_ids_exist_in_index_html(self) -> None:
        index_html = (WEBUI_DIR / "index.html").read_text(encoding="utf-8")
        html_ids = set(re.findall(r"""\bid\s*=\s*['"]([^'"]+)['"]""", index_html))

        main_js = _strip_js_comments((WEBUI_DIR / "js" / "main.js").read_text(encoding="utf-8"))
        queried_ids = set(re.findall(r"""getElementById\(\s*['"]([^'"]+)['"]\s*\)""", main_js))

        self.assertGreater(len(queried_ids), 0, "В main.js не найдено вызовов getElementById")
        missing_ids = sorted(queried_ids - html_ids)
        self.assertEqual(
            missing_ids,
            [],
            f"В webui/index.html отсутствуют элементы с id, используемые в main.js: {missing_ids}",
        )

    def test_js_syntax_with_node_check(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node не найден в PATH")

        probe = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("node недоступен для запуска в текущем окружении")

        js_files = sorted((WEBUI_DIR / "js").rglob("*.js"))
        self.assertGreater(len(js_files), 0)

        for js_file in js_files:
            rel_path = js_file.relative_to(WEBUI_DIR).as_posix()
            with self.subTest(file=rel_path):
                res = subprocess.run(
                    [node_bin, "--check", str(js_file)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"Синтаксическая ошибка JS в {rel_path}:\n{res.stderr or res.stdout}",
                )

    def test_first_login_setup_flow_contract(self) -> None:
        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        self.assertIn("setupPassword", api_js, "В webui/js/api.js должен быть метод setupPassword")
        self.assertIn("/api/auth/setup", api_js, "В webui/js/api.js должен вызываться POST /api/auth/setup")

        login_js = (WEBUI_DIR / "js" / "views" / "login.js").read_text(encoding="utf-8")
        self.assertNotIn(
            ".admin_initial_password",
            login_js,
            "В webui/js/views/login.js не должно оставаться упоминаний .admin_initial_password",
        )
        self.assertIn("mode = 'login'", login_js)
        self.assertIn("'setup'", login_js)
        self.assertIn("login-password-confirm", login_js)
        self.assertIn("api.setupPassword", login_js)
        self.assertIn("PASSWORD_ALREADY_CONFIGURED", login_js)
        self.assertIn("PASSWORD_NOT_CONFIGURED", login_js)
        self.assertIn("bash setup-webui.sh --pass", login_js)

        main_js = (WEBUI_DIR / "js" / "main.js").read_text(encoding="utf-8")
        self.assertIn("resolveAuthMode", main_js)
        self.assertIn("password_configured", main_js)

    def test_domain_groups_and_dns_ui_contract(self) -> None:
        index_html = (WEBUI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            'data-nav="domain-groups"',
            index_html,
            'В webui/index.html должна быть кнопка навигации data-nav="domain-groups"',
        )

        main_js = (WEBUI_DIR / "js" / "main.js").read_text(encoding="utf-8")
        self.assertIn("mountDomainGroups", main_js)
        self.assertIn("'domain-groups'", main_js)

        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        for method_name in (
            "listDomainGroups",
            "createDomainGroup",
            "updateDomainGroup",
            "refreshDomainGroup",
            "deleteDomainGroup",
            "flushIpset",
            "getDnsSettings",
            "updateDnsSettings",
        ):
            self.assertIn(method_name, api_js, f"В webui/js/api.js отсутствует метод {method_name}")

        ipsets_js = (WEBUI_DIR / "js" / "views" / "ipsets.js").read_text(encoding="utf-8")
        for marker in (
            "mode",
            "domain_group_ids",
            "dynamic_ttl",
            "flushIpset",
            "listDomainGroups",
            "getDnsSettings",
        ):
            self.assertIn(marker, ipsets_js, f"В webui/js/views/ipsets.js отсутствует '{marker}'")

        diagnostics_js = (WEBUI_DIR / "js" / "views" / "diagnostics.js").read_text(encoding="utf-8")
        for marker in (
            "getDnsSettings",
            "updateDnsSettings",
            "upstream_servers",
            "listen_port",
            "block_doh_canaries",
            "'dnsmasq'",
        ):
            self.assertIn(
                marker,
                diagnostics_js,
                f"В webui/js/views/diagnostics.js отсутствует '{marker}'",
            )

    def test_routes_priority_module_integration(self) -> None:
        routes_js = _strip_js_comments(
            (WEBUI_DIR / "js" / "views" / "routes.js").read_text(encoding="utf-8")
        )
        self.assertRegex(
            routes_js,
            r"""import\s*\{[^}]*\bcomputeDefaultPriority\b[^}]*\}\s*from\s*['"]\.\./route_priority\.js['"]""",
            "webui/js/views/routes.js должен импортировать computeDefaultPriority из ../route_priority.js",
        )
        self.assertNotRegex(
            routes_js,
            r"\bfunction\s+computeDefaultPriority\b",
            "webui/js/views/routes.js не должен содержать локальное определение function computeDefaultPriority",
        )
        for marker in (
            "priorityTouched",
            "isFormCatchAll",
            "syncAutoPriority",
            'placeholder="Авто"',
        ):
            self.assertIn(
                marker,
                routes_js,
                f"В webui/js/views/routes.js отсутствует '{marker}'",
            )

    def test_route_priority_logic_with_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node не найден в PATH")

        probe = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("node недоступен для запуска в текущем окружении")

        module_url = (WEBUI_DIR / "js" / "route_priority.js").resolve().as_uri()
        js_script = f"""
import assert from 'node:assert/strict';
import {{
  DROP_PRIORITY_MAX,
  DROP_PRIORITY_INITIAL,
  DROP_PRIORITY_STEP,
  ROUTING_PRIORITY_MIN,
  ROUTING_PRIORITY_STEP,
  CATCH_ALL_PRIORITY_MIN,
  isCatchAllRoute,
  computeDefaultPriority,
}} from {json.dumps(module_url)};

// Константы диапазонов
assert.equal(DROP_PRIORITY_MAX, 100);
assert.equal(DROP_PRIORITY_INITIAL, 10);
assert.equal(DROP_PRIORITY_STEP, 10);
assert.equal(ROUTING_PRIORITY_MIN, 110);
assert.equal(ROUTING_PRIORITY_STEP, 10);
assert.equal(CATCH_ALL_PRIORITY_MIN, 1000);

// isCatchAllRoute
assert.equal(isCatchAllRoute({{}}), true);
assert.equal(isCatchAllRoute(null), true);
assert.equal(isCatchAllRoute({{ client_ids: [], ipset_ids: [] }}), true);
assert.equal(isCatchAllRoute({{ client_ids: null, ipset_ids: undefined }}), true);
assert.equal(isCatchAllRoute({{ client_ids: ['c1'], ipset_ids: [] }}), false);
assert.equal(isCatchAllRoute({{ client_ids: [], ipset_ids: ['s1'] }}), false);
assert.equal(isCatchAllRoute({{ client_ids: ['c1'], ipset_ids: ['s1'] }}), false);

// 1. Пустой список маршрутов (и вызов без второго аргумента)
assert.equal(computeDefaultPriority([]), 110);
assert.equal(computeDefaultPriority([], {{ action: 'drop', isCatchAll: false }}), 10);
assert.equal(computeDefaultPriority([], {{ action: 'drop', isCatchAll: true }}), 10);
assert.equal(computeDefaultPriority([], {{ action: 'table', isCatchAll: false }}), 110);
assert.equal(computeDefaultPriority([], {{ action: 'direct', isCatchAll: false }}), 110);
assert.equal(computeDefaultPriority([], {{ action: 'table', isCatchAll: true }}), 1000);
assert.equal(computeDefaultPriority([], {{ action: 'direct', isCatchAll: true }}), 1000);

// 2. Типовой конфиг: RuNet (direct, 10) и S3 (table, 1000, catch-all)
const typical = [
  {{ action: 'direct', priority: 10, client_ids: [], ipset_ids: ['runet'] }},
  {{ action: 'table', priority: 1000, client_ids: [], ipset_ids: [] }},
];
assert.equal(computeDefaultPriority(typical, {{ action: 'drop', isCatchAll: false }}), 10);
assert.equal(
  computeDefaultPriority(
    [...typical, {{ action: 'drop', priority: 10, client_ids: ['c1'], ipset_ids: ['yt'] }}],
    {{ action: 'drop', isCatchAll: false }}
  ),
  20
);
assert.equal(
  computeDefaultPriority(
    [...typical, {{ action: 'drop', priority: 5, client_ids: ['c1'], ipset_ids: [] }}],
    {{ action: 'drop', isCatchAll: false }}
  ),
  15
);
assert.equal(computeDefaultPriority(typical, {{ action: 'table', isCatchAll: false }}), 110);
assert.equal(computeDefaultPriority(typical, {{ action: 'direct', isCatchAll: false }}), 110);
assert.equal(
  computeDefaultPriority(
    [...typical, {{ action: 'table', priority: 110, client_ids: ['c1'], ipset_ids: [] }}],
    {{ action: 'table', isCatchAll: false }}
  ),
  120
);
assert.equal(
  computeDefaultPriority(
    [...typical, {{ action: 'table', priority: 110, client_ids: ['c1'], ipset_ids: [] }}],
    {{ action: 'direct', isCatchAll: false }}
  ),
  120
);
assert.equal(computeDefaultPriority(typical, {{ action: 'table', isCatchAll: true }}), 1010);
assert.equal(computeDefaultPriority(typical, {{ action: 'direct', isCatchAll: true }}), 1010);

// 3. Приближение drop к границе 100
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 95 }}], {{ action: 'drop' }}),
  96
);
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 99 }}], {{ action: 'drop' }}),
  100
);
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 99.5 }}], {{ action: 'drop' }}),
  99.75
);
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 99.99 }}], {{ action: 'drop' }}),
  100
);
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 100 }}], {{ action: 'drop' }}),
  100
);

// 4. drop с ручным приоритетом > 100 игнорируется при расчёте в диапазоне 0..100
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 500 }}], {{ action: 'drop' }}),
  10
);
// Но в общем maxAll для catch-all он учитывается (если > 990)
assert.equal(
  computeDefaultPriority([{{ action: 'drop', priority: 1200 }}], {{ action: 'table', isCatchAll: true }}),
  1210
);

// 5. Точечный table/direct перед близким catch-all
const nearCatchAll115 = [
  {{ action: 'table', priority: 115, client_ids: [], ipset_ids: [] }},
];
assert.equal(computeDefaultPriority(nearCatchAll115, {{ action: 'table', isCatchAll: false }}), 110);
assert.equal(
  computeDefaultPriority(
    [...nearCatchAll115, {{ action: 'table', priority: 110, client_ids: ['c1'], ipset_ids: [] }}],
    {{ action: 'table', isCatchAll: false }}
  ),
  111
);
assert.equal(
  computeDefaultPriority(
    [...nearCatchAll115, {{ action: 'direct', priority: 114, client_ids: [], ipset_ids: ['s1'] }}],
    {{ action: 'direct', isCatchAll: false }}
  ),
  114.5
);
assert.equal(
  computeDefaultPriority(
    [...nearCatchAll115, {{ action: 'table', priority: 114.99, client_ids: ['c1'], ipset_ids: [] }}],
    {{ action: 'table', isCatchAll: false }}
  ),
  114.99
);
assert.equal(
  computeDefaultPriority(
    [{{ action: 'table', priority: 105, client_ids: [], ipset_ids: [] }}],
    {{ action: 'table', isCatchAll: false }}
  ),
  102.5
);
assert.equal(
  computeDefaultPriority(
    [{{ action: 'table', priority: 100.01, client_ids: [], ipset_ids: [] }}],
    {{ action: 'table', isCatchAll: false }}
  ),
  100.01
);

// 6. Некорректные / отрицательные / NaN приоритеты игнорируются
const broken = [
  {{ action: 'drop', priority: -5 }},
  {{ action: 'drop', priority: Number.NaN }},
  {{ action: 'drop', priority: null }},
  {{ action: 'drop', priority: '' }},
  {{ action: 'table', priority: 'abc', client_ids: [], ipset_ids: [] }},
  {{ action: 'table', priority: -10, client_ids: ['c1'], ipset_ids: [] }},
];
assert.equal(computeDefaultPriority(broken, {{ action: 'drop' }}), 10);
assert.equal(computeDefaultPriority(broken, {{ action: 'table', isCatchAll: false }}), 110);
assert.equal(computeDefaultPriority(broken, {{ action: 'table', isCatchAll: true }}), 1000);
"""
        res = subprocess.run(
            [node_bin, "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Ошибка unit-тестов route_priority.js:\n{res.stderr or res.stdout}",
        )

    def test_client_routes_analytics_ui_contract(self) -> None:
        charts_js = (WEBUI_DIR / "js" / "charts.js").read_text(encoding="utf-8")
        charts_exports = _extract_js_exports(charts_js)
        self.assertIn(
            "renderVolumeBarChart",
            charts_exports,
            "В webui/js/charts.js должен экспортироваться renderVolumeBarChart (обратная совместимость)",
        )
        self.assertIn(
            "renderStackedAreaChart",
            charts_exports,
            "В webui/js/charts.js должен экспортироваться renderStackedAreaChart",
        )

        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        self.assertIn(
            "getMetricsClientRoutes",
            api_js,
            "В webui/js/api.js должен быть метод getMetricsClientRoutes",
        )
        self.assertIn(
            "/api/metrics/client-routes",
            api_js,
            "В webui/js/api.js должен вызываться /api/metrics/client-routes",
        )

        dashboard_js = (WEBUI_DIR / "js" / "views" / "dashboard.js").read_text(encoding="utf-8")
        for marker in (
            "renderStackedAreaChart",
            "bucketVolumePoints",
            "getMetricsClientRoutes",
            "data-route-group-by",
            'data-multiselect="clients"',
            'data-multiselect="routes"',
            "group_by",
            "data-chart-client-routes",
            "data-routes-breakdown-scope",
            "data-routes-breakdown-title",
            "client_routes",
            "90д",
            "Скорость и объём трафика",
            "По маршрутам",
            "По клиентам",
            "Все клиенты",
            "Все маршруты",
        ):
            self.assertIn(
                marker,
                dashboard_js,
                f"В webui/js/views/dashboard.js отсутствует '{marker}'",
            )

        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for marker in (
            ".multi-select",
            ".multi-select-trigger",
            ".multi-select-dropdown",
            ".multi-select-header",
            ".multi-select-list",
            ".multi-select-option",
        ):
            self.assertIn(
                marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{marker}'",
            )

        clients_js = (WEBUI_DIR / "js" / "views" / "clients.js").read_text(encoding="utf-8")
        for marker in (
            "renderLineChart",
            "renderStackedAreaChart",
            "bucketVolumePoints",
            "getMetricsClientRoutes",
            "client_routes",
            "data-days",
            "90д",
            "data-client-routes-chart",
            "data-client-routes-table",
            "client.tx_mbps",
            "client.rx_mbps",
            "client.total_tx_bytes",
            "client.total_rx_bytes",
            "График скорости и объёма по маршрутам",
            "Трафик по маршрутам",
        ):
            self.assertIn(
                marker,
                clients_js,
                f"В webui/js/views/clients.js отсутствует '{marker}'",
            )

        routes_js = (WEBUI_DIR / "js" / "views" / "routes.js").read_text(encoding="utf-8")
        for marker in (
            "getMetricsRoutes",
            "renderTrafficCell",
            "Трафик (30д)",
        ):
            self.assertIn(
                marker,
                routes_js,
                f"В webui/js/views/routes.js отсутствует '{marker}'",
            )

    def test_tunnels_tree_and_3d_analytics_ui_contract(self) -> None:
        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        self.assertIn(
            "getMetricsTunnelsTree",
            api_js,
            "В webui/js/api.js должен быть метод getMetricsTunnelsTree",
        )
        self.assertIn(
            "/api/metrics/tunnels-tree",
            api_js,
            "В webui/js/api.js должен вызываться /api/metrics/tunnels-tree",
        )

        dashboard_js = (WEBUI_DIR / "js" / "views" / "dashboard.js").read_text(encoding="utf-8")
        for marker in (
            'data-multiselect="tunnel-clients"',
            'data-multiselect="tunnel-routes"',
            "data-tunnel-group-by",
            "data-tunnel-dir",
            "data-tree-toggle",
            "data-tunnels-period-badge",
            "data-tunnels-chart-hint",
            "getMetricsTunnelsTree",
            "tunnels_traffic",
            "tunnels-tree-table",
            "tree-row-parent",
            "tree-row-child",
            "tree-toggle-btn",
            "tree-chevron",
            "chart-filter-hint",
            "По таблицам",
            "По туннелям",
        ):
            self.assertIn(
                marker,
                dashboard_js,
                f"В webui/js/views/dashboard.js отсутствует '{marker}'",
            )

        tunnel_metrics_match = re.search(
            r"const\s+TUNNEL_METRICS\s*=\s*\[(?P<body>[\s\S]*?)\];",
            dashboard_js,
        )
        self.assertIsNotNone(
            tunnel_metrics_match,
            "В webui/js/views/dashboard.js должна быть определена константа TUNNEL_METRICS",
        )
        assert tunnel_metrics_match is not None
        self.assertRegex(
            tunnel_metrics_match.group("body"),
            r"""id\s*:\s*['"]volume['"]""",
            "В TUNNEL_METRICS в webui/js/views/dashboard.js должна быть вкладка volume",
        )

        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for marker in (
            ".tunnels-tree-table",
            ".tree-row-parent",
            ".tree-row-child",
            ".tree-toggle-btn",
            ".tree-chevron",
            ".chart-filter-hint",
        ):
            self.assertIn(
                marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{marker}'",
            )

    def test_dashboard_cpu_active_clients_and_layout(self) -> None:
        charts_js = (WEBUI_DIR / "js" / "charts.js").read_text(encoding="utf-8")
        sys_chart_idx = charts_js.find("export function renderSystemMetricsChart")
        self.assertNotEqual(
            sys_chart_idx,
            -1,
            "В webui/js/charts.js должна быть функция renderSystemMetricsChart",
        )
        sys_chart_body = charts_js[sys_chart_idx:]
        self.assertIn(
            "cpu_pct",
            sys_chart_body,
            "В renderSystemMetricsChart должна обрабатываться метрика cpu_pct",
        )
        self.assertRegex(
            sys_chart_body,
            r"""name\s*:\s*['"]CPU['"]""",
            "В renderSystemMetricsChart должна присутствовать серия 'CPU'",
        )

        dashboard_js = (WEBUI_DIR / "js" / "views" / "dashboard.js").read_text(encoding="utf-8")
        for marker in (
            "cpu_pct",
            "Ресурсы (%)",
            "Сеть",
            "Load Avg",
            "data-active-clients-section",
            "data-active-clients-badge",
            "data-active-clients-period-badge",
            "data-nav-clients",
            "Активные клиенты",
            "active-clients-wrap",
            "active-clients-table",
            "kpi-sub-lines",
        ):
            self.assertIn(
                marker,
                dashboard_js,
                f"В webui/js/views/dashboard.js отсутствует '{marker}'",
            )

        # Проверяем порядок секций в ensureLayout()
        idx_tunnels_table = dashboard_js.find('aria-label="Состояние upstream-туннелей"')
        idx_res_and_clients = dashboard_js.find('aria-label="Ресурсы сервера и активные клиенты"')
        idx_chart_system = dashboard_js.find("data-chart-system", idx_res_and_clients)
        idx_active_clients = dashboard_js.find("data-active-clients-section", idx_res_and_clients)
        idx_tunnels_chart = dashboard_js.find('aria-label="Скорость и качество туннелей"')
        idx_traffic_chart = dashboard_js.find('aria-label="Скорость и объём трафика"')

        self.assertNotEqual(idx_tunnels_table, -1)
        self.assertNotEqual(idx_res_and_clients, -1)
        self.assertNotEqual(idx_chart_system, -1)
        self.assertNotEqual(idx_active_clients, -1)
        self.assertNotEqual(idx_tunnels_chart, -1)
        self.assertNotEqual(idx_traffic_chart, -1)

        self.assertLess(
            idx_tunnels_table,
            idx_res_and_clients,
            "Таблица «Состояние upstream-туннелей» должна идти раньше ряда «Ресурсы сервера и активные клиенты»",
        )
        self.assertLess(
            idx_chart_system,
            idx_active_clients,
            "Внутри «Ресурсы сервера и активные клиенты» блок data-chart-system должен идти раньше data-active-clients-section",
        )
        self.assertLess(
            idx_active_clients,
            idx_tunnels_chart,
            "Секция «Скорость и качество туннелей» должна идти после «Ресурсы сервера и активные клиенты»",
        )
        self.assertLess(
            idx_tunnels_chart,
            idx_traffic_chart,
            "Секция «Скорость и качество туннелей» должна идти перед «Скорость и объём трафика»",
        )
        between_tunnels_and_traffic = dashboard_js[idx_tunnels_chart:idx_traffic_chart]
        self.assertEqual(
            between_tunnels_and_traffic.count("<section "),
            1,
            "График «Скорость и качество туннелей» должен располагаться непосредственно перед «Скорость и объём трафика»",
        )

        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for marker in (
            ".active-clients-wrap",
            ".active-clients-table",
            ".active-client-cell",
            ".active-client-name",
            ".active-client-ip",
            ".active-client-speed",
            ".active-client-traffic",
            ".kpi-sub-lines",
            ".kpi-sub-line",
        ):
            self.assertIn(
                marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{marker}'",
            )

    def test_dashboard_hourly_summary_windows_and_default_1h_contract(self) -> None:
        dashboard_js = (WEBUI_DIR / "js" / "views" / "dashboard.js").read_text(encoding="utf-8")
        dashboard_clean = _strip_js_comments(dashboard_js)

        # 1. Начальное окно state.hours равно 1 (1ч по умолчанию)
        state_match = re.search(
            r"const\s+state\s*=\s*\{(?P<body>[\s\S]*?)\};",
            dashboard_clean,
        )
        self.assertIsNotNone(
            state_match,
            "В webui/js/views/dashboard.js должно быть объявлено начальное состояние const state = { ... }",
        )
        assert state_match is not None
        self.assertRegex(
            state_match.group("body"),
            r"\bhours\s*:\s*1\b",
            "Начальное состояние Дашборда в webui/js/views/dashboard.js должно иметь hours: 1 (дефолт 1ч)",
        )

        # 2. Вспомогательная buildSummaryPeriodQuery передаёт hours при <= 48 и используется в сводных запросах
        helper_match = re.search(
            r"function\s+buildSummaryPeriodQuery\s*\([^)]*\)\s*\{(?P<body>[\s\S]*?)\n\}",
            dashboard_clean,
        )
        self.assertIsNotNone(
            helper_match,
            "В webui/js/views/dashboard.js должна быть определена функция buildSummaryPeriodQuery",
        )
        assert helper_match is not None
        self.assertRegex(
            helper_match.group("body"),
            r"requestedHours\s*<=\s*48[\s\S]*?\{\s*hours\s*:\s*requestedHours\s*\}[\s\S]*?\{\s*days\s*:\s*activeDays\s*\}",
            "buildSummaryPeriodQuery должна передавать { hours: requestedHours } при <= 48 и { days: activeDays } для более длинных окон",
        )
        self.assertRegex(
            dashboard_clean,
            r"summaryParams\s*:\s*\{[\s\S]*?\.\.\.buildSummaryPeriodQuery\(\s*requestedHours\s*,\s*activeDays\s*\)",
            "summaryParams для /api/metrics/client-routes должен использовать buildSummaryPeriodQuery",
        )
        self.assertRegex(
            dashboard_clean,
            r"treeParams\s*:\s*\{[\s\S]*?\.\.\.buildSummaryPeriodQuery\(\s*requestedHours\s*,\s*activeDays\s*\)",
            "treeParams для /api/metrics/tunnels-tree должен использовать buildSummaryPeriodQuery",
        )
        self.assertRegex(
            dashboard_clean,
            r"api\s*\.\s*listClients\(\s*buildSummaryPeriodQuery\(\s*requestedHours\s*,\s*activeDays\s*\)\s*\)",
            "api.listClients на Дашборде должен использовать buildSummaryPeriodQuery",
        )

        # 3. Бейдж периода для графика ресурсов входного сервера и отображение лимита 10д (макс.)
        self.assertRegex(
            dashboard_clean,
            r"const\s+DETAIL_RETENTION_HOURS\s*=\s*240\s*;",
            "В webui/js/views/dashboard.js должна быть константа DETAIL_RETENTION_HOURS = 240",
        )
        self.assertIn(
            "data-system-period-badge",
            dashboard_js,
            "В webui/js/views/dashboard.js должен быть бейдж data-system-period-badge",
        )
        sys_chart_match = re.search(
            r"function\s+renderSystemChart\s*\(\s*\)\s*\{(?P<body>[\s\S]*?)\n  \}",
            dashboard_clean,
        )
        self.assertIsNotNone(
            sys_chart_match,
            "В webui/js/views/dashboard.js должна быть функция renderSystemChart()",
        )
        assert sys_chart_match is not None
        sys_body = sys_chart_match.group("body")
        self.assertIn("data-system-period-badge", sys_body)
        self.assertIn("DETAIL_RETENTION_HOURS", sys_body)
        self.assertRegex(
            sys_body,
            r"За\s+\$\{maxDays\}д\s+\(макс\.\)|За\s+10д\s+\(макс\.\)",
            "renderSystemChart должна отображать бейдж лимита «За 10д (макс.)» при превышении DETAIL_RETENTION_HOURS",
        )

        # 4. Динамические подписи периода используют rangeCfg.label, а не жёсткий тернарник activeDays === 1 ? 'За 24ч'
        self.assertNotIn(
            "activeDays === 1 ? 'За 24ч'",
            dashboard_js,
            "В dashboard.js не должно оставаться жёсткой подписи activeDays === 1 ? 'За 24ч'",
        )
        self.assertNotIn(
            'activeDays === 1 ? "За 24ч"',
            dashboard_js,
            'В dashboard.js не должно оставаться жёсткой подписи activeDays === 1 ? "За 24ч"',
        )
        for fn_name in (
            "renderTunnelsSection",
            "renderActiveClientsSection",
            "renderRoutesBreakdown",
        ):
            with self.subTest(function=fn_name):
                fn_match = re.search(
                    rf"function\s+{fn_name}\s*\(\s*\)\s*\{{(?P<body>[\s\S]*?)\n  \}}",
                    dashboard_clean,
                )
                self.assertIsNotNone(
                    fn_match,
                    f"В webui/js/views/dashboard.js не найдена функция {fn_name}()",
                )
                assert fn_match is not None
                fn_body = fn_match.group("body")
                self.assertIn(
                    "getTimeRangeConfig(state.hours)",
                    fn_body,
                    f"Функция {fn_name}() должна получать конфигурацию окна через getTimeRangeConfig(state.hours)",
                )
                self.assertIn(
                    "rangeCfg.label",
                    fn_body,
                    f"Функция {fn_name}() должна использовать rangeCfg.label для подписи периода",
                )

        # 5. В модалке клиента (clients.js) getMetricsClientRoutes передаёт hours: modalHours при modalHours <= 48
        clients_js = _strip_js_comments(
            (WEBUI_DIR / "js" / "views" / "clients.js").read_text(encoding="utf-8")
        )
        self.assertRegex(
            clients_js,
            r"api\s*\.\s*getMetricsClientRoutes\(\s*\{[\s\S]*?modalHours\s*<=\s*48[\s\S]*?\{\s*hours\s*:\s*modalHours\s*\}[\s\S]*?\{\s*days\s*:\s*modalDays\s*\}[\s\S]*?\}\s*\)",
            "В webui/js/views/clients.js вызов api.getMetricsClientRoutes должен передавать { hours: modalHours } при modalHours <= 48",
        )

    def test_stacked_area_chart_render_with_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node не найден в PATH")

        probe = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("node недоступен для запуска в текущем окружении")

        module_url = (WEBUI_DIR / "js" / "charts.js").resolve().as_uri()
        js_script = f"""
import assert from 'node:assert/strict';

class MockClassList {{
  constructor(el) {{
    this.el = el;
    this._set = new Set();
  }}
  _syncFromClassName(str) {{
    this._set = new Set(String(str || '').split(/\\s+/).filter(Boolean));
  }}
  add(...names) {{
    for (const n of names) this._set.add(n);
    this.el._className = Array.from(this._set).join(' ');
  }}
  remove(...names) {{
    for (const n of names) this._set.delete(n);
    this.el._className = Array.from(this._set).join(' ');
  }}
  contains(name) {{
    return this._set.has(name);
  }}
}}

class MockElement {{
  constructor(tagName) {{
    this.tagName = String(tagName || 'div').toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = new Map();
    this.style = {{}};
    this.listeners = new Map();
    this._innerHTML = '';
    this._className = '';
    this.classList = new MockClassList(this);
    this.clientWidth = 640;
    this.offsetWidth = 180;
    this.offsetHeight = 80;
  }}
  get className() {{ return this._className; }}
  set className(val) {{
    this._className = String(val || '');
    this.classList._syncFromClassName(this._className);
    this.attrs.set('class', this._className);
  }}
  get id() {{ return this.attrs.get('id') || ''; }}
  set id(val) {{ this.attrs.set('id', String(val || '')); }}
  get innerHTML() {{ return this._innerHTML; }}
  set innerHTML(html) {{
    this._innerHTML = String(html ?? '');
    this.children = [];
    if (this._innerHTML) {{
      parseHtmlInto(this, this._innerHTML);
    }}
  }}
  setAttribute(k, v) {{
    const key = String(k);
    const val = String(v);
    this.attrs.set(key, val);
    if (key === 'class') {{
      this._className = val;
      this.classList._syncFromClassName(val);
    }}
    if (key === 'style') {{
      for (const decl of val.split(';')) {{
        const [prop, pval] = decl.split(':');
        if (prop && pval !== undefined) {{
          this.style[prop.trim()] = pval.trim();
        }}
      }}
    }}
  }}
  getAttribute(k) {{
    return this.attrs.has(String(k)) ? this.attrs.get(String(k)) : null;
  }}
  appendChild(child) {{
    child.parentNode = this;
    this.children.push(child);
    return child;
  }}
  prepend(child) {{
    child.parentNode = this;
    this.children.unshift(child);
    return child;
  }}
  addEventListener(type, fn) {{
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }}
  dispatch(type, ev = {{}}) {{
    const list = this.listeners.get(type) || [];
    for (const fn of list) fn(ev);
  }}
  matches(selector) {{
    if (selector.startsWith('.')) {{
      return this.classList.contains(selector.slice(1));
    }}
    return this.tagName === selector.toUpperCase();
  }}
  closest(selector) {{
    let cur = this;
    while (cur) {{
      if (cur.matches(selector)) return cur;
      cur = cur.parentNode;
    }}
    return null;
  }}
  querySelectorAll(selector) {{
    const out = [];
    const walk = (node) => {{
      for (const ch of node.children) {{
        if (ch.matches(selector)) out.push(ch);
        walk(ch);
      }}
    }};
    walk(this);
    return out;
  }}
  querySelector(selector) {{
    return this.querySelectorAll(selector)[0] || null;
  }}
  getBoundingClientRect() {{
    return {{ left: 0, top: 0, width: 640, height: 230 }};
  }}
}}

function parseHtmlInto(parent, html) {{
  const tokenRe = /<(\\/?)([a-zA-Z0-9-]+)([^>]*?)(\\/?)>/g;
  const stack = [parent];
  let m;
  while ((m = tokenRe.exec(html)) !== null) {{
    const isClose = m[1] === '/';
    const tag = m[2];
    const attrStr = m[3] || '';
    const selfClose = m[4] === '/';
    if (isClose) {{
      if (stack.length > 1) stack.pop();
      continue;
    }}
    const el = new MockElement(tag);
    const attrRe = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
    let am;
    while ((am = attrRe.exec(attrStr)) !== null) {{
      el.setAttribute(am[1], am[2]);
    }}
    stack[stack.length - 1].appendChild(el);
    if (!selfClose && !['line', 'circle', 'rect', 'path'].includes(tag.toLowerCase())) {{
      stack.push(el);
    }}
  }}
}}

const headEl = new MockElement('head');
globalThis.document = {{
  head: headEl,
  createElement: (tag) => new MockElement(tag),
  getElementById: (id) => headEl.children.find((c) => c.id === id) || null,
}};

const {{ renderStackedAreaChart, renderVolumeBarChart }} = await import({json.dumps(module_url)});
assert.equal(typeof renderStackedAreaChart, 'function');
assert.equal(typeof renderVolumeBarChart, 'function');

// 1. Multi-series stacked render
const container = new MockElement('div');
const handle = renderStackedAreaChart(container, {{
  height: 240,
  series: [
    {{
      name: 'Route A',
      color: '#38BDF8',
      points: [
        {{ ts: 1700000000, value: 1024 * 1024, detail: '↓ 768 КБ / ↑ 256 КБ' }},
        {{ ts: 1700003600, value: 2 * 1024 * 1024, detail: '↓ 1.50 МБ / ↑ 512 КБ' }},
        {{ ts: 1700007200, value: 512 * 1024, detail: '↓ 400 КБ / ↑ 112 КБ' }},
      ],
    }},
    {{
      name: 'Route B',
      color: '#10B981',
      points: [
        {{ ts: 1700000000, value: 2 * 1024 * 1024, detail: '↓ 1.50 МБ / ↑ 512 КБ' }},
        {{ ts: 1700007200, value: 1024 * 1024, detail: '↓ 800 КБ / ↑ 224 КБ' }},
      ],
    }},
  ],
}});
assert.ok(handle && typeof handle.destroy === 'function' && typeof handle.redraw === 'function');
const stage = container.querySelector('.chart-stage');
assert.equal(stage.querySelectorAll('.chart-area-layer').length, 2);
assert.equal(stage.querySelectorAll('.chart-area-line').length, 2);
assert.equal(stage.querySelectorAll('.chart-hover-dot').length, 2);
assert.equal(container.querySelectorAll('.chart-legend-item').length, 2);

// Hover on first bucket (x near padLeft)
const hitArea = stage.querySelector('.chart-hit-area');
hitArea.dispatch('pointermove', {{ clientX: 70, clientY: 100 }});
const crosshair = stage.querySelector('.chart-crosshair');
const tooltip = stage.querySelector('.chart-tooltip');
assert.equal(crosshair.style.display, '');
assert.equal(tooltip.style.display, 'block');
assert.ok(tooltip.innerHTML.includes('Всего'));
assert.ok(tooltip.innerHTML.includes('3.00 МБ'));
assert.ok(tooltip.innerHTML.includes('↓ 1.50 МБ / ↑ 512 КБ'));
// Top visual layer (Route B) must appear before bottom layer (Route A) in tooltip
assert.ok(tooltip.innerHTML.indexOf('Route B') < tooltip.innerHTML.indexOf('Route A'));

// Hover dots visible and stacked: Route B top Y < Route A top Y (higher on screen)
const dots = stage.querySelectorAll('.chart-hover-dot');
const dotA = dots.find((d) => d.getAttribute('data-series-idx') === '0');
const dotB = dots.find((d) => d.getAttribute('data-series-idx') === '1');
assert.equal(dotA.style.display, '');
assert.equal(dotB.style.display, '');
assert.ok(Number(dotB.getAttribute('cy')) < Number(dotA.getAttribute('cy')));

// Leave hides crosshair, tooltip and dots
hitArea.dispatch('mouseleave');
assert.equal(crosshair.style.display, 'none');
assert.equal(tooltip.style.display, 'none');
assert.equal(dotA.style.display, 'none');

// 2. Legend click hiding series
const legend = container.querySelector('.chart-legend');
const legendButtons = container.querySelectorAll('.chart-legend-item');
legend.dispatch('click', {{ target: legendButtons[0] }});
assert.equal(legendButtons[0].classList.contains('is-hidden'), true);
assert.equal(stage.querySelectorAll('.chart-area-layer').length, 1);

// Hide remaining series -> all-hidden empty state
legend.dispatch('click', {{ target: legendButtons[1] }});
assert.ok(stage.innerHTML.includes('Все серии скрыты'));

// Show again
legend.dispatch('click', {{ target: legendButtons[0] }});
assert.equal(stage.querySelectorAll('.chart-area-layer').length, 1);

handle.destroy();
assert.equal(container._mynetChartCleanup, null);

// 3. Single-bucket (1 point) render
const singleContainer = new MockElement('div');
const singleHandle = renderStackedAreaChart(singleContainer, {{
  series: [
    {{ name: 'Only A', points: [{{ ts: 1700000000, value: 4096, detail: '↓ 3.00 КБ / ↑ 1.00 КБ' }}] }},
    {{ name: 'Only B', points: [{{ ts: 1700000000, value: 2048, detail: '↓ 1.50 КБ / ↑ 512 Б' }}] }},
  ],
}});
assert.ok(singleHandle);
const singleStage = singleContainer.querySelector('.chart-stage');
assert.equal(singleStage.querySelectorAll('.chart-area-layer').length, 2);
assert.equal(singleStage.querySelectorAll('.chart-area-line').length, 2);
assert.ok(singleStage.innerHTML.includes('chart-single-dots'));
singleStage.querySelector('.chart-hit-area').dispatch('pointermove', {{ clientX: 320, clientY: 110 }});
assert.ok(singleStage.querySelector('.chart-tooltip').innerHTML.includes('6.00 КБ'));
singleHandle.destroy();
"""
        res = subprocess.run(
            [node_bin, "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Ошибка smoke-теста renderStackedAreaChart:\n{res.stderr or res.stdout}",
        )

    def test_traffic_log_ui_contract(self) -> None:
        index_html = (WEBUI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            'data-nav="traffic-log"',
            index_html,
            'В webui/index.html должна быть кнопка навигации data-nav="traffic-log"',
        )
        self.assertIn(
            "Журнал трафика",
            index_html,
            'В webui/index.html должна присутствовать подпись «Журнал трафика»',
        )
        self.assertRegex(
            index_html,
            r'<button\b[^>]*data-nav="traffic-log"[^>]*>[\s\S]*?Журнал трафика[\s\S]*?</button>',
            'Кнопка data-nav="traffic-log" в webui/index.html должна содержать текст «Журнал трафика»',
        )

        main_js = _strip_js_comments(
            (WEBUI_DIR / "js" / "main.js").read_text(encoding="utf-8")
        )
        self.assertRegex(
            main_js,
            r"""import\s*\{[^}]*\bmountTrafficLog\b[^}]*\}\s*from\s*['"]\./views/traffic_log\.js['"]""",
            "webui/js/main.js должен импортировать mountTrafficLog из ./views/traffic_log.js",
        )
        self.assertRegex(
            main_js,
            r"""['"]traffic-log['"]\s*:\s*\{[^}]*\bmount\s*:\s*mountTrafficLog\b""",
            "webui/js/main.js должен регистрировать 'traffic-log' -> mountTrafficLog",
        )

        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        for method_name in (
            "getTrafficLogSettings",
            "updateTrafficLogSettings",
            "getTrafficLog",
            "getTrafficLogExportUrl",
            "clearTrafficLog",
        ):
            self.assertIn(
                method_name,
                api_js,
                f"В webui/js/api.js отсутствует метод {method_name}",
            )
        for endpoint in (
            "/api/traffic-log/settings",
            "/api/traffic-log",
            "/api/traffic-log/export.csv",
            "/api/traffic-log/clear",
        ):
            self.assertIn(
                endpoint,
                api_js,
                f"В webui/js/api.js отсутствует эндпоинт {endpoint}",
            )
        api_js_clean = _strip_js_comments(api_js)
        self.assertRegex(
            api_js_clean,
            r"function\s+buildQueryString\s*\([^)]*\)\s*\{[\s\S]*?Array\.isArray\([\s\S]*?params\.append\(",
            "buildQueryString в webui/js/api.js должен поддерживать массивы (повторяющиеся query-параметры)",
        )

        traffic_log_js = (WEBUI_DIR / "js" / "views" / "traffic_log.js").read_text(
            encoding="utf-8"
        )
        traffic_log_clean = _strip_js_comments(traffic_log_js)
        tlog_exports = _extract_js_exports(traffic_log_js)
        self.assertIn(
            "mountTrafficLog",
            tlog_exports,
            "webui/js/views/traffic_log.js должен экспортировать mountTrafficLog",
        )
        for column_label in (
            "Дата",
            "Клиент",
            "Сайт",
            "Количество обращений",
            "Объём трафика",
            "Маршрут",
            "Таблица",
            "Тоннель",
        ):
            self.assertIn(
                column_label,
                traffic_log_js,
                f"В webui/js/views/traffic_log.js отсутствует заголовок колонки '{column_label}'",
            )
        for marker in (
            "data-filter-hide-ip",
            "Скрывать соединения без домена",
            'data-action="export-csv"',
            "Экспорт CSV",
            "getTrafficLogExportUrl",
            "getTrafficLogSettings",
            "getTrafficLog",
            "data-period",
            "data-granularity",
            "data-filter-site",
            "data-filter-client",
            "data-filter-direction",
            "data-filter-table",
            "data-filter-interface",
            "multi-select",
            "traffic-log-multi-select",
            "multi-select-trigger",
            "traffic-log-multi-trigger",
            "multi-select-dropdown",
            "data-multiselect",
            "data-multiselect-trigger",
            "data-multiselect-dropdown",
            "data-multiselect-checkbox",
            "data-multiselect-reset",
            "data-multiselect-search",
            'aria-multiselectable="true"',
            'aria-haspopup="listbox"',
            'role="listbox"',
            "__other__",
            "__none__",
            "__direct__",
            "__drop__",
            "Все клиенты",
            "Все маршруты",
            "Все таблицы",
            "Все туннели",
            "page-prev",
            "page-next",
        ):
            self.assertIn(
                marker,
                traffic_log_js,
                f"В webui/js/views/traffic_log.js отсутствует '{marker}'",
            )

        # Проверяем, что все 4 фильтра (Клиент, Маршрут, Таблица, Тоннель) оформлены как мультиселекты
        kinds_match = re.search(
            r"const\s+MULTISELECT_KINDS\s*=\s*\[(?P<body>[^\]]+)\]",
            traffic_log_clean,
        )
        self.assertIsNotNone(
            kinds_match,
            "В webui/js/views/traffic_log.js должна быть объявлена константа MULTISELECT_KINDS",
        )
        assert kinds_match is not None
        for kind in ("client", "direction", "table", "interface"):
            self.assertRegex(
                kinds_match.group("body"),
                rf"""['"]{kind}['"]""",
                f"В MULTISELECT_KINDS отсутствует тип мультиселекта '{kind}'",
            )
        self.assertRegex(
            traffic_log_clean,
            r"MULTISELECT_KINDS\.map\([^;\n]*renderMultiSelectField\b",
            "Все 4 мультиселекта из MULTISELECT_KINDS должны рендериться через renderMultiSelectField",
        )

        # Проверяем закрытие выпадающего списка по клику вне элемента и по клавише Escape
        self.assertRegex(
            traffic_log_clean,
            r"document\.addEventListener\(\s*['\"]click['\"]\s*,\s*(?P<handler>[A-Za-z_$][\w$]*)\s*\)",
            "В webui/js/views/traffic_log.js должен регистрироваться document.addEventListener('click', ...) для закрытия мультиселекта по клику вне",
        )
        self.assertRegex(
            traffic_log_clean,
            r"document\.addEventListener\(\s*['\"]keydown['\"]\s*,\s*(?P<handler>[A-Za-z_$][\w$]*)\s*\)",
            "В webui/js/views/traffic_log.js должен регистрироваться document.addEventListener('keydown', ...) для закрытия мультиселекта по Escape",
        )
        self.assertRegex(
            traffic_log_clean,
            r"""event\.key\s*[!=]==?\s*['"]Escape['"]""",
            "В webui/js/views/traffic_log.js должна обрабатываться клавиша Escape для закрытия открытого мультиселекта",
        )
        self.assertRegex(
            traffic_log_clean,
            r"closest\(\s*['\"]\[data-multiselect\]['\"]\s*\)",
            "Обработчик клика вне должен проверять принадлежность клика к [data-multiselect]",
        )

        # Проверяем снятие document/root-слушателей в unmount()
        unmount_match = re.search(
            r"\bunmount\s*\(\s*\)\s*\{(?P<body>[^}]*)\}",
            traffic_log_clean,
        )
        self.assertIsNotNone(
            unmount_match,
            "В webui/js/views/traffic_log.js должен быть метод unmount()",
        )
        assert unmount_match is not None
        unmount_body = unmount_match.group("body")
        self.assertRegex(
            unmount_body,
            r"document\.removeEventListener\(\s*['\"]click['\"]\s*,",
            "unmount() в traffic_log.js должен снимать document click listener",
        )
        self.assertRegex(
            unmount_body,
            r"document\.removeEventListener\(\s*['\"]keydown['\"]\s*,",
            "unmount() в traffic_log.js должен снимать document keydown listener",
        )
        self.assertRegex(
            unmount_body,
            r"rootEl\.removeEventListener\(\s*['\"]input['\"]\s*,",
            "unmount() в traffic_log.js должен снимать rootEl input listener поиска в мультиселекте",
        )

        diagnostics_js = (WEBUI_DIR / "js" / "views" / "diagnostics.js").read_text(
            encoding="utf-8"
        )
        for marker in (
            "Журнал трафика",
            "diag-tlog-form",
            "tlog-enabled",
            'name="enabled"',
            "tlog-sni-enabled",
            'name="sni_enabled"',
            "getTrafficLogSettings",
            "updateTrafficLogSettings",
            "clearTrafficLog",
            'data-action="clear-traffic-log"',
            "Очистить историю",
            'data-action="open-traffic-log"',
        ):
            self.assertIn(
                marker,
                diagnostics_js,
                f"В webui/js/views/diagnostics.js отсутствует '{marker}'",
            )

        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for marker in (
            ".multi-select",
            ".traffic-log-filters",
            ".traffic-log-multi-select",
            ".traffic-log-multi-trigger",
            ".traffic-log-multi-trigger.is-filtered",
            ".traffic-log-multi-select .multi-select-dropdown",
            ".traffic-log-summary",
            ".traffic-log-table",
            ".traffic-log-checkbox",
            ".traffic-log-pagination",
            ".badge-ip",
            ".th-sort-btn",
        ):
            self.assertIn(
                marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{marker}'",
            )

    def test_server_network_metrics_ui_contract(self) -> None:
        # 1. API-клиент: getSystemNetwork и updateSystemNetwork
        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        api_js_clean = _strip_js_comments(api_js)
        self.assertIn(
            "getSystemNetwork",
            api_js,
            "В webui/js/api.js должен быть метод getSystemNetwork",
        )
        self.assertIn(
            "updateSystemNetwork",
            api_js,
            "В webui/js/api.js должен быть метод updateSystemNetwork",
        )
        self.assertIn(
            "/api/system/network",
            api_js,
            "В webui/js/api.js должен вызываться эндпоинт /api/system/network",
        )
        self.assertRegex(
            api_js_clean,
            r"""getSystemNetwork\s*:\s*\(\s*\)\s*=>\s*apiRequest\(\s*['"]GET['"]\s*,\s*['"]/api/system/network['"]\s*\)""",
            "getSystemNetwork в webui/js/api.js должен выполнять GET /api/system/network",
        )
        self.assertRegex(
            api_js_clean,
            r"""updateSystemNetwork\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PUT['"]\s*,\s*['"]/api/system/network['"]""",
            "updateSystemNetwork в webui/js/api.js должен выполнять PUT /api/system/network",
        )

        # 2. Графики: referenceLine в renderLineChart и 3 режима renderSystemMetricsChart
        charts_js = (WEBUI_DIR / "js" / "charts.js").read_text(encoding="utf-8")
        line_chart_idx = charts_js.find("export function renderLineChart")
        vol_chart_idx = charts_js.find("export function renderVolumeBarChart")
        sys_chart_idx = charts_js.find("export function renderSystemMetricsChart")
        self.assertNotEqual(line_chart_idx, -1)
        self.assertNotEqual(vol_chart_idx, -1)
        self.assertNotEqual(sys_chart_idx, -1)

        line_chart_body = charts_js[line_chart_idx:vol_chart_idx]
        for marker in (
            "options.referenceLine",
            "includeInScale",
            "chart-reference-line",
            "stroke-dasharray",
        ):
            self.assertIn(
                marker,
                line_chart_body,
                f"В renderLineChart (webui/js/charts.js) отсутствует поддержка '{marker}'",
            )

        sys_chart_body = charts_js[sys_chart_idx:]
        for marker in (
            "'resources'",
            "'network'",
            "'load'",
            "netCapacityMbps",
            "net_rx_mbps",
            "net_tx_mbps",
            "referenceLine",
            "0.35",
        ):
            self.assertIn(
                marker,
                sys_chart_body,
                f"В renderSystemMetricsChart (webui/js/charts.js) отсутствует '{marker}'",
            )
        self.assertRegex(
            sys_chart_body,
            r"""name\s*:\s*['"]Сеть['"]""",
            "В renderSystemMetricsChart должна присутствовать серия 'Сеть' в режиме 'resources'",
        )
        self.assertRegex(
            sys_chart_body,
            r"""name\s*:\s*['"]↓ Входящий \(RX\)['"]""",
            "В renderSystemMetricsChart должна присутствовать серия '↓ Входящий (RX)' в режиме 'network'",
        )
        self.assertRegex(
            sys_chart_body,
            r"""name\s*:\s*['"]↑ Исходящий \(TX\)['"]""",
            "В renderSystemMetricsChart должна присутствовать серия '↑ Исходящий (TX)' в режиме 'network'",
        )

        # 3. Дашборд: SYSTEM_MODES (3 вкладки), сводка сети, модалка канала и KPI «Входной сервер»
        dashboard_js = (WEBUI_DIR / "js" / "views" / "dashboard.js").read_text(encoding="utf-8")
        dashboard_clean = _strip_js_comments(dashboard_js)

        sys_modes_match = re.search(
            r"const\s+SYSTEM_MODES\s*=\s*\[(?P<body>[\s\S]*?)\];",
            dashboard_clean,
        )
        self.assertIsNotNone(
            sys_modes_match,
            "В webui/js/views/dashboard.js должна быть определена константа SYSTEM_MODES",
        )
        assert sys_modes_match is not None
        sys_modes_body = sys_modes_match.group("body")
        for mode_id, mode_label in (
            ("resources", "Ресурсы (%)"),
            ("network", "Сеть"),
            ("load", "Load Avg"),
        ):
            self.assertRegex(
                sys_modes_body,
                rf"""id\s*:\s*['"]{re.escape(mode_id)}['"]""",
                f"В SYSTEM_MODES отсутствует режим '{mode_id}'",
            )
            self.assertRegex(
                sys_modes_body,
                rf"""label\s*:\s*['"]{re.escape(mode_label)}['"]""",
                f"В SYSTEM_MODES отсутствует подпись '{mode_label}'",
            )

        for marker in (
            "data-system-network-summary",
            "data-edit-server-net-capacity",
            "network_capacity_mbps",
            "openNetworkCapacityModal",
        ):
            self.assertIn(
                marker,
                dashboard_js,
                f"В webui/js/views/dashboard.js отсутствует '{marker}'",
            )

        modal_match = re.search(
            r"function\s+openNetworkCapacityModal\s*\([^)]*\)\s*\{(?P<body>[\s\S]*?)\n  \}",
            dashboard_clean,
        )
        self.assertIsNotNone(
            modal_match,
            "В webui/js/views/dashboard.js должна быть функция openNetworkCapacityModal()",
        )
        assert modal_match is not None
        modal_body = modal_match.group("body")
        self.assertRegex(
            modal_body,
            r"api\s*\.\s*updateSystemNetwork\s*\(",
            "Модальное окно настройки канала должно вызывать api.updateSystemNetwork",
        )
        self.assertRegex(
            modal_body,
            r"api\s*\.\s*getSystemNetwork\s*\(",
            "Модальное окно настройки канала должно вызывать api.getSystemNetwork",
        )

        kpi_match = re.search(
            r"function\s+renderKpiCardsHtml\s*\([^)]*\)\s*\{(?P<body>[\s\S]*?)\n\}",
            dashboard_clean,
        )
        self.assertIsNotNone(
            kpi_match,
            "В webui/js/views/dashboard.js должна быть функция renderKpiCardsHtml()",
        )
        assert kpi_match is not None
        kpi_body = kpi_match.group("body")
        for marker in (
            "Входной сервер",
            "Сеть:",
            "net_used_pct",
            "net_rx_mbps",
            "net_tx_mbps",
            "net_capacity_mbps",
        ):
            self.assertIn(
                marker,
                kpi_body,
                f"В renderKpiCardsHtml (webui/js/views/dashboard.js) отсутствует '{marker}'",
            )

        # 4. Диагностика и настройки: ENV SERVER_NETWORK_CAPACITY_MBPS и блок «Сетевой канал входного сервера»
        diagnostics_js = (WEBUI_DIR / "js" / "views" / "diagnostics.js").read_text(encoding="utf-8")
        diagnostics_clean = _strip_js_comments(diagnostics_js)

        env_desc_match = re.search(
            r"const\s+ENV_DESCRIPTIONS\s*=\s*\[(?P<body>[\s\S]*?)\n\];",
            diagnostics_clean,
        )
        self.assertIsNotNone(
            env_desc_match,
            "В webui/js/views/diagnostics.js должна быть константа ENV_DESCRIPTIONS",
        )
        assert env_desc_match is not None
        self.assertIn(
            "SERVER_NETWORK_CAPACITY_MBPS",
            env_desc_match.group("body"),
            "В ENV_DESCRIPTIONS (webui/js/views/diagnostics.js) должна присутствовать SERVER_NETWORK_CAPACITY_MBPS",
        )

        for marker in (
            "Сетевой канал входного сервера",
            "diag-server-network-form",
            "SERVER_NET_CAPACITY_PRESETS",
            "net-preset-btn",
            "data-net-preset",
            "reset-server-net",
            "api.getSystemNetwork",
            "api.updateSystemNetwork",
            "network_capacity_mbps",
        ):
            self.assertIn(
                marker,
                diagnostics_js,
                f"В webui/js/views/diagnostics.js отсутствует '{marker}'",
            )

        # 5. Стили CSS: .server-net-summary и .net-preset-btn
        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for marker in (
            ".server-net-summary",
            ".server-net-stat",
            ".server-net-cap-btn",
            ".net-preset-group",
            ".net-preset-btn",
        ):
            self.assertIn(
                marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{marker}'",
            )

    def test_server_network_chart_render_with_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node не найден в PATH")

        probe = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("node недоступен для запуска в текущем окружении")

        module_url = (WEBUI_DIR / "js" / "charts.js").resolve().as_uri()
        js_script = f"""
import assert from 'node:assert/strict';

class MockClassList {{
  constructor(el) {{
    this.el = el;
    this._set = new Set();
  }}
  _syncFromClassName(str) {{
    this._set = new Set(String(str || '').split(/\\s+/).filter(Boolean));
  }}
  add(...names) {{
    for (const n of names) this._set.add(n);
    this.el._className = Array.from(this._set).join(' ');
  }}
  remove(...names) {{
    for (const n of names) this._set.delete(n);
    this.el._className = Array.from(this._set).join(' ');
  }}
  contains(name) {{
    return this._set.has(name);
  }}
}}

class MockElement {{
  constructor(tagName) {{
    this.tagName = String(tagName || 'div').toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = new Map();
    this.style = {{}};
    this.listeners = new Map();
    this._innerHTML = '';
    this._className = '';
    this.classList = new MockClassList(this);
    this.clientWidth = 640;
    this.offsetWidth = 180;
    this.offsetHeight = 80;
  }}
  get className() {{ return this._className; }}
  set className(val) {{
    this._className = String(val || '');
    this.classList._syncFromClassName(this._className);
    this.attrs.set('class', this._className);
  }}
  get id() {{ return this.attrs.get('id') || ''; }}
  set id(val) {{ this.attrs.set('id', String(val || '')); }}
  get innerHTML() {{ return this._innerHTML; }}
  set innerHTML(html) {{
    this._innerHTML = String(html ?? '');
    this.children = [];
    if (this._innerHTML) {{
      parseHtmlInto(this, this._innerHTML);
    }}
  }}
  setAttribute(k, v) {{
    const key = String(k);
    const val = String(v);
    this.attrs.set(key, val);
    if (key === 'class') {{
      this._className = val;
      this.classList._syncFromClassName(val);
    }}
  }}
  getAttribute(k) {{
    return this.attrs.has(String(k)) ? this.attrs.get(String(k)) : null;
  }}
  appendChild(child) {{
    child.parentNode = this;
    this.children.push(child);
    return child;
  }}
  prepend(child) {{
    child.parentNode = this;
    this.children.unshift(child);
    return child;
  }}
  addEventListener(type, fn) {{
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }}
  matches(selector) {{
    if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
    return this.tagName === selector.toUpperCase();
  }}
  querySelectorAll(selector) {{
    const out = [];
    const walk = (node) => {{
      for (const ch of node.children) {{
        if (ch.matches(selector)) out.push(ch);
        walk(ch);
      }}
    }};
    walk(this);
    return out;
  }}
  querySelector(selector) {{
    return this.querySelectorAll(selector)[0] || null;
  }}
  getBoundingClientRect() {{
    return {{ left: 0, top: 0, width: 640, height: 220 }};
  }}
}}

function parseHtmlInto(parent, html) {{
  const tokenRe = /<(\\/?)([a-zA-Z0-9-]+)([^>]*?)(\\/?)>/g;
  const stack = [parent];
  let m;
  while ((m = tokenRe.exec(html)) !== null) {{
    const isClose = m[1] === '/';
    const tag = m[2];
    const attrStr = m[3] || '';
    const selfClose = m[4] === '/';
    if (isClose) {{
      if (stack.length > 1) stack.pop();
      continue;
    }}
    const el = new MockElement(tag);
    const attrRe = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
    let am;
    while ((am = attrRe.exec(attrStr)) !== null) {{
      el.setAttribute(am[1], am[2]);
    }}
    stack[stack.length - 1].appendChild(el);
    if (!selfClose && !['line', 'circle', 'rect', 'path'].includes(tag.toLowerCase())) {{
      stack.push(el);
    }}
  }}
}}

const headEl = new MockElement('head');
globalThis.document = {{
  head: headEl,
  createElement: (tag) => new MockElement(tag),
  getElementById: (id) => headEl.children.find((c) => c.id === id) || null,
}};

const {{ renderSystemMetricsChart }} = await import({json.dumps(module_url)});

const sampleItems = [
  {{
    ts: 1700000000,
    load1: 0.2,
    load5: 0.15,
    load15: 0.1,
    cpu_pct: 18.5,
    mem_total_kb: 1000,
    mem_used_kb: 400,
    conntrack_count: 200,
    conntrack_max: 2000,
    net_rx_mbps: 100.0,
    net_tx_mbps: 50.0,
  }},
  {{
    ts: 1700000015,
    load1: 0.4,
    load5: 0.25,
    load15: 0.15,
    cpu_pct: 25.0,
    mem_total_kb: 1000,
    mem_used_kb: 450,
    conntrack_count: 250,
    conntrack_max: 2000,
    net_rx_mbps: 420.0,
    net_tx_mbps: 180.0,
  }},
];

// 1. Режим 'resources' с известным каналом -> 4 серии (CPU, RAM, Conntrack, Сеть)
const resBox = new MockElement('div');
const resHandle = renderSystemMetricsChart(resBox, {{
  items: sampleItems,
  mode: 'resources',
  netCapacityMbps: 1000,
}});
assert.ok(resHandle);
assert.equal(resBox.querySelectorAll('.chart-legend-item').length, 4);
assert.ok(resBox.querySelector('.chart-legend').innerHTML.includes('Сеть'));
resHandle.destroy();

// 2. Режим 'network' с нагрузкой >= 35% -> серии RX/TX и referenceLine лимита
const netHighBox = new MockElement('div');
const netHighHandle = renderSystemMetricsChart(netHighBox, {{
  items: sampleItems,
  mode: 'network',
  netCapacityMbps: 1000,
}});
assert.ok(netHighHandle);
const netLegendHtml = netHighBox.querySelector('.chart-legend').innerHTML;
assert.ok(netLegendHtml.includes('↓ Входящий (RX)'));
assert.ok(netLegendHtml.includes('↑ Исходящий (TX)'));
const netHighStage = netHighBox.querySelector('.chart-stage');
assert.ok(netHighStage.innerHTML.includes('chart-reference-line'));
assert.ok(netHighStage.innerHTML.includes('Лимит 1 Гбит/с'));
netHighHandle.destroy();

// 3. Режим 'network' с малой нагрузкой (< 35%) -> без referenceLine
const netLowBox = new MockElement('div');
const netLowHandle = renderSystemMetricsChart(netLowBox, {{
  items: [{{ ts: 1700000000, net_rx_mbps: 50, net_tx_mbps: 20 }}, {{ ts: 1700000015, net_rx_mbps: 60, net_tx_mbps: 25 }}],
  mode: 'network',
  netCapacityMbps: 1000,
}});
assert.ok(netLowHandle);
assert.ok(!netLowBox.querySelector('.chart-stage').innerHTML.includes('chart-reference-line'));
netLowHandle.destroy();

// 4. Режим 'load' -> 3 серии Load 1m / 5m / 15m
const loadBox = new MockElement('div');
const loadHandle = renderSystemMetricsChart(loadBox, {{
  items: sampleItems,
  mode: 'load',
}});
assert.ok(loadHandle);
assert.equal(loadBox.querySelectorAll('.chart-legend-item').length, 3);
loadHandle.destroy();
"""
        res = subprocess.run(
            [node_bin, "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Ошибка smoke-теста renderSystemMetricsChart:\n{res.stderr or res.stdout}",
        )

    def test_cascade_and_client_admin_ui_contract(self) -> None:
        # 1. API-клиент: 5 новых методов ADR-009 и их PATCH-эндпоинты
        api_js = (WEBUI_DIR / "js" / "api.js").read_text(encoding="utf-8")
        api_js_clean = _strip_js_comments(api_js)
        for method_name in (
            "toggleTable",
            "toggleDomainGroup",
            "toggleIpset",
            "toggleClient",
            "setClientAdmin",
        ):
            self.assertIn(
                method_name,
                api_js,
                f"В webui/js/api.js отсутствует метод {method_name}",
            )
        for url_marker in (
            "/api/tables/",
            "/api/domain-groups/",
            "/api/ipsets/",
            "/api/clients/",
            "/toggle",
            "/admin",
        ):
            self.assertIn(
                url_marker,
                api_js,
                f"В webui/js/api.js отсутствует URL-фрагмент '{url_marker}'",
            )
        for method_name, expected_pattern in (
            (
                "toggleTable",
                r"""toggleTable\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PATCH['"]\s*,\s*`/api/tables/\$\{encodeURIComponent\(id\)\}/toggle`""",
            ),
            (
                "toggleDomainGroup",
                r"""toggleDomainGroup\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PATCH['"]\s*,\s*`/api/domain-groups/\$\{encodeURIComponent\(id\)\}/toggle`""",
            ),
            (
                "toggleIpset",
                r"""toggleIpset\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PATCH['"]\s*,\s*`/api/ipsets/\$\{encodeURIComponent\(id\)\}/toggle`""",
            ),
            (
                "toggleClient",
                r"""toggleClient\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PATCH['"]\s*,\s*`/api/clients/\$\{encodeURIComponent\(id\)\}/toggle`""",
            ),
            (
                "setClientAdmin",
                r"""setClientAdmin\s*:\s*\([^)]*\)\s*=>\s*apiRequest\(\s*['"]PATCH['"]\s*,\s*`/api/clients/\$\{encodeURIComponent\(id\)\}/admin`""",
            ),
        ):
            self.assertRegex(
                api_js_clean,
                expected_pattern,
                f"Метод {method_name} в webui/js/api.js должен отправлять PATCH на ожидаемый эндпоинт",
            )

        # 2. UI-хелперы (webui/js/ui.js): экспорты и бейджи статусов ADR-009
        ui_js = (WEBUI_DIR / "js" / "ui.js").read_text(encoding="utf-8")
        ui_js_clean = _strip_js_comments(ui_js)
        ui_exports = _extract_js_exports(ui_js)
        for export_name in ("formatDisabledReasons", "renderCascadeBadge"):
            self.assertIn(
                export_name,
                ui_exports,
                f"В webui/js/ui.js должен экспортироваться '{export_name}'",
            )
        badge_cfg_match = re.search(
            r"const\s+STATUS_BADGE_CONFIG\s*=\s*\{(?P<body>[\s\S]*?)\n\};",
            ui_js_clean,
        )
        self.assertIsNotNone(
            badge_cfg_match,
            "В webui/js/ui.js должна быть объявлена константа STATUS_BADGE_CONFIG",
        )
        assert badge_cfg_match is not None
        badge_cfg_body = badge_cfg_match.group("body")
        for status_key, css_cls in (
            ("PAUSED", "badge-paused"),
            ("ADMIN", "badge-admin"),
            ("VPN_ONLY", "badge-vpn-only"),
        ):
            self.assertRegex(
                badge_cfg_body,
                rf"\b{status_key}\s*:\s*\{{[^}}]*['\"]{re.escape(css_cls)}['\"]",
                f"В STATUS_BADGE_CONFIG (webui/js/ui.js) отсутствует статус {status_key} с классом {css_cls}",
            )

        # 3. Иконки (webui/js/icons.js) и CSS-стили (webui/css/styles.css)
        icons_js = (WEBUI_DIR / "js" / "icons.js").read_text(encoding="utf-8")
        icons_js_clean = _strip_js_comments(icons_js)
        icons_match = re.search(
            r"export\s+const\s+ICONS\s*=\s*\{(?P<body>[\s\S]*?)\n\};",
            icons_js_clean,
        )
        self.assertIsNotNone(
            icons_match,
            "В webui/js/icons.js должна быть определена константа ICONS",
        )
        assert icons_match is not None
        icons_body = icons_match.group("body")
        for icon_name in ("pause", "crown", "shieldOff"):
            self.assertRegex(
                icons_body,
                rf"\b{icon_name}\s*:",
                f"В webui/js/icons.js отсутствует иконка '{icon_name}'",
            )

        styles_css = (WEBUI_DIR / "css" / "styles.css").read_text(encoding="utf-8")
        for css_marker in (
            ".badge-paused",
            ".badge-admin",
            ".badge-vpn-only",
            ".pill-disabled",
            ".row-paused",
            ".admin-toggle-btn",
            ".tree-row-parent.is-disabled",
            ".tree-row-parent.is-paused",
        ):
            self.assertIn(
                css_marker,
                styles_css,
                f"В webui/css/styles.css отсутствует стиль '{css_marker}'",
            )

        # 4. Контракты всех 7 обновлённых view-модулей ADR-009
        view_contracts: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "tables.js",
                (
                    "api.toggleTable",
                    "renderCascadeBadge",
                    "pill-disabled",
                    "row-paused",
                    "row-disabled",
                    "Отключена",
                ),
            ),
            (
                "tunnels.js",
                (
                    "api.toggleInterface",
                    "row-disabled",
                    "таблицы и маршруты",
                ),
            ),
            (
                "domain_groups.js",
                (
                    "api.toggleDomainGroup",
                    "'disabled'",
                    "row-disabled",
                    "Отключена",
                    "Активен",
                    "flushed_ipset_ids",
                ),
            ),
            (
                "ipsets.js",
                (
                    "api.toggleIpset",
                    "renderCascadeBadge",
                    "pill-disabled",
                    "row-paused",
                    "row-disabled",
                    "Отключён",
                    "Активен",
                ),
            ),
            (
                "routes.js",
                (
                    "renderCascadeBadge",
                    "formatDisabledReasons",
                    "pill-disabled",
                    "row-paused",
                    "VPN_ONLY",
                ),
            ),
            (
                "dashboard.js",
                (
                    "renderCascadeBadge",
                    "is-disabled",
                    "is-paused",
                    "Отключена",
                ),
            ),
            (
                "clients.js",
                (
                    "api.toggleClient",
                    "api.setClientAdmin",
                    "confirmModal",
                    "admin_client_id",
                    "VPN_ONLY",
                    "ADMIN",
                    "admin-toggle-btn",
                    "row-disabled",
                ),
            ),
        )
        for view_file, markers in view_contracts:
            content = (WEBUI_DIR / "js" / "views" / view_file).read_text(encoding="utf-8")
            with self.subTest(view=view_file):
                for marker in markers:
                    self.assertIn(
                        marker,
                        content,
                        f"В webui/js/views/{view_file} отсутствует '{marker}'",
                    )

        domain_groups_clean = _strip_js_comments(
            (WEBUI_DIR / "js" / "views" / "domain_groups.js").read_text(encoding="utf-8")
        )
        self.assertRegex(
            domain_groups_clean,
            r"""id\s*:\s*['"]disabled['"]""",
            "В webui/js/views/domain_groups.js должен быть фильтр-чип id: 'disabled'",
        )
        self.assertRegex(
            domain_groups_clean,
            r"""case\s+['"]disabled['"]\s*:""",
            "В webui/js/views/domain_groups.js должна обрабатываться ветка фильтра case 'disabled':",
        )

        ipsets_clean = _strip_js_comments(
            (WEBUI_DIR / "js" / "views" / "ipsets.js").read_text(encoding="utf-8")
        )
        badge_online_re = re.compile(
            r'<span\s+class="badge badge-online"[^>]*>\s*'
            r'<span\s+class="status-dot"></span>\s*([^<\s][^<]*?)\s*</span>'
        )
        for view_file, clean_content, expected_count in (
            ("domain_groups.js", domain_groups_clean, 1),
            ("ipsets.js", ipsets_clean, 2),
        ):
            with self.subTest(active_badge=view_file):
                self.assertNotIn(
                    '<span class="status-dot"></span>OK',
                    clean_content,
                    f"В webui/js/views/{view_file} остался устаревший бейдж OK",
                )
                labels = badge_online_re.findall(clean_content)
                self.assertEqual(
                    clean_content.count("badge-online"),
                    expected_count,
                    f"В webui/js/views/{view_file} ожидалось {expected_count} вхождений badge-online",
                )
                self.assertEqual(
                    labels,
                    ["Активен"] * expected_count,
                    f"В webui/js/views/{view_file} все бейджи badge-online должны содержать 'Активен', найдено: {labels}",
                )

    def test_cascade_ui_helpers_with_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node не найден в PATH")

        probe = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("node недоступен для запуска в текущем окружении")

        module_url = (WEBUI_DIR / "js" / "ui.js").resolve().as_uri()
        js_script = f"""
import assert from 'node:assert/strict';
import {{
  formatDisabledReasons,
  renderCascadeBadge,
  statusBadge,
}} from {json.dumps(module_url)};

assert.equal(formatDisabledReasons([]), '');
assert.equal(formatDisabledReasons(null), '');
assert.equal(
  formatDisabledReasons(['no_enabled_interfaces']),
  'Все туннели таблицы отключены'
);
assert.equal(
  formatDisabledReasons(['no_enabled_ipsets', 'table_disabled']),
  'Все IP-списки отключены; Таблица балансировки отключена'
);

assert.equal(renderCascadeBadge(null), '');
assert.equal(renderCascadeBadge({{ cascade_disabled: false }}), '');
const badgeHtml = renderCascadeBadge({{
  cascade_disabled: true,
  disabled_reasons: ['no_enabled_domain_groups'],
}});
assert.ok(badgeHtml.includes('badge-paused'));
assert.ok(badgeHtml.includes('Все доменные группы отключены'));
assert.ok(badgeHtml.includes('Пауза (каскад)'));

assert.ok(statusBadge('PAUSED').includes('badge-paused'));
assert.ok(statusBadge('ADMIN').includes('badge-admin'));
assert.ok(statusBadge('VPN_ONLY').includes('badge-vpn-only'));
"""
        res = subprocess.run(
            [node_bin, "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Ошибка unit-тестов хелперов ADR-009 в ui.js:\n{res.stderr or res.stdout}",
        )


class TestWebUIHTTPServing(unittest.TestCase):
    """Integration tests serving the real webui/ directory through MyNetHTTPServer."""

    def setUp(self) -> None:
        self.tmp_ctx = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self.tmp_ctx.name)

        self.env = EnvConfig(
            healthcheck_interval=15,
            healthcheck_ping_target="1.1.1.1",
            webui_port=8080,
            session_ttl=3600,
        )

        proc_dir = self.tmp_dir / "proc"
        proc_dir.mkdir()
        (proc_dir / "loadavg").write_text("0.10 0.10 0.10 1/100 100\n", encoding="utf-8")
        (proc_dir / "meminfo").write_text(
            "MemTotal: 1024000 kB\nMemFree: 512000 kB\nMemAvailable: 512000 kB\n",
            encoding="utf-8",
        )

        self.docker_runner = _DummyDockerRunner()
        self.docker = AmneziaDockerClient(runner=self.docker_runner)
        self.store = SettingsStore(self.tmp_dir / "configs" / "settings.json")
        self.ipset_manager = IPSetManager(
            self.docker,
            ipsets_dir=self.tmp_dir / "data" / "ipsets",
            env=self.env,
        )
        self.apply_engine = ApplyEngine(
            self.store,
            self.docker,
            self.ipset_manager,
            env=self.env,
            runtime_state_path=self.tmp_dir / "data" / "runtime_state.json",
        )
        self.metrics_db = MetricsDB(self.tmp_dir / "data" / "metrics.db")
        self.auth_manager = AuthManager(
            auth_path=self.tmp_dir / "data" / "auth.json",
            secret_path=self.tmp_dir / ".ui_secret",
            initial_password_path=self.tmp_dir / ".admin_initial_password",
            session_ttl=3600,
            pbkdf2_iterations=1_000,
        )
        self.auth_manager.ensure_initialized()
        self.host_sys_net_dir = self.tmp_dir / "host_sys_net"
        self.host_sys_net_dir.mkdir()
        self._now_ts: float | None = None
        self.health_monitor = HealthMonitor(
            self.store,
            self.docker,
            self.apply_engine,
            self.metrics_db,
            env=self.env,
            proc_root=proc_dir,
            host_sys_net_root=self.host_sys_net_dir,
            time_fn=lambda: self._now_ts if self._now_ts is not None else time.time(),
        )

        self.api_service = MyNetAPIService(
            store=self.store,
            docker=self.docker,
            ipset_manager=self.ipset_manager,
            apply_engine=self.apply_engine,
            metrics_db=self.metrics_db,
            auth_manager=self.auth_manager,
            health_monitor=self.health_monitor,
            env=self.env,
            static_dir=WEBUI_DIR,
        )
        self.server: MyNetHTTPServer = create_http_server(
            self.api_service,
            host="127.0.0.1",
            port=0,
        )
        self.port = int(self.server.server_address[1])
        self.server_thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=3.0)
        self.metrics_db.close()
        self.tmp_ctx.cleanup()

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, resp_body
        finally:
            conn.close()

    def _raw_get(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        return self._raw_request("GET", path, headers=headers)

    def _authenticate_session(self) -> dict[str, str]:
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair, "POST /api/auth/setup должен вернуть Set-Cookie")
        return {"Cookie": cookie_pair}

    def _json_request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        req_headers = dict(headers or {})
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        status, resp_headers, resp_body = self._raw_request(
            method,
            path,
            body=body,
            headers=req_headers,
        )
        parsed = json.loads(resp_body.decode("utf-8")) if resp_body else {}
        return status, resp_headers, parsed

    def test_serve_root_and_static_assets_content_types(self) -> None:
        # GET /
        status, headers, body = self._raw_get("/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "text/html; charset=utf-8")
        html = body.decode("utf-8")
        self.assertIn("MyNet", html)
        self.assertIn("/js/main.js", html)

        # GET /css/styles.css
        status, headers, body = self._raw_get("/css/styles.css")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "text/css; charset=utf-8")
        self.assertGreater(len(body), 0)

        # GET /js/main.js
        status, headers, body = self._raw_get("/js/main.js")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/javascript; charset=utf-8")
        self.assertIn(b"mountDashboard", body)

        # GET /js/route_priority.js
        status, headers, body = self._raw_get("/js/route_priority.js")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/javascript; charset=utf-8")
        self.assertIn(b"computeDefaultPriority", body)

        # GET /favicon.svg
        status, headers, body = self._raw_get("/favicon.svg")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "image/svg+xml")
        self.assertIn(b"<svg", body)

    def test_spa_fallback_serves_index_html(self) -> None:
        index_bytes = (WEBUI_DIR / "index.html").read_bytes()
        for spa_path in ("/tunnels", "/dashboard", "/domain-groups", "/routes", "/traffic-log"):
            with self.subTest(path=spa_path):
                status, headers, body = self._raw_get(spa_path)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get("content-type"), "text/html; charset=utf-8")
                self.assertEqual(body, index_bytes)

    def test_serve_traffic_log_static_and_navigation(self) -> None:
        # GET / содержит пункт навигации «Журнал трафика»
        status, headers, body = self._raw_get("/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "text/html; charset=utf-8")
        html = body.decode("utf-8")
        self.assertIn('data-nav="traffic-log"', html)
        self.assertIn("Журнал трафика", html)

        # GET /js/views/traffic_log.js отдаётся с 200 OK и application/javascript
        status, headers, body = self._raw_get("/js/views/traffic_log.js")
        self.assertEqual(status, 200)
        self.assertEqual(
            headers.get("content-type"),
            "application/javascript; charset=utf-8",
        )
        tlog_js = body.decode("utf-8")
        self.assertIn("mountTrafficLog", _extract_js_exports(tlog_js))
        for column_label in (
            "Дата",
            "Клиент",
            "Сайт",
            "Количество обращений",
            "Объём трафика",
            "Маршрут",
            "Таблица",
            "Тоннель",
        ):
            self.assertIn(column_label, tlog_js)
        self.assertIn("Скрывать соединения без домена", tlog_js)
        self.assertIn('data-action="export-csv"', tlog_js)
        self.assertIn("Экспорт CSV", tlog_js)

    def test_path_traversal_returns_403(self) -> None:
        for attack_path in (
            "/../mynet/api.py",
            "/%2e%2e/mynet/api.py",
            "/..\\mynet\\api.py",
        ):
            with self.subTest(path=attack_path):
                status, _headers, body = self._raw_get(attack_path)
                self.assertEqual(status, 403)
                self.assertNotIn(b"MyNetAPIService", body)

    def test_api_health_endpoint(self) -> None:
        status, headers, body = self._raw_get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        payload = json.loads(body.decode("utf-8"))
        self.assertEqual(payload.get("status"), "ok")

    def test_api_client_routes_metrics_endpoints_smoke(self) -> None:
        # Без авторизации эндпоинты метрик закрыты
        unauth_status, _, _ = self._raw_get("/api/metrics/client-routes")
        self.assertEqual(unauth_status, 401)

        # Первичная установка пароля и получение session cookie
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        set_cookie = setup_headers.get("set-cookie", "")
        self.assertTrue(set_cookie, "POST /api/auth/setup должен вернуть Set-Cookie")
        cookie_pair = set_cookie.split(";", 1)[0].strip()
        auth_headers = {"Cookie": cookie_pair}

        # Записываем тестовые метрики «Клиент × Маршрут»
        now_ts = int(time.time())
        self.metrics_db.record_client_route_sample(
            now_ts,
            "cli_smoke",
            "direct",
            rx_bytes_delta=204_800,
            tx_bytes_delta=102_400,
            rx_mbps=3.25,
            tx_mbps=1.15,
        )
        self.metrics_db.record_client_route_sample(
            now_ts,
            "c1",
            "direct",
            rx_bytes_delta=409_600,
            tx_bytes_delta=51_200,
            rx_mbps=4.5,
            tx_mbps=0.5,
        )
        self.metrics_db.record_client_route_sample(
            now_ts,
            "c1",
            "route_yt",
            rx_bytes_delta=819_200,
            tx_bytes_delta=64_000,
            rx_mbps=8.0,
            tx_mbps=0.6,
        )
        self.metrics_db.record_client_route_sample(
            now_ts,
            "c2",
            "direct",
            rx_bytes_delta=153_600,
            tx_bytes_delta=25_600,
            rx_mbps=1.8,
            tx_mbps=0.3,
        )

        # GET /api/metrics/client-routes
        status, headers, body = self._raw_get(
            "/api/metrics/client-routes?days=30",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        cr_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(cr_payload.get("days"), 30)
        self.assertIsNone(cr_payload.get("client_id"))
        cr_items = cr_payload.get("items")
        self.assertIsInstance(cr_items, list)
        self.assertTrue(
            any(
                item.get("client_id") == "cli_smoke"
                and item.get("direction_id") == "direct"
                and item.get("rx_bytes") == 204_800
                and item.get("tx_bytes") == 102_400
                for item in cr_items
            ),
            f"Ожидалась запись cli_smoke/direct в /api/metrics/client-routes: {cr_items}",
        )

        # GET /api/metrics/client-routes?client_id=c1&direction_id=direct
        status, headers, body = self._raw_get(
            "/api/metrics/client-routes?client_id=c1&direction_id=direct",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        filtered_cr = json.loads(body.decode("utf-8"))
        self.assertEqual(filtered_cr.get("client_id"), "c1")
        self.assertEqual(filtered_cr.get("client_ids"), ["c1"])
        self.assertEqual(filtered_cr.get("direction_ids"), ["direct"])
        filtered_items = filtered_cr.get("items")
        self.assertIsInstance(filtered_items, list)
        self.assertEqual(len(filtered_items), 1)
        self.assertEqual(filtered_items[0].get("client_id"), "c1")
        self.assertEqual(filtered_items[0].get("direction_id"), "direct")
        self.assertEqual(filtered_items[0].get("rx_bytes"), 409_600)
        self.assertEqual(filtered_items[0].get("tx_bytes"), 51_200)

        # GET /api/metrics/history?type=client_routes&days=90
        status, headers, body = self._raw_get(
            "/api/metrics/history?type=client_routes&days=90",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        hist_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(hist_payload.get("type"), "client_routes")
        self.assertEqual(hist_payload.get("days"), 90)
        self.assertEqual(hist_payload.get("granularity"), "daily")
        hist_items = hist_payload.get("items")
        self.assertIsInstance(hist_items, list)
        self.assertTrue(
            any(
                item.get("direction_id") == "direct"
                and item.get("rx_bytes") == 204_800 + 409_600 + 153_600
                and item.get("tx_bytes") == 102_400 + 51_200 + 25_600
                for item in hist_items
            ),
            f"Ожидалась дневная точка direct в /api/metrics/history?type=client_routes&days=90: {hist_items}",
        )

        # GET /api/metrics/history?type=client_routes&group_by=client&client_id=c1&client_id=c2&direction_id=direct
        status, headers, body = self._raw_get(
            "/api/metrics/history?type=client_routes&group_by=client&client_id=c1&client_id=c2&direction_id=direct",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        client_hist_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(client_hist_payload.get("type"), "client_routes")
        self.assertEqual(client_hist_payload.get("group_by"), "client")
        self.assertEqual(client_hist_payload.get("client_ids"), ["c1", "c2"])
        self.assertEqual(client_hist_payload.get("direction_ids"), ["direct"])
        client_hist_items = client_hist_payload.get("items")
        self.assertIsInstance(client_hist_items, list)
        by_client = {item.get("client_id"): item for item in client_hist_items}
        self.assertEqual(set(by_client.keys()), {"c1", "c2"})
        self.assertEqual(by_client["c1"].get("group_id"), "c1")
        self.assertEqual(by_client["c1"].get("rx_bytes"), 409_600)
        self.assertEqual(by_client["c1"].get("tx_bytes"), 51_200)
        self.assertEqual(by_client["c2"].get("group_id"), "c2")
        self.assertEqual(by_client["c2"].get("rx_bytes"), 153_600)
        self.assertEqual(by_client["c2"].get("tx_bytes"), 25_600)

    def test_api_tunnels_tree_and_tunnels_traffic_smoke(self) -> None:
        # Без авторизации эндпоинты закрыты
        unauth_status, _, _ = self._raw_get("/api/metrics/tunnels-tree")
        self.assertEqual(unauth_status, 401)

        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair)
        auth_headers = {"Cookie": cookie_pair}

        sample_awg_params = {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        }
        iface1, _ = self.store.create_interface(
            name="NL 1",
            protocol="awg1",
            config={
                "private_key": "A" * 43 + "=",
                "public_key": "B" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.1.2/32",
                "endpoint_host": "198.51.100.10",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        iface2, _ = self.store.create_interface(
            name="Reserve",
            protocol="awg1",
            config={
                "private_key": "C" * 43 + "=",
                "public_key": "D" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.2.2/32",
                "endpoint_host": "198.51.100.20",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=False,
        )
        tbl = self.store.create_table(
            name="Нидерланды",
            interface_ids=[iface1["id"]],
        )
        route, _ = self.store.create_route(
            name="YouTube",
            priority=110.0,
            action="table",
            table_id=tbl["id"],
        )

        now_ts = int(time.time()) - 60
        self.metrics_db.record_client_route_sample(
            now_ts,
            "c1",
            route["id"],
            interface_id=iface1["id"],
            rx_bytes_delta=300_000,
            tx_bytes_delta=50_000,
            rx_mbps=4.2,
            tx_mbps=0.8,
        )

        # GET /api/metrics/tunnels-tree?client_id=c1&direction_id=r1&days=7 (arbitrary filter id -> 200 OK)
        status, headers, body = self._raw_get(
            "/api/metrics/tunnels-tree?client_id=c1&direction_id=r1&days=7",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        tree_r1 = json.loads(body.decode("utf-8"))
        self.assertEqual(tree_r1.get("days"), 7)
        self.assertEqual(tree_r1.get("client_ids"), ["c1"])
        self.assertEqual(tree_r1.get("direction_ids"), ["r1"])
        self.assertTrue(tree_r1.get("has_filter"))
        self.assertIsInstance(tree_r1.get("tables"), list)
        self.assertIsNotNone(tree_r1.get("unassigned"))

        # GET /api/metrics/tunnels-tree с реальным route["id"]
        status, _, body = self._raw_get(
            f"/api/metrics/tunnels-tree?client_id=c1&direction_id={route['id']}&days=7",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tree_real = json.loads(body.decode("utf-8"))
        self.assertEqual(len(tree_real["tables"]), 1)
        self.assertEqual(tree_real["tables"][0]["id"], tbl["id"])
        self.assertEqual(tree_real["tables"][0]["rx_bytes"], 300_000)
        self.assertEqual(tree_real["tables"][0]["tx_bytes"], 50_000)
        self.assertEqual(tree_real["unassigned"]["tunnels"][0]["id"], iface2["id"])

        # GET /api/metrics/history?type=tunnels_traffic&group_by=tunnel
        status, headers, body = self._raw_get(
            f"/api/metrics/history?type=tunnels_traffic&group_by=tunnel&client_id=c1&direction_id={route['id']}&hours=24",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        hist_tunnel = json.loads(body.decode("utf-8"))
        self.assertEqual(hist_tunnel.get("type"), "tunnels_traffic")
        self.assertEqual(hist_tunnel.get("group_by"), "tunnel")
        self.assertEqual(len(hist_tunnel.get("items", [])), 1)
        self.assertEqual(hist_tunnel["items"][0].get("interface_id"), iface1["id"])
        self.assertEqual(hist_tunnel["items"][0].get("rx_bytes"), 300_000)

        # GET /api/metrics/history?type=tunnels_traffic&group_by=table
        status, headers, body = self._raw_get(
            f"/api/metrics/history?type=tunnels_traffic&group_by=table&client_id=c1&direction_id={route['id']}&hours=24",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        hist_table = json.loads(body.decode("utf-8"))
        self.assertEqual(hist_table.get("type"), "tunnels_traffic")
        self.assertEqual(hist_table.get("group_by"), "table")
        self.assertEqual(len(hist_table.get("items", [])), 1)
        self.assertEqual(hist_table["items"][0].get("table_id"), tbl["id"])
        self.assertEqual(hist_table["items"][0].get("rx_bytes"), 300_000)

    def test_api_hourly_summary_windows_smoke(self) -> None:
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair)
        auth_headers = {"Cookie": cookie_pair}

        self.store.update_amnezia_and_clients(
            {},
            [
                {
                    "id": "c_hourly",
                    "name": "Hourly Client",
                    "ip": "10.8.1.10",
                    "public_key": "E" * 43 + "=",
                    "present_in_amnezia": True,
                }
            ],
        )

        sample_awg_params = {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        }
        iface_table, _ = self.store.create_interface(
            name="NL Hourly",
            protocol="awg1",
            config={
                "private_key": "A" * 43 + "=",
                "public_key": "B" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.10.2/32",
                "endpoint_host": "198.51.100.11",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        iface_unassigned, _ = self.store.create_interface(
            name="Standalone Hourly",
            protocol="awg1",
            config={
                "private_key": "C" * 43 + "=",
                "public_key": "D" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.11.2/32",
                "endpoint_host": "198.51.100.21",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        tbl = self.store.create_table(
            name="Hourly Table",
            interface_ids=[iface_table["id"]],
        )
        route, _ = self.store.create_route(
            name="Hourly Route",
            priority=110.0,
            action="table",
            table_id=tbl["id"],
        )

        now_ts = int(time.time())
        t_30m = now_ts - 1800
        t_3h = now_ts - 3 * 3600
        t_12h = now_ts - 12 * 3600

        # 3 точки во времени: попадают в 1ч/6ч/24ч, в 6ч/24ч и только в 24ч
        for ts_val, rx_b, tx_b in (
            (t_30m, 10_000, 2_000),
            (t_3h, 20_000, 4_000),
            (t_12h, 40_000, 8_000),
        ):
            self.metrics_db.record_client_sample(
                ts_val,
                "c_hourly",
                online=True,
                handshake_age_sec=30,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
                rx_mbps=1.0,
                tx_mbps=0.2,
            )

        for ts_val, rx_b, tx_b in (
            (t_30m, 15_000, 5_000),
            (t_3h, 35_000, 15_000),
            (t_12h, 65_000, 25_000),
        ):
            self.metrics_db.record_tunnel_sample(
                ts_val,
                iface_unassigned["id"],
                status="ONLINE",
                handshake_age_sec=20,
                rtt_ms=18.5,
                packet_loss_pct=0.0,
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
                rx_mbps=2.0,
                tx_mbps=0.5,
            )

        for ts_val, rx_b, tx_b in (
            (t_30m, 100_000, 10_000),
            (t_3h, 250_000, 25_000),
            (t_12h, 500_000, 50_000),
        ):
            self.metrics_db.record_client_route_sample(
                ts_val,
                "c_hourly",
                route["id"],
                interface_id=iface_table["id"],
                rx_bytes_delta=rx_b,
                tx_bytes_delta=tx_b,
                rx_mbps=3.0,
                tx_mbps=0.3,
            )

        expected_clients = {
            1: (10_000, 2_000, 12_000),
            6: (30_000, 6_000, 36_000),
            24: (70_000, 14_000, 84_000),
        }
        expected_unassigned = {
            1: (15_000, 5_000, 20_000),
            6: (50_000, 20_000, 70_000),
            24: (115_000, 45_000, 160_000),
        }
        expected_cr = {
            1: (100_000, 10_000, 110_000),
            6: (350_000, 35_000, 385_000),
            24: (850_000, 85_000, 935_000),
        }

        # 1. GET /api/clients?hours=1|6|24 и /api/metrics/clients?hours=1|6|24
        clients_totals: dict[int, int] = {}
        for hours in (1, 6, 24):
            exp_rx, exp_tx, exp_total = expected_clients[hours]

            status, headers, body = self._raw_get(
                f"/api/clients?hours={hours}",
                headers=auth_headers,
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
            clients_payload = json.loads(body.decode("utf-8"))
            by_id = {c["id"]: c for c in clients_payload.get("clients", [])}
            self.assertIn("c_hourly", by_id)
            self.assertEqual(by_id["c_hourly"]["total_rx_bytes"], exp_rx)
            self.assertEqual(by_id["c_hourly"]["total_tx_bytes"], exp_tx)
            self.assertEqual(by_id["c_hourly"]["total_bytes"], exp_total)
            clients_totals[hours] = by_id["c_hourly"]["total_bytes"]

            m_status, _, m_body = self._raw_get(
                f"/api/metrics/clients?hours={hours}",
                headers=auth_headers,
            )
            self.assertEqual(m_status, 200)
            m_payload = json.loads(m_body.decode("utf-8"))
            m_by_id = {c["id"]: c for c in m_payload.get("clients", [])}
            self.assertEqual(m_by_id["c_hourly"]["total_rx_bytes"], exp_rx)
            self.assertEqual(m_by_id["c_hourly"]["total_tx_bytes"], exp_tx)
            self.assertEqual(m_by_id["c_hourly"]["total_bytes"], exp_total)

        self.assertLess(clients_totals[1], clients_totals[6])
        self.assertLess(clients_totals[6], clients_totals[24])

        # 2. GET /api/metrics/tunnels-tree?hours=1|6|24
        tree_table_totals: dict[int, int] = {}
        tree_unassigned_totals: dict[int, int] = {}
        for hours in (1, 6, 24):
            exp_tbl_rx, exp_tbl_tx, exp_tbl_total = expected_cr[hours]
            exp_un_rx, exp_un_tx, exp_un_total = expected_unassigned[hours]

            status, headers, body = self._raw_get(
                f"/api/metrics/tunnels-tree?hours={hours}",
                headers=auth_headers,
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
            tree_payload = json.loads(body.decode("utf-8"))
            self.assertEqual(tree_payload.get("hours"), hours)
            self.assertIsNone(tree_payload.get("days"))

            tables = tree_payload.get("tables", [])
            self.assertEqual(len(tables), 1)
            tbl_node = tables[0]
            self.assertEqual(tbl_node["id"], tbl["id"])
            self.assertEqual(tbl_node["rx_bytes"], exp_tbl_rx)
            self.assertEqual(tbl_node["tx_bytes"], exp_tbl_tx)
            self.assertEqual(tbl_node["total_bytes"], exp_tbl_total)
            self.assertEqual(tbl_node["tunnels"][0]["id"], iface_table["id"])
            self.assertEqual(tbl_node["tunnels"][0]["total_bytes"], exp_tbl_total)
            tree_table_totals[hours] = tbl_node["total_bytes"]

            unassigned_node = tree_payload.get("unassigned")
            self.assertIsNotNone(unassigned_node)
            self.assertEqual(unassigned_node["rx_bytes"], exp_un_rx)
            self.assertEqual(unassigned_node["tx_bytes"], exp_un_tx)
            self.assertEqual(unassigned_node["total_bytes"], exp_un_total)
            self.assertEqual(unassigned_node["tunnels"][0]["id"], iface_unassigned["id"])
            self.assertEqual(unassigned_node["tunnels"][0]["total_bytes"], exp_un_total)
            tree_unassigned_totals[hours] = unassigned_node["total_bytes"]

        self.assertLess(tree_table_totals[1], tree_table_totals[6])
        self.assertLess(tree_table_totals[6], tree_table_totals[24])
        self.assertLess(tree_unassigned_totals[1], tree_unassigned_totals[6])
        self.assertLess(tree_unassigned_totals[6], tree_unassigned_totals[24])

        # 3. GET /api/metrics/client-routes?hours=1|6|24
        cr_totals: dict[int, int] = {}
        for hours in (1, 6, 24):
            exp_rx, exp_tx, exp_total = expected_cr[hours]

            status, headers, body = self._raw_get(
                f"/api/metrics/client-routes?hours={hours}",
                headers=auth_headers,
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
            cr_payload = json.loads(body.decode("utf-8"))
            self.assertEqual(cr_payload.get("hours"), hours)
            self.assertIsNone(cr_payload.get("days"))

            items = cr_payload.get("items", [])
            matched = [
                item
                for item in items
                if item.get("client_id") == "c_hourly"
                and item.get("direction_id") == route["id"]
            ]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["rx_bytes"], exp_rx)
            self.assertEqual(matched[0]["tx_bytes"], exp_tx)
            self.assertEqual(matched[0]["total_bytes"], exp_total)
            cr_totals[hours] = matched[0]["total_bytes"]

        self.assertLess(cr_totals[1], cr_totals[6])
        self.assertLess(cr_totals[6], cr_totals[24])

        # 4. Невалидный hours=invalid -> 400 INVALID_QUERY_PARAM на всех сводных эндпоинтах
        for endpoint in (
            "/api/clients?hours=invalid",
            "/api/metrics/clients?hours=invalid",
            "/api/metrics/tunnels-tree?hours=invalid",
            "/api/metrics/client-routes?hours=invalid",
        ):
            with self.subTest(endpoint=endpoint):
                status, _, body = self._raw_get(endpoint, headers=auth_headers)
                self.assertEqual(status, 400)
                err_payload = json.loads(body.decode("utf-8"))
                self.assertEqual(err_payload.get("code"), "INVALID_QUERY_PARAM")

    def test_api_traffic_log_endpoints_smoke(self) -> None:
        # 1. Без авторизации все эндпоинты журнала трафика возвращают 401
        for method, path in (
            ("GET", "/api/traffic-log/settings"),
            ("PUT", "/api/traffic-log/settings"),
            ("GET", "/api/traffic-log"),
            ("GET", "/api/traffic-log/export.csv"),
            ("POST", "/api/traffic-log/clear"),
        ):
            with self.subTest(unauth=f"{method} {path}"):
                unauth_status, _, _ = self._raw_request(method, path)
                self.assertEqual(unauth_status, 401)

        # Авторизация через первичную установку пароля
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair, "POST /api/auth/setup должен вернуть Set-Cookie")
        auth_headers = {"Cookie": cookie_pair}

        # 2. GET /api/traffic-log/settings по умолчанию: enabled=False
        status, headers, body = self._raw_get(
            "/api/traffic-log/settings",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        settings_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(
            settings_payload.get("traffic_log"),
            {"enabled": False, "sni_enabled": True},
        )
        self.assertIsInstance(settings_payload.get("runtime"), dict)
        self.assertFalse(settings_payload["runtime"].get("enabled"))

        # 3. PUT /api/traffic-log/settings -> включение и сохранение в settings.json
        put_body = json.dumps({"enabled": True, "sni_enabled": True}).encode("utf-8")
        put_status, put_headers, put_resp_body = self._raw_request(
            "PUT",
            "/api/traffic-log/settings",
            body=put_body,
            headers={**auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(put_status, 200)
        self.assertEqual(
            put_headers.get("content-type"),
            "application/json; charset=utf-8",
        )
        put_payload = json.loads(put_resp_body.decode("utf-8"))
        self.assertEqual(
            put_payload.get("traffic_log"),
            {"enabled": True, "sni_enabled": True},
        )
        self.assertEqual(
            self.store.get_traffic_log(),
            {"enabled": True, "sni_enabled": True},
        )
        persisted_settings = json.loads(
            (self.tmp_dir / "configs" / "settings.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            persisted_settings.get("traffic_log"),
            {"enabled": True, "sni_enabled": True},
        )

        # 4. Настраиваем сущности для обогащения строк и записываем синтетический батч
        self.store.update_amnezia_and_clients(
            {},
            [
                {
                    "id": "c_tlog",
                    "name": "Laptop Alice",
                    "ip": "10.8.1.42",
                    "public_key": "F" * 43 + "=",
                    "present_in_amnezia": True,
                }
            ],
        )
        sample_awg_params = {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        }
        iface, _ = self.store.create_interface(
            name="DE Frankfurt",
            protocol="awg1",
            config={
                "private_key": "A" * 43 + "=",
                "public_key": "B" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.20.2/32",
                "endpoint_host": "198.51.100.30",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        tbl = self.store.create_table(
            name="Германия",
            interface_ids=[iface["id"]],
        )
        route, _ = self.store.create_route(
            name="Видео",
            priority=110.0,
            action="table",
            table_id=tbl["id"],
        )

        now_ts = int(time.time())
        written = self.metrics_db.record_site_usage_batch(
            [
                {
                    "ts": now_ts - 600,
                    "client_id": "c_tlog",
                    "site": "youtube.com",
                    "is_ip": False,
                    "direction_id": route["id"],
                    "table_id": tbl["id"],
                    "interface_id": iface["id"],
                    "hits": 12,
                    "rx_bytes": 500_000,
                    "tx_bytes": 50_000,
                },
                {
                    "ts": now_ts - 300,
                    "client_id": "c_tlog",
                    "site": "198.51.100.77",
                    "is_ip": True,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 3,
                    "rx_bytes": 20_000,
                    "tx_bytes": 5_000,
                },
                {
                    "ts": now_ts - 3 * 86400,
                    "client_id": "c_tlog",
                    "site": "github.com",
                    "is_ip": False,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 5,
                    "rx_bytes": 80_000,
                    "tx_bytes": 10_000,
                },
            ]
        )
        self.assertEqual(written, 3)

        # 5. GET /api/traffic-log?hours=24 -> почасовые обогащённые строки и summary
        status, headers, body = self._raw_get(
            "/api/traffic-log?hours=24",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        hourly_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(hourly_payload.get("granularity"), "hourly")
        self.assertEqual(hourly_payload.get("total_count"), 2)
        self.assertEqual(
            hourly_payload.get("summary"),
            {
                "total_hits": 15,
                "rx_bytes": 520_000,
                "tx_bytes": 55_000,
                "total_bytes": 575_000,
                "unique_sites": 2,
            },
        )
        hourly_items = hourly_payload.get("items")
        self.assertIsInstance(hourly_items, list)
        self.assertEqual(len(hourly_items), 2)

        by_site = {item["site"]: item for item in hourly_items}
        self.assertEqual(set(by_site.keys()), {"youtube.com", "198.51.100.77"})

        yt_row = by_site["youtube.com"]
        self.assertEqual(yt_row["client_name"], "Laptop Alice")
        self.assertEqual(yt_row["client_ip"], "10.8.1.42")
        self.assertEqual(yt_row["route_name"], "Видео")
        self.assertEqual(yt_row["table_name"], "Германия")
        self.assertEqual(yt_row["interface_name"], "DE Frankfurt")
        self.assertEqual(yt_row["linux_iface"], iface["linux_iface"])
        self.assertFalse(yt_row["is_ip"])
        self.assertEqual(yt_row["hits"], 12)
        self.assertEqual(yt_row["total_bytes"], 550_000)
        self.assertIsInstance(yt_row["hour_ts"], int)

        ip_row = by_site["198.51.100.77"]
        self.assertEqual(ip_row["client_name"], "Laptop Alice")
        self.assertEqual(ip_row["route_name"], "По умолчанию (direct)")
        self.assertEqual(ip_row["table_name"], "—")
        self.assertEqual(ip_row["interface_name"], "direct")
        self.assertTrue(ip_row["is_ip"])

        # 6. Фильтр hide_ip_only=1 скрывает записи с is_ip=True
        status, _, body = self._raw_get(
            "/api/traffic-log?hours=24&hide_ip_only=1",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        no_ip_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(no_ip_payload.get("total_count"), 1)
        self.assertEqual(
            [item["site"] for item in no_ip_payload["items"]],
            ["youtube.com"],
        )
        self.assertEqual(no_ip_payload["summary"]["unique_sites"], 1)
        self.assertEqual(no_ip_payload["summary"]["total_hits"], 12)

        # 7. Фильтр site= по подстроке
        status, _, body = self._raw_get(
            "/api/traffic-log?hours=24&site=tube",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        site_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(site_payload.get("total_count"), 1)
        self.assertEqual(
            [item["site"] for item in site_payload["items"]],
            ["youtube.com"],
        )

        # 8. granularity=daily (включает 3-дневную запись github.com и обнуляет hour_ts)
        status, _, body = self._raw_get(
            "/api/traffic-log?days=7&granularity=daily",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        daily_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(daily_payload.get("granularity"), "daily")
        self.assertEqual(daily_payload.get("total_count"), 3)
        daily_sites = {item["site"] for item in daily_payload["items"]}
        self.assertEqual(daily_sites, {"youtube.com", "198.51.100.77", "github.com"})
        for item in daily_payload["items"]:
            self.assertIsNone(item.get("hour_ts"))
            self.assertRegex(str(item.get("date")), r"^\d{4}-\d{2}-\d{2}$")

        # 9. GET /api/traffic-log/export.csv?hours=24 -> 200 OK, text/csv, UTF-8 BOM и 8 колонок
        csv_status, csv_headers, csv_body = self._raw_get(
            "/api/traffic-log/export.csv?hours=24",
            headers=auth_headers,
        )
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_headers.get("content-type"), "text/csv; charset=utf-8")
        self.assertIn(
            "mynet-traffic-log.csv",
            csv_headers.get("content-disposition", ""),
        )
        self.assertTrue(
            csv_body.startswith(b"\xef\xbb\xbf"),
            "CSV-экспорт должен начинаться с UTF-8 BOM",
        )
        parsed_rows = list(csv.reader(io.StringIO(csv_body.decode("utf-8-sig"))))
        self.assertEqual(len(parsed_rows), 3)  # 1 заголовок + 2 строки за 24ч
        self.assertEqual(
            parsed_rows[0],
            [
                "Дата",
                "Клиент",
                "Сайт",
                "Количество обращений",
                "Объём трафика (байт)",
                "Маршрут",
                "Таблица",
                "Тоннель",
            ],
        )
        csv_by_site = {row[2]: row for row in parsed_rows[1:]}
        self.assertEqual(set(csv_by_site.keys()), {"youtube.com", "198.51.100.77"})
        for row in parsed_rows[1:]:
            self.assertEqual(len(row), 8)
        yt_csv = csv_by_site["youtube.com"]
        self.assertEqual(yt_csv[1], "Laptop Alice")
        self.assertEqual(yt_csv[3], "12")
        self.assertEqual(yt_csv[4], "550000")
        self.assertEqual(yt_csv[5], "Видео")
        self.assertEqual(yt_csv[6], "Германия")
        self.assertEqual(yt_csv[7], "DE Frankfurt")

        # 9a. Мультивыбор query-параметров в /api/traffic-log и /api/traffic-log/export.csv
        multi_tbl_status, _, multi_tbl_body = self._raw_get(
            f"/api/traffic-log?hours=24&table_id=__none__&table_id={tbl['id']}",
            headers=auth_headers,
        )
        self.assertEqual(multi_tbl_status, 200)
        multi_tbl_payload = json.loads(multi_tbl_body.decode("utf-8"))
        self.assertEqual(multi_tbl_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in multi_tbl_payload["items"]},
            {"youtube.com", "198.51.100.77"},
        )

        multi_iface_status, _, multi_iface_body = self._raw_get(
            f"/api/traffic-log?hours=24&interface_id=__direct__&interface_id={iface['id']}",
            headers=auth_headers,
        )
        self.assertEqual(multi_iface_status, 200)
        multi_iface_payload = json.loads(multi_iface_body.decode("utf-8"))
        self.assertEqual(multi_iface_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in multi_iface_payload["items"]},
            {"youtube.com", "198.51.100.77"},
        )

        multi_csv_status, multi_csv_headers, multi_csv_body = self._raw_get(
            f"/api/traffic-log/export.csv?hours=24&table_ids=__none__,{tbl['id']}&interface_ids=__direct__,{iface['id']}",
            headers=auth_headers,
        )
        self.assertEqual(multi_csv_status, 200)
        self.assertEqual(multi_csv_headers.get("content-type"), "text/csv; charset=utf-8")
        self.assertTrue(multi_csv_body.startswith(b"\xef\xbb\xbf"))
        multi_csv_rows = list(csv.reader(io.StringIO(multi_csv_body.decode("utf-8-sig"))))
        self.assertEqual(len(multi_csv_rows), 3)
        self.assertEqual(
            {row[2] for row in multi_csv_rows[1:]},
            {"youtube.com", "198.51.100.77"},
        )

        # 10. POST /api/traffic-log/clear очищает накопленную историю
        clear_status, clear_headers, clear_body = self._raw_request(
            "POST",
            "/api/traffic-log/clear",
            headers=auth_headers,
        )
        self.assertEqual(clear_status, 200)
        self.assertEqual(
            clear_headers.get("content-type"),
            "application/json; charset=utf-8",
        )
        clear_payload = json.loads(clear_body.decode("utf-8"))
        self.assertTrue(clear_payload.get("ok"))
        self.assertEqual(clear_payload.get("deleted_hourly"), 3)
        self.assertEqual(clear_payload.get("deleted_daily"), 3)

        after_status, _, after_body = self._raw_get(
            "/api/traffic-log?hours=24",
            headers=auth_headers,
        )
        self.assertEqual(after_status, 200)
        after_payload = json.loads(after_body.decode("utf-8"))
        self.assertEqual(after_payload.get("total_count"), 0)
        self.assertEqual(after_payload.get("items"), [])

        after_daily_status, _, after_daily_body = self._raw_get(
            "/api/traffic-log?days=90&granularity=daily",
            headers=auth_headers,
        )
        self.assertEqual(after_daily_status, 200)
        after_daily_payload = json.loads(after_daily_body.decode("utf-8"))
        self.assertEqual(after_daily_payload.get("total_count"), 0)
        self.assertEqual(after_daily_payload.get("items"), [])

    def test_api_traffic_log_multiselect_filters_smoke(self) -> None:
        # Авторизация через первичную установку пароля
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair, "POST /api/auth/setup должен вернуть Set-Cookie")
        auth_headers = {"Cookie": cookie_pair}

        # Настраиваем несколько клиентов, туннелей, таблиц и маршрутов (включая drop и direct)
        self.store.update_amnezia_and_clients(
            {},
            [
                {
                    "id": "c_alice",
                    "name": "Laptop Alice",
                    "ip": "10.8.1.42",
                    "public_key": "A" * 43 + "=",
                    "present_in_amnezia": True,
                },
                {
                    "id": "c_bob",
                    "name": "Phone Bob",
                    "ip": "10.8.1.43",
                    "public_key": "B" * 43 + "=",
                    "present_in_amnezia": True,
                },
            ],
        )
        sample_awg_params = {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        }
        iface_de, _ = self.store.create_interface(
            name="DE Frankfurt",
            protocol="awg1",
            config={
                "private_key": "C" * 43 + "=",
                "public_key": "D" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.21.2/32",
                "endpoint_host": "198.51.100.31",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        iface_nl, _ = self.store.create_interface(
            name="NL Amsterdam",
            protocol="awg1",
            config={
                "private_key": "E" * 43 + "=",
                "public_key": "F" * 43 + "=",
                "preshared_key": "",
                "address": "10.9.22.2/32",
                "endpoint_host": "198.51.100.32",
                "endpoint_port": 51820,
                "allowed_ips": "0.0.0.0/0",
                "persistent_keepalive": 25,
                "mtu": 1280,
                "awg_params": dict(sample_awg_params),
            },
            enabled=True,
        )
        tbl_de = self.store.create_table(
            name="Германия",
            interface_ids=[iface_de["id"]],
        )
        tbl_nl = self.store.create_table(
            name="Нидерланды",
            interface_ids=[iface_nl["id"]],
        )
        route_video, _ = self.store.create_route(
            name="Видео",
            priority=110.0,
            action="table",
            table_id=tbl_de["id"],
        )
        route_work, _ = self.store.create_route(
            name="Работа",
            priority=120.0,
            action="table",
            table_id=tbl_nl["id"],
        )
        route_drop, _ = self.store.create_route(
            name="Блокировка",
            priority=10.0,
            action="drop",
        )

        now_ts = int(time.time())
        written = self.metrics_db.record_site_usage_batch(
            [
                {
                    "ts": now_ts - 600,
                    "client_id": "c_alice",
                    "site": "youtube.com",
                    "is_ip": False,
                    "direction_id": route_video["id"],
                    "table_id": tbl_de["id"],
                    "interface_id": iface_de["id"],
                    "hits": 10,
                    "rx_bytes": 100_000,
                    "tx_bytes": 10_000,
                },
                {
                    "ts": now_ts - 500,
                    "client_id": "c_bob",
                    "site": "slack.com",
                    "is_ip": False,
                    "direction_id": route_work["id"],
                    "table_id": tbl_nl["id"],
                    "interface_id": iface_nl["id"],
                    "hits": 6,
                    "rx_bytes": 60_000,
                    "tx_bytes": 6_000,
                },
                {
                    "ts": now_ts - 400,
                    "client_id": "c_alice",
                    "site": "example.org",
                    "is_ip": False,
                    "direction_id": "direct",
                    "table_id": "",
                    "interface_id": "",
                    "hits": 4,
                    "rx_bytes": 40_000,
                    "tx_bytes": 4_000,
                },
                {
                    "ts": now_ts - 300,
                    "client_id": "__other__",
                    "site": "ads.blocked.test",
                    "is_ip": False,
                    "direction_id": route_drop["id"],
                    "table_id": "",
                    "interface_id": "__drop__",
                    "hits": 2,
                    "rx_bytes": 2_000,
                    "tx_bytes": 500,
                },
            ]
        )
        self.assertEqual(written, 4)

        # 1. Мультивыбор по клиентам (повторяющийся client_id и CSV с client_ids, включая __other__)
        status, _, body = self._raw_get(
            "/api/traffic-log?hours=24&client_id=c_bob&client_id=__other__",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        clients_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(clients_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in clients_payload["items"]},
            {"slack.com", "ads.blocked.test"},
        )
        self.assertEqual(clients_payload["summary"]["total_hits"], 8)
        self.assertEqual(clients_payload["summary"]["total_bytes"], 68_500)
        clients_by_site = {item["site"]: item for item in clients_payload["items"]}
        self.assertEqual(clients_by_site["slack.com"]["client_name"], "Phone Bob")
        self.assertEqual(clients_by_site["ads.blocked.test"]["client_name"], "Прочие клиенты")

        csv_status, csv_headers, csv_body = self._raw_get(
            "/api/traffic-log/export.csv?hours=24&client_ids=c_bob,__other__",
            headers=auth_headers,
        )
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_headers.get("content-type"), "text/csv; charset=utf-8")
        csv_rows = list(csv.reader(io.StringIO(csv_body.decode("utf-8-sig"))))
        self.assertEqual(
            {row[2] for row in csv_rows[1:]},
            {"slack.com", "ads.blocked.test"},
        )

        # 2. Мультивыбор по маршрутам (direction_id и CSV с direction_ids, включая direct и drop-маршрут)
        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&direction_id=direct&direction_id={route_video['id']}",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        routes_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(routes_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in routes_payload["items"]},
            {"youtube.com", "example.org"},
        )
        self.assertEqual(routes_payload["summary"]["total_hits"], 14)

        csv_status, csv_headers, csv_body = self._raw_get(
            f"/api/traffic-log/export.csv?hours=24&direction_ids={route_work['id']},{route_drop['id']}",
            headers=auth_headers,
        )
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_headers.get("content-type"), "text/csv; charset=utf-8")
        csv_rows = list(csv.reader(io.StringIO(csv_body.decode("utf-8-sig"))))
        self.assertEqual(
            {row[2] for row in csv_rows[1:]},
            {"slack.com", "ads.blocked.test"},
        )

        # 3. Мультивыбор по таблицам (включая __none__ и исключение невыбранных таблиц)
        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&table_id=__none__&table_id={tbl_de['id']}",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tables_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(tables_payload.get("total_count"), 3)
        self.assertEqual(
            {item["site"] for item in tables_payload["items"]},
            {"youtube.com", "example.org", "ads.blocked.test"},
        )

        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&table_ids={tbl_de['id']},{tbl_nl['id']}",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        only_tables_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(only_tables_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in only_tables_payload["items"]},
            {"youtube.com", "slack.com"},
        )

        # 4. Мультивыбор по туннелям (включая __direct__, __drop__ и конкретные туннели)
        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&interface_id=__direct__&interface_id={iface_de['id']}",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        ifaces_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(ifaces_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in ifaces_payload["items"]},
            {"youtube.com", "example.org"},
        )

        status, _, body = self._raw_get(
            "/api/traffic-log?hours=24&interface_id=__direct__&interface_id=__drop__",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        special_ifaces_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(special_ifaces_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in special_ifaces_payload["items"]},
            {"example.org", "ads.blocked.test"},
        )
        special_by_site = {item["site"]: item for item in special_ifaces_payload["items"]}
        self.assertEqual(special_by_site["example.org"]["interface_name"], "direct")
        self.assertEqual(special_by_site["ads.blocked.test"]["interface_name"], "drop")

        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&interface_ids=__drop__,{iface_nl['id']}",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        drop_nl_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(drop_nl_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in drop_nl_payload["items"]},
            {"slack.com", "ads.blocked.test"},
        )

        # 5. Комбинированный мультивыбор (AND между фильтрами, OR внутри каждого) в JSON и CSV
        status, _, body = self._raw_get(
            f"/api/traffic-log?hours=24&client_id=c_alice&client_id=__other__"
            f"&table_id=__none__&table_id={tbl_de['id']}"
            f"&interface_id=__direct__&interface_id=__drop__",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        combined_payload = json.loads(body.decode("utf-8"))
        self.assertEqual(combined_payload.get("total_count"), 2)
        self.assertEqual(
            {item["site"] for item in combined_payload["items"]},
            {"example.org", "ads.blocked.test"},
        )
        self.assertEqual(combined_payload["summary"]["total_hits"], 6)
        self.assertEqual(combined_payload["summary"]["total_bytes"], 46_500)

        csv_status, csv_headers, csv_body = self._raw_get(
            f"/api/traffic-log/export.csv?hours=24&table_ids=__none__,{tbl_de['id']}"
            f"&interface_ids=__direct__,__drop__,{iface_de['id']}",
            headers=auth_headers,
        )
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_headers.get("content-type"), "text/csv; charset=utf-8")
        self.assertTrue(csv_body.startswith(b"\xef\xbb\xbf"))
        combined_csv_rows = list(csv.reader(io.StringIO(csv_body.decode("utf-8-sig"))))
        self.assertEqual(len(combined_csv_rows), 4)  # 1 заголовок + 3 строки (slack.com исключён)
        combined_csv_by_site = {row[2]: row for row in combined_csv_rows[1:]}
        self.assertEqual(
            set(combined_csv_by_site.keys()),
            {"youtube.com", "example.org", "ads.blocked.test"},
        )
        self.assertEqual(combined_csv_by_site["youtube.com"][6], "Германия")
        self.assertEqual(combined_csv_by_site["youtube.com"][7], "DE Frankfurt")
        self.assertEqual(combined_csv_by_site["example.org"][6], "—")
        self.assertEqual(combined_csv_by_site["example.org"][7], "direct")
        self.assertEqual(combined_csv_by_site["ads.blocked.test"][1], "Прочие клиенты")
        self.assertEqual(combined_csv_by_site["ads.blocked.test"][5], "Блокировка")
        self.assertEqual(combined_csv_by_site["ads.blocked.test"][6], "—")
        self.assertEqual(combined_csv_by_site["ads.blocked.test"][7], "drop")

    def test_api_system_network_metrics_smoke(self) -> None:
        # 1. Запрос без cookie к GET/PUT /api/system/network -> 401
        for method in ("GET", "PUT"):
            with self.subTest(unauth=f"{method} /api/system/network"):
                unauth_status, _, _ = self._raw_request(method, "/api/system/network")
                self.assertEqual(unauth_status, 401)

        # Первичная установка пароля и получение session cookie
        setup_body = json.dumps({"password": "smoke-test-password"}).encode("utf-8")
        setup_status, setup_headers, _ = self._raw_request(
            "POST",
            "/api/auth/setup",
            body=setup_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(setup_status, 200)
        cookie_pair = setup_headers.get("set-cookie", "").split(";", 1)[0].strip()
        self.assertTrue(cookie_pair, "POST /api/auth/setup должен вернуть Set-Cookie")
        auth_headers = {"Cookie": cookie_pair}

        # 2. Создаём временную фейковую структуру host_sys_net_root (eth0 с device, operstate=up, speed=-1)
        eth0_dir = self.host_sys_net_dir / "eth0"
        stats_dir = eth0_dir / "statistics"
        stats_dir.mkdir(parents=True)
        (eth0_dir / "device").mkdir()
        (eth0_dir / "operstate").write_text("up\n", encoding="utf-8")
        (eth0_dir / "speed").write_text("-1\n", encoding="utf-8")
        rx_file = stats_dir / "rx_bytes"
        tx_file = stats_dir / "tx_bytes"

        # Выполняем 2 тика HealthMonitor с шагом 10с и ростом счётчиков (+125MB RX -> 100 Mbps, +62.5MB TX -> 50 Mbps)
        base_ts = float(int(time.time()) - 10)
        self._now_ts = base_ts
        rx_file.write_text("1000000\n", encoding="utf-8")
        tx_file.write_text("500000\n", encoding="utf-8")
        self.health_monitor.run_once()

        rx_delta = 125_000_000
        tx_delta = 62_500_000
        self._now_ts = base_ts + 10.0
        rx_file.write_text(f"{1_000_000 + rx_delta}\n", encoding="utf-8")
        tx_file.write_text(f"{500_000 + tx_delta}\n", encoding="utf-8")
        self.health_monitor.run_once()
        self._now_ts = None

        # 3. GET /api/system/network -> 200, eth0, host, unknown
        status, headers, body = self._raw_get("/api/system/network", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        net_payload = json.loads(body.decode("utf-8"))
        self.assertIsNone(net_payload["server"]["network_capacity_mbps"])
        rt_before = net_payload["runtime"]
        self.assertEqual(rt_before["net_iface"], "eth0")
        self.assertEqual(rt_before["net_source"], "host")
        self.assertIsNone(rt_before["net_link_speed_mbps"])
        self.assertIsNone(rt_before["net_capacity_mbps"])
        self.assertEqual(rt_before["net_capacity_source"], "unknown")
        self.assertAlmostEqual(rt_before["net_rx_mbps"], 100.0, places=4)
        self.assertAlmostEqual(rt_before["net_tx_mbps"], 50.0, places=4)
        self.assertAlmostEqual(rt_before["net_total_mbps"], 150.0, places=4)
        self.assertIsNone(rt_before["net_used_pct"])

        # 4. PUT /api/system/network с {"network_capacity_mbps": 1000} -> 200, manual, net_used_pct пересчитан
        put_status, put_headers, put_body = self._raw_request(
            "PUT",
            "/api/system/network",
            body=json.dumps({"network_capacity_mbps": 1000}).encode("utf-8"),
            headers={**auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(put_status, 200)
        self.assertEqual(put_headers.get("content-type"), "application/json; charset=utf-8")
        put_payload = json.loads(put_body.decode("utf-8"))
        self.assertTrue(put_payload.get("ok"))
        self.assertEqual(put_payload["server"]["network_capacity_mbps"], 1000)
        rt_after = put_payload["runtime"]
        self.assertEqual(rt_after["net_iface"], "eth0")
        self.assertEqual(rt_after["net_source"], "host")
        self.assertEqual(rt_after["net_capacity_mbps"], 1000)
        self.assertEqual(rt_after["net_capacity_source"], "manual")
        self.assertAlmostEqual(rt_after["net_used_pct"], 10.0, places=2)

        # 5. GET /api/dashboard и GET /api/metrics/system содержат актуальные сетевые метрики
        for endpoint in ("/api/dashboard", "/api/metrics/system"):
            with self.subTest(endpoint=endpoint):
                ep_status, ep_headers, ep_body = self._raw_get(endpoint, headers=auth_headers)
                self.assertEqual(ep_status, 200)
                self.assertEqual(ep_headers.get("content-type"), "application/json; charset=utf-8")
                ep_payload = json.loads(ep_body.decode("utf-8"))
                sys_snap = ep_payload.get("system")
                self.assertIsInstance(sys_snap, dict)
                self.assertEqual(sys_snap["net_iface"], "eth0")
                self.assertEqual(sys_snap["net_source"], "host")
                self.assertAlmostEqual(sys_snap["net_rx_mbps"], 100.0, places=4)
                self.assertAlmostEqual(sys_snap["net_tx_mbps"], 50.0, places=4)
                self.assertEqual(sys_snap["net_capacity_mbps"], 1000)
                self.assertEqual(sys_snap["net_capacity_source"], "manual")
                self.assertAlmostEqual(sys_snap["net_used_pct"], 10.0, places=2)

        # 6. GET /api/metrics/history?type=system&hours=1
        hist_status, hist_headers, hist_body = self._raw_get(
            "/api/metrics/history?type=system&hours=1",
            headers=auth_headers,
        )
        self.assertEqual(hist_status, 200)
        self.assertEqual(hist_headers.get("content-type"), "application/json; charset=utf-8")
        hist_payload = json.loads(hist_body.decode("utf-8"))
        self.assertEqual(hist_payload.get("type"), "system")
        self.assertEqual(hist_payload.get("net_iface"), "eth0")
        self.assertEqual(hist_payload.get("net_source"), "host")
        self.assertEqual(hist_payload.get("net_capacity_mbps"), 1000)
        self.assertEqual(hist_payload.get("net_capacity_source"), "manual")

        hist_items = hist_payload.get("items")
        self.assertIsInstance(hist_items, list)
        self.assertEqual(len(hist_items), 2)
        for item in hist_items:
            for key in (
                "net_rx_mbps",
                "net_tx_mbps",
                "net_rx_bytes_delta",
                "net_tx_bytes_delta",
            ):
                self.assertIn(key, item)
        self.assertIsNone(hist_items[0]["net_rx_mbps"])
        self.assertIsNone(hist_items[0]["net_tx_mbps"])
        self.assertAlmostEqual(hist_items[1]["net_rx_mbps"], 100.0, places=4)
        self.assertAlmostEqual(hist_items[1]["net_tx_mbps"], 50.0, places=4)
        self.assertEqual(hist_items[1]["net_rx_bytes_delta"], rx_delta)
        self.assertEqual(hist_items[1]["net_tx_bytes_delta"], tx_delta)

        # 7. PUT /api/system/network с {"network_capacity_mbps": null} -> 200, возврат в unknown
        reset_status, _, reset_body = self._raw_request(
            "PUT",
            "/api/system/network",
            body=json.dumps({"network_capacity_mbps": None}).encode("utf-8"),
            headers={**auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(reset_status, 200)
        reset_payload = json.loads(reset_body.decode("utf-8"))
        self.assertTrue(reset_payload.get("ok"))
        self.assertIsNone(reset_payload["server"]["network_capacity_mbps"])
        self.assertIsNone(reset_payload["runtime"]["net_capacity_mbps"])
        self.assertEqual(reset_payload["runtime"]["net_capacity_source"], "unknown")
        self.assertIsNone(reset_payload["runtime"]["net_used_pct"])

        after_reset_status, _, after_reset_body = self._raw_get(
            "/api/system/network",
            headers=auth_headers,
        )
        self.assertEqual(after_reset_status, 200)
        after_reset_payload = json.loads(after_reset_body.decode("utf-8"))
        self.assertIsNone(after_reset_payload["server"]["network_capacity_mbps"])
        self.assertEqual(after_reset_payload["runtime"]["net_capacity_source"], "unknown")
        self.assertIsNone(after_reset_payload["runtime"]["net_used_pct"])

        # 8. PUT /api/system/network с невалидным значением (-1) -> 400
        bad_status, _, bad_body = self._raw_request(
            "PUT",
            "/api/system/network",
            body=json.dumps({"network_capacity_mbps": -1}).encode("utf-8"),
            headers={**auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(bad_status, 400)
        bad_payload = json.loads(bad_body.decode("utf-8"))
        self.assertIn("error", bad_payload)
        self.assertIn("code", bad_payload)

    def test_api_cascade_right_branch_and_dashboard_smoke(self) -> None:
        # 1. Без авторизации toggle-эндпоинты возвращают 401
        for path in ("/api/interfaces/if_unauth/toggle", "/api/tables/tbl_unauth/toggle"):
            with self.subTest(unauth=path):
                unauth_status, _, _ = self._raw_request("PATCH", path)
                self.assertEqual(unauth_status, 401)

        auth_headers = self._authenticate_session()
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg",
                "vpn_subnet": "10.8.1.0/24",
                "wg_iface": "awg0",
            },
            [],
        )

        # 2. Создаём туннель, таблицу из этого туннеля и маршрут action="table"
        sample_awg_params = {
            "jc": 4,
            "jmin": 40,
            "jmax": 70,
            "s1": 15,
            "s2": 20,
            "s3": 0,
            "s4": 0,
            "h1": "100001",
            "h2": "100002",
            "h3": "100003",
            "h4": "100004",
            "i1": "",
            "i2": "",
            "i3": "",
            "i4": "",
            "i5": "",
        }
        status, _, iface_resp = self._json_request(
            "POST",
            "/api/interfaces",
            payload={
                "name": "NL Cascade",
                "protocol": "awg1",
                "config": {
                    "private_key": "A" * 43 + "=",
                    "public_key": "B" * 43 + "=",
                    "preshared_key": "",
                    "address": "10.9.30.2/32",
                    "endpoint_host": "198.51.100.40",
                    "endpoint_port": 51820,
                    "allowed_ips": "0.0.0.0/0",
                    "persistent_keepalive": 25,
                    "mtu": 1280,
                    "awg_params": dict(sample_awg_params),
                },
                "enabled": True,
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/interfaces: {iface_resp}")
        iface_id = str(iface_resp["interface"]["id"])
        self.assertTrue(iface_resp["interface"]["enabled"])
        self.assertTrue(iface_resp["interface"]["effective_enabled"])
        self.assertFalse(iface_resp["interface"]["cascade_disabled"])

        status, _, tbl_resp = self._json_request(
            "POST",
            "/api/tables",
            payload={
                "name": "Cascade EU",
                "interface_ids": [iface_id],
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/tables: {tbl_resp}")
        table_id = str(tbl_resp["table"]["id"])

        status, _, route_resp = self._json_request(
            "POST",
            "/api/routes",
            payload={
                "name": "Cascade Table Route",
                "priority": 110.0,
                "action": "table",
                "table_id": table_id,
                "enabled": True,
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/routes: {route_resp}")
        route_id = str(route_resp["route"]["id"])

        # 3. Проверяем исходное активное состояние в /api/tables, /api/routes и /api/metrics/tunnels-tree
        status, _, tables_list = self._json_request("GET", "/api/tables", headers=auth_headers)
        self.assertEqual(status, 200)
        tbl_item = next(t for t in tables_list["tables"] if t["id"] == table_id)
        self.assertTrue(tbl_item["enabled"])
        self.assertTrue(tbl_item["effective_enabled"])
        self.assertFalse(tbl_item["cascade_disabled"])
        self.assertEqual(tbl_item["disabled_reasons"], [])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertTrue(route_item["effective_enabled"])
        self.assertFalse(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], [])

        status, _, tree_payload = self._json_request(
            "GET",
            "/api/metrics/tunnels-tree",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tree_tbl = next(t for t in tree_payload["tables"] if t["id"] == table_id)
        self.assertTrue(tree_tbl["effective_enabled"])
        self.assertFalse(tree_tbl["cascade_disabled"])

        # 4. Отключаем туннель -> таблица и маршрут уходят в каскадную паузу, kill_switch_active=False
        status, _, iface_off_resp = self._json_request(
            "PATCH",
            f"/api/interfaces/{iface_id}/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertFalse(iface_off_resp["interface"]["enabled"])
        self.assertFalse(iface_off_resp["interface"]["effective_enabled"])
        self.assertFalse(iface_off_resp["interface"]["cascade_disabled"])
        self.assertEqual(iface_off_resp["interface"]["disabled_reasons"], ["manual"])

        status, _, tables_list = self._json_request("GET", "/api/tables", headers=auth_headers)
        self.assertEqual(status, 200)
        tbl_item = next(t for t in tables_list["tables"] if t["id"] == table_id)
        self.assertTrue(tbl_item["enabled"])
        self.assertFalse(tbl_item["effective_enabled"])
        self.assertTrue(tbl_item["cascade_disabled"])
        self.assertEqual(tbl_item["disabled_reasons"], ["no_enabled_interfaces"])
        self.assertFalse(tbl_item["kill_switch_active"])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertFalse(route_item["effective_enabled"])
        self.assertTrue(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], ["table_disabled"])

        status, _, tree_payload = self._json_request(
            "GET",
            "/api/metrics/tunnels-tree",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tree_tbl = next(t for t in tree_payload["tables"] if t["id"] == table_id)
        self.assertFalse(tree_tbl["kill_switch_active"])
        self.assertTrue(tree_tbl["cascade_disabled"])
        self.assertFalse(tree_tbl["effective_enabled"])
        self.assertEqual(tree_tbl["disabled_reasons"], ["no_enabled_interfaces"])

        # 5. Включаем туннель обратно -> таблица и маршрут автоматически восстанавливаются
        status, _, iface_on_resp = self._json_request(
            "PATCH",
            f"/api/interfaces/{iface_id}/toggle",
            payload={"enabled": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertTrue(iface_on_resp["interface"]["enabled"])
        self.assertTrue(iface_on_resp["interface"]["effective_enabled"])

        status, _, tables_list = self._json_request("GET", "/api/tables", headers=auth_headers)
        self.assertEqual(status, 200)
        tbl_item = next(t for t in tables_list["tables"] if t["id"] == table_id)
        self.assertTrue(tbl_item["effective_enabled"])
        self.assertFalse(tbl_item["cascade_disabled"])
        self.assertEqual(tbl_item["disabled_reasons"], [])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["effective_enabled"])
        self.assertFalse(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], [])

        status, _, tree_payload = self._json_request(
            "GET",
            "/api/metrics/tunnels-tree",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tree_tbl = next(t for t in tree_payload["tables"] if t["id"] == table_id)
        self.assertTrue(tree_tbl["effective_enabled"])
        self.assertFalse(tree_tbl["cascade_disabled"])

        # 6. Отключаем саму таблицу -> туннель остаётся enabled=True, таблица manual off, маршрут в каскадной паузе
        status, _, tbl_off_resp = self._json_request(
            "PATCH",
            f"/api/tables/{table_id}/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertFalse(tbl_off_resp["table"]["enabled"])
        self.assertFalse(tbl_off_resp["table"]["effective_enabled"])
        self.assertFalse(tbl_off_resp["table"]["cascade_disabled"])
        self.assertEqual(tbl_off_resp["table"]["disabled_reasons"], ["manual"])

        status, _, ifaces_list = self._json_request("GET", "/api/interfaces", headers=auth_headers)
        self.assertEqual(status, 200)
        iface_item = next(i for i in ifaces_list["interfaces"] if i["id"] == iface_id)
        self.assertTrue(iface_item["enabled"])
        self.assertTrue(iface_item["effective_enabled"])

        status, _, tables_list = self._json_request("GET", "/api/tables", headers=auth_headers)
        self.assertEqual(status, 200)
        tbl_item = next(t for t in tables_list["tables"] if t["id"] == table_id)
        self.assertFalse(tbl_item["enabled"])
        self.assertFalse(tbl_item["effective_enabled"])
        self.assertFalse(tbl_item["cascade_disabled"])
        self.assertFalse(tbl_item["kill_switch_active"])
        self.assertEqual(tbl_item["disabled_reasons"], ["manual"])

        status, _, tree_payload = self._json_request(
            "GET",
            "/api/metrics/tunnels-tree",
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        tree_tbl = next(t for t in tree_payload["tables"] if t["id"] == table_id)
        self.assertFalse(tree_tbl["enabled"])
        self.assertFalse(tree_tbl["effective_enabled"])
        self.assertFalse(tree_tbl["cascade_disabled"])
        self.assertFalse(tree_tbl["kill_switch_active"])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertFalse(route_item["effective_enabled"])
        self.assertTrue(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], ["table_disabled"])

    def test_api_cascade_left_branch_and_auto_flush_smoke(self) -> None:
        # 1. Без авторизации toggle-эндпоинты возвращают 401
        for path in ("/api/domain-groups/dg_unauth/toggle", "/api/ipsets/ip_unauth/toggle"):
            with self.subTest(unauth=path):
                unauth_status, _, _ = self._raw_request("PATCH", path)
                self.assertEqual(unauth_status, 401)

        auth_headers = self._authenticate_session()
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg",
                "vpn_subnet": "10.8.1.0/24",
                "wg_iface": "awg0",
            },
            [],
        )

        # 2. Создаём доменную группу, динамический ipset с этой группой и маршрут с этим ipset
        status, _, dg_resp = self._json_request(
            "POST",
            "/api/domain-groups",
            payload={
                "id": "dg_cascade",
                "name": "Cascade Domains",
                "urls": [],
                "manual_domains": ["example.com", "video.example.org"],
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/domain-groups: {dg_resp}")
        dg_id = str(dg_resp["domain_group"]["id"])

        status, _, ipset_resp = self._json_request(
            "POST",
            "/api/ipsets",
            payload={
                "id": "dyn_cascade",
                "name": "Dynamic Cascade",
                "mode": "dynamic",
                "domain_group_ids": [dg_id],
                "dynamic_ttl": 3600,
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/ipsets: {ipset_resp}")
        ipset_id = str(ipset_resp["ipset"]["id"])

        status, _, route_resp = self._json_request(
            "POST",
            "/api/routes",
            payload={
                "name": "Cascade Dynamic Route",
                "priority": 110.0,
                "action": "direct",
                "ipset_ids": [ipset_id],
                "enabled": True,
            },
            headers=auth_headers,
        )
        self.assertEqual(status, 201, f"Ошибка POST /api/routes: {route_resp}")
        route_id = str(route_resp["route"]["id"])

        # 3. Исходно все сущности левой ветки effective_enabled=True
        status, _, dg_list = self._json_request("GET", "/api/domain-groups", headers=auth_headers)
        self.assertEqual(status, 200)
        dg_item = next(g for g in dg_list["domain_groups"] if g["id"] == dg_id)
        self.assertTrue(dg_item["enabled"])
        self.assertTrue(dg_item["effective_enabled"])
        self.assertFalse(dg_item["cascade_disabled"])

        status, _, ipsets_list = self._json_request("GET", "/api/ipsets", headers=auth_headers)
        self.assertEqual(status, 200)
        ipset_item = next(s for s in ipsets_list["ipsets"] if s["id"] == ipset_id)
        self.assertTrue(ipset_item["enabled"])
        self.assertTrue(ipset_item["effective_enabled"])
        self.assertFalse(ipset_item["cascade_disabled"])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertTrue(route_item["effective_enabled"])
        self.assertFalse(route_item["cascade_disabled"])

        # 4. Отключаем доменную группу -> авто-flush динамического ipset и каскадная пауза ipset и маршрута
        cmds_before_off = len(self.docker_runner.commands)
        status, _, dg_off_resp = self._json_request(
            "PATCH",
            f"/api/domain-groups/{dg_id}/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertFalse(dg_off_resp["domain_group"]["enabled"])
        self.assertFalse(dg_off_resp["domain_group"]["effective_enabled"])
        self.assertFalse(dg_off_resp["domain_group"]["cascade_disabled"])
        self.assertEqual(dg_off_resp["domain_group"]["disabled_reasons"], ["manual"])
        self.assertIn(ipset_id, dg_off_resp.get("flushed_ipset_ids", []))
        flush_cmds = [
            cmd
            for cmd in self.docker_runner.commands[cmds_before_off:]
            if "ipset" in cmd and "flush" in cmd and f"mynet_{ipset_id}" in cmd
        ]
        self.assertTrue(
            flush_cmds,
            f"Ожидалась команда ipset flush mynet_{ipset_id} при выключении доменной группы",
        )

        status, _, ipsets_list = self._json_request("GET", "/api/ipsets", headers=auth_headers)
        self.assertEqual(status, 200)
        ipset_item = next(s for s in ipsets_list["ipsets"] if s["id"] == ipset_id)
        self.assertTrue(ipset_item["enabled"])
        self.assertFalse(ipset_item["effective_enabled"])
        self.assertTrue(ipset_item["cascade_disabled"])
        self.assertEqual(ipset_item["disabled_reasons"], ["no_enabled_domain_groups"])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertFalse(route_item["effective_enabled"])
        self.assertTrue(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], ["no_enabled_ipsets"])

        # 5. Включаем доменную группу обратно -> динамический ipset и маршрут восстанавливаются
        status, _, dg_on_resp = self._json_request(
            "PATCH",
            f"/api/domain-groups/{dg_id}/toggle",
            payload={"enabled": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertTrue(dg_on_resp["domain_group"]["enabled"])
        self.assertTrue(dg_on_resp["domain_group"]["effective_enabled"])
        self.assertEqual(dg_on_resp.get("flushed_ipset_ids"), [])

        status, _, ipsets_list = self._json_request("GET", "/api/ipsets", headers=auth_headers)
        self.assertEqual(status, 200)
        ipset_item = next(s for s in ipsets_list["ipsets"] if s["id"] == ipset_id)
        self.assertTrue(ipset_item["effective_enabled"])
        self.assertFalse(ipset_item["cascade_disabled"])
        self.assertEqual(ipset_item["disabled_reasons"], [])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["effective_enabled"])
        self.assertFalse(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], [])

        # 6. Отключаем сам ipset -> доменная группа остаётся включённой, маршрут переходит в каскадную паузу
        status, _, ipset_off_resp = self._json_request(
            "PATCH",
            f"/api/ipsets/{ipset_id}/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertFalse(ipset_off_resp["ipset"]["enabled"])
        self.assertFalse(ipset_off_resp["ipset"]["effective_enabled"])
        self.assertFalse(ipset_off_resp["ipset"]["cascade_disabled"])
        self.assertEqual(ipset_off_resp["ipset"]["disabled_reasons"], ["manual"])

        status, _, dg_list = self._json_request("GET", "/api/domain-groups", headers=auth_headers)
        self.assertEqual(status, 200)
        dg_item = next(g for g in dg_list["domain_groups"] if g["id"] == dg_id)
        self.assertTrue(dg_item["enabled"])
        self.assertTrue(dg_item["effective_enabled"])

        status, _, routes_list = self._json_request("GET", "/api/routes", headers=auth_headers)
        self.assertEqual(status, 200)
        route_item = next(r for r in routes_list["routes"] if r["id"] == route_id)
        self.assertTrue(route_item["enabled"])
        self.assertFalse(route_item["effective_enabled"])
        self.assertTrue(route_item["cascade_disabled"])
        self.assertEqual(route_item["disabled_reasons"], ["no_enabled_ipsets"])

    def test_api_client_admin_and_toggle_smoke(self) -> None:
        # 1. Без авторизации эндпоинты управления клиентами возвращают 401
        for path in ("/api/clients/cli_1/toggle", "/api/clients/cli_1/admin"):
            with self.subTest(unauth=path):
                unauth_status, _, _ = self._raw_request("PATCH", path)
                self.assertEqual(unauth_status, 401)

        auth_headers = self._authenticate_session()

        # 2. Подготавливаем 2 живых клиентов и 1 удалённого
        self.store.update_amnezia_and_clients(
            {
                "container_name": "amnezia-awg",
                "vpn_subnet": "10.8.1.0/24",
                "wg_iface": "awg0",
            },
            [
                {
                    "id": "cli_1",
                    "name": "Admin Laptop",
                    "ip": "10.8.1.2",
                    "public_key": "A" * 43 + "=",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cli_2",
                    "name": "Guest Phone",
                    "ip": "10.8.1.3",
                    "public_key": "B" * 43 + "=",
                    "present_in_amnezia": True,
                },
                {
                    "id": "cli_removed",
                    "name": "Removed Tablet",
                    "ip": "10.8.1.4",
                    "public_key": "C" * 43 + "=",
                    "present_in_amnezia": False,
                },
            ],
        )

        # 3. GET /api/clients -> admin_client_id: null
        status, _, clients_payload = self._json_request("GET", "/api/clients", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertIsNone(clients_payload.get("admin_client_id"))

        # 4. Отключение cli_2 без назначенного админа -> 409 ADMIN_NOT_ASSIGNED
        status, _, err_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_2/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(err_payload.get("code"), "ADMIN_NOT_ASSIGNED")

        # 5. Назначение удалённого клиента админом -> 400 INVALID_ADMIN_CLIENT
        status, _, err_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_removed/admin",
            payload={"is_admin": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 400)
        self.assertEqual(err_payload.get("code"), "INVALID_ADMIN_CLIENT")

        # 6. Назначение cli_1 админом -> 200, admin_client_id == "cli_1"
        status, _, admin_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_1/admin",
            payload={"is_admin": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(admin_payload.get("admin_client_id"), "cli_1")
        self.assertTrue(admin_payload["client"]["is_admin"])

        status, _, clients_payload = self._json_request("GET", "/api/clients", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertEqual(clients_payload.get("admin_client_id"), "cli_1")

        # 7. Попытка отключить админа cli_1 -> 409 CANNOT_DISABLE_ADMIN
        status, _, err_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_1/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(err_payload.get("code"), "CANNOT_DISABLE_ADMIN")

        # 8. Отключение обычного клиента cli_2 -> 200, client.enabled == False
        status, _, toggle_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_2/toggle",
            payload={"enabled": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertFalse(toggle_payload["client"]["enabled"])
        self.assertEqual(toggle_payload.get("admin_client_id"), "cli_1")

        status, _, dash_payload = self._json_request("GET", "/api/dashboard", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertEqual(dash_payload["clients"]["disabled"], 1)

        # 9. Попытка назначить отключённого cli_2 админом -> 400 INVALID_ADMIN_CLIENT
        status, _, err_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_2/admin",
            payload={"is_admin": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 400)
        self.assertEqual(err_payload.get("code"), "INVALID_ADMIN_CLIENT")

        # 10. Попытка снять роль админа с cli_1 при наличии отключённого cli_2 -> 409 ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED
        status, _, err_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_1/admin",
            payload={"is_admin": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(err_payload.get("code"), "ADMIN_REQUIRED_WHILE_CLIENTS_DISABLED")

        # 11. Включаем cli_2 обратно -> 200, затем снимаем роль админа с cli_1 -> 200, admin_client_id is None
        status, _, enable_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_2/toggle",
            payload={"enabled": True},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertTrue(enable_payload["client"]["enabled"])

        status, _, unset_payload = self._json_request(
            "PATCH",
            "/api/clients/cli_1/admin",
            payload={"is_admin": False},
            headers=auth_headers,
        )
        self.assertEqual(status, 200)
        self.assertIsNone(unset_payload.get("admin_client_id"))
        self.assertFalse(unset_payload["client"]["is_admin"])

        status, _, clients_payload = self._json_request("GET", "/api/clients", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertIsNone(clients_payload.get("admin_client_id"))

        status, _, dash_payload = self._json_request("GET", "/api/dashboard", headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertEqual(dash_payload["clients"]["disabled"], 0)


if __name__ == "__main__":
    unittest.main()
