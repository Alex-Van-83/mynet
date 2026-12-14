# Задача 3_5_1: REST API (часть 1 — HTTP-сервер, авторизация, мониторинг, клиенты, диагностика)

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_5`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `3_1_1`, `3_2_1`, `3_4_1`

## Контекст и цель
Согласно разделам 8 и 10 `docs/specification.md`, MyNet предоставляет локальный HTTP-сервер (`ThreadingHTTPServer`, stdlib `http.server`) с JSON REST API и защитой на базе подписанных cookie-сессий.
Чтобы сделать разработку и тестирование максимально атомарными, реализация REST API разделена на две последовательные подзадачи в ветке `3_5`:
- **`3_5_1` (текущая)** — каркас `MyNetAPIService` + `MyNetHTTPServer` + `MyNetRequestHandler`, middleware авторизации cookie, единый контракт JSON-ошибок (`400`/`401`/`404`/`409`/`500`), раздача статических ассетов Web-UI (`webui/`) и read/system/auth/monitoring/clients эндпоинты;
- **`3_5_2` (следующая)** — CRUD-эндпоинты управления сущностями (`interfaces`, `tables`, `ipsets`, `routes`) поверх этого же каркаса.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/api.py` — HTTP-сервер, роутер, middleware авторизации, раздача статики и обработчики эндпоинтов (часть 1).
- `tests/test_api.py` — интеграционные HTTP-тесты (через `ThreadingHTTPServer` на порту `0` + `urllib.request`) на все эндпоинты части 1, авторизацию, ошибки и статику.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 8, 9, 10 (контракт REST API и коды статусов).
- `mynet/constants.py` — `MyNetError`, `BadRequestError`, `UnauthorizedError`, `NotFoundError`, `ConflictError`.
- `mynet/env.py` — `EnvConfig`.
- `mynet/store.py` — `SettingsStore`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient`.
- `mynet/ipset_manager.py` — `IPSetManager`.
- `mynet/apply_engine.py` — `ApplyEngine`.
- `mynet/metrics_db.py` — `MetricsDB`.
- `mynet/auth.py` — `AuthManager`.
- `mynet/healthcheck.py` — `HealthMonitor`.

## Что нужно сделать (ТЗ)

1. **Архитектура `mynet/api.py` и экспорт (`__all__`)**:
   - Экспортировать `MyNetAPIService`, `MyNetHTTPServer`, `MyNetRequestHandler`, `create_http_server`, `MAX_JSON_BODY_BYTES`.
   - `MAX_JSON_BODY_BYTES: int = 2 * 1024 * 1024` (2 МБ — защита от DoS при парсинге JSON-тела запроса; при превышении возвращать `400 Bad Request`).
   - Класс `MyNetAPIService`:
     ```python
     class MyNetAPIService:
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
             env: EnvConfig | None = None,
             static_dir: str | Path | None = None,
         ) -> None:
     ```
     - Выносит чистую бизнес-логику и вспомогательные хелперы (`_run_apply_locked()`, `_parse_int_query(...)`, `_route_dispatch(...)`), чтобы `3_5_2` легко добавил CRUD-маршруты в единый реестр обработчиков без дублирования HTTP-обвязки.

2. **HTTP-транспорт, middleware авторизации и единый формат ошибок**:
   - Все JSON-ответы отправляются с `Content-Type: application/json; charset=utf-8` и `Cache-Control: no-store`.
   - Безопасные заголовки на всех ответах: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
   - Парсинг JSON-тела запроса (для `POST`, `PUT`, `PATCH`):
     - если `Content-Length` отсутствует или `0` — `{}`;
     - если JSON битый или корневой элемент не `dict` — `BadRequestError("Некорректный JSON в теле запроса.", code="INVALID_JSON")`.
   - **Middleware авторизации для `/api/*`**:
     - Публичные эндпоинты (без cookie): **только** `GET /api/health` и `POST /api/auth/login`.
     - Все остальные `/api/*` извлекают токен из заголовка `Cookie` (`auth_manager.extract_session_token_from_cookie_header`) и проверяют через `auth_manager.verify_session_token(token)`.
     - При отсутствии, подделке или истечении сессии возвращается `401 Unauthorized` с JSON `{"error": "...", "code": "UNAUTHORIZED", "details": {}}`.
   - **Единый обработчик ошибок**:
     - `MyNetError` (включая `BadRequestError` 400, `UnauthorizedError` 401, `NotFoundError` 404, `ConflictError` 409) → `exc.http_status` + `exc.to_dict()`.
     - Неизвестный путь `/api/*` → `404 Not Found` (`code="NOT_FOUND"`).
     - Неподдерживаемый HTTP-метод для существующего пути `/api/*` → `405 Method Not Allowed` (`code="METHOD_NOT_ALLOWED"`).
     - Непредвиденные исключения → логирование с traceback + `500 Internal Server Error` (`{"error": "Внутренняя ошибка сервера.", "code": "INTERNAL_ERROR", "details": {}}` — без утечки внутренних стеков/секретов в ответ).
   - **Раздача статики Web-UI (`static_dir`) для не-`/api/*` путей (`GET`/`HEAD`)**:
     - Если `static_dir` задан и существует:
       - защита от path traversal (нормализованный `resolve()` обязан оставаться внутри `static_dir.resolve()`);
       - если запрошенный файл существует — отдаётся с корректным `Content-Type` (`mimetypes`);
       - если путь `/` или не найден файл без расширения (SPA-маршрут) и существует `index.html` — отдаётся `index.html`;
       - иначе `404`.
     - Если `static_dir` не задан или не существует — для `/` отдавать лаконичный `200 OK` JSON или `404` с сообщением, что Web-UI ещё не установлен (не падать!).

3. **Реализуемые в `3_5_1` эндпоинты (строго по разделу 10 `docs/specification.md`)**:
   - **Системная проверка и авторизация**:
     - `GET /api/health` *(публичный)* → `200`: `{"status": "ok", "service": "mynet", "password_configured": bool}`.
     - `POST /api/auth/login` *(публичный)* → принимает `{"password": "..."}`, вызывает `auth_manager.login(password)`, ставит заголовок `Set-Cookie: <build_session_cookie(token)>`, возвращает `200` `{"ok": true, "session": session_meta}`.
     - `POST /api/auth/logout` *(auth)* → ставит `Set-Cookie: <build_logout_cookie()>`, возвращает `200` `{"ok": true}`.
     - `GET /api/auth/me` *(auth)* → `200` `{"authenticated": true, "session": session_meta}`.
     - `POST /api/auth/password` *(auth)* → принимает `{"current_password": "...", "new_password": "..."}`, вызывает `auth_manager.change_password(...)`, сразу выдаёт новую сессию (`create_session_token`) и ставит новый `Set-Cookie` (чтобы текущая вкладка администратора осталась авторизованной, а все остальные сессии стали невалидными!), возвращает `200` `{"ok": true, "session": new_session_meta}`.
   - **Мониторинг и метрики**:
     - `GET /api/dashboard` *(auth)* → `200`: агрегированная сводка для главной страницы:
       - `tunnels` (список туннелей из `health_monitor.get_tunnels_snapshot()` + сводка `total`, `online`, `offline`, `disabled`);
       - `routes` (разбивка трафика по направлениям из `health_monitor.get_routes_snapshot()`);
       - `clients` (`total`, `online`, `present_in_amnezia`, `removed_in_amnezia`);
       - `system` (`health_monitor.get_system_snapshot()`);
       - `outages_24h` (словарь по туннелям + `total_outages_24h`);
       - `recent_incidents` (последние инциденты из `metrics_db.get_incidents(limit=20)`).
     - `GET /api/metrics/tunnels` *(auth)* → `200`: `{"tunnels": health_monitor.get_tunnels_snapshot()}`.
     - `GET /api/metrics/clients` *(auth)* → `200`: `{"clients": health_monitor.get_clients_snapshot()}`.
     - `GET /api/metrics/routes` *(auth)* → `200`: `{"routes": health_monitor.get_routes_snapshot()}`.
     - `GET /api/metrics/system` *(auth)* → `200`: `{"system": health_monitor.get_system_snapshot()}`.
     - `GET /api/metrics/history` *(auth)* → `200`: поддерживает query-параметры:
       - `type`: `"tunnels"` | `"clients"` | `"routes"` | `"system"` | `"daily"` | `"incidents"` (по умолчанию `"tunnels"`; при неизвестном значении — `400 Bad Request`);
       - `hours` (int, по умолчанию `24`, клампится `1..240`);
       - `days` (int, по умолчанию `30`, клампится `1..90`);
       - `entity_id` (опциональный фильтр `interface_id`/`client_id`/`direction_id`);
       - `entity_type` (для `type=daily`: `"tunnel"` | `"client"` | `"route"`, опционально);
       - `limit` (для `type=incidents`, по умолчанию `200`, клампится `1..1000`);
       - возвращает структурированный JSON `{"type": ..., "items": [...]}` (плюс соответствующие параметры выборки).
   - **Клиенты**:
     - `GET /api/clients` *(auth)* → `200`: список клиентов из `store.list_clients()`, обогащённый текущей активностью (`online`, `handshake_age_sec`, `rx_bytes`, `tx_bytes`, `rx_mbps`, `tx_mbps`) из `health_monitor.get_clients_snapshot()`.
     - `POST /api/clients/sync` *(auth)* → под единым `apply_engine.lock` вызывает `docker.sync_with_amnezia(store.list_clients())`, сохраняет `store.update_amnezia_and_clients(...)` и возвращает `200` `{"ok": true, "amnezia": ..., "clients": ...}`.
   - **Применение и диагностика**:
     - `GET /api/status` *(auth)* → `200`:
       - `amnezia` (параметры из `store.get_amnezia()`);
       - `amnezia_reachable` (bool — результат проверки контейнера без падения при ошибке);
       - `last_apply` (`apply_engine.get_last_apply_result()`);
       - `env` (`env.to_env_dict()`);
       - `warnings` (`store.collect_warnings()`).
     - `POST /api/apply` *(auth)* → под `apply_engine.lock` вызывает `apply_engine.apply(tunnel_online_map=health_monitor.get_tunnel_online_map(), on_before_iptables_flush=health_monitor.handle_pre_flush_stats)`, возвращает `200` `{"ok": res.ok, "apply": res.to_dict()}`.
     - `GET /api/diagnostics` *(auth)* → вызывает `apply_engine.collect_diagnostics()`, возвращает `200` с результатом диагностики.

4. **Unit/интеграционные тесты (`tests/test_api.py`)**:
   - Поднять реальный `MyNetHTTPServer` на `("127.0.0.1", 0)` в фоновом потоке с моками `AmneziaDockerClient` и реальными `SettingsStore`, `IPSetManager`, `ApplyEngine`, `MetricsDB`, `AuthManager`, `HealthMonitor` во временном каталоге.
   - Проверить:
     - `GET /api/health` работает без авторизации;
     - защищённые эндпоинты (`/api/auth/me`, `/api/dashboard`, `/api/status`, `/api/clients`) возвращают `401` без cookie;
     - `POST /api/auth/login` выдаёт cookie с `HttpOnly` и `SameSite=Strict`; с этой cookie `GET /api/auth/me` возвращает `200`;
     - `POST /api/auth/password`: старая cookie (от другого клиента) перестаёт работать (`401`), а новая cookie из ответа работает (`200`);
     - `POST /api/auth/logout` очищает cookie (`Max-Age=0`);
     - все `/api/dashboard`, `/api/metrics/tunnels`, `/api/metrics/clients`, `/api/metrics/routes`, `/api/metrics/system`, `/api/metrics/history` (для всех `type` + `400` на неверный `type`);
     - `GET /api/clients`, `POST /api/clients/sync`, `GET /api/status`, `POST /api/apply`, `GET /api/diagnostics`;
     - отдачу статики из временного `static_dir` (`index.html`, `app.js`, защита от `../../etc/passwd` path traversal → `403`/`404`);
     - обработку битого JSON (`400`), несуществующего `/api/unknown` (`404`), неверного метода (`405`).

## Критерии готовности и проверка (Verification)
- [x] Создан `mynet/api.py` строго на stdlib Python 3.12 (`ThreadingHTTPServer`).
- [x] Cookie-авторизация защищает все `/api/*` кроме `/api/health` и `/api/auth/login`.
- [x] Все эндпоинты части 1 соответствуют разделу 10 `docs/specification.md`.
- [x] Все тесты в `tests/test_api.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_api -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/api.py` (создан)
  - `tests/test_api.py` (создан)
  - `tasks/task-3_5_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализован HTTP-сервер на stdlib `ThreadingHTTPServer` (`MyNetHTTPServer`, `MyNetRequestHandler`, `create_http_server`) и сервисный роутер `MyNetAPIService` с расширяемым реестром маршрутов (`_register_route`, `_route_dispatch`, `_run_apply_locked`, `_parse_int_query`, `RequestContext`, `APIResponse`), готовым к подключению CRUD-маршрутов в задаче `3_5_2`.
  - Внедрено middleware cookie-авторизации для всех `/api/*` (публичными оставлены строго `GET /api/health` и `POST /api/auth/login`), парсинг JSON-тела с лимитом `MAX_JSON_BODY_BYTES = 2 МБ`, заголовки безопасности (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store` для JSON) и единый обработчик ошибок (`400`/`401`/`404`/`405`/`409`/`500` с логированием traceback без утечки деталей в ответ).
  - Реализованы все 16 эндпоинтов части 1: `GET /api/health`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`, `GET /api/dashboard`, `GET /api/metrics/tunnels`, `GET /api/metrics/clients`, `GET /api/metrics/routes`, `GET /api/metrics/system`, `GET /api/metrics/history`, `GET /api/clients`, `POST /api/clients/sync`, `GET /api/status`, `POST /api/apply`, `GET /api/diagnostics`.
  - Реализована безопасная раздача статических файлов Web-UI из `static_dir` (`GET`/`HEAD`, MIME-типы, SPA fallback на `index.html`, защита от path traversal через запрет `..`/`\`/`\x00` и проверку `resolve().relative_to()`, корректная работа при отсутствующем `static_dir`).
  - Написаны интеграционные HTTP-тесты в `tests/test_api.py` на реальном `MyNetHTTPServer` (`127.0.0.1:0`), покрывающие все эндпоинты, сессии/смену пароля/выход, метрики и историю с клампингом, синхронизацию клиентов, apply/status/diagnostics, раздачу статики с path traversal и обработку ошибок (`400`/`401`/`404`/`405`/`500`).
- **Результат проверки**:
  - `python -m unittest tests.test_api -v` — `Ran 11 tests in 1.435s — OK` (все 11 тестов и все subTest-проверки пройдены на 100%).
- **Проблемы / блокеры** *(если есть)*:
  - нет
