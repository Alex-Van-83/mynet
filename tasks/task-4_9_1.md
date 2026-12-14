# Задача 4_9_1: Автотесты Web-UI (0 CDN, целостность модулей, раздача статики) и тесты `Dockerfile`/`setup-webui.sh`

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_9`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `4_3_1`, `4_8_1`

## Контекст и цель
Автоматизировать проверку всех критических инвариантов Спринта 4 с помощью стандартного `unittest` (без сторонних пакетов):
1. `tests/test_webui.py` — гарантирует 100% автономность `webui/` (0 внешних CDN-ссылок), корректность локальных ссылок и ES-модульных импортов/экспортов, отсутствие битых файлов, а также реальную раздачу `webui/` через `MyNetAPIService` и `MyNetHTTPServer` (включая корректные `Content-Type`, SPA-fallback и защиту от path traversal).
2. `tests/test_deploy_scripts.py` — гарантирует корректность `Dockerfile`, `.dockerignore` и `setup-webui.sh` (базовый образ `python:3.12-alpine`, наличие `docker-cli`, строгое исключение секретов и `AGENTS.md`, LF-переносы в `setup-webui.sh`, поддержка всех 4 режимов `default`/`--pass`/`--update`/`--uninstall`, и **жёсткий запрет на публикацию порта на хост `-p`/`--publish`**).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `tests/test_webui.py` — unit/integration-тесты статики Web-UI и HTTP-раздачи.
- `tests/test_deploy_scripts.py` — тесты `Dockerfile`, `.dockerignore` и `setup-webui.sh`.

### Файлы только для чтения (контекст):
- `webui/**` — все созданные файлы фронтенда.
- `Dockerfile`, `.dockerignore`, `setup-webui.sh`.
- `mynet/api.py`, `mynet/app.py`, `tests/test_api.py` — примеры создания `MyNetAPIService` / `MyNetHTTPServer` в тестах.

## Что нужно сделать (ТЗ)

### 1. `tests/test_webui.py`
Написать `unittest.TestCase` тесты:
1. **Наличие обязательных файлов Web-UI**:
   - Проверить существование и непустоту: `webui/index.html`, `webui/favicon.svg`, `webui/css/styles.css`, `webui/js/main.js`, `webui/js/api.js`, `webui/js/ui.js`, `webui/js/icons.js`, `webui/js/charts.js` и всех 8 файлов `webui/js/views/{login,dashboard,tunnels,tables,ipsets,routes,clients,diagnostics}.js`.
2. **Строгий аудит 0 внешних CDN**:
   - Обойти все файлы в `webui/` (`.html`, `.css`, `.js`, `.svg`).
   - Проверить, что в `index.html`, `styles.css` и `favicon.svg` вообще нет `http://`, `https://` и `//` CDN-ссылок (кроме стандартного XML namespace `http://www.w3.org/2000/svg` в `svg`!).
   - Проверить, что ни в одном `.js`-файле нет запрещённых CDN-доменов (`cdn.tailwindcss.com`, `fonts.googleapis.com`, `fonts.gstatic.com`, `unpkg.com`, `jsdelivr.net`, `cdnjs.cloudflare.com`, `esm.sh`, `skypack.dev`) и нет `<script src="http...` / `<link href="http...`.
3. **Целостность локальных ресурсов и ES-модулей**:
   - Все `href="/..."` и `src="/..."` из `webui/index.html` реально существуют в `webui/`.
   - Все относительные `import ... from './...'` и `'../...'` во всех `webui/js/**/*.js` резолвятся в существующие `.js`-файлы, а все импортируемые именованные символы действительно объявлены через `export` в целевом файле.
   - Все `id="..."` элементов, которые ищет `webui/js/main.js` через `getElementById(...)`, присутствуют в `webui/index.html`.
   - Если в окружении доступен `node`, дополнительно прогнать `node --check` для всех `webui/js/**/*.js`.
4. **Интеграционный тест раздачи статики через `MyNetAPIService` / `MyNetHTTPServer`**:
   - Поднять тестовый `MyNetHTTPServer` на `127.0.0.1:0` с реальным `static_dir = Path("webui")` (во временной директории для конфигов/БД).
   - Проверить:
     - `GET /` -> `200`, `text/html; charset=utf-8`, содержит `MyNet` и `/js/main.js`.
     - `GET /css/styles.css` -> `200`, `text/css; charset=utf-8`.
     - `GET /js/main.js` -> `200`, `application/javascript; charset=utf-8`.
     - `GET /favicon.svg` -> `200`, `image/svg+xml`.
     - SPA-fallback `GET /tunnels` -> `200`, `text/html; charset=utf-8`.
     - Path traversal `GET /../mynet/api.py` -> `403`.
     - `GET /api/health` -> `200`, JSON `{"status": "ok", ...}`.

### 2. `tests/test_deploy_scripts.py`
Написать `unittest.TestCase` тесты:
1. **`Dockerfile`**:
   - Существует, использует `FROM python:3.12-alpine`, устанавливает `docker-cli`, копирует `mynet/` и `webui/`, запускает `python -m mynet`, содержит `HEALTHCHECK`.
   - Не содержит захардкоженных паролей, секретов и IP-адресов серверов.
2. **`.dockerignore`**:
   - Существует и исключает критические пути: `AGENTS.md`, `configs/`, `data/`, `.ui_secret`, `.admin_initial_password`, `.env`, `.git`, `tests/`, `tasks/`.
3. **`setup-webui.sh`**:
   - Существует, начинается с `#!/usr/bin/env bash`, использует `set -euo pipefail`.
   - Строго LF-переносы строк (нет `\r\n`).
   - Поддерживает флаги `--pass`, `--update`, `--uninstall`.
   - Монтирует `/var/run/docker.sock`, `configs`, `data`, `.ui_secret`, `.admin_initial_password`.
   - **Критический тест безопасности**: в команде `docker run` скрипта `setup-webui.sh` НЕТ публикации порта на хост (`-p 8080`, `--publish`, `--network host`).
   - Использует `--set-password-stdin` (не передаёт пароль открытым аргументом `--set-password` в `docker run`).
   - Вызывает `mynet.apply_engine --uninstall` в режиме `--uninstall`.
   - Если в системе доступен `bash`, проверяет синтаксис через `bash -n setup-webui.sh`.

## Критерии готовности и проверка (Verification)
- [x] Созданы `tests/test_webui.py` и `tests/test_deploy_scripts.py`.
- [x] Все тесты проходят без ошибок и без предупреждений.
- [x] Команда проверки: `python -m unittest tests/test_webui.py tests/test_deploy_scripts.py -v`.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `tests/test_webui.py` (создан)
  - `tests/test_deploy_scripts.py` (создан)
  - `tasks/task-4_9_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - В `tests/test_webui.py` реализованы 10 тестов в двух `TestCase` (`TestWebUIFilesAndCDN`, `TestWebUIHTTPServing`):
    - проверка наличия и непустоты всех 16 обязательных файлов `webui/` (включая все 8 экранов в `webui/js/views/`);
    - строгий аудит отсутствия внешних CDN-ссылок (`http://`, `https://`, protocol-relative `//`, запрещённые CDN-домены, внешние `<script>`/`<link>`/`import`) во всех `.html`, `.css`, `.js`, `.svg` (с разрешением стандартного SVG namespace `http://www.w3.org/2000/svg`);
    - проверка существования всех локальных `href="/..."` и `src="/..."` из `webui/index.html`;
    - проверка целостности всех относительных ES-модульных импортов и соответствия импортируемых символов фактическим `export` в целевых модулях `webui/js/**/*.js`;
    - проверка наличия в `webui/index.html` всех `id`, используемых `webui/js/main.js` через `getElementById(...)`;
    - проверка синтаксиса всех `.js`-модулей через `node --check`;
    - интеграционные HTTP-тесты реального `MyNetHTTPServer` на `127.0.0.1:0` с реальным каталогом `webui/`: раздача `/`, `/css/styles.css`, `/js/main.js`, `/favicon.svg` с точными `Content-Type`, SPA-fallback (`/tunnels`, `/dashboard`, `/routes`), защита от path traversal (`/../mynet/api.py`, `/%2e%2e/mynet/api.py`, `/..\mynet\api.py` -> `403`) и `GET /api/health` -> `200` `{"status": "ok", ...}`.
  - В `tests/test_deploy_scripts.py` реализованы 11 тестов в трёх `TestCase` (`TestDockerfile`, `TestDockerignore`, `TestSetupWebUIScript`):
    - аудит `Dockerfile` (`FROM python:3.12-alpine`, `docker-cli`, `COPY mynet/` и `COPY webui/`, `HEALTHCHECK`, `CMD ["python", "-m", "mynet"]`, отсутствие секретов и публичных IP);
    - аудит `.dockerignore` (исключение `AGENTS.md`, `configs/`, `data/`, `.ui_secret`, `.admin_initial_password`, `.env`, `.git`, `tests/`, `tasks/`);
    - аудит `setup-webui.sh` (строго LF без `\r\n`, `#!/usr/bin/env bash`, `set -euo pipefail`, режимы `install`/`--pass`/`--pass=`/`--update`/`--uninstall`, монтирование `docker.sock`, `configs`, `data`, `.ui_secret`, `.admin_initial_password`, критическая проверка отсутствия `-p`/`-P`/`--publish`/`--publish-all`/`--network host` во всех `docker run`, передача пароля через `--set-password-stdin`, вызов `mynet.apply_engine --uninstall`, отсутствие публичных IP и `AGENTS.md`, проверка синтаксиса через `bash -n` с безопасным пропуском при недоступности рабочего `bash`).
- **Результат проверки**:
  - `python -m unittest tests/test_webui.py tests/test_deploy_scripts.py -v`: `Ran 21 tests in 1.255s — OK` (все 21 тест прошли, включая `node --check` и `bash -n`).
  - `python -W error -m unittest tests/test_webui.py tests/test_deploy_scripts.py -v`: `Ran 21 tests in 1.174s — OK` (0 ошибок, 0 предупреждений).
- **Проблемы / блокеры** *(если есть)*:
  - нет.
