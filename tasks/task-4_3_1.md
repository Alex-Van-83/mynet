# Задача 4_3_1: Контейнеризация (`Dockerfile`, `.dockerignore`) и скрипт развёртывания `setup-webui.sh`

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_3`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Сервис MyNet запускается на входном сервере как лёгкий sidecar Docker-контейнер (`mynet`) рядом с контейнером Amnezia (`amnezia-awg` или `amnezia-awg2`). Необходимо создать `Dockerfile`, `.dockerignore` и единый скрипт управления `setup-webui.sh`, строго соответствующие разделу 11 `docs/specification.md`.

Ключевой инвариант безопасности:
- **Контейнер `mynet` НИКОГДА не публикует порт Web-UI на хост (`-p 8080:8080` КАТЕГОРИЧЕСКИ ЗАПРЕЩЁН).** Доступ к Web-UI возможен исключительно изнутри VPN через правила `DNAT` + обратный `MASQUERADE` + `filter FORWARD` в контейнере Amnezia, которые автоматически настраивает `MyNetApp` при старте.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `Dockerfile` — образ `mynet` на базе `python:3.12-alpine` + `docker-cli`.
- `.dockerignore` — исключение секретов, runtime-данных, тестов, `tasks/`, `AGENTS.md`, `.git/`.
- `setup-webui.sh` — скрипт установки, смены пароля, обновления и полного удаления (`default`, `--pass`, `--update`, `--uninstall`).

### Файлы только для чтения (контекст):
- `docs/specification.md` (раздел 11 — env-переменные, локальные файлы данных/секретов, требования к `setup-webui.sh`).
- `mynet/__main__.py`, `mynet/app.py`, `mynet/auth.py`, `mynet/apply_engine.py`, `mynet/env.py` — точные CLI-флаги и пути файлов.
- `.gitignore` — список runtime-файлов и секретов.

## Что нужно сделать (ТЗ)

### 1. `Dockerfile`
1. Базовый образ: `FROM python:3.12-alpine`.
2. Установить только минимальные системные утилиты: `apk add --no-cache docker-cli` (достаточно для управления контейнером Amnezia через `/var/run/docker.sock`; для `HEALTHCHECK` использовать встроенный `python -c "import urllib.request..."` без установки `curl`).
3. Рабочий каталог: `WORKDIR /app`.
4. Переменные окружения: `ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1`.
5. Скопировать только код и статику:
   - `COPY mynet/ /app/mynet/`
   - `COPY webui/ /app/webui/`
6. Создать пустые каталоги точек монтирования `RUN mkdir -p /app/configs /app/data`.
7. Задокументировать внутренний порт `EXPOSE 8080` (внутренний метаданный тег, НЕ публикация на хост).
8. Добавить `HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD python -c "import os, urllib.request; port = os.environ.get('WEBUI_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3)"`.
9. Точка входа: `CMD ["python", "-m", "mynet"]`.

### 2. `.dockerignore`
Исключить из контекста сборки Docker:
- `.git`, `.gitignore`, `.obsidian`, `.pytest_cache`, `__pycache__`, `*.py[cod]`
- `AGENTS.md`
- `tasks/`, `tests/`, `docs/`
- `configs/`, `data/`
- `.env`, `cascade.env`, `.ui_secret`, `.ui_auth`, `.admin_initial_password`
- `*.vpn`, `*share*.txt`, `*.tmp`, `*.tgz`, `.DS_Store`

### 3. `setup-webui.sh`
Написать надёжный, самодостаточный скрипт на Bash (`#!/usr/bin/env bash`, `set -euo pipefail`) с LF-переносами строк (`\n`, не CRLF!):
1. **Константы и `.env`**:
   - Определить `SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"` и работать относительно `SCRIPT_DIR`.
   - `IMAGE_NAME="mynet:latest"`, `CONTAINER_NAME="mynet"`.
   - Если существует `${SCRIPT_DIR}/.env`, аккуратно загрузить поддерживаемые переменные окружения (`IPSET_UPDATE_INTERVAL`, `IPSET_FETCH_TIMEOUT`, `IPSET_MAX_RESPONSE_MB`, `HEALTHCHECK_INTERVAL`, `HEALTHCHECK_PING_TARGET`, `WEBUI_PORT`, `SESSION_TTL`), не ломаясь при комментариях/пустых строках. Значение по умолчанию `WEBUI_PORT="${WEBUI_PORT:-8080}"`.
2. **Разбор аргументов командной строки**:
   - Без аргументов -> режим `install`.
   - `--pass <пароль>` или `--pass=<пароль>` -> режим `pass` (задать/сбросить пароль администратора и установить/перезапустить контейнер). При пустом пароле или отсутствии значения — ошибка с понятным русским сообщением и кодом выхода `1`.
   - `--update` -> режим `update` (пересборка и перезапуск с сохранением `configs/settings.json`, `data/`, `.ui_secret` и текущего пароля).
   - `--uninstall` -> режим `uninstall` (полная очистка объектов MyNet внутри Amnezia и удаление контейнера `mynet`).
   - `--help` / `-h` -> справка по использованию.
   - Неизвестный флаг -> понятная ошибка и код `1`.
3. **Проверки окружения**:
   - Проверка `command -v docker` и доступности Docker daemon (`docker info >/dev/null 2>&1`).
   - Для `install`/`update`/`pass`: проверка наличия запущенного контейнера Amnezia (`amnezia-awg2` или `amnezia-awg`) с понятным предупреждением/ошибкой, если контейнер не найден.
4. **Подготовка каталогов и секретов на хосте (до запуска контейнера)**:
   - Создать `${SCRIPT_DIR}/configs` и `${SCRIPT_DIR}/data` (`mkdir -p`).
   - **Важно про монтирование одиночных файлов**: Docker создаст директорию вместо файла, если смонтировать несуществующий файл `.ui_secret` или `.admin_initial_password`. Поэтому перед `docker run` для `.ui_secret` и `.admin_initial_password`:
     - Гарантировать, что это именно файлы (не директории), создать пустые файлы с правами `chmod 600`, если их ещё нет, **ИЛИ** инициализировать их с помощью `docker run --rm -v "${SCRIPT_DIR}/data:/app/data" -v "${SCRIPT_DIR}/.ui_secret:/app/.ui_secret" -v "${SCRIPT_DIR}/.admin_initial_password:/app/.admin_initial_password" "${IMAGE_NAME}" python -m mynet.auth --init` (после `touch` + `chmod 600` файлов на хосте).
     - Проверить: при `touch` пустого `.ui_secret` `AuthManager._ensure_secret_bytes()` корректно генерирует секрет, если файл пуст (проверить в `mynet/auth.py` — да, `raw = self._secret_path.read_text(...).strip(); if not raw:` генерирует новый!). То же для `.admin_initial_password`!
     - Для режима `--pass`: передать пароль безопасно через `stdin` (`printf '%s\n' "${CUSTOM_PASS}" | docker run --rm -i ... "${IMAGE_NAME}" python -m mynet.auth --set-password-stdin`), чтобы пароль не светился в списке процессов `ps`. Если пароль задаётся через `--pass`, удалить или не показывать старый `.admin_initial_password`.
     - В режиме `--update`: НЕ перезатирать `configs/settings.json`, `data/`, `.ui_secret`, `data/auth.json` и `.admin_initial_password`!
5. **Сборка образа и запуск контейнера `mynet`**:
   - `docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"`.
   - Если контейнер `mynet` уже существует — остановить и удалить (`docker rm -f "${CONTAINER_NAME}"`).
   - Запустить контейнер `mynet`:
     - `--name "${CONTAINER_NAME}"`
     - `--restart unless-stopped`
     - `-v /var/run/docker.sock:/var/run/docker.sock`
     - `-v "${SCRIPT_DIR}/configs:/app/configs"`
     - `-v "${SCRIPT_DIR}/data:/app/data"`
     - `-v "${SCRIPT_DIR}/.ui_secret:/app/.ui_secret"`
     - `-v "${SCRIPT_DIR}/.admin_initial_password:/app/.admin_initial_password"`
     - Передать настроенные `-e WEBUI_PORT=...` (и прочие env из `.env`, если заданы).
     - **СТРОГО БЕЗ `-p` / `--publish`!** (никакого `-p 8080:8080` и никакого `--network host`).
6. **Ожидание готовности и итоговый вывод**:
   - В цикле (до ~30 секунд) проверять `docker exec "${CONTAINER_NAME}" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${WEBUI_PORT}/api/health', timeout=2)"`.
   - Прочитать `gateway_ip` из `configs/settings.json` (если появился после bootstrap; иначе фоллбэк `10.8.1.1`) и вывести понятную сводку на русском:
     - Адрес Web-UI внутри VPN: `http://<gateway_ip>:<WEBUI_PORT>`
     - Подтверждение, что порт НЕ опубликован на хост.
     - При первичной установке (если был сгенерирован начальный пароль и не использовался `--pass`) — указать путь к файлу `${SCRIPT_DIR}/.admin_initial_password` и вывести рекомендацию сменить пароль после входа.
7. **Режим `--uninstall`**:
   - Выполнить очистку объектов внутри Amnezia через `python -m mynet.apply_engine --uninstall`:
     - Если контейнер `mynet` запущен -> `docker exec "${CONTAINER_NAME}" python -m mynet.apply_engine --uninstall` (с `|| true` и логированием предупреждения, чтобы не прервать удаление).
     - Иначе, если образ `mynet:latest` существует -> `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${SCRIPT_DIR}/configs:/app/configs" -v "${SCRIPT_DIR}/data:/app/data" "${IMAGE_NAME}" python -m mynet.apply_engine --uninstall`.
   - Остановить и удалить контейнер `mynet` (`docker rm -f "${CONTAINER_NAME}" 2>/dev/null || true`).
   - Вывести отчёт, что контейнер удалён, правила в Amnezia очищены, а локальные файлы `configs/` и `data/` на хосте сохранены (не удаляются принудительно без желания пользователя).

## Критерии готовности и проверка (Verification)
- [x] Созданы `Dockerfile`, `.dockerignore`, `setup-webui.sh` (с LF-переносами строк).
- [x] В `setup-webui.sh` отсутствуют любые флаги публикации портов (`-p`, `--publish`) в команде `docker run`.
- [x] Поддержаны все 4 режима: default (установка), `--pass`, `--update`, `--uninstall`.
- [x] Пароль в `--pass` передаётся через `stdin`, не попадает в аргументы `docker run`.
- [x] Команда проверки: `python -c "from pathlib import Path; b=Path('setup-webui.sh').read_bytes(); assert b'\r\n' not in b, 'CRLF found'; print('LF OK')"` и `bash -n setup-webui.sh` (если `bash` доступен в системе).

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `Dockerfile` (создан)
  - `.dockerignore` (создан)
  - `setup-webui.sh` (создан)
  - `tasks/task-4_3_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Создан `Dockerfile` на базе `python:3.12-alpine` с установкой только `docker-cli` (без `curl` и без сторонних `pip`-пакетов), `WORKDIR /app`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, копированием `mynet/` и `webui/`, созданием `/app/configs` и `/app/data`, метатегом `EXPOSE 8080`, `HEALTHCHECK` через встроенный `urllib.request` на `/api/health` с учётом `WEBUI_PORT`, и точкой входа `CMD ["python", "-m", "mynet"]`.
  - Создан `.dockerignore`, исключающий `.git`, `.gitignore`, `.obsidian`, `.pytest_cache`, `__pycache__`, `*.py[cod]`, `AGENTS.md`, `tasks/`, `tests/`, `docs/`, `configs/`, `data/`, `.env`, `cascade.env`, `.ui_secret`, `.ui_auth`, `.admin_initial_password`, `*.vpn`, `*share*.txt`, `_vpn_tmp.txt`, `*.tmp`, `*.tgz`, `.DS_Store`.
  - Создан `setup-webui.sh` (`#!/usr/bin/env bash`, `set -euo pipefail`, LF-переносы строк) с безопасной загрузкой поддерживаемых переменных из `.env` (`IPSET_UPDATE_INTERVAL`, `IPSET_FETCH_TIMEOUT`, `IPSET_MAX_RESPONSE_MB`, `HEALTHCHECK_INTERVAL`, `HEALTHCHECK_PING_TARGET`, `WEBUI_PORT`, `SESSION_TTL`), разбором режимов `install` (по умолчанию), `--pass <пароль>` / `--pass=<пароль>`, `--update`, `--uninstall`, `--help`/`-h`.
  - Реализованы проверки Docker CLI/daemon и наличия запущенного контейнера Amnezia (`amnezia-awg2` или `amnezia-awg`), безопасная подготовка `configs/`, `data/`, `.ui_secret` и `.admin_initial_password` на хосте с правами `600` (исключающая создание Docker-директорий вместо файлов и `EBUSY` при `os.replace` на bind-mounted одиночном файле `.ui_secret`), передача пароля в `--pass` строго через `stdin` (`python -m mynet.auth --set-password-stdin`), сохранение всех данных и секретов при `--update`.
  - Контейнер `mynet` запускается строго без `-p`/`--publish`/`--network host`; после запуска скрипт ждёт готовности `/api/health` (до 30 сек), читает `amnezia.gateway_ip` из `configs/settings.json` (фоллбэк `10.8.1.1`) и выводит сводку на русском.
  - В режиме `--uninstall` выполняется очистка объектов внутри Amnezia через `python -m mynet.apply_engine --uninstall` (через запущенный контейнер `mynet` или временный контейнер образа `mynet:latest`), удаление контейнера `mynet` и сохранение локальных `configs/` и `data/` на хосте.
- **Результат проверки**:
  - `python -c "from pathlib import Path; b=Path('setup-webui.sh').read_bytes(); assert b'\r\n' not in b, 'CRLF found'; print('LF OK')"` → `LF OK` (также подтверждено отсутствие `\r`/`\r\n` в `Dockerfile` и `.dockerignore`).
  - Статическая проверка всех 5 команд `docker run` в `setup-webui.sh`: подтверждено отсутствие `-p`, `--publish`, `-P`, `--publish-all`, `--network host`, подтверждено использование `--set-password-stdin`, наличие всех 4 режимов и баланс всех управляющих конструкций Bash (`if/fi=43`, `for+while/done=6`, `case/esac=2`).
  - Запуск `bash -n setup-webui.sh` в локальной Windows sandbox-среде недоступен из-за системных ограничений sandbox (`Git Bash`: `NtCreateDirectoryObject ... 0xC0000022`, WSL `bash.exe`: `E_ACCESSDENIED`); синтаксис и кавычки проверены вручную построчно и автоматическим статическим анализом.
- **Проблемы / блокеры** *(если есть)*:
  - Блокеров нет. При деплое на Linux (`Server1`) рекомендуется автоматически прогнать `bash -n setup-webui.sh` перед запуском.
