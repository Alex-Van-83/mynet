# Реестр спринтов и задач

Текущий спринт: `3`

## Спринт 3: Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API
Статус спринта: `in_progress`
Краткая цель: Реализовать полный автономный бэкенд MyNet на Python 3.12 (stdlib): SQLite-хранилище метрик (WAL, retention 240ч/90д) с защитой от сброса счётчиков, менеджер авторизации и подписанных cookie-сессий (`PBKDF2-HMAC-SHA256`, `.ui_secret`), фоновые наблюдатели (`IPSetUpdater`, `DockerEventsWatcher`), единый цикл `HealthMonitor` (`awg show all dump`, `ping -I mynetN`, автомат `ONLINE`/`OFFLINE` + `apply_routing_only`, `MYNET_STATS`, CPU/RAM/`conntrack`), полный REST API (26 эндпоинтов с маскированием секретных ключей и автоприменением под единым `lock`), а также единую точку входа `python -m mynet`.

| ID      | Файл                  | Краткое описание                                                                                                                                    | Изменяемые файлы (Scope)                                 | Depends on                | Статус    |
| :------ | :-------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------- | :------------------------ | :-------- |
| `3_1_1` | `tasks/task-3_1_1.md` | SQLite-хранилище метрик (`MetricsDB`, WAL): детальные точки (240ч), дневные агрегаты (90д), инциденты падений (90д), delta-защита, retention pruning | `mynet/metrics_db.py`, `tests/test_metrics_db.py`        | нет                       | `done` |
| `3_2_1` | `tasks/task-3_2_1.md` | Авторизация и сессии (`AuthManager`): PBKDF2-HMAC-SHA256 (`data/auth.json`), `.admin_initial_password`, `.ui_secret`, HMAC-cookie, смена пароля, CLI | `mynet/auth.py`, `tests/test_auth.py`                    | нет                       | `done` |
| `3_3_1` | `tasks/task-3_3_1.md` | Фоновые наблюдатели (`IPSetUpdater` и `DockerEventsWatcher`): автообновление URL-списков `ipset` и восстановление при старте `amnezia-awg*`          | `mynet/watchers.py`, `tests/test_watchers.py`            | нет                       | `done` |
| `3_4_1` | `tasks/task-3_4_1.md` | Единый цикл `HealthMonitor` и сборщик метрик: `awg show all dump`, `ping -I mynetN`, автомат `ONLINE`/`OFFLINE`, `MYNET_STATS`, CPU/RAM/`conntrack`  | `mynet/healthcheck.py`, `tests/test_healthcheck.py`      | `3_1_1`                   | `done` |
| `3_5_1` | `tasks/task-3_5_1.md` | REST API (ч. 1): `ThreadingHTTPServer`, cookie-auth, единый контракт ошибок, статика `webui/`, `/api/health`, `/api/auth/*`, `/api/dashboard`, `/api/metrics/*`, `/api/clients*`, `/api/status`, `/api/apply`, `/api/diagnostics` | `mynet/api.py`, `tests/test_api.py`                      | `3_1_1`, `3_2_1`, `3_4_1` | `done` |
| `3_5_2` | `tasks/task-3_5_2.md` | REST API (ч. 2): CRUD `/api/interfaces*` (импорт `.conf`/`vpn://`, маскирование ключей), `/api/tables*`, `/api/ipsets*` (`refresh`), `/api/routes*` и автоприменение под `lock` | `mynet/api.py`, `tests/test_api.py`                      | `3_5_1` (авто)            | `done` |
| `3_6_1` | `tasks/task-3_6_1.md` | Оркестратор сервиса и точка входа (`MyNetApp`, `python -m mynet`): первичная синхронизация, запуск фоновых циклов и HTTP-сервера, graceful shutdown | `mynet/app.py`, `mynet/__main__.py`, `tests/test_app.py` | `3_3_1`, `3_5_2`          | `done` |
| `3_7_1` | `tasks/task-3_7_1.md` | Финальная проверка всех unit-тестов (Спринты 1–3), аудит секретов, `git commit`/`push` и строго `read-only` проверка метрик/утилит на `Server1`      | Git / `Server1` (строго `read-only`)                     | `3_6_1`                   | `in_progress` |

---

## Спринт 2: Менеджер IP-списков (`ipset`), upstream-туннели и идемпотентный сетевой движок (`apply engine` + `uninstall`)
Статус спринта: `done`
Краткая цель: Реализовать менеджер IP-списков со скачиванием по HTTP/HTTPS с лимитами, кэшированием `.zone`, отдельными runtime-статусами и атомарным `ipset swap`, менеджер жизненного цикла upstream-туннелей `mynetN`, детерминированный планировщик/исполнитель правил `ip route`/`ip rule`/`iptables` (`CONNMARK`, Round-Robin, Kill-Switch, `TCPMSS`, Web-UI `DNAT`+`MASQUERADE`+`FORWARD`, `MYNET_STATS`), а также идемпотентный оркестратор `ApplyEngine` с полным `uninstall` и диагностикой.

| ID      | Файл                  | Краткое описание                                                                                                                      | Изменяемые файлы (Scope)                                                      | Depends on               | Статус |
| :------ | :-------------------- | :------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------------- | :----------------------- | :----- |
| `2_1_1` | `tasks/task-2_1_1.md` | Константы сетевой схемы + поддержка `stdin`, `ensure_ipset_installed` и `get_default_gateway` в Docker-клиенте                        | `mynet/constants.py`, `mynet/docker_amnezia.py`, `tests/test_docker_amnezia.py` | нет                      | `done` |
| `2_2_1` | `tasks/task-2_2_1.md` | Менеджер IP-списков (`IPSetManager`): скачивание URL с лимитами, кэш `.zone`, runtime-статусы `status.json` и атомарный `ipset swap`  | `mynet/ipset_manager.py`, `tests/test_ipset_manager.py`                       | `2_1_1`                  | `done` |
| `2_3_1` | `tasks/task-2_3_1.md` | Менеджер upstream-туннелей (`TunnelManager`): `mynetN` (ядро / `amneziawg-go`), `awg setconf`, `rp_filter=2`, антипетлевой `/32`, teardown | `mynet/tunnels.py`, `tests/test_tunnels.py`                                   | `2_1_1`                  | `done` |
| `2_4_1` | `tasks/task-2_4_1.md` | Сетевой планировщик и исполнитель (`net_rules`): `CONNMARK`, `ip route`/`ip rule`, `iptables -w 5`, Round-Robin, Kill-Switch, `MYNET_STATS` | `mynet/net_rules.py`, `tests/test_net_rules.py`                               | `2_1_1`                  | `done` |
| `2_5_1` | `tasks/task-2_5_1.md` | Идемпотентный оркестратор `ApplyEngine`, быстрый `apply_routing_only`, полный `uninstall`, сбор диагностики и CLI                      | `mynet/apply_engine.py`, `tests/test_apply_engine.py`                         | `2_2_1`, `2_3_1`, `2_4_1` | `done` |
| `2_6_1` | `tasks/task-2_6_1.md` | Финальная проверка всех unit-тестов, аудит секретов, `git commit`/`push` и строго `read-only` проверка окружения/диагностики на `Server1` | Git / `Server1` (строго `read-only`)                                          | `2_5_1`                  | `done` |

---

## Спринт 1: Ядро конфигурации, парсер AWG и синхронизация с Amnezia
Статус спринта: `done`
Краткая цель: Реализовать базовое протестированное ядро на Python 3.12 (stdlib): конфигурацию окружения, парсер/генератор AmneziaWG v1/v2 (`.conf` и `vpn://...`), валидацию доменных сущностей и ссылочной целостности, потокобезопасное хранилище `configs/settings.json` и модуль автообнаружения контейнера Amnezia и синхронизации клиентов.

| ID      | Файл                    | Краткое описание                                                                                         | Изменяемые файлы (Scope)                                                                                   | Depends on               | Статус |
| :------ | :---------------------- | :------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------- | :----------------------- | :----- |
| `1_1_1` | `tasks/task-1_1_1.md`   | Каркас пакета `mynet`, актуализация `.gitignore`, системные константы, классы ошибок и `env`-конфигурация | `.gitignore`, `mynet/__init__.py`, `mynet/constants.py`, `mynet/env.py`, `tests/__init__.py`, `tests/test_env.py` | нет                      | `done` |
| `1_2_1` | `tasks/task-1_2_1.md`   | Парсер `.conf` и `vpn://...` (AmneziaWG v1/v2), проверка совместимости и генератор `mynetN.conf`         | `mynet/awg_config.py`, `tests/test_awg_config.py`                                                          | `1_1_1`                  | `done` |
| `1_3_1` | `tasks/task-1_3_1.md`   | Валидация доменных сущностей (`interfaces`, `tables`, `ipsets`, `routes`) и ссылочной целостности (`409`) | `mynet/validation.py`, `tests/test_validation.py`                                                          | `1_1_1`                  | `done` |
| `1_3_2` | `tasks/task-1_3_2.md`   | Потокобезопасное хранилище `configs/settings.json` (`SettingsStore`: `RLock`, атомарный `os.replace`, CRUD) | `mynet/store.py`, `tests/test_store.py`                                                                    | `1_3_1` (авто)           | `done` |
| `1_4_1` | `tasks/task-1_4_1.md`   | Клиент Docker/Amnezia: автообнаружение параметров контейнера `amnezia-awg*` и синхронизация `clients`    | `mynet/docker_amnezia.py`, `tests/test_docker_amnezia.py`                                                  | `1_1_1`                  | `done` |
| `1_5_1` | `tasks/task-1_5_1.md`   | Финальная проверка unit-тестов, аудит секретов, `git commit`/`push` и read-only проверка на `Server1`    | Git / `Server1` (read-only проверка автообнаружения)                                                       | `1_2_1`, `1_3_2`, `1_4_1` | `done` |

---

## Спринт 0: Техническая спецификация MyNet
Статус спринта: `done`
Краткая цель: Структурировать и формализовать требования из черновика `docs/spec.md` в полноценную техническую спецификацию `docs/specification.md` (включая JSON-схему `configs/settings.json` и базовый список REST API эндпоинтов) перед началом первого спринта разработки.

| ID      | Файл                    | Краткое описание                                                                         | Изменяемые файлы (Scope) | Depends on        | Статус |
| :------ | :---------------------- | :--------------------------------------------------------------------------------------- | :----------------------- | :---------------- | :----- |
| `0_1_1` | `tasks/task-0_1_1.md`   | Сформировать структурированную техническую спецификацию в `docs/specification.md`        | `docs/specification.md`  | нет               | `done` |
| `0_1_2` | `tasks/task-0_1_2.md`   | Внести 7 сетевых и инфраструктурных уточнений по итогам ревью в `docs/specification.md`  | `docs/specification.md`  | `0_1_1` (авто)    | `done` |
| `0_1_3` | `tasks/task-0_1_3.md`   | Исключить возврат ответных пакетов клиентам в upstream-туннель (`restore-mark` только с `awg0` + `ip rule to <subnet> lookup main`) | `docs/specification.md`  | `0_1_2` (авто)    | `done` |
| `0_1_4` | `tasks/task-0_1_4.md`   | Внести 5 финальных сетевых и ядерных уточнений по итогам ревью в `docs/specification.md` | `docs/specification.md`  | `0_1_3` (авто)    | `done` |
