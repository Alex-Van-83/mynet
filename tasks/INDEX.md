# Реестр спринтов и задач

Текущий спринт: `14`

## Спринт 14: Документация проекта и руководство для ИИ-агента (`README.md`)
Статус спринта: `in_progress`
Краткая цель: Создать подробный русскоязычный `README.md` с полным описанием проекта MyNet, инструкцией по установке и работе в Web-UI, а также пошаговым руководством по управлению сервером для ИИ-агентов (включая слабые модели), проверить безопасность и отправить в `origin/main` с обновлением `Server1` через `git pull`.

| ID       | Файл                   | Краткое описание                                                                                                  | Изменяемые файлы (Scope) | Depends on | Статус        |
| :------- | :--------------------- | :---------------------------------------------------------------------------------------------------------------- | :----------------------- | :--------- | :------------ |
| `14_1_1` | `tasks/task-14_1_1.md` | Создать подробный `README.md` (описание проекта, установка, Web-UI и пошаговый раздел для ИИ-агента по REST API)  | `README.md`              | нет        | `done`        |
| `14_2_1` | `tasks/task-14_2_1.md` | Аудит безопасности `README.md`, `git commit`/`push` в `origin/main` и обновление `Server1` командой `git pull`    | Git / `Server1`          | `14_1_1`   | `in_progress` |

---

## Спринт 13: 3D-матрица «Клиент × Маршрут × Туннель» (32-битный `CONNMARK`), дерево «Таблица → Туннели» и мультифильтры (`ADR-005`)
Статус спринта: `done`
Краткая цель: Реализовать `ADR-005` из `docs/specification.md`: 32-битные счётчики `(route_mark | tunnel.fwmark)/0xffffffff` в `MYNET_STATS` (`net_rules.py`, `apply_engine.py`), безопасную in-place миграцию `MetricsDB` на 3D-ключ `(client_id, direction_id, interface_id)`, дерево «Таблица → Туннели» (+ «Без таблицы») и группированные графики скорости/объёма по таблицам и туннелям в `HealthMonitor`/REST API и на Дашборде с мультифильтрами клиентов и маршрутов, покрыть автотестами и задеплоить на `Server1`.

| ID       | Файл                   | Краткое описание                                                                                                                               | Изменяемые файлы (Scope)                                                                                                  | Depends on         | Статус        |
| :------- | :--------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------ | :----------------- | :------------ |
| `13_1_1` | `tasks/task-13_1_1.md` | 32-битные счётчики `(route_mark \| tunnel.fwmark)/0xffffffff` в `MYNET_STATS`, `interface_stats_map` и 3D `StatsSnapshot` + unit-тесты         | `mynet/constants.py`, `mynet/net_rules.py`, `mynet/apply_engine.py`, `tests/test_net_rules.py`, `tests/test_apply_engine.py` | нет                | `done`        |
| `13_2_1` | `tasks/task-13_2_1.md` | Безопасная 2D→3D миграция `MetricsDB` (`interface_id`), `group_by="interface"` и 3D-выборки (`totals`/`direction_interface_history`) + тесты  | `mynet/metrics_db.py`, `tests/test_metrics_db.py`                                                                         | нет                | `done`        |
| `13_4_1` | `tasks/task-13_4_1.md` | Web-UI ч.1: метод `api.getMetricsTunnelsTree()` в `api.js` и стили раскрываемого дерева таблиц/туннелей в `styles.css`                         | `webui/js/api.js`, `webui/css/styles.css`                                                                                 | нет                | `done`        |
| `13_3_1` | `tasks/task-13_3_1.md` | 3D-учёт в `HealthMonitor`, `get_tunnels_tree_snapshot`, эндпоинты `/api/metrics/tunnels-tree` и `history?type=tunnels_traffic` + unit-тесты    | `mynet/healthcheck.py`, `mynet/api.py`, `tests/test_healthcheck.py`, `tests/test_api.py`                                  | `13_1_1`, `13_2_1` | `done`        |
| `13_4_2` | `tasks/task-13_4_2.md` | Web-UI ч.2: дерево «Таблица → Туннели», мультифильтры и график «По таблицам / По туннелям» (Скорость/Объём/RTT/Потери) на Дашборде + тесты     | `webui/js/views/dashboard.js`, `tests/test_webui.py`                                                                      | `13_3_1`, `13_4_1` | `done`        |
| `13_5_1` | `tasks/task-13_5_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push`, обновление `Server1` и проверка 32-битных `MYNET_SC_*` и миграции БД       | Git / `Server1`                                                                                                           | `13_4_2`           | `blocked`     |
| `13_6_1` | `tasks/task-13_6_1.md` | Хотфикс парсера `_STATS_CONNMARK_RE`: опциональная маска (реальный `iptables -L -vnx` опускает `/0xffffffff`) + unit-тест                      | `mynet/net_rules.py`, `tests/test_net_rules.py`                                                                           | нет                | `done`        |
| `13_7_1` | `tasks/task-13_7_1.md` | Полный прогон unit-тестов, `git commit`/`push` хотфикса `13_6_1`, обновление `Server1` и проверка живых `interface_id` в `data/metrics.db`    | Git / `Server1`                                                                                                           | `13_6_1`           | `done`        |

---

## Спринт 12: Матрица трафика «Клиент × Маршрут» (`↓ RX / ↑ TX`, 90 дней) и автосинхронизация клиентов (`ADR-004`)
Статус спринта: `done`
Краткая цель: Реализовать `ADR-004` из `docs/specification.md`: двухуровневое дерево счётчиков `MYNET_STATS` (`IN`/`OUT` → `MYNET_SCI_*`/`MYNET_SCO_*` + `OTHER`) без дублирования `ipset`/`MYNET_CLASSIFY`, 3-уровневое хранение в SQLite (`48ч` raw / `90д` hourly+daily), полную фоновую автосинхронизацию новых/удалённых/переименованных клиентов в `HealthMonitor`, расширение REST API, графики скорости и объёма на Дашборде и в «Клиентах», колонку трафика в «Маршрутах», автотесты и выкатку на `Server1` с пересборкой `iptables`.

| ID       | Файл                   | Краткое описание                                                                                                                      | Изменяемые файлы (Scope)                                                                                                  | Depends on       | Статус        |
| :------- | :--------------------- | :------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------ | :--------------- | :------------ |
| `12_1_1` | `tasks/task-12_1_1.md` | Двухуровневое дерево счётчиков `MYNET_STATS` (`Клиент × Маршрут`, `RX/TX`) в `net_rules.py`, `client_stats_map` в `apply_engine.py`   | `mynet/constants.py`, `mynet/net_rules.py`, `mynet/apply_engine.py`, `tests/test_net_rules.py`, `tests/test_apply_engine.py` | нет              | `done`        |
| `12_2_1` | `tasks/task-12_2_1.md` | 3-уровневое хранилище матрицы «Клиент × Маршрут» (`48ч` raw / `90д` hourly+daily) и автовыбор гранулярности в `MetricsDB` + тесты      | `mynet/metrics_db.py`, `tests/test_metrics_db.py`                                                                         | нет              | `done`        |
| `12_4_1` | `tasks/task-12_4_1.md` | Web-UI ч.1: стековые столбцы объёма в `charts.js`, API-методы в `api.js`, колонка трафика в `routes.js` и стили в `styles.css`         | `webui/js/charts.js`, `webui/js/api.js`, `webui/js/views/routes.js`, `webui/css/styles.css`                               | нет              | `done`        |
| `12_3_1` | `tasks/task-12_3_1.md` | Сбор матрицы `client_routes`, полная автосинхронизация клиентов в `HealthMonitor` и расширение REST API (`api.py`) + unit-тесты        | `mynet/healthcheck.py`, `mynet/api.py`, `tests/test_healthcheck.py`, `tests/test_api.py`                                  | `12_1_1`, `12_2_1` | `done`        |
| `12_4_2` | `tasks/task-12_4_2.md` | Web-UI ч.2: графики скорости/объёма «Клиент × Маршрут» (`90д`) на Дашборде и в «Клиентах», фикс `↓/↑`, автотесты в `test_webui.py`    | `webui/js/views/dashboard.js`, `webui/js/views/clients.js`, `tests/test_webui.py`                                         | `12_3_1`, `12_4_1` | `done`        |
| `12_5_1` | `tasks/task-12_5_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push`, обновление `Server1` и проверка пересборки `iptables MYNET_SC_*`  | Git / `Server1`                                                                                                           | `12_4_2`         | `done`        |
| `12_6_1` | `tasks/task-12_6_1.md` | Стековый линейный график с областями (`renderStackedAreaChart`) для объёма трафика на Дашборде и в «Клиентах» + автотесты             | `webui/js/charts.js`, `webui/js/views/dashboard.js`, `webui/js/views/clients.js`, `tests/test_webui.py`                   | нет              | `done`        |
| `12_7_1` | `tasks/task-12_7_1.md` | Деплой `12_6_1` (отменён пользователем, объединён с `12_9_1`)                                                                         | Git / `Server1`                                                                                                           | `12_6_1`         | `skipped`     |
| `12_8_1` | `tasks/task-12_8_1.md` | Группировка (`route`/`client`) и множественные фильтры клиентов и маршрутов в `MetricsDB` и REST API (`api.py`) + unit-тесты          | `mynet/metrics_db.py`, `mynet/api.py`, `tests/test_metrics_db.py`, `tests/test_api.py`                                    | нет              | `done`        |
| `12_8_2` | `tasks/task-12_8_2.md` | Переключатель «По маршрутам / По клиентам» и мультивыбор клиентов и маршрутов на Дашборде + стили и автотесты `test_webui.py`         | `webui/js/views/dashboard.js`, `webui/css/styles.css`, `tests/test_webui.py`                                              | `12_8_1`         | `done`        |
| `12_9_1` | `tasks/task-12_9_1.md` | Финальная проверка, аудит безопасности, `git commit`/`push` (`12_6_1`+`12_8_1`+`12_8_2`) и обновление `Server1`                       | Git / `Server1`                                                                                                           | `12_8_2`         | `done`        |

---

## Спринт 11: Умный автоприоритет при создании маршрута в Web-UI (`ADR-003`)
Статус спринта: `done`
Краткая цель: Реализовать `ADR-003` из `docs/specification.md`: резервирование диапазонов приоритетов при создании нового маршрута в Web-UI (`0..100` для `DROP`, от `110` для точечных `TABLE`/`DIRECT`, `1000+` для широких catch-all правил), динамический пересчёт в модалке до ручного редактирования, автоподстановку при пустом поле, автотесты и выкатку на `Server1`.

| ID       | Файл                   | Краткое описание                                                                                                                      | Изменяемые файлы (Scope)                                                      | Depends on | Статус |
| :------- | :--------------------- | :------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------------- | :--------- | :----- |
| `11_1_1` | `tasks/task-11_1_1.md` | Модуль `route_priority.js` (`0..100` DROP, `110+` TABLE/DIRECT, `1000+` catch-all), интеграция в `routes.js` и автотесты `test_webui.py` | `webui/js/route_priority.js`, `webui/js/views/routes.js`, `tests/test_webui.py` | нет        | `done` |
| `11_2_1` | `tasks/task-11_2_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push` и обновление целевого сервера (`setup-webui.sh --update`)          | Git / `Server1`                                                               | `11_1_1`   | `done` |

---

## Спринт 10: Автоматическое ожидание готовности `awg0` и синхронизация при смене подсети Amnezia
Статус спринта: `done`
Краткая цель: Реализовать ADR-002 из `docs/specification.md`: исключить гонку при пересоздании контейнера `amnezia-awg*` с новой подсетью за счёт ожидания готовности живого интерфейса `awg0`/`wg0` в `DockerEventsWatcher`, фоновой детекции смены `gateway_ip`/`subnet` в `HealthMonitor` с автоматическим полным переприменением правил и перевода `dnsmasq` на `bind-dynamic` + `interface=<awg0>`.

| ID       | Файл                   | Краткое описание                                                                                                               | Изменяемые файлы (Scope)                                                                                     | Depends on | Статус |
| :------- | :--------------------- | :----------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------- | :--------- | :----- |
| `10_1_1` | `tasks/task-10_1_1.md` | Добавить `probe_live_gateway_and_subnet` и `wait_for_amnezia_interface` в `AmneziaDockerClient` + unit-тесты                   | `mynet/docker_amnezia.py`, `tests/test_docker_amnezia.py`                                                    | нет        | `done` |
| `10_2_1` | `tasks/task-10_2_1.md` | Ожидание готовности `awg0` в `DockerEventsWatcher.recover_amnezia` и детекция смены подсети в `HealthMonitor` + unit-тесты     | `mynet/watchers.py`, `mynet/healthcheck.py`, `tests/test_watchers.py`, `tests/test_healthcheck.py`           | `10_1_1`   | `done` |
| `10_3_1` | `tasks/task-10_3_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push` и обновление `Server1` (`setup-webui.sh --update`)          | Git / `Server1`                                                                                              | `10_2_1`   | `done` |
| `10_4_1` | `tasks/task-10_4_1.md` | Перевести `dnsmasq` на `bind-dynamic` + `interface=<awg0>` вместо `bind-interfaces` + жёсткого `gateway_ip` + unit-тесты       | `mynet/dns_manager.py`, `tests/test_dns_manager.py`                                                          | нет        | `done` |
| `10_5_1` | `tasks/task-10_5_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push` и обновление `Server1` (проверка запуска `dnsmasq`)         | Git / `Server1`                                                                                              | `10_4_1`   | `done` |

---

## Спринт 9: `read-only` диагностика недоступности MyNet (`10.8.1.0:8080`) на `Server1`
Статус спринта: `done`
Краткая цель: Провести строго `read-only` диагностику контейнеров `mynet` и `amnezia-*`, Docker-сетей, логов `mynet`, правил `iptables`/`ip rule`/`ip route` и доступности Web-UI (`10.8.1.0:8080`) на `Server1` после обновления конфигурации Amnezia.

| ID      | Файл                  | Краткое описание                                                                                                       | Изменяемые файлы (Scope)                    | Depends on | Статус |
| :------ | :-------------------- | :--------------------------------------------------------------------------------------------------------------------- | :------------------------------------------ | :--------- | :----- |
| `9_1_1` | `tasks/task-9_1_1.md` | `read-only` диагностика `mynet`, `amnezia-*`, Docker-сетей, логов и правил `iptables` на `Server1`                     | `tasks/task-9_1_1.md` (`Server1` read-only) | нет        | `done` |

---

## Спринт 8: Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`)
Статус спринта: `done`
Краткая цель: Реализовать архитектурное решение `v1.1 / ADR-001` из `docs/specification.md`: сущность `domain_groups` (ручные домены + URL с нормализацией), режимы `mode: "static" | "dynamic"` (`dynamic_ttl`, `flush`, живой счётчик из ядра) для `ipsets`, изолированный `dnsmasq` и прозрачный `REDIRECT :53` с глобальным тумблером `dns.enabled` (по умолчанию `false`), REST API, вкладку «Доменные группы» и настройки DNS в Web-UI, покрыть unit-тестами и развернуть на `Server1`.

| ID      | Файл                  | Краткое описание                                                                                                       | Изменяемые файлы (Scope)                                                                                                      | Depends on                | Статус        |
| :------ | :-------------------- | :--------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------- | :------------------------ | :------------ |
| `8_1_1` | `tasks/task-8_1_1.md` | Константы, `env`, валидация (`domain_groups`, `dns`, `ipsets.mode`) и `SettingsStore` + unit-тесты                    | `mynet/constants.py`, `mynet/env.py`, `mynet/validation.py`, `mynet/store.py`, `tests/test_env.py`, `tests/test_validation.py`, `tests/test_store.py` | нет                       | `done`        |
| `8_2_1` | `tasks/task-8_2_1.md` | Строго `read-only` проверка окружения для `dnsmasq` и `ipset timeout` в `amnezia-awg2` на `Server1`                   | `tasks/task-8_2_1.md` (`Server1` read-only)                                                                                   | нет                       | `done`        |
| `8_3_1` | `tasks/task-8_3_1.md` | `DomainGroupManager`, `DnsManager` (`dnsmasq`) и `ensure_dnsmasq_installed` в `AmneziaDockerClient` + unit-тесты       | `mynet/docker_amnezia.py`, `mynet/domain_groups.py`, `mynet/dns_manager.py`, `tests/test_docker_amnezia.py`, `tests/test_domain_groups.py`, `tests/test_dns_manager.py` | `8_1_1`                   | `done`        |
| `8_4_1` | `tasks/task-8_4_1.md` | Поддержка `mode: "dynamic"` (`timeout`, `flush`, живой счётчик из ядра) в `IPSetManager` и `REDIRECT :53` в `net_rules` | `mynet/ipset_manager.py`, `mynet/net_rules.py`, `tests/test_ipset_manager.py`, `tests/test_net_rules.py`                      | `8_1_1`                   | `done`        |
| `8_5_1` | `tasks/task-8_5_1.md` | Интеграция в `ApplyEngine`, `watchers.py` (`IPSetUpdater`), REST API (`api.py`) и `MyNetApp` (`app.py`) + unit-тесты   | `mynet/apply_engine.py`, `mynet/watchers.py`, `mynet/api.py`, `mynet/app.py`, `tests/test_apply_engine.py`, `tests/test_watchers.py`, `tests/test_api.py`, `tests/test_app.py` | `8_3_1`, `8_4_1`          | `done`        |
| `8_6_1` | `tasks/task-8_6_1.md` | Web-UI ч.1: API-клиент (`/api/domain-groups*`, `/api/dns`, `flush`), навигация (`index.html`, `main.js`) и `domain_groups.js` | `webui/index.html`, `webui/js/api.js`, `webui/js/main.js`, `webui/js/views/domain_groups.js`                                  | нет                       | `done`        |
| `8_7_1` | `tasks/task-8_7_1.md` | Web-UI ч.2: режимы Статический/Динамический и «Очистить IP» в `ipsets.js`, блок DNS с тумблером в `diagnostics.js`, тесты | `webui/js/views/ipsets.js`, `webui/js/views/diagnostics.js`, `tests/test_webui.py`                                            | `8_6_1`                   | `done`        |
| `8_8_1` | `tasks/task-8_8_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push` и обновление `Server1` (`setup-webui.sh --update`)  | Git / `Server1`                                                                                                               | `8_2_1`, `8_5_1`, `8_7_1` | `done`        |

---

## Спринт 7: Диагностика `MYNET_STATS` с флагами `iptables -t mangle -L -n -v`
Статус спринта: `done`
Краткая цель: Изменить команду диагностической секции `iptables_mangle_stats` (вкладка `MYNET_STATS` в Web-UI) на `iptables -w 5 -t mangle -L -n -v` для отображения счётчиков всех цепочек таблицы `mangle`, обновить unit-тесты и развернуть изменения на `Server1`.

| ID      | Файл                  | Краткое описание                                                                                         | Изменяемые файлы (Scope)                                             | Depends on | Статус |
| :------ | :-------------------- | :------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------- | :--------- | :----- |
| `7_1_1` | `tasks/task-7_1_1.md` | Заменить команду секции `iptables_mangle_stats` на `iptables -w 5 -t mangle -L -n -v` и обновить тесты   | `mynet/apply_engine.py`, `tests/test_apply_engine.py`, `tests/test_api.py` | нет        | `done` |
| `7_2_1` | `tasks/task-7_2_1.md` | Полный прогон unit-тестов, аудит безопасности, `git commit`/`push` и обновление `Server1`                | Git / `Server1`                                                      | `7_1_1`    | `done` |

---

## Спринт 6: `read-only` аудит маршрутизации в контейнере Amnezia на `Server1`
Статус спринта: `done`
Краткая цель: Провести строго `read-only` диагностику сетевых интерфейсов, таблиц маршрутизации, `ip rule`, `iptables`, `ipset`, `sysctl` и активной конфигурации MyNet внутри контейнера Amnezia на `Server1`.

| ID      | Файл                  | Краткое описание                                                                                         | Изменяемые файлы (Scope)                    | Depends on | Статус |
| :------ | :-------------------- | :------------------------------------------------------------------------------------------------------- | :------------------------------------------ | :--------- | :----- |
| `6_1_1` | `tasks/task-6_1_1.md` | `read-only` аудит маршрутизации, `ip rule`, `iptables`, `ipset` и туннелей в контейнере Amnezia на `Server1` | `tasks/task-6_1_1.md` (`Server1` read-only) | нет        | `done` |

---

## Спринт 5: Очистка устаревших `ipset`-наборов на `Server1`
Статус спринта: `done`
Краткая цель: Безопасно удалить устаревшие наборы `ipset` (`ru`, `dg_youtube`, `youtube`) с `References: 0` внутри контейнера Amnezia на `Server1` и провести `read-only` аудит старых cron/systemd-задач, которые могли бы их пересоздавать.

| ID      | Файл                  | Краткое описание                                                                                         | Изменяемые файлы (Scope)    | Depends on | Статус |
| :------ | :-------------------- | :------------------------------------------------------------------------------------------------------- | :-------------------------- | :--------- | :----- |
| `5_1_1` | `tasks/task-5_1_1.md` | Удалить устаревшие `ipset` (`ru`, `dg_youtube`, `youtube`) на `Server1` и проверить старые cron/таймеры | `Server1` (контейнер Amnezia) | нет        | `done` |

---

## Спринт 4: Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`
Статус спринта: `done`
Краткая цель: Реализовать автономный русскоязычный Web-UI (`webui/`) без внешних CDN в утверждённом дизайне Stitch (единые полноширинные таблицы и центрированные модальные окна добавления/редактирования по двойному клику, локальные интерактивные графики, 26 REST API эндпоинтов), собрать Docker-образ (`Dockerfile`, `.dockerignore`) и скрипт управления `setup-webui.sh` (`default`, `--pass`, `--update`, `--uninstall`, строго без публикации порта на хост), покрыть автотестами и выполнить боевое развёртывание на `Server1`.

| ID       | Файл                   | Краткое описание                                                                                                                                         | Изменяемые файлы (Scope)                                                                                                      | Depends on                         | Статус        |
| :------- | :--------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------- | :--------------------------------- | :------------ |
| `4_1_1`  | `tasks/task-4_1_1.md`  | Каркас SPA, CSS-тема Stitch без CDN, общие UI-компоненты (унифицированные таблицы, модалки, тосты), inline SVG-иконки и REST API клиент (26 эндпоинтов)  | `webui/index.html`, `webui/css/styles.css`, `webui/js/api.js`, `webui/js/ui.js`, `webui/js/icons.js`, `webui/favicon.svg`     | нет                                | `done`        |
| `4_2_1`  | `tasks/task-4_2_1.md`  | Автономный локальный SVG-движок графиков без CDN (скорость/RTT туннелей, CPU/RAM/conntrack сервера, разбивка по маршрутам, интерактивные тултипы)        | `webui/js/charts.js`                                                                                                          | нет                                | `done`        |
| `4_3_1`  | `tasks/task-4_3_1.md`  | Контейнеризация и деплой-скрипт: `Dockerfile` (`python:3.12-alpine` + `docker-cli`), `.dockerignore` и `setup-webui.sh` (`default`/`--pass`/`--update`/`--uninstall`) | `Dockerfile`, `.dockerignore`, `setup-webui.sh`                                                                               | нет                                | `done`        |
| `4_4_1`  | `tasks/task-4_4_1.md`  | Экран авторизации (`login.js`) и экран «Дашборд и мониторинг» (`dashboard.js`): KPI, статусы туннелей, графики `/api/metrics/history`, маршруты, инциденты | `webui/js/views/login.js`, `webui/js/views/dashboard.js`                                                                      | `4_1_1`, `4_2_1`                   | `done`        |
| `4_5_1`  | `tasks/task-4_5_1.md`  | Вкладки «Туннели» (`tunnels.js`) и «Таблицы балансировки» (`tables.js`) с унифицированными таблицами и модалками добавления/редактирования по double-click | `webui/js/views/tunnels.js`, `webui/js/views/tables.js`                                                                       | `4_1_1`                            | `done`        |
| `4_6_1`  | `tasks/task-4_6_1.md`  | Вкладки «IP-списки» (`ipsets.js`) и «Маршруты» (`routes.js`) с унифицированными таблицами, строкой правила по умолчанию и модалками по double-click      | `webui/js/views/ipsets.js`, `webui/js/views/routes.js`                                                                        | `4_1_1`                            | `done`        |
| `4_7_1`  | `tasks/task-4_7_1.md`  | Вкладки «Клиенты» (`clients.js`, без KPI-карточек, read-only модалка по double-click) и «Диагностика и настройки» (`diagnostics.js`: терминал, env, пароль) | `webui/js/views/clients.js`, `webui/js/views/diagnostics.js`                                                                  | `4_1_1`                            | `done`        |
| `4_8_1`  | `tasks/task-4_8_1.md`  | Главный контроллер и роутер SPA (`webui/js/main.js`): сессия, навигация, кнопка «Применить правила», глобальное автообновление, мобильное меню, выход    | `webui/js/main.js`                                                                                                            | `4_4_1`, `4_5_1`, `4_6_1`, `4_7_1` | `done`        |
| `4_9_1`  | `tasks/task-4_9_1.md`  | Автотесты Web-UI (0 внешних CDN, целостность ES-модулей, раздача статики и SPA-fallback) и тесты `Dockerfile`/`.dockerignore`/`setup-webui.sh`           | `tests/test_webui.py`, `tests/test_deploy_scripts.py`                                                                         | `4_3_1`, `4_8_1`                   | `done`        |
| `4_10_1` | `tasks/task-4_10_1.md` | Финальная проверка всех unit-тестов (Спринты 1–4), аудит безопасности, `git commit`/`push` и боевое развёртывание на `Server1`                           | Git / `Server1`                                                                                                               | `4_9_1`                            | `done`        |
| `4_11_1` | `tasks/task-4_11_1.md` | Бэкенд первого входа без пароля: `AuthManager.setup_initial_password()` (`409` если задан), `POST /api/auth/setup`, `PASSWORD_NOT_CONFIGURED`, unit-тесты | `mynet/auth.py`, `mynet/api.py`, `tests/test_auth.py`, `tests/test_api.py`                                                    | нет                                | `done`        |
| `4_12_1` | `tasks/task-4_12_1.md` | Фронтенд первого входа без пароля: `api.setupPassword()`, двухрежимный `login.js` (`setup`/`login`), автоопределение `password_configured` в `main.js`   | `webui/js/api.js`, `webui/js/views/login.js`, `webui/js/main.js`, `tests/test_webui.py`                                       | нет                                | `done`        |
| `4_13_1` | `tasks/task-4_13_1.md` | Убрать автогенерацию `.admin_initial_password` из `setup-webui.sh` (сохранив `--pass`), актуализировать `docs/specification.md` и `tests/test_deploy_scripts.py` | `setup-webui.sh`, `docs/specification.md`, `tests/test_deploy_scripts.py`                                                     | нет                                | `done`        |
| `4_14_1` | `tasks/task-4_14_1.md` | Финальная проверка всех unit-тестов, аудит безопасности, `git commit`/`push`, обновление `Server1` и сброс автосгенерированного пароля на `Server1`      | Git / `Server1`                                                                                                               | `4_11_1`, `4_12_1`, `4_13_1`       | `done`        |

---

## Спринт 3: Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API
Статус спринта: `done`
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
| `3_7_1` | `tasks/task-3_7_1.md` | Финальная проверка всех unit-тестов (Спринты 1–3), аудит секретов, `git commit`/`push` и строго `read-only` проверка метрик/утилит на `Server1`      | Git / `Server1` (строго `read-only`)                     | `3_6_1`                   | `done` |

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
