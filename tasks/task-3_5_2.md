# Задача 3_5_2: REST API (часть 2 — CRUD сущностей, импорт AWG, маскирование ключей и автоприменение)

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_5`
- **Подзадача**: `2`
- **Статус**: `done`
- **Depends on**: `3_5_1` (авто)

## Контекст и цель
В `3_5_1` создан каркас HTTP-сервера `mynet/api.py`, авторизация и read/monitoring/system эндпоинты.
В этой подзадаче необходимо завершить реализацию полного контракта REST API из раздела 10 `docs/specification.md`, добавив все CRUD-эндпоинты для четырёх доменных сущностей (`interfaces`, `tables`, `ipsets`, `routes`) с:
- импортом `.conf` и `vpn://...` через `parse_awg_config`;
- **маскированием секретных ключей** (`private_key`, `preshared_key`) в ответах `GET`/`POST`/`PUT`/`PATCH` (возвращать флаги `has_private_key`, `has_preshared_key` вместо открытых ключей) и поддержкой обновления метаданных туннеля (`name`, `ping_target`, `enabled`) в `PUT /api/interfaces/{id}` без обязательной повторной передачи ключей;
- автоматическим применением изменений под единым `apply_engine.lock` (с сохранением дельт `MYNET_STATS` через `on_before_iptables_flush=health_monitor.handle_pre_flush_stats`);
- строгой проверкой ссылочной целостности (`409 Conflict` со списком `used_by` при попытке удалить используемый `interface`, `table` или `ipset`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/api.py` — добавление всех CRUD-эндпоинтов (`interfaces`, `tables`, `ipsets`, `routes`), санитизации секретных ключей и автоприменения.
- `tests/test_api.py` — расширение набора HTTP-тестов на все CRUD-эндпоинты, маскирование ключей, валидацию (`400`), `404`, `409 Conflict`, `POST /api/ipsets/{id}/refresh`, `toggle` и автоприменение.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 4.1–4.4, 9, 10.
- `mynet/awg_config.py` — `parse_awg_config`.
- `mynet/store.py` — CRUD-методы `SettingsStore` и `get_interface_warnings`, `get_route_warnings`.
- `mynet/ipset_manager.py` — `IPSetManager` (`sync_ipset`, `enrich_ipsets_with_status`, `remove_ipset_files`).
- `mynet/apply_engine.py` — `ApplyEngine`.
- `mynet/healthcheck.py` — `HealthMonitor` (`notify_tunnels_started`, `get_tunnel_online_map`, `handle_pre_flush_stats`).

## Что нужно сделать (ТЗ)

1. **Маскирование секретных ключей туннелей**:
   - Написать хелпер `sanitize_interface_for_api(iface: Mapping[str, Any]) -> dict[str, Any]`:
     - делает глубокую копию `iface`;
     - внутри `config` удаляет поля `"private_key"` и `"preshared_key"` и добавляет булевы поля `"has_private_key": bool(raw_priv)` и `"has_preshared_key": bool(raw_psk)`.
   - Ни один ответ API (`GET /api/interfaces`, `POST /api/interfaces`, `PUT /api/interfaces/{id}`, `PATCH /api/interfaces/{id}/toggle`) не должен возвращать открытый `private_key` или `preshared_key`!

2. **Эндпоинты туннелей (`/api/interfaces*`)**:
   - `GET /api/interfaces` → `200`:
     - список всех туннелей (пропущенных через `sanitize_interface_for_api`), обогащённых runtime-статусом из `health_monitor.get_tunnels_snapshot()` (статус `ONLINE`/`OFFLINE`/`DISABLED`, `handshake_age_sec`, `rtt_ms`, `packet_loss_pct`, `rx_bytes`, `tx_bytes`, `rx_mbps`, `tx_mbps`, `outages_24h`) и `warnings` (`store.get_interface_warnings(iface_id)` — предупреждение о совпадении внутренних IP между upstream-туннелями).
   - `POST /api/interfaces` → `201 Created`:
     - Поддерживает два формата входного JSON:
       1. Импорт из строки: `raw_config` (или алиасы `conf` / `vpn_uri`) → парсится через `parse_awg_config(raw_str, container_name=amnezia_container_name)` в `(protocol, config)`.
       2. Явная передача структурированных полей: `protocol` + `config`.
     - Вызывает `store.create_interface(name=..., protocol=..., config=..., ping_target=..., enabled=...)` (под `apply_engine.lock`).
     - Если созданный интерфейс включён (`enabled=True`), вызывает `health_monitor.notify_tunnels_started([record["id"]])`.
     - Автоматически вызывает `_run_apply_locked()` (полный `apply_engine.apply(...)`, если контейнер Amnezia доступен; при ошибке `apply` возвращать ошибку или пробросить `MyNetError` согласно разделу 10 — единое поведение: если `apply` упал с `MyNetError`, возвращается его статус, а сохранённая конфигурация остаётся валидной, или см. п.6 ниже).
     - Возвращает `201`: `{"interface": sanitized_record, "warnings": warnings, "apply": apply_dict}`.
   - `PUT /api/interfaces/{id}` → `200 OK`:
     - Загружает существующий туннель `current = store.get_interface(interface_id)` (при отсутствии — `404`).
     - Поддерживает три сценария обновления:
       1. Передан `raw_config` (или `conf`/`vpn_uri`) → парсит через `parse_awg_config(...)` и полностью заменяет `(protocol, config)`.
       2. Передан `config` (dict) → если в переданном `config` отсутствуют или пусты `private_key` (или не передан `preshared_key`), сохраняет текущее значение `current["config"]["private_key"]` (и `preshared_key`, если ключ не указан в запросе), позволяя редактировать `mtu`/`endpoint_host`/`awg_params` без повторной отправки приватного ключа!
       3. Не переданы ни `raw_config`, ни `config` → обновляет только метаданные (`name`, `ping_target`, `enabled`), сохраняя `current["protocol"]` и `current["config"]`.
     - Вызывает `store.update_interface(...)`, при изменении конфига/включении вызывает `health_monitor.notify_tunnels_started([interface_id])`, затем `_run_apply_locked()`.
     - Возвращает `200`: `{"interface": sanitized_record, "warnings": warnings, "apply": apply_dict}`.
   - `PATCH /api/interfaces/{id}/toggle` → `200 OK`:
     - Принимает опционально `{"enabled": true|false}` (если тело пустое — инвертирует текущее значение).
     - Вызывает `store.toggle_interface(interface_id, enabled=...)`. Если стало `enabled=True`, вызывает `health_monitor.notify_tunnels_started([interface_id])`.
     - Вызывает `_run_apply_locked()`. Возвращает `200`: `{"interface": sanitized_record, "apply": apply_dict}`.
   - `DELETE /api/interfaces/{id}` → `200 OK`:
     - Вызывает `store.delete_interface(interface_id)` (при использовании в таблице `SettingsStore` бросит `ConflictError` → `409 Conflict` с `details.used_by`).
     - Вызывает `_run_apply_locked()`. Возвращает `200`: `{"ok": true, "deleted_id": interface_id, "apply": apply_dict}`.

3. **Эндпоинты таблиц балансировки (`/api/tables*`)**:
   - `GET /api/tables` → `200`:
     - Список таблиц из `store.list_tables()`, каждая таблица обогащена:
       - `interfaces`: массив кратких статусов входящих интерфейсов (`id`, `name`, `linux_iface`, `enabled`, `status`);
       - `online_count`: число интерфейсов с `enabled=True` и `status == "ONLINE"`;
       - `kill_switch_active`: `bool` (`online_count == 0`).
   - `POST /api/tables` → `201 Created`: `store.create_table(name=..., interface_ids=...)` + `_run_apply_locked()` → `{"table": ..., "apply": ...}`.
   - `PUT /api/tables/{id}` → `200 OK`: `store.update_table(table_id, name=..., interface_ids=...)` + `_run_apply_locked()` → `{"table": ..., "apply": ...}`.
   - `DELETE /api/tables/{id}` → `200 OK`: `store.delete_table(table_id)` (`409` если используется маршрутом) + `_run_apply_locked()` → `{"ok": true, "deleted_id": table_id, "apply": ...}`.

4. **Эндпоинты IP-списков (`/api/ipsets*`)**:
   - `GET /api/ipsets` → `200`:
     - `ipset_manager.enrich_ipsets_with_status(store.list_ipsets())` — возвращает `{"ipsets": [...]}` с подмешанными `last_update_at`, `entry_count`, `last_error`, `maxelem`.
   - `POST /api/ipsets` → `201 Created`:
     - Под `apply_engine.lock`: `record = store.create_ipset(name=..., urls=..., manual_entries=..., ipset_id=body.get("id"))`.
     - Выполняет `status = ipset_manager.sync_ipset(container_name, record, fetch_urls=True)` (загрузка и атомарное создание набора в ядре).
     - Возвращает `201`: `{"ipset": {**record, **status.to_dict()}, "status": status.to_dict()}`.
   - `PUT /api/ipsets/{id}` → `200 OK`:
     - Под `apply_engine.lock`: `record = store.update_ipset(ipset_id, name=..., urls=..., manual_entries=...)`.
     - Выполняет `status = ipset_manager.sync_ipset(container_name, record, fetch_urls=True)` (атомарный `ipset swap`, без пересборки `iptables`!).
     - Возвращает `200`: `{"ipset": {**record, **status.to_dict()}, "status": status.to_dict()}`.
   - `POST /api/ipsets/{id}/refresh` → `200 OK`:
     - Проверяет существование `record = store.get_ipset(ipset_id)` (`404`, если нет).
     - Вызывает `status = ipset_manager.sync_ipset(container_name, record, fetch_urls=True)` (атомарный `ipset swap`).
     - Возвращает `200`: `{"ipset": {**record, **status.to_dict()}, "status": status.to_dict()}`.
   - `DELETE /api/ipsets/{id}` → `200 OK`:
     - Под `apply_engine.lock`: `store.delete_ipset(ipset_id)` (`409` если используется маршрутом).
     - Удаляет кэш-файлы `ipset_manager.remove_ipset_files(ipset_id)` и вызывает `_run_apply_locked()` (который автоматически уничтожит неиспользуемый `mynet_<id>` через `cleanup_unused_ipsets`).
     - Возвращает `200`: `{"ok": true, "deleted_id": ipset_id, "apply": ...}`.

5. **Эндпоинты маршрутов (`/api/routes*`)**:
   - `GET /api/routes` → `200`:
     - Список маршрутов из `store.list_routes()` (уже отсортирован по `(priority, id)`), каждый обогащён полем `"warnings": store.get_route_warnings(route["id"])` (предупреждения о клиентах с `present_in_amnezia: false`).
   - `POST /api/routes` → `201 Created`:
     - `record, warnings = store.create_route(...)` + `_run_apply_locked()` → `{"route": {**record, "warnings": warnings}, "warnings": warnings, "apply": ...}`.
   - `PUT /api/routes/{id}` → `200 OK`:
     - `record, warnings = store.update_route(route_id, ...)` + `_run_apply_locked()` → `{"route": {**record, "warnings": warnings}, "warnings": warnings, "apply": ...}`.
   - `PATCH /api/routes/{id}/toggle` → `200 OK`:
     - `record = store.toggle_route(route_id, enabled=...)` + `_run_apply_locked()` → `{"route": ..., "apply": ...}`.
   - `DELETE /api/routes/{id}` → `200 OK`:
     - `store.delete_route(route_id)` + `_run_apply_locked()` → `{"ok": true, "deleted_id": route_id, "apply": ...}`.

6. **Поведение при сериализации и недоступном контейнере Amnezia**:
   - Все мутации + `_run_apply_locked()` выполняются под `with self._apply_engine.lock:`.
   - Если `apply_engine.apply(...)` выбрасывает `MyNetError` (например, контейнер Amnezia временно остановлен или команда внутри упала), пробрасывать `MyNetError` (чтобы клиент получил явный `500` с кодом ошибки и сообщением на русском, а сохранённые в `settings.json` изменения подхватятся при следующем `apply` / старте контейнера).
   - Для `POST /api/ipsets`, `PUT /api/ipsets/{id}`, `POST /api/ipsets/{id}/refresh` разрешение имени контейнера выполнять через `store.get_amnezia()["container_name"] or docker.find_amnezia_container()`.

7. **Расширение тестов (`tests/test_api.py`)**:
   - Полный цикл `interfaces`: импорт `.conf`, импорт `vpn://...`, проверка отсутствия `private_key`/`preshared_key` в ответах и наличия `has_private_key`/`has_preshared_key`; ошибка `400` на пересечение с `amnezia.subnet`; ошибка `400` на `awg2` при контейнере `amnezia-awg` v1; предупреждение при совпадении IP двух upstream-туннелей; `PUT` только метаданных (`name`, `ping_target`) без повторной передачи `private_key`; `PATCH /toggle`; `409 Conflict` при удалении туннеля, используемого в таблице.
   - Полный цикл `tables`: `POST`, `GET` (проверка `kill_switch_active=True` когда все туннели `OFFLINE`/`DISABLED` и `False` когда есть `ONLINE`), `PUT`, `409 Conflict` при использовании в маршруте, `DELETE`.
   - Полный цикл `ipsets`: `POST` с ручными записями и URL, `GET` (подмешанные `entry_count`/`last_update_at`/`last_error`), `PUT`, `POST /refresh` (атомарный swap без пересборки `iptables`), `400` на невалидный `id > 20` символов, `409 Conflict` при использовании в маршруте, `DELETE`.
   - Полный цикл `routes`: `POST` с дробным `priority`, `GET` (проверка сортировки и предупреждений по `present_in_amnezia: false`), `PUT`, `PATCH /toggle`, `DELETE`.
   - Проверка, что после мутаций `ApplyEngine.apply` реально вызывался с `on_before_iptables_flush`.

## Критерии готовности и проверка (Verification)
- [x] Реализованы все 26 эндпоинтов из раздела 10 `docs/specification.md`.
- [x] `private_key` и `preshared_key` никогда не утекают в HTTP-ответах; `PUT /api/interfaces/{id}` поддерживает частичное обновление без повторной передачи ключей.
- [x] Ссылочная целостность возвращает `409 Conflict` с `details.used_by`.
- [x] Все тесты в `tests/test_api.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_api -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/api.py`
  - `tests/test_api.py`
  - `tasks/task-3_5_2.md`
- **Что сделано**:
  - Добавлен и экспортирован хелпер `sanitize_interface_for_api(iface)`, удаляющий `private_key` и `preshared_key` из `config` и добавляющий флаги `has_private_key` и `has_preshared_key` во всех ответах `/api/interfaces*`.
  - Реализованы CRUD-эндпоинты туннелей (`GET/POST /api/interfaces`, `PUT/DELETE /api/interfaces/{id}`, `PATCH /api/interfaces/{id}/toggle`): импорт `.conf` и `vpn://...` через `parse_awg_config` (алиасы `raw_config`/`conf`/`vpn_uri`) и структурированный `protocol` + `config`, обновление метаданных и частичного `config` в `PUT` с сохранением не переданных/пустых секретных ключей, обогащение runtime-метриками и `warnings`, вызов `health_monitor.notify_tunnels_started(...)` и автоприменение под `apply_engine.lock`.
  - Реализованы CRUD-эндпоинты таблиц балансировки (`GET/POST /api/tables`, `PUT/DELETE /api/tables/{id}`) с обогащением `interfaces`, `online_count` и `kill_switch_active`, проверкой `409 Conflict` и автоприменением.
  - Реализованы CRUD-эндпоинты IP-списков (`GET/POST /api/ipsets`, `PUT/DELETE /api/ipsets/{id}`, `POST /api/ipsets/{id}/refresh`) с обогащением `last_update_at`, `entry_count`, `last_error`, `maxelem`, разрешением контейнера Amnezia через `store.get_amnezia()["container_name"] or docker.find_amnezia_container()`, атомарным `ipset swap` без пересборки `iptables` на `POST`/`PUT`/`POST /refresh` и удалением кэш-файлов + `_run_apply_locked()` на `DELETE`.
  - Реализованы CRUD-эндпоинты маршрутов (`GET/POST /api/routes`, `PUT/DELETE /api/routes/{id}`, `PATCH /api/routes/{id}/toggle`) с сортировкой `(priority, id)`, предупреждениями `warnings` о клиентах с `present_in_amnezia: false` и автоприменением с хуком `on_before_iptables_flush=health_monitor.handle_pre_flush_stats`.
  - Расширены интеграционные HTTP-тесты в `tests/test_api.py` (покрыты все защищённые маршруты, полный цикл CRUD всех 4 сущностей, импорт `.conf` и `vpn://`, маскирование ключей, сохранение ключей при частичном `PUT`, `400`/`404`/`409 Conflict`, `POST /api/ipsets/{id}/refresh` без пересборки `iptables`, `kill_switch_active`, проверка вызова `ApplyEngine.apply` с `on_before_iptables_flush` и проброс `MyNetError` при недоступном контейнере).
- **Результат проверки**:
  - `python -m unittest tests.test_api -v` — `Ran 16 tests in 2.508s`, `OK` (все 16 тестов и подтесты пройдены на 100%).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
