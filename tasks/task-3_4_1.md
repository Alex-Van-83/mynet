# Задача 3_4_1: Единый цикл `HealthMonitor` и сборщик метрик

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_4`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `3_1_1`

## Контекст и цель
Согласно разделам 6 и 7 `docs/specification.md`, внутри сервиса `mynet` работает единый фоновый цикл с интервалом `HEALTHCHECK_INTERVAL` (по умолчанию `15` сек), который одновременно отвечает за:
1. Проверку здоровья всех включённых upstream-туннелей (`awg show all dump` + активный ICMP-пинг `ping -I mynetN <target>`), автомат переходов `ONLINE` ↔ `OFFLINE` (grace period `30` сек, `handshake > 180` сек или `3` неудачных пинга подряд → `OFFLINE`; восстановление при актуальном handshake `≤ 180` сек и успешном пинге), автоматическое переприменение правил балансировки/Kill-Switch (`ApplyEngine.apply_routing_only`) и фиксацию инцидентов в `MetricsDB`.
2. Сбор метрик клиентских устройств из того же `awg show all dump` (онлайн-статус, трафик `rx`/`tx`, скорость Мбит/с).
3. Сбор двусторонних счётчиков трафика по направлениям (`route` / `direct` / `local`) из цепочки `MYNET_STATS`, включая обязательный callback `handle_pre_flush_stats` перед любой пересборкой `iptables` в `ApplyEngine`, чтобы дельта никогда не терялась при обнулении счётчиков.
4. Сбор метрик входного сервера: `/proc/loadavg` и `/proc/meminfo` (локально в контейнере `mynet`), а также `nf_conntrack_count` и `nf_conntrack_max` **внутри контейнера Amnezia** (`docker exec`).
5. Запись детальных точек и дневных агрегатов в `MetricsDB`, плюс периодический retention pruning (`240ч` / `90д`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/healthcheck.py` — парсеры `awg show all dump`, `ping` (BusyBox + iputils), `/proc/loadavg`, `/proc/meminfo` и класс `HealthMonitor`.
- `tests/test_healthcheck.py` — подробные unit-тесты на все парсеры, автомат состояний туннелей, триггер `apply_routing_only`, пре-флаш сохранение `MYNET_STATS`, клиентские и системные метрики, фоновый цикл.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 5 (п.3, п.7), 6, 7.1–7.6.
- `mynet/constants.py` — `IPTABLES_STATS_CHAIN`, `IPTABLES_WAIT_SECONDS`, `MyNetError`.
- `mynet/env.py` — `EnvConfig`.
- `mynet/store.py` — `SettingsStore`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient`.
- `mynet/net_rules.py` — `NetRulesExecutor`, `TrafficCounter`, `allocate_direction_marks`.
- `mynet/apply_engine.py` — `ApplyEngine`.
- `mynet/metrics_db.py` — `MetricsDB`, `compute_counter_delta`, `bytes_delta_to_mbps`.

## Что нужно сделать (ТЗ)

1. **Константы и экспорт (`__all__`) в `mynet/healthcheck.py`**:
   - `GRACE_PERIOD_SECONDS: int = 30`
   - `HANDSHAKE_TIMEOUT_SECONDS: int = 180`
   - `OFFLINE_CONSECUTIVE_PING_FAILURES: int = 3`
   - `CLIENT_ONLINE_THRESHOLD_SECONDS: int = 180`
   - `PING_COUNT: int = 3`
   - `PING_TIMEOUT_SECONDS: int = 2`
   - `PING_LOSS_WINDOW_SIZE: int = 20`
   - `PRUNE_INTERVAL_SECONDS: int = 3600`
   - Экспортировать `HealthMonitor`, `PingResult`, `parse_awg_all_dump`, `parse_ping_output`, `parse_proc_loadavg`, `parse_proc_meminfo` и константы.

2. **Чистые парсеры (без побочных эффектов)**:
   - **`parse_awg_all_dump(raw_dump: str) -> dict[str, list[dict[str, Any]]]`**:
     - Парсит вывод `awg show all dump`:
       - строки с 5 колонками (через `\t`) — заголовки интерфейсов (регистрируют ключ интерфейса `result.setdefault(iface, [])`);
       - строки с 9 колонками (через `\t`) — пиры: `cols[0]` = `iface`, `cols[1]` = `public_key`, `cols[2]` = `preshared_key`, `cols[3]` = `endpoint`, `cols[4]` = `allowed_ips`, `cols[5]` = `latest_handshake` (int >= 0), `cols[6]` = `rx_bytes` (int >= 0), `cols[7]` = `tx_bytes` (int >= 0), `cols[8]` = `persistent_keepalive` (int >= 0, `"off"`/`"(none)"` -> `0`).
     - Возвращает `dict[iface_name, list[peer_dict]]`.
   - **`PingResult` (`@dataclass(frozen=True, slots=True)`)**:
     - поля: `transmitted: int`, `received: int`, `packet_loss_pct: float`, `avg_rtt_ms: float | None`, `ok: bool`.
   - **`parse_ping_output(stdout: str, stderr: str = "", returncode: int = 0) -> PingResult`**:
     - Поддерживает оба формата вывода `ping`:
       - **BusyBox / Alpine**: `3 packets transmitted, 3 packets received, 0% packet loss` и `round-trip min/avg/max = 12.100/15.400/18.200 ms`
       - **iputils (Debian/Ubuntu)**: `3 packets transmitted, 3 received, 0% packet loss, time 2003ms` и `rtt min/avg/max/mdev = 12.100/15.400/18.200/2.100 ms`
     - `ok` равно `True`, если `received > 0` (даже при частичной потере, т.к. критерий `OFFLINE` по спецификации — `100%` потеря пакетов 3 раза подряд); если вывод не содержит статистику и `returncode != 0` — возвращает `PingResult(transmitted=0, received=0, packet_loss_pct=100.0, avg_rtt_ms=None, ok=False)`.
   - **`parse_proc_loadavg(raw: str) -> tuple[float, float, float]`**:
     - извлекает `(load1, load5, load15)` из первой строки `/proc/loadavg`.
   - **`parse_proc_meminfo(raw: str) -> dict[str, int]`**:
     - извлекает `MemTotal`, `MemAvailable` (с фоллбэком на `MemFree + Buffers + Cached`, если `MemAvailable` отсутствует) в КБ, вычисляет `mem_used_kb = max(0, mem_total_kb - mem_available_kb)`.
     - возвращает `{"mem_total_kb": ..., "mem_used_kb": ..., "mem_available_kb": ...}`.

3. **Класс `HealthMonitor`**:
   - Сигнатура конструктора:
     ```python
     class HealthMonitor:
         def __init__(
             self,
             store: SettingsStore,
             docker: AmneziaDockerClient,
             apply_engine: ApplyEngine,
             metrics_db: MetricsDB,
             *,
             env: EnvConfig | None = None,
             rules_executor: NetRulesExecutor | None = None,
             proc_root: str | Path = "/proc",
             time_fn: Callable[[], float] = time.time,
             ping_count: int = PING_COUNT,
             ping_timeout: int = PING_TIMEOUT_SECONDS,
         ) -> None:
     ```
   - Внутренняя потокобезопасность runtime-снимков через `self._state_lock = threading.RLock()`.
   - **Методы управления жизненным циклом туннелей и пре-флаш хуком**:
     - `notify_tunnels_started(self, interface_ids: Iterable[str] | None = None) -> None`:
       - выставляет `started_at = now` (запускает 30-секундный grace period), сбрасывает `consecutive_ping_failures = 0` и (если туннель был `OFFLINE`) переводит его обратно в `ONLINE` для указанных `interface_ids` (либо для всех включённых туннелей из `store`, если передано `None`). Вызывается при старте сервиса, создании/включении туннеля и после восстановления контейнера Amnezia.
     - `handle_pre_flush_stats(self, counters: Mapping[str, TrafficCounter]) -> None`:
       - вызывается из `ApplyEngine.apply(..., on_before_iptables_flush=...)` непосредственно перед очисткой `MYNET_STATS`;
       - для каждого `direction_id, counter` вычисляет дельту через `compute_counter_delta(prev_bytes, counter.bytes, first_as_delta=True)` и `compute_counter_delta(prev_pkts, counter.packets, first_as_delta=True)`;
       - при ненулевой дельте записывает её в `metrics_db.record_route_sample(ts, direction_id, packets_delta=..., bytes_delta=..., write_point=False)` (чтобы обновить `daily_traffic` без дублирующей точки) и добавляет к in-memory буферу/итогам текущего периода;
       - сбрасывает базовые счётчики `self._prev_route_counters[direction_id] = TrafficCounter(0, 0)` для всех направлений, чтобы после пересборки `iptables` (когда ядерные счётчики обнулятся) следующий тик корректно посчитал новые байты от `0`!
   - **Логика одного тика `run_once(self, *, container_name: str | None = None) -> dict[str, Any]`**:
     - Читает снапшот `settings = store.get_snapshot()`, время `now = time_fn()`, `now_ts = int(now)`, вычисляет `elapsed = now - last_tick_ts` (для расчёта Мбит/с).
     - Определяет `target_container` (`container_name` → `amnezia.container_name` → `docker.find_amnezia_container()`). Если контейнер недоступен — всё равно собирает локальные CPU/RAM и возвращает частичный результат, не падая.
     - **Шаг A (`awg show all dump`)**:
       - выполняет `docker.exec_in_container(target_container, ["awg", "show", "all", "dump"], check=False)` и парсит `parse_awg_all_dump`.
     - **Шаг B (Upstream-туннели `interfaces`)**:
       - Для каждого интерфейса:
         - Если `enabled` равно `False`: статус `"DISABLED"`, сбрасывает `consecutive_ping_failures`, закрывает открытый инцидент в `MetricsDB` (если был), сбрасывает `started_at = None`, обновляет runtime-снимок.
         - Если `enabled` равно `True`:
           - Если `started_at is None`, инициализирует `started_at = now`.
           - Извлекает пира для `linux_iface` (`mynetN`) из `awg show all dump`: вычисляет `handshake_age_sec = max(0, now_ts - latest_handshake)` если `latest_handshake > 0`, иначе `None`.
           - Считает `rx_delta`, `tx_delta` (через `compute_counter_delta`, `first_as_delta=False`) и `rx_mbps`, `tx_mbps`.
           - Выполняет активный ICMP-пинг **вне** `apply_engine.lock`:
             `["ping", "-I", linux_iface, "-c", str(ping_count), "-W", str(ping_timeout), ping_target]`, где `ping_target = iface.get("ping_target") or env.healthcheck_ping_target`.
             Таймаут команды `docker exec`: `float(ping_count * ping_timeout + 5)`.
           - Добавляет `ping_res.packet_loss_pct` в скользящее окно (`deque(maxlen=PING_LOSS_WINDOW_SIZE)`) и вычисляет скользящий средний `%` потерь.
           - Обновляет `consecutive_ping_failures`: `0`, если `ping_res.ok`, иначе `+= 1`.
           - **Автомат состояний (строго по разделу 6 спецификации)**:
             - `in_grace = (now - started_at) < GRACE_PERIOD_SECONDS`
             - `handshake_ok = (handshake_age_sec is not None) and (handshake_age_sec <= HANDSHAKE_TIMEOUT_SECONDS)`
             - `ping_failed_threshold = (consecutive_ping_failures >= OFFLINE_CONSECUTIVE_PING_FAILURES)`
             - Если `in_grace`: статус остаётся `"ONLINE"` (не переводится в `OFFLINE` первые 30 секунд).
             - Иначе, если текущий статус `"ONLINE"`:
               - если `not handshake_ok`: переходит в `"OFFLINE"`, причина `"handshake_timeout"`;
               - иначе если `ping_failed_threshold`: переходит в `"OFFLINE"`, причина `"ping_loss"`.
             - Иначе (текущий статус `"OFFLINE"`):
               - если `handshake_ok and ping_res.ok`: переходит в `"ONLINE"`.
           - При переходе `ONLINE -> OFFLINE`: вызывает `metrics_db.open_tunnel_incident(iface_id, started_at=now_ts, reason=reason)` и помечает `status_changed = True`.
           - При переходе `OFFLINE -> ONLINE`: вызывает `metrics_db.close_tunnel_incident(iface_id, recovered_at=now_ts)` и помечает `status_changed = True`.
           - Пишет точку в `metrics_db.record_tunnel_sample(...)`.
     - **Шаг C (Автореакция на изменение статуса туннеля)**:
       - Если `status_changed`: вызывает `apply_engine.apply_routing_only(tunnel_online_map=self.get_tunnel_online_map(), on_before_iptables_flush=self.handle_pre_flush_stats)` (исключения логируются, чтобы цикл не прерывался).
     - **Шаг D (Клиентские устройства `clients`)**:
       - Берёт пиры интерфейса `amnezia.interface` (`awg0`/`wg0`) из `awg show all dump`, сопоставляет по `public_key` со списком `settings["clients"]`.
       - `online = (handshake_age_sec is not None) and (handshake_age_sec <= CLIENT_ONLINE_THRESHOLD_SECONDS)`.
       - Считает `rx_delta`, `tx_delta`, `rx_mbps`, `tx_mbps`, записывает в `metrics_db.record_client_sample(...)`, обновляет in-memory снимок клиентов.
     - **Шаг E (Разбивка трафика по направлениям `MYNET_STATS`)**:
       - Под `with apply_engine.lock:` строит актуальную карту меток (`allocate_direction_marks(settings["routes"], existing_map=...)` — с учётом `apply_engine` runtime state или `direction_marks` из `last_apply_result`), снимает счётчики через `rules_executor.snapshot_stats(target_container, direction_marks)`.
       - Вычисляет дельты с учётом возможного сброса после `handle_pre_flush_stats`, добавляет отложенные pre-flush дельты (если они произошли между тиками) для расчёта скорости `mbps`, пишет точки `metrics_db.record_route_sample(..., write_point=True)` (избегая двойного учёта уже записанных в `daily_traffic` pre-flush байт!).
       - Обновляет in-memory снимок маршрутов (`route`s + `direct` + `local`).
     - **Шаг F (Состояние входного сервера)**:
       - Читает `{proc_root}/loadavg` и `{proc_root}/meminfo`.
       - Читает `conntrack` **внутри контейнера Amnezia** за один `docker exec`: `["sh", "-c", "cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true"]` (если файл недоступен — `None`).
       - Записывает `metrics_db.record_system_sample(...)`, обновляет in-memory снимок.
     - **Шаг G (Фоновый retention pruning)**:
       - Если с последнего pruning прошло `>= PRUNE_INTERVAL_SECONDS`, вызывает `metrics_db.prune_old_data(now_ts)`.
   - **Потокобезопасные геттеры для REST API**:
     - `get_tunnel_online_map(self) -> dict[str, bool]` (возвращает `{interface_id: (status == "ONLINE")}` для всех известных туннелей)
     - `get_tunnels_snapshot(self) -> list[dict[str, Any]]` (обогащённый с `outages_24h` из `MetricsDB` и `total_rx_bytes`/`total_tx_bytes` за 30д)
     - `get_clients_snapshot(self) -> list[dict[str, Any]]`
     - `get_routes_snapshot(self) -> list[dict[str, Any]]`
     - `get_system_snapshot(self) -> dict[str, Any]`
   - **Фоновый поток**:
     - `start()`, `stop(timeout=5.0)`, `is_running: bool` — цикл с интервалом `env.healthcheck_interval` через `stop_event.wait(...)`.

4. **Unit-тесты (`tests/test_healthcheck.py`)**:
   - Парсинг `awg show all dump` (несколько интерфейсов `awg0`, `mynet0`, `mynet1`, пустые пиры, `(none)`, `off`).
   - Парсинг `ping`: BusyBox 0% loss, BusyBox 33% loss, BusyBox 100% loss, iputils 0% loss, iputils 100% loss, ошибка утилиты (`rc=1`, пустой stdout).
   - Парсинг `/proc/loadavg` и `/proc/meminfo` (с `MemAvailable` и без него).
   - Grace period: в первые 30 сек при отсутствии handshake и 100% потерь туннель НЕ переходит в `OFFLINE`.
   - Переход в `OFFLINE` по `handshake_timeout` (`> 180` сек или `0` после grace period) -> открывается инцидент с причиной `"handshake_timeout"`, вызывается `apply_routing_only`.
   - Переход в `OFFLINE` по `ping_loss` (актуальный handshake, но 3 неудачных пинга подряд; на 1-м и 2-м всё ещё `ONLINE`, на 3-м — `OFFLINE` с причиной `"ping_loss"` и вызовом `apply_routing_only`).
   - Восстановление `OFFLINE -> ONLINE` только когда **одновременно** `handshake <= 180` сек И пинг успешен -> закрывается инцидент, вызывается `apply_routing_only`.
   - `handle_pre_flush_stats`: проверка, что при пересборке `iptables` и последующем обнулении ядерных счётчиков `MYNET_STATS` трафик в `daily_traffic` не теряется и не удваивается!
   - Сбор клиентских метрик (`online` статус, скорость) и системных метрик (чтение фиктивного `proc_root` + мок `nf_conntrack_count`/`max` из контейнера Amnezia).

## Критерии готовности и проверка (Verification)
- [x] Создан `mynet/healthcheck.py` строго на stdlib Python 3.12.
- [x] Реализованы парсеры BusyBox + iputils `ping`, `awg show all dump`, `/proc/loadavg`, `/proc/meminfo`, `conntrack` в Amnezia.
- [x] Автомат состояний и пре-флаш сохранение `MYNET_STATS` работают строго по спецификации.
- [x] Все тесты в `tests/test_healthcheck.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_healthcheck -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/healthcheck.py` — проверена реализация парсеров, констант, автомата состояний, пре-флаш хука `handle_pre_flush_stats`, сбора метрик и фонового потока `HealthMonitor`.
  - `tests/test_healthcheck.py` — расширены unit-тесты (добавлены проверки расчёта скоростей клиентского трафика и сквозного пре-флаш сброса `MYNET_STATS` при срабатывании `apply_routing_only` в рамках одного тика `run_once`).
  - `tasks/task-3_4_1.md` — обновлён статус и заполнен отчёт о выполнении.
- **Что сделано**:
  - Проверено полное соответствие `mynet/healthcheck.py` всем пунктам ТЗ и спецификации (разделы 5–7 `docs/specification.md`): экспорт констант и парсеров, чистые парсеры `parse_awg_all_dump`, `parse_ping_output` (BusyBox + iputils), `parse_proc_loadavg`, `parse_proc_meminfo`, `_parse_conntrack_output`.
  - Проверен класс `HealthMonitor`: потокобезопасность (`_state_lock`), выполнение `ping` строго вне `apply_engine.lock`, снятие `MYNET_STATS` под `apply_engine.lock`, автомат переходов `ONLINE` ↔ `OFFLINE` (grace period 30 сек, `handshake > 180` сек, 3 неудачных пинга подряд, восстановление при актуальном handshake И успешном пинге), автореакция `apply_routing_only` с callback `handle_pre_flush_stats` без потери и удвоения байт в `daily_traffic`, сбор клиентских и системных метрик (`/proc` + `conntrack` в Amnezia), периодический retention pruning (`PRUNE_INTERVAL_SECONDS`), потокобезопасные геттеры снапшотов и фоновый поток `start()`/`stop()`/`is_running`.
  - Дополнены unit-тесты в `tests/test_healthcheck.py` для покрытия расчёта скоростей клиентских устройств (`rx_mbps`/`tx_mbps`, `total_rx_bytes`/`total_tx_bytes`) и пре-флаш сохранения счётчиков внутри одного тика при переходе статуса туннеля.
- **Результат проверки**:
  - `python -m unittest tests.test_healthcheck -v` — `Ran 14 tests in 0.141s`, `OK` (все 14 тестов пройдены успешно).
- **Проблемы / блокеры** *(если есть)*:
  - нет
