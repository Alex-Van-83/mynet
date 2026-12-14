# Задача 3_1_1: SQLite-хранилище метрик (`MetricsDB`) с retention 240ч / 90д

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Согласно разделу 7.6 `docs/specification.md`, MyNet хранит всю историю метрик и инцидентов в локальной базе SQLite `data/metrics.db` (режим WAL, строго стандартная библиотека `sqlite3`):
- детальные временные точки (туннели, клиенты, направления трафика, состояние сервера) — глубина хранения **240 часов** (10 суток);
- дневные агрегаты трафика (туннели, клиенты, маршруты) — глубина хранения **90 дней**;
- события падений и восстановлений туннелей — глубина хранения **90 дней**.

Цель подзадачи — реализовать потокобезопасный модуль `mynet/metrics_db.py` с полным покрытием unit-тестами (`tests/test_metrics_db.py`), которым далее будут пользоваться `HealthMonitor` (`3_4_1`) и REST API (`3_5_1`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/metrics_db.py` — новый модуль SQLite-хранилища метрик, расчёта дельт с защитой от сброса счётчиков и retention pruning.
- `tests/test_metrics_db.py` — unit-тесты на схему WAL, запись/чтение, дневную агрегацию, инциденты, счётчик падений за 24ч, расчёт дельт и retention pruning.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 6, 7.1–7.6, 10 (`/api/metrics/*`, `/api/dashboard`).
- `mynet/constants.py` — `DEFAULT_METRICS_DB_PATH`.

## Что нужно сделать (ТЗ)

1. **Константы и экспорт (`__all__`) в `mynet/metrics_db.py`**:
   - `DETAIL_RETENTION_HOURS: int = 240`
   - `DAILY_RETENTION_DAYS: int = 90`
   - `INCIDENT_RETENTION_DAYS: int = 90`
   - `VALID_ENTITY_TYPES: tuple[str, ...] = ("tunnel", "client", "route")`
   - `VALID_INCIDENT_REASONS: tuple[str, ...] = ("handshake_timeout", "ping_loss")`
   - Экспортировать `MetricsDB`, `compute_counter_delta`, `bytes_delta_to_mbps`, `utc_day_from_ts` и константы.

2. **Чистые вспомогательные функции расчёта дельт и скорости**:
   - `compute_counter_delta(previous: int | None, current: int, *, first_as_delta: bool = False) -> int`:
     - приводит `current` к `>= 0` (отрицательные трактует как `0`);
     - если `previous is None`: возвращает `current` при `first_as_delta=True`, иначе `0` (первый замер после старта сервиса задаёт базовую точку для `awg show dump`, не раздувая трафик историческим аптаймом);
     - если `current >= previous`: возвращает `current - previous`;
     - если `current < previous` (сброс счётчика при перезапуске интерфейса/контейнера или после очистки `MYNET_STATS`): возвращает `current`.
   - `bytes_delta_to_mbps(bytes_delta: int, interval_seconds: float) -> float`:
     - если `bytes_delta <= 0` или `interval_seconds <= 0`, возвращает `0.0`;
     - иначе `(bytes_delta * 8.0) / (interval_seconds * 1_000_000.0)`, округлённое до 4 знаков (`round(..., 4)`).
   - `utc_day_from_ts(ts: int | float) -> str`: возвращает UTC-дату `YYYY-MM-DD`.

3. **Класс `MetricsDB`**:
   - `__init__(self, db_path: str | Path = DEFAULT_METRICS_DB_PATH)`:
     - создаёт родительский каталог (если `db_path != ":memory:"`);
     - хранит `self._lock = threading.RLock()`;
     - открывает соединение SQLite (`check_same_thread=False`, `row_factory = sqlite3.Row`);
     - выставляет `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=NORMAL;`, `PRAGMA busy_timeout=5000;`, `PRAGMA temp_store=MEMORY;`;
     - вызывает `_init_schema()` для идемпотентного создания таблиц и индексов;
     - поддерживает `close()`, а также протокол контекстного менеджера (`__enter__` / `__exit__`).
   - **Схема таблиц**:
     - `tunnel_points`:
       `id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, interface_id TEXT NOT NULL, status TEXT NOT NULL, handshake_age_sec INTEGER, rtt_ms REAL, packet_loss_pct REAL, rx_bytes_delta INTEGER NOT NULL DEFAULT 0, tx_bytes_delta INTEGER NOT NULL DEFAULT 0, rx_mbps REAL NOT NULL DEFAULT 0.0, tx_mbps REAL NOT NULL DEFAULT 0.0`
       + индекс `(interface_id, ts)` и `(ts)`.
     - `client_points`:
       `id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client_id TEXT NOT NULL, online INTEGER NOT NULL DEFAULT 0, handshake_age_sec INTEGER, rx_bytes_delta INTEGER NOT NULL DEFAULT 0, tx_bytes_delta INTEGER NOT NULL DEFAULT 0, rx_mbps REAL NOT NULL DEFAULT 0.0, tx_mbps REAL NOT NULL DEFAULT 0.0`
       + индекс `(client_id, ts)` и `(ts)`.
     - `route_points`:
       `id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, direction_id TEXT NOT NULL, packets_delta INTEGER NOT NULL DEFAULT 0, bytes_delta INTEGER NOT NULL DEFAULT 0, mbps REAL NOT NULL DEFAULT 0.0`
       + индекс `(direction_id, ts)` и `(ts)`.
     - `system_points`:
       `id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, load1 REAL NOT NULL, load5 REAL NOT NULL, load15 REAL NOT NULL, mem_total_kb INTEGER NOT NULL, mem_used_kb INTEGER NOT NULL, mem_available_kb INTEGER NOT NULL, conntrack_count INTEGER, conntrack_max INTEGER`
       + индекс `(ts)`.
     - `daily_traffic`:
       `day TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, rx_bytes INTEGER NOT NULL DEFAULT 0, tx_bytes INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, entity_type, entity_id)`
       + индекс `(entity_type, day)`.
     - `tunnel_incidents`:
       `id INTEGER PRIMARY KEY AUTOINCREMENT, interface_id TEXT NOT NULL, started_at INTEGER NOT NULL, recovered_at INTEGER, reason TEXT NOT NULL`
       + индекс `(interface_id, started_at)` и `(started_at)`.

4. **Методы записи (все потокобезопасные, под `self._lock`)**:
   - `record_tunnel_sample(self, ts: int, interface_id: str, *, status: str, handshake_age_sec: int | None, rtt_ms: float | None, packet_loss_pct: float | None, rx_bytes_delta: int = 0, tx_bytes_delta: int = 0, rx_mbps: float = 0.0, tx_mbps: float = 0.0) -> None`:
     - пишет строку в `tunnel_points`;
     - если `rx_bytes_delta > 0` или `tx_bytes_delta > 0` — делает `INSERT ... ON CONFLICT(day, entity_type, entity_id) DO UPDATE` в `daily_traffic` (`entity_type='tunnel'`, `total_bytes = rx_bytes + tx_bytes`).
   - `record_client_sample(self, ts: int, client_id: str, *, online: bool, handshake_age_sec: int | None, rx_bytes_delta: int = 0, tx_bytes_delta: int = 0, rx_mbps: float = 0.0, tx_mbps: float = 0.0) -> None`:
     - пишет строку в `client_points`;
     - при ненулевой дельте аккумулирует в `daily_traffic` (`entity_type='client'`).
   - `record_route_sample(self, ts: int, direction_id: str, *, packets_delta: int = 0, bytes_delta: int = 0, mbps: float = 0.0, write_point: bool = True) -> None`:
     - если `write_point=True`, пишет строку в `route_points`;
     - при `bytes_delta > 0` или `packets_delta > 0` аккумулирует в `daily_traffic` (`entity_type='route'`, `total_bytes += bytes_delta`, `packets += packets_delta`).
   - `record_system_sample(self, ts: int, *, load1: float, load5: float, load15: float, mem_total_kb: int, mem_used_kb: int, mem_available_kb: int, conntrack_count: int | None, conntrack_max: int | None) -> None`.
   - `open_tunnel_incident(self, interface_id: str, *, started_at: int, reason: str) -> int`:
     - валидирует `reason` (`handshake_timeout` или `ping_loss`, иначе `ValueError`);
     - идемпотентно: если у `interface_id` уже есть незакрытый инцидент (`recovered_at IS NULL`), возвращает его `id` без создания дубликата; иначе вставляет новую запись и возвращает `id`.
   - `close_tunnel_incident(self, interface_id: str, *, recovered_at: int) -> int | None`:
     - находит последний незакрытый инцидент для `interface_id`, выставляет `recovered_at = max(started_at, int(recovered_at))`, возвращает его `id` (или `None`, если открытых инцидентов нет).

5. **Очистка устаревших записей (retention pruning)**:
   - `prune_old_data(self, now_ts: int | None = None) -> dict[str, int]`:
     - `detail_cutoff = now - DETAIL_RETENTION_HOURS * 3600` — удаляет старые строки из `tunnel_points`, `client_points`, `route_points`, `system_points` (`ts < detail_cutoff`);
     - `daily_cutoff_day = utc_day_from_ts(now - DAILY_RETENTION_DAYS * 86400)` — удаляет строки из `daily_traffic` (`day < daily_cutoff_day`);
     - `incident_cutoff = now - INCIDENT_RETENTION_DAYS * 86400` — удаляет закрытые инциденты из `tunnel_incidents` (`recovered_at IS NOT NULL AND recovered_at < incident_cutoff`), а также незакрытые, стартовавшие старше `incident_cutoff`, только если явно `recovered_at IS NOT NULL` (открытый текущий инцидент не удаляем, чтобы не потерять активный простой);
     - возвращает словарь со счётчиками удалённых строк по каждой таблице.

6. **Методы чтения для REST API и дашборда**:
   - `get_tunnel_outage_counts_24h(self, now_ts: int | None = None) -> dict[str, int]`:
     - количество инцидентов на каждый `interface_id`, у которых `started_at >= now - 86400`.
   - `get_incidents(self, *, interface_id: str | None = None, since_ts: int | None = None, limit: int = 200) -> list[dict[str, Any]]`:
     - сортировка по `started_at DESC, id DESC`; возвращает поля `id`, `interface_id`, `started_at`, `recovered_at`, `duration_sec` (если закрыт — `recovered_at - started_at`, иначе `None`), `reason`.
   - `get_tunnel_history(self, *, interface_id: str | None = None, hours: int = 24, now_ts: int | None = None) -> list[dict[str, Any]]` (клампит `hours` в `[1, DETAIL_RETENTION_HOURS]`, сортировка по `ts ASC`).
   - `get_client_history(self, *, client_id: str | None = None, hours: int = 24, now_ts: int | None = None) -> list[dict[str, Any]]`.
   - `get_route_history(self, *, direction_id: str | None = None, hours: int = 24, now_ts: int | None = None) -> list[dict[str, Any]]`.
   - `get_system_history(self, *, hours: int = 24, now_ts: int | None = None) -> list[dict[str, Any]]`.
   - `get_daily_traffic(self, *, entity_type: str | None = None, entity_id: str | None = None, days: int = 30, now_ts: int | None = None) -> list[dict[str, Any]]` (клампит `days` в `[1, DAILY_RETENTION_DAYS]`, сортировка по `day ASC, entity_type ASC, entity_id ASC`).
   - `get_totals_by_entity(self, entity_type: str, *, days: int = 30, now_ts: int | None = None) -> dict[str, dict[str, int]]`:
     - суммарные `rx_bytes`, `tx_bytes`, `total_bytes`, `packets` за последние `days` дней (по умолчанию 30, клампится `1..90`) сгруппированные по `entity_id`.

7. **Unit-тесты (`tests/test_metrics_db.py`)**:
   - Проверка режима WAL на файловой БД в `tempfile.TemporaryDirectory`.
   - Проверка `compute_counter_delta` (первый замер `first_as_delta=False`/`True`, нормальный рост, сброс счётчика при перезапуске интерфейса, отрицательные значения) и `bytes_delta_to_mbps`.
   - Запись и чтение всех 4 типов детальных точек, фильтрация по `entity_id` и окну `hours` (включая клампинг `> 240`).
   - Накопление `daily_traffic` (несколько записей за один день суммируются, разные дни разделяются, `get_totals_by_entity`).
   - Жизненный цикл инцидентов: идемпотентный `open_tunnel_incident`, `close_tunnel_incident`, расчёт `duration_sec`, подсчёт падений за 24ч (`get_tunnel_outage_counts_24h`).
   - Retention pruning: точки старше 240ч удаляются, моложе 240ч остаются; `daily_traffic` старше 90д удаляются, моложе остаются; закрытые инциденты старше 90д удаляются, открытые не удаляются.
   - Проверка потокобезопасности (параллельные записи из нескольких потоков без `OperationalError`).

## Критерии готовности и проверка (Verification)
- [x] Создан `mynet/metrics_db.py` строго на stdlib Python 3.12.
- [x] SQLite работает в режиме WAL, все операции потокобезопасны.
- [x] Retention pruning строго соблюдает пороги 240 часов (детальные точки) и 90 дней (дневные агрегаты и инциденты).
- [x] Все тесты в `tests/test_metrics_db.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_metrics_db -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/metrics_db.py` (создан)
  - `tests/test_metrics_db.py` (создан)
  - `tasks/task-3_1_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализован модуль `mynet/metrics_db.py` исключительно на стандартной библиотеке Python 3.12 (`sqlite3`, `threading`, `datetime`, `pathlib`, `time`).
  - Добавлены константы (`DETAIL_RETENTION_HOURS=240`, `DAILY_RETENTION_DAYS=90`, `INCIDENT_RETENTION_DAYS=90`, `VALID_ENTITY_TYPES`, `VALID_INCIDENT_REASONS`) и чистые функции `compute_counter_delta`, `bytes_delta_to_mbps`, `utc_day_from_ts`.
  - Реализован потокобезопасный класс `MetricsDB` (с `threading.RLock`, контекстным менеджером и `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `temp_store=MEMORY`), схема из 6 таблиц (`tunnel_points`, `client_points`, `route_points`, `system_points`, `daily_traffic`, `tunnel_incidents`) и все требуемые индексы.
  - Реализованы методы записи с автоматической дневной аккумуляцией (`record_tunnel_sample`, `record_client_sample`, `record_route_sample`, `record_system_sample`), идемпотентным управлением инцидентами (`open_tunnel_incident`, `close_tunnel_incident`), retention pruning (`prune_old_data`) и методами чтения (`get_tunnel_outage_counts_24h`, `get_incidents`, `get_tunnel_history`, `get_client_history`, `get_route_history`, `get_system_history`, `get_daily_traffic`, `get_totals_by_entity`).
  - Написан набор unit-тестов `tests/test_metrics_db.py`, проверяющий WAL-режим, дельты и скорость, все 4 типа детальных точек, дневную агрегацию, жизненный цикл инцидентов, счётчик падений за 24ч, retention pruning (240ч / 90д) и параллельную потокобезопасность.
- **Результат проверки**:
  - `python -m unittest tests.test_metrics_db -v` — `Ran 10 tests in 0.070s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
