# Задача 3_6_1: Оркестратор сервиса и точка входа (`MyNetApp`, `python -m mynet`)

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_6`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `3_3_1`, `3_5_2`

## Контекст и цель
После завершения всех подсистем Спринтов 1–3 (`SettingsStore`, `AmneziaDockerClient`, `IPSetManager`, `TunnelManager`, `ApplyEngine`, `MetricsDB`, `AuthManager`, `HealthMonitor`, `IPSetUpdater`, `DockerEventsWatcher`, `MyNetHTTPServer`) необходим единый класс-оркестратор приложения `MyNetApp` и CLI-точка входа `python -m mynet`, которая будет запускаться как главный процесс sidecar-контейнера `mynet`.

Требования к жизненному циклу запуска (разделы 2, 3, 8 и 11 `docs/specification.md`):
1. Инициализация `SettingsStore`, `AuthManager` (`.ui_secret` + `.admin_initial_password` → `data/auth.json`) и `MetricsDB` (WAL).
2. Первичная синхронизация с контейнером Amnezia и первичное применение правил (`ensure_shared_network` → `ensure_ipset_installed` → `sync_with_amnezia` → `ApplyEngine.apply`), но **с устойчивостью к временно остановленному контейнеру Amnezia**: если при старте `mynet` контейнер Amnezia ещё не запущен, сервис логирует предупреждение и **не падает**, а продолжает работать (HTTP-сервер + `DockerEventsWatcher` автоматически восстановят всё при появлении `amnezia-awg*`).
3. Запуск фоновых сервисов (`HealthMonitor`, `IPSetUpdater`, `DockerEventsWatcher`) и `MyNetHTTPServer` на `0.0.0.0:<WEBUI_PORT>`.
4. Корректная остановка (`graceful shutdown`) по `SIGTERM` / `SIGINT` или методу `stop()`: остановка HTTP-сервера, завершение всех фоновых потоков и дочернего процесса `docker events`, закрытие `MetricsDB`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/app.py` — класс `MyNetApp`, конфигурация путей `AppPaths`, жизненный цикл `bootstrap()` / `start()` / `stop()` / `serve_forever()`.
- `mynet/__main__.py` — CLI-точка входа `python -m mynet`.
- `tests/test_app.py` — сквозные интеграционные тесты сборки, старта, HTTP-запросов, устойчивости к отсутствию Amnezia при старте, события `docker events` и graceful shutdown.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 3, 8, 11.
- `mynet/constants.py`, `mynet/env.py`, `mynet/store.py`, `mynet/docker_amnezia.py`, `mynet/ipset_manager.py`, `mynet/tunnels.py`, `mynet/net_rules.py`, `mynet/apply_engine.py`, `mynet/metrics_db.py`, `mynet/auth.py`, `mynet/healthcheck.py`, `mynet/watchers.py`, `mynet/api.py`.

## Что нужно сделать (ТЗ)

1. **Конфигурация путей `AppPaths` (`@dataclass(frozen=True, slots=True)`) в `mynet/app.py`**:
   - Поля со значениями по умолчанию из `mynet/constants.py`:
     - `settings_path: Path = Path(DEFAULT_SETTINGS_PATH)`
     - `ipsets_dir: Path = Path(DEFAULT_IPSETS_DIR)`
     - `runtime_state_path: Path = Path(DEFAULT_RUNTIME_STATE_PATH)`
     - `metrics_db_path: Path = Path(DEFAULT_METRICS_DB_PATH)`
     - `auth_path: Path = Path(DEFAULT_AUTH_PATH)`
     - `ui_secret_path: Path = Path(DEFAULT_UI_SECRET_PATH)`
     - `initial_password_path: Path = Path(DEFAULT_INITIAL_PASSWORD_PATH)`
     - `static_dir: Path = Path("webui")`
   - Удобный класс-метод `AppPaths.from_base_dir(base_dir: str | Path) -> AppPaths` (упрощает запуск с кастомной рабочей директорией и тесты).

2. **Класс `MyNetApp` в `mynet/app.py`**:
   - Сигнатура конструктора с поддержкой dependency injection (для тестов) и автосборки по умолчанию:
     ```python
     class MyNetApp:
         def __init__(
             self,
             *,
             env: EnvConfig | None = None,
             paths: AppPaths | None = None,
             host: str = "0.0.0.0",
             port: int | None = None,
             self_container: str = "mynet",
             docker: AmneziaDockerClient | None = None,
             ipset_fetcher: UrlFetcher | None = None,
             events_process_factory: Callable[[Sequence[str]], Any] | None = None,
             proc_root: str | Path = "/proc",
             enable_watchers: bool = True,
             enable_healthcheck: bool = True,
         ) -> None:
     ```
   - Создаёт и связывает все компоненты с **одним общим `store.lock`**:
     - `self.store = SettingsStore(paths.settings_path)`
     - `self.docker = docker or AmneziaDockerClient()`
     - `self.ipset_manager = IPSetManager(self.docker, env=self.env, ipsets_dir=paths.ipsets_dir, ...)`
     - `self.tunnel_manager = TunnelManager(self.docker)`
     - `self.rules_executor = NetRulesExecutor(self.docker)`
     - `self.apply_engine = ApplyEngine(self.store, self.docker, self.ipset_manager, env=self.env, tunnel_manager=self.tunnel_manager, rules_executor=self.rules_executor, runtime_state_path=paths.runtime_state_path, lock=self.store.lock, self_container=self_container)`
     - `self.metrics_db = MetricsDB(paths.metrics_db_path)`
     - `self.auth_manager = AuthManager(auth_path=paths.auth_path, secret_path=paths.ui_secret_path, initial_password_path=paths.initial_password_path, session_ttl=self.env.session_ttl)`
     - `self.health_monitor = HealthMonitor(self.store, self.docker, self.apply_engine, self.metrics_db, env=self.env, rules_executor=self.rules_executor, proc_root=proc_root)`
     - `self.ipset_updater = IPSetUpdater(self.store, self.ipset_manager, self.docker, env=self.env)`
     - `self.docker_watcher = DockerEventsWatcher(self.store, self.docker, self.apply_engine, self_container=self_container, get_tunnel_online_map=self.health_monitor.get_tunnel_online_map, on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats, on_amnezia_recovered=lambda _c: self.health_monitor.notify_tunnels_started(), process_factory=events_process_factory)`
     - `self.api_service = MyNetAPIService(store=self.store, docker=self.docker, ipset_manager=self.ipset_manager, apply_engine=self.apply_engine, metrics_db=self.metrics_db, auth_manager=self.auth_manager, health_monitor=self.health_monitor, env=self.env, static_dir=paths.static_dir)`
   - **`bootstrap(self, *, run_initial_sync: bool = True, run_initial_apply: bool = True) -> dict[str, Any]`**:
     - Инициализирует `store.ensure_initialized()` и `auth_manager.ensure_initialized()`.
     - Если `run_initial_sync` или `run_initial_apply`:
       - в `try/except MyNetError` (и `OSError`):
         - при `run_initial_sync`: под `apply_engine.lock` синхронизирует параметры и клиентов Amnezia (`sync_with_amnezia` + `store.update_amnezia_and_clients`), отмечает старт туннелей (`health_monitor.notify_tunnels_started()`);
         - при `run_initial_apply`: под `apply_engine.lock` вызывает `apply_engine.apply(tunnel_online_map=self.health_monitor.get_tunnel_online_map(), on_before_iptables_flush=self.health_monitor.handle_pre_flush_stats)`.
       - при ошибке (например, контейнер Amnezia сейчас не запущен) логирует предупреждение и возвращает статус с полем `"warning"`, **не роняя сервис**!
   - **`start(self, *, run_initial_sync: bool = True, run_initial_apply: bool = True) -> None`**:
     - Вызывает `bootstrap(...)`.
     - Создаёт и запускает `MyNetHTTPServer` в отдельном потоке (`name="mynet-http-server"`), сохраняет фактический `server_address` (полезно для `port=0` в тестах).
     - Запускает `health_monitor` (если `enable_healthcheck`), `ipset_updater` и `docker_watcher` (если `enable_watchers`).
     - Идемпотентно (повторный `start()` не создаёт дубликаты).
   - **`stop(self, timeout: float = 5.0) -> None`**:
     - Идемпотентно и безопасно останавливает все компоненты в обратном порядке:
       1. `docker_watcher.stop(timeout)`
       2. `ipset_updater.stop(timeout)`
       3. `health_monitor.stop(timeout)`
       4. `http_server.shutdown()` + `http_server.server_close()` + `join` потока HTTP-сервера
       5. `metrics_db.close()`
   - **`serve_forever(self, *, run_initial_sync: bool = True, run_initial_apply: bool = True, install_signals: bool = True) -> None`**:
     - Устанавливает обработчики `SIGINT` / `SIGTERM` (если вызывается в главном потоке и `install_signals=True`), которые выставляют `stop_event`.
     - Вызывает `start(...)`, ждёт `stop_event.wait()`, и в блоке `finally` гарантированно вызывает `stop()`.
   - Свойство `bound_port: int | None` (фактический порт, на котором слушает HTTP-сервер).

3. **CLI-точка входа `mynet/__main__.py`**:
   - Поддерживает аргументы:
     - `--host` (по умолчанию `"0.0.0.0"`)
     - `--port` (по умолчанию из `EnvConfig.webui_port`)
     - `--base-dir` (опционально, переопределяет базовый каталог `AppPaths.from_base_dir`)
     - `--settings`, `--static-dir` (точечные переопределения)
     - `--self-container` (по умолчанию `"mynet"`)
     - `--no-initial-sync`, `--no-initial-apply`
     - `--log-level` (`DEBUG`, `INFO`, `WARNING`, `ERROR`, по умолчанию `INFO`)
   - Настраивает `logging.basicConfig` с понятным форматом (`%(asctime)s %(levelname)s [%(name)s] %(message)s`), загружает `load_env_config(strict=False)`, создаёт `MyNetApp` и вызывает `serve_forever()`.

4. **Сквозные интеграционные тесты (`tests/test_app.py`)**:
   - Тест 1: полный запуск `MyNetApp` во временном каталоге с `port=0`, `.admin_initial_password` и мок-Docker: проверка, что `bootstrap()` выполнил `sync` + `apply`, `GET /api/health` отвечает `200`, логин по начальному паролю работает, `GET /api/dashboard` и `GET /api/status` отвечают `200`, `stop()` чисто завершает все потоки и закрывает `MetricsDB`.
   - Тест 2: запуск `MyNetApp` при недоступном контейнере Amnezia (`find_amnezia_container` бросает `MyNetError`): сервис НЕ падает, HTTP-сервер поднимается, `/api/health` отвечает `200`, `bootstrap()` возвращает предупреждение.
   - Тест 3: проверка связки `DockerEventsWatcher` → `on_amnezia_recovered` → `HealthMonitor.notify_tunnels_started()` + `ApplyEngine.apply` через мок-поток `docker events` внутри запущенного `MyNetApp`.
   - Тест 4: проверка парсера аргументов `mynet/__main__.py` (`_build_arg_parser`).

## Критерии готовности и проверка (Verification)
- [x] Созданы `mynet/app.py` и `mynet/__main__.py` строго на stdlib Python 3.12.
- [x] Все компоненты разделяют единый `SettingsStore.lock` / `ApplyEngine.lock` и хук `handle_pre_flush_stats`.
- [x] Graceful shutdown корректно останавливает HTTP-сервер, все фоновые потоки и `MetricsDB`.
- [x] Все тесты в `tests/test_app.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_app -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/app.py` — создан модуль с `AppPaths` (`from_base_dir`) и оркестратором `MyNetApp` (`bootstrap`, `start`, `stop`, `request_stop`, `serve_forever`, `bound_port`).
  - `mynet/__main__.py` — создана CLI-точка входа `python -m mynet` с `_build_arg_parser()` и `main()`.
  - `tests/test_app.py` — созданы сквозные интеграционные тесты (9 тестов) для запуска, HTTP/авторизации, устойчивости к отсутствию Amnezia, события `docker events` -> `on_amnezia_recovered` -> `notify_tunnels_started` + `apply`, `serve_forever`, `AppPaths` и CLI-парсера.
- **Что сделано**:
  - Реализован `AppPaths` (`@dataclass(frozen=True, slots=True)`) с путями по умолчанию из `mynet/constants.py` и фабрикой `AppPaths.from_base_dir()`.
  - Реализован `MyNetApp`, связывающий `SettingsStore`, `AmneziaDockerClient`, `IPSetManager`, `TunnelManager`, `NetRulesExecutor`, `ApplyEngine`, `MetricsDB`, `AuthManager`, `HealthMonitor`, `IPSetUpdater`, `DockerEventsWatcher` и `MyNetAPIService` с общим `SettingsStore.lock` и хуком `HealthMonitor.handle_pre_flush_stats`.
  - В `bootstrap()` реализована отказоустойчивая первичная инициализация (`ensure_shared_network` -> `ensure_ipset_installed` -> `sync_with_amnezia` -> `notify_tunnels_started` -> `ApplyEngine.apply`): при недоступности контейнера Amnezia логируется предупреждение и возвращается поле `"warning"` без падения сервиса.
  - В `start()` / `stop()` / `serve_forever()` реализованы идемпотентный старт, обработка `SIGINT`/`SIGTERM` и корректный graceful shutdown в обратном порядке (`docker_watcher` -> `ipset_updater` -> `health_monitor` -> `MyNetHTTPServer` -> `MetricsDB.close()`).
  - Реализована CLI-точка входа `mynet/__main__.py` с поддержкой всех требуемых флагов и настройкой `logging.basicConfig`.
- **Результат проверки**:
  - `python -m unittest tests.test_app -v` — 9/9 тестов пройдено успешно (`OK`, 2.733s).
  - `python -m mynet --help` — код возврата `0`, справка CLI выводится корректно.
- **Проблемы / блокеры** *(если есть)*:
  - нет
