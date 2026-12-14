# Задача 3_3_1: Фоновые наблюдатели (`IPSetUpdater` и `DockerEventsWatcher`)

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_3`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Согласно разделам 2, 3 и 4.3 `docs/specification.md`, в sidecar-контейнере `mynet` должны работать два независимых фоновых наблюдателя:
1. **`IPSetUpdater`** — периодически (раз в `IPSET_UPDATE_INTERVAL`, по умолчанию `21600` сек / 6 часов) скачивает обновлённые URL-списки `ipset` и выполняет атомарный `ipset swap` внутри контейнера Amnezia (без пересборки `iptables` и без разрыва соединений).
2. **`DockerEventsWatcher`** — подписывается на поток `docker events` хоста и отслеживает появление/перезапуск контейнера `amnezia-awg*`. При обнаружении события `start` автоматически:
   - подключает `mynet` к Docker-сети контейнера Amnezia;
   - гарантирует установку `ipset` внутри Amnezia;
   - синхронизирует сетевые параметры и список клиентов Amnezia в `configs/settings.json`;
   - оповещает колбэк о восстановлении (чтобы `HealthMonitor` сбросил таймеры прогрева туннелей);
   - выполняет полный идемпотентный `ApplyEngine.apply(...)` под единым `ApplyEngine.lock`.

Цель подзадачи — реализовать модуль `mynet/watchers.py` и unit-тесты `tests/test_watchers.py` (с полным мокированием Docker CLI / `Popen`, без реального Docker).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/watchers.py` — классы `IPSetUpdater`, `DockerEventsWatcher` и парсеры событий Docker.
- `tests/test_watchers.py` — unit-тесты на периодическое обновление `ipset`, обработку ошибок по отдельным спискам, парсинг `docker events`, debounce, автопереподключение с backoff и полный цикл восстановления Amnezia.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 3, 4.3.
- `mynet/constants.py` — `AMNEZIA_CONTAINER_PREFIX`, `MyNetError`.
- `mynet/env.py` — `EnvConfig`.
- `mynet/store.py` — `SettingsStore`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient` (`ensure_shared_network`, `ensure_ipset_installed`, `sync_with_amnezia`, `find_amnezia_container`).
- `mynet/ipset_manager.py` — `IPSetManager` (`sync_ipset`, `IPSetRuntimeStatus`).
- `mynet/apply_engine.py` — `ApplyEngine` (`lock`, `apply`, `ApplyResult`).
- `mynet/net_rules.py` — `TrafficCounter`.

## Что нужно сделать (ТЗ)

1. **Экспорт (`__all__`) в `mynet/watchers.py`**:
   - `IPSetUpdater`, `DockerEventsWatcher`, `parse_docker_event_line`, `is_amnezia_start_event`, `DOCKER_EVENTS_COMMAND`.

2. **Класс `IPSetUpdater`**:
   - Конструктор:
     ```python
     class IPSetUpdater:
         def __init__(
             self,
             store: SettingsStore,
             ipset_manager: IPSetManager,
             docker: AmneziaDockerClient,
             *,
             env: EnvConfig | None = None,
             interval_seconds: float | None = None,
             on_error: Callable[[str, Exception], None] | None = None,
         ) -> None:
     ```
     - Интервал берётся из `interval_seconds` (если задан), иначе из `env.ipset_update_interval` (или `EnvConfig().ipset_update_interval`).
   - **`run_once(self, *, container_name: str | None = None) -> dict[str, IPSetRuntimeStatus]`**:
     - Берёт снапшот настроек `store.get_snapshot()`.
     - Выбирает только те `ipsets`, у которых список `urls` непустой. Если таких списков нет — возвращает `{}` без обращения к Docker.
     - Определяет `target_container` (`container_name` → `amnezia.container_name` → `docker.find_amnezia_container()`).
     - Для каждого URL-списка вызывает `ipset_manager.sync_ipset(target_container, ipset_cfg, fetch_urls=True, ensure_binary=True)` **НЕ** удерживая `store.lock` / `apply_engine.lock` во время HTTP-загрузки (у `IPSetManager` уже есть собственный внутренний лок и атомарный `ipset swap`).
     - Ошибка при обновлении одного `ipset` логируется (и передаётся в `on_error(ipset_id, exc)`, если задан), не прерывая обновление остальных списков.
     - Возвращает словарь `{ipset_id: IPSetRuntimeStatus}` успешно синхронизированных списков.
   - **Фоновый поток**:
     - `start(self) -> None`: запускает daemon-поток (`name="mynet-ipset-updater"`), идемпотентно (повторный `start()` при работающем потоке ничего не дублирует).
     - Поток ждёт `interval_seconds` через `stop_event.wait(timeout=...)` (или пробуждается раньше через `trigger_now()`), затем вызывает `run_once()`, перехватывая любые исключения чтобы поток не падал.
     - `trigger_now(self) -> None`: будит цикл для немедленного внеочередного обновления.
     - `stop(self, timeout: float = 5.0) -> None`: выставляет `stop_event` и корректно завершает поток (`join(timeout)`).
     - Свойства `is_running: bool`, `last_run_at: float | None`.

3. **Парсинг событий Docker**:
   - `DOCKER_EVENTS_COMMAND: tuple[str, ...] = ("docker", "events", "--filter", "type=container", "--filter", "event=start", "--format", "{{json .}}")`
   - `parse_docker_event_line(raw_line: str) -> dict[str, Any] | None`:
     - безопасно парсит одну JSON-строку потока `docker events`; при пустой строке или невалидном JSON возвращает `None`.
   - `is_amnezia_start_event(event: Mapping[str, Any]) -> str | None`:
     - проверяет, что `Type` (или `type`) равно `"container"`, `Action` (или `status`) равно `"start"`;
     - извлекает имя контейнера из `Actor.Attributes.name` (удаляя возможный ведущий `/`);
     - если имя начинается с `AMNEZIA_CONTAINER_PREFIX` (`"amnezia-awg"`), возвращает очищенное имя контейнера (например, `"amnezia-awg2"`), иначе `None`.

4. **Класс `DockerEventsWatcher`**:
   - Конструктор:
     ```python
     class DockerEventsWatcher:
         def __init__(
             self,
             store: SettingsStore,
             docker: AmneziaDockerClient,
             apply_engine: ApplyEngine,
             *,
             self_container: str = "mynet",
             get_tunnel_online_map: Callable[[], Mapping[str, bool]] | None = None,
             on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = None,
             on_amnezia_recovered: Callable[[str], None] | None = None,
             debounce_seconds: float = 1.5,
             reconnect_backoff_base: float = 1.0,
             reconnect_backoff_max: float = 30.0,
             process_factory: Callable[[Sequence[str]], Any] | None = None,
         ) -> None:
     ```
     - `process_factory` по умолчанию запускает `subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1)` — инъекция фабрики делает поток полностью тестируемым без реального Docker!
   - **`recover_amnezia(self, container_name: str | None = None) -> ApplyResult`**:
     - выполняется под единым `with self._apply_engine.lock:`:
       1. Определяет `target_container`: переданный `container_name` или `self._docker.find_amnezia_container()`.
       2. Вызывает `self._docker.ensure_shared_network(target_container, self._self_container)` (если `DOCKER_NETWORK_CONNECT_FAILED`, логирует предупреждение и продолжает, чтобы не блокировать восстановление правил).
       3. Вызывает `self._docker.ensure_ipset_installed(target_container)`.
       4. Вызывает `amnezia_params, merged_clients = self._docker.sync_with_amnezia(self._store.list_clients(), container_name=target_container)` и сохраняет через `self._store.update_amnezia_and_clients(amnezia_params, merged_clients)`.
       5. Если задан `on_amnezia_recovered`: вызывает `on_amnezia_recovered(target_container)` (ошибки колбэка логируются и не срывают `apply`) — до получения `tunnel_online_map`, чтобы туннели получили свежий grace period.
       6. Получает `online_map = dict(get_tunnel_online_map())` если колбэк задан, иначе `None`.
       7. Вызывает и возвращает `self._apply_engine.apply(tunnel_online_map=online_map, on_before_iptables_flush=self._on_before_iptables_flush, container_name=target_container)`.
   - **Поток подписки на `docker events`**:
     - `start(self) -> None`: запускает daemon-поток (`name="mynet-docker-events"`), идемпотентно.
     - В цикле до `stop_event`:
       - запускает процесс `DOCKER_EVENTS_COMMAND` через `process_factory`;
       - построчно читает `proc.stdout`;
       - при обнаружении `is_amnezia_start_event(event)`:
         - выполняет короткий debounce (`stop_event.wait(debounce_seconds)`), позволяя контейнеру Amnezia завершить инициализацию `awg0` и отбрасывая дребезг;
         - вызывает `recover_amnezia(container_name)` (ошибки логируются, цикл продолжает работу);
         - сбрасывает текущий `backoff` к `reconnect_backoff_base`.
       - если процесс завершился (EOF / ошибка запуска `OSError`) и `stop_event` не установлен — логирует предупреждение, ждёт `backoff` через `stop_event.wait(backoff)` и удваивает `backoff` до `reconnect_backoff_max`.
     - `stop(self, timeout: float = 5.0) -> None`: выставляет `stop_event`, корректно завершает активный дочерний процесс (`terminate()` -> при необходимости `kill()`, закрывает `stdout`/`stderr`) и ждёт поток `join(timeout)`.
     - Свойства `is_running: bool`, `recovery_count: int`.

5. **Unit-тесты (`tests/test_watchers.py`)**:
   - `IPSetUpdater.run_once`: обновляет только URL-списки, пропускает чисто ручные списки; ошибка одного списка не прерывает обновление второго; при отсутствии URL-списков Docker не вызывается.
   - `IPSetUpdater`: `start()` -> `trigger_now()` -> `stop()` корректно запускает цикл и останавливается без зависания.
   - `parse_docker_event_line` и `is_amnezia_start_event`: `amnezia-awg2` start (распознаётся), `amnezia-awg` start (распознаётся), ведущий `/` в имени, посторонний контейнер `nginx` (игнорируется), событие `die`/`stop` (игнорируется), битый JSON (игнорируется).
   - `DockerEventsWatcher.recover_amnezia`: проверяет строгий порядок вызовов (`ensure_shared_network` -> `ensure_ipset_installed` -> `sync_with_amnezia` -> `store.update_amnezia_and_clients` -> `on_amnezia_recovered` -> `apply_engine.apply`), работу под `apply_engine.lock`.
   - `DockerEventsWatcher` поток: мок-процесс выдаёт событие старта `amnezia-awg2`, затем завершается; проверяем, что `recover_amnezia` вызвался, при обрыве потока происходит переподключение (reconnect) с backoff, а `stop()` завершает процесс и поток без утечек.

## Критерии готовности и проверка (Verification)
- [x] Создан `mynet/watchers.py` строго на stdlib Python 3.12.
- [x] `IPSetUpdater` обновляет URL-списки атомарно без блокировки `apply_engine.lock` на время скачивания.
- [x] `DockerEventsWatcher` отслеживает `amnezia-awg*`, поддерживает debounce, автопереподключение и полное восстановление под `apply_engine.lock`.
- [x] Все тесты в `tests/test_watchers.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_watchers -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/watchers.py` (создан)
  - `tests/test_watchers.py` (создан)
  - `tasks/task-3_3_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализованы парсеры потока `docker events` (`DOCKER_EVENTS_COMMAND`, `parse_docker_event_line`, `is_amnezia_start_event`) с поддержкой `Type`/`type`, `Action`/`status`, очистки ведущего `/` и фильтрации по префиксу `AMNEZIA_CONTAINER_PREFIX`.
  - Реализован `IPSetUpdater` с `run_once()` (обновление только URL-списков без обращения к Docker при их отсутствии, без удержания `store.lock` / `apply_engine.lock` на время загрузки, изоляция ошибок отдельных списков с `on_error`), фоновым daemon-потоком `mynet-ipset-updater`, идемпотентным `start()`, внеочередным `trigger_now()`, корректным `stop()` и свойствами `is_running`, `last_run_at`.
  - Реализован `DockerEventsWatcher` с сериализованным `recover_amnezia()` под `apply_engine.lock` (строгий порядок `ensure_shared_network` -> `ensure_ipset_installed` -> `sync_with_amnezia` -> `store.update_amnezia_and_clients` -> `on_amnezia_recovered` -> `get_tunnel_online_map` -> `apply_engine.apply`, устойчивость к `DOCKER_NETWORK_CONNECT_FAILED` и ошибкам колбэка), daemon-потоком `mynet-docker-events`, debounce, экспоненциальным backoff при EOF/`OSError` со сбросом при событии, корректным завершением дочернего процесса (`terminate` -> fallback `kill` + закрытие `stdout`/`stderr`) и свойствами `is_running`, `recovery_count`.
  - Написаны unit-тесты в `tests/test_watchers.py` (11 тестов), покрывающие все сценарии без реального Docker.
- **Результат проверки**:
  - `python -m unittest tests.test_watchers -v` — `Ran 11 tests in 0.329s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
