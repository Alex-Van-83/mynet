# Задача 2_5_1: Идемпотентный оркестратор `ApplyEngine`, быстрый `apply_routing_only`, полный `uninstall`, сбор диагностики и CLI

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_5`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `2_2_1, 2_3_1, 2_4_1`

## Контекст и цель
Интеграционная задача Спринта 2: собрать компоненты `SettingsStore`, `AmneziaDockerClient`, `IPSetManager`, `TunnelManager` и `NetRulesExecutor` в единый потокобезопасный, идемпотентный сетевой движок `mynet/apply_engine.py` (строго Python 3.12 stdlib) с поддержкой:
1. Полного идемпотентного применения (`ApplyEngine.apply`) под единым `RLock` (`store.lock`) — от проверки `ipset` и синхронизации IP-списков до поднятия туннелей, снятия среза `MYNET_STATS`, пересборки `ip route`/`ip rule`/`iptables` и очистки осиротевших наборов `ipset`.
2. Быстрого переприменения маршрутизации (`ApplyEngine.apply_routing_only`) для реакций `healthcheck` (`ONLINE <-> OFFLINE`) без лишнего скачивания IP-списков и пересоздания интерфейсов `mynetN`.
3. Полного и безопасного `ApplyEngine.uninstall` (для `setup-webui.sh --uninstall` из раздела 11 `docs/specification.md`): удаление всех цепочек `MYNET_*` (включая `MYNET_STATS` и правила Web-UI), всех правил `ip rule` MyNet, таблиц `100..199`, всех интерфейсов/процессов/сокетов `mynet*`, антипетлевых `/32`-маршрутов и всех `mynet_*` наборов `ipset`, не нарушая работу `awg0`/`wg0` и штатных правил Amnezia.
4. Read-only сбора диагностики (`ApplyEngine.collect_diagnostics`) для будущего эндпоинта `GET /api/diagnostics` и CLI (`python -m mynet.apply_engine`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/apply_engine.py` — реализация `ApplyEngine`, `ApplyResult`, `UninstallResult`, runtime-состояния `data/runtime_state.json` и CLI `main()`.
- `tests/test_apply_engine.py` — сквозные unit/integration тесты на моках (полный `apply`, идемпотентность, `OFFLINE <-> ONLINE`, `enabled: false`, сохранение среза `MYNET_STATS`, `uninstall`, `collect_diagnostics`, CLI).

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 3, 4, 5, 6, 7.3, 10, 11.
- `mynet/constants.py`, `mynet/env.py`, `mynet/store.py`, `mynet/docker_amnezia.py`, `mynet/ipset_manager.py`, `mynet/tunnels.py`, `mynet/net_rules.py`.

## Что нужно сделать (ТЗ)

1. **Датаклассы результатов**:
   - `@dataclass(frozen=True, slots=True) class ApplyResult`:
     - `ok: bool`
     - `applied_at: str` (UTC ISO-8601 `"YYYY-MM-DDTHH:MM:SSZ"`)
     - `container_name: str`
     - `mynet_docker_ip: str | None`
     - `active_interfaces: tuple[str, ...]`
     - `skipped_interfaces: dict[str, str]`
     - `ipset_statuses: dict[str, dict[str, Any]]`
     - `pre_flush_stats: dict[str, dict[str, int]]` (`direction_id -> {"packets": int, "bytes": int}`)
     - `direction_marks: dict[str, int]`
     - `ip_rule_base_priority: int`
     - `warnings: tuple[str, ...]`
     - `errors: tuple[str, ...]`
     - Метод `to_dict(self) -> dict[str, Any]`.
   - `@dataclass(frozen=True, slots=True) class UninstallResult`:
     - `ok: bool`
     - `uninstalled_at: str`
     - `container_name: str`
     - `removed_interfaces: tuple[str, ...]`
     - `removed_ipsets: tuple[str, ...]`
     - `removed_endpoint_routes: tuple[str, ...]`
     - `pre_flush_stats: dict[str, dict[str, int]]`
     - `errors: tuple[str, ...]`
     - Метод `to_dict(self) -> dict[str, Any]`.

2. **Персистентное runtime-состояние (`data/runtime_state.json`)**:
   - Хранится отдельно от `configs/settings.json` в каталоге `data/` (атомарная запись через временный файл + `os.replace`, под `self.lock`).
   - Содержит:
     - `direction_marks: dict[str, int]` (для стабильного сопоставления `MYNET_STATS` даже после перезапуска контейнера `mynet`);
     - `ip_rule_base_priority: int | None` (для точной очистки правила `to <subnet> lookup main` на следующем `apply` или `uninstall`);
     - `amnezia_subnet: str | None` (предыдущая подсеть Amnezia — на случай её смены);
     - `endpoint_ips: list[str]` (список установленных `/32`-маршрутов до Endpoint — для их корректного удаления при смене/выключении/uninstall);
     - `active_linux_ifaces: list[str]` (список поднятых `mynetN` — используется быстрым `apply_routing_only`);
     - `last_apply_result: dict[str, Any] | None` (последний результат применения для `GET /api/status`).

3. **Класс `ApplyEngine`**:
   - Конструктор:
     ```python
     class ApplyEngine:
         def __init__(
             self,
             store: SettingsStore,
             docker: AmneziaDockerClient,
             ipset_manager: IPSetManager,
             *,
             env: EnvConfig | None = None,
             tunnel_manager: TunnelManager | None = None,
             rules_executor: NetRulesExecutor | None = None,
             runtime_state_path: str | Path = DEFAULT_RUNTIME_STATE_PATH,
             lock: threading.RLock | None = None,
             self_container: str = "mynet",
         ) -> None:
     ```
     - **Единый мьютекс сериализации**: `self.lock = lock if lock is not None else store.lock` (все операции `apply`, `apply_routing_only`, `uninstall` и запись `runtime_state.json` выполняются строго под `with self.lock:`).
     - Если `env is None` -> `EnvConfig()`.
     - Если `tunnel_manager is None` -> `TunnelManager(docker)`.
     - Если `rules_executor is None` -> `NetRulesExecutor(docker)`.
   - **Метод `apply`**:
     ```python
     def apply(
         self,
         *,
         tunnel_online_map: Mapping[str, bool] | None = None,
         mynet_docker_ip: str | None = None,
         fetch_missing_ipsets: bool = True,
         reconcile_tunnels: bool = True,
         on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = None,
     ) -> ApplyResult:
     ```
     Пошаговый алгоритм под `with self.lock:`:
     1. Прочитать снимок `settings = self._store.get_snapshot()`.
     2. Определить имя контейнера Amnezia: `settings["amnezia"]["container_name"]` (если пусто — `self._docker.find_amnezia_container()`).
     3. Если `mynet_docker_ip is None`, вызвать `self._docker.ensure_shared_network(container_name, self._self_container)` (если вызов вернул `mynet_docker_ip` — использовать его; при ошибке подключения сети фиксировать предупреждение, если это запуск вне контейнера, или пробрасывать `MyNetError` только при критической ошибке Docker).
     4. Проверить/установить `ipset` и синхронизировать все IP-списки (если `reconcile_tunnels=True` или `fetch_missing_ipsets=True`):
        - при полном `apply`: `ipset_statuses = self._ipset_manager.ensure_all_ipsets(container_name, settings["ipsets"], fetch_missing=fetch_missing_ipsets)`;
        - при `reconcile_tunnels=False` (быстрый путь `apply_routing_only`): использовать текущие статусы `self._ipset_manager.get_all_statuses()` без повторного прогона `ipset restore`.
     5. Согласовать upstream-туннели:
        - при `reconcile_tunnels=True`:
          - определить шлюз по умолчанию контейнера `default_gw = self._docker.get_default_gateway(container_name)`;
          - вызвать `tunnel_res = self._tunnel_manager.reconcile(container_name, settings["interfaces"], settings["amnezia"], default_gateway=default_gw, previous_endpoint_ips=state.endpoint_ips)`;
          - взять `active_linux_ifaces = set(tunnel_res.active_ifaces)`.
        - при `reconcile_tunnels=False`:
          - определить живые интерфейсы из `self._tunnel_manager.list_existing_mynet_interfaces(container_name)` (пересечь с `enabled: true` из `settings["interfaces"]`).
     6. Считать текущие правила `ip rule` контейнера (`self._rules_executor.list_ip_rules(...)`).
     7. Построить `plan = build_network_plan(settings, tunnel_online_map=tunnel_online_map, active_linux_ifaces=active_linux_ifaces, mynet_docker_ip=resolved_mynet_ip, webui_port=self._env.webui_port, existing_ip_rules=existing_rules, existing_direction_marks=state.direction_marks)`.
     8. Применить план: `pre_flush_stats = self._rules_executor.apply_plan(container_name, plan, previous_direction_marks=state.direction_marks, previous_base_priority=state.ip_rule_base_priority, amnezia_subnet=state.amnezia_subnet or settings["amnezia"].get("subnet"), on_before_iptables_flush=on_before_iptables_flush)`.
     9. После успешного обновления `iptables` (когда удалённые `ipset` больше не используются в правилах!) выполнить `self._ipset_manager.cleanup_unused_ipsets(container_name, [s["id"] for s in settings["ipsets"]])` (при `reconcile_tunnels=True`).
     10. Сформировать `ApplyResult`, атомарно сохранить обновлённый `runtime_state.json` (включая `last_apply_result`) и вернуть `ApplyResult`.
   - **Метод `apply_routing_only`**:
     - Удобная обёртка: `return self.apply(tunnel_online_map=tunnel_online_map, mynet_docker_ip=mynet_docker_ip, fetch_missing_ipsets=False, reconcile_tunnels=False, on_before_iptables_flush=on_before_iptables_flush)`.
   - **Метод `uninstall`**:
     ```python
     def uninstall(
         self,
         *,
         container_name: str | None = None,
         on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = None,
     ) -> UninstallResult:
     ```
     Строгий порядок безопасной очистки под `with self.lock:`:
     1. Определить `container_name` (из аргумента -> `settings["amnezia"]["container_name"]` -> `find_amnezia_container()`).
     2. Снять финальный срез `MYNET_STATS` и передать в `on_before_iptables_flush` (если передан).
     3. Удалить все цепочки и переходы `MYNET_*` (`self._rules_executor.cleanup_iptables(container_name)`), включая правила Web-UI (`DNAT`, обратный `MASQUERADE`, `filter FORWARD`) и `MYNET_STATS`.
     4. Удалить все `ip rule` MyNet и очистить таблицы `100..199` (`self._rules_executor.cleanup_ip_rules_and_routes(...)`).
     5. Остановить и удалить все `mynet*` интерфейсы, процессы `amneziawg-go`, сокеты и антипетлевые `/32`-маршруты (`self._tunnel_manager.teardown_all(...)`, собрав `endpoint_ips` из `runtime_state.json` и, если применимо, из текущих IPv4 `endpoint_host` в `settings.json`).
     6. Удалить все наборы `ipset` с префиксом `mynet_` / `mynet_tmp_` (`self._ipset_manager.destroy_all_mynet_ipsets(container_name)`).
     7. Обновить `runtime_state.json` (очистив `endpoint_ips`, `active_linux_ifaces`, `ip_rule_base_priority`) и вернуть `UninstallResult`.
     - Если на каком-то шаге очистки возникла некритическая ошибка (например, `ipset` не установлен), фиксировать её в `errors`, но продолжать очистку остальных подсистем (best-effort idempotent uninstall).
   - **Метод `collect_diagnostics(self, *, container_name: str | None = None) -> dict[str, Any]`** (строго read-only!):
     - Собирает вывод read-only команд внутри контейнера Amnezia (`check=False`):
       - `awg_show`: `awg show`
       - `ipset_summary`: `ipset list -t` (только заголовки/статистика без вывода 262k IP-строк!)
       - `iptables_mangle`: `iptables -w 5 -t mangle -S`
       - `iptables_mangle_stats`: `iptables -w 5 -t mangle -L MYNET_STATS -vnx`
       - `iptables_filter`: `iptables -w 5 -t filter -S`
       - `iptables_nat`: `iptables -w 5 -t nat -S`
       - `ip_rule`: `ip -4 rule show`
       - `ip_route_main`: `ip -4 route show`
       - `ip_route_mynet_tables`: `ip -4 route show table all` (отфильтрованный или целиком для таблиц `100..199` / или `ip -4 route show table <t>` для активных таблиц)
     - Возвращает структурированный JSON-сериализуемый словарь с `container_name`, `collected_at` и результатами всех секций.
   - **Метод `get_last_apply_result(self) -> dict[str, Any] | None`**: возвращает глубокую копию последнего `ApplyResult.to_dict()` из памяти/`runtime_state.json`.
   - **CLI `main(argv: Sequence[str] | None = None) -> int` и `if __name__ == "__main__":`**:
     - `argparse` с взаимоисключающими режимами `--apply`, `--uninstall`, `--diagnostics`;
     - опции `--settings`, `--ipsets-dir`, `--runtime-state`, `--mynet-ip`, `--container`;
     - печатает результат в формате JSON (`ensure_ascii=False, indent=2`), возвращает код `0` при успехе и `1` при ошибке.

4. **Написать сквозные unit/integration тесты в `tests/test_apply_engine.py`**:
   - Полный сценарий `apply()`: 2 туннеля (`mynet0`, `mynet1`), 1 таблица с обоими туннелями, 1 `ipset` (URL + manual), 2 маршрута (табличный и `drop`), 2 клиента (1 живой, 1 удалённый в Amnezia), `mynet_docker_ip` определён — проверка порядка операций (`ensure_ipset_installed` -> `ipset restore` -> `tunnels` -> `MYNET_STATS` snapshot -> `cleanup` -> `ip route` -> `ip rule` -> `iptables` -> `cleanup_unused_ipsets`), запись `runtime_state.json`, `ApplyResult.ok == True`.
   - Повторный идемпотентный `apply()`: проверка, что `MYNET_STATS` снимается и передаётся в `on_before_iptables_flush` до очистки `iptables`, `direction_marks` сохраняются, `mynet0`/`mynet1` не перезапускаются заново, кэш `.zone` переиспользуется.
   - Быстрый `apply_routing_only(tunnel_online_map={if0: False, if1: True})`: `ipset` не скачиваются, `amneziawg-go` не дёргается, в `ip rule` для `mynet0` выставляется `lookup 199` при сохранении `default dev mynet0` в таблице `100` и `oif mynet0 lookup 100`, а в `filter FORWARD` добавляется `connmark DROP` для `mynet0`; возврат в `ONLINE` восстанавливает `lookup 100` и Round-Robin.
   - Полный `uninstall()`: снимает финальный срез `MYNET_STATS`, удаляет все `MYNET_*`, `ip rule`, таблицы `100..199`, `mynet*` интерфейсы/процессы/сокеты, `/32`-маршруты Endpoint и `mynet_*` ipset, не трогая `awg0` и штатные правила Amnezia.
   - `collect_diagnostics()`: строго read-only команды, корректная обработка отсутствующего `MYNET_STATS` и `ipset`.
   - CLI `main(["--diagnostics", ...])` и `main(["--uninstall", ...])` (через мок/передачу зависимостей или патч `AmneziaDockerClient`).

## Критерии готовности и проверка (Verification)
- [x] В `mynet/apply_engine.py` используются только модули стандартной библиотеки Python 3.12.
- [x] `ApplyEngine` сериализует операции единым `RLock` (`store.lock`), сохраняет срез `MYNET_STATS` до пересборки `iptables`, реализует полный `apply`, быстрый `apply_routing_only`, полный безопасный `uninstall`, `collect_diagnostics` и CLI.
- [x] Все unit-тесты в `tests/test_apply_engine.py` проходят на 100%.
- Команда проверки: `python -m unittest tests/test_apply_engine.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/apply_engine.py` (создан)
  - `tests/test_apply_engine.py` (создан)
  - `tasks/task-2_5_1.md` (обновлён статус и отчёт о выполнении)
- **Что сделано**:
  - Реализованы замороженные датаклассы `ApplyResult` и `UninstallResult` с методами `to_dict()`, а также `RuntimeState` для атомарного чтения/записи `data/runtime_state.json` (через `tempfile.NamedTemporaryFile` + `os.fsync` + `os.replace`, устойчивого к отсутствующему или повреждённому файлу).
  - Реализован потокобезопасный оркестратор `ApplyEngine` (использует только stdlib Python 3.12) с единым `RLock` (`store.lock`):
    - `apply(...)`: полный идемпотентный цикл — чтение снимка `SettingsStore`, определение контейнера Amnezia, подключение к общей Docker-сети (`ensure_shared_network` с нефатальным предупреждением при `DOCKER_NETWORK_CONNECT_FAILED`), синхронизация IP-списков (`ensure_all_ipsets`), согласование туннелей (`TunnelManager.reconcile`) с `/32`-маршрутами, чтение текущих `ip rule`, построение детерминированного плана `build_network_plan`, снятие среза `MYNET_STATS` до очистки и применение правил (`NetRulesExecutor.apply_plan`), очистка осиротевших `ipset` (`cleanup_unused_ipsets`) после обновления `iptables` и сохранение `runtime_state.json`.
    - `apply_routing_only(...)`: быстрая обёртка над `apply(..., fetch_missing_ipsets=False, reconcile_tunnels=False)` для переходов `ONLINE <-> OFFLINE` без перезагрузки списков IP и пересоздания интерфейсов `mynetN`.
    - `uninstall(...)`: best-effort идемпотентная полная очистка — снятие финального среза `MYNET_STATS`, удаление всех цепочек и переходов `MYNET_*` (включая `MYNET_STATS` и правила Web-UI), удаление правил `ip rule` MyNet и таблиц `100..199`, остановка/удаление всех `mynet*` интерфейсов/процессов/сокетов и `/32`-маршрутов Endpoint, удаление `mynet_*`/`mynet_tmp_*` ipset без затрагивания `awg0` и штатных правил Amnezia, очистка активного состояния в `runtime_state.json`.
    - `collect_diagnostics(...)`: строго read-only сбор 9 диагностических секций (`awg_show`, `ipset_summary`, `iptables_mangle`, `iptables_mangle_stats`, `iptables_filter`, `iptables_nat`, `ip_rule`, `ip_route_main`, `ip_route_mynet_tables` с фильтрацией таблиц `100..199`) и `get_last_apply_result()`.
    - CLI `main(argv)` (`python -m mynet.apply_engine`) с взаимоисключающими режимами `--apply`, `--uninstall`, `--diagnostics` и опциями `--settings`, `--ipsets-dir`, `--runtime-state`, `--mynet-ip`, `--container`.
  - Написаны 11 сквозных unit/integration тестов в `tests/test_apply_engine.py` на stateful фейковом контейнере Amnezia, проверяющих порядок операций полного `apply`, идемпотентность и сохранение `MYNET_STATS` / `direction_marks` / кэша `.zone` / туннелей, быстрый `apply_routing_only` (`OFFLINE <-> ONLINE`), отключение туннеля (`enabled: false`), полный и best-effort `uninstall`, read-only `collect_diagnostics` (в том числе при отсутствующих `MYNET_STATS` и `ipset`), обработку ошибок подключения сети и битого `runtime_state.json`, а также все режимы CLI.
- **Результат проверки**:
  - `python -m unittest tests/test_apply_engine.py -v` — `Ran 11 tests in 0.584s — OK` (11/11 passed).
  - `python -m py_compile mynet/apply_engine.py tests/test_apply_engine.py` — успешно (exit code 0).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
