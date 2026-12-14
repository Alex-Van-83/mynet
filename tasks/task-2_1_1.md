# Задача 2_1_1: Константы сетевой схемы + поддержка `stdin`, `ensure_ipset_installed` и `get_default_gateway` в Docker-клиенте

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Это базовая стартовая задача Спринта 2, от которой зависят параллельные ветки `2_2_1` (`ipset_manager`), `2_3_1` (`tunnels`) и `2_4_1` (`net_rules`).

Необходимо:
1. Добавить в `mynet/constants.py` единые константы битовой схемы `CONNMARK`, смещений приоритетов `ip rule`, имён корневых цепочек `MYNET_*` и путей runtime-файлов, чтобы все параллельные модули Спринта 2 опирались на общий контракт.
2. Расширить `mynet/docker_amnezia.py` (строго Python 3.12 stdlib, с сохранением 100% обратной совместимости со всеми тестами Спринта 1):
   - добавить передачу `stdin` (`docker exec -i`) для атомарного `ipset restore -exist` и безопасной записи `mynetN.conf` без утечки приватных ключей в аргументы командной строки;
   - добавить проверку/автоустановку `ipset` внутри контейнера Amnezia (`apk add --no-cache ipset`);
   - добавить определение шлюза по умолчанию и внешнего интерфейса контейнера Amnezia (`ip -4 route show default`) для антипетлевых `/32`-маршрутов до `Endpoint` upstream-туннелей.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/constants.py` — добавление констант битовой схемы `CONNMARK`, приоритетов `ip rule`, имён цепочек `MYNET_*` и путей runtime-состояния.
- `mynet/docker_amnezia.py` — поддержка `input_text`/`stdin` в `default_command_runner` и `exec_in_container`, добавление `parse_default_route`, `ensure_ipset_installed` и `get_default_gateway`.
- `tests/test_docker_amnezia.py` — unit-тесты для новых возможностей `docker_amnezia` и инвариантов новых констант.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 5, 9, 11.
- `tests/test_env.py` — существующие проверки констант (не ломать).

## Что нужно сделать (ТЗ)

1. **Дополнить `mynet/constants.py`** (не изменяя и не удаляя ни одной существующей константы или класса ошибки!):
   - Константы битовой схемы `CONNMARK`:
     - `TUNNEL_MARK_BASE: int = 0x0100` (туннель `mynetN` получает `TUNNEL_MARK_BASE + N`, т.е. `0x0100..0x0162`)
     - `DROP_MARK: int = 0x0200` (младшая метка для `action: "drop"` и табличного Kill-Switch при 0 `ONLINE` интерфейсах)
     - `DIR_LOCAL_MARK: int = 0x00010000` (старшие биты направления `local`)
     - `DIR_DIRECT_MARK: int = 0x00020000` (старшие биты направления `direct`)
     - `DIR_ROUTE_MIN_INDEX: int = 0x0003` (минимальный 16-битный индекс маршрута в старших битах)
     - `DIR_ROUTE_MAX_INDEX: int = 0xFFFF` (максимальный 16-битный индекс маршрута в старших битах)
   - Константы раскладки приоритетов `ip rule` внутри блока MyNet:
     - `IP_RULE_FWMARK_OFFSET: int = 10` (`B + 10 + N` для `N = 0..98`, т.е. `10010..10108`)
     - `IP_RULE_OIF_OFFSET: int = 200` (`B + 200 + N` для `N = 0..98`, т.е. `10200..10298`, без коллизий даже при `N = 98`)
     - `IP_RULE_BLOCK_SIZE: int = 300` (размер защищённого диапазона `[B, B + 299]`)
     - `IP_RULE_MAX_PRIORITY: int = 32765` (строго меньше `32766` штатного `lookup main`)
   - Константы имён корневых цепочек `iptables` (все начинаются с `IPTABLES_CHAIN_PREFIX = "MYNET_"`):
     - `IPTABLES_MANGLE_PREROUTING_CHAIN: str = "MYNET_PREROUTING"`
     - `IPTABLES_CLASSIFY_CHAIN: str = "MYNET_CLASSIFY"`
     - `IPTABLES_MANGLE_FORWARD_CHAIN: str = "MYNET_MANGLE_FORWARD"`
     - `IPTABLES_MANGLE_INPUT_CHAIN: str = "MYNET_MANGLE_INPUT"`
     - `IPTABLES_MANGLE_OUTPUT_CHAIN: str = "MYNET_MANGLE_OUTPUT"`
     - `IPTABLES_FILTER_FORWARD_CHAIN: str = "MYNET_FILTER_FORWARD"`
     - `IPTABLES_NAT_PREROUTING_CHAIN: str = "MYNET_NAT_PREROUTING"`
     - `IPTABLES_NAT_POSTROUTING_CHAIN: str = "MYNET_NAT_POSTROUTING"`
   - Пути к runtime-файлам (в каталоге `data/`, уже закрытом `.gitignore`):
     - `DEFAULT_IPSETS_STATUS_PATH: str = "data/ipsets/status.json"`
     - `DEFAULT_RUNTIME_STATE_PATH: str = "data/runtime_state.json"`

2. **Расширить `mynet/docker_amnezia.py`** (обратно совместимо с существующими 2-аргументными `CommandRunner`):
   - Обновить `default_command_runner`:
     ```python
     def default_command_runner(
         cmd: Sequence[str],
         timeout: float = 15.0,
         *,
         input_text: str | None = None,
     ) -> CommandResult:
     ```
     Передавать `input=input_text` в `subprocess.run(...)`. Все существующие ошибки (`DOCKER_COMMAND_TIMEOUT`, `DOCKER_CLI_UNAVAILABLE`) и поведение при `input_text=None` сохраняются без изменений.
   - Обновить тип `CommandRunner = Callable[..., CommandResult]` (чтобы допускать как `(cmd, timeout) -> CommandResult`, так и `(cmd, timeout, *, input_text=...) -> CommandResult`).
   - Расширить `AmneziaDockerClient.exec_in_container`:
     ```python
     def exec_in_container(
         self,
         container: str,
         args: Sequence[str],
         *,
         timeout: float = 15.0,
         check: bool = True,
         stdin: str | None = None,
     ) -> CommandResult:
     ```
     - Если `stdin is None`: формировать `cmd = ["docker", "exec", container, *(str(arg) for arg in args)]` и вызывать `self._runner(cmd, timeout)` ровно как раньше (100% совместимость со всеми существующими моками!).
     - Если `stdin is not None`: формировать `cmd = ["docker", "exec", "-i", container, *(str(arg) for arg in args)]` и вызывать `self._runner(cmd, timeout, input_text=stdin)`.
     - При `check=True` и `returncode != 0` выбрасывать `MyNetError(..., code="DOCKER_EXEC_FAILED", http_status=500, ...)` (как раньше; **не включать** содержимое `stdin` в `message` или `details`, чтобы никогда не залогировать приватные ключи!).
   - Добавить чистую функцию `parse_default_route(raw_output: str) -> tuple[str, str] | None` (и включить в `__all__`):
     - Разбирает вывод `ip -4 route show default` (например, `default via 172.29.172.1 dev eth0` или `default via 172.29.172.1 dev eth0 proto dhcp metric 100`).
     - Игнорирует строки, где `dev` начинается с `INTERFACE_PREFIX` (`mynet`) или где `via` не является валидным ненулевым IPv4-адресом.
     - Возвращает `(gateway_ip, dev)` для первой подходящей строки либо `None`.
   - Добавить метод `AmneziaDockerClient.ensure_ipset_installed(self, container: str) -> bool`:
     - Выполняет `self.exec_in_container(container, ["sh", "-c", "command -v ipset >/dev/null 2>&1"], check=False)`.
     - Если `returncode == 0` — утилита уже есть, возвращает `False`.
     - Иначе выполняет `self.exec_in_container(container, ["apk", "add", "--no-cache", "ipset"], timeout=60.0, check=True)` и возвращает `True`.
   - Добавить метод `AmneziaDockerClient.get_default_gateway(self, container: str) -> tuple[str, str] | None`:
     - Выполняет `self.exec_in_container(container, ["ip", "-4", "route", "show", "default"], check=False)`.
     - Если `returncode != 0`, возвращает `None`.
     - Возвращает `parse_default_route(res.stdout)`.

3. **Добавить unit-тесты в `tests/test_docker_amnezia.py`**:
   - Проверка `default_command_runner` с `input_text` на реальном stdlib Python (`sys.executable -c "import sys; print(sys.stdin.read().upper())"`).
   - Проверка `exec_in_container(..., stdin="payload")`: добавляет флаг `-i`, передаёт `input_text`, а при ошибке (`check=True`, `returncode != 0`) не утекает содержимое `stdin` в текст/details исключения `MyNetError`.
   - Проверка `exec_in_container(..., stdin=None)` со старым 2-аргументным `FakeRunner` (обратная совместимость).
   - Проверка `ensure_ipset_installed`: когда `ipset` уже установлен (возвращает `False`, `apk` не вызывается) и когда отсутствует (вызывает `apk add --no-cache ipset`, возвращает `True`).
   - Проверка `parse_default_route` и `get_default_gateway`: стандартный вывод, дополнительные токены (`proto`, `metric`), пропуск `dev mynet0`, пустой/ошибочный вывод.
   - Проверка инвариантов новых констант (`IP_RULE_FWMARK_OFFSET + MAX_INTERFACES <= IP_RULE_OIF_OFFSET`, `IP_RULE_OIF_OFFSET + MAX_INTERFACES <= IP_RULE_BLOCK_SIZE`, `TUNNEL_MARK_BASE + MAX_INTERFACES < DROP_MARK`, все имена цепочек начинаются с `IPTABLES_CHAIN_PREFIX`).

## Критерии готовности и проверка (Verification)
- [x] В `mynet/constants.py` добавлены все требуемые константы без изменения существующих.
- [x] `mynet/docker_amnezia.py` поддерживает `stdin`, `ensure_ipset_installed`, `get_default_gateway` и `parse_default_route`, без утечки `stdin` в ошибки.
- [x] Все существующие и новые тесты `tests/test_docker_amnezia.py` и `tests/test_env.py` проходят на 100%.
- Команда проверки: `python -m unittest tests/test_docker_amnezia.py tests/test_env.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/constants.py`
  - `mynet/docker_amnezia.py`
  - `tests/test_docker_amnezia.py`
  - `tasks/task-2_1_1.md`
- **Что сделано**:
  - В `mynet/constants.py` добавлены константы битовой схемы `CONNMARK` (`TUNNEL_MARK_BASE`, `DROP_MARK`, `DIR_LOCAL_MARK`, `DIR_DIRECT_MARK`, `DIR_ROUTE_MIN_INDEX`, `DIR_ROUTE_MAX_INDEX`), раскладки приоритетов `ip rule` (`IP_RULE_FWMARK_OFFSET`, `IP_RULE_OIF_OFFSET`, `IP_RULE_BLOCK_SIZE`, `IP_RULE_MAX_PRIORITY`), имён корневых цепочек `iptables` (`IPTABLES_MANGLE_PREROUTING_CHAIN`, `IPTABLES_CLASSIFY_CHAIN`, `IPTABLES_MANGLE_FORWARD_CHAIN`, `IPTABLES_MANGLE_INPUT_CHAIN`, `IPTABLES_MANGLE_OUTPUT_CHAIN`, `IPTABLES_FILTER_FORWARD_CHAIN`, `IPTABLES_NAT_PREROUTING_CHAIN`, `IPTABLES_NAT_POSTROUTING_CHAIN`) и runtime-путей (`DEFAULT_IPSETS_STATUS_PATH`, `DEFAULT_RUNTIME_STATE_PATH`) без изменения существующих констант и классов ошибок.
  - В `mynet/docker_amnezia.py` расширены `CommandRunner`, `default_command_runner` (параметр `input_text`) и `AmneziaDockerClient.exec_in_container` (параметр `stdin`, флаг `-i`, без утечки `stdin` в текст и `details` исключения `MyNetError`, с полной обратной совместимостью для 2-аргументных раннеров при `stdin=None`).
  - В `mynet/docker_amnezia.py` добавлены и экспортированы `parse_default_route`, а также методы `AmneziaDockerClient.ensure_ipset_installed` и `AmneziaDockerClient.get_default_gateway`.
  - В `tests/test_docker_amnezia.py` добавлен набор unit-тестов `TestStdinIpsetGatewayAndConstants`, проверяющий передачу `stdin` (включая реальный `default_command_runner`), отсутствие утечки секретов при ошибках, совместимость со старым 2-аргументным `FakeRunner`, автоустановку `ipset`, разбор default route и все инварианты новых констант.
- **Результат проверки**:
  - `python -m unittest tests/test_docker_amnezia.py tests/test_env.py -v` — успешно, `Ran 35 tests in 0.223s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - нет
