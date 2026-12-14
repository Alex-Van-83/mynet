# Задача 2_3_1: Менеджер upstream-туннелей (`TunnelManager`): `mynetN`, `awg setconf`, `rp_filter=2`, антипетлевой `/32` и teardown

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_3`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `2_1_1`

## Контекст и цель
Реализовать модуль `mynet/tunnels.py` (строго Python 3.12 stdlib), управляющий жизненным циклом upstream-туннелей AmneziaWG (`mynet0`, `mynet1`, ...) внутри контейнера Amnezia согласно разделам 4.1, 5.1, 5.2, 5.5 и 11 `docs/specification.md`:
- защитные проверки на этапе `apply` (несовместимость `awg2` с контейнером `amnezia-awg` v1 и запрет пересечения `config.address` с `amnezia.subnet`);
- IPv4-резолв `endpoint_host` (если указано доменное имя) и установка антипетлевого маршрута `ip route replace <endpoint_ip>/32 via <amnezia_default_gw> dev <default_dev>`;
- поднятие интерфейса через ядерный модуль `amneziawg` с автоматическим фоллбэком на userspace-демон `amneziawg-go` (без `awg-quick` и без модификации `main` кроме `/32` до Endpoint);
- безопасная передача конфига (`render_awg_conf`) через `stdin` во временный файл с `umask 077`, применение `awg setconf` и немедленное удаление временного файла;
- настройка адреса, MTU, поднятие линка и **обязательная** установка `sysctl -w net.ipv4.conf.mynetN.rp_filter=2`;
- идемпотентное обновление уже поднятого `mynetN` без лишнего рестарта `amneziawg-go`;
- безопасный teardown конкретного `mynetN` или всех `mynet*` (при `enabled: false`, удалении интерфейса или `uninstall`), гарантированно **не затрагивающий** `awg0`/`wg0` и чужие процессы.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/tunnels.py` — реализация `TunnelManager`, `TunnelReconcileResult`, `default_endpoint_resolver`, `parse_interface_index`, `check_tunnel_apply_safety`.
- `tests/test_tunnels.py` — полный набор unit-тестов на моках.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 4.1, 5.1, 5.2, 5.5, 11.
- `mynet/constants.py` — `INTERFACE_PREFIX`, `MAX_INTERFACES`, `DEFAULT_AWG_MTU`, `MyNetError`, `BadRequestError`.
- `mynet/awg_config.py` — `render_awg_conf`, `validate_container_compatibility`, `uses_awg2_features`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient` (`exec_in_container(..., stdin=...)`).

## Что нужно сделать (ТЗ)

1. **Вспомогательные чистые функции и типы**:
   - `EndpointResolver = Callable[[str], str]`
   - `default_endpoint_resolver(host: str) -> str`:
     - если `host` уже валидный IPv4 (`ipaddress.IPv4Address`) — возвращает каноническую строку IPv4;
     - если `host` — IPv6 — выбрасывает `MyNetError(..., code="IPV6_ENDPOINT_UNSUPPORTED", http_status=400)`;
     - иначе резолвит строго IPv4 через `socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)` и возвращает первый IPv4-адрес; при `OSError` / пустом результате выбрасывает `MyNetError` с кодом `"ENDPOINT_RESOLVE_FAILED"`.
   - `parse_interface_index(linux_iface: str) -> int`:
     - проверяет строгий формат `^mynet(0|[1-9][0-9]*)$` (например `mynet0`, `mynet12`; запрещает `awg0`, `mynet01`, `mynet-1`, инъекции в shell);
     - проверяет `0 <= idx < MAX_INTERFACES` (`99`); иначе выбрасывает `ValueError`.
   - `check_tunnel_apply_safety(iface_cfg: Mapping[str, Any], amnezia: Mapping[str, Any]) -> str | None`:
     - проверяет совместимость протокола с `amnezia.get("container_name")` через `validate_container_compatibility(protocol, awg_params, container_name)` — при `BadRequestError` возвращает текст ошибки (не падая исключением);
     - проверяет пересечение `config.address` с `amnezia.get("subnet")` (`iface_addr.ip in local_subnet or iface_addr.network.overlaps(local_subnet)`) — при пересечении возвращает понятное сообщение на русском языке с упоминанием `amnezia.subnet` и рекомендации сменить подсеть;
     - проверяет валидность `linux_iface` через `parse_interface_index`;
     - если всё безопасно — возвращает `None`.
   - `@dataclass(frozen=True, slots=True) class TunnelReconcileResult`:
     - `active_ifaces: tuple[str, ...]` (успешно поднятые/обновлённые `linux_iface`)
     - `skipped_interfaces: dict[str, str]` (`interface_id -> причина пропуска/ошибки`)
     - `endpoint_ips: dict[str, str]` (`interface_id -> resolved_endpoint_ipv4`)
     - `removed_ifaces: tuple[str, ...]` (остановленные/удалённые `linux_iface`)
     - `warnings: tuple[str, ...]`

2. **Класс `TunnelManager`**:
   - Конструктор:
     ```python
     class TunnelManager:
         def __init__(
             self,
             docker: AmneziaDockerClient,
             *,
             resolver: EndpointResolver = default_endpoint_resolver,
             sleep_fn: Callable[[float], None] = time.sleep,
             iface_wait_attempts: int = 25,
             iface_wait_interval: float = 0.2,
         ) -> None:
     ```
   - **`list_existing_mynet_interfaces(self, container_name: str) -> list[str]`**:
     - Запускает `ip -o link show` (`check=False`).
     - Извлекает имена интерфейсов из формата `<idx>: <name>[@...]: <flags>...`, отбирает **только** имена, проходящие `parse_interface_index` (`mynet0`, `mynet1`, ...), сортирует по числовому индексу. Никогда не включает `awg0`, `wg0`, `eth0`, `lo`.
   - **`bring_up_interface(self, container_name: str, iface_cfg: Mapping[str, Any], *, default_gateway: tuple[str, str] | None = None) -> str`**:
     1. Валидировать `linux_iface` через `parse_interface_index`.
     2. Отрезолвить `endpoint_host` -> `endpoint_ip = self._resolver(config["endpoint_host"])`.
     3. Если передан `default_gateway = (gw_ip, gw_dev)`: выполнить `ip route replace <endpoint_ip>/32 via <gw_ip> dev <gw_dev>` (`check=True`) — защита от зацикливания каскада.
     4. Проверить наличие интерфейса `ip link show dev <linux_iface>` (`check=False`):
        - если интерфейс уже существует — не перезапускать процесс `amneziawg-go` (идемпотентное обновление без разрыва соединений);
        - если не существует:
          - сначала попробовать создать через ядерный модуль: `ip link add dev <linux_iface> type amneziawg` (`check=False`);
          - если не удалось (`returncode != 0`), запустить userspace-демон: `amneziawg-go <linux_iface>` (`check=True`, `timeout=15.0`);
          - дождаться появления интерфейса циклом до `iface_wait_attempts` попыток (`ip link show dev <linux_iface>`, пауза `sleep_fn(iface_wait_interval)`); если не появился — выбросить `MyNetError(..., code="TUNNEL_INTERFACE_TIMEOUT")`.
     5. Сгенерировать конфиг `conf_text = render_awg_conf(config, resolved_endpoint_ip=endpoint_ip)` (без `Address`/`MTU`, с `AllowedIPs = 0.0.0.0/0`, `PersistentKeepalive >= 25`, без пустых опциональных полей).
     6. Безопасно передать и применить конфиг внутри контейнера:
        - путь временного файла внутри контейнера: `/tmp/mynet_<linux_iface>.conf`;
        - записать через `stdin` с правами `0600`: `exec_in_container(container_name, ["sh", "-c", 'umask 077 && cat > "$1"', "--", tmp_path], stdin=conf_text, check=True)`;
        - в блоке `try ... finally` выполнить `awg setconf <linux_iface> <tmp_path>` (`check=True`), а в `finally` всегда удалить временный файл `rm -f <tmp_path>` (`check=False`), чтобы приватный ключ не оставался в `/tmp`.
     7. Настроить IPv4-адрес, MTU и поднять линк:
        - `ip addr flush dev <linux_iface>` (`check=False`)
        - `ip addr add <config["address"]> dev <linux_iface>` (`check=True`)
        - `ip link set dev <linux_iface> mtu <mtu> up` (`check=True`)
     8. Обязательно установить `rp_filter=2` (loose mode):
        - `sysctl -w net.ipv4.conf.<linux_iface>.rp_filter=2` (`check=True`).
     9. Вернуть `endpoint_ip`.
   - **`teardown_interface(self, container_name: str, linux_iface: str) -> None`**:
     - Первым шагом строго валидировать `parse_interface_index(linux_iface)` (железная защита от попытки остановить `awg0`/`wg0`/`eth0`).
     - Опустить и удалить линк: `ip link set dev <iface> down` (`check=False`), `ip link delete dev <iface>` (`check=False`).
     - Завершить процесс `amneziawg-go`, запущенный именно для этого `<linux_iface>`, с помощью безопасного POSIX `sh`-скрипта по `/proc/[0-9]*/cmdline` (проверяем, что в `cmdline` есть `amneziawg-go` и точный аргумент `<linux_iface>`, а не подстрока — чтобы остановка `mynet1` **никогда** не задела `mynet10` или `awg0`!). Сначала `kill -TERM`, при необходимости `kill -KILL`.
     - Удалить UNIX-сокеты: `rm -f /var/run/amneziawg/<iface>.sock /var/run/wireguard/<iface>.sock` (`check=False`).
   - **`remove_endpoint_routes(self, container_name: str, endpoint_ips: Sequence[str], *, default_gateway: tuple[str, str] | None = None) -> list[str]`**:
     - Для каждого валидного IPv4 в `endpoint_ips` выполняет `ip route del <ip>/32 [via <gw> dev <dev>]` (`check=False`) и возвращает список обработанных IP.
   - **`reconcile(self, container_name: str, interfaces: Sequence[Mapping[str, Any]], amnezia: Mapping[str, Any], *, default_gateway: tuple[str, str] | None = None, previous_endpoint_ips: Sequence[str] = ()) -> TunnelReconcileResult`**:
     - Определяет все существующие `mynet*` интерфейсы в контейнере (`list_existing_mynet_interfaces`).
     - Останавливает и удаляет:
       - все осиротевшие `mynet*` интерфейсы, которых больше нет в `interfaces`;
       - все интерфейсы с `enabled: false`.
     - Для каждого интерфейса с `enabled: true`:
       - запускает `check_tunnel_apply_safety(iface, amnezia)`: если вернулась ошибка — записывает в `skipped_interfaces[iface_id]` и, если такой `mynetN` был поднят ранее, опускает его через `teardown_interface`;
       - иначе вызывает `bring_up_interface(...)`; при `MyNetError` / ошибке резолва или поднятия фиксирует ошибку в `skipped_interfaces[iface_id]` (не роняя весь `apply` остальных туннелей!) и при необходимости очищает полусозданный интерфейс.
     - Вычисляет устаревшие endpoint-IP (`set(previous_endpoint_ips) - set(endpoint_ips.values())`) и удаляет их `/32`-маршруты через `remove_endpoint_routes`.
     - Возвращает `TunnelReconcileResult`.
   - **`teardown_all(self, container_name: str, *, endpoint_ips: Sequence[str] = (), default_gateway: tuple[str, str] | None = None) -> list[str]`**:
     - Находит все `mynet[0-9]*` через `list_existing_mynet_interfaces` И дополнительно проверяет сокеты `/var/run/amneziawg/mynet*.sock` и `/var/run/wireguard/mynet*.sock` (`check=False`), чтобы зачистить даже упавшие сокеты без линка.
     - Вызывает `teardown_interface` для каждого найденного `mynetN` (не трогая `awg0`/`wg0`).
     - Удаляет все маршруты из `endpoint_ips`.
     - Возвращает отсортированный список удалённых `linux_iface`.

3. **Написать unit-тесты в `tests/test_tunnels.py`**:
   - `parse_interface_index`: валидные (`mynet0`, `mynet98`) и невалидные (`awg0`, `mynet99`, `mynet01`, `mynet0; rm -rf /`).
   - `check_tunnel_apply_safety`: пропуск `awg2` на `amnezia-awg`, пропуск при пересечении `config.address` с `amnezia.subnet`, успешное прохождение для валидных `awg1`/`awg2`.
   - `bring_up_interface`:
     - сценарий 1: ядерный модуль `amneziawg` доступен (`ip link add ... type amneziawg` успешен -> `amneziawg-go` не вызывается);
     - сценарий 2: ядерный модуль недоступен -> фоллбэк на `amneziawg-go mynet0` + ожидание линка + передача конфига через `stdin` + `awg setconf` + удаление `/tmp/mynet_mynet0.conf` + `ip addr`/`mtu`/`up` + `sysctl -w net.ipv4.conf.mynet0.rp_filter=2` + антипетлевой маршрут `/32`;
     - сценарий 3: `mynet0` уже существует -> идемпотентное обновление без запуска `amneziawg-go`;
     - сценарий 4: очистка `/tmp/mynet_mynet0.conf` в `finally`, даже если `awg setconf` упал с ошибкой.
   - `teardown_interface`: отказ трогать `awg0` (`ValueError`), корректная последовательность `down` -> `delete` -> kill по точному имени -> `rm -f` сокетов.
   - `reconcile`: смешанный набор (1 валидный включённый, 1 `enabled=false`, 1 несовместимый `awg2` на `amnezia-awg`, 1 конфликтующий по подсети, 1 orphan `mynet5` в контейнере, 1 устаревший endpoint `/32`) — проверка, что живой поднялся, проблемные попали в `skipped_interfaces`, `enabled=false` и orphan удалены, устаревший `/32` удалён.
   - `teardown_all`: очистка всех `mynet*` и сокетов без затрагивания `awg0`.

## Критерии готовности и проверка (Verification)
- [x] В `mynet/tunnels.py` используются только модули стандартной библиотеки Python 3.12.
- [x] Соблюдены все требования спецификации: `amneziawg` / `amneziawg-go`, `awg setconf` без `awg-quick`, `rp_filter=2`, антипетлевой `/32` до Endpoint, защитные проверки AWG2 и `amnezia.subnet`, безопасный teardown.
- [x] Все unit-тесты в `tests/test_tunnels.py` проходят на 100%.
- Команда проверки: `python -m unittest tests/test_tunnels.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/tunnels.py` (создан)
  - `tests/test_tunnels.py` (создан)
  - `tasks/task-2_3_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализованы чистые вспомогательные функции и типы в `mynet/tunnels.py` (строго stdlib Python 3.12): `EndpointResolver`, `default_endpoint_resolver` (канонический IPv4, отказ для IPv6 с `IPV6_ENDPOINT_UNSUPPORTED`, IPv4 DNS-резолв `AF_INET`/`SOCK_DGRAM` с ошибкой `ENDPOINT_RESOLVE_FAILED`), `parse_interface_index` (строгий формат `mynet0..mynet98`), `check_tunnel_apply_safety` (совместимость AWG2 с `amnezia-awg`, запрет пересечения `config.address` с `amnezia.subnet` с рекомендацией сменить подсеть на `10.8.2.0/24`, валидация `linux_iface`), датакласс `TunnelReconcileResult`.
  - Реализован класс `TunnelManager`: `list_existing_mynet_interfaces`, `bring_up_interface` (антипетлевой маршрут `/32`, ядерный модуль `amneziawg` с фоллбэком на `amneziawg-go` и ожиданием линка, идемпотентное обновление без рестарта существующего интерфейса, безопасная передача конфига через `stdin` с `umask 077` и гарантированным удалением `/tmp/mynet_<iface>.conf` в `finally`, `awg setconf`, настройка адреса/MTU/up и обязательный `sysctl -w net.ipv4.conf.<iface>.rp_filter=2`), `teardown_interface` (жёсткая защита от `awg0`/`wg0`, остановка/удаление линка, точное завершение `amneziawg-go` через POSIX `sh` по `/proc/[0-9]*/cmdline` с `TERM`/`KILL` и удаление сокетов), `remove_endpoint_routes`, `reconcile` и `teardown_all`.
  - Написан полный набор unit-тестов в `tests/test_tunnels.py` (24 теста), покрывающий все сценарии из ТЗ, граничные случаи, таймауты, очистку в `finally`, изоляцию от `awg0`/`wg0`, предупреждения о дублирующихся внутренних IP upstream-туннелей и зачистку полусозданных интерфейсов и осиротевших сокетов.
- **Результат проверки**:
  - `python -m unittest tests/test_tunnels.py -v` — успешно, 24 из 24 тестов пройдено (`Ran 24 tests in 0.006s — OK`).
- **Проблемы / блокеры** *(если есть)*:
  - нет
