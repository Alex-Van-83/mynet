# Задача 1_4_1: Клиент Docker/Amnezia: автообнаружение параметров контейнера `amnezia-awg*` и синхронизация `clients`

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_4`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `1_1_1`

## Контекст и цель
Реализовать модуль `mynet/docker_amnezia.py` (на чистой стандартной библиотеке Python 3.12: `subprocess`, `json`, `hashlib`, `ipaddress`, `datetime`, `re`), обеспечивающий:
1. Взаимодействие с Docker CLI (с инъекцией `runner` для 100% детерминированного unit-тестирования без запущенного Docker).
2. Автообнаружение активного контейнера Amnezia (`amnezia-awg` или `amnezia-awg2`) и его сетевых параметров (`interface`, `gateway_ip` с фоллбэком `10.8.1.1`, `subnet`, `dns_ip`, `config_dir`), а также подключение контейнера `mynet` к Docker-сети контейнера Amnezia.
3. Чтение клиентов из `clientsTable`, серверного `.conf` и `awg show <iface> dump`, а также неразрушающее слияние со списком `clients` из `configs/settings.json` (с сохранением стабильных `id` по `public_key` и пометкой удалённых в Amnezia устройств флагом `present_in_amnezia: false`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/docker_amnezia.py` — клиент Docker/Amnezia, автообнаружение параметров контейнера и синхронизация списка клиентов.
- `tests/test_docker_amnezia.py` — unit-тесты на фикстурах вывода реальных контейнеров `amnezia-awg` и `amnezia-awg2`.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 1, 2, 3, 4.4, 7.4, 9.
- `mynet/constants.py` — константы `AMNEZIA_CONTAINER_CANDIDATES`, `AMNEZIA_CONTAINER_PREFIX`, `DEFAULT_AMNEZIA_*` и `MyNetError`.

## Что нужно сделать (ТЗ)

1. **Абстракция запуска команд и клиент `AmneziaDockerClient`**:
   - Определить тип `CommandResult` (датакласс с `returncode: int`, `stdout: str`, `stderr: str`) и `CommandRunner = Callable[[Sequence[str], float], CommandResult]`.
   - Реализовать `default_command_runner(cmd: Sequence[str], timeout: float = 15.0) -> CommandResult` поверх `subprocess.run(..., capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)`.
   - Класс `AmneziaDockerClient(runner: CommandRunner = default_command_runner)`:
     - `exec_in_container(container: str, args: Sequence[str], *, timeout: float = 15.0, check: bool = True) -> CommandResult` — выполняет `["docker", "exec", container, *args]`; при `check=True` и `returncode != 0` выбрасывает `MyNetError(..., code="DOCKER_EXEC_FAILED", http_status=500)`.
     - `find_amnezia_container() -> str`:
       - запрашивает запущенные контейнеры через `docker ps --format "{{.Names}}"`;
       - ищет приоритетно точные совпадения из `AMNEZIA_CONTAINER_CANDIDATES` (`"amnezia-awg2"`, затем `"amnezia-awg"`), а при их отсутствии — любой запущенный контейнер, имя которого начинается с `AMNEZIA_CONTAINER_PREFIX` (`"amnezia-awg"`);
       - если контейнер не найден, выбрасывает `MyNetError("Активный контейнер Amnezia (amnezia-awg / amnezia-awg2) не обнаружен", code="AMNEZIA_CONTAINER_NOT_FOUND", http_status=503)`.

2. **Подключение к Docker-сети контейнера Amnezia — метод `ensure_shared_network(amnezia_container: str, self_container: str = "mynet") -> dict[str, str | None]`**:
   - Читает `docker inspect <amnezia_container>` (`NetworkSettings.Networks`), определяет имя основной Docker-сети Amnezia (`network_name`) и IPv4 контейнера Amnezia в ней (`amnezia_docker_ip`), а также шлюз Docker-сети (`docker_gateway`).
   - Проверяет `docker inspect <self_container>`: если контейнер `self_container` существует и запущен, но ещё не подключён к `network_name`, выполняет `docker network connect <network_name> <self_container>` и повторно считывает IPv4 `self_container` в этой сети (`mynet_docker_ip`); если `self_container` не существует (например, запуск скрипта напрямую на хосте вне контейнера `mynet`), не падает и возвращает `mynet_docker_ip = None`.

3. **Автообнаружение параметров контейнера Amnezia — метод `discover_amnezia_params(container_name: str | None = None) -> dict[str, Any]`**:
   - Если `container_name` не передан, находит его через `find_amnezia_container()`.
   - Определяет внутри контейнера:
     1. **`config_dir`**: проверяет наличие каталогов `/opt/amnezia/awg2` и `/opt/amnezia/awg` (где лежат `clientsTable` или `*.conf`), фоллбэк `DEFAULT_AMNEZIA_CONFIG_DIR` (`"/opt/amnezia/awg"`).
     2. **`interface`** (локальный VPN-интерфейс сервера Amnezia, исключая любые `mynet*`!):
        - пробует `awg show interfaces` (фоллбэк `wg show interfaces`), отфильтровывает интерфейсы с префиксом `mynet` (`mynet0`, `mynet1`, ...);
        - если не удалось — проверяет наличие файлов `<config_dir>/awg0.conf` и `<config_dir>/wg0.conf`;
        - финальный фоллбэк: `DEFAULT_AMNEZIA_INTERFACE` (`"awg0"`).
     3. **`gateway_ip` и `subnet`**:
        - читает `ip -4 -o addr show dev <interface>` (парсит `inet <ip>/<prefix>`);
        - если интерфейс временно без адреса или формат иной — ищет `Address = ...` в `<config_dir>/<interface>.conf` (игнорируя IPv6);
        - если префикс в `Address` равен `/32` (редкий случай), расширяет подсеть до `/24`, иначе вычисляет сеть `str(ipaddress.IPv4Interface(cidr).network)`;
        - финальный фоллбэк: `gateway_ip = "10.8.1.1"`, `subnet = "10.8.1.0/24"`.
     4. **`dns_ip`**:
        - проверяет наличие запущенного контейнера `amnezia-dns` через `docker inspect amnezia-dns`: если он запущен и имеет IPv4 в Docker-сети (например, `172.29.172.254`), проверяет или использует его только если клиенты обращаются к нему, **но учти**: VPN-клиенты Amnezia отправляют DNS либо на внутренний IP `amnezia-dns` (`172.29.172.254`), либо на `gateway_ip` (`10.8.1.1`, который сам проксирует/DNAT-ит на `amnezia-dns`)! Поэтому если в контейнере `amnezia-awg*` есть правило `iptables -t nat -S PREROUTING` с `--dport 53 -j DNAT --to-destination <ip>` или запущен `amnezia-dns` с IPv4 `<dns_container_ip>`, определить IP `amnezia-dns` (если есть, иначе `gateway_ip`) — при этом в `amnezia.dns_ip` возвращать обнаруженный IPv4 DNS (или `gateway_ip` как надёжный фоллбэк, т.к. `gateway_ip` уже всегда защищён локальным исключением).
     5. **`last_sync_at`**: текущее UTC-время в формате ISO-8601 с суффиксом `Z` (`datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")`).
   - Возвращает словарь точно по схеме секции `amnezia` из раздела 9 `docs/specification.md`.

4. **Чтение и синхронизация списка клиентов**:
   - Чистые функции парсинга (удобные для прямого тестирования и переиспользования в метриках Спринта 3):
     - `parse_clients_table(raw_json: str) -> dict[str, dict[str, Any]]` — разбирает JSON файла `clientsTable` Amnezia (массив объектов `{"clientId": "<pub_key>", "userData": {"clientName": "...", ...}}`), возвращая отображение `public_key -> {"name": client_name, "ip": optional_ipv4_from_user_data}`. Не падает, если `raw_json` пустой.
     - `parse_server_conf_peers(raw_conf: str) -> dict[str, str]` — разбирает секции `[Peer]` серверного конфига `<config_dir>/<interface>.conf`, извлекая `PublicKey -> первый валидный IPv4-адрес без маски` из `AllowedIPs` (IPv6 игнорируется).
     - `parse_awg_dump_peers(raw_dump: str) -> dict[str, dict[str, Any]]` — разбирает вывод `awg show <interface> dump` (первая строка — сам интерфейс с 4 колонками, последующие строки — пиры с 8 колонками, разделёнными `\t`: `public_key`, `preshared_key`, `endpoint`, `allowed_ips`, `latest_handshake`, `transfer_rx`, `transfer_tx`, `persistent_keepalive`), извлекая IPv4 клиента из `allowed_ips` и метрики (`latest_handshake: int`, `rx_bytes: int`, `tx_bytes: int`).
     - `make_client_id(public_key: str) -> str` — детерминированный ID `"cli_" + hashlib.sha256(public_key.encode("utf-8")).hexdigest()[:12]`.
     - `merge_clients(existing_clients: Sequence[Mapping[str, Any]], active_peers: Sequence[Mapping[str, str]]) -> list[dict[str, Any]]`:
       - `active_peers` — список актуальных клиентов из контейнера Amnezia (`{"public_key": ..., "name": ..., "ip": ...}`);
       - сопоставление выполняется по `public_key`:
         - если клиент уже был в `existing_clients`, его `id` **обязательно сохраняется** неизменным, обновляются `name`, `ip` и выставляется `"present_in_amnezia": True`;
         - если клиент новый — создаётся запись с `id = make_client_id(public_key)` (с защитой от коллизий с уже существующими `id`), `public_key`, `name`, `ip`, `"present_in_amnezia": True`;
         - если клиент был в `existing_clients`, но **отсутствует** в `active_peers` — запись **не удаляется**, сохраняет свои `id`, `public_key`, `name`, `ip`, а поле `"present_in_amnezia"` переводится в `False`.
   - Метод `AmneziaDockerClient.read_active_clients(amnezia_params: Mapping[str, Any]) -> list[dict[str, str]]`:
     - читает `<config_dir>/clientsTable` (если файл есть), `<config_dir>/<interface>.conf` и `awg show <interface> dump` (фоллбэк `wg show <interface> dump`);
     - собирает список живых клиентов Amnezia: базовый набор активных ключей и их IPv4 берётся из серверного `<interface>.conf` и `awg show <interface> dump` (а если ни там, ни там IP не найден, но есть в `clientsTable` с валидным IPv4 — учитывает и его; если же клиент удалён в приложении Amnezia, его нет ни в `clientsTable`, ни в `<interface>.conf`/`awg show`), подставляет имя из `clientsTable` (фоллбэк имени, если в `clientsTable` записи нет: `f"Клиент {ip}"`);
     - возвращает список `[{"public_key": ..., "name": ..., "ip": ...}]`.
   - Высокоуровневый метод `AmneziaDockerClient.sync_with_amnezia(existing_clients: Sequence[Mapping[str, Any]] = ()) -> tuple[dict[str, Any], list[dict[str, Any]]]`:
     - вызывает `discover_amnezia_params()` и `read_active_clients(...)`, применяет `merge_clients(existing_clients, active_clients)` и возвращает `(amnezia_dict, merged_clients_list)`.

5. **Написать unit-тесты в `tests/test_docker_amnezia.py`** на моке `CommandRunner`:
   - обнаружение `amnezia-awg2` и `amnezia-awg`, ошибка `503` при отсутствии контейнера;
   - игнорирование собственных интерфейсов `mynet0`, `mynet1` в выводе `awg show interfaces` (выбирается именно локальный `awg0` / `wg0`);
   - парсинг `ip -4 -o addr`, фоллбэк на `10.8.1.1` / `10.8.1.0/24`, определение `dns_ip` (как с контейнером `amnezia-dns` `172.29.172.254`, так и без него с фоллбэком на `gateway_ip`);
   - парсинг реального формата `clientsTable`, `awg0.conf` и 8-колоночного `awg show awg0 dump`;
   - сценарий `merge_clients`: добавление 2 клиентов (ПК и смартфон), переименование одного из них, удаление одного клиента в Amnezia (`present_in_amnezia: False` с сохранением его старого `id`), повторное появление клиента (`present_in_amnezia: True`).

## Критерии готовности и проверка (Verification)
- [x] Используется строго стандартная библиотека Python 3.12.
- [x] Автообнаружение никогда не путает upstream-интерфейсы `mynet0`..`mynetN` с локальным интерфейсом `awg0`/`wg0`.
- [x] Схема возвращаемых `amnezia` и `clients` строго соответствует разделу 9 `docs/specification.md`.
- [x] Все unit-тесты в `tests/test_docker_amnezia.py` успешно проходят без установленного Docker.
- Команда проверки: `python -m unittest tests/test_docker_amnezia.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/docker_amnezia.py` (создан)
  - `tests/test_docker_amnezia.py` (создан)
  - `tasks/task-1_4_1.md` (обновлены статус и отчёт)
- **Что сделано**:
  - Реализованы датакласс `CommandResult`, тип `CommandRunner` и `default_command_runner` на базе `subprocess.run` (UTF-8, без `shell=True`, с перехватом таймаутов и ошибок запуска в `MyNetError`).
  - Реализован `AmneziaDockerClient` с методами `exec_in_container`, `find_amnezia_container` (приоритет `amnezia-awg2` -> `amnezia-awg` -> префикс `amnezia-awg*`, ошибка `503 AMNEZIA_CONTAINER_NOT_FOUND`), `ensure_shared_network` (выбор основной Docker-сети Amnezia, идемпотентное подключение контейнера `mynet` и безопасный host-режим с `mynet_docker_ip = None`).
  - Реализовано автообнаружение `discover_amnezia_params`: определение `config_dir` (`/opt/amnezia/awg2` / `/opt/amnezia/awg`), локального интерфейса `interface` с жёсткой фильтрацией `mynet*`, `gateway_ip` и `subnet` из `ip -4 -o addr` или `<interface>.conf` (с фильтрацией IPv6, расширением `/32` до `/24` и фоллбэком `10.8.1.1` / `10.8.1.0/24`), `dns_ip` (контейнер `amnezia-dns`, правило `DNAT --dport 53` в `iptables -t nat` или фоллбэк на `gateway_ip`), `last_sync_at` в UTC ISO-8601 (`Z`).
  - Реализованы чистые парсеры `parse_clients_table`, `parse_server_conf_peers`, `parse_awg_dump_peers`, генератор `make_client_id`, неразрушающее слияние `merge_clients` (с защитой от коллизий ID и сохранением удалённых клиентов с `present_in_amnezia: False`), а также методы `read_active_clients` и `sync_with_amnezia`.
  - Написан полный набор из 15 детерминированных unit-тестов в `tests/test_docker_amnezia.py` на моке `CommandRunner`.
- **Результат проверки**:
  - `python -m unittest tests/test_docker_amnezia.py -v` — `Ran 15 tests in 0.103s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
