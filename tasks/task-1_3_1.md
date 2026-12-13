# Задача 1_3_1: Валидация доменных сущностей (`interfaces`, `tables`, `ipsets`, `routes`) и ссылочной целостности (`409`)

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_3`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `1_1_1`

## Контекст и цель
Реализовать модуль чистой доменной валидации `mynet/validation.py` (на Python 3.12 stdlib: `ipaddress`, `decimal`, `urllib.parse`, `re`, `base64`), обеспечивающий выполнение всех бизнес-ограничений из разделов 4.1–4.4, 9 и 10 `docs/specification.md`:
- запрет пересечения `interface.config.address` с `amnezia.subnet` (`400 Bad Request` с подсказкой по смене дефолтной подсети `10.8.1.0/24` → `10.8.2.0/24`);
- генерацию предупреждения (`warning`) при совпадении внутренних IP двух разных upstream-туннелей;
- проверку совместимости `awg2`-параметров с контейнером `amnezia-awg` (v1);
- проверку формата `ipsets[].id` (`^[a-z0-9_]{1,20}$` под лимит ядра `IPSET_MAXNAMELEN ≤ 31` с префиксом `mynet_tmp_`), URL и списков IPv4/CIDR (с игнорированием IPv6 и комментариев `#`);
- проверку `routes` (`priority ≥ 0` с точностью до 2 знаков после запятой, предупреждения для удалённых в Amnezia клиентов `present_in_amnezia: false`);
- проверку ссылочной целостности при удалении (`409 Conflict` со списком `used_by`).

На этот модуль непосредственно опирается следующая последовательная подзадача `1_3_2` (`mynet/store.py`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/validation.py` — функции валидации всех сущностей, парсинга IPv4/CIDR-списков и проверки ссылочной целостности.
- `tests/test_validation.py` — unit-тесты всех правил валидации и граничных случаев.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 4.1–4.4, 9, 10.
- `mynet/constants.py` — константы и исключения `BadRequestError`, `ConflictError`.

## Что нужно сделать (ТЗ)

1. **Валидация IPv4 / CIDR и списков `ipset`**:
   - `normalize_ipv4_entry(entry: str) -> str`: проверяет строго валидный IPv4-адрес или IPv4 CIDR-подсеть (`strict=False` для `IPv4Network`, если указан CIDR, чтобы запись вида `198.51.100.5/24` нормализовалась в `198.51.100.0/24`, а одиночный IP `203.0.113.10` сохранялся как `"203.0.113.10"`, либо `/32` сохранялся канонически). При невалидной строке или IPv6 выбрасывает `ValueError`.
   - `parse_ipset_entries(lines: Iterable[str], *, strict_syntax: bool = True) -> list[str]`:
     - в каждой строке отрезает комментарий `#...` и пробелы по краям;
     - пустые строки пропускает;
     - валидные IPv6-адреса и IPv6 CIDR-подсети **молча игнорирует** (согласно разделам 1 и 4.3 спецификации: «IPv6-записи игнорируются»);
     - для остальных строк вызывает `normalize_ipv4_entry`: при ошибке, если `strict_syntax=True` (используется для ручного ввода `manual_entries` в API), выбрасывает `BadRequestError(..., code="INVALID_IPV4_ENTRY", details={"entry": raw_line})`; если `strict_syntax=False` (для скачанных списков из интернета), пропускает битую строку;
     - возвращает дедуплицированный список строк с сохранением порядка первого появления.
   - `compute_ipset_maxelem(entry_count: int) -> int`: возвращает `max(IPSET_MIN_MAXELEM, math.ceil(entry_count * IPSET_MAXELEM_FACTOR))` (минимум `262144`).

2. **Валидация `interfaces` — функция `validate_interface_payload(...) -> tuple[dict[str, Any], list[dict[str, Any]]]`**:
   - Сигнатура:
     ```python
     def validate_interface_payload(
         *,
         name: str,
         protocol: str,
         config: Mapping[str, Any],
         ping_target: str | None = None,
         enabled: bool = True,
         amnezia_subnet: str | None = None,
         amnezia_container_name: str | None = None,
         existing_interfaces: Sequence[Mapping[str, Any]] = (),
         current_id: str | None = None,
     ) -> tuple[dict[str, Any], list[dict[str, Any]]]
     ```
   - Проверяет и нормализует:
     - `name`: непустая строка после `.strip()`;
     - `enabled`: `bool`;
     - `protocol`: `"awg1"` или `"awg2"`;
     - `ping_target`: если `None` или пустая строка `""` — нормализуется в `None`; иначе обязан быть валидным одиночным IPv4-адресом (`ipaddress.IPv4Address`, без маски и не IPv6, иначе `BadRequestError(code="INVALID_PING_TARGET")`);
     - `config`: проверяет наличие и типы всех полей схемы раздела 9 (`address` — валидный `ipaddress.IPv4Interface`, нормализуемый к виду `"x.x.x.x/prefix"`; `private_key`, `public_key` — непустые валидные 32-байтные Base64; `preshared_key` — `""` или 32-байтный Base64; `endpoint_host` — непустой IPv4 или домен, не IPv6; `endpoint_port` — `int` `1..65535`; `persistent_keepalive` — `int` (`25`, если `<= 0` или не задан); `mtu` — `int` `576..9000`; `awg_params` со всеми ключами `ALL_AWG_PARAM_KEYS`);
     - **Проверка совместимости с контейнером `amnezia-awg` (v1)**: если `amnezia_container_name == "amnezia-awg"` и (`protocol == "awg2"` или `s3 > 0` или `s4 > 0` или непустые `i1`..`i5` или диапазон с `-` в `h1`..`h4`), выбрасывает `BadRequestError(..., code="AWG2_INCOMPATIBLE_CONTAINER")` с понятным сообщением о необходимости `amnezia-awg2`;
     - **Запрет пересечения с `amnezia_subnet`**: если `amnezia_subnet` задан и непуст, проверяет пересечение сети/IP `ipaddress.IPv4Interface(config["address"]).network` (и самого `.ip`) с `ipaddress.IPv4Network(amnezia_subnet, strict=False)`. При пересечении выбрасывает `BadRequestError` с `code="SUBNET_CONFLICT"`, `details={"address": ..., "amnezia_subnet": amnezia_subnet, "suggested_subnet": SUGGESTED_ALT_SUBNET}` и текстом ошибки, прямо рекомендующим сменить назначаемую по умолчанию подсеть `10.8.1.0/24` на одном из серверов в настройках приложения Amnezia (например, на `10.8.2.0/24`);
     - **Предупреждение о дублировании внутреннего IP**: если среди `existing_interfaces` (с `id != current_id`) есть туннель с тем же IPv4-адресом `IPv4Interface(other["config"]["address"]).ip == iface_ip`, добавляет в список `warnings` объект `{"code": "DUPLICATE_UPSTREAM_IP", "message": ..., "conflicting_interface_ids": [...]}` (не блокируя сохранение).
   - Возвращает `(normalized_fields_dict, warnings)`.

3. **Валидация `tables` — функция `validate_table_payload(name: str, interface_ids: Sequence[str], *, existing_interfaces: Sequence[Mapping[str, Any]]) -> dict[str, Any]`**:
   - `name`: непустая строка после `.strip()`;
   - `interface_ids`: непустой список строк без дубликатов (при пустом списке или дубликатах — `BadRequestError`); каждый `id` обязан существовать в `existing_interfaces` (иначе `BadRequestError(code="UNKNOWN_INTERFACE", details={"unknown_ids": [...]})`).

4. **Валидация `ipsets` — функции `validate_ipset_id(ipset_id: str) -> str` и `validate_ipset_payload(name: str, urls: Sequence[str], manual_entries: Sequence[str], *, ipset_id: str | None = None) -> dict[str, Any]`**:
   - `validate_ipset_id`: проверяет соответствие `IPSET_ID_REGEX` (`^[a-z0-9_]{1,20}$`), гарантируя `len(IPSET_TMP_PREFIX + ipset_id) <= IPSET_MAXNAMELEN` (`<= 31`); при несоответствии — `BadRequestError(code="INVALID_IPSET_ID")`;
   - `name`: непустая строка после `.strip()`;
   - `urls`: список строк; пустые элементы отбрасываются, каждый URL обязан иметь схему `http` или `https` и непустой `netloc` (`urllib.parse.urlsplit`), дедупликация с сохранением порядка; иначе `BadRequestError(code="INVALID_IPSET_URL")`;
   - `manual_entries`: прогоняется через `parse_ipset_entries(manual_entries, strict_syntax=True)`;
   - хотя бы один из списков (`urls` или очищенный `manual_entries`) обязан быть непустым, иначе `BadRequestError(code="EMPTY_IPSET_SOURCES")`.

5. **Валидация `routes` — функция `validate_route_payload(...) -> tuple[dict[str, Any], list[dict[str, Any]]]`**:
   - Сигнатура:
     ```python
     def validate_route_payload(
         *,
         name: str,
         priority: int | float | str,
         action: str,
         table_id: str | None = None,
         client_ids: Sequence[str] = (),
         ipset_ids: Sequence[str] = (),
         enabled: bool = True,
         existing_clients: Sequence[Mapping[str, Any]] = (),
         existing_ipsets: Sequence[Mapping[str, Any]] = (),
         existing_tables: Sequence[Mapping[str, Any]] = (),
     ) -> tuple[dict[str, Any], list[dict[str, Any]]]
     ```
   - `name`: непустая строка после `.strip()`;
   - `priority`: запретить `bool`; проверить через `Decimal(str(priority))` (не `NaN`/`Infinity`, `>= 0`, и число знаков после запятой `<= 2`, т.е. `dec.as_tuple().exponent >= -2`, иначе `BadRequestError(code="INVALID_PRIORITY")`); сохранить как `float(round(dec, 2))`;
   - `enabled`: `bool`;
   - `client_ids`: список уникальных ID из `existing_clients` (`[]` допустим = «все клиенты»; неизвестный ID -> `BadRequestError(code="UNKNOWN_CLIENT")`). Если среди выбранных клиентов есть записи с `present_in_amnezia is False`, добавить в `warnings` элемент `{"code": "CLIENT_MISSING_IN_AMNEZIA", "message": ..., "missing_client_ids": [...]}`;
   - `ipset_ids`: список уникальных ID из `existing_ipsets` (`[]` допустим = «все IPv4»; неизвестный ID -> `BadRequestError(code="UNKNOWN_IPSET")`);
   - `action`: одно из `ROUTE_ACTIONS` (`"table"`, `"direct"`, `"drop"`), иначе `BadRequestError(code="INVALID_ROUTE_ACTION")`;
   - `table_id`: при `action == "table"` обязателен и должен существовать в `existing_tables` (`BadRequestError(code="UNKNOWN_TABLE")`); при `action in ("direct", "drop")` обязан быть `None` / пустым (нормализуется в `None`, а если передан непустой `table_id` при `direct`/`drop` — `BadRequestError(code="UNEXPECTED_TABLE_ID")`).

6. **Проверка ссылочной целостности при удалении (`409 Conflict`)**:
   - `check_interface_not_in_use(interface_id: str, tables: Sequence[Mapping[str, Any]]) -> None`
   - `check_table_not_in_use(table_id: str, routes: Sequence[Mapping[str, Any]]) -> None`
   - `check_ipset_not_in_use(ipset_id: str, routes: Sequence[Mapping[str, Any]]) -> None`
   - Если сущность используется хотя бы в одной зависимой записи (включая выключенные маршруты `enabled: false`), выбрасывать `ConflictError` с `code="ENTITY_IN_USE"`, понятным русскоязычным сообщением (перечисляющим названия зависимых таблиц/маршрутов) и `details={"used_by": [ids...], "used_by_names": [names...]}`.

7. **Написать unit-тесты в `tests/test_validation.py`** на все перечисленные позитивные, негативные и граничные сценарии.

## Критерии готовности и проверка (Verification)
- [x] Используется строго стандартная библиотека Python 3.12.
- [x] Все коды ошибок (`400 Bad Request`, `409 Conflict` с `used_by`) и предупреждения соответствуют разделам 4 и 10 `docs/specification.md`.
- [x] В ошибке `SUBNET_CONFLICT` присутствует подсказка о смене подсети `10.8.1.0/24` → `10.8.2.0/24`.
- [x] Все unit-тесты в `tests/test_validation.py` проходят успешно.
- Команда проверки: `python -m unittest tests/test_validation.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/validation.py` (создан)
  - `tests/test_validation.py` (создан)
  - `tasks/task-1_3_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализованы функции валидации и нормализации IPv4/CIDR и списков `ipset`: `normalize_ipv4_entry`, `parse_ipset_entries` (с отрезанием комментариев `#`, молчаливым игнорированием валидных IPv6/IPv6 CIDR, поддержкой `strict_syntax=True/False` и дедупликацией с сохранением порядка) и `compute_ipset_maxelem` (минимум `262144`).
  - Реализована `validate_interface_payload` для upstream-туннелей: проверка всех полей `config` схемы раздела 9 (32-байтные Base64 ключи, IPv4/домен `endpoint_host` без IPv6, `persistent_keepalive=25` при `<= 0` или отсутствии, `mtu` `576..9000`, все 16 параметров `ALL_AWG_PARAM_KEYS`), проверка совместимости `awg2`-параметров с контейнером `amnezia-awg` (`AWG2_INCOMPATIBLE_CONTAINER`), запрет пересечения `address` с `amnezia_subnet` (`SUBNET_CONFLICT` с рекомендацией смены `10.8.1.0/24` на `10.8.2.0/24`) и генерация предупреждения `DUPLICATE_UPSTREAM_IP` (с учётом `current_id`).
  - Реализованы `validate_table_payload`, `validate_ipset_id` (`^[a-z0-9_]{1,20}$` под `IPSET_MAXNAMELEN <= 31`), `validate_ipset_payload` (валидация `http`/`https` URL с `netloc`, парсинг `manual_entries`, контроль `EMPTY_IPSET_SOURCES`).
  - Реализована `validate_route_payload` (проверка `priority` через `Decimal(str(priority))` без `bool`/`NaN`/`Infinity` с точностью до 2 знаков после запятой, проверка ссылок на клиентов/IP-списки/таблицы, правил `action` + `table_id` и предупреждение `CLIENT_MISSING_IN_AMNEZIA`).
  - Реализованы функции контроля ссылочной целостности при удалении (`409 Conflict`, `ENTITY_IN_USE` с `used_by` и `used_by_names`, включая отключённые маршруты): `check_interface_not_in_use`, `check_table_not_in_use`, `check_ipset_not_in_use`.
  - Написан полный набор unit-тестов (27 тестовых методов с подтестами на позитивные, негативные и граничные случаи) в `tests/test_validation.py`.
- **Результат проверки**:
  - `python -m unittest tests/test_validation.py -v` — `Ran 27 tests in 0.006s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
