# Задача 1_3_2: Потокобезопасное хранилище `configs/settings.json` (`SettingsStore`: `RLock`, атомарный `os.replace`, CRUD)

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_3`
- **Подзадача**: `2`
- **Статус**: `done`
- **Depends on**: `1_3_1`

## Контекст и цель
Реализовать единое потокобезопасное хранилище конфигурации `SettingsStore` в `mynet/store.py` (на базе валидаторов из `mynet/validation.py`, выполненных в задаче `1_3_1`), отвечающее за чтение, валидацию, CRUD-мутации и атомарную запись `configs/settings.json` в полном соответствии с разделами 3, 4 и 9 `docs/specification.md`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/store.py` — класс `SettingsStore` с единым `threading.RLock`, атомарным сохранением через `os.replace` и CRUD-операциями над всеми разделами `configs/settings.json`.
- `tests/test_store.py` — unit- и многопоточные тесты `SettingsStore`.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 3, 4, 9, 10.
- `mynet/constants.py` — константы схемы, префиксов и исключения (`BadRequestError`, `NotFoundError`, `ConflictError`).
- `mynet/validation.py` — функции валидации сущностей и проверки ссылочной целостности.

## Что нужно сделать (ТЗ)

1. **Инициализация, блокировка и атомарная запись (`SettingsStore`)**:
   - Конструктор `def __init__(self, path: str | Path = DEFAULT_SETTINGS_PATH, *, lock: threading.RLock | None = None) -> None`:
     - публичное свойство `self.lock: threading.RLock` (использует переданный `lock` или создаёт новый `threading.RLock()`, чтобы внешние сервисы `apply` и `MYNET_STATS` могли сериализоваться под тем же мьютексом `with store.lock:`);
     - публичное свойство `self.path: Path`;
     - если файл `self.path` ещё не существует, при инициализации (или первом обращении `ensure_initialized()`) создаёт родительский каталог и атомарно записывает базовую структуру JSON версии `SCHEMA_VERSION` (`1`):
       ```json
       {
         "schema_version": 1,
         "amnezia": {
           "container_name": "",
           "interface": "awg0",
           "gateway_ip": "10.8.1.1",
           "subnet": "10.8.1.0/24",
           "dns_ip": "10.8.1.1",
           "config_dir": "/opt/amnezia/awg",
           "last_sync_at": ""
         },
         "clients": [],
         "interfaces": [],
         "tables": [],
         "ipsets": [],
         "routes": []
       }
       ```
   - **Атомарное сохранение (кроссплатформенно для Linux и Windows)**:
     - запись JSON (`json.dumps(data, ensure_ascii=False, indent=2) + "\n"`) выполняется во временный файл в том же каталоге `self.path.parent` (`tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent, prefix=".settings.", suffix=".tmp", delete=False)`);
     - после `f.write(...)`, `f.flush()` и `os.fsync(f.fileno())` файловый дескриптор **обязательно закрывается** (`f.close()`) **до** вызова `os.replace(tmp_path, self.path)` (на Windows `os.replace` для открытого дескриптора вызовет `PermissionError`, а после закрытия работает атомарно и на Linux, и на Windows);
     - в блоке `except` оставшийся `tmp_path` безопасно удаляется (`os.unlink` с подавлением `OSError`).
   - Все чтения возвращают глубокие копии (`copy.deepcopy`), чтобы внешний код не мог случайно мутировать внутреннее состояние мимо `lock`.

2. **Генерация идентификаторов и выделение `linux_iface`**:
   - Автовыделение `linux_iface`: выбирает наименьший свободный индекс `N` в диапазоне `0 <= N < MAX_INTERFACES` (`mynet0`, `mynet1`, ...), не занятый в `interfaces[]`. При удалении `mynet0` его индекс освобождается и может быть переиспользован для нового туннеля; при обновлении существующего интерфейса его `linux_iface` **не меняется**. Если все `MAX_INTERFACES` (`99`) заняты — выбрасывать `ConflictError(..., code="MAX_INTERFACES_REACHED")`.
   - Генерация компактных стабильных ID (через `secrets.token_hex(4)` с проверкой уникальности в списке):
     - для `interfaces`: `if_<8 hex>`
     - для `tables`: `tbl_<8 hex>`
     - для `ipsets`: если вызывающий код не передал `ipset_id`, генерируется `set_<8 hex>` (12 символов — строго удовлетворяет `^[a-z0-9_]{1,20}$` и лимиту `IPSET_MAXNAMELEN ≤ 31`); если передан явный `ipset_id`, проверяется через `validate_ipset_id` и на отсутствие дубликата (`ConflictError(code="DUPLICATE_ID")`);
     - для `routes`: `route_<8 hex>`.

3. **Методы чтения и синхронизации Amnezia/клиентов**:
   - `get_snapshot() -> dict[str, Any]`
   - `get_amnezia() -> dict[str, Any]`
   - `list_clients() -> list[dict[str, Any]]`
   - `update_amnezia_and_clients(amnezia: Mapping[str, Any], clients: Sequence[Mapping[str, Any]]) -> dict[str, Any]`: под `self.lock` обновляет секции `amnezia` и `clients`, атомарно сохраняет `settings.json` и возвращает обновлённый снимок `{ "amnezia": ..., "clients": ... }`.

4. **CRUD-методы для 4 управляемых сущностей** (все выполняются под `self.lock`, валидируют вход через функции `mynet.validation`, атомарно сохраняют `settings.json`; при обращении к несуществующему `id` выбрасывают `NotFoundError`):
   - **Туннели (`interfaces`)**:
     - `list_interfaces() -> list[dict[str, Any]]`
     - `get_interface(interface_id: str) -> dict[str, Any]`
     - `get_interface_warnings(interface_id: str) -> list[dict[str, Any]]` (или helper `collect_warnings()`)
     - `create_interface(*, name: str, protocol: str, config: Mapping[str, Any], ping_target: str | None = None, enabled: bool = True) -> tuple[dict[str, Any], list[dict[str, Any]]]` (передаёт текущие `amnezia["subnet"]` и `amnezia["container_name"]` в `validate_interface_payload`; возвращает `(created_interface, warnings)`)
     - `update_interface(interface_id: str, *, name: str, protocol: str, config: Mapping[str, Any], ping_target: str | None = None, enabled: bool | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]`
     - `toggle_interface(interface_id: str, enabled: bool | None = None) -> dict[str, Any]` (если `enabled is None` — инвертирует текущее значение `not current["enabled"]`)
     - `delete_interface(interface_id: str) -> None` (проверяет `check_interface_not_in_use`, иначе `ConflictError` `409`)
   - **Таблицы (`tables`)**:
     - `list_tables() -> list[dict[str, Any]]`
     - `get_table(table_id: str) -> dict[str, Any]`
     - `create_table(*, name: str, interface_ids: Sequence[str]) -> dict[str, Any]`
     - `update_table(table_id: str, *, name: str, interface_ids: Sequence[str]) -> dict[str, Any]`
     - `delete_table(table_id: str) -> None` (проверяет `check_table_not_in_use`, иначе `ConflictError` `409`)
   - **IP-списки (`ipsets`)**:
     - `list_ipsets() -> list[dict[str, Any]]`
     - `get_ipset(ipset_id: str) -> dict[str, Any]`
     - `create_ipset(*, name: str, urls: Sequence[str] = (), manual_entries: Sequence[str] = (), ipset_id: str | None = None) -> dict[str, Any]`
     - `update_ipset(ipset_id: str, *, name: str, urls: Sequence[str] = (), manual_entries: Sequence[str] = ()) -> dict[str, Any]`
     - `delete_ipset(ipset_id: str) -> None` (проверяет `check_ipset_not_in_use`, иначе `ConflictError` `409`)
   - **Маршруты (`routes`)**:
     - `list_routes() -> list[dict[str, Any]]` — возвращает маршруты, **отсортированные по возрастанию `(route["priority"], route["id"])`**;
     - `get_route(route_id: str) -> dict[str, Any]`
     - `create_route(*, name: str, priority: int | float | str, action: str, table_id: str | None = None, client_ids: Sequence[str] = (), ipset_ids: Sequence[str] = (), enabled: bool = True) -> tuple[dict[str, Any], list[dict[str, Any]]]` (сохраняет список `routes` в файле отсортированным по `(priority, id)`, возвращает `(created_route, warnings)`);
     - `update_route(route_id: str, *, name: str, priority: int | float | str, action: str, table_id: str | None = None, client_ids: Sequence[str] = (), ipset_ids: Sequence[str] = (), enabled: bool | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]`;
     - `toggle_route(route_id: str, enabled: bool | None = None) -> dict[str, Any]`;
     - `delete_route(route_id: str) -> None`.

5. **Написать unit-тесты в `tests/test_store.py`** (используя `tempfile.TemporaryDirectory`):
   - создание нового `settings.json` с нуля и повторная загрузка существующего файла с диска новым экземпляром `SettingsStore`;
   - полный жизненный цикл CRUD для `interfaces`, `tables`, `ipsets`, `routes` + сортировка `routes` по `priority`;
   - автоназначение и переиспользование `mynet0`, `mynet1` после удаления `mynet0`;
   - блокировка удаления `409 Conflict` (`ConflictError` с `details["used_by"]`) для связанных `interface`, `table`, `ipset` и успешное удаление после отвязки;
   - отсутствие остаточных временных файлов `.settings.*.tmp` после сохранения;
   - многопоточный стресс-тест (`8` потоков × `25` операций создания/чтения/переключения): отсутствие гонок и валидность JSON на диске после завершения всех потоков.

## Критерии готовности и проверка (Verification)
- [x] Используется строго стандартная библиотека Python 3.12.
- [x] Атомарная запись через временный файл + закрытие дескриптора + `os.replace` стабильно работает на Windows и Linux.
- [x] Runtime-поля (`last_update_at`, `entry_count`, `last_error`, пароли) не записываются в `settings.json`.
- [x] Все unit- и многопоточные тесты в `tests/test_store.py` проходят успешно.
- Команда проверки: `python -m unittest tests/test_store.py tests/test_validation.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/store.py` (создан)
  - `tests/test_store.py` (создан)
  - `tasks/task-1_3_2.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализован потокобезопасный класс `SettingsStore` в `mynet/store.py` на базе стандартной библиотеки Python 3.12 с поддержкой общего или внутреннего `threading.RLock` (`self.lock`) и возвратом изолированных глубоких копий (`copy.deepcopy`) для всех операций чтения и мутации.
  - Реализована кроссплатформенная атомарная запись JSON (`NamedTemporaryFile` в `self.path.parent` с `flush()` + `os.fsync()`, закрытием дескриптора до `os.replace(tmp_path, self.path)` и гарантированной очисткой `.settings.*.tmp` при ошибках) и автоматическая инициализация дефолтной схемы `SCHEMA_VERSION = 1`.
  - Реализовано автовыделение и переиспользование наименьшего свободного интерфейса `mynet0`..`mynet98` (`ConflictError(code="MAX_INTERFACES_REACHED")` при исчерпании `MAX_INTERFACES = 99`), генерация уникальных идентификаторов `if_<8 hex>`, `tbl_<8 hex>`, `set_<8 hex>` (с поддержкой явного `ipset_id`, проверкой `validate_ipset_id` и `ConflictError(code="DUPLICATE_ID")`) и `route_<8 hex>`.
  - Реализованы методы синхронизации `get_snapshot()`, `get_amnezia()`, `list_clients()`, `update_amnezia_and_clients()`, сбор предупреждений (`get_interface_warnings()`, `get_route_warnings()`, `collect_warnings()`) и полный набор CRUD-методов для `interfaces`, `tables`, `ipsets`, `routes` с валидацией через `mynet.validation`, защитой ссылочной целостности (`409 Conflict` / `ENTITY_IN_USE`), исключением runtime-полей/паролей и постоянной сортировкой `routes` по `(priority, id)`.
  - Написан полный набор unit- и многопоточных тестов в `tests/test_store.py` (включая стресс-тест `8` потоков × `25` операций в `tempfile.TemporaryDirectory`).
- **Результат проверки**:
  - Команда `python -m unittest tests/test_store.py tests/test_validation.py -v` выполнена успешно: `Ran 38 tests in 2.241s — OK` (`11` тестов `test_store.py` и `27` тестов `test_validation.py`).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
