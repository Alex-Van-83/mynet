# Задача 2_2_1: Менеджер IP-списков (`IPSetManager`): скачивание URL с лимитами, кэш `.zone`, runtime-статусы `status.json` и атомарный `ipset swap`

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_2`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `2_1_1`

## Контекст и цель
Реализовать модуль `mynet/ipset_manager.py` (строго Python 3.12 stdlib, без сторонних `pip`-зависимостей), полностью покрывающий требования раздела 4.3, 9 и 11 `docs/specification.md`:
- скачивание текстовых списков IPv4/CIDR по HTTP/HTTPS с жёсткими защитными лимитами (`IPSET_FETCH_TIMEOUT`, `IPSET_MAX_RESPONSE_MB`);
- парсинг, очистку от комментариев/пустых строк/IPv6 и дедупликацию через `mynet.validation.parse_ipset_entries`;
- объединение URL-источников и `manual_entries`, атомарное кэширование в `data/ipsets/<id>.zone` и хранение runtime-статусов (`last_update_at`, `entry_count`, `last_error`, `maxelem`) отдельно от `configs/settings.json` в `data/ipsets/status.json`;
- отказоустойчивость: при недоступности/ошибке URL сохраняется предыдущий скачанный кэш, а при его отсутствии создаётся пустой набор `mynet_<id>` с фиксацией ошибки в статусе, не блокируя `apply`;
- динамический `maxelem = max(262144, ceil(count * 1.5))` и атомарную подмену в ядре контейнера Amnezia через `mynet_tmp_<id>` + `ipset swap` без пересборки `iptables`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/ipset_manager.py` — реализация менеджера IP-списков (`IPSetManager`, `IPSetRuntimeStatus`, `default_url_fetcher`, `render_ipset_restore_script`).
- `tests/test_ipset_manager.py` — полный набор unit-тестов на моках (без реальной сети и без реального Docker).

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 4.3, 9, 10, 11.
- `mynet/constants.py` — константы `IPSET_*`, `DEFAULT_IPSETS_DIR`, `DEFAULT_IPSETS_STATUS_PATH`, `MyNetError`, `BadRequestError`.
- `mynet/env.py` — `EnvConfig` (`ipset_fetch_timeout`, `ipset_max_response_mb`).
- `mynet/validation.py` — `validate_ipset_id`, `parse_ipset_entries`, `compute_ipset_maxelem`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient` (`exec_in_container(..., stdin=...)`, `ensure_ipset_installed`).

## Что нужно сделать (ТЗ)

1. **Контракт загрузчика URL (`UrlFetcher` и `default_url_fetcher`)**:
   - Определить тип: `UrlFetcher = Callable[[str, float, int], str]` — принимает `(url, timeout_seconds, max_bytes)` и возвращает текст ответа.
   - Реализовать `default_url_fetcher(url: str, timeout: float, max_bytes: int) -> str` на базе `urllib.request`:
     - защитная проверка схемы: разрешены только `http` и `https` (иначе `ValueError`);
     - запрос с `User-Agent: MyNet-IPSet-Updater/1.0` и `timeout=timeout`;
     - ранняя проверка заголовка `Content-Length`: если он корректен и `> max_bytes`, немедленно прерывать загрузку с понятным исключением (лимит размера ответа превышен);
     - потоковое чтение чанками (например, `65536` байт) с контролем суммарного объёма: как только прочитано `> max_bytes`, немедленно прерывать чтение с ошибкой превышения лимита `IPSET_MAX_RESPONSE_MB` (никогда не читать неограниченный ответ в RAM!);
     - декодирование UTF-8 (`errors="replace"`).

2. **Датакласс runtime-статуса `IPSetRuntimeStatus`**:
   - `@dataclass(frozen=True, slots=True) class IPSetRuntimeStatus`:
     - `ipset_id: str`
     - `last_update_at: str | None = None` (UTC ISO-8601 `"YYYY-MM-DDTHH:MM:SSZ"` или `None`)
     - `entry_count: int = 0`
     - `last_error: str | None = None`
     - `maxelem: int = IPSET_MIN_MAXELEM`
   - Метод `to_dict(self) -> dict[str, Any]` возвращает `{"ipset_id", "last_update_at", "entry_count", "last_error", "maxelem"}`.

3. **Чистая функция генерации скрипта `ipset restore`**:
   - `render_ipset_restore_script(ipset_id: str, entries: Sequence[str], *, maxelem: int | None = None) -> tuple[str, int]`:
     - валидирует `ipset_id` через `validate_ipset_id(ipset_id)`;
     - вычисляет `resolved_maxelem = compute_ipset_maxelem(len(entries))` (если `maxelem is None`, иначе проверяет `maxelem >= compute_ipset_maxelem(len(entries))` и берёт `max(...)`);
     - формирует скрипт для `ipset restore -exist`:
       ```text
       create mynet_<id> hash:net family inet maxelem <resolved_maxelem> -exist
       create mynet_tmp_<id> hash:net family inet maxelem <resolved_maxelem>
       add mynet_tmp_<id> <entry_1> -exist
       ...
       swap mynet_tmp_<id> mynet_<id>
       destroy mynet_tmp_<id>
       ```
     - гарантирует, что имена `mynet_<id>` и `mynet_tmp_<id>` строго `<= IPSET_MAXNAMELEN` (`31` символ);
     - возвращает `(script_text, resolved_maxelem)`.

4. **Класс `IPSetManager`**:
   - Конструктор:
     ```python
     class IPSetManager:
         def __init__(
             self,
             docker: AmneziaDockerClient,
             *,
             ipsets_dir: str | Path = DEFAULT_IPSETS_DIR,
             status_path: str | Path | None = None,
             env: EnvConfig | None = None,
             fetcher: UrlFetcher = default_url_fetcher,
             lock: threading.RLock | None = None,
         ) -> None:
     ```
     - Если `status_path is None`, использовать `Path(ipsets_dir) / "status.json"`.
     - Если `env is None`, использовать `EnvConfig()`.
     - Загрузить существующий `status.json` при инициализации (если файл отсутствует или повреждён — безопасно стартовать с пустого словаря статусов, логируя warning).
   - **Хранение файлов кэша и статусов (всегда атомарно через временный файл в том же каталоге + `os.replace`)**:
     - `<ipsets_dir>/<id>.zone` — итоговый объединённый дедуплицированный список IPv4/CIDR (по 1 записи на строку + финальный `\n`; пустой файл при 0 записей).
     - `<ipsets_dir>/<id>.urls.cache` — кэш записей, полученных из `urls` (позволяет при временном падении URL сохранить прошлые URL-записи и одновременно пересобрать `.zone` при изменении `manual_entries`!).
     - `status.json` — словарь `ipset_id -> {last_update_at, entry_count, last_error, maxelem}`.
   - **Методы чтения и обогащения статусами**:
     - `get_status(self, ipset_id: str) -> IPSetRuntimeStatus` (если записи ещё нет — дефолтный `IPSetRuntimeStatus(ipset_id=ipset_id)`).
     - `get_all_statuses(self) -> dict[str, IPSetRuntimeStatus]`.
     - `enrich_ipsets_with_status(self, ipsets: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]`: возвращает глубокие копии конфигов `ipsets` с подмешанными runtime-полями `last_update_at`, `entry_count`, `last_error` (не изменяя исходные словари и не записывая ничего в `settings.json`).
   - **Метод `sync_ipset`**:
     ```python
     def sync_ipset(
         self,
         container_name: str,
         ipset_cfg: Mapping[str, Any],
         *,
         fetch_urls: bool = True,
         ensure_binary: bool = True,
     ) -> IPSetRuntimeStatus:
     ```
     Логика:
     1. Валидировать `ipset_id = validate_ipset_id(str(ipset_cfg["id"]))`.
     2. Извлечь `urls = list(ipset_cfg.get("urls") or ())` и `manual_entries = parse_ipset_entries(ipset_cfg.get("manual_entries") or (), strict_syntax=False)`.
     3. Обработка `urls`:
        - Если `urls` пуст: `url_entries = []`, `last_error = None` (и удалить устаревший `.urls.cache`, если был).
        - Если `urls` не пуст и `fetch_urls=False`:
          - прочитать кэш из `<id>.urls.cache` (если его нет, но есть `<id>.zone` — прочитать из `<id>.zone`);
          - сохранить прежний `last_error` из `status.json` (если был).
        - Если `urls` не пуст и `fetch_urls=True`:
          - скачать каждый URL через `self._fetcher(url, timeout, max_bytes)` (`timeout = env.ipset_fetch_timeout`, `max_bytes = env.ipset_max_response_mb * 1024 * 1024`);
          - распарсить текст каждого успешного URL через `parse_ipset_entries(text.splitlines(), strict_syntax=False)`;
          - если **все** URL завершились ошибкой:
            - сохранить предыдущий кэш `<id>.urls.cache` (если он существует; иначе `url_entries = []`), зафиксировать понятное описание ошибок в `last_error`;
          - если **часть** URL успешна, а часть с ошибкой:
            - если есть успешные записи — объединить их (плюс зафиксировать ошибки упавших URL в `last_error`); если успешных записей 0 и есть предыдущий кэш — сохранить предыдущий кэш с фиксацией `last_error`;
          - если все URL успешны:
            - обновить `<id>.urls.cache` атомарно, `last_error = None`.
     4. Объединить и дедуплицировать `url_entries + manual_entries` через `parse_ipset_entries(..., strict_syntax=False)`.
     5. Атомарно записать `<id>.zone`.
     6. Применить в ядре контейнера Amnezia:
        - при `ensure_binary=True` вызвать `self._docker.ensure_ipset_installed(container_name)`;
        - удалить возможный зависший временный набор: `self._docker.exec_in_container(container_name, ["ipset", "destroy", f"{IPSET_TMP_PREFIX}{ipset_id}"], check=False)`;
        - сгенерировать скрипт через `render_ipset_restore_script(ipset_id, merged_entries)` и выполнить `self._docker.exec_in_container(container_name, ["ipset", "restore", "-exist"], stdin=script, timeout=60.0, check=True)`.
     7. Обновить и атомарно сохранить `IPSetRuntimeStatus` в `status.json` (`last_update_at` обновлять при успешном обновлении или первичной синхронизации; при ошибке обновления с сохранением старого кэша сохранять прежний `last_update_at`, если он был, и записывать новый `last_error`!).
     8. Вернуть `IPSetRuntimeStatus`.
   - **Метод `ensure_all_ipsets`**:
     ```python
     def ensure_all_ipsets(
         self,
         container_name: str,
         ipsets_cfg: Sequence[Mapping[str, Any]],
         *,
         fetch_missing: bool = True,
     ) -> dict[str, IPSetRuntimeStatus]:
     ```
     - Один раз вызывает `self._docker.ensure_ipset_installed(container_name)`.
     - Для каждого `ipset_cfg`: проверяет, есть ли уже кэш (если у списка есть `urls` — наличие `.urls.cache` или `.zone`); если кэша нет и `fetch_missing=True`, запускает `sync_ipset(..., fetch_urls=True, ensure_binary=False)`, иначе `sync_ipset(..., fetch_urls=False, ensure_binary=False)`.
     - Возвращает словарь `{ipset_id: IPSetRuntimeStatus}`.
   - **Методы очистки**:
     - `cleanup_unused_ipsets(self, container_name: str, active_ipset_ids: Sequence[str]) -> list[str]`: читает `ipset list -n` (`check=False`), удаляет (`ipset destroy <name>`, `check=False`) все наборы, начинающиеся с `IPSET_PREFIX` (`mynet_`) или `IPSET_TMP_PREFIX` (`mynet_tmp_`), кроме `{f"{IPSET_PREFIX}{sid}" for sid in active_ipset_ids}`. Никогда не трогает посторонние наборы без префикса `mynet_`! Возвращает список удалённых имён.
     - `destroy_all_mynet_ipsets(self, container_name: str) -> list[str]`: удаляет все наборы с префиксом `mynet_` / `mynet_tmp_` (для `uninstall`), не трогая чужие наборы.
     - `remove_ipset_files(self, ipset_id: str) -> None`: безопасно удаляет `<id>.zone`, `<id>.urls.cache` и запись `ipset_id` из `status.json`.

5. **Написать исчерпывающие unit-тесты в `tests/test_ipset_manager.py`**:
   - Генерация `render_ipset_restore_script`: базовый список, пустой список, расчёт `maxelem` (`262144` и `ceil(count * 1.5)` для `> 200000` записей), отклонение невалидного `ipset_id` (длиннее 20 символов).
   - Успешная загрузка URL + объединение с `manual_entries` + фильтрация комментариев/IPv6/дедупликация + запись `.zone` + атомарный `ipset restore -exist` через `stdin` + обновление `status.json`.
   - Защитные лимиты `default_url_fetcher`: отклонение `file://`, превышение `Content-Length`, превышение потокового лимита без `Content-Length` (на локальном mock-объекте ответа / `unittest.mock.patch`), таймаут.
   - Отказоустойчивость:
     - при ошибке повторной загрузки URL сохраняется предыдущий кэш `.urls.cache`, `manual_entries` всё равно применяются, `last_error` фиксируется в `status.json`, старый `last_update_at` сохраняется;
     - при ошибке **первой** загрузки (кэша нет, `manual_entries` пуст) создаётся пустой набор `mynet_<id>` с `entry_count=0` и `last_error`, `sync_ipset` не падает исключением.
   - `ensure_all_ipsets`: кэш используется повторно без лишнего скачивания URL; отсутствующий кэш скачивается; `ensure_ipset_installed` вызывается ровно 1 раз.
   - `cleanup_unused_ipsets` и `destroy_all_mynet_ipsets`: удаляют только `mynet_*` / `mynet_tmp_*` и не трогают чужие наборы (например `other_set`).
   - `enrich_ipsets_with_status` и `remove_ipset_files`.

## Критерии готовности и проверка (Verification)
- [x] В `mynet/ipset_manager.py` используются только модули стандартной библиотеки Python 3.12.
- [x] Реализованы лимиты `IPSET_FETCH_TIMEOUT` и потоковый `IPSET_MAX_RESPONSE_MB`, динамический `maxelem >= 262144`, атомарный `ipset swap`, кэширование `.zone` и раздельные runtime-статусы `status.json`.
- [x] Все unit-тесты в `tests/test_ipset_manager.py` проходят на 100%.
- Команда проверки: `python -m unittest tests/test_ipset_manager.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/ipset_manager.py` — создан модуль менеджера IP-списков (`UrlFetcher`, `default_url_fetcher`, `IPSetRuntimeStatus`, `render_ipset_restore_script`, `IPSetManager`).
  - `tests/test_ipset_manager.py` — создан полный набор из 24 unit-тестов на моках без реальной сети и Docker.
  - `tasks/task-2_2_1.md` — обновлён статус и заполнен отчёт.
- **Что сделано**:
  - Реализован безопасный загрузчик `default_url_fetcher` на `urllib.request` с проверкой схемы `http`/`https` (в том числе после редиректов), заголовком `User-Agent: MyNet-IPSet-Updater/1.0`, таймаутом `IPSET_FETCH_TIMEOUT`, ранней проверкой `Content-Length` и потоковым чтением чанками по `65536` байт с немедленным прерыванием при превышении `IPSET_MAX_RESPONSE_MB`.
  - Реализованы `IPSetRuntimeStatus` (`to_dict()`) и чистая функция `render_ipset_restore_script` с валидацией `ipset_id`, расчётом динамического `maxelem = max(262144, ceil(count * 1.5))`, проверкой `IPSET_MAXNAMELEN <= 31` и атомарной схемой `create -exist` -> `create tmp` -> `add -exist` -> `swap` -> `destroy tmp`.
  - Реализован `IPSetManager`: атомарная запись `<id>.zone`, `<id>.urls.cache` и отдельного `status.json` через временный файл + `os.replace`, потокобезопасность (`threading.RLock`), отказоустойчивость при полном/частичном сбое URL и ошибке первой загрузки, `ensure_all_ipsets` с однократным вызовом `ensure_ipset_installed`, `enrich_ipsets_with_status` без мутации входных структур, а также безопасная очистка `cleanup_unused_ipsets`, `destroy_all_mynet_ipsets` и `remove_ipset_files`.
- **Результат проверки**:
  - `python -m unittest tests/test_ipset_manager.py -v` — 24/24 тестов пройдены успешно (`OK`, 1.378s).
- **Проблемы / блокеры** *(если есть)*:
  - нет
