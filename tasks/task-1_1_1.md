# Задача 1_1_1: Каркас пакета `mynet`, актуализация `.gitignore`, системные константы, классы ошибок и `env`-конфигурация

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Это базовая стартовая задача Спринта 1, от которой зависят параллельные ветки `1_2_1`, `1_3_1` и `1_4_1`. Необходимо:
1. Актуализировать `.gitignore` согласно разделу 11 спецификации (`docs/specification.md`).
2. Создать пакет `mynet` (строго Python 3.12 stdlib, без любых сторонних `pip`-зависимостей) с общими константами изоляции, единой иерархией доменных/API-исключений (для контракта ошибок раздела 10 спецификации) и загрузчиком переменных окружения (`mynet/env.py`) с unit-тестами.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `.gitignore` — заменить устаревшие шаблоны отдельных `.zone`-файлов на `data/ipsets/` и добавить `data/auth.json`, `.ui_auth` и временные файлы атомарного сохранения настроек.
- `mynet/__init__.py` — инициализация пакета `mynet`.
- `mynet/constants.py` — системные константы изоляции, схемы, лимитов ядра Linux и единая иерархия ошибок `MyNetError`.
- `mynet/env.py` — датакласс `EnvConfig` и функция загрузки/валидации переменных окружения `load_env_config`.
- `tests/__init__.py` — инициализация пакета тестов.
- `tests/test_env.py` — unit-тесты для `mynet.constants` и `mynet.env`.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 9, 10, 11.

## Что нужно сделать (ТЗ)

1. **Актуализировать `.gitignore`**:
   - Сохранить все существующие правила безопасности (`AGENTS.md`, `cascade.env`, `.env`, `.ui_secret`, `.admin_initial_password`, `configs/settings.json`, `configs/settings.json.bak*`, `configs/*.conf`, `configs/upstreams/`, `data/metrics.db*`, `data/runtime_plan.sh`, `docs/.obsidian`, секции share/key и Python/OS).
   - Заменить старые точечные строки `data/ru.zone*`, `data/youtube.zone*`, `data/dg_*.zone` на:
     - `data/ipsets/`
     - `data/*.zone`
     - `data/*.zone.tmp`
   - Добавить правила для хранения хэша пароля и атомарных временных файлов:
     - `data/auth.json`
     - `.ui_auth`
     - `configs/.settings.*.tmp`

2. **Создать `mynet/__init__.py`**:
   - Объявить `__version__ = "0.1.0"`.

3. **Создать `mynet/constants.py`** со следующими точными именами констант и классов исключений (на них будут опираться соседние модули):
   - Версия и контейнеры Amnezia:
     - `SCHEMA_VERSION: int = 1`
     - `AMNEZIA_CONTAINER_CANDIDATES: tuple[str, ...] = ("amnezia-awg2", "amnezia-awg")`
     - `AMNEZIA_CONTAINER_PREFIX: str = "amnezia-awg"`
     - `DEFAULT_AMNEZIA_INTERFACE: str = "awg0"`
     - `DEFAULT_AMNEZIA_GATEWAY_IP: str = "10.8.1.1"`
     - `DEFAULT_AMNEZIA_SUBNET: str = "10.8.1.0/24"`
     - `SUGGESTED_ALT_SUBNET: str = "10.8.2.0/24"`
     - `DEFAULT_AMNEZIA_CONFIG_DIR: str = "/opt/amnezia/awg"`
   - Префиксы и лимиты сетевой изоляции Linux:
     - `INTERFACE_PREFIX: str = "mynet"`
     - `MAX_INTERFACES: int = 99`
     - `IPTABLES_CHAIN_PREFIX: str = "MYNET_"`
     - `IPTABLES_STATS_CHAIN: str = "MYNET_STATS"`
     - `IPTABLES_WAIT_SECONDS: int = 5`
     - `IPSET_PREFIX: str = "mynet_"`
     - `IPSET_TMP_PREFIX: str = "mynet_tmp_"`
     - `IPSET_MAXNAMELEN: int = 31`
     - `IPSET_ID_MAX_LEN: int = 20`
     - `IPSET_ID_REGEX: str = r"^[a-z0-9_]{1,20}$"`
     - `IPSET_MIN_MAXELEM: int = 262144`
     - `IPSET_MAXELEM_FACTOR: float = 1.5`
     - `ROUTE_TABLE_MIN: int = 100`
     - `ROUTE_TABLE_MAX: int = 198`
     - `BLACKHOLE_ROUTE_TABLE: int = 199`
     - `IP_RULE_BASE_PRIORITY: int = 10000`
     - `CONNMARK_LOW_MASK: int = 0x0000FFFF`
     - `CONNMARK_HIGH_MASK: int = 0xFFFF0000`
   - Доменные константы AWG и маршрутов:
     - `FORCED_PERSISTENT_KEEPALIVE: int = 25`
     - `DEFAULT_AWG_MTU: int = 1280`
     - `PROTOCOLS: tuple[str, ...] = ("awg1", "awg2")`
     - `ROUTE_ACTIONS: tuple[str, ...] = ("table", "direct", "drop")`
     - `AWG1_INT_PARAM_KEYS: tuple[str, ...] = ("jc", "jmin", "jmax", "s1", "s2")`
     - `AWG2_INT_PARAM_KEYS: tuple[str, ...] = ("s3", "s4")`
     - `AWG_HEADER_PARAM_KEYS: tuple[str, ...] = ("h1", "h2", "h3", "h4")`
     - `AWG2_INIT_PARAM_KEYS: tuple[str, ...] = ("i1", "i2", "i3", "i4", "i5")`
     - `ALL_AWG_PARAM_KEYS: tuple[str, ...] = AWG1_INT_PARAM_KEYS + AWG2_INT_PARAM_KEYS + AWG_HEADER_PARAM_KEYS + AWG2_INIT_PARAM_KEYS`
   - Стандартные пути к файлам:
     - `DEFAULT_SETTINGS_PATH: str = "configs/settings.json"`
     - `DEFAULT_DATA_DIR: str = "data"`
     - `DEFAULT_IPSETS_DIR: str = "data/ipsets"`
     - `DEFAULT_METRICS_DB_PATH: str = "data/metrics.db"`
     - `DEFAULT_AUTH_PATH: str = "data/auth.json"`
     - `DEFAULT_UI_SECRET_PATH: str = ".ui_secret"`
     - `DEFAULT_INITIAL_PASSWORD_PATH: str = ".admin_initial_password"`
   - Иерархия ошибок (под формат раздела 10 `docs/specification.md`):
     - `class MyNetError(Exception)` с полями `message: str`, `code: str = "INTERNAL_ERROR"`, `http_status: int = 500`, `details: dict[str, Any]` (по умолчанию `{}`):
       - конструктор `def __init__(self, message: str, *, code: str | None = None, http_status: int | None = None, details: dict[str, Any] | None = None) -> None`;
       - метод `def to_dict(self) -> dict[str, Any]` возвращает `{"error": self.message, "code": self.code, "details": dict(self.details)}`.
     - Наследники с переопределёнными дефолтными `code` и `http_status`:
       - `class BadRequestError(MyNetError)` (`http_status = 400`, дефолтный `code = "VALIDATION_ERROR"`);
       - `class UnauthorizedError(MyNetError)` (`http_status = 401`, дефолтный `code = "UNAUTHORIZED"`);
       - `class NotFoundError(MyNetError)` (`http_status = 404`, дефолтный `code = "NOT_FOUND"`);
       - `class ConflictError(MyNetError)` (`http_status = 409`, дефолтный `code = "ENTITY_IN_USE"`).

4. **Создать `mynet/env.py`**:
   - `@dataclass(frozen=True, slots=True) class EnvConfig` с полями и дефолтами строго по разделу 11 `docs/specification.md`:
     - `ipset_update_interval: int = 21600` (`IPSET_UPDATE_INTERVAL`, допустимо `>= 60`)
     - `ipset_fetch_timeout: int = 30` (`IPSET_FETCH_TIMEOUT`, допустимо `>= 1`)
     - `ipset_max_response_mb: int = 32` (`IPSET_MAX_RESPONSE_MB`, допустимо `>= 1`)
     - `healthcheck_interval: int = 15` (`HEALTHCHECK_INTERVAL`, допустимо `>= 1`)
     - `healthcheck_ping_target: str = "1.1.1.1"` (`HEALTHCHECK_PING_TARGET`, строго валидный IPv4-адрес без маски через `ipaddress.IPv4Address`, IPv6 запрещён)
     - `webui_port: int = 8080` (`WEBUI_PORT`, допустимо `1 <= port <= 65535`)
     - `session_ttl: int = 86400` (`SESSION_TTL`, допустимо `>= 60`)
   - Метод `to_env_dict(self) -> dict[str, int | str]` — возвращает словарь с именами переменных окружения в верхнем регистре (`IPSET_UPDATE_INTERVAL`, ..., `SESSION_TTL`).
   - Функция `load_env_config(environ: Mapping[str, str] | None = None, *, strict: bool = False) -> EnvConfig`:
     - если `environ is None`, читает `os.environ`;
     - пустые или пробельные значения трактуются как отсутствие переменной (берётся дефолт);
     - если значение невалидно (не число, вне допустимого диапазона, IPv6 или битый IP в `HEALTHCHECK_PING_TARGET`):
       - при `strict=True` выбрасывает `ValueError` с указанием имени переменной;
       - при `strict=False` логирует `warning` через `logging.getLogger(__name__)` и подставляет дефолт этой переменной.

5. **Написать unit-тесты в `tests/__init__.py` и `tests/test_env.py`**:
   - проверка дефолтов `load_env_config({})` и `to_env_dict()`;
   - проверка корректного чтения всех кастомных валидных переменных;
   - проверка `strict=False` (фоллбэк на дефолты при мусоре, отрицательных числах, порте `70000`, IPv6 `2606:4700:4700::1111` в `HEALTHCHECK_PING_TARGET`);
   - проверка `strict=True` (`ValueError` на каждом невалидном параметре);
   - проверка `MyNetError` и наследников (`BadRequestError`, `ConflictError`, `NotFoundError`, `UnauthorizedError`, метод `to_dict()`), а также инварианта `len(IPSET_TMP_PREFIX) + IPSET_ID_MAX_LEN <= IPSET_MAXNAMELEN`.

## Критерии готовности и проверка (Verification)
- [x] `.gitignore` обновлён без потери правил безопасности (`AGENTS.md`, `configs/settings.json`, секреты).
- [x] В `mynet/constants.py` и `mynet/env.py` используются только модули стандартной библиотеки Python 3.12.
- [x] Все имена констант, классов ошибок и сигнатуры `EnvConfig` / `load_env_config` соответствуют ТЗ.
- [x] Все unit-тесты в `tests/test_env.py` успешно проходят.
- Команда проверки: `python -m unittest tests/test_env.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `.gitignore`
  - `mynet/__init__.py`
  - `mynet/constants.py`
  - `mynet/env.py`
  - `tests/__init__.py`
  - `tests/test_env.py`
  - `tasks/task-1_1_1.md`
- **Что сделано**:
  - Обновлён `.gitignore`: сохранены все правила безопасности (`AGENTS.md`, секреты, `configs/settings.json*`, `data/metrics.db*`, `data/runtime_plan.sh`, `.obsidian`, share/key и Python/OS), старые точечные шаблоны `.zone`-файлов заменены на `data/ipsets/`, `data/*.zone`, `data/*.zone.tmp`, добавлены `data/auth.json`, `.ui_auth` и `configs/.settings.*.tmp`.
  - Создан пакет `mynet` (`mynet/__init__.py` с `__version__ = "0.1.0"`).
  - Реализован модуль `mynet/constants.py` (строго stdlib) со всеми системными константами Amnezia, лимитами сетевой изоляции Linux, константами AWG/маршрутов, стандартными путями и иерархией исключений `MyNetError` (`BadRequestError`, `UnauthorizedError`, `NotFoundError`, `ConflictError`, метод `to_dict()`).
  - Реализован модуль `mynet/env.py` (строго stdlib) с неизменяемым `@dataclass(frozen=True, slots=True) class EnvConfig`, методом `to_env_dict()` и функцией `load_env_config(environ=None, *, strict=False)` с валидацией диапазонов и IPv4 (`ipaddress.IPv4Address`) и логированием предупреждений при `strict=False`.
  - Создан пакет тестов `tests/__init__.py` и набор unit-тестов `tests/test_env.py` (12 тестов, покрывающих все константы, инвариант `IPSET_MAXNAMELEN`, иерархию `MyNetError`, дефолты, граничные значения, `os.environ`, режимы `strict=False` и `strict=True`).
- **Результат проверки**:
  - `python -m unittest tests/test_env.py -v` — `Ran 12 tests in 0.011s — OK` (код возврата `0`).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
