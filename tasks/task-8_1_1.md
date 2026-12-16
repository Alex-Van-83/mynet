# Задача 8_1_1: Константы, `env`, валидация (`domain_groups`, `dns`, `ipsets.mode`) и `SettingsStore`

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Заложить базовый слой данных для архитектурного решения `v1.1 / ADR-001` (`docs/specification.md`): системные константы, переменные окружения DNS, валидацию и нормализацию доменных групп (`domain_groups`), настроек DNS (`dns`), режимов IP-списков (`mode: "static" | "dynamic"`), а также CRUD-операции и обратную совместимость в `SettingsStore`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/constants.py` — добавить константы для `domain_groups`, `ipsets.mode`, `dynamic_ttl` и `dns` / `dnsmasq`.
- `mynet/env.py` — добавить `DNS_UPSTREAM_SERVERS`, `DNS_LISTEN_PORT`, `DNS_DYNAMIC_DEFAULT_TTL` в `EnvConfig` и `load_env_config`.
- `mynet/validation.py` — добавить валидацию/нормализацию доменов, `domain_groups`, `dns`, ссылочной целостности `check_domain_group_not_in_use`, а также поддержку `mode` / `domain_group_ids` / `dynamic_ttl` в `validate_ipset_payload`.
- `mynet/store.py` — добавить секции `dns` и `domain_groups` (с обратной совместимостью при загрузке существующих `settings.json`), CRUD для `domain_groups`, `get_dns`/`update_dns`, и поддержку `mode`/`domain_group_ids`/`dynamic_ttl` в `ipsets`.
- `tests/test_env.py`, `tests/test_validation.py`, `tests/test_store.py` — покрыть все новые функции и обратную совместимость unit-тестами.

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 4.3, 4.5, 9, 11, 12 `ADR-001`).

## Что нужно сделать (ТЗ)
1. **`mynet/constants.py`**:
   - Добавить константы:
     - `IPSET_MODES: tuple[str, ...] = ("static", "dynamic")`
     - `DEFAULT_IPSET_MODE: str = "static"`
     - `DEFAULT_DYNAMIC_IPSET_TTL: int = 86400`
     - `MIN_DYNAMIC_IPSET_TTL: int = 60`
     - `MAX_DYNAMIC_IPSET_TTL: int = 604800`
     - `DOMAIN_GROUP_ID_MAX_LEN: int = 20`
     - `DOMAIN_GROUP_ID_REGEX: str = r"^[a-z0-9_]{1,20}$"`
     - `DEFAULT_DOMAIN_GROUPS_DIR: str = "data/domain_groups"`
     - `DEFAULT_DOMAIN_GROUPS_STATUS_PATH: str = "data/domain_groups/status.json"`
     - `DEFAULT_DNS_UPSTREAM_SERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")`
     - `DEFAULT_DNS_LISTEN_PORT: int = 5353`
     - `MIN_DNS_LISTEN_PORT: int = 1024`
     - `MAX_DNS_LISTEN_PORT: int = 65535`
     - `DNSMASQ_CONF_PATH: str = "/tmp/mynet-dnsmasq.conf"`
     - `DNSMASQ_PID_PATH: str = "/tmp/mynet-dnsmasq.pid"`
     - `DOH_CANARY_DOMAINS: tuple[str, ...] = ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com")`

2. **`mynet/env.py`**:
   - Добавить поля в `EnvConfig` с дефолтами:
     - `dns_upstream_servers: tuple[str, ...] = DEFAULT_DNS_UPSTREAM_SERVERS`
     - `dns_listen_port: int = DEFAULT_DNS_LISTEN_PORT`
     - `dns_dynamic_default_ttl: int = DEFAULT_DYNAMIC_IPSET_TTL`
   - В `to_env_dict()` добавить `"DNS_UPSTREAM_SERVERS": ",".join(self.dns_upstream_servers)`, `"DNS_LISTEN_PORT": self.dns_listen_port`, `"DNS_DYNAMIC_DEFAULT_TTL": self.dns_dynamic_default_ttl`.
   - В `load_env_config()` парсить:
     - `DNS_UPSTREAM_SERVERS` (список IPv4 через запятую/пробел, дедупликация, при ошибке — `ValueError` при `strict=True` или warning + fallback на дефолт при `strict=False`);
     - `DNS_LISTEN_PORT` (int в диапазоне `1024..65535`);
     - `DNS_DYNAMIC_DEFAULT_TTL` (int в диапазоне `60..604800`).

3. **`mynet/validation.py`**:
   - Реализовать `normalize_domain_entry(entry: str) -> str`:
     - обрезает пробелы, отбрасывает inline-комментарий `#`;
     - нормализует популярные форматы: убирает префиксы `domain:`, `full:` (регистронезависимо), ведущие `*.` и `.`, завершающую точку `.`, приводит к нижнему регистру;
     - отклоняет (`ValueError`): пустые строки, `regexp:`/`keyword:`/`include:`, строки с `:`, `/`, пробелами, IP-адреса (IPv4/IPv6), имена без точки (одиночный label), длину > 253, невалидные DNS-метки (`[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`), чисто числовой TLD.
   - Реализовать `parse_domain_entries(lines: Iterable[str], *, strict_syntax: bool = True) -> list[str]`:
     - по аналогии с `parse_ipset_entries`: пропускает пустые и `#`-строки, сохраняет порядок, дедуплицирует; при `strict_syntax=True` бросает `BadRequestError(..., code="INVALID_DOMAIN_ENTRY")`, при `strict_syntax=False` пропускает невалидные строки.
   - Реализовать `validate_domain_group_id(dg_id: Any) -> str` (`[a-z0-9_]{1,20}`, `code="INVALID_DOMAIN_GROUP_ID"`).
   - Реализовать `validate_domain_group_payload(payload: Mapping[str, Any]) -> dict[str, Any]`:
     - валидирует `id` (если задан), `name` (непустая строка), `urls` (список http/https URL, дедупликация), `manual_domains` (`parse_domain_entries(..., strict_syntax=True)`);
     - требует, чтобы был задан хотя бы один источник (`urls` или `manual_domains`).
   - Реализовать `check_domain_group_not_in_use(dg_id: str, ipsets: Sequence[Mapping[str, Any]]) -> None`:
     - если `dg_id` упоминается в `domain_group_ids` любого `ipset`, бросает `ConflictError(..., code="ENTITY_IN_USE", details={"used_by": [...]})`.
   - Реализовать `validate_dns_payload(payload: Mapping[str, Any]) -> dict[str, Any]`:
     - `enabled: bool` (по умолчанию `False`),
     - `upstream_servers: list[str]` — непустой список валидных IPv4 (дедупликация),
     - `listen_port: int` (`1024..65535`, дефолт `5353`),
     - `block_doh_canaries: bool` (дефолт `True`).
   - Расширить `validate_ipset_payload(payload: Mapping[str, Any], *, domain_groups: Sequence[Mapping[str, Any]] | None = None) -> dict[str, Any]`:
     - `mode = payload.get("mode", "static")` (если отсутствует или `None` — `"static"` для обратной совместимости);
     - если `mode == "static"`:
       - как раньше требуются `urls` или `manual_entries`;
       - если переданы непустые `domain_group_ids` — `BadRequestError`;
       - возвращает нормализованный словарь с `mode: "static"`, `urls`, `manual_entries`, `domain_group_ids: []`, `dynamic_ttl: DEFAULT_DYNAMIC_IPSET_TTL`.
     - если `mode == "dynamic"`:
       - если переданы непустые `urls` или `manual_entries` — `BadRequestError`;
       - `domain_group_ids`: непустой список уникальных строковых ID; если передан `domain_groups` — проверить, что каждый ID существует, иначе `BadRequestError(..., code="UNKNOWN_DOMAIN_GROUP")`;
       - `dynamic_ttl`: целое число `60..604800` (дефолт `86400`);
       - возвращает нормализованный словарь с `mode: "dynamic"`, `urls: []`, `manual_entries: []`, `domain_group_ids`, `dynamic_ttl`.
   - Экспортировать новые функции в `__all__`.

4. **`mynet/store.py`**:
   - В `_make_default_settings()` добавить:
     - `"dns": {"enabled": False, "upstream_servers": ["1.1.1.1", "8.8.8.8"], "listen_port": 5353, "block_doh_canaries": True}`
     - `"domain_groups": []`
   - При чтении/нормализации `settings.json` обеспечить полную **обратную совместимость**:
     - если в существующем файле отсутствуют `dns` или `domain_groups` — подставить дефолты;
     - если в существующем `ipsets[i]` отсутствует `mode` — нормализовать как `mode: "static"`, `domain_group_ids: []`, `dynamic_ttl: 86400`.
   - Добавить методы в `SettingsStore`:
     - `get_dns() -> dict[str, Any]`
     - `update_dns(payload: Mapping[str, Any]) -> dict[str, Any]`
     - `list_domain_groups() -> list[dict[str, Any]]`
     - `get_domain_group(group_id: str) -> dict[str, Any]`
     - `create_domain_group(payload: Mapping[str, Any]) -> dict[str, Any]` (генерация ID `dg_<8 hex>` если не передан)
     - `update_domain_group(group_id: str, payload: Mapping[str, Any]) -> dict[str, Any]`
     - `delete_domain_group(group_id: str) -> dict[str, Any]` (с проверкой `check_domain_group_not_in_use`)
   - В `create_ipset` и `update_ipset` передавать `domain_groups=data["domain_groups"]` в `validate_ipset_payload`.

5. **Unit-тесты**:
   - Дополнить `tests/test_env.py`, `tests/test_validation.py`, `tests/test_store.py` тестами всех новых функций, граничных случаев и обратной совместимости со старым форматом `settings.json`.

## Критерии готовности и проверка (Verification)
- [x] Все новые константы и env-параметры добавлены и протестированы.
- [x] Нормализация доменов (`*.`, `.`, `domain:`, `full:`, `#`, пустые строки, отбрасывание IP/URL/`regexp:`) работает корректно.
- [x] `validate_ipset_payload` и `SettingsStore` поддерживают `mode: "static"` и `"dynamic"`, `domain_groups`, `dns`, и полностью обратно совместимы со старым `settings.json`.
- [x] `delete_domain_group` возвращает `ConflictError` (`409`), если группа используется в динамическом `ipset`.
- Команда проверки: `python -m unittest tests.test_env tests.test_validation tests.test_store -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/constants.py`
  - `mynet/env.py`
  - `mynet/validation.py`
  - `mynet/store.py`
  - `tests/test_env.py`
  - `tests/test_validation.py`
  - `tests/test_store.py`
- **Что сделано**:
  - В `mynet/constants.py` добавлены константы для `ipsets.mode`, `dynamic_ttl`, `domain_groups`, `dns`, `dnsmasq` и `DOH_CANARY_DOMAINS`.
  - В `mynet/env.py` добавлены `dns_upstream_servers`, `dns_listen_port`, `dns_dynamic_default_ttl` в `EnvConfig`, `to_env_dict()` и парсинг/валидация в `load_env_config()` (включая дедупликацию IPv4-списка и режимы `strict=True/False`).
  - В `mynet/validation.py` реализованы `normalize_domain_entry`, `parse_domain_entries`, `validate_domain_group_id`, `validate_domain_group_payload`, `check_domain_group_not_in_use`, `validate_dns_payload`, а также расширена `validate_ipset_payload` для поддержки `mode: "static" | "dynamic"`, `domain_group_ids`, `dynamic_ttl` (с сохранением обратной совместимости сигнатуры) и обновлен `__all__`.
  - В `mynet/store.py` добавлены секции `dns` и `domain_groups` в `_make_default_settings()` и обратная совместимость при загрузке старых `settings.json` в `_load_from_disk()`, реализованы `get_dns`, `update_dns`, CRUD для `domain_groups` (с автогенерацией `dg_<8 hex>` и проверкой `check_domain_group_not_in_use`), обновлены `create_ipset` / `update_ipset` с поддержкой `mode`, `domain_group_ids`, `dynamic_ttl`.
  - Дополнены unit-тесты в `tests/test_env.py`, `tests/test_validation.py`, `tests/test_store.py`.
- **Результат проверки**:
  - `python -m unittest tests.test_env tests.test_validation tests.test_store -v` — 60/60 тестов прошли успешно (`OK`, 1.398s).
- **Проблемы / блокеры** *(если есть)*:
  - нет
