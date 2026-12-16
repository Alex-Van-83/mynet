# Задача 8_3_1: `DomainGroupManager`, `DnsManager` (`dnsmasq`) и `ensure_dnsmasq_installed`

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_3`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `8_1_1`

## Контекст и цель
Реализовать два новых независимых бэкенд-модуля по спецификации `v1.1 / ADR-001`:
1. `mynet/domain_groups.py` (`DomainGroupManager`) — скачивание URL-списков доменов с защитными лимитами, нормализация, локальное кэширование в `data/domain_groups/` и runtime-статусы в `data/domain_groups/status.json`.
2. `mynet/dns_manager.py` (`DnsManager`) — генерация изолированного конфига `/tmp/mynet-dnsmasq.conf` (`ipset=/.../mynet_<id>`, `upstream_servers`, блокировка DoH-canary), запуск/перезапуск/остановка `dnsmasq` внутри контейнера Amnezia и чтение его runtime-статуса.
3. Добавить `ensure_dnsmasq_installed(container_name)` в `mynet/docker_amnezia.py`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/docker_amnezia.py` — добавить метод `ensure_dnsmasq_installed(container_name)`.
- `mynet/domain_groups.py` — создать новый модуль (`DomainGroupManager`, `DomainGroupRuntimeStatus`).
- `mynet/dns_manager.py` — создать новый модуль (`DnsManager`, `DnsRuntimeStatus`, `render_dnsmasq_config`).
- `tests/test_docker_amnezia.py` — добавить unit-тесты для `ensure_dnsmasq_installed`.
- `tests/test_domain_groups.py` — создать unit-тесты для `DomainGroupManager`.
- `tests/test_dns_manager.py` — создать unit-тесты для `DnsManager` и `render_dnsmasq_config`.

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 2, 4.5, 5 п.9, 12 `ADR-001`).
- `mynet/constants.py`, `mynet/env.py`, `mynet/validation.py` — новые константы и `parse_domain_entries`.
- `mynet/ipset_manager.py` — образец стиля кэширования, `default_url_fetcher`, `_atomic_write_text`, runtime-статусов `status.json`.

## Что нужно сделать (ТЗ)
1. **`mynet/docker_amnezia.py`**:
   - По образцу `ensure_ipset_installed(self, container_name: str)` реализовать `ensure_dnsmasq_installed(self, container_name: str) -> bool`:
     - проверяет `which dnsmasq` (или `command -v dnsmasq`);
     - если отсутствует, выполняет `apk add --no-cache dnsmasq` (при ошибке бросает `MyNetError(..., code="DNSMASQ_INSTALL_FAILED", http_status=500)`);
     - возвращает `True` если установлен заново, `False` если уже был.

2. **`mynet/domain_groups.py`**:
   - `@dataclass(frozen=True, slots=True) class DomainGroupRuntimeStatus`:
     - поля: `group_id: str`, `last_update_at: str | None = None`, `domain_count: int = 0`, `last_error: str | None = None`, метод `to_dict()`.
   - `class DomainGroupManager`:
     - конструктор: `(*, groups_dir: str | Path = DEFAULT_DOMAIN_GROUPS_DIR, status_path: str | Path | None = None, env: EnvConfig | None = None, fetcher: UrlFetcher = default_url_fetcher, lock: threading.RLock | None = None)`.
     - файлы кэша: `<groups_dir>/<id>.domains` (объединённый дедуплицированный список), `<groups_dir>/<id>.urls.cache` (кэш URL), `status.json`.
     - `sync_group(group_cfg: Mapping[str, Any], *, fetch_urls: bool = True) -> DomainGroupRuntimeStatus`:
       - скачивание URL выполняется вне `self._lock` через `self._fetcher(url, timeout, max_bytes)` с `parse_domain_entries(..., strict_syntax=False)`;
       - при ошибке загрузки URL сохраняется предыдущий `.urls.cache` и записывается `last_error`;
       - объединяет `url_domains` + `manual_domains` через `parse_domain_entries(..., strict_syntax=False)`, атомарно пишет `.domains` и обновляет `status.json`.
     - `ensure_all_groups(groups_cfg: Sequence[Mapping[str, Any]], *, fetch_missing: bool = True) -> dict[str, DomainGroupRuntimeStatus]`.
     - `get_domains(group_id: str, group_cfg: Mapping[str, Any] | None = None) -> list[str]` — читает `<id>.domains` (если нет файла, но передан `group_cfg`, парсит `manual_domains`).
     - `get_all_domains_map(groups_cfg: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]`.
     - `get_status(group_id)`, `get_all_statuses()`, `enrich_groups_with_status(groups_cfg)`, `remove_group_files(group_id)`.

3. **`mynet/dns_manager.py`**:
   - `@dataclass(frozen=True, slots=True) class DnsRuntimeStatus`:
     - поля: `enabled: bool`, `running: bool`, `pid: int | None = None`, `listen_port: int = DEFAULT_DNS_LISTEN_PORT`, `bound_domains_count: int = 0`, `dynamic_ipsets_count: int = 0`, `last_error: str | None = None`, метод `to_dict()`.
   - Чистая функция `render_dnsmasq_config(dns_cfg: Mapping[str, Any], *, listen_ips: Sequence[str], ipsets: Sequence[Mapping[str, Any]], domains_by_group: Mapping[str, Sequence[str]]) -> tuple[str, int, int]`:
     - возвращает `(config_text, bound_domains_count, dynamic_ipsets_count)`;
     - директивы:
       - `port=<listen_port>`
       - `listen-address=<ip>` для каждого уникального валидного IPv4 из `listen_ips` (всегда включая `127.0.0.1` и `amnezia.gateway_ip`)
       - `bind-interfaces`
       - `no-resolv`
       - `no-hosts`
       - `cache-size=4096`
       - `server=<upstream>` для каждого IP из `dns_cfg["upstream_servers"]`
       - если `dns_cfg.get("block_doh_canaries", True)` — для каждого домена в `DOH_CANARY_DOMAINS`: `address=/<canary>/`
       - собрать отображение `domain -> sorted list of kernel set names (mynet_<id>)` по всем `ipsets` с `mode == "dynamic"`;
       - сгруппировать домены с одинаковым кортежем целевых наборов, разбить на чанки до 20 доменов в строке и вывести:
         `ipset=/d1/d2/.../mynet_set_a,mynet_set_b` (ВАЖНО: в синтаксисе `dnsmasq` формат `ipset=/domain1/domain2/set1,set2` — несколько имён наборов разделяются запятой `,` после последнего `/`, НЕ слэшем!).
   - `class DnsManager`:
     - конструктор: `(docker: AmneziaDockerClient, *, conf_path: str = DNSMASQ_CONF_PATH, pid_path: str = DNSMASQ_PID_PATH)`.
     - `apply_dns(container_name: str, settings: Mapping[str, Any], domains_by_group: Mapping[str, Sequence[str]]) -> DnsRuntimeStatus`:
       - если `not dns_cfg.get("enabled", False)`: вызывает `stop_dns(container_name)` и возвращает `DnsRuntimeStatus(enabled=False, running=False, ...)`.
       - если `enabled`:
         - `self._docker.ensure_dnsmasq_installed(container_name)`;
         - формирует конфиг `render_dnsmasq_config(...)`;
         - записывает конфиг в `conf_path` внутри контейнера (через `exec_in_container(..., ["sh", "-c", "cat > " + shlex.quote(conf_path)], stdin=config_text)`);
         - останавливает предыдущий процесс (если запущен по `pid_path`) и запускает `dnsmasq --conf-file=<conf_path> --pid-file=<pid_path> --user=root` (или без `--user`, если `nobody` доступен — лучше `--user=root`, т.к. для netlink `ipset` в контейнере нужны `CAP_NET_ADMIN`!);
         - проверяет наличие живого PID и возвращает `DnsRuntimeStatus`.
     - `stop_dns(container_name: str) -> None`:
       - аккуратно останавливает процесс по `pid_path` (если жив), удаляет `pid_path` и `conf_path` (`check=False`).
     - `get_status(container_name: str, settings: Mapping[str, Any], domains_by_group: Mapping[str, Sequence[str]]) -> DnsRuntimeStatus`:
       - читает PID из `pid_path` и проверяет `kill -0 <pid>` внутри контейнера, подсчитывает `bound_domains_count` и `dynamic_ipsets_count`.

4. **Unit-тесты**:
   - Покрыть все сценарии (включая синтаксис `ipset=/d1/d2/set1,set2`, чанкование > 20 доменов, `block_doh_canaries`, `enabled: false`, отказоустойчивость URL-загрузки доменных групп, `ensure_dnsmasq_installed`).

## Критерии готовности и проверка (Verification)
- [x] `ensure_dnsmasq_installed` работает аналогично `ensure_ipset_installed` и покрыт тестами.
- [x] `DomainGroupManager` кэширует `.domains`/`.urls.cache`, сохраняет `status.json`, устойчив к падению URL.
- [x] `render_dnsmasq_config` использует корректный синтаксис `ipset=/d1/d2/set1,set2`, добавляет `address=/<canary>/`, `no-resolv`, `listen-address`.
- [x] `DnsManager.apply_dns` запускает `dnsmasq` с `--user=root` (для `CAP_NET_ADMIN` / netlink `ipset`) при `enabled: true` и останавливает + чистит файлы при `enabled: false`.
- Команда проверки: `python -m unittest tests.test_docker_amnezia tests.test_domain_groups tests.test_dns_manager -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/docker_amnezia.py`
  - `mynet/domain_groups.py`
  - `mynet/dns_manager.py`
  - `tests/test_docker_amnezia.py`
  - `tests/test_domain_groups.py`
  - `tests/test_dns_manager.py`
- **Что сделано**:
  - Добавлен метод `AmneziaDockerClient.ensure_dnsmasq_installed(container_name)` с проверкой `command -v dnsmasq` и установкой через `apk add --no-cache dnsmasq` (при ошибке бросается `MyNetError` с `code="DNSMASQ_INSTALL_FAILED"`, `http_status=500`).
  - Реализован модуль `mynet/domain_groups.py` (`DomainGroupRuntimeStatus`, `DomainGroupManager`) с загрузкой URL вне блокировки, нормализацией через `parse_domain_entries`, атомарным кэшированием `.domains` / `.urls.cache` и `status.json`, сохранением кэша при сбоях сети, методами `sync_group`, `ensure_all_groups`, `get_domains`, `get_all_domains_map`, `get_status`, `get_all_statuses`, `enrich_groups_with_status`, `remove_group_files`.
  - Реализован модуль `mynet/dns_manager.py` (`DnsRuntimeStatus`, `render_dnsmasq_config`, `DnsManager`) с генерацией `/tmp/mynet-dnsmasq.conf` (включая `listen-address`, `bind-interfaces`, `no-resolv`, `no-hosts`, `cache-size=4096`, `server=`, DoH-canary `address=/<canary>/` и `ipset=/d1/d2/.../mynet_a,mynet_b` с чанкованием до 20 доменов), запуском `dnsmasq --user=root`, остановкой и очисткой при `enabled: false`, а также проверкой живого PID.
  - Написаны unit-тесты в `tests/test_docker_amnezia.py`, `tests/test_domain_groups.py`, `tests/test_dns_manager.py`.
- **Результат проверки**:
  - `python -m unittest tests.test_docker_amnezia tests.test_domain_groups tests.test_dns_manager -v` — `Ran 39 tests in 0.180s`, `OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
