# Задача 8_4_1: Поддержка `mode: "dynamic"` в `IPSetManager` и `REDIRECT :53` в `net_rules`

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_4`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `8_1_1`

## Контекст и цель
Реализовать ядерную часть динамических `ipset` и прозрачного DNS-перехвата по `v1.1 / ADR-001`:
1. В `mynet/ipset_manager.py` — не трогать существующий механизм `ipset swap` для `mode: "static"`, а для `mode: "dynamic"` создавать набор с `timeout <dynamic_ttl>` (`create ... -exist`, без `swap`), уметь считывать живое количество записей в ядре (`ipset list -t`) и очищать динамический набор (`ipset flush`).
2. В `mynet/net_rules.py` — при `settings["dns"]["enabled"] is True` добавлять правила прозрачного `REDIRECT` UDP/TCP `:53` на `dns.listen_port` в цепочку `MYNET_NAT_PREROUTING` строго на входящем локальном VPN-интерфейсе (`-i <amnezia.interface>`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/ipset_manager.py` — поддержка `mode: "dynamic"`, `flush_ipset`, `read_kernel_entry_counts`, `enrich_ipsets_with_status(..., live_counts=...)`.
- `mynet/net_rules.py` — добавление правил `REDIRECT :53 -> <listen_port>` в `MYNET_NAT_PREROUTING` при `dns.enabled == True`.
- `tests/test_ipset_manager.py` — unit-тесты для динамических `ipset`, `flush_ipset`, `read_kernel_entry_counts` (сохраняя все существующие тесты для `static`).
- `tests/test_net_rules.py` — unit-тесты для `REDIRECT :53` при `dns.enabled == True` и отсутствия этих правил при `dns.enabled == False`.

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 4.3, 4.5, 5 п.9, 12 `ADR-001`).
- `mynet/constants.py`, `mynet/validation.py`.

## Что нужно сделать (ТЗ)
1. **`mynet/ipset_manager.py`**:
   - В `sync_ipset(container_name, ipset_cfg, *, fetch_urls=True, ensure_binary=True)`:
     - определить `mode = str(ipset_cfg.get("mode") or DEFAULT_IPSET_MODE).strip().lower()`.
     - **Если `mode == "static"`**: поведение остаётся **строго без изменений** (как было раньше: URL + manual + `.zone` + `ipset swap`, без `timeout`).
     - **Если `mode == "dynamic"`**:
       - НЕ скачивать URL и НЕ выполнять `ipset swap` (чтобы не терять накопленные динамические IP!).
       - Если `ensure_binary`: вызвать `self._docker.ensure_ipset_installed(container_name)`.
       - Взять `dynamic_ttl = int(ipset_cfg.get("dynamic_ttl") or DEFAULT_DYNAMIC_IPSET_TTL)`.
       - Выполнить `ipset create mynet_<id> hash:net family inet maxelem <IPSET_MIN_MAXELEM> timeout <dynamic_ttl> -exist` (`check=True`).
       - Примечание: если ранее существовал одноимённый набор без `timeout` (например, пользователь сменил режим `static` → `dynamic` через `PUT`), `ipset create ... timeout ... -exist` может вернуть ошибку несовпадения параметров; в этом случае перехватить ошибку, если набор не используется (`References: 0`) — пересоздать, или пробросить понятную ошибку (если используется в `iptables`, но при `PUT` сначала меняется тип). Лучше: если `create ... -exist` упал с ошибкой про `timeout` / `different`, проверить и аккуратно обработать или задокументировать. (В базовом сценарии для нового `dynamic` набора `create ... timeout <ttl> -exist` проходит чисто и идемпотентно!)
       - Прочитать текущее число записей в ядре (`_read_single_kernel_count` через `ipset list mynet_<id> -t` → `Number of entries: N`, fallback `0`).
       - Обновить `IPSetRuntimeStatus(ipset_id=ipset_id, last_update_at=now_iso, entry_count=live_count, last_error=None, maxelem=IPSET_MIN_MAXELEM)` и сохранить в `status.json`.
   - Добавить чистую функцию `parse_ipset_list_headers(raw_output: str) -> dict[str, int]`:
     - парсит вывод `ipset list -t` (`Name: mynet_xxx` + `Number of entries: N`) и возвращает словарь `{ipset_id: entry_count}` для всех наборов с префиксом `IPSET_PREFIX` (`mynet_`, исключая `mynet_tmp_`).
   - Добавить метод `read_kernel_entry_counts(container_name: str) -> dict[str, int]`:
     - запускает `ipset list -t` (`check=False`) и возвращает результат `parse_ipset_list_headers`.
   - Добавить метод `flush_ipset(container_name: str, ipset_id: str) -> IPSetRuntimeStatus`:
     - валидирует `ipset_id`, выполняет `ipset flush mynet_<id>` (`check=True`), обновляет runtime-статус (`entry_count=0`, `last_update_at=now_iso`, `last_error=None`) и возвращает его.
   - В `ensure_all_ipsets(...)`: для `mode == "dynamic"` передавать `fetch_urls=False`.
   - В `enrich_ipsets_with_status(ipsets, *, live_counts: Mapping[str, int] | None = None)`:
     - для `mode == "dynamic"`, если `live_counts` передан и содержит `ipset_id`, подставлять `entry_count = live_counts[ipset_id]`.

2. **`mynet/net_rules.py`**:
   - В `build_network_plan(settings, ...)`:
     - проверить `dns_cfg = settings.get("dns")`; если `isinstance(dns_cfg, Mapping) and dns_cfg.get("enabled") is True`:
       - взять `listen_port = int(dns_cfg.get("listen_port") or DEFAULT_DNS_LISTEN_PORT)`.
       - добавить в `nat_rules` (цепочка `IPTABLES_NAT_PREROUTING_CHAIN`, т.е. `MYNET_NAT_PREROUTING`) два правила:
         - `["-A", IPTABLES_NAT_PREROUTING_CHAIN, "-i", amz_iface, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(listen_port)]`
         - `["-A", IPTABLES_NAT_PREROUTING_CHAIN, "-i", amz_iface, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(listen_port)]`
     - если `dns.enabled` отсутствует или `False` — эти правила не добавляются.

3. **Unit-тесты**:
   - Проверить все новые и существующие сценарии в `tests/test_ipset_manager.py` и `tests/test_net_rules.py`.

## Критерии готовности и проверка (Verification)
- [x] Статические `ipset` (`mode: "static"`) продолжают работать строго через `ipset swap`, все старые тесты проходят без изменений.
- [x] Динамические `ipset` (`mode: "dynamic"`) создаются с `timeout <dynamic_ttl> -exist` без `swap`, не теряя накопленные IP.
- [x] `flush_ipset` и `read_kernel_entry_counts` / `parse_ipset_list_headers` работают и протестированы.
- [x] `build_network_plan` добавляет `REDIRECT :53` (UDP и TCP) с `-i <amz_iface>` только при `dns.enabled: true`.
- Команда проверки: `python -m unittest tests.test_ipset_manager tests.test_net_rules -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/ipset_manager.py`
  - `mynet/net_rules.py`
  - `tests/test_ipset_manager.py`
  - `tests/test_net_rules.py`
- **Что сделано**:
  - В `mynet/ipset_manager.py` добавлена функция `parse_ipset_list_headers` (парсинг `ipset list -t` с фильтрацией `mynet_*` и исключением `mynet_tmp_*`), методы `read_kernel_entry_counts`, `_read_single_kernel_count` и `flush_ipset`.
  - В `IPSetManager.sync_ipset` реализована ветка `mode == "dynamic"`: создаёт набор с `timeout <dynamic_ttl> -exist` без скачивания URL и без `ipset swap` (с обработкой несовпадения параметров существующего набора через `destroy` + повторный `create`), читает живое число записей из ядра и обновляет `status.json`. Поведение `mode == "static"` не затронуто.
  - В `IPSetManager.ensure_all_ipsets` для `mode == "dynamic"` передаётся `fetch_urls=False`.
  - В `IPSetManager.enrich_ipsets_with_status` добавлен опциональный keyword-аргумент `live_counts`, подставляющий живое число записей для `mode == "dynamic"`.
  - В `mynet/net_rules.py` (`build_network_plan`) добавлены правила `REDIRECT` UDP/TCP `:53 -> dns.listen_port` в цепочку `MYNET_NAT_PREROUTING` строго с `-i <amz_iface>` при `settings["dns"]["enabled"] is True`.
  - Добавлены unit-тесты в `tests/test_ipset_manager.py` и `tests/test_net_rules.py`.
- **Результат проверки**:
  - `python -m unittest tests.test_ipset_manager tests.test_net_rules -v`: `Ran 50 tests in 0.372s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - нет
