# Задача 2_4_1: Сетевой планировщик и исполнитель (`net_rules`): `CONNMARK`, `ip route`/`ip rule`, `iptables -w 5`, Round-Robin, Kill-Switch и `MYNET_STATS`

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_4`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `2_1_1`

## Контекст и цель
Реализовать модуль `mynet/net_rules.py` (строго Python 3.12 stdlib), отвечающий за:
1. **Чистое детерминированное планирование (`build_network_plan`)** полного комплекта сетевых правил (`ip route`, `ip rule`, `iptables` в таблицах `mangle`, `filter`, `nat`) по снимку `configs/settings.json`, статусам туннелей (`ONLINE`/`OFFLINE`/`DISABLED`) и адресу sidecar-контейнера Web-UI.
2. **Парсинг и снятие среза счётчиков `MYNET_STATS`** (`iptables -w 5 -t mangle -L MYNET_STATS -vnx`) с восстановлением принадлежности `route.id` / `direct` / `local` по детерминированным старшим битам `CONNMARK`.
3. **Идемпотентное применение и безопасную очистку (`NetRulesExecutor`)** только объектов MyNet (`MYNET_*`, правила `ip rule` MyNet, таблицы `100..199`) без малейшего вмешательства в штатные правила Amnezia.

Все сетевые инварианты из разделов 4, 5 и 7.3 `docs/specification.md` обязательны к строгому соблюдению.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/net_rules.py` — планировщик, парсеры `ip rule` / `MYNET_STATS` и исполнитель `NetRulesExecutor`.
- `tests/test_net_rules.py` — полный набор unit-тестов на все сетевые инварианты и сценарии.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 2, 4.1–4.4, 5 (все 8 пунктов!), 6, 7.3.
- `mynet/constants.py` — `CONNMARK_LOW_MASK`, `CONNMARK_HIGH_MASK`, `TUNNEL_MARK_BASE`, `DROP_MARK`, `DIR_LOCAL_MARK`, `DIR_DIRECT_MARK`, `DIR_ROUTE_MIN_INDEX`, `DIR_ROUTE_MAX_INDEX`, `ROUTE_TABLE_MIN`, `ROUTE_TABLE_MAX`, `BLACKHOLE_ROUTE_TABLE`, `IP_RULE_BASE_PRIORITY`, `IP_RULE_FWMARK_OFFSET`, `IP_RULE_OIF_OFFSET`, `IP_RULE_BLOCK_SIZE`, `IP_RULE_MAX_PRIORITY`, `IPTABLES_*`, `IPSET_PREFIX`, `INTERFACE_PREFIX`, `MAX_INTERFACES`.
- `mynet/docker_amnezia.py` — `AmneziaDockerClient`.

## Что нужно сделать (ТЗ)

1. **Битовая схема и вспомогательные чистые функции**:
   - `parse_mynet_iface_index(linux_iface: str) -> int`: проверяет `^mynet(0|[1-9][0-9]*)$` и `0 <= idx < MAX_INTERFACES` (не импортируя `mynet.tunnels`, чтобы ветки `2_3_1` и `2_4_1` были полностью независимы).
   - `tunnel_fwmark(index: int) -> int`: возвращает `TUNNEL_MARK_BASE + index` (проверяет `0 <= index < MAX_INTERFACES`).
   - `tunnel_route_table(index: int) -> int`: возвращает `ROUTE_TABLE_MIN + index` (`100..198`).
   - `allocate_direction_marks(routes: Sequence[Mapping[str, Any]], existing_map: Mapping[str, int] | None = None) -> dict[str, int]`:
     - всегда включает `"local": DIR_LOCAL_MARK` (`0x00010000`) и `"direct": DIR_DIRECT_MARK` (`0x00020000`);
     - для каждого `route` (по `route["id"]`):
       - если `route_id` уже есть в `existing_map` и его значение валидно (кратное `0x10000`, индекс в `DIR_ROUTE_MIN_INDEX..DIR_ROUTE_MAX_INDEX`, не занято другим ID) — сохраняет прежнюю метку;
       - иначе вычисляет детерминированный стартовый индекс из `SHA-256(route_id)` в диапазоне `DIR_ROUTE_MIN_INDEX..DIR_ROUTE_MAX_INDEX` (`0x0003..0xFFFF`) с линейным пробированием при редких коллизиях и сдвигом `<< 16`;
     - возвращает полную карту `{direction_id: mark_int}`.
   - `@dataclass(frozen=True, slots=True) class IpRuleEntry`:
     - `priority: int`
     - `raw_line: str`
     - `is_mynet: bool`
   - `parse_ip_rule_list(raw_output: str, *, managed_base_priority: int | None = None, amnezia_subnet: str | None = None) -> list[IpRuleEntry]`:
     - парсит вывод `ip -4 rule show` (`<prio>:\t<rest>`);
     - правило считается принадлежащим MyNet (`is_mynet=True`), если выполняется хотя бы одно:
       1. упоминается `lookup 100..199` (или `table 100..199`);
       2. упоминается `oif mynet<N>`;
       3. упоминается `fwmark 0x01../0x0000ffff` или `fwmark 0x1../0xffff` (младшая метка MyNet);
       4. если задан `managed_base_priority` и `priority == managed_base_priority` с `lookup main` (служебное правило клиентской подсети `to <amnezia.subnet> lookup main`);
       5. если задан `amnezia_subnet` и `priority` лежит в `[IP_RULE_BASE_PRIORITY, IP_RULE_BASE_PRIORITY + IP_RULE_BLOCK_SIZE - 1]` (или на `managed_base_priority`) и строка содержит `to <amnezia_subnet>` + `lookup main`.
   - `select_ip_rule_base_priority(existing_rules: Sequence[IpRuleEntry], *, preferred_base: int = IP_RULE_BASE_PRIORITY) -> int`:
     - собирает множество приоритетов `occupied = {r.priority for r in existing_rules if not r.is_mynet}`;
     - ищет базовый приоритет `B` (начиная с `preferred_base`, далее сканируя с шагом `IP_RULE_BLOCK_SIZE` вверх до `IP_RULE_MAX_PRIORITY - IP_RULE_BLOCK_SIZE + 1`, затем от `1000` вверх), при котором диапазон `[B, B + IP_RULE_BLOCK_SIZE - 1]` не пересекается с `occupied` и строго `1 <= B` и `B + IP_RULE_BLOCK_SIZE - 1 <= IP_RULE_MAX_PRIORITY` (`32765`);
     - при невозможности найти свободный блок выбрасывает `MyNetError(..., code="IP_RULE_PRIORITY_EXHAUSTED")`.
   - `@dataclass(frozen=True, slots=True) class TrafficCounter`:
     - `packets: int`
     - `bytes: int`
   - `parse_mynet_stats_output(raw_output: str, direction_marks: Mapping[str, int]) -> dict[str, TrafficCounter]`:
     - парсит вывод `iptables -w 5 -t mangle -L MYNET_STATS -vnx`;
     - пропускает заголовки (`Chain MYNET_STATS`, `pkts bytes ...`);
     - для каждой строки правила извлекает первые два целых числа (`pkts`, `bytes`) и значение `connmark match 0x<hex>/0xffff0000` (поддерживая как с ведущими нулями `0x00010000/0xffff0000`, так и без них `0x10000/0xffff0000`, как выводит `iptables`);
     - сопоставляет с обратным словарём `{mark_int: direction_id}` из `direction_marks` (если марка не найдена — ключ `f"mark_0x{mark_int:08x}"`), суммируя счётчики при совпадении ключа.

2. **Чистый планировщик `NetworkPlan` и `build_network_plan`**:
   - `@dataclass(frozen=True, slots=True) class NetworkPlan`:
     - `base_priority: int`
     - `direction_marks: dict[str, int]`
     - `route_tables: dict[int, list[list[str]]]` (table_id -> список аргументов для `ip route ...`, напр. `["replace", "default", "dev", "mynet0", "table", "100"]`)
     - `ip_rules: list[list[str]]` (список аргументов для `ip -4 rule add ...`, строго в порядке возрастания приоритета!)
     - `iptables_mangle: list[list[str]]` (команды без префикса `iptables -w 5 -t mangle`)
     - `iptables_filter: list[list[str]]` (команды без префикса `iptables -w 5 -t filter`)
     - `iptables_nat: list[list[str]]` (команды без префикса `iptables -w 5 -t nat`)
     - `custom_chains: dict[str, list[str]]` (`{"mangle": [...], "filter": [...], "nat": [...]}`)
     - `warnings: tuple[str, ...]`
   - Функция:
     ```python
     def build_network_plan(
         settings: Mapping[str, Any],
         *,
         tunnel_online_map: Mapping[str, bool] | None = None,
         active_linux_ifaces: Collection[str] | None = None,
         mynet_docker_ip: str | None = None,
         webui_port: int = 8080,
         existing_ip_rules: Sequence[IpRuleEntry] = (),
         existing_direction_marks: Mapping[str, int] | None = None,
     ) -> NetworkPlan:
     ```
     **Обязательные правила генерации (проверить каждое!):**
     - **Параметры Amnezia**: из `settings["amnezia"]` берутся `interface` (фоллбэк `awg0`), `subnet` (фоллбэк `10.8.1.0/24`), `gateway_ip` (фоллбэк `10.8.1.1`), `dns_ip` (фоллбэк `gateway_ip`).
     - **Определение статуса каждого интерфейса `iface` из `settings["interfaces"]`**:
       - `is_enabled = bool(iface["enabled"])`
       - `is_up = is_enabled and (active_linux_ifaces is None or iface["linux_iface"] in active_linux_ifaces)`
       - `is_online`: если `tunnel_online_map is None` — считается `True` для поднятых (`is_up`); иначе `bool(tunnel_online_map.get(iface["id"], True))` (ключ может проверяться по `iface["id"]`, а при отсутствии — по `iface["linux_iface"]`, дефолт `True` для свежеподнятого туннеля в grace period!).
       - `is_routable = is_up and is_online` (только такие интерфейсы участвуют в балансировке таблиц и получают `lookup <table_N>` в `fwmark`-правиле!).
     - **Таблицы `ip route` (`plan.route_tables`)**:
       - Служебная таблица `BLACKHOLE_ROUTE_TABLE` (`199`): всегда `["replace", "blackhole", "default", "table", "199"]`.
       - Для каждого `is_up` интерфейса `mynetN` (как в `ONLINE`, так и в `OFFLINE`!): `["replace", "default", "dev", linux_iface, "table", str(table_N)]`. (Никогда не заменять на `blackhole default` в `<table_N>`, чтобы `ping -I mynetN` работал в `OFFLINE`!).
       - Для `enabled: false` / не поднятого `mynetN`: таблица `<table_N>` не наполняется (при применении очищается).
     - **Правила `ip rule` (`plan.ip_rules`)** — строго в порядке `subnet -> fwmark -> oif`:
       1. `pref B + 0`: `["add", "pref", str(B), "to", subnet, "lookup", "main"]` (страхующая защита возврата ответов клиентам).
       2. Для каждого сконфигурированного интерфейса `mynetN` (в порядке возрастания `N`, включая `OFFLINE` и `enabled: false`!):
          - `prio = B + IP_RULE_FWMARK_OFFSET + N`
          - `mark_hex = f"0x{tunnel_fwmark(N):04x}/0x{CONNMARK_LOW_MASK:04x}"`
          - если `is_routable`: `["add", "pref", str(prio), "fwmark", mark_hex, "lookup", str(table_N)]`
          - иначе (`OFFLINE` или `enabled: false` или не поднят): `["add", "pref", str(prio), "fwmark", mark_hex, "lookup", str(BLACKHOLE_ROUTE_TABLE)]`
       3. Для каждого `is_up` интерфейса `mynetN` (в порядке возрастания `N`, как в `ONLINE`, так и в `OFFLINE`!):
          - `prio = B + IP_RULE_OIF_OFFSET + N`
          - `["add", "pref", str(prio), "oif", linux_iface, "lookup", str(table_N)]`
     - **Таблица `mangle` (`plan.iptables_mangle`)**:
       - `MYNET_PREROUTING` (вставляется `-I PREROUTING 1 -j MYNET_PREROUTING`):
         1. `["-A", "MYNET_PREROUTING", "-i", amz_iface, "-m", "conntrack", "--ctstate", "NEW", "-j", "MYNET_CLASSIFY"]`
         2. `["-A", "MYNET_PREROUTING", "-i", amz_iface, "-j", "CONNMARK", "--restore-mark", "--nfmask", "0x0000ffff", "--ctmask", "0x0000ffff"]`
            (**СТРОГО `-i <amz_iface>`!** Ответные пакеты из `mynetN` не получают `fwmark`).
       - `MYNET_CLASSIFY` (вызывается только для `-i <amz_iface> -m conntrack --ctstate NEW`):
         1. Безусловные локальные исключения:
            - `-d <subnet>` -> `CONNMARK --set-xmark 0x00010000/0xffffffff`, затем `-m connmark ! --mark 0x0/0xffff0000 -j RETURN` (или сразу `-j MYNET_LOCAL`, которая ставит `0x00010000/0xffffffff`, а в `MYNET_CLASSIFY` после каждого исключения `-m connmark ! --mark 0x0/0xffff0000 -j RETURN`);
            - `-d <gateway_ip>/32` -> `local`;
            - `-d <dns_ip>/32` (если задан и отличается от `gateway_ip`) -> `local`.
         2. Пользовательские маршруты `routes` (только `enabled == True`, отсортированные по `(float(priority), id)`):
            - Разрешение клиентов:
              - если `client_ids == []`: действует на всех клиентов (фильтр по `-s` не добавляется);
              - если `client_ids` не пуст: оставить только клиентов с `present_in_amnezia is True` и непустым `ip`. Если живых клиентов `0` — **пропустить правило полностью** (и добавить предупреждение в `plan.warnings`), не превращая его в правило для «всех»!
            - Цепочка действия маршрута `MYNET_R_<idx>` (где `idx = 0, 1, ...`):
              - выставляет старшие биты `CONNMARK --set-xmark 0x<dir_mark:08x>/0xffff0000`;
              - выставляет младшие биты:
                - `action == "direct"`: `CONNMARK --set-xmark 0x0000/0x0000ffff`;
                - `action == "drop"`: `CONNMARK --set-xmark 0x0200/0x0000ffff`;
                - `action == "table"`: берет список `is_routable` интерфейсов таблицы `table_id` (в порядке `interface_ids`):
                  - если `0` активных `ONLINE` интерфейсов -> `CONNMARK --set-xmark 0x0200/0x0000ffff` (Kill-Switch!) + предупреждение в `plan.warnings`;
                  - если `1` активный интерфейс `mynetN` -> `CONNMARK --set-xmark 0x<mark_N:04x>/0x0000ffff`;
                  - если `M >= 2` активных интерфейсов -> переход в цепочку балансировки таблицы `MYNET_TBL_<t_idx>`, где реализован **точный каскадный Round-Robin**:
                    - для `i = 0 .. M - 2`:
                      - `["-A", tbl_chain, "-m", "statistic", "--mode", "nth", "--every", str(M - i), "--packet", "0", "-j", "CONNMARK", "--set-xmark", f"0x{mark_i:04x}/0x0000ffff"]`
                      - `["-A", tbl_chain, "-m", "connmark", "!", "--mark", "0x0/0x0000ffff", "-j", "RETURN"]`
                    - для последнего `i = M - 1`:
                      - `["-A", tbl_chain, "-j", "CONNMARK", "--set-xmark", f"0x{mark_last:04x}/0x0000ffff"]`
              - В `MYNET_CLASSIFY` для каждого маршрута сопоставление клиентов и `ipset_ids` (логика **ИЛИ** по `ipset_ids`: `-m set --match-set mynet_<sid> dst`; при `len(live_ips) > 1 and len(ipset_ids) > 1` можно использовать промежуточную цепочку `MYNET_RM_<idx>`, чтобы избежать `N*K` размножения правил). Сразу после совпадения маршрута в `MYNET_CLASSIFY` — `-m connmark ! --mark 0x0/0xffff0000 -j RETURN` (первое подходящее правило завершает классификацию!).
         3. Фоллбэк в конце `MYNET_CLASSIFY`:
            - `["-A", "MYNET_CLASSIFY", "-j", "CONNMARK", "--set-xmark", "0x00020000/0xffffffff"]` (`direct` по умолчанию).
       - `MYNET_STATS` (двусторонние счётчики `RX + TX` по старшим битам `CONNMARK`):
         - по одному правилу `-A MYNET_STATS -m connmark --mark 0x<dir_mark:08x>/0xffff0000` для каждого включённого (не пропущенного) маршрута, плюс `direct` (`0x00020000/0xffff0000`) и `local` (`0x00010000/0xffff0000`).
       - `MYNET_MANGLE_FORWARD` (вставляется `-I FORWARD 1 -j MYNET_MANGLE_FORWARD`):
         1. `["-A", "MYNET_MANGLE_FORWARD", "-j", "MYNET_STATS"]`
         2. `["-A", "MYNET_MANGLE_FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]`
       - `MYNET_MANGLE_INPUT` (вставляется `-I INPUT 1 -j MYNET_MANGLE_INPUT`):
         - `["-A", "MYNET_MANGLE_INPUT", "-m", "connmark", "--mark", "0x00010000/0xffff0000", "-j", "MYNET_STATS"]`
       - `MYNET_MANGLE_OUTPUT` (вставляется `-I OUTPUT 1 -j MYNET_MANGLE_OUTPUT`):
         - `["-A", "MYNET_MANGLE_OUTPUT", "-m", "connmark", "--mark", "0x00010000/0xffff0000", "-j", "MYNET_STATS"]`
     - **Таблица `filter` (`plan.iptables_filter`)**:
       - `MYNET_FILTER_FORWARD` (вставляется `-I FORWARD 1 -j MYNET_FILTER_FORWARD`, строго ДО штатных `-A FORWARD -i awg0 -j ACCEPT` Amnezia!):
         1. Если задан `mynet_docker_ip`:
            - `["-A", "MYNET_FILTER_FORWARD", "-i", amz_iface, "-d", f"{mynet_docker_ip}/32", "-p", "tcp", "--dport", str(webui_port), "-j", "ACCEPT"]`
            - `["-A", "MYNET_FILTER_FORWARD", "-s", f"{mynet_docker_ip}/32", "-o", amz_iface, "-p", "tcp", "--sport", str(webui_port), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]`
            - `["-A", "MYNET_FILTER_FORWARD", "!", "-i", amz_iface, "-d", f"{mynet_docker_ip}/32", "-p", "tcp", "--dport", str(webui_port), "-j", "DROP"]` (закрытие доступа к Web-UI с внешних интерфейсов)
         2. Пропуск локальных исключений:
            - `["-A", "MYNET_FILTER_FORWARD", "-m", "connmark", "--mark", "0x00010000/0xffff0000", "-j", "RETURN"]`
         3. Блокировка `action: "drop"` и табличного Kill-Switch:
            - `["-A", "MYNET_FILTER_FORWARD", "-m", "connmark", "--mark", "0x0200/0x0000ffff", "-j", "DROP"]`
         4. Блокировка уже установленных `conntrack`-соединений для каждого не-`is_routable` (`OFFLINE`, `enabled: false`, пропущенного) интерфейса `mynetN`:
            - `["-A", "MYNET_FILTER_FORWARD", "-m", "connmark", "--mark", f"0x{tunnel_fwmark(N):04x}/0x0000ffff", "-j", "DROP"]`
     - **Таблица `nat` (`plan.iptables_nat`)**:
       - `MYNET_NAT_PREROUTING` (вставляется `-I PREROUTING 1 -j MYNET_NAT_PREROUTING`):
         - если задан `mynet_docker_ip`:
           `["-A", "MYNET_NAT_PREROUTING", "-i", amz_iface, "-d", f"{gateway_ip}/32", "-p", "tcp", "--dport", str(webui_port), "-j", "DNAT", "--to-destination", f"{mynet_docker_ip}:{webui_port}"]`
       - `MYNET_NAT_POSTROUTING` (вставляется `-I POSTROUTING 1 -j MYNET_NAT_POSTROUTING`):
         - если задан `mynet_docker_ip`:
           `["-A", "MYNET_NAT_POSTROUTING", "-d", f"{mynet_docker_ip}/32", "-p", "tcp", "--dport", str(webui_port), "-j", "MASQUERADE"]`
         - для каждого `is_up` интерфейса `mynetN`:
           `["-A", "MYNET_NAT_POSTROUTING", "-o", linux_iface, "-j", "MASQUERADE"]`

3. **Исполнитель `NetRulesExecutor`**:
   - Конструктор: `__init__(self, docker: AmneziaDockerClient)`.
   - Все вызовы `iptables` обязаны начинаться с `["iptables", "-w", str(IPTABLES_WAIT_SECONDS), ...]`.
   - `snapshot_stats(self, container_name: str, direction_marks: Mapping[str, int]) -> dict[str, TrafficCounter]`:
     - Выполняет `iptables -w 5 -t mangle -L MYNET_STATS -vnx` (`check=False`). Если цепочка отсутствует (`returncode != 0`), возвращает `{}`.
     - Возвращает `parse_mynet_stats_output(res.stdout, direction_marks)`.
   - `list_ip_rules(self, container_name: str, *, managed_base_priority: int | None = None, amnezia_subnet: str | None = None) -> list[IpRuleEntry]`:
     - Выполняет `ip -4 rule show` (`check=False`) и разбирает через `parse_ip_rule_list`.
   - `cleanup_iptables(self, container_name: str) -> None`:
     - Для каждой таблицы `("mangle", "filter", "nat")`:
       - читает `iptables -w 5 -t <table> -S` (`check=False`);
       - находит все правила во встроенных цепочках (`PREROUTING`, `INPUT`, `FORWARD`, `OUTPUT`, `POSTROUTING`), содержащие переход `-j MYNET_...`, и удаляет их точечно через `-D <builtin> ...` (НЕ очищая встроенные цепочки!);
       - находит все пользовательские цепочки с префиксом `MYNET_` (`-N MYNET_...`), сначала делает `-F <chain>` для всех них, затем `-X <chain>` для всех них (`check=False`).
   - `cleanup_ip_rules_and_routes(self, container_name: str, *, managed_base_priority: int | None = None, amnezia_subnet: str | None = None) -> None`:
     - Получает список `ip -4 rule show`, для каждого правила с `is_mynet=True` удаляет его (`ip -4 rule del pref <priority>`, `check=False`).
     - Находит и очищает таблицы маршрутизации MyNet (`100..199`): либо по списку `ip -4 route show table <t>` / прямым `ip -4 route flush table <t>` для используемых таблиц `100..199` (или проверяет существование через `ip -4 route show table all` и чистит только присутствующие таблицы из диапазона `ROUTE_TABLE_MIN..BLACKHOLE_ROUTE_TABLE`, чтобы не делать 100 лишних `docker exec`!).
   - `apply_plan(...) -> dict[str, TrafficCounter]`:
     ```python
     def apply_plan(
         self,
         container_name: str,
         plan: NetworkPlan,
         *,
         previous_direction_marks: Mapping[str, int] | None = None,
         previous_base_priority: int | None = None,
         amnezia_subnet: str | None = None,
         on_before_iptables_flush: Callable[[dict[str, TrafficCounter]], None] | None = None,
     ) -> dict[str, TrafficCounter]:
     ```
     Порядок действий:
     1. Снять срез `pre_flush_stats = self.snapshot_stats(container_name, previous_direction_marks or plan.direction_marks)`.
     2. Если передан `on_before_iptables_flush` и `pre_flush_stats` не пуст (или всегда вызывать callback со словарём) — вызвать `on_before_iptables_flush(pre_flush_stats)`.
     3. Выполнить `cleanup_iptables(container_name)` и `cleanup_ip_rules_and_routes(...)`.
     4. Применить все `plan.route_tables` (`ip -4 route <args>`, `check=True`).
     5. Применить все `plan.ip_rules` (`ip -4 rule <args>`, `check=True`).
     6. Для каждой таблицы `("mangle", "filter", "nat")` создать все `plan.custom_chains[table]` (`-N <chain>`) и выполнить все правила плана (`iptables -w 5 -t <table> <args>`, включая финальные `-I <BUILTIN> 1 -j MYNET_...`, чтобы переходы вставлялись только после полного наполнения цепочек!).
     7. Вернуть `pre_flush_stats`.

4. **Написать исчерпывающие unit-тесты в `tests/test_net_rules.py`**:
   - Детерминированность `allocate_direction_marks`, сохранение меток при переупорядочивании маршрутов, разрешение коллизий.
   - `select_ip_rule_base_priority`: выбор `10000` при отсутствии конфликтов, автоматический сдвиг блока при занятости приоритета сторонним правилом, строгий порядок `subnet (B+0) < fwmark (B+10+N) < oif (B+200+N) < 32766`.
   - `build_network_plan`:
     - локальные исключения (`subnet`, `gateway_ip`, `dns_ip` вне подсети) всегда идут ДО маршрутов и получают `0x00010000`;
     - `--restore-mark` применяется **строго** с `-i <amnezia.interface>` (и никогда без `-i`);
     - маршруты сортируются по `(priority, id)`, пропускаются при 0 живых клиентов (`present_in_amnezia: false`), `ipset_ids` объединяются по ИЛИ;
     - Round-Robin для `M=1` (прямой mark), `M=2` (`--every 2 --packet 0` + fallback), `M=3` (`--every 3 --packet 0`, `--every 2 --packet 0` + fallback);
     - Kill-Switch при 0 `ONLINE` интерфейсах в таблице (`DROP_MARK` + `filter FORWARD DROP`);
     - `OFFLINE` у включённого туннеля: `default dev mynetN` в `<table_N>` и `oif mynetN lookup <table_N>` **сохраняются**, а `fwmark` переключается на `lookup 199` и добавляется `connmark DROP` в `filter FORWARD`;
     - `enabled: false`: таблица `<table_N>` и `oif mynetN` **отсутствуют**, но `fwmark -> lookup 199` и `connmark DROP` в `filter FORWARD` **сохраняются**;
     - `TCPMSS --clamp-mss-to-pmtu` в `mangle FORWARD`;
     - `MYNET_STATS` подключена в `mangle FORWARD`, а также в `mangle INPUT` и `mangle OUTPUT` строго с фильтром `local` (`0x00010000/0xffff0000`);
     - Web-UI `DNAT` (строго `-i awg0`), обратный `MASQUERADE` в `nat POSTROUTING`, `ACCEPT` в `filter FORWARD` и `DROP` с `! -i awg0`;
     - все переходы во встроенных цепочках вставляются строго через `-I <CHAIN> 1`.
   - `parse_mynet_stats_output`: реальный формат вывода `iptables -L MYNET_STATS -vnx` (как `0x10000/0xffff0000`, так и `0x00010000/0xffff0000`).
   - `NetRulesExecutor`:
     - `apply_plan` вызывает `snapshot_stats` и `on_before_iptables_flush` строго ДО `cleanup_iptables`;
     - `cleanup_iptables` удаляет только `-j MYNET_*` и цепочки `MYNET_*`, не трогая штатные правила Amnezia (`-A FORWARD -i awg0 -j ACCEPT`, `-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE`);
     - `cleanup_ip_rules_and_routes` удаляет только правила MyNet и таблицы `100..199`, не трогая `0: lookup local`, `32766: lookup main` и чужие правила.

## Критерии готовности и проверка (Verification)
- [x] В `mynet/net_rules.py` используются только модули стандартной библиотеки Python 3.12.
- [x] Выполнены все 8 сетевых защит раздела 5 и двусторонний учёт раздела 7.3 `docs/specification.md`.
- [x] Все вызовы `iptables` используют `-w 5`, переходы вставляются в начало через `-I <CHAIN> 1`, штатные правила Amnezia не затрагиваются.
- [x] Все unit-тесты в `tests/test_net_rules.py` проходят на 100%.
- Команда проверки: `python -m unittest tests/test_net_rules.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/net_rules.py` (создан)
  - `tests/test_net_rules.py` (создан)
  - `tasks/task-2_4_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализованы чистые функции битовой схемы и парсинга: `parse_mynet_iface_index`, `tunnel_fwmark`, `tunnel_route_table`, `allocate_direction_marks` (с детерминированным SHA-256 и линейным пробированием коллизий), `IpRuleEntry`, `parse_ip_rule_list`, `select_ip_rule_base_priority`, `TrafficCounter`, `parse_mynet_stats_output`.
  - Реализован детерминированный планировщик `NetworkPlan` и `build_network_plan`: таблицы `ip route` (включая `199` blackhole и сохранение `default dev mynetN` в `OFFLINE`), правила `ip rule` в строгом порядке `subnet (B+0) -> fwmark (B+10+N) -> oif (B+200+N)`, `mangle` (`MYNET_PREROUTING` со строгим `-i <amnezia.interface>` для `--restore-mark`, `MYNET_CLASSIFY` с локальными исключениями и маршрутами по `(priority, id)`, каскадным Round-Robin `MYNET_TBL_*`, промежуточными `MYNET_RM_*`, `MYNET_STATS` в `FORWARD`/`INPUT`/`OUTPUT`, `TCPMSS --clamp-mss-to-pmtu`), `filter` (`MYNET_FILTER_FORWARD` с правилами Web-UI, локальным `RETURN`, `DROP_MARK` и сбросом `conntrack` не-`is_routable` туннелей) и `nat` (`DNAT` + обратный `MASQUERADE` для Web-UI, `MASQUERADE` для поднятых `mynetN`). Все переходы во встроенных цепочках вставляются в конце через `-I <CHAIN> 1`.
  - Реализован идемпотентный исполнитель `NetRulesExecutor` (`snapshot_stats`, `list_ip_rules`, `cleanup_iptables`, `cleanup_ip_rules_and_routes`, `apply_plan`) с обязательным `-w 5` для всех вызовов `iptables`, снятием среза `MYNET_STATS` и вызовом `on_before_iptables_flush` до очистки `iptables`, и строгой изоляцией без затрагивания штатных правил Amnezia.
  - Написан набор из 17 unit-тестов в `tests/test_net_rules.py`, покрывающий все инварианты ТЗ и спецификации.
- **Результат проверки**:
  - `python -m unittest tests/test_net_rules.py -v` — `Ran 17 tests in 0.086s — OK` (100% прохождение).
- **Проблемы / блокеры** *(если есть)*:
  - нет
