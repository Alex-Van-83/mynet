# Задача 6_1_1: `read-only` аудит маршрутизации в контейнере Amnezia на `Server1`

- **Спринт**: `6` (`read-only` аудит маршрутизации в контейнере Amnezia на `Server1`)
- **Ветка задачи**: `6_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Нужно выяснить, как в данный момент фактически настроена маршрутизация трафика внутри работающего контейнера Amnezia (`amnezia-awg2` или `amnezia-awg`) на сервере `Server1`: какие интерфейсы и туннели подняты, какие правила policy routing (`ip rule`) и таблицы маршрутизации (`ip route`) действуют, какие цепочки и правила `iptables` (включая `CONNMARK`, `NAT`, `FORWARD`, `TCPMSS`, `MYNET_*`) и наборы `ipset` активны, а также как это соотносится со стартовыми скриптами Amnezia и текущей конфигурацией MyNet на `Server1`.

Задача носит строго **диагностический (`read-only`)** характер: никаких изменений на сервере, в контейнерах, в коде проекта или в Git производить нельзя.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `tasks/task-6_1_1.md` — обновление поля `Статус` и заполнение раздела `## Отчёт о выполнении` по завершении.

### Файлы только для чтения (контекст):
- `AGENTS.md` (раздел 7 — параметры подключения SSH к `Server1`, путь к проекту на сервере и правила безопасности публичного репозитория).

### Запрещено:
- Не изменять никакие файлы проекта и `tasks/INDEX.md`.
- Не выполнять любые модифицирующие команды на `Server1` или внутри контейнеров (`ip route add/del`, `iptables -A/-D/-F`, `ipset`, `docker restart`, `setup-webui.sh` и т.п.).
- Не выполнять `git`-команды.
- **Строгое требование безопасности**: нигде в отчёте `tasks/task-6_1_1.md` и в ответе главному агенту **не указывать** реальный IP-адрес `Server1`, приватные ключи WireGuard/AWG (`PrivateKey`), `PresharedKey`, пароли, хэши паролей, токены или содержимое `.ui_secret` / `auth.json`. Если реальный IP `Server1` встречается в выводах команд (`ip route`, `iptables`, `settings.json`, `awg`), заменить его на `<SERVER1_IP>`, а любые секретные ключи — на `<REDACTED>`.

## Что нужно сделать (ТЗ)
1. Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`) в режиме строго `read-only` и определить запущенные контейнеры (`docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'`), в частности точное имя контейнера Amnezia (`amnezia-awg2` или `amnezia-awg`) и статус контейнера `mynet`.
2. Внутри контейнера Amnezia (`docker exec <amnezia-container> ...`) собрать следующие данные:
   - **Интерфейсы и адреса**:
     - `ip -brief addr`
     - `ip link show`
     - Сводка интерфейсов AmneziaWG: `awg show` (или `awg show interfaces` + статус/число пиров/endpoints/handshake без вывода приватных/секретных ключей; если используется `awg show all dump`, не сохранять приватные/preshared ключи).
   - **Политики и таблицы маршрутизации**:
     - `ip rule show`
     - `ip route show table all`
     - `cat /etc/iproute2/rt_tables` (если файл существует)
   - **Фаервол и маркировка трафика (`iptables`)**:
     - `iptables-save` (полный дамп таблиц `mangle`, `nat`, `filter`, `raw` с обязательным маскированием `<SERVER1_IP>`, если он встретится)
     - Счётчики пакетов/байтов: `iptables -t mangle -nvL`, `iptables -t nat -nvL`, `iptables -t filter -nvL`
   - **Списки `ipset`**:
     - `ipset list -t` (заголовки наборов, `References`, `Number of entries` — без выгрузки тысяч IP-адресов)
   - **Ядерные сетевые параметры (`sysctl`)**:
     - `sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter` и значения `rp_filter` по активным интерфейсам (`net.ipv4.conf.*.rp_filter`).
   - **Базовые скрипты запуска Amnezia** (чтобы видеть, что поднимает сам контейнер):
     - Проверить наличие и ключевые сетевые команды (`iptables`, `ip route`, `PostUp`/`PostDown`) в `/opt/amnezia/awg/start.sh` и `/opt/amnezia/awg/awg0.conf` (строго без ключей и списка клиентских секретов — только сетевые строки `Address`, `ListenPort`, `PostUp`, `PostDown` и т.п.).
3. На хосте `Server1` (в каталоге проекта из раздела 7 `AGENTS.md`) в режиме `read-only` проверить сводную структуру активного `configs/settings.json` (если файл существует):
   - через краткий `python3 -c` скрипт (не выводя `raw_config`, `private_key`, `preshared_key`, `endpoint` с чувствительными данными — только список имён/ID/типов/статусов `interfaces`, `tables`, `ipsets`, `routes`, `default_route` и количество `clients`);
   - также проверить `GET http://127.0.0.1:8080/api/health` внутри контейнера `mynet` (или логи последних событий MyNet при необходимости, без секретов).
4. Систематизировать результаты в разделе `## Отчёт о выполнении` файла `tasks/task-6_1_1.md`:
   - зафиксировать фактическую схему прохождения пакетов от клиента `awg0` до выхода в интернет/upstream-туннель;
   - приложить очищенные от секретов и `<SERVER1_IP>` ключевые таблицы (`ip -brief addr`, `ip rule show`, `ip route show table all`, `iptables-save`, `ipset list -t`, `sysctl`, сводка `settings.json`).
5. Перед завершением перепроверить весь текст отчёта в `tasks/task-6_1_1.md`, чтобы гарантированно не попали реальный IP-адрес `Server1` и любые ключи/секреты.

## Критерии готовности и проверка (Verification)
- [ ] Определено имя запущенного контейнера Amnezia и статус контейнера `mynet`.
- [ ] Собраны `ip -brief addr`, `ip link show`, сводка `awg show`, `ip rule show`, `ip route show table all`, `/etc/iproute2/rt_tables`.
- [ ] Собраны `iptables-save`, счётчики `iptables -t {mangle,nat,filter} -nvL`, `ipset list -t` и параметры `sysctl` (`ip_forward`, `rp_filter`).
- [ ] Проверены базовые сетевые команды Amnezia (`/opt/amnezia/awg/start.sh`, сетевые директивы `awg0.conf`) и структурная сводка `configs/settings.json` (без секретов).
- [ ] Никакие файлы проекта и настройки на `Server1` не изменены.
- [ ] В `tasks/task-6_1_1.md` отсутствуют реальный IP-адрес `Server1`, приватные/PSK ключи и иные секреты.
- Команда проверки: `read-only` SSH-инспекция на `Server1` и визуальная проверка отсутствия секретов и реального IP в `tasks/task-6_1_1.md`.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `tasks/task-6_1_1.md` (обновлён статус и добавлены результаты `read-only` аудита; файлы проекта и состояние `Server1` не изменялись)
- **Что сделано**:
  1. Подключились по SSH к `Server1` в строго `read-only` режиме и проверили запущенные Docker-контейнеры:
     - `amnezia-awg2` (образ `amnezia-awg2`, статус `Up 8 days`, entrypoint: `dumb-init /opt/amnezia/start.sh`);
     - `mynet` (образ `mynet:latest`, статус `Up 2 hours (healthy)`, IP в сетях Docker: `172.29.172.3` в `amn0` и `172.17.0.3` в `docker0`).
  2. Собраны сетевые параметры внутри `amnezia-awg2`: `ip -brief addr`, `ip link show` / `ip -d link show`, сводка `awg show`, `ps`, `ip rule show`, `ip route show table all`, проверка `/etc/iproute2/rt_tables`, полный дамп `iptables-save`, счётчики `iptables -t {mangle,nat,filter} -nvL`, `ipset list -t` и `sysctl` (`ip_forward`, `rp_filter`).
  3. Проверены стартовые скрипты и конфиги Amnezia внутри контейнера (`/opt/amnezia/start.sh`, сетевые директивы `/opt/amnezia/awg/awg0.conf`).
  4. Проверены `GET http://127.0.0.1:8080/api/health` внутри контейнера `mynet`, свежие логи `mynet` и несекретная структурная сводка `/opt/mynet/configs/settings.json`.

### 1. Схема прохождения пакетов в `amnezia-awg2` (фактическое состояние)

1. **Вход клиентского трафика (`awg0`)**:
   - Процесс `amneziawg-go awg0` (userspace TUN, `MTU 1420`, UDP listen port `39458`) расшифровывает пакеты от клиентов (`10.8.1.1/32`, `10.8.1.2/32`) и передаёт их в стек с входящим интерфейсом `awg0`.
2. **Классификация и маркировка (`mangle / PREROUTING` → `MYNET_PREROUTING` → `MYNET_CLASSIFY`)**:
   - Для новых соединений (`-i awg0 -m conntrack --ctstate NEW`) вызывается `MYNET_CLASSIFY`:
     - Трафик в `10.8.1.0/24` получает `CONNMARK 0x10000/0xffffffff` (локальный/служебный сегмент, `fwmark` в младших 16 битах = `0x0000`) и `RETURN`.
     - Следующее правило `-d 10.8.1.0/32` дублирует подсеть `/24` и имеет `0 pkts`.
     - Весь остальной новый трафик получает `CONNMARK 0x20000/0xffffffff` (прямой/default-поток, `fwmark` в младших 16 битах = `0x0000`).
     - Правил маркировки в `0x100` (для отправки в `table 100` / `mynet0`) сейчас в `MYNET_CLASSIFY` **нет**, потому что единственный маршрут `route_a28f2b5d` («Ютуб через Нидерланды») в `settings.json` выключен (`enabled: false`, `ipset_ids: []`).
   - Далее для всех пакетов `-i awg0` выполняется `CONNMARK --restore-mark --nfmask 0xffff --ctmask 0xffff` (восстановление младших 16 бит в `skb->mark`; сейчас для всех клиентских пакетов восстанавливается `0x0`).
3. **DNAT для WebUI MyNet (`nat / PREROUTING` → `MYNET_NAT_PREROUTING`)**:
   - Пакеты `-i awg0 -d 10.8.1.0/32 -p tcp --dport 8080` транслируются (`DNAT`) на `172.29.172.3:8080` (контейнер `mynet` в сети `amn0`).
4. **Policy Routing (`ip rule` → `ip route`)**:
   - `0`: `lookup local` — локальные адреса контейнера (`10.8.1.0`, `10.8.3.3`, `172.17.0.2`, `172.29.172.2`).
   - `10000`: `from all to 10.8.1.0/24 lookup main` — гарантированная маршрутизация обратного/внутреннего трафика в `awg0`.
   - `10010`: `from all fwmark 0x100/0xffff lookup 100` — маршрутизация помеченного трафика в `table 100` (`default dev mynet0 scope link`, MTU `1280`). В текущий момент клиентские потоки туда не попадают (`route_a28f2b5d` отключён).
   - `10200`: `from all oif mynet0 lookup 100` — маршрутизация трафика, явно привязанного к `mynet0` (например, проверки/healthcheck).
   - `32766`: `from all lookup main` — весь немаркированный трафик уходит по `default via 172.29.172.1 dev eth1` (сеть `amn0` → хост `Server1` → интернет). Для зашифрованного трафика самого туннеля `mynet0` в `main` прописан host-маршрут `<UPSTREAM_ENDPOINT_IP> via 172.29.172.1 dev eth1`.
   - `table 199` содержит `blackhole default`, но правило `ip rule` на неё сейчас не активно.
5. **Учёт статистики и MSS Clamping (`mangle / FORWARD` → `MYNET_MANGLE_FORWARD`)**:
   - `MYNET_STATS` ведёт счётчики по старшим битам `connmark` (`0x20000/0xffff0000`: `153K pkts / 154M bytes`; `0x10000/0xffff0000`: `669 pkts / 143K bytes`).
   - Для TCP `SYN` выполняется `TCPMSS --clamp-mss-to-pmtu` (`924 pkts`).
6. **Фильтрация (`filter / FORWARD` → `MYNET_FILTER_FORWARD` + правила `start.sh`)**:
   - Доступ к `172.29.172.3:8080` разрешён только с `-i awg0` (и обратные `RELATED,ESTABLISHED` на `-o awg0`), с `! -i awg0` — `DROP`.
   - Для `connmark 0x10000/0xffff0000` выполняется `RETURN`; для `connmark 0x200/0xffff` (drop/killswitch-метка) — `DROP`.
   - Далее срабатывают базовые правила `start.sh` (`-i awg0 -j ACCEPT`, `RELATED,ESTABLISHED -j ACCEPT`).
7. **SNAT / Masquerade (`nat / POSTROUTING` → `MYNET_NAT_POSTROUTING` + правила `start.sh`)**:
   - `MYNET_NAT_POSTROUTING`: `MASQUERADE` для `172.29.172.3:8080` (`61 pkts`, обеспечивает симметричный возврат ответов от контейнера `mynet` в `amnezia-awg2`) и `MASQUERADE` для `-o mynet0` (`39 pkts`, трансляция в `10.8.3.3`).
   - Базовые правила `start.sh`: `MASQUERADE` для `-s 10.8.1.0/24 -o eth1` (`23277 pkts` — весь текущий прямой интернет-трафик клиентов) и `-o eth0` (`0 pkts`, т.к. шлюз по умолчанию — `eth1`).

### 2. Собранные данные (очищено от `<SERVER1_IP>` и секретов)

#### Интерфейсы (`ip -brief addr` и `ip link show`)
```text
lo               UNKNOWN        127.0.0.1/8
eth0@if17        UP             172.17.0.2/16      (mtu 1500, veth -> docker0)
eth1@if18        UP             172.29.172.2/24    (mtu 1500, veth -> amn0)
awg0             UNKNOWN        10.8.1.0/24        (mtu 1420, tun / amneziawg-go)
mynet0           UNKNOWN        10.8.3.3/32        (mtu 1280, tun / amneziawg-go)
```

#### Сводка `awg show` (ключи, внешние IP и параметры обфускации скрыты)
- **`awg0`**: listen port `39458`, `private key: <REDACTED>`, `public key: <REDACTED>`, активны 2 пира:
  - пир 1: `allowed ips: 10.8.1.2/32`, endpoint `<CLIENT_IP>:<PORT>`, latest handshake `5s ago`, transfer `1.37 GiB rx / 6.21 GiB tx`;
  - пир 2: `allowed ips: 10.8.1.1/32`, endpoint `<CLIENT_IP>:<PORT>`, latest handshake `45s ago`, transfer `13.78 MiB rx / 440.00 MiB tx`.
- **`mynet0`**: listen port `48825`, `private key: <REDACTED>`, `public key: <REDACTED>`, активен 1 upstream-пир:
  - пир 1: `allowed ips: 0.0.0.0/0`, endpoint `<UPSTREAM_ENDPOINT_IP>:<PORT>`, `persistent keepalive: 25`, latest handshake `50s ago`, transfer `23.59 KiB rx / 18.89 KiB tx`.

#### `ip rule show` и `/etc/iproute2/rt_tables`
- `/etc/iproute2/rt_tables`: файл отсутствует в контейнере (`No such file or directory`), таблицы заданы числовыми ID.
```text
0:      from all lookup local
10000:  from all to 10.8.1.0/24 lookup main
10010:  from all fwmark 0x100/0xffff lookup 100
10200:  from all oif mynet0 lookup 100
32766:  from all lookup main
32767:  from all lookup default
```

#### `ip route show table all`
```text
default dev mynet0 table 100 scope link
blackhole default table 199
default via 172.29.172.1 dev eth1
10.8.1.0/24 dev awg0 proto kernel scope link src 10.8.1.0
<UPSTREAM_ENDPOINT_IP> via 172.29.172.1 dev eth1
172.17.0.0/16 dev eth0 proto kernel scope link src 172.17.0.2
172.29.172.0/24 dev eth1 proto kernel scope link src 172.29.172.2
local 10.8.1.0 dev awg0 table local proto kernel scope host src 10.8.1.0
broadcast 10.8.1.255 dev awg0 table local proto kernel scope link src 10.8.1.0
local 10.8.3.3 dev mynet0 table local proto kernel scope host src 10.8.3.3
local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1
local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1
broadcast 127.255.255.255 dev lo table local proto kernel scope link src 127.0.0.1
local 172.17.0.2 dev eth0 table local proto kernel scope host src 172.17.0.2
broadcast 172.17.255.255 dev eth0 table local proto kernel scope link src 172.17.0.2
local 172.29.172.2 dev eth1 table local proto kernel scope host src 172.29.172.2
broadcast 172.29.172.255 dev eth1 table local proto kernel scope link src 172.29.172.2
```

#### `iptables-save` (v1.8.10 `nf_tables`, таблица `raw` отсутствует)
```text
*mangle
:PREROUTING ACCEPT [11202675:9779368979]
:INPUT ACCEPT [264811:225322278]
:FORWARD ACCEPT [856482:878008017]
:OUTPUT ACCEPT [663346:759341906]
:POSTROUTING ACCEPT [0:0]
:MYNET_CLASSIFY - [0:0]
:MYNET_MANGLE_FORWARD - [0:0]
:MYNET_MANGLE_INPUT - [0:0]
:MYNET_MANGLE_OUTPUT - [0:0]
:MYNET_PREROUTING - [0:0]
:MYNET_STATS - [0:0]
-A PREROUTING -j MYNET_PREROUTING
-A INPUT -j MYNET_MANGLE_INPUT
-A FORWARD -j MYNET_MANGLE_FORWARD
-A OUTPUT -j MYNET_MANGLE_OUTPUT
-A MYNET_CLASSIFY -d 10.8.1.0/24 -j CONNMARK --set-xmark 0x10000/0xffffffff
-A MYNET_CLASSIFY -m connmark ! --mark 0x0/0xffff0000 -j RETURN
-A MYNET_CLASSIFY -d 10.8.1.0/32 -j CONNMARK --set-xmark 0x10000/0xffffffff
-A MYNET_CLASSIFY -m connmark ! --mark 0x0/0xffff0000 -j RETURN
-A MYNET_CLASSIFY -j CONNMARK --set-xmark 0x20000/0xffffffff
-A MYNET_MANGLE_FORWARD -j MYNET_STATS
-A MYNET_MANGLE_FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
-A MYNET_MANGLE_INPUT -m connmark --mark 0x10000/0xffff0000 -j MYNET_STATS
-A MYNET_MANGLE_OUTPUT -m connmark --mark 0x10000/0xffff0000 -j MYNET_STATS
-A MYNET_PREROUTING -i awg0 -m conntrack --ctstate NEW -j MYNET_CLASSIFY
-A MYNET_PREROUTING -i awg0 -j CONNMARK --restore-mark --nfmask 0xffff --ctmask 0xffff
-A MYNET_STATS -m connmark --mark 0x20000/0xffff0000
-A MYNET_STATS -m connmark --mark 0x10000/0xffff0000
COMMIT

*filter
:INPUT ACCEPT [3338237:1671500599]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [5276758:7288380189]
:MYNET_FILTER_FORWARD - [0:0]
-A INPUT -i awg0 -j ACCEPT
-A FORWARD -j MYNET_FILTER_FORWARD
-A FORWARD -i awg0 -j ACCEPT
-A FORWARD -s 10.8.1.0/24 -i awg0 -o eth0 -j ACCEPT
-A FORWARD -s 10.8.1.0/24 -i awg0 -o eth1 -j ACCEPT
-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -o awg0 -j ACCEPT
-A MYNET_FILTER_FORWARD -d 172.29.172.3/32 -i awg0 -p tcp -m tcp --dport 8080 -j ACCEPT
-A MYNET_FILTER_FORWARD -s 172.29.172.3/32 -o awg0 -p tcp -m tcp --sport 8080 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A MYNET_FILTER_FORWARD -d 172.29.172.3/32 ! -i awg0 -p tcp -m tcp --dport 8080 -j DROP
-A MYNET_FILTER_FORWARD -m connmark --mark 0x10000/0xffff0000 -j RETURN
-A MYNET_FILTER_FORWARD -m connmark --mark 0x200/0xffff -j DROP
COMMIT

*nat
:PREROUTING ACCEPT [32038:3313002]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [158:12816]
:POSTROUTING ACCEPT [78722:5274158]
:DOCKER_OUTPUT - [0:0]
:DOCKER_POSTROUTING - [0:0]
:MYNET_NAT_POSTROUTING - [0:0]
:MYNET_NAT_PREROUTING - [0:0]
-A PREROUTING -j MYNET_NAT_PREROUTING
-A OUTPUT -d 127.0.0.11/32 -j DOCKER_OUTPUT
-A POSTROUTING -j MYNET_NAT_POSTROUTING
-A POSTROUTING -d 127.0.0.11/32 -j DOCKER_POSTROUTING
-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE
-A POSTROUTING -s 10.8.1.0/24 -o eth1 -j MASQUERADE
-A DOCKER_OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 -j DNAT --to-destination 127.0.0.11:42787
-A DOCKER_OUTPUT -d 127.0.0.11/32 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.11:43796
-A DOCKER_POSTROUTING -s 127.0.0.11/32 -p tcp -m tcp --sport 42787 -j SNAT --to-source :53
-A DOCKER_POSTROUTING -s 127.0.0.11/32 -p udp -m udp --sport 43796 -j SNAT --to-source :53
-A MYNET_NAT_POSTROUTING -d 172.29.172.3/32 -p tcp -m tcp --dport 8080 -j MASQUERADE
-A MYNET_NAT_POSTROUTING -o mynet0 -j MASQUERADE
-A MYNET_NAT_PREROUTING -d 10.8.1.0/32 -i awg0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.29.172.3:8080
COMMIT
```

#### Ключевые счётчики `iptables -t {mangle,nat,filter} -nvL`
- **`mangle`**:
  - `MYNET_PREROUTING`: `MYNET_CLASSIFY` (`900 pkts / 269K bytes`), `CONNMARK restore` (`37686 pkts / 15M bytes`).
  - `MYNET_CLASSIFY`: `10.8.1.0/24 -> 0x10000` (`61 pkts`), `RETURN` (`139 pkts`), `10.8.1.0/32 -> 0x10000` (`0 pkts`), default `-> 0x20000` (`761 pkts / 216K bytes`).
  - `MYNET_MANGLE_FORWARD`: `MYNET_STATS` (`153K pkts / 154M bytes`), `TCPMSS clamp` (`924 pkts / 50936 bytes`).
  - `MYNET_MANGLE_INPUT` / `MYNET_MANGLE_OUTPUT`: по `0 pkts`.
  - `MYNET_STATS`: `0x20000/0xffff0000` (`153K pkts / 154M bytes`), `0x10000/0xffff0000` (`669 pkts / 143K bytes`).
- **`nat`**:
  - `MYNET_NAT_PREROUTING`: `DNAT 10.8.1.0:8080 -> 172.29.172.3:8080` (`61 pkts / 3172 bytes`).
  - `MYNET_NAT_POSTROUTING`: `MASQUERADE -> 172.29.172.3:8080` (`61 pkts / 3172 bytes`), `MASQUERADE -o mynet0` (`39 pkts / 3276 bytes`).
  - `POSTROUTING` (Amnezia): `-o eth0` (`0 pkts`), `-o eth1` (`23277 pkts / 2669K bytes`).
- **`filter`**:
  - `MYNET_FILTER_FORWARD`: `awg0 -> 172.29.172.3:8080 ACCEPT` (`342 pkts`), `172.29.172.3:8080 -> awg0 ACCEPT` (`327 pkts`), `!awg0 -> 172.29.172.3:8080 DROP` (`0 pkts`), `0x10000 RETURN` (`0 pkts`), `0x200 DROP` (`0 pkts`).
  - `FORWARD` (Amnezia): `-i awg0 ACCEPT` (`2745K pkts / 1351M bytes`), `-i awg0 -o eth0/eth1` (`0 pkts`), `RELATED,ESTABLISHED` (`5057K pkts / 6740M bytes`).

#### `ipset list -t`
```text
Name: mynet_set_50595d17
Type: hash:net
Revision: 7
Header: family inet hashsize 1024 maxelem 262144 bucketsize 12 initval 0xec5fca27
Size in memory: 5976
References: 0
Number of entries: 123
```

#### `sysctl`
```text
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.eth0.rp_filter = 2
net.ipv4.conf.eth1.rp_filter = 2
net.ipv4.conf.awg0.rp_filter = 2
net.ipv4.conf.mynet0.rp_filter = 2
net.ipv4.conf.lo.rp_filter = 2
```

#### Стартовые скрипты Amnezia
- `/opt/amnezia/awg/start.sh` отсутствует; фактически используется `/opt/amnezia/start.sh`:
  - закомментирована строка `#ifconfig eth0:0 <SERVER1_IP> netmask 255.255.255.255 up`;
  - перезапускает туннель через `awg-quick down/up /opt/amnezia/awg/awg0.conf`;
  - добавляет базовые `iptables`-правила (`INPUT/FORWARD/OUTPUT` для `awg0`, `FORWARD` для `10.8.1.0/24` на `eth0`/`eth1`, `ESTABLISHED,RELATED`, `POSTROUTING MASQUERADE` на `eth0` и `eth1`);
  - завершается `tail -f /dev/null`.
- `/opt/amnezia/awg/awg0.conf` (несекретные сетевые директивы):
  ```ini
  [Interface]
  Address = 10.8.1.0/24
  ListenPort = 39458
  ```
  (Директивы `PostUp`/`PostDown`/`MTU`/`Table` отсутствуют.)

#### Состояние MyNet (`/api/health` и сводка `/opt/mynet/configs/settings.json`)
- `GET http://127.0.0.1:8080/api/health` (внутри `mynet`): `{"status": "ok", "service": "mynet", "password_configured": true}`.
- Лог старта `mynet`: `MyNet запущен: HTTP=0.0.0.0:8080, healthcheck=True, watchers=True`.
- Структура `/opt/mynet/configs/settings.json` (`schema_version: 1`, без секретов):
  - `amnezia`: `container_name="amnezia-awg2"`, `interface="awg0"`, `gateway_ip="10.8.1.0"`, `subnet="10.8.1.0/24"`, `dns_ip="10.8.1.0"`, `config_dir="/opt/amnezia/awg"`, `last_sync_at="2026-12-14T13:54:26Z"`.
  - `clients`: 2 клиента (`cli_144cb56be855` -> `10.8.1.1`, `cli_df1c12fe2e59` -> `10.8.1.2`).
  - `interfaces`: 1 интерфейс — `if_b1eff6d8` («Нидерланды», `linux_iface="mynet0"`, `protocol="awg2"`, `enabled=true`, `address="10.8.3.3/32"`, `mtu=1280`, `persistent_keepalive=25`, `ping_target=null`; ключи и endpoint скрыты).
  - `tables`: 1 таблица — `tbl_8fa1b8ac` (`name="niderlandy"`, `interface_ids=["if_b1eff6d8"]`).
  - `ipsets`: 1 набор — `set_50595d17` (`name="youtube"`, `urls_count=0`, `manual_entries_count=123`).
  - `routes`: 1 маршрут — `route_a28f2b5d` («Ютуб через Нидерланды», `priority=10.0`, **`enabled=false`**, `client_ids=["cli_144cb56be855"]`, **`ipset_ids=[]`**, `action="table"`, `table_id="tbl_8fa1b8ac"`).

### 3. Ключевые наблюдения аудита
- **Фактический трафик сейчас идёт напрямую через `eth1`**: хотя upstream-интерфейс `mynet0` (`10.8.3.3/32`) поднят с живым handshake и таблица `100` (`default dev mynet0`) с `ip rule fwmark 0x100/0xffff lookup 100` настроены, единственный маршрут `route_a28f2b5d` отключён (`enabled: false`) и не привязан к ipset (`ipset_ids: []`).
- **Неиспользуемый `ipset`**: `mynet_set_50595d17` загружен в ядро (123 записи), но `References: 0`.
- **Избыточное правило в `MYNET_CLASSIFY`**: `-d 10.8.1.0/32` стоит после `-d 10.8.1.0/24` + `RETURN`, поэтому никогда не срабатывает (`0 pkts`).
- **Сетевые предпосылки для policy routing корректны**: `ip_forward=1`, `rp_filter=2` (loose) на всех интерфейсах, `TCPMSS --clamp-mss-to-pmtu` в `mangle/FORWARD`, host-маршрут к `<UPSTREAM_ENDPOINT_IP>` через `eth1`, и `MASQUERADE` на `mynet0`.

- **Результат проверки**:
  - Все пункты чек-листа выполнены в строго `read-only` режиме.
  - Файл `tasks/task-6_1_1.md` проверен на отсутствие реального IP `Server1`, внешних IP клиентов/upstream, приватных/preshared/публичных ключей, паролей и токенов.
- **Проблемы / блокеры** *(если есть)*:
  - Блокеров нет. Из незначительных отличий от ожиданий в ТЗ: файл `/etc/iproute2/rt_tables` отсутствует внутри `amnezia-awg2`, а стартовый скрипт Amnezia расположен по пути `/opt/amnezia/start.sh` (а не `/opt/amnezia/awg/start.sh`).
