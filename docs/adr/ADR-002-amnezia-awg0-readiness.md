# ADR-002: Автоматическое ожидание готовности `awg0` и детекция смены подсети Amnezia

- **Версия / Спринт**: `1.2` / Спринт `10`
- **Статус**: реализовано (Спринт 10)
- **Спецификация**: [docs/specification.md](../specification.md)

## Контекст и проблема

- При пересоздании сервера в Amnezia Desktop (например, при смене клиентской подсети `10.8.1.0/24` → `10.8.2.0/24` → `10.8.3.0/24`) сначала запускается пустой контейнер `amnezia-awg*` (`docker start`), и лишь спустя несколько секунд Amnezia копирует `awg0.conf` и запускает `/opt/amnezia/start.sh`, поднимая интерфейс `awg0`.
- Если `DockerEventsWatcher.recover_amnezia()` запускает `sync_with_amnezia()` сразу после `docker start` (до появления `awg0`), `_discover_gateway_and_subnet()` откатывается на значения по умолчанию (`10.8.1.1` / `10.8.1.0/24`), и правила `iptables` / `ip rule` / DNAT Web-UI остаются привязанными к старой подсети.

## Принятые решения

1. **Разделение live-проверки и фоллбека в `AmneziaDockerClient`**:
   - Добавляется метод `probe_live_gateway_and_subnet(container_name, interface=None) -> tuple[str, str, str] | None`, возвращающий `(interface, gateway_ip, subnet)` строго по фактическому состоянию живого интерфейса `awg0`/`wg0` (`ip -4 -o addr show dev <iface>`) без фоллбека на дефолтные значения (`None`, если интерфейс ещё не поднят или не имеет IPv4).
   - Добавляется метод `wait_for_amnezia_interface(container_name, *, timeout=45.0, poll_interval=2.0, stop_event=None) -> tuple[str, str, str] | None`, ожидающий появления живого `awg0`/`wg0` с IPv4 перед синхронизацией (прерывается по `stop_event`).
2. **Ожидание готовности `awg0` в `DockerEventsWatcher.recover_amnezia()`**:
   - До захвата `apply_engine.lock` (чтобы не блокировать API и `HealthMonitor`) вызывается `wait_for_amnezia_interface(...)`. Только после появления `awg0` (или по таймауту с предупреждением в лог) выполняется `sync_with_amnezia()` + `update_amnezia_and_clients()` + `apply_engine.apply()`.
3. **Фоновая детекция дрейфа (`drift detection`) в `HealthMonitor.run_once()`**:
   - В каждом тике `HealthMonitor` при доступном контейнере Amnezia проверяется фактический `(interface, gateway_ip, subnet)` через `probe_live_gateway_and_subnet()`.
   - Если реальный `gateway_ip` или `subnet` (или имя локального интерфейса) отличается от сохранённых в `configs/settings.json`, под `apply_engine.lock` автоматически выполняются `sync_with_amnezia()`, `update_amnezia_and_clients()` и полный `apply_engine.apply()` — старые правила прошлой подсети удаляются через `effective_cleanup_subnet`, а новые правила (включая `MYNET_CLASSIFY`, `ip rule` и DNAT Web-UI) пересоздаются под актуальную подсеть.
4. **Устойчивый запуск `dnsmasq` при пересоздании `awg0` (`bind-dynamic`)**:
   - В `/tmp/mynet-dnsmasq.conf` вместо `bind-interfaces` + жёсткого `listen-address=<amnezia.gateway_ip>` используется `bind-dynamic` с `listen-address=127.0.0.1` и `interface=<amnezia.interface>` (например, `interface=awg0`).
   - Это исключает падение `dnsmasq` с `Address not available`, если на момент `apply` интерфейс `awg0` ещё не поднялся или сменил IP: `dnsmasq` сразу слушает `127.0.0.1:5353` и автоматически биндится на актуальный IP `awg0` через netlink в момент его появления, не затрагивая `eth0`/`eth1`/`mynet*`.
