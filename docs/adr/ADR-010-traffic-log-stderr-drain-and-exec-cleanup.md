# ADR-010: Защита потоковых `docker exec`-сборщиков от `stderr` pipe deadlock и утечки процессов

- **Версия / Спринт**: `1.10` / Спринт `21`
- **Статус**: реализовано (Спринт 21)
- **Связанные решения**: [ADR-007](ADR-007-traffic-log-hybrid-sni.md) (Журнал трафика)
- **Спецификация**: [docs/specification.md](../specification.md)

## Контекст и проблема

В [ADR-007](ADR-007-traffic-log-hybrid-sni.md) `TrafficLogCollector` запускает три долгоживущих фоновых подпроцесса `docker exec <amnezia-container> ...` (`conntrack -E`, `tail -n 0 -F /tmp/mynet-dns.log`, `tcpdump`) с `stdout=subprocess.PIPE` и `stderr=subprocess.PIPE`. В эксплуатации на `Server1` (18.12.2026) проявились два системных дефекта:

1. **Тихий deadlock из-за нечитаемого `stderr=PIPE`:**
   - Воркеры читают только `stdout` во время работы, а `stderr` вычитывается лишь в блоке `finally:` **после** завершения процесса.
   - Клиент `docker exec` (без TTY) демультиплексирует `stdout` и `stderr` последовательно в одном цикле (`stdcopy.StdCopy`). Как только `conntrack -E` (или другой воркер) записывает в `stderr` более ~64 КБ предупреждений/ошибок и заполняет буфер канала Linux, `docker exec` блокируется в `write(2, ...)` (`pipe_write`) и **полностью прекращает пересылать `stdout`**.
   - В результате `conntrack -E` встаёт в `writev(1, ...)`, Python-поток бесконечно ждёт в `read(stdout)`, новых записей в БД нет, но процесс не завершается — в статусе ошибочно остаётся `conntrack_ok = true` и `last_error = null`.
   - Аналогичный риск существует в `DockerEventsWatcher` (`mynet/watchers.py`), где `docker events` также запускался с `stderr=subprocess.PIPE` без чтения `stderr`.

2. **Утечка «осиротевших» процессов внутри контейнера Amnezia:**
   - В Docker (без TTY) отправка `SIGTERM`/`SIGKILL` клиентскому процессу `docker exec` не завершает дочерний процесс внутри целевого контейнера.
   - При каждом перезапуске `mynet` или переконфигурации внутри контейнера Amnezia оставались лишние работающие копии `conntrack -E`, `tail -n 0 -F /tmp/mynet-dns.log` и `tcpdump`.

## Принятые решения

### 1. Обязательное правило для всех потоковых `subprocess.Popen` в MyNet
**Запрещено** оставлять `stderr=subprocess.PIPE` у долгоживущего подпроцесса без непрерывного чтения `stderr` во время его работы:

- **Когда диагностика `stderr` нужна** (`TrafficLogCollector` — для поля `last_error` и автофоллбэка `nflog → bpf`):
  - Сразу после запуска подпроцесса (для всех трёх воркеров: `conntrack`, `dns`, `sni`) стартует лёгкий фоновый daemon-поток `_StderrDrain`, который непрерывно читает `proc.stderr` чанками до EOF и хранит **только ограниченный хвост** (последние 4 КБ) в потокобезопасном буфере.
  - После завершения процесса вместо блокирующего `proc.stderr.read(...)` берётся нормализованный сниппет (до 300 символов) из `_StderrDrain`.
  - Поддерживаются оба режима потока (`text`/`str` для `conntrack`/`tail` и `binary`/`bytes` для `tcpdump`), а также `stderr=None` и уже закрытые потоки (совместимость с тестовыми моками).
  - Неожиданный вывод в `stderr` во время работы (например, `ENOBUFS` / `No buffer space available`) логируется через `logger.warning` с rate-limit (не чаще раза в 60 секунд на воркер), чтобы переполнения были видны в логах контейнера без спама.

- **Когда `stderr` не используется** (`DockerEventsWatcher` в `mynet/watchers.py`):
  - В `_default_process_factory` передаётся `stderr=subprocess.DEVNULL` вместо `subprocess.PIPE` (метод `_terminate_process` по-прежнему безопасно закрывает `stderr`, если он передан тестовым моком).

### 2. Детерминированная уборка внутренних процессов `docker exec`
Для каждого воркера `TrafficLogCollector` вводится best-effort очистка внутри контейнера Amnezia (`_cleanup_container_worker_process`) по строгому шаблону командной строки (совместимому с BusyBox/Alpine `pkill -f`):

- `conntrack`: `^conntrack -E`
- `dns`: `^tail -n 0 -F /tmp/mynet-dns.log` (из константы `TRAFFIC_LOG_DNS_LOG_PATH`)
- `sni`: `^tcpdump -i (nflog:<group>|<amz_iface>) -U -s 1600 -w -`

Очистка выполняется:
1. **Перед запуском** нового экземпляра воркера — гарантирует, что в контейнере Amnezia не останется дубликатов даже после аварийного `SIGKILL` или перезагрузки `mynet`.
2. **При остановке** воркера (`stop()` / `reconfigure()` / отключении `traffic_log` или `sni_enabled`) — гарантирует отсутствие «висящих» процессов при выключенном сборе.

Ошибки при очистке (например, контейнер Amnezia уже остановлен) не блокируют работу и игнорируются; посторонние процессы контейнера (`tail -f /dev/null`, `dnsmasq`, `amneziawg-go`) под шаблоны не попадают.

## Границы области действия

- Меняются только `mynet/traffic_log.py`, `mynet/watchers.py` и соответствующие unit-тесты (`tests/test_traffic_log.py`, `tests/test_watchers.py`).
- Формат команд `process_factory` (`["docker", "exec", container_name, ...]`), схема SQLite, REST API и Web-UI не меняются.
