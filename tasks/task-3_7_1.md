# Задача 3_7_1: Финальная проверка всех unit-тестов (Спринты 1–3), аудит секретов, `git commit`/`push` и строго `read-only` проверка на `Server1`

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_7`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `3_6_1`

## Контекст и цель
Финальная интеграционная и релизная задача Спринта 3. Выполняется строго после завершения всех задач разработки (`3_1_1`–`3_6_1`), когда никакие другие субагенты не работают.

Цели задачи:
1. Прогнать **весь** набор unit-тестов проекта (Спринты 1, 2 и 3) и убедиться в 100% прохождении без ошибок и зависающих потоков.
2. Провести жёсткий аудит безопасности перед коммитом в публичный репозиторий (`Alex-Van-83/mynet`), закоммитить и отправить изменения Спринта 3 в `origin/main`.
3. Обновить код в `/opt/mynet` на `Server1` (используя параметры подключения `Server1` из раздела 7 `AGENTS.md`) через `git pull` **без запуска `setup-webui.sh`** (он создаётся в Спринте 4) и выполнить **строго `read-only`** проверку совместимости новых парсеров и источников метрик с живым контейнером Amnezia (`awg show all dump`, `nf_conntrack_count`/`nf_conntrack_max`, `ping` на локальный `127.0.0.1` для проверки формата вывода BusyBox/iputils, `/proc/loadavg` и `/proc/meminfo`), ни при каких условиях не меняя сетевые настройки живого сервера и не записывая реальный IP-адрес `Server1` или ключи в отчёт задачи.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- Только операции `git` (индексация, коммит и `git push` файлов Спринта 3, прошедших проверку безопасности), синхронизация `/opt/mynet` на `Server1` (`git pull`) и обновление отчёта в своём файле `tasks/task-3_7_1.md`.
- **ЗАПРЕЩЕНО** модифицировать исходный код проекта при возникновении ошибок тестов — если тесты падают или обнаружена утечка секретов в отслеживаемых файлах, перевести задачу в `failed` / `blocked` и описать причину в отчёте.

### Файлы только для чтения (контекст):
- `AGENTS.md` — раздел 7 (параметры подключения к `Server1` и правила безопасности публичного репозитория).
- `docs/specification.md` — эталонная спецификация.
- `mynet/*`, `tests/*`, `tasks/*` — результаты работы Спринтов 1–3.

## Что нужно сделать (ТЗ)

1. **Полный прогон всех unit-тестов проекта (Спринты 1 + 2 + 3)**:
   - Выполнить `python -m unittest discover -s tests -v`.
   - Убедиться, что обнаружены и успешно прошли все 15 тестовых модулей (`test_env`, `test_awg_config`, `test_validation`, `test_store`, `test_docker_amnezia`, `test_ipset_manager`, `test_tunnels`, `test_net_rules`, `test_apply_engine`, `test_metrics_db`, `test_auth`, `test_watchers`, `test_healthcheck`, `test_api`, `test_app`) с `0` ошибок и падений.

2. **Аудит безопасности публичного репозитория перед коммитом**:
   - Проверить `git status --short --ignored` и `git diff`.
   - Убедиться, что в индекс **НЕ** попадают:
     - `AGENTS.md`;
     - `configs/settings.json`, любые `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*` (включая `data/metrics.db`, `data/auth.json`, `data/ipsets/*`), `.obsidian/*`.
   - Выполнить поиск по всем новым и изменённым файлам (`mynet/`, `tests/`, `tasks/`), убедившись, что ни в одном коммитимом файле **не встречается** реальный IP-адрес `Server1` из раздела 7 `AGENTS.md`, а также реальные приватные/публичные ключи и пароли.

3. **Коммит и отправка в `origin/main`**:
   - Проиндексировать файлы Спринта 3 (`mynet/`, `tests/`, `tasks/` — строго убедившись через `git status` и `git diff --cached --name-only`, что лишних/секретных файлов нет).
   - Создать осмысленный коммит (например, `feat(backend): implement sprint 3 metrics db, auth, background watchers, healthcheck and rest api`) и выполнить `git push origin main`.

4. **Обновление `/opt/mynet` и строго `read-only` проверка на `Server1`**:
   - Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`) и выполнить `cd /opt/mynet && git pull`.
   - **КАТЕГОРИЧЕСКИ ЗАПРЕЩЕНО** выполнять любые модифицирующие команды (`apply`, `uninstall`, `setup-webui.sh`, `iptables -A/-I/-D/-F`, `ip rule add/del`, `ip route add/replace/del`, `ipset create/destroy`, `awg setconf`, `docker restart`) и оставлять временные файлы в `/opt/mynet` — на `Server1` работают живые VPN-клиенты!
   - Выполнить на `Server1` одноразовый строго `read-only` скрипт проверки:
     - проверить `parse_awg_all_dump` на реальном выводе `docker exec amnezia-awg2 awg show all dump` (вывести только список имён интерфейсов и количество пиров на каждом, **без** ключей, эндпоинтов и IP!);
     - проверить чтение `/proc/sys/net/netfilter/nf_conntrack_count` и `/proc/sys/net/netfilter/nf_conntrack_max` внутри `amnezia-awg2` (вывести только факт успешного чтения и числовые значения);
     - проверить `parse_ping_output` на безопасном `docker exec amnezia-awg2 ping -c 2 -W 2 127.0.0.1` (проверить совместимость парсера с установленным в `amnezia-awg2` бинарником `ping` — BusyBox/iputils);
     - проверить `parse_proc_loadavg` и `parse_proc_meminfo` на `/proc` хоста `Server1` (вывести только валидность парсинга и `mem_total_kb > 0`).
   - Зафиксировать обезличенный результат проверки в отчёте `tasks/task-3_7_1.md` (проверив отсутствие реального IP `Server1` и любых ключей!).

## Критерии готовности и проверка (Verification)
- [x] `python -m unittest discover -s tests -v` проходит на 100% (`OK`).
- [x] В коммите отсутствуют `AGENTS.md`, реальный IP `Server1`, `configs/settings.json`, `data/*`, `.ui_secret`, `.admin_initial_password` и любые секреты.
- [x] Изменения отправлены в `origin/main`.
- [x] Код обновлён в `/opt/mynet` на `Server1`, а строго `read-only` проверка подтвердила совместимость парсеров `awg show all dump`, `ping`, `conntrack` и `/proc` с живым окружением `Server1`.
- Команда проверки: `python -m unittest discover -s tests -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - Закоммичены и отправлены в `origin/main` файлы Спринта 3 (`mynet/*`, `tests/*`, `tasks/*`, коммит `69b0c4e`).
  - `tasks/task-3_7_1.md` (обновлены статус, чек-лист и отчёт о выполнении).
  - `/opt/mynet` на `Server1` (синхронизирован с `origin/main` через `git pull`).
- **Что сделано**:
  - Выполнен полный прогон всех 15 тестовых модулей проекта (Спринты 1, 2 и 3): `test_api`, `test_app`, `test_apply_engine`, `test_auth`, `test_awg_config`, `test_docker_amnezia`, `test_env`, `test_healthcheck`, `test_ipset_manager`, `test_metrics_db`, `test_net_rules`, `test_store`, `test_tunnels`, `test_validation`, `test_watchers`.
  - Проведён предкоммитный аудит безопасности (`git status --short --ignored`, `git diff --cached --name-only`, автоматическая проверка всех 22 файлов Спринта 3 и полного `git diff --cached`): подтверждено отсутствие `AGENTS.md`, `configs/settings.json`, `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*`, `.obsidian/*`, реального IP-адреса `Server1` и любых секретов/ключей.
  - Изменения Спринта 3 закоммичены (`feat(backend): implement sprint 3 metrics db, auth, background watchers, healthcheck and rest api`, `69b0c4e`) и отправлены в `origin/main`.
  - На `Server1` выполнено обновление `/opt/mynet` через `git pull` (fast-forward до `69b0c4e`, без запуска `setup-webui.sh` и без каких-либо модифицирующих команд).
  - Выполнена строго `read-only` проверка совместимости парсеров `mynet/healthcheck.py` с живым контейнером `amnezia-awg2` и `/proc` хоста `Server1` (запуск `python3 -B -` без записи `.pyc` или временных файлов в `/opt/mynet`).
- **Результат проверки**:
  - Локальный прогон unit-тестов `python -m unittest discover -s tests -v`: `Ran 239 tests in 7.830s — OK` (`0` ошибок и падений, все 15 тестовых модулей прошли чисто без зависающих потоков).
  - Обезличенный результат строго `read-only` проверки на `Server1` (Python `3.12.3`):
    - `parse_awg_all_dump` на `docker exec amnezia-awg2 awg show all dump`: `rc=0`, интерфейсы `{'awg0': 2}` (1 интерфейс, 2 пира), `fields_ok=True` (все числовые поля `rx_bytes`, `tx_bytes`, `latest_handshake` валидны).
    - Чтение `nf_conntrack_count` и `nf_conntrack_max` внутри `amnezia-awg2` и разбор `_parse_conntrack_output`: `rc=0`, `ok=True`, `count=50`, `max=8192`.
    - `parse_ping_output` на `docker exec amnezia-awg2 ping -c 2 -W 2 127.0.0.1` (бинарник `/bin/ping -> /bin/busybox`): `rc=0`, `ok=True`, `transmitted=2`, `received=2`, `packet_loss_pct=0.0`, `avg_rtt_ms_is_float=True`.
    - `parse_proc_loadavg` на `/proc/loadavg` хоста `Server1`: `ok=True`, `len=3`.
    - `parse_proc_meminfo` на `/proc/meminfo` хоста `Server1`: `ok=True`, `mem_total_kb > 0` (`mem_used_kb` и `mem_available_kb` в допустимых границах).
    - `git status --short` в `/opt/mynet` на `Server1`: чисто (`GIT_STATUS_CLEAN=True`), временных файлов не создано.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
