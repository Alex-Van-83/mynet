# Задача 2_6_1: Финальная проверка всех unit-тестов, аудит секретов, `git commit`/`push` и строго `read-only` проверка окружения/диагностики на `Server1`

- **Спринт**: `2` (Менеджер IP-списков, upstream-туннели и идемпотентный сетевой движок)
- **Ветка задачи**: `2_6`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `2_5_1`

## Контекст и цель
Финальная интеграционная и релизная задача Спринта 2. Выполняется строго после завершения всех задач разработки (`2_1_1`–`2_5_1`), когда никакие другие субагенты не работают.

Цели задачи:
1. Прогнать **весь** набор unit-тестов проекта (Спринт 1 + Спринт 2) и убедиться в 100% прохождении без ошибок и предупреждений совместимости.
2. Провести жёсткий аудит безопасности перед коммитом в публичный репозиторий (`Alex-Van-83/mynet`), закоммитить и отправить изменения Спринта 2 в `origin/main`.
3. Обновить код в `/opt/mynet` на `Server1` (используя параметры подключения `Server1` из раздела 7 `AGENTS.md`) **без вызова `setup-webui.sh`** (он создаётся позже) и выполнить **строго `read-only`** проверку окружения и `ApplyEngine.collect_diagnostics()` на живом контейнере Amnezia `Server1`, ни при каких условиях не изменяя сетевые настройки живого сервера и не записывая реальный IP-адрес сервера или ключи клиентов в отчёт задачи.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- Только операции `git` (индексация, коммит и `git push` файлов Спринта 2, прошедших проверку безопасности), синхронизация `/opt/mynet` на `Server1` (`git pull`) и обновление отчёта в своём файле `tasks/task-2_6_1.md`.
- **ЗАПРЕЩЕНО** модифицировать исходный код проекта при возникновении ошибок тестов — если тесты падают или обнаружена утечка секретов в отслеживаемых файлах, перевести задачу в `failed` / `blocked` и описать причину в отчёте.

### Файлы только для чтения (контекст):
- `AGENTS.md` — раздел 7 (параметры подключения к `Server1` и правила безопасности публичного репозитория).
- `docs/specification.md` — эталонная спецификация.
- `mynet/*`, `tests/*`, `tasks/*` — результаты работы Спринтов 1 и 2.

## Что нужно сделать (ТЗ)

1. **Полный прогон всех unit-тестов проекта (Спринт 1 + Спринт 2)**:
   - Выполнить `python -m unittest discover -s tests -v`.
   - Убедиться, что обнаружены и успешно прошли все 9 тестовых модулей (`test_env`, `test_awg_config`, `test_validation`, `test_store`, `test_docker_amnezia`, `test_ipset_manager`, `test_tunnels`, `test_net_rules`, `test_apply_engine`) с `0` ошибок и падений.

2. **Аудит безопасности публичного репозитория перед коммитом**:
   - Проверить `git status` и `git diff`.
   - Убедиться, что в индекс **НЕ** попадают:
     - `AGENTS.md`;
     - `configs/settings.json`, любые `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*`, `.obsidian/*`.
   - Выполнить поиск по всем новым и изменённым файлам (`mynet/`, `tests/`, `tasks/`), убедившись, что ни в одном коммитимом файле **не встречается** реальный IP-адрес `Server1` из раздела 7 `AGENTS.md`, а также реальные приватные/публичные ключи живого сервера.

3. **Коммит и отправка в `origin/main`**:
   - Проиндексировать файлы Спринта 2 (`mynet/`, `tests/`, `tasks/` — строго убедившись через `git status` и `git diff --cached`, что лишних/секретных файлов нет).
   - Создать осмысленный коммит (например, `feat(network): implement sprint 2 ipset manager, tunnel lifecycle, net rules and apply engine`) и выполнить `git push origin main`.

4. **Обновление `/opt/mynet` и строго `read-only` проверка окружения на `Server1`**:
   - Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`) и выполнить `cd /opt/mynet && git pull`.
   - **КАТЕГОРИЧЕСКИ ЗАПРЕЩЕНО** на этом этапе выполнять любые модифицирующие команды (`apply`, `uninstall`, `apk add`, `iptables -A/-I/-D/-F`, `ip rule add/del`, `ip route add/replace/del`, `ipset create/destroy`, `awg setconf`, `docker restart`) — на `Server1` работают живые VPN-клиенты!
   - Выполнить на `Server1` одноразовый строго `read-only` скрипт проверки:
     - проверить доступность утилит внутри контейнера `amnezia-awg2` (`command -v ipset`, `command -v amneziawg-go`, `command -v awg`, `command -v iptables`, `command -v ip`, `command -v sysctl`);
     - проверить `AmneziaDockerClient().get_default_gateway('amnezia-awg2')` (вывести только факт обнаружения и имя интерфейса, **без** реального внешнего IP!);
     - проверить `NetRulesExecutor(docker).list_ip_rules('amnezia-awg2')` и `select_ip_rule_base_priority(...)` (вывести количество существующих правил и выбранный `base_priority`);
     - проверить `ApplyEngine.collect_diagnostics()` в read-only режиме (вывести только статус секций и количество строк, **без** ключей, IP-адресов сервера и клиентских ключей!).
   - Зафиксировать обезличенный результат проверки в отчёте `tasks/task-2_6_1.md` (проверив отсутствие реального IP `Server1` и любых ключей!).

## Критерии готовности и проверка (Verification)
- [x] `python -m unittest discover -s tests -v` проходит на 100% (`OK`).
- [x] В коммите отсутствуют `AGENTS.md`, реальный IP `Server1`, `configs/settings.json`, `data/*` и любые секреты.
- [x] Изменения отправлены в `origin/main`.
- [x] Код обновлён в `/opt/mynet` на `Server1`, а строго `read-only` проверка окружения и `collect_diagnostics()` на `Server1` успешно подтвердила совместимость с живым контейнером Amnezia без какого-либо вмешательства в сеть.
- Команда проверки: `python -m unittest discover -s tests -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - Закоммичены и отправлены в `origin/main` файлы Спринта 2 (`mynet/*`, `tests/*`, `tasks/*`, коммит `51a9b71`).
  - `tasks/task-2_6_1.md` (обновлены статус, чек-лист и отчёт о выполнении).
  - `/opt/mynet` на `Server1` (синхронизирован с `origin/main` через `git pull`).
- **Что сделано**:
  - Выполнен полный прогон всех unit-тестов проекта (`test_apply_engine`, `test_awg_config`, `test_docker_amnezia`, `test_env`, `test_ipset_manager`, `test_net_rules`, `test_store`, `test_tunnels`, `test_validation`).
  - Проведён предкоммитный аудит безопасности (`git status --short --ignored`, `git diff --cached --name-only`, автоматический поиск по всем новым/изменённым файлам и `git diff --cached`): подтверждено отсутствие `AGENTS.md`, `configs/settings.json`, `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*`, `.obsidian/*`, реального IP-адреса `Server1` и любых секретов/ключей.
  - Изменения Спринта 2 закоммичены (`feat(network): implement sprint 2 ipset manager, tunnel lifecycle, net rules and apply engine`, `51a9b71`) и отправлены в `origin/main`.
  - На `Server1` выполнено обновление `/opt/mynet` через `git pull` (без запуска `setup-webui.sh` и без каких-либо модифицирующих сетевых команд).
  - Выполнена строго `read-only` проверка окружения живого контейнера Amnezia и `ApplyEngine.collect_diagnostics()` (с использованием изолированной временной директории, без записи файлов в `/opt/mynet` и без изменения сетевого состояния контейнера).
- **Результат проверки**:
  - Локальный прогон unit-тестов `python -m unittest discover -s tests -v`: `Ran 171 tests in 4.023s — OK` (`0` ошибок и падений, все 9 тестовых модулей прошли).
  - Обезличенный результат строго `read-only` проверки на `Server1`:
    - Контейнер: `amnezia-awg2`.
    - Доступность утилит внутри `amnezia-awg2`: `ipset` (`/usr/sbin/ipset`), `amneziawg-go` (`/usr/bin/amneziawg-go`), `awg` (`/usr/bin/awg`), `iptables` (`/sbin/iptables`), `ip` (`/sbin/ip`), `sysctl` (`/sbin/sysctl`) — все 6 присутствуют (`present=True`).
    - `AmneziaDockerClient().get_default_gateway('amnezia-awg2')`: `found=True`, `is_private=True`, `dev=eth1`.
    - `NetRulesExecutor(docker).list_ip_rules('amnezia-awg2')` и `select_ip_rule_base_priority(...)`: `total=3`, `mynet_count=0`, выбран `base_priority=10000`.
    - `ApplyEngine.collect_diagnostics(container_name='amnezia-awg2')`:
      - `awg_show`: `ok=True`, `rc=0`, `29` строк;
      - `ipset_summary`: `ok=True`, `rc=0`, `21` строка;
      - `iptables_mangle`: `ok=True`, `rc=0`, `13` строк;
      - `iptables_mangle_stats`: `ok=False`, `rc=1`, `0` строк (`has_stderr=True` — ожидаемо, т.к. `apply` ещё не запускался и цепочка `MYNET_STATS` не существует);
      - `iptables_filter`: `ok=True`, `rc=0`, `20` строк;
      - `iptables_nat`: `ok=True`, `rc=0`, `24` строки;
      - `ip_rule`: `ok=True`, `rc=0`, `3` строки;
      - `ip_route_main`: `ok=True`, `rc=0`, `4` строки;
      - `ip_route_mynet_tables`: `ok=True`, `rc=0`, `0` строк (ожидаемо, таблицы `100..199` пусты).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
