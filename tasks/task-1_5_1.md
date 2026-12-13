# Задача 1_5_1: Финальная проверка unit-тестов, аудит секретов, `git commit`/`push` и read-only проверка на `Server1`

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_5`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `1_2_1, 1_3_2, 1_4_1`

## Контекст и цель
Финальная интеграционная и релизная задача Спринта 1. Выполняется строго после завершения всех параллельных веток разработки (`1_2_1`, `1_3_2`, `1_4_1`), когда никакие другие субагенты не работают.

Цели задачи:
1. Прогнать весь набор unit-тестов Спринта 1 и убедиться в полной совместимости всех модулей `mynet/*`.
2. Провести жёсткий аудит безопасности перед коммитом в публичный репозиторий (`Alex-Van-83/mynet`), закоммитить и отправить изменения Спринта 1 в `origin/main`.
3. Безопасно синхронизировать код в `/opt/mynet` на `Server1` (используя параметры подключения `Server1` из раздела 7 `AGENTS.md`) **без вызова `setup-webui.sh`** (он создаётся в Спринте 4) и выполнить **строго `read-only`** самопроверку модуля `mynet.docker_amnezia` на реальном контейнере Amnezia `Server1`, ни при каких условиях не изменяя сетевые настройки живого сервера и не записывая реальный IP-адрес сервера или ключи клиентов в отчёт задачи.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- Только операции `git` (индексация, коммит и `git push` файлов Спринта 1, прошедших проверку безопасности), синхронизация `/opt/mynet` на `Server1` и обновление отчёта в своём файле `tasks/task-1_5_1.md`.
- **ЗАПРЕЩЕНО** модифицировать исходный код проекта при возникновении ошибок тестов — если тесты падают или обнаружена утечка секретов в отслеживаемых файлах, перевести задачу в `failed` / `blocked` и описать причину в отчёте.

### Файлы только для чтения (контекст):
- `AGENTS.md` — раздел 7 (параметры подключения к `Server1` и правила безопасности публичного репозитория).
- `docs/specification.md` — эталонная спецификация.
- `mynet/*`, `tests/*`, `.gitignore` — результаты работы задач `1_1_1`..`1_4_1`.

## Что нужно сделать (ТЗ)

1. **Полный прогон всех unit-тестов Спринта 1**:
   - Выполнить `python -m unittest discover -s tests -v`.
   - Убедиться, что обнаружены и успешно прошли все тестовые модули: `test_env`, `test_awg_config`, `test_validation`, `test_store`, `test_docker_amnezia` (`0` ошибок и падений).

2. **Аудит безопасности публичного репозитория перед коммитом**:
   - Проверить `git status` и `git diff`.
   - Убедиться, что в индекс **НЕ** попадают:
     - `AGENTS.md`;
     - `configs/settings.json`, любые `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*`, `docs/.obsidian/*`.
   - Выполнить поиск по всем новым и изменённым файлам (включая `mynet/`, `tests/`, `docs/`, `tasks/`), убедившись, что ни в одном коммитимом файле **не встречается** реальный IP-адрес `Server1` из раздела 7 `AGENTS.md`, а также реальные приватные/публичные ключи живого сервера.

3. **Коммит и отправка в `origin/main`**:
   - Проиндексировать файлы Спринта 1 (`.gitignore`, `docs/`, `mynet/`, `tests/`, `tasks/` — строго убедившись через `git status` / `git diff --cached`, что лишних/секретных файлов нет).
   - Создать осмысленный коммит (например, `feat(core): implement sprint 1 config store, awg parser, validation and amnezia sync`) и выполнить `git push origin main` (или в текущую основную ветку `origin`).

4. **Обновление `/opt/mynet` и строго `read-only` проверка автообнаружения на `Server1`**:
   - Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`):
     - если каталог `/opt/mynet/.git` уже существует — выполнить `cd /opt/mynet && git pull`;
     - если каталога `/opt/mynet` ещё нет — клонировать публичный репозиторий `origin` в `/opt/mynet`.
   - **КАТЕГОРИЧЕСКИ ЗАПРЕЩЕНО** на этом этапе выполнять любые модифицирующие команды внутри контейнера Amnezia (`iptables`, `ip rule`, `ip route`, `ipset`, `awg setconf`, `docker restart` и т.п.) — на `Server1` работают живые VPN-клиенты!
   - Выполнить на `Server1` одноразовый `read-only` запуск автообнаружения:
     ```bash
     cd /opt/mynet && python3 -c "from mynet.docker_amnezia import AmneziaDockerClient; amz, cls = AmneziaDockerClient().sync_with_amnezia(); print('container=', amz['container_name'], 'iface=', amz['interface'], 'subnet=', amz['subnet'], 'config_dir=', amz['config_dir'], 'clients_count=', len(cls), 'all_present=', all(c['present_in_amnezia'] for c in cls))"
     ```
   - Зафиксировать обезличенный результат проверки в отчёте `tasks/task-1_5_1.md` (**без** реального внешнего IP сервера и **без** публичных ключей клиентов!).

## Критерии готовности и проверка (Verification)
- [x] `python -m unittest discover -s tests -v` проходит на 100% (`OK`).
- [x] В коммите отсутствуют `AGENTS.md`, реальный IP `Server1`, `configs/settings.json` и любые секреты.
- [x] Изменения отправлены в `origin/main`.
- [x] Код обновлён в `/opt/mynet` на `Server1`, а `read-only` проверка `AmneziaDockerClient().sync_with_amnezia()` на `Server1` успешно обнаружила контейнер Amnezia и 2 активных клиента без какого-либо вмешательства в работу VPN.
- Команда проверки: `python -m unittest discover -s tests -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - Закоммичены и отправлены в `origin/main` файлы Спринта 1 (`.gitignore`, `docs/specification.md`, `mynet/*`, `tests/*`, `tasks/*`, коммит `ffcdc1f`).
  - `tasks/task-1_5_1.md` (обновлены статус и отчёт о выполнении).
  - `/opt/mynet` на `Server1` (клонирован и синхронизирован с `origin/main`).
- **Что сделано**:
  - Выполнен полный прогон всех unit-тестов проекта (`test_awg_config`, `test_docker_amnezia`, `test_env`, `test_store`, `test_validation`).
  - Проведён предкоммитный аудит безопасности индексируемых изменений (`git status`, `git check-ignore`, автоматическая проверка `git diff --cached`): подтверждено отсутствие `AGENTS.md`, `configs/settings.json`, `*.conf`, `.env`, `cascade.env`, `.ui_secret`, `.admin_initial_password`, `data/*`, `.obsidian/*`, реального внешнего IP-адреса `Server1` и реальных ключей живого сервера.
  - Изменения Спринта 1 закоммичены (`feat(core): implement sprint 1 config store, awg parser, validation and amnezia sync`, `ffcdc1f`) и отправлены в `origin/main`.
  - На `Server1` каталог `/opt/mynet` отсутствовал — выполнено клонирование публичного репозитория `origin` в `/opt/mynet` без запуска `setup-webui.sh` и без каких-либо модифицирующих сетевых команд.
  - Выполнена строго `read-only` проверка `AmneziaDockerClient().sync_with_amnezia()` на живом контейнере Amnezia `Server1`.
- **Результат проверки**:
  - Локальный прогон тестов `python -m unittest discover -s tests -v`: `Ran 87 tests in 3.158s — OK` (`0` ошибок и падений).
  - Обезличенный вывод `read-only` проверки автообнаружения на `Server1`:
    `container= amnezia-awg2 iface= awg0 subnet= 10.8.1.0/24 config_dir= /opt/amnezia/awg clients_count= 2 all_present= True`
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
