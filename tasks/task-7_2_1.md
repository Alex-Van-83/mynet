# Задача 7_2_1: Финальная проверка, коммит, push и обновление `Server1`

- **Спринт**: `7` (Диагностика `MYNET_STATS` с флагами `iptables -t mangle -L -n -v`)
- **Ветка задачи**: `7_2`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `7_1_1`

## Контекст и цель
Финальная задача Спринта 7: выполнить полный прогон всех unit-тестов проекта, аудит безопасности перед публикацией в публичный репозиторий, закоммитить и отправить изменения в `origin/main`, обновить контейнер `mynet` на `Server1` (параметры из раздела 7 `AGENTS.md`) и проверить работоспособность обновлённой команды диагностики `iptables -w 5 -t mangle -L -n -v`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- Операции Git (`git add`, `git commit`, `git push origin main`) и SSH-обновление на `Server1` по разделу 7 `AGENTS.md`.
- Код проекта в этой задаче НЕ редактируется (при падении тестов остановиться и перевести задачу в `failed`/`blocked`).

### Файлы только для чтения (контекст):
- `AGENTS.md` (раздел 7 — параметры SSH `Server1`, каталог `/opt/mynet`, правила безопасности публичного репозитория).

## Что нужно сделать (ТЗ)
1. **Полный прогон всех unit-тестов локально**:
   - Выполнить `python -m unittest discover -s tests -v`.
   - Убедиться, что 100% тестов проходят без ошибок.
2. **Аудит безопасности и коммит**:
   - Проверить `git status` и `git diff`: убедиться, что в индекс НЕ попадают `AGENTS.md`, IP-адрес `Server1`, `configs/settings.json`, `data/`, `.ui_secret`, `.admin_initial_password` и любые ключи/секреты.
   - Проверить, что файлы `tasks/INDEX.md`, `tasks/task-7_1_1.md`, `tasks/task-7_2_1.md` не содержат реального IP-адреса `Server1` или секретов.
   - Закоммитить изменения Спринта 7 (`mynet/apply_engine.py`, `tests/test_apply_engine.py`, `tests/test_api.py`, `tasks/INDEX.md`, `tasks/task-7_1_1.md`, `tasks/task-7_2_1.md`) и отправить в `origin/main`.
3. **Обновление `Server1` и пост-деплой проверка**:
   - Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`) и выполнить:
     `cd /opt/mynet && git pull && bash setup-webui.sh --update`
   - Выполнить проверки после обновления:
     1. `docker ps --filter name=^/mynet$` — статус `Up` и `healthy`.
     2. `docker port mynet` — **строго пустой вывод** (порт Web-UI не опубликован на хост).
     3. Внутри контейнера `mynet` проверить `GET http://127.0.0.1:8080/api/health` (`200 OK`).
     4. Внутри контейнера `mynet` выполнить `read-only` проверку `python -m mynet.apply_engine --diagnostics` (или проверить секцию `iptables_mangle_stats` через однострочник Python без вывода секретов/IP): убедиться, что `sections["iptables_mangle_stats"]["command"] == "iptables -w 5 -t mangle -L -n -v"`, `ok == True`, и в `stdout` присутствуют цепочки `MYNET_PREROUTING` и `MYNET_STATS`.
   - **Безопасность отчёта**: НЕ записывать реальный IP-адрес `Server1` и любые секреты в `tasks/task-7_2_1.md`.

## Критерии готовности и проверка (Verification)
- [x] `python -m unittest discover -s tests -v` — 100% OK.
- [x] Аудит секретов пройден, коммит отправлен в `origin/main`.
- [x] На `Server1` контейнер `mynet` обновлён и `healthy`, `docker port mynet` пуст, `GET /api/health` возвращает `200`, секция `iptables_mangle_stats` диагностики возвращает `iptables -w 5 -t mangle -L -n -v` с `ok: true`.
- Команда проверки: `python -m unittest discover -s tests -v` + пост-деплой проверки на `Server1`.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `tasks/task-7_2_1.md` (отчёт о выполнении)
  - Git-коммит `8470768` (`feat(diagnostics): show full mangle table counters in MYNET_STATS`) отправлен в `origin/main` (файлы Спринта 7: `mynet/apply_engine.py`, `tests/test_apply_engine.py`, `tests/test_api.py`, `tasks/INDEX.md`, `tasks/task-7_1_1.md`, `tasks/task-7_2_1.md`).
- **Что сделано**:
  - Выполнен полный прогон всех unit-тестов проекта (`python -m unittest discover -s tests -v`).
  - Проведён аудит безопасности (`git status`, `git diff`, `git ls-files`, поиск по файлам коммита): подтверждено отсутствие `AGENTS.md`, IP-адреса `Server1`, `configs/settings.json`, `data/`, `.ui_secret`, `.admin_initial_password` и любых секретов/ключей.
  - Изменения Спринта 7 закоммичены (`8470768`) и отправлены в `origin/main` (`9f8796a..8470768`).
  - На `Server1` выполнено обновление `cd /opt/mynet && git pull && bash setup-webui.sh --update`: репозиторий обновлён до `8470768`, пересобран образ `mynet:latest` (`406284c87a6b`), контейнер `mynet` перезапущен без публикации портов на хост с сохранением `configs/settings.json`, `data/`, `.ui_secret` и пароля.
  - Проведены пост-деплой проверки на `Server1`.
- **Результат проверки**:
  - `python -m unittest discover -s tests -v`: `Ran 264 tests in 12.450s`, `OK` (100% pass).
  - `docker ps --filter name=^/mynet$`: статус `Up ... (healthy)` (`mynet:latest`).
  - `docker port mynet`: пустой вывод (порт Web-UI не опубликован на хост).
  - `GET http://127.0.0.1:8080/api/health` внутри контейнера `mynet`: `HTTP/1.0 200 OK`, `{"status": "ok", "service": "mynet", "password_configured": true}`.
  - `python -m mynet.apply_engine --diagnostics` внутри контейнера `mynet` (секция `iptables_mangle_stats`):
    - `command`: `iptables -w 5 -t mangle -L -n -v`
    - `ok`: `True` (`returncode: 0`)
    - `stdout`: содержит 12 цепочек таблицы `mangle` (включая встроенные `PREROUTING`, `INPUT`, `FORWARD`, `OUTPUT`, `POSTROUTING` и цепочки MyNet: `MYNET_PREROUTING`, `MYNET_STATS`, `MYNET_CLASSIFY`, `MYNET_MANGLE_FORWARD`, `MYNET_MANGLE_INPUT`, `MYNET_MANGLE_OUTPUT`, `MYNET_R_0`).
- **Проблемы / блокеры** *(если есть)*:
  - нет
