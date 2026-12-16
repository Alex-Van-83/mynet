# Задача 5_1_1: Удаление устаревших `ipset`-наборов (`ru`, `dg_youtube`, `youtube`) на `Server1` и аудит старых задач

- **Спринт**: `5` (Очистка устаревших `ipset`-наборов на `Server1`)
- **Ветка задачи**: `5_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
В контейнере Amnezia (`amnezia-awg2` или `amnezia-awg`) на сервере `Server1` остались три устаревших набора `ipset` от предыдущей версии скриптов: `ru`, `dg_youtube` и `youtube` (без префикса `mynet_`, с дефолтным `maxelem 65536` и `References: 0`). Текущий MyNet использует только наборы с префиксом `mynet_` и намеренно не трогает чужие/устаревшие наборы при автоочистке.

Цель задачи — безопасно удалить эти три устаревших набора из контейнера Amnezia на `Server1` и проверить в режиме `read-only`, не осталось ли на сервере старых cron-задач или systemd-таймеров, которые могут пересоздать их снова.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `tasks/task-5_1_1.md` — обновление статуса и заполнение раздела `## Отчёт о выполнении` по завершении.
- Удалённая операция по SSH на `Server1` (параметры подключения и директория проекта указаны в разделе 7 `AGENTS.md`): **только** удаление наборов `ru`, `dg_youtube`, `youtube` внутри контейнера Amnezia и `read-only` проверки на хосте/контейнере.

### Файлы только для чтения (контекст):
- `AGENTS.md` (раздел 7 — параметры подключения SSH к `Server1` и правила безопасности: не записывать реальный IP-адрес сервера и секреты в отчёт).

### Запрещено:
- Не изменять никакие файлы проекта и `tasks/INDEX.md`.
- Не выполнять `git`-команды (`git add`, `git commit`, `git push` и т.п.) и не запускать `setup-webui.sh`.
- Не удалять наборы `ipset` с префиксом `mynet_*` / `mynet_tmp_*`, не трогать правила `iptables`, интерфейсы и не удалять cron/systemd-задачи на хосте (по cron/systemd — строго `read-only` аудит).

## Что нужно сделать (ТЗ)
1. Подключиться по SSH к `Server1` (параметры из раздела 7 `AGENTS.md`) и определить имя запущенного контейнера Amnezia (`amnezia-awg2` или `amnezia-awg` через `docker ps --format '{{.Names}}'`).
2. Выполнить внутри контейнера Amnezia `ipset list -t` и зафиксировать текущее состояние наборов `ru`, `dg_youtube`, `youtube`.
   - **Защитная проверка**: убедиться, что у каждого из этих трёх наборов `References: 0`. Если у какого-либо из них `References > 0`, **не удалять** этот набор, перевести задачу в статус `blocked` и описать найденную ссылку (например, из `iptables-save`).
3. Если у наборов `References: 0` (или какие-то из них уже отсутствуют), удалить их командой `ipset destroy <name>` внутри контейнера Amnezia для каждого присутствующего набора из списка:
   - `ru`
   - `dg_youtube`
   - `youtube`
4. Проверить в режиме `read-only` на хосте `Server1`, не осталось ли старых фоновых задач или скриптов, способных пересоздать `ru`, `dg_youtube`, `youtube`:
   - `crontab -l` (если есть) и содержимое `/etc/cron*`;
   - `systemctl list-timers --all` и поиск упоминаний `dg_youtube` / `ru.zone` / `youtube.zone` в `/etc/systemd/system/` и `/etc/cron*`;
   - наличие устаревших файлов `*.zone` вне `data/ipsets/` в каталоге проекта на сервере (из раздела 7 `AGENTS.md`).
   - Ничего на хосте не удалять — только зафиксировать находки в отчёте.
5. Выполнить итоговую проверку внутри контейнера Amnezia (`ipset list -t`) и проверить, что контейнер `mynet` запущен и отвечает на `/api/health`.
6. В отчёте задачи (`## Отчёт о выполнении`) **не указывать** реальный IP-адрес сервера `Server1` и любые секреты/ключи.

## Критерии готовности и проверка (Verification)
- [x] Определён запущенный контейнер Amnezia на `Server1`.
- [x] Проверено `References: 0` перед удалением каждого из наборов `ru`, `dg_youtube`, `youtube`.
- [x] Наборы `ru`, `dg_youtube`, `youtube` отсутствуют в итоговом выводе `docker exec <amnezia-container> ipset list -t`.
- [x] Наборы `mynet_*` (если присутствуют), правила `iptables` и работа контейнера `mynet` не нарушены.
- [x] Выполнен `read-only` аудит `crontab`, `/etc/cron*`, systemd-таймеров и устаревших `.zone`-файлов на `Server1`, результаты занесены в отчёт.
- [x] В отчёте отсутствуют реальный IP-адрес сервера и секреты.
- Команда проверки: `docker exec <amnezia-container> ipset list -t` и проверка `/api/health` контейнера `mynet` на `Server1` по SSH.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `tasks/task-5_1_1.md` (обновлён статус и заполнен отчёт; файлы проекта и `tasks/INDEX.md` не изменялись)
- **Что сделано**:
  - По SSH на `Server1` определён запущенный контейнер Amnezia: `amnezia-awg2` (также запущен контейнер `mynet`).
  - До удаления выполнена проверка `docker exec amnezia-awg2 ipset list -t`. Зафиксированы три устаревших набора, у каждого `References: 0`:
    - `ru`: `hash:net`, `maxelem 65536`, `References: 0`, `Number of entries: 8664`, `Size in memory: 256272`
    - `dg_youtube`: `hash:net`, `maxelem 65536`, `References: 0`, `Number of entries: 602`, `Size in memory: 24120`
    - `youtube`: `hash:net`, `maxelem 65536`, `References: 0`, `Number of entries: 602`, `Size in memory: 23640`
  - Выполнено удаление всех трёх наборов внутри `amnezia-awg2` командами `ipset destroy ru`, `ipset destroy dg_youtube`, `ipset destroy youtube` (все завершились с кодом `0`).
  - Проведён `read-only` аудит фоновых задач и файлов на `Server1` (ничего на хосте не удалялось и не редактировалось):
    - `crontab -l` для `root`: отсутствует (`no crontab for root`).
    - `/etc/crontab` и `/etc/cron.{d,daily,hourly,weekly,monthly}`: только стандартные системные задания (`e2scrub_all`, `sysstat`, `apport`, `apt-compat`, `dpkg`, `logrotate`, `man-db`).
    - `systemctl list-timers --all`: 17 стандартных системных таймеров ОС; кастомных таймеров для `ipset` / Amnezia / MyNet нет.
    - Поиск `dg_youtube`, `ru.zone`, `youtube.zone`, `ipset`, `amnezia`, `mynet` в `/etc/cron*`, `/etc/systemd/system/`, `/var/spool/cron/`: совпадений не найдено.
    - Дополнительно проверен `crontab -l` внутри `amnezia-awg2`: только стандартные строки `run-parts /etc/periodic/...`.
    - Поиск файлов `*.zone` в `/opt/mynet` (а также в `/root`): файлов `*.zone` не обнаружено.
- **Результат проверки**:
  - `docker exec amnezia-awg2 ipset list -t` после удаления: пустой вывод (наборы `ru`, `dg_youtube`, `youtube` полностью удалены; правил `iptables` и наборов `mynet_*` не затрагивалось).
  - Статус контейнера `mynet`: `Up 44 minutes (healthy)` (`8080/tcp`).
  - Проверка `/api/health` внутри `mynet` (`wget -qO- http://127.0.0.1:8080/api/health`): `{"status": "ok", "service": "mynet", "password_configured": true}`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
