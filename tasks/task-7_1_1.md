# Задача 7_1_1: Изменить диагностическую команду `MYNET_STATS` на `iptables -w 5 -t mangle -L -n -v`

- **Спринт**: `7` (Диагностика `MYNET_STATS` с флагами `iptables -t mangle -L -n -v`)
- **Ветка задачи**: `7_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
На вкладке «Диагностика и настройки» Web-UI (`webui/js/views/diagnostics.js`) есть кнопка **`MYNET_STATS`**, привязанная к секции `iptables_mangle_stats` ответа `GET /api/diagnostics` (`ApplyEngine.collect_diagnostics()`).

Сейчас секция `iptables_mangle_stats` выполняет команду:
`iptables -w 5 -t mangle -L MYNET_STATS -vnx`

Нужно заменить команду в диагностической секции `iptables_mangle_stats` на:
`iptables -w 5 -t mangle -L -n -v`
чтобы на вкладке диагностики по кнопке `MYNET_STATS` выводилась вся таблица `mangle` со счётчиками пакетов и байтов в человекочитаемом числовом формате (`-L -n -v`, с сохранением `-w 5` для защиты от гонки блокировки `xtables`).

**Важно**:
- Ключ секции `iptables_mangle_stats` в JSON-ответе `collect_diagnostics()` и подпись вкладки `MYNET_STATS` в `webui/js/views/diagnostics.js` сохраняются без изменений.
- Фоновый сбор метрик трафика в `mynet/net_rules.py` (`snapshot_stats`, использующий `iptables -w 5 -t mangle -L MYNET_STATS -vnx` для точного подсчёта байтов и дельт в SQLite) **не затрагивается**.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/apply_engine.py` — изменить команду для секции `iptables_mangle_stats` в `ApplyEngine.collect_diagnostics()` и убрать неиспользуемый импорт `IPTABLES_STATS_CHAIN` (если он больше нигде в файле не используется).
- `tests/test_apply_engine.py` — адаптировать `_FakeDockerEnv._handle_iptables` под вызов `-L -n -v` без имени цепочки и обновить проверки в `test_collect_diagnostics_read_only_and_handles_missing_stats_or_ipset`.
- `tests/test_api.py` — при необходимости обновить мок-обработчик `iptables` в `_FakeDockerRunner` и проверку секции `iptables_mangle_stats` в `test_status_apply_and_diagnostics`.

### Файлы только для чтения (контекст):
- `webui/js/views/diagnostics.js` — проверить, что кнопка `MYNET_STATS` привязана к ключу `iptables_mangle_stats` и корректно отображает `section.command` и `section.stdout`.
- `mynet/net_rules.py` — убедиться, что `snapshot_stats` не зависит от изменений в `collect_diagnostics()`.

## Что нужно сделать (ТЗ)
1. В `mynet/apply_engine.py`:
   - В методе `ApplyEngine.collect_diagnostics()` (около строк 714–727) заменить команду секции `"iptables_mangle_stats"`:
     ```python
     (
         "iptables_mangle_stats",
         ["iptables", "-w", wait_sec, "-t", "mangle", "-L", "-n", "-v"],
     ),
     ```
   - Проверить импорт `IPTABLES_STATS_CHAIN` в верхней части `mynet/apply_engine.py`: если он больше нигде в файле не используется, удалить неиспользуемый импорт.
2. В `tests/test_apply_engine.py`:
   - В `_FakeDockerEnv._handle_iptables` (около строк 460–482) поддержать оба варианта `-L`:
     - `-L <chain> ...` (когда `len(op_args) >= 2` и `not op_args[1].startswith("-")`) — поведение для конкретной цепочки (используется в `snapshot_stats` с `-L MYNET_STATS -vnx`);
     - `-L` без имени цепочки (например, `["-L", "-n", "-v"]`, когда `len(op_args) == 1` или `op_args[1].startswith("-")`) — возвращать `CommandResult(0, ...)` со списком всех цепочек таблицы `table` (встроенные политики `-P <CHAIN>` и пользовательские `-N <CHAIN>` с заголовком `Chain <name>` и строками правил из `lines`).
   - В `test_collect_diagnostics_read_only_and_handles_missing_stats_or_ipset`:
     - проверить, что `sections["iptables_mangle_stats"]["command"] == "iptables -w 5 -t mangle -L -n -v"`;
     - до `apply()` секция `iptables_mangle_stats` теперь завершается успешно (`ok == True`, т.к. встроенные цепочки таблицы `mangle` существуют всегда), тогда как `ipset_summary` по-прежнему `ok == False`;
     - после `apply()` секция `iptables_mangle_stats` имеет `ok == True` и в её `stdout` присутствуют цепочки таблицы `mangle` (включая `MYNET_STATS` / `MYNET_PREROUTING`).
3. В `tests/test_api.py`:
   - В моке `iptables` (`_FakeDockerRunner`, около строк 267–280) добавить ветку для `-L` по таблице `mangle` без указания имени цепочки (например, при `"-L" in inner and "-t" in inner and "mangle" in inner`), возвращающую реалистичный вывод `iptables -t mangle -L -n -v` (при сохранении ветки с `MYNET_STATS` для `snapshot_stats`).
   - В `test_status_apply_and_diagnostics` добавить проверку, что `diag_data["sections"]["iptables_mangle_stats"]["command"] == "iptables -w 5 -t mangle -L -n -v"` и `diag_data["sections"]["iptables_mangle_stats"]["ok"]` равно `True`.
4. Запустить точечные тесты из раздела проверки.

## Критерии готовности и проверка (Verification)
- [x] В `mynet/apply_engine.py` секция `iptables_mangle_stats` вызывает `["iptables", "-w", wait_sec, "-t", "mangle", "-L", "-n", "-v"]`, неиспользуемых импортов нет.
- [x] `mynet/net_rules.py` и `webui/js/views/diagnostics.js` не изменены.
- [x] Unit-тесты `tests/test_apply_engine.py` и `tests/test_api.py` обновлены и полностью проходят.
- Команда проверки: `python -m unittest tests/test_apply_engine.py tests/test_api.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/apply_engine.py`
  - `tests/test_apply_engine.py`
  - `tests/test_api.py`
- **Что сделано**:
  - В `mynet/apply_engine.py` (`ApplyEngine.collect_diagnostics`) изменена команда секции `iptables_mangle_stats` с `iptables -w 5 -t mangle -L MYNET_STATS -vnx` на `iptables -w 5 -t mangle -L -n -v`, а также удалён неиспользуемый импорт `IPTABLES_STATS_CHAIN`.
  - В `tests/test_apply_engine.py` обновлена обработка `-L` в `_FakeDockerEnv._handle_iptables` (поддержка как `-L <chain> ...`, так и `-L` без имени цепочки для всех цепочек таблицы) и актуализированы проверки в `test_collect_diagnostics_read_only_and_handles_missing_stats_or_ipset`.
  - В `tests/test_api.py` в `_FakeDockerRunner` добавлена ветка мока для `iptables -t mangle -L -n -v` без имени цепочки (с сохранением ветки `-L MYNET_STATS` для `snapshot_stats`), а в `test_status_apply_and_diagnostics` добавлены проверки `command`, `ok` и `stdout` секции `iptables_mangle_stats`.
  - Проверены без изменений `webui/js/views/diagnostics.js` и `mynet/net_rules.py`.
- **Результат проверки**:
  - `python -m unittest tests/test_apply_engine.py tests/test_api.py -v` — `Ran 28 tests in 4.457s`, `OK`.
- **Проблемы / блокеры** *(если есть)*:
  - нет
