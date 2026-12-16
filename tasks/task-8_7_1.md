# Задача 8_7_1: Web-UI ч.2 — режимы в `ipsets.js`, блок DNS в `diagnostics.js` и автотесты `test_webui.py`

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_7`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `8_6_1`

## Контекст и цель
Завершить обновление фронтенда Web-UI для `v1.1 / ADR-001`:
1. В `webui/js/views/ipsets.js` — поддержать выбор режима **Статический / Динамический** (`mode: "static" | "dynamic"`), привязку доменных групп (`domain_group_ids`), настройку `dynamic_ttl`, отображение живого счётчика IP и кнопку **«Очистить IP»** (`api.flushIpset`).
2. В `webui/js/views/diagnostics.js` — добавить блок **«Настройки DNS-перехвата»** с глобальным тумблером `enabled`, списком `upstream_servers`, портом `listen_port`, опцией `block_doh_canaries`, статусом `dnsmasq` и вкладкой диагностики `dnsmasq`.
3. Обновить `tests/test_webui.py` для проверки новых файлов и ES-модулей.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/js/views/ipsets.js` — режимы Статический/Динамический, выбор доменных групп, `dynamic_ttl`, кнопка «Очистить IP».
- `webui/js/views/diagnostics.js` — карточка/блок «Настройки DNS-перехвата» (`GET/PUT /api/dns`) + отображение статуса `dnsmasq` и его диагностической секции.
- `tests/test_webui.py` — дополнить автотесты проверкой `domain_groups.js`, кнопки `data-nav="domain-groups"` и отсутствия внешних CDN.

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 4.3, 4.5, 8, 10, 12 `ADR-001`).
- `webui/js/api.js`, `webui/js/ui.js`, `webui/js/main.js`, `webui/js/views/domain_groups.js`, `webui/css/styles.css`.

## Что нужно сделать (ТЗ)
1. **`webui/js/views/ipsets.js`**:
   - Загружать параллельно `api.listIpsets()`, `api.listDomainGroups()` и `api.getDnsSettings()` (или извлекать `dns_enabled` из `listDomainGroups`).
   - В таблице IP-списков:
     - добавить визуальный бейдж режима: **«Статический»** (`static`) или **«Динамический»** (`dynamic`);
     - для `static`: показывать URL/ручные IP, статус обновления и кнопку **«Обновить сейчас»** (`api.refreshIpset`);
     - для `dynamic`: показывать привязанные названия доменных групп (бейджами/списком), `TTL` (например, `24 ч` / `86400 с`), живое число IP в ядре (`entry_count`) и кнопку **«Очистить IP»** (`api.flushIpset` с подтверждением).
     - если есть динамические списки, а DNS-перехват выключен (`!dnsEnabled`) — показать предупреждающий баннер со ссылкой на `#diagnostics`.
   - В модальном окне добавления/редактирования `ipset`:
     - переключатель режима (`mode`: «Статический (URL / IP)» vs «Динамический (Доменные группы)»);
     - при `mode === 'static'`: поля `urls` и `manual_entries` (как сейчас);
     - при `mode === 'dynamic'`:
       - чекбоксы выбора одной или нескольких доменных групп из `domainGroups` (если групп ещё нет — подсказка создать группу на вкладке «Доменные группы»);
       - числовое поле `TTL динамических IP (сек)` (`dynamic_ttl`, по умолчанию `86400`, мин `60`, макс `604800`);
     - корректная отправка payload на `createIpset` / `updateIpset` (`mode`, для `static` — `urls` + `manual_entries`, для `dynamic` — `domain_group_ids` + `dynamic_ttl`).

2. **`webui/js/views/diagnostics.js`**:
   - Добавить секцию **«DNS-перехват (динамические IP-списки)»** (загрузка через `api.getDnsSettings()`, сохранение через `api.updateDnsSettings(payload)`):
     - индикатор runtime-статуса `dnsmasq` (`Запущен (PID ...)` / `Остановлен`, количество привязанных доменов и динамических наборов, `last_error` если есть);
     - **тумблер (checkbox/switch)** «Включить прозрачный DNS-перехват (`dnsmasq` + `REDIRECT :53`)» (`enabled`);
     - поле «Upstream DNS-серверы (IPv4, через запятую или с новой строки)» (`upstream_servers`, по умолчанию `1.1.1.1, 8.8.8.8`);
     - поле «Служебный порт `dnsmasq`» (`listen_port`, по умолчанию `5353`, `1024..65535`);
     - чекбокс «Блокировать DoH canary-домены (`Firefox` / `Safari`)» (`block_doh_canaries`);
     - краткая подсказка про ограничение DoH/Private DNS на клиентах;
     - кнопка «Сохранить и применить».
   - В терминале диагностики (`DIAGNOSTIC_SECTIONS`) добавить вкладку/секцию для `dnsmasq` (соответствующую ключу `"dnsmasq"` из `/api/diagnostics`).

3. **`tests/test_webui.py`**:
   - Проверить наличие `webui/js/views/domain_groups.js`, `data-nav="domain-groups"` в `index.html`, целостность всех импортов ES-модулей, отсутствие внешних CDN.

## Критерии готовности и проверка (Verification)
- [x] В `ipsets.js` удобно создавать/редактировать как статические, так и динамические `ipset`, есть кнопка «Очистить IP».
- [x] В `diagnostics.js` есть блок настроек DNS с тумблером, `upstream_servers`, `listen_port`, `block_doh_canaries` и статусом `dnsmasq`.
- [x] Все тесты в `tests/test_webui.py` проходят.
- Команда проверки: `python -m unittest tests.test_webui -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/js/views/ipsets.js`
  - `webui/js/views/diagnostics.js`
  - `tests/test_webui.py`
  - `tasks/task-8_7_1.md`
- **Что сделано**:
  - В `webui/js/views/ipsets.js` добавлена параллельная загрузка `api.listIpsets()`, `api.listDomainGroups()` и `api.getDnsSettings()`. Реализованы бейджи режимов «Статический» / «Динамический», фильтры `all` / `static` / `dynamic` / `error`, отображение привязанных доменных групп и `TTL` (`formatDynamicTtl`), живого счётчика IP в ядре, кнопка «Очистить IP» (`api.flushIpset` с `confirmModal`), предупреждающий баннер при наличии динамических списков и выключенном DNS-перехвате со ссылкой на `#diagnostics`, а также модальное окно создания/редактирования с переключателем режима `static` / `dynamic`, чек-листом доменных групп с фильтром (и подсказкой со ссылкой при их отсутствии) и валидацией `dynamic_ttl` (`60..604800`).
  - В `webui/js/views/diagnostics.js` добавлена секция «DNS-перехват (динамические IP-списки)» (`api.getDnsSettings()` / `api.updateDnsSettings()`): индикатор runtime-статуса `dnsmasq` (`Запущен (PID ...)` / `Остановлен`, счётчики привязанных доменов и динамических списков, `last_error`), тумблер `enabled`, поля `upstream_servers` (с валидацией IPv4) и `listen_port` (`1024..65535`), чекбокс `block_doh_canaries`, предупреждение об ограничении DoH/Private DNS на клиентах, кнопка «Сохранить и применить». В `DIAGNOSTIC_SECTIONS` добавлена вкладка `dnsmasq`, а в `ENV_DESCRIPTIONS` — переменные `DNS_UPSTREAM_SERVERS`, `DNS_LISTEN_PORT`, `DNS_DYNAMIC_DEFAULT_TTL`.
  - В `tests/test_webui.py` добавлена проверка `js/views/domain_groups.js` в `REQUIRED_WEBUI_FILES`, увеличен минимальный порог JS-модулей до 14, добавлен `test_domain_groups_and_dns_ui_contract` (проверка `data-nav="domain-groups"`, `main.js`, `api.js`, `ipsets.js`, `diagnostics.js`) и маршрут `"/domain-groups"` в `test_spa_fallback_serves_index_html`.
- **Результат проверки**:
  - `python -m unittest tests.test_webui -v` — `Ran 12 tests in 1.193s — OK` (все статические тесты, `node --check`, проверка ES-модулей, отсутствие CDN и интеграционные HTTP-тесты пройдены).
- **Проблемы / блокеры** *(если есть)*:
  - нет
