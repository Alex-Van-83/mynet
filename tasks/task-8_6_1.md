# Задача 8_6_1: Web-UI ч.1 — API-клиент, навигация и вкладка «Доменные группы» (`domain_groups.js`)

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_6`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Реализовать первую часть фронтенда Web-UI (строго без внешних CDN, в едином стиле Stitch и существующих таблиц/модалок по double-click):
- расширить REST API клиент `webui/js/api.js` методами для доменных групп, настроек DNS и очистки динамических `ipset`;
- добавить пункт навигации **«Доменные группы»** в `webui/index.html` и зарегистрировать маршрут в `webui/js/main.js`;
- создать новую вкладку `webui/js/views/domain_groups.js`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/js/api.js` — добавить методы для `/api/domain-groups*`, `/api/dns`, `/api/ipsets/{id}/flush`.
- `webui/index.html` — добавить кнопку навигации `data-nav="domain-groups"` («Доменные группы») в сайдбар (перед «IP-списки»).
- `webui/js/main.js` — импортировать `mountDomainGroups` из `./views/domain_groups.js` и зарегистрировать вкладку `'domain-groups'` в `ROUTES`.
- `webui/js/views/domain_groups.js` — создать полноценную вкладку «Доменные группы».

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 4.5, 8, 10, 12 `ADR-001`).
- `webui/js/views/ipsets.js` — образец структуры таблицы, модалок добавления/редактирования по двойному клику, кнопки «Обновить сейчас», форматирования ошибок и статуса.
- `webui/js/ui.js`, `webui/js/icons.js`, `webui/css/styles.css`.

## Что нужно сделать (ТЗ)
1. **`webui/js/api.js`**:
   - Добавить в объект `api`:
     - `listDomainGroups: () => apiRequest('GET', '/api/domain-groups')`
     - `createDomainGroup: (payload) => apiRequest('POST', '/api/domain-groups', { body: payload })`
     - `updateDomainGroup: (id, payload) => apiRequest('PUT', `/api/domain-groups/${encodeURIComponent(id)}`, { body: payload })`
     - `refreshDomainGroup: (id) => apiRequest('POST', `/api/domain-groups/${encodeURIComponent(id)}/refresh`)`
     - `deleteDomainGroup: (id) => apiRequest('DELETE', `/api/domain-groups/${encodeURIComponent(id)}`)`
     - `flushIpset: (id) => apiRequest('POST', `/api/ipsets/${encodeURIComponent(id)}/flush`)`
     - `getDnsSettings: () => apiRequest('GET', '/api/dns')`
     - `updateDnsSettings: (payload) => apiRequest('PUT', '/api/dns', { body: payload })`

2. **`webui/index.html`**:
   - В `<nav class="sidebar-nav">` перед кнопкой `data-nav="ipsets"` добавить кнопку `<button type="button" class="nav-item" data-nav="domain-groups">` с аккуратной inline SVG-иконкой (глобус/домен, без внешних CDN) и подписью `<span>Доменные группы</span>`.

3. **`webui/js/main.js`**:
   - Импортировать `mountDomainGroups` из `./views/domain_groups.js`.
   - Добавить в `ROUTES`:
     ```js
     'domain-groups': {
       title: 'Доменные группы',
       mount: mountDomainGroups,
       autoRefreshMs: 30000,
     },
     ```
   - В `flattenWarnings` (`prefixByGroup`) добавить `domain_groups: 'Доменная группа'`, `dns: 'DNS'`.

4. **`webui/js/views/domain_groups.js`**:
   - Экспортировать `mountDomainGroups(container, ctx)` в точном стиле `webui/js/views/ipsets.js` (возвращает `{ refresh, unmount }`).
   - Отображение:
     - Если `dns_enabled === false` (из ответа `GET /api/domain-groups` или `GET /api/dns`) — показать ненавязчивый информационный баннер-предупреждение: «DNS-перехват выключен — динамическое пополнение IP-списков не активно. Включите его в разделе «Диагностика → Настройки DNS».» со ссылкой/кнопкой перехода в `#diagnostics`.
     - Единая полноширинная таблица доменных групп:
       - Название + ID (`dg_...`)
       - Источники (кол-во URL + кол-во ручных доменов)
       - Всего доменов (`domain_count`)
       - Статус загрузки (время `last_update_at`, ошибка `last_error` если есть)
       - Действия: кнопка «Обновить сейчас» (если есть URL), «Редактировать», «Удалить».
     - Поддержка **двойного клика** по строке таблицы для открытия модального окна редактирования (как в `ipsets.js`).
     - Кнопка **«Добавить доменную группу»** → центрированное модальное окно:
       - поле «Название» (`name`);
       - многострочное поле «URL списков доменов» (`urls`, по одному на строку);
       - многострочное поле «Ручные домены» (`manual_domains`, по одному на строку, с подсказкой о поддержке `*.example.com`, `.example.com`, `domain:example.com`, `full:example.com`);
       - валидация, сохранение (`createDomainGroup` / `updateDomainGroup`), тосты, обработка `409 Conflict` при удалении с показом списка использующих IP-списков.

## Критерии готовности и проверка (Verification)
- [x] Ноль внешних CDN и сторонних ссылок.
- [x] Все новые методы добавлены в `webui/js/api.js` с точными путями из `docs/specification.md`.
- [x] Вкладка «Доменные группы» подключена в `index.html` и `main.js`, открывается по `#domain-groups`.
- [x] `domain_groups.js` реализует CRUD, «Обновить сейчас», двойной клик для редактирования и баннер при выключенном DNS-перехвате.
- Команда проверки: проверка синтаксиса JS / целостности ES-модулей (`python -m unittest tests.test_webui -v`, при наличии `node` можно дополнительно `node --check webui/js/api.js webui/js/main.js webui/js/views/domain_groups.js`).

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/js/api.js`
  - `webui/index.html`
  - `webui/js/main.js`
  - `webui/js/views/domain_groups.js` (создан)
  - `tasks/task-8_6_1.md`
- **Что сделано**:
  - В `webui/js/api.js` добавлены методы REST API клиента: `listDomainGroups`, `createDomainGroup`, `updateDomainGroup`, `refreshDomainGroup`, `deleteDomainGroup`, `flushIpset`, `getDnsSettings`, `updateDnsSettings`.
  - В `webui/index.html` добавлен пункт навигации `data-nav="domain-groups"` («Доменные группы») с inline SVG-иконкой глобуса перед пунктом «IP-списки».
  - В `webui/js/main.js` подключён `mountDomainGroups` из `./views/domain_groups.js`, зарегистрирован маршрут `'domain-groups'` (`autoRefreshMs: 30000`) и добавлены префиксы `domain_groups: 'Доменная группа'` и `dns: 'DNS'` в `flattenWarnings`.
  - Создана вкладка `webui/js/views/domain_groups.js` в стиле `ipsets.js`: информационный баннер-предупреждение при `dns_enabled === false` с переходом в `#diagnostics`, поиск и фильтр-чипы, полноширинная таблица доменных групп (название + ID, источники URL/ручные, `domain_count`, статус загрузки с `last_update_at` и `last_error`), кнопка «Обновить сейчас» (только при наличии URL), редактирование по кнопке и двойному клику по строке, модальное окно создания/редактирования с валидацией и подсказками по форматам доменов (`*.example.com`, `.example.com`, `domain:example.com`, `full:example.com`), удаление с обработкой `409 Conflict` и выводом использующих IP-списков.
- **Результат проверки**:
  - `node --check webui/js/api.js; node --check webui/js/main.js; node --check webui/js/views/domain_groups.js` — успешно (exit code 0).
  - `python -m unittest tests.test_webui -v` — 11 из 11 тестов пройдены (`OK`), включая проверку отсутствия внешних CDN, целостность ES-модулей, `node --check` и HTTP-раздачу статики.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
