# Задача 4_1_1: Каркас SPA, CSS-тема Stitch без CDN, UI-компоненты, SVG-иконки и REST API клиент

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_1`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Нужно создать фундамент автономного русскоязычного Web-UI MyNet в каталоге `webui/`, полностью свободный от внешних CDN-зависимостей (0 запросов к `https://cdn.tailwindcss.com`, `fonts.googleapis.com` и любым внешним доменам — интерфейс работает внутри закрытого VPN).

Визуальный стиль строго повторяет утверждённый дизайн Stitch (`MyNet Web-UI`):
- Тёмная графитовая тема: фон `#0B0F17`, карточки `#121826`, модалки/hover `#182032`, бордеры `#1F2937`, акцент `#38BDF8`, `ONLINE`/`OK` `#10B981`, `OFFLINE`/`DROP`/`Kill-Switch` `#EF4444`, предупреждения `#F59E0B`, текст `#F8FAFC` / `#94A3B8` / `#64748B`.
- Локальные системные шрифты (sans-serif и monospace с `font-variant-numeric: tabular-nums` для IP/CIDR/метрик).
- Единообразные переиспользуемые компоненты для всех 5 сущностей (Туннели, Таблицы, IP-списки, Маршруты, Клиенты): полноширинная таблица с панелью поиска/фильтров и подсказкой двойного клика, центрированное модальное окно (`openModal`), диалог подтверждения (`confirmModal`), тосты (`showToast`), форматтеры и клиент ко всем 26 REST API эндпоинтам.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/favicon.svg` — локальная SVG-иконка вкладки браузера (щит/маршрутизатор MyNet в цветах `#0B0F17` / `#38BDF8`).
- `webui/index.html` — точка входа SPA с подключением локальных `/css/styles.css`, `/favicon.svg` и `<script type="module" src="/js/main.js"></script>`.
- `webui/css/styles.css` — полная система дизайна MyNet (CSS-переменные, layout sidebar+topbar, адаптивность desktop+mobile, карточки KPI, унифицированные полноширинные таблицы, фильтры-чипсы, тумблеры, бейджи, центрированные модальные окна, формы, тосты, терминальный просмотрщик диагностики, графики).
- `webui/js/icons.js` — каталог локальных inline SVG-иконок и хелпер `icon(name, className)`.
- `webui/js/api.js` — HTTP-клиент `fetch` с `credentials: 'same-origin'`, `ApiError`, обработкой `401` и методами для всех 26 эндпоинтов `/api/*`.
- `webui/js/ui.js` — утилиты UI: экранирование HTML, модальные окна, диалог подтверждения, тосты, форматтеры чисел/байт/скорости/времени/RTT, бейджи статусов, форматирование ошибок API, обработчик двойного клика по строкам таблицы.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 7, 8, 9, 10 (требования к Web-UI и полный контракт 26 эндпоинтов REST API).
- `mynet/api.py` — точные пути, методы, query-параметры и форматы ответов/ошибок REST API.

## Что нужно сделать (ТЗ)

### 1. `webui/favicon.svg` и `webui/index.html`
1. Создать `webui/favicon.svg` — аккуратный SVG-значок MyNet (тёмный фон `#0B0F17`, акцентный контур щита/узлов `#38BDF8`).
2. Создать `webui/index.html`:
   - `<!DOCTYPE html>`, `<html lang="ru">`, `<meta charset="utf-8">`, `<meta name="viewport" content="width=device-width, initial-scale=1">`, `<title>MyNet — Управление маршрутизацией AmneziaWG</title>`.
   - Подключить **только** локальные ресурсы: `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`, `<link rel="stylesheet" href="/css/styles.css">`, `<script type="module" src="/js/main.js"></script>`.
   - **ЗАПРЕЩЕНО** использовать любые `http://` или `https://` URL (кроме возможных нейтральных плейсхолдеров в тексте, но в `index.html` и `styles.css` их не должно быть вообще).
   - Разметить корневые контейнеры:
     - `#login-root` (скрыт по умолчанию, используется экраном авторизации)
     - `#app-shell` (скрыт до успешной проверки `/api/auth/me`):
       - левый `#sidebar` (логотип MyNet, 7 пунктов навигации с `data-nav`: `dashboard`, `tunnels`, `tables`, `ipsets`, `routes`, `clients`, `diagnostics`, внизу блок статуса связи с Amnezia `#sidebar-amnezia-status` и кнопка выхода `#btn-logout`);
       - мобильный backdrop `#sidebar-backdrop`;
       - основная область `.app-main`: верхняя панель `.topbar` (кнопка мобильного меню `#btn-mobile-menu`, заголовок активного раздела `#topbar-title`, бейдж предупреждений `#topbar-warnings`, кнопка `#btn-global-apply` «Применить правила», индикатор автообновления `#topbar-refresh-indicator`) и контейнер текущего экрана `<main id="view-root" class="view-root"></main>`.
     - `#modal-root` — слой для центрированных модальных окон.
     - `#toast-root` — слой для всплывающих уведомлений (правый нижний угол).

### 2. `webui/css/styles.css`
Реализовать чистую, визуально аккуратную и современную тёмную тему по утверждённому дизайну Stitch:
1. CSS custom properties (`:root`):
   - `--bg-canvas: #0B0F17;`
   - `--bg-surface: #121826;`
   - `--bg-elevated: #182032;`
   - `--bg-input: #0F1523;`
   - `--border: #1F2937;`
   - `--border-strong: #334155;`
   - `--text-primary: #F8FAFC;`
   - `--text-secondary: #94A3B8;`
   - `--text-muted: #64748B;`
   - `--accent: #38BDF8;`
   - `--accent-hover: #0EA5E9;`
   - `--accent-soft: rgba(56, 189, 248, 0.14);`
   - `--success: #10B981;`
   - `--success-soft: rgba(16, 185, 129, 0.14);`
   - `--danger: #EF4444;`
   - `--danger-soft: rgba(239, 68, 68, 0.14);`
   - `--warning: #F59E0B;`
   - `--warning-soft: rgba(245, 158, 11, 0.14);`
   - `--font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;`
   - `--font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;`
2. Стили для всех блоков и экранов:
   - `.login-screen`, `.login-card`, `.login-logo`, `.password-field` (с кнопкой показа/скрытия пароля).
   - `.app-shell`, `.sidebar` (фиксированная 248px на desktop, slide-over drawer при `@media (max-width: 960px)`), `.nav-item`, `.nav-item.active`, `.topbar`, `.view-root`.
   - Заголовок раздела `.page-header` (заголовок, подзаголовок, кнопки действий справа — включая `.btn-primary` «+ Добавить ...»).
   - Панель инструментов унифицированной таблицы `.table-toolbar`: поле поиска `.search-box`, чипсы фильтров `.filter-chips` / `.chip.active`, подсказка `.dblclick-hint` («Двойной клик по строке — редактировать»).
   - Полноширинная карточка таблицы `.table-card`, `.table-wrap` (горизонтальный скролл на мобильных), `table.data-table` (единый вид на всех 5 вкладках, `tbody tr[data-row-id]` с `cursor: pointer`, подсветкой hover `#182032`, мягким разделителем `#1F2937`, `.row-disabled`, `.row-system-default` для закреплённой нижней строки правила по умолчанию).
   - `.kpi-grid` (4 колонки на desktop, 2 на tablet, 1 на mobile), `.kpi-card`, `.dashboard-grid`, `.panel-card`, `.chart-box`, `.chart-tooltip`, `.time-range-tabs`.
   - Кнопки (`.btn`, `.btn-primary`, `.btn-secondary`, `.btn-danger`, `.btn-ghost`, `.btn-icon`, `.btn-sm`, состояние `:disabled` и спиннер `.spinner`).
   - Бейджи статусов (`.badge`, `.badge-online`, `.badge-offline`, `.badge-disabled`, `.badge-warning`, `.badge-accent`, `.badge-neutral`, `.badge-danger`) с точкой-индикатором `.status-dot`.
   - Тумблер `.toggle-switch` (доступный `<label>` + `<input type="checkbox">`).
   - Центрированное модальное окно `.modal-backdrop`, `.modal-dialog` (размеры `.modal-sm`, `.modal-md`, `.modal-lg`), `.modal-header`, `.modal-body` (с прокруткой при длинной форме), `.modal-footer`.
   - Элементы форм: `.form-group`, `.form-row`, `.form-label`, `.form-input`, `.form-textarea`, `.form-select`, `.form-hint`, `.form-error`, `.alert-banner` (warning/danger/info), `.checklist-box` (список чекбоксов с поиском для выбора туннелей/клиентов/IP-списков в модалках), `.file-drop-row`.
   - Диагностический терминал: `.diag-tabs`, `.diag-terminal` (моноширинный блок `#070B12` с `overflow: auto`, кнопкой копирования).
   - Тосты `.toast-container`, `.toast`, `.toast-success`, `.toast-error`, `.toast-warning`, `.toast-info`.
   - Классы утилит: `.mono` (`font-family: var(--font-mono); font-variant-numeric: tabular-nums;`), `.text-muted`, `.text-danger`, `.text-success`, `.text-warning`, `.hidden`, `.empty-state`, `.loading-state`.

### 3. `webui/js/icons.js`
Экспортировать `ICONS` и функцию `icon(name, className = '')`:
- Все иконки — чистые inline SVG (`viewBox="0 0 24 24"`, `fill="none"`, `stroke="currentColor"`, `stroke-width="1.8"`, `stroke-linecap="round"`, `stroke-linejoin="round"`).
- Обязательный набор имён: `shield`, `dashboard`, `tunnel`, `table`, `list`, `route`, `clients`, `terminal`, `plus`, `edit`, `trash`, `refresh`, `sync`, `play`, `logout`, `search`, `close`, `check`, `alert`, `warning`, `copy`, `upload`, `eye`, `eyeOff`, `menu`, `lock`, `key`, `activity`, `cpu`, `globe`, `killSwitch`, `info`.

### 4. `webui/js/api.js`
Реализовать и экспортировать:
- `class ApiError extends Error`: поля `status`, `code`, `details`, `message`.
- `setUnauthorizedHandler(handler)` — сохраняет обработчик `401`.
- `apiRequest(method, path, { body, query, skipAuthRedirect = false } = {})`:
  - Собирает query-строку (пропуская `null`/`undefined`/`''`).
  - Отправляет `fetch(url, { method, credentials: 'same-origin', headers, body })`.
  - Парсит JSON (с безопасным фоллбэком, если тело не JSON).
  - При `!res.ok`: если `res.status === 401 && !skipAuthRedirect`, вызывает зарегистрированный `unauthorizedHandler`; бросает `new ApiError(data?.error || ..., { status: res.status, code: data?.code || 'HTTP_ERROR', details: data?.details || {} })`.
  - При сетевом сбое бросает `new ApiError('Нет связи с сервером MyNet. Проверьте VPN-подключение.', { status: 0, code: 'NETWORK_ERROR' })`.
- Экспортировать объект `api` со всеми 26 методами (строго с такими именами, чтобы их импортировали модули `views/*.js` и `main.js`):
  - `health()` -> `GET /api/health` (`skipAuthRedirect: true`)
  - `login(password)` -> `POST /api/auth/login` (`body: { password }`, `skipAuthRedirect: true`)
  - `logout()` -> `POST /api/auth/logout` (`skipAuthRedirect: true`)
  - `me()` -> `GET /api/auth/me` (`skipAuthRedirect: true`)
  - `changePassword(currentPassword, newPassword)` -> `POST /api/auth/password`
  - `getDashboard()` -> `GET /api/dashboard`
  - `getMetricsTunnels()` -> `GET /api/metrics/tunnels`
  - `getMetricsClients()` -> `GET /api/metrics/clients`
  - `getMetricsRoutes()` -> `GET /api/metrics/routes`
  - `getMetricsSystem()` -> `GET /api/metrics/system`
  - `getMetricsHistory(params)` -> `GET /api/metrics/history` (`query: params`)
  - `listClients()` -> `GET /api/clients`
  - `syncClients()` -> `POST /api/clients/sync`
  - `listInterfaces()` -> `GET /api/interfaces`
  - `createInterface(payload)` -> `POST /api/interfaces`
  - `updateInterface(id, payload)` -> `PUT /api/interfaces/${encodeURIComponent(id)}`
  - `toggleInterface(id, enabled)` -> `PATCH /api/interfaces/${encodeURIComponent(id)}/toggle` (`body: enabled === undefined ? {} : { enabled }`)
  - `deleteInterface(id)` -> `DELETE /api/interfaces/${encodeURIComponent(id)}`
  - `listTables()` -> `GET /api/tables`
  - `createTable(payload)` -> `POST /api/tables`
  - `updateTable(id, payload)` -> `PUT /api/tables/${encodeURIComponent(id)}`
  - `deleteTable(id)` -> `DELETE /api/tables/${encodeURIComponent(id)}`
  - `listIpsets()` -> `GET /api/ipsets`
  - `createIpset(payload)` -> `POST /api/ipsets`
  - `updateIpset(id, payload)` -> `PUT /api/ipsets/${encodeURIComponent(id)}`
  - `refreshIpset(id)` -> `POST /api/ipsets/${encodeURIComponent(id)}/refresh`
  - `deleteIpset(id)` -> `DELETE /api/ipsets/${encodeURIComponent(id)}`
  - `listRoutes()` -> `GET /api/routes`
  - `createRoute(payload)` -> `POST /api/routes`
  - `updateRoute(id, payload)` -> `PUT /api/routes/${encodeURIComponent(id)}`
  - `toggleRoute(id, enabled)` -> `PATCH /api/routes/${encodeURIComponent(id)}/toggle` (`body: enabled === undefined ? {} : { enabled }`)
  - `deleteRoute(id)` -> `DELETE /api/routes/${encodeURIComponent(id)}`
  - `getStatus()` -> `GET /api/status`
  - `apply()` -> `POST /api/apply`
  - `getDiagnostics()` -> `GET /api/diagnostics`

### 5. `webui/js/ui.js`
Реализовать и экспортировать все указанные функции (именно под этими именами):
- `escapeHtml(value)` — безопасное экранирование `& < > " '`.
- `showToast(message, type = 'info', durationMs = 4500)` — добавляет тост в `#toast-root`, автоскрытие + кнопка закрытия.
- `openModal({ title, subtitle = '', bodyHtml, footerHtml = '', size = 'md', onMount })` — рендерит центрированное модальное окно в `#modal-root`, закрытие по крестику, клику на backdrop или `Escape`, возвращает `{ el, close }`. Вызывает `onMount({ el, close })`, если передан.
- `closeModal()` — закрывает открытую модалку и снимает обработчик `Escape`.
- `confirmModal({ title, message, details = '', confirmText = 'Удалить', cancelText = 'Отмена', danger = true })` — возвращает `Promise<boolean>`.
- Форматтеры:
  - `formatBytes(bytes)` — Б / КБ / МБ / ГБ / ТБ.
  - `formatMbps(mbps)` — например `0.00 Мбит/с`, `14.5 Мбит/с`.
  - `formatDuration(seconds)` — например `12 с`, `5 мин 10 с`, `2 ч 15 мин`, `3 д 4 ч`.
  - `formatHandshakeAge(ageSec)` — если `null`/`undefined` -> `'Нет рукопожатия'`, иначе `${formatDuration(ageSec)} назад`.
  - `formatDateTime(isoOrUnix)` — принимает ISO-строку или Unix timestamp (секунды), возвращает `ДД.ММ.ГГГГ, ЧЧ:ММ:СС` (или `'—'`).
  - `formatRelativeTime(isoOrUnix)` — `'только что'`, `'N мин назад'`, `'N ч назад'` или дату.
  - `formatRtt(rttMs)` — `${Number(rttMs).toFixed(1)} мс` или `'—'`.
  - `formatPercent(pct)` — `${Number(pct).toFixed(1)}%` или `'—'`.
- `statusBadge(status)` — HTML-строка бейджа для `ONLINE`, `OFFLINE`, `DISABLED`, `ACTIVE`, `KILL_SWITCH`, `REMOVED`, `ERROR`, `OK`, `DIRECT`, `DROP`, `TABLE`.
- `formatApiError(err)` — извлекает человекочитаемую ошибку на русском; если `err.details?.used_by` (массив), добавляет перечень зависимых сущностей.
- `copyToClipboard(text)` — копирует через `navigator.clipboard.writeText` с фоллбэком на временный `textarea`.
- `debounce(fn, delayMs = 200)`.
- `renderEmptyState({ iconName = 'info', title, description = '', actionHtml = '' })`.
- `renderLoadingState(text = 'Загрузка данных...')`.
- `bindTableRowDoubleClick(tbodyEl, onDblClick)` — слушает `dblclick` на `tbodyEl`, ищет `tr[data-row-id]`, игнорирует клики внутри `button, a, input, select, textarea, label, .toggle-switch, .row-actions`, и вызывает `onDblClick(rowId)`.

## Критерии готовности и проверка (Verification)
- [x] Созданы все 6 файлов из Scope (`webui/favicon.svg`, `webui/index.html`, `webui/css/styles.css`, `webui/js/icons.js`, `webui/js/api.js`, `webui/js/ui.js`).
- [x] В файлах нет ни одной внешней ссылки на CDN (`http://`, `https://`, `fonts.googleapis`, `cdn.tailwindcss`).
- [x] Все экспортируемые имена в `icons.js`, `api.js`, `ui.js` точно соответствуют контракту в ТЗ.
- [x] Команда проверки: проверить отсутствие `http://`/`https://` и синтаксис JS (если доступен `node`, выполнить `node --check webui/js/icons.js webui/js/api.js webui/js/ui.js`, плюс Python-проверка кодировки UTF-8 и отсутствия внешних ссылок).

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/favicon.svg` (создан)
  - `webui/index.html` (создан)
  - `webui/css/styles.css` (создан)
  - `webui/js/icons.js` (создан)
  - `webui/js/api.js` (создан)
  - `webui/js/ui.js` (создан)
- **Что сделано**:
  - Создана локальная SVG-иконка `webui/favicon.svg` в цветовой палитре `#0B0F17` / `#38BDF8` / `#10B981`.
  - Создан каркас SPA `webui/index.html` на русском языке с подключением только локальных ассетов (`/favicon.svg`, `/css/styles.css`, `/js/main.js`) и всеми требуемыми контейнерами (`#login-root`, `#app-shell`, `#sidebar`, `#sidebar-backdrop`, 7 пунктов `data-nav`, `#sidebar-amnezia-status`, `#btn-logout`, `#btn-mobile-menu`, `#topbar-title`, `#topbar-warnings`, `#topbar-refresh-indicator`, `#btn-global-apply`, `#view-root`, `#modal-root`, `#toast-root`).
  - Реализована полная локальная CSS-тема Stitch (`webui/css/styles.css`) без внешних CDN и шрифтов: CSS-переменные, экран входа, адаптивный layout sidebar+topbar (desktop/tablet/mobile), унифицированные полноширинные таблицы с панелью поиска/фильтров и строками двойного клика, KPI-карточки, панели графиков, кнопки, бейджи, тумблеры, центрированные модальные окна, формы/чек-листы/алерты, диагностический терминал и тосты.
  - Создан каталог локальных inline SVG-иконок `webui/js/icons.js` (`ICONS` со всеми 32 обязательными иконками и хелпер `icon(name, className)`).
  - Реализован REST API клиент `webui/js/api.js` (`ApiError`, `setUnauthorizedHandler`, `apiRequest`, `api` со всеми 35 методами, покрывающими весь контракт 26 эндпоинтов из `mynet/api.py`, с `credentials: 'same-origin'` и обработкой `401`/сетевых сбоев).
  - Реализованы переиспользуемые UI-утилиты `webui/js/ui.js` (`escapeHtml`, `showToast`, `openModal`, `closeModal`, `confirmModal`, `formatBytes`, `formatMbps`, `formatDuration`, `formatHandshakeAge`, `formatDateTime`, `formatRelativeTime`, `formatRtt`, `formatPercent`, `statusBadge`, `formatApiError`, `copyToClipboard`, `debounce`, `renderEmptyState`, `renderLoadingState`, `bindTableRowDoubleClick`).
- **Результат проверки**:
  - `node --check webui/js/icons.js`, `webui/js/api.js`, `webui/js/ui.js` (Node `v24.19.0`) — успешно (код 0).
  - Проверка ESM-импортов через `node --input-type=module` — подтверждены все 32 иконки в `ICONS`, все 35 методов `api`, все 20 экспортов `ui.js`, проверена работа форматтеров и `formatApiError`.
  - Python-проверка UTF-8, отсутствия `https://`, `fonts.googleapis`, `cdn.tailwindcss`, `http://` (в `index.html`, `styles.css`, `js/*.js` — 0 вхождений; в `favicon.svg` присутствует только стандартный XML-неймспейс SVG) и наличия всех обязательных DOM ID и CSS-классов — успешно (`ALL CHECKS PASSED`, `HTML & CSS CONTRACT CHECK PASSED`).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
