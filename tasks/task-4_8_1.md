# Задача 4_8_1: Главный контроллер и роутер SPA (`webui/js/main.js`)

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_8`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `4_4_1`, `4_5_1`, `4_6_1`, `4_7_1`

## Контекст и цель
Связать все модули фронтенда (`api.js`, `ui.js`, `icons.js` и 8 экранов в `webui/js/views/`) в единое живое одностраничное приложение (`webui/js/main.js`), обеспечив проверку сессии при старте, переключение вкладок с сохранением маршрута в URL hash, глобальную кнопку «Применить правила», живой индикатор статуса Amnezia и предупреждений, умное автообновление (с паузой на открытой модалке и скрытой вкладке браузера), адаптивное мобильное меню и безопасный выход.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/js/main.js` — главный входной ES-модуль SPA.

### Файлы только для чтения (контекст):
- `webui/index.html` — точные `id` и `data-nav` контейнеров (`#login-root`, `#app-shell`, `#sidebar`, `#sidebar-backdrop`, `#sidebar-amnezia-status`, `#btn-logout`, `#btn-mobile-menu`, `#topbar-title`, `#topbar-warnings`, `#btn-global-apply`, `#topbar-refresh-indicator`, `#view-root`, `#modal-root`, `#toast-root`).
- `webui/js/api.js`, `webui/js/ui.js`, `webui/js/icons.js` — контракты утилит и API.
- `webui/js/views/login.js`, `dashboard.js`, `tunnels.js`, `tables.js`, `ipsets.js`, `routes.js`, `clients.js`, `diagnostics.js` — точные сигнатуры экспортируемых функций `mount*`.

## Что нужно сделать (ТЗ)
Реализовать `webui/js/main.js`:

1. **Карта разделов (`ROUTES`)**:
   - `dashboard` -> `{ title: 'Дашборд и мониторинг', mount: mountDashboard, autoRefreshMs: 15000 }`
   - `tunnels` -> `{ title: 'Туннели', mount: mountTunnels, autoRefreshMs: 15000 }`
   - `tables` -> `{ title: 'Таблицы балансировки', mount: mountTables, autoRefreshMs: 15000 }`
   - `ipsets` -> `{ title: 'IP-списки', mount: mountIpsets, autoRefreshMs: 30000 }`
   - `routes` -> `{ title: 'Маршруты', mount: mountRoutes, autoRefreshMs: 30000 }`
   - `clients` -> `{ title: 'Клиенты', mount: mountClients, autoRefreshMs: 15000 }`
   - `diagnostics` -> `{ title: 'Диагностика и настройки', mount: mountDiagnostics, autoRefreshMs: 0 }` (диагностику обновлять вручную, чтобы не сбрасывать выделение текста в терминале).

2. **Инициализация и аутентификация**:
   - Вставить SVG-иконки (`icon(...)`) в статические слоты навигации/кнопок `index.html` (если они обозначены `data-icon="..."`) или отрисовать иконки сайдбара/топбара.
   - Зарегистрировать `setUnauthorizedHandler(() => handleSessionExpired())` — при получении `401` на любом защищённом запросе останавливает автообновление, закрывает модалки, показывает тост «Сессия истекла. Выполните вход повторно.» и переключает на экран авторизации.
   - При загрузке страницы (`DOMContentLoaded` или сразу, т.к. ES-модуль `defer`): вызвать `api.me()`.
     - Если сессия валидна -> показать `#app-shell`, скрыть `#login-root`, запустить `refreshGlobalStatus()`, открыть вкладку из `window.location.hash` (или `dashboard` по умолчанию).
     - Если `401` -> скрыть `#app-shell`, показать `#login-root` и смонтировать `mountLogin(loginRoot, { onSuccess })`.

3. **Роутинг и жизненный цикл экранов**:
   - Функция `navigate(tabId)`:
     - Валидирует `tabId` (фоллбэк `'dashboard'`).
     - Размонтирует предыдущий экран (`currentView?.unmount?.()`), сбрасывает текущий таймер автообновления.
     - Обновляет `window.location.hash = '#' + tabId` (без бесконечного цикла на `hashchange`), подсвечивает активный `.nav-item[data-nav]`, обновляет `#topbar-title` и `document.title`.
     - Закрывает мобильный сайдбар (если открыт).
     - Монтирует новый экран: `currentView = route.mount(viewRoot, ctx)`, где `ctx = { navigate, refreshGlobalStatus, getStatusCache }`.
     - Запускает таймер автообновления (если `route.autoRefreshMs > 0`).
   - Обработка `window.addEventListener('hashchange', ...)` — переключение вкладки по навигации браузера (Назад/Вперёд).

4. **Умное автообновление**:
   - Интервал обновляет активный экран вызовом `currentView.refresh(true)` (тихое обновление) + периодически `refreshGlobalStatus()`.
   - Пропускает тик автообновления, если:
     - `document.hidden === true` (вкладка браузера неактивна);
     - открыто модальное окно (`#modal-root` не пуст), чтобы не мешать пользователю заполнять форму;
     - предыдущий запрос обновления ещё выполняется (защита от наложения запросов).
   - При возврате на вкладку браузера (`visibilitychange` -> visible) выполняет разовое тихое обновление.

5. **Глобальные элементы управления (топбар и сайдбар)**:
   - **`refreshGlobalStatus()`**: вызывает `api.getStatus()`, кеширует результат в `statusCache`, обновляет:
     - `#sidebar-amnezia-status`: зелёная точка + имя контейнера (например, `amnezia-awg2`) и подсеть, или красная точка «Amnezia недоступна».
     - `#topbar-warnings`: если `status.warnings?.length > 0`, показывает кликабельный warning-бейдж с количеством предупреждений (клик переводит в `diagnostics`).
   - **Кнопка «Применить правила» (`#btn-global-apply`)**: блокируется на время запроса, вызывает `api.apply()`, показывает тост об успехе (или предупреждении, если в `res.apply.warnings`/`errors` есть замечания), затем обновляет текущий экран `currentView?.refresh?.(true)` и `refreshGlobalStatus()`.
   - **Кнопка «Выйти» (`#btn-logout`)**: вызывает `api.logout()`, очищает состояние и переключает на `mountLogin`.
   - **Мобильное меню**: `#btn-mobile-menu` открывает/закрывает `#sidebar` и `#sidebar-backdrop`; клик по `#sidebar-backdrop` или пункту меню закрывает drawer.

## Критерии готовности и проверка (Verification)
- [x] Создан `webui/js/main.js`, корректно импортирующий все 8 модулей из `webui/js/views/` и утилиты `api.js`, `ui.js`, `icons.js`.
- [x] Соответствие всех DOM-селекторов реальным элементам `webui/index.html` проверено по файлу.
- [x] Все имена экспортов и сигнатуры `mount*` совпадают с реальными файлами `webui/js/views/*.js`.
- [x] Команда проверки: проверка синтаксиса `node --check webui/js/main.js` (при наличии `node`) и проверка Python-скриптом всех `import ... from '...'` путей на существование целевых файлов и соответствие экспортируемых имён.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/js/main.js` (создан)
  - `tasks/task-4_8_1.md` (обновлён статус и отчёт)
- **Что сделано**:
  - Реализован главный SPA-контроллер и роутер `webui/js/main.js`, связывающий `api.js`, `ui.js`, `icons.js` и все 8 модулей экранов (`login.js`, `dashboard.js`, `tunnels.js`, `tables.js`, `ipsets.js`, `routes.js`, `clients.js`, `diagnostics.js`).
  - Настроена карта разделов `ROUTES` с точными заголовками, функциями монтирования `mount*` и интервалами автообновления (`15s` для `dashboard`/`tunnels`/`tables`/`clients`, `30s` для `ipsets`/`routes`, `0` / ручной режим для `diagnostics`).
  - Реализована проверка сессии при старте (`api.me()`), глобальный перехват `401` через `setUnauthorizedHandler` (остановка автообновления, закрытие модалок/confirm-диалогов, тост об истечении сессии и переход на `mountLogin`) и безопасный выход (`#btn-logout`).
  - Реализован hash-роутинг (`navigate`, `hashchange` без циклов, подсветка `.nav-item[data-nav]`, обновление `#topbar-title` и `document.title`) с передачей `ctx = { navigate, refreshGlobalStatus, refreshStatus, getStatusCache }` (алиас `refreshStatus` обеспечивает совместимость с `clients.js` и `diagnostics.js`).
  - Реализовано умное автообновление с паузой при `document.hidden`, открытой модалке (`#modal-root` не пуст) и защите от наложения запросов, индикатором состояния в `#topbar-refresh-indicator` и разовым тихим обновлением по `visibilitychange`.
  - Реализованы глобальный статус Amnezia в `#sidebar-amnezia-status`, кликабельный счётчик предупреждений в `#topbar-warnings` (поддерживает словарь `{ interfaces, routes }` из `store.collect_warnings()` и массивы, клик ведёт на `diagnostics`), глобальная кнопка «Применить правила» (`#btn-global-apply`) и адаптивное мобильное меню (`#btn-mobile-menu`, `#sidebar`, `#sidebar-backdrop`, закрытие по `Escape`).
- **Результат проверки**:
  - `node --check webui/js/main.js` — успешно (exit code `0`).
  - Python-скрипт проверки импортов/экспортов/DOM ID/маршрутов: подтверждены все 11 импортируемых модулей и 16 экспортируемых символов, все 13 DOM ID в `webui/index.html`, точное совпадение 7 ключей `ROUTES` с `data-nav`, отсутствие внешних CDN/HTTP(S) ссылок.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
