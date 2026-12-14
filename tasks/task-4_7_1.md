# Задача 4_7_1: Вкладки «Клиенты» (`clients.js`) и «Диагностика и настройки» (`diagnostics.js`)

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_7`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `4_1_1`

## Контекст и цель
Реализовать заключительные две вкладки Web-UI по утверждённому дизайну Stitch:
1. **«Клиенты» (`webui/js/views/clients.js`)** — строго та же унифицированная полноширинная таблица, что на вкладках Туннели/Таблицы/IP-списки/Маршруты (**БЕЗ верхнего ряда KPI-карточек** — пользователь явно утвердил чистый унифицированный табличный вид), с кнопкой синхронизации с Amnezia (`POST /api/clients/sync`) и read-only модалкой деталей клиента при двойном клике по строке.
2. **«Диагностика и настройки» (`webui/js/views/diagnostics.js`)** — статус связи с контейнером Amnezia и автообнаруженные параметры, таблица активных переменных окружения, блок последнего применения правил (`last_apply` + кнопка «Применить правила»), интерактивный терминал сетевой диагностики по вкладкам (`GET /api/diagnostics`) с копированием вывода, а также форма смены пароля администратора (`POST /api/auth/password`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/js/views/clients.js` — вкладка «Клиенты» + read-only модалка деталей клиента по двойному клику.
- `webui/js/views/diagnostics.js` — вкладка «Диагностика и настройки».

### Файлы только для чтения (контекст):
- `webui/js/api.js`, `webui/js/ui.js`, `webui/js/icons.js` — готовые модули из `4_1_1`.
- `mynet/api.py` (строки 542–564, 825–927) — точные контракты `/api/clients*`, `/api/status`, `/api/apply`, `/api/diagnostics`, `/api/auth/password`.
- `mynet/apply_engine.py` (строки 704–760) — точные ключи секций `diagnostics.sections`: `awg_show`, `ipset_summary`, `iptables_mangle`, `iptables_mangle_stats`, `iptables_filter`, `iptables_nat`, `ip_rule`, `ip_route_main`, `ip_route_mynet_tables`.

## Что нужно сделать (ТЗ)

### 1. `webui/js/views/clients.js`
Экспортировать `export function mountClients(container, ctx)`:
1. **Шапка и панель фильтров (единый стиль, БЕЗ KPI-карточек сверху)**:
   - Заголовок: «Клиенты», подзаголовок: «Устройства AmneziaWG, автоматически синхронизированные из `clientsTable`».
   - Справа: кнопка «Синхронизировать с Amnezia» (`.btn-primary`, `icon('sync')`, вызывает `api.syncClients()`).
   - Тулбар `.table-toolbar`: поиск (по имени, IP, `id`, `public_key`, `endpoint`), чипсы-фильтры (`Все`, `Онлайн`, `Офлайн`, `Удалён в Amnezia`), подсказка «Двойной клик по строке — подробности».
2. **Унифицированная полноширинная таблица**:
   - Загружает параллельно `api.listClients()` и `api.listRoutes()` (чтобы в модалке деталей показать, в каких маршрутах задействован клиент).
   - Колонки:
     1. **Устройство / ID**: `name` + `id` (моноширинно).
     2. **VPN IP**: `ip` (моноширинно).
     3. **Статус**: `online ? statusBadge('ONLINE') : statusBadge('OFFLINE')` + если `!present_in_amnezia` — дополнительный предупреждающий бейдж `REMOVED` («Удалён в Amnezia»).
     4. **Handshake**: `formatHandshakeAge(handshake_age_sec)`.
     5. **Скорость**: `↓ formatMbps(rx_mbps) / ↑ formatMbps(tx_mbps)`.
     6. **Суммарный трафик**: `formatBytes(total_bytes)` (подпись `↓ rx / ↑ tx`).
     7. **Действия**: кнопка-иконка просмотра деталей (`icon('info')`).
   - Подключить `bindTableRowDoubleClick(tbody, (id) => openClientDetailsModal(clientById))`.
3. **Read-only модальное окно деталей клиента (`openModal`, `size: 'md'`)**:
   - Отображает структурированную карточку: Имя, ID, VPN IP, статус (`ONLINE`/`OFFLINE`), наличие в `clientsTable` (`present_in_amnezia`), `public_key` (с кнопкой копирования), текущий `endpoint`, `handshake_age_sec`, скорость RX/TX, накопленный трафик (`total_rx_bytes`, `total_tx_bytes`, `total_bytes`).
   - Секция «Применяемые правила маршрутизации»: список маршрутов, где `route.client_ids` содержит `client.id` или `route.client_ids.length === 0` («Все клиенты»), с кликабельной ссылкой на вкладку «Маршруты» (`ctx.navigate('routes')`).
4. Возвращать `{ refresh, unmount }`.

### 2. `webui/js/views/diagnostics.js`
Экспортировать `export function mountDiagnostics(container, ctx)`:
1. **Шапка**:
   - Заголовок: «Диагностика и настройки», подзаголовок: «Связь с контейнером Amnezia, параметры окружения, живой сетевой вывод и смена пароля».
   - Справа: кнопка «Обновить диагностику» (`icon('refresh')`) и кнопка «Применить правила» (`icon('play')`, вызывает `api.apply()`).
2. **Верхняя сетка (2 колонки на desktop, 1 на mobile)**:
   - **Карточка «Контейнер Amnezia и автообнаружение»** (данные `GET /api/status`):
     - Статус связи: `amnezia_reachable` -> `statusBadge('ONLINE')` («Доступен») или `statusBadge('OFFLINE')` («Недоступен»).
     - Таблица/список параметров: `container_name`, `interface`, `gateway_ip`, `subnet`, `dns_ip`, `config_dir`, `last_sync_at` (`formatDateTime`).
     - Предупреждения (`status.warnings`), если непустые — вывести `.alert-banner`.
     - Блок последнего применения (`status.last_apply`): время (`applied_at`), статус (`ok`), активные интерфейсы (`active_interfaces`), ошибки/предупреждения если были.
   - **Карточка «Параметры окружения (ENV)»** (данные `status.env`):
     - Таблица всех 7 переменных (`WEBUI_PORT`, `HEALTHCHECK_INTERVAL`, `HEALTHCHECK_PING_TARGET`, `IPSET_UPDATE_INTERVAL`, `IPSET_FETCH_TIMEOUT`, `IPSET_MAX_RESPONSE_MB`, `SESSION_TTL`) с русскими пояснениями и значениями моноширинно.
3. **Живой терминал сетевой диагностики (`GET /api/diagnostics`)**:
   - Заголовок карточки: «Живой вывод контейнера Amnezia» + имя контейнера + время сбора `collected_at` + кнопки «Обновить вывод» и «Копировать вывод» (`copyToClipboard`).
   - Вкладки-переключатели (`.diag-tabs`) для всех 9 секций ответа `diagnostics.sections`:
     - `awg_show` -> `awg show`
     - `ipset_summary` -> `ipset list -t`
     - `iptables_mangle` -> `iptables mangle`
     - `iptables_mangle_stats` -> `MYNET_STATS`
     - `iptables_filter` -> `iptables filter`
     - `iptables_nat` -> `iptables nat`
     - `ip_rule` -> `ip rule`
     - `ip_route_main` -> `ip route main`
     - `ip_route_mynet_tables` -> `ip route (100..199)`
   - Под вкладками: строка выполняемой команды (`section.command`), бейдж статуса (`returncode === 0` -> OK, иначе код ошибки), и моноширинный терминал `<pre class="diag-terminal">` с `stdout` (и `stderr`, если непуст; если вывод пуст — «Пустой вывод»).
4. **Карточка «Безопасность: смена пароля администратора»**:
   - Форма с полями:
     - Текущий пароль (`current_password`, `autocomplete="current-password"`)
     - Новый пароль (`new_password`, `autocomplete="new-password"`, минимум 8 символов — подсказка)
     - Подтверждение нового пароля (`confirm_password`)
   - Проверка совпадения нового пароля и подтверждения перед отправкой.
   - Отправка через `api.changePassword(currentPassword, newPassword)`.
   - При успехе: очистить поля, показать тост «Пароль администратора успешно изменён. Все прочие сессии завершены.». При ошибке (например, неверный текущий пароль или слишком короткий пароль) — вывести `formatApiError(err)` в форме.
5. Возвращать `{ refresh, unmount }`.

## Критерии готовности и проверка (Verification)
- [x] Созданы `webui/js/views/clients.js` и `webui/js/views/diagnostics.js`.
- [x] В `clients.js` нет верхних KPI-карточек, таблица унифицирована с остальными 4 вкладками, работает синхронизация и двойной клик для read-only модалки.
- [x] В `diagnostics.js` отображаются все 9 диагностических вкладок, работает копирование вывода, статус Amnezia, `env` и смена пароля.
- [x] Команда проверки: проверка синтаксиса JS (`node --check webui/js/views/clients.js webui/js/views/diagnostics.js` при наличии `node`) и проверка отсутствия внешних CDN-ссылок.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/js/views/clients.js` (создан)
  - `webui/js/views/diagnostics.js` (создан)
- **Что сделано**:
  - Реализована вкладка «Клиенты» (`webui/js/views/clients.js`, `mountClients(container, ctx)`):
    - Единый шаблон с шапкой, кнопкой «Синхронизировать с Amnezia» (`api.syncClients()`), тулбаром `.table-toolbar` (поиск с debounce по имени, IP, `id`, `public_key`, `endpoint`, чипсы-фильтры `Все`, `Онлайн`, `Офлайн`, `Удалён в Amnezia` со счётчиками и подсказкой двойного клика) и полноширинной таблицей `.data-table` строго **без верхнего ряда KPI-карточек**.
    - Параллельная загрузка `api.listClients()` и `api.listRoutes()`, отображение 7 колонок (Устройство / ID, VPN IP, Статус с бейджем `REMOVED` при `!present_in_amnezia`, Handshake, Скорость RX/TX, Суммарный трафик, Действия с кнопкой деталей).
    - Подключён `bindTableRowDoubleClick` и кнопка `icon('info')` для открытия read-only модального окна (`openModal`, `size: 'md'`) со всеми метриками клиента, копируемым `public_key` (`copyToClipboard`) и списком применяемых правил маршрутизации (с переходом на вкладку «Маршруты» через `ctx.navigate('routes')`).
    - Возвращаются `{ refresh, unmount }` с сохранением фокуса поиска и фильтров при фоновом обновлении.
  - Реализована вкладка «Диагностика и настройки» (`webui/js/views/diagnostics.js`, `mountDiagnostics(container, ctx)`):
    - Шапка с кнопками «Обновить диагностику» и «Применить правила» (`api.apply()`).
    - Двухколоночная верхняя сетка `.dashboard-grid` (1 колонка на mobile): карточка «Контейнер Amnezia и автообнаружение» (`amnezia_reachable` со `statusBadge`, все 7 параметров, активные предупреждения `status.warnings` в `.alert-banner`, блок последнего применения `last_apply` с активными/пропущенными интерфейсами, предупреждениями и ошибками) и карточка «Параметры окружения (ENV)» со всеми 7 переменными и русскими пояснениями.
    - Интерактивный терминал сетевой диагностики (`GET /api/diagnostics`) с метаданными контейнера и временем сбора, кнопками «Обновить вывод» и «Копировать вывод» (`copyToClipboard`), вкладками `.diag-tabs` для всех 9 секций (`awg_show`, `ipset_summary`, `iptables_mangle`, `iptables_mangle_stats`, `iptables_filter`, `iptables_nat`, `ip_rule`, `ip_route_main`, `ip_route_mynet_tables`), строкой команды, бейджем `returncode` и `<pre class="diag-terminal">` с безопасным выводом `stdout`/`stderr` и состоянием «Пустой вывод».
    - Карточка «Безопасность: смена пароля администратора» с полями `current_password`, `new_password` (подсказка про минимум 8 символов), `confirm_password`, переключателями видимости, проверкой совпадения паролей до отправки, вызовом `api.changePassword`, очисткой и тостом при успехе и выводом `formatApiError(err)` при ошибке; форма не сбрасывается при автообновлении `refresh()`.
    - Возвращаются `{ refresh, unmount }`.
- **Результат проверки**:
  - `node --check webui/js/views/clients.js` и `node --check webui/js/views/diagnostics.js` — успешно (exit code 0 для обоих файлов).
  - ES-модульная проверка в Node.js (`import` обоих модулей + `icons.js`) — `ALL_CHECKS_PASSED`: подтверждены все импорты из `api.js`/`ui.js`/`icons.js`, экспорты `mountClients` и `mountDiagnostics`, валидность всех используемых иконок, отсутствие `http://`/`https://` (CDN), отсутствие KPI-карточек в `clients.js`, наличие всех 9 диагностических секций и всех 7 переменных окружения в `diagnostics.js`.
- **Проблемы / блокеры** *(если есть)*:
  - нет
