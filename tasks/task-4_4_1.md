# Задача 4_4_1: Экран авторизации (`login.js`) и экран «Дашборд и мониторинг» (`dashboard.js`)

- **Спринт**: `4` (Локальный Web-UI без CDN, Docker-контейнеризация, `setup-webui.sh` и деплой на `Server1`)
- **Ветка задачи**: `4_4`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `4_1_1`, `4_2_1`

## Контекст и цель
Реализовать два базовых экрана Web-UI в соответствии с утверждённым дизайном Stitch:
1. **Экран авторизации (`webui/js/views/login.js`)** — минималистичная тёмная карточка входа по паролю администратора (вызывается, когда сессия отсутствует или вернулся `401`).
2. **Экран «Дашборд и мониторинг» (`webui/js/views/dashboard.js`)** — главная панель мониторинга с KPI-карточками, живой таблицей upstream-туннелей, интерактивными историческими графиками (`1ч / 6ч / 24ч / 7д / 10д`), динамической разбивкой трафика по направлениям (`routes` + `direct` + `local`), системными метриками входного сервера и лентой недавних инцидентов падений туннелей.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `webui/js/views/login.js` — модуль экрана авторизации.
- `webui/js/views/dashboard.js` — модуль экрана «Дашборд и мониторинг».

### Файлы только для чтения (контекст):
- `webui/js/api.js` — методы `api.login`, `api.getDashboard`, `api.getMetricsHistory`, `api.listInterfaces`.
- `webui/js/ui.js` — хелперы `escapeHtml`, `showToast`, `formatBytes`, `formatMbps`, `formatDuration`, `formatHandshakeAge`, `formatDateTime`, `formatRtt`, `formatPercent`, `statusBadge`, `formatApiError`, `renderEmptyState`, `renderLoadingState`.
- `webui/js/icons.js` — `icon(...)`.
- `webui/js/charts.js` — `CHART_PALETTE`, `renderLineChart`, `renderBarBreakdown`, `renderSystemMetricsChart`.
- `mynet/api.py` (строки 569–820) — точные структуры ответов `/api/dashboard` и `/api/metrics/history`.

## Что нужно сделать (ТЗ)

### 1. `webui/js/views/login.js`
Экспортировать `export function mountLogin(container, { onSuccess })`:
1. Отрисовать центрированную тёмную карточку входа `.login-screen > .login-card`:
   - Логотип MyNet (`icon('shield')`), заголовок «MyNet», подзаголовок «Управление маршрутизацией AmneziaWG».
   - Поле ввода пароля администратора (`type="password"`, `autocomplete="current-password"`, `autofocus`) с кнопкой показа/скрытия пароля (`icon('eye')` / `icon('eyeOff')`).
   - Блок вывода ошибки (скрыт по умолчанию).
   - Кнопка «Войти» с индикатором загрузки при отправке.
   - Небольшая информационная сноска внизу: «Доступ открыт только внутри VPN-сети. Начальный пароль хранится на сервере в `.admin_initial_password`».
2. Обработчик submit:
   - Если пароль пустой — показать ошибку «Введите пароль администратора.».
   - Вызвать `await api.login(password)`.
   - При успехе — очистить поле и вызвать `onSuccess(res)`.
   - При ошибке — показать `formatApiError(err)` в блоке ошибки и сфокусировать поле пароля.
3. Вернуть `{ unmount() { container.innerHTML = ''; } }`.

### 2. `webui/js/views/dashboard.js`
Экспортировать `export function mountDashboard(container, ctx)`:
1. **Структура экрана**:
   - Шапка `.page-header`: «Дашборд и мониторинг», подзаголовок «Состояние туннелей, трафик по направлениям и ресурсы входного сервера», справа — переключатель временного окна графиков (`1ч`, `6ч`, `24ч`, `7д`, `10д`; значения `hours`: `1`, `6`, `24`, `168`, `240`, по умолчанию `24`) и кнопка ручного обновления.
   - **Ряд KPI-карточек (4 карточки в `.kpi-grid`)**:
     1. **Туннели**: `online / total` (подпись: «Офлайн: N • Выкл: M»), акцент зелёный если нет offline, иначе warning/danger.
     2. **Клиенты онлайн**: `clients.online / clients.total` (подпись: «В Amnezia: X» + при `removed_in_amnezia > 0` предупреждение).
     3. **Падения за 24ч**: `total_outages_24h` (подпись: «Инцидентов по туннелям», цвет success при `0`, иначе danger/warning).
     4. **Входной сервер**: CPU Load (`load1`), RAM (`used / total` и `%`), `conntrack` (`count / max` или `—`).
   - **Таблица «Состояние upstream-туннелей» (полноширинная карточка)**:
     - Колонки: Туннель (`name` + `linux_iface` моноширинно), Статус (`statusBadge`), Пинг (`formatRtt`), Потери (`formatPercent`), Скорость (`↓ rx_mbps / ↑ tx_mbps`), Трафик (`↓ rx / ↑ tx`), Handshake (`formatHandshakeAge`), Падения 24ч.
     - Кнопка в заголовке карточки «Управлять туннелями →» (вызывает `ctx.navigate('tunnels')`).
     - Если туннелей нет — аккуратное пустое состояние с кнопкой перехода в «Туннели».
   - **Секция графиков (2 колонки на desktop, 1 на mobile)**:
     1. **График скорости и качества туннелей**:
        - Переключатель метрики прямо в шапке карточки: `Скорость (Мбит/с)` / `Задержка RTT (мс)` / `Потери (%)`.
        - Данные из `api.getMetricsHistory({ type: 'tunnels', hours })`. Группировка точек по `interface_id` (имена подтягиваются из `dashboard.tunnels`). Для скорости рисовать суммарную скорость `rx_mbps + tx_mbps` каждого туннеля (или RX/TX, если туннель один). Рендер через `renderLineChart`.
     2. **График ресурсов входного сервера**:
        - Переключатель режима: `RAM и Conntrack (%)` / `CPU Load Average`.
        - Данные из `api.getMetricsHistory({ type: 'system', hours })`. Рендер через `renderSystemMetricsChart`.
   - **Нижняя секция (2 колонки на desktop, 1 на mobile)**:
     1. **Распределение трафика по направлениям (`dashboard.routes`)**:
        - Показывает все активные маршруты + `direct` + `local` через `renderBarBreakdown` (название направления, текущая скорость `mbps`, накопленный трафик `bytes` / `total_bytes`).
     2. **Последние инциденты падений туннелей (`dashboard.recent_incidents`)**:
        - Список последних инцидентов: туннель (имя по `interface_id`), причина (`ping_timeout` -> «Таймаут пинга», `handshake_stale` -> «Устарел handshake», `interface_down` -> «Интерфейс отключён», иначе как есть), время начала (`formatDateTime(started_at)`), статус («Активен» красным если `recovered_at === null`, иначе длительность `formatDuration(duration_sec)`).
2. **Метод `refresh(silent = false)` и жизненный цикл**:
   - Параллельно запрашивает `api.getDashboard()`, `api.getMetricsHistory({ type: 'tunnels', hours })`, `api.getMetricsHistory({ type: 'system', hours })`.
   - При `silent = true` не мигает спиннером загрузки поверх уже отрисованного контента, а плавно обновляет данные.
   - Устойчиво обрабатывает `unmount()` (игнорирует ответы, пришедшие после размонтирования экрана).
   - Возвращает `{ refresh, unmount }`.

## Критерии готовности и проверка (Verification)
- [x] Созданы `webui/js/views/login.js` и `webui/js/views/dashboard.js`.
- [x] Поддержаны переключение временного окна (`1ч`, `6ч`, `24ч`, `7д`, `10д`), переключение метрик графиков и `refresh(silent)`.
- [x] Корректно обрабатываются пустые данные (новый сервер без туннелей/метрик) без ошибок в консоли.
- [x] Команда проверки: проверка синтаксиса JS (`node --check webui/js/views/login.js webui/js/views/dashboard.js` при наличии `node`) и проверка отсутствия внешних CDN-ссылок.

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `webui/js/views/login.js`
  - `webui/js/views/dashboard.js`
- **Что сделано**:
  - Реализован модуль экрана авторизации `webui/js/views/login.js` (`mountLogin`): тёмная карточка `.login-screen > .login-card` с логотипом `icon('shield')`, полем ввода пароля с переключением видимости (`eye`/`eyeOff`), валидацией пустого пароля, отправкой `api.login(password)` со спиннером загрузки, отображением ошибок через `formatApiError`, сноской про `.admin_initial_password` и корректным `unmount()`.
  - Реализован модуль экрана «Дашборд и мониторинг» `webui/js/views/dashboard.js` (`mountDashboard`): шапка `.page-header` с переключателем временного окна (`1ч / 6ч / 24ч / 7д / 10д`) и кнопкой ручного обновления; 4 KPI-карточки (туннели, клиенты онлайн с предупреждением об удалённых в Amnezia, падения за 24ч, ресурсы входного сервера CPU/RAM/conntrack); полноширинная таблица upstream-туннелей с переходом в раздел «Туннели» и пустым состоянием; два интерактивных графика (`renderLineChart` с переключением Скорость / RTT / Потери и авторазделением RX/TX при одном туннеле, `renderSystemMetricsChart` с переключением RAM+Conntrack / CPU Load); нижняя секция с распределением трафика по направлениям (`renderBarBreakdown`) и таблицей последних инцидентов с локализацией причин (`ping_timeout`, `ping_loss`, `handshake_stale`, `handshake_timeout`, `interface_down`).
  - Реализован жизненный цикл `refresh(silent = false)` с параллельными запросами `getDashboard` и `getMetricsHistory` (`tunnels`, `system`), защитой от устаревших ответов и размонтирования (`unmount()`), плавным обновлением без мигания спиннера при `silent = true` и безопасной обработкой пустых данных.
- **Результат проверки**:
  - `node --check webui/js/views/login.js` — OK (exit code 0).
  - `node --check webui/js/views/dashboard.js` — OK (exit code 0).
  - ESM-импорт обоих модулей (`node --input-type=module`) — OK (`mountLogin` и `mountDashboard` экспортируются как функции, все импорты из `api.js`, `ui.js`, `icons.js`, `charts.js` валидны).
  - Поиск внешних URL (`https?://`) по обоим файлам — совпадений не найдено (без CDN).
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
