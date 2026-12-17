/**
 * Вкладка «Клиенты» — список устройств AmneziaWG из clientsTable,
 * управление ролью клиента-администратора, отключением внешнего трафика,
 * синхронизация с Amnezia и модальное окно деталей клиента.
 */

import { api } from '../api.js';
import {
  bindTableRowDoubleClick,
  confirmModal,
  copyToClipboard,
  debounce,
  escapeHtml,
  formatApiError,
  formatBytes,
  formatHandshakeAge,
  formatMbps,
  openModal,
  renderEmptyState,
  renderLoadingState,
  showToast,
  statusBadge,
} from '../ui.js';
import { icon } from '../icons.js';
import {
  CHART_PALETTE,
  renderLineChart,
  renderStackedAreaChart,
} from '../charts.js';

const FILTER_OPTIONS = [
  { id: 'all', label: 'Все' },
  { id: 'online', label: 'Онлайн' },
  { id: 'offline', label: 'Офлайн' },
  { id: 'disabled', label: 'Только VPN (откл.)' },
  { id: 'removed', label: 'Удалён в Amnezia' },
];

const PERIOD_OPTIONS = [
  { days: 1, label: 'Сегодня' },
  { days: 7, label: '7д' },
  { days: 30, label: '30д' },
  { days: 90, label: '90д' },
];

const MODAL_TIME_RANGES = [
  { hours: 1, days: 1, label: '1ч' },
  { hours: 6, days: 1, label: '6ч' },
  { hours: 24, days: 1, label: '24ч' },
  { hours: 168, days: 7, label: '7д' },
  { hours: 720, days: 30, label: '30д' },
  { hours: 2160, days: 90, label: '90д' },
];

const MODAL_CHART_METRICS = [
  { id: 'speed', label: 'Скорость (Мбит/с)' },
  { id: 'volume', label: 'Объём' },
];

const MODAL_CHART_DIRS = [
  { id: 'total', label: 'Всего' },
  { id: 'rx', label: '↓ Скачано' },
  { id: 'tx', label: '↑ Отдано' },
];

const DIRECTION_ACTION_LABELS = {
  table: 'Таблица',
  direct: 'Напрямую',
  drop: 'Блокировка',
  local: 'Локальный',
};

function toFiniteNum(value) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function toNonNegNum(value) {
  const num = toFiniteNum(value);
  return num !== null && num > 0 ? num : 0;
}

function formatPeriodShort(days) {
  return Number(days) === 1 ? 'сегодня' : `${Number(days)}д`;
}

function formatSpeedNum(mbps) {
  const num = toFiniteNum(mbps);
  const safe = num !== null && num > 0 ? num : 0;
  return safe < 10 ? safe.toFixed(2) : safe.toFixed(1);
}

function formatSpeedPair(rxMbps, txMbps) {
  return `↓ ${formatSpeedNum(rxMbps)} / ↑ ${formatSpeedNum(txMbps)} Мбит/с`;
}

function formatBytesPair(rxBytes, txBytes) {
  return `↓ ${formatBytes(toNonNegNum(rxBytes))} / ↑ ${formatBytes(toNonNegNum(txBytes))}`;
}

function getVolumeBucketSec(hours, granularity) {
  if (granularity === 'hourly' || granularity === 'daily') {
    return 0;
  }
  const h = Number(hours);
  if (granularity === 'raw' || (Number.isFinite(h) && h > 0 && h <= 48)) {
    if (!Number.isFinite(h) || h <= 0) return 1800;
    if (h <= 1) return 120;
    if (h <= 6) return 600;
    if (h <= 24) return 1800;
    return 3600;
  }
  return 0;
}

function bucketVolumePoints(pts, bucketSec, dir) {
  const byBucket = new Map();
  for (const p of pts) {
    const rawTs = toFiniteNum(p.ts);
    if (rawTs === null) continue;
    const tsSec = Math.abs(rawTs) >= 1e12 ? rawTs / 1000 : rawTs;
    const bucketTs = Math.floor(tsSec / bucketSec) * bucketSec;
    const rxBytes = toNonNegNum(p.rx_bytes);
    const txBytes = toNonNegNum(p.tx_bytes);
    const totalBytes =
      p.total_bytes !== null && p.total_bytes !== undefined
        ? toNonNegNum(p.total_bytes)
        : rxBytes + txBytes;

    const prev = byBucket.get(bucketTs);
    if (!prev) {
      byBucket.set(bucketTs, {
        ts: bucketTs,
        rx_bytes: rxBytes,
        tx_bytes: txBytes,
        total_bytes: totalBytes,
      });
    } else {
      prev.rx_bytes += rxBytes;
      prev.tx_bytes += txBytes;
      prev.total_bytes += totalBytes;
    }
  }

  return Array.from(byBucket.values())
    .sort((a, b) => a.ts - b.ts)
    .map((b) => {
      const value =
        dir === 'rx' ? b.rx_bytes : dir === 'tx' ? b.tx_bytes : b.total_bytes;
      return {
        ts: b.ts,
        value,
        detail: formatBytesPair(b.rx_bytes, b.tx_bytes),
      };
    });
}

function pickDirectionColor(directionId, kind, paletteIdx) {
  if (kind === 'direct' || directionId === 'direct') {
    return '#94A3B8';
  }
  if (kind === 'local' || directionId === 'local') {
    return '#64748B';
  }
  return CHART_PALETTE[paletteIdx % CHART_PALETTE.length];
}

function getModalRangeForDays(days) {
  const d = Number(days);
  if (d === 1) return MODAL_TIME_RANGES.find((r) => r.hours === 24) || MODAL_TIME_RANGES[2];
  return (
    MODAL_TIME_RANGES.find((r) => r.days === d) ||
    MODAL_TIME_RANGES.find((r) => r.days === 30) ||
    MODAL_TIME_RANGES[4]
  );
}

function getModalRangeByHours(hours) {
  const h = Number(hours);
  return (
    MODAL_TIME_RANGES.find((r) => r.hours === h) ||
    MODAL_TIME_RANGES.find((r) => r.hours === 720) ||
    MODAL_TIME_RANGES[4]
  );
}

/**
 * Проверяет, соответствует ли клиент текущему фильтру и поисковому запросу.
 * @param {Record<string, any>} client
 * @param {string} filterId
 * @param {string} queryLower
 * @returns {boolean}
 */
function matchesClientFilters(client, filterId, queryLower) {
  const isOnline = Boolean(client.online);
  const isDisabled = client.enabled === false;
  const isRemoved = client.present_in_amnezia === false;

  if (filterId === 'online' && !isOnline) {
    return false;
  }
  if (filterId === 'offline' && isOnline) {
    return false;
  }
  if (filterId === 'disabled' && !isDisabled) {
    return false;
  }
  if (filterId === 'removed' && !isRemoved) {
    return false;
  }

  if (!queryLower) {
    return true;
  }

  const haystack = [
    client.name,
    client.ip,
    client.id,
    client.public_key,
    client.endpoint,
  ]
    .filter((v) => v !== null && v !== undefined)
    .map((v) => String(v).toLowerCase())
    .join(' ');

  return haystack.includes(queryLower);
}

/**
 * Вычисляет ID активного клиента-администратора из ответа API или списка клиентов.
 * @param {any} rawAdminClientId
 * @param {Array<Record<string, any>>} clientsList
 * @returns {string | null}
 */
function resolveAdminClientId(rawAdminClientId, clientsList) {
  if (typeof rawAdminClientId === 'string' && rawAdminClientId.trim()) {
    return rawAdminClientId.trim();
  }
  const activeAdmin = clientsList.find(
    (client) =>
      client &&
      client.present_in_amnezia !== false &&
      client.enabled !== false &&
      client.is_admin === true
  );
  return activeAdmin && activeAdmin.id ? String(activeAdmin.id) : null;
}

/**
 * Возвращает список правил маршрутизации, применимых к указанному клиенту.
 * @param {Record<string, any>} client
 * @param {Array<Record<string, any>>} routes
 * @returns {Array<{ route: Record<string, any>, isGlobal: boolean }>}
 */
function getClientApplicableRoutes(client, routes) {
  if (!Array.isArray(routes) || routes.length === 0) {
    return [];
  }
  const clientId = String(client.id ?? '');
  const matched = [];

  for (const route of routes) {
    const clientIds = Array.isArray(route.client_ids) ? route.client_ids : [];
    const isGlobal = clientIds.length === 0;
    if (isGlobal || clientIds.includes(clientId)) {
      matched.push({ route, isGlobal });
    }
  }
  return matched;
}

/**
 * Монтирует вкладку «Клиенты».
 * @param {HTMLElement} container
 * @param {{ navigate?: (tab: string) => void, refreshStatus?: () => Promise<void> }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountClients(container, ctx = {}) {
  let unmounted = false;
  let loading = true;
  let syncing = false;
  let loadError = null;
  let requestSeq = 0;

  /** @type {Array<Record<string, any>>} */
  let clients = [];
  /** @type {Array<Record<string, any>>} */
  let routes = [];
  /** @type {string | null} */
  let adminClientId = null;

  const togglingIds = new Set();
  const adminBusyIds = new Set();

  let activeFilter = 'all';
  let activeDays = 30;
  let searchQuery = '';
  let unbindDblClick = null;
  let activeModalCleanup = null;

  container.innerHTML = `
    <section class="page-section">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">Клиенты</h2>
          <p class="page-subtitle">Устройства AmneziaWG, автоматически синхронизированные из <span class="mono">clientsTable</span></p>
        </div>
        <div class="page-actions">
          <button type="button" id="btn-sync-clients" class="btn btn-primary">
            ${icon('sync')}
            <span>Синхронизировать с Amnezia</span>
          </button>
        </div>
      </div>

      <div id="clients-admin-banner" class="hidden"></div>

      <div class="table-toolbar">
        <div class="table-toolbar-left">
          <div class="search-box">
            ${icon('search')}
            <input
              type="search"
              id="clients-search"
              placeholder="Поиск по имени, IP, ID, ключу или endpoint…"
              autocomplete="off"
              aria-label="Поиск клиентов"
            >
          </div>
          <div class="filter-chips" id="clients-filter-chips" role="group" aria-label="Фильтр клиентов">
            ${FILTER_OPTIONS.map(
              (opt) => `
                <button
                  type="button"
                  class="chip${opt.id === activeFilter ? ' active' : ''}"
                  data-filter="${escapeHtml(opt.id)}"
                >
                  <span>${escapeHtml(opt.label)}</span>
                  <span class="chip-count" data-filter-count="${escapeHtml(opt.id)}">0</span>
                </button>
              `
            ).join('')}
          </div>
          <div class="time-range-tabs" id="clients-period-tabs" role="group" aria-label="Период трафика клиентов">
            ${PERIOD_OPTIONS.map(
              (opt) => `
                <button
                  type="button"
                  class="${opt.days === activeDays ? 'active' : ''}"
                  data-days="${opt.days}"
                >${escapeHtml(opt.label)}</button>
              `
            ).join('')}
          </div>
        </div>
        <div class="dblclick-hint">
          ${icon('info')}
          <span>Двойной клик по строке — подробности</span>
        </div>
      </div>

      <div class="table-card" id="clients-table-card"></div>
    </section>
  `;

  const syncBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-sync-clients'));
  const adminBannerEl = /** @type {HTMLElement} */ (container.querySelector('#clients-admin-banner'));
  const searchInput = /** @type {HTMLInputElement} */ (container.querySelector('#clients-search'));
  const chipsContainer = /** @type {HTMLElement} */ (container.querySelector('#clients-filter-chips'));
  const periodTabs = /** @type {HTMLElement} */ (container.querySelector('#clients-period-tabs'));
  const tableCard = /** @type {HTMLElement} */ (container.querySelector('#clients-table-card'));

  function renderAdminBanner() {
    if (!adminBannerEl) {
      return;
    }
    if (!loading && !loadError && clients.length > 0 && !adminClientId) {
      adminBannerEl.classList.remove('hidden');
      adminBannerEl.innerHTML = `
        <div class="alert-banner alert-banner-info mb-4" role="status">
          ${icon('crown')}
          <div>
            Клиент-администратор не назначен. Отметьте своё устройство в колонке «Админ», чтобы разблокировать отключение внешнего трафика у других клиентов (защита от случайной самоблокировки).
          </div>
        </div>
      `;
    } else {
      adminBannerEl.classList.add('hidden');
      adminBannerEl.innerHTML = '';
    }
  }

  function syncPeriodTabs() {
    periodTabs.querySelectorAll('button[data-days]').forEach((btn) => {
      const val = Number(btn.getAttribute('data-days'));
      btn.classList.toggle('active', val === activeDays);
    });
  }

  function findClientById(clientId) {
    return clients.find((item) => String(item.id) === String(clientId)) || null;
  }

  function updateChipCounts() {
    let onlineCount = 0;
    let offlineCount = 0;
    let disabledCount = 0;
    let removedCount = 0;

    for (const client of clients) {
      if (client.online) {
        onlineCount += 1;
      } else {
        offlineCount += 1;
      }
      if (client.enabled === false) {
        disabledCount += 1;
      }
      if (client.present_in_amnezia === false) {
        removedCount += 1;
      }
    }

    const counts = {
      all: clients.length,
      online: onlineCount,
      offline: offlineCount,
      disabled: disabledCount,
      removed: removedCount,
    };

    for (const [key, value] of Object.entries(counts)) {
      const el = chipsContainer.querySelector(`[data-filter-count="${key}"]`);
      if (el) {
        el.textContent = String(value);
      }
    }

    chipsContainer.querySelectorAll('.chip[data-filter]').forEach((chipEl) => {
      const isActive = chipEl.getAttribute('data-filter') === activeFilter;
      chipEl.classList.toggle('active', isActive);
    });
  }

  function setSyncButtonState(isBusy) {
    syncBtn.disabled = isBusy;
    syncBtn.innerHTML = isBusy
      ? '<span class="spinner" aria-hidden="true"></span><span>Синхронизация…</span>'
      : `${icon('sync')}<span>Синхронизировать с Amnezia</span>`;
  }

  function openClientDetailsModal(client) {
    if (typeof activeModalCleanup === 'function') {
      activeModalCleanup();
      activeModalCleanup = null;
    }

    const isOnline = Boolean(client.online);
    const isPresent = client.present_in_amnezia !== false;
    const isEnabled = client.enabled !== false;
    const applicableRoutes = getClientApplicableRoutes(client, routes);
    const initialRange = getModalRangeForDays(activeDays);

    let modalHours = initialRange.hours;
    let modalDays = initialRange.days;
    let modalMetric = 'speed';
    let modalDir = 'total';
    let modalClosed = false;
    let modalReqSeq = 0;
    let modalChartHandle = null;
    /** @type {Array<Record<string, any>>} */
    let modalHistoryItems = [];
    let modalHistoryGranularity = 'raw';
    /** @type {Array<Record<string, any>>} */
    let modalSummaryItems = [];

    const routeNameById = new Map();
    for (const r of routes) {
      if (r && r.id) {
        routeNameById.set(String(r.id), String(r.name || r.id));
      }
    }

    const routesHtml =
      applicableRoutes.length > 0
        ? `
          <div class="table-wrap" style="border: 1px solid var(--border); border-radius: var(--radius-md); overflow: hidden;">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Приоритет</th>
                  <th>Правило</th>
                  <th>Охват</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                ${applicableRoutes
                  .map(({ route, isGlobal }) => {
                    const actionKey = String(route.action || '').toUpperCase();
                    const disabledBadge =
                      route.enabled === false ? ` ${statusBadge('DISABLED')}` : '';
                    return `
                      <tr${route.enabled === false ? ' class="row-disabled"' : ''}>
                        <td class="mono">${escapeHtml(route.priority ?? '—')}</td>
                        <td>
                          <div class="cell-primary">${escapeHtml(route.name || route.id)}${disabledBadge}</div>
                          <div class="cell-sub mono">${escapeHtml(route.id)}</div>
                        </td>
                        <td>
                          <span class="pill">${isGlobal ? 'Все клиенты' : 'Назначен клиенту'}</span>
                        </td>
                        <td>${statusBadge(actionKey)}</td>
                      </tr>
                    `;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        `
        : '<p class="text-secondary" style="margin: 0; font-size: 13px;">Для клиента не настроены пользовательские правила маршрутизации — трафик идёт по правилу по умолчанию (напрямую).</p>';

    const modalTimeButtonsHtml = MODAL_TIME_RANGES.map(
      (r) =>
        `<button type="button" class="${r.hours === modalHours ? 'active' : ''}" data-modal-hours="${r.hours}">${escapeHtml(r.label)}</button>`
    ).join('');

    const modalMetricButtonsHtml = MODAL_CHART_METRICS.map(
      (m) =>
        `<button type="button" class="${m.id === modalMetric ? 'active' : ''}" data-modal-metric="${m.id}">${escapeHtml(m.label)}</button>`
    ).join('');

    const modalDirButtonsHtml = MODAL_CHART_DIRS.map(
      (d) =>
        `<button type="button" class="${d.id === modalDir ? 'active' : ''}" data-modal-dir="${d.id}">${escapeHtml(d.label)}</button>`
    ).join('');

    const bodyHtml = `
      ${
        !isEnabled
          ? `
            <div class="alert-banner alert-banner-warning mb-4">
              ${icon('shieldOff')}
              <div>
                <strong>Внешний трафик отключён (только VPN)</strong>
                <div style="margin-top: 2px;">Клиенту заблокирован весь внешний трафик (как через туннели, так и напрямую). Доступен только обмен внутри VPN и доступ к панели MyNet.</div>
              </div>
            </div>
          `
          : ''
      }
      ${
        !isPresent
          ? `
            <div class="alert-banner alert-banner-warning mb-4">
              ${icon('warning')}
              <div>
                <strong>Клиент удалён в Amnezia</strong>
                <div style="margin-top: 2px;">Устройство отсутствует в актуальном файле <span class="mono">clientsTable</span>, но сохранено в конфигурации MyNet для целостности ссылок и статистики.</div>
              </div>
            </div>
          `
          : ''
      }

      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-key">Имя устройства</div>
          <div class="kv-val">${escapeHtml(client.name || 'Без имени')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Идентификатор (ID)</div>
          <div class="kv-val mono">${escapeHtml(client.id || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">VPN IP</div>
          <div class="kv-val mono">${escapeHtml(client.ip || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Статус подключения</div>
          <div class="kv-val">${isOnline ? statusBadge('ONLINE') : statusBadge('OFFLINE')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Наличие в clientsTable</div>
          <div class="kv-val">${isPresent ? statusBadge('OK') : statusBadge('REMOVED')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Роль</div>
          <div class="kv-val">${client.is_admin ? statusBadge('ADMIN') : '<span class="badge badge-neutral">Обычный клиент</span>'}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Внешний трафик</div>
          <div class="kv-val">${isEnabled ? '<span class="badge badge-online"><span class="status-dot"></span>Разрешён</span>' : statusBadge('VPN_ONLY')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Текущий Endpoint</div>
          <div class="kv-val mono">${escapeHtml(client.endpoint || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Последний Handshake</div>
          <div class="kv-val">${escapeHtml(formatHandshakeAge(client.handshake_age_sec))}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Текущая скорость (↓ Скачано / ↑ Отдано)</div>
          <div class="kv-val mono">↓ ${escapeHtml(formatMbps(client.tx_mbps))} / ↑ ${escapeHtml(formatMbps(client.rx_mbps))}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Накопленный трафик (${escapeHtml(formatPeriodShort(activeDays))})</div>
          <div class="kv-val mono">${escapeHtml(formatBytes(client.total_bytes))}</div>
          <div class="cell-sub mono">↓ ${escapeHtml(formatBytes(client.total_tx_bytes))} / ↑ ${escapeHtml(formatBytes(client.total_rx_bytes))}</div>
        </div>
      </div>

      <div class="form-section">
        <div class="flex items-center justify-between gap-2 mb-3 flex-wrap">
          <h3 class="form-section-title" style="margin: 0;">График скорости и объёма по маршрутам</h3>
          <div class="chart-controls">
            <div class="time-range-tabs" role="group" aria-label="Временное окно клиента">
              ${modalTimeButtonsHtml}
            </div>
            <div class="time-range-tabs" role="group" aria-label="Метрика графика клиента">
              ${modalMetricButtonsHtml}
            </div>
            <div class="time-range-tabs" role="group" aria-label="Направление трафика клиента">
              ${modalDirButtonsHtml}
            </div>
          </div>
        </div>
        <div class="chart-box" data-client-routes-chart>
          ${renderLoadingState('Загрузка графика маршрутов…')}
        </div>
      </div>

      <div class="form-section">
        <div class="flex items-center justify-between gap-2 mb-3 flex-wrap">
          <h3 class="form-section-title" style="margin: 0;" data-client-routes-table-title>Трафик по маршрутам (${escapeHtml(getModalRangeByHours(modalHours).label)})</h3>
        </div>
        <div data-client-routes-table>
          ${renderLoadingState('Загрузка статистики по маршрутам…')}
        </div>
      </div>

      <div class="form-section">
        <div class="flex items-center justify-between gap-2 mb-2">
          <h3 class="form-section-title" style="margin: 0;">Public Key</h3>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-action="copy-pubkey"
            ${client.public_key ? '' : 'disabled'}
          >
            ${icon('copy')}
            <span>Копировать</span>
          </button>
        </div>
        <div class="kv-item mono" style="font-size: 12.5px; word-break: break-all;">
          ${escapeHtml(client.public_key || '—')}
        </div>
      </div>

      <div class="form-section">
        <div class="flex items-center justify-between gap-2 mb-3 flex-wrap">
          <h3 class="form-section-title" style="margin: 0;">Применяемые правила маршрутизации (${applicableRoutes.length})</h3>
          <button type="button" class="btn btn-secondary btn-sm" data-action="goto-routes">
            ${icon('route')}
            <span>Открыть «Маршруты»</span>
          </button>
        </div>
        ${routesHtml}
      </div>
    `;

    openModal({
      title: client.name || client.id || 'Карточка клиента',
      subtitle: `ID: ${client.id || '—'} · VPN IP: ${client.ip || '—'}`,
      size: 'lg',
      bodyHtml,
      footerHtml: '<button type="button" class="btn btn-secondary" data-modal-close>Закрыть</button>',
      onMount: ({ el, close }) => {
        const chartEl = /** @type {HTMLElement | null} */ (
          el.querySelector('[data-client-routes-chart]')
        );
        const routesTableEl = /** @type {HTMLElement | null} */ (
          el.querySelector('[data-client-routes-table]')
        );
        const routesTableTitleEl = /** @type {HTMLElement | null} */ (
          el.querySelector('[data-client-routes-table-title]')
        );

        let modalObserver = null;

        const destroyModalChart = () => {
          if (modalChartHandle && typeof modalChartHandle.destroy === 'function') {
            modalChartHandle.destroy();
          }
          modalChartHandle = null;
        };

        const cleanupModal = () => {
          if (modalClosed) {
            return;
          }
          modalClosed = true;
          modalReqSeq += 1;
          destroyModalChart();
          if (modalObserver) {
            modalObserver.disconnect();
            modalObserver = null;
          }
          if (activeModalCleanup === cleanupModal) {
            activeModalCleanup = null;
          }
        };

        activeModalCleanup = cleanupModal;

        const modalRoot = document.getElementById('modal-root');
        if (modalRoot && typeof MutationObserver === 'function') {
          modalObserver = new MutationObserver(() => {
            if (!el.isConnected) {
              cleanupModal();
            }
          });
          modalObserver.observe(modalRoot, { childList: true });
        }

        const buildDirectionColors = () => {
          const orderedIds = [];
          const metaById = new Map();
          const register = (id, name, kind) => {
            const cleanId = String(id || '').trim();
            if (!cleanId) return;
            if (!orderedIds.includes(cleanId)) {
              orderedIds.push(cleanId);
            }
            if (!metaById.has(cleanId)) {
              metaById.set(cleanId, {
                id: cleanId,
                name:
                  name ||
                  routeNameById.get(cleanId) ||
                  (cleanId === 'direct'
                    ? 'Прямой выход (direct)'
                    : cleanId === 'local'
                      ? 'Локальный трафик VPN (local)'
                      : cleanId),
                kind: kind || (cleanId === 'direct' ? 'direct' : cleanId === 'local' ? 'local' : 'route'),
              });
            }
          };

          for (const item of modalSummaryItems) {
            if (item && item.direction_id) {
              register(item.direction_id, item.direction_name, item.kind);
            }
          }
          for (const item of modalHistoryItems) {
            if (item && item.direction_id) {
              register(item.direction_id, '', '');
            }
          }

          const colorById = new Map();
          let paletteIdx = 0;
          for (const id of orderedIds) {
            const meta = metaById.get(id);
            const color = pickDirectionColor(id, meta?.kind, paletteIdx);
            colorById.set(id, color);
            if (id !== 'direct' && id !== 'local' && meta?.kind !== 'direct' && meta?.kind !== 'local') {
              paletteIdx += 1;
            }
          }
          return { orderedIds, metaById, colorById };
        };

        const renderModalChart = () => {
          if (modalClosed || !chartEl || !el.isConnected) {
            return;
          }
          destroyModalChart();

          const { orderedIds, metaById, colorById } = buildDirectionColors();
          const pointsByDir = new Map();
          for (const item of modalHistoryItems) {
            if (!item || !item.direction_id) continue;
            const did = String(item.direction_id);
            if (!pointsByDir.has(did)) {
              pointsByDir.set(did, []);
            }
            pointsByDir.get(did).push(item);
          }

          const seriesIds = orderedIds.filter((id) => pointsByDir.has(id));
          for (const id of Array.from(pointsByDir.keys()).sort()) {
            if (!seriesIds.includes(id)) {
              seriesIds.push(id);
            }
          }

          const volumeBucketSec =
            modalMetric === 'volume'
              ? getVolumeBucketSec(modalHours, modalHistoryGranularity)
              : 0;

          const series = seriesIds.map((id, idx) => {
            const meta = metaById.get(id) || { id, name: id, kind: 'route' };
            const color = colorById.get(id) || pickDirectionColor(id, meta.kind, idx);
            const pts = pointsByDir.get(id) || [];

            if (modalMetric === 'volume') {
              const points =
                volumeBucketSec > 0
                  ? bucketVolumePoints(pts, volumeBucketSec, modalDir)
                  : pts.map((p) => {
                      const rxBytes = toNonNegNum(p.rx_bytes);
                      const txBytes = toNonNegNum(p.tx_bytes);
                      const totalBytes =
                        p.total_bytes !== null && p.total_bytes !== undefined
                          ? toNonNegNum(p.total_bytes)
                          : rxBytes + txBytes;
                      const value =
                        modalDir === 'rx'
                          ? rxBytes
                          : modalDir === 'tx'
                            ? txBytes
                            : totalBytes;
                      return {
                        ts: p.ts,
                        value,
                        detail: formatBytesPair(rxBytes, txBytes),
                      };
                    });
              return {
                name: meta.name || id,
                color,
                points,
              };
            }

            return {
              name: meta.name || id,
              color,
              points: pts.map((p) => {
                const rx = toFiniteNum(p.rx_mbps);
                const tx = toFiniteNum(p.tx_mbps);
                const totalRaw = toFiniteNum(p.total_mbps);
                const total =
                  totalRaw !== null
                    ? totalRaw
                    : rx === null && tx === null
                      ? null
                      : (rx || 0) + (tx || 0);
                const value =
                  modalDir === 'rx' ? rx : modalDir === 'tx' ? tx : total;
                return {
                  ts: p.ts,
                  value,
                  detail: formatSpeedPair(rx, tx),
                };
              }),
            };
          });

          const timeFormat =
            modalHistoryGranularity === 'daily'
              ? 'date'
              : modalHours <= 24
                ? 'time'
                : 'datetime';

          if (modalMetric === 'volume') {
            modalChartHandle = renderStackedAreaChart(chartEl, {
              series,
              height: 220,
              timeFormat,
              emptyText: 'Нет данных об объёме трафика клиента по маршрутам за выбранный период',
            });
          } else {
            modalChartHandle = renderLineChart(chartEl, {
              series,
              height: 220,
              yUnit: 'Мбит/с',
              yMin: 0,
              yMax: null,
              decimals: 2,
              timeFormat,
              emptyText: 'Нет данных о скорости клиента по маршрутам за выбранный период',
            });
          }
        };

        const renderModalRoutesTable = () => {
          if (modalClosed || !routesTableEl || !el.isConnected) {
            return;
          }
          if (routesTableTitleEl) {
            routesTableTitleEl.textContent = `Трафик по маршрутам (${getModalRangeByHours(modalHours).label})`;
          }

          if (!modalSummaryItems.length) {
            routesTableEl.innerHTML =
              '<p class="text-secondary" style="margin: 0; font-size: 13px;">Нет данных о трафике по маршрутам за выбранный период.</p>';
            return;
          }

          const { colorById } = buildDirectionColors();
          const totalSum = modalSummaryItems.reduce(
            (acc, item) => acc + toNonNegNum(item?.total_bytes),
            0
          );

          const sorted = modalSummaryItems
            .map((item, idx) => ({ item, idx }))
            .sort((a, b) => {
              const diff = toNonNegNum(b.item?.total_bytes) - toNonNegNum(a.item?.total_bytes);
              return diff !== 0 ? diff : a.idx - b.idx;
            });

          const rowsHtml = sorted
            .map(({ item, idx }) => {
              const did = String(item?.direction_id || '');
              const name = String(item?.direction_name || routeNameById.get(did) || did || '—');
              const actionKey = String(item?.action || '').toLowerCase();
              const actionLabel =
                item?.kind === 'direct' || item?.kind === 'local'
                  ? ''
                  : DIRECTION_ACTION_LABELS[actionKey] || '';
              const color = colorById.get(did) || pickDirectionColor(did, item?.kind, idx);
              const rxMbps = toNonNegNum(item?.rx_mbps);
              const txMbps = toNonNegNum(item?.tx_mbps);
              const rxBytes = toNonNegNum(item?.rx_bytes);
              const txBytes = toNonNegNum(item?.tx_bytes);
              const totalBytes = toNonNegNum(item?.total_bytes);
              const sharePct = totalSum > 0 ? (totalBytes / totalSum) * 100 : 0;

              return `
                <tr>
                  <td>
                    <div class="flex items-center gap-2">
                      <span class="chart-bar-dot" style="background:${color}"></span>
                      <div>
                        <div class="cell-primary">${escapeHtml(name)}</div>
                        ${actionLabel ? `<div class="cell-sub">${escapeHtml(actionLabel)}</div>` : ''}
                      </div>
                    </div>
                  </td>
                  <td class="mono" style="white-space: nowrap;">
                    ↓ ${escapeHtml(formatMbps(rxMbps))} <span class="text-muted">/</span> ↑ ${escapeHtml(formatMbps(txMbps))}
                  </td>
                  <td class="mono" style="white-space: nowrap;">
                    ↓ ${escapeHtml(formatBytes(rxBytes))} <span class="text-muted">/</span> ↑ ${escapeHtml(formatBytes(txBytes))}
                  </td>
                  <td class="mono text-right">${escapeHtml(formatBytes(totalBytes))}</td>
                  <td class="mono text-right text-secondary">${sharePct.toFixed(1)}%</td>
                </tr>
              `;
            })
            .join('');

          routesTableEl.innerHTML = `
            <div class="client-routes-table-wrap">
              <table class="data-table client-routes-table">
                <thead>
                  <tr>
                    <th>Маршрут</th>
                    <th>Скорость (↓ / ↑)</th>
                    <th>Объём (↓ / ↑)</th>
                    <th class="text-right">Всего</th>
                    <th class="text-right">Доля %</th>
                  </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
          `;
        };

        const syncModalControls = () => {
          el.querySelectorAll('[data-modal-hours]').forEach((btn) => {
            btn.classList.toggle('active', Number(btn.getAttribute('data-modal-hours')) === modalHours);
          });
          el.querySelectorAll('[data-modal-metric]').forEach((btn) => {
            btn.classList.toggle('active', btn.getAttribute('data-modal-metric') === modalMetric);
          });
          el.querySelectorAll('[data-modal-dir]').forEach((btn) => {
            btn.classList.toggle('active', btn.getAttribute('data-modal-dir') === modalDir);
          });
        };

        const loadModalAnalytics = async () => {
          if (modalClosed || !el.isConnected) {
            return;
          }
          const reqId = ++modalReqSeq;
          const historyParams = {
            type: 'client_routes',
            client_id: client.id,
            ...(modalHours <= 48 ? { hours: modalHours } : { days: modalDays }),
          };

          if (chartEl && !modalHistoryItems.length) {
            chartEl.innerHTML = renderLoadingState('Загрузка графика маршрутов…');
          }
          if (routesTableEl && !modalSummaryItems.length) {
            routesTableEl.innerHTML = renderLoadingState('Загрузка статистики по маршрутам…');
          }

          try {
            const [histRes, summaryRes] = await Promise.all([
              api.getMetricsHistory(historyParams),
              api.getMetricsClientRoutes({
                client_id: client.id,
                ...(modalHours <= 48 ? { hours: modalHours } : { days: modalDays }),
              }),
            ]);

            if (modalClosed || reqId !== modalReqSeq || !el.isConnected) {
              return;
            }

            modalHistoryItems = Array.isArray(histRes?.items) ? histRes.items : [];
            modalHistoryGranularity = String(histRes?.granularity || 'raw');
            modalSummaryItems = Array.isArray(summaryRes?.items) ? summaryRes.items : [];

            renderModalChart();
            renderModalRoutesTable();
          } catch (err) {
            if (modalClosed || reqId !== modalReqSeq || !el.isConnected) {
              return;
            }
            const msg = formatApiError(err);
            destroyModalChart();
            if (chartEl) {
              chartEl.innerHTML = `<div class="chart-empty">${escapeHtml(msg)}</div>`;
            }
            if (routesTableEl) {
              routesTableEl.innerHTML = `<p class="text-danger" style="margin: 0; font-size: 13px;">${escapeHtml(msg)}</p>`;
            }
          }
        };

        el.addEventListener('click', (event) => {
          const target = event.target;
          if (!(target instanceof Element)) {
            return;
          }

          const hoursBtn = target.closest('[data-modal-hours]');
          if (hoursBtn && el.contains(hoursBtn)) {
            const nextHours = Number(hoursBtn.getAttribute('data-modal-hours'));
            const range = getModalRangeByHours(nextHours);
            if (range.hours !== modalHours) {
              modalHours = range.hours;
              modalDays = range.days;
              syncModalControls();
              loadModalAnalytics();
            }
            return;
          }

          const metricBtn = target.closest('[data-modal-metric]');
          if (metricBtn && el.contains(metricBtn)) {
            const nextMetric = metricBtn.getAttribute('data-modal-metric');
            if (nextMetric && nextMetric !== modalMetric) {
              modalMetric = nextMetric;
              syncModalControls();
              renderModalChart();
            }
            return;
          }

          const dirBtn = target.closest('[data-modal-dir]');
          if (dirBtn && el.contains(dirBtn)) {
            const nextDir = dirBtn.getAttribute('data-modal-dir');
            if (nextDir && nextDir !== modalDir) {
              modalDir = nextDir;
              syncModalControls();
              renderModalChart();
            }
          }
        });

        const copyBtn = el.querySelector('[data-action="copy-pubkey"]');
        if (copyBtn && client.public_key) {
          copyBtn.addEventListener('click', async () => {
            const copied = await copyToClipboard(client.public_key);
            if (copied) {
              showToast('Публичный ключ скопирован в буфер обмена.', 'success');
            } else {
              showToast('Не удалось скопировать публичный ключ.', 'error');
            }
          });
        }

        const gotoRoutesBtn = el.querySelector('[data-action="goto-routes"]');
        if (gotoRoutesBtn) {
          gotoRoutesBtn.addEventListener('click', () => {
            cleanupModal();
            close();
            if (typeof ctx.navigate === 'function') {
              ctx.navigate('routes');
            } else {
              window.location.hash = '#routes';
            }
          });
        }

        loadModalAnalytics();
      },
    });
  }

  function renderTable() {
    if (unbindDblClick) {
      unbindDblClick();
      unbindDblClick = null;
    }

    updateChipCounts();
    renderAdminBanner();

    if (loading) {
      tableCard.innerHTML = renderLoadingState('Загрузка списка клиентов…');
      return;
    }

    if (loadError && clients.length === 0) {
      tableCard.innerHTML = `
        <div class="panel-body">
          <div class="alert-banner alert-banner-danger">
            ${icon('alert')}
            <div style="flex: 1;">
              <div>${escapeHtml(loadError)}</div>
              <div class="mt-3">
                <button type="button" class="btn btn-secondary btn-sm" data-action="retry-load">
                  ${icon('refresh')}
                  <span>Повторить загрузку</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      `;
      return;
    }

    if (clients.length === 0) {
      tableCard.innerHTML = renderEmptyState({
        iconName: 'clients',
        title: 'Клиенты не найдены',
        description:
          'Список устройств AmneziaWG пока пуст. Выполните синхронизацию с контейнером Amnezia для импорта из clientsTable.',
        actionHtml: `
          <button type="button" class="btn btn-primary" data-action="sync-empty">
            ${icon('sync')}
            <span>Синхронизировать с Amnezia</span>
          </button>
        `,
      });
      return;
    }

    const queryLower = searchQuery.trim().toLowerCase();
    const filtered = clients.filter((client) =>
      matchesClientFilters(client, activeFilter, queryLower)
    );

    if (filtered.length === 0) {
      tableCard.innerHTML = renderEmptyState({
        iconName: 'search',
        title: 'Нет подходящих клиентов',
        description: 'По выбранному фильтру или поисковому запросу устройства не найдены.',
        actionHtml:
          '<button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">Сбросить фильтры</button>',
      });
      return;
    }

    tableCard.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Устройство / ID</th>
              <th>VPN IP</th>
              <th>Статус</th>
              <th>Handshake</th>
              <th title="↓ Скачано клиентом / ↑ Отдано клиентом">Скорость (↓ / ↑)</th>
              <th title="↓ Скачано клиентом / ↑ Отдано клиентом">Трафик (${escapeHtml(formatPeriodShort(activeDays))})</th>
              <th class="text-center">Админ</th>
              <th class="text-center">Внеш. трафик</th>
              <th class="text-right">Действия</th>
            </tr>
          </thead>
          <tbody id="clients-tbody">
            ${filtered
              .map((client) => {
                const clientIdStr = String(client.id ?? '');
                const isOnline = Boolean(client.online);
                const isPresent = client.present_in_amnezia !== false;
                const isEnabled = client.enabled !== false;
                const hasAdminFlag = Boolean(client.is_admin);
                const isAdmin = hasAdminFlag && isPresent && isEnabled;
                const isStaleAdmin = hasAdminFlag && !isAdmin;
                const hasActiveAdmin = Boolean(adminClientId);
                const isAdminBusy = adminBusyIds.has(clientIdStr);
                const isToggling = togglingIds.has(clientIdStr);

                const rowClasses = [];
                if (!isEnabled) {
                  rowClasses.push('row-disabled');
                }
                if (!isPresent) {
                  rowClasses.push('row-warning');
                }
                const rowClassAttr = rowClasses.length > 0 ? ` class="${rowClasses.join(' ')}"` : '';

                const adminNameBadgeHtml = isAdmin
                  ? `<span class="badge badge-admin" title="Клиент-администратор (защищён от отключения)">${icon('crown', 'icon-sm')}<span>Админ</span></span>`
                  : isStaleAdmin && !isPresent
                    ? `<span class="badge badge-warning" title="Прежний администратор удалён в Amnezia — роль неактивна, назначьте новое устройство администратором">${icon('warning', 'icon-sm')}<span>Админ (удалён)</span></span>`
                    : '';

                const badgesHtml = `
                  <div class="flex flex-wrap items-center gap-1">
                    ${isOnline ? statusBadge('ONLINE') : statusBadge('OFFLINE')}
                    ${!isEnabled ? statusBadge('VPN_ONLY') : ''}
                    ${!isPresent ? statusBadge('REMOVED') : ''}
                  </div>
                `;

                let adminBtnDisabled = isAdminBusy;
                let adminBtnClass = 'admin-toggle-btn';
                let adminBtnLabel = 'Назначить';
                let adminBtnTitle = 'Назначить этого клиента администратором';

                if (isAdmin) {
                  adminBtnClass = 'admin-toggle-btn is-admin';
                  adminBtnLabel = 'Админ';
                  adminBtnTitle = 'Снять роль администратора';
                } else if (isStaleAdmin) {
                  adminBtnLabel = 'Снять';
                  adminBtnTitle = !isPresent
                    ? 'Прежний администратор удалён в Amnezia (роль неактивна). Нажмите, чтобы снять флаг'
                    : 'Роль администратора неактивна (внешний трафик отключён). Нажмите, чтобы снять флаг';
                } else if (!isPresent) {
                  adminBtnDisabled = true;
                  adminBtnTitle = 'Нельзя назначить администратором клиента, удалённого в Amnezia';
                } else if (!isEnabled) {
                  adminBtnDisabled = true;
                  adminBtnTitle =
                    'Сначала включите внешний трафик клиента, чтобы назначить его администратором';
                }

                let toggleDisabled = false;
                let toggleTitle = '';
                if (isEnabled && !hasActiveAdmin) {
                  toggleDisabled = true;
                  toggleTitle = 'Сначала назначьте клиента-администратора в колонке «Админ»';
                } else if (isEnabled && isAdmin) {
                  toggleDisabled = true;
                  toggleTitle =
                    'Нельзя отключить клиента-администратора. Сначала передайте роль другому клиенту';
                } else if (isEnabled) {
                  toggleTitle = 'Отключить внешний трафик (оставить доступ только внутри VPN)';
                } else {
                  toggleTitle = 'Включить внешний трафик клиента';
                }
                if (isToggling) {
                  toggleDisabled = true;
                }

                return `
                  <tr data-row-id="${escapeHtml(clientIdStr)}"${rowClassAttr}>
                    <td>
                      <div class="cell-primary">
                        <span>${escapeHtml(client.name || 'Без имени')}</span>
                        ${adminNameBadgeHtml}
                      </div>
                      <div class="cell-sub mono">${escapeHtml(clientIdStr)}</div>
                    </td>
                    <td class="mono">${escapeHtml(client.ip || '—')}</td>
                    <td>${badgesHtml}</td>
                    <td>${escapeHtml(formatHandshakeAge(client.handshake_age_sec))}</td>
                    <td class="mono" style="white-space: nowrap;" title="↓ Скачано / ↑ Отдано">
                      ↓ ${escapeHtml(formatMbps(client.tx_mbps))} <span class="text-muted">/</span> ↑ ${escapeHtml(formatMbps(client.rx_mbps))}
                    </td>
                    <td>
                      <div class="cell-primary mono">${escapeHtml(formatBytes(client.total_bytes))}</div>
                      <div class="cell-sub mono" title="↓ Скачано / ↑ Отдано">↓ ${escapeHtml(formatBytes(client.total_tx_bytes))} / ↑ ${escapeHtml(formatBytes(client.total_rx_bytes))}</div>
                    </td>
                    <td class="text-center">
                      <button
                        type="button"
                        class="${adminBtnClass}"
                        data-action="toggle-admin"
                        data-client-id="${escapeHtml(clientIdStr)}"
                        aria-pressed="${isAdmin ? 'true' : 'false'}"
                        title="${escapeHtml(adminBtnTitle)}"
                        ${adminBtnDisabled ? 'disabled' : ''}
                      >
                        ${icon('crown', 'icon-sm')}
                        <span>${escapeHtml(adminBtnLabel)}</span>
                      </button>
                    </td>
                    <td class="text-center">
                      <label class="toggle-switch" title="${escapeHtml(toggleTitle)}">
                        <input
                          type="checkbox"
                          data-action="toggle-client"
                          data-client-id="${escapeHtml(clientIdStr)}"
                          ${isEnabled ? 'checked' : ''}
                          ${toggleDisabled ? 'disabled' : ''}
                          aria-label="Переключить внешний трафик клиента ${escapeHtml(client.name || clientIdStr)}"
                        >
                        <span class="toggle-slider"></span>
                      </label>
                    </td>
                    <td class="text-right">
                      <div class="row-actions">
                        <button
                          type="button"
                          class="btn btn-icon btn-sm btn-ghost"
                          data-action="details"
                          data-client-id="${escapeHtml(clientIdStr)}"
                          title="Подробности клиента"
                          aria-label="Подробности клиента"
                        >
                          ${icon('info')}
                        </button>
                      </div>
                    </td>
                  </tr>
                `;
              })
              .join('')}
          </tbody>
        </table>
      </div>
    `;

    const tbody = /** @type {HTMLElement | null} */ (tableCard.querySelector('#clients-tbody'));
    unbindDblClick = bindTableRowDoubleClick(tbody, (rowId) => {
      const client = findClientById(rowId);
      if (client) {
        openClientDetailsModal(client);
      }
    });
  }

  async function loadData({ silent = false } = {}) {
    const seq = ++requestSeq;
    if (!silent && clients.length === 0) {
      loading = true;
      loadError = null;
      renderTable();
    }

    try {
      const [clientsRes, routesRes] = await Promise.all([
        api.listClients({ days: activeDays }),
        api.listRoutes().catch(() => ({ routes: [] })),
      ]);

      if (unmounted || seq !== requestSeq) {
        return;
      }

      clients = Array.isArray(clientsRes?.clients) ? clientsRes.clients : [];
      adminClientId = resolveAdminClientId(clientsRes?.admin_client_id, clients);
      routes = Array.isArray(routesRes?.routes) ? routesRes.routes : [];
      loading = false;
      loadError = null;
      renderTable();
    } catch (err) {
      if (unmounted || seq !== requestSeq) {
        return;
      }
      const message = formatApiError(err);
      loading = false;
      if (silent && clients.length > 0) {
        showToast(message, 'error');
      } else {
        loadError = message;
        renderTable();
      }
    }
  }

  async function handleToggleAdmin(client, btnEl) {
    if (!client || !client.id || unmounted) {
      return;
    }
    const clientId = String(client.id);
    if (adminBusyIds.has(clientId)) {
      return;
    }

    const targetNext = !Boolean(client.is_admin);
    if (targetNext && (client.present_in_amnezia === false || client.enabled === false)) {
      return;
    }

    if (targetNext && adminClientId && String(adminClientId) !== clientId) {
      const prevAdmin = findClientById(adminClientId);
      const confirmed = await confirmModal({
        title: 'Передать роль администратора?',
        message: `Клиент «${client.name || clientId}» станет новым администратором. С клиента «${prevAdmin?.name || adminClientId}» роль администратора будет снята автоматически.`,
        confirmText: 'Назначить админом',
        cancelText: 'Отмена',
        danger: false,
      });
      if (!confirmed || unmounted || adminBusyIds.has(clientId)) {
        return;
      }
    }

    adminBusyIds.add(clientId);
    if (btnEl instanceof HTMLButtonElement) {
      btnEl.disabled = true;
    }

    try {
      await api.setClientAdmin(clientId, targetNext);
      if (unmounted) {
        return;
      }
      adminBusyIds.delete(clientId);
      const clientLabel = client.name || clientId;
      showToast(
        targetNext
          ? `Клиент «${clientLabel}» назначен администратором`
          : 'Роль администратора снята',
        'success'
      );
      await loadData({ silent: true });
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 7000);
      }
    } finally {
      const wasBusy = adminBusyIds.delete(clientId);
      if (!unmounted && (wasBusy || (btnEl instanceof Element && btnEl.isConnected))) {
        renderTable();
      }
    }
  }

  async function handleToggleClient(client, checked, inputEl) {
    if (!client || !client.id || unmounted) {
      return;
    }
    const clientId = String(client.id);
    if (togglingIds.has(clientId)) {
      if (inputEl) {
        inputEl.checked = !checked;
      }
      return;
    }

    togglingIds.add(clientId);
    if (inputEl) {
      inputEl.disabled = true;
    }

    try {
      await api.toggleClient(clientId, checked);
      if (unmounted) {
        return;
      }
      togglingIds.delete(clientId);
      const clientLabel = client.name || clientId;
      showToast(
        checked
          ? `Внешний трафик клиента «${clientLabel}» включён`
          : `Внешний трафик клиента «${clientLabel}» отключён (доступ только внутри VPN)`,
        'success'
      );
      await loadData({ silent: true });
      if (typeof ctx.refreshStatus === 'function') {
        Promise.resolve(ctx.refreshStatus()).catch(() => {});
      }
    } catch (err) {
      if (inputEl) {
        inputEl.checked = !checked;
      }
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 7000);
      }
    } finally {
      const wasBusy = togglingIds.delete(clientId);
      if (!unmounted && (wasBusy || (inputEl instanceof Element && inputEl.isConnected))) {
        renderTable();
      }
    }
  }

  async function handleSync() {
    if (syncing || unmounted) {
      return;
    }
    syncing = true;
    setSyncButtonState(true);

    try {
      const res = await api.syncClients();
      if (unmounted) {
        return;
      }
      const syncedCount = Array.isArray(res?.clients) ? res.clients.length : 0;
      showToast(
        `Синхронизация с Amnezia завершена (клиентов: ${syncedCount}).`,
        'success'
      );
      await loadData({ silent: true });
      if (typeof ctx.refreshStatus === 'function') {
        ctx.refreshStatus().catch(() => {});
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error');
      }
    } finally {
      syncing = false;
      if (!unmounted) {
        setSyncButtonState(false);
      }
    }
  }

  const onSearchInput = debounce(() => {
    if (unmounted) {
      return;
    }
    searchQuery = searchInput.value || '';
    renderTable();
  }, 150);

  const onChipsClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const chip = target.closest('.chip[data-filter]');
    if (!chip) {
      return;
    }
    const nextFilter = chip.getAttribute('data-filter') || 'all';
    if (nextFilter !== activeFilter) {
      activeFilter = nextFilter;
      renderTable();
    }
  };

  const onPeriodClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const btn = target.closest('button[data-days]');
    if (!btn) {
      return;
    }
    const nextDays = Number(btn.getAttribute('data-days'));
    if (Number.isFinite(nextDays) && nextDays > 0 && nextDays !== activeDays) {
      activeDays = nextDays;
      syncPeriodTabs();
      loadData({ silent: clients.length > 0 });
    }
  };

  const onTableCardClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }

    const toggleAdminBtn = target.closest('[data-action="toggle-admin"]');
    if (toggleAdminBtn) {
      const clientId = toggleAdminBtn.getAttribute('data-client-id');
      const client = findClientById(clientId);
      if (client) {
        handleToggleAdmin(client, toggleAdminBtn);
      }
      return;
    }

    const detailsBtn = target.closest('[data-action="details"]');
    if (detailsBtn) {
      const clientId = detailsBtn.getAttribute('data-client-id');
      const client = findClientById(clientId);
      if (client) {
        openClientDetailsModal(client);
      }
      return;
    }

    if (target.closest('[data-action="sync-empty"]')) {
      handleSync();
      return;
    }

    if (target.closest('[data-action="retry-load"]')) {
      loadData({ silent: false });
      return;
    }

    if (target.closest('[data-action="reset-filters"]')) {
      activeFilter = 'all';
      searchQuery = '';
      searchInput.value = '';
      renderTable();
    }
  };

  const onTableCardChange = (event) => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    if (target.getAttribute('data-action') !== 'toggle-client') {
      return;
    }
    const clientId = target.getAttribute('data-client-id');
    const client = findClientById(clientId);
    if (!client) {
      return;
    }
    handleToggleClient(client, target.checked, target);
  };

  syncBtn.addEventListener('click', handleSync);
  searchInput.addEventListener('input', onSearchInput);
  chipsContainer.addEventListener('click', onChipsClick);
  periodTabs.addEventListener('click', onPeriodClick);
  tableCard.addEventListener('click', onTableCardClick);
  tableCard.addEventListener('change', onTableCardChange);

  loadData({ silent: false });

  return {
    refresh: () => loadData({ silent: true }),
    unmount: () => {
      unmounted = true;
      if (typeof activeModalCleanup === 'function') {
        activeModalCleanup();
        activeModalCleanup = null;
      }
      if (unbindDblClick) {
        unbindDblClick();
        unbindDblClick = null;
      }
      syncBtn.removeEventListener('click', handleSync);
      searchInput.removeEventListener('input', onSearchInput);
      chipsContainer.removeEventListener('click', onChipsClick);
      periodTabs.removeEventListener('click', onPeriodClick);
      tableCard.removeEventListener('click', onTableCardClick);
      tableCard.removeEventListener('change', onTableCardChange);
    },
  };
}
