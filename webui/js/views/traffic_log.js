/**
 * Вкладка «Журнал трафика» — история посещений сайтов по клиентам
 * с почасовой (до 48 ч) и посуточной (до 90 д) агрегацией, фильтрами,
 * сортировкой по всем 8 колонкам, пагинацией и экспортом в CSV.
 */

import { api } from '../api.js';
import { icon } from '../icons.js';
import {
  escapeHtml,
  formatApiError,
  formatBytes,
  formatDateTime,
  renderEmptyState,
  renderLoadingState,
  showToast,
} from '../ui.js';

const PAGE_SIZE = 100;
const SEARCH_DEBOUNCE_MS = 300;
const DEFAULT_PERIOD_KEY = '24h';
const DEFAULT_GRANULARITY = 'hourly';
const DEFAULT_SORT_BY = 'date';
const DEFAULT_SORT_DIR = 'desc';

const PERIOD_OPTIONS = [
  { key: '1h', label: '1ч', hours: 1, days: null },
  { key: '6h', label: '6ч', hours: 6, days: null },
  { key: '24h', label: '24ч', hours: 24, days: null },
  { key: '48h', label: '48ч', hours: 48, days: null },
  { key: '7d', label: '7д', hours: null, days: 7 },
  { key: '30d', label: '30д', hours: null, days: 30 },
  { key: '90d', label: '90д', hours: null, days: 90 },
];

const GRANULARITY_OPTIONS = [
  { key: 'hourly', label: 'По часам' },
  { key: 'daily', label: 'По дням' },
];

/** Ровно 8 колонок таблицы в порядке спецификации ADR-007. */
const TABLE_COLUMNS = [
  { key: 'date', label: 'Дата', defaultDir: 'desc', align: 'left' },
  { key: 'client', label: 'Клиент', defaultDir: 'asc', align: 'left' },
  { key: 'site', label: 'Сайт', defaultDir: 'asc', align: 'left' },
  { key: 'hits', label: 'Количество обращений', defaultDir: 'desc', align: 'right' },
  { key: 'bytes', label: 'Объём трафика', defaultDir: 'desc', align: 'right' },
  { key: 'route', label: 'Маршрут', defaultDir: 'asc', align: 'left' },
  { key: 'table', label: 'Таблица', defaultDir: 'asc', align: 'left' },
  { key: 'tunnel', label: 'Тоннель', defaultDir: 'asc', align: 'left' },
];

function downloadIcon() {
  return (
    '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>' +
    '<polyline points="7 10 12 15 17 10"/>' +
    '<line x1="12" y1="15" x2="12" y2="3"/>' +
    '</svg>'
  );
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function toNonNegNumber(value) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : 0;
}

function formatInteger(value) {
  return Math.round(toNonNegNumber(value)).toLocaleString('ru-RU');
}

function formatDailyDate(dateStr) {
  const raw = String(dateStr ?? '').trim();
  if (!raw) {
    return '—';
  }
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (match) {
    return `${match[3]}.${match[2]}.${match[1]}`;
  }
  return raw;
}

function formatHourlyDate(hourTs, fallbackDate) {
  const num = Number(hourTs);
  if (Number.isFinite(num) && num > 0) {
    const ms = num < 1e12 ? num * 1000 : num;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      const datePart = `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()}`;
      const timePart = `${pad2(d.getHours())}:00`;
      return `${datePart} ${timePart}`;
    }
  }
  return formatDailyDate(fallbackDate);
}

function findPeriod(key) {
  return (
    PERIOD_OPTIONS.find((item) => item.key === key) ||
    PERIOD_OPTIONS.find((item) => item.key === DEFAULT_PERIOD_KEY) ||
    PERIOD_OPTIONS[2]
  );
}

function renderClientCell(item) {
  const clientId = String(item?.client_id ?? '').trim();
  const clientName = String(item?.client_name ?? '').trim();
  const clientIp = String(item?.client_ip ?? '').trim();

  const primary =
    clientName ||
    (clientId === '__other__' ? 'Прочие' : clientId) ||
    clientIp ||
    '—';
  const showIpSub = Boolean(clientIp) && clientIp !== primary;

  return `
    <div class="cell-primary">${escapeHtml(primary)}</div>
    ${showIpSub ? `<div class="cell-sub mono text-muted">${escapeHtml(clientIp)}</div>` : ''}
  `;
}

function renderSiteCell(item) {
  const siteText = String(item?.site ?? '').trim() || '—';
  const isIp = Boolean(item?.is_ip);
  return `
    <div class="traffic-log-site-cell">
      <span class="traffic-log-site mono" title="${escapeHtml(siteText)}">${escapeHtml(siteText)}</span>
      ${isIp ? '<span class="badge-ip" title="Прямое IP-соединение без определённого домена">IP</span>' : ''}
    </div>
  `;
}

function renderBytesCell(item) {
  const rxBytes = toNonNegNumber(item?.rx_bytes);
  const txBytes = toNonNegNumber(item?.tx_bytes);
  const totalBytes =
    item?.total_bytes !== null && item?.total_bytes !== undefined
      ? toNonNegNumber(item.total_bytes)
      : rxBytes + txBytes;

  return `
    <div class="cell-primary mono traffic-log-bytes-total">${escapeHtml(formatBytes(totalBytes))}</div>
    <div class="cell-sub mono">↓ ${escapeHtml(formatBytes(rxBytes))} / ↑ ${escapeHtml(formatBytes(txBytes))}</div>
  `;
}

function renderRouteCell(item) {
  const dirId = String(item?.direction_id ?? '').trim();
  const routeName = String(item?.route_name ?? '').trim();

  if (
    (!dirId && !routeName) ||
    dirId === 'direct' ||
    routeName.toLowerCase() === 'direct'
  ) {
    return '<span class="badge badge-neutral" title="Правило по умолчанию (direct)">direct</span>';
  }
  return `<span class="traffic-log-route-name">${escapeHtml(routeName || dirId)}</span>`;
}

function renderTableCell(item) {
  const tableId = String(item?.table_id ?? '').trim();
  const tableName = String(item?.table_name ?? '').trim();

  if ((!tableId || tableId === '__none__') && !tableName) {
    return '<span class="text-muted">—</span>';
  }
  return `<span>${escapeHtml(tableName || tableId)}</span>`;
}

function renderTunnelCell(item) {
  const ifaceId = String(item?.interface_id ?? '').trim();
  const ifaceName = String(item?.interface_name ?? '').trim();
  const linuxIface = String(item?.linux_iface ?? '').trim();

  if (ifaceId === '__drop__' || ifaceName.toLowerCase() === 'drop') {
    return '<span class="badge badge-danger">drop</span>';
  }
  if (
    !ifaceId ||
    ifaceId === '__direct__' ||
    ifaceId === 'direct' ||
    (ifaceName.toLowerCase() === 'direct' && !linuxIface)
  ) {
    return '<span class="badge badge-neutral">direct</span>';
  }

  const primary = ifaceName || ifaceId;
  const showLinuxSub = Boolean(linuxIface) && linuxIface !== primary;
  return `
    <div class="cell-primary">${escapeHtml(primary)}</div>
    ${showLinuxSub ? `<div class="cell-sub mono text-muted">${escapeHtml(linuxIface)}</div>` : ''}
  `;
}

/**
 * Монтирует вкладку «Журнал трафика».
 * @param {HTMLElement} container
 * @param {{ navigate?: (tab: string) => void }} [ctx]
 * @returns {{ refresh: (silent?: boolean | { silent?: boolean }) => Promise<void>, unmount: () => void }}
 */
export function mountTrafficLog(container, ctx = {}) {
  let unmounted = false;
  let requestSeq = 0;
  let metaRequestSeq = 0;
  /** @type {number | null} */
  let searchTimerId = null;

  let loading = true;
  let hasLoadedOnce = false;
  let loadError = '';

  /** @type {Record<string, any> | null} */
  let settings = null;
  /** @type {Array<Record<string, any>>} */
  let clients = [];
  /** @type {Array<Record<string, any>>} */
  let routes = [];
  /** @type {Array<Record<string, any>>} */
  let tables = [];
  /** @type {Array<Record<string, any>>} */
  let interfaces = [];

  // Состояние фильтров, сортировки и пагинации
  let periodKey = DEFAULT_PERIOD_KEY;
  let granularity = DEFAULT_GRANULARITY;
  let preferredShortGranularity = DEFAULT_GRANULARITY;
  let clientId = '';
  let directionId = '';
  let tableId = '';
  let interfaceId = '';
  let siteQuery = '';
  let hideIpOnly = false;
  let sortBy = DEFAULT_SORT_BY;
  let sortDir = DEFAULT_SORT_DIR;
  let offset = 0;

  // Последний ответ GET /api/traffic-log
  let effectiveGranularity = DEFAULT_GRANULARITY;
  let totalCount = 0;
  let summary = {
    total_hits: 0,
    rx_bytes: 0,
    tx_bytes: 0,
    total_bytes: 0,
    unique_sites: 0,
  };
  /** @type {Array<Record<string, any>>} */
  let items = [];

  container.innerHTML = `
    <section class="page-section view-traffic-log" data-traffic-log-root>
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">Журнал трафика</h2>
          <p class="page-subtitle">История посещений сайтов по клиентам (48ч по часам, 90д по дням)</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-secondary" data-action="export-csv">
            ${downloadIcon()}
            <span>Экспорт CSV</span>
          </button>
          <button type="button" class="btn btn-primary" data-action="refresh-log">
            ${icon('refresh')}
            <span>Обновить</span>
          </button>
        </div>
      </div>

      <div class="traffic-log-banners" data-traffic-log-banners></div>

      <div class="traffic-log-filters" data-traffic-log-filters>
        <div class="traffic-log-filters-row">
          <div class="traffic-log-filter-group">
            <span class="traffic-log-filter-label">Период</span>
            <div class="time-range-tabs" data-period-tabs role="group" aria-label="Выбор периода">
              ${PERIOD_OPTIONS.map(
                (opt) => `
                  <button
                    type="button"
                    class="${opt.key === periodKey ? 'active' : ''}"
                    data-period="${escapeHtml(opt.key)}"
                  >${escapeHtml(opt.label)}</button>
                `
              ).join('')}
            </div>
          </div>

          <div class="traffic-log-filter-group">
            <span class="traffic-log-filter-label">Детализация</span>
            <div class="time-range-tabs" data-granularity-tabs role="group" aria-label="Гранулярность журнала">
              ${GRANULARITY_OPTIONS.map(
                (opt) => `
                  <button
                    type="button"
                    class="${opt.key === granularity ? 'active' : ''}"
                    data-granularity="${escapeHtml(opt.key)}"
                  >${escapeHtml(opt.label)}</button>
                `
              ).join('')}
            </div>
          </div>

          <div class="traffic-log-filter-search">
            <div class="search-box traffic-log-search-box">
              ${icon('search')}
              <input
                type="search"
                data-filter-site
                placeholder="Поиск по сайту (например, youtube.com)…"
                autocomplete="off"
                aria-label="Поиск по сайту"
              >
            </div>
          </div>
        </div>

        <div class="traffic-log-filters-row traffic-log-filters-selects">
          <label class="traffic-log-select-field">
            <span class="traffic-log-filter-label">Клиент</span>
            <select class="select-sm traffic-log-select" data-filter-client aria-label="Фильтр по клиенту">
              <option value="">Все клиенты</option>
            </select>
          </label>

          <label class="traffic-log-select-field">
            <span class="traffic-log-filter-label">Маршрут</span>
            <select class="select-sm traffic-log-select" data-filter-direction aria-label="Фильтр по маршруту">
              <option value="">Все маршруты</option>
              <option value="direct">По умолчанию (direct)</option>
            </select>
          </label>

          <label class="traffic-log-select-field">
            <span class="traffic-log-filter-label">Таблица</span>
            <select class="select-sm traffic-log-select" data-filter-table aria-label="Фильтр по таблице">
              <option value="">Все таблицы</option>
              <option value="__none__">Без таблицы</option>
            </select>
          </label>

          <label class="traffic-log-select-field">
            <span class="traffic-log-filter-label">Тоннель</span>
            <select class="select-sm traffic-log-select" data-filter-interface aria-label="Фильтр по тоннелю">
              <option value="">Все туннели</option>
              <option value="__direct__">direct</option>
              <option value="__drop__">drop</option>
            </select>
          </label>

          <div class="traffic-log-filters-extras">
            <label class="traffic-log-checkbox">
              <input type="checkbox" data-filter-hide-ip>
              <span>Скрывать соединения без домена</span>
            </label>

            <button
              type="button"
              class="btn btn-secondary btn-sm hidden"
              data-action="reset-filters"
            >
              ${icon('close', 'icon-sm')}
              <span>Сбросить фильтры</span>
            </button>
          </div>
        </div>
      </div>

      <div class="traffic-log-summary" data-traffic-log-summary></div>

      <div class="table-card" data-traffic-log-card>
        ${renderLoadingState('Загрузка журнала трафика…')}
      </div>
    </section>
  `;

  const rootEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-traffic-log-root]')
  );
  const bannersEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-traffic-log-banners]')
  );
  const summaryEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-traffic-log-summary]')
  );
  const tableCardEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-traffic-log-card]')
  );
  const refreshBtn = /** @type {HTMLButtonElement} */ (
    container.querySelector('[data-action="refresh-log"]')
  );
  const periodTabsEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-period-tabs]')
  );
  const granularityTabsEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-granularity-tabs]')
  );
  const siteInput = /** @type {HTMLInputElement} */ (
    container.querySelector('[data-filter-site]')
  );
  const clientSelect = /** @type {HTMLSelectElement} */ (
    container.querySelector('[data-filter-client]')
  );
  const directionSelect = /** @type {HTMLSelectElement} */ (
    container.querySelector('[data-filter-direction]')
  );
  const tableSelect = /** @type {HTMLSelectElement} */ (
    container.querySelector('[data-filter-table]')
  );
  const interfaceSelect = /** @type {HTMLSelectElement} */ (
    container.querySelector('[data-filter-interface]')
  );
  const hideIpCheckbox = /** @type {HTMLInputElement} */ (
    container.querySelector('[data-filter-hide-ip]')
  );
  const resetFiltersBtn = /** @type {HTMLButtonElement} */ (
    container.querySelector('[data-action="reset-filters"]')
  );

  function goToDiagnostics() {
    if (ctx && typeof ctx.navigate === 'function') {
      ctx.navigate('diagnostics');
      return;
    }
    const navBtn = document.querySelector('.nav-item[data-nav="diagnostics"]');
    if (navBtn instanceof HTMLElement) {
      navBtn.click();
    } else {
      window.location.hash = '#diagnostics';
    }
  }

  function hasNonDefaultFilters() {
    return (
      periodKey !== DEFAULT_PERIOD_KEY ||
      granularity !== DEFAULT_GRANULARITY ||
      clientId !== '' ||
      directionId !== '' ||
      tableId !== '' ||
      interfaceId !== '' ||
      siteQuery.trim() !== '' ||
      hideIpOnly
    );
  }

  function buildQueryParams({ forExport = false } = {}) {
    const period = findPeriod(periodKey);
    /** @type {Record<string, any>} */
    const params = {
      granularity: period.days !== null ? 'daily' : granularity,
      hide_ip_only: hideIpOnly ? '1' : '0',
      sort_by: sortBy,
      sort_dir: sortDir,
    };

    if (period.hours !== null) {
      params.hours = period.hours;
    } else if (period.days !== null) {
      params.days = period.days;
    }

    if (clientId) {
      params.client_id = clientId;
    }
    const cleanSite = siteQuery.trim();
    if (cleanSite) {
      params.site = cleanSite;
    }
    if (directionId) {
      params.direction_id = directionId;
    }
    if (tableId) {
      params.table_id = tableId;
    }
    if (interfaceId) {
      params.interface_id = interfaceId;
    }

    if (!forExport) {
      params.limit = PAGE_SIZE;
      params.offset = offset;
    }

    return params;
  }

  function setRefreshButtonBusy(isBusy) {
    if (!refreshBtn) {
      return;
    }
    refreshBtn.disabled = isBusy;
    refreshBtn.innerHTML = isBusy
      ? '<span class="spinner" aria-hidden="true"></span><span>Обновление…</span>'
      : `${icon('refresh')}<span>Обновить</span>`;
  }

  function syncFilterControls() {
    const period = findPeriod(periodKey);
    const isLongPeriod = period.days !== null;
    if (isLongPeriod) {
      granularity = 'daily';
    }

    periodTabsEl.querySelectorAll('button[data-period]').forEach((btn) => {
      const active = btn.getAttribute('data-period') === period.key;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    granularityTabsEl.querySelectorAll('button[data-granularity]').forEach((btn) => {
      const key = btn.getAttribute('data-granularity');
      const isHourlyBtn = key === 'hourly';
      const disabled = isLongPeriod && isHourlyBtn;
      const active = key === granularity;
      btn.classList.toggle('active', active);
      /** @type {HTMLButtonElement} */ (btn).disabled = disabled;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      if (disabled) {
        btn.title = 'Почасовая детализация доступна для периодов до 48 часов';
      } else {
        btn.removeAttribute('title');
      }
    });

    if (siteInput.value !== siteQuery) {
      siteInput.value = siteQuery;
    }
    clientSelect.value = clientId;
    directionSelect.value = directionId;
    tableSelect.value = tableId;
    interfaceSelect.value = interfaceId;
    hideIpCheckbox.checked = hideIpOnly;

    resetFiltersBtn.classList.toggle('hidden', !hasNonDefaultFilters());
  }

  function populateReferenceSelects() {
    const clientOptions = [
      '<option value="">Все клиенты</option>',
      ...clients.map((c) => {
        const id = String(c?.id ?? '');
        const name = String(c?.name || id);
        const ip = c?.ip ? ` (${c.ip})` : '';
        return `<option value="${escapeHtml(id)}">${escapeHtml(`${name}${ip}`)}</option>`;
      }),
    ];
    if (clientId && !clients.some((c) => String(c?.id) === clientId)) {
      clientOptions.push(
        `<option value="${escapeHtml(clientId)}">${escapeHtml(clientId)}</option>`
      );
    }
    clientSelect.innerHTML = clientOptions.join('');
    clientSelect.value = clientId;

    const routeOptions = [
      '<option value="">Все маршруты</option>',
      '<option value="direct">По умолчанию (direct)</option>',
      ...routes.map((r) => {
        const id = String(r?.id ?? '');
        const name = String(r?.name || id);
        return `<option value="${escapeHtml(id)}">${escapeHtml(name)}</option>`;
      }),
    ];
    if (
      directionId &&
      directionId !== 'direct' &&
      !routes.some((r) => String(r?.id) === directionId)
    ) {
      routeOptions.push(
        `<option value="${escapeHtml(directionId)}">${escapeHtml(directionId)}</option>`
      );
    }
    directionSelect.innerHTML = routeOptions.join('');
    directionSelect.value = directionId;

    const tableOptions = [
      '<option value="">Все таблицы</option>',
      '<option value="__none__">Без таблицы</option>',
      ...tables.map((t) => {
        const id = String(t?.id ?? '');
        const name = String(t?.name || id);
        return `<option value="${escapeHtml(id)}">${escapeHtml(name)}</option>`;
      }),
    ];
    if (
      tableId &&
      tableId !== '__none__' &&
      !tables.some((t) => String(t?.id) === tableId)
    ) {
      tableOptions.push(
        `<option value="${escapeHtml(tableId)}">${escapeHtml(tableId)}</option>`
      );
    }
    tableSelect.innerHTML = tableOptions.join('');
    tableSelect.value = tableId;

    const interfaceOptions = [
      '<option value="">Все туннели</option>',
      '<option value="__direct__">direct</option>',
      '<option value="__drop__">drop</option>',
      ...interfaces.map((iface) => {
        const id = String(iface?.id ?? '');
        const name = String(iface?.name || id);
        const suffix = iface?.linux_iface ? ` (${iface.linux_iface})` : '';
        return `<option value="${escapeHtml(id)}">${escapeHtml(`${name}${suffix}`)}</option>`;
      }),
    ];
    if (
      interfaceId &&
      interfaceId !== '__direct__' &&
      interfaceId !== '__drop__' &&
      !interfaces.some((iface) => String(iface?.id) === interfaceId)
    ) {
      interfaceOptions.push(
        `<option value="${escapeHtml(interfaceId)}">${escapeHtml(interfaceId)}</option>`
      );
    }
    interfaceSelect.innerHTML = interfaceOptions.join('');
    interfaceSelect.value = interfaceId;
  }

  function renderBanners() {
    if (unmounted || !bannersEl) {
      return;
    }

    const enabled = settings?.traffic_log?.enabled;
    const runtime = settings?.runtime && typeof settings.runtime === 'object' ? settings.runtime : null;
    /** @type {string[]} */
    const blocks = [];

    if (enabled === false) {
      blocks.push(`
        <div class="alert-banner alert-banner-warning traffic-log-banner" role="status">
          ${icon('warning')}
          <div class="traffic-log-banner-body">
            <div class="traffic-log-banner-text">
              <strong>Сбор журнала трафика сейчас выключен.</strong>
              <span>Включите его в разделе «Диагностика», чтобы начать запись обращений.</span>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-action="goto-diagnostics">
              ${icon('terminal', 'icon-sm')}
              <span>Открыть «Диагностику»</span>
            </button>
          </div>
        </div>
      `);
    } else if (enabled === true && runtime && runtime.dns_enabled === false) {
      blocks.push(`
        <div class="alert-banner alert-banner-info traffic-log-banner" role="status">
          ${icon('info')}
          <div class="traffic-log-banner-body">
            <div class="traffic-log-banner-text">
              <span>DNS-перехват выключен: сайты, использующие QUIC/HTTP3 или ECH, не определяются по DNS и могут отображаться как IP-адреса.</span>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-action="goto-diagnostics">
              <span>Настроить в «Диагностике»</span>
            </button>
          </div>
        </div>
      `);
    }

    if (enabled === true && runtime && typeof runtime.last_error === 'string' && runtime.last_error.trim()) {
      blocks.push(`
        <div class="alert-banner alert-banner-warning traffic-log-banner" role="alert">
          ${icon('warning')}
          <div class="traffic-log-banner-body">
            <div class="traffic-log-banner-text">
              <strong>Замечание сборщика:</strong>
              <span>${escapeHtml(runtime.last_error.trim())}</span>
            </div>
          </div>
        </div>
      `);
    }

    bannersEl.innerHTML = blocks.join('');
    bannersEl.classList.toggle('hidden', blocks.length === 0);
  }

  function renderSummary() {
    if (unmounted || !summaryEl) {
      return;
    }
    const rxBytes = toNonNegNumber(summary?.rx_bytes);
    const txBytes = toNonNegNumber(summary?.tx_bytes);
    const totalBytes =
      summary?.total_bytes !== null && summary?.total_bytes !== undefined
        ? toNonNegNumber(summary.total_bytes)
        : rxBytes + txBytes;

    summaryEl.innerHTML = `
      <div class="traffic-log-summary-item">
        <span class="traffic-log-summary-label">Записей</span>
        <span class="traffic-log-summary-value mono">${escapeHtml(formatInteger(totalCount))}</span>
      </div>
      <div class="traffic-log-summary-item">
        <span class="traffic-log-summary-label">Уникальных сайтов</span>
        <span class="traffic-log-summary-value mono">${escapeHtml(formatInteger(summary?.unique_sites))}</span>
      </div>
      <div class="traffic-log-summary-item">
        <span class="traffic-log-summary-label">Обращений</span>
        <span class="traffic-log-summary-value mono">${escapeHtml(formatInteger(summary?.total_hits))}</span>
      </div>
      <div class="traffic-log-summary-item traffic-log-summary-item-wide">
        <span class="traffic-log-summary-label">Объём трафика</span>
        <div class="traffic-log-summary-traffic">
          <span class="traffic-log-summary-value mono">${escapeHtml(formatBytes(totalBytes))}</span>
          <span class="traffic-log-summary-sub mono">↓ ${escapeHtml(formatBytes(rxBytes))} / ↑ ${escapeHtml(formatBytes(txBytes))}</span>
        </div>
      </div>
    `;
  }

  function renderPagination() {
    if (totalCount <= 0) {
      return '';
    }
    const from = Math.min(offset + 1, totalCount);
    const to = Math.min(offset + items.length, totalCount);
    const hasPrev = offset > 0;
    const hasNext = offset + PAGE_SIZE < totalCount;
    const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
    const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));

    return `
      <div class="traffic-log-pagination">
        <div class="traffic-log-pagination-info">
          Показано <span class="mono">${escapeHtml(formatInteger(from))}–${escapeHtml(formatInteger(to))}</span> из <span class="mono">${escapeHtml(formatInteger(totalCount))}</span>
          ${totalPages > 1 ? `<span class="text-muted">· стр. <span class="mono">${currentPage}/${totalPages}</span></span>` : ''}
        </div>
        <div class="traffic-log-pagination-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-action="page-prev"
            ${hasPrev ? '' : 'disabled'}
          >Назад</button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-action="page-next"
            ${hasNext ? '' : 'disabled'}
          >Вперёд</button>
        </div>
      </div>
    `;
  }

  function renderTable() {
    if (unmounted || !tableCardEl) {
      return;
    }

    renderSummary();

    if (loading && !hasLoadedOnce) {
      tableCardEl.innerHTML = renderLoadingState('Загрузка журнала трафика…');
      return;
    }

    if (loadError && !hasLoadedOnce) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить журнал трафика',
        description: loadError,
        actionHtml: `
          <button type="button" class="btn btn-secondary" data-action="retry-load">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        `,
      });
      return;
    }

    if (items.length === 0) {
      const filtered = hasNonDefaultFilters();
      const collectionDisabled = settings?.traffic_log?.enabled === false;
      const title = filtered
        ? 'По заданным фильтрам записей не найдено'
        : 'Записей за выбранный период пока нет';
      const description = filtered
        ? 'Попробуйте ослабить фильтры, расширить период или снять ограничение по сайту.'
        : collectionDisabled
          ? 'Включите сбор журнала трафика в разделе «Диагностика» или выберите другой период.'
          : 'Записи появятся после завершения сетевых соединений клиентов. Попробуйте расширить выбранный период.';
      const actionHtml = filtered
        ? `<button type="button" class="btn btn-secondary" data-action="reset-filters">Сбросить фильтры</button>`
        : collectionDisabled
          ? `<button type="button" class="btn btn-primary" data-action="goto-diagnostics">Перейти в «Диагностику»</button>`
          : '';

      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'globe',
        title,
        description,
        actionHtml,
      });
      return;
    }

    const headHtml = TABLE_COLUMNS.map((col) => {
      const isActive = sortBy === col.key;
      const ariaSort = isActive
        ? sortDir === 'asc'
          ? 'ascending'
          : 'descending'
        : 'none';
      const indicator = isActive ? (sortDir === 'asc' ? '▲' : '▼') : '⇅';
      const thClasses = [
        'th-sortable',
        isActive ? 'is-sorted' : '',
        col.align === 'right' ? 'text-right' : '',
      ]
        .filter(Boolean)
        .join(' ');

      return `
        <th class="${thClasses}" aria-sort="${ariaSort}">
          <button
            type="button"
            class="th-sort-btn${col.align === 'right' ? ' is-right' : ''}"
            data-sort-by="${escapeHtml(col.key)}"
          >
            <span>${escapeHtml(col.label)}</span>
            <span class="th-sort-indicator" aria-hidden="true">${indicator}</span>
          </button>
        </th>
      `;
    }).join('');

    const rowsHtml = items
      .map((item) => {
        const dateText =
          effectiveGranularity === 'hourly'
            ? formatHourlyDate(item?.hour_ts, item?.date)
            : formatDailyDate(item?.date);
        const lastSeenTitle = item?.last_seen_ts
          ? `Последнее обращение: ${formatDateTime(item.last_seen_ts)}`
          : '';

        return `
          <tr>
            <td class="mono traffic-log-date-cell"${lastSeenTitle ? ` title="${escapeHtml(lastSeenTitle)}"` : ''}>
              ${escapeHtml(dateText)}
            </td>
            <td class="traffic-log-client-cell">${renderClientCell(item)}</td>
            <td>${renderSiteCell(item)}</td>
            <td class="mono text-right traffic-log-hits-cell">${escapeHtml(formatInteger(item?.hits))}</td>
            <td class="text-right traffic-log-bytes-cell">${renderBytesCell(item)}</td>
            <td class="traffic-log-route-cell">${renderRouteCell(item)}</td>
            <td class="traffic-log-table-cell">${renderTableCell(item)}</td>
            <td class="traffic-log-tunnel-cell">${renderTunnelCell(item)}</td>
          </tr>
        `;
      })
      .join('');

    tableCardEl.innerHTML = `
      <div class="table-wrap${loading ? ' is-loading' : ''}">
        <table class="data-table traffic-log-table">
          <thead>
            <tr>${headHtml}</tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
      ${renderPagination()}
    `;
  }

  async function loadMetadata({ includeReferences = true } = {}) {
    const seq = ++metaRequestSeq;
    const tasks = [api.getTrafficLogSettings().catch(() => null)];
    if (includeReferences) {
      tasks.push(
        api.listClients().catch(() => null),
        api.listRoutes().catch(() => null),
        api.listTables().catch(() => null),
        api.listInterfaces().catch(() => null)
      );
    }

    const [settingsRes, clientsRes, routesRes, tablesRes, interfacesRes] =
      await Promise.all(tasks);

    if (unmounted || seq !== metaRequestSeq) {
      return;
    }

    if (settingsRes && typeof settingsRes === 'object') {
      settings = settingsRes;
      renderBanners();
      if (hasLoadedOnce && items.length === 0) {
        renderTable();
      }
    }

    if (includeReferences) {
      if (Array.isArray(clientsRes?.clients)) {
        clients = clientsRes.clients;
      }
      if (Array.isArray(routesRes?.routes)) {
        routes = routesRes.routes;
      }
      if (Array.isArray(tablesRes?.tables)) {
        tables = tablesRes.tables;
      }
      if (Array.isArray(interfacesRes?.interfaces)) {
        interfaces = interfacesRes.interfaces;
      }
      populateReferenceSelects();
    }
  }

  async function loadLog({ silent = false, allowOffsetReset = true } = {}) {
    const seq = ++requestSeq;
    if (!silent) {
      loading = true;
      loadError = '';
      setRefreshButtonBusy(true);
      if (!hasLoadedOnce) {
        renderTable();
      } else {
        const wrap = tableCardEl.querySelector('.table-wrap');
        if (wrap) {
          wrap.classList.add('is-loading');
        }
      }
    }

    try {
      const res = await api.getTrafficLog(buildQueryParams({ forExport: false }));
      if (unmounted || seq !== requestSeq) {
        return;
      }

      const nextItems = Array.isArray(res?.items) ? res.items : [];
      const nextTotal = toNonNegNumber(res?.total_count);
      const nextGranularity =
        res?.granularity === 'daily' || res?.granularity === 'hourly'
          ? res.granularity
          : findPeriod(periodKey).days !== null
            ? 'daily'
            : granularity;

      if (
        allowOffsetReset &&
        offset > 0 &&
        nextItems.length === 0 &&
        nextTotal > 0 &&
        offset >= nextTotal
      ) {
        offset = 0;
        await loadLog({ silent, allowOffsetReset: false });
        return;
      }

      effectiveGranularity = nextGranularity;
      totalCount = nextTotal;
      items = nextItems;
      summary =
        res?.summary && typeof res.summary === 'object'
          ? {
              total_hits: toNonNegNumber(res.summary.total_hits),
              rx_bytes: toNonNegNumber(res.summary.rx_bytes),
              tx_bytes: toNonNegNumber(res.summary.tx_bytes),
              total_bytes: toNonNegNumber(res.summary.total_bytes),
              unique_sites: toNonNegNumber(res.summary.unique_sites),
            }
          : {
              total_hits: 0,
              rx_bytes: 0,
              tx_bytes: 0,
              total_bytes: 0,
              unique_sites: 0,
            };

      hasLoadedOnce = true;
      loading = false;
      loadError = '';
      renderTable();
    } catch (err) {
      if (unmounted || seq !== requestSeq) {
        return;
      }
      const msg = formatApiError(err);
      loading = false;
      if (!silent) {
        if (!hasLoadedOnce) {
          loadError = msg;
          renderTable();
        } else {
          const wrap = tableCardEl.querySelector('.table-wrap');
          if (wrap) {
            wrap.classList.remove('is-loading');
          }
          showToast(msg, 'error', 6000);
        }
      } else {
        throw err;
      }
    } finally {
      if (!unmounted && seq === requestSeq && !silent) {
        setRefreshButtonBusy(false);
      }
    }
  }

  function clearSearchTimer() {
    if (searchTimerId !== null) {
      window.clearTimeout(searchTimerId);
      searchTimerId = null;
    }
  }

  function triggerExportCsv() {
    const url = api.getTrafficLogExportUrl(buildQueryParams({ forExport: true }));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', '');
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  function resetFilters() {
    clearSearchTimer();
    periodKey = DEFAULT_PERIOD_KEY;
    granularity = DEFAULT_GRANULARITY;
    preferredShortGranularity = DEFAULT_GRANULARITY;
    clientId = '';
    directionId = '';
    tableId = '';
    interfaceId = '';
    siteQuery = '';
    hideIpOnly = false;
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  }

  function handlePeriodClick(nextKey) {
    const period = findPeriod(nextKey);
    if (period.key === periodKey) {
      return;
    }
    periodKey = period.key;
    if (period.days !== null) {
      granularity = 'daily';
    } else {
      granularity = preferredShortGranularity;
    }
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  }

  function handleGranularityClick(nextGranularity) {
    const period = findPeriod(periodKey);
    if (period.days !== null && nextGranularity === 'hourly') {
      return;
    }
    if (nextGranularity !== 'hourly' && nextGranularity !== 'daily') {
      return;
    }
    if (nextGranularity === granularity) {
      return;
    }
    granularity = nextGranularity;
    if (period.hours !== null) {
      preferredShortGranularity = nextGranularity;
    }
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  }

  function handleSortClick(columnKey) {
    const col = TABLE_COLUMNS.find((c) => c.key === columnKey);
    if (!col) {
      return;
    }
    if (sortBy === col.key) {
      sortDir = sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      sortBy = col.key;
      sortDir = col.defaultDir;
    }
    offset = 0;
    loadLog({ silent: false });
  }

  const onRootClick = (event) => {
    if (unmounted || !(event.target instanceof Element)) {
      return;
    }

    const periodBtn = event.target.closest('button[data-period]');
    if (periodBtn && rootEl.contains(periodBtn)) {
      const key = periodBtn.getAttribute('data-period');
      if (key) {
        handlePeriodClick(key);
      }
      return;
    }

    const granBtn = event.target.closest('button[data-granularity]');
    if (granBtn && rootEl.contains(granBtn)) {
      const key = granBtn.getAttribute('data-granularity');
      if (key) {
        handleGranularityClick(key);
      }
      return;
    }

    const sortBtn = event.target.closest('button[data-sort-by]');
    if (sortBtn && rootEl.contains(sortBtn)) {
      const key = sortBtn.getAttribute('data-sort-by');
      if (key) {
        handleSortClick(key);
      }
      return;
    }

    const actionEl = event.target.closest('[data-action]');
    if (!actionEl || !rootEl.contains(actionEl)) {
      return;
    }

    const action = actionEl.getAttribute('data-action');
    switch (action) {
      case 'export-csv':
        triggerExportCsv();
        break;
      case 'refresh-log':
      case 'retry-load':
        Promise.all([
          loadMetadata({ includeReferences: true }),
          loadLog({ silent: false }),
        ]);
        break;
      case 'goto-diagnostics':
        goToDiagnostics();
        break;
      case 'reset-filters':
        resetFilters();
        break;
      case 'page-prev':
        if (offset > 0) {
          offset = Math.max(0, offset - PAGE_SIZE);
          loadLog({ silent: false });
        }
        break;
      case 'page-next':
        if (offset + PAGE_SIZE < totalCount) {
          offset += PAGE_SIZE;
          loadLog({ silent: false });
        }
        break;
      default:
        break;
    }
  };

  const onSiteInput = () => {
    if (unmounted) {
      return;
    }
    siteQuery = siteInput.value;
    syncFilterControls();
    clearSearchTimer();
    searchTimerId = window.setTimeout(() => {
      searchTimerId = null;
      if (unmounted) {
        return;
      }
      offset = 0;
      loadLog({ silent: false });
    }, SEARCH_DEBOUNCE_MS);
  };

  const onSiteKeyDown = (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      clearSearchTimer();
      siteQuery = siteInput.value;
      offset = 0;
      syncFilterControls();
      loadLog({ silent: false });
    }
  };

  const onSelectOrCheckboxChange = (event) => {
    if (unmounted) {
      return;
    }
    const target = event.target;
    if (target === clientSelect) {
      clientId = clientSelect.value;
    } else if (target === directionSelect) {
      directionId = directionSelect.value;
    } else if (target === tableSelect) {
      tableId = tableSelect.value;
    } else if (target === interfaceSelect) {
      interfaceId = interfaceSelect.value;
    } else if (target === hideIpCheckbox) {
      hideIpOnly = hideIpCheckbox.checked;
    } else {
      return;
    }
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  };

  rootEl.addEventListener('click', onRootClick);
  siteInput.addEventListener('input', onSiteInput);
  siteInput.addEventListener('keydown', onSiteKeyDown);
  clientSelect.addEventListener('change', onSelectOrCheckboxChange);
  directionSelect.addEventListener('change', onSelectOrCheckboxChange);
  tableSelect.addEventListener('change', onSelectOrCheckboxChange);
  interfaceSelect.addEventListener('change', onSelectOrCheckboxChange);
  hideIpCheckbox.addEventListener('change', onSelectOrCheckboxChange);

  syncFilterControls();
  renderSummary();

  // Начальная загрузка настроек, справочников и данных журнала
  loadMetadata({ includeReferences: true });
  loadLog({ silent: false });

  return {
    async refresh(silent = false) {
      if (unmounted) {
        return;
      }
      const isSilent =
        typeof silent === 'object' && silent !== null
          ? Boolean(silent.silent)
          : Boolean(silent);
      await Promise.all([
        loadMetadata({ includeReferences: !isSilent }),
        loadLog({ silent: isSilent }),
      ]);
    },
    unmount() {
      unmounted = true;
      requestSeq += 1;
      metaRequestSeq += 1;
      clearSearchTimer();
      rootEl.removeEventListener('click', onRootClick);
      siteInput.removeEventListener('input', onSiteInput);
      siteInput.removeEventListener('keydown', onSiteKeyDown);
      clientSelect.removeEventListener('change', onSelectOrCheckboxChange);
      directionSelect.removeEventListener('change', onSelectOrCheckboxChange);
      tableSelect.removeEventListener('change', onSelectOrCheckboxChange);
      interfaceSelect.removeEventListener('change', onSelectOrCheckboxChange);
      hideIpCheckbox.removeEventListener('change', onSelectOrCheckboxChange);
    },
  };
}
