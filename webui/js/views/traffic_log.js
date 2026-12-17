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

const MULTISELECT_KINDS = ['client', 'direction', 'table', 'interface'];
const MULTISELECT_SEARCH_THRESHOLD = 6;

const MULTISELECT_CONFIG = {
  client: {
    label: 'Клиент',
    filterAttr: 'data-filter-client',
    ariaLabel: 'Фильтр по клиенту',
    allLabel: 'Все клиенты',
    multiPrefix: 'Клиенты',
    emptyLabel: 'Нет доступных клиентов',
  },
  direction: {
    label: 'Маршрут',
    filterAttr: 'data-filter-direction',
    ariaLabel: 'Фильтр по маршруту',
    allLabel: 'Все маршруты',
    multiPrefix: 'Маршруты',
    emptyLabel: 'Нет доступных маршрутов',
  },
  table: {
    label: 'Таблица',
    filterAttr: 'data-filter-table',
    ariaLabel: 'Фильтр по таблице',
    allLabel: 'Все таблицы',
    multiPrefix: 'Таблицы',
    emptyLabel: 'Нет доступных таблиц',
  },
  interface: {
    label: 'Тоннель',
    filterAttr: 'data-filter-interface',
    ariaLabel: 'Фильтр по тоннелю',
    allLabel: 'Все туннели',
    multiPrefix: 'Туннели',
    emptyLabel: 'Нет доступных туннелей',
  },
};

function multiSelectChevronIcon() {
  return (
    '<svg class="multi-select-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<polyline points="6 9 12 15 18 9"/>' +
    '</svg>'
  );
}

function renderMultiSelectField(kind) {
  const cfg = MULTISELECT_CONFIG[kind];
  return `
    <div class="traffic-log-select-field">
      <span class="traffic-log-filter-label">${escapeHtml(cfg.label)}</span>
      <div class="multi-select traffic-log-multi-select" data-multiselect="${kind}" ${cfg.filterAttr}>
        <button
          type="button"
          class="multi-select-trigger traffic-log-multi-trigger"
          data-multiselect-trigger="${kind}"
          aria-haspopup="listbox"
          aria-expanded="false"
          aria-label="${escapeHtml(cfg.ariaLabel)}"
        >
          <span class="multi-select-trigger-label" data-multiselect-label="${kind}">${escapeHtml(cfg.allLabel)}</span>
          ${multiSelectChevronIcon()}
        </button>
        <div
          class="multi-select-dropdown hidden"
          data-multiselect-dropdown="${kind}"
          role="listbox"
          aria-multiselectable="true"
        >
          <div class="multi-select-header">
            <span class="multi-select-count" data-multiselect-count="${kind}">${escapeHtml(cfg.allLabel)}</span>
            <button
              type="button"
              class="multi-select-reset"
              data-multiselect-reset="${kind}"
              disabled
            >Сбросить (все)</button>
          </div>
          <div class="multi-select-search hidden" data-multiselect-search-wrap="${kind}">
            <input
              type="text"
              data-multiselect-search="${kind}"
              placeholder="Поиск…"
              autocomplete="off"
              aria-label="${escapeHtml(`Поиск: ${cfg.label}`)}"
            >
          </div>
          <div class="multi-select-list" data-multiselect-list="${kind}"></div>
        </div>
      </div>
    </div>
  `;
}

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
  /** @type {string[]} */
  let selectedClientIds = [];
  /** @type {string[]} */
  let selectedDirectionIds = [];
  /** @type {string[]} */
  let selectedTableIds = [];
  /** @type {string[]} */
  let selectedInterfaceIds = [];
  /** @type {'client' | 'direction' | 'table' | 'interface' | null} */
  let openDropdown = null;
  const dropdownSearch = {
    client: '',
    direction: '',
    table: '',
    interface: '',
  };
  const lastRenderedListSig = {
    client: '',
    direction: '',
    table: '',
    interface: '',
  };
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
          ${MULTISELECT_KINDS.map((kind) => renderMultiSelectField(kind)).join('')}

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
      selectedClientIds.length > 0 ||
      selectedDirectionIds.length > 0 ||
      selectedTableIds.length > 0 ||
      selectedInterfaceIds.length > 0 ||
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

    if (selectedClientIds.length) {
      params.client_id = [...selectedClientIds];
    }
    const cleanSite = siteQuery.trim();
    if (cleanSite) {
      params.site = cleanSite;
    }
    if (selectedDirectionIds.length) {
      params.direction_id = [...selectedDirectionIds];
    }
    if (selectedTableIds.length) {
      params.table_id = [...selectedTableIds];
    }
    if (selectedInterfaceIds.length) {
      params.interface_id = [...selectedInterfaceIds];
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

  function getSelectedIds(kind) {
    switch (kind) {
      case 'client':
        return selectedClientIds;
      case 'direction':
        return selectedDirectionIds;
      case 'table':
        return selectedTableIds;
      case 'interface':
        return selectedInterfaceIds;
      default:
        return [];
    }
  }

  function setSelectedIds(kind, nextIds) {
    /** @type {string[]} */
    const deduped = [];
    const seen = new Set();
    for (const rawId of nextIds) {
      const id = String(rawId ?? '');
      if (id && !seen.has(id)) {
        seen.add(id);
        deduped.push(id);
      }
    }
    switch (kind) {
      case 'client':
        selectedClientIds = deduped;
        break;
      case 'direction':
        selectedDirectionIds = deduped;
        break;
      case 'table':
        selectedTableIds = deduped;
        break;
      case 'interface':
        selectedInterfaceIds = deduped;
        break;
      default:
        break;
    }
  }

  /**
   * Возвращает список опций `{ id, name, sub }` для указанного мультиселекта.
   * @param {'client' | 'direction' | 'table' | 'interface'} kind
   * @returns {Array<{ id: string, name: string, sub: string }>}
   */
  function getOptionsForKind(kind) {
    /** @type {Array<{ id: string, name: string, sub: string }>} */
    const list = [];
    const seen = new Set();

    const pushOption = (id, name, sub = '') => {
      const normalizedId = String(id ?? '');
      if (!normalizedId || seen.has(normalizedId)) {
        return;
      }
      seen.add(normalizedId);
      list.push({
        id: normalizedId,
        name: String(name || normalizedId),
        sub: String(sub || ''),
      });
    };

    if (kind === 'client') {
      for (const c of clients) {
        const id = String(c?.id ?? '');
        if (!id) {
          continue;
        }
        pushOption(id, String(c?.name || id), c?.ip ? String(c.ip) : '');
      }
      pushOption('__other__', 'Прочие', '');
    } else if (kind === 'direction') {
      pushOption('direct', 'По умолчанию (direct)', '');
      for (const r of routes) {
        const id = String(r?.id ?? '');
        if (!id) {
          continue;
        }
        pushOption(id, String(r?.name || id), '');
      }
    } else if (kind === 'table') {
      pushOption('__none__', 'Без таблицы', '');
      for (const t of tables) {
        const id = String(t?.id ?? '');
        if (!id) {
          continue;
        }
        pushOption(id, String(t?.name || id), '');
      }
    } else if (kind === 'interface') {
      pushOption('__direct__', 'direct', '');
      pushOption('__drop__', 'drop', '');
      for (const iface of interfaces) {
        const id = String(iface?.id ?? '');
        if (!id) {
          continue;
        }
        pushOption(
          id,
          String(iface?.name || id),
          iface?.linux_iface ? String(iface.linux_iface) : ''
        );
      }
    }

    for (const selectedId of getSelectedIds(kind)) {
      if (selectedId && !seen.has(selectedId)) {
        pushOption(selectedId, selectedId, '');
      }
    }

    return list;
  }

  function formatTriggerDisplay(kind, options, selectedIds) {
    const cfg = MULTISELECT_CONFIG[kind];
    if (!selectedIds.length) {
      return { label: cfg.allLabel, title: cfg.allLabel };
    }
    const byId = new Map(options.map((opt) => [opt.id, opt]));
    if (selectedIds.length === 1) {
      const id = selectedIds[0];
      const opt = byId.get(id);
      const name = opt ? opt.name : id;
      const fullTitle =
        opt && opt.sub && opt.sub !== opt.name ? `${name} (${opt.sub})` : name;
      return { label: name, title: fullTitle };
    }
    const label = `${cfg.multiPrefix}: ${selectedIds.length}`;
    const names = selectedIds.map((id) => byId.get(id)?.name || id);
    return {
      label,
      title: `${label} — ${names.join(', ')}`,
    };
  }

  function syncDropdownOpenState() {
    for (const kind of MULTISELECT_KINDS) {
      const wrapEl = rootEl.querySelector(`[data-multiselect="${kind}"]`);
      const triggerEl = rootEl.querySelector(`[data-multiselect-trigger="${kind}"]`);
      const dropdownEl = rootEl.querySelector(`[data-multiselect-dropdown="${kind}"]`);
      const isOpen = openDropdown === kind;
      if (wrapEl) {
        wrapEl.classList.toggle('is-open', isOpen);
      }
      if (triggerEl) {
        triggerEl.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      }
      if (dropdownEl) {
        dropdownEl.classList.toggle('hidden', !isOpen);
      }
    }
  }

  function syncMultiSelectTrigger(kind, options = getOptionsForKind(kind)) {
    const cfg = MULTISELECT_CONFIG[kind];
    const selectedIds = getSelectedIds(kind);
    const hasFilter = selectedIds.length > 0;
    const { label, title } = formatTriggerDisplay(kind, options, selectedIds);

    const triggerEl = rootEl.querySelector(`[data-multiselect-trigger="${kind}"]`);
    const labelEl = rootEl.querySelector(`[data-multiselect-label="${kind}"]`);
    const countEl = rootEl.querySelector(`[data-multiselect-count="${kind}"]`);
    const resetEl = /** @type {HTMLButtonElement | null} */ (
      rootEl.querySelector(`[data-multiselect-reset="${kind}"]`)
    );

    if (labelEl) {
      labelEl.textContent = label;
    }
    if (triggerEl) {
      triggerEl.classList.toggle('is-filtered', hasFilter);
      triggerEl.setAttribute('title', title);
    }
    if (countEl) {
      countEl.textContent = hasFilter
        ? `Выбрано: ${selectedIds.length}`
        : cfg.allLabel;
    }
    if (resetEl) {
      resetEl.disabled = !hasFilter;
    }
  }

  function renderMultiSelectList(kind, options = getOptionsForKind(kind)) {
    const listEl = /** @type {HTMLElement | null} */ (
      rootEl.querySelector(`[data-multiselect-list="${kind}"]`)
    );
    if (!listEl) {
      return;
    }

    const cfg = MULTISELECT_CONFIG[kind];
    const selectedIds = getSelectedIds(kind);
    const selectedSet = new Set(selectedIds);
    const rawSearch = dropdownSearch[kind] || '';
    const searchQuery = rawSearch.trim().toLowerCase();

    const searchWrapEl = rootEl.querySelector(
      `[data-multiselect-search-wrap="${kind}"]`
    );
    if (searchWrapEl) {
      const showSearch =
        options.length > MULTISELECT_SEARCH_THRESHOLD || searchQuery.length > 0;
      searchWrapEl.classList.toggle('hidden', !showSearch);
    }

    const filtered = searchQuery
      ? options.filter((opt) => {
          const haystack = `${opt.name} ${opt.sub} ${opt.id}`.toLowerCase();
          return haystack.includes(searchQuery);
        })
      : options;

    const signature =
      filtered.map((opt) => `${opt.id}|${opt.name}|${opt.sub}`).join('\n') ||
      `__empty__:${searchQuery}`;

    if (lastRenderedListSig[kind] === signature) {
      listEl.querySelectorAll('input[type="checkbox"]').forEach((input) => {
        if (input instanceof HTMLInputElement) {
          input.checked = selectedSet.has(input.value);
        }
      });
      return;
    }

    let html = '';
    if (!filtered.length) {
      html = `<div class="multi-select-empty">${
        searchQuery ? 'Ничего не найдено' : escapeHtml(cfg.emptyLabel)
      }</div>`;
    } else {
      html = filtered
        .map((opt) => {
          const checked = selectedSet.has(opt.id) ? ' checked' : '';
          const showSub = Boolean(opt.sub) && opt.sub !== opt.name;
          const optionTitle = showSub ? `${opt.name} (${opt.sub})` : opt.name;
          const subHtml = showSub
            ? `<span class="multi-select-option-sub">${escapeHtml(opt.sub)}</span>`
            : '';
          return `
            <label class="multi-select-option" title="${escapeHtml(optionTitle)}">
              <span class="multi-select-option-main">
                <input type="checkbox" data-multiselect-checkbox="${kind}" value="${escapeHtml(opt.id)}"${checked}>
                <span class="multi-select-option-name">${escapeHtml(opt.name)}</span>
              </span>
              ${subHtml}
            </label>
          `;
        })
        .join('');
    }

    const prevScrollTop = listEl.scrollTop;
    listEl.innerHTML = html;
    listEl.scrollTop = prevScrollTop;
    lastRenderedListSig[kind] = signature;
  }

  function syncMultiSelects() {
    for (const kind of MULTISELECT_KINDS) {
      const options = getOptionsForKind(kind);
      syncMultiSelectTrigger(kind, options);
      renderMultiSelectList(kind, options);
    }
    syncDropdownOpenState();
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
    syncMultiSelects();
    hideIpCheckbox.checked = hideIpOnly;

    resetFiltersBtn.classList.toggle('hidden', !hasNonDefaultFilters());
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
      syncMultiSelects();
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
    selectedClientIds = [];
    selectedDirectionIds = [];
    selectedTableIds = [];
    selectedInterfaceIds = [];
    openDropdown = null;
    for (const kind of MULTISELECT_KINDS) {
      dropdownSearch[kind] = '';
      const searchInput = /** @type {HTMLInputElement | null} */ (
        rootEl.querySelector(`[data-multiselect-search="${kind}"]`)
      );
      if (searchInput) {
        searchInput.value = '';
      }
    }
    siteQuery = '';
    hideIpOnly = false;
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  }

  function handleMultiSelectReset(kind) {
    const current = getSelectedIds(kind);
    const hadSearch = Boolean(dropdownSearch[kind]);
    if (!current.length && !hadSearch) {
      return;
    }
    setSelectedIds(kind, []);
    dropdownSearch[kind] = '';
    const searchInput = /** @type {HTMLInputElement | null} */ (
      rootEl.querySelector(`[data-multiselect-search="${kind}"]`)
    );
    if (searchInput) {
      searchInput.value = '';
    }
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

    const triggerBtn = event.target.closest('[data-multiselect-trigger]');
    if (triggerBtn && rootEl.contains(triggerBtn)) {
      const kind = triggerBtn.getAttribute('data-multiselect-trigger');
      if (kind && MULTISELECT_KINDS.includes(kind)) {
        openDropdown =
          openDropdown === kind
            ? null
            : /** @type {'client' | 'direction' | 'table' | 'interface'} */ (kind);
        syncMultiSelects();
        if (openDropdown) {
          const searchWrapEl = rootEl.querySelector(
            `[data-multiselect-search-wrap="${openDropdown}"]`
          );
          const searchInput = /** @type {HTMLInputElement | null} */ (
            rootEl.querySelector(`[data-multiselect-search="${openDropdown}"]`)
          );
          if (
            searchWrapEl &&
            !searchWrapEl.classList.contains('hidden') &&
            searchInput
          ) {
            try {
              searchInput.focus({ preventScroll: true });
            } catch (_err) {
              searchInput.focus();
            }
          }
        }
      }
      return;
    }

    const multiResetBtn = event.target.closest('[data-multiselect-reset]');
    if (multiResetBtn && rootEl.contains(multiResetBtn)) {
      const kind = multiResetBtn.getAttribute('data-multiselect-reset');
      if (kind && MULTISELECT_KINDS.includes(kind)) {
        handleMultiSelectReset(kind);
      }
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

  const onMultiSelectSearchInput = (event) => {
    if (unmounted) {
      return;
    }
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    const kind = target.getAttribute('data-multiselect-search');
    if (!kind || !MULTISELECT_KINDS.includes(kind) || !rootEl.contains(target)) {
      return;
    }
    dropdownSearch[kind] = target.value || '';
    renderMultiSelectList(kind);
  };

  const onRootChange = (event) => {
    if (unmounted) {
      return;
    }
    const target = event.target;
    if (target === hideIpCheckbox) {
      hideIpOnly = hideIpCheckbox.checked;
      offset = 0;
      syncFilterControls();
      loadLog({ silent: false });
      return;
    }
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    const kind = target.getAttribute('data-multiselect-checkbox');
    if (!kind || !MULTISELECT_KINDS.includes(kind) || !rootEl.contains(target)) {
      return;
    }
    const itemId = target.value;
    if (!itemId) {
      return;
    }
    const currentList = getSelectedIds(kind);
    const nextList = target.checked
      ? currentList.includes(itemId)
        ? currentList
        : [...currentList, itemId]
      : currentList.filter((id) => id !== itemId);
    setSelectedIds(kind, nextList);
    offset = 0;
    syncFilterControls();
    loadLog({ silent: false });
  };

  const onDocumentClick = (event) => {
    if (unmounted || !openDropdown) {
      return;
    }
    const path = typeof event.composedPath === 'function' ? event.composedPath() : [];
    for (const node of path) {
      if (
        node instanceof Element &&
        node.hasAttribute('data-multiselect') &&
        rootEl.contains(node)
      ) {
        return;
      }
    }
    const target = event.target;
    if (target instanceof Element) {
      const insideMultiSelect = target.closest('[data-multiselect]');
      if (insideMultiSelect && rootEl.contains(insideMultiSelect)) {
        return;
      }
    }
    openDropdown = null;
    syncDropdownOpenState();
  };

  const onDocumentKeyDown = (event) => {
    if (unmounted || event.key !== 'Escape' || !openDropdown) {
      return;
    }
    openDropdown = null;
    syncDropdownOpenState();
  };

  rootEl.addEventListener('click', onRootClick);
  rootEl.addEventListener('change', onRootChange);
  rootEl.addEventListener('input', onMultiSelectSearchInput);
  siteInput.addEventListener('input', onSiteInput);
  siteInput.addEventListener('keydown', onSiteKeyDown);
  document.addEventListener('click', onDocumentClick);
  document.addEventListener('keydown', onDocumentKeyDown);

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
      rootEl.removeEventListener('change', onRootChange);
      rootEl.removeEventListener('input', onMultiSelectSearchInput);
      siteInput.removeEventListener('input', onSiteInput);
      siteInput.removeEventListener('keydown', onSiteKeyDown);
      document.removeEventListener('click', onDocumentClick);
      document.removeEventListener('keydown', onDocumentKeyDown);
    },
  };
}
