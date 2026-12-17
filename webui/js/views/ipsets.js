/**
 * Вкладка «IP-списки» (ipset hash:net): поддержка статических (URL/ручные IP)
 * и динамических (по доменным группам через dnsmasq) списков, фильтры,
 * ручное обновление/очистка, создание и редактирование в модальном окне.
 */

import { api } from '../api.js';
import { icon } from '../icons.js';
import {
  bindTableRowDoubleClick,
  confirmModal,
  debounce,
  escapeHtml,
  formatApiError,
  formatDateTime,
  formatDuration,
  formatRelativeTime,
  openModal,
  renderCascadeBadge,
  renderEmptyState,
  renderLoadingState,
  showToast,
} from '../ui.js';

const IPSET_ID_RE = /^[a-z0-9_]{1,20}$/;
const DEFAULT_DYNAMIC_TTL = 86400;
const MIN_DYNAMIC_TTL = 60;
const MAX_DYNAMIC_TTL = 604800;

const FILTERS = [
  { id: 'all', label: 'Все' },
  { id: 'static', label: 'Статические' },
  { id: 'dynamic', label: 'Динамические' },
  { id: 'error', label: 'С ошибкой' },
  { id: 'disabled', label: 'Отключены / Пауза' },
];

/**
 * Возвращает нормализованный режим IP-списка ('static' | 'dynamic').
 * @param {Record<string, any> | null | undefined} item
 * @returns {'static' | 'dynamic'}
 */
function getIpsetMode(item) {
  return item?.mode === 'dynamic' ? 'dynamic' : 'static';
}

/**
 * Форматирует TTL динамического IP-списка в секундах.
 * @param {number | string | null | undefined} rawTtl
 * @returns {string}
 */
function formatDynamicTtl(rawTtl) {
  const num = Number(rawTtl);
  if (!Number.isFinite(num) || num <= 0) {
    return '24 ч (86400 с)';
  }
  const sec = Math.floor(num);
  if (sec >= 3600 && sec <= 86400 && sec % 3600 === 0) {
    return `${sec / 3600} ч (${sec} с)`;
  }
  return `${formatDuration(sec)} (${sec} с)`;
}

/**
 * Разбирает многострочное поле URL-источников.
 * @param {string} raw
 * @returns {string[]}
 */
function parseUrlLines(raw) {
  const lines = String(raw ?? '').split(/\r?\n/);
  const result = [];
  const seen = new Set();
  for (const line of lines) {
    const cleaned = line.trim();
    if (!cleaned || cleaned.startsWith('#')) {
      continue;
    }
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      result.push(cleaned);
    }
  }
  return result;
}

/**
 * Разбирает многострочное поле ручных записей IPv4/CIDR,
 * отбрасывая пустые строки и #-комментарии.
 * @param {string} raw
 * @returns {string[]}
 */
function parseManualEntries(raw) {
  const lines = String(raw ?? '').split(/\r?\n/);
  const result = [];
  const seen = new Set();
  for (const line of lines) {
    const body = line.split('#', 1)[0].trim();
    if (!body) {
      continue;
    }
    if (!seen.has(body)) {
      seen.add(body);
      result.push(body);
    }
  }
  return result;
}

/**
 * Проверяет базовую корректность HTTP/HTTPS URL.
 * @param {string} urlStr
 * @returns {boolean}
 */
function isValidHttpUrl(urlStr) {
  if (!urlStr || /\s/.test(urlStr)) {
    return false;
  }
  try {
    const parsed = new URL(urlStr);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname);
  } catch (_err) {
    return false;
  }
}

/**
 * Проверяет, подходит ли IP-список под выбранный фильтр-чип.
 * @param {Record<string, any>} item
 * @param {string} filterId
 * @returns {boolean}
 */
function matchesFilter(item, filterId) {
  const mode = getIpsetMode(item);
  const hasError = Boolean(item.last_error);

  switch (filterId) {
    case 'static':
      return mode === 'static';
    case 'dynamic':
      return mode === 'dynamic';
    case 'error':
      return hasError;
    case 'disabled':
      return item.enabled === false || Boolean(item.cascade_disabled);
    default:
      return true;
  }
}

/**
 * Проверяет, подходит ли IP-список под поисковый запрос.
 * @param {Record<string, any>} item
 * @param {string} query
 * @param {Map<string, Record<string, any>>} domainGroupsById
 * @returns {boolean}
 */
function matchesSearch(item, query, domainGroupsById) {
  if (!query) {
    return true;
  }
  const q = query.toLowerCase();
  const id = String(item.id ?? '').toLowerCase();
  const name = String(item.name ?? '').toLowerCase();
  const setName = `mynet_${id}`;
  const mode = getIpsetMode(item);
  const modeLabel = mode === 'dynamic' ? 'динамический dynamic' : 'статический static';

  if (
    name.includes(q) ||
    id.includes(q) ||
    setName.includes(q) ||
    modeLabel.includes(q)
  ) {
    return true;
  }
  if (Array.isArray(item.urls) && item.urls.some((u) => String(u).toLowerCase().includes(q))) {
    return true;
  }
  if (
    Array.isArray(item.manual_entries) &&
    item.manual_entries.some((e) => String(e).toLowerCase().includes(q))
  ) {
    return true;
  }
  if (Array.isArray(item.domain_group_ids)) {
    for (const dgId of item.domain_group_ids) {
      const idStr = String(dgId ?? '');
      const dg = domainGroupsById.get(idStr);
      const dgName = dg && dg.name ? String(dg.name).toLowerCase() : '';
      if (idStr.toLowerCase().includes(q) || dgName.includes(q)) {
        return true;
      }
    }
  }
  if (item.last_error && String(item.last_error).toLowerCase().includes(q)) {
    return true;
  }
  return false;
}

/**
 * Рендерит бейдж режима IP-списка.
 * @param {'static' | 'dynamic'} mode
 * @returns {string}
 */
function renderModeBadge(mode) {
  if (mode === 'dynamic') {
    return '<span class="badge badge-accent" title="Динамический набор: пополняется через dnsmasq">Динамический</span>';
  }
  return '<span class="badge badge-neutral" title="Статический набор: URL-источники и ручные IPv4/CIDR">Статический</span>';
}

/**
 * Рендерит ячейку «Источники» для IP-списка.
 * @param {Record<string, any>} item
 * @param {Map<string, Record<string, any>>} domainGroupsById
 * @returns {string}
 */
function renderSourcesCell(item, domainGroupsById) {
  const mode = getIpsetMode(item);

  if (mode === 'dynamic') {
    const groupIds = Array.isArray(item.domain_group_ids) ? item.domain_group_ids : [];
    const ttlVal = Number(item.dynamic_ttl ?? DEFAULT_DYNAMIC_TTL);
    const groupsHtml =
      groupIds.length > 0
        ? groupIds
            .map((gid) => {
              const idStr = String(gid ?? '');
              const dg = domainGroupsById.get(idStr);
              const label = dg?.name ? String(dg.name) : idStr;
              const titleAttr = dg?.name ? `${dg.name} (${idStr})` : idStr;
              const dgDisabled = Boolean(dg && dg.enabled === false);
              const pillClass = dgDisabled ? 'pill pill-disabled' : 'pill';
              const pillTitle = dgDisabled ? `${titleAttr} (отключена)` : titleAttr;
              return `<span class="${pillClass}" title="${escapeHtml(pillTitle)}">${icon('globe', 'icon-sm')}<span>${escapeHtml(label)}</span></span>`;
            })
            .join('')
        : '<span class="text-muted" style="font-size: 12.5px;">Группы не привязаны</span>';

    return `
      <div class="pill-list">${groupsHtml}</div>
      <div class="cell-sub mono">TTL: ${escapeHtml(formatDynamicTtl(ttlVal))}</div>
    `;
  }

  const urls = Array.isArray(item.urls) ? item.urls : [];
  const manual = Array.isArray(item.manual_entries) ? item.manual_entries : [];

  let previewHtml = '';
  if (urls.length > 0) {
    const extra = urls.length > 1 ? ` (+${urls.length - 1})` : '';
    const previewText = `${urls[0]}${extra}`;
    previewHtml = `<div class="cell-sub truncate" style="max-width: 300px;" title="${escapeHtml(urls.join('\n'))}">${escapeHtml(previewText)}</div>`;
  } else if (manual.length > 0) {
    const extra = manual.length > 1 ? ` (+${manual.length - 1})` : '';
    const previewText = `${manual[0]}${extra}`;
    previewHtml = `<div class="cell-sub mono truncate" style="max-width: 300px;" title="${escapeHtml(manual.slice(0, 20).join('\n'))}">${escapeHtml(previewText)}</div>`;
  }

  return `
    <div class="pill-list">
      <span class="pill">URL: <strong class="mono">${urls.length}</strong></span>
      <span class="pill">Ручных: <strong class="mono">${manual.length}</strong></span>
    </div>
    ${previewHtml}
  `;
}

/**
 * Рендерит ячейку «Статус» для IP-списка.
 * @param {Record<string, any>} item
 * @param {boolean | null} dnsEnabled
 * @returns {string}
 */
function renderStatusCell(item, dnsEnabled) {
  if (item.enabled === false) {
    return `
      <div>
        <span class="badge badge-disabled" title="IP-список отключён вручную (исключён из маршрутизации, кэш на диске сохранён)">
          <span class="status-dot"></span>Отключён
        </span>
        <div class="cell-sub">Выключен вручную</div>
      </div>
    `;
  }

  if (item.cascade_disabled) {
    return `
      <div>
        ${renderCascadeBadge(item)}
        <div class="cell-sub">Все доменные группы отключены</div>
      </div>
    `;
  }

  const errText = item.last_error ? String(item.last_error) : '';
  if (errText) {
    return `
      <div>
        <span class="badge badge-danger" title="${escapeHtml(errText)}">
          <span class="status-dot"></span>ERROR
        </span>
        <div class="cell-sub text-danger truncate" style="max-width: 240px;" title="${escapeHtml(errText)}">
          ${escapeHtml(errText)}
        </div>
      </div>
    `;
  }

  if (getIpsetMode(item) === 'dynamic') {
    if (dnsEnabled === false) {
      return `
        <div>
          <span class="badge badge-warning" title="DNS-перехват выключен в разделе «Диагностика»">
            <span class="status-dot"></span>DNS выключен
          </span>
          <div class="cell-sub">Не пополняется</div>
        </div>
      `;
    }
    return `
      <div>
        <span class="badge badge-online" title="Набор активен и пополняется dnsmasq по DNS-запросам">
          <span class="status-dot"></span>Активен
        </span>
        <div class="cell-sub">Пополняется dnsmasq</div>
      </div>
    `;
  }

  return `
    <div>
      <span class="badge badge-online" title="Список успешно загружен в ipset">
        <span class="status-dot"></span>Активен
      </span>
      <div class="cell-sub">Загружен</div>
    </div>
  `;
}

/**
 * Монтирует вкладку «IP-списки».
 * @param {HTMLElement} container
 * @param {{ navigate?: (tabId: string) => void, refreshGlobalStatus?: () => Promise<any> | void }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountIpsets(container, ctx = {}) {
  let items = [];
  /** @type {Array<Record<string, any>>} */
  let domainGroups = [];
  /** @type {Map<string, Record<string, any>>} */
  let domainGroupsById = new Map();
  /** @type {boolean | null} */
  let dnsEnabled = null;

  let searchQuery = '';
  let activeFilter = 'all';
  let loading = true;
  let loadError = null;
  let unmounted = false;
  let loadSeq = 0;
  const refreshingIds = new Set();
  const flushingIds = new Set();
  const togglingIds = new Set();
  let unbindDblClick = () => {};

  container.innerHTML = `
    <section class="view-ipsets">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">IP-списки</h2>
          <p class="page-subtitle">
            Статические наборы IPv4/CIDR и динамические наборы по доменным группам (<span class="mono">ipset hash:net</span>)
          </p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="create-ipset">
            ${icon('plus')}
            <span>Добавить IP-список</span>
          </button>
        </div>
      </div>

      <div data-dns-disabled-banner class="hidden"></div>

      <div class="table-toolbar">
        <div class="table-toolbar-left">
          <div class="search-box">
            ${icon('search')}
            <input
              type="search"
              data-ipset-search
              placeholder="Поиск по названию, ID, URL, IP или доменной группе…"
              aria-label="Поиск IP-списков"
            >
          </div>
          <div class="filter-chips" data-ipset-filters role="group" aria-label="Фильтр IP-списков">
            ${FILTERS.map(
              (f) => `
                <button
                  type="button"
                  class="chip ${f.id === activeFilter ? 'active' : ''}"
                  data-filter="${f.id}"
                >
                  <span>${escapeHtml(f.label)}</span>
                  <span class="chip-count" data-filter-count="${f.id}">0</span>
                </button>
              `
            ).join('')}
          </div>
        </div>
        <div class="dblclick-hint">
          ${icon('info')}
          <span>Двойной клик по строке — редактировать</span>
        </div>
      </div>

      <div class="table-card" data-ipset-table-card>
        ${renderLoadingState('Загрузка IP-списков…')}
      </div>
    </section>
  `;

  const bannerEl = container.querySelector('[data-dns-disabled-banner]');
  const searchInput = /** @type {HTMLInputElement | null} */ (
    container.querySelector('[data-ipset-search]')
  );
  const filtersEl = container.querySelector('[data-ipset-filters]');
  const tableCardEl = container.querySelector('[data-ipset-table-card]');

  function findById(id) {
    return items.find((item) => String(item.id) === String(id)) || null;
  }

  function renderDnsBanner() {
    if (unmounted || !bannerEl) {
      return;
    }
    const hasDynamicIpsets = items.some((item) => getIpsetMode(item) === 'dynamic');
    if (dnsEnabled === false && hasDynamicIpsets) {
      bannerEl.classList.remove('hidden');
      bannerEl.innerHTML = `
        <div class="alert-banner alert-banner-warning mb-4 items-center justify-between flex-wrap">
          <div class="flex items-center gap-2">
            ${icon('warning')}
            <span>
              Есть динамические IP-списки, но DNS-перехват выключен — они не будут наполняться автоматически. Включите его в разделе «Диагностика → DNS-перехват».
            </span>
          </div>
          <a href="#diagnostics" class="btn btn-secondary btn-sm" data-action="goto-diagnostics">
            <span>Открыть «Диагностика»</span>
          </a>
        </div>
      `;
    } else {
      bannerEl.classList.add('hidden');
      bannerEl.innerHTML = '';
    }
  }

  function updateFilterChips() {
    if (!filtersEl) {
      return;
    }
    for (const f of FILTERS) {
      const btn = filtersEl.querySelector(`[data-filter="${f.id}"]`);
      if (btn) {
        btn.classList.toggle('active', f.id === activeFilter);
      }
      const countEl = filtersEl.querySelector(`[data-filter-count="${f.id}"]`);
      if (countEl) {
        const count = items.filter((item) => matchesFilter(item, f.id)).length;
        countEl.textContent = String(count);
      }
    }
  }

  function renderTable() {
    if (unmounted || !tableCardEl) {
      return;
    }
    unbindDblClick();
    unbindDblClick = () => {};
    updateFilterChips();
    renderDnsBanner();

    if (loading) {
      tableCardEl.innerHTML = renderLoadingState('Загрузка IP-списков…');
      return;
    }

    if (loadError) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить IP-списки',
        description: loadError,
        actionHtml: `
          <button type="button" class="btn btn-secondary" data-action="reload-ipsets">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        `,
      });
      return;
    }

    if (items.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'list',
        title: 'IP-списки ещё не созданы',
        description:
          'Создайте первый статический набор из URL/IP или динамический набор на основе доменных групп, чтобы использовать его в правилах маршрутизации.',
        actionHtml: `
          <button type="button" class="btn btn-primary" data-action="create-ipset">
            ${icon('plus')}
            <span>Добавить IP-список</span>
          </button>
        `,
      });
      return;
    }

    const filtered = items.filter(
      (item) =>
        matchesFilter(item, activeFilter) &&
        matchesSearch(item, searchQuery, domainGroupsById)
    );

    if (filtered.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'search',
        title: 'По вашему запросу ничего не найдено',
        description: 'Попробуйте изменить поисковый запрос или сбросить фильтр.',
        actionHtml: `
          <button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">
            <span>Сбросить фильтры</span>
          </button>
        `,
      });
      return;
    }

    const rowsHtml = filtered
      .map((item) => {
        const id = String(item.id ?? '');
        const mode = getIpsetMode(item);
        const entryCount = Number(item.entry_count ?? 0);
        const maxelem = Number(item.maxelem ?? 65536);
        const isEnabled = item.enabled !== false;
        const isCascadePaused = isEnabled && Boolean(item.cascade_disabled);
        const isRefreshing = refreshingIds.has(id);
        const isFlushing = flushingIds.has(id);
        const isToggling = togglingIds.has(id);
        const rowClasses = [];
        if (!isEnabled) {
          rowClasses.push('row-disabled');
        } else if (isCascadePaused) {
          rowClasses.push('row-paused');
        }
        if (item.last_error) {
          rowClasses.push('row-warning');
        }
        const rowClass = rowClasses.join(' ');
        const updatedAbs = formatDateTime(item.last_update_at);
        const updatedRel = item.last_update_at
          ? formatRelativeTime(item.last_update_at)
          : mode === 'dynamic'
            ? 'По DNS-запросам'
            : '—';

        const isInactive = !isEnabled || isCascadePaused;
        const flushDisabled = isFlushing || isInactive;
        const flushTitle = !isEnabled
          ? 'IP-список отключён — очистка недоступна'
          : isCascadePaused
            ? 'IP-список на каскадной паузе — очистка недоступна'
            : 'Очистить накопленные IP в ядре (ipset flush)';

        const refreshDisabled = isRefreshing || isInactive;
        const refreshTitle = !isEnabled
          ? 'IP-список отключён — обновление недоступно'
          : isCascadePaused
            ? 'IP-список на каскадной паузе — обновление недоступно'
            : 'Обновить сейчас';

        const modeActionBtn =
          mode === 'dynamic'
            ? `
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                data-action="flush-ipset"
                data-id="${escapeHtml(id)}"
                title="${escapeHtml(flushTitle)}"
                aria-label="Очистить IP в динамическом списке"
                ${flushDisabled ? 'disabled' : ''}
              >
                ${isFlushing ? '<span class="spinner" aria-hidden="true"></span>' : ''}
                <span>Очистить IP</span>
              </button>
            `
            : `
              <button
                type="button"
                class="btn btn-icon btn-sm btn-ghost"
                data-action="refresh-ipset"
                data-id="${escapeHtml(id)}"
                title="${escapeHtml(refreshTitle)}"
                aria-label="Обновить IP-список сейчас"
                ${refreshDisabled ? 'disabled' : ''}
              >
                ${isRefreshing ? '<span class="spinner" aria-hidden="true"></span>' : icon('refresh')}
              </button>
            `;

        return `
          <tr data-row-id="${escapeHtml(id)}" class="${rowClass}">
            <td>
              <div class="flex items-center gap-2 flex-wrap">
                <span class="cell-primary">${escapeHtml(item.name || id)}</span>
                ${renderModeBadge(mode)}
              </div>
              <div class="cell-sub mono">mynet_${escapeHtml(id)}</div>
            </td>
            <td>${renderSourcesCell(item, domainGroupsById)}</td>
            <td>
              <span class="mono">${escapeHtml(entryCount.toLocaleString('ru-RU'))} / ${escapeHtml(maxelem.toLocaleString('ru-RU'))}</span>
              ${mode === 'dynamic' ? '<div class="cell-sub">живых IP в ядре</div>' : ''}
            </td>
            <td>
              <span title="${escapeHtml(updatedAbs)}">${escapeHtml(updatedRel)}</span>
            </td>
            <td>${renderStatusCell(item, dnsEnabled)}</td>
            <td class="text-center">
              <label class="toggle-switch" title="${isEnabled ? 'Выключить IP-список' : 'Включить IP-список'}">
                <input
                  type="checkbox"
                  data-action="toggle-ipset"
                  data-id="${escapeHtml(id)}"
                  ${isEnabled ? 'checked' : ''}
                  ${isToggling ? 'disabled' : ''}
                  aria-label="Переключить IP-список ${escapeHtml(item.name || id)}"
                >
                <span class="toggle-slider"></span>
              </label>
            </td>
            <td class="text-right">
              <div class="row-actions">
                ${modeActionBtn}
                <button
                  type="button"
                  class="btn btn-icon btn-sm btn-ghost"
                  data-action="edit-ipset"
                  data-id="${escapeHtml(id)}"
                  title="Редактировать"
                  aria-label="Редактировать IP-список"
                >
                  ${icon('edit')}
                </button>
                <button
                  type="button"
                  class="btn btn-icon btn-sm btn-ghost text-danger"
                  data-action="delete-ipset"
                  data-id="${escapeHtml(id)}"
                  title="Удалить"
                  aria-label="Удалить IP-список"
                >
                  ${icon('trash')}
                </button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');

    tableCardEl.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Название / Режим</th>
              <th>Источники</th>
              <th>Записей / Лимит</th>
              <th>Обновлено</th>
              <th>Статус</th>
              <th class="text-center">Вкл</th>
              <th class="text-right">Действия</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;

    const tbody = tableCardEl.querySelector('tbody');
    unbindDblClick = bindTableRowDoubleClick(tbody, (rowId) => {
      const target = findById(rowId);
      if (target) {
        openIpsetModal(target);
      }
    });
  }

  async function loadData({ silent = false } = {}) {
    const seq = ++loadSeq;
    if (!silent) {
      loading = true;
      loadError = null;
      renderTable();
    }

    try {
      const [ipsetsRes, dgRes, dnsRes] = await Promise.all([
        api.listIpsets(),
        api.listDomainGroups().catch(() => null),
        api.getDnsSettings().catch(() => null),
      ]);

      if (unmounted || seq !== loadSeq) {
        return;
      }

      items = Array.isArray(ipsetsRes?.ipsets) ? ipsetsRes.ipsets : [];

      if (dgRes && Array.isArray(dgRes.domain_groups)) {
        domainGroups = dgRes.domain_groups;
        domainGroupsById = new Map(
          domainGroups.map((dg) => [String(dg.id ?? ''), dg])
        );
      }

      if (typeof dnsRes?.dns?.enabled === 'boolean') {
        dnsEnabled = dnsRes.dns.enabled;
      } else if (typeof dnsRes?.enabled === 'boolean') {
        dnsEnabled = dnsRes.enabled;
      } else if (typeof dgRes?.dns_enabled === 'boolean') {
        dnsEnabled = dgRes.dns_enabled;
      }

      loading = false;
      loadError = null;
      renderTable();
    } catch (err) {
      if (unmounted || seq !== loadSeq) {
        return;
      }
      const msg = formatApiError(err);
      if (!silent) {
        loading = false;
        loadError = msg;
        renderTable();
      } else {
        showToast(msg, 'error');
      }
    }
  }

  async function handleRefreshIpset(id) {
    if (!id || refreshingIds.has(id)) {
      return;
    }
    refreshingIds.add(id);
    renderTable();

    try {
      const res = await api.refreshIpset(id);
      if (unmounted) {
        return;
      }
      const status = res?.status || res?.ipset || {};
      if (status.last_error) {
        showToast(`Список обновлён с ошибкой: ${status.last_error}`, 'warning', 7000);
      } else {
        const count = Number(status.entry_count ?? 0);
        showToast(
          `IP-список обновлён (записей: ${count.toLocaleString('ru-RU')})`,
          'success'
        );
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 6500);
      }
    } finally {
      refreshingIds.delete(id);
      if (!unmounted) {
        await loadData({ silent: true });
        if (typeof ctx?.refreshGlobalStatus === 'function') {
          ctx.refreshGlobalStatus();
        }
      }
    }
  }

  async function handleFlushIpset(item) {
    const id = String(item.id ?? '');
    if (!id || flushingIds.has(id)) {
      return;
    }

    const confirmed = await confirmModal({
      title: 'Очистить накопленные IP?',
      message: `Очистить все накопленные IPv4-адреса в динамическом наборе «${item.name || id}» (mynet_${id})?`,
      details:
        'Выполнится ipset flush в ядре. Сам набор, привязанные доменные группы и правила маршрутизации сохранятся — новые адреса будут добавляться снова при следующих DNS-запросах.',
      confirmText: 'Очистить IP',
      cancelText: 'Отмена',
      danger: true,
    });

    if (!confirmed || unmounted) {
      return;
    }

    flushingIds.add(id);
    renderTable();

    try {
      await api.flushIpset(id);
      if (unmounted) {
        return;
      }
      showToast(`Динамический IP-список «${item.name || id}» очищен`, 'success');
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 6500);
      }
    } finally {
      flushingIds.delete(id);
      if (!unmounted) {
        await loadData({ silent: true });
        if (typeof ctx?.refreshGlobalStatus === 'function') {
          ctx.refreshGlobalStatus();
        }
      }
    }
  }

  async function handleToggleIpset(id, checked, inputEl) {
    if (!id || togglingIds.has(id)) {
      return;
    }
    togglingIds.add(id);
    if (inputEl) {
      inputEl.disabled = true;
    }

    try {
      await api.toggleIpset(id, checked);
      if (unmounted) {
        return;
      }
      showToast(
        checked
          ? 'IP-список включён и применён'
          : 'IP-список отключён (зависимые маршруты пересчитаны)',
        'success'
      );
      togglingIds.delete(id);
      await loadData({ silent: true });
      if (typeof ctx?.refreshGlobalStatus === 'function') {
        ctx.refreshGlobalStatus();
      }
    } catch (err) {
      togglingIds.delete(id);
      if (inputEl) {
        inputEl.checked = !checked;
      }
      if (!unmounted) {
        if (inputEl) {
          inputEl.disabled = false;
        }
        showToast(formatApiError(err), 'error', 6500);
      }
    } finally {
      togglingIds.delete(id);
      if (inputEl && !unmounted) {
        inputEl.disabled = false;
      }
    }
  }

  async function handleDeleteIpset(item) {
    const confirmed = await confirmModal({
      title: 'Удалить IP-список?',
      message: `Вы действительно хотите удалить IP-список «${item.name || item.id}» (mynet_${item.id})?`,
      details:
        'Если IP-список используется хотя бы в одном правиле маршрутизации, удаление будет отклонено.',
      confirmText: 'Удалить',
      cancelText: 'Отмена',
      danger: true,
    });

    if (!confirmed || unmounted) {
      return;
    }

    try {
      await api.deleteIpset(item.id);
      if (unmounted) {
        return;
      }
      showToast(`IP-список «${item.name || item.id}» удалён`, 'success');
      await loadData({ silent: true });
      if (typeof ctx?.refreshGlobalStatus === 'function') {
        ctx.refreshGlobalStatus();
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 7000);
      }
    }
  }

  /**
   * Открывает модальное окно добавления или редактирования IP-списка.
   * @param {Record<string, any> | null} item
   */
  function openIpsetModal(item = null) {
    const isEdit = Boolean(item);
    const initialMode = isEdit ? getIpsetMode(item) : 'static';
    const initialEnabled = isEdit ? item.enabled !== false : true;
    const urlsText = isEdit && Array.isArray(item.urls) ? item.urls.join('\n') : '';
    const manualText =
      isEdit && Array.isArray(item.manual_entries) ? item.manual_entries.join('\n') : '';
    const selectedGroupSet = new Set(
      isEdit && Array.isArray(item.domain_group_ids)
        ? item.domain_group_ids.map((id) => String(id))
        : []
    );
    const initialTtl =
      isEdit && Number.isFinite(Number(item.dynamic_ttl)) && Number(item.dynamic_ttl) >= MIN_DYNAMIC_TTL
        ? Math.floor(Number(item.dynamic_ttl))
        : DEFAULT_DYNAMIC_TTL;

    const lastErrorBanner =
      isEdit && item.last_error
        ? `
          <div class="alert-banner alert-banner-warning mb-4">
            ${icon('warning')}
            <div>
              <strong>Последняя ошибка загрузки:</strong> ${escapeHtml(item.last_error)}
            </div>
          </div>
        `
        : '';

    const idFieldHtml = isEdit
      ? `
        <div class="form-group">
          <label class="form-label" for="ipset-id">Идентификатор набора</label>
          <input
            id="ipset-id"
            type="text"
            class="form-input mono"
            value="mynet_${escapeHtml(item.id)}"
            readonly
            disabled
          >
          <p class="form-hint">Имя набора ядра Linux фиксируется при создании и не может быть изменено.</p>
        </div>
      `
      : `
        <div class="form-group">
          <label class="form-label" for="ipset-id">Идентификатор (id)</label>
          <input
            id="ipset-id"
            name="id"
            type="text"
            class="form-input mono"
            maxlength="20"
            placeholder="Например: ru_sites (необязательно)"
            autocomplete="off"
          >
          <p class="form-hint">
            Оставьте пустым для автогенерации. Допустимы <span class="mono">[a-z0-9_]{1,20}</span>
            (ограничение ядра <span class="mono">IPSET_MAXNAMELEN &le; 31</span> с префиксом
            <span class="mono">mynet_tmp_</span>).
          </p>
        </div>
      `;

    const domainGroupsChecklistHtml =
      domainGroups.length === 0
        ? `
          <div class="alert-banner alert-banner-info items-center justify-between flex-wrap">
            <div class="flex items-center gap-2">
              ${icon('info')}
              <span>Доменные группы ещё не созданы. Сначала создайте хотя бы одну группу на вкладке «Доменные группы».</span>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-modal-goto-domain-groups>
              <span>Перейти к доменным группам</span>
            </button>
          </div>
        `
        : `
          <div class="checklist-box">
            <div class="checklist-search">
              <input
                type="search"
                data-dg-checklist-search
                placeholder="Фильтр доменных групп…"
                aria-label="Фильтр доменных групп"
              >
            </div>
            <div class="checklist-items" data-dg-checklist-items>
              ${domainGroups
                .map((dg) => {
                  const dgId = String(dg.id ?? '');
                  const dgName = String(dg.name || dgId);
                  const domainCount = Number(dg.domain_count ?? 0);
                  const checked = selectedGroupSet.has(dgId) ? 'checked' : '';
                  const searchText = `${dgName} ${dgId}`.toLowerCase();
                  const dgDisabled = dg.enabled === false;
                  return `
                    <label class="checklist-item" data-dg-item-search="${escapeHtml(searchText)}">
                      <span class="checklist-item-left">
                        <input
                          type="checkbox"
                          name="domain_group_ids"
                          value="${escapeHtml(dgId)}"
                          ${checked}
                        >
                        <span>
                          <strong>${escapeHtml(dgName)}</strong>
                          <span class="text-muted mono" style="font-size: 12px; margin-left: 6px;">${escapeHtml(dgId)}</span>
                        </span>
                      </span>
                      <span class="flex items-center gap-2">
                        ${dgDisabled ? '<span class="badge badge-disabled">Отключена</span>' : ''}
                        <span class="pill mono">${escapeHtml(domainCount.toLocaleString('ru-RU'))} дом.</span>
                      </span>
                    </label>
                  `;
                })
                .join('')}
            </div>
          </div>
          <p class="form-hint">
            Все домены выбранных групп (включая поддомены) будут автоматически пополнять этот IP-список через <span class="mono">dnsmasq</span>.
          </p>
        `;

    const bodyHtml = `
      ${lastErrorBanner}
      <form id="ipset-modal-form" novalidate>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="ipset-name">Название IP-списка *</label>
            <input
              id="ipset-name"
              name="name"
              type="text"
              class="form-input"
              required
              placeholder="Например: Зарубежные сервисы"
              value="${escapeHtml(isEdit ? item.name || '' : '')}"
            >
          </div>
          ${idFieldHtml}
        </div>

        <div class="form-group">
          <span class="form-label">Режим IP-списка *</span>
          <div class="form-row" role="radiogroup" aria-label="Режим IP-списка">
            <label class="checklist-item" style="border: 1px solid var(--border-strong); background: var(--bg-input); padding: 10px 12px; border-radius: var(--radius-md);">
              <span class="checklist-item-left">
                <input
                  type="radio"
                  name="mode"
                  value="static"
                  ${initialMode === 'static' ? 'checked' : ''}
                >
                <span>
                  <strong>Статический (URL / IP)</strong>
                  <span class="cell-sub" style="display: block;">Загружается из URL и ручных IPv4/CIDR</span>
                </span>
              </span>
            </label>
            <label class="checklist-item" style="border: 1px solid var(--border-strong); background: var(--bg-input); padding: 10px 12px; border-radius: var(--radius-md);">
              <span class="checklist-item-left">
                <input
                  type="radio"
                  name="mode"
                  value="dynamic"
                  ${initialMode === 'dynamic' ? 'checked' : ''}
                >
                <span>
                  <strong>Динамический (Доменные группы)</strong>
                  <span class="cell-sub" style="display: block;">Наполняется dnsmasq при DNS-запросах</span>
                </span>
              </span>
            </label>
          </div>
        </div>

        <div data-mode-section="static" class="${initialMode === 'static' ? '' : 'hidden'}">
          <div class="form-group">
            <label class="form-label" for="ipset-urls">
              <span>URL-источники (HTTP / HTTPS)</span>
              <span class="text-muted">по одному URL на строку</span>
            </label>
            <textarea
              id="ipset-urls"
              name="urls"
              class="form-textarea mono"
              rows="4"
              placeholder="https://example.com/ips.txt"
            >${escapeHtml(urlsText)}</textarea>
            <p class="form-hint">
              Списки скачиваются автоматически по расписанию и объединяются с ручными записями.
            </p>
          </div>

          <div class="form-group">
            <label class="form-label" for="ipset-manual">
              <span>Ручные IPv4 / CIDR</span>
              <span class="text-muted">по одной записи на строку</span>
            </label>
            <textarea
              id="ipset-manual"
              name="manual_entries"
              class="form-textarea mono"
              rows="6"
              placeholder="203.0.113.10&#10;198.51.100.0/24&#10;# Комментарии начинаются с #"
            >${escapeHtml(manualText)}</textarea>
            <p class="form-hint">
              Пустые строки и комментарии <span class="mono">#</span> игнорируются. Поддерживается только IPv4.
            </p>
          </div>
        </div>

        <div data-mode-section="dynamic" class="${initialMode === 'dynamic' ? '' : 'hidden'}">
          <div class="form-group">
            <label class="form-label">
              <span>Привязанные доменные группы *</span>
              <span class="text-muted">выберите одну или несколько</span>
            </label>
            ${domainGroupsChecklistHtml}
          </div>

          <div class="form-group">
            <label class="form-label" for="ipset-dynamic-ttl">
              <span>TTL динамических IP (сек) *</span>
              <span class="text-muted mono">${MIN_DYNAMIC_TTL}..${MAX_DYNAMIC_TTL}</span>
            </label>
            <input
              id="ipset-dynamic-ttl"
              name="dynamic_ttl"
              type="number"
              class="form-input mono"
              min="${MIN_DYNAMIC_TTL}"
              max="${MAX_DYNAMIC_TTL}"
              step="60"
              value="${escapeHtml(initialTtl)}"
            >
            <p class="form-hint">
              Время жизни IP-адреса в наборе ядра без повторных DNS-запросов (по умолчанию <span class="mono">86400</span> с = 24 ч; например <span class="mono">3600</span> = 1 ч, <span class="mono">604800</span> = 7 д).
            </p>
          </div>
        </div>

        <div class="form-section">
          <div class="flex items-center justify-between gap-3">
            <div>
              <div class="form-label" style="margin: 0;">IP-список активен</div>
              <p class="form-hint">
                Отключённый список исключается из правил маршрутизации (при 0 активных списках маршрут ставится на каскадную паузу), кэш на диске сохраняется.
              </p>
            </div>
            <label class="toggle-switch">
              <input
                type="checkbox"
                id="ipset-enabled"
                name="enabled"
                ${initialEnabled ? 'checked' : ''}
              >
              <span class="toggle-slider"></span>
            </label>
          </div>
        </div>

        <p class="form-error hidden mt-3" data-form-error role="alert"></p>
      </form>
    `;

    const footerHtml = `
      <button type="button" class="btn btn-secondary" data-modal-close>Отмена</button>
      <button type="submit" form="ipset-modal-form" class="btn btn-primary" data-submit-btn>
        ${isEdit ? 'Сохранить' : 'Создать IP-список'}
      </button>
    `;

    openModal({
      title: isEdit ? 'Редактировать IP-список' : 'Добавить IP-список',
      subtitle: isEdit
        ? `Набор ядра: mynet_${item.id}`
        : 'Статический набор IPv4/CIDR или динамический набор по доменным группам',
      bodyHtml,
      footerHtml,
      size: 'lg',
      onMount: ({ el, close }) => {
        const form = /** @type {HTMLFormElement | null} */ (el.querySelector('#ipset-modal-form'));
        const nameInput = /** @type {HTMLInputElement | null} */ (el.querySelector('#ipset-name'));
        const idInput = /** @type {HTMLInputElement | null} */ (el.querySelector('#ipset-id'));
        const urlsInput = /** @type {HTMLTextAreaElement | null} */ (el.querySelector('#ipset-urls'));
        const manualInput = /** @type {HTMLTextAreaElement | null} */ (
          el.querySelector('#ipset-manual')
        );
        const ttlInput = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#ipset-dynamic-ttl')
        );
        const staticSection = el.querySelector('[data-mode-section="static"]');
        const dynamicSection = el.querySelector('[data-mode-section="dynamic"]');
        const dgSearchInput = /** @type {HTMLInputElement | null} */ (
          el.querySelector('[data-dg-checklist-search]')
        );
        const gotoDgBtn = el.querySelector('[data-modal-goto-domain-groups]');
        const enabledCb = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#ipset-enabled')
        );
        const errorEl = el.querySelector('[data-form-error]');
        const submitBtn = /** @type {HTMLButtonElement | null} */ (
          el.querySelector('[data-submit-btn]')
        );

        if (nameInput) {
          nameInput.focus();
        }

        const getSelectedMode = () => {
          const checked = /** @type {HTMLInputElement | null} */ (
            form?.querySelector('input[name="mode"]:checked')
          );
          return checked?.value === 'dynamic' ? 'dynamic' : 'static';
        };

        const syncModeVisibility = () => {
          const mode = getSelectedMode();
          staticSection?.classList.toggle('hidden', mode !== 'static');
          dynamicSection?.classList.toggle('hidden', mode !== 'dynamic');
        };

        form?.querySelectorAll('input[name="mode"]').forEach((radio) => {
          radio.addEventListener('change', () => {
            setFormError('');
            syncModeVisibility();
          });
        });

        dgSearchInput?.addEventListener('input', () => {
          const q = dgSearchInput.value.trim().toLowerCase();
          el.querySelectorAll('[data-dg-item-search]').forEach((row) => {
            const hay = row.getAttribute('data-dg-item-search') || '';
            row.classList.toggle('hidden', Boolean(q && !hay.includes(q)));
          });
        });

        gotoDgBtn?.addEventListener('click', () => {
          close();
          if (typeof ctx?.navigate === 'function') {
            ctx.navigate('domain-groups');
          } else {
            window.location.hash = '#domain-groups';
          }
        });

        const setFormError = (msg) => {
          if (!errorEl) {
            return;
          }
          if (msg) {
            errorEl.textContent = msg;
            errorEl.classList.remove('hidden');
          } else {
            errorEl.textContent = '';
            errorEl.classList.add('hidden');
          }
        };

        let submitting = false;

        form?.addEventListener('submit', async (event) => {
          event.preventDefault();
          if (submitting) {
            return;
          }
          setFormError('');

          const name = (nameInput?.value || '').trim();
          const rawId = !isEdit && idInput ? idInput.value.trim() : '';
          const mode = getSelectedMode();
          const enabled = enabledCb ? enabledCb.checked : true;

          if (!name) {
            setFormError('Укажите название IP-списка.');
            nameInput?.focus();
            return;
          }

          if (!isEdit && rawId && !IPSET_ID_RE.test(rawId)) {
            setFormError(
              'Идентификатор должен соответствовать формату [a-z0-9_]{1,20} (только строчные латинские буквы, цифры и подчёркивание).'
            );
            idInput?.focus();
            return;
          }

          /** @type {Record<string, any>} */
          let payload;

          if (mode === 'dynamic') {
            const checkedBoxes = Array.from(
              form.querySelectorAll('input[name="domain_group_ids"]:checked')
            );
            const domainGroupIds = checkedBoxes
              .map((cb) => /** @type {HTMLInputElement} */ (cb).value.trim())
              .filter(Boolean);

            if (domainGroupIds.length === 0) {
              setFormError('Выберите хотя бы одну доменную группу для динамического IP-списка.');
              return;
            }

            const ttlRaw = (ttlInput?.value || '').trim();
            const ttlNum = Number(ttlRaw);
            if (
              !ttlRaw ||
              !Number.isInteger(ttlNum) ||
              ttlNum < MIN_DYNAMIC_TTL ||
              ttlNum > MAX_DYNAMIC_TTL
            ) {
              setFormError(
                `TTL динамических IP должен быть целым числом от ${MIN_DYNAMIC_TTL} до ${MAX_DYNAMIC_TTL} секунд.`
              );
              ttlInput?.focus();
              return;
            }

            payload = {
              name,
              mode: 'dynamic',
              domain_group_ids: domainGroupIds,
              dynamic_ttl: ttlNum,
            };
          } else {
            const urls = parseUrlLines(urlsInput?.value || '');
            const manualEntries = parseManualEntries(manualInput?.value || '');

            for (const urlStr of urls) {
              if (!isValidHttpUrl(urlStr)) {
                setFormError(`Некорректный URL (ожидается http:// или https://): ${urlStr}`);
                urlsInput?.focus();
                return;
              }
            }

            if (urls.length === 0 && manualEntries.length === 0) {
              setFormError(
                'Укажите хотя бы один URL-источник или хотя бы одну ручную запись IPv4/CIDR.'
              );
              return;
            }

            payload = {
              name,
              mode: 'static',
              urls,
              manual_entries: manualEntries,
            };
          }

          payload.enabled = enabled;

          if (!isEdit && rawId) {
            payload.id = rawId;
          }

          submitting = true;
          const originalBtnHtml = submitBtn ? submitBtn.innerHTML : '';
          if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML =
              '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
          }

          try {
            let res;
            if (isEdit) {
              res = await api.updateIpset(item.id, payload);
            } else {
              res = await api.createIpset(payload);
            }

            close();

            const lastErr = res?.status?.last_error || res?.ipset?.last_error;
            if (lastErr) {
              showToast(
                `IP-список сохранён, но при синхронизации возникла ошибка: ${lastErr}`,
                'warning',
                7500
              );
            } else {
              showToast(
                mode === 'dynamic'
                  ? 'Динамический IP-список сохранён и применён'
                  : 'IP-список сохранён и синхронизирован',
                'success'
              );
            }

            if (!unmounted) {
              await loadData({ silent: true });
              if (typeof ctx?.refreshGlobalStatus === 'function') {
                ctx.refreshGlobalStatus();
              }
            }
          } catch (err) {
            const msg = formatApiError(err);
            setFormError(msg);
            showToast(msg, 'error', 6500);
          } finally {
            submitting = false;
            if (submitBtn) {
              submitBtn.disabled = false;
              submitBtn.innerHTML = originalBtnHtml;
            }
          }
        });
      },
    });
  }

  const onSearchInput = debounce(() => {
    searchQuery = (searchInput?.value || '').trim();
    renderTable();
  }, 150);

  const onContainerClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }

    const filterBtn = target.closest('[data-filter]');
    if (filterBtn && filtersEl?.contains(filterBtn)) {
      const nextFilter = filterBtn.getAttribute('data-filter') || 'all';
      if (nextFilter !== activeFilter) {
        activeFilter = nextFilter;
        renderTable();
      }
      return;
    }

    const actionEl = target.closest('[data-action]');
    if (!actionEl || !container.contains(actionEl)) {
      return;
    }

    const action = actionEl.getAttribute('data-action');
    const id = actionEl.getAttribute('data-id') || '';

    if (action === 'goto-diagnostics') {
      if (typeof ctx?.navigate === 'function') {
        event.preventDefault();
        ctx.navigate('diagnostics');
      }
    } else if (action === 'create-ipset') {
      openIpsetModal(null);
    } else if (action === 'reload-ipsets') {
      loadData({ silent: false });
    } else if (action === 'reset-filters') {
      activeFilter = 'all';
      searchQuery = '';
      if (searchInput) {
        searchInput.value = '';
      }
      renderTable();
    } else if (action === 'refresh-ipset') {
      handleRefreshIpset(id);
    } else if (action === 'flush-ipset') {
      const found = findById(id);
      if (found) {
        handleFlushIpset(found);
      }
    } else if (action === 'edit-ipset') {
      const found = findById(id);
      if (found) {
        openIpsetModal(found);
      }
    } else if (action === 'delete-ipset') {
      const found = findById(id);
      if (found) {
        handleDeleteIpset(found);
      }
    }
  };

  const onContainerChange = (event) => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    if (target.getAttribute('data-action') !== 'toggle-ipset') {
      return;
    }
    const id = target.getAttribute('data-id') || '';
    handleToggleIpset(id, target.checked, target);
  };

  searchInput?.addEventListener('input', onSearchInput);
  container.addEventListener('click', onContainerClick);
  container.addEventListener('change', onContainerChange);

  loadData({ silent: false });

  return {
    refresh: () => loadData({ silent: true }),
    unmount: () => {
      unmounted = true;
      unbindDblClick();
      searchInput?.removeEventListener('input', onSearchInput);
      container.removeEventListener('click', onContainerClick);
      container.removeEventListener('change', onContainerChange);
    },
  };
}
