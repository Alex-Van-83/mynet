/**
 * Вкладка «Маршруты» (правила маршрутизации): полноширинная таблица с системным
 * правилом по умолчанию, тумблерами включения и модалкой создания/редактирования.
 */

import { api } from '../api.js';
import { icon } from '../icons.js';
import { computeDefaultPriority } from '../route_priority.js';
import {
  bindTableRowDoubleClick,
  confirmModal,
  debounce,
  escapeHtml,
  formatApiError,
  formatBytes,
  formatDisabledReasons,
  formatMbps,
  openModal,
  renderCascadeBadge,
  renderEmptyState,
  renderLoadingState,
  showToast,
  statusBadge,
} from '../ui.js';

const FILTERS = [
  { id: 'all', label: 'Все' },
  { id: 'table', label: 'Таблица' },
  { id: 'direct', label: 'Напрямую' },
  { id: 'drop', label: 'DROP' },
  { id: 'disabled', label: 'Отключённые / Пауза' },
];

const ROUTE_ACTIONS = [
  {
    value: 'table',
    label: 'Через таблицу балансировки',
    hint: 'Round-Robin по ONLINE-туннелям с Kill-Switch',
  },
  {
    value: 'direct',
    label: 'Напрямую (входной сервер)',
    hint: 'Через основной шлюз входного сервера',
  },
  {
    value: 'drop',
    label: 'Блокировать (DROP)',
    hint: 'Явно отбрасывать совпадающий трафик',
  },
];

const PRIORITY_RE = /^\d+(\.\d{1,2})?$/;

/**
 * Форматирует приоритет маршрута (убирает лишние нули вроде 10.0).
 * @param {number | string | null | undefined} value
 * @returns {string}
 */
function formatPriority(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return '0';
  }
  if (Number.isInteger(num)) {
    return String(num);
  }
  return String(Number(num.toFixed(2)));
}

/**
 * Извлекает список человекочитаемых текстов предупреждений маршрута.
 * @param {any} warnings
 * @returns {string[]}
 */
function extractWarningMessages(warnings) {
  if (!Array.isArray(warnings)) {
    return [];
  }
  return warnings
    .map((w) => {
      if (typeof w === 'string') {
        return w.trim();
      }
      if (w && typeof w === 'object' && typeof w.message === 'string') {
        return w.message.trim();
      }
      return '';
    })
    .filter(Boolean);
}

/**
 * Проверяет, подходит ли маршрут под выбранный чип-фильтр.
 * @param {Record<string, any>} route
 * @param {string} filterId
 * @returns {boolean}
 */
function matchesFilter(route, filterId) {
  switch (filterId) {
    case 'table':
      return route.action === 'table';
    case 'direct':
      return route.action === 'direct';
    case 'drop':
      return route.action === 'drop';
    case 'disabled':
      return !route.enabled || Boolean(route.cascade_disabled) || route.effective_enabled === false;
    default:
      return true;
  }
}

/**
 * Монтирует вкладку «Маршруты».
 * @param {HTMLElement} container
 * @param {{ refreshGlobalStatus?: () => Promise<any> | void }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountRoutes(container, ctx = {}) {
  let routes = [];
  let tables = [];
  let ipsets = [];
  let clients = [];
  let routeMetrics = [];
  /** @type {Map<string, Record<string, any>>} */
  let tablesById = new Map();
  /** @type {Map<string, Record<string, any>>} */
  let ipsetsById = new Map();
  /** @type {Map<string, Record<string, any>>} */
  let clientsById = new Map();
  /** @type {Map<string, Record<string, any>>} */
  let routeMetricsById = new Map();

  let searchQuery = '';
  let activeFilter = 'all';
  let loading = true;
  let loadError = null;
  let unmounted = false;
  let loadSeq = 0;
  const togglingIds = new Set();
  let unbindDblClick = () => {};

  container.innerHTML = `
    <section class="view-routes">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">Маршруты</h2>
          <p class="page-subtitle">
            Правила применяются сверху вниз по возрастанию приоритета (<span class="mono">0</span> — наивысший; <span class="mono">0–100</span> по умолчанию зарезервировано под <span class="mono">DROP</span>)
          </p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="create-route">
            ${icon('plus')}
            <span>Добавить маршрут</span>
          </button>
        </div>
      </div>

      <div class="table-toolbar">
        <div class="table-toolbar-left">
          <div class="search-box">
            ${icon('search')}
            <input
              type="search"
              data-route-search
              placeholder="Поиск по названию, клиентам, IP-спискам, таблицам…"
              aria-label="Поиск маршрутов"
            >
          </div>
          <div class="filter-chips" data-route-filters role="group" aria-label="Фильтр маршрутов">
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

      <div class="table-card" data-route-table-card>
        ${renderLoadingState('Загрузка маршрутов…')}
      </div>
    </section>
  `;

  const searchInput = /** @type {HTMLInputElement | null} */ (
    container.querySelector('[data-route-search]')
  );
  const filtersEl = container.querySelector('[data-route-filters]');
  const tableCardEl = container.querySelector('[data-route-table-card]');

  function rebuildLookups() {
    tablesById = new Map(tables.map((t) => [String(t.id), t]));
    ipsetsById = new Map(ipsets.map((s) => [String(s.id), s]));
    clientsById = new Map(clients.map((c) => [String(c.id), c]));
    routeMetricsById = new Map(
      routeMetrics
        .filter((m) => m && m.id !== undefined && m.id !== null)
        .map((m) => [String(m.id), m])
    );
  }

  function findRouteById(id) {
    return routes.find((r) => String(r.id) === String(id)) || null;
  }

  function matchesSearch(route, query) {
    if (!query) {
      return true;
    }
    const q = query.toLowerCase();
    const parts = [
      route.name,
      route.id,
      formatPriority(route.priority),
      route.action,
      route.table_id,
    ];

    if (route.action === 'table' && route.table_id) {
      const tbl = tablesById.get(String(route.table_id));
      if (tbl?.name) {
        parts.push(tbl.name);
      }
    } else if (route.action === 'direct') {
      parts.push('напрямую');
    } else if (route.action === 'drop') {
      parts.push('блокировать');
    }

    if (Array.isArray(route.client_ids)) {
      if (route.client_ids.length === 0) {
        parts.push('все клиенты');
      } else {
        for (const cid of route.client_ids) {
          parts.push(cid);
          const client = clientsById.get(String(cid));
          if (client) {
            parts.push(client.name, client.ip);
          }
        }
      }
    }

    if (Array.isArray(route.ipset_ids)) {
      if (route.ipset_ids.length === 0) {
        parts.push('все ipv4');
      } else {
        for (const sid of route.ipset_ids) {
          parts.push(sid, `mynet_${sid}`);
          const ipset = ipsetsById.get(String(sid));
          if (ipset?.name) {
            parts.push(ipset.name);
          }
        }
      }
    }

    return parts.some((p) => p !== null && p !== undefined && String(p).toLowerCase().includes(q));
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
        const count = routes.filter((r) => matchesFilter(r, f.id)).length;
        countEl.textContent = String(count);
      }
    }
  }

  function renderClientsCell(route) {
    const ids = Array.isArray(route.client_ids) ? route.client_ids : [];
    if (ids.length === 0) {
      return '<span class="badge badge-neutral">Все клиенты</span>';
    }
    const pills = ids
      .map((cid) => {
        const client = clientsById.get(String(cid));
        const isRemoved = !client || client.present_in_amnezia === false;
        const label = client?.name || cid;
        if (isRemoved) {
          return `
            <span
              class="pill pill-warning"
              title="Клиент удалён в Amnezia (${escapeHtml(cid)})"
            >
              ${icon('warning', 'icon-sm')}
              <span>${escapeHtml(label)}</span>
            </span>
          `;
        }
        const tip = client.ip ? `${client.name} (${client.ip})` : client.name || cid;
        if (client.enabled === false) {
          return `<span class="pill pill-disabled" title="${escapeHtml(tip)} — внешний трафик отключён (только VPN)">${escapeHtml(label)}</span>`;
        }
        return `<span class="pill" title="${escapeHtml(tip)}">${escapeHtml(label)}</span>`;
      })
      .join('');
    return `<div class="pill-list">${pills}</div>`;
  }

  function renderIpsetsCell(route) {
    const ids = Array.isArray(route.ipset_ids) ? route.ipset_ids : [];
    if (ids.length === 0) {
      return '<span class="badge badge-neutral">Все IPv4</span>';
    }
    const pills = ids
      .map((sid) => {
        const ipset = ipsetsById.get(String(sid));
        const label = ipset?.name || sid;
        const countSuffix =
          ipset && typeof ipset.entry_count === 'number'
            ? ` — ${ipset.entry_count.toLocaleString('ru-RU')} зап.`
            : '';
        const isInactive = ipset && (ipset.enabled === false || ipset.effective_enabled === false);
        if (isInactive) {
          const reason = ipset.enabled === false ? 'отключён' : 'пауза (каскад)';
          return `<span class="pill pill-disabled" title="mynet_${escapeHtml(sid)}${escapeHtml(countSuffix)} — ${escapeHtml(reason)}">${escapeHtml(label)}</span>`;
        }
        return `<span class="pill" title="mynet_${escapeHtml(sid)}${escapeHtml(countSuffix)}">${escapeHtml(label)}</span>`;
      })
      .join('');
    return `<div class="pill-list">${pills}</div>`;
  }

  function renderActionCell(route) {
    const action = String(route.action || '');
    if (action === 'table') {
      const table = route.table_id ? tablesById.get(String(route.table_id)) : null;
      const tableName = table?.name || route.table_id || 'Не указана';
      const tableDisabled = table && table.enabled === false;
      const tablePaused = table && !tableDisabled && Boolean(table.cascade_disabled);
      const showKillSwitch =
        table && !tableDisabled && !tablePaused && Boolean(table.kill_switch_active);

      let tableDetailHtml;
      if (tableDisabled) {
        tableDetailHtml = `
          <span class="pill pill-disabled" title="Таблица отключена вручную">${escapeHtml(tableName)}</span>
          <span class="badge badge-disabled">Отключена</span>
        `;
      } else if (tablePaused) {
        tableDetailHtml = `
          <span class="pill pill-disabled" title="Все туннели таблицы отключены">${escapeHtml(tableName)}</span>
          ${renderCascadeBadge(table, { label: 'Пауза' })}
        `;
      } else if (showKillSwitch) {
        tableDetailHtml = `
          <span class="text-primary">${escapeHtml(tableName)}</span>
          <span
            class="badge badge-danger"
            title="В таблице нет активных ONLINE-туннелей — сработал Kill-Switch"
          >
            ${icon('killSwitch', 'icon-sm')}
            <span>Kill-Switch</span>
          </span>
        `;
      } else {
        tableDetailHtml = `<span class="text-primary">${escapeHtml(tableName)}</span>`;
      }

      return `
        <div class="flex flex-wrap items-center gap-2">
          <span class="badge badge-accent">TABLE</span>
          ${tableDetailHtml}
        </div>
      `;
    }

    if (action === 'direct') {
      return `
        <div class="flex flex-wrap items-center gap-2">
          <span class="badge badge-online">DIRECT</span>
          <span class="text-secondary">Напрямую</span>
        </div>
      `;
    }

    if (action === 'drop') {
      return `
        <div class="flex flex-wrap items-center gap-2">
          <span class="badge badge-danger">DROP</span>
          <span class="text-secondary">Блокировать / DROP</span>
        </div>
      `;
    }

    return `<span class="badge badge-neutral">${escapeHtml(action || '—')}</span>`;
  }

  function renderTrafficCell(metric, { enabled = true } = {}) {
    if (!enabled || !metric || typeof metric !== 'object') {
      return '<span class="text-muted">—</span>';
    }
    const totalBytes = Math.max(Number(metric.total_bytes) || 0, Number(metric.bytes) || 0);
    const mbps = Number(metric.mbps);
    const safeMbps = Number.isFinite(mbps) && mbps >= 0 ? mbps : 0;
    return `
      <div class="cell-primary mono">${escapeHtml(formatBytes(totalBytes))}</div>
      <div class="cell-sub mono">${escapeHtml(formatMbps(safeMbps))}</div>
    `;
  }

  function renderSystemDefaultRow() {
    const directMetric = routeMetricsById.get('direct');
    return `
      <tr class="row-system-default">
        <td>
          <span class="badge badge-neutral mono" title="Наименьший приоритет (применяется последним)">&infin;</span>
        </td>
        <td>
          <div class="cell-primary">Правило по умолчанию (системное)</div>
          <div class="cell-sub">Применяется ко всему трафику, не попавшему под правила выше</div>
        </td>
        <td>
          <span class="badge badge-neutral">Все клиенты</span>
        </td>
        <td>
          <span class="badge badge-neutral">Весь остальной трафик</span>
        </td>
        <td>
          <div class="flex flex-wrap items-center gap-2">
            <span class="badge badge-online">DIRECT</span>
            <span class="text-secondary">Напрямую (через входной сервер)</span>
          </div>
        </td>
        <td>${renderTrafficCell(directMetric, { enabled: true })}</td>
        <td>
          <span class="badge badge-neutral">Всегда</span>
        </td>
        <td class="text-right">
          <span class="text-muted" title="Системное правило нельзя изменить или удалить">
            ${icon('lock', 'icon-sm')}
          </span>
        </td>
      </tr>
    `;
  }

  function renderTable() {
    if (unmounted || !tableCardEl) {
      return;
    }
    unbindDblClick();
    unbindDblClick = () => {};
    updateFilterChips();

    if (loading) {
      tableCardEl.innerHTML = renderLoadingState('Загрузка маршрутов…');
      return;
    }

    if (loadError) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить маршруты',
        description: loadError,
        actionHtml: `
          <button type="button" class="btn btn-secondary" data-action="reload-routes">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        `,
      });
      return;
    }

    const filtered = routes.filter(
      (r) => matchesFilter(r, activeFilter) && matchesSearch(r, searchQuery)
    );

    const hasActiveFilter = activeFilter !== 'all' || Boolean(searchQuery);

    let userRowsHtml = '';
    if (filtered.length > 0) {
      userRowsHtml = filtered
        .map((route) => {
          const id = String(route.id ?? '');
          const warnings = extractWarningMessages(route.warnings);
          const warningsText = warnings.join(' ');
          const isEnabled = Boolean(route.enabled);
          const isCascadePaused = isEnabled && Boolean(route.cascade_disabled);
          const isEffective =
            route.effective_enabled !== undefined
              ? Boolean(route.effective_enabled)
              : isEnabled && !isCascadePaused;
          const cascadeReasonText = isCascadePaused
            ? formatDisabledReasons(route.disabled_reasons)
            : '';
          const isToggling = togglingIds.has(id);

          const rowClasses = [];
          if (!isEnabled) {
            rowClasses.push('row-disabled');
          } else if (isCascadePaused) {
            rowClasses.push('row-paused');
          }
          if (warnings.length > 0) {
            rowClasses.push('row-warning');
          }

          return `
            <tr data-row-id="${escapeHtml(id)}" class="${rowClasses.join(' ')}">
              <td>
                <span class="badge badge-neutral mono">${escapeHtml(formatPriority(route.priority))}</span>
              </td>
              <td>
                <div class="cell-primary">
                  <span>${escapeHtml(route.name || id)}</span>
                  ${isCascadePaused ? renderCascadeBadge(route) : ''}
                  ${
                    warnings.length > 0
                      ? `<span class="text-warning" title="${escapeHtml(warningsText)}">${icon('warning', 'icon-sm')}</span>`
                      : ''
                  }
                </div>
                ${
                  cascadeReasonText
                    ? `<div class="cell-sub" title="${escapeHtml(cascadeReasonText)}">${escapeHtml(cascadeReasonText)}</div>`
                    : ''
                }
                ${
                  warnings.length > 0
                    ? `<div class="cell-sub text-warning truncate" style="max-width: 280px;" title="${escapeHtml(warningsText)}">${escapeHtml(warningsText)}</div>`
                    : ''
                }
              </td>
              <td>${renderClientsCell(route)}</td>
              <td>${renderIpsetsCell(route)}</td>
              <td>${renderActionCell(route)}</td>
              <td>${renderTrafficCell(routeMetricsById.get(id), { enabled: isEffective })}</td>
              <td>
                <label class="toggle-switch" title="${isEnabled ? 'Выключить правило' : 'Включить правило'}">
                  <input
                    type="checkbox"
                    data-action="toggle-route"
                    data-id="${escapeHtml(id)}"
                    ${isEnabled ? 'checked' : ''}
                    ${isToggling ? 'disabled' : ''}
                    aria-label="Переключить активность маршрута ${escapeHtml(route.name || id)}"
                  >
                  <span class="toggle-slider"></span>
                </label>
              </td>
              <td class="text-right">
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-icon btn-sm btn-ghost"
                    data-action="edit-route"
                    data-id="${escapeHtml(id)}"
                    title="Редактировать"
                    aria-label="Редактировать маршрут"
                  >
                    ${icon('edit')}
                  </button>
                  <button
                    type="button"
                    class="btn btn-icon btn-sm btn-ghost text-danger"
                    data-action="delete-route"
                    data-id="${escapeHtml(id)}"
                    title="Удалить"
                    aria-label="Удалить маршрут"
                  >
                    ${icon('trash')}
                  </button>
                </div>
              </td>
            </tr>
          `;
        })
        .join('');
    } else if (hasActiveFilter) {
      userRowsHtml = `
        <tr>
          <td colspan="8" class="text-center text-secondary" style="padding: 26px 16px;">
            По заданному фильтру пользовательских маршрутов не найдено.
            <button type="button" class="btn btn-secondary btn-sm" style="margin-left: 10px;" data-action="reset-filters">
              Сбросить фильтры
            </button>
          </td>
        </tr>
      `;
    } else {
      userRowsHtml = `
        <tr>
          <td colspan="8" class="text-center text-secondary" style="padding: 24px 16px;">
            Пользовательских маршрутов пока нет — весь трафик обрабатывается правилом по умолчанию ниже.
          </td>
        </tr>
      `;
    }

    tableCardEl.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Приоритет</th>
              <th>Название</th>
              <th>Клиенты</th>
              <th>IP-списки</th>
              <th>Действие / Назначение</th>
              <th>Трафик (30д)</th>
              <th>Вкл</th>
              <th class="text-right">Действия</th>
            </tr>
          </thead>
          <tbody>
            ${userRowsHtml}
            ${renderSystemDefaultRow()}
          </tbody>
        </table>
      </div>
    `;

    const tbody = tableCardEl.querySelector('tbody');
    unbindDblClick = bindTableRowDoubleClick(tbody, (rowId) => {
      const target = findRouteById(rowId);
      if (target) {
        openRouteModal(target);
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
      const [routesRes, tablesRes, ipsetsRes, clientsRes, routeMetricsRes] = await Promise.all([
        api.listRoutes(),
        api.listTables(),
        api.listIpsets(),
        api.listClients(),
        api.getMetricsRoutes().catch(() => ({ routes: [] })),
      ]);

      if (unmounted || seq !== loadSeq) {
        return;
      }

      routes = Array.isArray(routesRes?.routes) ? routesRes.routes : [];
      tables = Array.isArray(tablesRes?.tables) ? tablesRes.tables : [];
      ipsets = Array.isArray(ipsetsRes?.ipsets) ? ipsetsRes.ipsets : [];
      clients = Array.isArray(clientsRes?.clients) ? clientsRes.clients : [];
      routeMetrics = Array.isArray(routeMetricsRes?.routes) ? routeMetricsRes.routes : [];
      rebuildLookups();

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

  async function handleToggleRoute(id, checked, inputEl) {
    if (!id || togglingIds.has(id)) {
      return;
    }
    togglingIds.add(id);
    if (inputEl) {
      inputEl.disabled = true;
    }

    try {
      await api.toggleRoute(id, checked);
      if (unmounted) {
        return;
      }
      showToast(checked ? 'Маршрут включён и применён' : 'Маршрут отключён', 'success');
      await loadData({ silent: true });
      if (typeof ctx?.refreshGlobalStatus === 'function') {
        ctx.refreshGlobalStatus();
      }
    } catch (err) {
      if (inputEl) {
        inputEl.checked = !checked;
      }
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 6500);
      }
    } finally {
      togglingIds.delete(id);
      if (inputEl && !unmounted) {
        inputEl.disabled = false;
      }
    }
  }

  async function handleDeleteRoute(route) {
    const confirmed = await confirmModal({
      title: 'Удалить маршрут?',
      message: `Вы действительно хотите удалить правило маршрутизации «${route.name || route.id}»?`,
      details: 'Изменения будут немедленно применены в контейнере Amnezia.',
      confirmText: 'Удалить',
      cancelText: 'Отмена',
      danger: true,
    });

    if (!confirmed || unmounted) {
      return;
    }

    try {
      await api.deleteRoute(route.id);
      if (unmounted) {
        return;
      }
      showToast(`Маршрут «${route.name || route.id}» удалён`, 'success');
      await loadData({ silent: true });
      if (typeof ctx?.refreshGlobalStatus === 'function') {
        ctx.refreshGlobalStatus();
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 6500);
      }
    }
  }

  /**
   * Открывает модальное окно создания или редактирования маршрута.
   * @param {Record<string, any> | null} route
   */
  function openRouteModal(route = null) {
    const isEdit = Boolean(route);
    const initialAction = isEdit && route.action ? String(route.action) : 'table';
    const initialTableId = isEdit && route.table_id ? String(route.table_id) : tables[0]?.id || '';
    const initialClientIds =
      isEdit && Array.isArray(route.client_ids) ? route.client_ids.map(String) : [];
    const initialIpsetIds =
      isEdit && Array.isArray(route.ipset_ids) ? route.ipset_ids.map(String) : [];
    const initialEnabled = isEdit ? Boolean(route.enabled) : true;

    const allClientsChecked = initialClientIds.length === 0;
    const allIpsetsChecked = initialIpsetIds.length === 0;
    const initialIsCatchAll = allClientsChecked && allIpsetsChecked;
    const initialPriority = isEdit
      ? formatPriority(route.priority)
      : String(
          computeDefaultPriority(routes, {
            action: initialAction,
            isCatchAll: initialIsCatchAll,
          })
        );
    const selectedClientsSet = new Set(initialClientIds);
    const selectedIpsetsSet = new Set(initialIpsetIds);

    // Включаем в чек-лист всех известных клиентов + возможных неизвестных из редактируемого маршрута
    const modalClients = [...clients];
    for (const cid of initialClientIds) {
      if (!clientsById.has(cid)) {
        modalClients.push({
          id: cid,
          name: cid,
          ip: '',
          present_in_amnezia: false,
          online: false,
        });
      }
    }

    const modalIpsets = [...ipsets];
    for (const sid of initialIpsetIds) {
      if (!ipsetsById.has(sid)) {
        modalIpsets.push({
          id: sid,
          name: sid,
          entry_count: 0,
        });
      }
    }

    const routeWarnings = isEdit ? extractWarningMessages(route.warnings) : [];
    const warningsBannerHtml =
      routeWarnings.length > 0
        ? `
          <div class="alert-banner alert-banner-warning mb-4">
            ${icon('warning')}
            <div>
              <strong>Предупреждения правила:</strong>
              ${routeWarnings.map((w) => `<div>${escapeHtml(w)}</div>`).join('')}
            </div>
          </div>
        `
        : '';

    const tableOptionsHtml =
      tables.length > 0
        ? tables
            .map((tbl) => {
              const total = Array.isArray(tbl.interface_ids) ? tbl.interface_ids.length : 0;
              const online = Number(tbl.online_count ?? 0);
              const tblDisabled = tbl.enabled === false;
              const tblPaused = !tblDisabled && Boolean(tbl.cascade_disabled);
              const statusSuffix = tblDisabled
                ? ' · отключена'
                : tblPaused
                  ? ' · пауза (каскад)'
                  : tbl.kill_switch_active
                    ? ' · Kill-Switch'
                    : '';
              const label = `${tbl.name || tbl.id} (онлайн: ${online}/${total}${statusSuffix})`;
              const selected = String(tbl.id) === String(initialTableId) ? 'selected' : '';
              return `<option value="${escapeHtml(tbl.id)}" ${selected}>${escapeHtml(label)}</option>`;
            })
            .join('')
        : '<option value="">Нет доступных таблиц балансировки</option>';

    const clientChecklistHtml =
      modalClients.length > 0
        ? modalClients
            .map((c) => {
              const cid = String(c.id);
              const checked = selectedClientsSet.has(cid) ? 'checked' : '';
              const isRemoved = c.present_in_amnezia === false;
              const statusHtml = isRemoved
                ? statusBadge('REMOVED')
                : c.enabled === false
                  ? statusBadge('VPN_ONLY')
                  : c.online
                    ? statusBadge('ONLINE')
                    : '<span class="badge badge-neutral">Офлайн</span>';
              const searchKey = `${c.name || ''} ${c.ip || ''} ${cid}`.toLowerCase();

              return `
                <label class="checklist-item" data-checklist-item data-search-key="${escapeHtml(searchKey)}">
                  <span class="checklist-item-left">
                    <input type="checkbox" name="client_ids" value="${escapeHtml(cid)}" ${checked}>
                    <span class="truncate">
                      <strong>${escapeHtml(c.name || cid)}</strong>
                      ${c.ip ? `<span class="mono text-secondary" style="margin-left: 6px;">${escapeHtml(c.ip)}</span>` : ''}
                    </span>
                  </span>
                  <span>${statusHtml}</span>
                </label>
              `;
            })
            .join('')
        : '<div class="text-muted text-center" style="padding: 14px;">Нет синхронизированных клиентов Amnezia.</div>';

    const ipsetChecklistHtml =
      modalIpsets.length > 0
        ? modalIpsets
            .map((s) => {
              const sid = String(s.id);
              const checked = selectedIpsetsSet.has(sid) ? 'checked' : '';
              const count = Number(s.entry_count ?? 0);
              const searchKey = `${s.name || ''} ${sid} mynet_${sid}`.toLowerCase();
              const ipsetStatusHtml =
                s.enabled === false
                  ? '<span class="badge badge-disabled">Отключён</span>'
                  : s.cascade_disabled
                    ? renderCascadeBadge(s, { label: 'Пауза' })
                    : '';

              return `
                <label class="checklist-item" data-checklist-item data-search-key="${escapeHtml(searchKey)}">
                  <span class="checklist-item-left">
                    <input type="checkbox" name="ipset_ids" value="${escapeHtml(sid)}" ${checked}>
                    <span class="truncate">
                      <strong>${escapeHtml(s.name || sid)}</strong>
                      <span class="mono text-muted" style="margin-left: 6px;">mynet_${escapeHtml(sid)}</span>
                    </span>
                  </span>
                  <span class="flex items-center gap-2">
                    ${ipsetStatusHtml}
                    <span class="pill mono">${escapeHtml(count.toLocaleString('ru-RU'))} зап.</span>
                  </span>
                </label>
              `;
            })
            .join('')
        : '<div class="text-muted text-center" style="padding: 14px;">IP-списки ещё не созданы.</div>';

    const bodyHtml = `
      ${warningsBannerHtml}
      <form id="route-modal-form" novalidate>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="route-name">Название правила *</label>
            <input
              id="route-name"
              name="name"
              type="text"
              class="form-input"
              required
              placeholder="Например: YouTube через Европу"
              value="${escapeHtml(isEdit ? route.name || '' : '')}"
            >
          </div>
          <div class="form-group">
            <label class="form-label" for="route-priority">${isEdit ? 'Приоритет *' : 'Приоритет'}</label>
            <input
              id="route-priority"
              name="priority"
              type="number"
              class="form-input mono"
              min="0"
              step="0.01"
              ${isEdit ? 'required' : 'placeholder="Авто"'}
              value="${escapeHtml(initialPriority)}"
            >
            <p class="form-hint">
              Чем меньше число, тем раньше проверяется правило (<span class="mono">0</span> — наивысший, до 2 знаков после запятой). По умолчанию: <span class="mono">0–100</span> для DROP, от <span class="mono">110</span> для TABLE/DIRECT, <span class="mono">1000+</span> для общих правил. Если оставить пустым при создании — подставится автоматически.
            </p>
          </div>
        </div>

        <div class="form-group">
          <span class="form-label">Действие *</span>
          <div class="form-row-3" role="radiogroup" aria-label="Действие маршрута">
            ${ROUTE_ACTIONS.map((opt) => {
              const checked = opt.value === initialAction ? 'checked' : '';
              return `
                <label
                  class="checklist-item"
                  style="align-items: flex-start; border: 1px solid var(--border-strong); background: var(--bg-input); padding: 10px 11px;"
                >
                  <span class="checklist-item-left" style="align-items: flex-start;">
                    <input
                      type="radio"
                      name="action"
                      value="${opt.value}"
                      ${checked}
                      style="margin-top: 3px; accent-color: var(--accent);"
                    >
                    <span>
                      <div style="font-weight: 600; color: var(--text-primary); line-height: 1.3;">${escapeHtml(opt.label)}</div>
                      <div class="form-hint" style="margin-top: 2px;">${escapeHtml(opt.hint)}</div>
                    </span>
                  </span>
                </label>
              `;
            }).join('')}
          </div>
        </div>

        <div class="form-group ${initialAction === 'table' ? '' : 'hidden'}" data-table-group>
          <label class="form-label" for="route-table">Таблица балансировки *</label>
          <select id="route-table" name="table_id" class="form-select" ${tables.length === 0 ? 'disabled' : ''}>
            ${tableOptionsHtml}
          </select>
          ${
            tables.length === 0
              ? '<p class="form-hint text-warning">Сначала создайте хотя бы одну таблицу балансировки во вкладке «Таблицы».</p>'
              : '<p class="form-hint">Если все туннели в таблице недоступны, сработает Kill-Switch (трафик не утечёт напрямую).</p>'
          }
        </div>

        <div class="form-section">
          <div class="form-group">
            <label class="checklist-item" style="padding: 4px 0;">
              <span class="checklist-item-left">
                <input type="checkbox" id="route-all-clients" ${allClientsChecked ? 'checked' : ''}>
                <span class="form-label" style="margin: 0;">Все клиенты (без ограничений)</span>
              </span>
              <span class="text-muted" data-clients-selected-hint></span>
            </label>
            <div class="checklist-box ${allClientsChecked ? 'hidden' : ''}" data-clients-box>
              <div class="checklist-search">
                <input
                  type="search"
                  data-clients-search
                  placeholder="Фильтр клиентов по имени или IP…"
                  aria-label="Фильтр клиентов"
                >
              </div>
              <div class="checklist-items" data-clients-list>
                ${clientChecklistHtml}
              </div>
            </div>
            <p class="form-hint">Если не выбрано ни одного клиента, правило применяется ко всем клиентам.</p>
          </div>

          <div class="form-group">
            <label class="checklist-item" style="padding: 4px 0;">
              <span class="checklist-item-left">
                <input type="checkbox" id="route-all-ipsets" ${allIpsetsChecked ? 'checked' : ''}>
                <span class="form-label" style="margin: 0;">Все IPv4-адреса (весь трафик)</span>
              </span>
              <span class="text-muted" data-ipsets-selected-hint></span>
            </label>
            <div class="checklist-box ${allIpsetsChecked ? 'hidden' : ''}" data-ipsets-box>
              <div class="checklist-search">
                <input
                  type="search"
                  data-ipsets-search
                  placeholder="Фильтр IP-списков по названию или ID…"
                  aria-label="Фильтр IP-списков"
                >
              </div>
              <div class="checklist-items" data-ipsets-list>
                ${ipsetChecklistHtml}
              </div>
            </div>
            <p class="form-hint">Несколько IP-списков объединяются по логическому ИЛИ. Если список пуст — правило действует на все IPv4.</p>
          </div>
        </div>

        <div class="form-section">
          <div class="flex items-center justify-between gap-3">
            <div>
              <div class="form-label" style="margin: 0;">Правило активно</div>
              <p class="form-hint">Отключённые правила хранятся в конфигурации, но не применяются в iptables.</p>
            </div>
            <label class="toggle-switch">
              <input type="checkbox" id="route-enabled" name="enabled" ${initialEnabled ? 'checked' : ''}>
              <span class="toggle-slider"></span>
            </label>
          </div>
        </div>

        <p class="form-error hidden mt-3" data-form-error role="alert"></p>
      </form>
    `;

    const footerHtml = `
      <button type="button" class="btn btn-secondary" data-modal-close>Отмена</button>
      <button type="submit" form="route-modal-form" class="btn btn-primary" data-submit-btn>
        ${isEdit ? 'Сохранить' : 'Создать маршрут'}
      </button>
    `;

    openModal({
      title: isEdit ? 'Редактировать маршрут' : 'Добавить маршрут',
      subtitle: isEdit ? `ID правила: ${route.id}` : 'Новое правило клиентской маршрутизации',
      bodyHtml,
      footerHtml,
      size: 'lg',
      onMount: ({ el, close }) => {
        const form = /** @type {HTMLFormElement | null} */ (el.querySelector('#route-modal-form'));
        const nameInput = /** @type {HTMLInputElement | null} */ (el.querySelector('#route-name'));
        const priorityInput = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#route-priority')
        );
        const tableGroup = el.querySelector('[data-table-group]');
        const tableSelect = /** @type {HTMLSelectElement | null} */ (
          el.querySelector('#route-table')
        );
        const allClientsCb = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#route-all-clients')
        );
        const clientsBox = el.querySelector('[data-clients-box]');
        const clientsSearch = /** @type {HTMLInputElement | null} */ (
          el.querySelector('[data-clients-search]')
        );
        const clientsList = el.querySelector('[data-clients-list]');
        const clientsHint = el.querySelector('[data-clients-selected-hint]');

        const allIpsetsCb = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#route-all-ipsets')
        );
        const ipsetsBox = el.querySelector('[data-ipsets-box]');
        const ipsetsSearch = /** @type {HTMLInputElement | null} */ (
          el.querySelector('[data-ipsets-search]')
        );
        const ipsetsList = el.querySelector('[data-ipsets-list]');
        const ipsetsHint = el.querySelector('[data-ipsets-selected-hint]');

        const enabledCb = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#route-enabled')
        );
        const errorEl = el.querySelector('[data-form-error]');
        const submitBtn = /** @type {HTMLButtonElement | null} */ (
          el.querySelector('[data-submit-btn]')
        );

        if (nameInput) {
          nameInput.focus();
        }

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

        let priorityTouched = isEdit;

        const getSelectedAction = () => {
          const checked = /** @type {HTMLInputElement | null} */ (
            el.querySelector('input[name="action"]:checked')
          );
          return checked ? checked.value : 'table';
        };

        const isFormCatchAll = () => {
          const allClients =
            !allClientsCb ||
            allClientsCb.checked ||
            !clientsList ||
            clientsList.querySelectorAll('input[name="client_ids"]:checked').length === 0;
          const allIpsets =
            !allIpsetsCb ||
            allIpsetsCb.checked ||
            !ipsetsList ||
            ipsetsList.querySelectorAll('input[name="ipset_ids"]:checked').length === 0;
          return allClients && allIpsets;
        };

        const syncAutoPriority = () => {
          if (isEdit || priorityTouched || !priorityInput) {
            return;
          }
          priorityInput.value = String(
            computeDefaultPriority(routes, {
              action: getSelectedAction(),
              isCatchAll: isFormCatchAll(),
            })
          );
        };

        const syncActionVisibility = () => {
          const action = getSelectedAction();
          if (tableGroup) {
            tableGroup.classList.toggle('hidden', action !== 'table');
          }
        };

        const updateSelectionHints = () => {
          if (clientsHint && allClientsCb && clientsList) {
            if (allClientsCb.checked) {
              clientsHint.textContent = 'Все клиенты';
            } else {
              const count = clientsList.querySelectorAll('input[name="client_ids"]:checked').length;
              clientsHint.textContent = count > 0 ? `Выбрано: ${count}` : 'Не выбрано (= все)';
            }
          }
          if (ipsetsHint && allIpsetsCb && ipsetsList) {
            if (allIpsetsCb.checked) {
              ipsetsHint.textContent = 'Все IPv4';
            } else {
              const count = ipsetsList.querySelectorAll('input[name="ipset_ids"]:checked').length;
              ipsetsHint.textContent = count > 0 ? `Выбрано: ${count}` : 'Не выбрано (= все)';
            }
          }
        };

        const bindChecklistSearch = (inputEl, listEl) => {
          if (!inputEl || !listEl) {
            return;
          }
          inputEl.addEventListener('input', () => {
            const q = inputEl.value.trim().toLowerCase();
            const rows = listEl.querySelectorAll('[data-checklist-item]');
            for (const row of rows) {
              const key = row.getAttribute('data-search-key') || '';
              row.classList.toggle('hidden', Boolean(q) && !key.includes(q));
            }
          });
        };

        priorityInput?.addEventListener('input', () => {
          if (isEdit) {
            return;
          }
          priorityTouched = priorityInput.value.trim().length > 0;
        });

        el.querySelectorAll('input[name="action"]').forEach((radio) => {
          radio.addEventListener('change', () => {
            syncActionVisibility();
            syncAutoPriority();
          });
        });

        allClientsCb?.addEventListener('change', () => {
          clientsBox?.classList.toggle('hidden', allClientsCb.checked);
          updateSelectionHints();
          syncAutoPriority();
        });

        allIpsetsCb?.addEventListener('change', () => {
          ipsetsBox?.classList.toggle('hidden', allIpsetsCb.checked);
          updateSelectionHints();
          syncAutoPriority();
        });

        clientsList?.addEventListener('change', () => {
          updateSelectionHints();
          syncAutoPriority();
        });
        ipsetsList?.addEventListener('change', () => {
          updateSelectionHints();
          syncAutoPriority();
        });
        bindChecklistSearch(clientsSearch, clientsList);
        bindChecklistSearch(ipsetsSearch, ipsetsList);

        syncActionVisibility();
        updateSelectionHints();

        let submitting = false;

        form?.addEventListener('submit', async (event) => {
          event.preventDefault();
          if (submitting) {
            return;
          }
          setFormError('');

          const name = (nameInput?.value || '').trim();
          const rawPriority = (priorityInput?.value || '').trim().replace(',', '.');
          const action = getSelectedAction();
          const tableId = action === 'table' ? (tableSelect?.value || '').trim() : null;
          const enabled = enabledCb ? enabledCb.checked : true;

          const selectedClientIds =
            allClientsCb && allClientsCb.checked
              ? []
              : Array.from(
                  el.querySelectorAll('input[name="client_ids"]:checked'),
                  (cb) => /** @type {HTMLInputElement} */ (cb).value
                );

          const selectedIpsetIds =
            allIpsetsCb && allIpsetsCb.checked
              ? []
              : Array.from(
                  el.querySelectorAll('input[name="ipset_ids"]:checked'),
                  (cb) => /** @type {HTMLInputElement} */ (cb).value
                );

          const isCatchAll = selectedClientIds.length === 0 && selectedIpsetIds.length === 0;

          if (!name) {
            setFormError('Укажите название правила маршрутизации.');
            nameInput?.focus();
            return;
          }

          let priorityNum;
          if (!rawPriority) {
            if (isEdit) {
              setFormError(
                'Приоритет должен быть неотрицательным числом с точностью до 2 знаков после запятой (например: 0, 10, 10.5).'
              );
              priorityInput?.focus();
              return;
            }
            priorityNum = computeDefaultPriority(routes, { action, isCatchAll });
          } else {
            if (!PRIORITY_RE.test(rawPriority)) {
              setFormError(
                'Приоритет должен быть неотрицательным числом с точностью до 2 знаков после запятой (например: 0, 10, 10.5).'
              );
              priorityInput?.focus();
              return;
            }

            priorityNum = Number(rawPriority);
            if (!Number.isFinite(priorityNum) || priorityNum < 0) {
              setFormError('Укажите корректное неотрицательное число приоритета.');
              priorityInput?.focus();
              return;
            }
          }

          if (action === 'table' && !tableId) {
            setFormError(
              'Выберите таблицу балансировки (или создайте её во вкладке «Таблицы»).'
            );
            tableSelect?.focus();
            return;
          }

          const payload = {
            name,
            priority: priorityNum,
            action,
            table_id: action === 'table' ? tableId : null,
            client_ids: selectedClientIds,
            ipset_ids: selectedIpsetIds,
            enabled,
          };

          submitting = true;
          const originalBtnHtml = submitBtn ? submitBtn.innerHTML : '';
          if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML =
              '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
          }

          try {
            const res = isEdit
              ? await api.updateRoute(route.id, payload)
              : await api.createRoute(payload);

            close();

            showToast(
              isEdit ? 'Маршрут обновлён и применён' : 'Маршрут создан и применён',
              'success'
            );

            const warnings = extractWarningMessages(res?.warnings || res?.route?.warnings);
            if (warnings.length > 0) {
              showToast(warnings.join(' '), 'warning', 7500);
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

    if (action === 'create-route') {
      openRouteModal(null);
    } else if (action === 'reload-routes') {
      loadData({ silent: false });
    } else if (action === 'reset-filters') {
      activeFilter = 'all';
      searchQuery = '';
      if (searchInput) {
        searchInput.value = '';
      }
      renderTable();
    } else if (action === 'edit-route') {
      const found = findRouteById(id);
      if (found) {
        openRouteModal(found);
      }
    } else if (action === 'delete-route') {
      const found = findRouteById(id);
      if (found) {
        handleDeleteRoute(found);
      }
    }
  };

  const onContainerChange = (event) => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    if (target.getAttribute('data-action') !== 'toggle-route') {
      return;
    }
    const id = target.getAttribute('data-id') || '';
    handleToggleRoute(id, target.checked, target);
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
