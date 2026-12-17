/**
 * Вкладка «Доменные группы» (domain_groups): таблица, фильтры, баннер статуса DNS-перехвата,
 * ручное обновление URL-списков, создание и редактирование в модальном окне.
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
  formatRelativeTime,
  openModal,
  renderEmptyState,
  renderLoadingState,
  showToast,
} from '../ui.js';

const DOMAIN_GROUP_ID_RE = /^[a-z0-9_]{1,20}$/;

const FILTERS = [
  { id: 'all', label: 'Все' },
  { id: 'with_url', label: 'С URL' },
  { id: 'manual_only', label: 'Только ручные' },
  { id: 'error', label: 'С ошибкой' },
  { id: 'disabled', label: 'Отключены' },
];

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
 * Разбирает многострочное поле ручных доменов,
 * отбрасывая пустые строки и #-комментарии.
 * @param {string} raw
 * @returns {string[]}
 */
function parseManualDomains(raw) {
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
 * Форматирует ошибку удаления доменной группы, включая список использующих её IP-списков при 409 Conflict.
 * @param {any} err
 * @returns {string}
 */
function formatDeleteConflictError(err) {
  const baseMessage = formatApiError(err);
  if (!err || err.status !== 409 || !err.details || typeof err.details !== 'object') {
    return baseMessage;
  }

  const rawList =
    Array.isArray(err.details.used_by) && err.details.used_by.length > 0
      ? err.details.used_by
      : Array.isArray(err.details.used_by_ipsets) && err.details.used_by_ipsets.length > 0
        ? err.details.used_by_ipsets
        : Array.isArray(err.details.ipsets) && err.details.ipsets.length > 0
          ? err.details.ipsets
          : null;

  if (!rawList) {
    return baseMessage;
  }

  const names = rawList
    .map((entry) => {
      if (typeof entry === 'string') {
        return entry;
      }
      if (entry && typeof entry === 'object') {
        return entry.name || entry.id || '';
      }
      return '';
    })
    .filter(Boolean);

  if (names.length === 0) {
    return baseMessage;
  }

  const joined = names.join(', ');
  if (baseMessage.includes(joined)) {
    return baseMessage;
  }
  return `${baseMessage} Используется в IP-списках: ${joined}.`;
}

/**
 * Проверяет, подходит ли доменная группа под выбранный фильтр-чип.
 * @param {Record<string, any>} item
 * @param {string} filterId
 * @returns {boolean}
 */
function matchesFilter(item, filterId) {
  const urlsCount = Array.isArray(item.urls) ? item.urls.length : 0;
  const hasError = Boolean(item.last_error);

  switch (filterId) {
    case 'with_url':
      return urlsCount > 0;
    case 'manual_only':
      return urlsCount === 0;
    case 'error':
      return hasError;
    case 'disabled':
      return item.enabled === false;
    default:
      return true;
  }
}

/**
 * Проверяет, подходит ли доменная группа под поисковый запрос.
 * @param {Record<string, any>} item
 * @param {string} query
 * @returns {boolean}
 */
function matchesSearch(item, query) {
  if (!query) {
    return true;
  }
  const q = query.toLowerCase();
  const id = String(item.id ?? '').toLowerCase();
  const name = String(item.name ?? '').toLowerCase();
  if (name.includes(q) || id.includes(q)) {
    return true;
  }
  if (Array.isArray(item.urls) && item.urls.some((u) => String(u).toLowerCase().includes(q))) {
    return true;
  }
  if (
    Array.isArray(item.manual_domains) &&
    item.manual_domains.some((d) => String(d).toLowerCase().includes(q))
  ) {
    return true;
  }
  if (item.last_error && String(item.last_error).toLowerCase().includes(q)) {
    return true;
  }
  return false;
}

/**
 * Рендерит ячейку «Источники» для доменной группы.
 * @param {Record<string, any>} item
 * @returns {string}
 */
function renderSourcesCell(item) {
  const urls = Array.isArray(item.urls) ? item.urls : [];
  const manual = Array.isArray(item.manual_domains) ? item.manual_domains : [];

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
 * Рендерит ячейку «Статус загрузки» для доменной группы.
 * @param {Record<string, any>} item
 * @returns {string}
 */
function renderStatusCell(item) {
  const errText = item.last_error ? String(item.last_error) : '';
  const updatedAbs = formatDateTime(item.last_update_at);
  const updatedRel = formatRelativeTime(item.last_update_at);
  const timeHtml = item.last_update_at
    ? `<div class="cell-sub" title="${escapeHtml(updatedAbs)}">Обновлено: ${escapeHtml(updatedRel)}</div>`
    : '<div class="cell-sub">Ещё не обновлялось</div>';

  if (item.enabled === false) {
    return `
      <div>
        <span class="badge badge-disabled" title="Доменная группа отключена вручную (исключена из dnsmasq, кэш сохранён)">
          <span class="status-dot"></span>Отключена
        </span>
        <div class="cell-sub">Не в dnsmasq (кэш сохранён)</div>
        ${timeHtml}
      </div>
    `;
  }

  if (errText) {
    return `
      <div>
        <span class="badge badge-danger" title="${escapeHtml(errText)}">
          <span class="status-dot"></span>ERROR
        </span>
        <div class="cell-sub text-danger truncate" style="max-width: 260px;" title="${escapeHtml(errText)}">
          ${escapeHtml(errText)}
        </div>
        ${timeHtml}
      </div>
    `;
  }
  return `
    <div>
      <span class="badge badge-online" title="Доменная группа успешно загружена">
        <span class="status-dot"></span>Активен
      </span>
      ${timeHtml}
    </div>
  `;
}

/**
 * Монтирует вкладку «Доменные группы».
 * @param {HTMLElement} container
 * @param {{ navigate?: (tabId: string) => void, refreshGlobalStatus?: () => Promise<any> | void }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountDomainGroups(container, ctx = {}) {
  let items = [];
  /** @type {boolean | null} */
  let dnsEnabled = null;
  let searchQuery = '';
  let activeFilter = 'all';
  let loading = true;
  let loadError = null;
  let unmounted = false;
  let loadSeq = 0;
  const refreshingIds = new Set();
  const togglingIds = new Set();
  let unbindDblClick = () => {};

  container.innerHTML = `
    <section class="view-domain-groups">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">Доменные группы</h2>
          <p class="page-subtitle">
            Именованные наборы доменов из URL-списков и ручных записей для динамического пополнения IP-списков через <span class="mono">dnsmasq</span>
          </p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="create-domain-group">
            ${icon('plus')}
            <span>Добавить доменную группу</span>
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
              data-dg-search
              placeholder="Поиск по названию, ID, URL или домену…"
              aria-label="Поиск доменных групп"
            >
          </div>
          <div class="filter-chips" data-dg-filters role="group" aria-label="Фильтр доменных групп">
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

      <div class="table-card" data-dg-table-card>
        ${renderLoadingState('Загрузка доменных групп…')}
      </div>
    </section>
  `;

  const bannerEl = container.querySelector('[data-dns-disabled-banner]');
  const searchInput = /** @type {HTMLInputElement | null} */ (
    container.querySelector('[data-dg-search]')
  );
  const filtersEl = container.querySelector('[data-dg-filters]');
  const tableCardEl = container.querySelector('[data-dg-table-card]');

  function findById(id) {
    return items.find((item) => String(item.id) === String(id)) || null;
  }

  function renderDnsBanner() {
    if (unmounted || !bannerEl) {
      return;
    }
    if (dnsEnabled === false) {
      bannerEl.classList.remove('hidden');
      bannerEl.innerHTML = `
        <div class="alert-banner alert-banner-warning mb-4 items-center justify-between flex-wrap">
          <div class="flex items-center gap-2">
            ${icon('warning')}
            <span>
              DNS-перехват выключен — динамическое пополнение IP-списков не активно. Включите его в разделе «Диагностика → Настройки DNS».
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
      tableCardEl.innerHTML = renderLoadingState('Загрузка доменных групп…');
      return;
    }

    if (loadError) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить доменные группы',
        description: loadError,
        actionHtml: `
          <button type="button" class="btn btn-secondary" data-action="reload-domain-groups">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        `,
      });
      return;
    }

    if (items.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'globe',
        title: 'Доменные группы ещё не созданы',
        description:
          'Создайте первую доменную группу из URL-списков или ручных доменов, чтобы привязать её к динамическим IP-спискам.',
        actionHtml: `
          <button type="button" class="btn btn-primary" data-action="create-domain-group">
            ${icon('plus')}
            <span>Добавить доменную группу</span>
          </button>
        `,
      });
      return;
    }

    const filtered = items.filter(
      (item) => matchesFilter(item, activeFilter) && matchesSearch(item, searchQuery)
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
        const urls = Array.isArray(item.urls) ? item.urls : [];
        const hasUrls = urls.length > 0;
        const domainCount = Number(item.domain_count ?? 0);
        const isEnabled = item.enabled !== false;
        const isRefreshing = refreshingIds.has(id);
        const isToggling = togglingIds.has(id);
        const rowClasses = [];
        if (!isEnabled) {
          rowClasses.push('row-disabled');
        }
        if (item.last_error) {
          rowClasses.push('row-warning');
        }
        const rowClass = rowClasses.join(' ');

        const refreshBtnHtml = hasUrls
          ? `
            <button
              type="button"
              class="btn btn-icon btn-sm btn-ghost"
              data-action="refresh-domain-group"
              data-id="${escapeHtml(id)}"
              title="Обновить сейчас"
              aria-label="Обновить доменную группу сейчас"
              ${isRefreshing ? 'disabled' : ''}
            >
              ${isRefreshing ? '<span class="spinner" aria-hidden="true"></span>' : icon('refresh')}
            </button>
          `
          : '';

        return `
          <tr data-row-id="${escapeHtml(id)}" class="${rowClass}">
            <td>
              <div class="cell-primary">${escapeHtml(item.name || id)}</div>
              <div class="cell-sub mono">${escapeHtml(id)}</div>
            </td>
            <td>${renderSourcesCell(item)}</td>
            <td>
              <span class="mono">${escapeHtml(domainCount.toLocaleString('ru-RU'))}</span>
            </td>
            <td>${renderStatusCell(item)}</td>
            <td class="text-center">
              <label class="toggle-switch" title="${isEnabled ? 'Выключить доменную группу' : 'Включить доменную группу'}">
                <input
                  type="checkbox"
                  data-action="toggle-domain-group"
                  data-id="${escapeHtml(id)}"
                  ${isEnabled ? 'checked' : ''}
                  ${isToggling ? 'disabled' : ''}
                  aria-label="Переключить доменную группу ${escapeHtml(item.name || id)}"
                >
                <span class="toggle-slider"></span>
              </label>
            </td>
            <td class="text-right">
              <div class="row-actions">
                ${refreshBtnHtml}
                <button
                  type="button"
                  class="btn btn-icon btn-sm btn-ghost"
                  data-action="edit-domain-group"
                  data-id="${escapeHtml(id)}"
                  title="Редактировать"
                  aria-label="Редактировать доменную группу"
                >
                  ${icon('edit')}
                </button>
                <button
                  type="button"
                  class="btn btn-icon btn-sm btn-ghost text-danger"
                  data-action="delete-domain-group"
                  data-id="${escapeHtml(id)}"
                  title="Удалить"
                  aria-label="Удалить доменную группу"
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
              <th>Название / ID</th>
              <th>Источники</th>
              <th>Всего доменов</th>
              <th>Статус загрузки</th>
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
        openDomainGroupModal(target);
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
      const res = await api.listDomainGroups();
      if (unmounted || seq !== loadSeq) {
        return;
      }
      items = Array.isArray(res?.domain_groups) ? res.domain_groups : [];

      if (typeof res?.dns_enabled === 'boolean') {
        dnsEnabled = res.dns_enabled;
      } else {
        try {
          const dnsRes = await api.getDnsSettings();
          if (unmounted || seq !== loadSeq) {
            return;
          }
          const resolved =
            typeof dnsRes?.dns?.enabled === 'boolean'
              ? dnsRes.dns.enabled
              : typeof dnsRes?.enabled === 'boolean'
                ? dnsRes.enabled
                : null;
          dnsEnabled = resolved;
        } catch (_dnsErr) {
          // Не блокируем загрузку таблицы, если /api/dns временно недоступен
        }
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

  async function handleRefreshDomainGroup(id) {
    if (!id || refreshingIds.has(id)) {
      return;
    }
    refreshingIds.add(id);
    renderTable();

    try {
      const res = await api.refreshDomainGroup(id);
      if (unmounted) {
        return;
      }
      const status = res?.status || res?.domain_group || {};
      if (status.last_error) {
        showToast(`Доменная группа обновлена с ошибкой: ${status.last_error}`, 'warning', 7000);
      } else {
        const count = Number(status.domain_count ?? 0);
        showToast(
          `Доменная группа обновлена (доменов: ${count.toLocaleString('ru-RU')})`,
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

  async function handleToggleDomainGroup(id, checked, inputEl) {
    if (!id || togglingIds.has(id)) {
      return;
    }
    togglingIds.add(id);
    if (inputEl) {
      inputEl.disabled = true;
    }

    try {
      const res = await api.toggleDomainGroup(id, checked);
      if (unmounted) {
        return;
      }
      const flushedIds = Array.isArray(res?.flushed_ipset_ids) ? res.flushed_ipset_ids : [];
      if (checked) {
        showToast('Доменная группа включена и применена', 'success');
      } else if (flushedIds.length > 0) {
        showToast(
          `Доменная группа отключена; затронутые динамические IP-списки (${flushedIds.length}) очищены, правила переприменены`,
          'success',
          5500
        );
      } else {
        showToast('Доменная группа отключена и правила переприменены', 'success');
      }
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

  async function handleDeleteDomainGroup(item) {
    const confirmed = await confirmModal({
      title: 'Удалить доменную группу?',
      message: `Вы действительно хотите удалить доменную группу «${item.name || item.id}» (${item.id})?`,
      details:
        'Если доменная группа привязана хотя бы к одному динамическому IP-списку, удаление будет отклонено.',
      confirmText: 'Удалить',
      cancelText: 'Отмена',
      danger: true,
    });

    if (!confirmed || unmounted) {
      return;
    }

    try {
      await api.deleteDomainGroup(item.id);
      if (unmounted) {
        return;
      }
      showToast(`Доменная группа «${item.name || item.id}» удалена`, 'success');
      await loadData({ silent: true });
      if (typeof ctx?.refreshGlobalStatus === 'function') {
        ctx.refreshGlobalStatus();
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatDeleteConflictError(err), 'error', 7500);
      }
    }
  }

  /**
   * Открывает модальное окно добавления или редактирования доменной группы.
   * @param {Record<string, any> | null} item
   */
  function openDomainGroupModal(item = null) {
    const isEdit = Boolean(item);
    const initialEnabled = isEdit ? item.enabled !== false : true;
    const urlsText = isEdit && Array.isArray(item.urls) ? item.urls.join('\n') : '';
    const manualText =
      isEdit && Array.isArray(item.manual_domains) ? item.manual_domains.join('\n') : '';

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
          <label class="form-label" for="dg-id">Идентификатор (id)</label>
          <input
            id="dg-id"
            type="text"
            class="form-input mono"
            value="${escapeHtml(item.id)}"
            readonly
            disabled
          >
          <p class="form-hint">Идентификатор фиксируется при создании и используется в ссылках динамических IP-списков.</p>
        </div>
      `
      : `
        <div class="form-group">
          <label class="form-label" for="dg-id">Идентификатор (id)</label>
          <input
            id="dg-id"
            name="id"
            type="text"
            class="form-input mono"
            maxlength="20"
            placeholder="Например: dg_youtube (необязательно)"
            autocomplete="off"
          >
          <p class="form-hint">
            Оставьте пустым для автогенерации (<span class="mono">dg_...</span>). Допустимы <span class="mono">[a-z0-9_]{1,20}</span>.
          </p>
        </div>
      `;

    const bodyHtml = `
      ${lastErrorBanner}
      <form id="dg-modal-form" novalidate>
        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="dg-name">Название *</label>
            <input
              id="dg-name"
              name="name"
              type="text"
              class="form-input"
              required
              placeholder="Например: YouTube"
              value="${escapeHtml(isEdit ? item.name || '' : '')}"
            >
          </div>
          ${idFieldHtml}
        </div>

        <div class="form-group">
          <label class="form-label" for="dg-urls">
            <span>URL списков доменов</span>
            <span class="text-muted">по одному URL на строку</span>
          </label>
          <textarea
            id="dg-urls"
            name="urls"
            class="form-textarea mono"
            rows="4"
            placeholder="https://example.com/domains.txt"
          >${escapeHtml(urlsText)}</textarea>
          <p class="form-hint">
            Списки скачиваются по расписанию (HTTP/HTTPS) и объединяются с ручными доменами.
          </p>
        </div>

        <div class="form-group">
          <label class="form-label" for="dg-manual">
            <span>Ручные домены</span>
            <span class="text-muted">по одному домену на строку</span>
          </label>
          <textarea
            id="dg-manual"
            name="manual_domains"
            class="form-textarea mono"
            rows="6"
            placeholder="youtube.com&#10;*.googlevideo.com&#10;domain:youtu.be&#10;# Комментарии начинаются с #"
          >${escapeHtml(manualText)}</textarea>
          <p class="form-hint">
            Поддерживаются форматы <span class="mono">*.example.com</span>, <span class="mono">.example.com</span>, <span class="mono">domain:example.com</span>, <span class="mono">full:example.com</span>. Пустые строки и комментарии <span class="mono">#</span> игнорируются.
          </p>
        </div>

        <div class="form-section">
          <div class="flex items-center justify-between gap-3">
            <div>
              <div class="form-label" style="margin: 0;">Доменная группа активна</div>
              <p class="form-hint">
                При отключении группа исключается из dnsmasq, а затронутые динамические IP-списки очищаются; локальный кэш доменов сохраняется.
              </p>
            </div>
            <label class="toggle-switch">
              <input
                type="checkbox"
                id="dg-enabled"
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
      <button type="submit" form="dg-modal-form" class="btn btn-primary" data-submit-btn>
        ${isEdit ? 'Сохранить' : 'Создать группу'}
      </button>
    `;

    openModal({
      title: isEdit ? 'Редактировать доменную группу' : 'Добавить доменную группу',
      subtitle: isEdit
        ? `ID: ${item.id}`
        : 'Коллекция доменов для автоматического наполнения динамических IP-списков',
      bodyHtml,
      footerHtml,
      size: 'lg',
      onMount: ({ el, close }) => {
        const form = /** @type {HTMLFormElement | null} */ (el.querySelector('#dg-modal-form'));
        const nameInput = /** @type {HTMLInputElement | null} */ (el.querySelector('#dg-name'));
        const idInput = /** @type {HTMLInputElement | null} */ (el.querySelector('#dg-id'));
        const urlsInput = /** @type {HTMLTextAreaElement | null} */ (el.querySelector('#dg-urls'));
        const manualInput = /** @type {HTMLTextAreaElement | null} */ (
          el.querySelector('#dg-manual')
        );
        const enabledCb = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#dg-enabled')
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

        let submitting = false;

        form?.addEventListener('submit', async (event) => {
          event.preventDefault();
          if (submitting) {
            return;
          }
          setFormError('');

          const name = (nameInput?.value || '').trim();
          const rawId = !isEdit && idInput ? idInput.value.trim() : '';
          const urls = parseUrlLines(urlsInput?.value || '');
          const manualDomains = parseManualDomains(manualInput?.value || '');
          const enabled = enabledCb ? enabledCb.checked : true;

          if (!name) {
            setFormError('Укажите название доменной группы.');
            nameInput?.focus();
            return;
          }

          if (!isEdit && rawId && !DOMAIN_GROUP_ID_RE.test(rawId)) {
            setFormError(
              'Идентификатор должен соответствовать формату [a-z0-9_]{1,20} (только строчные латинские буквы, цифры и подчёркивание).'
            );
            idInput?.focus();
            return;
          }

          for (const urlStr of urls) {
            if (!isValidHttpUrl(urlStr)) {
              setFormError(`Некорректный URL (ожидается http:// или https://): ${urlStr}`);
              urlsInput?.focus();
              return;
            }
          }

          if (urls.length === 0 && manualDomains.length === 0) {
            setFormError('Укажите хотя бы один URL-источник или хотя бы один ручной домен.');
            return;
          }

          submitting = true;
          const originalBtnHtml = submitBtn ? submitBtn.innerHTML : '';
          if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
          }

          try {
            let res;
            if (isEdit) {
              res = await api.updateDomainGroup(item.id, {
                name,
                urls,
                manual_domains: manualDomains,
                enabled,
              });
            } else {
              res = await api.createDomainGroup({
                name,
                ...(rawId ? { id: rawId } : {}),
                urls,
                manual_domains: manualDomains,
                enabled,
              });
            }

            close();

            const lastErr = res?.status?.last_error || res?.domain_group?.last_error;
            if (lastErr) {
              showToast(
                `Доменная группа сохранена, но при загрузке URL возникла ошибка: ${lastErr}`,
                'warning',
                7500
              );
            } else {
              showToast('Доменная группа сохранена', 'success');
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
      event.preventDefault();
      if (typeof ctx?.navigate === 'function') {
        ctx.navigate('diagnostics');
      } else {
        window.location.hash = '#diagnostics';
      }
    } else if (action === 'create-domain-group') {
      openDomainGroupModal(null);
    } else if (action === 'reload-domain-groups') {
      loadData({ silent: false });
    } else if (action === 'reset-filters') {
      activeFilter = 'all';
      searchQuery = '';
      if (searchInput) {
        searchInput.value = '';
      }
      renderTable();
    } else if (action === 'refresh-domain-group') {
      handleRefreshDomainGroup(id);
    } else if (action === 'edit-domain-group') {
      const found = findById(id);
      if (found) {
        openDomainGroupModal(found);
      }
    } else if (action === 'delete-domain-group') {
      const found = findById(id);
      if (found) {
        handleDeleteDomainGroup(found);
      }
    }
  };

  const onContainerChange = (event) => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    if (target.getAttribute('data-action') !== 'toggle-domain-group') {
      return;
    }
    const id = target.getAttribute('data-id') || '';
    handleToggleDomainGroup(id, target.checked, target);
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
