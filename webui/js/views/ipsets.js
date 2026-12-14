/**
 * Вкладка «IP-списки» (ipset hash:net): таблица, фильтры, ручное обновление,
 * создание и редактирование в модальном окне.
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

const IPSET_ID_RE = /^[a-z0-9_]{1,20}$/;

const FILTERS = [
  { id: 'all', label: 'Все' },
  { id: 'with_url', label: 'С URL' },
  { id: 'manual_only', label: 'Только ручные' },
  { id: 'error', label: 'С ошибкой' },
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
  const urlsCount = Array.isArray(item.urls) ? item.urls.length : 0;
  const hasError = Boolean(item.last_error);

  switch (filterId) {
    case 'with_url':
      return urlsCount > 0;
    case 'manual_only':
      return urlsCount === 0;
    case 'error':
      return hasError;
    default:
      return true;
  }
}

/**
 * Проверяет, подходит ли IP-список под поисковый запрос.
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
  const setName = `mynet_${id}`;
  if (name.includes(q) || id.includes(q) || setName.includes(q)) {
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
  if (item.last_error && String(item.last_error).toLowerCase().includes(q)) {
    return true;
  }
  return false;
}

/**
 * Рендерит ячейку «Источники» для IP-списка.
 * @param {Record<string, any>} item
 * @returns {string}
 */
function renderSourcesCell(item) {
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
 * @returns {string}
 */
function renderStatusCell(item) {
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
  return `
    <div>
      <span class="badge badge-online" title="Список успешно загружен в ipset">
        <span class="status-dot"></span>OK
      </span>
      <div class="cell-sub">Загружен</div>
    </div>
  `;
}

/**
 * Монтирует вкладку «IP-списки».
 * @param {HTMLElement} container
 * @param {{ refreshGlobalStatus?: () => Promise<any> | void }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountIpsets(container, ctx = {}) {
  let items = [];
  let searchQuery = '';
  let activeFilter = 'all';
  let loading = true;
  let loadError = null;
  let unmounted = false;
  let loadSeq = 0;
  const refreshingIds = new Set();
  let unbindDblClick = () => {};

  container.innerHTML = `
    <section class="view-ipsets">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">IP-списки</h2>
          <p class="page-subtitle">
            Наборы IPv4/CIDR из URL-источников и ручных записей (<span class="mono">ipset hash:net</span>)
          </p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="create-ipset">
            ${icon('plus')}
            <span>Добавить IP-список</span>
          </button>
        </div>
      </div>

      <div class="table-toolbar">
        <div class="table-toolbar-left">
          <div class="search-box">
            ${icon('search')}
            <input
              type="search"
              data-ipset-search
              placeholder="Поиск по названию, ID, URL или IP…"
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

  const searchInput = /** @type {HTMLInputElement | null} */ (
    container.querySelector('[data-ipset-search]')
  );
  const filtersEl = container.querySelector('[data-ipset-filters]');
  const tableCardEl = container.querySelector('[data-ipset-table-card]');

  function findById(id) {
    return items.find((item) => String(item.id) === String(id)) || null;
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
          'Создайте первый набор IPv4/CIDR из URL-источников или ручных записей, чтобы использовать его в правилах маршрутизации.',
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
        const entryCount = Number(item.entry_count ?? 0);
        const maxelem = Number(item.maxelem ?? 65536);
        const isRefreshing = refreshingIds.has(id);
        const rowClass = item.last_error ? 'row-warning' : '';
        const updatedAbs = formatDateTime(item.last_update_at);
        const updatedRel = formatRelativeTime(item.last_update_at);

        return `
          <tr data-row-id="${escapeHtml(id)}" class="${rowClass}">
            <td>
              <div class="cell-primary">${escapeHtml(item.name || id)}</div>
              <div class="cell-sub mono">mynet_${escapeHtml(id)}</div>
            </td>
            <td>${renderSourcesCell(item)}</td>
            <td>
              <span class="mono">${escapeHtml(entryCount.toLocaleString('ru-RU'))} / ${escapeHtml(maxelem.toLocaleString('ru-RU'))}</span>
            </td>
            <td>
              <span title="${escapeHtml(updatedAbs)}">${escapeHtml(updatedRel)}</span>
            </td>
            <td>${renderStatusCell(item)}</td>
            <td class="text-right">
              <div class="row-actions">
                <button
                  type="button"
                  class="btn btn-icon btn-sm btn-ghost"
                  data-action="refresh-ipset"
                  data-id="${escapeHtml(id)}"
                  title="Обновить сейчас"
                  aria-label="Обновить IP-список сейчас"
                  ${isRefreshing ? 'disabled' : ''}
                >
                  ${isRefreshing ? '<span class="spinner" aria-hidden="true"></span>' : icon('refresh')}
                </button>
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
              <th>Название / Набор</th>
              <th>Источники</th>
              <th>Записей / Лимит</th>
              <th>Обновлено</th>
              <th>Статус</th>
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
      const res = await api.listIpsets();
      if (unmounted || seq !== loadSeq) {
        return;
      }
      items = Array.isArray(res?.ipsets) ? res.ipsets : [];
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
    const urlsText = isEdit && Array.isArray(item.urls) ? item.urls.join('\n') : '';
    const manualText =
      isEdit && Array.isArray(item.manual_entries) ? item.manual_entries.join('\n') : '';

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

        <p class="form-error hidden" data-form-error role="alert"></p>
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
        : 'Набор IPv4/CIDR из URL-источников и ручных записей',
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
          const manualEntries = parseManualEntries(manualInput?.value || '');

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

          for (const urlStr of urls) {
            if (!isValidHttpUrl(urlStr)) {
              setFormError(`Некорректный URL (ожидается http:// или https://): ${urlStr}`);
              urlsInput?.focus();
              return;
            }
          }

          if (urls.length === 0 && manualEntries.length === 0) {
            setFormError('Укажите хотя бы один URL-источник или хотя бы одну ручную запись IPv4/CIDR.');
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
              res = await api.updateIpset(item.id, {
                name,
                urls,
                manual_entries: manualEntries,
              });
            } else {
              res = await api.createIpset({
                name,
                ...(rawId ? { id: rawId } : {}),
                urls,
                manual_entries: manualEntries,
              });
            }

            close();

            const lastErr = res?.status?.last_error || res?.ipset?.last_error;
            if (lastErr) {
              showToast(
                `IP-список сохранён, но при загрузке URL возникла ошибка: ${lastErr}`,
                'warning',
                7500
              );
            } else {
              showToast('IP-список сохранён и синхронизирован', 'success');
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

    if (action === 'create-ipset') {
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

  searchInput?.addEventListener('input', onSearchInput);
  container.addEventListener('click', onContainerClick);

  loadData({ silent: false });

  return {
    refresh: () => loadData({ silent: true }),
    unmount: () => {
      unmounted = true;
      unbindDblClick();
      searchInput?.removeEventListener('input', onSearchInput);
      container.removeEventListener('click', onContainerClick);
    },
  };
}
