/**
 * Вкладка «Таблицы балансировки» — группы upstream-туннелей с Round-Robin и Kill-Switch.
 * Унифицированная полноширинная таблица + центрированное модальное окно создания/редактирования.
 */

import { api } from '../api.js';
import { icon } from '../icons.js';
import {
  bindTableRowDoubleClick,
  confirmModal,
  debounce,
  escapeHtml,
  formatApiError,
  openModal,
  renderEmptyState,
  renderLoadingState,
  showToast,
  statusBadge,
} from '../ui.js';

const FILTER_OPTIONS = [
  { key: 'ALL', label: 'Все' },
  { key: 'ACTIVE', label: 'Активна' },
  { key: 'KILL_SWITCH', label: 'Kill-Switch' },
];

/**
 * Возвращает CSS-класс цветной точки статуса туннеля.
 * @param {string | undefined} status
 * @returns {string}
 */
function statusDotClass(status) {
  const key = String(status || '').trim().toUpperCase();
  if (key === 'ONLINE') {
    return 'status-dot status-dot-online';
  }
  if (key === 'OFFLINE') {
    return 'status-dot status-dot-offline';
  }
  return 'status-dot status-dot-muted';
}

/**
 * Форматирует endpoint вида host:port из конфига туннеля.
 * @param {Record<string, any> | null | undefined} cfg
 * @returns {string}
 */
function formatEndpoint(cfg) {
  if (!cfg || !cfg.endpoint_host) {
    return '';
  }
  const host = String(cfg.endpoint_host).trim();
  if (!host) {
    return '';
  }
  const port = cfg.endpoint_port;
  return port !== null && port !== undefined && port !== '' ? `${host}:${port}` : host;
}

/**
 * Монтирует вкладку «Таблицы балансировки» в указанный контейнер.
 * @param {HTMLElement} container
 * @param {{ refreshGlobalStatus?: () => void, navigate?: (view: string) => void }} [ctx]
 * @returns {{ refresh: (opts?: { silent?: boolean }) => Promise<void>, unmount: () => void }}
 */
export function mountTables(container, ctx = {}) {
  let unmounted = false;
  let loading = true;
  let loadError = '';
  let tables = [];
  let tablesById = new Map();
  let interfaces = [];
  let interfacesById = new Map();
  let searchQuery = '';
  let stateFilter = 'ALL';
  let requestSeq = 0;
  let unbindDblClick = null;

  const notifyGlobalStatus = () => {
    if (ctx && typeof ctx.refreshGlobalStatus === 'function') {
      ctx.refreshGlobalStatus();
    }
  };

  const navigateToTunnels = () => {
    if (ctx && typeof ctx.navigate === 'function') {
      ctx.navigate('tunnels');
      return;
    }
    const navBtn = document.querySelector('[data-nav="tunnels"]');
    if (navBtn instanceof HTMLElement) {
      navBtn.click();
    } else {
      window.location.hash = '#tunnels';
    }
  };

  container.innerHTML = `
    <section class="page-header">
      <div class="page-header-info">
        <h2 class="page-title">Таблицы балансировки</h2>
        <p class="page-subtitle">Группы upstream-туннелей с Round-Robin балансировкой и автоматическим Kill-Switch</p>
      </div>
      <div class="page-actions">
        <button type="button" class="btn btn-primary" data-action="add-table">
          ${icon('plus')}
          <span>Добавить таблицу</span>
        </button>
      </div>
    </section>

    <div class="table-toolbar">
      <div class="table-toolbar-left">
        <div class="search-box">
          ${icon('search')}
          <input
            type="search"
            data-search
            placeholder="Поиск по названию, ID, именам туннелей..."
            aria-label="Поиск таблиц балансировки"
            autocomplete="off"
          >
        </div>
        <div class="filter-chips" data-filter-chips role="group" aria-label="Фильтр по состоянию"></div>
      </div>
      <div class="dblclick-hint">
        ${icon('edit', 'icon-sm')}
        <span>Двойной клик по строке — редактировать</span>
      </div>
    </div>

    <div class="table-card" data-table-card></div>
  `;

  const addBtn = container.querySelector('[data-action="add-table"]');
  const searchInput = /** @type {HTMLInputElement | null} */ (container.querySelector('[data-search]'));
  const filterChipsEl = container.querySelector('[data-filter-chips]');
  const tableCardEl = container.querySelector('[data-table-card]');

  function getFilteredTables() {
    const q = searchQuery.trim().toLowerCase();
    return tables.filter((table) => {
      const isKillSwitch = Boolean(table.kill_switch_active);
      if (stateFilter === 'ACTIVE' && isKillSwitch) {
        return false;
      }
      if (stateFilter === 'KILL_SWITCH' && !isKillSwitch) {
        return false;
      }
      if (!q) {
        return true;
      }
      const poolIfaces = Array.isArray(table.interfaces) ? table.interfaces : [];
      const ifaceNames = poolIfaces
        .map((iface) => [iface.name, iface.linux_iface, iface.id].filter(Boolean).join(' '))
        .join(' ');
      const haystack = [table.name, table.id, ifaceNames]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }

  function renderFilterChips() {
    if (!filterChipsEl) {
      return;
    }
    const counts = { ALL: tables.length, ACTIVE: 0, KILL_SWITCH: 0 };
    for (const table of tables) {
      if (table.kill_switch_active) {
        counts.KILL_SWITCH += 1;
      } else {
        counts.ACTIVE += 1;
      }
    }

    filterChipsEl.innerHTML = FILTER_OPTIONS.map((opt) => {
      const isActive = stateFilter === opt.key;
      return `
        <button
          type="button"
          class="chip ${isActive ? 'active' : ''}"
          data-filter="${opt.key}"
          aria-pressed="${isActive ? 'true' : 'false'}"
        >
          <span>${escapeHtml(opt.label)}</span>
          <span class="chip-count">${counts[opt.key]}</span>
        </button>
      `;
    }).join('');
  }

  function renderPoolPills(poolInterfaces) {
    if (!Array.isArray(poolInterfaces) || poolInterfaces.length === 0) {
      return '<span class="text-muted">Нет туннелей</span>';
    }
    return `
      <div class="pill-list">
        ${poolInterfaces
          .map((iface) => {
            const st = String(iface.status || 'OFFLINE').toUpperCase();
            const label = iface.name || iface.id;
            const linuxIface = iface.linux_iface || '';
            const titleText = linuxIface
              ? `${label} (${linuxIface}) — ${st}`
              : `${label} — ${st}`;
            return `
              <span class="pill" title="${escapeHtml(titleText)}">
                <span class="${statusDotClass(st)}"></span>
                <span>${escapeHtml(label)}</span>
                ${linuxIface ? `<span class="mono text-muted">${escapeHtml(linuxIface)}</span>` : ''}
              </span>
            `;
          })
          .join('')}
      </div>
    `;
  }

  function renderRow(table) {
    const poolInterfaces = Array.isArray(table.interfaces) ? table.interfaces : [];
    const totalCount = poolInterfaces.length;
    const onlineCount = Number(table.online_count) || 0;
    const isKillSwitch = Boolean(table.kill_switch_active);

    const stateBadgeHtml = isKillSwitch
      ? '<span class="badge badge-danger"><span class="status-dot"></span>Kill-Switch: DROP</span>'
      : '<span class="badge badge-online"><span class="status-dot"></span>Активна</span>';

    const onlineClass = onlineCount > 0 ? 'text-success' : 'text-danger';

    return `
      <tr data-row-id="${escapeHtml(table.id)}"${isKillSwitch ? ' class="row-warning"' : ''}>
        <td>
          <div class="cell-primary">
            <span class="truncate">${escapeHtml(table.name || table.id)}</span>
          </div>
          <div class="cell-sub mono">${escapeHtml(table.id)}</div>
        </td>
        <td>${renderPoolPills(poolInterfaces)}</td>
        <td>
          <span class="mono ${onlineClass}">${onlineCount} / ${totalCount}</span>
        </td>
        <td>${stateBadgeHtml}</td>
        <td class="text-right">
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-icon btn-sm btn-ghost"
              data-edit-id="${escapeHtml(table.id)}"
              title="Редактировать таблицу"
              aria-label="Редактировать"
            >
              ${icon('edit')}
            </button>
            <button
              type="button"
              class="btn btn-icon btn-sm btn-ghost text-danger"
              data-delete-id="${escapeHtml(table.id)}"
              title="Удалить таблицу"
              aria-label="Удалить"
            >
              ${icon('trash')}
            </button>
          </div>
        </td>
      </tr>
    `;
  }

  function renderTable() {
    if (!tableCardEl) {
      return;
    }

    if (unbindDblClick) {
      unbindDblClick();
      unbindDblClick = null;
    }

    renderFilterChips();

    if (loading) {
      tableCardEl.innerHTML = renderLoadingState('Загрузка таблиц балансировки...');
      return;
    }

    if (loadError) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить таблицы балансировки',
        description: loadError,
        actionHtml: `
          <button type="button" class="btn btn-secondary btn-sm" data-action="retry-load">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        `,
      });
      return;
    }

    if (tables.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'table',
        title: 'Таблицы балансировки ещё не созданы',
        description: 'Создайте таблицу и включите в неё один или несколько upstream-туннелей, чтобы использовать её в правилах маршрутизации.',
        actionHtml: `
          <button type="button" class="btn btn-primary" data-action="empty-add-table">
            ${icon('plus')}
            <span>Добавить таблицу</span>
          </button>
        `,
      });
      return;
    }

    const filtered = getFilteredTables();
    if (filtered.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'search',
        title: 'Ничего не найдено',
        description: 'По текущему запросу и фильтру состояния таблицы не найдены.',
        actionHtml: `
          <button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">
            <span>Сбросить фильтры</span>
          </button>
        `,
      });
      return;
    }

    tableCardEl.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Название / ID</th>
              <th>Туннели в пуле</th>
              <th>Онлайн</th>
              <th>Состояние</th>
              <th class="text-right">Действия</th>
            </tr>
          </thead>
          <tbody data-tbody>
            ${filtered.map(renderRow).join('')}
          </tbody>
        </table>
      </div>
    `;

    const tbody = /** @type {HTMLElement | null} */ (tableCardEl.querySelector('[data-tbody]'));
    unbindDblClick = bindTableRowDoubleClick(tbody, (rowId) => {
      const target = tablesById.get(rowId);
      if (target) {
        openTableModal(target);
      }
    });
  }

  async function loadData({ silent = false } = {}) {
    const seq = ++requestSeq;
    if (!silent) {
      loading = true;
      loadError = '';
      renderTable();
    }

    try {
      const [tablesRes, ifacesRes] = await Promise.all([
        api.listTables(),
        api.listInterfaces(),
      ]);
      if (unmounted || seq !== requestSeq) {
        return;
      }
      tables = Array.isArray(tablesRes?.tables) ? tablesRes.tables : [];
      tablesById = new Map(tables.map((t) => [String(t.id), t]));
      interfaces = Array.isArray(ifacesRes?.interfaces) ? ifacesRes.interfaces : [];
      interfacesById = new Map(interfaces.map((i) => [String(i.id), i]));
      loading = false;
      loadError = '';
      renderTable();
    } catch (err) {
      if (unmounted || seq !== requestSeq) {
        return;
      }
      const message = formatApiError(err);
      if (!silent || tables.length === 0) {
        loading = false;
        loadError = message;
        renderTable();
      }
    }
  }

  async function handleDelete(table) {
    const confirmed = await confirmModal({
      title: 'Удалить таблицу балансировки?',
      message: `Таблица «${table.name}» (${table.id}) будет удалена из конфигурации.`,
      details: 'Если таблица используется в правилах маршрутизации, удаление будет заблокировано.',
      confirmText: 'Удалить',
      cancelText: 'Отмена',
      danger: true,
    });
    if (!confirmed || unmounted) {
      return;
    }

    try {
      await api.deleteTable(table.id);
      if (unmounted) {
        return;
      }
      showToast(`Таблица «${table.name}» удалена`, 'success');
      await loadData({ silent: true });
      notifyGlobalStatus();
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 7000);
      }
    }
  }

  /**
   * Открывает центрированное модальное окно создания или редактирования таблицы.
   * @param {Record<string, any> | null} [existingTable=null]
   */
  async function openTableModal(existingTable = null) {
    // Перед открытием формы пробуем получить свежий список туннелей, чтобы статусы были актуальны
    try {
      const ifacesRes = await api.listInterfaces();
      if (!unmounted && Array.isArray(ifacesRes?.interfaces)) {
        interfaces = ifacesRes.interfaces;
        interfacesById = new Map(interfaces.map((i) => [String(i.id), i]));
      }
    } catch (_err) {
      // Используем последний загруженный список интерфейсов
    }
    if (unmounted) {
      return;
    }

    const isEdit = Boolean(existingTable);
    const initialSelected = new Set(
      isEdit && Array.isArray(existingTable.interface_ids)
        ? existingTable.interface_ids.map(String)
        : []
    );

    const hasInterfaces = interfaces.length > 0;

    const checklistHtml = hasInterfaces
      ? `
        <div class="checklist-box" data-checklist>
          ${
            interfaces.length > 5
              ? `
                <div class="checklist-search">
                  <input
                    type="search"
                    data-checklist-search
                    placeholder="Фильтр туннелей по имени, интерфейсу, endpoint..."
                    autocomplete="off"
                  >
                </div>
              `
              : ''
          }
          <div class="checklist-items" data-checklist-items>
            ${interfaces
              .map((iface) => {
                const checked = initialSelected.has(String(iface.id));
                const endpoint = formatEndpoint(iface.config);
                const subParts = [iface.linux_iface || iface.id, endpoint].filter(Boolean);
                const searchKey = [iface.name, iface.linux_iface, iface.id, endpoint]
                  .filter(Boolean)
                  .join(' ')
                  .toLowerCase();
                return `
                  <label class="checklist-item" data-search-text="${escapeHtml(searchKey)}">
                    <div class="checklist-item-left">
                      <input
                        type="checkbox"
                        name="interface_ids"
                        value="${escapeHtml(iface.id)}"
                        ${checked ? 'checked' : ''}
                      >
                      <div class="truncate">
                        <div class="text-primary truncate" style="font-weight: 600;">${escapeHtml(iface.name || iface.id)}</div>
                        <div class="cell-sub mono truncate">${escapeHtml(subParts.join(' · '))}</div>
                      </div>
                    </div>
                    ${statusBadge(iface.status)}
                  </label>
                `;
              })
              .join('')}
          </div>
        </div>
      `
      : `
        <div class="alert-banner alert-banner-info">
          ${icon('info')}
          <div>
            <div>В системе ещё нет ни одного upstream-туннеля. Добавьте хотя бы один туннель, чтобы включить его в таблицу балансировки.</div>
            <div class="mt-2">
              <button type="button" class="btn btn-secondary btn-sm" data-go-tunnels>
                ${icon('tunnel')}
                <span>Перейти на вкладку «Туннели»</span>
              </button>
            </div>
          </div>
        </div>
      `;

    const bodyHtml = `
      <form id="table-form" novalidate>
        <div class="alert-banner alert-banner-danger mb-3 hidden" data-form-error role="alert">
          ${icon('alert')}
          <div data-form-error-text style="white-space: pre-line;"></div>
        </div>

        <div class="form-group">
          <label class="form-label" for="table-name">Название таблицы *</label>
          <input
            id="table-name"
            name="name"
            type="text"
            class="form-input"
            required
            placeholder="Например: Основной пул EU"
            value="${escapeHtml(isEdit ? existingTable.name || '' : '')}"
            autocomplete="off"
          >
        </div>

        <div class="form-group">
          <div class="form-label">
            <span>Состав туннелей *</span>
            ${
              hasInterfaces
                ? `<span class="mono text-secondary" data-selected-count>Выбрано: ${initialSelected.size} из ${interfaces.length}</span>`
                : ''
            }
          </div>
          ${checklistHtml}
          <p class="form-hint">
            При наличии двух и более ONLINE-туннелей новые соединения распределяются по кругу (Round-Robin). Недоступные туннели автоматически исключаются.
          </p>
        </div>

        <div class="alert-banner alert-banner-warning mt-3 hidden" data-ks-warning role="status">
          ${icon('killSwitch')}
          <div>Внимание: все выбранные туннели сейчас не в сети — для таблицы активируется Kill-Switch (DROP).</div>
        </div>
      </form>
    `;

    const footerHtml = `
      <button type="button" class="btn btn-secondary" data-modal-close>Отмена</button>
      <button
        type="submit"
        form="table-form"
        class="btn btn-primary"
        data-submit-btn
        ${hasInterfaces ? '' : 'disabled'}
      >
        ${icon('check')}
        <span>${isEdit ? 'Сохранить и применить' : 'Создать таблицу'}</span>
      </button>
    `;

    openModal({
      title: isEdit ? 'Редактирование таблицы балансировки' : 'Новая таблица балансировки',
      subtitle: isEdit
        ? `${existingTable.name} (${existingTable.id})`
        : 'Группа upstream-туннелей с балансировкой Round-Robin и Kill-Switch',
      bodyHtml,
      footerHtml,
      size: 'md',
      onMount({ el, close }) {
        const form = /** @type {HTMLFormElement | null} */ (el.querySelector('#table-form'));
        const nameInput = /** @type {HTMLInputElement | null} */ (el.querySelector('input[name="name"]'));
        const selectedCountEl = el.querySelector('[data-selected-count]');
        const ksWarningEl = el.querySelector('[data-ks-warning]');
        const checklistSearchInput = /** @type {HTMLInputElement | null} */ (
          el.querySelector('[data-checklist-search]')
        );
        const goTunnelsBtn = el.querySelector('[data-go-tunnels]');
        const errorBox = el.querySelector('[data-form-error]');
        const errorText = el.querySelector('[data-form-error-text]');
        const submitBtn = /** @type {HTMLButtonElement | null} */ (el.querySelector('[data-submit-btn]'));

        if (nameInput) {
          nameInput.focus();
        }

        const setFormError = (msg) => {
          if (!errorBox || !errorText) {
            return;
          }
          if (!msg) {
            errorBox.classList.add('hidden');
            errorText.textContent = '';
          } else {
            errorText.textContent = msg;
            errorBox.classList.remove('hidden');
            errorBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          }
        };

        const getSelectedIds = () => {
          if (!form) {
            return [];
          }
          return Array.from(form.querySelectorAll('input[name="interface_ids"]:checked'))
            .map((input) => /** @type {HTMLInputElement} */ (input).value)
            .filter(Boolean);
        };

        const syncSelectionState = () => {
          const selectedIds = getSelectedIds();
          if (selectedCountEl) {
            selectedCountEl.textContent = `Выбрано: ${selectedIds.length} из ${interfaces.length}`;
          }
          if (ksWarningEl) {
            const hasOnline = selectedIds.some((id) => {
              const iface = interfacesById.get(id);
              return iface && String(iface.status || '').toUpperCase() === 'ONLINE';
            });
            if (selectedIds.length > 0 && !hasOnline) {
              ksWarningEl.classList.remove('hidden');
            } else {
              ksWarningEl.classList.add('hidden');
            }
          }
        };

        syncSelectionState();

        if (form) {
          form.addEventListener('change', (event) => {
            if (
              event.target instanceof HTMLInputElement &&
              event.target.name === 'interface_ids'
            ) {
              setFormError('');
              syncSelectionState();
            }
          });
        }

        if (checklistSearchInput) {
          checklistSearchInput.addEventListener('input', () => {
            const q = checklistSearchInput.value.trim().toLowerCase();
            const rows = el.querySelectorAll('.checklist-item[data-search-text]');
            for (const row of rows) {
              const text = row.getAttribute('data-search-text') || '';
              row.classList.toggle('hidden', Boolean(q && !text.includes(q)));
            }
          });
        }

        if (goTunnelsBtn) {
          goTunnelsBtn.addEventListener('click', () => {
            close();
            navigateToTunnels();
          });
        }

        if (!form) {
          return;
        }

        let submitting = false;
        const originalBtnHtml = submitBtn ? submitBtn.innerHTML : '';

        form.addEventListener('submit', async (event) => {
          event.preventDefault();
          if (submitting) {
            return;
          }

          const name = nameInput ? nameInput.value.trim() : '';
          const interfaceIds = getSelectedIds();

          if (!name) {
            setFormError('Укажите название таблицы балансировки.');
            nameInput?.focus();
            return;
          }

          if (interfaceIds.length === 0) {
            setFormError('Выберите хотя бы один туннель для включения в таблицу.');
            return;
          }

          setFormError('');
          submitting = true;
          if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Сохранение...</span>';
          }

          try {
            const payload = { name, interface_ids: interfaceIds };
            if (isEdit) {
              await api.updateTable(existingTable.id, payload);
            } else {
              await api.createTable(payload);
            }

            close();
            showToast(
              isEdit
                ? 'Таблица балансировки сохранена и применена'
                : 'Таблица балансировки создана и применена',
              'success'
            );

            if (!unmounted) {
              await loadData({ silent: true });
              notifyGlobalStatus();
            }
          } catch (err) {
            setFormError(formatApiError(err));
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

  // Обработчики событий контейнера
  if (addBtn) {
    addBtn.addEventListener('click', () => openTableModal(null));
  }

  if (searchInput) {
    const onSearch = debounce(() => {
      searchQuery = searchInput.value;
      renderTable();
    }, 150);
    searchInput.addEventListener('input', onSearch);
  }

  if (filterChipsEl) {
    filterChipsEl.addEventListener('click', (event) => {
      const target = event.target instanceof Element ? event.target.closest('[data-filter]') : null;
      if (!target) {
        return;
      }
      const nextFilter = target.getAttribute('data-filter') || 'ALL';
      if (nextFilter !== stateFilter) {
        stateFilter = nextFilter;
        renderTable();
      }
    });
  }

  if (tableCardEl) {
    tableCardEl.addEventListener('click', (event) => {
      const target = event.target;
      if (!(target instanceof Element)) {
        return;
      }

      const editBtn = target.closest('[data-edit-id]');
      if (editBtn) {
        const id = editBtn.getAttribute('data-edit-id');
        const table = id ? tablesById.get(id) : null;
        if (table) {
          openTableModal(table);
        }
        return;
      }

      const deleteBtn = target.closest('[data-delete-id]');
      if (deleteBtn) {
        const id = deleteBtn.getAttribute('data-delete-id');
        const table = id ? tablesById.get(id) : null;
        if (table) {
          handleDelete(table);
        }
        return;
      }

      if (target.closest('[data-action="empty-add-table"]')) {
        openTableModal(null);
        return;
      }

      if (target.closest('[data-action="retry-load"]')) {
        loadData({ silent: false });
        return;
      }

      if (target.closest('[data-action="reset-filters"]')) {
        searchQuery = '';
        stateFilter = 'ALL';
        if (searchInput) {
          searchInput.value = '';
        }
        renderTable();
      }
    });
  }

  // Первичная загрузка
  renderTable();
  loadData({ silent: false });

  return {
    refresh: (opts) => loadData({ silent: opts?.silent ?? true }),
    unmount: () => {
      unmounted = true;
      if (unbindDblClick) {
        unbindDblClick();
        unbindDblClick = null;
      }
    },
  };
}
