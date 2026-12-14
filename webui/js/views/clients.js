/**
 * Вкладка «Клиенты» — список устройств AmneziaWG из clientsTable,
 * синхронизация с Amnezia и read-only модальное окно деталей клиента.
 */

import { api } from '../api.js';
import {
  bindTableRowDoubleClick,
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

const FILTER_OPTIONS = [
  { id: 'all', label: 'Все' },
  { id: 'online', label: 'Онлайн' },
  { id: 'offline', label: 'Офлайн' },
  { id: 'removed', label: 'Удалён в Amnezia' },
];

/**
 * Проверяет, соответствует ли клиент текущему фильтру и поисковому запросу.
 * @param {Record<string, any>} client
 * @param {string} filterId
 * @param {string} queryLower
 * @returns {boolean}
 */
function matchesClientFilters(client, filterId, queryLower) {
  const isOnline = Boolean(client.online);
  const isRemoved = client.present_in_amnezia === false;

  if (filterId === 'online' && !isOnline) {
    return false;
  }
  if (filterId === 'offline' && isOnline) {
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

  let activeFilter = 'all';
  let searchQuery = '';
  let unbindDblClick = null;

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
  const searchInput = /** @type {HTMLInputElement} */ (container.querySelector('#clients-search'));
  const chipsContainer = /** @type {HTMLElement} */ (container.querySelector('#clients-filter-chips'));
  const tableCard = /** @type {HTMLElement} */ (container.querySelector('#clients-table-card'));

  function findClientById(clientId) {
    return clients.find((item) => String(item.id) === String(clientId)) || null;
  }

  function updateChipCounts() {
    let onlineCount = 0;
    let offlineCount = 0;
    let removedCount = 0;

    for (const client of clients) {
      if (client.online) {
        onlineCount += 1;
      } else {
        offlineCount += 1;
      }
      if (client.present_in_amnezia === false) {
        removedCount += 1;
      }
    }

    const counts = {
      all: clients.length,
      online: onlineCount,
      offline: offlineCount,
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
    const isOnline = Boolean(client.online);
    const isPresent = client.present_in_amnezia !== false;
    const applicableRoutes = getClientApplicableRoutes(client, routes);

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

    const bodyHtml = `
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
          <div class="kv-key">Текущий Endpoint</div>
          <div class="kv-val mono">${escapeHtml(client.endpoint || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Последний Handshake</div>
          <div class="kv-val">${escapeHtml(formatHandshakeAge(client.handshake_age_sec))}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Текущая скорость (RX / TX)</div>
          <div class="kv-val mono">↓ ${escapeHtml(formatMbps(client.rx_mbps))} / ↑ ${escapeHtml(formatMbps(client.tx_mbps))}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Накопленный трафик</div>
          <div class="kv-val mono">${escapeHtml(formatBytes(client.total_bytes))}</div>
          <div class="cell-sub mono">↓ ${escapeHtml(formatBytes(client.total_rx_bytes))} / ↑ ${escapeHtml(formatBytes(client.total_tx_bytes))}</div>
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
      size: 'md',
      bodyHtml,
      footerHtml: '<button type="button" class="btn btn-secondary" data-modal-close>Закрыть</button>',
      onMount: ({ el, close }) => {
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
            close();
            if (typeof ctx.navigate === 'function') {
              ctx.navigate('routes');
            } else {
              window.location.hash = '#routes';
            }
          });
        }
      },
    });
  }

  function renderTable() {
    if (unbindDblClick) {
      unbindDblClick();
      unbindDblClick = null;
    }

    updateChipCounts();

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
              <th>Скорость</th>
              <th>Суммарный трафик</th>
              <th class="text-right">Действия</th>
            </tr>
          </thead>
          <tbody id="clients-tbody">
            ${filtered
              .map((client) => {
                const isOnline = Boolean(client.online);
                const isRemoved = client.present_in_amnezia === false;
                const rowClass = isRemoved ? ' class="row-warning"' : '';
                const badgesHtml = `
                  <div class="flex flex-wrap items-center gap-1">
                    ${isOnline ? statusBadge('ONLINE') : statusBadge('OFFLINE')}
                    ${isRemoved ? statusBadge('REMOVED') : ''}
                  </div>
                `;
                return `
                  <tr data-row-id="${escapeHtml(client.id)}"${rowClass}>
                    <td>
                      <div class="cell-primary">${escapeHtml(client.name || 'Без имени')}</div>
                      <div class="cell-sub mono">${escapeHtml(client.id)}</div>
                    </td>
                    <td class="mono">${escapeHtml(client.ip || '—')}</td>
                    <td>${badgesHtml}</td>
                    <td>${escapeHtml(formatHandshakeAge(client.handshake_age_sec))}</td>
                    <td class="mono" style="white-space: nowrap;">
                      ↓ ${escapeHtml(formatMbps(client.rx_mbps))} <span class="text-muted">/</span> ↑ ${escapeHtml(formatMbps(client.tx_mbps))}
                    </td>
                    <td>
                      <div class="cell-primary mono">${escapeHtml(formatBytes(client.total_bytes))}</div>
                      <div class="cell-sub mono">↓ ${escapeHtml(formatBytes(client.total_rx_bytes))} / ↑ ${escapeHtml(formatBytes(client.total_tx_bytes))}</div>
                    </td>
                    <td class="text-right">
                      <div class="row-actions">
                        <button
                          type="button"
                          class="btn btn-icon btn-sm btn-ghost"
                          data-action="details"
                          data-client-id="${escapeHtml(client.id)}"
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
        api.listClients(),
        api.listRoutes().catch(() => ({ routes: [] })),
      ]);

      if (unmounted || seq !== requestSeq) {
        return;
      }

      clients = Array.isArray(clientsRes?.clients) ? clientsRes.clients : [];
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
      loadError = message;
      if (silent && clients.length > 0) {
        showToast(message, 'error');
      } else {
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

  const onTableCardClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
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

  syncBtn.addEventListener('click', handleSync);
  searchInput.addEventListener('input', onSearchInput);
  chipsContainer.addEventListener('click', onChipsClick);
  tableCard.addEventListener('click', onTableCardClick);

  loadData({ silent: false });

  return {
    refresh: () => loadData({ silent: true }),
    unmount: () => {
      unmounted = true;
      if (unbindDblClick) {
        unbindDblClick();
        unbindDblClick = null;
      }
      syncBtn.removeEventListener('click', handleSync);
      searchInput.removeEventListener('input', onSearchInput);
      chipsContainer.removeEventListener('click', onChipsClick);
      tableCard.removeEventListener('click', onTableCardClick);
    },
  };
}
