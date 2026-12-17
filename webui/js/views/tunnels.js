/**
 * Вкладка «Туннели» — управление upstream-туннелями AmneziaWG (mynet0, mynet1, ...).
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
  formatBytes,
  formatHandshakeAge,
  formatMbps,
  formatPercent,
  formatRtt,
  openModal,
  renderEmptyState,
  renderLoadingState,
  showToast,
  statusBadge,
} from '../ui.js';

const FILTER_OPTIONS = [
  { key: 'ALL', label: 'Все' },
  { key: 'ONLINE', label: 'ONLINE' },
  { key: 'OFFLINE', label: 'OFFLINE' },
  { key: 'DISABLED', label: 'DISABLED' },
];

const RAW_CONFIG_PLACEHOLDER = `[Interface]
PrivateKey = <PRIVATE_KEY>
Address = 10.9.0.2/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 20
H1 = 100001
H2 = 100002
H3 = 100003
H4 = 100004

[Peer]
PublicKey = <SERVER_PUBLIC_KEY>
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25

или вставьте строку vpn://...`;

/**
 * Извлекает текстовые сообщения из списка предупреждений бэкенда.
 * @param {any} warnings
 * @returns {string[]}
 */
function extractWarningMessages(warnings) {
  if (!Array.isArray(warnings)) {
    return [];
  }
  return warnings
    .map((item) => {
      if (typeof item === 'string') {
        return item.trim();
      }
      if (item && typeof item === 'object' && typeof item.message === 'string') {
        return item.message.trim();
      }
      return '';
    })
    .filter(Boolean);
}

/**
 * Форматирует endpoint вида host:port.
 * @param {Record<string, any> | null | undefined} cfg
 * @returns {string}
 */
function formatEndpoint(cfg) {
  if (!cfg || !cfg.endpoint_host) {
    return '—';
  }
  const host = String(cfg.endpoint_host).trim();
  if (!host) {
    return '—';
  }
  const port = cfg.endpoint_port;
  return port !== null && port !== undefined && port !== '' ? `${host}:${port}` : host;
}

/**
 * Возвращает HTML бейджа протокола AWG1 / AWG2.
 * @param {string | undefined} protocol
 * @returns {string}
 */
function renderProtocolBadge(protocol) {
  const normalized = String(protocol || 'awg1').trim().toLowerCase();
  if (normalized === 'awg2') {
    return '<span class="badge badge-accent">AWG2</span>';
  }
  return '<span class="badge badge-neutral">AWG1</span>';
}

/**
 * Нормализует статус туннеля для фильтрации.
 * @param {Record<string, any>} item
 * @returns {'ONLINE' | 'OFFLINE' | 'DISABLED'}
 */
function resolveStatusKey(item) {
  const status = String(item?.status || '').trim().toUpperCase();
  if (status === 'ONLINE' || status === 'OFFLINE' || status === 'DISABLED') {
    return status;
  }
  return item?.enabled ? 'OFFLINE' : 'DISABLED';
}

/**
 * Монтирует вкладку «Туннели» в указанный контейнер.
 * @param {HTMLElement} container
 * @param {{ refreshGlobalStatus?: () => void, navigate?: (view: string) => void }} [ctx]
 * @returns {{ refresh: (opts?: { silent?: boolean }) => Promise<void>, unmount: () => void }}
 */
export function mountTunnels(container, ctx = {}) {
  let unmounted = false;
  let loading = true;
  let loadError = '';
  let items = [];
  let itemsById = new Map();
  let searchQuery = '';
  let statusFilter = 'ALL';
  let requestSeq = 0;
  const togglingIds = new Set();
  let unbindDblClick = null;

  const notifyGlobalStatus = () => {
    if (ctx && typeof ctx.refreshGlobalStatus === 'function') {
      ctx.refreshGlobalStatus();
    }
  };

  container.innerHTML = `
    <section class="page-header">
      <div class="page-header-info">
        <h2 class="page-title">Туннели</h2>
        <p class="page-subtitle">Upstream-туннели AmneziaWG (<span class="mono">mynet0</span>, <span class="mono">mynet1</span>, ...)</p>
      </div>
      <div class="page-actions">
        <button type="button" class="btn btn-primary" data-action="add-tunnel">
          ${icon('plus')}
          <span>Добавить туннель</span>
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
            placeholder="Поиск по имени, интерфейсу, endpoint, IP..."
            aria-label="Поиск туннелей"
            autocomplete="off"
          >
        </div>
        <div class="filter-chips" data-filter-chips role="group" aria-label="Фильтр по статусу"></div>
      </div>
      <div class="dblclick-hint">
        ${icon('edit', 'icon-sm')}
        <span>Двойной клик по строке — редактировать</span>
      </div>
    </div>

    <div class="table-card" data-table-card></div>
  `;

  const addBtn = container.querySelector('[data-action="add-tunnel"]');
  const searchInput = /** @type {HTMLInputElement | null} */ (container.querySelector('[data-search]'));
  const filterChipsEl = container.querySelector('[data-filter-chips]');
  const tableCardEl = container.querySelector('[data-table-card]');

  function getFilteredItems() {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      const st = resolveStatusKey(item);
      if (statusFilter !== 'ALL' && st !== statusFilter) {
        return false;
      }
      if (!q) {
        return true;
      }
      const cfg = item.config || {};
      const haystack = [
        item.name,
        item.id,
        item.linux_iface,
        item.protocol,
        cfg.endpoint_host,
        cfg.endpoint_port !== undefined && cfg.endpoint_port !== null ? String(cfg.endpoint_port) : '',
        cfg.address,
        item.ping_target,
      ]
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
    const counts = { ALL: items.length, ONLINE: 0, OFFLINE: 0, DISABLED: 0 };
    for (const item of items) {
      counts[resolveStatusKey(item)] += 1;
    }

    filterChipsEl.innerHTML = FILTER_OPTIONS.map((opt) => {
      const isActive = statusFilter === opt.key;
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

  function renderRow(item) {
    const cfg = item.config || {};
    const statusKey = resolveStatusKey(item);
    const warnings = extractWarningMessages(item.warnings);
    const hasWarnings = warnings.length > 0;
    const isToggling = togglingIds.has(item.id);
    const endpoint = formatEndpoint(cfg);
    const address = cfg.address || '—';
    const mtu = cfg.mtu !== null && cfg.mtu !== undefined && cfg.mtu !== '' ? `MTU ${cfg.mtu}` : 'MTU —';

    const pingTargetText = item.ping_target ? String(item.ping_target) : 'по умолч.';
    const pingTitle = item.ping_target
      ? `Цель ICMP-пинга: ${item.ping_target}`
      : 'Цель ICMP-пинга: по умолчанию (HEALTHCHECK_PING_TARGET)';

    const lossNum = Number(item.packet_loss_pct);
    const lossClass =
      item.packet_loss_pct !== null &&
      item.packet_loss_pct !== undefined &&
      Number.isFinite(lossNum) &&
      lossNum > 0
        ? lossNum >= 20
          ? 'text-danger'
          : 'text-warning'
        : 'text-secondary';

    const speedTitle = `Всего передано: ↓ ${formatBytes(item.rx_bytes)} / ↑ ${formatBytes(item.tx_bytes)}`;
    const handshakeText =
      statusKey === 'DISABLED' ? '—' : formatHandshakeAge(item.handshake_age_sec);

    const outages = Number(item.outages_24h) || 0;
    const outagesHtml =
      outages > 0
        ? `<span class="badge ${outages >= 3 ? 'badge-danger' : 'badge-warning'}">Падений 24ч: ${outages}</span>`
        : '<span class="text-muted">Падений 24ч: 0</span>';

    const warningIconHtml = hasWarnings
      ? `<span class="pill pill-warning" title="${escapeHtml(warnings.join('\n'))}" aria-label="Предупреждение">${icon('warning', 'icon-sm')}</span>`
      : '';

    const rowClasses = [];
    if (!item.enabled) {
      rowClasses.push('row-disabled');
    }
    if (hasWarnings) {
      rowClasses.push('row-warning');
    }

    return `
      <tr data-row-id="${escapeHtml(item.id)}"${rowClasses.length ? ` class="${rowClasses.join(' ')}"` : ''}>
        <td>
          <div class="cell-primary">
            <span class="truncate">${escapeHtml(item.name || item.id)}</span>
            ${renderProtocolBadge(item.protocol)}
            ${warningIconHtml}
          </div>
          <div class="cell-sub mono">${escapeHtml(item.linux_iface || item.id)}</div>
        </td>
        <td>${statusBadge(statusKey)}</td>
        <td>
          <span class="mono">${escapeHtml(endpoint)}</span>
        </td>
        <td>
          <div class="mono">${escapeHtml(address)}</div>
          <div class="cell-sub mono">${escapeHtml(mtu)}</div>
        </td>
        <td title="${escapeHtml(pingTitle)}">
          <div class="mono">
            <span>${escapeHtml(formatRtt(item.rtt_ms))}</span>
            <span class="text-muted"> / </span>
            <span class="${lossClass}">${escapeHtml(formatPercent(item.packet_loss_pct))}</span>
          </div>
          <div class="cell-sub mono">Цель: ${escapeHtml(pingTargetText)}</div>
        </td>
        <td title="${escapeHtml(speedTitle)}">
          <div class="mono">↓ ${escapeHtml(formatMbps(item.rx_mbps))}</div>
          <div class="cell-sub mono">↑ ${escapeHtml(formatMbps(item.tx_mbps))}</div>
        </td>
        <td>
          <div>${escapeHtml(handshakeText)}</div>
          <div class="cell-sub">${outagesHtml}</div>
        </td>
        <td class="text-center">
          <label class="toggle-switch" title="${item.enabled ? 'Выключить туннель (таблицы и маршруты пересчитаются)' : 'Включить туннель'}">
            <input
              type="checkbox"
              data-toggle-id="${escapeHtml(item.id)}"
              ${item.enabled ? 'checked' : ''}
              ${isToggling ? 'disabled' : ''}
              aria-label="Переключить туннель ${escapeHtml(item.name || item.id)}"
            >
            <span class="toggle-slider"></span>
          </label>
        </td>
        <td class="text-right">
          <div class="row-actions">
            <button
              type="button"
              class="btn btn-icon btn-sm btn-ghost"
              data-edit-id="${escapeHtml(item.id)}"
              title="Редактировать туннель"
              aria-label="Редактировать"
            >
              ${icon('edit')}
            </button>
            <button
              type="button"
              class="btn btn-icon btn-sm btn-ghost text-danger"
              data-delete-id="${escapeHtml(item.id)}"
              title="Удалить туннель"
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
      tableCardEl.innerHTML = renderLoadingState('Загрузка списка туннелей...');
      return;
    }

    if (loadError) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'alert',
        title: 'Не удалось загрузить туннели',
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

    if (items.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'tunnel',
        title: 'Upstream-туннели ещё не добавлены',
        description: 'Импортируйте файл .conf или строку vpn:// удалённого сервера AmneziaWG, чтобы создать первый туннель.',
        actionHtml: `
          <button type="button" class="btn btn-primary" data-action="empty-add-tunnel">
            ${icon('plus')}
            <span>Добавить туннель</span>
          </button>
        `,
      });
      return;
    }

    const filtered = getFilteredItems();
    if (filtered.length === 0) {
      tableCardEl.innerHTML = renderEmptyState({
        iconName: 'search',
        title: 'Ничего не найдено',
        description: 'По текущему запросу и фильтру статусов туннели не найдены.',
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
              <th>Название / Интерфейс</th>
              <th>Статус</th>
              <th>Endpoint</th>
              <th>Адрес / MTU</th>
              <th>Пинг / Потери</th>
              <th>Скорость</th>
              <th>Handshake / Падения 24ч</th>
              <th class="text-center">Вкл</th>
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
      const target = itemsById.get(rowId);
      if (target) {
        openTunnelModal(target);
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
      const res = await api.listInterfaces();
      if (unmounted || seq !== requestSeq) {
        return;
      }
      items = Array.isArray(res?.interfaces) ? res.interfaces : [];
      itemsById = new Map(items.map((item) => [String(item.id), item]));
      loading = false;
      loadError = '';
      renderTable();
    } catch (err) {
      if (unmounted || seq !== requestSeq) {
        return;
      }
      const message = formatApiError(err);
      if (!silent || items.length === 0) {
        loading = false;
        loadError = message;
        renderTable();
      }
    }
  }

  async function handleToggle(id, enabled, inputEl) {
    const item = itemsById.get(id);
    if (!item || togglingIds.has(id)) {
      return;
    }
    togglingIds.add(id);
    inputEl.disabled = true;

    try {
      await api.toggleInterface(id, enabled);
      togglingIds.delete(id);
      if (unmounted) {
        return;
      }
      const displayName = item.name || item.id;
      showToast(
        enabled
          ? `Туннель «${displayName}» включён и применён`
          : `Туннель «${displayName}» отключён (таблицы и маршруты пересчитаны)`,
        'success'
      );
      await loadData({ silent: true });
      if (!unmounted) {
        inputEl.disabled = false;
      }
      notifyGlobalStatus();
    } catch (err) {
      togglingIds.delete(id);
      if (!unmounted) {
        inputEl.checked = !enabled;
        inputEl.disabled = false;
        showToast(formatApiError(err), 'error', 6500);
      }
    }
  }

  async function handleDelete(item) {
    const confirmed = await confirmModal({
      title: 'Удалить туннель?',
      message: `Туннель «${item.name}» (${item.linux_iface || item.id}) будет удалён из конфигурации, а его интерфейс остановлен.`,
      details: 'Если туннель используется в таблицах балансировки, удаление будет заблокировано.',
      confirmText: 'Удалить',
      cancelText: 'Отмена',
      danger: true,
    });
    if (!confirmed || unmounted) {
      return;
    }

    try {
      await api.deleteInterface(item.id);
      if (unmounted) {
        return;
      }
      showToast(`Туннель «${item.name}» удалён`, 'success');
      await loadData({ silent: true });
      notifyGlobalStatus();
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 7000);
      }
    }
  }

  /**
   * Открывает центрированное модальное окно создания или редактирования туннеля.
   * @param {Record<string, any> | null} [existingItem=null]
   */
  function openTunnelModal(existingItem = null) {
    const isEdit = Boolean(existingItem);
    const cfg = existingItem?.config || {};
    const existingWarnings = isEdit ? extractWarningMessages(existingItem.warnings) : [];
    const currentEnabled = isEdit ? Boolean(existingItem.enabled) : true;
    const currentEndpoint = formatEndpoint(cfg);
    const currentAddress = cfg.address || '—';
    const currentMtu = cfg.mtu !== null && cfg.mtu !== undefined && cfg.mtu !== '' ? String(cfg.mtu) : '—';
    const hasPrivateKey = Boolean(cfg.has_private_key);
    const hasPresharedKey = Boolean(cfg.has_preshared_key);

    const summaryHtml = isEdit
      ? `
        <div class="kv-grid mb-4">
          <div class="kv-item">
            <div class="kv-key">Интерфейс / Протокол</div>
            <div class="kv-val flex items-center gap-2">
              <span class="mono">${escapeHtml(existingItem.linux_iface || existingItem.id)}</span>
              ${renderProtocolBadge(existingItem.protocol)}
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-key">Endpoint</div>
            <div class="kv-val mono">${escapeHtml(currentEndpoint)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">Внутренний адрес / MTU</div>
            <div class="kv-val mono">${escapeHtml(currentAddress)} · MTU ${escapeHtml(currentMtu)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">Ключи WireGuard</div>
            <div class="kv-val">
              ${
                hasPrivateKey
                  ? `<span class="text-success">Приватный ключ сохранён ✓</span>${hasPresharedKey ? ' <span class="text-muted mono">(+ PSK)</span>' : ''}`
                  : '<span class="text-warning">Приватный ключ не задан</span>'
              }
            </div>
          </div>
        </div>
        ${
          existingWarnings.length > 0
            ? `
              <div class="alert-banner alert-banner-warning mb-4">
                ${icon('warning')}
                <div>${escapeHtml(existingWarnings.join(' '))}</div>
              </div>
            `
            : ''
        }
      `
      : '';

    const bodyHtml = `
      ${summaryHtml}
      <form id="tunnel-form" novalidate>
        <div class="alert-banner alert-banner-danger mb-3 hidden" data-form-error role="alert">
          ${icon('alert')}
          <div data-form-error-text style="white-space: pre-line;"></div>
        </div>

        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="tunnel-name">Название туннеля *</label>
            <input
              id="tunnel-name"
              name="name"
              type="text"
              class="form-input"
              required
              placeholder="Например: Сервер EU-1"
              value="${escapeHtml(isEdit ? existingItem.name || '' : '')}"
              autocomplete="off"
            >
          </div>

          <div class="form-group">
            <label class="form-label" for="tunnel-ping-target">Цель ICMP-пинга (IPv4)</label>
            <input
              id="tunnel-ping-target"
              name="ping_target"
              type="text"
              class="form-input mono"
              placeholder="По умолчанию из HEALTHCHECK_PING_TARGET (1.1.1.1)"
              value="${escapeHtml(isEdit && existingItem.ping_target ? existingItem.ping_target : '')}"
              autocomplete="off"
            >
          </div>
        </div>

        <div class="form-group mt-2">
          <label class="form-label">Статус при сохранении</label>
          <div class="flex items-center gap-3">
            <label class="toggle-switch">
              <input
                type="checkbox"
                name="enabled"
                ${currentEnabled ? 'checked' : ''}
              >
              <span class="toggle-slider"></span>
            </label>
            <span class="text-secondary" data-enabled-label>
              ${
                currentEnabled
                  ? 'Включён — интерфейс будет поднят и активен в таблицах'
                  : 'Отключён — интерфейс остановлен, связи в таблицах сохраняются (при 0 включённых туннелях таблица встанет на паузу)'
              }
            </span>
          </div>
        </div>

        <div class="form-section">
          <div class="form-group">
            <label class="form-label" for="tunnel-raw-config">
              <span>Конфигурация AmneziaWG (.conf или vpn://...) ${isEdit ? '(опционально)' : '*'}</span>
            </label>

            <div class="file-drop-row mb-2" data-file-drop>
              <div class="flex items-center gap-2 text-secondary" data-file-status>
                ${icon('upload', 'icon-sm')}
                <span>Выберите файл <span class="mono">.conf</span> / <span class="mono">.vpn</span> или перетащите его сюда</span>
              </div>
              <input
                type="file"
                accept=".conf,.txt,.vpn"
                class="hidden"
                data-file-input
              >
              <button type="button" class="btn btn-secondary btn-sm" data-file-trigger>
                ${icon('upload')}
                <span>Загрузить файл .conf / .vpn</span>
              </button>
            </div>

            <textarea
              id="tunnel-raw-config"
              name="raw_config"
              class="form-textarea mono"
              rows="9"
              placeholder="${escapeHtml(RAW_CONFIG_PLACEHOLDER)}"
              ${isEdit ? '' : 'required'}
              spellcheck="false"
            ></textarea>

            <p class="form-hint">
              ${
                isEdit
                  ? 'Оставьте пустым, чтобы сохранить текущие ключи и параметры конфигурации, либо вставьте новый .conf / vpn:// для замены.'
                  : 'Поддерживаются конфигурации AmneziaWG v1 и v2 (.conf и ссылки vpn://...). IPv6-адреса игнорируются, PersistentKeepalive=25 устанавливается автоматически.'
              }
            </p>
          </div>
        </div>
      </form>
    `;

    const footerHtml = `
      <button type="button" class="btn btn-secondary" data-modal-close>Отмена</button>
      <button type="submit" form="tunnel-form" class="btn btn-primary" data-submit-btn>
        ${icon('check')}
        <span>${isEdit ? 'Сохранить и применить' : 'Добавить и применить'}</span>
      </button>
    `;

    openModal({
      title: isEdit ? 'Редактирование туннеля' : 'Добавление туннеля',
      subtitle: isEdit
        ? `${existingItem.name} (${existingItem.linux_iface || existingItem.id})`
        : 'Импорт клиентского конфига удалённого сервера AmneziaWG',
      bodyHtml,
      footerHtml,
      size: 'lg',
      onMount({ el, close }) {
        const form = /** @type {HTMLFormElement | null} */ (el.querySelector('#tunnel-form'));
        const nameInput = /** @type {HTMLInputElement | null} */ (el.querySelector('input[name="name"]'));
        const pingInput = /** @type {HTMLInputElement | null} */ (el.querySelector('input[name="ping_target"]'));
        const enabledInput = /** @type {HTMLInputElement | null} */ (el.querySelector('input[name="enabled"]'));
        const enabledLabel = el.querySelector('[data-enabled-label]');
        const rawConfigInput = /** @type {HTMLTextAreaElement | null} */ (el.querySelector('textarea[name="raw_config"]'));
        const fileInput = /** @type {HTMLInputElement | null} */ (el.querySelector('[data-file-input]'));
        const fileTrigger = el.querySelector('[data-file-trigger]');
        const fileDrop = el.querySelector('[data-file-drop]');
        const fileStatus = el.querySelector('[data-file-status]');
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

        const readConfigFile = (file) => {
          if (!file || !rawConfigInput) {
            return;
          }
          const reader = new FileReader();
          reader.onload = () => {
            const content = typeof reader.result === 'string' ? reader.result : '';
            rawConfigInput.value = content.trim();
            setFormError('');
            if (fileStatus) {
              fileStatus.innerHTML = `${icon('check', 'icon-sm')}<span>Загружен файл: <strong class="mono text-primary">${escapeHtml(file.name)}</strong></span>`;
            }
            if (!isEdit && nameInput && !nameInput.value.trim()) {
              const baseName = file.name.replace(/\.(conf|txt|vpn)$/i, '').trim();
              if (baseName) {
                nameInput.value = baseName;
              }
            }
          };
          reader.onerror = () => {
            setFormError('Не удалось прочитать выбранный файл конфигурации.');
          };
          reader.readAsText(file, 'utf-8');
        };

        if (enabledInput && enabledLabel) {
          enabledInput.addEventListener('change', () => {
            enabledLabel.textContent = enabledInput.checked
              ? 'Включён — интерфейс будет поднят и активен в таблицах'
              : 'Отключён — интерфейс остановлен, связи в таблицах сохраняются (при 0 включённых туннелях таблица встанет на паузу)';
          });
        }

        if (fileTrigger && fileInput) {
          fileTrigger.addEventListener('click', () => {
            fileInput.click();
          });
          fileInput.addEventListener('change', () => {
            const file = fileInput.files && fileInput.files[0];
            if (file) {
              readConfigFile(file);
            }
            fileInput.value = '';
          });
        }

        if (fileDrop) {
          fileDrop.addEventListener('dragover', (event) => {
            event.preventDefault();
            fileDrop.classList.add('is-dragover');
          });
          fileDrop.addEventListener('dragleave', () => {
            fileDrop.classList.remove('is-dragover');
          });
          fileDrop.addEventListener('drop', (event) => {
            event.preventDefault();
            fileDrop.classList.remove('is-dragover');
            const dt = /** @type {DragEvent} */ (event).dataTransfer;
            const file = dt && dt.files && dt.files[0];
            if (file) {
              readConfigFile(file);
            }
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
          const pingTarget = pingInput ? pingInput.value.trim() : '';
          const enabled = enabledInput ? Boolean(enabledInput.checked) : true;
          const rawConfig = rawConfigInput ? rawConfigInput.value.trim() : '';

          if (!name) {
            setFormError('Укажите название туннеля.');
            nameInput?.focus();
            return;
          }

          if (!isEdit && !rawConfig) {
            setFormError('Вставьте конфигурацию AmneziaWG (.conf или vpn://...) или загрузите файл с диска.');
            rawConfigInput?.focus();
            return;
          }

          setFormError('');
          submitting = true;
          if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Сохранение...</span>';
          }

          try {
            let res;
            if (isEdit) {
              /** @type {Record<string, any>} */
              const payload = {
                name,
                ping_target: pingTarget || null,
                enabled,
              };
              if (rawConfig) {
                payload.raw_config = rawConfig;
              }
              res = await api.updateInterface(existingItem.id, payload);
            } else {
              res = await api.createInterface({
                name,
                ping_target: pingTarget || null,
                enabled,
                raw_config: rawConfig,
              });
            }

            close();
            showToast('Туннель сохранён и применён', 'success');

            const warnings = extractWarningMessages(res?.warnings);
            if (warnings.length > 0) {
              showToast(warnings.join(' '), 'warning', 7500);
            }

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
    addBtn.addEventListener('click', () => openTunnelModal(null));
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
      if (nextFilter !== statusFilter) {
        statusFilter = nextFilter;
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
        const item = id ? itemsById.get(id) : null;
        if (item) {
          openTunnelModal(item);
        }
        return;
      }

      const deleteBtn = target.closest('[data-delete-id]');
      if (deleteBtn) {
        const id = deleteBtn.getAttribute('data-delete-id');
        const item = id ? itemsById.get(id) : null;
        if (item) {
          handleDelete(item);
        }
        return;
      }

      if (target.closest('[data-action="empty-add-tunnel"]')) {
        openTunnelModal(null);
        return;
      }

      if (target.closest('[data-action="retry-load"]')) {
        loadData({ silent: false });
        return;
      }

      if (target.closest('[data-action="reset-filters"]')) {
        searchQuery = '';
        statusFilter = 'ALL';
        if (searchInput) {
          searchInput.value = '';
        }
        renderTable();
      }
    });

    tableCardEl.addEventListener('change', (event) => {
      const target = event.target;
      if (!(target instanceof HTMLInputElement)) {
        return;
      }
      const id = target.getAttribute('data-toggle-id');
      if (id) {
        handleToggle(id, target.checked, target);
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
