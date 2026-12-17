/**
 * Переиспользуемые UI-компоненты, модальные окна, тосты и форматтеры MyNet.
 */

import { icon } from './icons.js';

const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/**
 * Безопасное экранирование HTML-спецсимволов.
 * @param {any} value
 * @returns {string}
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) {
    return '';
  }
  return String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

/* ============================================================================
 * Тосты (уведомления в правом нижнем углу)
 * ============================================================================ */

const TOAST_ICON_MAP = {
  success: 'check',
  error: 'alert',
  warning: 'warning',
  info: 'info',
};

/**
 * Показывает всплывающее уведомление в #toast-root.
 * @param {string} message
 * @param {'info'|'success'|'warning'|'error'} [type='info']
 * @param {number} [durationMs=4500]
 */
export function showToast(message, type = 'info', durationMs = 4500) {
  const root = document.getElementById('toast-root');
  if (!root) {
    return;
  }

  const safeType = TOAST_ICON_MAP[type] ? type : 'info';
  const toastEl = document.createElement('div');
  toastEl.className = `toast toast-${safeType}`;
  toastEl.setAttribute('role', safeType === 'error' ? 'alert' : 'status');
  toastEl.innerHTML = `
    <span class="toast-icon">${icon(TOAST_ICON_MAP[safeType])}</span>
    <span class="toast-message">${escapeHtml(message)}</span>
    <button type="button" class="toast-close" aria-label="Закрыть уведомление">${icon('close')}</button>
  `;

  let timerId = null;
  let removed = false;

  const dismiss = () => {
    if (removed) {
      return;
    }
    removed = true;
    if (timerId !== null) {
      window.clearTimeout(timerId);
      timerId = null;
    }
    toastEl.classList.add('toast-leaving');
    window.setTimeout(() => {
      toastEl.remove();
    }, 180);
  };

  const closeBtn = toastEl.querySelector('.toast-close');
  if (closeBtn) {
    closeBtn.addEventListener('click', dismiss);
  }

  // Ограничиваем максимальное число одновременных тостов
  while (root.children.length >= 5) {
    root.firstElementChild?.remove();
  }

  root.appendChild(toastEl);

  if (durationMs > 0) {
    timerId = window.setTimeout(dismiss, durationMs);
  }
}

/* ============================================================================
 * Модальные окна и диалог подтверждения
 * ============================================================================ */

let activeModal = null;
let activeConfirm = null;

function syncModalBodyClass() {
  if (activeModal || activeConfirm) {
    document.body.classList.add('modal-open');
  } else {
    document.body.classList.remove('modal-open');
  }
}

/**
 * Закрывает текущее открытое модальное окно и снимает обработчик Escape.
 */
export function closeModal() {
  if (!activeModal) {
    return;
  }
  const current = activeModal;
  activeModal = null;
  document.removeEventListener('keydown', current.onKeyDown);
  current.backdrop.remove();
  syncModalBodyClass();
}

/**
 * Открывает центрированное модальное окно в #modal-root.
 * @param {{
 *   title: string,
 *   subtitle?: string,
 *   bodyHtml: string,
 *   footerHtml?: string,
 *   size?: 'sm'|'md'|'lg',
 *   onMount?: (ctx: { el: HTMLElement, close: () => void }) => void
 * }} options
 * @returns {{ el: HTMLElement, close: () => void }}
 */
export function openModal({
  title,
  subtitle = '',
  bodyHtml,
  footerHtml = '',
  size = 'md',
  onMount,
}) {
  closeModal();

  const root = document.getElementById('modal-root');
  if (!root) {
    throw new Error('Контейнер #modal-root не найден в DOM.');
  }

  const validSize = size === 'sm' || size === 'lg' ? size : 'md';
  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.innerHTML = `
    <div class="modal-dialog modal-${validSize}" role="dialog" aria-modal="true">
      <div class="modal-header">
        <div class="modal-title-group">
          <h2 class="modal-title">${escapeHtml(title)}</h2>
          ${subtitle ? `<p class="modal-subtitle">${escapeHtml(subtitle)}</p>` : ''}
        </div>
        <button type="button" class="btn btn-icon btn-ghost modal-close" data-modal-close aria-label="Закрыть окно">
          ${icon('close')}
        </button>
      </div>
      <div class="modal-body">${bodyHtml ?? ''}</div>
      ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ''}
    </div>
  `;

  const dialogEl = /** @type {HTMLElement} */ (backdrop.querySelector('.modal-dialog'));
  let mouseDownOnBackdrop = false;

  const close = () => {
    if (activeModal && activeModal.backdrop === backdrop) {
      closeModal();
    } else {
      backdrop.remove();
      syncModalBodyClass();
    }
  };

  const onKeyDown = (event) => {
    if (event.key === 'Escape' && !activeConfirm) {
      event.preventDefault();
      close();
    }
  };

  backdrop.addEventListener('mousedown', (event) => {
    mouseDownOnBackdrop = event.target === backdrop;
  });

  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop && mouseDownOnBackdrop) {
      close();
      return;
    }
    if (event.target instanceof Element && event.target.closest('[data-modal-close]')) {
      close();
    }
  });

  root.appendChild(backdrop);
  activeModal = { backdrop, onKeyDown };
  document.addEventListener('keydown', onKeyDown);
  syncModalBodyClass();

  const ctx = { el: dialogEl, close };
  if (typeof onMount === 'function') {
    onMount(ctx);
  }
  return ctx;
}

/**
 * Показывает диалог подтверждения и возвращает Promise<boolean>.
 * Может вызываться поверх уже открытого модального окна без его закрытия.
 * @param {{
 *   title: string,
 *   message: string,
 *   details?: string,
 *   confirmText?: string,
 *   cancelText?: string,
 *   danger?: boolean
 * }} options
 * @returns {Promise<boolean>}
 */
export function confirmModal({
  title,
  message,
  details = '',
  confirmText = 'Удалить',
  cancelText = 'Отмена',
  danger = true,
}) {
  return new Promise((resolve) => {
    const root = document.getElementById('modal-root');
    if (!root) {
      resolve(false);
      return;
    }

    if (activeConfirm) {
      activeConfirm.finish(false);
    }

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop modal-backdrop-confirm';
    const confirmBtnClass = danger ? 'btn btn-danger' : 'btn btn-primary';

    backdrop.innerHTML = `
      <div class="modal-dialog modal-sm" role="alertdialog" aria-modal="true">
        <div class="modal-header">
          <div class="modal-title-group">
            <h2 class="modal-title">${escapeHtml(title)}</h2>
          </div>
          <button type="button" class="btn btn-icon btn-ghost modal-close" data-confirm-cancel aria-label="Закрыть">
            ${icon('close')}
          </button>
        </div>
        <div class="modal-body">
          <p class="confirm-message">${escapeHtml(message)}</p>
          ${details ? `<div class="alert-banner ${danger ? 'alert-banner-danger' : 'alert-banner-info'} mt-3">${escapeHtml(details)}</div>` : ''}
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" data-confirm-cancel>${escapeHtml(cancelText)}</button>
          <button type="button" class="${confirmBtnClass}" data-confirm-ok>${escapeHtml(confirmText)}</button>
        </div>
      </div>
    `;

    let settled = false;
    let mouseDownOnBackdrop = false;

    const finish = (result) => {
      if (settled) {
        return;
      }
      settled = true;
      document.removeEventListener('keydown', onKeyDown, true);
      backdrop.remove();
      if (activeConfirm && activeConfirm.backdrop === backdrop) {
        activeConfirm = null;
      }
      syncModalBodyClass();
      resolve(result);
    };

    const onKeyDown = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        finish(false);
      }
    };

    backdrop.addEventListener('mousedown', (event) => {
      mouseDownOnBackdrop = event.target === backdrop;
    });

    backdrop.addEventListener('click', (event) => {
      if (event.target === backdrop && mouseDownOnBackdrop) {
        finish(false);
        return;
      }
      if (!(event.target instanceof Element)) {
        return;
      }
      if (event.target.closest('[data-confirm-ok]')) {
        finish(true);
      } else if (event.target.closest('[data-confirm-cancel]')) {
        finish(false);
      }
    });

    root.appendChild(backdrop);
    activeConfirm = { backdrop, finish };
    document.addEventListener('keydown', onKeyDown, true);
    syncModalBodyClass();

    const okBtn = /** @type {HTMLButtonElement | null} */ (backdrop.querySelector('[data-confirm-ok]'));
    if (okBtn) {
      okBtn.focus();
    }
  });
}

/* ============================================================================
 * Форматтеры чисел, трафика, времени и метрик
 * ============================================================================ */

const BYTE_UNITS = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];

/**
 * Форматирует объём байт в Б / КБ / МБ / ГБ / ТБ.
 * @param {number | string | null | undefined} bytes
 * @returns {string}
 */
export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || bytes === '') {
    return '0 Б';
  }
  const num = Number(bytes);
  if (!Number.isFinite(num) || num === 0) {
    return '0 Б';
  }
  const sign = num < 0 ? '-' : '';
  let value = Math.abs(num);
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  if (unitIdx === 0) {
    return `${sign}${Math.round(value)} ${BYTE_UNITS[0]}`;
  }
  const digits = value < 10 ? 2 : value < 100 ? 1 : 0;
  return `${sign}${value.toFixed(digits)} ${BYTE_UNITS[unitIdx]}`;
}

/**
 * Форматирует скорость в Мбит/с.
 * @param {number | string | null | undefined} mbps
 * @returns {string}
 */
export function formatMbps(mbps) {
  const num = Number(mbps);
  if (mbps === null || mbps === undefined || mbps === '' || !Number.isFinite(num)) {
    return '0.00 Мбит/с';
  }
  const abs = Math.abs(num);
  const digits = abs < 10 ? 2 : 1;
  return `${num.toFixed(digits)} Мбит/с`;
}

/**
 * Форматирует длительность в секундах в человекочитаемый вид.
 * @param {number | string | null | undefined} seconds
 * @returns {string}
 */
export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || seconds === '') {
    return '—';
  }
  const num = Number(seconds);
  if (!Number.isFinite(num) || num < 0) {
    return '—';
  }
  const total = Math.floor(num);
  if (total < 60) {
    return `${total} с`;
  }
  if (total < 3600) {
    const mins = Math.floor(total / 60);
    const secs = total % 60;
    return secs > 0 ? `${mins} мин ${secs} с` : `${mins} мин`;
  }
  if (total < 86400) {
    const hours = Math.floor(total / 3600);
    const mins = Math.floor((total % 3600) / 60);
    return mins > 0 ? `${hours} ч ${mins} мин` : `${hours} ч`;
  }
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  return hours > 0 ? `${days} д ${hours} ч` : `${days} д`;
}

/**
 * Форматирует свежесть последнего handshake WireGuard/AmneziaWG.
 * @param {number | null | undefined} ageSec
 * @returns {string}
 */
export function formatHandshakeAge(ageSec) {
  if (ageSec === null || ageSec === undefined || ageSec === '') {
    return 'Нет рукопожатия';
  }
  const num = Number(ageSec);
  if (!Number.isFinite(num) || num < 0) {
    return 'Нет рукопожатия';
  }
  return `${formatDuration(num)} назад`;
}

/**
 * Преобразует ISO-строку или Unix timestamp (секунды/мс) в объект Date.
 * @param {string | number | Date | null | undefined} isoOrUnix
 * @returns {Date | null}
 */
function parseDateValue(isoOrUnix) {
  if (isoOrUnix === null || isoOrUnix === undefined || isoOrUnix === '') {
    return null;
  }
  if (isoOrUnix instanceof Date) {
    return Number.isNaN(isoOrUnix.getTime()) ? null : isoOrUnix;
  }
  if (typeof isoOrUnix === 'number') {
    if (!Number.isFinite(isoOrUnix) || isoOrUnix <= 0) {
      return null;
    }
    const ms = isoOrUnix < 1e12 ? isoOrUnix * 1000 : isoOrUnix;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  if (typeof isoOrUnix === 'string') {
    const trimmed = isoOrUnix.trim();
    if (!trimmed) {
      return null;
    }
    if (/^\d+(\.\d+)?$/.test(trimmed)) {
      const numeric = Number(trimmed);
      if (!Number.isFinite(numeric) || numeric <= 0) {
        return null;
      }
      const ms = numeric < 1e12 ? numeric * 1000 : numeric;
      const d = new Date(ms);
      return Number.isNaN(d.getTime()) ? null : d;
    }
    const d = new Date(trimmed);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

/**
 * Форматирует дату и время в ДД.ММ.ГГГГ, ЧЧ:ММ:СС.
 * @param {string | number | Date | null | undefined} isoOrUnix
 * @returns {string}
 */
export function formatDateTime(isoOrUnix) {
  const d = parseDateValue(isoOrUnix);
  if (!d) {
    return '—';
  }
  const datePart = `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()}`;
  const timePart = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  return `${datePart}, ${timePart}`;
}

/**
 * Форматирует относительное время ('только что', 'N мин назад', 'N ч назад' или дату).
 * @param {string | number | Date | null | undefined} isoOrUnix
 * @returns {string}
 */
export function formatRelativeTime(isoOrUnix) {
  const d = parseDateValue(isoOrUnix);
  if (!d) {
    return '—';
  }
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diffSec < 0) {
    return formatDateTime(d);
  }
  if (diffSec < 60) {
    return 'только что';
  }
  if (diffSec < 3600) {
    return `${Math.floor(diffSec / 60)} мин назад`;
  }
  if (diffSec < 86400) {
    return `${Math.floor(diffSec / 3600)} ч назад`;
  }
  return formatDateTime(d);
}

/**
 * Форматирует задержку RTT в миллисекундах.
 * @param {number | string | null | undefined} rttMs
 * @returns {string}
 */
export function formatRtt(rttMs) {
  if (rttMs === null || rttMs === undefined || rttMs === '') {
    return '—';
  }
  const num = Number(rttMs);
  if (!Number.isFinite(num)) {
    return '—';
  }
  return `${num.toFixed(1)} мс`;
}

/**
 * Форматирует проценты с одним знаком после запятой.
 * @param {number | string | null | undefined} pct
 * @returns {string}
 */
export function formatPercent(pct) {
  if (pct === null || pct === undefined || pct === '') {
    return '—';
  }
  const num = Number(pct);
  if (!Number.isFinite(num)) {
    return '—';
  }
  return `${num.toFixed(1)}%`;
}

/* ============================================================================
 * Бейджи статусов, ошибки API, буфер обмена и вспомогательные утилиты
 * ============================================================================ */

const STATUS_BADGE_CONFIG = {
  ONLINE: { cls: 'badge-online', label: 'ONLINE', dot: true },
  OFFLINE: { cls: 'badge-offline', label: 'OFFLINE', dot: true },
  DISABLED: { cls: 'badge-disabled', label: 'Отключён', dot: true },
  PAUSED: { cls: 'badge-paused', label: 'Пауза (каскад)', dot: true },
  ADMIN: { cls: 'badge-admin', label: 'Админ', dot: false },
  VPN_ONLY: { cls: 'badge-vpn-only', label: 'Только VPN (откл.)', dot: true },
  ACTIVE: { cls: 'badge-online', label: 'Активен', dot: true },
  KILL_SWITCH: { cls: 'badge-danger', label: 'Kill-Switch', dot: true },
  REMOVED: { cls: 'badge-warning', label: 'Удалён в Amnezia', dot: true },
  ERROR: { cls: 'badge-danger', label: 'Ошибка', dot: true },
  OK: { cls: 'badge-online', label: 'OK', dot: true },
  DIRECT: { cls: 'badge-neutral', label: 'Напрямую (direct)', dot: false },
  DROP: { cls: 'badge-danger', label: 'Блокировать (drop)', dot: false },
  TABLE: { cls: 'badge-accent', label: 'Таблица', dot: false },
};

const DISABLED_REASON_LABELS = {
  manual: 'Отключено вручную',
  no_enabled_domain_groups: 'Все доменные группы отключены',
  no_enabled_ipsets: 'Все IP-списки отключены',
  no_enabled_interfaces: 'Все туннели таблицы отключены',
  table_disabled: 'Таблица балансировки отключена',
};

/**
 * Преобразует массив кодов причин отключения/паузы в человекочитаемую строку.
 * @param {string[] | null | undefined} reasons
 * @returns {string}
 */
export function formatDisabledReasons(reasons) {
  if (!Array.isArray(reasons) || reasons.length === 0) {
    return '';
  }
  return reasons
    .map((code) => {
      const key = String(code ?? '').trim();
      if (!key) {
        return '';
      }
      return DISABLED_REASON_LABELS[key] || key;
    })
    .filter(Boolean)
    .join('; ');
}

/**
 * Рендерит бейдж каскадной авто-паузы с подсказкой причин.
 * @param {{ cascade_disabled?: boolean, disabled_reasons?: string[] } | null | undefined} entity
 * @param {{ label?: string }} [options]
 * @returns {string}
 */
export function renderCascadeBadge(entity, { label = 'Пауза (каскад)' } = {}) {
  if (!entity || !entity.cascade_disabled) {
    return '';
  }
  const tooltip =
    formatDisabledReasons(entity.disabled_reasons) ||
    'Приостановлено каскадом зависимостей';
  return `<span class="badge badge-paused" title="${escapeHtml(tooltip)}">${icon('pause', 'icon-sm')}<span>${escapeHtml(label)}</span></span>`;
}

/**
 * Возвращает HTML бейджа статуса.
 * @param {string} status
 * @returns {string}
 */
export function statusBadge(status) {
  const key = String(status ?? '').trim().toUpperCase();
  const cfg = STATUS_BADGE_CONFIG[key];
  if (!cfg) {
    return `<span class="badge badge-neutral">${escapeHtml(status || '—')}</span>`;
  }
  const dotHtml = cfg.dot ? '<span class="status-dot"></span>' : '';
  return `<span class="badge ${cfg.cls}">${dotHtml}${escapeHtml(cfg.label)}</span>`;
}

/**
 * Извлекает понятное сообщение об ошибке API, включая перечень зависимых сущностей.
 * @param {any} err
 * @returns {string}
 */
export function formatApiError(err) {
  if (!err) {
    return 'Произошла неизвестная ошибка.';
  }
  if (typeof err === 'string') {
    return err;
  }

  let message =
    (typeof err.message === 'string' && err.message.trim()) ||
    'Произошла ошибка при обращении к серверу.';

  const usedBy = err.details && Array.isArray(err.details.used_by)
    ? err.details.used_by
    : null;

  if (usedBy && usedBy.length > 0) {
    const names = usedBy
      .map((item) => {
        if (typeof item === 'string') {
          return item;
        }
        if (item && typeof item === 'object') {
          return item.name || item.id || '';
        }
        return '';
      })
      .filter(Boolean);

    if (names.length > 0) {
      const joined = names.join(', ');
      if (!message.includes(joined)) {
        message = `${message} Используется в: ${joined}.`;
      }
    }
  }

  return message;
}

/**
 * Копирует текст в буфер обмена с фоллбэком для HTTP-доступа внутри VPN.
 * @param {string} text
 * @returns {Promise<boolean>}
 */
export async function copyToClipboard(text) {
  const value = String(text ?? '');
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch (_err) {
      // Переходим на резервный способ через textarea (важно для небезопасного контекста внутри VPN)
    }
  }

  const textarea = document.createElement('textarea');
  textarea.value = value;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);

  let ok = false;
  try {
    textarea.focus();
    textarea.select();
    ok = document.execCommand('copy');
  } catch (_err) {
    ok = false;
  } finally {
    textarea.remove();
  }
  return ok;
}

/**
 * Возвращает debounced-обёртку функции.
 * @template {(...args: any[]) => any} T
 * @param {T} fn
 * @param {number} [delayMs=200]
 * @returns {(...args: Parameters<T>) => void}
 */
export function debounce(fn, delayMs = 200) {
  let timerId = null;
  return (...args) => {
    if (timerId !== null) {
      window.clearTimeout(timerId);
    }
    timerId = window.setTimeout(() => {
      timerId = null;
      fn(...args);
    }, delayMs);
  };
}

/**
 * Рендерит состояние пустого списка / отсутствия данных.
 * @param {{ iconName?: string, title: string, description?: string, actionHtml?: string }} options
 * @returns {string}
 */
export function renderEmptyState({
  iconName = 'info',
  title,
  description = '',
  actionHtml = '',
}) {
  return `
    <div class="empty-state">
      <div class="empty-state-icon">${icon(iconName)}</div>
      <h3 class="empty-state-title">${escapeHtml(title)}</h3>
      ${description ? `<p class="empty-state-desc">${escapeHtml(description)}</p>` : ''}
      ${actionHtml ? `<div class="empty-state-action">${actionHtml}</div>` : ''}
    </div>
  `;
}

/**
 * Рендерит индикатор загрузки.
 * @param {string} [text='Загрузка данных...']
 * @returns {string}
 */
export function renderLoadingState(text = 'Загрузка данных...') {
  return `
    <div class="loading-state" role="status">
      <span class="spinner" aria-hidden="true"></span>
      <span>${escapeHtml(text)}</span>
    </div>
  `;
}

const INTERACTIVE_ROW_SELECTOR =
  'button, a, input, select, textarea, label, .toggle-switch, .admin-toggle-btn, .row-actions';

/**
 * Навешивает обработчик двойного клика на строки таблицы tbody tr[data-row-id].
 * Игнорирует двойной клик по кнопкам, тумблерам и другим интерактивным элементам.
 * @param {HTMLElement | null} tbodyEl
 * @param {(rowId: string, rowEl: HTMLTableRowElement, event: MouseEvent) => void} onDblClick
 * @returns {() => void}
 */
export function bindTableRowDoubleClick(tbodyEl, onDblClick) {
  if (!tbodyEl || typeof onDblClick !== 'function') {
    return () => {};
  }

  const handler = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    if (target.closest(INTERACTIVE_ROW_SELECTOR)) {
      return;
    }
    const row = target.closest('tr[data-row-id]');
    if (!row || !tbodyEl.contains(row)) {
      return;
    }
    const rowId = row.getAttribute('data-row-id');
    if (rowId !== null && rowId !== '') {
      onDblClick(rowId, /** @type {HTMLTableRowElement} */ (row), event);
    }
  };

  tbodyEl.addEventListener('dblclick', handler);
  return () => tbodyEl.removeEventListener('dblclick', handler);
}
