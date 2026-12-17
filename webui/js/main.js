/**
 * Главный контроллер и SPA-роутер MyNet Web-UI.
 * Отвечает за проверку сессии, переключение разделов по URL hash,
 * умное автообновление, глобальный статус Amnezia, кнопку «Применить правила»
 * и адаптивное мобильное меню.
 */

import { api, setUnauthorizedHandler } from './api.js';
import { icon } from './icons.js';
import {
  closeModal,
  escapeHtml,
  formatApiError,
  formatDateTime,
  showToast,
} from './ui.js';
import { mountLogin } from './views/login.js';
import { mountDashboard } from './views/dashboard.js';
import { mountTunnels } from './views/tunnels.js';
import { mountTables } from './views/tables.js';
import { mountDomainGroups } from './views/domain_groups.js';
import { mountIpsets } from './views/ipsets.js';
import { mountRoutes } from './views/routes.js';
import { mountClients } from './views/clients.js';
import { mountTrafficLog } from './views/traffic_log.js';
import { mountDiagnostics } from './views/diagnostics.js';

const DEFAULT_TAB = 'dashboard';
const STATUS_REFRESH_MIN_INTERVAL_MS = 25000;

/**
 * Карта разделов SPA.
 * @type {Record<string, { title: string, mount: (container: HTMLElement, ctx: Record<string, any>) => any, autoRefreshMs: number }>}
 */
const ROUTES = {
  dashboard: {
    title: 'Дашборд и мониторинг',
    mount: mountDashboard,
    autoRefreshMs: 15000,
  },
  tunnels: {
    title: 'Туннели',
    mount: mountTunnels,
    autoRefreshMs: 15000,
  },
  tables: {
    title: 'Таблицы балансировки',
    mount: mountTables,
    autoRefreshMs: 15000,
  },
  'domain-groups': {
    title: 'Доменные группы',
    mount: mountDomainGroups,
    autoRefreshMs: 30000,
  },
  ipsets: {
    title: 'IP-списки',
    mount: mountIpsets,
    autoRefreshMs: 30000,
  },
  routes: {
    title: 'Маршруты',
    mount: mountRoutes,
    autoRefreshMs: 30000,
  },
  clients: {
    title: 'Клиенты',
    mount: mountClients,
    autoRefreshMs: 15000,
  },
  'traffic-log': {
    title: 'Журнал трафика',
    mount: mountTrafficLog,
    autoRefreshMs: 30000,
  },
  diagnostics: {
    title: 'Диагностика и настройки',
    mount: mountDiagnostics,
    autoRefreshMs: 0,
  },
};

const els = {
  loginRoot: /** @type {HTMLElement | null} */ (document.getElementById('login-root')),
  appShell: /** @type {HTMLElement | null} */ (document.getElementById('app-shell')),
  sidebar: /** @type {HTMLElement | null} */ (document.getElementById('sidebar')),
  sidebarBackdrop: /** @type {HTMLElement | null} */ (document.getElementById('sidebar-backdrop')),
  sidebarAmneziaStatus: /** @type {HTMLElement | null} */ (document.getElementById('sidebar-amnezia-status')),
  btnLogout: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-logout')),
  btnMobileMenu: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-mobile-menu')),
  topbarTitle: /** @type {HTMLElement | null} */ (document.getElementById('topbar-title')),
  topbarWarnings: /** @type {HTMLButtonElement | null} */ (document.getElementById('topbar-warnings')),
  btnGlobalApply: /** @type {HTMLButtonElement | null} */ (document.getElementById('btn-global-apply')),
  topbarRefreshIndicator: /** @type {HTMLElement | null} */ (document.getElementById('topbar-refresh-indicator')),
  viewRoot: /** @type {HTMLElement | null} */ (document.getElementById('view-root')),
  modalRoot: /** @type {HTMLElement | null} */ (document.getElementById('modal-root')),
};

let authenticated = false;
let currentTabId = null;
/** @type {{ refresh?: (silent?: boolean) => Promise<void> | void, unmount?: () => void } | null} */
let currentView = null;
/** @type {{ unmount?: () => void } | null} */
let loginView = null;

/** @type {Record<string, any> | null} */
let statusCache = null;
let statusRequestSeq = 0;
let lastStatusFetchAt = 0;
let lastViewRefreshAt = 0;

/** @type {number | null} */
let autoRefreshTimer = null;
let refreshInFlight = false;
let applyInFlight = false;
let logoutInFlight = false;
let mobileMenuOpen = false;

/**
 * Подставляет inline SVG-иконки в статические слоты с атрибутом data-icon, если они есть в разметке.
 */
function hydrateStaticIcons() {
  document.querySelectorAll('[data-icon]').forEach((slot) => {
    const iconName = slot.getAttribute('data-icon');
    if (!iconName) {
      return;
    }
    const extraClass = slot.getAttribute('data-icon-class') || '';
    slot.innerHTML = icon(iconName, extraClass);
  });
}

/**
 * Разбирает идентификатор вкладки из URL hash.
 * @param {string} rawHash
 * @returns {string}
 */
function parseTabFromHash(rawHash) {
  const cleaned = String(rawHash || '')
    .replace(/^#/, '')
    .replace(/^\/+/, '')
    .split(/[/?#]/)[0]
    .trim()
    .toLowerCase();

  if (cleaned && Object.prototype.hasOwnProperty.call(ROUTES, cleaned)) {
    return cleaned;
  }
  return DEFAULT_TAB;
}

/**
 * Склоняет слово «предупреждение» по числу.
 * @param {number} count
 * @returns {string}
 */
function pluralizeWarnings(count) {
  const abs = Math.abs(count) % 100;
  const lastDigit = abs % 10;
  if (abs > 10 && abs < 20) {
    return 'предупреждений';
  }
  if (lastDigit === 1) {
    return 'предупреждение';
  }
  if (lastDigit >= 2 && lastDigit <= 4) {
    return 'предупреждения';
  }
  return 'предупреждений';
}

/**
 * Извлекает плоский список предупреждений из ответа /api/status.
 * Поддерживает как словарь { interfaces: { id: [...] }, routes: { id: [...] } },
 * так и массив строк/объектов.
 * @param {any} rawWarnings
 * @returns {string[]}
 */
function flattenWarnings(rawWarnings) {
  if (!rawWarnings) {
    return [];
  }

  /** @type {string[]} */
  const messages = [];

  const extractMessage = (entry) => {
    if (typeof entry === 'string') {
      return entry.trim();
    }
    if (entry && typeof entry === 'object' && typeof entry.message === 'string') {
      return entry.message.trim();
    }
    return '';
  };

  if (Array.isArray(rawWarnings)) {
    for (const entry of rawWarnings) {
      const msg = extractMessage(entry);
      if (msg) {
        messages.push(msg);
      }
    }
    return messages;
  }

  if (typeof rawWarnings === 'object') {
    const prefixByGroup = {
      interfaces: 'Туннель',
      routes: 'Маршрут',
      tables: 'Таблица',
      ipsets: 'IP-список',
      domain_groups: 'Доменная группа',
      dns: 'DNS',
    };

    for (const [groupKey, groupVal] of Object.entries(rawWarnings)) {
      if (Array.isArray(groupVal)) {
        for (const entry of groupVal) {
          const msg = extractMessage(entry);
          if (msg) {
            messages.push(msg);
          }
        }
      } else if (groupVal && typeof groupVal === 'object') {
        const prefix = prefixByGroup[groupKey] || groupKey;
        for (const [entityId, list] of Object.entries(groupVal)) {
          if (!Array.isArray(list)) {
            continue;
          }
          for (const entry of list) {
            const msg = extractMessage(entry);
            if (msg) {
              messages.push(`${prefix} ${entityId}: ${msg}`);
            }
          }
        }
      }
    }
  }

  return messages;
}

/**
 * Проверяет, открыто ли сейчас какое-либо модальное окно или диалог подтверждения.
 * @returns {boolean}
 */
function isModalOpen() {
  return Boolean(els.modalRoot && els.modalRoot.children.length > 0);
}

/**
 * Закрывает активное модальное окно и диалог подтверждения (если открыт).
 */
function closeAllModals() {
  if (els.modalRoot) {
    const confirmCancelBtn = /** @type {HTMLButtonElement | null} */ (
      els.modalRoot.querySelector('[data-confirm-cancel]')
    );
    if (confirmCancelBtn) {
      confirmCancelBtn.click();
    }
  }
  closeModal();
}

/* ============================================================================
 * Мобильное меню (Sidebar drawer)
 * ============================================================================ */

function setMobileMenu(open) {
  mobileMenuOpen = Boolean(open);
  if (els.sidebar) {
    els.sidebar.classList.toggle('open', mobileMenuOpen);
  }
  if (els.sidebarBackdrop) {
    els.sidebarBackdrop.classList.toggle('hidden', !mobileMenuOpen);
    els.sidebarBackdrop.setAttribute('aria-hidden', mobileMenuOpen ? 'false' : 'true');
  }
  if (els.btnMobileMenu) {
    els.btnMobileMenu.setAttribute('aria-expanded', mobileMenuOpen ? 'true' : 'false');
  }
}

function closeMobileMenu() {
  if (mobileMenuOpen) {
    setMobileMenu(false);
  }
}

function toggleMobileMenu() {
  setMobileMenu(!mobileMenuOpen);
}

/* ============================================================================
 * Индикаторы топбара и сайдбара
 * ============================================================================ */

/**
 * Обновляет статус контейнера Amnezia в нижней части сайдбара.
 * @param {Record<string, any> | null} status
 * @param {{ error?: boolean }} [options]
 */
function renderSidebarAmneziaStatus(status, { error = false } = {}) {
  const el = els.sidebarAmneziaStatus;
  if (!el) {
    return;
  }

  if (error) {
    const knownName = status?.amnezia?.container_name || 'AmneziaWG';
    el.title = 'Нет связи с сервером или контейнером Amnezia';
    el.innerHTML = `
      <span class="status-dot status-dot-offline"></span>
      <div class="sidebar-status-text">
        <span class="sidebar-status-label">${escapeHtml(knownName)}</span>
        <span class="sidebar-status-value text-danger">Amnezia недоступна</span>
      </div>
    `;
    return;
  }

  if (!status || typeof status !== 'object') {
    el.title = 'Статус подключения к контейнеру Amnezia';
    el.innerHTML = `
      <span class="status-dot status-dot-muted"></span>
      <div class="sidebar-status-text">
        <span class="sidebar-status-label">AmneziaWG</span>
        <span class="sidebar-status-value">Проверка связи…</span>
      </div>
    `;
    return;
  }

  const amnezia = status.amnezia && typeof status.amnezia === 'object' ? status.amnezia : {};
  const reachable = Boolean(status.amnezia_reachable);
  const containerName = amnezia.container_name || 'AmneziaWG';
  const subnet = amnezia.subnet || '';
  const iface = amnezia.interface || '';

  if (reachable) {
    const subValue = subnet || iface || 'Подключён';
    const titleParts = [`Контейнер: ${containerName}`];
    if (iface) titleParts.push(`Интерфейс: ${iface}`);
    if (subnet) titleParts.push(`Подсеть: ${subnet}`);
    el.title = titleParts.join(' · ');
    el.innerHTML = `
      <span class="status-dot status-dot-online"></span>
      <div class="sidebar-status-text">
        <span class="sidebar-status-label">${escapeHtml(containerName)}</span>
        <span class="sidebar-status-value mono">${escapeHtml(subValue)}</span>
      </div>
    `;
  } else {
    el.title = `Контейнер ${containerName} недоступен`;
    el.innerHTML = `
      <span class="status-dot status-dot-offline"></span>
      <div class="sidebar-status-text">
        <span class="sidebar-status-label">${escapeHtml(containerName)}</span>
        <span class="sidebar-status-value text-danger">Amnezia недоступна</span>
      </div>
    `;
  }
}

/**
 * Обновляет бейдж предупреждений в топбаре.
 * @param {Record<string, any> | null} status
 */
function renderTopbarWarnings(status) {
  const btn = els.topbarWarnings;
  if (!btn) {
    return;
  }

  const warnings = flattenWarnings(status?.warnings);
  if (warnings.length === 0) {
    btn.classList.add('hidden');
    btn.innerHTML = '';
    btn.title = 'Предупреждений нет';
    return;
  }

  const previewLines = warnings.slice(0, 8);
  if (warnings.length > previewLines.length) {
    previewLines.push(`… и ещё ${warnings.length - previewLines.length}`);
  }

  btn.innerHTML = `${icon('warning', 'icon-sm')}<span>${warnings.length} ${pluralizeWarnings(warnings.length)}</span>`;
  btn.title = previewLines.join('\n');
  btn.classList.remove('hidden');
}

/**
 * Обновляет индикатор автообновления в топбаре.
 * @param {'idle' | 'syncing' | 'error' | 'manual'} mode
 * @param {{ autoRefreshMs?: number } | null} [route]
 */
function updateRefreshIndicator(mode, route = currentTabId ? ROUTES[currentTabId] : null) {
  const el = els.topbarRefreshIndicator;
  if (!el) {
    return;
  }

  const dotEl = /** @type {HTMLElement | null} */ (el.querySelector('.refresh-dot'));
  const textEl = /** @type {HTMLElement | null} */ (el.querySelector('.refresh-text'));

  el.classList.remove('is-syncing', 'is-error');

  if (mode === 'manual' || !route || !route.autoRefreshMs || route.autoRefreshMs <= 0) {
    if (dotEl) {
      dotEl.style.background = 'var(--text-muted)';
      dotEl.style.boxShadow = 'none';
    }
    if (textEl) {
      textEl.textContent = 'Ручной режим';
    }
    el.title = 'На этой вкладке данные обновляются вручную';
    return;
  }

  if (dotEl) {
    dotEl.style.background = '';
    dotEl.style.boxShadow = '';
  }

  const intervalSec = Math.round(route.autoRefreshMs / 1000);
  if (mode === 'syncing') {
    el.classList.add('is-syncing');
    if (textEl) {
      textEl.textContent = 'Обновление…';
    }
    el.title = `Выполняется обновление данных (интервал ${intervalSec} с)`;
  } else if (mode === 'error') {
    el.classList.add('is-error');
    if (textEl) {
      textEl.textContent = 'Ошибка связи';
    }
    el.title = 'Последнее фоновое обновление завершилось с ошибкой';
  } else {
    if (textEl) {
      textEl.textContent = 'Автообновление';
    }
    const lastSuffix = lastViewRefreshAt
      ? ` · обновлено ${formatDateTime(lastViewRefreshAt)}`
      : '';
    el.title = `Автоматическое обновление каждые ${intervalSec} с${lastSuffix}`;
  }
}

/**
 * Загружает глобальный статус (/api/status), кеширует его и обновляет индикаторы сайдбара и топбара.
 * @returns {Promise<Record<string, any> | null>}
 */
async function refreshGlobalStatus() {
  if (!authenticated) {
    return null;
  }

  const seq = ++statusRequestSeq;
  try {
    const res = await api.getStatus();
    if (!authenticated || seq !== statusRequestSeq) {
      return null;
    }
    statusCache = res && typeof res === 'object' ? res : null;
    lastStatusFetchAt = Date.now();
    renderSidebarAmneziaStatus(statusCache);
    renderTopbarWarnings(statusCache);
    return statusCache;
  } catch (err) {
    if (!authenticated || seq !== statusRequestSeq) {
      return null;
    }
    if (err && err.status === 401) {
      return null;
    }
    renderSidebarAmneziaStatus(statusCache, { error: true });
    return null;
  }
}

/* ============================================================================
 * Умное автообновление
 * ============================================================================ */

function stopAutoRefresh() {
  if (autoRefreshTimer !== null) {
    window.clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
}

/**
 * Выполняет тихое фоновое обновление текущего экрана и (при необходимости) глобального статуса.
 * Пропускается при скрытой вкладке браузера, открытом модальном окне или наложении запросов.
 * @param {{ forceStatus?: boolean }} [options]
 */
async function runSilentRefresh({ forceStatus = false } = {}) {
  if (!authenticated || !currentView || !currentTabId) {
    return;
  }
  if (document.hidden || isModalOpen() || refreshInFlight) {
    return;
  }

  const route = ROUTES[currentTabId];
  if (!route || !route.autoRefreshMs || route.autoRefreshMs <= 0) {
    return;
  }

  const tabAtStart = currentTabId;
  const viewAtStart = currentView;

  refreshInFlight = true;
  updateRefreshIndicator('syncing', route);

  let hadError = false;
  try {
    /** @type {Array<Promise<any>>} */
    const tasks = [];
    if (typeof viewAtStart.refresh === 'function') {
      tasks.push(
        Promise.resolve(viewAtStart.refresh(true)).catch((err) => {
          if (!err || err.status !== 401) {
            hadError = true;
          }
        })
      );
    }

    const shouldRefreshStatus =
      forceStatus || Date.now() - lastStatusFetchAt >= STATUS_REFRESH_MIN_INTERVAL_MS;
    if (shouldRefreshStatus) {
      tasks.push(refreshGlobalStatus());
    }

    await Promise.all(tasks);
    if (!hadError) {
      lastViewRefreshAt = Date.now();
    }
  } finally {
    refreshInFlight = false;
    if (authenticated && currentTabId === tabAtStart && currentView === viewAtStart) {
      updateRefreshIndicator(hadError ? 'error' : 'idle', route);
    }
  }
}

/**
 * Запускает интервал автообновления для активного раздела.
 * @param {{ autoRefreshMs: number }} route
 */
function startAutoRefresh(route) {
  stopAutoRefresh();
  if (!route || !route.autoRefreshMs || route.autoRefreshMs <= 0) {
    updateRefreshIndicator('manual', route);
    return;
  }

  updateRefreshIndicator('idle', route);
  autoRefreshTimer = window.setInterval(() => {
    runSilentRefresh();
  }, route.autoRefreshMs);
}

/* ============================================================================
 * Роутинг и жизненный цикл экранов
 * ============================================================================ */

function unmountCurrentView() {
  stopAutoRefresh();
  if (currentView && typeof currentView.unmount === 'function') {
    try {
      currentView.unmount();
    } catch (_err) {
      // Игнорируем ошибку размонтирования, чтобы не блокировать переключение экрана
    }
  }
  currentView = null;
  if (els.viewRoot) {
    els.viewRoot.innerHTML = '';
  }
}

function unmountLoginView() {
  if (loginView && typeof loginView.unmount === 'function') {
    try {
      loginView.unmount();
    } catch (_err) {
      // Игнорируем ошибку размонтирования экрана входа
    }
  }
  loginView = null;
  if (els.loginRoot) {
    els.loginRoot.innerHTML = '';
  }
}

/**
 * Обновляет подсветку активного пункта навигации в сайдбаре.
 * @param {string} tabId
 */
function syncNavHighlight(tabId) {
  document.querySelectorAll('.nav-item[data-nav]').forEach((item) => {
    const isActive = item.getAttribute('data-nav') === tabId;
    item.classList.toggle('active', isActive);
    if (isActive) {
      item.setAttribute('aria-current', 'page');
    } else {
      item.removeAttribute('aria-current');
    }
  });
}

/**
 * Переключает активный раздел SPA.
 * @param {string} tabId
 */
function navigate(tabId) {
  const resolvedTab = Object.prototype.hasOwnProperty.call(ROUTES, tabId)
    ? tabId
    : DEFAULT_TAB;

  if (!authenticated) {
    return;
  }

  const targetHash = `#${resolvedTab}`;
  if (window.location.hash !== targetHash) {
    window.location.hash = targetHash;
  }

  closeMobileMenu();

  if (currentTabId === resolvedTab && currentView) {
    syncNavHighlight(resolvedTab);
    return;
  }

  const route = ROUTES[resolvedTab];
  closeAllModals();
  unmountCurrentView();

  currentTabId = resolvedTab;
  lastViewRefreshAt = Date.now();
  syncNavHighlight(resolvedTab);

  if (els.topbarTitle) {
    els.topbarTitle.textContent = route.title;
  }
  document.title = `${route.title} — MyNet`;

  const ctx = {
    navigate,
    refreshGlobalStatus,
    refreshStatus: refreshGlobalStatus,
    getStatusCache: () => statusCache,
  };

  if (els.viewRoot) {
    currentView = route.mount(els.viewRoot, ctx);
  }

  startAutoRefresh(route);
}

/* ============================================================================
 * Переключение между экраном авторизации и основным приложением
 * ============================================================================ */

/**
 * Определяет режим экрана авторизации через GET /api/health.
 * Если пароль администратора ещё не задан (password_configured === false),
 * возвращает 'setup', иначе 'login'.
 * @returns {Promise<'setup' | 'login'>}
 */
async function resolveAuthMode() {
  try {
    const health = await api.health();
    if (health && health.password_configured === false) {
      return 'setup';
    }
  } catch (_err) {
    // При сетевой ошибке открываем стандартную форму входа
  }
  return 'login';
}

/**
 * Показывает экран авторизации или первичной настройки пароля.
 * @param {'login' | 'setup'} [mode='login']
 */
function showLogin(mode = 'login') {
  const resolvedMode = mode === 'setup' ? 'setup' : 'login';

  authenticated = false;
  currentTabId = null;
  statusCache = null;
  statusRequestSeq += 1;
  lastStatusFetchAt = 0;
  lastViewRefreshAt = 0;
  refreshInFlight = false;

  closeMobileMenu();
  closeAllModals();
  unmountCurrentView();

  renderSidebarAmneziaStatus(null);
  renderTopbarWarnings(null);

  if (els.appShell) {
    els.appShell.classList.add('hidden');
  }
  if (els.loginRoot) {
    els.loginRoot.classList.remove('hidden');
  }
  document.title =
    resolvedMode === 'setup' ? 'Первичная настройка — MyNet' : 'Вход — MyNet';

  unmountLoginView();
  if (els.loginRoot) {
    loginView = mountLogin(els.loginRoot, {
      mode: resolvedMode,
      onSuccess: () => {
        enterApp();
      },
    });
  }
}

function enterApp() {
  unmountLoginView();
  authenticated = true;

  if (els.loginRoot) {
    els.loginRoot.classList.add('hidden');
  }
  if (els.appShell) {
    els.appShell.classList.remove('hidden');
  }

  renderSidebarAmneziaStatus(null);
  renderTopbarWarnings(null);
  refreshGlobalStatus();

  const initialTab = parseTabFromHash(window.location.hash);
  navigate(initialTab);
}

async function handleSessionExpired() {
  if (!authenticated) {
    return;
  }
  authenticated = false;
  const mode = await resolveAuthMode();
  showLogin(mode);
  showToast('Сессия истекла. Выполните вход повторно.', 'warning', 6000);
}

/* ============================================================================
 * Глобальные действия (Применить правила, Выход)
 * ============================================================================ */

async function handleGlobalApply() {
  if (!authenticated || applyInFlight) {
    return;
  }

  applyInFlight = true;
  const btn = els.btnGlobalApply;
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Применение…</span>';
  }

  try {
    const res = await api.apply();
    if (!authenticated) {
      return;
    }

    const applyData = res && typeof res.apply === 'object' && res.apply ? res.apply : {};
    const errors = Array.isArray(applyData.errors) ? applyData.errors.filter(Boolean) : [];
    const warnings = Array.isArray(applyData.warnings) ? applyData.warnings.filter(Boolean) : [];
    const skippedCount =
      applyData.skipped_interfaces && typeof applyData.skipped_interfaces === 'object'
        ? Object.keys(applyData.skipped_interfaces).length
        : 0;

    if (res?.ok === false || errors.length > 0) {
      const firstError = errors[0] || 'Проверьте детали в разделе «Диагностика».';
      showToast(
        `Применение завершилось с ошибками${errors.length > 1 ? ` (${errors.length})` : ''}: ${firstError}`,
        'warning',
        7500
      );
    } else if (warnings.length > 0 || skippedCount > 0) {
      const note =
        warnings[0] || `Пропущено upstream-туннелей: ${skippedCount}.`;
      showToast(`Правила применены с замечаниями: ${note}`, 'warning', 7000);
    } else {
      showToast('Сетевые правила успешно применены.', 'success');
    }

    /** @type {Array<Promise<any>>} */
    const refreshTasks = [refreshGlobalStatus()];
    if (currentView && typeof currentView.refresh === 'function') {
      refreshTasks.push(Promise.resolve(currentView.refresh(true)).catch(() => {}));
    }
    await Promise.all(refreshTasks);
  } catch (err) {
    if (authenticated && (!err || err.status !== 401)) {
      showToast(formatApiError(err), 'error', 6500);
    }
  } finally {
    applyInFlight = false;
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `${icon('play')}<span>Применить правила</span>`;
    }
  }
}

async function handleLogout() {
  if (logoutInFlight) {
    return;
  }

  logoutInFlight = true;
  if (els.btnLogout) {
    els.btnLogout.disabled = true;
  }

  try {
    await api.logout();
  } catch (_err) {
    // Даже при ошибке сети очищаем локальное состояние и возвращаем на экран входа
  } finally {
    logoutInFlight = false;
    if (els.btnLogout) {
      els.btnLogout.disabled = false;
    }
  }

  const mode = await resolveAuthMode();
  showLogin(mode);
  showToast('Вы вышли из системы.', 'info');
}

/* ============================================================================
 * Привязка глобальных обработчиков и старт приложения
 * ============================================================================ */

function bindGlobalEvents() {
  document.querySelectorAll('.nav-item[data-nav]').forEach((item) => {
    item.addEventListener('click', () => {
      const tabId = item.getAttribute('data-nav');
      if (tabId) {
        navigate(tabId);
      }
    });
  });

  if (els.btnMobileMenu) {
    els.btnMobileMenu.addEventListener('click', toggleMobileMenu);
  }

  if (els.sidebarBackdrop) {
    els.sidebarBackdrop.addEventListener('click', closeMobileMenu);
  }

  if (els.topbarWarnings) {
    els.topbarWarnings.addEventListener('click', () => {
      navigate('diagnostics');
    });
  }

  if (els.btnGlobalApply) {
    els.btnGlobalApply.addEventListener('click', handleGlobalApply);
  }

  if (els.btnLogout) {
    els.btnLogout.addEventListener('click', handleLogout);
  }

  window.addEventListener('hashchange', () => {
    if (!authenticated) {
      return;
    }
    const targetTab = parseTabFromHash(window.location.hash);
    if (targetTab !== currentTabId) {
      navigate(targetTab);
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !authenticated) {
      return;
    }
    const route = currentTabId ? ROUTES[currentTabId] : null;
    if (route && route.autoRefreshMs > 0) {
      runSilentRefresh({ forceStatus: true });
    } else if (Date.now() - lastStatusFetchAt >= STATUS_REFRESH_MIN_INTERVAL_MS) {
      refreshGlobalStatus();
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && mobileMenuOpen && !isModalOpen()) {
      closeMobileMenu();
    }
  });
}

async function bootstrap() {
  hydrateStaticIcons();
  bindGlobalEvents();
  setUnauthorizedHandler(() => handleSessionExpired());

  try {
    const me = await api.me();
    if (me && me.authenticated) {
      enterApp();
    } else {
      const mode = await resolveAuthMode();
      showLogin(mode);
    }
  } catch (err) {
    const mode = await resolveAuthMode();
    showLogin(mode);
    if (err && err.status !== 401) {
      showToast(formatApiError(err), 'error', 6500);
    }
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootstrap, { once: true });
} else {
  bootstrap();
}
