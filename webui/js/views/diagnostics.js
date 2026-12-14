/**
 * Вкладка «Диагностика и настройки» — статус Amnezia, параметры окружения (ENV),
 * последнее применение правил, живой терминал диагностики и смена пароля администратора.
 */

import { api } from '../api.js';
import {
  copyToClipboard,
  escapeHtml,
  formatApiError,
  formatDateTime,
  formatDuration,
  renderLoadingState,
  showToast,
  statusBadge,
} from '../ui.js';
import { icon } from '../icons.js';

const ENV_DESCRIPTIONS = [
  {
    key: 'WEBUI_PORT',
    label: 'Порт HTTP-сервера Web-UI',
    format: (val) => String(val),
  },
  {
    key: 'HEALTHCHECK_INTERVAL',
    label: 'Интервал проверки туннелей и сбора метрик',
    format: (val) => `${val} с (${formatDuration(val)})`,
  },
  {
    key: 'HEALTHCHECK_PING_TARGET',
    label: 'Целевой IPv4-адрес для ping-проверки туннелей',
    format: (val) => String(val),
  },
  {
    key: 'IPSET_UPDATE_INTERVAL',
    label: 'Интервал фонового обновления URL IP-списков',
    format: (val) => `${val} с (${formatDuration(val)})`,
  },
  {
    key: 'IPSET_FETCH_TIMEOUT',
    label: 'Таймаут загрузки внешнего IP-списка',
    format: (val) => `${val} с`,
  },
  {
    key: 'IPSET_MAX_RESPONSE_MB',
    label: 'Максимальный размер загружаемого IP-списка',
    format: (val) => `${val} МБ`,
  },
  {
    key: 'SESSION_TTL',
    label: 'Время жизни сессии администратора',
    format: (val) => `${val} с (${formatDuration(val)})`,
  },
];

const DIAGNOSTIC_SECTIONS = [
  { key: 'awg_show', label: 'awg show' },
  { key: 'ipset_summary', label: 'ipset list -t' },
  { key: 'iptables_mangle', label: 'iptables mangle' },
  { key: 'iptables_mangle_stats', label: 'MYNET_STATS' },
  { key: 'iptables_filter', label: 'iptables filter' },
  { key: 'iptables_nat', label: 'iptables nat' },
  { key: 'ip_rule', label: 'ip rule' },
  { key: 'ip_route_main', label: 'ip route main' },
  { key: 'ip_route_mynet_tables', label: 'ip route (100..199)' },
];

/**
 * Извлекает плоский список текстовых предупреждений из ответа status.warnings.
 * Поддерживает как структуру { interfaces: { id: [...] }, routes: { id: [...] } },
 * так и массив строк/объектов.
 * @param {any} rawWarnings
 * @returns {string[]}
 */
function flattenWarnings(rawWarnings) {
  if (!rawWarnings) {
    return [];
  }

  /** @type {string[]} */
  const items = [];

  if (Array.isArray(rawWarnings)) {
    for (const entry of rawWarnings) {
      if (typeof entry === 'string' && entry.trim()) {
        items.push(entry.trim());
      } else if (entry && typeof entry === 'object' && typeof entry.message === 'string' && entry.message.trim()) {
        items.push(entry.message.trim());
      }
    }
    return items;
  }

  if (typeof rawWarnings === 'object') {
    const groups = [
      { key: 'interfaces', prefix: 'Туннель' },
      { key: 'routes', prefix: 'Маршрут' },
    ];
    for (const { key, prefix } of groups) {
      const group = rawWarnings[key];
      if (!group || typeof group !== 'object') {
        continue;
      }
      for (const [entityId, list] of Object.entries(group)) {
        if (!Array.isArray(list)) {
          continue;
        }
        for (const entry of list) {
          const msg =
            typeof entry === 'string'
              ? entry.trim()
              : entry && typeof entry.message === 'string'
                ? entry.message.trim()
                : '';
          if (msg) {
            items.push(`${prefix} ${entityId}: ${msg}`);
          }
        }
      }
    }
  }

  return items;
}

/**
 * Формирует текстовое содержимое секции диагностики для копирования в буфер обмена.
 * @param {Record<string, any> | null | undefined} section
 * @returns {string}
 */
function buildCopyableSectionText(section) {
  if (!section || typeof section !== 'object') {
    return '';
  }
  const stdout = typeof section.stdout === 'string' ? section.stdout.trimEnd() : '';
  const stderr = typeof section.stderr === 'string' ? section.stderr.trim() : '';

  if (stdout && stderr) {
    return `${stdout}\n\n[stderr]\n${stderr}`;
  }
  if (stdout) {
    return stdout;
  }
  if (stderr) {
    return `[stderr]\n${stderr}`;
  }
  return '';
}

/**
 * Монтирует вкладку «Диагностика и настройки».
 * @param {HTMLElement} container
 * @param {{ navigate?: (tab: string) => void, refreshStatus?: () => Promise<void> }} [ctx]
 * @returns {{ refresh: () => Promise<void>, unmount: () => void }}
 */
export function mountDiagnostics(container, ctx = {}) {
  let unmounted = false;
  let statusLoading = true;
  let diagLoading = true;
  let applying = false;
  let refreshingAll = false;
  let changingPassword = false;

  let statusSeq = 0;
  let diagSeq = 0;

  /** @type {Record<string, any> | null} */
  let statusData = null;
  /** @type {string | null} */
  let statusError = null;

  /** @type {Record<string, any> | null} */
  let diagData = null;
  /** @type {string | null} */
  let diagError = null;

  let activeSectionKey = DIAGNOSTIC_SECTIONS[0].key;

  container.innerHTML = `
    <section class="page-section">
      <div class="page-header">
        <div class="page-header-info">
          <h2 class="page-title">Диагностика и настройки</h2>
          <p class="page-subtitle">Связь с контейнером Amnezia, параметры окружения, живой сетевой вывод и смена пароля</p>
        </div>
        <div class="page-actions">
          <button type="button" id="btn-diag-refresh-all" class="btn btn-secondary">
            ${icon('refresh')}
            <span>Обновить диагностику</span>
          </button>
          <button type="button" id="btn-diag-apply" class="btn btn-primary">
            ${icon('play')}
            <span>Применить правила</span>
          </button>
        </div>
      </div>

      <div class="dashboard-grid">
        <article class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">
              ${icon('activity')}
              <span>Контейнер Amnezia и автообнаружение</span>
            </h3>
            <div id="diag-amnezia-badge" class="flex items-center gap-2"></div>
          </div>
          <div class="panel-body" id="diag-amnezia-body"></div>
        </article>

        <article class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">
              ${icon('shield')}
              <span>Параметры окружения (ENV)</span>
            </h3>
            <span class="badge badge-neutral">Только чтение</span>
          </div>
          <div class="panel-body" id="diag-env-body" style="padding: 0;"></div>
        </article>
      </div>

      <article class="panel-card mb-4">
        <div class="panel-header">
          <div class="flex items-center gap-3 flex-wrap">
            <h3 class="panel-title">
              ${icon('terminal')}
              <span>Живой вывод контейнера Amnezia</span>
            </h3>
            <div id="diag-terminal-meta" class="flex items-center gap-2 flex-wrap"></div>
          </div>
          <div class="flex items-center gap-2 flex-wrap">
            <button type="button" id="btn-diag-refresh-terminal" class="btn btn-secondary btn-sm">
              ${icon('refresh')}
              <span>Обновить вывод</span>
            </button>
            <button type="button" id="btn-diag-copy" class="btn btn-secondary btn-sm">
              ${icon('copy')}
              <span>Копировать вывод</span>
            </button>
          </div>
        </div>
        <div class="panel-body">
          <div class="diag-tabs" id="diag-tabs" role="tablist" aria-label="Секции сетевой диагностики">
            ${DIAGNOSTIC_SECTIONS.map(
              (sec) => `
                <button
                  type="button"
                  role="tab"
                  class="diag-tab${sec.key === activeSectionKey ? ' active' : ''}"
                  aria-selected="${sec.key === activeSectionKey ? 'true' : 'false'}"
                  data-diag-tab="${escapeHtml(sec.key)}"
                >
                  ${escapeHtml(sec.label)}
                </button>
              `
            ).join('')}
          </div>
          <div id="diag-terminal-body"></div>
        </div>
      </article>

      <article class="panel-card">
        <div class="panel-header">
          <h3 class="panel-title">
            ${icon('lock')}
            <span>Безопасность: смена пароля администратора</span>
          </h3>
        </div>
        <div class="panel-body">
          <form id="diag-password-form" novalidate style="max-width: 500px;">
            <div class="form-group">
              <label class="form-label" for="diag-current-password">Текущий пароль</label>
              <div class="password-field">
                <input
                  type="password"
                  id="diag-current-password"
                  name="current_password"
                  class="form-input"
                  autocomplete="current-password"
                  placeholder="Введите текущий пароль"
                  required
                >
                <button
                  type="button"
                  class="password-toggle-btn"
                  data-toggle-password="diag-current-password"
                  aria-label="Показать или скрыть текущий пароль"
                >
                  ${icon('eye')}
                </button>
              </div>
            </div>

            <div class="form-group">
              <label class="form-label" for="diag-new-password">Новый пароль</label>
              <div class="password-field">
                <input
                  type="password"
                  id="diag-new-password"
                  name="new_password"
                  class="form-input"
                  autocomplete="new-password"
                  placeholder="Введите новый пароль"
                  required
                >
                <button
                  type="button"
                  class="password-toggle-btn"
                  data-toggle-password="diag-new-password"
                  aria-label="Показать или скрыть новый пароль"
                >
                  ${icon('eye')}
                </button>
              </div>
              <p class="form-hint">Минимум 8 символов. После смены пароля все прочие активные сессии будут завершены.</p>
            </div>

            <div class="form-group">
              <label class="form-label" for="diag-confirm-password">Подтверждение нового пароля</label>
              <div class="password-field">
                <input
                  type="password"
                  id="diag-confirm-password"
                  name="confirm_password"
                  class="form-input"
                  autocomplete="new-password"
                  placeholder="Повторите новый пароль"
                  required
                >
                <button
                  type="button"
                  class="password-toggle-btn"
                  data-toggle-password="diag-confirm-password"
                  aria-label="Показать или скрыть подтверждение пароля"
                >
                  ${icon('eye')}
                </button>
              </div>
            </div>

            <div id="diag-password-error" class="alert-banner alert-banner-danger mb-3 hidden" role="alert"></div>

            <button type="submit" id="btn-change-password" class="btn btn-primary">
              ${icon('key')}
              <span>Изменить пароль</span>
            </button>
          </form>
        </div>
      </article>
    </section>
  `;

  const refreshAllBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-diag-refresh-all'));
  const applyBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-diag-apply'));
  const amneziaBadgeEl = /** @type {HTMLElement} */ (container.querySelector('#diag-amnezia-badge'));
  const amneziaBodyEl = /** @type {HTMLElement} */ (container.querySelector('#diag-amnezia-body'));
  const envBodyEl = /** @type {HTMLElement} */ (container.querySelector('#diag-env-body'));

  const terminalMetaEl = /** @type {HTMLElement} */ (container.querySelector('#diag-terminal-meta'));
  const refreshTermBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-diag-refresh-terminal'));
  const copyBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-diag-copy'));
  const tabsEl = /** @type {HTMLElement} */ (container.querySelector('#diag-tabs'));
  const terminalBodyEl = /** @type {HTMLElement} */ (container.querySelector('#diag-terminal-body'));

  const passwordForm = /** @type {HTMLFormElement} */ (container.querySelector('#diag-password-form'));
  const currentPasswordInput = /** @type {HTMLInputElement} */ (container.querySelector('#diag-current-password'));
  const newPasswordInput = /** @type {HTMLInputElement} */ (container.querySelector('#diag-new-password'));
  const confirmPasswordInput = /** @type {HTMLInputElement} */ (container.querySelector('#diag-confirm-password'));
  const passwordErrorEl = /** @type {HTMLElement} */ (container.querySelector('#diag-password-error'));
  const changePasswordBtn = /** @type {HTMLButtonElement} */ (container.querySelector('#btn-change-password'));

  function renderAmneziaAndEnv() {
    if (statusLoading && !statusData) {
      amneziaBadgeEl.innerHTML = '';
      amneziaBodyEl.innerHTML = renderLoadingState('Загрузка статуса Amnezia…');
      envBodyEl.innerHTML = renderLoadingState('Загрузка параметров окружения…');
      return;
    }

    if (statusError && !statusData) {
      amneziaBadgeEl.innerHTML = statusBadge('ERROR');
      const errBanner = `
        <div class="alert-banner alert-banner-danger">
          ${icon('alert')}
          <span>${escapeHtml(statusError)}</span>
        </div>
      `;
      amneziaBodyEl.innerHTML = errBanner;
      envBodyEl.innerHTML = `<div class="panel-body">${errBanner}</div>`;
      return;
    }

    const amnezia = statusData?.amnezia || {};
    const reachable = Boolean(statusData?.amnezia_reachable);
    const warnings = flattenWarnings(statusData?.warnings);
    const lastApply = statusData?.last_apply || null;
    const env = statusData?.env || {};

    amneziaBadgeEl.innerHTML = `
      ${statusBadge(reachable ? 'ONLINE' : 'OFFLINE')}
      <span class="text-secondary" style="font-size: 12.5px;">${reachable ? 'Доступен' : 'Недоступен'}</span>
    `;

    const warningsHtml =
      warnings.length > 0
        ? `
          <div class="alert-banner alert-banner-warning mt-3">
            ${icon('warning')}
            <div style="flex: 1;">
              <strong>Активные предупреждения (${warnings.length})</strong>
              <ul style="margin: 6px 0 0; padding-left: 18px;">
                ${warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}
              </ul>
            </div>
          </div>
        `
        : '';

    let lastApplyHtml = `
      <div class="form-section">
        <h4 class="form-section-title">Последнее применение правил</h4>
        <p class="text-secondary" style="margin: 0; font-size: 13px;">
          Правила ещё не применялись с момента запуска сервиса.
        </p>
      </div>
    `;

    if (lastApply && typeof lastApply === 'object') {
      const applyOk = Boolean(lastApply.ok);
      const activeIfaces = Array.isArray(lastApply.active_interfaces)
        ? lastApply.active_interfaces
        : [];
      const skippedIfaces =
        lastApply.skipped_interfaces && typeof lastApply.skipped_interfaces === 'object'
          ? Object.entries(lastApply.skipped_interfaces)
          : [];
      const applyWarnings = Array.isArray(lastApply.warnings) ? lastApply.warnings : [];
      const applyErrors = Array.isArray(lastApply.errors) ? lastApply.errors : [];

      lastApplyHtml = `
        <div class="form-section">
          <div class="flex items-center justify-between gap-2 mb-3 flex-wrap">
            <h4 class="form-section-title" style="margin: 0;">Последнее применение правил</h4>
            <div class="flex items-center gap-2">
              ${applyOk ? statusBadge('OK') : statusBadge('ERROR')}
              <span class="text-secondary mono" style="font-size: 12px;">${escapeHtml(formatDateTime(lastApply.applied_at))}</span>
            </div>
          </div>

          <div class="mb-2" style="font-size: 12.5px; color: var(--text-secondary);">
            Активные upstream-интерфейсы:
          </div>
          ${
            activeIfaces.length > 0
              ? `<div class="pill-list">${activeIfaces
                  .map((iface) => `<span class="pill mono">${escapeHtml(iface)}</span>`)
                  .join('')}</div>`
              : '<div class="text-muted" style="font-size: 12.5px;">Нет активных upstream-туннелей</div>'
          }

          ${
            skippedIfaces.length > 0
              ? `
                <div class="mt-3">
                  <div class="mb-2" style="font-size: 12.5px; color: var(--text-secondary);">Пропущенные интерфейсы:</div>
                  <div class="pill-list">
                    ${skippedIfaces
                      .map(
                        ([ifaceId, reason]) =>
                          `<span class="pill pill-warning mono">${escapeHtml(ifaceId)}: ${escapeHtml(reason)}</span>`
                      )
                      .join('')}
                  </div>
                </div>
              `
              : ''
          }

          ${
            applyWarnings.length > 0
              ? `
                <div class="alert-banner alert-banner-warning mt-3">
                  ${icon('warning')}
                  <div style="flex: 1;">
                    <strong>Предупреждения применения:</strong>
                    <ul style="margin: 4px 0 0; padding-left: 18px;">
                      ${applyWarnings.map((w) => `<li>${escapeHtml(w)}</li>`).join('')}
                    </ul>
                  </div>
                </div>
              `
              : ''
          }

          ${
            applyErrors.length > 0
              ? `
                <div class="alert-banner alert-banner-danger mt-3">
                  ${icon('alert')}
                  <div style="flex: 1;">
                    <strong>Ошибки применения:</strong>
                    <ul style="margin: 4px 0 0; padding-left: 18px;">
                      ${applyErrors.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}
                    </ul>
                  </div>
                </div>
              `
              : ''
          }
        </div>
      `;
    }

    amneziaBodyEl.innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-key">Контейнер</div>
          <div class="kv-val mono">${escapeHtml(amnezia.container_name || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Интерфейс</div>
          <div class="kv-val mono">${escapeHtml(amnezia.interface || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Шлюз (Gateway IP)</div>
          <div class="kv-val mono">${escapeHtml(amnezia.gateway_ip || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Подсеть</div>
          <div class="kv-val mono">${escapeHtml(amnezia.subnet || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">DNS</div>
          <div class="kv-val mono">${escapeHtml(amnezia.dns_ip || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Каталог конфигов</div>
          <div class="kv-val mono">${escapeHtml(amnezia.config_dir || '—')}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Последняя синхронизация</div>
          <div class="kv-val mono">${escapeHtml(formatDateTime(amnezia.last_sync_at))}</div>
        </div>
      </div>
      ${warningsHtml}
      ${lastApplyHtml}
    `;

    envBodyEl.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Переменная</th>
              <th>Назначение</th>
              <th class="text-right">Значение</th>
            </tr>
          </thead>
          <tbody>
            ${ENV_DESCRIPTIONS.map((item) => {
              const rawVal = env[item.key];
              const hasVal = rawVal !== undefined && rawVal !== null && rawVal !== '';
              const formattedVal = hasVal ? item.format(rawVal) : '—';
              return `
                <tr>
                  <td class="mono" style="font-size: 12.5px; color: var(--accent);">${escapeHtml(item.key)}</td>
                  <td class="text-secondary" style="font-size: 13px;">${escapeHtml(item.label)}</td>
                  <td class="text-right mono" style="white-space: nowrap;">${escapeHtml(formattedVal)}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderTerminal() {
    tabsEl.querySelectorAll('.diag-tab[data-diag-tab]').forEach((tabBtn) => {
      const key = tabBtn.getAttribute('data-diag-tab') || '';
      const isActive = key === activeSectionKey;
      tabBtn.classList.toggle('active', isActive);
      tabBtn.setAttribute('aria-selected', isActive ? 'true' : 'false');

      const section = diagData?.sections?.[key];
      const hasError = section && section.returncode !== 0;
      tabBtn.classList.toggle('text-danger', Boolean(hasError && !isActive));
    });

    if (diagData) {
      const containerPill = diagData.container_name
        ? `<span class="pill mono">${escapeHtml(diagData.container_name)}</span>`
        : '';
      const collectedPill = diagData.collected_at
        ? `<span class="text-secondary mono" style="font-size: 12px;">Собрано: ${escapeHtml(formatDateTime(diagData.collected_at))}</span>`
        : '';
      terminalMetaEl.innerHTML = `${containerPill}${collectedPill}`;
    } else {
      terminalMetaEl.innerHTML = '';
    }

    if (diagLoading && !diagData) {
      terminalBodyEl.innerHTML = renderLoadingState('Сбор сетевой диагностики из контейнера Amnezia…');
      copyBtn.disabled = true;
      return;
    }

    if (diagError && !diagData) {
      copyBtn.disabled = true;
      terminalBodyEl.innerHTML = `
        <div class="alert-banner alert-banner-danger">
          ${icon('alert')}
          <span>${escapeHtml(diagError)}</span>
        </div>
      `;
      return;
    }

    const section = diagData?.sections?.[activeSectionKey] || null;
    if (!section) {
      copyBtn.disabled = true;
      terminalBodyEl.innerHTML = `
        <div class="diag-terminal-wrap">
          <div class="diag-terminal-header">
            <span>Секция «${escapeHtml(activeSectionKey)}» отсутствует в ответе сервера</span>
            ${statusBadge('ERROR')}
          </div>
          <pre class="diag-terminal"><span class="text-muted">Пустой вывод</span></pre>
        </div>
      `;
      return;
    }

    const returnCode = section.returncode;
    const isOk = returnCode === 0;
    const rcBadge = isOk
      ? statusBadge('OK')
      : `<span class="badge badge-danger"><span class="status-dot"></span>Код ошибки: ${escapeHtml(returnCode ?? '?')}</span>`;

    const stdoutText = typeof section.stdout === 'string' ? section.stdout.trimEnd() : '';
    const stderrText = typeof section.stderr === 'string' ? section.stderr.trim() : '';

    let terminalContentHtml = '';
    if (stdoutText) {
      terminalContentHtml += escapeHtml(stdoutText);
    }
    if (stderrText) {
      const sep = stdoutText ? '\n\n' : '';
      terminalContentHtml += `${sep}<span class="text-danger">[stderr]\n${escapeHtml(stderrText)}</span>`;
    }
    if (!stdoutText && !stderrText) {
      terminalContentHtml = '<span class="text-muted">Пустой вывод</span>';
    }

    copyBtn.disabled = !stdoutText && !stderrText;

    terminalBodyEl.innerHTML = `
      <div class="diag-terminal-wrap">
        <div class="diag-terminal-header">
          <span class="truncate" title="${escapeHtml(section.command || '')}">$ ${escapeHtml(section.command || '—')}</span>
          ${rcBadge}
        </div>
        <pre class="diag-terminal">${terminalContentHtml}</pre>
      </div>
    `;
  }

  async function loadStatus({ silent = false } = {}) {
    const seq = ++statusSeq;
    if (!silent && !statusData) {
      statusLoading = true;
      statusError = null;
      renderAmneziaAndEnv();
    }

    try {
      const res = await api.getStatus();
      if (unmounted || seq !== statusSeq) {
        return;
      }
      statusData = res;
      statusLoading = false;
      statusError = null;
      renderAmneziaAndEnv();
    } catch (err) {
      if (unmounted || seq !== statusSeq) {
        return;
      }
      const message = formatApiError(err);
      statusLoading = false;
      statusError = message;
      if (silent && statusData) {
        showToast(message, 'error');
      } else {
        renderAmneziaAndEnv();
      }
    }
  }

  async function loadDiagnostics({ silent = false } = {}) {
    const seq = ++diagSeq;
    if (!silent && !diagData) {
      diagLoading = true;
      diagError = null;
      renderTerminal();
    }

    refreshTermBtn.disabled = true;
    try {
      const res = await api.getDiagnostics();
      if (unmounted || seq !== diagSeq) {
        return;
      }
      diagData = res;
      diagLoading = false;
      diagError = null;
      renderTerminal();
    } catch (err) {
      if (unmounted || seq !== diagSeq) {
        return;
      }
      const message = formatApiError(err);
      diagLoading = false;
      diagError = message;
      if (silent && diagData) {
        showToast(message, 'error');
      } else {
        renderTerminal();
      }
    } finally {
      if (!unmounted) {
        refreshTermBtn.disabled = false;
      }
    }
  }

  async function refreshAll({ silent = false } = {}) {
    if (refreshingAll || unmounted) {
      return;
    }
    refreshingAll = true;
    if (!silent) {
      refreshAllBtn.disabled = true;
      refreshAllBtn.innerHTML =
        '<span class="spinner" aria-hidden="true"></span><span>Обновление…</span>';
    }
    try {
      await Promise.all([
        loadStatus({ silent }),
        loadDiagnostics({ silent }),
      ]);
    } finally {
      refreshingAll = false;
      if (!unmounted && !silent) {
        refreshAllBtn.disabled = false;
        refreshAllBtn.innerHTML = `${icon('refresh')}<span>Обновить диагностику</span>`;
      }
    }
  }

  async function handleApply() {
    if (applying || unmounted) {
      return;
    }
    applying = true;
    applyBtn.disabled = true;
    applyBtn.innerHTML =
      '<span class="spinner" aria-hidden="true"></span><span>Применение…</span>';

    try {
      const res = await api.apply();
      if (unmounted) {
        return;
      }
      if (res?.ok) {
        showToast('Сетевые правила успешно применены.', 'success');
      } else {
        const errors = Array.isArray(res?.apply?.errors) ? res.apply.errors : [];
        const msg =
          errors.length > 0
            ? `Применение завершено с ошибками: ${errors[0]}`
            : 'Применение правил завершилось с ошибками. Проверьте детали ниже.';
        showToast(msg, 'warning');
      }
      await Promise.all([
        loadStatus({ silent: true }),
        loadDiagnostics({ silent: true }),
      ]);
      if (typeof ctx.refreshStatus === 'function') {
        ctx.refreshStatus().catch(() => {});
      }
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error');
      }
    } finally {
      applying = false;
      if (!unmounted) {
        applyBtn.disabled = false;
        applyBtn.innerHTML = `${icon('play')}<span>Применить правила</span>`;
      }
    }
  }

  function showPasswordError(message) {
    if (!message) {
      passwordErrorEl.classList.add('hidden');
      passwordErrorEl.innerHTML = '';
      return;
    }
    passwordErrorEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    passwordErrorEl.classList.remove('hidden');
  }

  async function handlePasswordSubmit(event) {
    event.preventDefault();
    if (changingPassword || unmounted) {
      return;
    }

    showPasswordError('');

    const currentPassword = currentPasswordInput.value;
    const newPassword = newPasswordInput.value;
    const confirmPassword = confirmPasswordInput.value;

    if (!currentPassword) {
      showPasswordError('Введите текущий пароль администратора.');
      currentPasswordInput.focus();
      return;
    }

    if (!newPassword) {
      showPasswordError('Введите новый пароль.');
      newPasswordInput.focus();
      return;
    }

    if (newPassword !== confirmPassword) {
      showPasswordError('Новый пароль и его подтверждение не совпадают.');
      confirmPasswordInput.focus();
      return;
    }

    changingPassword = true;
    changePasswordBtn.disabled = true;
    changePasswordBtn.innerHTML =
      '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';

    try {
      await api.changePassword(currentPassword, newPassword);
      if (unmounted) {
        return;
      }

      currentPasswordInput.value = '';
      newPasswordInput.value = '';
      confirmPasswordInput.value = '';
      showPasswordError('');

      // Возвращаем поля пароля в скрытый режим после успешной смены
      for (const input of [currentPasswordInput, newPasswordInput, confirmPasswordInput]) {
        input.type = 'password';
      }
      passwordForm.querySelectorAll('[data-toggle-password]').forEach((btn) => {
        btn.innerHTML = icon('eye');
      });

      showToast(
        'Пароль администратора успешно изменён. Все прочие сессии завершены.',
        'success'
      );
    } catch (err) {
      if (!unmounted) {
        showPasswordError(formatApiError(err));
      }
    } finally {
      changingPassword = false;
      if (!unmounted) {
        changePasswordBtn.disabled = false;
        changePasswordBtn.innerHTML = `${icon('key')}<span>Изменить пароль</span>`;
      }
    }
  }

  const onRefreshAllClick = () => {
    refreshAll({ silent: false });
  };

  const onRefreshTerminalClick = () => {
    loadDiagnostics({ silent: false });
  };

  const onCopyClick = async () => {
    const section = diagData?.sections?.[activeSectionKey];
    const text = buildCopyableSectionText(section);
    if (!text) {
      showToast('Вывод выбранной секции пуст.', 'info');
      return;
    }
    const ok = await copyToClipboard(text);
    if (ok) {
      showToast('Вывод диагностики скопирован в буфер обмена.', 'success');
    } else {
      showToast('Не удалось скопировать вывод в буфер обмена.', 'error');
    }
  };

  const onTabsClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const tabBtn = target.closest('.diag-tab[data-diag-tab]');
    if (!tabBtn) {
      return;
    }
    const nextKey = tabBtn.getAttribute('data-diag-tab');
    if (nextKey && nextKey !== activeSectionKey) {
      activeSectionKey = nextKey;
      renderTerminal();
    }
  };

  const onPasswordFormClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    const toggleBtn = target.closest('[data-toggle-password]');
    if (!toggleBtn) {
      return;
    }
    const inputId = toggleBtn.getAttribute('data-toggle-password');
    if (!inputId) {
      return;
    }
    const input = /** @type {HTMLInputElement | null} */ (
      passwordForm.querySelector(`#${inputId}`)
    );
    if (!input) {
      return;
    }
    const nextType = input.type === 'password' ? 'text' : 'password';
    input.type = nextType;
    toggleBtn.innerHTML = nextType === 'password' ? icon('eye') : icon('eyeOff');
  };

  const onPasswordInput = () => {
    if (!passwordErrorEl.classList.contains('hidden')) {
      showPasswordError('');
    }
  };

  refreshAllBtn.addEventListener('click', onRefreshAllClick);
  applyBtn.addEventListener('click', handleApply);
  refreshTermBtn.addEventListener('click', onRefreshTerminalClick);
  copyBtn.addEventListener('click', onCopyClick);
  tabsEl.addEventListener('click', onTabsClick);
  passwordForm.addEventListener('submit', handlePasswordSubmit);
  passwordForm.addEventListener('click', onPasswordFormClick);
  currentPasswordInput.addEventListener('input', onPasswordInput);
  newPasswordInput.addEventListener('input', onPasswordInput);
  confirmPasswordInput.addEventListener('input', onPasswordInput);

  // Первичная загрузка данных
  loadStatus({ silent: false });
  loadDiagnostics({ silent: false });

  return {
    refresh: () => refreshAll({ silent: true }),
    unmount: () => {
      unmounted = true;
      refreshAllBtn.removeEventListener('click', onRefreshAllClick);
      applyBtn.removeEventListener('click', handleApply);
      refreshTermBtn.removeEventListener('click', onRefreshTerminalClick);
      copyBtn.removeEventListener('click', onCopyClick);
      tabsEl.removeEventListener('click', onTabsClick);
      passwordForm.removeEventListener('submit', handlePasswordSubmit);
      passwordForm.removeEventListener('click', onPasswordFormClick);
      currentPasswordInput.removeEventListener('input', onPasswordInput);
      newPasswordInput.removeEventListener('input', onPasswordInput);
      confirmPasswordInput.removeEventListener('input', onPasswordInput);
    },
  };
}
