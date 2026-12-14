/**
 * Экран «Дашборд и мониторинг» MyNet.
 * Отображает KPI, таблицу upstream-туннелей, интерактивные графики,
 * разбивку трафика по направлениям и ленту недавних инцидентов.
 */

import { api } from '../api.js';
import {
  escapeHtml,
  showToast,
  formatBytes,
  formatMbps,
  formatDuration,
  formatHandshakeAge,
  formatDateTime,
  formatRtt,
  formatPercent,
  statusBadge,
  formatApiError,
  renderEmptyState,
  renderLoadingState,
} from '../ui.js';
import { icon } from '../icons.js';
import {
  CHART_PALETTE,
  renderLineChart,
  renderBarBreakdown,
  renderSystemMetricsChart,
} from '../charts.js';

const TIME_RANGES = [
  { hours: 1, label: '1ч' },
  { hours: 6, label: '6ч' },
  { hours: 24, label: '24ч' },
  { hours: 168, label: '7д' },
  { hours: 240, label: '10д' },
];

const TUNNEL_METRICS = [
  { id: 'speed', label: 'Скорость (Мбит/с)' },
  { id: 'rtt', label: 'Задержка RTT (мс)' },
  { id: 'loss', label: 'Потери (%)' },
];

const SYSTEM_MODES = [
  { id: 'resources', label: 'RAM и Conntrack (%)' },
  { id: 'load', label: 'CPU Load Average' },
];

const INCIDENT_REASON_LABELS = {
  ping_timeout: 'Таймаут пинга',
  ping_loss: 'Потеря пинга',
  handshake_stale: 'Устарел handshake',
  handshake_timeout: 'Таймаут handshake',
  interface_down: 'Интерфейс отключён',
};

const ROUTE_ACTION_LABELS = {
  table: 'Таблица',
  direct: 'Напрямую',
  drop: 'Блокировка',
  local: 'Локальный',
};

function toFiniteNumber(value) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function toNonNegNumber(value) {
  const num = toFiniteNumber(value);
  return num !== null && num > 0 ? num : 0;
}

function formatIncidentReason(reason) {
  const key = String(reason ?? '').trim();
  if (!key) {
    return '—';
  }
  return INCIDENT_REASON_LABELS[key] || key;
}

function formatRouteSublabel(route) {
  if (!route || typeof route !== 'object') {
    return '';
  }
  if (route.kind === 'direct' || route.kind === 'local') {
    return '';
  }
  const action = String(route.action || '').trim().toLowerCase();
  return ROUTE_ACTION_LABELS[action] || '';
}

function pickRouteColor(route, idx) {
  if (route && (route.kind === 'direct' || route.id === 'direct')) {
    return '#94A3B8';
  }
  if (route && (route.kind === 'local' || route.id === 'local')) {
    return '#64748B';
  }
  return CHART_PALETTE[idx % CHART_PALETTE.length];
}

function computeTunnelsSummary(dashboard) {
  const tunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
  const summary = dashboard?.tunnels_summary;
  if (summary && typeof summary === 'object') {
    const total = toNonNegNumber(summary.total);
    const online = toNonNegNumber(summary.online);
    const offline = toNonNegNumber(summary.offline);
    const disabled = toNonNegNumber(summary.disabled);
    return { total, online, offline, disabled };
  }
  let online = 0;
  let offline = 0;
  let disabled = 0;
  for (const t of tunnels) {
    const st = String(t?.status || '').toUpperCase();
    if (st === 'ONLINE') online += 1;
    else if (st === 'OFFLINE') offline += 1;
    else if (st === 'DISABLED') disabled += 1;
  }
  return { total: tunnels.length, online, offline, disabled };
}

function renderKpiCardsHtml(dashboard) {
  const tunnelsSummary = computeTunnelsSummary(dashboard);
  const tunnelAccent =
    tunnelsSummary.offline === 0
      ? 'success'
      : tunnelsSummary.online === 0
        ? 'danger'
        : 'warning';
  const tunnelPct =
    tunnelsSummary.total > 0
      ? Math.round((tunnelsSummary.online / tunnelsSummary.total) * 100)
      : 0;

  const clients = dashboard?.clients && typeof dashboard.clients === 'object'
    ? dashboard.clients
    : {};
  const clientsOnline = toNonNegNumber(clients.online);
  const clientsTotal = toNonNegNumber(clients.total);
  const clientsPresent = toNonNegNumber(clients.present_in_amnezia);
  const clientsRemoved = toNonNegNumber(clients.removed_in_amnezia);
  const clientsIconCls = clientsRemoved > 0 ? 'kpi-icon kpi-icon-warning' : 'kpi-icon';

  const outages24h = toNonNegNumber(dashboard?.total_outages_24h);
  const incidents = Array.isArray(dashboard?.recent_incidents)
    ? dashboard.recent_incidents
    : [];
  const activeIncidentsCount = incidents.filter(
    (item) => item && (item.recovered_at === null || item.recovered_at === undefined)
  ).length;
  const outageAccent =
    outages24h === 0 && activeIncidentsCount === 0
      ? 'success'
      : activeIncidentsCount > 0 || outages24h >= 3
        ? 'danger'
        : 'warning';

  const system = dashboard?.system && typeof dashboard.system === 'object'
    ? dashboard.system
    : {};
  const load1 = toFiniteNumber(system.load1);
  const memTotalKb = toFiniteNumber(system.mem_total_kb);
  const memUsedKb = toFiniteNumber(system.mem_used_kb);
  let memPct = toFiniteNumber(system.mem_used_pct);
  if (memPct === null && memTotalKb !== null && memTotalKb > 0 && memUsedKb !== null) {
    memPct = (memUsedKb / memTotalKb) * 100;
  }
  const hasMem = memTotalKb !== null && memTotalKb > 0 && memUsedKb !== null;
  const ramText = hasMem
    ? `${formatBytes(memUsedKb * 1024)} / ${formatBytes(memTotalKb * 1024)} (${formatPercent(memPct)})`
    : '—';

  const ctCount = toFiniteNumber(system.conntrack_count);
  const ctMax = toFiniteNumber(system.conntrack_max);
  const conntrackText =
    ctCount !== null && ctMax !== null
      ? `${Math.round(ctCount).toLocaleString('ru-RU')} / ${Math.round(ctMax).toLocaleString('ru-RU')}`
      : '—';

  const ramBarCls =
    memPct !== null && memPct >= 90
      ? 'is-danger'
      : memPct !== null && memPct >= 75
        ? 'is-warning'
        : '';
  const serverIconCls =
    memPct !== null && memPct >= 90
      ? 'kpi-icon kpi-icon-danger'
      : memPct !== null && memPct >= 75
        ? 'kpi-icon kpi-icon-warning'
        : 'kpi-icon';

  return `
    <div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-label">Туннели</span>
        <span class="kpi-icon kpi-icon-${tunnelAccent}">${icon('tunnel')}</span>
      </div>
      <div class="kpi-value mono">
        <span class="text-${tunnelAccent}">${tunnelsSummary.online}</span>
        <span class="text-muted">/ ${tunnelsSummary.total}</span>
      </div>
      <div class="kpi-sub">
        <span>Офлайн: <strong class="${tunnelsSummary.offline > 0 ? 'text-danger' : 'text-primary'}">${tunnelsSummary.offline}</strong></span>
        <span class="text-muted">•</span>
        <span>Выкл: ${tunnelsSummary.disabled}</span>
      </div>
      ${
        tunnelsSummary.total > 0
          ? `<div class="kpi-bar"><div class="kpi-bar-fill is-${tunnelAccent}" style="width:${tunnelPct}%"></div></div>`
          : ''
      }
    </div>

    <div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-label">Клиенты онлайн</span>
        <span class="${clientsIconCls}">${icon('clients')}</span>
      </div>
      <div class="kpi-value mono">
        <span>${clientsOnline}</span>
        <span class="text-muted">/ ${clientsTotal}</span>
      </div>
      <div class="kpi-sub">
        <span>В Amnezia: ${clientsPresent}</span>
        ${
          clientsRemoved > 0
            ? `<span class="text-warning">• Удалены в Amnezia: ${clientsRemoved}</span>`
            : ''
        }
      </div>
    </div>

    <div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-label">Падения за 24ч</span>
        <span class="kpi-icon kpi-icon-${outageAccent}">${icon(outageAccent === 'success' ? 'shield' : 'alert')}</span>
      </div>
      <div class="kpi-value mono">
        <span class="text-${outageAccent}">${outages24h}</span>
      </div>
      <div class="kpi-sub">
        <span>Инцидентов по туннелям</span>
        ${
          activeIncidentsCount > 0
            ? `<span class="text-danger">• Активных: ${activeIncidentsCount}</span>`
            : ''
        }
      </div>
    </div>

    <div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-label">Входной сервер</span>
        <span class="${serverIconCls}">${icon('cpu')}</span>
      </div>
      <div class="kpi-value mono">
        ${load1 !== null ? `Load ${load1.toFixed(2)}` : '—'}
      </div>
      <div class="kpi-sub">
        <span class="mono">RAM: ${escapeHtml(ramText)}</span>
        <span class="mono">Conntrack: ${escapeHtml(conntrackText)}</span>
      </div>
      ${
        hasMem && memPct !== null
          ? `<div class="kpi-bar"><div class="kpi-bar-fill ${ramBarCls}" style="width:${Math.min(100, Math.max(0, memPct)).toFixed(1)}%"></div></div>`
          : ''
      }
    </div>
  `;
}

function renderTunnelsTableHtml(dashboard) {
  const tunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
  const outagesMap =
    dashboard?.outages_24h && typeof dashboard.outages_24h === 'object'
      ? dashboard.outages_24h
      : {};

  if (!tunnels.length) {
    return `
      <div class="panel-body">
        ${renderEmptyState({
          iconName: 'tunnel',
          title: 'Upstream-туннели ещё не настроены',
          description:
            'Добавьте хотя бы один AmneziaWG-туннель в разделе «Туннели», чтобы маршрутизировать трафик и отслеживать его состояние.',
          actionHtml: `<button type="button" class="btn btn-primary btn-sm" data-nav-tunnels>${icon('plus')}<span>Перейти в «Туннели»</span></button>`,
        })}
      </div>
    `;
  }

  const rowsHtml = tunnels
    .map((tunnel) => {
      const id = String(tunnel?.id || '');
      const name = String(tunnel?.name || id || 'Туннель');
      const linuxIface = String(tunnel?.linux_iface || '—');
      const status = String(tunnel?.status || 'DISABLED').toUpperCase();
      const isDisabled = status === 'DISABLED';
      const lossNum = toFiniteNumber(tunnel?.packet_loss_pct);
      const lossCls =
        lossNum === null
          ? 'text-muted'
          : lossNum >= 20
            ? 'text-danger'
            : lossNum > 0
              ? 'text-warning'
              : 'text-secondary';

      const outages = toNonNegNumber(
        tunnel?.outages_24h !== undefined ? tunnel.outages_24h : outagesMap[id]
      );
      const outagesCls = outages > 0 ? 'text-danger' : 'text-muted';

      const rxBytes = toNonNegNumber(tunnel?.rx_bytes);
      const txBytes = toNonNegNumber(tunnel?.tx_bytes);
      const totalBytes30d = toNonNegNumber(tunnel?.total_bytes);
      const trafficTitle =
        totalBytes30d > 0
          ? ` title="Накоплено за 30д: ${escapeHtml(formatBytes(totalBytes30d))}"`
          : '';

      const handshakeText = isDisabled
        ? '—'
        : formatHandshakeAge(tunnel?.handshake_age_sec);

      return `
        <tr class="${isDisabled ? 'row-disabled' : ''}">
          <td>
            <div class="cell-primary">${escapeHtml(name)}</div>
            <div class="cell-sub mono">${escapeHtml(linuxIface)}</div>
          </td>
          <td>${statusBadge(status)}</td>
          <td class="mono">${escapeHtml(formatRtt(tunnel?.rtt_ms))}</td>
          <td class="mono ${lossCls}">${escapeHtml(formatPercent(tunnel?.packet_loss_pct))}</td>
          <td class="mono">
            <div>↓ ${escapeHtml(formatMbps(tunnel?.rx_mbps))}</div>
            <div class="cell-sub">↑ ${escapeHtml(formatMbps(tunnel?.tx_mbps))}</div>
          </td>
          <td class="mono"${trafficTitle}>
            <div>↓ ${escapeHtml(formatBytes(rxBytes))}</div>
            <div class="cell-sub">↑ ${escapeHtml(formatBytes(txBytes))}</div>
          </td>
          <td class="text-secondary">${escapeHtml(handshakeText)}</td>
          <td class="mono text-right ${outagesCls}">${outages}</td>
        </tr>
      `;
    })
    .join('');

  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th>Туннель</th>
            <th>Статус</th>
            <th>Пинг</th>
            <th>Потери</th>
            <th>Скорость</th>
            <th>Трафик</th>
            <th>Handshake</th>
            <th class="text-right">Падения 24ч</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;
}

function renderIncidentsHtml(dashboard) {
  const incidents = Array.isArray(dashboard?.recent_incidents)
    ? dashboard.recent_incidents
    : [];

  if (!incidents.length) {
    return `
      <div class="panel-body">
        ${renderEmptyState({
          iconName: 'check',
          title: 'Инцидентов не зафиксировано',
          description: 'За последнее время падений upstream-туннелей не происходило.',
        })}
      </div>
    `;
  }

  const nameById = new Map();
  const tunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
  for (const t of tunnels) {
    if (t && t.id) {
      nameById.set(String(t.id), String(t.name || t.id));
    }
  }

  const rowsHtml = incidents
    .map((inc) => {
      const ifaceId = String(inc?.interface_id || '');
      const tunnelName = nameById.get(ifaceId) || ifaceId || '—';
      const reasonText = formatIncidentReason(inc?.reason);
      const startedText = formatDateTime(inc?.started_at);
      const isActive = inc?.recovered_at === null || inc?.recovered_at === undefined;
      const statusHtml = isActive
        ? '<span class="badge badge-danger"><span class="status-dot"></span>Активен</span>'
        : `<span class="mono text-secondary">${escapeHtml(formatDuration(inc?.duration_sec))}</span>`;

      return `
        <tr>
          <td>
            <div class="cell-primary">${escapeHtml(tunnelName)}</div>
          </td>
          <td class="text-secondary">${escapeHtml(reasonText)}</td>
          <td class="mono text-secondary">${escapeHtml(startedText)}</td>
          <td class="text-right">${statusHtml}</td>
        </tr>
      `;
    })
    .join('');

  return `
    <div class="table-wrap" style="max-height:360px;overflow-y:auto">
      <table class="data-table">
        <thead>
          <tr>
            <th>Туннель</th>
            <th>Причина</th>
            <th>Начало</th>
            <th class="text-right">Статус / Длит.</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;
}

function buildTunnelChartConfig(tunnelHistory, dashboard, metric, hours) {
  const tunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
  const nameById = new Map();
  const orderedIds = [];

  for (const t of tunnels) {
    if (t && t.id) {
      const id = String(t.id);
      nameById.set(id, String(t.name || id));
      if (!orderedIds.includes(id)) {
        orderedIds.push(id);
      }
    }
  }

  const pointsById = new Map();
  const rawItems = Array.isArray(tunnelHistory) ? tunnelHistory : [];
  for (const item of rawItems) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const ifaceId = String(item.interface_id || '').trim();
    if (!ifaceId) {
      continue;
    }
    if (!pointsById.has(ifaceId)) {
      pointsById.set(ifaceId, []);
    }
    pointsById.get(ifaceId).push(item);
  }

  const activeIds = [];
  for (const id of orderedIds) {
    if (pointsById.has(id)) {
      activeIds.push(id);
    }
  }
  const extraIds = Array.from(pointsById.keys())
    .filter((id) => !activeIds.includes(id))
    .sort();
  const seriesIds = [...activeIds, ...extraIds];

  const timeFormat = hours <= 24 ? 'time' : 'datetime';

  if (metric === 'rtt') {
    const series = seriesIds.map((id, idx) => ({
      name: nameById.get(id) || id,
      color: CHART_PALETTE[idx % CHART_PALETTE.length],
      points: pointsById.get(id).map((p) => ({
        ts: p.ts,
        value: toFiniteNumber(p.rtt_ms),
      })),
    }));
    return {
      series,
      height: 230,
      yUnit: 'мс',
      yMin: 0,
      yMax: null,
      decimals: 1,
      timeFormat,
      emptyText: 'Нет данных о задержке RTT за выбранный период',
    };
  }

  if (metric === 'loss') {
    const series = seriesIds.map((id, idx) => ({
      name: nameById.get(id) || id,
      color: CHART_PALETTE[idx % CHART_PALETTE.length],
      points: pointsById.get(id).map((p) => ({
        ts: p.ts,
        value: toFiniteNumber(p.packet_loss_pct),
      })),
    }));
    return {
      series,
      height: 230,
      yUnit: '%',
      yMin: 0,
      yMax: 100,
      decimals: 1,
      timeFormat,
      emptyText: 'Нет данных о потерях пакетов за выбранный период',
    };
  }

  // metric === 'speed'
  let series = [];
  if (seriesIds.length === 1) {
    const id = seriesIds[0];
    const tunnelName = nameById.get(id) || id;
    const pts = pointsById.get(id);
    series = [
      {
        name: `${tunnelName} ↓ RX`,
        color: CHART_PALETTE[0],
        points: pts.map((p) => ({
          ts: p.ts,
          value: toFiniteNumber(p.rx_mbps),
        })),
      },
      {
        name: `${tunnelName} ↑ TX`,
        color: CHART_PALETTE[1],
        points: pts.map((p) => ({
          ts: p.ts,
          value: toFiniteNumber(p.tx_mbps),
        })),
      },
    ];
  } else {
    series = seriesIds.map((id, idx) => ({
      name: nameById.get(id) || id,
      color: CHART_PALETTE[idx % CHART_PALETTE.length],
      points: pointsById.get(id).map((p) => {
        const rx = toFiniteNumber(p.rx_mbps);
        const tx = toFiniteNumber(p.tx_mbps);
        const sum = rx === null && tx === null ? null : (rx || 0) + (tx || 0);
        return { ts: p.ts, value: sum };
      }),
    }));
  }

  return {
    series,
    height: 230,
    yUnit: 'Мбит/с',
    yMin: 0,
    yMax: null,
    decimals: 2,
    timeFormat,
    emptyText: 'Нет данных о скорости туннелей за выбранный период',
  };
}

/**
 * Монтирует экран «Дашборд и мониторинг» в контейнер.
 * @param {HTMLElement} container
 * @param {{ navigate?: (view: string) => void }} [ctx]
 * @returns {{ refresh: (silent?: boolean) => Promise<void>, unmount: () => void }}
 */
export function mountDashboard(container, ctx = {}) {
  if (!container) {
    return {
      async refresh() {},
      unmount() {},
    };
  }

  const state = {
    hours: 24,
    tunnelMetric: 'speed',
    systemMode: 'resources',
    dashboard: null,
    tunnelHistory: [],
    systemHistory: [],
    hasLoaded: false,
    hasLayout: false,
    unmounted: false,
    requestSeq: 0,
  };

  let tunnelsChartHandle = null;
  let systemChartHandle = null;
  let routesChartHandle = null;
  let refreshBtnLoading = false;

  function destroyCharts() {
    if (tunnelsChartHandle && typeof tunnelsChartHandle.destroy === 'function') {
      tunnelsChartHandle.destroy();
    }
    if (systemChartHandle && typeof systemChartHandle.destroy === 'function') {
      systemChartHandle.destroy();
    }
    if (routesChartHandle && typeof routesChartHandle.destroy === 'function') {
      routesChartHandle.destroy();
    }
    tunnelsChartHandle = null;
    systemChartHandle = null;
    routesChartHandle = null;
  }

  const timeRangeButtonsHtml = TIME_RANGES.map(
    (item) =>
      `<button type="button" class="${item.hours === state.hours ? 'active' : ''}" data-hours="${item.hours}">${escapeHtml(item.label)}</button>`
  ).join('');

  container.innerHTML = `
    <div class="page-header">
      <div class="page-header-info">
        <h2 class="page-title">Дашборд и мониторинг</h2>
        <p class="page-subtitle">Состояние туннелей, трафик по направлениям и ресурсы входного сервера</p>
      </div>
      <div class="page-actions">
        <div class="time-range-tabs" role="group" aria-label="Временное окно графиков">
          ${timeRangeButtonsHtml}
        </div>
        <button type="button" class="btn btn-secondary btn-sm" data-dashboard-refresh>
          ${icon('refresh')}
          <span>Обновить</span>
        </button>
      </div>
    </div>

    <div class="alert-banner alert-banner-danger mb-4 hidden" data-dashboard-error role="alert"></div>
    <div data-dashboard-body></div>
  `;

  const errorBannerEl = /** @type {HTMLElement | null} */ (
    container.querySelector('[data-dashboard-error]')
  );
  const bodyEl = /** @type {HTMLElement | null} */ (
    container.querySelector('[data-dashboard-body]')
  );
  const refreshBtn = /** @type {HTMLButtonElement | null} */ (
    container.querySelector('[data-dashboard-refresh]')
  );

  function setErrorBanner(message) {
    if (!errorBannerEl) {
      return;
    }
    if (!message) {
      errorBannerEl.textContent = '';
      errorBannerEl.classList.add('hidden');
      return;
    }
    errorBannerEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    errorBannerEl.classList.remove('hidden');
  }

  function setRefreshButtonLoading(isLoading) {
    if (!refreshBtn || refreshBtnLoading === isLoading) {
      return;
    }
    refreshBtnLoading = isLoading;
    refreshBtn.disabled = isLoading;
    refreshBtn.innerHTML = isLoading
      ? '<span class="spinner" aria-hidden="true"></span><span>Обновление…</span>'
      : `${icon('refresh')}<span>Обновить</span>`;
  }

  function syncTimeRangeButtons() {
    container.querySelectorAll('[data-hours]').forEach((btn) => {
      const val = Number(btn.getAttribute('data-hours'));
      btn.classList.toggle('active', val === state.hours);
    });
  }

  function syncMetricTabs() {
    container.querySelectorAll('[data-tunnel-metric]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-tunnel-metric') === state.tunnelMetric
      );
    });
    container.querySelectorAll('[data-system-mode]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-system-mode') === state.systemMode
      );
    });
  }

  function ensureLayout() {
    if (!bodyEl || state.hasLayout) {
      return;
    }

    const tunnelMetricTabsHtml = TUNNEL_METRICS.map(
      (m) =>
        `<button type="button" class="${m.id === state.tunnelMetric ? 'active' : ''}" data-tunnel-metric="${m.id}">${escapeHtml(m.label)}</button>`
    ).join('');

    const systemModeTabsHtml = SYSTEM_MODES.map(
      (m) =>
        `<button type="button" class="${m.id === state.systemMode ? 'active' : ''}" data-system-mode="${m.id}">${escapeHtml(m.label)}</button>`
    ).join('');

    bodyEl.innerHTML = `
      <section class="kpi-grid" data-kpi-grid aria-label="Ключевые показатели"></section>

      <section class="panel-card mb-4" aria-label="Состояние upstream-туннелей">
        <div class="panel-header">
          <h3 class="panel-title">${icon('tunnel')}<span>Состояние upstream-туннелей</span></h3>
          <button type="button" class="btn btn-ghost btn-sm" data-nav-tunnels>
            <span>Управлять туннелями →</span>
          </button>
        </div>
        <div data-tunnels-section></div>
      </section>

      <section class="dashboard-grid" aria-label="Исторические графики">
        <div class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">${icon('activity')}<span>Скорость и качество туннелей</span></h3>
            <div class="time-range-tabs" role="group" aria-label="Метрика туннелей">
              ${tunnelMetricTabsHtml}
            </div>
          </div>
          <div class="panel-body">
            <div class="chart-box" data-chart-tunnels></div>
          </div>
        </div>

        <div class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">${icon('cpu')}<span>Ресурсы входного сервера</span></h3>
            <div class="time-range-tabs" role="group" aria-label="Режим системного графика">
              ${systemModeTabsHtml}
            </div>
          </div>
          <div class="panel-body">
            <div class="chart-box" data-chart-system></div>
          </div>
        </div>
      </section>

      <section class="dashboard-grid" aria-label="Трафик и инциденты">
        <div class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">${icon('route')}<span>Распределение трафика по направлениям</span></h3>
            <button type="button" class="btn btn-ghost btn-sm" data-nav-routes>
              <span>Маршруты →</span>
            </button>
          </div>
          <div class="panel-body">
            <div data-chart-routes></div>
          </div>
        </div>

        <div class="panel-card">
          <div class="panel-header">
            <h3 class="panel-title">${icon('warning')}<span>Последние инциденты падений туннелей</span></h3>
            <span class="badge badge-neutral" data-incidents-badge>0</span>
          </div>
          <div data-incidents-section></div>
        </div>
      </section>
    `;

    state.hasLayout = true;
  }

  function renderTunnelChart() {
    const chartEl = container.querySelector('[data-chart-tunnels]');
    if (!chartEl) {
      return;
    }
    const cfg = buildTunnelChartConfig(
      state.tunnelHistory,
      state.dashboard,
      state.tunnelMetric,
      state.hours
    );
    tunnelsChartHandle = renderLineChart(chartEl, cfg);
  }

  function renderSystemChart() {
    const chartEl = container.querySelector('[data-chart-system]');
    if (!chartEl) {
      return;
    }
    systemChartHandle = renderSystemMetricsChart(chartEl, {
      items: state.systemHistory,
      mode: state.systemMode,
      height: 230,
      timeFormat: state.hours <= 24 ? 'time' : 'datetime',
      emptyText: 'Нет системных метрик за выбранный период',
    });
  }

  function renderRoutesBreakdown() {
    const chartEl = container.querySelector('[data-chart-routes]');
    if (!chartEl) {
      return;
    }
    const routes = Array.isArray(state.dashboard?.routes)
      ? state.dashboard.routes
      : [];
    const items = routes.map((route, idx) => ({
      label: String(route?.name || route?.id || `Направление ${idx + 1}`),
      sublabel: formatRouteSublabel(route),
      bytes: Math.max(
        toNonNegNumber(route?.total_bytes),
        toNonNegNumber(route?.bytes)
      ),
      mbps: toNonNegNumber(route?.mbps),
      color: pickRouteColor(route, idx),
    }));

    routesChartHandle = renderBarBreakdown(chartEl, {
      items,
      emptyText: 'Нет данных о трафике по направлениям',
    });
  }

  function renderAllSections() {
    if (!bodyEl || !state.dashboard) {
      return;
    }

    ensureLayout();
    syncMetricTabs();

    const kpiEl = bodyEl.querySelector('[data-kpi-grid]');
    if (kpiEl) {
      kpiEl.innerHTML = renderKpiCardsHtml(state.dashboard);
    }

    const tunnelsEl = bodyEl.querySelector('[data-tunnels-section]');
    if (tunnelsEl) {
      tunnelsEl.innerHTML = renderTunnelsTableHtml(state.dashboard);
    }

    const incidentsEl = bodyEl.querySelector('[data-incidents-section]');
    if (incidentsEl) {
      incidentsEl.innerHTML = renderIncidentsHtml(state.dashboard);
    }

    const incidentsBadge = bodyEl.querySelector('[data-incidents-badge]');
    if (incidentsBadge) {
      const list = Array.isArray(state.dashboard?.recent_incidents)
        ? state.dashboard.recent_incidents
        : [];
      const activeCount = list.filter(
        (item) => item && (item.recovered_at === null || item.recovered_at === undefined)
      ).length;
      incidentsBadge.className =
        activeCount > 0 ? 'badge badge-danger' : 'badge badge-neutral';
      incidentsBadge.textContent =
        activeCount > 0 ? `Активных: ${activeCount}` : `${list.length}`;
    }

    renderTunnelChart();
    renderSystemChart();
    renderRoutesBreakdown();
  }

  async function refresh(silent = false) {
    if (state.unmounted) {
      return;
    }

    const reqId = ++state.requestSeq;
    const requestedHours = state.hours;

    if (!silent) {
      setRefreshButtonLoading(true);
      if (!state.hasLoaded && bodyEl) {
        state.hasLayout = false;
        destroyCharts();
        bodyEl.innerHTML = renderLoadingState('Загрузка данных мониторинга…');
      }
    }

    try {
      const [dashboardRes, tunnelHistRes, systemHistRes] = await Promise.all([
        api.getDashboard(),
        api.getMetricsHistory({ type: 'tunnels', hours: requestedHours }),
        api.getMetricsHistory({ type: 'system', hours: requestedHours }),
      ]);

      if (state.unmounted || reqId !== state.requestSeq) {
        return;
      }

      state.dashboard = dashboardRes && typeof dashboardRes === 'object' ? dashboardRes : {};
      state.tunnelHistory = Array.isArray(tunnelHistRes?.items) ? tunnelHistRes.items : [];
      state.systemHistory = Array.isArray(systemHistRes?.items) ? systemHistRes.items : [];
      state.hasLoaded = true;

      setErrorBanner('');
      renderAllSections();
    } catch (err) {
      if (state.unmounted || reqId !== state.requestSeq) {
        return;
      }
      if (err && err.status === 401) {
        return;
      }

      const message = formatApiError(err);
      if (!state.hasLoaded && bodyEl) {
        state.hasLayout = false;
        destroyCharts();
        setErrorBanner('');
        bodyEl.innerHTML = `
          <div class="panel-card">
            <div class="panel-body">
              ${renderEmptyState({
                iconName: 'alert',
                title: 'Не удалось загрузить дашборд',
                description: message,
                actionHtml: `<button type="button" class="btn btn-primary btn-sm" data-dashboard-retry>${icon('refresh')}<span>Повторить</span></button>`,
              })}
            </div>
          </div>
        `;
      } else {
        setErrorBanner(`Ошибка обновления данных: ${message}`);
        if (!silent) {
          showToast(message, 'error');
        }
      }
    } finally {
      if (!state.unmounted && reqId === state.requestSeq) {
        setRefreshButtonLoading(false);
      }
    }
  }

  function handleClick(event) {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }

    const hoursBtn = target.closest('[data-hours]');
    if (hoursBtn && container.contains(hoursBtn)) {
      const nextHours = Number(hoursBtn.getAttribute('data-hours'));
      if (Number.isFinite(nextHours) && nextHours > 0 && nextHours !== state.hours) {
        state.hours = nextHours;
        syncTimeRangeButtons();
        refresh(state.hasLoaded);
      }
      return;
    }

    const refreshTarget = target.closest('[data-dashboard-refresh], [data-dashboard-retry]');
    if (refreshTarget && container.contains(refreshTarget)) {
      refresh(false);
      return;
    }

    const tunnelMetricBtn = target.closest('[data-tunnel-metric]');
    if (tunnelMetricBtn && container.contains(tunnelMetricBtn)) {
      const nextMetric = tunnelMetricBtn.getAttribute('data-tunnel-metric');
      if (nextMetric && nextMetric !== state.tunnelMetric) {
        state.tunnelMetric = nextMetric;
        syncMetricTabs();
        renderTunnelChart();
      }
      return;
    }

    const systemModeBtn = target.closest('[data-system-mode]');
    if (systemModeBtn && container.contains(systemModeBtn)) {
      const nextMode = systemModeBtn.getAttribute('data-system-mode');
      if (nextMode && nextMode !== state.systemMode) {
        state.systemMode = nextMode;
        syncMetricTabs();
        renderSystemChart();
      }
      return;
    }

    const navTunnelsBtn = target.closest('[data-nav-tunnels]');
    if (navTunnelsBtn && container.contains(navTunnelsBtn)) {
      if (ctx && typeof ctx.navigate === 'function') {
        ctx.navigate('tunnels');
      }
      return;
    }

    const navRoutesBtn = target.closest('[data-nav-routes]');
    if (navRoutesBtn && container.contains(navRoutesBtn)) {
      if (ctx && typeof ctx.navigate === 'function') {
        ctx.navigate('routes');
      }
    }
  }

  container.addEventListener('click', handleClick);
  refresh(false);

  return {
    refresh,
    unmount() {
      state.unmounted = true;
      state.requestSeq += 1;
      container.removeEventListener('click', handleClick);
      destroyCharts();
      container.innerHTML = '';
    },
  };
}
