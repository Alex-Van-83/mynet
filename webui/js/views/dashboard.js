/**
 * Экран «Дашборд и мониторинг» MyNet.
 * Отображает KPI, таблицу upstream-туннелей, интерактивные графики,
 * разбивку трафика по направлениям и ленту недавних инцидентов.
 */

import { api } from '../api.js';
import {
  escapeHtml,
  showToast,
  openModal,
  formatBytes,
  formatMbps,
  formatDuration,
  formatHandshakeAge,
  formatDateTime,
  formatRtt,
  formatPercent,
  statusBadge,
  renderCascadeBadge,
  formatApiError,
  renderEmptyState,
  renderLoadingState,
} from '../ui.js';
import { icon } from '../icons.js';
import {
  CHART_PALETTE,
  renderLineChart,
  renderStackedAreaChart,
  renderBarBreakdown,
  renderSystemMetricsChart,
} from '../charts.js';

const DETAIL_RETENTION_HOURS = 240;

const TIME_RANGES = [
  { hours: 1, days: 1, label: '1ч' },
  { hours: 6, days: 1, label: '6ч' },
  { hours: 24, days: 1, label: '24ч' },
  { hours: 168, days: 7, label: '7д' },
  { hours: 720, days: 30, label: '30д' },
  { hours: 2160, days: 90, label: '90д' },
];

const ROUTE_GROUP_BY = [
  { id: 'route', label: 'По маршрутам' },
  { id: 'client', label: 'По клиентам' },
];

const ROUTE_CHART_METRICS = [
  { id: 'speed', label: 'Скорость (Мбит/с)' },
  { id: 'volume', label: 'Объём' },
];

const ROUTE_CHART_DIRS = [
  { id: 'total', label: 'Всего' },
  { id: 'rx', label: '↓ Скачано' },
  { id: 'tx', label: '↑ Отдано' },
];

const TUNNEL_GROUP_BY = [
  { id: 'table', label: 'По таблицам' },
  { id: 'tunnel', label: 'По туннелям' },
];

const TUNNEL_METRICS = [
  { id: 'speed', label: 'Скорость (Мбит/с)' },
  { id: 'volume', label: 'Объём' },
  { id: 'rtt', label: 'Задержка RTT (мс)' },
  { id: 'loss', label: 'Потери (%)' },
];

const MULTISELECT_KINDS = ['clients', 'routes', 'tunnel-clients', 'tunnel-routes'];

const SYSTEM_MODES = [
  {
    id: 'resources',
    label: 'Ресурсы (%)',
    title: 'CPU, RAM и Conntrack (%) + Сеть (%)',
  },
  {
    id: 'network',
    label: 'Сеть',
    title: 'Сетевая загрузка входного сервера (Мбит/с)',
  },
  {
    id: 'load',
    label: 'Load Avg',
    title: 'CPU Load Average (1m / 5m / 15m)',
  },
];

const NETWORK_CAPACITY_PRESETS = [100, 200, 500, 1000, 2500, 10000];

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

function pickClientColor(clientId, idx) {
  if (clientId === '__other__') {
    return '#64748B';
  }
  return CHART_PALETTE[idx % CHART_PALETTE.length];
}

function formatRouteActionTag(meta) {
  if (!meta || typeof meta !== 'object') {
    return '';
  }
  if (meta.kind === 'direct' || meta.id === 'direct') {
    return 'DIRECT';
  }
  if (meta.kind === 'local' || meta.id === 'local') {
    return 'LOCAL';
  }
  const action = String(meta.action || '').trim().toUpperCase();
  return action || '';
}

function getTimeRangeConfig(hours) {
  const num = Number(hours);
  return (
    TIME_RANGES.find((item) => item.hours === num) ||
    TIME_RANGES.find((item) => item.hours === 1) ||
    TIME_RANGES[0]
  );
}

function buildSummaryPeriodQuery(requestedHours, activeDays) {
  return requestedHours <= 48 ? { hours: requestedHours } : { days: activeDays };
}

function formatSpeedNum(mbps) {
  const num = toFiniteNumber(mbps);
  const safe = num !== null && num > 0 ? num : 0;
  return safe < 10 ? safe.toFixed(2) : safe.toFixed(1);
}

function formatSpeedPair(rxMbps, txMbps) {
  return `↓ ${formatSpeedNum(rxMbps)} / ↑ ${formatSpeedNum(txMbps)} Мбит/с`;
}

function formatBytesPair(rxBytes, txBytes) {
  return `↓ ${formatBytes(toNonNegNumber(rxBytes))} / ↑ ${formatBytes(toNonNegNumber(txBytes))}`;
}

function formatCapacityMbps(mbps) {
  const num = toFiniteNumber(mbps);
  if (num === null || num <= 0) {
    return 'Не задан';
  }
  if (num >= 1000) {
    const gbps = num / 1000;
    const isExact = Math.abs(num % 1000) < 1e-6;
    return `${gbps.toFixed(isExact ? 0 : 1)} Гбит/с`;
  }
  return `${Number(num.toFixed(1))} Мбит/с`;
}

function formatCapacitySourceLabel(source) {
  const key = String(source ?? '').trim().toLowerCase();
  if (key === 'manual') return 'вручную';
  if (key === 'env') return 'ENV';
  if (key === 'detected') return 'авто (ОС)';
  return 'не задан';
}

function computeServerNetworkPeriodStats(items, systemSnapshot, historyMeta = null) {
  const list = Array.isArray(items) ? items : [];
  const sys = systemSnapshot && typeof systemSnapshot === 'object' ? systemSnapshot : {};
  const meta = historyMeta && typeof historyMeta === 'object' ? historyMeta : {};

  let curRx = toFiniteNumber(sys.net_rx_mbps);
  let curTx = toFiniteNumber(sys.net_tx_mbps);
  if (curRx !== null && curRx < 0) curRx = 0;
  if (curTx !== null && curTx < 0) curTx = 0;

  let lastItemTs = -Infinity;
  let lastItemRx = null;
  let lastItemTx = null;
  let peakRx = null;
  let peakTx = null;
  let sumRxBytes = 0;
  let sumTxBytes = 0;

  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!item || typeof item !== 'object') continue;

    const rxRaw = toFiniteNumber(item.net_rx_mbps);
    const txRaw = toFiniteNumber(item.net_tx_mbps);
    const rx = rxRaw !== null ? Math.max(0, rxRaw) : null;
    const tx = txRaw !== null ? Math.max(0, txRaw) : null;

    if (rx !== null || tx !== null) {
      const ts = toFiniteNumber(item.ts);
      if (ts === null || ts >= lastItemTs) {
        if (ts !== null) {
          lastItemTs = ts;
        }
        lastItemRx = rx;
        lastItemTx = tx;
      }
    }
    if (rx !== null && (peakRx === null || rx > peakRx)) {
      peakRx = rx;
    }
    if (tx !== null && (peakTx === null || tx > peakTx)) {
      peakTx = tx;
    }

    sumRxBytes += toNonNegNumber(item.net_rx_bytes_delta);
    sumTxBytes += toNonNegNumber(item.net_tx_bytes_delta);
  }

  if (curRx === null && curTx === null && (lastItemRx !== null || lastItemTx !== null)) {
    curRx = lastItemRx;
    curTx = lastItemTx;
  }

  if (curRx !== null && (peakRx === null || curRx > peakRx)) {
    peakRx = curRx;
  }
  if (curTx !== null && (peakTx === null || curTx > peakTx)) {
    peakTx = curTx;
  }

  const peakDir =
    peakRx !== null || peakTx !== null ? Math.max(peakRx ?? 0, peakTx ?? 0) : null;

  const rawSysCap = toFiniteNumber(sys.net_capacity_mbps);
  const rawMetaCap = toFiniteNumber(meta.net_capacity_mbps);
  const capacityMbps =
    rawSysCap !== null && rawSysCap > 0
      ? rawSysCap
      : rawMetaCap !== null && rawMetaCap > 0
        ? rawMetaCap
        : null;

  const sysCapSource =
    typeof sys.net_capacity_source === 'string' && sys.net_capacity_source.trim()
      ? sys.net_capacity_source.trim()
      : '';
  const metaCapSource =
    typeof meta.net_capacity_source === 'string' && meta.net_capacity_source.trim()
      ? meta.net_capacity_source.trim()
      : '';
  const capacitySource =
    capacityMbps !== null
      ? sysCapSource && sysCapSource !== 'unknown'
        ? sysCapSource
        : metaCapSource && metaCapSource !== 'unknown'
          ? metaCapSource
          : 'unknown'
      : sysCapSource || metaCapSource || 'unknown';

  const iface =
    (typeof sys.net_iface === 'string' && sys.net_iface.trim()) ||
    (typeof meta.net_iface === 'string' && meta.net_iface.trim()) ||
    null;
  const source =
    (typeof sys.net_source === 'string' && sys.net_source.trim()) ||
    (typeof meta.net_source === 'string' && meta.net_source.trim()) ||
    null;

  const hasCurrent = curRx !== null || curTx !== null;
  const curPeakDir = hasCurrent ? Math.max(curRx ?? 0, curTx ?? 0) : null;

  const curUsedPct =
    capacityMbps !== null && curPeakDir !== null
      ? (curPeakDir / capacityMbps) * 100
      : null;
  const peakUsedPct =
    capacityMbps !== null && peakDir !== null
      ? (peakDir / capacityMbps) * 100
      : null;
  const freeMbps =
    capacityMbps !== null && curPeakDir !== null
      ? Math.max(0, capacityMbps - curPeakDir)
      : null;

  return {
    curRx,
    curTx,
    peakRx,
    peakTx,
    peakDir,
    sumRxBytes,
    sumTxBytes,
    capacityMbps,
    capacitySource,
    iface,
    source,
    curUsedPct,
    peakUsedPct,
    freeMbps,
  };
}

function renderServerNetworkSummaryHtml(stats) {
  const cap = stats.capacityMbps;
  const ifaceLabel = stats.iface ? `Канал (${stats.iface})` : 'Канал';
  const ifaceTitle =
    stats.source === 'amnezia'
      ? 'Источник сетевых счётчиков: контейнер Amnezia (фоллбэк)'
      : stats.source === 'host'
        ? 'Источник сетевых счётчиков: внешний интерфейс главного хоста'
        : '';

  const capValHtml =
    cap !== null
      ? `<span>${escapeHtml(formatCapacityMbps(cap))}</span>` +
        `<span class="text-muted" style="font-weight:500;font-size:11.5px;">(${escapeHtml(formatCapacitySourceLabel(stats.capacitySource))})</span>` +
        `<button type="button" class="server-net-cap-btn" data-edit-server-net-capacity title="Настроить пропускную способность канала">${icon('edit')}<span>Изменить</span></button>`
      : `<span class="text-muted">Не задан</span>` +
        `<button type="button" class="server-net-cap-btn is-unset" data-edit-server-net-capacity title="Настроить пропускную способность канала">${icon('edit')}<span>Задать канал</span></button>`;

  const hasCurrent = stats.curRx !== null || stats.curTx !== null;
  let curHtml = '<span class="text-muted">—</span>';
  if (hasCurrent) {
    let pctHtml = '';
    if (stats.curUsedPct !== null) {
      const pctCls =
        stats.curUsedPct >= 90
          ? 'text-danger'
          : stats.curUsedPct >= 75
            ? 'text-warning'
            : 'text-success';
      pctHtml = `<span class="${pctCls}">(${escapeHtml(formatPercent(stats.curUsedPct))})</span>`;
    }
    curHtml = `<span>${escapeHtml(formatSpeedPair(stats.curRx, stats.curTx))}</span>${pctHtml}`;
  }

  const hasPeak = stats.peakRx !== null || stats.peakTx !== null;
  let peakHtml = '<span class="text-muted">—</span>';
  if (hasPeak) {
    let peakPctHtml = '';
    if (stats.peakUsedPct !== null) {
      const peakPctCls =
        stats.peakUsedPct >= 90
          ? 'text-danger'
          : stats.peakUsedPct >= 75
            ? 'text-warning'
            : 'text-secondary';
      peakPctHtml = `<span class="${peakPctCls}">(${escapeHtml(formatPercent(stats.peakUsedPct))})</span>`;
    }
    peakHtml = `<span>${escapeHtml(formatSpeedPair(stats.peakRx, stats.peakTx))}</span>${peakPctHtml}`;
  }

  const freeStatHtml =
    cap !== null
      ? `
        <div class="server-net-stat">
          <span class="server-net-stat-label">Свободно</span>
          <span class="server-net-stat-val mono">${
            stats.freeMbps !== null
              ? escapeHtml(`~${formatSpeedNum(stats.freeMbps)} Мбит/с`)
              : '<span class="text-muted">—</span>'
          }</span>
        </div>
      `
      : '';

  const volumeStatHtml =
    stats.sumRxBytes + stats.sumTxBytes > 0
      ? `
        <div class="server-net-stat">
          <span class="server-net-stat-label">Объём</span>
          <span class="server-net-stat-val mono">${escapeHtml(formatBytesPair(stats.sumRxBytes, stats.sumTxBytes))}</span>
        </div>
      `
      : '';

  return `
    <div class="server-net-stat"${ifaceTitle ? ` title="${escapeHtml(ifaceTitle)}"` : ''}>
      <span class="server-net-stat-label">${escapeHtml(ifaceLabel)}</span>
      <span class="server-net-stat-val mono">${capValHtml}</span>
    </div>
    <div class="server-net-stat">
      <span class="server-net-stat-label">Сейчас</span>
      <span class="server-net-stat-val mono">${curHtml}</span>
    </div>
    <div class="server-net-stat">
      <span class="server-net-stat-label">Пик</span>
      <span class="server-net-stat-val mono">${peakHtml}</span>
    </div>
    ${freeStatHtml}
    ${volumeStatHtml}
  `;
}

function extractSystemNetworkInfo(apiRes, fallbackSystem, fallbackMeta) {
  const res = apiRes && typeof apiRes === 'object' ? apiRes : null;
  const sys = fallbackSystem && typeof fallbackSystem === 'object' ? fallbackSystem : {};
  const meta = fallbackMeta && typeof fallbackMeta === 'object' ? fallbackMeta : {};
  const rt =
    res && res.runtime && typeof res.runtime === 'object'
      ? res.runtime
      : res && res.system && typeof res.system === 'object'
        ? res.system
        : {};
  const srv = res && res.server && typeof res.server === 'object' ? res.server : {};

  const manualRaw =
    'network_capacity_mbps' in srv
      ? srv.network_capacity_mbps
      : res && 'network_capacity_mbps' in res
        ? res.network_capacity_mbps
        : sys.net_capacity_source === 'manual'
          ? sys.net_capacity_mbps
          : meta.net_capacity_source === 'manual'
            ? meta.net_capacity_mbps
            : null;
  const manualCap = toFiniteNumber(manualRaw);

  const envRaw =
    res && 'env_network_capacity_mbps' in res
      ? res.env_network_capacity_mbps
      : res && res.env && typeof res.env === 'object'
        ? (res.env.network_capacity_mbps ?? res.env.SERVER_NETWORK_CAPACITY_MBPS ?? null)
        : res && 'env_capacity_mbps' in res
          ? res.env_capacity_mbps
          : null;
  const envCap = toFiniteNumber(envRaw);

  const iface =
    (typeof rt.net_iface === 'string' && rt.net_iface.trim()) ||
    (typeof sys.net_iface === 'string' && sys.net_iface.trim()) ||
    (typeof meta.net_iface === 'string' && meta.net_iface.trim()) ||
    null;

  const netSource =
    (typeof rt.net_source === 'string' && rt.net_source.trim()) ||
    (typeof sys.net_source === 'string' && sys.net_source.trim()) ||
    (typeof meta.net_source === 'string' && meta.net_source.trim()) ||
    null;

  const linkSpeedRaw =
    'net_link_speed_mbps' in rt ? rt.net_link_speed_mbps : sys.net_link_speed_mbps;
  const linkSpeed = toFiniteNumber(linkSpeedRaw);

  const effCapRaw =
    'net_capacity_mbps' in rt
      ? rt.net_capacity_mbps
      : 'net_capacity_mbps' in sys
        ? sys.net_capacity_mbps
        : meta.net_capacity_mbps;
  const effCap = toFiniteNumber(effCapRaw);

  const capSource =
    (typeof rt.net_capacity_source === 'string' && rt.net_capacity_source.trim()) ||
    (typeof sys.net_capacity_source === 'string' && sys.net_capacity_source.trim()) ||
    (typeof meta.net_capacity_source === 'string' && meta.net_capacity_source.trim()) ||
    'unknown';

  return {
    iface,
    netSource,
    linkSpeedMbps: linkSpeed !== null && linkSpeed > 0 ? linkSpeed : null,
    manualMbps: manualCap !== null && manualCap > 0 ? manualCap : null,
    envMbps: envCap !== null && envCap > 0 ? envCap : null,
    effectiveMbps: effCap !== null && effCap > 0 ? effCap : null,
    capacitySource: capSource,
  };
}

function renderNetworkCapacityInfoHtml(info) {
  const ifaceText = info.iface
    ? `${info.iface}${
        info.netSource === 'amnezia'
          ? ' (Amnezia, фоллбэк)'
          : info.netSource === 'host'
            ? ' (хост)'
            : ''
      }`
    : 'не определён';

  const osSpeedText =
    info.linkSpeedMbps !== null
      ? formatCapacityMbps(info.linkSpeedMbps)
      : 'ОС не сообщает скорость виртуального NIC';

  const activeLimitText =
    info.effectiveMbps !== null
      ? `${formatCapacityMbps(info.effectiveMbps)} (${formatCapacitySourceLabel(info.capacitySource)})`
      : 'Не задан';

  const envRowHtml =
    info.envMbps !== null
      ? `
        <div class="flex items-center justify-between gap-2">
          <span class="text-muted">ENV (SERVER_NETWORK_CAPACITY_MBPS):</span>
          <span class="mono text-primary">${escapeHtml(formatCapacityMbps(info.envMbps))}</span>
        </div>
      `
      : '';

  return `
    <div style="display:flex;flex-direction:column;gap:5px;font-size:12.5px;">
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted">Интерфейс:</span>
        <span class="mono text-primary">${escapeHtml(ifaceText)}</span>
      </div>
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted">Скорость NIC (ОС):</span>
        <span class="mono ${info.linkSpeedMbps !== null ? 'text-primary' : 'text-secondary'}">${escapeHtml(osSpeedText)}</span>
      </div>
      ${envRowHtml}
      <div class="flex items-center justify-between gap-2">
        <span class="text-muted">Активный лимит:</span>
        <span class="mono text-primary">${escapeHtml(activeLimitText)}</span>
      </div>
    </div>
  `;
}

function buildRouteDirectory(dashboard, summaryItems, historyItems) {
  const metaById = new Map();
  const orderedIds = [];

  const register = (id, meta) => {
    const cleanId = String(id || '').trim();
    if (!cleanId) return;
    if (!orderedIds.includes(cleanId)) {
      orderedIds.push(cleanId);
    }
    const existing = metaById.get(cleanId);
    if (!existing) {
      metaById.set(cleanId, {
        id: cleanId,
        name: String(meta?.name || cleanId),
        kind: meta?.kind || (cleanId === 'direct' ? 'direct' : cleanId === 'local' ? 'local' : 'route'),
        action: meta?.action || '',
      });
    } else if ((!existing.name || existing.name === cleanId) && meta?.name) {
      existing.name = String(meta.name);
    }
  };

  const dashRoutes = Array.isArray(dashboard?.routes) ? dashboard.routes : [];
  for (const r of dashRoutes) {
    if (!r || !r.id) continue;
    register(r.id, {
      name: r.name || r.id,
      kind: r.kind,
      action: r.action,
    });
  }

  const summaries = Array.isArray(summaryItems) ? summaryItems : [];
  for (const item of summaries) {
    if (!item || !item.direction_id) continue;
    register(item.direction_id, {
      name: item.direction_name || item.direction_id,
      kind: item.kind,
      action: item.action,
    });
  }

  const history = Array.isArray(historyItems) ? historyItems : [];
  for (const item of history) {
    if (!item || !item.direction_id) continue;
    const did = String(item.direction_id);
    const defaultName =
      did === 'direct'
        ? 'Прямой выход (direct)'
        : did === 'local'
          ? 'Локальный трафик VPN (local)'
          : did;
    register(did, { name: defaultName });
  }

  // Назначаем стабильные цвета каждому направлению, чтобы график и блок распределения совпадали
  const colorById = new Map();
  let paletteIdx = 0;
  for (const id of orderedIds) {
    const meta = metaById.get(id);
    if (meta && (meta.kind === 'direct' || id === 'direct')) {
      colorById.set(id, '#94A3B8');
    } else if (meta && (meta.kind === 'local' || id === 'local')) {
      colorById.set(id, '#64748B');
    } else {
      colorById.set(id, pickRouteColor(meta, paletteIdx));
      paletteIdx += 1;
    }
  }

  return { metaById, orderedIds, colorById };
}

function buildClientDirectory(clientsList, summaryItems, historyItems, includeOther = false) {
  const metaById = new Map();
  const orderedIds = [];

  const register = (id, meta) => {
    const cleanId = String(id || '').trim();
    if (!cleanId) return;
    if (!orderedIds.includes(cleanId)) {
      orderedIds.push(cleanId);
    }
    const defaultName = cleanId === '__other__' ? 'Прочие клиенты' : cleanId;
    const existing = metaById.get(cleanId);
    if (!existing) {
      metaById.set(cleanId, {
        id: cleanId,
        name: String(meta?.name || defaultName),
        ip: String(meta?.ip || ''),
        online: Boolean(meta?.online),
        isOther: cleanId === '__other__',
      });
    } else {
      if ((!existing.name || existing.name === cleanId) && meta?.name) {
        existing.name = String(meta.name);
      }
      if (!existing.ip && meta?.ip) {
        existing.ip = String(meta.ip);
      }
      if (meta?.online && !existing.online) {
        existing.online = true;
      }
    }
  };

  const clients = Array.isArray(clientsList) ? clientsList : [];
  for (const c of clients) {
    if (!c || !c.id) continue;
    register(c.id, {
      name: c.name || c.id,
      ip: c.ip || '',
      online: Boolean(c.online),
    });
  }

  const summaries = Array.isArray(summaryItems) ? summaryItems : [];
  for (const item of summaries) {
    if (!item || !item.client_id) continue;
    const cid = String(item.client_id);
    register(cid, {
      name: item.client_name || (cid === '__other__' ? 'Прочие клиенты' : cid),
    });
  }

  const history = Array.isArray(historyItems) ? historyItems : [];
  for (const item of history) {
    if (!item || !item.client_id) continue;
    const cid = String(item.client_id);
    register(cid, {
      name: cid === '__other__' ? 'Прочие клиенты' : cid,
    });
  }

  if (includeOther && !metaById.has('__other__')) {
    register('__other__', { name: 'Прочие клиенты' });
  }

  const colorById = new Map();
  let paletteIdx = 0;
  for (const id of orderedIds) {
    if (id === '__other__') {
      colorById.set(id, '#64748B');
    } else {
      colorById.set(id, pickClientColor(id, paletteIdx));
      paletteIdx += 1;
    }
  }

  return { metaById, orderedIds, colorById };
}

function formatSelectedClientsLabel(selectedIds, clientDir) {
  if (!Array.isArray(selectedIds) || selectedIds.length === 0) {
    return 'Все клиенты';
  }
  if (selectedIds.length === 1) {
    const id = selectedIds[0];
    const meta = clientDir?.metaById?.get(id);
    return String(meta?.name || (id === '__other__' ? 'Прочие клиенты' : id));
  }
  return `Клиенты: ${selectedIds.length}`;
}

function formatSelectedRoutesLabel(selectedIds, routeDir) {
  if (!Array.isArray(selectedIds) || selectedIds.length === 0) {
    return 'Все маршруты';
  }
  if (selectedIds.length === 1) {
    const id = selectedIds[0];
    const meta = routeDir?.metaById?.get(id);
    if (meta?.name) {
      return String(meta.name);
    }
    if (id === 'direct') return 'Прямой выход (direct)';
    if (id === 'local') return 'Локальный трафик VPN (local)';
    return id;
  }
  return `Маршруты: ${selectedIds.length}`;
}

function getVolumeBucketSec(hours, granularity) {
  if (granularity === 'hourly' || granularity === 'daily') {
    return 0;
  }
  const h = Number(hours);
  if (granularity === 'raw' || (Number.isFinite(h) && h > 0 && h <= 48)) {
    if (!Number.isFinite(h) || h <= 0) return 1800;
    if (h <= 1) return 120;
    if (h <= 6) return 600;
    if (h <= 24) return 1800;
    return 3600;
  }
  return 0;
}

function bucketVolumePoints(pts, bucketSec, dir) {
  const byBucket = new Map();
  for (const p of pts) {
    const rawTs = toFiniteNumber(p.ts);
    if (rawTs === null) continue;
    const tsSec = Math.abs(rawTs) >= 1e12 ? rawTs / 1000 : rawTs;
    const bucketTs = Math.floor(tsSec / bucketSec) * bucketSec;
    const rxBytes = toNonNegNumber(p.rx_bytes);
    const txBytes = toNonNegNumber(p.tx_bytes);
    const totalBytes =
      p.total_bytes !== null && p.total_bytes !== undefined
        ? toNonNegNumber(p.total_bytes)
        : rxBytes + txBytes;

    const prev = byBucket.get(bucketTs);
    if (!prev) {
      byBucket.set(bucketTs, {
        ts: bucketTs,
        rx_bytes: rxBytes,
        tx_bytes: txBytes,
        total_bytes: totalBytes,
      });
    } else {
      prev.rx_bytes += rxBytes;
      prev.tx_bytes += txBytes;
      prev.total_bytes += totalBytes;
    }
  }

  return Array.from(byBucket.values())
    .sort((a, b) => a.ts - b.ts)
    .map((b) => {
      const value =
        dir === 'rx' ? b.rx_bytes : dir === 'tx' ? b.tx_bytes : b.total_bytes;
      return {
        ts: b.ts,
        value,
        detail: formatBytesPair(b.rx_bytes, b.tx_bytes),
      };
    });
}

function buildClientRoutesChartSeries(
  historyItems,
  dashboard,
  summaryItems,
  clientsList,
  groupBy,
  metric,
  dir,
  hours,
  granularity
) {
  const isClientMode = groupBy === 'client';
  const dirInfo = isClientMode
    ? buildClientDirectory(clientsList, summaryItems, historyItems)
    : buildRouteDirectory(dashboard, summaryItems, historyItems);
  const { metaById, orderedIds, colorById } = dirInfo;

  const pointsByGroup = new Map();
  const rawItems = Array.isArray(historyItems) ? historyItems : [];
  for (const item of rawItems) {
    if (!item || typeof item !== 'object') continue;
    const groupKey = isClientMode
      ? String(item.client_id || item.group_id || '').trim()
      : String(item.direction_id || item.group_id || '').trim();
    if (!groupKey) continue;
    if (!pointsByGroup.has(groupKey)) {
      pointsByGroup.set(groupKey, []);
    }
    pointsByGroup.get(groupKey).push(item);
  }

  const seriesIds = [];
  for (const id of orderedIds) {
    if (pointsByGroup.has(id)) {
      seriesIds.push(id);
    }
  }
  for (const id of Array.from(pointsByGroup.keys()).sort()) {
    if (!seriesIds.includes(id)) {
      seriesIds.push(id);
    }
  }

  const volumeBucketSec =
    metric === 'volume' ? getVolumeBucketSec(hours, granularity) : 0;

  return seriesIds.map((id, idx) => {
    const fallbackName = isClientMode && id === '__other__' ? 'Прочие клиенты' : id;
    const meta = metaById.get(id) || {
      id,
      name: fallbackName,
      kind: isClientMode ? 'client' : 'route',
    };
    const color =
      colorById.get(id) ||
      (isClientMode ? pickClientColor(id, idx) : pickRouteColor(meta, idx));
    const pts = pointsByGroup.get(id) || [];

    if (metric === 'volume') {
      const points =
        volumeBucketSec > 0
          ? bucketVolumePoints(pts, volumeBucketSec, dir)
          : pts.map((p) => {
              const rxBytes = toNonNegNumber(p.rx_bytes);
              const txBytes = toNonNegNumber(p.tx_bytes);
              const totalBytes =
                p.total_bytes !== null && p.total_bytes !== undefined
                  ? toNonNegNumber(p.total_bytes)
                  : rxBytes + txBytes;
              const value =
                dir === 'rx' ? rxBytes : dir === 'tx' ? txBytes : totalBytes;
              return {
                ts: p.ts,
                value,
                detail: formatBytesPair(rxBytes, txBytes),
              };
            });
      return {
        name: meta.name || fallbackName,
        color,
        points,
      };
    }

    return {
      name: meta.name || fallbackName,
      color,
      points: pts.map((p) => {
        const rx = toFiniteNumber(p.rx_mbps);
        const tx = toFiniteNumber(p.tx_mbps);
        const totalRaw = toFiniteNumber(p.total_mbps);
        const total =
          totalRaw !== null
            ? totalRaw
            : rx === null && tx === null
              ? null
              : (rx || 0) + (tx || 0);
        const value = dir === 'rx' ? rx : dir === 'tx' ? tx : total;
        return {
          ts: p.ts,
          value,
          detail: formatSpeedPair(rx, tx),
        };
      }),
    };
  });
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
  const clientsDisabled = toNonNegNumber(clients.disabled);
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
  const cpuPct = toFiniteNumber(system.cpu_pct);
  const cpuCores = toFiniteNumber(system.cpu_cores);
  const load1 = toFiniteNumber(system.load1);
  const coresSuffix =
    cpuCores !== null && cpuCores > 0 ? ` (${Math.round(cpuCores)} яд.)` : '';
  const serverPrimaryValue =
    cpuPct !== null
      ? `CPU ${formatPercent(cpuPct)}`
      : load1 !== null
        ? `Load ${load1.toFixed(2)}`
        : '—';
  const serverFirstSubLine =
    cpuPct !== null
      ? `Load: ${load1 !== null ? load1.toFixed(2) : '—'}${coresSuffix}`
      : `CPU: —${coresSuffix}`;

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

  const netRx = toFiniteNumber(system.net_rx_mbps);
  const netTx = toFiniteNumber(system.net_tx_mbps);
  const netCapRaw = toFiniteNumber(system.net_capacity_mbps);
  const netCap = netCapRaw !== null && netCapRaw > 0 ? netCapRaw : null;
  let netUsedPct = toFiniteNumber(system.net_used_pct);
  if (netUsedPct === null && netCap !== null && (netRx !== null || netTx !== null)) {
    netUsedPct = (Math.max(0, netRx ?? 0, netTx ?? 0) / netCap) * 100;
  }
  let netText = '—';
  if (netRx !== null || netTx !== null) {
    netText = `↓ ${formatSpeedNum(netRx)} / ↑ ${formatSpeedNum(netTx)} Мбит/с`;
    if (netCap !== null) {
      netText += ` (${formatPercent(netUsedPct)} от ${formatCapacityMbps(netCap)})`;
    }
  }

  const ramBarCls =
    memPct !== null && memPct >= 90
      ? 'is-danger'
      : memPct !== null && memPct >= 75
        ? 'is-warning'
        : '';
  const peakServerPct = Math.max(
    cpuPct !== null ? cpuPct : -1,
    memPct !== null ? memPct : -1,
    netUsedPct !== null ? netUsedPct : -1
  );
  const serverIconCls =
    peakServerPct >= 90
      ? 'kpi-icon kpi-icon-danger'
      : peakServerPct >= 75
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
          clientsDisabled > 0
            ? `<span class="text-muted">• Откл: ${clientsDisabled}</span>`
            : ''
        }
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
        ${escapeHtml(serverPrimaryValue)}
      </div>
      <div class="kpi-sub kpi-sub-lines">
        <span class="kpi-sub-line mono">${escapeHtml(serverFirstSubLine)}</span>
        <span class="kpi-sub-line mono">RAM: ${escapeHtml(ramText)}</span>
        <span class="kpi-sub-line mono">Conntrack: ${escapeHtml(conntrackText)}</span>
        <span class="kpi-sub-line mono">Сеть: ${escapeHtml(netText)}</span>
      </div>
      ${
        hasMem && memPct !== null
          ? `<div class="kpi-bar"><div class="kpi-bar-fill ${ramBarCls}" style="width:${Math.min(100, Math.max(0, memPct)).toFixed(1)}%"></div></div>`
          : ''
      }
    </div>
  `;
}

function renderTunnelsTreeHtml(tunnelsTree, dashboard, collapsedTableIds, periodText) {
  const dashTunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
  if (!tunnelsTree || typeof tunnelsTree !== 'object') {
    return renderTunnelsTableHtml(dashboard);
  }

  const tables = Array.isArray(tunnelsTree.tables) ? tunnelsTree.tables : [];
  const unassignedNode =
    tunnelsTree.unassigned &&
    typeof tunnelsTree.unassigned === 'object' &&
    Array.isArray(tunnelsTree.unassigned.tunnels) &&
    tunnelsTree.unassigned.tunnels.length > 0
      ? tunnelsTree.unassigned
      : null;

  if (!tables.length && !unassignedNode) {
    if (dashTunnels.length > 0) {
      return renderTunnelsTableHtml(dashboard);
    }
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

  const collapsedSet = collapsedTableIds instanceof Set ? collapsedTableIds : new Set();
  const chevronSvg =
    '<svg class="tree-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>';

  const groups = [...tables];
  if (unassignedNode) {
    groups.push(unassignedNode);
  }

  const rowsParts = [];

  for (const group of groups) {
    const groupId = String(group?.id || '').trim() || '__unassigned__';
    const isUnassigned = groupId === '__unassigned__';
    const groupName = String(group?.name || (isUnassigned ? 'Без таблицы' : groupId));
    const childTunnels = Array.isArray(group?.tunnels) ? group.tunnels : [];
    const totalCount = toNonNegNumber(
      group?.total_count !== undefined ? group.total_count : childTunnels.length
    );
    const onlineCount = toNonNegNumber(group?.online_count);
    const isTableDisabled = !isUnassigned && group?.enabled === false;
    const isTablePaused = !isUnassigned && !isTableDisabled && Boolean(group?.cascade_disabled);
    const killSwitchActive =
      !isUnassigned && !isTableDisabled && !isTablePaused && Boolean(group?.kill_switch_active);
    const isCollapsed = collapsedSet.has(groupId);

    const statusBadgeCls = isTableDisabled
      ? 'badge-disabled'
      : isTablePaused
        ? 'badge-paused'
        : totalCount === 0
          ? 'badge-neutral'
          : onlineCount === totalCount
            ? 'badge-online'
            : onlineCount === 0
              ? 'badge-danger'
              : 'badge-warning';

    const parentLossNum = toFiniteNumber(group?.packet_loss_pct);
    const parentLossCls =
      parentLossNum === null
        ? 'text-muted'
        : parentLossNum >= 20
          ? 'text-danger'
          : parentLossNum > 0
            ? 'text-warning'
            : 'text-secondary';

    const parentOutages = toNonNegNumber(group?.outages_24h);
    const parentOutagesCls = parentOutages > 0 ? 'text-danger' : 'text-muted';
    const parentRxBytes = toNonNegNumber(group?.rx_bytes);
    const parentTxBytes = toNonNegNumber(group?.tx_bytes);

    const parentRowCls = [
      'tree-row-parent',
      isCollapsed ? 'is-collapsed' : '',
      isUnassigned ? 'is-unassigned' : '',
      isTableDisabled ? 'is-disabled' : '',
      isTablePaused ? 'is-paused' : '',
      killSwitchActive ? 'is-kill-switch' : '',
    ]
      .filter(Boolean)
      .join(' ');

    const stateBadgeHtml = isTableDisabled
      ? '<span class="badge badge-disabled" title="Таблица отключена вручную"><span class="status-dot"></span>Отключена</span>'
      : isTablePaused
        ? renderCascadeBadge(group, { label: 'Пауза' })
        : killSwitchActive
          ? '<span class="badge badge-danger"><span class="status-dot"></span>Kill-Switch</span>'
          : '';

    rowsParts.push(`
      <tr class="${parentRowCls}" data-tree-toggle="${escapeHtml(groupId)}">
        <td>
          <div class="tree-parent-cell">
            <button
              type="button"
              class="tree-toggle-btn${isCollapsed ? ' is-collapsed' : ''}"
              data-tree-toggle="${escapeHtml(groupId)}"
              aria-expanded="${isCollapsed ? 'false' : 'true'}"
              aria-label="${isCollapsed ? 'Развернуть' : 'Свернуть'} ${escapeHtml(groupName)}"
            >${chevronSvg}</button>
            <span class="tree-parent-name">${escapeHtml(groupName)}</span>
            <span class="tree-parent-meta">${totalCount} тунн.</span>
            ${stateBadgeHtml}
          </div>
        </td>
        <td>
          <span class="badge ${statusBadgeCls}"><span class="status-dot"></span>${onlineCount}/${totalCount} ONLINE</span>
        </td>
        <td class="mono">${escapeHtml(formatRtt(group?.avg_rtt_ms))}</td>
        <td class="mono ${parentLossCls}">${escapeHtml(formatPercent(group?.packet_loss_pct))}</td>
        <td class="mono">
          <div>↓ ${escapeHtml(formatMbps(group?.rx_mbps))}</div>
          <div class="cell-sub">↑ ${escapeHtml(formatMbps(group?.tx_mbps))}</div>
        </td>
        <td class="mono">
          <div>↓ ${escapeHtml(formatBytes(parentRxBytes))}</div>
          <div class="cell-sub">↑ ${escapeHtml(formatBytes(parentTxBytes))}</div>
        </td>
        <td class="text-muted">—</td>
        <td class="mono text-right ${parentOutagesCls}">${parentOutages}</td>
      </tr>
    `);

    for (let idx = 0; idx < childTunnels.length; idx += 1) {
      const tunnel = childTunnels[idx];
      const id = String(tunnel?.id || '');
      const name = String(tunnel?.name || id || 'Туннель');
      const linuxIface = String(tunnel?.linux_iface || '—');
      const status = String(tunnel?.status || 'DISABLED').toUpperCase();
      const isDisabled = status === 'DISABLED';
      const isLastChild = idx === childTunnels.length - 1;

      const lossNum = toFiniteNumber(tunnel?.packet_loss_pct);
      const lossCls =
        lossNum === null
          ? 'text-muted'
          : lossNum >= 20
            ? 'text-danger'
            : lossNum > 0
              ? 'text-warning'
              : 'text-secondary';

      const outages = toNonNegNumber(tunnel?.outages_24h);
      const outagesCls = outages > 0 ? 'text-danger' : 'text-muted';
      const rxBytes = toNonNegNumber(tunnel?.rx_bytes);
      const txBytes = toNonNegNumber(tunnel?.tx_bytes);
      const handshakeText = isDisabled
        ? '—'
        : formatHandshakeAge(tunnel?.handshake_age_sec);

      const childRowCls = [
        'tree-row-child',
        isCollapsed ? 'is-collapsed' : '',
        isDisabled ? 'row-disabled' : '',
        isLastChild ? 'is-last-child' : '',
      ]
        .filter(Boolean)
        .join(' ');

      rowsParts.push(`
        <tr class="${childRowCls}" data-tree-parent="${escapeHtml(groupId)}">
          <td class="tree-child-cell">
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
          <td class="mono">
            <div>↓ ${escapeHtml(formatBytes(rxBytes))}</div>
            <div class="cell-sub">↑ ${escapeHtml(formatBytes(txBytes))}</div>
          </td>
          <td class="text-secondary">${escapeHtml(handshakeText)}</td>
          <td class="mono text-right ${outagesCls}">${outages}</td>
        </tr>
      `);
    }
  }

  return `
    <div class="table-wrap">
      <table class="data-table tunnels-tree-table">
        <thead>
          <tr>
            <th>Таблица / Туннель</th>
            <th>Статус</th>
            <th>Пинг</th>
            <th>Потери</th>
            <th>Скорость</th>
            <th>Трафик (${escapeHtml(periodText)})</th>
            <th>Handshake</th>
            <th class="text-right">Падения 24ч</th>
          </tr>
        </thead>
        <tbody>${rowsParts.join('')}</tbody>
      </table>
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

function renderActiveClientsHtml(clientsList, periodText) {
  const list = Array.isArray(clientsList) ? clientsList : [];
  const onlineClients = list
    .filter((c) => Boolean(c && c.online))
    .sort((a, b) => {
      const speedA = toNonNegNumber(a.tx_mbps) + toNonNegNumber(a.rx_mbps);
      const speedB = toNonNegNumber(b.tx_mbps) + toNonNegNumber(b.rx_mbps);
      const speedDiff = speedB - speedA;
      if (Math.abs(speedDiff) >= 1e-6) {
        return speedDiff;
      }
      const totalA =
        a.total_bytes !== null && a.total_bytes !== undefined
          ? toNonNegNumber(a.total_bytes)
          : toNonNegNumber(a.total_tx_bytes) + toNonNegNumber(a.total_rx_bytes);
      const totalB =
        b.total_bytes !== null && b.total_bytes !== undefined
          ? toNonNegNumber(b.total_bytes)
          : toNonNegNumber(b.total_tx_bytes) + toNonNegNumber(b.total_rx_bytes);
      if (totalB !== totalA) {
        return totalB - totalA;
      }
      const nameA = String(a.name || a.id || '');
      const nameB = String(b.name || b.id || '');
      return nameA.localeCompare(nameB, 'ru');
    });

  if (!onlineClients.length) {
    return `
      <div class="panel-body">
        ${renderEmptyState({
          iconName: 'clients',
          title: 'Нет активных клиентов',
          description: 'Сейчас ни один VPN-клиент не активен в сети Amnezia.',
        })}
      </div>
    `;
  }

  const rowsHtml = onlineClients
    .map((client) => {
      const name = String(client.name || client.id || 'Без имени');
      const ip = String(client.ip || '—');
      const downMbps = formatMbps(client.tx_mbps);
      const upMbps = formatMbps(client.rx_mbps);
      const downBytes = formatBytes(toNonNegNumber(client.total_tx_bytes));
      const upBytes = formatBytes(toNonNegNumber(client.total_rx_bytes));
      const handshakeText = formatHandshakeAge(client.handshake_age_sec);

      return `
        <tr>
          <td>
            <div class="active-client-cell">
              <div class="active-client-name" title="${escapeHtml(name)}">
                <span class="status-dot status-dot-online" aria-hidden="true"></span>
                <span class="truncate">${escapeHtml(name)}</span>
              </div>
              <div class="active-client-ip">${escapeHtml(ip)}</div>
            </div>
          </td>
          <td title="↓ Скачано клиентом / ↑ Отдано клиентом">
            <div class="active-client-speed">
              <div>↓ ${escapeHtml(downMbps)}</div>
              <div class="text-secondary">↑ ${escapeHtml(upMbps)}</div>
            </div>
          </td>
          <td title="↓ Скачано клиентом / ↑ Отдано клиентом">
            <div class="active-client-traffic">
              <div>↓ ${escapeHtml(downBytes)}</div>
              <div class="text-secondary">↑ ${escapeHtml(upBytes)}</div>
            </div>
          </td>
          <td class="text-secondary text-right">${escapeHtml(handshakeText)}</td>
        </tr>
      `;
    })
    .join('');

  return `
    <div class="active-clients-wrap">
      <table class="data-table active-clients-table">
        <thead>
          <tr>
            <th>Клиент</th>
            <th title="↓ Скачано клиентом / ↑ Отдано клиентом">Скорость</th>
            <th title="↓ Скачано клиентом / ↑ Отдано клиентом">Трафик (${escapeHtml(periodText)})</th>
            <th class="text-right">Handshake</th>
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

function buildTunnelsTrafficChartSeries(
  historyItems,
  tunnelsTree,
  dashboard,
  groupBy,
  metric,
  dir,
  hours,
  granularity
) {
  const isTableMode = groupBy === 'table';
  const nameById = new Map();
  const orderedIds = [];

  const register = (id, name) => {
    const cleanId = String(id || '').trim();
    if (!cleanId) return;
    if (!orderedIds.includes(cleanId)) {
      orderedIds.push(cleanId);
    }
    if (!nameById.has(cleanId) || nameById.get(cleanId) === cleanId) {
      nameById.set(cleanId, String(name || cleanId));
    }
  };

  if (isTableMode) {
    const tables = Array.isArray(tunnelsTree?.tables) ? tunnelsTree.tables : [];
    for (const tbl of tables) {
      if (tbl && tbl.id) {
        register(tbl.id, tbl.name || tbl.id);
      }
    }
  } else {
    const dashTunnels = Array.isArray(dashboard?.tunnels) ? dashboard.tunnels : [];
    for (const t of dashTunnels) {
      if (t && t.id) {
        register(t.id, t.name || t.id);
      }
    }
    const tables = Array.isArray(tunnelsTree?.tables) ? tunnelsTree.tables : [];
    for (const tbl of tables) {
      const children = Array.isArray(tbl?.tunnels) ? tbl.tunnels : [];
      for (const t of children) {
        if (t && t.id) {
          register(t.id, t.name || t.id);
        }
      }
    }
    const unassignedTunnels = Array.isArray(tunnelsTree?.unassigned?.tunnels)
      ? tunnelsTree.unassigned.tunnels
      : [];
    for (const t of unassignedTunnels) {
      if (t && t.id) {
        register(t.id, t.name || t.id);
      }
    }
  }

  const pointsByGroup = new Map();
  const rawItems = Array.isArray(historyItems) ? historyItems : [];
  for (const item of rawItems) {
    if (!item || typeof item !== 'object') continue;
    const key = isTableMode
      ? String(item.table_id || item.group_id || '').trim()
      : String(item.interface_id || item.group_id || '').trim();
    if (!key) continue;
    if (!pointsByGroup.has(key)) {
      pointsByGroup.set(key, []);
    }
    pointsByGroup.get(key).push(item);
  }

  const seriesIds = [];
  for (const id of orderedIds) {
    if (pointsByGroup.has(id)) {
      seriesIds.push(id);
    }
  }
  for (const id of Array.from(pointsByGroup.keys()).sort()) {
    if (!seriesIds.includes(id)) {
      seriesIds.push(id);
    }
  }

  const volumeBucketSec =
    metric === 'volume' ? getVolumeBucketSec(hours, granularity) : 0;

  return seriesIds.map((id, idx) => {
    const color = CHART_PALETTE[idx % CHART_PALETTE.length];
    const name = nameById.get(id) || id;
    const pts = pointsByGroup.get(id) || [];

    if (metric === 'volume') {
      const points =
        volumeBucketSec > 0
          ? bucketVolumePoints(pts, volumeBucketSec, dir)
          : pts.map((p) => {
              const rxBytes = toNonNegNumber(p.rx_bytes);
              const txBytes = toNonNegNumber(p.tx_bytes);
              const totalBytes =
                p.total_bytes !== null && p.total_bytes !== undefined
                  ? toNonNegNumber(p.total_bytes)
                  : rxBytes + txBytes;
              const value =
                dir === 'rx' ? rxBytes : dir === 'tx' ? txBytes : totalBytes;
              return {
                ts: p.ts,
                value,
                detail: formatBytesPair(rxBytes, txBytes),
              };
            });
      return {
        name,
        color,
        points,
      };
    }

    return {
      name,
      color,
      points: pts.map((p) => {
        const rx = toFiniteNumber(p.rx_mbps);
        const tx = toFiniteNumber(p.tx_mbps);
        const totalRaw = toFiniteNumber(p.total_mbps);
        const total =
          totalRaw !== null
            ? totalRaw
            : rx === null && tx === null
              ? null
              : (rx || 0) + (tx || 0);
        const value = dir === 'rx' ? rx : dir === 'tx' ? tx : total;
        return {
          ts: p.ts,
          value,
          detail: formatSpeedPair(rx, tx),
        };
      }),
    };
  });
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
    hours: 1,
    tunnelGroupBy: 'tunnel',
    tunnelMetric: 'speed',
    tunnelChartDir: 'total',
    tunnelSelectedClientIds: [],
    tunnelSelectedDirectionIds: [],
    tunnelClientSearch: '',
    tunnelRouteSearch: '',
    collapsedTableIds: new Set(),
    systemMode: 'resources',
    routeGroupBy: 'route',
    selectedClientIds: [],
    selectedDirectionIds: [],
    openDropdown: null,
    clientSearch: '',
    routeSearch: '',
    routeChartMetric: 'speed',
    routeChartDir: 'total',
    dashboard: null,
    tunnelsTree: null,
    tunnelHistory: [],
    tunnelsTrafficHistory: [],
    tunnelsTrafficGroupBy: 'tunnel',
    tunnelsTrafficGranularity: 'raw',
    systemHistory: [],
    systemHistoryMeta: null,
    clientsList: [],
    clientRoutesSummary: [],
    clientRouteHistory: [],
    clientRouteHistoryGroupBy: 'route',
    clientRouteGranularity: 'raw',
    hasOtherClientData: false,
    hasLoaded: false,
    hasLayout: false,
    unmounted: false,
    requestSeq: 0,
    clientRoutesReqSeq: 0,
    tunnelsReqSeq: 0,
  };

  let tunnelsChartHandle = null;
  let systemChartHandle = null;
  let routesChartHandle = null;
  let clientRoutesChartHandle = null;
  let refreshBtnLoading = false;
  const lastRenderedListHtml = {
    clients: '',
    routes: '',
    'tunnel-clients': '',
    'tunnel-routes': '',
  };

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
    if (clientRoutesChartHandle && typeof clientRoutesChartHandle.destroy === 'function') {
      clientRoutesChartHandle.destroy();
    }
    tunnelsChartHandle = null;
    systemChartHandle = null;
    routesChartHandle = null;
    clientRoutesChartHandle = null;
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
    const isPhysicalTunnelMetric =
      state.tunnelMetric === 'rtt' || state.tunnelMetric === 'loss';

    container.querySelectorAll('[data-tunnel-group-by]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-tunnel-group-by') === state.tunnelGroupBy
      );
    });
    const tunnelGroupWrap = container.querySelector('[data-tunnel-group-by-wrap]');
    if (tunnelGroupWrap) {
      tunnelGroupWrap.classList.toggle('hidden', isPhysicalTunnelMetric);
    }

    container.querySelectorAll('[data-tunnel-metric]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-tunnel-metric') === state.tunnelMetric
      );
    });

    container.querySelectorAll('[data-tunnel-dir]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-tunnel-dir') === state.tunnelChartDir
      );
    });
    const tunnelDirWrap = container.querySelector('[data-tunnel-dir-wrap]');
    if (tunnelDirWrap) {
      tunnelDirWrap.classList.toggle('hidden', isPhysicalTunnelMetric);
    }

    container.querySelectorAll('[data-system-mode]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-system-mode') === state.systemMode
      );
    });
    container.querySelectorAll('[data-route-group-by]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-route-group-by') === state.routeGroupBy
      );
    });
    container.querySelectorAll('[data-route-metric]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-route-metric') === state.routeChartMetric
      );
    });
    container.querySelectorAll('[data-route-dir]').forEach((btn) => {
      btn.classList.toggle(
        'active',
        btn.getAttribute('data-route-dir') === state.routeChartDir
      );
    });
  }

  function trackOtherClientPresence(summaryItems, historyItems) {
    if (state.hasOtherClientData) {
      return;
    }
    const summaries = Array.isArray(summaryItems) ? summaryItems : [];
    for (const item of summaries) {
      if (item && String(item.client_id || '') === '__other__') {
        state.hasOtherClientData = true;
        return;
      }
    }
    const history = Array.isArray(historyItems) ? historyItems : [];
    for (const item of history) {
      if (item && String(item.client_id || '') === '__other__') {
        state.hasOtherClientData = true;
        return;
      }
    }
  }

  function getClientDirectory() {
    const clientHistory =
      state.clientRouteHistoryGroupBy === 'client' ? state.clientRouteHistory : [];
    const includeOther =
      state.hasOtherClientData ||
      state.selectedClientIds.includes('__other__') ||
      state.tunnelSelectedClientIds.includes('__other__');
    return buildClientDirectory(
      state.clientsList,
      state.clientRoutesSummary,
      clientHistory,
      includeOther
    );
  }

  function getRouteDirectory() {
    const routeHistory =
      state.clientRouteHistoryGroupBy === 'route' ? state.clientRouteHistory : [];
    return buildRouteDirectory(
      state.dashboard,
      state.clientRoutesSummary,
      routeHistory
    );
  }

  function getClientOptions(selectedIds = state.selectedClientIds) {
    const dir = getClientDirectory();
    const ids = [...dir.orderedIds];
    for (const selectedId of selectedIds) {
      if (selectedId && !ids.includes(selectedId)) {
        ids.push(selectedId);
      }
    }
    return ids.map((id) => {
      const meta = dir.metaById.get(id) || {
        id,
        name: id === '__other__' ? 'Прочие клиенты' : id,
        ip: '',
        online: false,
        isOther: id === '__other__',
      };
      return {
        id,
        name: meta.name,
        sub: meta.ip || (meta.isOther ? 'прочие' : ''),
        online: Boolean(meta.online),
        isOther: Boolean(meta.isOther),
      };
    });
  }

  function getRouteOptions(selectedIds = state.selectedDirectionIds) {
    const dir = getRouteDirectory();
    const ids = [...dir.orderedIds];
    if (!ids.includes('direct')) {
      ids.push('direct');
    }
    if (!ids.includes('local')) {
      ids.push('local');
    }
    for (const selectedId of selectedIds) {
      if (selectedId && !ids.includes(selectedId)) {
        ids.push(selectedId);
      }
    }
    return ids.map((id, idx) => {
      const fallbackName =
        id === 'direct'
          ? 'Прямой выход (direct)'
          : id === 'local'
            ? 'Локальный трафик VPN (local)'
            : id;
      const meta = dir.metaById.get(id) || {
        id,
        name: fallbackName,
        kind: id === 'direct' ? 'direct' : id === 'local' ? 'local' : 'route',
        action: id === 'direct' ? 'direct' : id === 'local' ? 'local' : '',
      };
      return {
        id,
        name: meta.name || fallbackName,
        sub: formatRouteActionTag(meta),
        color: dir.colorById.get(id) || pickRouteColor(meta, idx),
      };
    });
  }

  function getMultiSelectStateInfo(kind) {
    if (kind === 'clients') {
      return {
        isClients: true,
        selectedIds: state.selectedClientIds,
        searchQuery: state.clientSearch,
      };
    }
    if (kind === 'routes') {
      return {
        isClients: false,
        selectedIds: state.selectedDirectionIds,
        searchQuery: state.routeSearch,
      };
    }
    if (kind === 'tunnel-clients') {
      return {
        isClients: true,
        selectedIds: state.tunnelSelectedClientIds,
        searchQuery: state.tunnelClientSearch,
      };
    }
    return {
      isClients: false,
      selectedIds: state.tunnelSelectedDirectionIds,
      searchQuery: state.tunnelRouteSearch,
    };
  }

  function syncDropdownOpenState() {
    for (const kind of MULTISELECT_KINDS) {
      const rootEl = container.querySelector(`[data-multiselect="${kind}"]`);
      const triggerEl = container.querySelector(`[data-multiselect-trigger="${kind}"]`);
      const dropdownEl = container.querySelector(`[data-multiselect-dropdown="${kind}"]`);
      const isOpen = state.openDropdown === kind;
      if (rootEl) {
        rootEl.classList.toggle('is-open', isOpen);
      }
      if (triggerEl) {
        triggerEl.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      }
      if (dropdownEl) {
        dropdownEl.classList.toggle('hidden', !isOpen);
      }
    }
  }

  function syncMultiSelectTrigger(kind) {
    const { isClients, selectedIds } = getMultiSelectStateInfo(kind);
    const labelText = isClients
      ? formatSelectedClientsLabel(selectedIds, getClientDirectory())
      : formatSelectedRoutesLabel(selectedIds, getRouteDirectory());
    const hasFilter = selectedIds.length > 0;

    const triggerEl = container.querySelector(`[data-multiselect-trigger="${kind}"]`);
    const labelEl = container.querySelector(`[data-multiselect-label="${kind}"]`);
    const countEl = container.querySelector(`[data-multiselect-count="${kind}"]`);
    const resetEl = /** @type {HTMLButtonElement | null} */ (
      container.querySelector(`[data-multiselect-reset="${kind}"]`)
    );

    if (labelEl) {
      labelEl.textContent = labelText;
    }
    if (triggerEl) {
      triggerEl.classList.toggle('is-filtered', hasFilter);
      triggerEl.setAttribute('title', labelText);
    }
    if (countEl) {
      countEl.textContent = hasFilter
        ? `Выбрано: ${selectedIds.length}`
        : isClients
          ? 'Все клиенты'
          : 'Все маршруты';
    }
    if (resetEl) {
      resetEl.disabled = !hasFilter;
    }
  }

  function renderMultiSelectList(kind) {
    const listEl = /** @type {HTMLElement | null} */ (
      container.querySelector(`[data-multiselect-list="${kind}"]`)
    );
    if (!listEl) {
      return;
    }

    const { isClients, selectedIds, searchQuery: rawSearch } =
      getMultiSelectStateInfo(kind);
    const options = isClients
      ? getClientOptions(selectedIds)
      : getRouteOptions(selectedIds);
    const selectedSet = new Set(selectedIds);
    const searchQuery = String(rawSearch || '')
      .trim()
      .toLowerCase();

    const searchWrapEl = container.querySelector(
      `[data-multiselect-search-wrap="${kind}"]`
    );
    if (searchWrapEl) {
      const showSearch = options.length > 6 || searchQuery.length > 0;
      searchWrapEl.classList.toggle('hidden', !showSearch);
    }

    const filtered = searchQuery
      ? options.filter((opt) => {
          const haystack = `${opt.name} ${opt.sub} ${opt.id}`.toLowerCase();
          return haystack.includes(searchQuery);
        })
      : options;

    const signature = filtered
      .map((opt) =>
        isClients
          ? `${opt.id}|${opt.name}|${opt.sub}|${opt.online ? 1 : 0}|${opt.isOther ? 1 : 0}`
          : `${opt.id}|${opt.name}|${opt.sub}|${opt.color || ''}`
      )
      .join('\n') || `__empty__:${searchQuery}`;

    if (lastRenderedListHtml[kind] === signature) {
      listEl.querySelectorAll('input[type="checkbox"]').forEach((input) => {
        if (input instanceof HTMLInputElement) {
          input.checked = selectedSet.has(input.value);
        }
      });
      return;
    }

    let html = '';
    if (!filtered.length) {
      html = `<div class="multi-select-empty">${
        searchQuery
          ? 'Ничего не найдено'
          : isClients
            ? 'Нет доступных клиентов'
            : 'Нет доступных маршрутов'
      }</div>`;
    } else {
      html = filtered
        .map((opt) => {
          const checked = selectedSet.has(opt.id) ? ' checked' : '';
          let dotHtml = '';
          if (isClients) {
            if (!opt.isOther) {
              dotHtml = `<span class="multi-select-dot ${opt.online ? 'is-online' : 'is-offline'}" title="${opt.online ? 'Онлайн' : 'Офлайн'}"></span>`;
            }
          } else if (opt.color) {
            dotHtml = `<span class="multi-select-dot" style="background:${escapeHtml(opt.color)}"></span>`;
          }
          const subHtml = opt.sub
            ? `<span class="multi-select-option-sub">${escapeHtml(opt.sub)}</span>`
            : '';
          return `
            <label class="multi-select-option" title="${escapeHtml(opt.name)}">
              <span class="multi-select-option-main">
                <input type="checkbox" data-multiselect-checkbox="${kind}" value="${escapeHtml(opt.id)}"${checked} />
                ${dotHtml}
                <span class="multi-select-option-name">${escapeHtml(opt.name)}</span>
              </span>
              ${subHtml}
            </label>
          `;
        })
        .join('');
    }

    const prevScrollTop = listEl.scrollTop;
    listEl.innerHTML = html;
    listEl.scrollTop = prevScrollTop;
    lastRenderedListHtml[kind] = signature;
  }

  function syncMultiSelects() {
    for (const kind of MULTISELECT_KINDS) {
      syncMultiSelectTrigger(kind);
      renderMultiSelectList(kind);
    }
    syncDropdownOpenState();
  }

  function ensureLayout() {
    if (!bodyEl || state.hasLayout) {
      return;
    }

    lastRenderedListHtml.clients = '';
    lastRenderedListHtml.routes = '';
    lastRenderedListHtml['tunnel-clients'] = '';
    lastRenderedListHtml['tunnel-routes'] = '';

    const tunnelGroupByTabsHtml = TUNNEL_GROUP_BY.map(
      (g) =>
        `<button type="button" class="${g.id === state.tunnelGroupBy ? 'active' : ''}" data-tunnel-group-by="${g.id}">${escapeHtml(g.label)}</button>`
    ).join('');

    const tunnelMetricTabsHtml = TUNNEL_METRICS.map(
      (m) =>
        `<button type="button" class="${m.id === state.tunnelMetric ? 'active' : ''}" data-tunnel-metric="${m.id}">${escapeHtml(m.label)}</button>`
    ).join('');

    const tunnelDirTabsHtml = ROUTE_CHART_DIRS.map(
      (d) =>
        `<button type="button" class="${d.id === state.tunnelChartDir ? 'active' : ''}" data-tunnel-dir="${d.id}">${escapeHtml(d.label)}</button>`
    ).join('');

    const systemModeTabsHtml = SYSTEM_MODES.map(
      (m) =>
        `<button type="button" class="${m.id === state.systemMode ? 'active' : ''}" data-system-mode="${m.id}"${m.title ? ` title="${escapeHtml(m.title)}"` : ''}>${escapeHtml(m.label)}</button>`
    ).join('');

    const routeGroupByTabsHtml = ROUTE_GROUP_BY.map(
      (g) =>
        `<button type="button" class="${g.id === state.routeGroupBy ? 'active' : ''}" data-route-group-by="${g.id}">${escapeHtml(g.label)}</button>`
    ).join('');

    const routeMetricTabsHtml = ROUTE_CHART_METRICS.map(
      (m) =>
        `<button type="button" class="${m.id === state.routeChartMetric ? 'active' : ''}" data-route-metric="${m.id}">${escapeHtml(m.label)}</button>`
    ).join('');

    const routeDirTabsHtml = ROUTE_CHART_DIRS.map(
      (d) =>
        `<button type="button" class="${d.id === state.routeChartDir ? 'active' : ''}" data-route-dir="${d.id}">${escapeHtml(d.label)}</button>`
    ).join('');

    const chevronSvg =
      '<svg class="multi-select-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>';
    const initialPeriodLabel = getTimeRangeConfig(state.hours).label;

    bodyEl.innerHTML = `
      <section class="kpi-grid" data-kpi-grid aria-label="Ключевые показатели"></section>

      <section class="panel-card panel-card-overflow mb-4" aria-label="Состояние upstream-туннелей">
        <div class="panel-header">
          <div class="flex items-center gap-2 flex-wrap">
            <h3 class="panel-title">${icon('tunnel')}<span>Состояние upstream-туннелей</span></h3>
            <span class="badge badge-neutral" data-tunnels-period-badge>За ${escapeHtml(initialPeriodLabel)}</span>
          </div>
          <div class="chart-controls">
            <div class="multi-select" data-multiselect="tunnel-clients">
              <button
                type="button"
                class="multi-select-trigger"
                data-multiselect-trigger="tunnel-clients"
                aria-haspopup="listbox"
                aria-expanded="false"
                aria-label="Фильтр туннелей по клиентам"
              >
                <span class="multi-select-trigger-label" data-multiselect-label="tunnel-clients">Все клиенты</span>
                ${chevronSvg}
              </button>
              <div class="multi-select-dropdown hidden" data-multiselect-dropdown="tunnel-clients" role="listbox" aria-multiselectable="true">
                <div class="multi-select-header">
                  <span class="multi-select-count" data-multiselect-count="tunnel-clients">Все клиенты</span>
                  <button type="button" class="multi-select-reset" data-multiselect-reset="tunnel-clients" disabled>Сбросить (все)</button>
                </div>
                <div class="multi-select-search hidden" data-multiselect-search-wrap="tunnel-clients">
                  <input type="text" placeholder="Поиск клиента…" data-multiselect-search="tunnel-clients" autocomplete="off" />
                </div>
                <div class="multi-select-list" data-multiselect-list="tunnel-clients"></div>
              </div>
            </div>
            <div class="multi-select" data-multiselect="tunnel-routes">
              <button
                type="button"
                class="multi-select-trigger"
                data-multiselect-trigger="tunnel-routes"
                aria-haspopup="listbox"
                aria-expanded="false"
                aria-label="Фильтр туннелей по маршрутам"
              >
                <span class="multi-select-trigger-label" data-multiselect-label="tunnel-routes">Все маршруты</span>
                ${chevronSvg}
              </button>
              <div class="multi-select-dropdown hidden" data-multiselect-dropdown="tunnel-routes" role="listbox" aria-multiselectable="true">
                <div class="multi-select-header">
                  <span class="multi-select-count" data-multiselect-count="tunnel-routes">Все маршруты</span>
                  <button type="button" class="multi-select-reset" data-multiselect-reset="tunnel-routes" disabled>Сбросить (все)</button>
                </div>
                <div class="multi-select-search hidden" data-multiselect-search-wrap="tunnel-routes">
                  <input type="text" placeholder="Поиск маршрута…" data-multiselect-search="tunnel-routes" autocomplete="off" />
                </div>
                <div class="multi-select-list" data-multiselect-list="tunnel-routes"></div>
              </div>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" data-nav-tunnels>
              <span>Управлять туннелями →</span>
            </button>
          </div>
        </div>
        <div data-tunnels-section></div>
      </section>

      <section class="dashboard-grid" aria-label="Ресурсы сервера и активные клиенты">
        <div class="panel-card">
          <div class="panel-header">
            <div class="flex items-center gap-2 flex-wrap">
              <h3 class="panel-title">${icon('cpu')}<span>Ресурсы входного сервера</span></h3>
              <span class="badge badge-neutral" data-system-period-badge>За ${escapeHtml(initialPeriodLabel)}</span>
            </div>
            <div class="time-range-tabs" role="group" aria-label="Режим системного графика">
              ${systemModeTabsHtml}
            </div>
          </div>
          <div class="panel-body">
            <div class="server-net-summary hidden" data-system-network-summary></div>
            <div class="chart-box" data-chart-system></div>
          </div>
        </div>

        <div class="panel-card">
          <div class="panel-header">
            <div class="flex items-center gap-2 flex-wrap">
              <h3 class="panel-title">${icon('clients')}<span>Активные клиенты</span></h3>
              <span class="badge badge-neutral" data-active-clients-badge>0</span>
              <span class="badge badge-neutral" data-active-clients-period-badge>За ${escapeHtml(initialPeriodLabel)}</span>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" data-nav-clients>
              <span>Клиенты →</span>
            </button>
          </div>
          <div data-active-clients-section></div>
        </div>
      </section>

      <section class="panel-card mb-4" aria-label="Скорость и качество туннелей">
        <div class="panel-header">
          <h3 class="panel-title">${icon('activity')}<span>Скорость и качество туннелей</span></h3>
          <div class="chart-controls">
            <div class="time-range-tabs" role="group" aria-label="Группировка графика туннелей" data-tunnel-group-by-wrap>
              ${tunnelGroupByTabsHtml}
            </div>
            <div class="time-range-tabs" role="group" aria-label="Метрика туннелей">
              ${tunnelMetricTabsHtml}
            </div>
            <div class="time-range-tabs" role="group" aria-label="Направление трафика туннелей" data-tunnel-dir-wrap>
              ${tunnelDirTabsHtml}
            </div>
          </div>
        </div>
        <div class="panel-body">
          <div class="chart-filter-hint hidden" data-tunnels-chart-hint></div>
          <div class="chart-box" data-chart-tunnels></div>
        </div>
      </section>

      <section class="panel-card panel-card-overflow mb-4" aria-label="Скорость и объём трафика">
        <div class="panel-header">
          <h3 class="panel-title">${icon('route')}<span>Скорость и объём трафика</span></h3>
          <div class="chart-controls">
            <div class="time-range-tabs" role="group" aria-label="Группировка графика трафика">
              ${routeGroupByTabsHtml}
            </div>
            <div class="multi-select" data-multiselect="clients">
              <button
                type="button"
                class="multi-select-trigger"
                data-multiselect-trigger="clients"
                aria-haspopup="listbox"
                aria-expanded="false"
                aria-label="Фильтр по клиентам"
              >
                <span class="multi-select-trigger-label" data-multiselect-label="clients">Все клиенты</span>
                ${chevronSvg}
              </button>
              <div class="multi-select-dropdown hidden" data-multiselect-dropdown="clients" role="listbox" aria-multiselectable="true">
                <div class="multi-select-header">
                  <span class="multi-select-count" data-multiselect-count="clients">Все клиенты</span>
                  <button type="button" class="multi-select-reset" data-multiselect-reset="clients" disabled>Сбросить (все)</button>
                </div>
                <div class="multi-select-search hidden" data-multiselect-search-wrap="clients">
                  <input type="text" placeholder="Поиск клиента…" data-multiselect-search="clients" autocomplete="off" />
                </div>
                <div class="multi-select-list" data-multiselect-list="clients"></div>
              </div>
            </div>
            <div class="multi-select" data-multiselect="routes">
              <button
                type="button"
                class="multi-select-trigger"
                data-multiselect-trigger="routes"
                aria-haspopup="listbox"
                aria-expanded="false"
                aria-label="Фильтр по маршрутам"
              >
                <span class="multi-select-trigger-label" data-multiselect-label="routes">Все маршруты</span>
                ${chevronSvg}
              </button>
              <div class="multi-select-dropdown hidden" data-multiselect-dropdown="routes" role="listbox" aria-multiselectable="true">
                <div class="multi-select-header">
                  <span class="multi-select-count" data-multiselect-count="routes">Все маршруты</span>
                  <button type="button" class="multi-select-reset" data-multiselect-reset="routes" disabled>Сбросить (все)</button>
                </div>
                <div class="multi-select-search hidden" data-multiselect-search-wrap="routes">
                  <input type="text" placeholder="Поиск маршрута…" data-multiselect-search="routes" autocomplete="off" />
                </div>
                <div class="multi-select-list" data-multiselect-list="routes"></div>
              </div>
            </div>
            <div class="time-range-tabs" role="group" aria-label="Метрика графика трафика">
              ${routeMetricTabsHtml}
            </div>
            <div class="time-range-tabs" role="group" aria-label="Направление трафика">
              ${routeDirTabsHtml}
            </div>
          </div>
        </div>
        <div class="panel-body">
          <div class="chart-box" data-chart-client-routes></div>
        </div>
      </section>

      <section class="dashboard-grid" aria-label="Трафик и инциденты">
        <div class="panel-card">
          <div class="panel-header">
            <div class="flex items-center gap-2 flex-wrap">
              <h3 class="panel-title">${icon('route')}<span data-routes-breakdown-title>Распределение трафика по маршрутам</span></h3>
              <span class="badge badge-neutral" data-routes-breakdown-scope></span>
            </div>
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

  function renderTunnelsSection() {
    if (!bodyEl) {
      return;
    }
    const rangeCfg = getTimeRangeConfig(state.hours);
    const periodLabel = rangeCfg.label;
    const badgePeriodText = `За ${periodLabel}`;
    const colPeriodText = periodLabel;

    const periodBadgeEl = bodyEl.querySelector('[data-tunnels-period-badge]');
    if (periodBadgeEl) {
      periodBadgeEl.textContent = badgePeriodText;
    }

    const tunnelsEl = bodyEl.querySelector('[data-tunnels-section]');
    if (tunnelsEl) {
      tunnelsEl.innerHTML = renderTunnelsTreeHtml(
        state.tunnelsTree,
        state.dashboard,
        state.collapsedTableIds,
        colPeriodText
      );
    }
  }

  function renderActiveClientsSection() {
    if (!bodyEl) {
      return;
    }
    const rangeCfg = getTimeRangeConfig(state.hours);
    const periodLabel = rangeCfg.label;
    const badgePeriodText = `За ${periodLabel}`;
    const colPeriodText = periodLabel;

    const list = Array.isArray(state.clientsList) ? state.clientsList : [];
    const onlineCount = list.filter((c) => Boolean(c && c.online)).length;

    const countBadgeEl = bodyEl.querySelector('[data-active-clients-badge]');
    if (countBadgeEl) {
      countBadgeEl.className =
        onlineCount > 0 ? 'badge badge-online' : 'badge badge-neutral';
      countBadgeEl.textContent = String(onlineCount);
    }

    const periodBadgeEl = bodyEl.querySelector('[data-active-clients-period-badge]');
    if (periodBadgeEl) {
      periodBadgeEl.textContent = badgePeriodText;
    }

    const activeClientsEl = bodyEl.querySelector('[data-active-clients-section]');
    if (activeClientsEl) {
      activeClientsEl.innerHTML = renderActiveClientsHtml(list, colPeriodText);
    }
  }

  function renderTunnelChart() {
    const chartEl = container.querySelector('[data-chart-tunnels]');
    if (!chartEl) {
      return;
    }

    const isPhysicalMetric =
      state.tunnelMetric === 'rtt' || state.tunnelMetric === 'loss';
    const hasTunnelFilters =
      state.tunnelSelectedClientIds.length > 0 ||
      state.tunnelSelectedDirectionIds.length > 0;

    const hintEl = container.querySelector('[data-tunnels-chart-hint]');
    if (hintEl) {
      if (isPhysicalMetric && hasTunnelFilters) {
        hintEl.innerHTML = `${icon('info')}<span>Фильтры клиентов и маршрутов не влияют на RTT и потери — показаны физические метрики каналов</span>`;
        hintEl.classList.remove('hidden');
      } else {
        hintEl.textContent = '';
        hintEl.classList.add('hidden');
      }
    }

    const detailHours = Math.min(state.hours, DETAIL_RETENTION_HOURS);

    if (isPhysicalMetric) {
      const cfg = buildTunnelChartConfig(
        state.tunnelHistory,
        state.dashboard,
        state.tunnelMetric,
        detailHours
      );
      tunnelsChartHandle = renderLineChart(chartEl, cfg);
      return;
    }

    const matchedTrafficHistory =
      state.tunnelsTrafficGroupBy === state.tunnelGroupBy
        ? state.tunnelsTrafficHistory
        : [];
    const usePhysicalSpeedFallback =
      state.tunnelMetric === 'speed' &&
      state.tunnelGroupBy === 'tunnel' &&
      !hasTunnelFilters &&
      matchedTrafficHistory.length === 0 &&
      state.tunnelHistory.length > 0;

    const effectiveItems = usePhysicalSpeedFallback
      ? state.tunnelHistory
      : matchedTrafficHistory;
    const effectiveGranularity = usePhysicalSpeedFallback
      ? 'raw'
      : state.tunnelsTrafficGranularity;
    const effectiveHours = usePhysicalSpeedFallback ? detailHours : state.hours;

    const series = buildTunnelsTrafficChartSeries(
      effectiveItems,
      state.tunnelsTree,
      state.dashboard,
      state.tunnelGroupBy,
      state.tunnelMetric,
      state.tunnelChartDir,
      effectiveHours,
      effectiveGranularity
    );

    const timeFormat =
      effectiveGranularity === 'daily'
        ? 'date'
        : effectiveHours <= 24
          ? 'time'
          : 'datetime';
    const isTableMode = state.tunnelGroupBy === 'table';

    if (state.tunnelMetric === 'volume') {
      tunnelsChartHandle = renderStackedAreaChart(chartEl, {
        series,
        height: 230,
        timeFormat,
        emptyText: isTableMode
          ? hasTunnelFilters
            ? 'Нет данных об объёме трафика по таблицам для выбранных фильтров'
            : 'Нет данных об объёме трафика по таблицам за выбранный период'
          : hasTunnelFilters
            ? 'Нет данных об объёме трафика по туннелям для выбранных фильтров'
            : 'Нет данных об объёме трафика по туннелям за выбранный период',
      });
      return;
    }

    tunnelsChartHandle = renderLineChart(chartEl, {
      series,
      height: 230,
      yUnit: 'Мбит/с',
      yMin: 0,
      yMax: null,
      decimals: 2,
      timeFormat,
      emptyText: isTableMode
        ? hasTunnelFilters
          ? 'Нет данных о скорости по таблицам для выбранных фильтров'
          : 'Нет данных о скорости по таблицам за выбранный период'
        : hasTunnelFilters
          ? 'Нет данных о скорости туннелей для выбранных фильтров'
          : 'Нет данных о скорости туннелей за выбранный период',
    });
  }

  function renderSystemChart() {
    const chartEl = container.querySelector('[data-chart-system]');
    if (!chartEl) {
      return;
    }
    const periodBadgeEl = container.querySelector('[data-system-period-badge]');
    if (periodBadgeEl) {
      if (state.hours > DETAIL_RETENTION_HOURS) {
        const maxDays = Math.floor(DETAIL_RETENTION_HOURS / 24);
        periodBadgeEl.textContent = `За ${maxDays}д (макс.)`;
        periodBadgeEl.setAttribute(
          'title',
          `Детальные системные метрики хранятся до ${DETAIL_RETENTION_HOURS}ч (${maxDays}д)`
        );
      } else {
        periodBadgeEl.textContent = `За ${getTimeRangeConfig(state.hours).label}`;
        periodBadgeEl.removeAttribute('title');
      }
    }
    const detailHours = Math.min(state.hours, DETAIL_RETENTION_HOURS);
    const timeFormat = detailHours <= 24 ? 'time' : 'datetime';
    const rawSysCap = toFiniteNumber(state.dashboard?.system?.net_capacity_mbps);
    const rawMetaCap = toFiniteNumber(state.systemHistoryMeta?.net_capacity_mbps);
    const netCapacityMbps =
      rawSysCap !== null && rawSysCap > 0
        ? rawSysCap
        : rawMetaCap !== null && rawMetaCap > 0
          ? rawMetaCap
          : null;

    const netSummaryEl = container.querySelector('[data-system-network-summary]');

    if (state.systemMode === 'network') {
      if (netSummaryEl) {
        const netStats = computeServerNetworkPeriodStats(
          state.systemHistory,
          state.dashboard?.system,
          state.systemHistoryMeta
        );
        netSummaryEl.innerHTML = renderServerNetworkSummaryHtml(netStats);
        netSummaryEl.classList.remove('hidden');
      }
      systemChartHandle = renderSystemMetricsChart(chartEl, {
        items: state.systemHistory,
        mode: 'network',
        netCapacityMbps,
        height: 215,
        timeFormat,
        emptyText: 'Нет сетевых метрик за выбранный период',
      });
      return;
    }

    if (netSummaryEl) {
      netSummaryEl.classList.add('hidden');
      netSummaryEl.innerHTML = '';
    }
    systemChartHandle = renderSystemMetricsChart(chartEl, {
      items: state.systemHistory,
      mode: state.systemMode,
      netCapacityMbps,
      height: 230,
      timeFormat,
      emptyText: 'Нет системных метрик за выбранный период',
    });
  }

  function openNetworkCapacityModal() {
    const initialInfo = extractSystemNetworkInfo(
      null,
      state.dashboard?.system,
      state.systemHistoryMeta
    );
    const initialInputValue =
      initialInfo.manualMbps !== null ? String(initialInfo.manualMbps) : '';

    const presetsHtml = NETWORK_CAPACITY_PRESETS.map((preset) => {
      const isActive =
        initialInfo.manualMbps !== null && Math.abs(initialInfo.manualMbps - preset) < 1e-6;
      return `<button type="button" class="net-preset-btn${isActive ? ' active' : ''}" data-net-preset="${preset}">${escapeHtml(formatCapacityMbps(preset))}</button>`;
    }).join('');

    const bodyHtml = `
      <div class="kv-item mb-3" data-net-cap-info>
        ${renderNetworkCapacityInfoHtml(initialInfo)}
      </div>

      <form id="modal-server-net-cap-form" novalidate>
        <div class="form-group">
          <label class="form-label" for="modal-server-net-cap">Пропускная способность канала (Мбит/с)</label>
          <input
            type="number"
            id="modal-server-net-cap"
            class="form-input mono"
            min="1"
            max="100000"
            step="any"
            placeholder="Авто (ОС / ENV)"
            value="${escapeHtml(initialInputValue)}"
          />
          <p class="form-hint">Оставьте пустым для использования ENV или автоопределения ОС. Диапазон: 1–100 000 Мбит/с.</p>
        </div>

        <div class="form-group">
          <span class="form-label">Быстрый выбор</span>
          <div class="net-preset-group" data-net-cap-presets>
            ${presetsHtml}
          </div>
        </div>

        <div class="alert-banner alert-banner-danger mt-3 hidden" data-net-cap-error role="alert"></div>
      </form>
    `;

    const footerHtml = `
      <div class="flex items-center justify-between gap-2 flex-wrap" style="width:100%">
        <button type="button" class="btn btn-ghost btn-sm" data-net-cap-reset>Сбросить на авто</button>
        <div class="flex items-center gap-2">
          <button type="button" class="btn btn-secondary" data-modal-close>Отмена</button>
          <button type="submit" form="modal-server-net-cap-form" class="btn btn-primary" data-net-cap-save>
            ${icon('check')}
            <span>Сохранить</span>
          </button>
        </div>
      </div>
    `;

    openModal({
      title: 'Пропускная способность канала',
      subtitle: 'Используется для расчёта % загрузки сети входного сервера (Full-Duplex)',
      size: 'sm',
      bodyHtml,
      footerHtml,
      onMount: ({ el, close }) => {
        const formEl = /** @type {HTMLFormElement | null} */ (
          el.querySelector('#modal-server-net-cap-form')
        );
        const infoEl = /** @type {HTMLElement | null} */ (
          el.querySelector('[data-net-cap-info]')
        );
        const inputEl = /** @type {HTMLInputElement | null} */ (
          el.querySelector('#modal-server-net-cap')
        );
        const errorEl = /** @type {HTMLElement | null} */ (
          el.querySelector('[data-net-cap-error]')
        );
        const saveBtn = /** @type {HTMLButtonElement | null} */ (
          el.querySelector('[data-net-cap-save]')
        );
        const resetBtn = /** @type {HTMLButtonElement | null} */ (
          el.querySelector('[data-net-cap-reset]')
        );
        const presetBtns = Array.from(el.querySelectorAll('[data-net-preset]'));

        let saving = false;
        let inputTouched = false;

        const setModalError = (msg) => {
          if (!errorEl) return;
          if (!msg) {
            errorEl.textContent = '';
            errorEl.classList.add('hidden');
            return;
          }
          errorEl.innerHTML = `${icon('alert')}<span>${escapeHtml(msg)}</span>`;
          errorEl.classList.remove('hidden');
        };

        const syncPresetActive = () => {
          const val = inputEl ? toFiniteNumber(inputEl.value.trim().replace(',', '.')) : null;
          for (const btn of presetBtns) {
            const presetVal = Number(btn.getAttribute('data-net-preset'));
            btn.classList.toggle(
              'active',
              val !== null && Number.isFinite(presetVal) && Math.abs(val - presetVal) < 1e-6
            );
          }
        };

        const setBusy = (busy, sourceAction) => {
          saving = busy;
          if (inputEl) inputEl.disabled = busy;
          if (saveBtn) {
            saveBtn.disabled = busy;
            saveBtn.innerHTML =
              busy && sourceAction === 'save'
                ? '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>'
                : `${icon('check')}<span>Сохранить</span>`;
          }
          if (resetBtn) {
            resetBtn.disabled = busy;
            resetBtn.textContent =
              busy && sourceAction === 'reset' ? 'Сброс…' : 'Сбросить на авто';
          }
          for (const btn of presetBtns) {
            if (btn instanceof HTMLButtonElement) {
              btn.disabled = busy;
            }
          }
        };

        const submitCapacity = async (capacityVal, sourceAction) => {
          if (saving) return;
          setModalError('');
          setBusy(true, sourceAction);

          try {
            const res = await api.updateSystemNetwork({
              network_capacity_mbps: capacityVal,
            });
            if (state.unmounted) {
              close();
              return;
            }

            const rt =
              res && res.runtime && typeof res.runtime === 'object' ? res.runtime : null;
            if (!state.dashboard || typeof state.dashboard !== 'object') {
              state.dashboard = {};
            }
            const prevSys =
              state.dashboard.system && typeof state.dashboard.system === 'object'
                ? state.dashboard.system
                : {};

            if (rt) {
              const mergedSys = { ...prevSys, ...rt };
              if (!('net_used_pct' in rt)) {
                const effCap = toFiniteNumber(mergedSys.net_capacity_mbps);
                const rx = toFiniteNumber(mergedSys.net_rx_mbps);
                const tx = toFiniteNumber(mergedSys.net_tx_mbps);
                mergedSys.net_used_pct =
                  effCap !== null && effCap > 0 && (rx !== null || tx !== null)
                    ? (Math.max(0, rx ?? 0, tx ?? 0) / effCap) * 100
                    : null;
              }
              state.dashboard.system = mergedSys;
            } else {
              const rx = toFiniteNumber(prevSys.net_rx_mbps);
              const tx = toFiniteNumber(prevSys.net_tx_mbps);
              const nextPct =
                capacityVal !== null && (rx !== null || tx !== null)
                  ? (Math.max(0, rx ?? 0, tx ?? 0) / capacityVal) * 100
                  : null;
              state.dashboard.system = {
                ...prevSys,
                net_capacity_mbps: capacityVal,
                net_capacity_source: capacityVal !== null ? 'manual' : 'unknown',
                net_used_pct: nextPct,
              };
            }

            const updatedSys = state.dashboard.system;
            state.systemHistoryMeta = {
              net_iface: updatedSys.net_iface ?? state.systemHistoryMeta?.net_iface ?? null,
              net_source: updatedSys.net_source ?? state.systemHistoryMeta?.net_source ?? null,
              net_capacity_mbps:
                'net_capacity_mbps' in updatedSys
                  ? updatedSys.net_capacity_mbps
                  : capacityVal,
              net_capacity_source:
                updatedSys.net_capacity_source ??
                (capacityVal !== null ? 'manual' : 'unknown'),
            };

            if (state.hasLayout) {
              const kpiEl = bodyEl ? bodyEl.querySelector('[data-kpi-grid]') : null;
              if (kpiEl) {
                kpiEl.innerHTML = renderKpiCardsHtml(state.dashboard);
              }
              renderSystemChart();
            }

            close();

            if (capacityVal === null) {
              const effCap = toFiniteNumber(updatedSys.net_capacity_mbps);
              if (effCap !== null && effCap > 0) {
                showToast(
                  `Включено автоопределение канала: ${formatCapacityMbps(effCap)} (${formatCapacitySourceLabel(updatedSys.net_capacity_source)})`,
                  'success'
                );
              } else {
                showToast('Ручной лимит канала сброшен (автоопределение)', 'success');
              }
            } else {
              showToast(
                `Пропускная способность канала сохранена: ${formatCapacityMbps(capacityVal)}`,
                'success'
              );
            }
          } catch (err) {
            if (err && err.status === 401) {
              close();
              return;
            }
            if (!el.isConnected) {
              return;
            }
            setModalError(formatApiError(err));
            setBusy(false, sourceAction);
          }
        };

        if (inputEl) {
          inputEl.addEventListener('input', () => {
            inputTouched = true;
            setModalError('');
            syncPresetActive();
          });
        }

        el.addEventListener('click', (ev) => {
          const t = ev.target;
          if (!(t instanceof Element)) return;

          const presetBtn = t.closest('[data-net-preset]');
          if (presetBtn && el.contains(presetBtn)) {
            const presetVal = presetBtn.getAttribute('data-net-preset');
            if (presetVal && inputEl) {
              inputTouched = true;
              inputEl.value = presetVal;
              setModalError('');
              syncPresetActive();
            }
            return;
          }

          const resetTarget = t.closest('[data-net-cap-reset]');
          if (resetTarget && el.contains(resetTarget)) {
            inputTouched = true;
            if (inputEl) {
              inputEl.value = '';
            }
            syncPresetActive();
            submitCapacity(null, 'reset');
          }
        });

        if (formEl) {
          formEl.addEventListener('submit', (ev) => {
            ev.preventDefault();
            if (inputEl && inputEl.validity && inputEl.validity.badInput) {
              setModalError(
                'Укажите корректное число от 1 до 100 000 Мбит/с либо оставьте поле пустым для автоопределения.'
              );
              inputEl.focus();
              return;
            }
            const raw = inputEl ? inputEl.value.trim() : '';
            if (!raw) {
              submitCapacity(null, 'save');
              return;
            }
            const parsed = Number(raw.replace(',', '.'));
            if (!Number.isFinite(parsed) || parsed < 1 || parsed > 100000) {
              setModalError(
                'Укажите число от 1 до 100 000 Мбит/с либо оставьте поле пустым для автоопределения.'
              );
              if (inputEl) {
                inputEl.focus();
              }
              return;
            }
            submitCapacity(parsed, 'save');
          });
        }

        // Фоновое уточнение параметров (интерфейс, скорость ОС, ENV) из GET /api/system/network
        api
          .getSystemNetwork()
          .then((netRes) => {
            if (!el.isConnected || state.unmounted) {
              return;
            }
            const freshInfo = extractSystemNetworkInfo(
              netRes,
              state.dashboard?.system,
              state.systemHistoryMeta
            );
            if (infoEl) {
              infoEl.innerHTML = renderNetworkCapacityInfoHtml(freshInfo);
            }
            if (!inputTouched && !saving && inputEl) {
              inputEl.value =
                freshInfo.manualMbps !== null ? String(freshInfo.manualMbps) : '';
              syncPresetActive();
            }
          })
          .catch(() => {
            // При недоступности эндпоинта оставляем уже отображённые данные из state.dashboard.system
          });

        if (inputEl) {
          inputEl.focus();
        }
      },
    });
  }

  function renderClientRoutesChart() {
    const chartEl = container.querySelector('[data-chart-client-routes]');
    if (!chartEl) {
      return;
    }
    const historyItems =
      state.clientRouteHistoryGroupBy === state.routeGroupBy
        ? state.clientRouteHistory
        : [];
    const series = buildClientRoutesChartSeries(
      historyItems,
      state.dashboard,
      state.clientRoutesSummary,
      state.clientsList,
      state.routeGroupBy,
      state.routeChartMetric,
      state.routeChartDir,
      state.hours,
      state.clientRouteGranularity
    );
    const timeFormat =
      state.clientRouteGranularity === 'daily'
        ? 'date'
        : state.hours <= 24
          ? 'time'
          : 'datetime';
    const isClientMode = state.routeGroupBy === 'client';

    if (state.routeChartMetric === 'volume') {
      clientRoutesChartHandle = renderStackedAreaChart(chartEl, {
        series,
        height: 250,
        timeFormat,
        emptyText: isClientMode
          ? 'Нет данных об объёме трафика по клиентам за выбранный период'
          : 'Нет данных об объёме трафика по маршрутам за выбранный период',
      });
    } else {
      clientRoutesChartHandle = renderLineChart(chartEl, {
        series,
        height: 250,
        yUnit: 'Мбит/с',
        yMin: 0,
        yMax: null,
        decimals: 2,
        timeFormat,
        emptyText: isClientMode
          ? 'Нет данных о скорости по клиентам за выбранный период'
          : 'Нет данных о скорости по маршрутам за выбранный период',
      });
    }
  }

  function renderRoutesBreakdown() {
    const chartEl = container.querySelector('[data-chart-routes]');
    if (!chartEl) {
      return;
    }

    const isClientMode = state.routeGroupBy === 'client';
    const titleEl = container.querySelector('[data-routes-breakdown-title]');
    if (titleEl) {
      titleEl.textContent = isClientMode
        ? 'Распределение трафика по клиентам'
        : 'Распределение трафика по маршрутам';
    }

    const clientDir = getClientDirectory();
    const routeDir = getRouteDirectory();

    const rangeCfg = getTimeRangeConfig(state.hours);
    const periodText = `За ${rangeCfg.label}`;
    const clientLabel = formatSelectedClientsLabel(state.selectedClientIds, clientDir);
    const routeLabel = formatSelectedRoutesLabel(state.selectedDirectionIds, routeDir);

    const scopeEl = container.querySelector('[data-routes-breakdown-scope]');
    if (scopeEl) {
      scopeEl.textContent = `${periodText} · ${clientLabel} · ${routeLabel}`;
    }

    const summaryList = Array.isArray(state.clientRoutesSummary)
      ? state.clientRoutesSummary
      : [];
    const hasAnyFilter =
      state.selectedClientIds.length > 0 || state.selectedDirectionIds.length > 0;

    if (isClientMode) {
      const aggregatedByClient = new Map();
      for (const item of summaryList) {
        if (!item || !item.client_id) continue;
        const cid = String(item.client_id);
        const prev = aggregatedByClient.get(cid);
        const rxBytes = toNonNegNumber(item.rx_bytes);
        const txBytes = toNonNegNumber(item.tx_bytes);
        const totalBytes =
          item.total_bytes !== null && item.total_bytes !== undefined
            ? toNonNegNumber(item.total_bytes)
            : rxBytes + txBytes;
        const rxMbps = toNonNegNumber(item.rx_mbps);
        const txMbps = toNonNegNumber(item.tx_mbps);
        const totalMbps =
          item.total_mbps !== null && item.total_mbps !== undefined
            ? toNonNegNumber(item.total_mbps)
            : rxMbps + txMbps;
        const defaultName = cid === '__other__' ? 'Прочие клиенты' : cid;

        if (!prev) {
          aggregatedByClient.set(cid, {
            client_id: cid,
            client_name: clientDir.metaById.get(cid)?.name || item.client_name || defaultName,
            rx_bytes: rxBytes,
            tx_bytes: txBytes,
            total_bytes: totalBytes,
            rx_mbps: rxMbps,
            tx_mbps: txMbps,
            total_mbps: totalMbps,
          });
        } else {
          prev.rx_bytes += rxBytes;
          prev.tx_bytes += txBytes;
          prev.total_bytes += totalBytes;
          prev.rx_mbps += rxMbps;
          prev.tx_mbps += txMbps;
          prev.total_mbps += totalMbps;
        }
      }

      const orderedSummary = [];
      for (const id of clientDir.orderedIds) {
        if (aggregatedByClient.has(id)) {
          orderedSummary.push(aggregatedByClient.get(id));
        }
      }
      for (const [id, val] of aggregatedByClient.entries()) {
        if (!clientDir.orderedIds.includes(id)) {
          orderedSummary.push(val);
        }
      }

      const items = orderedSummary.map((entry, idx) => ({
        label: String(
          entry.client_name ||
            (entry.client_id === '__other__' ? 'Прочие клиенты' : entry.client_id) ||
            `Клиент ${idx + 1}`
        ),
        sublabel: formatBytesPair(entry.rx_bytes, entry.tx_bytes),
        bytes: entry.total_bytes,
        mbps: entry.total_mbps,
        color:
          clientDir.colorById.get(entry.client_id) ||
          pickClientColor(entry.client_id, idx),
      }));

      routesChartHandle = renderBarBreakdown(chartEl, {
        items,
        emptyText: hasAnyFilter
          ? 'Нет данных о трафике по клиентам для выбранных фильтров'
          : 'Нет данных о трафике по клиентам за выбранный период',
      });
      return;
    }

    const { metaById, orderedIds, colorById } = routeDir;

    if (summaryList.length > 0 || hasAnyFilter || state.hours <= 48) {
      const aggregatedByDir = new Map();
      for (const item of summaryList) {
        if (!item || !item.direction_id) continue;
        const did = String(item.direction_id);
        const prev = aggregatedByDir.get(did);
        const rxBytes = toNonNegNumber(item.rx_bytes);
        const txBytes = toNonNegNumber(item.tx_bytes);
        const totalBytes =
          item.total_bytes !== null && item.total_bytes !== undefined
            ? toNonNegNumber(item.total_bytes)
            : rxBytes + txBytes;
        const rxMbps = toNonNegNumber(item.rx_mbps);
        const txMbps = toNonNegNumber(item.tx_mbps);
        const totalMbps =
          item.total_mbps !== null && item.total_mbps !== undefined
            ? toNonNegNumber(item.total_mbps)
            : rxMbps + txMbps;

        if (!prev) {
          aggregatedByDir.set(did, {
            direction_id: did,
            direction_name: item.direction_name || metaById.get(did)?.name || did,
            kind: item.kind || metaById.get(did)?.kind || 'route',
            rx_bytes: rxBytes,
            tx_bytes: txBytes,
            total_bytes: totalBytes,
            rx_mbps: rxMbps,
            tx_mbps: txMbps,
            total_mbps: totalMbps,
          });
        } else {
          prev.rx_bytes += rxBytes;
          prev.tx_bytes += txBytes;
          prev.total_bytes += totalBytes;
          prev.rx_mbps += rxMbps;
          prev.tx_mbps += txMbps;
          prev.total_mbps += totalMbps;
        }
      }

      const orderedSummary = [];
      for (const id of orderedIds) {
        if (aggregatedByDir.has(id)) {
          orderedSummary.push(aggregatedByDir.get(id));
        }
      }
      for (const [id, val] of aggregatedByDir.entries()) {
        if (!orderedIds.includes(id)) {
          orderedSummary.push(val);
        }
      }

      const items = orderedSummary.map((entry, idx) => ({
        label: String(entry.direction_name || entry.direction_id || `Направление ${idx + 1}`),
        sublabel: formatBytesPair(entry.rx_bytes, entry.tx_bytes),
        bytes: entry.total_bytes,
        mbps: entry.total_mbps,
        color:
          colorById.get(entry.direction_id) ||
          pickRouteColor({ id: entry.direction_id, kind: entry.kind }, idx),
      }));

      routesChartHandle = renderBarBreakdown(chartEl, {
        items,
        emptyText: hasAnyFilter
          ? 'Нет данных о трафике по маршрутам для выбранных фильтров'
          : 'Нет данных о трафике по маршрутам за выбранный период',
      });
      return;
    }

    // Фоллбэк на dashboard.routes при отсутствии данных clientRoutesSummary без фильтров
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
      color: colorById.get(String(route?.id || '')) || pickRouteColor(route, idx),
    }));

    routesChartHandle = renderBarBreakdown(chartEl, {
      items,
      emptyText: 'Нет данных о трафике по маршрутам',
    });
  }

  function renderAllSections() {
    if (!bodyEl || !state.dashboard) {
      return;
    }

    ensureLayout();
    syncMetricTabs();
    syncMultiSelects();

    const kpiEl = bodyEl.querySelector('[data-kpi-grid]');
    if (kpiEl) {
      kpiEl.innerHTML = renderKpiCardsHtml(state.dashboard);
    }

    renderTunnelsSection();
    renderActiveClientsSection();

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
    renderClientRoutesChart();
    renderRoutesBreakdown();
  }

  function buildClientRoutesRequestParams(requestedHours, activeDays) {
    const clientIdsParam = state.selectedClientIds.length
      ? state.selectedClientIds
      : undefined;
    const directionIdsParam = state.selectedDirectionIds.length
      ? state.selectedDirectionIds
      : undefined;

    return {
      summaryParams: {
        client_id: clientIdsParam,
        direction_id: directionIdsParam,
        ...buildSummaryPeriodQuery(requestedHours, activeDays),
      },
      historyParams: {
        type: 'client_routes',
        group_by: state.routeGroupBy,
        client_id: clientIdsParam,
        direction_id: directionIdsParam,
        ...buildSummaryPeriodQuery(requestedHours, activeDays),
      },
    };
  }

  async function refreshClientRoutesOnly() {
    if (state.unmounted) {
      return;
    }
    const crSeq = ++state.clientRoutesReqSeq;
    const requestedHours = state.hours;
    const requestedGroupBy = state.routeGroupBy;
    const rangeCfg = getTimeRangeConfig(requestedHours);
    const activeDays = rangeCfg.days;
    const { summaryParams, historyParams } = buildClientRoutesRequestParams(
      requestedHours,
      activeDays
    );

    try {
      const [summaryRes, histRes] = await Promise.all([
        api
          .getMetricsClientRoutes(summaryParams)
          .catch(() => ({ items: [] })),
        api
          .getMetricsHistory(historyParams)
          .catch(() => ({ items: [], granularity: 'raw', group_by: requestedGroupBy })),
      ]);

      if (state.unmounted || crSeq !== state.clientRoutesReqSeq) {
        return;
      }

      state.clientRoutesSummary = Array.isArray(summaryRes?.items) ? summaryRes.items : [];
      state.clientRouteHistory = Array.isArray(histRes?.items) ? histRes.items : [];
      state.clientRouteHistoryGroupBy = String(histRes?.group_by || requestedGroupBy);
      state.clientRouteGranularity = String(histRes?.granularity || 'raw');
      trackOtherClientPresence(state.clientRoutesSummary, state.clientRouteHistory);

      if (state.hasLayout) {
        syncMultiSelects();
        renderClientRoutesChart();
        renderRoutesBreakdown();
      }
    } catch (_err) {
      // Ошибки перехватываются индивидуальными .catch выше
    }
  }

  function buildTunnelsRequestParams(requestedHours, activeDays) {
    const clientIdsParam = state.tunnelSelectedClientIds.length
      ? state.tunnelSelectedClientIds
      : undefined;
    const directionIdsParam = state.tunnelSelectedDirectionIds.length
      ? state.tunnelSelectedDirectionIds
      : undefined;

    return {
      treeParams: {
        client_id: clientIdsParam,
        direction_id: directionIdsParam,
        ...buildSummaryPeriodQuery(requestedHours, activeDays),
      },
      historyParams: {
        type: 'tunnels_traffic',
        group_by: state.tunnelGroupBy,
        client_id: clientIdsParam,
        direction_id: directionIdsParam,
        ...buildSummaryPeriodQuery(requestedHours, activeDays),
      },
    };
  }

  async function refreshTunnelsOnly() {
    if (state.unmounted) {
      return;
    }
    const tSeq = ++state.tunnelsReqSeq;
    const requestedHours = state.hours;
    const requestedGroupBy = state.tunnelGroupBy;
    const rangeCfg = getTimeRangeConfig(requestedHours);
    const activeDays = rangeCfg.days;
    const { treeParams, historyParams } = buildTunnelsRequestParams(
      requestedHours,
      activeDays
    );

    try {
      const [treeRes, histRes] = await Promise.all([
        api.getMetricsTunnelsTree(treeParams).catch(() => null),
        api
          .getMetricsHistory(historyParams)
          .catch(() => ({ items: [], granularity: 'raw', group_by: requestedGroupBy })),
      ]);

      if (state.unmounted || tSeq !== state.tunnelsReqSeq) {
        return;
      }

      if (treeRes && typeof treeRes === 'object') {
        state.tunnelsTree = treeRes;
      }
      state.tunnelsTrafficHistory = Array.isArray(histRes?.items) ? histRes.items : [];
      state.tunnelsTrafficGroupBy = String(histRes?.group_by || requestedGroupBy);
      state.tunnelsTrafficGranularity = String(histRes?.granularity || 'raw');

      if (state.hasLayout) {
        syncMultiSelects();
        renderTunnelsSection();
        renderTunnelChart();
      }
    } catch (_err) {
      // Ошибки перехватываются индивидуальными .catch выше
    }
  }

  async function refresh(silent = false) {
    if (state.unmounted) {
      return;
    }

    const reqId = ++state.requestSeq;
    const crSeq = ++state.clientRoutesReqSeq;
    const tSeq = ++state.tunnelsReqSeq;
    const requestedHours = state.hours;
    const requestedGroupBy = state.routeGroupBy;
    const requestedTunnelGroupBy = state.tunnelGroupBy;
    const rangeCfg = getTimeRangeConfig(requestedHours);
    const activeDays = rangeCfg.days;
    const detailHours = Math.min(requestedHours, DETAIL_RETENTION_HOURS);
    const { summaryParams, historyParams } = buildClientRoutesRequestParams(
      requestedHours,
      activeDays
    );
    const { treeParams, historyParams: tunnelsTrafficHistoryParams } =
      buildTunnelsRequestParams(requestedHours, activeDays);

    if (!silent) {
      setRefreshButtonLoading(true);
      if (!state.hasLoaded && bodyEl) {
        state.hasLayout = false;
        destroyCharts();
        bodyEl.innerHTML = renderLoadingState('Загрузка данных мониторинга…');
      }
    }

    try {
      const [
        dashboardRes,
        tunnelHistRes,
        systemHistRes,
        clientsRes,
        clientRoutesSummaryRes,
        clientRouteHistRes,
        tunnelsTreeRes,
        tunnelsTrafficHistRes,
      ] = await Promise.all([
        api.getDashboard(),
        api.getMetricsHistory({ type: 'tunnels', hours: detailHours }),
        api.getMetricsHistory({ type: 'system', hours: detailHours }),
        api
          .listClients(buildSummaryPeriodQuery(requestedHours, activeDays))
          .catch(() => ({ clients: [] })),
        api
          .getMetricsClientRoutes(summaryParams)
          .catch(() => ({ items: [] })),
        api
          .getMetricsHistory(historyParams)
          .catch(() => ({ items: [], granularity: 'raw', group_by: requestedGroupBy })),
        api.getMetricsTunnelsTree(treeParams).catch(() => null),
        api
          .getMetricsHistory(tunnelsTrafficHistoryParams)
          .catch(() => ({
            items: [],
            granularity: 'raw',
            group_by: requestedTunnelGroupBy,
          })),
      ]);

      if (state.unmounted || reqId !== state.requestSeq) {
        return;
      }

      state.dashboard = dashboardRes && typeof dashboardRes === 'object' ? dashboardRes : {};
      state.tunnelHistory = Array.isArray(tunnelHistRes?.items) ? tunnelHistRes.items : [];
      state.systemHistory = Array.isArray(systemHistRes?.items) ? systemHistRes.items : [];
      state.systemHistoryMeta = {
        net_iface: systemHistRes?.net_iface ?? null,
        net_source: systemHistRes?.net_source ?? null,
        net_capacity_mbps: systemHistRes?.net_capacity_mbps ?? null,
        net_capacity_source: systemHistRes?.net_capacity_source ?? 'unknown',
      };
      state.clientsList = Array.isArray(clientsRes?.clients) ? clientsRes.clients : [];
      if (crSeq === state.clientRoutesReqSeq) {
        state.clientRoutesSummary = Array.isArray(clientRoutesSummaryRes?.items)
          ? clientRoutesSummaryRes.items
          : [];
        state.clientRouteHistory = Array.isArray(clientRouteHistRes?.items)
          ? clientRouteHistRes.items
          : [];
        state.clientRouteHistoryGroupBy = String(
          clientRouteHistRes?.group_by || requestedGroupBy
        );
        state.clientRouteGranularity = String(clientRouteHistRes?.granularity || 'raw');
        trackOtherClientPresence(state.clientRoutesSummary, state.clientRouteHistory);
      }
      if (tSeq === state.tunnelsReqSeq) {
        if (tunnelsTreeRes && typeof tunnelsTreeRes === 'object') {
          state.tunnelsTree = tunnelsTreeRes;
        }
        state.tunnelsTrafficHistory = Array.isArray(tunnelsTrafficHistRes?.items)
          ? tunnelsTrafficHistRes.items
          : [];
        state.tunnelsTrafficGroupBy = String(
          tunnelsTrafficHistRes?.group_by || requestedTunnelGroupBy
        );
        state.tunnelsTrafficGranularity = String(
          tunnelsTrafficHistRes?.granularity || 'raw'
        );
      }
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

  function handleChange(event) {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    const kind = target.getAttribute('data-multiselect-checkbox');
    if (!kind || !MULTISELECT_KINDS.includes(kind) || !container.contains(target)) {
      return;
    }
    const itemId = target.value;
    if (!itemId) {
      return;
    }
    const { selectedIds: currentList } = getMultiSelectStateInfo(kind);
    const nextList = target.checked
      ? currentList.includes(itemId)
        ? currentList
        : [...currentList, itemId]
      : currentList.filter((id) => id !== itemId);

    if (kind === 'clients') {
      state.selectedClientIds = nextList;
      syncMultiSelectTrigger(kind);
      renderMultiSelectList(kind);
      refreshClientRoutesOnly();
    } else if (kind === 'routes') {
      state.selectedDirectionIds = nextList;
      syncMultiSelectTrigger(kind);
      renderMultiSelectList(kind);
      refreshClientRoutesOnly();
    } else if (kind === 'tunnel-clients') {
      state.tunnelSelectedClientIds = nextList;
      syncMultiSelectTrigger(kind);
      renderMultiSelectList(kind);
      renderTunnelChart();
      refreshTunnelsOnly();
    } else if (kind === 'tunnel-routes') {
      state.tunnelSelectedDirectionIds = nextList;
      syncMultiSelectTrigger(kind);
      renderMultiSelectList(kind);
      renderTunnelChart();
      refreshTunnelsOnly();
    }
  }

  function handleInput(event) {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) {
      return;
    }
    const kind = target.getAttribute('data-multiselect-search');
    if (!kind || !MULTISELECT_KINDS.includes(kind) || !container.contains(target)) {
      return;
    }
    if (kind === 'clients') {
      state.clientSearch = target.value || '';
      renderMultiSelectList('clients');
    } else if (kind === 'routes') {
      state.routeSearch = target.value || '';
      renderMultiSelectList('routes');
    } else if (kind === 'tunnel-clients') {
      state.tunnelClientSearch = target.value || '';
      renderMultiSelectList('tunnel-clients');
    } else if (kind === 'tunnel-routes') {
      state.tunnelRouteSearch = target.value || '';
      renderMultiSelectList('tunnel-routes');
    }
  }

  function handleDocumentClick(event) {
    if (!state.openDropdown) {
      return;
    }
    const target = event.target;
    if (target instanceof Element) {
      const insideMultiSelect = target.closest('[data-multiselect]');
      if (insideMultiSelect && container.contains(insideMultiSelect)) {
        return;
      }
    }
    state.openDropdown = null;
    syncDropdownOpenState();
  }

  function handleDocumentKeydown(event) {
    if (event.key === 'Escape' && state.openDropdown) {
      state.openDropdown = null;
      syncDropdownOpenState();
    }
  }

  function handleClick(event) {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }

    const triggerBtn = target.closest('[data-multiselect-trigger]');
    if (triggerBtn && container.contains(triggerBtn)) {
      const kind = triggerBtn.getAttribute('data-multiselect-trigger');
      if (kind && MULTISELECT_KINDS.includes(kind)) {
        state.openDropdown = state.openDropdown === kind ? null : kind;
        syncMultiSelects();
      }
      return;
    }

    const resetBtn = target.closest('[data-multiselect-reset]');
    if (resetBtn && container.contains(resetBtn)) {
      const kind = resetBtn.getAttribute('data-multiselect-reset');
      if (kind === 'clients' && state.selectedClientIds.length > 0) {
        state.selectedClientIds = [];
        syncMultiSelects();
        refreshClientRoutesOnly();
      } else if (kind === 'routes' && state.selectedDirectionIds.length > 0) {
        state.selectedDirectionIds = [];
        syncMultiSelects();
        refreshClientRoutesOnly();
      } else if (
        kind === 'tunnel-clients' &&
        state.tunnelSelectedClientIds.length > 0
      ) {
        state.tunnelSelectedClientIds = [];
        syncMultiSelects();
        renderTunnelChart();
        refreshTunnelsOnly();
      } else if (
        kind === 'tunnel-routes' &&
        state.tunnelSelectedDirectionIds.length > 0
      ) {
        state.tunnelSelectedDirectionIds = [];
        syncMultiSelects();
        renderTunnelChart();
        refreshTunnelsOnly();
      }
      return;
    }

    const treeToggleEl = target.closest('[data-tree-toggle]');
    if (treeToggleEl && container.contains(treeToggleEl)) {
      const groupId = treeToggleEl.getAttribute('data-tree-toggle');
      if (groupId) {
        if (state.collapsedTableIds.has(groupId)) {
          state.collapsedTableIds.delete(groupId);
        } else {
          state.collapsedTableIds.add(groupId);
        }
        renderTunnelsSection();
      }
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

    const tunnelGroupBtn = target.closest('[data-tunnel-group-by]');
    if (tunnelGroupBtn && container.contains(tunnelGroupBtn)) {
      const nextGroupBy = tunnelGroupBtn.getAttribute('data-tunnel-group-by');
      if (
        (nextGroupBy === 'table' || nextGroupBy === 'tunnel') &&
        nextGroupBy !== state.tunnelGroupBy
      ) {
        state.tunnelGroupBy = nextGroupBy;
        syncMetricTabs();
        refreshTunnelsOnly();
      }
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

    const tunnelDirBtn = target.closest('[data-tunnel-dir]');
    if (tunnelDirBtn && container.contains(tunnelDirBtn)) {
      const nextDir = tunnelDirBtn.getAttribute('data-tunnel-dir');
      if (nextDir && nextDir !== state.tunnelChartDir) {
        state.tunnelChartDir = nextDir;
        syncMetricTabs();
        renderTunnelChart();
      }
      return;
    }

    const systemModeBtn = target.closest('[data-system-mode]');
    if (systemModeBtn && container.contains(systemModeBtn)) {
      const nextMode = systemModeBtn.getAttribute('data-system-mode');
      if (
        (nextMode === 'resources' || nextMode === 'network' || nextMode === 'load') &&
        nextMode !== state.systemMode
      ) {
        state.systemMode = nextMode;
        syncMetricTabs();
        renderSystemChart();
      }
      return;
    }

    const editNetCapBtn = target.closest('[data-edit-server-net-capacity]');
    if (editNetCapBtn && container.contains(editNetCapBtn)) {
      openNetworkCapacityModal();
      return;
    }

    const routeGroupBtn = target.closest('[data-route-group-by]');
    if (routeGroupBtn && container.contains(routeGroupBtn)) {
      const nextGroupBy = routeGroupBtn.getAttribute('data-route-group-by');
      if (
        (nextGroupBy === 'route' || nextGroupBy === 'client') &&
        nextGroupBy !== state.routeGroupBy
      ) {
        state.routeGroupBy = nextGroupBy;
        syncMetricTabs();
        renderRoutesBreakdown();
        refreshClientRoutesOnly();
      }
      return;
    }

    const routeMetricBtn = target.closest('[data-route-metric]');
    if (routeMetricBtn && container.contains(routeMetricBtn)) {
      const nextMetric = routeMetricBtn.getAttribute('data-route-metric');
      if (nextMetric && nextMetric !== state.routeChartMetric) {
        state.routeChartMetric = nextMetric;
        syncMetricTabs();
        renderClientRoutesChart();
      }
      return;
    }

    const routeDirBtn = target.closest('[data-route-dir]');
    if (routeDirBtn && container.contains(routeDirBtn)) {
      const nextDir = routeDirBtn.getAttribute('data-route-dir');
      if (nextDir && nextDir !== state.routeChartDir) {
        state.routeChartDir = nextDir;
        syncMetricTabs();
        renderClientRoutesChart();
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

    const navClientsBtn = target.closest('[data-nav-clients]');
    if (navClientsBtn && container.contains(navClientsBtn)) {
      if (ctx && typeof ctx.navigate === 'function') {
        ctx.navigate('clients');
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
  container.addEventListener('change', handleChange);
  container.addEventListener('input', handleInput);
  document.addEventListener('click', handleDocumentClick);
  document.addEventListener('keydown', handleDocumentKeydown);
  refresh(false);

  return {
    refresh,
    unmount() {
      state.unmounted = true;
      state.requestSeq += 1;
      state.clientRoutesReqSeq += 1;
      state.tunnelsReqSeq += 1;
      container.removeEventListener('click', handleClick);
      container.removeEventListener('change', handleChange);
      container.removeEventListener('input', handleInput);
      document.removeEventListener('click', handleDocumentClick);
      document.removeEventListener('keydown', handleDocumentKeydown);
      destroyCharts();
      container.innerHTML = '';
    },
  };
}
