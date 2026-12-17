/**
 * Вкладка «Диагностика и настройки» — статус Amnezia, параметры окружения (ENV),
 * последнее применение правил, живой терминал диагностики и смена пароля администратора.
 */

import { api } from '../api.js';
import {
  confirmModal,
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
  {
    key: 'DNS_UPSTREAM_SERVERS',
    label: 'Upstream DNS-серверы по умолчанию для dnsmasq',
    format: (val) => (Array.isArray(val) ? val.join(', ') : String(val)),
  },
  {
    key: 'DNS_LISTEN_PORT',
    label: 'Служебный порт dnsmasq по умолчанию',
    format: (val) => String(val),
  },
  {
    key: 'DNS_DYNAMIC_DEFAULT_TTL',
    label: 'TTL записей динамического ipset по умолчанию',
    format: (val) => `${val} с (${formatDuration(val)})`,
  },
  {
    key: 'SERVER_NETWORK_CAPACITY_MBPS',
    label: 'Пропускная способность сетевого канала сервера по умолчанию',
    formatEmpty: true,
    format: (val) => {
      if (val === null || val === undefined || val === '') {
        return 'Не задана (автоопределение ОС)';
      }
      const num = Number(val);
      if (!Number.isFinite(num) || num <= 0) {
        return String(val);
      }
      return num >= 1000
        ? `${num} Мбит/с (${(num / 1000).toFixed(num % 1000 === 0 ? 0 : 1)} Гбит/с)`
        : `${num} Мбит/с`;
    },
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
  { key: 'dnsmasq', label: 'dnsmasq' },
];

const DEFAULT_DNS_UPSTREAMS = ['1.1.1.1', '8.8.8.8'];
const DEFAULT_DNS_PORT = 5353;
const MIN_DNS_PORT = 1024;
const MAX_DNS_PORT = 65535;

const MIN_SERVER_NET_CAPACITY_MBPS = 1;
const MAX_SERVER_NET_CAPACITY_MBPS = 100000;
const SERVER_NET_CAPACITY_PRESETS = [
  { value: 100, label: '100 Мбит/с' },
  { value: 200, label: '200 Мбит/с' },
  { value: 500, label: '500 Мбит/с' },
  { value: 1000, label: '1 Гбит/с' },
  { value: 2500, label: '2.5 Гбит/с' },
  { value: 10000, label: '10 Гбит/с' },
];

/**
 * Преобразует значение в конечное положительное число или null.
 * @param {any} value
 * @returns {number | null}
 */
function toOptionalPositiveNumber(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : null;
}

/**
 * Преобразует значение в конечное неотрицательное число или null.
 * @param {any} value
 * @returns {number | null}
 */
function toOptionalNonNegNumber(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

/**
 * Форматирует числовое значение скорости (без единиц измерения).
 * @param {number} mbps
 * @returns {string}
 */
function formatNetSpeedNum(mbps) {
  const safe = Number.isFinite(mbps) && mbps > 0 ? mbps : 0;
  return safe < 10 ? safe.toFixed(2) : safe.toFixed(1);
}

/**
 * Форматирует пропускную способность в Мбит/с с разделителями тысяч.
 * @param {number | null | undefined} mbps
 * @returns {string}
 */
function formatCapacityMbpsValue(mbps) {
  const num = toOptionalPositiveNumber(mbps);
  if (num === null) {
    return '—';
  }
  const formatted = Number.isInteger(num)
    ? num.toLocaleString('ru-RU')
    : num.toLocaleString('ru-RU', { maximumFractionDigits: 2 });
  return `${formatted} Мбит/с`;
}

/**
 * Компактно форматирует пропускную способность канала (Мбит/с или Гбит/с).
 * @param {number | null | undefined} mbps
 * @returns {string}
 */
function formatCapacityCompact(mbps) {
  const num = toOptionalPositiveNumber(mbps);
  if (num === null) {
    return '—';
  }
  if (num >= 1000) {
    const gbps = num / 1000;
    const gbpsText = Number.isInteger(gbps)
      ? gbps.toLocaleString('ru-RU')
      : Number(gbps.toFixed(2)).toString();
    return `${gbpsText} Гбит/с`;
  }
  const mbpsText = Number.isInteger(num)
    ? num.toLocaleString('ru-RU')
    : Number(num.toFixed(2)).toString();
  return `${mbpsText} Мбит/с`;
}

/**
 * Возвращает человекочитаемое название источника эффективной пропускной способности.
 * @param {string | null | undefined} source
 * @returns {string}
 */
function formatCapacitySourceLabel(source) {
  switch (String(source ?? '').trim().toLowerCase()) {
    case 'manual':
      return 'вручную';
    case 'env':
      return 'ENV';
    case 'detected':
      return 'ОС';
    default:
      return '';
  }
}

/**
 * Форматирует подпись отслеживаемого сетевого интерфейса входного сервера.
 * @param {string | null | undefined} iface
 * @param {string | null | undefined} source
 * @returns {string}
 */
function formatNetInterfaceLabel(iface, source) {
  const cleanIface = typeof iface === 'string' ? iface.trim() : '';
  if (!cleanIface) {
    return '—';
  }
  const cleanSource = String(source ?? '').trim().toLowerCase();
  if (cleanSource === 'host') {
    return `${cleanIface} (главный хост)`;
  }
  if (cleanSource === 'amnezia') {
    return `${cleanIface} (контейнер Amnezia)`;
  }
  return cleanIface;
}

/**
 * Извлекает настройки и живые параметры сетевого канала из ответа GET/PUT /api/system/network.
 * @param {Record<string, any> | null | undefined} raw
 * @returns {{
 *   server: { network_capacity_mbps: number | null },
 *   env_capacity_mbps: number | null,
 *   runtime: Record<string, any>
 * }}
 */
function extractServerNetworkPayload(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const serverSrc = src.server && typeof src.server === 'object' ? src.server : src;
  const rtSrc =
    src.runtime && typeof src.runtime === 'object'
      ? src.runtime
      : src.system && typeof src.system === 'object'
        ? src.system
        : src.status && typeof src.status === 'object'
          ? src.status
          : {};

  const manualCapacity = toOptionalPositiveNumber(serverSrc.network_capacity_mbps);
  const envCapacity = toOptionalPositiveNumber(
    src.env_capacity_mbps ??
      rtSrc.env_capacity_mbps ??
      src.env?.SERVER_NETWORK_CAPACITY_MBPS
  );

  const netIfaceRaw = rtSrc.net_iface ?? rtSrc.iface ?? null;
  const netIface =
    typeof netIfaceRaw === 'string' && netIfaceRaw.trim() ? netIfaceRaw.trim() : null;

  const netSourceRaw = rtSrc.net_source ?? rtSrc.source ?? null;
  const netSource =
    typeof netSourceRaw === 'string' && netSourceRaw.trim()
      ? netSourceRaw.trim().toLowerCase()
      : null;

  const linkSpeedMbps = toOptionalPositiveNumber(
    rtSrc.net_link_speed_mbps ?? rtSrc.link_speed_mbps
  );
  const rxMbps = toOptionalNonNegNumber(rtSrc.net_rx_mbps ?? rtSrc.rx_mbps);
  const txMbps = toOptionalNonNegNumber(rtSrc.net_tx_mbps ?? rtSrc.tx_mbps);
  const totalMbps = toOptionalNonNegNumber(rtSrc.net_total_mbps ?? rtSrc.total_mbps);

  let capacityMbps = toOptionalPositiveNumber(
    rtSrc.net_capacity_mbps ?? rtSrc.capacity_mbps
  );
  const capacitySourceRaw = rtSrc.net_capacity_source ?? rtSrc.capacity_source ?? null;
  let capacitySource =
    typeof capacitySourceRaw === 'string' && capacitySourceRaw.trim()
      ? capacitySourceRaw.trim().toLowerCase()
      : null;

  if (capacityMbps === null) {
    if (manualCapacity !== null) {
      capacityMbps = manualCapacity;
      capacitySource = capacitySource || 'manual';
    } else if (envCapacity !== null) {
      capacityMbps = envCapacity;
      capacitySource = capacitySource || 'env';
    } else if (linkSpeedMbps !== null) {
      capacityMbps = linkSpeedMbps;
      capacitySource = capacitySource || 'detected';
    }
  }
  if (!capacitySource) {
    capacitySource = capacityMbps !== null ? 'detected' : 'unknown';
  }

  let usedPct = toOptionalNonNegNumber(rtSrc.net_used_pct ?? rtSrc.used_pct);
  if (
    usedPct === null &&
    capacityMbps !== null &&
    capacityMbps > 0 &&
    (rxMbps !== null || txMbps !== null)
  ) {
    const peakMbps = Math.max(rxMbps ?? 0, txMbps ?? 0);
    usedPct = (peakMbps / capacityMbps) * 100;
  }

  return {
    server: {
      network_capacity_mbps: manualCapacity,
    },
    env_capacity_mbps: envCapacity,
    runtime: {
      net_iface: netIface,
      net_source: netSource,
      net_rx_mbps: rxMbps,
      net_tx_mbps: txMbps,
      net_total_mbps:
        totalMbps !== null
          ? totalMbps
          : rxMbps !== null || txMbps !== null
            ? (rxMbps ?? 0) + (txMbps ?? 0)
            : null,
      net_link_speed_mbps: linkSpeedMbps,
      net_capacity_mbps: capacityMbps,
      net_capacity_source: capacitySource,
      net_used_pct: usedPct,
    },
  };
}

/**
 * Проверяет корректность IPv4-адреса.
 * @param {string} value
 * @returns {boolean}
 */
function isValidIpv4(value) {
  const parts = String(value ?? '').trim().split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return false;
    }
  }
  return true;
}

/**
 * Разбирает список IPv4 upstream DNS-серверов (через запятую, пробел или перенос строки).
 * @param {string} raw
 * @returns {string[]}
 */
function parseUpstreamServers(raw) {
  const tokens = String(raw ?? '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const result = [];
  const seen = new Set();
  for (const token of tokens) {
    if (!seen.has(token)) {
      seen.add(token);
      result.push(token);
    }
  }
  return result;
}

/**
 * Извлекает конфигурацию и runtime-статус из ответа GET/PUT /api/dns.
 * @param {Record<string, any> | null | undefined} raw
 * @returns {{ config: Record<string, any>, runtime: Record<string, any> }}
 */
function extractDnsPayload(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const cfgSrc = src.dns && typeof src.dns === 'object' ? src.dns : src;
  const rtSrc =
    src.runtime && typeof src.runtime === 'object'
      ? src.runtime
      : src.status && typeof src.status === 'object'
        ? src.status
        : {};

  const upstreams = Array.isArray(cfgSrc.upstream_servers) && cfgSrc.upstream_servers.length > 0
    ? cfgSrc.upstream_servers.map((s) => String(s).trim()).filter(Boolean)
    : DEFAULT_DNS_UPSTREAMS;

  const listenPort = Number(cfgSrc.listen_port);

  return {
    config: {
      enabled: Boolean(cfgSrc.enabled),
      upstream_servers: upstreams,
      listen_port:
        Number.isInteger(listenPort) && listenPort >= MIN_DNS_PORT && listenPort <= MAX_DNS_PORT
          ? listenPort
          : DEFAULT_DNS_PORT,
      block_doh_canaries:
        typeof cfgSrc.block_doh_canaries === 'boolean' ? cfgSrc.block_doh_canaries : true,
    },
    runtime: {
      running: Boolean(rtSrc.running),
      pid: rtSrc.pid ?? null,
      domains_count: Number(rtSrc.domains_count ?? rtSrc.domain_count ?? 0),
      dynamic_ipsets_count: Number(
        rtSrc.dynamic_ipsets_count ?? rtSrc.ipsets_count ?? rtSrc.dynamic_sets_count ?? 0
      ),
      last_error: rtSrc.last_error ? String(rtSrc.last_error) : '',
    },
  };
}

/**
 * Извлекает конфигурацию и runtime-статус из ответа GET/PUT /api/traffic-log/settings.
 * @param {Record<string, any> | null | undefined} raw
 * @returns {{ config: { enabled: boolean, sni_enabled: boolean }, runtime: Record<string, any> }}
 */
function extractTrafficLogPayload(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const cfgSrc =
    src.traffic_log && typeof src.traffic_log === 'object' ? src.traffic_log : src;
  const rtSrc =
    src.runtime && typeof src.runtime === 'object'
      ? src.runtime
      : src.status && typeof src.status === 'object'
        ? src.status
        : {};

  const enabled = Boolean(cfgSrc.enabled);
  const sniEnabled =
    typeof cfgSrc.sni_enabled === 'boolean' ? cfgSrc.sni_enabled : true;

  const rawSniMode =
    typeof rtSrc.sni_mode === 'string' ? rtSrc.sni_mode.trim().toLowerCase() : 'off';

  const toSafeCount = (val) => {
    const num = Number(val ?? 0);
    return Number.isFinite(num) && num >= 0 ? Math.floor(num) : 0;
  };

  return {
    config: {
      enabled,
      sni_enabled: sniEnabled,
    },
    runtime: {
      enabled: typeof rtSrc.enabled === 'boolean' ? rtSrc.enabled : enabled,
      sni_enabled: typeof rtSrc.sni_enabled === 'boolean' ? rtSrc.sni_enabled : sniEnabled,
      running: Boolean(rtSrc.running),
      conntrack_ok: Boolean(rtSrc.conntrack_ok),
      dns_ok: Boolean(rtSrc.dns_ok),
      dns_enabled: typeof rtSrc.dns_enabled === 'boolean' ? rtSrc.dns_enabled : true,
      sni_ok: Boolean(rtSrc.sni_ok),
      sni_mode: rawSniMode || 'off',
      dns_cache_size: toSafeCount(rtSrc.dns_cache_size),
      active_flows: toSafeCount(rtSrc.active_flows),
      hourly_rows: toSafeCount(rtSrc.hourly_rows),
      daily_rows: toSafeCount(rtSrc.daily_rows),
      last_error: rtSrc.last_error ? String(rtSrc.last_error) : '',
    },
  };
}

/**
 * Извлекает количество удалённых строк из ответа POST /api/traffic-log/clear.
 * @param {Record<string, any> | null | undefined} res
 * @returns {{ hourly: number | null, daily: number | null, total: number | null }}
 */
function extractClearTrafficLogCounts(res) {
  if (!res || typeof res !== 'object') {
    return { hourly: null, daily: null, total: null };
  }
  const delObj = res.deleted && typeof res.deleted === 'object' ? res.deleted : null;
  const hourlyRaw =
    res.deleted_hourly ?? res.hourly_deleted ?? delObj?.hourly ?? res.hourly ?? null;
  const dailyRaw =
    res.deleted_daily ?? res.daily_deleted ?? delObj?.daily ?? res.daily ?? null;
  const totalRaw =
    res.deleted_total ??
    res.total_deleted ??
    res.deleted_rows ??
    (typeof res.deleted === 'number' ? res.deleted : delObj?.total) ??
    res.total ??
    null;

  const toCountOrNull = (val) => {
    if (val === null || val === undefined || val === '') {
      return null;
    }
    const num = Number(val);
    return Number.isFinite(num) && num >= 0 ? Math.floor(num) : null;
  };

  const hourly = toCountOrNull(hourlyRaw);
  const daily = toCountOrNull(dailyRaw);
  let total = toCountOrNull(totalRaw);
  if (total === null && (hourly !== null || daily !== null)) {
    total = (hourly ?? 0) + (daily ?? 0);
  }
  return { hourly, daily, total };
}

/**
 * Возвращает человекочитаемые статусы и CSS-классы для трёх сборщиков журнала трафика.
 * @param {{ enabled: boolean, sni_enabled: boolean }} cfg
 * @param {Record<string, any>} rt
 */
function describeTrafficLogCollectors(cfg, rt) {
  const conntrack = !cfg.enabled
    ? { label: 'Выключен', badgeCls: 'badge-neutral', textCls: 'text-muted' }
    : rt.conntrack_ok
      ? { label: 'OK', badgeCls: 'badge-online', textCls: 'text-success' }
      : { label: 'Ошибка', badgeCls: 'badge-danger', textCls: 'text-danger' };

  const dns = !cfg.enabled
    ? {
        label: rt.dns_enabled ? 'Выключен' : 'DNS выключен',
        badgeCls: 'badge-neutral',
        textCls: 'text-muted',
      }
    : !rt.dns_enabled
      ? { label: 'Выключен', badgeCls: 'badge-warning', textCls: 'text-warning' }
      : rt.dns_ok
        ? { label: 'OK', badgeCls: 'badge-online', textCls: 'text-success' }
        : { label: 'Ошибка', badgeCls: 'badge-danger', textCls: 'text-danger' };

  const sniMode = String(rt.sni_mode || 'off').toLowerCase();
  let sni;
  if (!cfg.enabled || !cfg.sni_enabled) {
    sni = { label: 'Выкл', badgeCls: 'badge-neutral', textCls: 'text-muted' };
  } else if (rt.sni_ok && sniMode === 'nflog') {
    sni = { label: 'NFLOG', badgeCls: 'badge-online', textCls: 'text-success' };
  } else if (rt.sni_ok && sniMode === 'bpf') {
    sni = { label: 'BPF', badgeCls: 'badge-accent', textCls: 'text-accent' };
  } else if (rt.sni_ok) {
    sni = {
      label: sniMode && sniMode !== 'off' ? sniMode.toUpperCase() : 'OK',
      badgeCls: 'badge-online',
      textCls: 'text-success',
    };
  } else {
    sni = { label: 'Ошибка', badgeCls: 'badge-danger', textCls: 'text-danger' };
  }

  return { conntrack, dns, sni };
}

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
  let dnsLoading = true;
  let tlogLoading = true;
  let serverNetLoading = true;
  let applying = false;
  let refreshingAll = false;
  let changingPassword = false;
  let savingDns = false;
  let dnsDirty = false;
  let savingTlog = false;
  let clearingTlog = false;
  let tlogDirty = false;
  let savingServerNet = false;
  let serverNetDirty = false;

  let statusSeq = 0;
  let diagSeq = 0;
  let dnsSeq = 0;
  let tlogSeq = 0;
  let serverNetSeq = 0;

  /** @type {Record<string, any> | null} */
  let statusData = null;
  /** @type {string | null} */
  let statusError = null;

  /** @type {Record<string, any> | null} */
  let diagData = null;
  /** @type {string | null} */
  let diagError = null;

  /** @type {{ config: Record<string, any>, runtime: Record<string, any> } | null} */
  let dnsState = null;
  /** @type {string | null} */
  let dnsError = null;

  /** @type {{ config: { enabled: boolean, sni_enabled: boolean }, runtime: Record<string, any> } | null} */
  let tlogState = null;
  /** @type {string | null} */
  let tlogError = null;

  /** @type {{ server: { network_capacity_mbps: number | null }, env_capacity_mbps: number | null, runtime: Record<string, any> } | null} */
  let serverNetState = null;
  /** @type {string | null} */
  let serverNetError = null;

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
          <h3 class="panel-title">
            ${icon('globe')}
            <span>DNS-перехват (динамические IP-списки)</span>
          </h3>
          <div id="diag-dns-badge" class="flex items-center gap-2 flex-wrap"></div>
        </div>
        <div class="panel-body" id="diag-dns-body"></div>
      </article>

      <article class="panel-card mb-4">
        <div class="panel-header">
          <h3 class="panel-title">
            ${icon('activity')}
            <span>Журнал трафика (посещение сайтов)</span>
          </h3>
          <div id="diag-tlog-badge" class="flex items-center gap-2 flex-wrap"></div>
        </div>
        <div class="panel-body" id="diag-tlog-body"></div>
      </article>

      <section class="panel-card mb-4" aria-label="Сетевой канал входного сервера">
        <div class="panel-header">
          <h3 class="panel-title">
            ${icon('activity')}
            <span>Сетевой канал входного сервера</span>
          </h3>
          <div id="diag-server-network-badge" class="flex items-center gap-2 flex-wrap"></div>
        </div>
        <div class="panel-body" id="diag-server-network-body" data-server-network-body></div>
      </section>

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
  const dnsBadgeEl = /** @type {HTMLElement} */ (container.querySelector('#diag-dns-badge'));
  const dnsBodyEl = /** @type {HTMLElement} */ (container.querySelector('#diag-dns-body'));
  const tlogBadgeEl = /** @type {HTMLElement} */ (container.querySelector('#diag-tlog-badge'));
  const tlogBodyEl = /** @type {HTMLElement} */ (container.querySelector('#diag-tlog-body'));
  const serverNetBadgeEl = /** @type {HTMLElement} */ (
    container.querySelector('#diag-server-network-badge')
  );
  const serverNetBodyEl = /** @type {HTMLElement} */ (
    container.querySelector('[data-server-network-body]')
  );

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
              const formattedVal = hasVal || item.formatEmpty ? item.format(rawVal) : '—';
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

  function renderDnsSection({ preserveFormValues = false } = {}) {
    if (unmounted) {
      return;
    }

    if (dnsLoading && !dnsState) {
      dnsBadgeEl.innerHTML = '';
      dnsBodyEl.innerHTML = renderLoadingState('Загрузка настроек DNS-перехвата…');
      return;
    }

    if (dnsError && !dnsState) {
      dnsBadgeEl.innerHTML = statusBadge('ERROR');
      dnsBodyEl.innerHTML = `
        <div class="alert-banner alert-banner-danger items-center justify-between flex-wrap">
          <div class="flex items-center gap-2">
            ${icon('alert')}
            <span>${escapeHtml(dnsError)}</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-action="reload-dns">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        </div>
      `;
      return;
    }

    const cfg = dnsState?.config || {
      enabled: false,
      upstream_servers: DEFAULT_DNS_UPSTREAMS,
      listen_port: DEFAULT_DNS_PORT,
      block_doh_canaries: true,
    };
    const rt = dnsState?.runtime || {
      running: false,
      pid: null,
      domains_count: 0,
      dynamic_ipsets_count: 0,
      last_error: '',
    };

    const pidSuffix = rt.pid !== null && rt.pid !== undefined && rt.pid !== '' ? ` (PID ${rt.pid})` : '';
    const runtimeLabel = rt.running ? `Запущен${pidSuffix}` : 'Остановлен';

    if (rt.running) {
      dnsBadgeEl.innerHTML = `
        <span class="badge badge-online"><span class="status-dot"></span>${escapeHtml(runtimeLabel)}</span>
      `;
    } else if (rt.last_error) {
      dnsBadgeEl.innerHTML = `
        <span class="badge badge-danger"><span class="status-dot"></span>Ошибка</span>
      `;
    } else {
      dnsBadgeEl.innerHTML = `
        <span class="badge badge-disabled"><span class="status-dot"></span>Остановлен</span>
      `;
    }

    // Если пользователь редактирует поля и пришло фоновое обновление — обновляем только статусную шапку, не сбрасывая ввод
    const existingForm = /** @type {HTMLFormElement | null} */ (
      dnsBodyEl.querySelector('#diag-dns-form')
    );
    if (preserveFormValues && dnsDirty && existingForm) {
      const statusBox = dnsBodyEl.querySelector('[data-dns-runtime-box]');
      if (statusBox) {
        statusBox.innerHTML = buildDnsRuntimeHtml(rt, runtimeLabel);
      }
      return;
    }

    const upstreamsText = Array.isArray(cfg.upstream_servers)
      ? cfg.upstream_servers.join(', ')
      : DEFAULT_DNS_UPSTREAMS.join(', ');

    dnsBodyEl.innerHTML = `
      <div data-dns-runtime-box class="mb-4">
        ${buildDnsRuntimeHtml(rt, runtimeLabel)}
      </div>

      <form id="diag-dns-form" novalidate>
        <div class="form-group">
          <label class="flex items-center gap-3" for="diag-dns-enabled" style="cursor: pointer;">
            <span class="toggle-switch">
              <input
                type="checkbox"
                id="diag-dns-enabled"
                name="enabled"
                ${cfg.enabled ? 'checked' : ''}
              >
              <span class="toggle-slider"></span>
            </span>
            <span>
              <strong>Включить прозрачный DNS-перехват (<span class="mono">dnsmasq</span> + <span class="mono">REDIRECT :53</span>)</strong>
              <span class="cell-sub" style="display: block;">
                Перенаправляет DNS-запросы клиентов (UDP/TCP :53) на локальный <span class="mono">dnsmasq</span> для наполнения динамических IP-списков.
              </span>
            </span>
          </label>
        </div>

        <div class="form-row">
          <div class="form-group">
            <label class="form-label" for="diag-dns-upstreams">
              <span>Upstream DNS-серверы (IPv4)</span>
              <span class="text-muted">через запятую или с новой строки</span>
            </label>
            <textarea
              id="diag-dns-upstreams"
              name="upstream_servers"
              class="form-textarea mono"
              rows="2"
              style="min-height: 68px;"
              placeholder="1.1.1.1, 8.8.8.8"
            >${escapeHtml(upstreamsText)}</textarea>
            <p class="form-hint">
              Внешние IPv4 DNS-серверы, на которые <span class="mono">dnsmasq</span> пересылает запросы через таблицу <span class="mono">main</span>.
            </p>
          </div>

          <div class="form-group">
            <label class="form-label" for="diag-dns-port">
              <span>Служебный порт <span class="mono">dnsmasq</span></span>
              <span class="text-muted mono">${MIN_DNS_PORT}..${MAX_DNS_PORT}</span>
            </label>
            <input
              id="diag-dns-port"
              name="listen_port"
              type="number"
              class="form-input mono"
              min="${MIN_DNS_PORT}"
              max="${MAX_DNS_PORT}"
              step="1"
              value="${escapeHtml(cfg.listen_port)}"
            >
            <p class="form-hint">
              Локальный порт внутри контейнера Amnezia (по умолчанию <span class="mono">5353</span>).
            </p>
          </div>
        </div>

        <div class="form-group">
          <label class="checklist-item" for="diag-dns-block-doh" style="padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius-md); background: var(--bg-canvas);">
            <span class="checklist-item-left">
              <input
                type="checkbox"
                id="diag-dns-block-doh"
                name="block_doh_canaries"
                ${cfg.block_doh_canaries ? 'checked' : ''}
              >
              <span>
                <strong>Блокировать DoH canary-домены (<span class="mono">Firefox</span> / <span class="mono">Safari</span>)</strong>
                <span class="cell-sub" style="display: block;">
                  Возвращает <span class="mono">NXDOMAIN</span> для <span class="mono">use-application-dns.net</span>, <span class="mono">mask.icloud.com</span> и <span class="mono">mask-h2.icloud.com</span>, чтобы браузеры не обходили локальный DNS.
                </span>
              </span>
            </span>
          </label>
        </div>

        <div class="alert-banner alert-banner-info mb-3">
          ${icon('info')}
          <div>
            <strong>Ограничение DoH / Private DNS на клиентах:</strong>
            зашифрованный DNS в браузере (DoH :443), Android Private DNS (DoT :853) и iCloud Private Relay идут мимо порта 53 и не перехватываются <span class="mono">dnsmasq</span>. Для работы динамических IP-списков отключите DoH / Private DNS на клиентских устройствах.
          </div>
        </div>

        <div id="diag-dns-error" class="alert-banner alert-banner-danger mb-3 hidden" role="alert"></div>

        <div class="flex items-center gap-3 flex-wrap">
          <button type="submit" id="btn-dns-save" class="btn btn-primary" ${savingDns ? 'disabled' : ''}>
            ${savingDns ? '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>' : `${icon('check')}<span>Сохранить и применить</span>`}
          </button>
        </div>
      </form>
    `;
  }

  /**
   * Формирует HTML-блок runtime-статуса dnsmasq.
   * @param {Record<string, any>} rt
   * @param {string} runtimeLabel
   * @returns {string}
   */
  function buildDnsRuntimeHtml(rt, runtimeLabel) {
    const domainsCount = Number(rt.domains_count ?? 0);
    const setsCount = Number(rt.dynamic_ipsets_count ?? 0);
    const errHtml = rt.last_error
      ? `
        <div class="alert-banner alert-banner-danger mt-3">
          ${icon('alert')}
          <div><strong>Ошибка dnsmasq:</strong> ${escapeHtml(rt.last_error)}</div>
        </div>
      `
      : '';

    return `
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-key">Статус dnsmasq</div>
          <div class="kv-val mono">${escapeHtml(runtimeLabel)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Привязанных доменов</div>
          <div class="kv-val mono">${escapeHtml(domainsCount.toLocaleString('ru-RU'))}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Динамических IP-списков</div>
          <div class="kv-val mono">${escapeHtml(setsCount.toLocaleString('ru-RU'))}</div>
        </div>
      </div>
      ${errHtml}
    `;
  }

  function showDnsFormError(message) {
    const errEl = dnsBodyEl.querySelector('#diag-dns-error');
    if (!errEl) {
      return;
    }
    if (!message) {
      errEl.classList.add('hidden');
      errEl.innerHTML = '';
      return;
    }
    errEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    errEl.classList.remove('hidden');
  }

  async function loadDnsSettings({ silent = false } = {}) {
    const seq = ++dnsSeq;
    if (!silent && !dnsState) {
      dnsLoading = true;
      dnsError = null;
      renderDnsSection();
    }

    try {
      const res = await api.getDnsSettings();
      if (unmounted || seq !== dnsSeq) {
        return;
      }
      dnsState = extractDnsPayload(res);
      dnsLoading = false;
      dnsError = null;
      renderDnsSection({ preserveFormValues: silent });
    } catch (err) {
      if (unmounted || seq !== dnsSeq) {
        return;
      }
      const message = formatApiError(err);
      dnsLoading = false;
      dnsError = message;
      if (silent && dnsState) {
        showToast(message, 'error');
      } else {
        renderDnsSection();
      }
    }
  }

  async function handleDnsSubmit(event) {
    event.preventDefault();
    if (savingDns || unmounted) {
      return;
    }

    showDnsFormError('');

    const form = /** @type {HTMLFormElement | null} */ (
      dnsBodyEl.querySelector('#diag-dns-form')
    );
    const enabledInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#diag-dns-enabled')
    );
    const upstreamsInput = /** @type {HTMLTextAreaElement | null} */ (
      form?.querySelector('#diag-dns-upstreams')
    );
    const portInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#diag-dns-port')
    );
    const blockDohInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#diag-dns-block-doh')
    );
    const saveBtn = /** @type {HTMLButtonElement | null} */ (
      form?.querySelector('#btn-dns-save')
    );

    const enabled = Boolean(enabledInput?.checked);
    const upstreamServers = parseUpstreamServers(upstreamsInput?.value || '');
    const portRaw = (portInput?.value || '').trim();
    const listenPort = Number(portRaw);
    const blockDohCanaries = Boolean(blockDohInput?.checked);

    if (upstreamServers.length === 0) {
      showDnsFormError('Укажите хотя бы один IPv4-адрес upstream DNS-сервера (например: 1.1.1.1, 8.8.8.8).');
      upstreamsInput?.focus();
      return;
    }

    for (const srv of upstreamServers) {
      if (!isValidIpv4(srv)) {
        showDnsFormError(`Некорректный IPv4-адрес upstream DNS-сервера: ${srv}`);
        upstreamsInput?.focus();
        return;
      }
    }

    if (
      !portRaw ||
      !Number.isInteger(listenPort) ||
      listenPort < MIN_DNS_PORT ||
      listenPort > MAX_DNS_PORT
    ) {
      showDnsFormError(
        `Служебный порт dnsmasq должен быть целым числом от ${MIN_DNS_PORT} до ${MAX_DNS_PORT}.`
      );
      portInput?.focus();
      return;
    }

    savingDns = true;
    if (saveBtn) {
      saveBtn.disabled = true;
      saveBtn.innerHTML =
        '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
    }

    try {
      const res = await api.updateDnsSettings({
        enabled,
        upstream_servers: upstreamServers,
        listen_port: listenPort,
        block_doh_canaries: blockDohCanaries,
      });
      if (unmounted) {
        return;
      }

      dnsDirty = false;
      if (res && typeof res === 'object') {
        dnsState = extractDnsPayload(res);
      }

      const applyErrors = Array.isArray(res?.apply?.errors) ? res.apply.errors.filter(Boolean) : [];
      if (applyErrors.length > 0) {
        showToast(
          `Настройки DNS сохранены, но применение завершилось с ошибкой: ${applyErrors[0]}`,
          'warning',
          7500
        );
      } else {
        showToast(
          enabled
            ? 'Настройки DNS-перехвата сохранены и применены.'
            : 'DNS-перехват отключён, правила применены.',
          'success'
        );
      }

      renderDnsSection();

      await Promise.all([
        loadDnsSettings({ silent: true }),
        loadTrafficLogSettings({ silent: true }),
        loadStatus({ silent: true }),
        loadDiagnostics({ silent: true }),
      ]);
      if (typeof ctx.refreshStatus === 'function') {
        ctx.refreshStatus().catch(() => {});
      }
    } catch (err) {
      if (!unmounted) {
        const msg = formatApiError(err);
        showDnsFormError(msg);
        showToast(msg, 'error', 6500);
      }
    } finally {
      savingDns = false;
      if (!unmounted) {
        const currentBtn = /** @type {HTMLButtonElement | null} */ (
          dnsBodyEl.querySelector('#btn-dns-save')
        );
        if (currentBtn) {
          currentBtn.disabled = false;
          currentBtn.innerHTML = `${icon('check')}<span>Сохранить и применить</span>`;
        }
      }
    }
  }

  /**
   * Формирует HTML-блок runtime-статуса и предупреждений журнала трафика.
   * @param {{ enabled: boolean, sni_enabled: boolean }} cfg
   * @param {Record<string, any>} rt
   * @returns {string}
   */
  function buildTrafficLogRuntimeHtml(cfg, rt) {
    const collectors = describeTrafficLogCollectors(cfg, rt);
    const hasRows = rt.hourly_rows > 0 || rt.daily_rows > 0;
    const showMetrics = cfg.enabled || hasRows;

    const metricsHtml = showMetrics
      ? `
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-key">conntrack</div>
            <div class="kv-val mono ${collectors.conntrack.textCls}">${escapeHtml(collectors.conntrack.label)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">DNS-лог</div>
            <div class="kv-val mono ${collectors.dns.textCls}">${escapeHtml(collectors.dns.label)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">SNI (режим)</div>
            <div class="kv-val mono ${collectors.sni.textCls}">${escapeHtml(collectors.sni.label)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">DNS-кэш</div>
            <div class="kv-val mono">${escapeHtml(rt.dns_cache_size.toLocaleString('ru-RU'))}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">Активных потоков</div>
            <div class="kv-val mono">${escapeHtml(rt.active_flows.toLocaleString('ru-RU'))}</div>
          </div>
          <div class="kv-item">
            <div class="kv-key">Строк в БД (48ч / 90д)</div>
            <div class="kv-val mono">${escapeHtml(rt.hourly_rows.toLocaleString('ru-RU'))} / ${escapeHtml(rt.daily_rows.toLocaleString('ru-RU'))}</div>
          </div>
        </div>
      `
      : '';

    const dnsWarningHtml =
      cfg.enabled && !rt.dns_enabled
        ? `
          <div class="alert-banner alert-banner-warning ${showMetrics ? 'mt-3' : ''}">
            ${icon('warning')}
            <div>
              <strong>DNS-перехват выключен:</strong>
              домены для соединений QUIC/HTTP3 и ECH не будут определяться по DNS. Для максимальной полноты определения сайтов включите DNS-перехват в блоке выше.
            </div>
          </div>
        `
        : '';

    const errHtml = rt.last_error
      ? `
        <div class="alert-banner alert-banner-danger ${showMetrics || dnsWarningHtml ? 'mt-3' : ''}">
          ${icon('alert')}
          <div><strong>Ошибка сборщика журнала трафика:</strong> ${escapeHtml(rt.last_error)}</div>
        </div>
      `
      : '';

    return `${metricsHtml}${dnsWarningHtml}${errHtml}`;
  }

  function renderTrafficLogSection({ preserveFormValues = false } = {}) {
    if (unmounted) {
      return;
    }

    if (tlogLoading && !tlogState) {
      tlogBadgeEl.innerHTML = '';
      tlogBodyEl.innerHTML = renderLoadingState('Загрузка настроек журнала трафика…');
      return;
    }

    if (tlogError && !tlogState) {
      tlogBadgeEl.innerHTML = statusBadge('ERROR');
      tlogBodyEl.innerHTML = `
        <div class="alert-banner alert-banner-danger items-center justify-between flex-wrap">
          <div class="flex items-center gap-2">
            ${icon('alert')}
            <span>${escapeHtml(tlogError)}</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-action="reload-tlog">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        </div>
      `;
      return;
    }

    const cfg = tlogState?.config || {
      enabled: false,
      sni_enabled: true,
    };
    const rt = tlogState?.runtime || {
      enabled: false,
      sni_enabled: true,
      running: false,
      conntrack_ok: false,
      dns_ok: false,
      dns_enabled: true,
      sni_ok: false,
      sni_mode: 'off',
      dns_cache_size: 0,
      active_flows: 0,
      hourly_rows: 0,
      daily_rows: 0,
      last_error: '',
    };

    const collectors = describeTrafficLogCollectors(cfg, rt);

    if (cfg.enabled) {
      tlogBadgeEl.innerHTML = `
        <span class="badge badge-online"><span class="status-dot"></span>Включён</span>
        <span class="badge ${collectors.conntrack.badgeCls}">conntrack: ${escapeHtml(collectors.conntrack.label)}</span>
        <span class="badge ${collectors.dns.badgeCls}">DNS: ${escapeHtml(collectors.dns.label)}</span>
        <span class="badge ${collectors.sni.badgeCls}">SNI: ${escapeHtml(collectors.sni.label)}</span>
      `;
    } else {
      tlogBadgeEl.innerHTML = `
        <span class="badge badge-neutral"><span class="status-dot"></span>Выключен</span>
      `;
    }

    const runtimeHtml = buildTrafficLogRuntimeHtml(cfg, rt);

    // Если пользователь изменил тумблеры и пришло фоновое обновление — обновляем только runtime-блок
    const existingForm = /** @type {HTMLFormElement | null} */ (
      tlogBodyEl.querySelector('#diag-tlog-form')
    );
    if (preserveFormValues && tlogDirty && existingForm) {
      const statusBox = tlogBodyEl.querySelector('[data-tlog-runtime-box]');
      if (statusBox) {
        statusBox.innerHTML = runtimeHtml;
        statusBox.classList.toggle('mb-4', Boolean(runtimeHtml.trim()));
      }
      return;
    }

    tlogBodyEl.innerHTML = `
      <p class="text-secondary mb-4" style="margin-top: 0; font-size: 13px;">
        Пассивный гибридный учёт посещений корневых сайтов по клиентам (<span class="mono">conntrack</span> + <span class="mono">dnsmasq</span> + TCP SNI/HTTP Host). Хранение: 48 часов по часам и 90 дней по дням.
      </p>

      <div data-tlog-runtime-box class="${runtimeHtml.trim() ? 'mb-4' : ''}">
        ${runtimeHtml}
      </div>

      <form id="diag-tlog-form" novalidate>
        <div class="form-group">
          <label class="flex items-center gap-3" for="tlog-enabled" style="cursor: pointer;">
            <span class="toggle-switch">
              <input
                type="checkbox"
                id="tlog-enabled"
                name="enabled"
                ${cfg.enabled ? 'checked' : ''}
              >
              <span class="toggle-slider"></span>
            </span>
            <span>
              <strong>Включить сбор журнала трафика</strong>
              <span class="cell-sub" style="display: block;">
                Включает пассивный учёт завершённых клиентских соединений через <span class="mono">nf_conntrack</span> с агрегацией до корневого домена (<span class="mono">eTLD+1</span>).
              </span>
            </span>
          </label>
        </div>

        <div class="form-group">
          <label class="flex items-center gap-3" for="tlog-sni-enabled" style="cursor: pointer;">
            <span class="toggle-switch">
              <input
                type="checkbox"
                id="tlog-sni-enabled"
                name="sni_enabled"
                ${cfg.sni_enabled ? 'checked' : ''}
              >
              <span class="toggle-slider"></span>
            </span>
            <span>
              <strong>Пассивный перехват TCP SNI / HTTP Host (<span class="mono">MYNET_SNI</span> + <span class="mono">NFLOG</span>)</strong>
              <span class="cell-sub" style="display: block;">
                Определяет домены для клиентов с DoH / Private DNS и при общих IP-адресах CDN (Cloudflare и др.) без проксирования трафика.
              </span>
            </span>
          </label>
        </div>

        <div id="diag-tlog-error" class="alert-banner alert-banner-danger mb-3 hidden" role="alert"></div>

        <div class="flex items-center gap-3 flex-wrap">
          <button type="submit" id="btn-tlog-save" class="btn btn-primary" ${savingTlog ? 'disabled' : ''}>
            ${savingTlog ? '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>' : `${icon('check')}<span>Сохранить настройки журнала</span>`}
          </button>
          <button type="button" class="btn btn-secondary" data-action="open-traffic-log">
            ${icon('activity')}
            <span>Открыть журнал трафика</span>
          </button>
          <button type="button" id="btn-tlog-clear" class="btn btn-danger-soft" data-action="clear-traffic-log" ${clearingTlog ? 'disabled' : ''}>
            ${clearingTlog ? '<span class="spinner" aria-hidden="true"></span><span>Очистка…</span>' : `${icon('trash')}<span>Очистить историю</span>`}
          </button>
        </div>
      </form>
    `;
  }

  function showTrafficLogFormError(message) {
    const errEl = tlogBodyEl.querySelector('#diag-tlog-error');
    if (!errEl) {
      return;
    }
    if (!message) {
      errEl.classList.add('hidden');
      errEl.innerHTML = '';
      return;
    }
    errEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    errEl.classList.remove('hidden');
  }

  async function loadTrafficLogSettings({ silent = false } = {}) {
    if (typeof api.getTrafficLogSettings !== 'function') {
      tlogLoading = false;
      tlogError = 'API настроек журнала трафика недоступен.';
      renderTrafficLogSection();
      return;
    }

    const seq = ++tlogSeq;
    if (!silent && !tlogState) {
      tlogLoading = true;
      tlogError = null;
      renderTrafficLogSection();
    }

    try {
      const res = await api.getTrafficLogSettings();
      if (unmounted || seq !== tlogSeq) {
        return;
      }
      tlogState = extractTrafficLogPayload(res);
      tlogLoading = false;
      tlogError = null;
      renderTrafficLogSection({ preserveFormValues: silent });
    } catch (err) {
      if (unmounted || seq !== tlogSeq) {
        return;
      }
      const message = formatApiError(err);
      tlogLoading = false;
      tlogError = message;
      if (silent && tlogState) {
        showToast(message, 'error');
      } else {
        renderTrafficLogSection();
      }
    }
  }

  async function handleTrafficLogSubmit(event) {
    event.preventDefault();
    if (savingTlog || unmounted) {
      return;
    }

    showTrafficLogFormError('');

    if (typeof api.updateTrafficLogSettings !== 'function') {
      const msg = 'API сохранения настроек журнала трафика недоступен.';
      showTrafficLogFormError(msg);
      showToast(msg, 'error');
      return;
    }

    const form = /** @type {HTMLFormElement | null} */ (
      tlogBodyEl.querySelector('#diag-tlog-form')
    );
    const enabledInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#tlog-enabled')
    );
    const sniInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#tlog-sni-enabled')
    );
    const saveBtn = /** @type {HTMLButtonElement | null} */ (
      form?.querySelector('#btn-tlog-save')
    );

    const enabled = Boolean(enabledInput?.checked);
    const sniEnabled = Boolean(sniInput?.checked);

    savingTlog = true;
    if (saveBtn) {
      saveBtn.disabled = true;
      saveBtn.innerHTML =
        '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
    }

    try {
      const res = await api.updateTrafficLogSettings({
        enabled,
        sni_enabled: sniEnabled,
      });
      if (unmounted) {
        return;
      }

      tlogDirty = false;
      if (res && typeof res === 'object') {
        tlogState = extractTrafficLogPayload(res);
      }

      const applyErrors = Array.isArray(res?.apply?.errors)
        ? res.apply.errors.filter(Boolean)
        : [];
      if (applyErrors.length > 0) {
        showToast(
          `Настройки журнала трафика сохранены, но применение завершилось с ошибкой: ${applyErrors[0]}`,
          'warning',
          7500
        );
      } else if (tlogState?.runtime?.last_error) {
        showToast(
          `Настройки журнала трафика сохранены, но возникла ошибка сборщика: ${tlogState.runtime.last_error}`,
          'warning',
          7500
        );
      } else {
        showToast(
          enabled
            ? 'Настройки журнала трафика сохранены и применены.'
            : 'Сбор журнала трафика отключён, настройки применены.',
          'success'
        );
      }

      renderTrafficLogSection();

      await Promise.all([
        loadTrafficLogSettings({ silent: true }),
        loadDnsSettings({ silent: true }),
        loadStatus({ silent: true }),
        loadDiagnostics({ silent: true }),
      ]);
      if (typeof ctx.refreshStatus === 'function') {
        ctx.refreshStatus().catch(() => {});
      }
    } catch (err) {
      if (!unmounted) {
        const msg = formatApiError(err);
        showTrafficLogFormError(msg);
        showToast(msg, 'error', 6500);
      }
    } finally {
      savingTlog = false;
      if (!unmounted) {
        const currentBtn = /** @type {HTMLButtonElement | null} */ (
          tlogBodyEl.querySelector('#btn-tlog-save')
        );
        if (currentBtn) {
          currentBtn.disabled = false;
          currentBtn.innerHTML = `${icon('check')}<span>Сохранить настройки журнала</span>`;
        }
      }
    }
  }

  async function handleClearTrafficLog() {
    if (clearingTlog || unmounted) {
      return;
    }

    if (typeof api.clearTrafficLog !== 'function') {
      showToast('API очистки журнала трафика недоступен.', 'error');
      return;
    }

    const confirmed = await confirmModal({
      title: 'Очистить историю посещения сайтов?',
      message:
        'Удалить всю накопленную историю посещения сайтов (почасовую за 48ч и дневную за 90д)? Остальные метрики трафика не будут затронуты.',
      confirmText: 'Очистить историю',
      cancelText: 'Отмена',
      danger: true,
    });

    if (!confirmed || unmounted) {
      return;
    }

    clearingTlog = true;
    const clearBtn = /** @type {HTMLButtonElement | null} */ (
      tlogBodyEl.querySelector('#btn-tlog-clear')
    );
    if (clearBtn) {
      clearBtn.disabled = true;
      clearBtn.innerHTML =
        '<span class="spinner" aria-hidden="true"></span><span>Очистка…</span>';
    }

    try {
      const res = await api.clearTrafficLog();
      if (unmounted) {
        return;
      }

      const counts = extractClearTrafficLogCounts(res);
      if (counts.hourly !== null && counts.daily !== null && counts.total !== null) {
        showToast(
          `История посещения сайтов очищена (удалено строк: ${counts.total.toLocaleString('ru-RU')} — 48ч: ${counts.hourly.toLocaleString('ru-RU')}, 90д: ${counts.daily.toLocaleString('ru-RU')}).`,
          'success'
        );
      } else if (counts.total !== null) {
        showToast(
          `История посещения сайтов очищена (удалено строк: ${counts.total.toLocaleString('ru-RU')}).`,
          'success'
        );
      } else {
        showToast('История посещения сайтов очищена.', 'success');
      }

      if (tlogState && tlogState.runtime) {
        tlogState.runtime.hourly_rows = 0;
        tlogState.runtime.daily_rows = 0;
        renderTrafficLogSection({ preserveFormValues: true });
      }

      await loadTrafficLogSettings({ silent: true });
    } catch (err) {
      if (!unmounted) {
        showToast(formatApiError(err), 'error', 6500);
      }
    } finally {
      clearingTlog = false;
      if (!unmounted) {
        const currentBtn = /** @type {HTMLButtonElement | null} */ (
          tlogBodyEl.querySelector('#btn-tlog-clear')
        );
        if (currentBtn) {
          currentBtn.disabled = false;
          currentBtn.innerHTML = `${icon('trash')}<span>Очистить историю</span>`;
        }
      }
    }
  }

  /**
   * Формирует HTML-сетку .kv-grid с живыми параметрами сетевого канала входного сервера.
   * @param {number | null} envCap
   * @param {Record<string, any>} rt
   * @returns {string}
   */
  function buildServerNetworkRuntimeHtml(envCap, rt) {
    const ifaceLabel = formatNetInterfaceLabel(rt.net_iface, rt.net_source);
    const hasIface = Boolean(rt.net_iface);

    const hasLinkSpeed = rt.net_link_speed_mbps !== null;
    const linkSpeedLabel = hasLinkSpeed
      ? formatCapacityMbpsValue(rt.net_link_speed_mbps)
      : 'Не определена (виртуальный NIC)';

    const hasEnvCap = envCap !== null;
    const envCapLabel = hasEnvCap ? formatCapacityMbpsValue(envCap) : 'Не задана';

    const hasActiveCap = rt.net_capacity_mbps !== null;
    const sourceLabel = formatCapacitySourceLabel(rt.net_capacity_source);
    const activeCapLabel = hasActiveCap
      ? sourceLabel
        ? `${formatCapacityCompact(rt.net_capacity_mbps)} (${sourceLabel})`
        : formatCapacityCompact(rt.net_capacity_mbps)
      : 'Авто не определено';

    const hasSpeed = rt.net_rx_mbps !== null || rt.net_tx_mbps !== null;
    const speedSummary = hasSpeed
      ? `↓ ${formatNetSpeedNum(rt.net_rx_mbps ?? 0)} / ↑ ${formatNetSpeedNum(rt.net_tx_mbps ?? 0)} Мбит/с${
          rt.net_used_pct !== null ? ` (${rt.net_used_pct.toFixed(1)}%)` : ''
        }`
      : 'Ожидание замера…';

    const usedPct = rt.net_used_pct;
    const speedSubCls =
      usedPct !== null && usedPct >= 90
        ? 'text-danger'
        : usedPct !== null && usedPct >= 75
          ? 'text-warning'
          : '';

    return `
      <div class="kv-grid">
        <div class="kv-item">
          <div class="kv-key">Отслеживаемый интерфейс</div>
          <div class="kv-val mono ${hasIface ? '' : 'text-muted'}">${escapeHtml(ifaceLabel)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Скорость линка (ОС)</div>
          <div class="kv-val mono ${hasLinkSpeed ? '' : 'text-muted'}">${escapeHtml(linkSpeedLabel)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Переменная ENV</div>
          <div class="kv-val mono ${hasEnvCap ? '' : 'text-muted'}">${escapeHtml(envCapLabel)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-key">Активный лимит и загрузка</div>
          <div class="kv-val mono ${hasActiveCap ? '' : 'text-warning'}">${escapeHtml(activeCapLabel)}</div>
          <div class="cell-sub mono ${speedSubCls}">${escapeHtml(speedSummary)}</div>
        </div>
      </div>
    `;
  }

  /**
   * Синхронизирует подсветку кнопок-пресетов и доступность кнопки сброса с текущим вводом.
   */
  function syncServerNetFormControls() {
    const form = /** @type {HTMLFormElement | null} */ (
      serverNetBodyEl.querySelector('#diag-server-network-form')
    );
    if (!form) {
      return;
    }

    const capacityInput = /** @type {HTMLInputElement | null} */ (
      form.querySelector('#diag-server-net-capacity')
    );
    const resetBtn = /** @type {HTMLButtonElement | null} */ (
      form.querySelector('#btn-server-net-reset')
    );

    const rawValue = (capacityInput?.value ?? '').trim().replace(',', '.');
    const badInput = Boolean(capacityInput?.validity?.badInput);
    const parsed = rawValue !== '' && !badInput ? Number(rawValue) : null;
    const activeVal = parsed !== null && Number.isFinite(parsed) ? parsed : null;

    form.querySelectorAll('.net-preset-btn[data-net-preset]').forEach((btn) => {
      const presetVal = Number(btn.getAttribute('data-net-preset'));
      const isActive = activeVal !== null && presetVal === activeVal;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    });

    if (resetBtn) {
      const hasSavedManual =
        serverNetState?.server?.network_capacity_mbps !== null &&
        serverNetState?.server?.network_capacity_mbps !== undefined;
      const hasInputValue = rawValue !== '' || badInput;
      resetBtn.disabled = savingServerNet || (!hasSavedManual && !hasInputValue);
    }
  }

  function renderServerNetworkSection({ preserveFormValues = false } = {}) {
    if (unmounted) {
      return;
    }

    if (serverNetLoading && !serverNetState) {
      serverNetBadgeEl.innerHTML = '';
      serverNetBodyEl.innerHTML = renderLoadingState(
        'Загрузка параметров сетевого канала сервера…'
      );
      return;
    }

    if (serverNetError && !serverNetState) {
      serverNetBadgeEl.innerHTML = statusBadge('ERROR');
      serverNetBodyEl.innerHTML = `
        <div class="alert-banner alert-banner-danger items-center justify-between flex-wrap">
          <div class="flex items-center gap-2">
            ${icon('alert')}
            <span>${escapeHtml(serverNetError)}</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-action="reload-server-net">
            ${icon('refresh')}
            <span>Повторить</span>
          </button>
        </div>
      `;
      return;
    }

    const manualCapacity = serverNetState?.server?.network_capacity_mbps ?? null;
    const envCapacity = serverNetState?.env_capacity_mbps ?? null;
    const rt = serverNetState?.runtime || {
      net_iface: null,
      net_source: null,
      net_rx_mbps: null,
      net_tx_mbps: null,
      net_total_mbps: null,
      net_link_speed_mbps: null,
      net_capacity_mbps: null,
      net_capacity_source: 'unknown',
      net_used_pct: null,
    };

    if (rt.net_capacity_mbps !== null) {
      const sourceLabel = formatCapacitySourceLabel(rt.net_capacity_source);
      const badgeLabel = sourceLabel
        ? `${formatCapacityCompact(rt.net_capacity_mbps)} (${sourceLabel})`
        : formatCapacityCompact(rt.net_capacity_mbps);
      const capBadgeCls =
        rt.net_capacity_source === 'detected' ? 'badge-online' : 'badge-accent';

      let loadBadgeHtml = '';
      if (rt.net_used_pct !== null) {
        const loadCls =
          rt.net_used_pct >= 90
            ? 'badge-danger'
            : rt.net_used_pct >= 75
              ? 'badge-warning'
              : 'badge-neutral';
        loadBadgeHtml = `<span class="badge ${loadCls} mono">Загрузка: ${escapeHtml(rt.net_used_pct.toFixed(1))}%</span>`;
      }

      serverNetBadgeEl.innerHTML = `
        <span class="badge ${capBadgeCls}"><span class="status-dot"></span>${escapeHtml(badgeLabel)}</span>
        ${loadBadgeHtml}
      `;
    } else {
      serverNetBadgeEl.innerHTML = `
        <span class="badge badge-warning"><span class="status-dot"></span>Авто не определено</span>
      `;
    }

    const runtimeHtml = buildServerNetworkRuntimeHtml(envCapacity, rt);

    // При фоновом обновлении не сбрасываем незавершённый ввод пользователя
    const existingForm = /** @type {HTMLFormElement | null} */ (
      serverNetBodyEl.querySelector('#diag-server-network-form')
    );
    if (preserveFormValues && serverNetDirty && existingForm) {
      const runtimeBox = serverNetBodyEl.querySelector('[data-server-network-runtime-box]');
      if (runtimeBox) {
        runtimeBox.innerHTML = runtimeHtml;
      }
      syncServerNetFormControls();
      return;
    }

    serverNetBodyEl.innerHTML = `
      <div data-server-network-runtime-box class="mb-4">
        ${runtimeHtml}
      </div>

      <form id="diag-server-network-form" novalidate>
        <div class="form-group">
          <label class="form-label" for="diag-server-net-capacity">
            <span>Пропускная способность канала (Мбит/с)</span>
            <span class="text-muted mono">${MIN_SERVER_NET_CAPACITY_MBPS}..${MAX_SERVER_NET_CAPACITY_MBPS.toLocaleString('ru-RU')} Мбит/с</span>
          </label>
          <input
            id="diag-server-net-capacity"
            name="network_capacity_mbps"
            type="number"
            class="form-input mono"
            style="max-width: 320px;"
            min="${MIN_SERVER_NET_CAPACITY_MBPS}"
            max="${MAX_SERVER_NET_CAPACITY_MBPS}"
            step="any"
            placeholder="Авто (ОС / ENV)"
            value="${manualCapacity !== null ? escapeHtml(manualCapacity) : ''}"
            ${savingServerNet ? 'disabled' : ''}
          >
          <div class="net-preset-group mt-2" role="group" aria-label="Быстрые пресеты пропускной способности">
            ${SERVER_NET_CAPACITY_PRESETS.map((preset) => {
              const isActive = manualCapacity !== null && manualCapacity === preset.value;
              return `
                <button
                  type="button"
                  class="net-preset-btn${isActive ? ' active' : ''}"
                  data-net-preset="${preset.value}"
                  aria-pressed="${isActive ? 'true' : 'false'}"
                  title="${preset.value} Мбит/с"
                  ${savingServerNet ? 'disabled' : ''}
                >
                  ${escapeHtml(preset.label)}
                </button>
              `;
            }).join('')}
          </div>
          <p class="form-hint">
            Задайте тарифную пропускную способность канала хостера в Мбит/с или оставьте поле пустым для автоопределения.
          </p>
        </div>

        <div class="alert-banner alert-banner-info mb-3">
          ${icon('info')}
          <div>
            <strong>Расчёт загрузки (Full-Duplex):</strong>
            <span class="mono">max(RX, TX) / канал × 100%</span> — транзитный VPN-трафик не удваивает загрузку канала.
            <strong>Приоритет:</strong>
            Вручную в Web-UI → <span class="mono">ENV SERVER_NETWORK_CAPACITY_MBPS</span> → Автоопределение ОС.
          </div>
        </div>

        <div id="diag-server-net-error" class="alert-banner alert-banner-danger mb-3 hidden" role="alert"></div>

        <div class="flex items-center gap-3 flex-wrap">
          <button type="submit" id="btn-server-net-save" class="btn btn-primary" ${savingServerNet ? 'disabled' : ''}>
            ${savingServerNet ? '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>' : `${icon('check')}<span>Сохранить</span>`}
          </button>
          <button
            type="button"
            id="btn-server-net-reset"
            class="btn btn-secondary"
            data-action="reset-server-net"
            ${savingServerNet || manualCapacity === null ? 'disabled' : ''}
          >
            ${icon('refresh')}
            <span>Сбросить на авто</span>
          </button>
        </div>
      </form>
    `;
  }

  function showServerNetFormError(message) {
    const errEl = serverNetBodyEl.querySelector('#diag-server-net-error');
    if (!errEl) {
      return;
    }
    if (!message) {
      errEl.classList.add('hidden');
      errEl.innerHTML = '';
      return;
    }
    errEl.innerHTML = `${icon('alert')}<span>${escapeHtml(message)}</span>`;
    errEl.classList.remove('hidden');
  }

  async function loadServerNetworkSettings({ silent = false } = {}) {
    if (typeof api.getSystemNetwork !== 'function') {
      serverNetLoading = false;
      serverNetError = 'API параметров сетевого канала сервера недоступен.';
      renderServerNetworkSection();
      return;
    }

    const seq = ++serverNetSeq;
    if (!silent && !serverNetState) {
      serverNetLoading = true;
      serverNetError = null;
      renderServerNetworkSection();
    }

    try {
      const res = await api.getSystemNetwork();
      if (unmounted || seq !== serverNetSeq) {
        return;
      }
      serverNetState = extractServerNetworkPayload(res);
      serverNetLoading = false;
      serverNetError = null;
      renderServerNetworkSection({ preserveFormValues: silent });
    } catch (err) {
      if (unmounted || seq !== serverNetSeq) {
        return;
      }
      const message = formatApiError(err);
      serverNetLoading = false;
      serverNetError = message;
      if (silent && serverNetState) {
        showToast(message, 'error');
      } else {
        renderServerNetworkSection();
      }
    }
  }

  /**
   * Сохраняет ручное значение пропускной способности (или сбрасывает на null).
   * @param {number | null} capacityValue
   * @param {{ isReset?: boolean }} [options]
   */
  async function saveServerNetworkCapacity(capacityValue, { isReset = false } = {}) {
    if (savingServerNet || unmounted) {
      return;
    }

    showServerNetFormError('');

    if (typeof api.updateSystemNetwork !== 'function') {
      const msg = 'API сохранения параметров сетевого канала сервера недоступен.';
      showServerNetFormError(msg);
      showToast(msg, 'error');
      return;
    }

    const form = /** @type {HTMLFormElement | null} */ (
      serverNetBodyEl.querySelector('#diag-server-network-form')
    );
    const capacityInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#diag-server-net-capacity')
    );
    const saveBtn = /** @type {HTMLButtonElement | null} */ (
      form?.querySelector('#btn-server-net-save')
    );
    const resetBtn = /** @type {HTMLButtonElement | null} */ (
      form?.querySelector('#btn-server-net-reset')
    );

    savingServerNet = true;
    if (capacityInput) {
      capacityInput.disabled = true;
    }
    form?.querySelectorAll('.net-preset-btn[data-net-preset]').forEach((btn) => {
      if (btn instanceof HTMLButtonElement) {
        btn.disabled = true;
      }
    });
    if (saveBtn) {
      saveBtn.disabled = true;
      if (!isReset) {
        saveBtn.innerHTML =
          '<span class="spinner" aria-hidden="true"></span><span>Сохранение…</span>';
      }
    }
    if (resetBtn) {
      resetBtn.disabled = true;
      if (isReset) {
        resetBtn.innerHTML =
          '<span class="spinner" aria-hidden="true"></span><span>Сброс…</span>';
      }
    }

    let succeeded = false;
    let needsRefresh = false;

    try {
      const res = await api.updateSystemNetwork({
        network_capacity_mbps: capacityValue,
      });
      if (unmounted) {
        return;
      }

      serverNetDirty = false;
      if (res && typeof res === 'object') {
        serverNetState = extractServerNetworkPayload(res);
        needsRefresh = !res.runtime;
      } else {
        needsRefresh = true;
      }
      succeeded = true;

      showToast('Настройка сетевого канала сохранена', 'success');
    } catch (err) {
      if (!unmounted) {
        const msg = formatApiError(err);
        showServerNetFormError(msg);
        showToast(msg, 'error', 6500);
      }
    } finally {
      savingServerNet = false;
      if (!unmounted) {
        if (succeeded) {
          renderServerNetworkSection();
        } else {
          const curForm = serverNetBodyEl.querySelector('#diag-server-network-form');
          if (curForm) {
            const curInput = curForm.querySelector('#diag-server-net-capacity');
            if (curInput instanceof HTMLInputElement) {
              curInput.disabled = false;
            }
            curForm.querySelectorAll('.net-preset-btn[data-net-preset]').forEach((btn) => {
              if (btn instanceof HTMLButtonElement) {
                btn.disabled = false;
              }
            });
            const curSaveBtn = curForm.querySelector('#btn-server-net-save');
            if (curSaveBtn instanceof HTMLButtonElement) {
              curSaveBtn.disabled = false;
              curSaveBtn.innerHTML = `${icon('check')}<span>Сохранить</span>`;
            }
            const curResetBtn = curForm.querySelector('#btn-server-net-reset');
            if (curResetBtn instanceof HTMLButtonElement) {
              curResetBtn.innerHTML = `${icon('refresh')}<span>Сбросить на авто</span>`;
            }
            syncServerNetFormControls();
          }
        }
      }
    }

    if (succeeded && needsRefresh && !unmounted) {
      await loadServerNetworkSettings({ silent: true });
    }
  }

  async function handleServerNetworkSubmit(event) {
    event.preventDefault();
    if (savingServerNet || unmounted) {
      return;
    }

    showServerNetFormError('');

    const form = /** @type {HTMLFormElement | null} */ (
      serverNetBodyEl.querySelector('#diag-server-network-form')
    );
    const capacityInput = /** @type {HTMLInputElement | null} */ (
      form?.querySelector('#diag-server-net-capacity')
    );

    if (capacityInput?.validity?.badInput) {
      showServerNetFormError(
        `Введите корректное число от ${MIN_SERVER_NET_CAPACITY_MBPS} до ${MAX_SERVER_NET_CAPACITY_MBPS.toLocaleString('ru-RU')} Мбит/с.`
      );
      capacityInput.focus();
      return;
    }

    const rawValue = (capacityInput?.value ?? '').trim().replace(',', '.');
    /** @type {number | null} */
    let capacityValue = null;

    if (rawValue !== '') {
      const parsed = Number(rawValue);
      if (
        !Number.isFinite(parsed) ||
        parsed < MIN_SERVER_NET_CAPACITY_MBPS ||
        parsed > MAX_SERVER_NET_CAPACITY_MBPS
      ) {
        showServerNetFormError(
          `Пропускная способность канала должна быть числом от ${MIN_SERVER_NET_CAPACITY_MBPS} до ${MAX_SERVER_NET_CAPACITY_MBPS.toLocaleString('ru-RU')} Мбит/с (или оставьте поле пустым для автоопределения).`
        );
        capacityInput?.focus();
        return;
      }
      capacityValue = parsed;
    }

    await saveServerNetworkCapacity(capacityValue, { isReset: false });
  }

  async function handleServerNetworkReset() {
    if (savingServerNet || unmounted) {
      return;
    }

    const capacityInput = /** @type {HTMLInputElement | null} */ (
      serverNetBodyEl.querySelector('#diag-server-net-capacity')
    );
    if (capacityInput) {
      capacityInput.value = '';
    }
    syncServerNetFormControls();
    await saveServerNetworkCapacity(null, { isReset: true });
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
        loadDnsSettings({ silent }),
        loadTrafficLogSettings({ silent }),
        loadServerNetworkSettings({ silent }),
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
        loadDnsSettings({ silent: true }),
        loadTrafficLogSettings({ silent: true }),
        loadServerNetworkSettings({ silent: true }),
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

  const onDnsBodySubmit = (event) => {
    const target = event.target;
    if (target instanceof HTMLFormElement && target.id === 'diag-dns-form') {
      handleDnsSubmit(event);
    }
  };

  const onDnsBodyClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    if (target.closest('[data-action="reload-dns"]')) {
      loadDnsSettings({ silent: false });
    }
  };

  const onDnsBodyInput = () => {
    dnsDirty = true;
    showDnsFormError('');
  };

  const onTlogBodySubmit = (event) => {
    const target = event.target;
    if (target instanceof HTMLFormElement && target.id === 'diag-tlog-form') {
      handleTrafficLogSubmit(event);
    }
  };

  const onTlogBodyClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    if (target.closest('[data-action="reload-tlog"]')) {
      loadTrafficLogSettings({ silent: false });
      return;
    }
    if (target.closest('[data-action="open-traffic-log"]')) {
      if (typeof ctx.navigate === 'function') {
        ctx.navigate('traffic-log');
      }
      return;
    }
    if (target.closest('[data-action="clear-traffic-log"]')) {
      handleClearTrafficLog();
    }
  };

  const onTlogBodyChange = (event) => {
    const target = event.target;
    if (target instanceof HTMLInputElement && target.closest('#diag-tlog-form')) {
      tlogDirty = true;
      showTrafficLogFormError('');
    }
  };

  const onServerNetBodySubmit = (event) => {
    const target = event.target;
    if (target instanceof HTMLFormElement && target.id === 'diag-server-network-form') {
      handleServerNetworkSubmit(event);
    }
  };

  const onServerNetBodyClick = (event) => {
    const target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    if (target.closest('[data-action="reload-server-net"]')) {
      loadServerNetworkSettings({ silent: false });
      return;
    }
    const presetBtn = target.closest('.net-preset-btn[data-net-preset]');
    if (presetBtn && !savingServerNet) {
      const presetVal = presetBtn.getAttribute('data-net-preset');
      const capacityInput = /** @type {HTMLInputElement | null} */ (
        serverNetBodyEl.querySelector('#diag-server-net-capacity')
      );
      if (capacityInput && presetVal) {
        capacityInput.value = presetVal;
        serverNetDirty = true;
        showServerNetFormError('');
        syncServerNetFormControls();
      }
      return;
    }
    if (target.closest('[data-action="reset-server-net"]')) {
      handleServerNetworkReset();
    }
  };

  const onServerNetBodyInput = (event) => {
    const target = event.target;
    if (target instanceof HTMLInputElement && target.id === 'diag-server-net-capacity') {
      serverNetDirty = true;
      showServerNetFormError('');
      syncServerNetFormControls();
    }
  };

  refreshAllBtn.addEventListener('click', onRefreshAllClick);
  applyBtn.addEventListener('click', handleApply);
  refreshTermBtn.addEventListener('click', onRefreshTerminalClick);
  copyBtn.addEventListener('click', onCopyClick);
  tabsEl.addEventListener('click', onTabsClick);
  dnsBodyEl.addEventListener('submit', onDnsBodySubmit);
  dnsBodyEl.addEventListener('click', onDnsBodyClick);
  dnsBodyEl.addEventListener('input', onDnsBodyInput);
  dnsBodyEl.addEventListener('change', onDnsBodyInput);
  tlogBodyEl.addEventListener('submit', onTlogBodySubmit);
  tlogBodyEl.addEventListener('click', onTlogBodyClick);
  tlogBodyEl.addEventListener('change', onTlogBodyChange);
  serverNetBodyEl.addEventListener('submit', onServerNetBodySubmit);
  serverNetBodyEl.addEventListener('click', onServerNetBodyClick);
  serverNetBodyEl.addEventListener('input', onServerNetBodyInput);
  serverNetBodyEl.addEventListener('change', onServerNetBodyInput);
  passwordForm.addEventListener('submit', handlePasswordSubmit);
  passwordForm.addEventListener('click', onPasswordFormClick);
  currentPasswordInput.addEventListener('input', onPasswordInput);
  newPasswordInput.addEventListener('input', onPasswordInput);
  confirmPasswordInput.addEventListener('input', onPasswordInput);

  // Первичная загрузка данных
  loadStatus({ silent: false });
  loadDnsSettings({ silent: false });
  loadTrafficLogSettings({ silent: false });
  loadServerNetworkSettings({ silent: false });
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
      dnsBodyEl.removeEventListener('submit', onDnsBodySubmit);
      dnsBodyEl.removeEventListener('click', onDnsBodyClick);
      dnsBodyEl.removeEventListener('input', onDnsBodyInput);
      dnsBodyEl.removeEventListener('change', onDnsBodyInput);
      tlogBodyEl.removeEventListener('submit', onTlogBodySubmit);
      tlogBodyEl.removeEventListener('click', onTlogBodyClick);
      tlogBodyEl.removeEventListener('change', onTlogBodyChange);
      serverNetBodyEl.removeEventListener('submit', onServerNetBodySubmit);
      serverNetBodyEl.removeEventListener('click', onServerNetBodyClick);
      serverNetBodyEl.removeEventListener('input', onServerNetBodyInput);
      serverNetBodyEl.removeEventListener('change', onServerNetBodyInput);
      passwordForm.removeEventListener('submit', handlePasswordSubmit);
      passwordForm.removeEventListener('click', onPasswordFormClick);
      currentPasswordInput.removeEventListener('input', onPasswordInput);
      newPasswordInput.removeEventListener('input', onPasswordInput);
      confirmPasswordInput.removeEventListener('input', onPasswordInput);
    },
  };
}
