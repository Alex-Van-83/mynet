/**
 * Автономный локальный SVG-движок графиков и диаграмм для MyNet Web-UI.
 * Нулевые внешние зависимости, тёмная палитра Stitch.
 */

export const CHART_PALETTE = [
  '#38BDF8',
  '#10B981',
  '#A78BFA',
  '#F59E0B',
  '#FB7185',
  '#2DD4BF',
  '#818CF8',
  '#F97316',
];

const THEME = {
  bg: '#0B0F17',
  surface: '#121826',
  border: '#1F2937',
  text: '#E5E7EB',
  textMuted: '#9CA3AF',
  textDim: '#6B7280',
  crosshair: '#4B5563',
};

const STYLES_ID = 'mynet-charts-base-styles';
const SAFE_COLOR_RE = /^(#[0-9a-fA-F]{3,8}|(rgb|rgba|hsl|hsla)\([0-9.,%\s+-]+\)|var\(--[a-zA-Z0-9_-]+\))$/;

let chartUidCounter = 0;

function ensureBaseStyles() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById(STYLES_ID)) return;

  const style = document.createElement('style');
  style.id = STYLES_ID;
  style.textContent = `
.mynet-chart {
  position: relative;
  width: 100%;
  color: ${THEME.text};
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  user-select: none;
  -webkit-user-select: none;
}
.mynet-chart .chart-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 14px;
  margin-bottom: 10px;
}
.mynet-chart .chart-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 8px;
  border-radius: 6px;
  border: 1px solid ${THEME.border};
  background: rgba(18, 24, 38, 0.75);
  color: ${THEME.text};
  font-size: 12px;
  line-height: 1.3;
  cursor: pointer;
  transition: opacity 0.15s ease, border-color 0.15s ease, background-color 0.15s ease;
}
.mynet-chart .chart-legend-item:hover {
  border-color: #374151;
  background: rgba(31, 41, 55, 0.85);
}
.mynet-chart .chart-legend-item.is-hidden {
  opacity: 0.42;
  text-decoration: line-through;
}
.mynet-chart .chart-legend-swatch {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  flex-shrink: 0;
}
.mynet-chart .chart-stage {
  position: relative;
  width: 100%;
}
.mynet-chart .chart-svg {
  display: block;
  width: 100%;
  overflow: visible;
  touch-action: pan-y;
}
.mynet-chart .chart-tooltip {
  position: absolute;
  top: 0;
  left: 0;
  z-index: 20;
  pointer-events: none;
  display: none;
  min-width: 150px;
  max-width: 320px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid ${THEME.border};
  background: rgba(11, 15, 23, 0.96);
  box-shadow: 0 10px 25px rgba(0, 0, 0, 0.48);
  color: ${THEME.text};
  font-size: 12px;
  line-height: 1.4;
}
.mynet-chart .chart-tooltip-time {
  color: ${THEME.textMuted};
  font-size: 11px;
  font-weight: 600;
  margin-bottom: 5px;
  padding-bottom: 4px;
  border-bottom: 1px solid ${THEME.border};
}
.mynet-chart .chart-tooltip-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 2px;
}
.mynet-chart .chart-tooltip-name {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: ${THEME.text};
}
.mynet-chart .chart-tooltip-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.mynet-chart .chart-tooltip-val {
  font-variant-numeric: tabular-nums;
  font-weight: 600;
  white-space: nowrap;
  color: #F9FAFB;
}
.mynet-chart .chart-tooltip-sub {
  font-size: 11px;
  color: ${THEME.textMuted};
  font-variant-numeric: tabular-nums;
  text-align: right;
  margin-top: 1px;
  margin-bottom: 3px;
  line-height: 1.3;
}
.mynet-chart .chart-tooltip-total {
  padding-bottom: 4px;
  margin-bottom: 4px;
  border-bottom: 1px solid ${THEME.border};
  font-weight: 600;
  color: #F9FAFB;
}
.chart-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  text-align: center;
  min-height: 120px;
  padding: 20px 16px;
  border-radius: 10px;
  border: 1px dashed ${THEME.border};
  background: rgba(18, 24, 38, 0.45);
  color: ${THEME.textMuted};
  font-size: 13px;
}
.chart-bars {
  display: flex;
  flex-direction: column;
  gap: 12px;
  width: 100%;
}
.chart-bar-item {
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.chart-bar-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.chart-bar-title {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
  flex: 1 1 auto;
}
.chart-bar-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  flex-shrink: 0;
}
.chart-bar-label {
  font-size: 13px;
  font-weight: 600;
  color: ${THEME.text};
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.chart-bar-sublabel {
  font-size: 11px;
  color: ${THEME.textMuted};
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.chart-bar-metrics {
  display: inline-flex;
  align-items: baseline;
  gap: 10px;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.chart-bar-mbps {
  color: #38BDF8;
  font-weight: 500;
}
.chart-bar-bytes {
  color: ${THEME.text};
  font-weight: 600;
}
.chart-bar-pct {
  color: ${THEME.textMuted};
  min-width: 44px;
  text-align: right;
}
.chart-bar-track {
  width: 100%;
  height: 8px;
  border-radius: 999px;
  background: ${THEME.border};
  overflow: hidden;
}
.chart-bar-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 0.35s ease;
}
`;
  if (typeof document.head.prepend === 'function') {
    document.head.prepend(style);
  } else {
    document.head.appendChild(style);
  }
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeColor(color, fallback) {
  if (typeof color === 'string') {
    const trimmed = color.trim();
    if (SAFE_COLOR_RE.test(trimmed)) {
      return trimmed;
    }
  }
  return fallback;
}

function toFiniteNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function normalizeTsMs(ts) {
  const num = toFiniteNumber(ts);
  if (num === null) return null;
  // Unix seconds (< 1e12) -> milliseconds
  return Math.abs(num) < 1e12 ? num * 1000 : num;
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatTimeAxis(ms, mode) {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const dd = pad2(d.getDate());
  const mm = pad2(d.getMonth() + 1);
  const hh = pad2(d.getHours());
  const mi = pad2(d.getMinutes());
  if (mode === 'date') return `${dd}.${mm}`;
  if (mode === 'datetime') return `${dd}.${mm} ${hh}:${mi}`;
  return `${hh}:${mi}`;
}

function formatTooltipTime(ms, mode) {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const dd = pad2(d.getDate());
  const mm = pad2(d.getMonth() + 1);
  const yyyy = d.getFullYear();
  if (mode === 'date') return `${dd}.${mm}.${yyyy}`;
  const hh = pad2(d.getHours());
  const mi = pad2(d.getMinutes());
  const ss = pad2(d.getSeconds());
  return ss !== '00' ? `${dd}.${mm} ${hh}:${mi}:${ss}` : `${dd}.${mm} ${hh}:${mi}`;
}

function formatAxisTick(value, step, yUnit) {
  if (!Number.isFinite(value)) return '';
  const abs = Math.abs(value);
  let text;
  if (abs >= 1e6) {
    text = `${(value / 1e6).toFixed(abs >= 1e7 ? 0 : 1)}M`;
  } else if (abs >= 1e4) {
    text = `${(value / 1e3).toFixed(abs >= 1e5 ? 0 : 1)}k`;
  } else {
    let frac = 0;
    if (step > 0 && step < 1) {
      frac = Math.min(3, Math.ceil(-Math.log10(step)));
    } else if (Math.abs(value - Math.round(value)) > 1e-6) {
      frac = 1;
    }
    text = Number(value.toFixed(frac)).toString();
  }
  return yUnit === '%' ? `${text}%` : text;
}

function formatTooltipValue(value, decimals, yUnit) {
  if (value === null || !Number.isFinite(value)) return '—';
  const safeDecimals = Math.max(0, Math.min(6, Number.isInteger(decimals) ? decimals : 1));
  const numStr = value.toFixed(safeDecimals);
  if (!yUnit) return numStr;
  return yUnit === '%' ? `${numStr}%` : `${numStr} ${yUnit}`;
}

function formatBytes(bytes) {
  const num = toFiniteNumber(bytes);
  if (num === null || num <= 0) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let idx = 0;
  let val = num;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} ${units[0]}`;
  const digits = val < 10 ? 2 : val < 100 ? 1 : 0;
  return `${val.toFixed(digits)} ${units[idx]}`;
}

function niceStep(rawStep) {
  if (!Number.isFinite(rawStep) || rawStep <= 0) return 1;
  const exp = Math.floor(Math.log10(rawStep));
  const pow = Math.pow(10, exp);
  const frac = rawStep / pow;
  let niceFrac;
  if (frac <= 1) niceFrac = 1;
  else if (frac <= 2) niceFrac = 2;
  else if (frac <= 2.5) niceFrac = 2.5;
  else if (frac <= 5) niceFrac = 5;
  else niceFrac = 10;
  return niceFrac * pow;
}

function computeYScale(values, fixedMin, fixedMax) {
  const hasMin = fixedMin !== null && fixedMin !== undefined && Number.isFinite(Number(fixedMin));
  const hasMax = fixedMax !== null && fixedMax !== undefined && Number.isFinite(Number(fixedMax));

  let dataMin = Infinity;
  let dataMax = -Infinity;
  for (let i = 0; i < values.length; i += 1) {
    const v = values[i];
    if (v < dataMin) dataMin = v;
    if (v > dataMax) dataMax = v;
  }

  if (!Number.isFinite(dataMin) || !Number.isFinite(dataMax)) {
    const lo = hasMin ? Number(fixedMin) : 0;
    const hi = hasMax ? Number(fixedMax) : lo + 4;
    const step = (hi - lo) / 4 || 1;
    return {
      min: lo,
      max: hi,
      step,
      ticks: [lo, lo + step, lo + 2 * step, lo + 3 * step, hi],
    };
  }

  if (hasMin && hasMax) {
    const lo = Number(fixedMin);
    const hi = Number(fixedMax) > lo ? Number(fixedMax) : lo + 1;
    const segments = 4;
    const step = (hi - lo) / segments;
    const ticks = [];
    for (let i = 0; i <= segments; i += 1) {
      ticks.push(lo + step * i);
    }
    return { min: lo, max: hi, step, ticks };
  }

  let lo = hasMin ? Number(fixedMin) : dataMin;
  let hi = hasMax ? Number(fixedMax) : dataMax;

  if (!hasMax) {
    if (hi > 0) {
      hi = hi * 1.1;
    } else if (hi === 0 && lo === 0) {
      hi = 1;
    } else if (hi === lo) {
      hi = lo + 1;
    } else {
      hi = hi + (hi - lo) * 0.1;
    }
  }

  if (!hasMin) {
    if (lo === hi) {
      lo = lo - 1;
    } else {
      const pad = (hi - lo) * 0.08;
      lo = dataMin >= 0 ? Math.max(0, lo - pad) : lo - pad;
    }
  }

  if (hi <= lo) {
    hi = lo + 1;
  }

  const targetIntervals = 4;
  const step = niceStep((hi - lo) / targetIntervals);
  const scaleMin = hasMin ? lo : Math.floor(lo / step) * step;
  const scaleMax = hasMax ? hi : Math.ceil(hi / step) * step;

  const finalMax = scaleMax > scaleMin ? scaleMax : scaleMin + step;
  const ticks = [];
  const count = Math.max(1, Math.round((finalMax - scaleMin) / step));

  if (count <= 6) {
    for (let i = 0; i <= count; i += 1) {
      const val = scaleMin + step * i;
      if (val <= finalMax + step * 1e-6) {
        ticks.push(Math.abs(val) < 1e-12 ? 0 : val);
      }
    }
  } else {
    const adjustedStep = (finalMax - scaleMin) / 4;
    for (let i = 0; i <= 4; i += 1) {
      const val = scaleMin + adjustedStep * i;
      ticks.push(Math.abs(val) < 1e-12 ? 0 : val);
    }
  }

  return {
    min: scaleMin,
    max: finalMax,
    step,
    ticks,
  };
}

function cleanupContainer(containerEl) {
  if (containerEl && typeof containerEl._mynetChartCleanup === 'function') {
    try {
      containerEl._mynetChartCleanup();
    } catch (_) {
      // ignore cleanup errors
    }
    containerEl._mynetChartCleanup = null;
  }
}

function renderEmptyState(containerEl, text, height) {
  const minH = Number.isFinite(height) && height > 0 ? Math.max(100, height) : 120;
  containerEl.innerHTML = `<div class="chart-empty" style="min-height:${Math.round(minH)}px">${escapeHtml(text)}</div>`;
}

function findNearestIndex(sortedArray, target) {
  let lo = 0;
  let hi = sortedArray.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sortedArray[mid] < target) lo = mid + 1;
    else hi = mid;
  }
  if (lo > 0 && Math.abs(sortedArray[lo - 1] - target) <= Math.abs(sortedArray[lo] - target)) {
    return lo - 1;
  }
  return lo;
}

function formatByteAxisTick(bytes) {
  const num = toFiniteNumber(bytes);
  if (num === null || num <= 0) return '0';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let idx = 0;
  let val = num;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} ${units[0]}`;
  const digits = val < 10 ? 2 : val < 100 ? 1 : 0;
  const numStr = val.toFixed(digits).replace(/\.?0+$/, '');
  return `${numStr} ${units[idx]}`;
}

function computeByteYScale(maxBytes) {
  const safeMax = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : 0;
  if (safeMax <= 0) {
    return {
      min: 0,
      max: 1024,
      ticks: [0, 256, 512, 768, 1024],
    };
  }

  const paddedMax = safeMax * 1.12;
  let unitIdx = 0;
  let unitSize = 1;
  while (paddedMax / (unitSize * 1024) >= 1 && unitIdx < 4) {
    unitSize *= 1024;
    unitIdx += 1;
  }

  const calc = () => {
    const valInUnit = paddedMax / unitSize;
    let stepInUnit = niceStep(valInUnit / 4);
    if (unitIdx === 0 && stepInUnit < 1) {
      stepInUnit = 1;
    }
    let count = Math.max(1, Math.ceil(valInUnit / stepInUnit));
    while (count > 5) {
      stepInUnit = niceStep(stepInUnit * 1.5);
      count = Math.max(1, Math.ceil(valInUnit / stepInUnit));
    }
    return { stepInUnit, count };
  };

  let { stepInUnit, count } = calc();
  if (unitIdx < 4 && count * stepInUnit >= 1024) {
    unitSize *= 1024;
    unitIdx += 1;
    ({ stepInUnit, count } = calc());
  }

  const scaleMax = count * stepInUnit * unitSize;
  const ticks = [];
  for (let i = 0; i <= count; i += 1) {
    ticks.push(i * stepInUnit * unitSize);
  }
  return {
    min: 0,
    max: scaleMax > 0 ? scaleMax : 1024,
    ticks,
  };
}

function roundedTopRectPath(x, y, w, h, r) {
  const radius = Math.max(0, Math.min(r, w / 2, h));
  if (radius <= 0.2) {
    return `M${x.toFixed(2)},${y.toFixed(2)}h${w.toFixed(2)}v${h.toFixed(2)}h${(-w).toFixed(2)}Z`;
  }
  const x1 = x;
  const y1 = y;
  const x2 = x + w;
  const y2 = y + h;
  return (
    `M${x1.toFixed(2)},${y2.toFixed(2)}` +
    `L${x1.toFixed(2)},${(y1 + radius).toFixed(2)}` +
    `Q${x1.toFixed(2)},${y1.toFixed(2)} ${(x1 + radius).toFixed(2)},${y1.toFixed(2)}` +
    `L${(x2 - radius).toFixed(2)},${y1.toFixed(2)}` +
    `Q${x2.toFixed(2)},${y1.toFixed(2)} ${x2.toFixed(2)},${(y1 + radius).toFixed(2)}` +
    `L${x2.toFixed(2)},${y2.toFixed(2)}Z`
  );
}

function lookupSeriesPointAt(seriesItem, tsMs, toleranceMs) {
  const pts = seriesItem.points;
  if (!pts.length) return null;
  let lo = 0;
  let hi = pts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (pts[mid].ts < tsMs) lo = mid + 1;
    else hi = mid;
  }
  let best = pts[lo];
  if (lo > 0 && Math.abs(pts[lo - 1].ts - tsMs) < Math.abs(best.ts - tsMs)) {
    best = pts[lo - 1];
  }
  if (Math.abs(best.ts - tsMs) <= toleranceMs) {
    return best;
  }
  return null;
}

function lookupSeriesValueAt(seriesItem, tsMs, toleranceMs) {
  const best = lookupSeriesPointAt(seriesItem, tsMs, toleranceMs);
  return best ? best.value : null;
}

/**
 * Отрисовка адаптивного интерактивного линейного SVG-графика.
 */
export function renderLineChart(containerEl, options = {}) {
  if (!containerEl) return null;
  ensureBaseStyles();
  cleanupContainer(containerEl);

  const height = Number.isFinite(Number(options.height)) && Number(options.height) >= 80
    ? Number(options.height)
    : 220;
  const yUnit = typeof options.yUnit === 'string' ? options.yUnit : '';
  const yMinOpt = options.yMin === undefined ? 0 : options.yMin;
  const yMaxOpt = options.yMax === undefined ? null : options.yMax;
  const timeFormatOpt = options.timeFormat || null;
  const emptyText = typeof options.emptyText === 'string' && options.emptyText
    ? options.emptyText
    : 'Нет данных за выбранный период';
  const showArea = options.area === undefined ? true : Boolean(options.area);
  const decimals = Number.isInteger(options.decimals) ? options.decimals : 1;

  const rawRefLine =
    options.referenceLine && typeof options.referenceLine === 'object'
      ? options.referenceLine
      : null;
  const refVal = rawRefLine ? toFiniteNumber(rawRefLine.value) : null;
  const hasValidRefLine = refVal !== null && refVal > 0;
  const refColor = hasValidRefLine
    ? sanitizeColor(rawRefLine.color, '#F59E0B')
    : '#F59E0B';
  const refLabel =
    hasValidRefLine && rawRefLine.label !== undefined && rawRefLine.label !== null
      ? String(rawRefLine.label).trim()
      : '';
  const refIncludeInScale = hasValidRefLine && rawRefLine.includeInScale === true;

  const rawSeries = Array.isArray(options.series) ? options.series : [];
  const normalizedSeries = rawSeries.map((s, idx) => {
    const fallbackColor = CHART_PALETTE[idx % CHART_PALETTE.length];
    const color = sanitizeColor(s && s.color, fallbackColor);
    const name = s && s.name !== undefined && s.name !== null ? String(s.name) : `Серия ${idx + 1}`;
    const rawPoints = Array.isArray(s && s.points) ? s.points : [];
    const points = [];
    for (let i = 0; i < rawPoints.length; i += 1) {
      const p = rawPoints[i];
      if (!p || typeof p !== 'object') continue;
      const ts = normalizeTsMs(p.ts);
      if (ts === null) continue;
      const value = toFiniteNumber(p.value);
      const detail = typeof p.detail === 'string' && p.detail.trim() ? p.detail.trim() : '';
      points.push({ ts, value, detail });
    }
    points.sort((a, b) => a.ts - b.ts);
    return { idx, name, color, points };
  });

  const hasAnyValidPoint = normalizedSeries.some((s) => s.points.some((p) => p.value !== null));
  if (!normalizedSeries.length || !hasAnyValidPoint) {
    renderEmptyState(containerEl, emptyText, height);
    return null;
  }

  const chartUid = ++chartUidCounter;
  const hiddenSeries = new Set();

  const root = document.createElement('div');
  root.className = 'mynet-chart';

  const legendEl = document.createElement('div');
  legendEl.className = 'chart-legend';
  legendEl.innerHTML = normalizedSeries
    .map(
      (s) =>
        `<button type="button" class="chart-legend-item" data-series-idx="${s.idx}" aria-pressed="true">` +
        `<span class="chart-legend-swatch" style="background:${s.color}"></span>` +
        `<span>${escapeHtml(s.name)}</span>` +
        `</button>`
    )
    .join('');

  const stageEl = document.createElement('div');
  stageEl.className = 'chart-stage';

  root.appendChild(legendEl);
  root.appendChild(stageEl);
  containerEl.innerHTML = '';
  containerEl.appendChild(root);

  let lastRenderedWidth = 0;
  let resizeTimer = null;
  let resizeObserver = null;

  function draw() {
    const rectWidth = containerEl.clientWidth || (containerEl.getBoundingClientRect && containerEl.getBoundingClientRect().width) || 0;
    const width = Math.max(240, Math.round(rectWidth || 640));
    lastRenderedWidth = width;

    const visibleSeries = normalizedSeries.filter((s) => !hiddenSeries.has(s.idx));
    if (!visibleSeries.length) {
      stageEl.innerHTML =
        `<div class="chart-empty" style="min-height:${Math.round(height)}px">` +
        `Все серии скрыты — нажмите на элемент легенды выше` +
        `</div>`;
      return;
    }

    const visibleValues = [];
    const tsSet = new Set();
    let xMin = Infinity;
    let xMax = -Infinity;

    for (let i = 0; i < visibleSeries.length; i += 1) {
      const pts = visibleSeries[i].points;
      for (let j = 0; j < pts.length; j += 1) {
        const pt = pts[j];
        if (pt.ts < xMin) xMin = pt.ts;
        if (pt.ts > xMax) xMax = pt.ts;
        tsSet.add(pt.ts);
        if (pt.value !== null) {
          visibleValues.push(pt.value);
        }
      }
    }

    if (!visibleValues.length || !Number.isFinite(xMin) || !Number.isFinite(xMax)) {
      stageEl.innerHTML = `<div class="chart-empty" style="min-height:${Math.round(height)}px">${escapeHtml(emptyText)}</div>`;
      return;
    }

    const allTimestamps = Array.from(tsSet).sort((a, b) => a - b);
    const scaleValues = refIncludeInScale ? [...visibleValues, refVal] : visibleValues;
    const yScale = computeYScale(scaleValues, yMinOpt, yMaxOpt);
    const xSpan = xMax - xMin;
    const resolvedTimeFormat = timeFormatOpt || (xSpan <= 36 * 3600 * 1000 ? 'time' : 'datetime');

    const yTickLabels = yScale.ticks.map((t) => formatAxisTick(t, yScale.step, yUnit));
    const maxYLabelChars = yTickLabels.reduce((m, s) => Math.max(m, s.length), 2);
    const showUnitHeader = Boolean(yUnit && yUnit !== '%');

    const padTop = showUnitHeader ? 22 : 14;
    const padRight = 16;
    const padBottom = 28;
    const padLeft = Math.max(44, Math.min(84, Math.ceil(maxYLabelChars * 6.8 + 14)));
    const plotW = Math.max(80, width - padLeft - padRight);
    const plotH = Math.max(60, height - padTop - padBottom);

    const mapX = (ts) => {
      if (xSpan <= 0) return padLeft + plotW / 2;
      return padLeft + ((ts - xMin) / xSpan) * plotW;
    };

    const ySpan = yScale.max - yScale.min || 1;
    const mapY = (val) => {
      const ratio = (val - yScale.min) / ySpan;
      return padTop + plotH - ratio * plotH;
    };

    const baselineVal = Math.min(yScale.max, Math.max(yScale.min, 0));
    const baselineY = mapY(baselineVal);

    // Build gradients for area fill
    const areaTopOpacity = visibleSeries.length <= 2 ? 0.24 : 0.1;
    const areaBottomOpacity = 0.01;
    const defsParts = [];
    if (showArea) {
      for (let i = 0; i < visibleSeries.length; i += 1) {
        const s = visibleSeries[i];
        defsParts.push(
          `<linearGradient id="mynet-grad-${chartUid}-${s.idx}" x1="0" y1="0" x2="0" y2="1">` +
            `<stop offset="0%" stop-color="${s.color}" stop-opacity="${areaTopOpacity}"/>` +
            `<stop offset="100%" stop-color="${s.color}" stop-opacity="${areaBottomOpacity}"/>` +
          `</linearGradient>`
        );
      }
    }

    // Horizontal grid & Y axis labels
    const gridParts = [];
    for (let i = 0; i < yScale.ticks.length; i += 1) {
      const tickVal = yScale.ticks[i];
      const y = mapY(tickVal);
      if (y < padTop - 2 || y > padTop + plotH + 2) continue;
      const isBase = i === 0;
      gridParts.push(
        `<line x1="${padLeft}" y1="${y.toFixed(1)}" x2="${(padLeft + plotW).toFixed(1)}" y2="${y.toFixed(1)}" ` +
          `stroke="${THEME.border}" stroke-width="1"${isBase ? '' : ' stroke-dasharray="3 3"'}/>` +
        `<text x="${(padLeft - 8).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(yTickLabels[i])}</text>`
      );
    }

    if (showUnitHeader) {
      gridParts.push(
        `<text x="${(padLeft - 8).toFixed(1)}" y="11" text-anchor="end" ` +
          `fill="${THEME.textDim}" font-size="10">${escapeHtml(yUnit)}</text>`
      );
    }

    let refLineMarkup = '';
    if (hasValidRefLine && refVal >= yScale.min && refVal <= yScale.max) {
      const refY = mapY(refVal);
      const refYStr = refY.toFixed(1);
      const refX2Str = (padLeft + plotW).toFixed(1);
      const refLabelY = (refY - 4 >= 10 ? refY - 4 : refY + 11).toFixed(1);
      refLineMarkup =
        `<line x1="${padLeft}" y1="${refYStr}" x2="${refX2Str}" y2="${refYStr}" ` +
          `stroke="${refColor}" stroke-width="1.25" stroke-dasharray="5 4" opacity="0.85"/>` +
        (refLabel
          ? `<text x="${(padLeft + plotW - 2).toFixed(1)}" y="${refLabelY}" text-anchor="end" ` +
              `font-size="10" font-weight="600" fill="${refColor}">${escapeHtml(refLabel)}</text>`
          : '');
    }

    // X axis labels (4-6 labels depending on width, or 1 for single timestamp)
    const xAxisParts = [];
    if (xSpan <= 0) {
      const x = mapX(xMin);
      xAxisParts.push(
        `<text x="${x.toFixed(1)}" y="${(padTop + plotH + 18).toFixed(1)}" text-anchor="middle" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(xMin, resolvedTimeFormat))}</text>`
      );
    } else {
      const desiredTicks = Math.max(4, Math.min(6, Math.floor(plotW / 110) + 1));
      const labelStepCount = Math.min(desiredTicks, Math.max(2, allTimestamps.length));
      for (let i = 0; i < labelStepCount; i += 1) {
        const frac = labelStepCount === 1 ? 0.5 : i / (labelStepCount - 1);
        const tsVal = xMin + xSpan * frac;
        const x = padLeft + plotW * frac;
        const anchor = i === 0 ? 'start' : i === labelStepCount - 1 ? 'end' : 'middle';
        xAxisParts.push(
          `<line x1="${x.toFixed(1)}" y1="${(padTop + plotH).toFixed(1)}" x2="${x.toFixed(1)}" y2="${(padTop + plotH + 4).toFixed(1)}" stroke="${THEME.border}" stroke-width="1"/>` +
          `<text x="${x.toFixed(1)}" y="${(padTop + plotH + 18).toFixed(1)}" text-anchor="${anchor}" ` +
            `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(tsVal, resolvedTimeFormat))}</text>`
        );
      }
    }

    // Series areas, lines, and isolated single-point markers
    const areaParts = [];
    const lineParts = [];
    const singleDotParts = [];

    for (let i = 0; i < visibleSeries.length; i += 1) {
      const s = visibleSeries[i];
      const segments = [];
      let current = [];

      for (let j = 0; j < s.points.length; j += 1) {
        const pt = s.points[j];
        if (pt.value === null) {
          if (current.length) {
            segments.push(current);
            current = [];
          }
        } else {
          current.push(pt);
        }
      }
      if (current.length) segments.push(current);

      for (let k = 0; k < segments.length; k += 1) {
        const seg = segments[k];
        if (seg.length === 1) {
          const cx = mapX(seg[0].ts);
          const cy = mapY(seg[0].value);
          singleDotParts.push(
            `<circle cx="${cx.toFixed(2)}" cy="${cy.toFixed(2)}" r="3.5" fill="${s.color}" stroke="${THEME.bg}" stroke-width="1.5"/>`
          );
          continue;
        }

        const coords = [];
        for (let m = 0; m < seg.length; m += 1) {
          coords.push(`${mapX(seg[m].ts).toFixed(2)},${mapY(seg[m].value).toFixed(2)}`);
        }
        const linePath = `M${coords.join('L')}`;
        lineParts.push(
          `<path d="${linePath}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`
        );

        if (showArea) {
          const firstX = mapX(seg[0].ts).toFixed(2);
          const lastX = mapX(seg[seg.length - 1].ts).toFixed(2);
          const areaPath = `${linePath}L${lastX},${baselineY.toFixed(2)}L${firstX},${baselineY.toFixed(2)}Z`;
          areaParts.push(
            `<path d="${areaPath}" fill="url(#mynet-grad-${chartUid}-${s.idx})"/>`
          );
        }
      }
    }

    const hoverDotsMarkup = visibleSeries
      .map(
        (s) =>
          `<circle class="chart-hover-dot" data-series-idx="${s.idx}" r="4.2" fill="${s.color}" ` +
          `stroke="${THEME.bg}" stroke-width="2" style="display:none"/>`
      )
      .join('');

    stageEl.innerHTML =
      `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">` +
        (defsParts.length ? `<defs>${defsParts.join('')}</defs>` : '') +
        `<g class="chart-grid">${gridParts.join('')}</g>` +
        `<g class="chart-x-axis">${xAxisParts.join('')}</g>` +
        `<g class="chart-areas">${areaParts.join('')}</g>` +
        (refLineMarkup ? `<g class="chart-reference-line">${refLineMarkup}</g>` : '') +
        `<g class="chart-lines">${lineParts.join('')}</g>` +
        `<g class="chart-single-dots">${singleDotParts.join('')}</g>` +
        `<g class="chart-hover-layer">` +
          `<line class="chart-crosshair" x1="0" y1="${padTop}" x2="0" y2="${(padTop + plotH).toFixed(1)}" ` +
            `stroke="${THEME.crosshair}" stroke-width="1" stroke-dasharray="3 3" style="display:none"/>` +
          hoverDotsMarkup +
        `</g>` +
        `<rect class="chart-hit-area" x="${padLeft}" y="${padTop}" width="${plotW}" height="${plotH}" fill="transparent" style="cursor:crosshair"/>` +
      `</svg>` +
      `<div class="chart-tooltip"></div>`;

    const svgEl = stageEl.querySelector('.chart-svg');
    const hitArea = stageEl.querySelector('.chart-hit-area');
    const crosshairEl = stageEl.querySelector('.chart-crosshair');
    const tooltipEl = stageEl.querySelector('.chart-tooltip');
    const dotByIdx = new Map();
    stageEl.querySelectorAll('.chart-hover-dot').forEach((dot) => {
      dotByIdx.set(Number(dot.getAttribute('data-series-idx')), dot);
    });

    // Compute snapping tolerance for multi-series with slightly offset timestamps
    let snapToleranceMs = 0;
    if (allTimestamps.length > 1) {
      let minStep = Infinity;
      for (let i = 1; i < allTimestamps.length; i += 1) {
        const diff = allTimestamps[i] - allTimestamps[i - 1];
        if (diff > 0 && diff < minStep) minStep = diff;
      }
      if (Number.isFinite(minStep)) {
        snapToleranceMs = Math.min(minStep * 0.45, 5000);
      }
    }

    function hideHover() {
      if (crosshairEl) crosshairEl.style.display = 'none';
      if (tooltipEl) tooltipEl.style.display = 'none';
      dotByIdx.forEach((dot) => {
        dot.style.display = 'none';
      });
    }

    function handlePointer(clientX, clientY) {
      if (!svgEl || !tooltipEl || !allTimestamps.length) return;
      const svgRect = svgEl.getBoundingClientRect();
      if (!svgRect.width || !svgRect.height) return;

      const scaleX = width / svgRect.width;
      const svgX = (clientX - svgRect.left) * scaleX;
      const clampedPlotX = Math.max(padLeft, Math.min(padLeft + plotW, svgX));

      let targetTs;
      if (xSpan <= 0) {
        targetTs = allTimestamps[0];
      } else {
        const ratio = (clampedPlotX - padLeft) / plotW;
        const approxTs = xMin + ratio * xSpan;
        const nearestIdx = findNearestIndex(allTimestamps, approxTs);
        targetTs = allTimestamps[nearestIdx];
      }

      const snapSvgX = mapX(targetTs);
      if (crosshairEl) {
        crosshairEl.setAttribute('x1', snapSvgX.toFixed(2));
        crosshairEl.setAttribute('x2', snapSvgX.toFixed(2));
        crosshairEl.style.display = '';
      }

      const rowsHtml = [];
      for (let i = 0; i < visibleSeries.length; i += 1) {
        const s = visibleSeries[i];
        const pt = lookupSeriesPointAt(s, targetTs, snapToleranceMs);
        const val = pt ? pt.value : null;
        const detail = pt && pt.detail ? pt.detail : '';
        const dot = dotByIdx.get(s.idx);
        if (dot) {
          if (val !== null) {
            dot.setAttribute('cx', snapSvgX.toFixed(2));
            dot.setAttribute('cy', mapY(val).toFixed(2));
            dot.style.display = '';
          } else {
            dot.style.display = 'none';
          }
        }
        rowsHtml.push(
          `<div class="chart-tooltip-row">` +
            `<span class="chart-tooltip-name">` +
              `<span class="chart-tooltip-dot" style="background:${s.color}"></span>` +
              `<span>${escapeHtml(s.name)}</span>` +
            `</span>` +
            `<span class="chart-tooltip-val">${escapeHtml(formatTooltipValue(val, decimals, yUnit))}</span>` +
          `</div>` +
          (detail ? `<div class="chart-tooltip-sub">${escapeHtml(detail)}</div>` : '')
        );
      }

      tooltipEl.innerHTML =
        `<div class="chart-tooltip-time">${escapeHtml(formatTooltipTime(targetTs, resolvedTimeFormat))}</div>` +
        rowsHtml.join('');
      tooltipEl.style.display = 'block';

      const stageRect = stageEl.getBoundingClientRect();
      const relX = (snapSvgX / width) * stageRect.width;
      const relY = clientY - stageRect.top;
      const tipW = tooltipEl.offsetWidth || 160;
      const tipH = tooltipEl.offsetHeight || 60;
      const margin = 8;

      let left = relX + 12;
      if (left + tipW > stageRect.width - margin) {
        left = relX - 12 - tipW;
      }
      left = Math.max(margin, Math.min(stageRect.width - tipW - margin, left));

      let top = relY - tipH / 2;
      if (!Number.isFinite(top)) top = margin;
      top = Math.max(margin, Math.min(Math.max(margin, stageRect.height - tipH - margin), top));

      tooltipEl.style.left = `${Math.round(left)}px`;
      tooltipEl.style.top = `${Math.round(top)}px`;
    }

    if (hitArea) {
      hitArea.addEventListener('pointermove', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerdown', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerleave', hideHover);
      hitArea.addEventListener('mouseleave', hideHover);
      hitArea.addEventListener(
        'touchstart',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
      hitArea.addEventListener(
        'touchmove',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
    }
  }

  // Toggle series visibility via legend clicks
  legendEl.addEventListener('click', (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest('.chart-legend-item') : null;
    if (!btn) return;
    const idx = Number(btn.getAttribute('data-series-idx'));
    if (!Number.isInteger(idx)) return;
    if (hiddenSeries.has(idx)) {
      hiddenSeries.delete(idx);
      btn.classList.remove('is-hidden');
      btn.setAttribute('aria-pressed', 'true');
    } else {
      hiddenSeries.add(idx);
      btn.classList.add('is-hidden');
      btn.setAttribute('aria-pressed', 'false');
    }
    draw();
  });

  draw();

  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(() => {
      const nextWidth = Math.max(240, Math.round(containerEl.clientWidth || 0));
      if (!nextWidth || Math.abs(nextWidth - lastRenderedWidth) < 4) return;
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        draw();
      }, 60);
    });
    resizeObserver.observe(containerEl);
  }

  containerEl._mynetChartCleanup = () => {
    if (resizeTimer) clearTimeout(resizeTimer);
    if (resizeObserver) resizeObserver.disconnect();
  };

  return {
    redraw: draw,
    destroy: () => cleanupContainer(containerEl),
  };
}

/**
 * Отрисовка адаптивного вертикального стекового столбчатого SVG-графика объёма трафика (в байтах).
 */
export function renderVolumeBarChart(containerEl, options = {}) {
  if (!containerEl) return null;
  ensureBaseStyles();
  cleanupContainer(containerEl);

  const height = Number.isFinite(Number(options.height)) && Number(options.height) >= 80
    ? Number(options.height)
    : 230;
  const timeFormatOpt = options.timeFormat || null;
  const emptyText = typeof options.emptyText === 'string' && options.emptyText
    ? options.emptyText
    : 'Нет данных за выбранный период';
  const stacked = options.stacked === undefined ? true : Boolean(options.stacked);

  const rawSeries = Array.isArray(options.series) ? options.series : [];
  const normalizedSeries = rawSeries.map((s, idx) => {
    const fallbackColor = CHART_PALETTE[idx % CHART_PALETTE.length];
    const color = sanitizeColor(s && s.color, fallbackColor);
    const name = s && s.name !== undefined && s.name !== null ? String(s.name) : `Серия ${idx + 1}`;
    const rawPoints = Array.isArray(s && s.points) ? s.points : [];
    const byTs = new Map();
    for (let i = 0; i < rawPoints.length; i += 1) {
      const p = rawPoints[i];
      if (!p || typeof p !== 'object') continue;
      const ts = normalizeTsMs(p.ts);
      if (ts === null) continue;
      const rawVal = toFiniteNumber(p.value);
      const value = rawVal === null ? null : Math.max(0, rawVal);
      const detail = typeof p.detail === 'string' && p.detail.trim() ? p.detail.trim() : '';
      const prev = byTs.get(ts);
      if (!prev) {
        byTs.set(ts, { ts, value, detail });
      } else {
        const mergedVal =
          prev.value === null && value === null
            ? null
            : (prev.value || 0) + (value || 0);
        byTs.set(ts, { ts, value: mergedVal, detail: detail || prev.detail });
      }
    }
    const points = Array.from(byTs.values()).sort((a, b) => a.ts - b.ts);
    return { idx, name, color, points, byTs };
  });

  const hasAnyValidPoint = normalizedSeries.some((s) => s.points.some((p) => p.value !== null));
  if (!normalizedSeries.length || !hasAnyValidPoint) {
    renderEmptyState(containerEl, emptyText, height);
    return null;
  }

  const hiddenSeries = new Set();

  const root = document.createElement('div');
  root.className = 'mynet-chart';

  const legendEl = document.createElement('div');
  legendEl.className = 'chart-legend';
  legendEl.innerHTML = normalizedSeries
    .map(
      (s) =>
        `<button type="button" class="chart-legend-item" data-series-idx="${s.idx}" aria-pressed="true">` +
        `<span class="chart-legend-swatch" style="background:${s.color}"></span>` +
        `<span>${escapeHtml(s.name)}</span>` +
        `</button>`
    )
    .join('');

  const stageEl = document.createElement('div');
  stageEl.className = 'chart-stage';

  root.appendChild(legendEl);
  root.appendChild(stageEl);
  containerEl.innerHTML = '';
  containerEl.appendChild(root);

  let lastRenderedWidth = 0;
  let resizeTimer = null;
  let resizeObserver = null;

  function draw() {
    const rectWidth = containerEl.clientWidth || (containerEl.getBoundingClientRect && containerEl.getBoundingClientRect().width) || 0;
    const width = Math.max(240, Math.round(rectWidth || 640));
    lastRenderedWidth = width;

    const visibleSeries = normalizedSeries.filter((s) => !hiddenSeries.has(s.idx));
    if (!visibleSeries.length) {
      stageEl.innerHTML =
        `<div class="chart-empty" style="min-height:${Math.round(height)}px">` +
        `Все серии скрыты — нажмите на элемент легенды выше` +
        `</div>`;
      return;
    }

    const tsSet = new Set();
    let hasVisibleFinite = false;
    for (let i = 0; i < visibleSeries.length; i += 1) {
      const pts = visibleSeries[i].points;
      for (let j = 0; j < pts.length; j += 1) {
        tsSet.add(pts[j].ts);
        if (pts[j].value !== null) {
          hasVisibleFinite = true;
        }
      }
    }

    const buckets = Array.from(tsSet).sort((a, b) => a - b);
    if (!buckets.length || !hasVisibleFinite) {
      stageEl.innerHTML = `<div class="chart-empty" style="min-height:${Math.round(height)}px">${escapeHtml(emptyText)}</div>`;
      return;
    }

    const xMin = buckets[0];
    const xMax = buckets[buckets.length - 1];
    const xSpan = xMax - xMin;

    let resolvedTimeFormat = timeFormatOpt;
    if (!resolvedTimeFormat) {
      let minStep = Infinity;
      for (let i = 1; i < buckets.length; i += 1) {
        const diff = buckets[i] - buckets[i - 1];
        if (diff > 0 && diff < minStep) minStep = diff;
      }
      if (Number.isFinite(minStep) && minStep >= 20 * 3600 * 1000) {
        resolvedTimeFormat = 'date';
      } else if (xSpan > 0 && xSpan <= 36 * 3600 * 1000) {
        resolvedTimeFormat = 'time';
      } else if (xSpan > 14 * 24 * 3600 * 1000) {
        resolvedTimeFormat = 'date';
      } else {
        resolvedTimeFormat = 'datetime';
      }
    }

    let maxVal = 0;
    for (let b = 0; b < buckets.length; b += 1) {
      const ts = buckets[b];
      if (stacked) {
        let sum = 0;
        for (let i = 0; i < visibleSeries.length; i += 1) {
          const pt = visibleSeries[i].byTs.get(ts);
          if (pt && pt.value !== null && pt.value > 0) {
            sum += pt.value;
          }
        }
        if (sum > maxVal) maxVal = sum;
      } else {
        for (let i = 0; i < visibleSeries.length; i += 1) {
          const pt = visibleSeries[i].byTs.get(ts);
          if (pt && pt.value !== null && pt.value > maxVal) {
            maxVal = pt.value;
          }
        }
      }
    }

    const yScale = computeByteYScale(maxVal);
    const yTickLabels = yScale.ticks.map((t) => formatByteAxisTick(t));
    const maxYLabelChars = yTickLabels.reduce((m, s) => Math.max(m, s.length), 3);

    const padTop = 14;
    const padRight = 14;
    const padBottom = 28;
    const padLeft = Math.max(52, Math.min(92, Math.ceil(maxYLabelChars * 6.8 + 14)));
    const plotW = Math.max(80, width - padLeft - padRight);
    const plotH = Math.max(60, height - padTop - padBottom);
    const baselineY = padTop + plotH;

    const ySpan = yScale.max - yScale.min || 1;
    const mapY = (val) => {
      const ratio = Math.max(0, Math.min(1, (val - yScale.min) / ySpan));
      return padTop + plotH - ratio * plotH;
    };

    const bucketCount = buckets.length;
    const slotW = plotW / bucketCount;
    const barW = bucketCount === 1
      ? Math.min(56, Math.max(12, slotW * 0.4))
      : Math.max(2, Math.min(48, slotW * 0.72));

    // Horizontal grid & Y axis labels
    const gridParts = [];
    for (let i = 0; i < yScale.ticks.length; i += 1) {
      const tickVal = yScale.ticks[i];
      const y = mapY(tickVal);
      if (y < padTop - 2 || y > baselineY + 2) continue;
      const isBase = i === 0;
      gridParts.push(
        `<line x1="${padLeft}" y1="${y.toFixed(1)}" x2="${(padLeft + plotW).toFixed(1)}" y2="${y.toFixed(1)}" ` +
          `stroke="${THEME.border}" stroke-width="1"${isBase ? '' : ' stroke-dasharray="3 3"'}/>` +
        `<text x="${(padLeft - 8).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(yTickLabels[i])}</text>`
      );
    }

    // X axis labels aligned to buckets
    const xAxisParts = [];
    const desiredTicks = Math.max(2, Math.min(7, Math.floor(plotW / 95) + 1));
    const tickIndices = [];
    if (bucketCount <= desiredTicks) {
      for (let i = 0; i < bucketCount; i += 1) tickIndices.push(i);
    } else {
      for (let i = 0; i < desiredTicks; i += 1) {
        const idx = Math.round((i / (desiredTicks - 1)) * (bucketCount - 1));
        if (!tickIndices.length || tickIndices[tickIndices.length - 1] !== idx) {
          tickIndices.push(idx);
        }
      }
    }

    for (let i = 0; i < tickIndices.length; i += 1) {
      const bIdx = tickIndices[i];
      const tsVal = buckets[bIdx];
      const cx = padLeft + (bIdx + 0.5) * slotW;
      let anchor = 'middle';
      if (tickIndices.length > 1) {
        if (i === 0 && cx - padLeft < 28) anchor = 'start';
        else if (i === tickIndices.length - 1 && (padLeft + plotW) - cx < 28) anchor = 'end';
      }
      xAxisParts.push(
        `<line x1="${cx.toFixed(1)}" y1="${baselineY.toFixed(1)}" x2="${cx.toFixed(1)}" y2="${(baselineY + 4).toFixed(1)}" stroke="${THEME.border}" stroke-width="1"/>` +
        `<text x="${cx.toFixed(1)}" y="${(baselineY + 18).toFixed(1)}" text-anchor="${anchor}" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(tsVal, resolvedTimeFormat))}</text>`
      );
    }

    // Render stacked or grouped bars
    const barParts = [];
    for (let bIdx = 0; bIdx < bucketCount; bIdx += 1) {
      const ts = buckets[bIdx];
      const cx = padLeft + (bIdx + 0.5) * slotW;

      if (stacked) {
        const barX = cx - barW / 2;
        const activeSegs = [];
        for (let i = 0; i < visibleSeries.length; i += 1) {
          const s = visibleSeries[i];
          const pt = s.byTs.get(ts);
          if (pt && pt.value !== null && pt.value > 0) {
            activeSegs.push({ series: s, value: pt.value });
          }
        }

        let accVal = 0;
        let currentBottomY = baselineY;
        for (let k = 0; k < activeSegs.length; k += 1) {
          const seg = activeSegs[k];
          const nextVal = accVal + seg.value;
          const targetTopY = mapY(nextVal);
          const segH = Math.max(1, currentBottomY - targetTopY);
          const drawY = Math.max(padTop, currentBottomY - segH);
          const drawH = Math.max(0.5, currentBottomY - drawY);
          const isTop = k === activeSegs.length - 1;

          if (isTop) {
            barParts.push(
              `<path d="${roundedTopRectPath(barX, drawY, barW, drawH, 2.5)}" fill="${seg.series.color}"/>`
            );
          } else {
            barParts.push(
              `<rect x="${barX.toFixed(2)}" y="${drawY.toFixed(2)}" width="${barW.toFixed(2)}" height="${drawH.toFixed(2)}" fill="${seg.series.color}"/>`
            );
          }

          accVal = nextVal;
          currentBottomY = drawY;
        }
      } else {
        const seriesCount = visibleSeries.length;
        const groupW = bucketCount === 1
          ? Math.min(84, Math.max(16, slotW * 0.5))
          : Math.max(4, Math.min(56, slotW * 0.78));
        const subGap = seriesCount > 1 && groupW / seriesCount > 4 ? 1.5 : 0;
        const subW = Math.max(1.5, (groupW - subGap * (seriesCount - 1)) / seriesCount);
        const startX = cx - groupW / 2;

        for (let i = 0; i < seriesCount; i += 1) {
          const s = visibleSeries[i];
          const pt = s.byTs.get(ts);
          if (!pt || pt.value === null || pt.value <= 0) continue;
          const targetTopY = mapY(pt.value);
          const segH = Math.max(1, baselineY - targetTopY);
          const drawY = Math.max(padTop, baselineY - segH);
          const drawH = Math.max(0.5, baselineY - drawY);
          const bx = startX + i * (subW + subGap);
          barParts.push(
            `<path d="${roundedTopRectPath(bx, drawY, subW, drawH, 2.5)}" fill="${s.color}"/>`
          );
        }
      }
    }

    stageEl.innerHTML =
      `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">` +
        `<g class="chart-grid">${gridParts.join('')}</g>` +
        `<g class="chart-x-axis">${xAxisParts.join('')}</g>` +
        `<rect class="chart-bar-hover-band" x="0" y="${padTop}" width="${slotW.toFixed(2)}" height="${plotH.toFixed(2)}" fill="rgba(148, 163, 184, 0.1)" style="display:none"/>` +
        `<g class="chart-volume-bars">${barParts.join('')}</g>` +
        `<rect class="chart-hit-area" x="${padLeft}" y="${padTop}" width="${plotW}" height="${plotH}" fill="transparent" style="cursor:crosshair"/>` +
      `</svg>` +
      `<div class="chart-tooltip"></div>`;

    const svgEl = stageEl.querySelector('.chart-svg');
    const hitArea = stageEl.querySelector('.chart-hit-area');
    const hoverBandEl = stageEl.querySelector('.chart-bar-hover-band');
    const tooltipEl = stageEl.querySelector('.chart-tooltip');

    function hideHover() {
      if (hoverBandEl) hoverBandEl.style.display = 'none';
      if (tooltipEl) tooltipEl.style.display = 'none';
    }

    function handlePointer(clientX, clientY) {
      if (!svgEl || !tooltipEl || !bucketCount) return;
      const svgRect = svgEl.getBoundingClientRect();
      if (!svgRect.width || !svgRect.height) return;

      const scaleX = width / svgRect.width;
      const svgX = (clientX - svgRect.left) * scaleX;
      const clampedPlotX = Math.max(padLeft, Math.min(padLeft + plotW - 1e-4, svgX));
      const bIdx = Math.max(0, Math.min(bucketCount - 1, Math.floor((clampedPlotX - padLeft) / slotW)));
      const targetTs = buckets[bIdx];
      const slotX = padLeft + bIdx * slotW;
      const cx = slotX + slotW / 2;

      if (hoverBandEl) {
        hoverBandEl.setAttribute('x', slotX.toFixed(2));
        hoverBandEl.setAttribute('width', slotW.toFixed(2));
        hoverBandEl.style.display = '';
      }

      let bucketSum = 0;
      const entries = [];
      for (let i = 0; i < visibleSeries.length; i += 1) {
        const s = visibleSeries[i];
        const pt = s.byTs.get(targetTs);
        const val = pt ? pt.value : null;
        const detail = pt && pt.detail ? pt.detail : '';
        if (val !== null && val > 0) {
          bucketSum += val;
        }
        entries.push({ series: s, val, detail });
      }

      const displayEntries =
        entries.length > 12 && bucketSum > 0
          ? entries.filter((e) => e.val !== null && e.val > 0)
          : entries;
      const hiddenZeroCount = entries.length - displayEntries.length;

      const rowsHtml = [
        `<div class="chart-tooltip-row chart-tooltip-total">` +
          `<span>Всего</span>` +
          `<span class="chart-tooltip-val">${escapeHtml(formatBytes(bucketSum))}</span>` +
        `</div>`,
      ];

      for (let i = 0; i < displayEntries.length; i += 1) {
        const { series: s, val, detail } = displayEntries[i];
        const valText = val === null ? '—' : formatBytes(val);
        rowsHtml.push(
          `<div class="chart-tooltip-row">` +
            `<span class="chart-tooltip-name">` +
              `<span class="chart-tooltip-dot" style="background:${s.color}"></span>` +
              `<span>${escapeHtml(s.name)}</span>` +
            `</span>` +
            `<span class="chart-tooltip-val">${escapeHtml(valText)}</span>` +
          `</div>` +
          (detail ? `<div class="chart-tooltip-sub">${escapeHtml(detail)}</div>` : '')
        );
      }

      if (hiddenZeroCount > 0) {
        rowsHtml.push(
          `<div class="chart-tooltip-sub">+ ещё ${hiddenZeroCount} (0 Б)</div>`
        );
      }

      tooltipEl.innerHTML =
        `<div class="chart-tooltip-time">${escapeHtml(formatTooltipTime(targetTs, resolvedTimeFormat))}</div>` +
        rowsHtml.join('');
      tooltipEl.style.display = 'block';

      const stageRect = stageEl.getBoundingClientRect();
      const relX = (cx / width) * stageRect.width;
      const relY = clientY - stageRect.top;
      const tipW = tooltipEl.offsetWidth || 160;
      const tipH = tooltipEl.offsetHeight || 60;
      const margin = 8;

      let left = relX + 12;
      if (left + tipW > stageRect.width - margin) {
        left = relX - 12 - tipW;
      }
      left = Math.max(margin, Math.min(stageRect.width - tipW - margin, left));

      let top = relY - tipH / 2;
      if (!Number.isFinite(top)) top = margin;
      top = Math.max(margin, Math.min(Math.max(margin, stageRect.height - tipH - margin), top));

      tooltipEl.style.left = `${Math.round(left)}px`;
      tooltipEl.style.top = `${Math.round(top)}px`;
    }

    if (hitArea) {
      hitArea.addEventListener('pointermove', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerdown', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerleave', hideHover);
      hitArea.addEventListener('mouseleave', hideHover);
      hitArea.addEventListener(
        'touchstart',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
      hitArea.addEventListener(
        'touchmove',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
    }
  }

  legendEl.addEventListener('click', (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest('.chart-legend-item') : null;
    if (!btn) return;
    const idx = Number(btn.getAttribute('data-series-idx'));
    if (!Number.isInteger(idx)) return;
    if (hiddenSeries.has(idx)) {
      hiddenSeries.delete(idx);
      btn.classList.remove('is-hidden');
      btn.setAttribute('aria-pressed', 'true');
    } else {
      hiddenSeries.add(idx);
      btn.classList.add('is-hidden');
      btn.setAttribute('aria-pressed', 'false');
    }
    draw();
  });

  draw();

  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(() => {
      const nextWidth = Math.max(240, Math.round(containerEl.clientWidth || 0));
      if (!nextWidth || Math.abs(nextWidth - lastRenderedWidth) < 4) return;
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        draw();
      }, 60);
    });
    resizeObserver.observe(containerEl);
  }

  containerEl._mynetChartCleanup = () => {
    if (resizeTimer) clearTimeout(resizeTimer);
    if (resizeObserver) resizeObserver.disconnect();
  };

  return {
    redraw: draw,
    destroy: () => cleanupContainer(containerEl),
  };
}

/**
 * Отрисовка адаптивного интерактивного стекового линейного SVG-графика с полупрозрачными областями (объём трафика в байтах).
 */
export function renderStackedAreaChart(containerEl, options = {}) {
  if (!containerEl) return null;
  ensureBaseStyles();
  cleanupContainer(containerEl);

  const height = Number.isFinite(Number(options.height)) && Number(options.height) >= 80
    ? Number(options.height)
    : 230;
  const timeFormatOpt = options.timeFormat || null;
  const emptyText = typeof options.emptyText === 'string' && options.emptyText
    ? options.emptyText
    : 'Нет данных за выбранный период';

  const rawSeries = Array.isArray(options.series) ? options.series : [];
  const normalizedSeries = rawSeries.map((s, idx) => {
    const fallbackColor = CHART_PALETTE[idx % CHART_PALETTE.length];
    const color = sanitizeColor(s && s.color, fallbackColor);
    const name = s && s.name !== undefined && s.name !== null ? String(s.name) : `Серия ${idx + 1}`;
    const rawPoints = Array.isArray(s && s.points) ? s.points : [];
    const byTs = new Map();
    for (let i = 0; i < rawPoints.length; i += 1) {
      const p = rawPoints[i];
      if (!p || typeof p !== 'object') continue;
      const ts = normalizeTsMs(p.ts);
      if (ts === null) continue;
      const rawVal = toFiniteNumber(p.value);
      const value = rawVal === null ? null : Math.max(0, rawVal);
      const detail = typeof p.detail === 'string' && p.detail.trim() ? p.detail.trim() : '';
      const prev = byTs.get(ts);
      if (!prev) {
        byTs.set(ts, { ts, value, detail });
      } else {
        const mergedVal =
          prev.value === null && value === null
            ? null
            : (prev.value || 0) + (value || 0);
        byTs.set(ts, { ts, value: mergedVal, detail: detail || prev.detail });
      }
    }
    const points = Array.from(byTs.values()).sort((a, b) => a.ts - b.ts);
    return { idx, name, color, points, byTs };
  });

  const hasAnyValidPoint = normalizedSeries.some((s) => s.points.some((p) => p.value !== null));
  if (!normalizedSeries.length || !hasAnyValidPoint) {
    renderEmptyState(containerEl, emptyText, height);
    return null;
  }

  const hiddenSeries = new Set();

  const root = document.createElement('div');
  root.className = 'mynet-chart';

  const legendEl = document.createElement('div');
  legendEl.className = 'chart-legend';
  legendEl.innerHTML = normalizedSeries
    .map(
      (s) =>
        `<button type="button" class="chart-legend-item" data-series-idx="${s.idx}" aria-pressed="true">` +
        `<span class="chart-legend-swatch" style="background:${s.color}"></span>` +
        `<span>${escapeHtml(s.name)}</span>` +
        `</button>`
    )
    .join('');

  const stageEl = document.createElement('div');
  stageEl.className = 'chart-stage';

  root.appendChild(legendEl);
  root.appendChild(stageEl);
  containerEl.innerHTML = '';
  containerEl.appendChild(root);

  let lastRenderedWidth = 0;
  let resizeTimer = null;
  let resizeObserver = null;

  function draw() {
    const rectWidth = containerEl.clientWidth || (containerEl.getBoundingClientRect && containerEl.getBoundingClientRect().width) || 0;
    const width = Math.max(240, Math.round(rectWidth || 640));
    lastRenderedWidth = width;

    const visibleSeries = normalizedSeries.filter((s) => !hiddenSeries.has(s.idx));
    if (!visibleSeries.length) {
      stageEl.innerHTML =
        `<div class="chart-empty" style="min-height:${Math.round(height)}px">` +
        `Все серии скрыты — нажмите на элемент легенды выше` +
        `</div>`;
      return;
    }

    const tsSet = new Set();
    let hasVisibleFinite = false;
    for (let i = 0; i < visibleSeries.length; i += 1) {
      const pts = visibleSeries[i].points;
      for (let j = 0; j < pts.length; j += 1) {
        tsSet.add(pts[j].ts);
        if (pts[j].value !== null) {
          hasVisibleFinite = true;
        }
      }
    }

    const buckets = Array.from(tsSet).sort((a, b) => a - b);
    if (!buckets.length || !hasVisibleFinite) {
      stageEl.innerHTML = `<div class="chart-empty" style="min-height:${Math.round(height)}px">${escapeHtml(emptyText)}</div>`;
      return;
    }

    const seriesCount = visibleSeries.length;
    const bucketCount = buckets.length;
    const xMin = buckets[0];
    const xMax = buckets[bucketCount - 1];
    const xSpan = xMax - xMin;
    const isSingleBucket = bucketCount === 1 || xSpan <= 0;

    let resolvedTimeFormat = timeFormatOpt;
    if (!resolvedTimeFormat) {
      let minStep = Infinity;
      for (let i = 1; i < bucketCount; i += 1) {
        const diff = buckets[i] - buckets[i - 1];
        if (diff > 0 && diff < minStep) minStep = diff;
      }
      if (Number.isFinite(minStep) && minStep >= 20 * 3600 * 1000) {
        resolvedTimeFormat = 'date';
      } else if (xSpan > 0 && xSpan <= 36 * 3600 * 1000) {
        resolvedTimeFormat = 'time';
      } else if (xSpan > 14 * 24 * 3600 * 1000) {
        resolvedTimeFormat = 'date';
      } else {
        resolvedTimeFormat = 'datetime';
      }
    }

    const layerVals = new Array(seriesCount);
    const bottomVals = new Array(seriesCount);
    const topVals = new Array(seriesCount);
    for (let i = 0; i < seriesCount; i += 1) {
      layerVals[i] = new Array(bucketCount);
      bottomVals[i] = new Array(bucketCount);
      topVals[i] = new Array(bucketCount);
    }

    let maxStackedVal = 0;
    for (let bIdx = 0; bIdx < bucketCount; bIdx += 1) {
      const ts = buckets[bIdx];
      let acc = 0;
      for (let i = 0; i < seriesCount; i += 1) {
        const pt = visibleSeries[i].byTs.get(ts);
        const val = pt && pt.value !== null && pt.value > 0 ? pt.value : 0;
        layerVals[i][bIdx] = val;
        bottomVals[i][bIdx] = acc;
        acc += val;
        topVals[i][bIdx] = acc;
      }
      if (acc > maxStackedVal) {
        maxStackedVal = acc;
      }
    }

    const yScale = computeByteYScale(maxStackedVal);
    const yTickLabels = yScale.ticks.map((t) => formatByteAxisTick(t));
    const maxYLabelChars = yTickLabels.reduce((m, s) => Math.max(m, s.length), 3);

    const padTop = 14;
    const padRight = 16;
    const padBottom = 28;
    const padLeft = Math.max(52, Math.min(92, Math.ceil(maxYLabelChars * 6.8 + 14)));
    const plotW = Math.max(80, width - padLeft - padRight);
    const plotH = Math.max(60, height - padTop - padBottom);
    const baselineY = padTop + plotH;
    const centerX = padLeft + plotW / 2;

    const mapX = (ts) => {
      if (isSingleBucket) return centerX;
      return padLeft + ((ts - xMin) / xSpan) * plotW;
    };

    const ySpan = yScale.max - yScale.min || 1;
    const mapY = (val) => {
      const ratio = Math.max(0, Math.min(1, (val - yScale.min) / ySpan));
      return padTop + plotH - ratio * plotH;
    };

    const bucketXs = buckets.map((ts) => mapX(ts));

    // Horizontal grid & Y axis labels
    const gridParts = [];
    for (let i = 0; i < yScale.ticks.length; i += 1) {
      const tickVal = yScale.ticks[i];
      const y = mapY(tickVal);
      if (y < padTop - 2 || y > baselineY + 2) continue;
      const isBase = i === 0;
      gridParts.push(
        `<line x1="${padLeft}" y1="${y.toFixed(1)}" x2="${(padLeft + plotW).toFixed(1)}" y2="${y.toFixed(1)}" ` +
          `stroke="${THEME.border}" stroke-width="1"${isBase ? '' : ' stroke-dasharray="3 3"'}/>` +
        `<text x="${(padLeft - 8).toFixed(1)}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(yTickLabels[i])}</text>`
      );
    }

    // X axis labels
    const xAxisParts = [];
    if (isSingleBucket) {
      xAxisParts.push(
        `<line x1="${centerX.toFixed(1)}" y1="${baselineY.toFixed(1)}" x2="${centerX.toFixed(1)}" y2="${(baselineY + 4).toFixed(1)}" stroke="${THEME.border}" stroke-width="1"/>` +
        `<text x="${centerX.toFixed(1)}" y="${(baselineY + 18).toFixed(1)}" text-anchor="middle" ` +
          `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(xMin, resolvedTimeFormat))}</text>`
      );
    } else {
      const desiredTicks = Math.max(4, Math.min(6, Math.floor(plotW / 110) + 1));
      if (bucketCount <= desiredTicks || resolvedTimeFormat === 'date') {
        const tickIndices = [];
        if (bucketCount <= desiredTicks) {
          for (let i = 0; i < bucketCount; i += 1) tickIndices.push(i);
        } else {
          for (let i = 0; i < desiredTicks; i += 1) {
            const idx = Math.round((i / (desiredTicks - 1)) * (bucketCount - 1));
            if (!tickIndices.length || tickIndices[tickIndices.length - 1] !== idx) {
              tickIndices.push(idx);
            }
          }
        }
        for (let i = 0; i < tickIndices.length; i += 1) {
          const bIdx = tickIndices[i];
          const tsVal = buckets[bIdx];
          const x = bucketXs[bIdx];
          const anchor = i === 0 ? 'start' : i === tickIndices.length - 1 ? 'end' : 'middle';
          xAxisParts.push(
            `<line x1="${x.toFixed(1)}" y1="${baselineY.toFixed(1)}" x2="${x.toFixed(1)}" y2="${(baselineY + 4).toFixed(1)}" stroke="${THEME.border}" stroke-width="1"/>` +
            `<text x="${x.toFixed(1)}" y="${(baselineY + 18).toFixed(1)}" text-anchor="${anchor}" ` +
              `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(tsVal, resolvedTimeFormat))}</text>`
          );
        }
      } else {
        const labelStepCount = Math.min(desiredTicks, Math.max(2, bucketCount));
        for (let i = 0; i < labelStepCount; i += 1) {
          const frac = labelStepCount === 1 ? 0.5 : i / (labelStepCount - 1);
          const tsVal = xMin + xSpan * frac;
          const x = padLeft + plotW * frac;
          const anchor = i === 0 ? 'start' : i === labelStepCount - 1 ? 'end' : 'middle';
          xAxisParts.push(
            `<line x1="${x.toFixed(1)}" y1="${baselineY.toFixed(1)}" x2="${x.toFixed(1)}" y2="${(baselineY + 4).toFixed(1)}" stroke="${THEME.border}" stroke-width="1"/>` +
            `<text x="${x.toFixed(1)}" y="${(baselineY + 18).toFixed(1)}" text-anchor="${anchor}" ` +
              `fill="${THEME.textMuted}" font-size="11">${escapeHtml(formatTimeAxis(tsVal, resolvedTimeFormat))}</text>`
          );
        }
      }
    }

    // Stacked area layers and upper lines (bottom to top)
    const areaParts = [];
    const lineParts = [];
    const singleDotParts = [];

    if (isSingleBucket) {
      const segW = Math.min(80, plotW * 0.25);
      const xL = (centerX - segW / 2).toFixed(2);
      const xR = (centerX + segW / 2).toFixed(2);
      for (let i = 0; i < seriesCount; i += 1) {
        const s = visibleSeries[i];
        const yTop = mapY(topVals[i][0]).toFixed(2);
        const yBot = mapY(bottomVals[i][0]).toFixed(2);
        areaParts.push(
          `<path class="chart-area-layer" d="M ${xL},${yTop} L ${xR},${yTop} L ${xR},${yBot} L ${xL},${yBot} Z" fill="${s.color}" fill-opacity="0.24"/>`
        );
        lineParts.push(
          `<path class="chart-area-line" d="M ${xL},${yTop} L ${xR},${yTop}" fill="none" stroke="${s.color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>`
        );
        singleDotParts.push(
          `<circle cx="${centerX.toFixed(2)}" cy="${yTop}" r="3.5" fill="${s.color}" stroke="${THEME.bg}" stroke-width="1.5"/>`
        );
      }
    } else {
      for (let i = 0; i < seriesCount; i += 1) {
        const s = visibleSeries[i];
        const topCoords = [];
        for (let bIdx = 0; bIdx < bucketCount; bIdx += 1) {
          topCoords.push(`${bucketXs[bIdx].toFixed(2)},${mapY(topVals[i][bIdx]).toFixed(2)}`);
        }
        const botCoordsRev = [];
        for (let bIdx = bucketCount - 1; bIdx >= 0; bIdx -= 1) {
          botCoordsRev.push(`${bucketXs[bIdx].toFixed(2)},${mapY(bottomVals[i][bIdx]).toFixed(2)}`);
        }
        const topPath = `M ${topCoords.join(' L ')}`;
        const areaPath = `${topPath} L ${botCoordsRev.join(' L ')} Z`;
        areaParts.push(
          `<path class="chart-area-layer" d="${areaPath}" fill="${s.color}" fill-opacity="0.24"/>`
        );
        lineParts.push(
          `<path class="chart-area-line" d="${topPath}" fill="none" stroke="${s.color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>`
        );
      }
    }

    const hoverDotsMarkup = visibleSeries
      .map(
        (s) =>
          `<circle class="chart-hover-dot" data-series-idx="${s.idx}" r="4.2" fill="${s.color}" ` +
          `stroke="${THEME.bg}" stroke-width="2" style="display:none"/>`
      )
      .join('');

    stageEl.innerHTML =
      `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">` +
        `<g class="chart-grid">${gridParts.join('')}</g>` +
        `<g class="chart-x-axis">${xAxisParts.join('')}</g>` +
        `<g class="chart-areas">${areaParts.join('')}</g>` +
        `<g class="chart-lines">${lineParts.join('')}</g>` +
        (singleDotParts.length ? `<g class="chart-single-dots">${singleDotParts.join('')}</g>` : '') +
        `<g class="chart-hover-layer">` +
          `<line class="chart-crosshair" x1="0" y1="${padTop}" x2="0" y2="${baselineY.toFixed(1)}" ` +
            `stroke="${THEME.crosshair}" stroke-width="1" stroke-dasharray="3 3" style="display:none"/>` +
          hoverDotsMarkup +
        `</g>` +
        `<rect class="chart-hit-area" x="${padLeft}" y="${padTop}" width="${plotW}" height="${plotH}" fill="transparent" style="cursor:crosshair"/>` +
      `</svg>` +
      `<div class="chart-tooltip"></div>`;

    const svgEl = stageEl.querySelector('.chart-svg');
    const hitArea = stageEl.querySelector('.chart-hit-area');
    const crosshairEl = stageEl.querySelector('.chart-crosshair');
    const tooltipEl = stageEl.querySelector('.chart-tooltip');
    const dotByIdx = new Map();
    stageEl.querySelectorAll('.chart-hover-dot').forEach((dot) => {
      dotByIdx.set(Number(dot.getAttribute('data-series-idx')), dot);
    });

    function hideHover() {
      if (crosshairEl) crosshairEl.style.display = 'none';
      if (tooltipEl) tooltipEl.style.display = 'none';
      dotByIdx.forEach((dot) => {
        dot.style.display = 'none';
      });
    }

    function handlePointer(clientX, clientY) {
      if (!svgEl || !tooltipEl || !bucketCount) return;
      const svgRect = svgEl.getBoundingClientRect();
      if (!svgRect.width || !svgRect.height) return;

      const scaleX = width / svgRect.width;
      const svgX = (clientX - svgRect.left) * scaleX;
      const clampedPlotX = Math.max(padLeft, Math.min(padLeft + plotW, svgX));

      let bIdx = 0;
      if (!isSingleBucket) {
        const ratio = (clampedPlotX - padLeft) / plotW;
        const approxTs = xMin + ratio * xSpan;
        bIdx = findNearestIndex(buckets, approxTs);
      }

      const targetTs = buckets[bIdx];
      const snapX = bucketXs[bIdx];

      if (crosshairEl) {
        crosshairEl.setAttribute('x1', snapX.toFixed(2));
        crosshairEl.setAttribute('x2', snapX.toFixed(2));
        crosshairEl.style.display = '';
      }

      for (let i = 0; i < seriesCount; i += 1) {
        const s = visibleSeries[i];
        const dot = dotByIdx.get(s.idx);
        if (dot) {
          dot.setAttribute('cx', snapX.toFixed(2));
          dot.setAttribute('cy', mapY(topVals[i][bIdx]).toFixed(2));
          dot.style.display = '';
        }
      }

      const bucketSum = seriesCount ? topVals[seriesCount - 1][bIdx] : 0;
      const entries = [];
      for (let i = seriesCount - 1; i >= 0; i -= 1) {
        const s = visibleSeries[i];
        const pt = s.byTs.get(targetTs);
        const val = layerVals[i][bIdx];
        const detail = pt && pt.detail ? pt.detail : '';
        entries.push({ series: s, val, detail });
      }

      const displayEntries =
        entries.length > 12 && bucketSum > 0
          ? entries.filter((e) => e.val > 0)
          : entries;
      const hiddenZeroCount = entries.length - displayEntries.length;

      const rowsHtml = [
        `<div class="chart-tooltip-row chart-tooltip-total">` +
          `<span>Всего</span>` +
          `<span class="chart-tooltip-val">${escapeHtml(formatBytes(bucketSum))}</span>` +
        `</div>`,
      ];

      for (let i = 0; i < displayEntries.length; i += 1) {
        const { series: s, val, detail } = displayEntries[i];
        rowsHtml.push(
          `<div class="chart-tooltip-row">` +
            `<span class="chart-tooltip-name">` +
              `<span class="chart-tooltip-dot" style="background:${s.color}"></span>` +
              `<span>${escapeHtml(s.name)}</span>` +
            `</span>` +
            `<span class="chart-tooltip-val">${escapeHtml(formatBytes(val))}</span>` +
          `</div>` +
          (detail ? `<div class="chart-tooltip-sub">${escapeHtml(detail)}</div>` : '')
        );
      }

      if (hiddenZeroCount > 0) {
        rowsHtml.push(
          `<div class="chart-tooltip-sub">+ ещё ${hiddenZeroCount} (0 Б)</div>`
        );
      }

      tooltipEl.innerHTML =
        `<div class="chart-tooltip-time">${escapeHtml(formatTooltipTime(targetTs, resolvedTimeFormat))}</div>` +
        rowsHtml.join('');
      tooltipEl.style.display = 'block';

      const stageRect = stageEl.getBoundingClientRect();
      const relX = (snapX / width) * stageRect.width;
      const relY = clientY - stageRect.top;
      const tipW = tooltipEl.offsetWidth || 160;
      const tipH = tooltipEl.offsetHeight || 60;
      const margin = 8;

      let left = relX + 12;
      if (left + tipW > stageRect.width - margin) {
        left = relX - 12 - tipW;
      }
      left = Math.max(margin, Math.min(stageRect.width - tipW - margin, left));

      let top = relY - tipH / 2;
      if (!Number.isFinite(top)) top = margin;
      top = Math.max(margin, Math.min(Math.max(margin, stageRect.height - tipH - margin), top));

      tooltipEl.style.left = `${Math.round(left)}px`;
      tooltipEl.style.top = `${Math.round(top)}px`;
    }

    if (hitArea) {
      hitArea.addEventListener('pointermove', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerdown', (ev) => {
        handlePointer(ev.clientX, ev.clientY);
      });
      hitArea.addEventListener('pointerleave', hideHover);
      hitArea.addEventListener('mouseleave', hideHover);
      hitArea.addEventListener(
        'touchstart',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
      hitArea.addEventListener(
        'touchmove',
        (ev) => {
          if (ev.touches && ev.touches[0]) {
            handlePointer(ev.touches[0].clientX, ev.touches[0].clientY);
          }
        },
        { passive: true }
      );
    }
  }

  legendEl.addEventListener('click', (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest('.chart-legend-item') : null;
    if (!btn) return;
    const idx = Number(btn.getAttribute('data-series-idx'));
    if (!Number.isInteger(idx)) return;
    if (hiddenSeries.has(idx)) {
      hiddenSeries.delete(idx);
      btn.classList.remove('is-hidden');
      btn.setAttribute('aria-pressed', 'true');
    } else {
      hiddenSeries.add(idx);
      btn.classList.add('is-hidden');
      btn.setAttribute('aria-pressed', 'false');
    }
    draw();
  });

  draw();

  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(() => {
      const nextWidth = Math.max(240, Math.round(containerEl.clientWidth || 0));
      if (!nextWidth || Math.abs(nextWidth - lastRenderedWidth) < 4) return;
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        draw();
      }, 60);
    });
    resizeObserver.observe(containerEl);
  }

  containerEl._mynetChartCleanup = () => {
    if (resizeTimer) clearTimeout(resizeTimer);
    if (resizeObserver) resizeObserver.disconnect();
  };

  return {
    redraw: draw,
    destroy: () => cleanupContainer(containerEl),
  };
}

/**
 * Отрисовка горизонтального рейтинга направлений трафика.
 */
export function renderBarBreakdown(containerEl, options = {}) {
  if (!containerEl) return null;
  ensureBaseStyles();
  cleanupContainer(containerEl);

  const emptyText = typeof options.emptyText === 'string' && options.emptyText
    ? options.emptyText
    : 'Нет данных по направлениям';
  const rawItems = Array.isArray(options.items) ? options.items : [];

  if (!rawItems.length) {
    renderEmptyState(containerEl, emptyText, 120);
    return null;
  }

  const normalized = rawItems.map((item, idx) => {
    const rawBytes = toFiniteNumber(item && item.bytes);
    const bytes = rawBytes !== null && rawBytes > 0 ? rawBytes : 0;
    const rawMbps = toFiniteNumber(item && item.mbps);
    const mbps = rawMbps !== null && rawMbps >= 0 ? rawMbps : null;
    const fallbackColor = CHART_PALETTE[idx % CHART_PALETTE.length];
    return {
      idx,
      label: item && item.label !== undefined && item.label !== null ? String(item.label) : `Направление ${idx + 1}`,
      sublabel: item && item.sublabel ? String(item.sublabel) : '',
      bytes,
      mbps,
      color: sanitizeColor(item && item.color, fallbackColor),
    };
  });

  const totalBytes = normalized.reduce((sum, item) => sum + item.bytes, 0);
  const ordered = totalBytes > 0
    ? [...normalized].sort((a, b) => (b.bytes - a.bytes) || (a.idx - b.idx))
    : normalized;

  const rowsHtml = ordered
    .map((item) => {
      const pct = totalBytes > 0 ? (item.bytes / totalBytes) * 100 : 0;
      const barWidth = pct > 0 ? Math.max(1.2, Math.min(100, pct)) : 0;
      const mbpsHtml = item.mbps !== null
        ? `<span class="chart-bar-mbps">${escapeHtml(item.mbps.toFixed(1))} Мбит/с</span>`
        : '';
      const sublabelHtml = item.sublabel
        ? `<span class="chart-bar-sublabel">${escapeHtml(item.sublabel)}</span>`
        : '';

      return (
        `<div class="chart-bar-item">` +
          `<div class="chart-bar-header">` +
            `<div class="chart-bar-title">` +
              `<span class="chart-bar-dot" style="background:${item.color}"></span>` +
              `<span class="chart-bar-label" title="${escapeHtml(item.label)}">${escapeHtml(item.label)}</span>` +
              sublabelHtml +
            `</div>` +
            `<div class="chart-bar-metrics">` +
              mbpsHtml +
              `<span class="chart-bar-bytes">${escapeHtml(formatBytes(item.bytes))}</span>` +
              `<span class="chart-bar-pct">${pct.toFixed(1)}%</span>` +
            `</div>` +
          `</div>` +
          `<div class="chart-bar-track">` +
            `<div class="chart-bar-fill" style="width:${barWidth.toFixed(2)}%;background:${item.color}"></div>` +
          `</div>` +
        `</div>`
      );
    })
    .join('');

  containerEl.innerHTML = `<div class="chart-bars">${rowsHtml}</div>`;
  return { destroy: () => cleanupContainer(containerEl) };
}

function formatCapacityLabel(cap) {
  if (cap >= 1000) {
    const gbps = cap / 1000;
    return `Лимит ${gbps.toFixed(cap % 1000 === 0 ? 0 : 1)} Гбит/с`;
  }
  return `Лимит ${Math.round(cap)} Мбит/с`;
}

/**
 * Отрисовка системных метрик входного сервера (CPU/RAM/Conntrack/Сеть %, сеть в Мбит/с или CPU Load Average).
 */
export function renderSystemMetricsChart(containerEl, options = {}) {
  if (!containerEl) return null;

  const items = Array.isArray(options.items) ? options.items : [];
  const height = Number.isFinite(Number(options.height)) && Number(options.height) >= 80
    ? Number(options.height)
    : 210;
  const mode =
    options.mode === 'load'
      ? 'load'
      : options.mode === 'network'
        ? 'network'
        : 'resources';
  const rawCap = toFiniteNumber(options.netCapacityMbps);
  const netCapacityMbps = rawCap !== null && rawCap > 0 ? rawCap : null;
  const area = options.area === undefined ? true : Boolean(options.area);
  const customEmptyText =
    typeof options.emptyText === 'string' && options.emptyText ? options.emptyText : '';
  const defaultSystemEmpty = customEmptyText || 'Нет системных метрик за выбранный период';

  if (mode === 'load') {
    const load1Points = [];
    const load5Points = [];
    const load15Points = [];

    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item || typeof item !== 'object') continue;
      const ts = toFiniteNumber(item.ts);
      if (ts === null) continue;
      load1Points.push({ ts, value: toFiniteNumber(item.load1) });
      load5Points.push({ ts, value: toFiniteNumber(item.load5) });
      load15Points.push({ ts, value: toFiniteNumber(item.load15) });
    }

    return renderLineChart(containerEl, {
      series: [
        { name: 'Load 1m', color: CHART_PALETTE[0], points: load1Points },
        { name: 'Load 5m', color: CHART_PALETTE[1], points: load5Points },
        { name: 'Load 15m', color: CHART_PALETTE[3], points: load15Points },
      ],
      height,
      yUnit: '',
      yMin: 0,
      yMax: null,
      timeFormat: options.timeFormat,
      emptyText: defaultSystemEmpty,
      area,
      decimals: 2,
    });
  }

  if (mode === 'network') {
    const rxPoints = [];
    const txPoints = [];
    let peakMbps = 0;

    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item || typeof item !== 'object') continue;
      const ts = toFiniteNumber(item.ts);
      if (ts === null) continue;

      const rawRx = toFiniteNumber(item.net_rx_mbps);
      const rawTx = toFiniteNumber(item.net_tx_mbps);
      const rxVal = rawRx !== null ? Math.max(0, rawRx) : null;
      const txVal = rawTx !== null ? Math.max(0, rawTx) : null;

      if (rxVal !== null && rxVal > peakMbps) peakMbps = rxVal;
      if (txVal !== null && txVal > peakMbps) peakMbps = txVal;

      const rxDetail =
        rxVal !== null && netCapacityMbps !== null
          ? `${((rxVal / netCapacityMbps) * 100).toFixed(1)}% от канала`
          : '';
      const txDetail =
        txVal !== null && netCapacityMbps !== null
          ? `${((txVal / netCapacityMbps) * 100).toFixed(1)}% от канала`
          : '';

      rxPoints.push({ ts, value: rxVal, detail: rxDetail });
      txPoints.push({ ts, value: txVal, detail: txDetail });
    }

    const referenceLine =
      netCapacityMbps !== null && peakMbps >= netCapacityMbps * 0.35
        ? {
            value: netCapacityMbps,
            label: formatCapacityLabel(netCapacityMbps),
            color: '#F59E0B',
            includeInScale: true,
          }
        : null;

    return renderLineChart(containerEl, {
      series: [
        { name: '↓ Входящий (RX)', color: CHART_PALETTE[0], points: rxPoints },
        { name: '↑ Исходящий (TX)', color: CHART_PALETTE[1], points: txPoints },
      ],
      height,
      yUnit: 'Мбит/с',
      yMin: 0,
      yMax: null,
      timeFormat: options.timeFormat,
      emptyText: customEmptyText || 'Нет сетевых метрик за выбранный период',
      area,
      decimals: 2,
      referenceLine,
    });
  }

  const cpuPoints = [];
  const ramPoints = [];
  const ctPoints = [];
  const netPoints = [];
  let hasNetPoint = false;

  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (!item || typeof item !== 'object') continue;
    const ts = toFiniteNumber(item.ts);
    if (ts === null) continue;

    const rawCpu = toFiniteNumber(item.cpu_pct);
    const cpuPct = rawCpu !== null ? Math.max(0, Math.min(100, rawCpu)) : null;

    const memTotal = toFiniteNumber(item.mem_total_kb);
    const memUsed = toFiniteNumber(item.mem_used_kb);
    const ramPct =
      memTotal !== null && memTotal > 0 && memUsed !== null
        ? Math.max(0, (memUsed / memTotal) * 100)
        : null;

    const ctMax = toFiniteNumber(item.conntrack_max);
    const ctCount = toFiniteNumber(item.conntrack_count);
    const ctPct =
      ctMax !== null && ctMax > 0 && ctCount !== null
        ? Math.max(0, (ctCount / ctMax) * 100)
        : null;

    cpuPoints.push({ ts, value: cpuPct });
    ramPoints.push({ ts, value: ramPct });
    ctPoints.push({ ts, value: ctPct });

    if (netCapacityMbps !== null) {
      const rawRx = toFiniteNumber(item.net_rx_mbps);
      const rawTx = toFiniteNumber(item.net_tx_mbps);
      const rx = rawRx !== null ? Math.max(0, rawRx) : null;
      const tx = rawTx !== null ? Math.max(0, rawTx) : null;

      if (rx === null && tx === null) {
        netPoints.push({ ts, value: null });
      } else {
        hasNetPoint = true;
        const rxNum = rx ?? 0;
        const txNum = tx ?? 0;
        const peakDir = Math.max(rxNum, txNum);
        const rawPct = (peakDir / netCapacityMbps) * 100;
        const clampedPct = Math.max(0, Math.min(100, rawPct));
        let detail = `↓ ${rxNum.toFixed(1)} / ↑ ${txNum.toFixed(1)} Мбит/с`;
        if (rawPct > 100) {
          detail += ` (${rawPct.toFixed(1)}%)`;
        }
        netPoints.push({ ts, value: clampedPct, detail });
      }
    }
  }

  const series = [
    { name: 'CPU', color: CHART_PALETTE[3], points: cpuPoints },
    { name: 'RAM', color: CHART_PALETTE[0], points: ramPoints },
    { name: 'Conntrack', color: CHART_PALETTE[2], points: ctPoints },
  ];

  if (netCapacityMbps !== null && hasNetPoint) {
    series.push({ name: 'Сеть', color: CHART_PALETTE[1], points: netPoints });
  }

  return renderLineChart(containerEl, {
    series,
    height,
    yUnit: '%',
    yMin: 0,
    yMax: 100,
    timeFormat: options.timeFormat,
    emptyText: defaultSystemEmpty,
    area,
    decimals: 1,
  });
}
