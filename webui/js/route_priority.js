/**
 * Чистый ES-модуль расчёта приоритета по умолчанию для новых маршрутов (ADR-003).
 * Не имеет DOM-зависимостей и может напрямую тестироваться в Node.js.
 */

export const DROP_PRIORITY_MAX = 100;
export const DROP_PRIORITY_INITIAL = 10;
export const DROP_PRIORITY_STEP = 10;
export const ROUTING_PRIORITY_MIN = 110;
export const ROUTING_PRIORITY_STEP = 10;
export const CATCH_ALL_PRIORITY_MIN = 1000;

/**
 * Округляет число до 2 знаков после запятой.
 * @param {number} value
 * @returns {number}
 */
function round2(value) {
  return Math.round(value * 100) / 100;
}

/**
 * Извлекает валидный неотрицательный числовой приоритет или возвращает null.
 * @param {any} value
 * @returns {number | null}
 */
function parseValidPriority(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
    return null;
  }
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) {
    return null;
  }
  return num;
}

/**
 * Проверяет, является ли маршрут широким catch-all правилом
 * (применяется ко всем клиентам и всем IPv4-адресам).
 * @param {Record<string, any> | null | undefined} route
 * @returns {boolean}
 */
export function isCatchAllRoute(route) {
  const allClients = !Array.isArray(route?.client_ids) || route.client_ids.length === 0;
  const allIpsets = !Array.isArray(route?.ipset_ids) || route.ipset_ids.length === 0;
  return allClients && allIpsets;
}

/**
 * Вычисляет приоритет по умолчанию для нового маршрута по зарезервированным диапазонам:
 * - DROP: 0..100 (начальный 10, шаг +10, затем +1 / середина до 100);
 * - TABLE / DIRECT (точечный): > 100 (от 110), строго выше catch-all правил (> 100);
 * - TABLE / DIRECT (catch-all): от 1000 (max(maxAll, 990) + 10).
 *
 * @param {Array<Record<string, any>>} routes
 * @param {{ action?: string, isCatchAll?: boolean }} [options]
 * @returns {number}
 */
export function computeDefaultPriority(routes, options = {}) {
  const list = Array.isArray(routes) ? routes : [];
  const { action = 'table', isCatchAll = false } = options || {};

  if (action === 'drop') {
    const dropPriorities = [];
    for (const r of list) {
      if (r?.action !== 'drop') {
        continue;
      }
      const prio = parseValidPriority(r?.priority);
      if (prio !== null && prio <= DROP_PRIORITY_MAX) {
        dropPriorities.push(prio);
      }
    }

    if (dropPriorities.length === 0) {
      return DROP_PRIORITY_INITIAL;
    }

    const maxDrop = Math.max(...dropPriorities);
    const plusStep = round2(maxDrop + DROP_PRIORITY_STEP);
    if (plusStep <= DROP_PRIORITY_MAX) {
      return plusStep;
    }

    const plusOne = round2(maxDrop + 1);
    if (plusOne <= DROP_PRIORITY_MAX) {
      return plusOne;
    }

    if (maxDrop < DROP_PRIORITY_MAX) {
      const mid = round2((maxDrop + DROP_PRIORITY_MAX) / 2);
      if (mid > maxDrop && mid <= DROP_PRIORITY_MAX) {
        return mid;
      }
      const plusCent = round2(maxDrop + 0.01);
      if (plusCent <= DROP_PRIORITY_MAX) {
        return plusCent;
      }
    }

    return DROP_PRIORITY_MAX;
  }

  if (Boolean(isCatchAll)) {
    let maxAll = -Infinity;
    for (const r of list) {
      const prio = parseValidPriority(r?.priority);
      if (prio !== null && prio > maxAll) {
        maxAll = prio;
      }
    }
    const base = Math.max(
      Number.isFinite(maxAll) ? maxAll : -Infinity,
      CATCH_ALL_PRIORITY_MIN - ROUTING_PRIORITY_STEP
    );
    return round2(base + ROUTING_PRIORITY_STEP);
  }

  let minCatchAllGt100 = Infinity;
  for (const r of list) {
    if (r?.action === 'drop' || !isCatchAllRoute(r)) {
      continue;
    }
    const prio = parseValidPriority(r?.priority);
    if (prio !== null && prio > DROP_PRIORITY_MAX && prio < minCatchAllGt100) {
      minCatchAllGt100 = prio;
    }
  }

  let maxSpecificGt100 = -Infinity;
  for (const r of list) {
    if (r?.action === 'drop' || isCatchAllRoute(r)) {
      continue;
    }
    const prio = parseValidPriority(r?.priority);
    if (
      prio !== null &&
      prio > DROP_PRIORITY_MAX &&
      prio < minCatchAllGt100 &&
      prio > maxSpecificGt100
    ) {
      maxSpecificGt100 = prio;
    }
  }

  if (maxSpecificGt100 === -Infinity) {
    if (ROUTING_PRIORITY_MIN < minCatchAllGt100) {
      return ROUTING_PRIORITY_MIN;
    }
    const mid = round2((DROP_PRIORITY_MAX + minCatchAllGt100) / 2);
    if (mid > DROP_PRIORITY_MAX && mid < minCatchAllGt100) {
      return mid;
    }
    const minusCent = round2(minCatchAllGt100 - 0.01);
    if (minusCent > DROP_PRIORITY_MAX) {
      return minusCent;
    }
    return round2(minCatchAllGt100);
  }

  const plusStep = round2(maxSpecificGt100 + ROUTING_PRIORITY_STEP);
  if (plusStep < minCatchAllGt100) {
    return plusStep;
  }

  const plusOne = round2(maxSpecificGt100 + 1);
  if (plusOne < minCatchAllGt100) {
    return plusOne;
  }

  const mid = round2((maxSpecificGt100 + minCatchAllGt100) / 2);
  if (mid > maxSpecificGt100 && mid < minCatchAllGt100) {
    return mid;
  }

  const plusCent = round2(maxSpecificGt100 + 0.01);
  if (plusCent < minCatchAllGt100) {
    return plusCent;
  }

  return round2(maxSpecificGt100);
}
