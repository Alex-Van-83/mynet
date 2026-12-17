/**
 * REST API клиент MyNet (cookie-сессия, единая обработка ошибок и 401).
 */

export class ApiError extends Error {
  /**
   * @param {string} message
   * @param {{ status?: number, code?: string, details?: Record<string, any> }} [options]
   */
  constructor(message, { status = 0, code = 'API_ERROR', details = {} } = {}) {
    super(message || 'Ошибка выполнения запроса.');
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details && typeof details === 'object' ? details : {};
  }
}

let unauthorizedHandler = null;

/**
 * Регистрирует обработчик ответа HTTP 401 Unauthorized.
 * @param {((err: ApiError) => void) | null} handler
 */
export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = typeof handler === 'function' ? handler : null;
}

/**
 * Формирует строку query-параметров, пропуская пустые значения.
 * @param {Record<string, any> | undefined} query
 * @returns {string}
 */
function buildQueryString(query) {
  if (!query || typeof query !== 'object') {
    return '';
  }
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined || value === '') {
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== null && item !== undefined && item !== '') {
          params.append(key, String(item));
        }
      }
    } else {
      params.append(key, String(value));
    }
  }
  const serialized = params.toString();
  return serialized ? `?${serialized}` : '';
}

/**
 * Возвращает человекочитаемое сообщение по умолчанию для HTTP-статуса.
 * @param {number} status
 * @returns {string}
 */
function defaultHttpErrorMessage(status) {
  switch (status) {
    case 400:
      return 'Некорректные параметры запроса.';
    case 401:
      return 'Требуется авторизация. Войдите в систему повторно.';
    case 403:
      return 'Доступ запрещён.';
    case 404:
      return 'Запрошенный ресурс не найден.';
    case 409:
      return 'Конфликт данных или нарушение ссылочной целостности.';
    case 500:
      return 'Внутренняя ошибка сервера MyNet.';
    default:
      return `Ошибка сервера (HTTP ${status}).`;
  }
}

/**
 * Выполняет HTTP-запрос к REST API MyNet.
 * @param {string} method
 * @param {string} path
 * @param {{ body?: any, query?: Record<string, any>, skipAuthRedirect?: boolean }} [options]
 * @returns {Promise<any>}
 */
export async function apiRequest(
  method,
  path,
  { body, query, skipAuthRedirect = false } = {}
) {
  const url = `${path}${buildQueryString(query)}`;
  const headers = {
    Accept: 'application/json',
  };

  /** @type {RequestInit} */
  const fetchOptions = {
    method: method.toUpperCase(),
    credentials: 'same-origin',
    headers,
  };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json; charset=utf-8';
    fetchOptions.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(url, fetchOptions);
  } catch (_networkErr) {
    throw new ApiError(
      'Нет связи с сервером MyNet. Проверьте VPN-подключение.',
      { status: 0, code: 'NETWORK_ERROR', details: {} }
    );
  }

  let data = null;
  try {
    const text = await response.text();
    if (text) {
      data = JSON.parse(text);
    }
  } catch (_parseErr) {
    data = null;
  }

  if (!response.ok) {
    const message =
      (data && typeof data.error === 'string' && data.error) ||
      defaultHttpErrorMessage(response.status);
    const code =
      (data && typeof data.code === 'string' && data.code) || 'HTTP_ERROR';
    const details =
      data && data.details && typeof data.details === 'object'
        ? data.details
        : {};

    const apiError = new ApiError(message, {
      status: response.status,
      code,
      details,
    });

    if (response.status === 401 && !skipAuthRedirect && unauthorizedHandler) {
      try {
        unauthorizedHandler(apiError);
      } catch (_handlerErr) {
        // Игнорируем сбой обработчика, чтобы не скрыть исходную ошибку API
      }
    }

    throw apiError;
  }

  return data;
}

export const api = {
  // Системная проверка и авторизация
  health: () => apiRequest('GET', '/api/health', { skipAuthRedirect: true }),
  setupPassword(password) {
    return apiRequest('POST', '/api/auth/setup', {
      body: { password },
      skipAuthRedirect: true,
    });
  },
  login: (password) =>
    apiRequest('POST', '/api/auth/login', {
      body: { password },
      skipAuthRedirect: true,
    }),
  logout: () =>
    apiRequest('POST', '/api/auth/logout', { skipAuthRedirect: true }),
  me: () => apiRequest('GET', '/api/auth/me', { skipAuthRedirect: true }),
  changePassword: (currentPassword, newPassword) =>
    apiRequest('POST', '/api/auth/password', {
      body: {
        current_password: currentPassword,
        new_password: newPassword,
      },
    }),

  // Мониторинг и метрики
  getDashboard: () => apiRequest('GET', '/api/dashboard'),
  getMetricsTunnels: () => apiRequest('GET', '/api/metrics/tunnels'),
  getMetricsTunnelsTree: (params) =>
    apiRequest('GET', '/api/metrics/tunnels-tree', { query: params }),
  getMetricsClients: (params) =>
    apiRequest('GET', '/api/metrics/clients', { query: params }),
  getMetricsClientRoutes: (params) =>
    apiRequest('GET', '/api/metrics/client-routes', { query: params }),
  getMetricsRoutes: () => apiRequest('GET', '/api/metrics/routes'),
  getMetricsSystem: () => apiRequest('GET', '/api/metrics/system'),
  getMetricsHistory: (params) =>
    apiRequest('GET', '/api/metrics/history', { query: params }),
  getSystemNetwork: () => apiRequest('GET', '/api/system/network'),
  updateSystemNetwork: (payload) =>
    apiRequest('PUT', '/api/system/network', { body: payload }),

  // Клиенты
  listClients: (params) => apiRequest('GET', '/api/clients', { query: params }),
  syncClients: () => apiRequest('POST', '/api/clients/sync'),
  toggleClient: (id, enabled) =>
    apiRequest('PATCH', `/api/clients/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  setClientAdmin: (id, isAdmin) =>
    apiRequest('PATCH', `/api/clients/${encodeURIComponent(id)}/admin`, {
      body: { is_admin: Boolean(isAdmin) },
    }),

  // Upstream-туннели (interfaces)
  listInterfaces: () => apiRequest('GET', '/api/interfaces'),
  createInterface: (payload) =>
    apiRequest('POST', '/api/interfaces', { body: payload }),
  updateInterface: (id, payload) =>
    apiRequest('PUT', `/api/interfaces/${encodeURIComponent(id)}`, {
      body: payload,
    }),
  toggleInterface: (id, enabled) =>
    apiRequest('PATCH', `/api/interfaces/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  deleteInterface: (id) =>
    apiRequest('DELETE', `/api/interfaces/${encodeURIComponent(id)}`),

  // Таблицы балансировки (tables)
  listTables: () => apiRequest('GET', '/api/tables'),
  createTable: (payload) =>
    apiRequest('POST', '/api/tables', { body: payload }),
  updateTable: (id, payload) =>
    apiRequest('PUT', `/api/tables/${encodeURIComponent(id)}`, {
      body: payload,
    }),
  toggleTable: (id, enabled) =>
    apiRequest('PATCH', `/api/tables/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  deleteTable: (id) =>
    apiRequest('DELETE', `/api/tables/${encodeURIComponent(id)}`),

  // Доменные группы (domain-groups)
  listDomainGroups: () => apiRequest('GET', '/api/domain-groups'),
  createDomainGroup: (payload) =>
    apiRequest('POST', '/api/domain-groups', { body: payload }),
  updateDomainGroup: (id, payload) =>
    apiRequest('PUT', `/api/domain-groups/${encodeURIComponent(id)}`, {
      body: payload,
    }),
  toggleDomainGroup: (id, enabled) =>
    apiRequest('PATCH', `/api/domain-groups/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  refreshDomainGroup: (id) =>
    apiRequest('POST', `/api/domain-groups/${encodeURIComponent(id)}/refresh`),
  deleteDomainGroup: (id) =>
    apiRequest('DELETE', `/api/domain-groups/${encodeURIComponent(id)}`),

  // IP-списки (ipsets)
  listIpsets: () => apiRequest('GET', '/api/ipsets'),
  createIpset: (payload) =>
    apiRequest('POST', '/api/ipsets', { body: payload }),
  updateIpset: (id, payload) =>
    apiRequest('PUT', `/api/ipsets/${encodeURIComponent(id)}`, {
      body: payload,
    }),
  toggleIpset: (id, enabled) =>
    apiRequest('PATCH', `/api/ipsets/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  refreshIpset: (id) =>
    apiRequest('POST', `/api/ipsets/${encodeURIComponent(id)}/refresh`),
  flushIpset: (id) =>
    apiRequest('POST', `/api/ipsets/${encodeURIComponent(id)}/flush`),
  deleteIpset: (id) =>
    apiRequest('DELETE', `/api/ipsets/${encodeURIComponent(id)}`),

  // Правила маршрутизации (routes)
  listRoutes: () => apiRequest('GET', '/api/routes'),
  createRoute: (payload) =>
    apiRequest('POST', '/api/routes', { body: payload }),
  updateRoute: (id, payload) =>
    apiRequest('PUT', `/api/routes/${encodeURIComponent(id)}`, {
      body: payload,
    }),
  toggleRoute: (id, enabled) =>
    apiRequest('PATCH', `/api/routes/${encodeURIComponent(id)}/toggle`, {
      body: enabled === undefined ? {} : { enabled },
    }),
  deleteRoute: (id) =>
    apiRequest('DELETE', `/api/routes/${encodeURIComponent(id)}`),

  // Настройки DNS-перехвата (dns)
  getDnsSettings: () => apiRequest('GET', '/api/dns'),
  updateDnsSettings: (payload) =>
    apiRequest('PUT', '/api/dns', { body: payload }),

  // Журнал трафика (посещение сайтов)
  getTrafficLogSettings: () => apiRequest('GET', '/api/traffic-log/settings'),
  updateTrafficLogSettings: (payload) =>
    apiRequest('PUT', '/api/traffic-log/settings', { body: payload }),
  getTrafficLog: (params) =>
    apiRequest('GET', '/api/traffic-log', { query: params }),
  getTrafficLogExportUrl: (params) =>
    `/api/traffic-log/export.csv${buildQueryString(params)}`,
  clearTrafficLog: () => apiRequest('POST', '/api/traffic-log/clear'),

  // Статус, применение и диагностика
  getStatus: () => apiRequest('GET', '/api/status'),
  apply: () => apiRequest('POST', '/api/apply'),
  getDiagnostics: () => apiRequest('GET', '/api/diagnostics'),
};
