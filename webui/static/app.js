/* MyNet Control Panel — Self-contained Vanilla JS Frontend */
(() => {
  "use strict";

  const state = {
    csrf: "",
    username: "admin",
    settings: null,
    dashboard: null,
    diagnostics: null,
    diagSection: "ipset",
    diagLoading: false,
    activeTab: "dashboard",
    chartRange: "24h",
    chartPubkey: "",
    editingNodeConfId: null,
    pollTimer: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return `${b} Б`;
    const units = ["КБ", "МБ", "ГБ", "ТБ"];
    let val = b / 1024;
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i++;
    }
    return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[i]}`;
  }

  function fmtBps(bps) {
    const v = Number(bps || 0);
    if (v < 1000) return `${v} бит/с`;
    const units = ["Кбит/с", "Мбит/с", "Гбит/с"];
    let val = v / 1000;
    let i = 0;
    while (val >= 1000 && i < units.length - 1) {
      val /= 1000;
      i++;
    }
    return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[i]}`;
  }

  function fmtAge(sec) {
    if (sec === undefined || sec === null || sec < 0) return "нет";
    if (sec < 60) return `${sec}с назад`;
    if (sec < 3600) return `${Math.floor(sec / 60)}м назад`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}ч назад`;
    return `${Math.floor(sec / 86400)}д назад`;
  }

  function toast(msg, type = "info") {
    const box = $("#toast-container");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function api(path, options = {}) {
    const method = options.method || "GET";
    const headers = { ...(options.headers || {}) };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && state.csrf) {
      headers["X-CSRF-Token"] = state.csrf;
    }
    const resp = await fetch(path, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (resp.status === 401 && path !== "/api/auth/login") {
      showLogin();
      throw new Error("Сессия истекла, войдите снова");
    }
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Ошибка HTTP ${resp.status}`);
    }
    return data;
  }

  /* Theme */
  function initTheme() {
    const saved = localStorage.getItem("mynet_theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    $("#btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", cur);
      localStorage.setItem("mynet_theme", cur);
    });
  }

  /* Auth & Boot */
  function showLogin(defaultUser = "admin") {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    $("#app-shell").classList.add("hidden");
    $("#login-screen").classList.remove("hidden");
    if (defaultUser) $("#login-username").value = defaultUser;
  }

  async function showApp() {
    $("#login-screen").classList.add("hidden");
    $("#app-shell").classList.remove("hidden");
    await Promise.all([loadSettings(), loadDashboard(), loadHistoryChart()]);
    loadLogs();
    if (!state.pollTimer) {
      state.pollTimer = setInterval(() => {
        if (!document.hidden) {
          loadDashboard(true);
          if (state.activeTab === "dashboard") loadHistoryChart(true);
          if (state.activeTab === "settings") loadLogs(true);
          if (state.activeTab === "diagnostics" && $("#diag-auto-refresh") && $("#diag-auto-refresh").checked) {
            loadDiagnostics(true);
          }
        }
      }, 5000);
    }
  }

  async function checkAuth() {
    try {
      const st = await api("/api/auth/status");
      if (st.authenticated) {
        state.csrf = st.csrf_token;
        state.username = st.username;
        await showApp();
      } else {
        showLogin(st.default_username || "admin");
      }
    } catch {
      showLogin();
    }
  }

  /* Data Loaders */
  async function loadSettings() {
    const res = await api("/api/settings");
    state.settings = res.settings;
    renderTunnelsEditor();
    renderGroupsEditor();
    renderSystemForm();
    renderRawJson();
    populateChartClientFilter();
  }

  async function loadDashboard(silent = false) {
    try {
      const res = await api("/api/dashboard");
      state.dashboard = res;
      renderTopStatus(res);
      renderDashboard(res);
      renderClientsTable(res.clients || []);
    } catch (err) {
      if (!silent) toast(err.message, "err");
    }
  }

  async function loadLogs(silent = false) {
    try {
      const res = await api("/api/logs");
      const box = $("#logs-box");
      const items = res.logs || [];
      if (!items.length) {
        box.innerHTML = `<div class="muted">Журнал пока пуст</div>`;
        return;
      }
      box.innerHTML = items
        .map(
          (l) =>
            `<div class="log-item"><strong>[${esc(l.time_iso)}] [${esc(l.level)}]</strong> <span class="muted">(${esc(l.source)})</span> ${esc(l.message)}</div>`
        )
        .join("");
    } catch (err) {
      if (!silent) toast(err.message, "err");
    }
  }

  function renderTopStatus(dash) {
    const badge = $("#container-badge");
    if (!dash.docker_available) {
      badge.className = "status-pill status-err";
      badge.textContent = "Docker сокет недоступен";
    } else if (dash.container) {
      badge.className = "status-pill status-ok";
      badge.textContent = `${dash.container.name} · активен`;
    } else {
      badge.className = "status-pill status-warn";
      badge.textContent = "Ожидание контейнера AmneziaWG";
    }
  }

  /* Dashboard & SVG Chart */
  function populateChartClientFilter() {
    const sel = $("#chart-client-filter");
    const curVal = sel.value;
    const clients = Object.values((state.settings && state.settings.clients) || {});
    sel.innerHTML =
      `<option value="">Все клиенты суммарно</option>` +
      clients.map((c) => `<option value="${esc(c.public_key)}">${esc(c.name)} (${esc(c.ip || "—")})</option>`).join("");
    sel.value = curVal;
  }

  function renderDashboard(dash) {
    const sum = dash.summary || {};
    $("#kpi-clients").textContent = `${sum.clients_online || 0} онлайн / ${sum.clients_total || 0} всего`;
    $("#kpi-vpn-url").textContent = `Вход в VPN: ${dash.vpn_url || "http://10.8.1.1:8080"}`;
    $("#kpi-speed").textContent = `↓ ${fmtBps(sum.download_bps)} · ↑ ${fmtBps(sum.upload_bps)}`;

    let healthyNodes = 0;
    let totalNodes = 0;
    (dash.tunnels || []).forEach((t) => {
      (t.nodes || []).forEach((n) => {
        if (n.enabled) {
          totalNodes++;
          if (n.healthy) healthyNodes++;
        }
      });
    });
    $("#kpi-nodes").textContent = `${healthyNodes} / ${totalNodes} серверов OK`;
    $("#kpi-tunnels-sub").textContent = `Логических туннелей: ${(dash.tunnels || []).length}`;

    const ipsets = dash.ipsets || {};
    const grpKeys = Object.keys(ipsets).filter((k) => k.startsWith("dg_"));
    const grpSum = grpKeys.reduce((acc, k) => acc + (ipsets[k] || 0), 0);
    $("#kpi-ipsets").textContent = `${grpKeys.length} групп`;
    $("#kpi-ipsets-sub").textContent = `Префиксов в ipset: ${grpSum.toLocaleString("ru-RU")}`;

    // Tunnels live list
    const tBox = $("#dash-tunnels-list");
    const dashTunnels = dash.tunnels || [];
    tBox.innerHTML = dashTunnels.length
      ? dashTunnels
          .map((t) => {
        const modeLabels = { weighted: "Балансировка по весам", failover: "Основной + Резерв", single: "Одиночный" };
        const nodesHtml = (t.nodes || []).length
          ? t.nodes
              .map((n) => {
                const stClass = !n.enabled ? "status-neutral" : n.healthy ? "status-ok" : "status-err";
                const stText = !n.enabled ? "Выкл" : n.healthy ? `OK · ${n.share_pct}%` : "Недоступен";
                return `
                <div class="node-row">
                  <div>
                    <strong>${esc(n.name)}</strong> <code>${esc(n.interface)}</code>
                    <span class="muted">${esc(n.endpoint_ip)}:${esc(n.endpoint_port)} · handshake: ${fmtAge(n.handshake_age_sec)}</span>
                  </div>
                  <div class="toolbar-row">
                    <span class="muted">↓ ${fmtBps(n.rx_bps)} ↑ ${fmtBps(n.tx_bps)} (${fmtBytes(n.rx_bytes + n.tx_bytes)})</span>
                    <div class="share-bar" title="Доля трафика ${n.share_pct}%"><div class="share-bar-fill" style="width:${Math.min(100, n.share_pct || 0)}%"></div></div>
                    <span class="status-pill ${stClass}">${stText}</span>
                  </div>
                </div>`;
              })
              .join("")
          : `<div class="muted" style="margin-top:6px;">Серверы еще не добавлены — перейдите во вкладку «Туннели и балансировка»</div>`;

        return `
        <div class="tunnel-box">
          <div class="toolbar-row" style="justify-content:space-between;">
            <div>
              <strong>${esc(t.name)}</strong>
              ${t.is_default ? `<span class="status-pill status-ok">По умолчанию</span>` : ""}
              ${!t.enabled ? `<span class="status-pill status-neutral">Выключен</span>` : ""}
            </div>
            <span class="muted">${esc(modeLabels[t.mode] || t.mode)}</span>
          </div>
          ${nodesHtml}
        </div>`;
      })
      .join("")
      : `<div class="muted" style="padding:8px 0;">Туннели не настроены — перейдите во вкладку «Туннели и балансировка».</div>`;

    // Clients quick summary on dashboard
    const cBox = $("#dash-clients-list");
    const clList = (dash.clients || []).slice(0, 8);
    if (!clList.length) {
      cBox.innerHTML = `<div class="muted">Клиенты еще не обнаружены. Создайте клиента в приложении Amnezia или нажмите «Считать новых из Amnezia».</div>`;
    } else {
      cBox.innerHTML = clList
        .map((c) => {
          const badge = c.effective_blocked
            ? `<span class="status-pill status-err">Блок (${esc(c.block_reasons.join(", "))})</span>`
            : c.online
            ? `<span class="status-pill status-ok">Онлайн</span>`
            : `<span class="status-pill status-neutral">Офлайн</span>`;
          return `
          <div class="node-row">
            <div>
              <strong>${esc(c.name)}</strong> <code>${esc(c.ip || "—")}</code>
              <div class="muted">Всего: ${fmtBytes(c.total_bytes)} · handshake: ${fmtAge(c.handshake_age_sec)}</div>
            </div>
            <div class="toolbar-row">
              <span class="muted">↓ ${fmtBps(c.download_bps)} · ↑ ${fmtBps(c.upload_bps)}</span>
              ${badge}
            </div>
          </div>`;
        })
        .join("");
    }
  }

  async function loadHistoryChart(silent = false) {
    try {
      const q = new URLSearchParams({ range: state.chartRange });
      if (state.chartPubkey) q.set("pubkey", state.chartPubkey);
      const res = await api(`/api/metrics/history?${q.toString()}`);
      renderSvgChart(res.history);
    } catch (err) {
      if (!silent) toast(err.message, "err");
    }
  }

  function renderSvgChart(hist) {
    const wrap = $("#traffic-chart-wrap");
    const legend = $("#chart-totals-bar");
    const ts = hist.timestamps || [];
    const dl = hist.download_bytes || [];
    const ul = hist.upload_bytes || [];

    const totalDl = dl.reduce((a, b) => a + b, 0);
    const totalUl = ul.reduce((a, b) => a + b, 0);

    legend.innerHTML = `
      <span><strong style="color:#3b82f6">● Скачано за период:</strong> ${fmtBytes(totalDl)}</span>
      <span><strong style="color:#10b981">● Отдано за период:</strong> ${fmtBytes(totalUl)}</span>
      <span class="muted">Всего: ${fmtBytes(totalDl + totalUl)}</span>
    `;

    if (!ts.length) {
      wrap.innerHTML = `<div class="muted">Нет данных за выбранный интервал</div>`;
      return;
    }

    const W = 900;
    const H = 190;
    const padL = 58;
    const padR = 14;
    const padT = 12;
    const padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const maxVal = Math.max(1024, ...dl, ...ul);
    const xAt = (i) => padL + (ts.length > 1 ? (i / (ts.length - 1)) * plotW : plotW / 2);
    const yAt = (v) => padT + plotH - (v / maxVal) * plotH;

    const buildArea = (arr) => {
      const pts = arr.map((v, i) => `${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(" ");
      const line = `M ${ arr.map((v, i) => `${xAt(i).toFixed(1)} ${yAt(v).toFixed(1)}`).join(" L ") }`;
      const area = `${line} L ${xAt(arr.length - 1).toFixed(1)} ${(padT + plotH).toFixed(1)} L ${xAt(0).toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
      return { pts, line, area };
    };

    const dlPath = buildArea(dl);
    const ulPath = buildArea(ul);

    const fmtTickTime = (unix) => {
      const d = new Date(unix * 1000);
      if (hist.range === "7d" || hist.range === "30d") {
        return d.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" });
      }
      return d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
    };

    const xTicks = [0, Math.floor(ts.length / 2), ts.length - 1]
      .filter((v, idx, a) => a.indexOf(v) === idx)
      .map(
        (idx) =>
          `<text x="${xAt(idx)}" y="${H - 6}" fill="currentColor" opacity="0.6" font-size="11" text-anchor="middle">${fmtTickTime(ts[idx])}</text>`
      )
      .join("");

    wrap.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="100%" height="100%" preserveAspectRatio="none">
        <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="currentColor" stroke-opacity="0.1" />
        <line x1="${padL}" y1="${padT + plotH / 2}" x2="${W - padR}" y2="${padT + plotH / 2}" stroke="currentColor" stroke-opacity="0.1" />
        <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="currentColor" stroke-opacity="0.2" />
        <text x="${padL - 6}" y="${padT + 9}" fill="currentColor" opacity="0.65" font-size="10.5" text-anchor="end">${fmtBytes(maxVal)}</text>
        <text x="${padL - 6}" y="${padT + plotH / 2 + 4}" fill="currentColor" opacity="0.65" font-size="10.5" text-anchor="end">${fmtBytes(maxVal / 2)}</text>
        <text x="${padL - 6}" y="${padT + plotH}" fill="currentColor" opacity="0.65" font-size="10.5" text-anchor="end">0</text>
        <path d="${dlPath.area}" fill="#3b82f6" fill-opacity="0.20" />
        <path d="${dlPath.line}" fill="none" stroke="#3b82f6" stroke-width="2" />
        <path d="${ulPath.area}" fill="#10b981" fill-opacity="0.18" />
        <path d="${ulPath.line}" fill="none" stroke="#10b981" stroke-width="1.8" />
        ${xTicks}
      </svg>
    `;
  }

  /* Tunnels & Load Balancing Tab */
  function renderTunnelsEditor() {
    const box = $("#tunnels-editor-list");
    if (!state.settings) return;
    const tunnels = state.settings.tunnels || [];

    box.innerHTML = tunnels.length
      ? tunnels
          .map((t, tIdx) => {
        const enabledNodes = (t.nodes || []).filter((n) => n.enabled);
        const weightSum = enabledNodes.reduce((s, n) => s + Number(n.weight || 100), 0) || 1;

        const nodesHtml = (t.nodes || []).length
          ? t.nodes
              .map((n, nIdx) => {
                const pct =
                  !n.enabled
                    ? 0
                    : t.mode === "weighted"
                    ? Math.round((Number(n.weight || 100) / weightSum) * 100)
                    : enabledNodes[0] && enabledNodes[0].id === n.id
                    ? 100
                    : 0;
                return `
                <div class="node-row">
                  <div style="min-width: 220px;">
                    <input type="text" class="node-name-in input-sm" data-tidx="${tIdx}" data-nidx="${nIdx}" value="${esc(n.name)}" style="font-weight:600; width: 190px;" />
                    <code>${esc(n.interface)}</code>
                    <div class="muted" style="margin-top:3px;">Endpoint: <code>${esc(n.endpoint_ip)}:${esc(n.endpoint_port)}</code> · VPN IP: ${esc(n.address || "—")}</div>
                  </div>
                  <div class="toolbar-row">
                    <label class="muted">Вес:
                      <input type="number" class="node-weight-in input-sm" data-tidx="${tIdx}" data-nidx="${nIdx}" min="1" max="1000" value="${esc(n.weight)}" style="width:74px;" />
                    </label>
                    <span class="status-pill status-info">Расчет: ~${pct}%</span>
                    <label class="checkbox-row"><input type="checkbox" class="node-en-in" data-tidx="${tIdx}" data-nidx="${nIdx}" ${n.enabled ? "checked" : ""} /> Вкл</label>
                    <button type="button" class="btn btn-ghost btn-sm btn-node-up" data-tidx="${tIdx}" data-nidx="${nIdx}" title="Выше приоритет">↑</button>
                    <button type="button" class="btn btn-ghost btn-sm btn-node-down" data-tidx="${tIdx}" data-nidx="${nIdx}" title="Ниже приоритет">↓</button>
                    <button type="button" class="btn btn-secondary btn-sm btn-node-reimport" data-tid="${esc(t.id)}" data-nid="${esc(n.id)}" data-name="${esc(n.name)}" data-weight="${esc(n.weight)}">Заменить vpn://</button>
                    <button type="button" class="btn btn-secondary btn-sm btn-node-conf" data-nid="${esc(n.id)}">.conf</button>
                    <button type="button" class="btn btn-danger btn-sm btn-node-del" data-tidx="${tIdx}" data-nidx="${nIdx}">Удалить</button>
                  </div>
                </div>`;
              })
              .join("")
          : `<div class="muted" style="padding:8px 0;">В этом туннеле пока нет серверов. Нажмите «+ Добавить сервер (vpn://)».</div>`;

        return `
        <div class="tunnel-box">
          <div class="section-header">
            <div class="toolbar-row">
              <input type="text" class="tun-name-in input-sm" data-tidx="${tIdx}" value="${esc(t.name)}" style="font-weight:700; width:270px;" />
              <code>id: ${esc(t.id)}</code>
              <label class="checkbox-row"><input type="checkbox" class="tun-en-in" data-tidx="${tIdx}" ${t.enabled ? "checked" : ""} /> Активен</label>
              <label class="checkbox-row"><input type="radio" name="default_tunnel" class="tun-def-in" data-tidx="${tIdx}" ${t.is_default ? "checked" : ""} /> Выход по умолчанию (зарубеж)</label>
            </div>
            <div class="toolbar-row">
              <select class="tun-mode-in input-sm" data-tidx="${tIdx}">
                <option value="weighted" ${t.mode === "weighted" ? "selected" : ""}>Балансировка по весам (несколько серверов)</option>
                <option value="failover" ${t.mode === "failover" ? "selected" : ""}>Основной + Резерв (авто-переключение)</option>
                <option value="single" ${t.mode === "single" ? "selected" : ""}>Только первый сервер</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm btn-open-add-node" data-tid="${esc(t.id)}">+ Добавить сервер (vpn://)</button>
              <button type="button" class="btn btn-danger btn-sm btn-del-tun" data-tidx="${tIdx}">Удалить туннель</button>
            </div>
          </div>
          ${nodesHtml}
        </div>`;
      })
      .join("")
      : `<div class="muted" style="padding:12px 0;">Туннели не настроены. Нажмите «+ Добавить туннель», чтобы создать первый туннель.</div>`;

    // Bind events inside tunnels editor
    $$(".tun-name-in").forEach((el) =>
      el.addEventListener("input", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].name = e.target.value;
      })
    );
    $$(".tun-en-in").forEach((el) =>
      el.addEventListener("change", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].enabled = e.target.checked;
        renderTunnelsEditor();
      })
    );
    $$(".tun-def-in").forEach((el) =>
      el.addEventListener("change", (e) => {
        const idx = +e.target.dataset.tidx;
        state.settings.tunnels.forEach((t, i) => (t.is_default = i === idx));
        renderTunnelsEditor();
      })
    );
    $$(".tun-mode-in").forEach((el) =>
      el.addEventListener("change", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].mode = e.target.value;
        renderTunnelsEditor();
      })
    );
    $$(".btn-del-tun").forEach((el) =>
      el.addEventListener("click", (e) => {
        const idx = +e.currentTarget.dataset.tidx;
        if (confirm(`Удалить туннель «${state.settings.tunnels[idx].name}»?`)) {
          state.settings.tunnels.splice(idx, 1);
          if (!state.settings.tunnels.some((t) => t.is_default) && state.settings.tunnels[0]) {
            state.settings.tunnels[0].is_default = true;
          }
          renderTunnelsEditor();
        }
      })
    );
    $$(".node-name-in").forEach((el) =>
      el.addEventListener("input", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].nodes[+e.target.dataset.nidx].name = e.target.value;
      })
    );
    $$(".node-weight-in").forEach((el) =>
      el.addEventListener("change", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].nodes[+e.target.dataset.nidx].weight = Math.max(1, +e.target.value || 100);
        renderTunnelsEditor();
      })
    );
    $$(".node-en-in").forEach((el) =>
      el.addEventListener("change", (e) => {
        state.settings.tunnels[+e.target.dataset.tidx].nodes[+e.target.dataset.nidx].enabled = e.target.checked;
        renderTunnelsEditor();
      })
    );
    $$(".btn-node-up").forEach((el) =>
      el.addEventListener("click", (e) => {
        const ti = +e.currentTarget.dataset.tidx;
        const ni = +e.currentTarget.dataset.nidx;
        if (ni > 0) {
          const arr = state.settings.tunnels[ti].nodes;
          [arr[ni - 1], arr[ni]] = [arr[ni], arr[ni - 1]];
          renderTunnelsEditor();
        }
      })
    );
    $$(".btn-node-down").forEach((el) =>
      el.addEventListener("click", (e) => {
        const ti = +e.currentTarget.dataset.tidx;
        const ni = +e.currentTarget.dataset.nidx;
        const arr = state.settings.tunnels[ti].nodes;
        if (ni < arr.length - 1) {
          [arr[ni], arr[ni + 1]] = [arr[ni + 1], arr[ni]];
          renderTunnelsEditor();
        }
      })
    );
    $$(".btn-node-del").forEach((el) =>
      el.addEventListener("click", (e) => {
        const ti = +e.currentTarget.dataset.tidx;
        const ni = +e.currentTarget.dataset.nidx;
        const node = state.settings.tunnels[ti].nodes[ni];
        if (confirm(`Удалить сервер «${node.name}»?`)) {
          state.settings.tunnels[ti].nodes.splice(ni, 1);
          renderTunnelsEditor();
        }
      })
    );
    $$(".btn-open-add-node").forEach((el) =>
      el.addEventListener("click", (e) => openNodeModal(e.currentTarget.dataset.tid))
    );
    $$(".btn-node-reimport").forEach((el) =>
      el.addEventListener("click", (e) => {
        const d = e.currentTarget.dataset;
        openNodeModal(d.tid, d.nid, d.name, d.weight);
      })
    );
    $$(".btn-node-conf").forEach((el) =>
      el.addEventListener("click", (e) => openNodeConfEditor(e.currentTarget.dataset.nid))
    );
  }

  function openNodeModal(tunnelId, nodeId = "", name = "", weight = 100) {
    $("#node-tunnel-id").value = tunnelId;
    $("#node-edit-id").value = nodeId;
    $("#node-share-input").value = "";
    $("#node-name-input").value = name;
    $("#node-weight-input").value = weight;
    $("#node-preview-box").classList.add("hidden");
    $("#modal-node-title").textContent = nodeId ? `Обновить конфиг сервера «${name}»` : `Добавить сервер в туннель (${tunnelId})`;
    $("#modal-node").classList.remove("hidden");
  }

  async function openNodeConfEditor(nodeId) {
    try {
      const res = await api(`/api/nodes/${encodeURIComponent(nodeId)}/conf`);
      state.editingNodeConfId = nodeId;
      $("#modal-output-title").textContent = `Конфиг интерфейса узла (${nodeId})`;
      $("#modal-output-text").value = res.conf;
      $("#modal-output-text").readOnly = false;
      $("#btn-modal-save-conf").classList.remove("hidden");
      $("#modal-output").classList.remove("hidden");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  /* Clients & Restrictions Tab */
  function renderClientsTable(clientsList) {
    const tbody = $("#clients-tbody");
    const q = ($("#client-search").value || "").trim().toLowerCase();
    const filtered = clientsList.filter(
      (c) =>
        !q ||
        (c.name || "").toLowerCase().includes(q) ||
        (c.ip || "").toLowerCase().includes(q) ||
        (c.note || "").toLowerCase().includes(q) ||
        (c.amnezia_name || "").toLowerCase().includes(q)
    );

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center; padding:20px;">Клиенты не найдены</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((c) => {
        const r = c.restrictions || {};
        const rl = r.rate_limit || {};
        const quota = r.quota || {};
        const sched = r.schedule || {};

        let statusHtml = c.online
          ? `<span class="status-pill status-ok">Онлайн</span>`
          : `<span class="status-pill status-neutral">Офлайн</span>`;
        if (c.effective_blocked) {
          const mapR = { paused: "Пауза", quota: "Квота", schedule: "Расписание" };
          const txt = (c.block_reasons || []).map((x) => mapR[x] || x).join(", ");
          statusHtml = `<span class="status-pill status-err">Блок: ${esc(txt)}</span>`;
        }

        const routeMap = {
          inherit: "Общий каскад",
          direct: "Напрямую (S1)",
        };
        const routeTxt = routeMap[r.default_route] || r.default_route;

        const tags = [`<span class="status-pill status-neutral">${esc(routeTxt)}</span>`];
        if (rl.download_mbps > 0 || rl.upload_mbps > 0) {
          tags.push(`<span class="status-pill status-warn">Скорость: ↓${rl.download_mbps || "∞"}/↑${rl.upload_mbps || "∞"} Мбит</span>`);
        }
        if ((r.blocked_groups || []).length) {
          tags.push(`<span class="status-pill status-err">Блок групп: ${r.blocked_groups.length}</span>`);
        }
        if (sched.enabled) {
          tags.push(`<span class="status-pill status-warn">${esc(sched.start)}–${esc(sched.end)}</span>`);
        }

        let quotaHtml = `<div>${fmtBytes(c.total_bytes)}</div>`;
        if (quota.limit_gb > 0 && c.quota_limit_bytes > 0) {
          const pct = Math.min(100, Math.round((c.quota_used_bytes / c.quota_limit_bytes) * 100));
          quotaHtml += `
            <div class="muted">${fmtBytes(c.quota_used_bytes)} / ${quota.limit_gb} ГБ (${pct}%)</div>
            <div class="quota-bar"><div class="quota-bar-fill ${pct >= 100 ? "exceeded" : ""}" style="width:${pct}%"></div></div>
          `;
        }

        return `
        <tr>
          <td>
            ${statusHtml}
            <div class="muted" style="margin-top:3px;">${fmtAge(c.handshake_age_sec)}</div>
          </td>
          <td>
            <strong>${esc(c.name)}</strong>
            ${c.amnezia_name && c.amnezia_name !== c.name ? `<div class="muted">Amnezia: ${esc(c.amnezia_name)}</div>` : ""}
            ${c.note ? `<div class="muted">${esc(c.note)}</div>` : ""}
          </td>
          <td>
            <code>${esc(c.ip || "—")}</code>
            <div class="muted">${esc(c.endpoint || "—")}</div>
          </td>
          <td>
            <div>↓ ${fmtBps(c.download_bps)}</div>
            <div class="muted">↑ ${fmtBps(c.upload_bps)}</div>
          </td>
          <td>${quotaHtml}</td>
          <td><div class="toolbar-row">${tags.join("")}</div></td>
          <td>
            <div class="toolbar-row">
              <button class="btn btn-sm ${r.paused ? "btn-primary" : "btn-danger"} btn-toggle-pause" data-pk="${esc(c.public_key)}">
                ${r.paused ? "Разблокировать" : "Пауза"}
              </button>
              <button class="btn btn-sm btn-secondary btn-edit-client" data-pk="${esc(c.public_key)}">Ограничения</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");

    $$(".btn-toggle-pause").forEach((el) =>
      el.addEventListener("click", async (e) => {
        const pk = e.currentTarget.dataset.pk;
        if (!state.settings || !state.settings.clients[pk]) return;
        const cur = state.settings.clients[pk];
        cur.restrictions.paused = !cur.restrictions.paused;
        try {
          await saveSettings(true);
          toast(cur.restrictions.paused ? `Клиент «${cur.name}» поставлен на паузу` : `Доступ клиенту «${cur.name}» включен`, "ok");
        } catch (err) {
          toast(err.message, "err");
        }
      })
    );

    $$(".btn-edit-client").forEach((el) =>
      el.addEventListener("click", (e) => openClientModal(e.currentTarget.dataset.pk))
    );
  }

  function openClientModal(pubkey) {
    if (!state.settings || !state.settings.clients[pubkey]) return;
    const c = state.settings.clients[pubkey];
    const r = c.restrictions || {};
    const rl = r.rate_limit || {};
    const q = r.quota || {};
    const sch = r.schedule || {};

    $("#cl-pubkey").value = pubkey;
    $("#modal-client-title").textContent = `Клиент: ${c.name} (${c.ip || pubkey.slice(0, 10)})`;
    $("#cl-name").value = c.name || "";
    $("#cl-note").value = c.note || "";
    $("#cl-paused").checked = Boolean(r.paused);

    const rtSel = $("#cl-default-route");
    const tunOpts = (state.settings.tunnels || [])
      .map((t) => `<option value="tunnel:${esc(t.id)}">Весь трафик через туннель: ${esc(t.name)}</option>`)
      .join("");
    rtSel.innerHTML = `
      <option value="inherit">По общим правилам каскада (доменные группы и туннель по умолчанию)</option>
      <option value="direct">Всё напрямую через Server1 (без каскада)</option>
      ${tunOpts}
    `;
    rtSel.value = r.default_route || "inherit";

    // Domain group per-client rules
    const grpBox = $("#cl-groups-rules");
    const groups = state.settings.domain_groups || [];
    if (!groups.length) {
      grpBox.innerHTML = `<div class="muted">Нет созданных доменных групп</div>`;
    } else {
      const blockedSet = new Set(r.blocked_groups || []);
      const grRoutes = r.group_routes || {};
      grpBox.innerHTML = groups
        .map((g) => {
          const curVal = blockedSet.has(g.id) ? "block" : grRoutes[g.id] || "inherit";
          const gTunOpts = (state.settings.tunnels || [])
            .map((t) => `<option value="tunnel:${esc(t.id)}" ${curVal === `tunnel:${t.id}` ? "selected" : ""}>Через туннель: ${esc(t.name)}</option>`)
            .join("");
          return `
          <div class="group-rule-item">
            <span><strong>${esc(g.name)}</strong> <code>${esc(g.id)}</code></span>
            <select class="cl-grp-sel" data-gid="${esc(g.id)}">
              <option value="inherit" ${curVal === "inherit" ? "selected" : ""}>По умолчанию</option>
              <option value="block" ${curVal === "block" ? "selected" : ""}>Заблокировать клиенту</option>
              <option value="direct" ${curVal === "direct" ? "selected" : ""}>Напрямую через S1</option>
              ${gTunOpts}
            </select>
          </div>`;
        })
        .join("");
    }

    $("#cl-dl-mbps").value = rl.download_mbps || 0;
    $("#cl-ul-mbps").value = rl.upload_mbps || 0;
    $("#cl-quota-gb").value = q.limit_gb || 0;
    $("#cl-quota-period").value = q.period || "monthly";

    $("#cl-sched-enabled").checked = Boolean(sch.enabled);
    const daysSet = new Set(sch.days || ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]);
    $$("#cl-sched-days input[type='checkbox']").forEach((cb) => {
      cb.checked = daysSet.has(cb.value);
    });
    $("#cl-sched-start").value = sch.start || "08:00";
    $("#cl-sched-end").value = sch.end || "22:00";

    $("#modal-client").classList.remove("hidden");
  }

  /* Domain Groups Tab */
  function formatGroupAction(action, tunnels) {
    if (action === "direct") return "Напрямую (S1)";
    if (action === "block") return "Блокировка";
    if (action === "none") return "Только правила клиентов";
    if (action && action.startsWith("tunnel:")) {
      const tid = action.slice(7);
      const t = (tunnels || []).find((x) => x.id === tid);
      return `Туннель: ${t ? t.name : tid}`;
    }
    return action || "—";
  }

  function renderGroupsEditor() {
    const tbody = $("#groups-tbody");
    if (!tbody || !state.settings) return;
    const groups = state.settings.domain_groups || [];
    const tunnels = state.settings.tunnels || [];

    if (!groups.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">Доменных групп пока нет. Нажмите «+ Новая доменная группа».</td></tr>`;
      return;
    }

    tbody.innerHTML = groups
      .map((g, idx) => {
        const statusHtml = g.enabled
          ? `<span class="status-pill status-ok">Активна</span>`
          : `<span class="status-pill status-neutral">Выключена</span>`;
        const doms = g.domains || [];
        const cidrs = g.cidrs || [];
        const preview = doms.slice(0, 3).map((d) => `<code>${esc(d)}</code>`).join(" ");
        const extraParts = [];
        if (doms.length > 3) extraParts.push(`+${doms.length - 3} дом.`);
        if (cidrs.length) extraParts.push(`${cidrs.length} CIDR`);
        if (g.zone_file) extraParts.push(`файл`);
        if (g.zone_url) extraParts.push(`URL`);
        const summaryHtml =
          preview || extraParts.length
            ? `${preview}${extraParts.length ? ` <span class="muted">(${esc(extraParts.join(", "))})</span>` : ""}`
            : `<span class="muted">—</span>`;

        return `
        <tr>
          <td>${statusHtml}</td>
          <td>
            <strong>${esc(g.name)}</strong>
            <div class="muted" style="font-size:12px;"><code>dg_${esc(g.id)}</code> · приоритет ${esc(g.priority)}</div>
          </td>
          <td>${esc(formatGroupAction(g.action, tunnels))}</td>
          <td>${summaryHtml}</td>
          <td>
            <div class="toolbar-row">
              <button type="button" class="btn btn-secondary btn-sm btn-edit-grp" data-idx="${idx}">Настроить</button>
              <button type="button" class="btn btn-danger btn-sm btn-del-grp" data-idx="${idx}">Удалить</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");

    $$(".btn-edit-grp").forEach((el) =>
      el.addEventListener("click", (e) => openGroupModal(+e.currentTarget.dataset.idx))
    );
    $$(".btn-del-grp").forEach((el) =>
      el.addEventListener("click", async (e) => {
        const idx = +e.currentTarget.dataset.idx;
        const grp = state.settings.domain_groups[idx];
        if (!grp || !confirm(`Удалить группу «${grp.name}»?`)) return;
        state.settings.domain_groups.splice(idx, 1);
        try {
          await saveSettings(true);
          toast(`Группа «${grp.name}» удалена`, "ok");
        } catch (err) {
          toast(err.message, "err");
          await loadSettings();
        }
      })
    );
  }

  function openGroupModal(idx) {
    const tunnels = (state.settings && state.settings.tunnels) || [];
    const groups = (state.settings && state.settings.domain_groups) || [];
    const isEdit = idx !== null && idx !== undefined && groups[idx];
    const g = isEdit ? groups[idx] : null;

    const tunOpts = tunnels
      .map((t) => `<option value="tunnel:${esc(t.id)}">В туннель: ${esc(t.name)}</option>`)
      .join("");
    $("#grp-action").innerHTML = `
      <option value="direct">Напрямую через S1 (мимо каскада)</option>
      ${tunOpts}
      <option value="block">Заблокировать всем клиентам</option>
      <option value="none">Только для персональных правил клиентов</option>
    `;

    $("#grp-edit-idx").value = isEdit ? String(idx) : "";
    $("#modal-group-title").textContent = isEdit ? `Настройка группы: ${g.name}` : "Новая доменная группа";
    $("#grp-name").value = g ? g.name : "";
    $("#grp-priority").value = g ? g.priority : (groups.length + 1) * 10;
    $("#grp-enabled").checked = g ? Boolean(g.enabled) : true;
    const defAction = tunnels[0] ? `tunnel:${tunnels[0].id}` : "direct";
    $("#grp-action").value = g ? g.action || "none" : defAction;
    $("#grp-domains").value = g ? (g.domains || []).join("\n") : "";
    $("#grp-cidrs").value = g ? (g.cidrs || []).join("\n") : "";
    $("#grp-zone-file").value = g ? g.zone_file || "" : "";
    $("#grp-zone-url").value = g ? g.zone_url || "" : "";
    $("#grp-advanced").open = Boolean(g && (g.zone_file || g.zone_url));

    $("#modal-group").classList.remove("hidden");
    $("#grp-name").focus();
  }

  /* Settings & System Tab */
  function renderSystemForm() {
    if (!state.settings) return;
    const s = state.settings.system || {};
    $("#sys-container").value = s.container_name || "auto";
    $("#sys-awg0").value = s.awg0_if || "awg0";
    $("#sys-subnet").value = s.client_subnet || "10.8.1.0/24";
    $("#sys-ui-port").value = s.ui_port || 8080;
    $("#sys-tz").value = s.timezone || "Europe/Moscow";
    $("#sys-hs-age").value = s.handshake_max_age_sec || 180;
    $("#sys-dns").value = (s.dns_upstreams || ["1.1.1.1", "8.8.8.8"]).join(", ");
    $("#sys-retention").value = s.metrics_retention_days || 30;
    $("#sys-watcher").checked = Boolean(s.auto_reapply_watcher);
    $("#sys-dns-intercept").checked = Boolean(s.dns_intercept);
    $("#pw-username").value = (state.settings.auth && state.settings.auth.username) || state.username || "admin";
  }

  function collectSystemForm() {
    const s = state.settings.system;
    s.container_name = $("#sys-container").value.trim() || "auto";
    s.awg0_if = $("#sys-awg0").value.trim() || "awg0";
    s.client_subnet = $("#sys-subnet").value.trim() || "10.8.1.0/24";
    s.ui_port = Number($("#sys-ui-port").value || 8080);
    s.timezone = $("#sys-tz").value.trim() || "Europe/Moscow";
    s.handshake_max_age_sec = Number($("#sys-hs-age").value || 180);
    s.dns_upstreams = $("#sys-dns")
      .value.split(/[\s,;]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    s.metrics_retention_days = Number($("#sys-retention").value || 30);
    s.auto_reapply_watcher = $("#sys-watcher").checked;
    s.dns_intercept = $("#sys-dns-intercept").checked;
  }

  function renderRawJson() {
    if (!state.settings) return;
    $("#raw-json-textarea").value = JSON.stringify(state.settings, null, 2);
  }

  async function saveSettings(applyNow = true) {
    const res = await api("/api/settings", {
      method: "PUT",
      body: { settings: state.settings, apply: applyNow },
    });
    state.settings = res.settings;
    renderTunnelsEditor();
    renderGroupsEditor();
    renderSystemForm();
    renderRawJson();
    populateChartClientFilter();
    await loadDashboard(true);
    if (state.activeTab === "diagnostics") {
      await loadDiagnostics(true);
    }
    if (res.apply_result && res.apply_result.ok === false) {
      toast(`Сохранено, но применение вернуло ошибку: ${res.apply_result.error}`, "err");
    }
    return res;
  }

  /* Diagnostics Tab (ipset, iptables, ip rule, ip route) */
  function getDiagCliHint(section, containerName) {
    const c = containerName || "amnezia-awg2";
    const map = {
      ipset: `docker exec ${c} ipset list -t`,
      iptables_mangle: `docker exec ${c} iptables -t mangle -L -n -v --line-numbers`,
      iptables_nat: `docker exec ${c} iptables -t nat -L -n -v --line-numbers`,
      iptables_filter: `docker exec ${c} iptables -t filter -L -n -v --line-numbers`,
      iptables_save: `docker exec ${c} iptables-save -c`,
      ip_rule: `docker exec ${c} ip rule show`,
      ip_route: `docker exec ${c} ip route show table main`,
      awg_tc: `docker exec ${c} awg show`,
    };
    return map[section] || `docker exec ${c} sh`;
  }

  async function loadDiagnostics(silent = false) {
    if (state.diagLoading) return;
    state.diagLoading = true;
    const btn = $("#btn-diag-refresh");
    if (btn && !silent) {
      btn.disabled = true;
      btn.textContent = "Загрузка...";
    }
    try {
      const res = await api("/api/diagnostics");
      state.diagnostics = res;
      const badge = $("#diag-meta-badge");
      const warnBox = $("#diag-warning-box");
      if (res.container && res.container.name) {
        badge.className = "status-pill status-ok";
        badge.textContent = `${res.container.name} · ${res.collected_at || ""}`;
        warnBox.classList.add("hidden");
      } else {
        badge.className = "status-pill status-warn";
        badge.textContent = "Контейнер не найден";
        warnBox.textContent = res.warning || "Контейнер AmneziaWG не найден или не запущен.";
        warnBox.classList.remove("hidden");
      }
      renderDiagnosticsView();
    } catch (err) {
      if (!silent) toast(err.message, "err");
    } finally {
      state.diagLoading = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Обновить данные";
      }
    }
  }

  function renderDiagnosticsIpsetTable(ipsets) {
    const tbody = $("#diag-ipsets-tbody");
    const sel = $("#diag-ipset-select");
    if (!tbody || !sel) return;

    const prevSel = sel.value;
    if (!ipsets.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">В контейнере пока нет созданных наборов ipset</td></tr>`;
      sel.innerHTML = `<option value="">Наборы ipset отсутствуют</option>`;
      return;
    }

    tbody.innerHTML = ipsets
      .map(
        (s) => `
        <tr>
          <td><code>${esc(s.name)}</code></td>
          <td>${esc(s.type || "—")}</td>
          <td><strong>${Number(s.entries || 0).toLocaleString("ru-RU")}</strong></td>
          <td class="muted">${fmtBytes(s.size_bytes || 0)}</td>
          <td class="muted">${esc(s.references ?? 0)}</td>
          <td>
            <button type="button" class="btn btn-secondary btn-sm btn-inspect-ipset" data-set="${esc(s.name)}">
              Показать записи
            </button>
          </td>
        </tr>`
      )
      .join("");

    sel.innerHTML = ipsets
      .map(
        (s) =>
          `<option value="${esc(s.name)}">${esc(s.name)} (${Number(s.entries || 0).toLocaleString("ru-RU")} зап.)</option>`
      )
      .join("");
    if (prevSel && ipsets.some((s) => s.name === prevSel)) {
      sel.value = prevSel;
    }

    $$(".btn-inspect-ipset").forEach((btn) =>
      btn.addEventListener("click", (e) => {
        const setName = e.currentTarget.dataset.set;
        sel.value = setName;
        loadIpsetEntries(setName);
      })
    );
  }

  function renderDiagnosticsView() {
    const diag = state.diagnostics;
    const cname = (diag && diag.container && diag.container.name) || "amnezia-awg2";
    $("#diag-cmd-text").textContent = getDiagCliHint(state.diagSection, cname);

    const ipsetInspector = $("#diag-ipset-inspector");
    if (state.diagSection === "ipset") {
      ipsetInspector.classList.remove("hidden");
      renderDiagnosticsIpsetTable((diag && diag.ipsets) || []);
    } else {
      ipsetInspector.classList.add("hidden");
    }

    const sections = (diag && diag.sections) || {};
    const rawText = String(sections[state.diagSection] || "").trim();
    const q = ($("#diag-line-filter").value || "").trim().toLowerCase();
    const countEl = $("#diag-lines-count");
    const pre = $("#diag-output-pre");

    if (!diag) {
      pre.textContent = "Загрузка данных контейнера...";
      countEl.textContent = "";
      return;
    }

    if (!rawText) {
      pre.textContent = diag.container
        ? "(Пустой вывод для выбранного раздела)"
        : "(Нет данных: контейнер AmneziaWG не запущен)";
      countEl.textContent = "Строк: 0";
      return;
    }

    const lines = rawText.split("\n");
    if (!q) {
      pre.textContent = rawText;
      countEl.textContent = `Строк: ${lines.length}`;
    } else {
      const matched = lines.filter((line) => line.toLowerCase().includes(q));
      pre.textContent = matched.length ? matched.join("\n") : `(Нет строк, содержащих «${$("#diag-line-filter").value.trim()}»)`;
      countEl.textContent = `Строк: ${matched.length} из ${lines.length}`;
    }
  }

  async function loadIpsetEntries(setNameOverride = "") {
    const sel = $("#diag-ipset-select");
    const setName = (setNameOverride || (sel && sel.value) || "").trim();
    if (!setName) {
      toast("Выберите набор ipset для просмотра", "info");
      return;
    }
    const q = ($("#diag-ipset-query").value || "").trim();
    const metaEl = $("#diag-ipset-entries-meta");
    const preEl = $("#diag-ipset-entries-pre");
    metaEl.textContent = "Загрузка...";
    try {
      const params = new URLSearchParams({ name: setName, limit: "500" });
      if (q) params.set("q", q);
      const res = await api(`/api/diagnostics/ipset?${params.toString()}`);
      const truncNote = res.truncated ? ` (показаны первые ${res.limit})` : "";
      metaEl.textContent = `Набор ${res.name}: ${res.shown_entries} из ${res.matched_entries} совпадений (всего: ${res.total_entries})${truncNote}`;
      preEl.textContent = (res.entries || []).length ? res.entries.join("\n") : "(Записи не найдены)";
      preEl.classList.remove("hidden");
    } catch (err) {
      metaEl.textContent = "";
      toast(err.message, "err");
    }
  }

  async function runIpProbe(ipOverride = "") {
    const ipIn = $("#diag-probe-ip");
    if (ipOverride) ipIn.value = ipOverride;
    const ip = (ipIn.value || "").trim();
    if (!ip) return;
    const mark = ($("#diag-probe-mark").value || "").trim();
    const box = $("#diag-probe-result");
    const btn = $("#btn-diag-probe");
    btn.disabled = true;
    try {
      const params = new URLSearchParams({ ip });
      if (mark) params.set("mark", mark);
      const res = await api(`/api/diagnostics/probe?${params.toString()}`);
      const sets = res.matched_ipsets || [];
      const setsHtml = sets.length
        ? sets.map((s) => `<span class="status-pill status-ok">${esc(s)}</span>`).join(" ")
        : `<span class="status-pill status-neutral">Не входит ни в один ipset</span>`;

      const markedHtml = (res.marked_routes || []).length
        ? res.marked_routes
            .map(
              (mr) => `
              <div style="margin-top: 8px;">
                <span class="muted">С меткой <code>fwmark ${esc(mr.mark)}</code>:</span>
                <div class="diag-route-line">${esc(mr.route || "—")}</div>
              </div>`
            )
            .join("")
        : `<div class="muted" style="margin-top:8px;">Активные правила fwmark в ip rule не обнаружены.</div>`;

      box.innerHTML = `
        <div class="toolbar-row" style="margin-bottom: 8px;">
          <strong>IP: <code>${esc(res.ip)}</code></strong>
          <span class="muted">Совпадения в ipset:</span>
          ${setsHtml}
        </div>
        <div>
          <span class="muted">Прямой маршрут без метки (<code>ip -4 route get ${esc(res.ip)}</code>):</span>
          <div class="diag-route-line">${esc(res.direct_route || "—")}</div>
        </div>
        ${markedHtml}
      `;
      box.classList.remove("hidden");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      btn.disabled = false;
    }
  }

  /* Event Listeners Setup */
  function bindEvents() {
    // Tabs navigation
    $$("#main-tabs .tab-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.activeTab = btn.dataset.tab;
        $$("#main-tabs .tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
        $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${state.activeTab}`));
        if (state.activeTab === "diagnostics") {
          loadDiagnostics(Boolean(state.diagnostics));
        }
        if (state.activeTab === "settings") {
          renderRawJson();
          loadLogs(true);
        }
      })
    );

    // Diagnostics tab controls
    $("#btn-diag-refresh").addEventListener("click", () => loadDiagnostics(false));
    $$("#diag-section-tabs .seg-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.diagSection = btn.dataset.diagSec;
        $$("#diag-section-tabs .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderDiagnosticsView();
      })
    );
    $("#diag-line-filter").addEventListener("input", () => renderDiagnosticsView());
    $("#btn-diag-copy").addEventListener("click", async () => {
      const text = $("#diag-output-pre").textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        toast("Вывод скопирован в буфер обмена", "ok");
      } catch {
        // Fallback for plain-HTTP origins where Clipboard API is unavailable
        const ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        toast(ok ? "Вывод скопирован в буфер обмена" : "Не удалось скопировать", ok ? "ok" : "err");
      }
    });
    $("#btn-diag-load-ipset").addEventListener("click", () => loadIpsetEntries());
    $("#diag-ipset-query").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        loadIpsetEntries();
      }
    });
    $("#form-diag-probe").addEventListener("submit", (e) => {
      e.preventDefault();
      runIpProbe();
    });
    $$(".btn-probe-preset").forEach((btn) => btn.addEventListener("click", () => runIpProbe(btn.dataset.ip)));

    // Close modals
    $$("[data-close]").forEach((btn) =>
      btn.addEventListener("click", () => {
        $(`#${btn.dataset.close}`).classList.add("hidden");
      })
    );

    // Login form
    $("#login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errBox = $("#login-error");
      errBox.classList.add("hidden");
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            username: $("#login-username").value.trim(),
            password: $("#login-password").value,
          },
        });
        state.csrf = res.csrf_token;
        state.username = res.username;
        $("#login-password").value = "";
        await showApp();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    $("#btn-logout").addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST" });
      } catch {
        // ignore
      }
      showLogin();
    });

    // Topbar actions
    $("#btn-apply-top").addEventListener("click", async () => {
      const btn = $("#btn-apply-top");
      btn.disabled = true;
      btn.textContent = "Применение...";
      try {
        const res = await api("/api/actions/apply", { method: "POST", body: { refresh_zones: false } });
        toast(`Каскад применен за ${res.elapsed_sec}с`, "ok");
        await loadDashboard(true);
        if (state.activeTab === "diagnostics") await loadDiagnostics(true);
      } catch (err) {
        toast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Применить каскад";
      }
    });

    $("#btn-verify-top").addEventListener("click", async () => {
      try {
        toast("Запуск диагностики...", "info");
        const res = await api("/api/actions/verify", { method: "POST" });
        state.editingNodeConfId = null;
        $("#modal-output-title").textContent = "Результат проверки (verify.sh)";
        $("#modal-output-text").value = res.output || "Нет вывода";
        $("#modal-output-text").readOnly = true;
        $("#btn-modal-save-conf").classList.add("hidden");
        $("#modal-output").classList.remove("hidden");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-refresh-zones").addEventListener("click", async () => {
      try {
        toast("Обновление списков подсетей RU и доменных групп...", "info");
        await api("/api/actions/refresh-zones", { method: "POST" });
        toast("Списки подсетей обновлены", "ok");
        await loadDashboard(true);
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Chart filters
    $$("#chart-range-btns .seg-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.chartRange = btn.dataset.range;
        $$("#chart-range-btns .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
        loadHistoryChart();
      })
    );
    $("#chart-client-filter").addEventListener("change", (e) => {
      state.chartPubkey = e.target.value;
      loadHistoryChart();
    });

    // Tunnels tab actions
    $("#btn-add-tunnel").addEventListener("click", () => {
      const name = prompt("Название нового логического туннеля (например: Европа Баланс или Игровой):");
      if (!name) return;
      state.settings.tunnels.push({
        id: name.toLowerCase().replace(/[^a-z0-9]+/g, "_").slice(0, 18) || `tun_${Date.now() % 1000}`,
        name: name.trim(),
        enabled: true,
        mode: "weighted",
        is_default: state.settings.tunnels.length === 0,
        nodes: [],
      });
      renderTunnelsEditor();
    });

    $("#btn-save-tunnels").addEventListener("click", async () => {
      try {
        await saveSettings(true);
        toast("Туннели и параметры балансировки сохранены и применены", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Node share file upload & preview & import
    $("#node-file-input").addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const txt = await file.text();
      $("#node-share-input").value = txt.trim();
      if (!$("#node-name-input").value) {
        $("#node-name-input").value = file.name.replace(/\.(vpn|conf|json|txt)$/i, "");
      }
      e.target.value = "";
    });

    $("#btn-preview-share").addEventListener("click", async () => {
      const box = $("#node-preview-box");
      try {
        const res = await api("/api/share/preview", {
          method: "POST",
          body: { share: $("#node-share-input").value },
        });
        const m = res.meta;
        box.innerHTML = `Распознан сервер: <strong>${esc(m.endpoint_ip)}:${esc(m.endpoint_port)}</strong> · Адрес туннеля: <code>${esc(m.address || "—")}</code>`;
        box.classList.remove("hidden");
        if (!$("#node-name-input").value) {
          $("#node-name-input").value = m.suggested_name;
        }
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#form-import-node").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/tunnels/import-node", {
          method: "POST",
          body: {
            tunnel_id: $("#node-tunnel-id").value,
            node_id: $("#node-edit-id").value || null,
            share: $("#node-share-input").value,
            name: $("#node-name-input").value.trim(),
            weight: Number($("#node-weight-input").value || 100),
            apply: true,
          },
        });
        state.settings = res.settings;
        $("#modal-node").classList.add("hidden");
        renderTunnelsEditor();
        renderRawJson();
        await loadDashboard(true);
        toast(`Сервер «${res.node.name}» добавлен и активирован`, "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-modal-save-conf").addEventListener("click", async () => {
      if (!state.editingNodeConfId) return;
      try {
        const res = await api(`/api/nodes/${encodeURIComponent(state.editingNodeConfId)}/conf`, {
          method: "PUT",
          body: { conf: $("#modal-output-text").value },
        });
        state.settings = res.settings;
        $("#modal-output").classList.add("hidden");
        renderTunnelsEditor();
        toast("Файл .conf узла обновлен", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Clients tab actions
    $("#client-search").addEventListener("input", () => {
      if (state.dashboard) renderClientsTable(state.dashboard.clients || []);
    });

    $("#btn-sync-clients").addEventListener("click", async () => {
      try {
        const res = await api("/api/clients/sync", { method: "POST" });
        state.settings = res.settings;
        populateChartClientFilter();
        renderRawJson();
        await loadDashboard(true);
        toast(`Синхронизировано с Amnezia (новых клиентов: ${res.new_clients})`, "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-reset-client-quota").addEventListener("click", async () => {
      const pk = $("#cl-pubkey").value;
      if (!pk) return;
      try {
        const res = await api("/api/clients/reset-quota", { method: "POST", body: { public_key: pk } });
        state.settings = res.settings;
        await loadDashboard(true);
        toast("Счетчик использованной квоты сброшен", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#form-client-edit").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pk = $("#cl-pubkey").value;
      if (!state.settings || !state.settings.clients[pk]) return;
      const c = state.settings.clients[pk];
      c.name = $("#cl-name").value.trim();
      c.note = $("#cl-note").value.trim();
      c.restrictions.paused = $("#cl-paused").checked;
      c.restrictions.default_route = $("#cl-default-route").value;

      const blocked = [];
      const groupRoutes = {};
      $$(".cl-grp-sel").forEach((sel) => {
        const gid = sel.dataset.gid;
        if (sel.value === "block") blocked.push(gid);
        else if (sel.value !== "inherit") groupRoutes[gid] = sel.value;
      });
      c.restrictions.blocked_groups = blocked;
      c.restrictions.group_routes = groupRoutes;

      c.restrictions.rate_limit = {
        download_mbps: Number($("#cl-dl-mbps").value || 0),
        upload_mbps: Number($("#cl-ul-mbps").value || 0),
      };
      c.restrictions.quota.limit_gb = Number($("#cl-quota-gb").value || 0);
      c.restrictions.quota.period = $("#cl-quota-period").value;

      c.restrictions.schedule = {
        enabled: $("#cl-sched-enabled").checked,
        days: $$("#cl-sched-days input:checked").map((cb) => cb.value),
        start: $("#cl-sched-start").value || "00:00",
        end: $("#cl-sched-end").value || "23:59",
      };

      try {
        await saveSettings(true);
        $("#modal-client").classList.add("hidden");
        toast(`Настройки клиента «${c.name}» сохранены`, "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Domain groups actions
    $("#btn-add-group").addEventListener("click", () => openGroupModal(null));

    $("#form-group-edit").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("#grp-name").value.trim();
      if (!name) return;
      const idxRaw = $("#grp-edit-idx").value;
      const domains = $("#grp-domains")
        .value.split(/[\s,;]+/)
        .map((x) => x.trim())
        .filter(Boolean);
      const cidrs = $("#grp-cidrs")
        .value.split(/[\s,;]+/)
        .map((x) => x.trim())
        .filter(Boolean);
      const payload = {
        name,
        enabled: $("#grp-enabled").checked,
        priority: Number($("#grp-priority").value || 10),
        action: $("#grp-action").value,
        domains,
        cidrs,
        zone_file: $("#grp-zone-file").value.trim(),
        zone_url: $("#grp-zone-url").value.trim(),
      };

      if (idxRaw === "") {
        const gid =
          name
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "_")
            .replace(/^_+|_+$/g, "")
            .slice(0, 18) || `grp_${Date.now() % 1000}`;
        state.settings.domain_groups.push({ id: gid, ...payload });
      } else {
        const idx = Number(idxRaw);
        const existing = state.settings.domain_groups[idx];
        if (!existing) return;
        Object.assign(existing, payload);
      }

      try {
        await saveSettings(true);
        $("#modal-group").classList.add("hidden");
        toast(`Доменная группа «${name}» сохранена и применена`, "ok");
      } catch (err) {
        toast(err.message, "err");
        await loadSettings();
      }
    });

    // System & Raw JSON actions
    $("#btn-save-system").addEventListener("click", async () => {
      try {
        collectSystemForm();
        await saveSettings(true);
        toast("Системные параметры сохранены", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/password", {
          method: "POST",
          body: {
            username: $("#pw-username").value.trim(),
            current_password: $("#pw-current").value,
            new_password: $("#pw-new").value,
          },
        });
        state.csrf = res.csrf_token;
        state.username = res.username;
        $("#pw-current").value = "";
        $("#pw-new").value = "";
        toast("Логин и пароль успешно изменены", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-download-json").addEventListener("click", () => {
      const blob = new Blob([$("#raw-json-textarea").value], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `mynet-settings-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    });

    $("#json-upload-input").addEventListener("change", async (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      $("#raw-json-textarea").value = await f.text();
      e.target.value = "";
      toast("Файл загружен в редактор — нажмите «Сохранить JSON и применить»", "info");
    });

    $("#btn-save-raw-json").addEventListener("click", async () => {
      try {
        const parsed = JSON.parse($("#raw-json-textarea").value);
        state.settings = parsed;
        await saveSettings(true);
        toast("Файл settings.json сохранен и применен", "ok");
      } catch (err) {
        toast(`Ошибка JSON: ${err.message}`, "err");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    bindEvents();
    checkAuth();
  });
})();
