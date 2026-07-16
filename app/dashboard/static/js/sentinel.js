/**
 * SentinelShield3 — Dashboard JavaScript
 * Handles: authentication, API calls, WebSocket, live feed, alerts table
 */

'use strict';

/* ─────────────────────────────────── Constants ─────────────────────────────────── */
const API_BASE = '/api/v1';
const WS_BASE  = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;

/* ─────────────────────────────────── State ─────────────────────────────────── */
const state = {
  token: localStorage.getItem('ss_token') || null,
  refreshToken: localStorage.getItem('ss_refresh') || null,
  ws: { alerts: null, system: null },
  currentPage: 1,
  currentEventsPage: 1,
  totalAlerts: 0,
  pageSize: 20,
  severity: '',
};

/* ─────────────────────────────────── API Client ─────────────────────────────────── */
async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (state.token) headers['Authorization'] = `Bearer ${state.token}`;

  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (resp.status === 401 && state.refreshToken) {
    const refreshed = await refreshAccessToken();
    if (refreshed) return api(path, options); // retry once
    logout();
    return null;
  }

  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    let msg = err.detail || `HTTP ${resp.status}`;
    if (Array.isArray(msg)) msg = JSON.stringify(msg);
    throw new Error(msg);
  }

  if (resp.status === 204) return null;
  return resp.json();
}

async function refreshAccessToken() {
  try {
    const resp = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: state.refreshToken }),
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    state.token = data.access_token;
    localStorage.setItem('ss_token', state.token);
    return true;
  } catch { return false; }
}

/* ─────────────────────────────────── Auth ─────────────────────────────────── */
/* ─────────────────────────────────── Auth ─────────────────────────────────── */

function logout() {
  state.token = null;
  state.refreshToken = null;
  localStorage.removeItem('ss_token');
  localStorage.removeItem('ss_refresh');
  Object.values(state.ws).forEach(ws => ws?.close());
  window.location.href = '/login';
}

/* ─────────────────────────────────── Init ─────────────────────────────────── */
async function onAuthenticated(username) {
  document.querySelector('.user-name').textContent = username || 'User';
  await Promise.all([
    loadAlerts(),
    loadEvents(),
    loadAlertStats(),
    loadEventStats(),
    loadHealth(),
    renderThreatGraph(),
    loadIncidents(),
  ]);
  initThreatMap();
  connectWebSockets();
  startClock();
}

if (state.token) {
  onAuthenticated(localStorage.getItem('ss_user') || 'Admin');
} else {
  window.location.href = '/login';
}

/* ─────────────────────────────────── Clock ─────────────────────────────────── */
function startClock() {
  const el = document.getElementById('current-time');
  const update = () => {
    const now = new Date();
    el.textContent = now.toUTCString().replace('GMT', 'UTC');
  };
  update();
  setInterval(update, 1000);
}

/* ─────────────────────────────────── WebSockets ─────────────────────────────────── */
function connectWebSockets() {
  connectWS('alerts', handleAlertWS);
  connectWS('system', handleSystemWS);
}

function connectWS(room, handler) {
  if (!state.token) return;

  const url = `${WS_BASE}/${room}?token=${encodeURIComponent(state.token)}`;
  const ws = new WebSocket(url);
  state.ws[room] = ws;

  ws.addEventListener('open', () => {
    updateWSStatus('connected');
    // Keep-alive ping
    const ping = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) ws.send('ping');
      else clearInterval(ping);
    }, 25000);
  });

  ws.addEventListener('message', (e) => {
    try { handler(JSON.parse(e.data)); } catch { /* ignore malformed */ }
  });

  ws.addEventListener('close', () => {
    updateWSStatus('disconnected');
    // Reconnect after 3s
    setTimeout(() => connectWS(room, handler), 3000);
  });

  ws.addEventListener('error', () => updateWSStatus('error'));
}

function handleAlertWS(data) {
  if (data.type === 'connected') return;
  addToFeed(data);
  // Also bump the KPI counter
  loadAlertStats();
  plotAlertOnMap(data);
  showToast(data.rule_name || 'Alert', data.description || '', data.severity || 'medium');
}

function handleSystemWS(data) {
  if (data.type === 'connected' || !data.cpu_percent) return;
  updateSystemMetrics(data);
}

function updateWSStatus(status) {
  const dot = document.getElementById('status-dot');
  const text = document.getElementById('status-text');
  const map = {
    connected: { cls: 'connected', label: 'Live' },
    disconnected: { cls: '', label: 'Reconnecting...' },
    error: { cls: 'error', label: 'Connection Error' },
  };
  const s = map[status] || map.disconnected;
  dot.className = `status-dot ${s.cls}`;
  text.textContent = s.label;
}

/* ─────────────────────────────────── Alert Stats ─────────────────────────────────── */
async function loadAlertStats() {
  try {
    const data = await api('/alerts/stats/summary');
    if (!data) return;
    const bySev = data.by_severity || {};
    setKPI('kpi-critical', bySev.critical || 0);
    setKPI('kpi-high',     bySev.high || 0);
    setKPI('kpi-medium',   bySev.medium || 0);
    setKPI('kpi-total',    data.total || 0);
    updateNavBadge(data.total || 0);
    updateThreatLevel(bySev);
    renderAlertsChart(bySev);
  } catch { /* silently ignore */ }
}

async function loadEventStats() {
  try {
    const data = await api('/events/stats/summary');
    if (!data) return;
    renderEventsChart(data.by_category || {});
  } catch { /* silently ignore */ }
}

let alertsChartInstance = null;
function renderAlertsChart(bySev) {
  const ctx = document.getElementById('alertsChart');
  if (!ctx) return;
  if (alertsChartInstance) alertsChartInstance.destroy();
  
  alertsChartInstance = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        data: [bySev.critical || 0, bySev.high || 0, bySev.medium || 0, bySev.low || 0],
        backgroundColor: ['#ff2d55', '#ff6b2b', '#ffc107', '#00e676'],
        borderWidth: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'bottom', labels: { color: 'var(--text-secondary)' } }
      }
    }
  });
}

let eventsChartInstance = null;
function renderEventsChart(byCategory) {
  const ctx = document.getElementById('eventsChart');
  if (!ctx) return;
  if (eventsChartInstance) eventsChartInstance.destroy();

  const labels = Object.keys(byCategory);
  const data = Object.values(byCategory);
  
  eventsChartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: labels,
      datasets: [{
        label: 'Events',
        data: data,
        backgroundColor: '#00d4ff',
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { ticks: { color: 'var(--text-muted)' }, grid: { color: 'var(--border)' } },
        x: { ticks: { color: 'var(--text-muted)' }, grid: { display: false } }
      },
      plugins: {
        legend: { display: false }
      }
    }
  });
}

// ==========================================
// THREAT GRAPH (D3.js)
// ==========================================
async function renderThreatGraph() {
  const container = document.getElementById('threat-graph');
  if (!container) return;
  
  // Clear previous graph
  container.innerHTML = '';
  
  try {
    // Fetch real data: Incidents -> Alerts
    const [incidentsRes, alertsRes] = await Promise.all([
      apiCall('/incidents'),
      apiCall('/alerts')
    ]);
    
    const incidents = incidentsRes.items || [];
    const alerts = alertsRes.items || [];
    
    const nodes = [];
    const links = [];
    const nodeMap = new Map();
    
    // Add Incidents as central nodes
    incidents.forEach(inc => {
      const id = `INC-${inc.id}`;
      nodes.push({ id, group: 1, label: inc.title, type: 'Incident' });
      nodeMap.set(id, true);
    });
    
    // Add Alerts & IPs
    alerts.forEach(alert => {
      const alertId = `ALT-${alert.id}`;
      const ipId = alert.source_ip || 'Unknown IP';
      
      if (!nodeMap.has(alertId)) {
        nodes.push({ id: alertId, group: 2, label: alert.rule_name, type: 'Alert', severity: alert.severity });
        nodeMap.set(alertId, true);
      }
      if (!nodeMap.has(ipId)) {
        nodes.push({ id: ipId, group: 3, label: ipId, type: 'IP' });
        nodeMap.set(ipId, true);
      }
      
      // Link Alert -> IP
      links.push({ source: alertId, target: ipId, value: 1 });
      
      // If alert is tied to an incident, link it
      if (alert.incident_id) {
        const incId = `INC-${alert.incident_id}`;
        if (nodeMap.has(incId)) {
          links.push({ source: incId, target: alertId, value: 2 });
        }
      }
    });

    // If no data, show message
    if (nodes.length === 0) {
      container.innerHTML = '<div style="display:flex; justify-content:center; align-items:center; height:100%; color:var(--text-muted);">No threat data to display.</div>';
      return;
    }

    // D3 Setup
    const width = container.clientWidth;
    const height = container.clientHeight;
    
    const svg = d3.select('#threat-graph').append('svg')
      .attr('width', width)
      .attr('height', height)
      .call(d3.zoom().on("zoom", (event) => {
        svg.attr("transform", event.transform);
      }))
      .append('g');

    const simulation = d3.forceSimulation(nodes)
      .force("link", d3.forceLink(links).id(d => d.id).distance(100))
      .force("charge", d3.forceManyBody().strength(-300))
      .force("center", d3.forceCenter(width / 2, height / 2));

    const link = svg.append("g")
      .attr("stroke", "var(--border)")
      .attr("stroke-opacity", 0.6)
      .selectAll("line")
      .data(links)
      .join("line")
      .attr("stroke-width", d => Math.sqrt(d.value));

    // Colors based on node type & severity
    const color = (d) => {
      if (d.group === 1) return '#9c27b0'; // Incident
      if (d.group === 2) {
        if (d.severity === 'critical') return '#ff2d55';
        if (d.severity === 'high') return '#ff6b2b';
        return '#ffc107'; // Alert
      }
      return '#00e676'; // IP
    };

    const node = svg.append("g")
      .attr("stroke", "var(--bg-surface)")
      .attr("stroke-width", 1.5)
      .selectAll("circle")
      .data(nodes)
      .join("circle")
      .attr("r", d => d.group === 1 ? 12 : d.group === 2 ? 8 : 6)
      .attr("fill", color)
      .call(drag(simulation));

    node.append("title")
      .text(d => `${d.type}: ${d.label}`);

    const labels = svg.append("g")
      .selectAll("text")
      .data(nodes)
      .join("text")
      .text(d => d.label)
      .attr("font-size", "10px")
      .attr("fill", "var(--text-primary)")
      .attr("dx", 12)
      .attr("dy", 4);

    simulation.on("tick", () => {
      link
        .attr("x1", d => d.source.x)
        .attr("y1", d => d.source.y)
        .attr("x2", d => d.target.x)
        .attr("y2", d => d.target.y);

      node
        .attr("cx", d => d.x)
        .attr("cy", d => d.y);
        
      labels
        .attr("x", d => d.x)
        .attr("y", d => d.y);
    });

    // Drag functions
    function drag(simulation) {
      function dragstarted(event) {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        event.subject.fx = event.subject.x;
        event.subject.fy = event.subject.y;
      }
      function dragged(event) {
        event.subject.fx = event.x;
        event.subject.fy = event.y;
      }
      function dragended(event) {
        if (!event.active) simulation.alphaTarget(0);
        event.subject.fx = null;
        event.subject.fy = null;
      }
      return d3.drag()
        .on("start", dragstarted)
        .on("drag", dragged)
        .on("end", dragended);
    }
  } catch (err) {
    console.error("Failed to render threat graph:", err);
  }
}

function setKPI(id, value) {
  const el = document.getElementById(id);
  if (!el) return;
  // Animated counter
  const current = parseInt(el.textContent) || 0;
  animateCounter(el, current, value);
}

function animateCounter(el, from, to) {
  const duration = 600;
  const start = performance.now();
  const step = (now) => {
    const progress = Math.min((now - start) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
    el.textContent = Math.round(from + (to - from) * eased);
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function updateNavBadge(count) {
  const badge = document.getElementById('nav-alert-count');
  if (badge) {
    badge.textContent = count;
    badge.style.display = count > 0 ? 'inline' : 'none';
  }
}

function updateThreatLevel(bySev) {
  const el = document.getElementById('threat-value');
  if (!el) return;
  if ((bySev.critical || 0) > 0) {
    el.textContent = 'CRITICAL';
    el.className = 'threat-value critical';
  } else if ((bySev.high || 0) > 5) {
    el.textContent = 'ELEVATED';
    el.className = 'threat-value high';
  } else if ((bySev.high || 0) > 0 || (bySev.medium || 0) > 10) {
    el.textContent = 'GUARDED';
    el.className = 'threat-value elevated';
  } else {
    el.textContent = 'NOMINAL';
    el.className = 'threat-value';
  }
}

/* ─────────────────────────────────── Health ─────────────────────────────────── */
async function loadHealth() {
  try {
    const data = await api('/system/health');
    if (!data) return;
    const dbBadge = document.getElementById('db-status');
    if (dbBadge) {
      dbBadge.textContent = `DB: ${data.database === 'ok' ? '✓' : '✗'}`;
      dbBadge.style.background = data.database === 'ok'
        ? 'rgba(0,230,118,0.1)' : 'rgba(255,45,85,0.1)';
      dbBadge.style.color = data.database === 'ok'
        ? 'var(--accent-green)' : 'var(--severity-critical)';
    }
  } catch { /* ignore */ }
}

/* ─────────────────────────────────── System Metrics ─────────────────────────────────── */
function updateSystemMetrics(data) {
  setBar('bar-cpu', 'val-cpu', data.cpu_percent, '%');
  setBar('bar-mem', 'val-mem', data.virtual_memory?.percent, '%');

  const diskPct = data.disks?.[0]?.percent || 0;
  setBar('bar-disk', 'val-disk', diskPct, '%');

  const procEl = document.getElementById('val-proc');
  if (procEl) procEl.textContent = data.process_count || '—';
}

function setBar(barId, valId, pct, suffix = '') {
  const bar = document.getElementById(barId);
  const val = document.getElementById(valId);
  if (!bar || !val || pct == null) return;
  bar.style.width = `${Math.min(pct, 100)}%`;
  bar.className = `metric-bar${pct >= 80 ? ' high' : ''}`;
  bar.parentElement.setAttribute('aria-valuenow', Math.round(pct));
  val.textContent = `${Math.round(pct)}${suffix}`;
}

/* ─────────────────────────────────── Alerts Table ─────────────────────────────────── */
async function loadAlerts() {
  const tbody = document.getElementById('alerts-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr class="table-empty"><td colspan="9">Loading...</td></tr>';

  try {
    const params = new URLSearchParams({
      page: state.currentPage,
      page_size: state.pageSize,
    });
    if (state.severity) params.set('severity', state.severity);

    const data = await api(`/alerts?${params}`);
    if (!data) return;

    state.totalAlerts = data.total;
    renderAlertsTable(data.items);
    renderPagination(data.total, data.page, data.page_size);
  } catch (err) {
    tbody.innerHTML = `<tr class="table-empty"><td colspan="9">Error loading alerts: ${err.message}</td></tr>`;
  }
}

function renderAlertsTable(items) {
  const tbody = document.getElementById('alerts-tbody');
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty"><td colspan="9">No alerts found.</td></tr>';
    return;
  }

  tbody.innerHTML = items.map(a => `
    <tr>
      <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted)">#${a.id}</td>
      <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-primary)">${escHtml(a.rule_name)}</td>
      <td><span class="severity-badge ${a.severity}">${a.severity}</span></td>
      <td><span class="ip-tag">${escHtml(a.source_ip || '—')}</span></td>
      <td style="font-size:11px;color:var(--text-muted)">${escHtml(a.category || '—')}</td>
      <td>${a.mitre_technique_id ? `<span class="mitre-tag">${escHtml(a.mitre_technique_id)}</span>` : '—'}</td>
      <td><span class="status-badge ${a.status}">${a.status}</span></td>
      <td style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono)">${fmtDate(a.created_at)}</td>
      <td>
        <button class="btn-ghost btn-sm" onclick="acknowledgeAlert(${a.id})" aria-label="Acknowledge alert ${a.id}">Ack</button>
      </td>
    </tr>
  `).join('');
}

async function acknowledgeAlert(id) {
  try {
    await api(`/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'acknowledged' }),
    });
    await loadAlerts();
    showToast('Alert Updated', `Alert #${id} acknowledged.`, 'success');
  } catch (err) {
    showToast('Error', err.message, 'high');
  }
}

function renderPagination(total, page, pageSize) {
  const info = document.getElementById('page-info');
  const prev = document.getElementById('prev-page');
  const next = document.getElementById('next-page');
  const totalPages = Math.ceil(total / pageSize) || 1;

  if (info) info.textContent = `Page ${page} of ${totalPages} (${total} total)`;
  if (prev) prev.disabled = page <= 1;
  if (next) next.disabled = page >= totalPages;
}

document.getElementById('prev-page')?.addEventListener('click', () => {
  if (state.currentPage > 1) { state.currentPage--; loadAlerts(); }
});

document.getElementById('next-page')?.addEventListener('click', () => {
  state.currentPage++;
  loadAlerts();
});

document.getElementById('filter-severity')?.addEventListener('change', (e) => {
  state.severity = e.target.value;
  state.currentPage = 1;
  loadAlerts();
});

document.getElementById('refresh-alerts')?.addEventListener('click', loadAlerts);

/* ─────────────────────────────────── Events Table ─────────────────────────────────── */

async function loadEvents() {
  const tbody = document.getElementById('events-tbody');
  if (!tbody) return; // not on events page
  tbody.innerHTML = '<tr class="table-empty"><td colspan="6">Loading...</td></tr>';

  try {
    const params = new URLSearchParams({
      page: state.currentEventsPage,
      page_size: state.pageSize,
    });
    const data = await api(`/events?${params}`);
    if (!data) return;

    renderEventsTable(data.items);
    renderEventsPagination(data.total, data.page, data.page_size);
  } catch (err) {
    tbody.innerHTML = `<tr class="table-empty"><td colspan="6">Error loading events: ${err.message}</td></tr>`;
  }
}

function renderEventsTable(items) {
  const tbody = document.getElementById('events-tbody');
  if (!items.length) {
    tbody.innerHTML = '<tr class="table-empty"><td colspan="6">No events found.</td></tr>';
    return;
  }

  tbody.innerHTML = items.map(e => `
    <tr>
      <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted)">#${e.id}</td>
      <td>${escHtml(e.event_type)}</td>
      <td>${escHtml(e.source)}</td>
      <td><span class="ip-tag">${escHtml(e.source_ip || '—')}</span></td>
      <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted);word-break:break-all;">${escHtml(e.details.substring(0, 100))}${e.details.length > 100 ? '...' : ''}</td>
      <td style="font-size:11px;color:var(--text-muted);font-family:var(--font-mono)">${fmtDate(e.created_at)}</td>
    </tr>
  `).join('');
}

function renderEventsPagination(total, page, pageSize) {
  const info = document.getElementById('events-page-info');
  const prev = document.getElementById('prev-page-events');
  const next = document.getElementById('next-page-events');
  const totalPages = Math.ceil(total / pageSize) || 1;

  if (info) info.textContent = `Page ${page} of ${totalPages} (${total} total)`;
  if (prev) prev.disabled = page <= 1;
  if (next) next.disabled = page >= totalPages;
}

document.getElementById('prev-page-events')?.addEventListener('click', () => {
  if (state.currentEventsPage > 1) { state.currentEventsPage--; loadEvents(); }
});

document.getElementById('next-page-events')?.addEventListener('click', () => {
  state.currentEventsPage++;
  loadEvents();
});

document.getElementById('refresh-events')?.addEventListener('click', loadEvents);

const fileUploadInput = document.getElementById('log-file-upload');
if (fileUploadInput) {
  fileUploadInput.addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
      const btn = document.getElementById('btn-upload-logs');
      const originalText = btn.textContent;
      btn.textContent = 'Uploading...';
      btn.disabled = true;
      
      const resp = await fetch(`${API_BASE}/ingest/upload`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${state.token}`
        },
        body: formData
      });
      
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.detail || `HTTP ${resp.status}`);
      }
      
      const result = await resp.json();
      alert(`File uploaded successfully! Extracted ${result.events_extracted} events.`);
      loadEvents(); // refresh table
    } catch (err) {
      alert(`Failed to upload file: ${err.message}`);
    } finally {
      const btn = document.getElementById('btn-upload-logs');
      btn.textContent = 'Upload PCAP/PDF';
      btn.disabled = false;
      e.target.value = ''; // clear input
    }
  });
}

/* ─────────────────────────────────── Live Feed ─────────────────────────────────── */
function addToFeed(event) {
  const feed = document.getElementById('live-feed');
  if (!feed) return;

  // Remove "awaiting" message
  feed.querySelector('.feed-empty')?.remove();

  const severity = event.severity || 'medium';
  const item = document.createElement('div');
  item.className = `feed-item ${severity}`;
  item.innerHTML = `
    <span class="feed-time">${fmtTime(new Date())}</span>
    <span class="feed-severity" style="color:var(--severity-${severity})">${severity.toUpperCase()}</span>
    <span class="feed-msg" title="${escHtml(event.description || '')}">${escHtml(event.rule_name || event.event_type || 'Event')}</span>
  `;
  feed.prepend(item);

  // Keep max 100 items
  while (feed.children.length > 100) feed.removeChild(feed.lastChild);
}

document.getElementById('clear-feed')?.addEventListener('click', () => {
  const feed = document.getElementById('live-feed');
  if (feed) feed.innerHTML = '<div class="feed-empty">Awaiting events...</div>';
});

/* ─────────────────────────────────── Toast ─────────────────────────────────── */
function showToast(title, message, severity = 'medium') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${severity}`;
  toast.innerHTML = `
    <div>
      <div class="toast-title">${escHtml(title)}</div>
      <div class="toast-msg">${escHtml(message.substring(0, 100))}</div>
    </div>
  `;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 5000);
}

/* ─────────────────────────────────── Sidebar & Theme Toggle ─────────────────────────────────── */
document.getElementById('sidebar-toggle')?.addEventListener('click', () => {
  const sidebar = document.getElementById('sidebar');
  const btn = document.getElementById('sidebar-toggle');
  const open = sidebar.classList.toggle('open');
  btn.setAttribute('aria-expanded', open);
});

document.getElementById('theme-toggle')?.addEventListener('click', () => {
  const html = document.documentElement;
  const current = html.getAttribute('data-theme');
  if (current === 'light') {
    html.removeAttribute('data-theme');
    localStorage.setItem('ss_theme', 'dark');
  } else {
    html.setAttribute('data-theme', 'light');
    localStorage.setItem('ss_theme', 'light');
  }
  // Optional: Update charts to pick up new CSS variables
  if (alertsChartInstance) alertsChartInstance.update();
  if (eventsChartInstance) eventsChartInstance.update();
});

/* ─────────────────────────────────── Helpers ─────────────────────────────────── */
function escHtml(str) {
  const map = { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' };
  return String(str).replace(/[&<>"']/g, m => map[m]);
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${d.toLocaleDateString()} ${d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'})}`;
}

function fmtTime(date) {
  return date.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
}

/* ─────────────────────────────────── Incidents & AI ─────────────────────────────────── */
async function loadIncidents() {
  const tbody = document.querySelector('#incidents-table tbody');
  if (!tbody) return;
  
  try {
    const data = await api(`/incidents`);
    if (!data || !data.items) return;
    
    tbody.innerHTML = '';
    
    if (data.items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 20px;">No incidents recorded</td></tr>`;
      return;
    }
    
    data.items.forEach(inc => {
      const tr = document.createElement('tr');
      const badgeClass = inc.severity === 'critical' ? 'badge-critical' : inc.severity === 'high' ? 'badge-high' : 'badge-medium';
      
      tr.innerHTML = `
        <td>#${inc.id}</td>
        <td style="font-weight: 500;">${escHtml(inc.title)}</td>
        <td><span class="badge ${badgeClass}">${inc.severity}</span></td>
        <td><span class="badge" style="background: var(--bg-card); color: var(--text-main);">${inc.status}</span></td>
        <td style="color: var(--text-muted); font-size: 0.9em;">${fmtDate(inc.created_at)}</td>
        <td>
          <button class="btn" style="padding: 4px 8px; font-size: 0.8rem;" onclick="generateAISummary(${inc.id})">
            ✨ AI Summary
          </button>
        </td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error('Failed to load incidents', err);
  }
}

async function generateAISummary(incidentId) {
  const modal = document.getElementById('ai-summary-modal');
  const content = document.getElementById('ai-summary-content');
  if (!modal || !content) return;
  
  modal.style.display = 'block';
  content.innerHTML = '<span style="color: var(--primary);">Analyzing logs...</span>';
  
  try {
    const data = await api(`/incidents/${incidentId}/summary`);
    content.innerHTML = data.summary;
  } catch (err) {
    content.innerHTML = `<span style="color: var(--critical);">Error: ${escHtml(err.message)}</span>`;
  }
}

/* ─────────────────────────────────── Geo-IP Threat Map ─────────────────────────────────── */
let threatMap = null;

function initThreatMap() {
  const container = document.getElementById('threat-map-container');
  if (!container || typeof L === 'undefined') return;
  
  // Initialize Leaflet map
  threatMap = L.map('threat-map-container', {
    zoomControl: false,
    attributionControl: false
  }).setView([20, 0], 2);
  
  // Dark matter tile layer
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
    subdomains: 'abcd',
    maxZoom: 19
  }).addTo(threatMap);
}

// Pseudo-random deterministic lat/lon based on IP
function getLatLngFromIP(ip) {
  if (!ip || ip === '127.0.0.1' || ip === 'localhost') return [37.7749, -122.4194]; // San Francisco
  
  let hash = 0;
  for (let i = 0; i < ip.length; i++) {
    hash = ip.charCodeAt(i) + ((hash << 5) - hash);
  }
  
  // Map hash to [-90, 90] for lat and [-180, 180] for lon
  const lat = (Math.abs(hash) % 180) - 90;
  const lon = (Math.abs(hash >> 8) % 360) - 180;
  
  // Adjust extreme latitudes to avoid polar regions (for visual appeal)
  return [lat * 0.7, lon];
}

function plotAlertOnMap(alert) {
  if (!threatMap || !alert.source_ip) return;
  
  const [lat, lon] = getLatLngFromIP(alert.source_ip);
  
  const color = alert.severity === 'critical' ? '#ff3366' : alert.severity === 'high' ? '#ffaa00' : '#00ddff';
  
  const marker = L.circleMarker([lat, lon], {
    radius: 5,
    fillColor: color,
    color: color,
    weight: 1,
    opacity: 1,
    fillOpacity: 0.8
  }).addTo(threatMap);
  
  marker.bindPopup(`<b>${escHtml(alert.rule_name)}</b><br/>IP: ${escHtml(alert.source_ip)}<br/>Severity: ${alert.severity}`);
  
  // Add a pulsing ring effect
  const ring = L.circleMarker([lat, lon], {
    radius: 15,
    fillColor: color,
    color: color,
    weight: 1,
    opacity: 0.3,
    fillOpacity: 0.1
  }).addTo(threatMap);
  
  // Animate the ring out
  let r = 15;
  const anim = setInterval(() => {
    r += 1;
    ring.setRadius(r);
    ring.setStyle({ opacity: Math.max(0, 0.3 - (r-15)*0.01) });
    if (r > 40) clearInterval(anim);
  }, 50);
  
  // Remove marker after 30 seconds to avoid clutter
  setTimeout(() => {
    if (threatMap) {
      threatMap.removeLayer(marker);
      threatMap.removeLayer(ring);
    }
  }, 30000);
}
