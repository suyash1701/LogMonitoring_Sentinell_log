/* dashboard.js — SentinelLog frontend application logic */

const API = '/api';
let state = {
  uploadId: null,
  currentView: 'overview',
  logsPage: 1,
  severityFilter: '',
  pollTimer: null,
};

// ------------------------------------------------------------------ init
document.addEventListener('DOMContentLoaded', () => {
  bindNav();
  bindUpload();
  bindLogFilters();
  bindSeverityFilters();
  bindLists();
  bindReports();
  refreshUploadList();
});

// --------------------------------------------------------------- nav
function bindNav() {
  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const view = btn.dataset.view;
      state.currentView = view;
      document.querySelectorAll('.view').forEach(v => v.classList.add('hidden'));
      document.getElementById(`view-${view}`).classList.remove('hidden');
      document.getElementById('view-title').textContent = btn.textContent.trim();
      loadCurrentView();
    });
  });

  document.getElementById('upload-picker').addEventListener('change', (e) => {
    state.uploadId = e.target.value ? parseInt(e.target.value) : null;
    startTailPolling();
    loadCurrentView();
  });
}

function loadCurrentView() {
  if (!state.uploadId) return;
  switch (state.currentView) {
    case 'overview': loadOverview(); break;
    case 'logs': loadLogs(1); break;
    case 'alerts': loadAlerts(); break;
    case 'attackers': loadAttackers(); break;
    case 'map': loadMap(); break;
    case 'lists': loadLists(); break;
  }
}

// --------------------------------------------------------------- upload
function bindUpload() {
  document.getElementById('file-input').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append('file', file);

    setLiveStatus('Analyzing…');
    try {
      const res = await fetch(`${API}/logs/upload`, { method: 'POST', body: form });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Upload failed');
        setLiveStatus('Live');
        return;
      }
      await refreshUploadList();
      document.getElementById('upload-picker').value = data.upload_id;
      state.uploadId = data.upload_id;
      startTailPolling();
      loadCurrentView();
      setLiveStatus('Live');
    } catch (err) {
      console.error(err);
      alert('Upload failed: ' + err.message);
      setLiveStatus('Live');
    }
    e.target.value = '';
  });
}

function setLiveStatus(text) {
  document.querySelector('#live-indicator').innerHTML = `<span class="pulse-dot"></span> ${text}`;
}

async function refreshUploadList() {
  const res = await fetch(`${API}/logs/`);
  const uploads = await res.json();
  const picker = document.getElementById('upload-picker');
  picker.innerHTML = uploads.length
    ? uploads.map(u => `<option value="${u.id}">#${u.id} — ${escapeHtml(u.filename)} (${escapeHtml(u.log_type)})</option>`).join('')
    : '<option value="">No uploads yet</option>';
  if (uploads.length && !state.uploadId) {
    state.uploadId = uploads[0].id;
    picker.value = state.uploadId;
    startTailPolling();
  }
}

// --------------------------------------------------------------- overview
async function loadOverview() {
  const [summary, charts, heatmap] = await Promise.all([
    fetchJSON(`${API}/dashboard/summary/${state.uploadId}`),
    fetchJSON(`${API}/dashboard/charts/${state.uploadId}`),
    fetchJSON(`${API}/dashboard/heatmap/${state.uploadId}`),
  ]);
  renderSummaryCards(summary);
  renderTopIpsChart(charts.top_ips);
  renderTopUsersChart(charts.top_usernames);
  renderRiskChart(charts.risk_distribution);
  renderHourlyChart(charts.hourly_attacks);
  renderDailyChart(charts.daily_attacks);
  renderHeatmap(heatmap);
}

function renderSummaryCards(s) {
  const cards = [
    { label: 'Total Logs', value: s.total_logs, cls: '' },
    { label: 'Failed Logins', value: s.failed_logins, cls: '' },
    { label: 'Successful Logins', value: s.successful_logins, cls: '' },
    { label: 'Unique Attackers', value: s.unique_attackers, cls: '' },
    { label: 'Countries', value: s.countries, cls: '' },
    { label: 'Alerts', value: s.alert_count, cls: '' },
    { label: 'Malicious IPs', value: s.malicious_ips, cls: '' },
    { label: 'Threat Level', value: s.threat_level.toUpperCase(), cls: `threat-${s.threat_level}` },
  ];
  document.getElementById('summary-cards').innerHTML = cards.map(c => `
    <div class="card ${c.cls}">
      <div class="label">${c.label}</div>
      <div class="value">${c.value}</div>
    </div>`).join('');
}

// --------------------------------------------------------------- logs
function bindLogFilters() {
  document.getElementById('log-search').addEventListener('input', debounce(() => loadLogs(1), 350));
  document.getElementById('log-type-filter').addEventListener('change', () => loadLogs(1));
}

async function loadLogs(page) {
  if (!state.uploadId) return;
  state.logsPage = page;
  const q = document.getElementById('log-search').value;
  const eventType = document.getElementById('log-type-filter').value;
  const params = new URLSearchParams({ page, page_size: 50 });
  if (q) params.set('q', q);
  if (eventType) params.set('event_type', eventType);

  const data = await fetchJSON(`${API}/logs/${state.uploadId}/events?${params}`);
  const tbody = document.querySelector('#logs-table tbody');
  tbody.innerHTML = data.events.map(e => `
    <tr>
      <td>${escapeHtml(e.event_time) || '—'}</td>
      <td>${escapeHtml(e.event_type) || '—'}</td>
      <td>${escapeHtml(e.source_ip) || '—'}</td>
      <td>${escapeHtml(e.username) || '—'}</td>
      <td title="${escapeHtml(e.raw_line)}">${escapeHtml(truncate(e.raw_line, 80))}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="muted">No matching events</td></tr>';

  renderPagination(data.total, data.page, data.page_size);
}

function renderPagination(total, page, pageSize) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const el = document.getElementById('logs-pagination');
  let html = '';
  const start = Math.max(1, page - 3);
  const end = Math.min(pages, page + 3);
  if (page > 1) html += `<button data-page="${page - 1}">‹ Prev</button>`;
  for (let p = start; p <= end; p++) {
    html += `<button data-page="${p}" class="${p === page ? 'active' : ''}">${p}</button>`;
  }
  if (page < pages) html += `<button data-page="${page + 1}">Next ›</button>`;
  el.innerHTML = html;
  el.querySelectorAll('button').forEach(b => b.addEventListener('click', () => loadLogs(parseInt(b.dataset.page))));
}

// --------------------------------------------------------------- alerts
function bindSeverityFilters() {
  document.querySelectorAll('.sev-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      document.querySelectorAll('.sev-chip').forEach(c => c.classList.remove('active'));
      chip.classList.add('active');
      state.severityFilter = chip.dataset.sev;
      loadAlerts();
    });
  });
}

async function loadAlerts() {
  if (!state.uploadId) return;
  const params = state.severityFilter ? `?severity=${state.severityFilter}` : '';
  const alerts = await fetchJSON(`${API}/dashboard/alerts/${state.uploadId}${params}`);
  const list = document.getElementById('alerts-list');
  list.innerHTML = alerts.length ? alerts.map(a => `
    <div class="alert-card severity-${a.severity}">
      <div class="alert-title">
        <span class="alert-badge">${a.severity}</span> ${escapeHtml(a.title)}
      </div>
      <div class="alert-desc">${escapeHtml(a.description)}</div>
      <div class="alert-meta">${a.source_ip ? 'IP: ' + escapeHtml(a.source_ip) + ' · ' : ''}${a.username ? 'User: ' + escapeHtml(a.username) + ' · ' : ''}${a.created_at}</div>
    </div>`).join('') : '<div class="muted">No alerts for this filter.</div>';
}

// --------------------------------------------------------------- attackers
async function loadAttackers() {
  if (!state.uploadId) return;
  const rows = await fetchJSON(`${API}/dashboard/attackers/${state.uploadId}`);
  const tbody = document.querySelector('#attackers-table tbody');
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td>${escapeHtml(r.ip)}</td><td>${escapeHtml(r.country) || 'Unknown'}</td><td>${r.total_attempts}</td>
      <td>${r.failed_attempts}</td><td title="${escapeHtml(r.usernames.join(', '))}">${escapeHtml(r.usernames.slice(0, 3).join(', '))}${r.usernames.length > 3 ? '…' : ''}</td>
      <td>${escapeHtml(r.first_seen) || '—'}</td><td>${escapeHtml(r.last_seen) || '—'}</td>
      <td style="color:${severityColorForClass(r.classification)}">${r.threat_score}</td>
      <td>${r.classification}</td>
      <td>${escapeHtml(r.tags.join(', ')) || '—'}</td>
    </tr>`).join('') || '<tr><td colspan="10" class="muted">No attackers detected</td></tr>';
}

function severityColorForClass(cls) {
  return { clean: '#2f6b3f', suspicious: '#806000', high_risk: '#b4530a', critical: '#a8201a' }[cls] || '#64748b';
}

// --------------------------------------------------------------- map
async function loadMap() {
  if (!state.uploadId) return;
  const rows = await fetchJSON(`${API}/dashboard/attackers/${state.uploadId}`);
  renderMapMarkers(rows);
}

// --------------------------------------------------------------- lists
function bindLists() {
  document.querySelectorAll('.list-form').forEach(form => {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const listName = form.dataset.list;
      const ip = form.ip.value.trim();
      const reason = form.reason.value.trim();
      await fetch(`${API}/lists/${listName}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, reason }),
      });
      form.reset();
      loadLists();
    });
  });
}

async function loadLists() {
  const [bl, wl] = await Promise.all([
    fetchJSON(`${API}/lists/blacklist`), fetchJSON(`${API}/lists/whitelist`),
  ]);
  renderListTable('blacklist-body', bl, 'blacklist');
  renderListTable('whitelist-body', wl, 'whitelist');
}

function renderListTable(bodyId, rows, listName) {
  const body = document.getElementById(bodyId);
  body.innerHTML = rows.map(r => `
    <tr><td>${escapeHtml(r.ip)}</td><td>${escapeHtml(r.reason) || '—'}</td><td>${r.added_at}</td>
    <td><button class="row-remove" data-ip="${escapeHtml(r.ip)}" data-list="${listName}">Remove</button></td></tr>
  `).join('') || '<tr><td class="muted">Empty</td></tr>';

  body.querySelectorAll('.row-remove').forEach(btn => {
    btn.addEventListener('click', async () => {
      await fetch(`${API}/lists/${btn.dataset.list}/${encodeURIComponent(btn.dataset.ip)}`, { method: 'DELETE' });
      loadLists();
    });
  });
}

// --------------------------------------------------------------- reports
function bindReports() {
  document.getElementById('btn-pdf').addEventListener('click', () => {
    if (state.uploadId) window.open(`${API}/reports/${state.uploadId}/pdf`, '_blank');
  });
  document.getElementById('btn-csv').addEventListener('click', () => {
    if (state.uploadId) window.open(`${API}/reports/${state.uploadId}/csv`, '_blank');
  });
}

// --------------------------------------------------------------- ticker + tail polling
function startTailPolling() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  if (!state.uploadId) return;
  state.pollTimer = setInterval(pollTail, 5000);
  pollTail();
}

async function pollTail() {
  if (!state.uploadId) return;
  try {
    const data = await fetchJSON(`${API}/logs/${state.uploadId}/tail`);
    if (data.new_alerts && data.new_alerts.length) {
      prependTicker(data.new_alerts);
      if (state.currentView === 'alerts') loadAlerts();
      if (state.currentView === 'overview') loadOverview();
    }
  } catch (err) { /* silent - file may not exist between polls */ }
}

function prependTicker(alerts) {
  const track = document.getElementById('ticker-track');
  if (track.querySelector('.ticker-empty')) track.innerHTML = '';
  alerts.forEach(a => {
    const span = document.createElement('span');
    span.className = `ticker-item sev-${a.severity}`;
    span.innerHTML = `<b>${a.severity}</b> ${escapeHtml(a.title)}`;
    track.appendChild(span);
  });
}

// --------------------------------------------------------------- helpers
async function fetchJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Request failed: ${url}`);
  return res.json();
}
function debounce(fn, ms) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function truncate(str, n) {
  if (!str) return '';
  return str.length > n ? str.slice(0, n) + '…' : str;
}
