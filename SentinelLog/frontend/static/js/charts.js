/* charts.js — Chart.js instances for the Overview view */

const CHART_COLORS = {
  cyan: '#1f4e8c', critical: '#a8201a', warning: '#b4530a',
  success: '#2f6b3f', medium: '#806000', muted: '#64748b',
  grid: '#e3e6ea', text: '#566273',
};

Chart.defaults.color = CHART_COLORS.text;
Chart.defaults.font.family = "'IBM Plex Sans', sans-serif";
Chart.defaults.font.size = 11;

let _charts = {};

function destroyChart(id) {
  if (_charts[id]) { _charts[id].destroy(); delete _charts[id]; }
}

function renderTopIpsChart(data) {
  destroyChart('top_ips');
  const ctx = document.getElementById('chart-top-ips');
  _charts.top_ips = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: data.map(d => d[0]),
      datasets: [{ data: data.map(d => d[1]), backgroundColor: CHART_COLORS.cyan, borderRadius: 4 }],
    },
    options: {
      indexAxis: 'y',
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.text } },
        y: { grid: { display: false }, ticks: { color: CHART_COLORS.text, font: { family: "'IBM Plex Mono', monospace", size: 10 } } },
      },
    },
  });
}

function renderTopUsersChart(data) {
  destroyChart('top_users');
  const ctx = document.getElementById('chart-users');
  _charts.top_users = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: data.map(d => d[0]),
      datasets: [{ data: data.map(d => d[1]), backgroundColor: CHART_COLORS.warning, borderRadius: 4 }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { color: CHART_COLORS.text, font: { size: 10 } } },
        y: { grid: { color: CHART_COLORS.grid } },
      },
    },
  });
}

function renderRiskChart(dist) {
  destroyChart('risk');
  const ctx = document.getElementById('chart-risk');
  const labels = ['clean', 'suspicious', 'high_risk', 'critical'];
  const colors = [CHART_COLORS.success, CHART_COLORS.medium, CHART_COLORS.warning, CHART_COLORS.critical];
  _charts.risk = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: labels.map(l => l.replace('_', ' ')),
      datasets: [{ data: labels.map(l => dist[l] || 0), backgroundColor: colors, borderColor: '#ffffff', borderWidth: 2 }],
    },
    options: { plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 12 } } } },
  });
}

function renderHourlyChart(hourly) {
  destroyChart('hourly');
  const ctx = document.getElementById('chart-hourly');
  _charts.hourly = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: hourly.map(h => h.hour + ':00'),
      datasets: [{ data: hourly.map(h => h.count), backgroundColor: CHART_COLORS.cyan, borderRadius: 3 }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { color: CHART_COLORS.text, maxRotation: 0, font: { size: 9 } } },
        y: { grid: { color: CHART_COLORS.grid } },
      },
    },
  });
}

function renderDailyChart(daily) {
  destroyChart('daily');
  const ctx = document.getElementById('chart-daily');
  _charts.daily = new Chart(ctx, {
    type: 'line',
    data: {
      labels: daily.map(d => d[0]),
      datasets: [{
        data: daily.map(d => d[1]), borderColor: CHART_COLORS.critical,
        backgroundColor: 'rgba(168,32,26,0.12)', fill: true, tension: 0.3, pointRadius: 2,
      }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { color: CHART_COLORS.text, font: { size: 9 } } },
        y: { grid: { color: CHART_COLORS.grid } },
      },
    },
  });
}

function renderHeatmap(heatmapData) {
  const container = document.getElementById('heatmap-container');
  container.innerHTML = '';
  const max = Math.max(1, ...heatmapData.grid.flat());

  heatmapData.grid.forEach((row, i) => {
    const rowEl = document.createElement('div');
    rowEl.className = 'heatmap-row';
    const label = document.createElement('div');
    label.className = 'heatmap-label';
    label.textContent = heatmapData.days[i];
    rowEl.appendChild(label);
    row.forEach(count => {
      const cell = document.createElement('div');
      cell.className = 'heatmap-cell';
      const intensity = count / max;
      cell.style.background = intensity === 0
        ? '#eceef1'
        : `rgba(168, 32, 26, ${0.15 + intensity * 0.75})`;
      cell.title = `${count} failed attempts`;
      rowEl.appendChild(cell);
    });
    container.appendChild(rowEl);
  });
}
