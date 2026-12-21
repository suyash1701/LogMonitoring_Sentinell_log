/* map.js — Leaflet world attack map */

let _leafletMap = null;
let _markerLayer = null;

function initMap() {
  if (_leafletMap) return;
  _leafletMap = L.map('world-map', { worldCopyJump: true }).setView([20, 10], 2);

  // Light basemap to match the dashboard
  L.tileLayer('https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png', {
    attribution: '&copy; OpenStreetMap &copy; CARTO',
    subdomains: 'abcd',
    maxZoom: 19,
  }).addTo(_leafletMap);

  _markerLayer = L.layerGroup().addTo(_leafletMap);
}

const CLASS_COLOR = {
  clean: '#2f6b3f', suspicious: '#806000', high_risk: '#b4530a', critical: '#a8201a',
};

function renderMapMarkers(attackers) {
  initMap();
  _markerLayer.clearLayers();

  const grouped = {};
  attackers.forEach(a => {
    if (!a.lat && !a.lng) return;
    const key = `${a.lat},${a.lng}`;
    grouped[key] = grouped[key] || { lat: a.lat, lng: a.lng, country: a.country, items: [] };
    grouped[key].items.push(a);
  });

  Object.values(grouped).forEach(g => {
    const worst = g.items.reduce((acc, x) => (x.threat_score > acc.threat_score ? x : acc), g.items[0]);
    const color = CLASS_COLOR[worst.classification] || '#64748b';
    const totalAttempts = g.items.reduce((s, x) => s + (x.total_attempts || 0), 0);

    const marker = L.circleMarker([g.lat, g.lng], {
      radius: Math.min(8 + Math.log(totalAttempts + 1) * 2, 26),
      color: color,
      weight: 1.5,
      fillColor: color,
      fillOpacity: 0.35,
    }).addTo(_markerLayer);

    const ipList = g.items.slice(0, 5).map(x =>
      `<div style="margin-top:4px"><b>${escapeHtml(x.ip)}</b> — ${x.total_attempts} attempts — score ${x.threat_score}</div>`
    ).join('');

    marker.bindPopup(
      `<div style="font-family:monospace;font-size:12px;color:#111">` +
      `<b>${escapeHtml(g.country) || 'Unknown'}</b><br>${g.items.length} attacker IP(s), ${totalAttempts} total attempts` +
      ipList + `</div>`
    );
  });
}
