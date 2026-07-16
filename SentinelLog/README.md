# SentinelLog

A lightweight SIEM-style Log Monitoring & Threat Detection platform. Upload
SSH, Windows, Apache, or Nginx logs and SentinelLog auto-detects the
format, parses every event, runs it through an 11-rule detection engine,
scores every attacker IP, and visualizes everything in a dark, SOC-style
dashboard.

Built with Python/Flask on the backend and vanilla HTML/CSS/JS + Chart.js +
Leaflet on the frontend — no frontend build step required.

## Quick Start

```bash
cd SentinelLog/backend
pip install -r requirements.txt
python app.py
```

Then open **http://localhost:5000** and upload a `.txt`, `.log`, or `.csv`
file from the sidebar's "Upload Log" button.

A SQLite database is created automatically at `database/sentinellog.db` on
first run.

## What's implemented

**Log parsing (auto-detected, no configuration needed)**
- Linux SSH auth logs (`Failed password` / `Accepted password`)
- Apache & Nginx access logs (combined log format) + Nginx error logs
- Windows Security Event exports in CSV (Event IDs 4624/4625/4634/4648/4672)
- Extension point for custom regex-based formats (`log_parser.CUSTOM_PATTERNS`)

**Detection engine** (`backend/services/analyzer.py`) — 11 independent rules:
brute force, repeated-IP, password spray, credential stuffing,
success-after-failure (possible compromise), privilege escalation,
service-account abuse, bot-like timing, distributed attacks, after-hours
logins, and suspicious usernames. Each rule is a standalone function, so
adding a new one doesn't touch the others.

**Risk scoring** — every attacker IP gets a 0–100 behavior score today
(volume + which rules fired), classified as clean / suspicious /
high_risk / critical. `risk_engine.py` is already wired to blend in
external threat-intelligence scores the moment that module is turned on,
using the spec's weighting (AbuseIPDB 40% / IPQualityScore 35% /
VirusTotal 25%) — no other code needs to change.

**Dashboard** — summary cards, top-IPs / top-usernames / risk-distribution
/ hourly / daily charts (Chart.js), a day-vs-hour attack heatmap, a
searchable & paginated log viewer, a full alert feed with severity
filters, an attacker profile table, a Leaflet world map, blacklist/whitelist
management, and PDF/CSV report generation. A live-tail poller checks the
source file every 5 seconds and streams new alerts into the ticker at the
top of the page — a lightweight `tail -f` equivalent.

**Reports** — a multi-page PDF (executive summary, stats, risk level, top
attackers, alerts, recommendations) via ReportLab, and a raw CSV export of
every parsed event.

## Threat Intelligence — currently disabled

Per instruction, `backend/services/threat_intel.py` only scaffolds the
AbuseIPDB / IPQualityScore / VirusTotal integration (interfaces, caching
design, concurrency approach) and does **not** make any network calls —
`enrich_ip()` / `enrich_ips()` return `None` / `{}` while
`THREAT_INTEL_ENABLED = False`. Flip that flag and implement the three
`_query_*` functions (reading API keys from environment variables only,
server-side) to turn it on. Everything downstream — `risk_engine`,
attacker profiles, the dashboard, PDF reports — already knows how to
consume real threat-intel data once it's there.

## Project structure

```
SentinelLog/
  backend/
    app.py                    Flask entry point
    requirements.txt
    routes/
      logs.py                 upload, parsing trigger, log viewer, tail polling
      dashboard.py             summary / charts / alerts / attackers / heatmap
      lists.py                 blacklist / whitelist CRUD
      reports.py               PDF / CSV generation & download
    services/
      database.py              SQLite schema + connection helpers
      log_parser.py            format auto-detection + parsers
      analyzer.py              detection engine (11 rules)
      risk_engine.py           score blending + classification
      threat_intel.py          scaffolded, disabled
      geoip.py                 offline-safe IP → country resolution
      report_generator.py      PDF (ReportLab) + CSV export
  frontend/
    templates/index.html
    static/css/dashboard.css
    static/js/{dashboard,charts,map}.js
  database/                    sentinellog.db (created at runtime)
  uploads/                     saved raw log uploads
  reports/                     generated PDF/CSV reports
```

## Notes on the demo GeoIP resolver

`geoip.py` ships with a small offline mapping of a handful of public IP
ranges (enough to make the world map and geographic-anomaly logic testable
without network access) plus correct handling of private/reserved ranges.
For accurate real-world geolocation, either drop in a MaxMind GeoLite2
`.mmdb` file with `geoip2`, or call a geolocation API server-side — both
extension points are stubbed in the file.

## Extending detection rules

Add a new `_detect_xxx(events_or_by_ip)` function in `analyzer.py`,
append its output to the list built in `analyze_events()`, and it's
automatically persisted, alerted on, and shown in the dashboard — no other
file needs to change.
