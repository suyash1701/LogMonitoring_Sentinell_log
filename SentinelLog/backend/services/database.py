"""
database.py
------------
Central SQLite access layer for SentinelLog.

Every other service (log_parser, analyzer, risk_engine, threat_intel,
report_generator) reads and writes through the helpers in this module so
there is exactly one place that knows about schema / SQL.

Tables
------
uploaded_logs      one row per uploaded file
parsed_events       one row per parsed log line (normalized event)
attacker_profiles   one row per unique attacker IP, rolled up over time
alerts              one row per generated alert (brute force, spray, etc.)
blacklist           user-managed list of IPs always treated as malicious
whitelist           user-managed list of IPs always treated as trusted
threat_intel_cache  cached AbuseIPDB / IPQualityScore / VirusTotal results
generated_reports   record of PDF/CSV reports produced for download history
"""

import sqlite3
import os
import threading
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "database", "sentinellog.db")

# SQLite connections are not thread-safe by default; Flask's dev server can
# handle requests on multiple threads, so we guard writes with a lock and
# open a fresh connection per request via the context manager below.
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS uploaded_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    filename        TEXT NOT NULL,
    stored_path     TEXT NOT NULL,
    log_type        TEXT,                 -- ssh | windows | apache | nginx | custom | unknown
    size_bytes      INTEGER,
    line_count      INTEGER,
    uploaded_at     TEXT DEFAULT (datetime('now')),
    status          TEXT DEFAULT 'pending' -- pending | parsing | parsed | error
);

CREATE TABLE IF NOT EXISTS parsed_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id       INTEGER NOT NULL REFERENCES uploaded_logs(id) ON DELETE CASCADE,
    log_type        TEXT,
    raw_line        TEXT,
    event_time      TEXT,          -- ISO8601 if parseable, else NULL
    source_ip       TEXT,
    username        TEXT,
    event_type      TEXT,          -- login_failed | login_success | http_request | ...
    event_id        TEXT,          -- windows event id, http status, etc.
    extra_json      TEXT,          -- any format-specific fields, JSON encoded
    created_at      TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON parsed_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_user ON parsed_events(username);
CREATE INDEX IF NOT EXISTS idx_events_time ON parsed_events(event_time);
CREATE INDEX IF NOT EXISTS idx_events_upload ON parsed_events(upload_id);

CREATE TABLE IF NOT EXISTS attacker_profiles (
    ip                  TEXT PRIMARY KEY,
    country             TEXT,
    total_attempts      INTEGER DEFAULT 0,
    failed_attempts     INTEGER DEFAULT 0,
    success_attempts    INTEGER DEFAULT 0,
    unique_usernames    INTEGER DEFAULT 0,
    usernames_json      TEXT,           -- JSON list of usernames tried
    first_seen          TEXT,
    last_seen           TEXT,
    threat_score        REAL DEFAULT 0,  -- 0-100, blends behavior + threat intel
    behavior_score       REAL DEFAULT 0,  -- purely local, log-derived score
    classification      TEXT,            -- clean | suspicious | high_risk | critical
    tags_json           TEXT,            -- JSON list e.g. ["brute_force","tor_exit"]
    updated_at          TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id       INTEGER REFERENCES uploaded_logs(id) ON DELETE CASCADE,
    alert_type      TEXT NOT NULL,   -- brute_force | password_spray | credential_stuffing | ...
    severity        TEXT NOT NULL,   -- low | medium | high | critical
    title           TEXT,
    description     TEXT,
    source_ip       TEXT,
    username        TEXT,
    event_time      TEXT,
    created_at      TEXT DEFAULT (datetime('now')),
    meta_json       TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(source_ip);

CREATE TABLE IF NOT EXISTS blacklist (
    ip          TEXT PRIMARY KEY,
    reason      TEXT,
    added_at    TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS whitelist (
    ip          TEXT PRIMARY KEY,
    reason      TEXT,
    added_at    TEXT DEFAULT (datetime('now'))
);

-- Scaffolded now, populated only once Threat Intelligence integration is
-- explicitly turned on. See backend/services/threat_intel.py.
CREATE TABLE IF NOT EXISTS threat_intel_cache (
    ip              TEXT PRIMARY KEY,
    abuseipdb_json  TEXT,
    ipqs_json       TEXT,
    virustotal_json TEXT,
    combined_score  REAL,
    fetched_at      TEXT,
    ttl_hours       INTEGER DEFAULT 24
);

CREATE TABLE IF NOT EXISTS generated_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    report_type     TEXT,        -- pdf | csv
    filename        TEXT,
    upload_id       INTEGER,
    created_at      TEXT DEFAULT (datetime('now'))
);
"""


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        conn.commit()


@contextmanager
def get_conn():
    """Yield a sqlite3 connection with row access by column name."""
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
    finally:
        conn.close()


def execute(query, params=(), commit=False):
    """Run a single statement. Returns lastrowid when commit=True."""
    with _lock, get_conn() as conn:
        cur = conn.execute(query, params)
        if commit:
            conn.commit()
            return cur.lastrowid
        return cur.fetchall()


def executemany(query, param_list):
    with _lock, get_conn() as conn:
        conn.executemany(query, param_list)
        conn.commit()


def query_all(query, params=()):
    with get_conn() as conn:
        cur = conn.execute(query, params)
        return [dict(row) for row in cur.fetchall()]


def query_one(query, params=()):
    with get_conn() as conn:
        cur = conn.execute(query, params)
        row = cur.fetchone()
        return dict(row) if row else None
