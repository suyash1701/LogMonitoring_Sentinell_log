"""
routes/logs.py
--------------
- POST /api/logs/upload         upload + auto-detect + parse + analyze a log file
- GET  /api/logs/                list uploaded files
- GET  /api/logs/<id>/events      searchable/sortable/paginated parsed events
- GET  /api/logs/<id>/tail        poll for new lines appended since last check (tail -f style)
"""

import os
import json
import uuid
import threading
from flask import Blueprint, request, jsonify, current_app
from werkzeug.utils import secure_filename

from services.database import execute, executemany, query_all, query_one
from services.log_parser import parse_log_file
from services.analyzer import analyze_events
from services.geoip import get_country
from services import risk_engine

logs_bp = Blueprint("logs", __name__)

# The tail position is stored in uploaded_logs.size_bytes so it survives restarts.
# The lock stops two polls (e.g. two open tabs) from reading the same lines.
_TAIL_LOCK = threading.Lock()


@logs_bp.route("/upload", methods=["POST"])
def upload_log():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request. Field name must be 'file'."}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected."}), 400

    allowed_ext = (".txt", ".log", ".csv")
    if not file.filename.lower().endswith(allowed_ext):
        return jsonify({"error": f"Unsupported file type. Allowed: {allowed_ext}"}), 400

    stored_name = f"{uuid.uuid4().hex}_{secure_filename(file.filename)}"
    stored_path = os.path.join(current_app.config["UPLOAD_DIR"], stored_name)
    file.save(stored_path)

    with open(stored_path, "rb") as f:
        data = f.read()
    text = data.decode("utf-8", errors="ignore")

    size_bytes = len(data)
    line_count = text.count("\n") + 1

    upload_id = execute(
        "INSERT INTO uploaded_logs (filename, stored_path, log_type, size_bytes, line_count, status) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (file.filename, stored_path, "unknown", size_bytes, line_count, "parsing"),
        commit=True,
    )

    try:
        log_type, events = parse_log_file(text, file.filename)
        _persist_events(upload_id, log_type, events)
        alerts, profiles = analyze_events(events)
        _persist_alerts(upload_id, alerts)
        _persist_attacker_profiles(profiles)

        execute(
            "UPDATE uploaded_logs SET log_type=?, status='parsed' WHERE id=?",
            (log_type, upload_id), commit=True,
        )
        return jsonify({
            "upload_id": upload_id,
            "log_type": log_type,
            "events_parsed": len(events),
            "alerts_generated": len(alerts),
            "unique_attackers": len(profiles),
        }), 201
    except Exception as e:
        execute("UPDATE uploaded_logs SET status='error' WHERE id=?", (upload_id,), commit=True)
        current_app.logger.exception("Failed to parse/analyze upload")
        return jsonify({"error": f"Parsing failed: {e}"}), 500


def _persist_events(upload_id, log_type, events):
    rows = [
        (upload_id, log_type, e["raw_line"], e.get("event_time"), e.get("source_ip"),
         e.get("username"), e.get("event_type"), e.get("event_id"), json.dumps(e.get("extra") or {}))
        for e in events
    ]
    executemany(
        "INSERT INTO parsed_events (upload_id, log_type, raw_line, event_time, source_ip, username, "
        "event_type, event_id, extra_json) VALUES (?,?,?,?,?,?,?,?,?)",
        rows,
    )


def _persist_alerts(upload_id, alerts):
    rows = [
        (upload_id, a["alert_type"], a["severity"], a["title"], a["description"],
         a.get("source_ip"), a.get("username"), a.get("event_time"), a.get("meta_json", "{}"))
        for a in alerts
    ]
    executemany(
        "INSERT INTO alerts (upload_id, alert_type, severity, title, description, source_ip, "
        "username, event_time, meta_json) VALUES (?,?,?,?,?,?,?,?,?)",
        rows,
    )


def _persist_attacker_profiles(profiles):
    for ip, p in profiles.items():
        existing = query_one("SELECT * FROM attacker_profiles WHERE ip=?", (ip,))
        country = get_country(ip)
        blacklisted = query_one("SELECT 1 FROM blacklist WHERE ip=?", (ip,))
        whitelisted = query_one("SELECT 1 FROM whitelist WHERE ip=?", (ip,))

        threat_score = p["threat_score"]
        classification = p["classification"]
        tags = json.loads(p["tags_json"])
        if blacklisted:
            threat_score = max(threat_score, 90)
            classification = risk_engine.classify(threat_score)
            if "blacklisted" not in tags:
                tags.append("blacklisted")

        if existing:
            execute(
                "UPDATE attacker_profiles SET country=?, total_attempts=total_attempts+?, "
                "failed_attempts=failed_attempts+?, success_attempts=success_attempts+?, "
                "unique_usernames=?, usernames_json=?, last_seen=?, threat_score=?, "
                "behavior_score=?, classification=?, tags_json=?, updated_at=datetime('now') "
                "WHERE ip=?",
                (country, p["total_attempts"], p["failed_attempts"], p["success_attempts"],
                 p["unique_usernames"], p["usernames_json"], p["last_seen"], threat_score,
                 p["behavior_score"], classification, json.dumps(tags), ip),
                commit=True,
            )
        else:
            execute(
                "INSERT INTO attacker_profiles (ip, country, total_attempts, failed_attempts, "
                "success_attempts, unique_usernames, usernames_json, first_seen, last_seen, "
                "threat_score, behavior_score, classification, tags_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ip, country, p["total_attempts"], p["failed_attempts"], p["success_attempts"],
                 p["unique_usernames"], p["usernames_json"], p["first_seen"], p["last_seen"],
                 threat_score, p["behavior_score"], classification, json.dumps(tags)),
                commit=True,
            )
        if whitelisted and not blacklisted:
            # Whitelist doesn't erase alerts already generated, but keeps the
            # profile from dominating "top attacker" views.
            execute("UPDATE attacker_profiles SET classification='clean', threat_score=0 WHERE ip=?",
                    (ip,), commit=True)


@logs_bp.route("/", methods=["GET"])
def list_uploads():
    return jsonify(query_all("SELECT * FROM uploaded_logs ORDER BY uploaded_at DESC"))


@logs_bp.route("/<int:upload_id>/events", methods=["GET"])
def get_events(upload_id):
    search = request.args.get("q", "").strip()
    event_type = request.args.get("event_type", "").strip()
    ip = request.args.get("ip", "").strip()
    sort = request.args.get("sort", "event_time")
    direction = "DESC" if request.args.get("dir", "desc") == "desc" else "ASC"
    page = max(int(request.args.get("page", 1)), 1)
    page_size = min(int(request.args.get("page_size", 50)), 500)

    allowed_sort = {"event_time", "source_ip", "username", "event_type", "id"}
    if sort not in allowed_sort:
        sort = "event_time"

    where = ["upload_id = ?"]
    params = [upload_id]
    if search:
        where.append("(raw_line LIKE ? OR username LIKE ? OR source_ip LIKE ?)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]
    if event_type:
        where.append("event_type = ?")
        params.append(event_type)
    if ip:
        where.append("source_ip = ?")
        params.append(ip)

    where_clause = " AND ".join(where)
    total = query_one(f"SELECT COUNT(*) as c FROM parsed_events WHERE {where_clause}", params)["c"]

    rows = query_all(
        f"SELECT * FROM parsed_events WHERE {where_clause} ORDER BY {sort} {direction} "
        f"LIMIT ? OFFSET ?",
        params + [page_size, (page - 1) * page_size],
    )
    return jsonify({"total": total, "page": page, "page_size": page_size, "events": rows})


@logs_bp.route("/<int:upload_id>/tail", methods=["GET"])
def tail_log(upload_id):
    with _TAIL_LOCK:
        return _tail(upload_id)


def _tail(upload_id):
    """Lightweight 'tail -f' style polling endpoint: returns any lines
    appended to the source file since the last poll, parsed and analyzed
    on the fly. The frontend polls this every few seconds."""
    row = query_one("SELECT * FROM uploaded_logs WHERE id=?", (upload_id,))
    if not row:
        return jsonify({"error": "Upload not found"}), 404

    path = row["stored_path"]
    if not os.path.exists(path):
        return jsonify({"error": "Source file no longer available"}), 404

    if row["status"] != "parsed":
        return jsonify({"new_events": [], "new_alerts": []})

    offset = row["size_bytes"] or 0
    with open(path, "rb") as f:
        header = f.readline()
        f.seek(offset)
        chunk = f.read()

    # Only consume complete lines; a half-written line waits for the next poll.
    chunk = chunk[:chunk.rfind(b"\n") + 1]
    if not chunk:
        return jsonify({"new_events": [], "new_alerts": []})
    execute("UPDATE uploaded_logs SET size_bytes=? WHERE id=?",
            (offset + len(chunk), upload_id), commit=True)

    # CSV parsing needs the column names from the top of the file.
    if row["filename"].lower().endswith(".csv"):
        chunk = header + chunk
    new_text = chunk.decode("utf-8", errors="ignore")

    log_type, events = parse_log_file(new_text, row["filename"])
    if events:
        _persist_events(upload_id, log_type or row["log_type"], events)
        alerts, profiles = analyze_events(events)
        _persist_alerts(upload_id, alerts)
        _persist_attacker_profiles(profiles)
    else:
        alerts = []

    return jsonify({"new_events": events, "new_alerts": alerts})
