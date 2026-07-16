"""
routes/dashboard.py
--------------------
- GET /api/dashboard/summary/<upload_id>      headline stats for summary cards
- GET /api/dashboard/charts/<upload_id>       data for all Chart.js visuals
- GET /api/dashboard/alerts/<upload_id>       alert feed (filterable by severity)
- GET /api/dashboard/attackers/<upload_id>    attacker profile table + map markers
- GET /api/dashboard/heatmap/<upload_id>      hour-vs-day timeline heatmap matrix
"""

from collections import defaultdict
from datetime import datetime
import json

from flask import Blueprint, request, jsonify

from services.database import query_all, query_one
from services.geoip import get_coords
from services import risk_engine

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/summary/<int:upload_id>", methods=["GET"])
def summary(upload_id):
    total = query_one("SELECT COUNT(*) c FROM parsed_events WHERE upload_id=?", (upload_id,))["c"]
    failed = query_one(
        "SELECT COUNT(*) c FROM parsed_events WHERE upload_id=? AND event_type='login_failed'",
        (upload_id,))["c"]
    success = query_one(
        "SELECT COUNT(*) c FROM parsed_events WHERE upload_id=? AND event_type='login_success'",
        (upload_id,))["c"]

    ips = query_all(
        "SELECT DISTINCT source_ip FROM parsed_events WHERE upload_id=? AND source_ip IS NOT NULL",
        (upload_id,))
    ip_list = [r["source_ip"] for r in ips]

    profiles = query_all(
        "SELECT * FROM attacker_profiles WHERE ip IN ({})".format(
            ",".join("?" * len(ip_list))) if ip_list else "SELECT * FROM attacker_profiles WHERE 0",
        ip_list,
    )
    countries = {p["country"] for p in profiles if p.get("country") and p["country"] != "Internal/Private"}
    malicious = [p for p in profiles if p["classification"] in ("high_risk", "critical")]

    alerts = query_all("SELECT severity FROM alerts WHERE upload_id=?", (upload_id,))
    threat_level = risk_engine.overall_incident_risk(alerts)

    return jsonify({
        "total_logs": total,
        "failed_logins": failed,
        "successful_logins": success,
        "unique_attackers": len(ip_list),
        "countries": len(countries),
        "threat_level": threat_level,
        "alert_count": len(alerts),
        "malicious_ips": len(malicious),
    })


@dashboard_bp.route("/alerts/<int:upload_id>", methods=["GET"])
def alerts(upload_id):
    severity = request.args.get("severity")
    query = "SELECT * FROM alerts WHERE upload_id=?"
    params = [upload_id]
    if severity:
        query += " AND severity=?"
        params.append(severity)
    query += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 " \
             "WHEN 'medium' THEN 2 ELSE 3 END, created_at DESC"
    rows = query_all(query, params)
    for r in rows:
        r["meta"] = json.loads(r.pop("meta_json") or "{}")
    return jsonify(rows)


@dashboard_bp.route("/attackers/<int:upload_id>", methods=["GET"])
def attackers(upload_id):
    ips = [r["source_ip"] for r in query_all(
        "SELECT DISTINCT source_ip FROM parsed_events WHERE upload_id=? AND source_ip IS NOT NULL",
        (upload_id,))]
    if not ips:
        return jsonify([])
    placeholders = ",".join("?" * len(ips))
    rows = query_all(
        f"SELECT * FROM attacker_profiles WHERE ip IN ({placeholders}) ORDER BY threat_score DESC",
        ips,
    )
    for r in rows:
        r["usernames"] = json.loads(r.pop("usernames_json") or "[]")
        r["tags"] = json.loads(r.pop("tags_json") or "[]")
        lat, lng = get_coords(r.get("country") or "Unknown")
        r["lat"], r["lng"] = lat, lng
    return jsonify(rows)


@dashboard_bp.route("/charts/<int:upload_id>", methods=["GET"])
def charts(upload_id):
    events = query_all(
        "SELECT event_time, event_type, source_ip, username FROM parsed_events WHERE upload_id=?",
        (upload_id,))

    top_ips = defaultdict(int)
    top_users = defaultdict(int)
    hourly = defaultdict(int)
    daily = defaultdict(int)

    for e in events:
        if e["source_ip"]:
            top_ips[e["source_ip"]] += 1
        if e["username"]:
            top_users[e["username"]] += 1
        t = _parse(e["event_time"])
        if t:
            hourly[t.hour] += 1
            daily[t.strftime("%Y-%m-%d")] += 1

    risk_rows = query_all(
        "SELECT classification, COUNT(*) c FROM attacker_profiles WHERE ip IN "
        "(SELECT DISTINCT source_ip FROM parsed_events WHERE upload_id=? AND source_ip IS NOT NULL) "
        "GROUP BY classification", (upload_id,))

    return jsonify({
        "top_ips": sorted(top_ips.items(), key=lambda kv: -kv[1])[:10],
        "top_usernames": sorted(top_users.items(), key=lambda kv: -kv[1])[:10],
        "hourly_attacks": [{"hour": h, "count": hourly.get(h, 0)} for h in range(24)],
        "daily_attacks": sorted(daily.items()),
        "risk_distribution": {r["classification"]: r["c"] for r in risk_rows},
    })


@dashboard_bp.route("/heatmap/<int:upload_id>", methods=["GET"])
def heatmap(upload_id):
    events = query_all(
        "SELECT event_time FROM parsed_events WHERE upload_id=? AND event_type='login_failed'",
        (upload_id,))
    matrix = defaultdict(lambda: defaultdict(int))  # day_of_week -> hour -> count
    for e in events:
        t = _parse(e["event_time"])
        if t:
            matrix[t.weekday()][t.hour] += 1

    days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    grid = [[matrix[d].get(h, 0) for h in range(24)] for d in range(7)]
    return jsonify({"days": days, "hours": list(range(24)), "grid": grid})


def _parse(t):
    if not t:
        return None
    try:
        return datetime.fromisoformat(t)
    except Exception:
        return None
