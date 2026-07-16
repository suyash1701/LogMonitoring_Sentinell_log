"""
routes/reports.py
------------------
- POST /api/reports/<upload_id>/pdf   generate + return a PDF incident report
- POST /api/reports/<upload_id>/csv   generate + return a CSV export of events
"""

import os
import json
from datetime import datetime

from flask import Blueprint, jsonify, send_file, current_app

from services.database import query_all, query_one, execute
from services.report_generator import generate_pdf_report, generate_csv_export
from services import risk_engine

reports_bp = Blueprint("reports", __name__)


def _gather_report_data(upload_id):
    total = query_one("SELECT COUNT(*) c FROM parsed_events WHERE upload_id=?", (upload_id,))["c"]
    failed = query_one(
        "SELECT COUNT(*) c FROM parsed_events WHERE upload_id=? AND event_type='login_failed'",
        (upload_id,))["c"]
    success = query_one(
        "SELECT COUNT(*) c FROM parsed_events WHERE upload_id=? AND event_type='login_success'",
        (upload_id,))["c"]
    ips = [r["source_ip"] for r in query_all(
        "SELECT DISTINCT source_ip FROM parsed_events WHERE upload_id=? AND source_ip IS NOT NULL",
        (upload_id,))]

    profiles = []
    if ips:
        placeholders = ",".join("?" * len(ips))
        profiles = query_all(
            f"SELECT * FROM attacker_profiles WHERE ip IN ({placeholders}) ORDER BY threat_score DESC",
            ips,
        )
    countries = {p["country"] for p in profiles if p.get("country") and p["country"] != "Internal/Private"}
    malicious = [p for p in profiles if p["classification"] in ("high_risk", "critical")]

    alerts = query_all(
        "SELECT * FROM alerts WHERE upload_id=? ORDER BY "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END",
        (upload_id,))

    summary = {
        "total_logs": total,
        "failed_logins": failed,
        "successful_logins": success,
        "unique_attackers": len(ips),
        "countries": len(countries),
        "threat_level": risk_engine.overall_incident_risk(alerts),
        "alert_count": len(alerts),
        "malicious_ips": len(malicious),
    }
    return summary, alerts, profiles


@reports_bp.route("/<int:upload_id>/pdf", methods=["POST", "GET"])
def pdf_report(upload_id):
    upload = query_one("SELECT * FROM uploaded_logs WHERE id=?", (upload_id,))
    if not upload:
        return jsonify({"error": "Upload not found"}), 404

    summary, alerts, profiles = _gather_report_data(upload_id)
    filename = f"SentinelLog_Report_{upload_id}_{datetime.now().strftime('%Y%m%d%H%M%S')}.pdf"
    output_path = os.path.join(current_app.config["REPORT_DIR"], filename)
    generate_pdf_report(summary, alerts, profiles, output_path)

    execute(
        "INSERT INTO generated_reports (report_type, filename, upload_id) VALUES ('pdf', ?, ?)",
        (filename, upload_id), commit=True,
    )
    return send_file(output_path, as_attachment=True, download_name=filename)


@reports_bp.route("/<int:upload_id>/csv", methods=["POST", "GET"])
def csv_report(upload_id):
    upload = query_one("SELECT * FROM uploaded_logs WHERE id=?", (upload_id,))
    if not upload:
        return jsonify({"error": "Upload not found"}), 404

    events = query_all(
        "SELECT event_time, log_type, source_ip, username, event_type, event_id, raw_line "
        "FROM parsed_events WHERE upload_id=? ORDER BY event_time", (upload_id,))
    filename = f"SentinelLog_Export_{upload_id}_{datetime.now().strftime('%Y%m%d%H%M%S')}.csv"
    output_path = os.path.join(current_app.config["REPORT_DIR"], filename)
    generate_csv_export(events, output_path)

    execute(
        "INSERT INTO generated_reports (report_type, filename, upload_id) VALUES ('csv', ?, ?)",
        (filename, upload_id), commit=True,
    )
    return send_file(output_path, as_attachment=True, download_name=filename)
