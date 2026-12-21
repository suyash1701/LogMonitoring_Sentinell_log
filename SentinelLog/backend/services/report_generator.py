"""
report_generator.py
--------------------
Produces the two deliverables analysts actually take out of a SIEM:
  - A polished PDF incident report (ReportLab)
  - A raw CSV export of parsed events, for further analysis in Excel/etc.

Note on library choice: the project spec allows either FPDF2 or ReportLab
for PDF generation. ReportLab is used here.
"""

import csv
import os
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
)

DARK_NAVY = colors.HexColor("#0a0e14")
CYAN = colors.HexColor("#22d3ee")
CRITICAL = colors.HexColor("#d32f2f")
HIGH = colors.HexColor("#f57c00")
MEDIUM = colors.HexColor("#eab308")
LOW = colors.HexColor("#388e3c")
MUTED = colors.HexColor("#64748b")
LIGHT_ROW = colors.HexColor("#f0f4f8")

SEVERITY_COLORS = {"critical": CRITICAL, "high": HIGH, "medium": MEDIUM, "low": LOW}

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="SLTitle", fontSize=20, textColor=DARK_NAVY, fontName="Helvetica-Bold", spaceAfter=2))
styles.add(ParagraphStyle(name="SLSubtitle", fontSize=9, textColor=MUTED, spaceAfter=14))
styles.add(ParagraphStyle(name="SLSection", fontSize=13, textColor=DARK_NAVY, fontName="Helvetica-Bold",
                           spaceBefore=14, spaceAfter=6))
styles.add(ParagraphStyle(name="SLBody", fontSize=10, textColor=colors.HexColor("#1e1e1e"), leading=14))
styles.add(ParagraphStyle(name="SLAlertTitle", fontSize=10.5, fontName="Helvetica-Bold", spaceAfter=1))
styles.add(ParagraphStyle(name="SLAlertDesc", fontSize=9, textColor=colors.HexColor("#333333"), spaceAfter=8, leading=12))
styles.add(ParagraphStyle(name="SLFooter", fontSize=7.5, textColor=MUTED))


def _header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(DARK_NAVY)
    canvas.rect(0, A4[1] - 24 * mm, A4[0], 24 * mm, fill=1, stroke=0)
    canvas.setFillColor(CYAN)
    canvas.setFont("Helvetica-Bold", 15)
    canvas.drawString(18 * mm, A4[1] - 13 * mm, "SentinelLog - Security Incident Report")
    canvas.setFillColor(colors.HexColor("#94a3b8"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(18 * mm, A4[1] - 19 * mm, datetime.now().strftime("Generated %Y-%m-%d %H:%M"))
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica-Oblique", 8)
    canvas.drawCentredString(A4[0] / 2, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf_report(summary, alerts, attacker_profiles, output_path):
    """
    summary: dict with total_logs, failed_logins, successful_logins,
             unique_attackers, countries, threat_level, alert_count, malicious_ips
    alerts: list of alert dicts, ideally sorted by severity desc
    attacker_profiles: list of attacker profile dicts, sorted by threat_score desc
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        topMargin=32 * mm, bottomMargin=18 * mm, leftMargin=18 * mm, rightMargin=18 * mm,
    )
    story = []
    threat_level = summary.get("threat_level", "unknown").upper()

    # --- Executive Summary --------------------------------------------------
    story.append(Paragraph("Executive Summary", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        f"This report summarizes log activity and detected threats for the analyzed upload. "
        f"Overall assessed threat level: <b>{threat_level}</b>. "
        f"{summary.get('alert_count', 0)} alert(s) were generated across "
        f"{summary.get('unique_attackers', 0)} unique attacking IP address(es) originating from "
        f"{summary.get('countries', 0)} distinct countries.",
        styles["SLBody"],
    ))

    # --- Attack Statistics ---------------------------------------------------
    story.append(Paragraph("Attack Statistics", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 6))
    stats_rows = [["Metric", "Value"]] + [
        ["Total Log Events", str(summary.get("total_logs", 0))],
        ["Failed Logins", str(summary.get("failed_logins", 0))],
        ["Successful Logins", str(summary.get("successful_logins", 0))],
        ["Unique Attacker IPs", str(summary.get("unique_attackers", 0))],
        ["Countries Involved", str(summary.get("countries", 0))],
        ["Malicious IPs Flagged", str(summary.get("malicious_ips", 0))],
        ["Total Alerts", str(summary.get("alert_count", 0))],
    ]
    story.append(_styled_table(stats_rows, [90 * mm, 60 * mm]))

    # --- Risk Level -----------------------------------------------------------
    story.append(Paragraph("Risk Level", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        f"Overall incident risk level: <b>{threat_level}</b>. Risk levels (Low / Medium / High / Critical) "
        f"are derived from alert severity, attack volume, and behavioral indicators such as brute force, "
        f"credential stuffing, and success-after-failure patterns.",
        styles["SLBody"],
    ))

    # --- Top Attackers ----------------------------------------------------------
    story.append(Paragraph("Top Attackers", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 6))
    top = attacker_profiles[:15]
    attacker_rows = [["IP Address", "Country", "Attempts", "Score", "Classification"]] + [
        [a["ip"], a.get("country", "Unknown"), str(a.get("total_attempts", 0)),
         str(a.get("threat_score", 0)), a.get("classification", "clean")]
        for a in top
    ] or [["No attacker IPs recorded", "", "", "", ""]]
    story.append(_styled_table(attacker_rows, [40 * mm, 35 * mm, 25 * mm, 20 * mm, 30 * mm]))

    # --- Alerts -------------------------------------------------------------------
    story.append(PageBreak())
    story.append(Paragraph("Alerts", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 8))
    if not alerts:
        story.append(Paragraph("No alerts were generated for this upload.", styles["SLBody"]))
    for a in alerts[:60]:
        color = SEVERITY_COLORS.get(a["severity"], MUTED)
        title_style = ParagraphStyle("dyn_title", parent=styles["SLAlertTitle"], textColor=color)
        story.append(Paragraph(f"[{a['severity'].upper()}] {_esc(a['title'])}", title_style))
        story.append(Paragraph(_esc(a.get("description", "")), styles["SLAlertDesc"]))

    # --- Recommendations --------------------------------------------------------
    story.append(PageBreak())
    story.append(Paragraph("Recommendations", styles["SLSection"]))
    story.append(HRFlowable(width="100%", color=CYAN, thickness=1))
    story.append(Spacer(1, 6))
    for r in _recommendations(summary, alerts):
        story.append(Paragraph(f"&bull; {_esc(r)}", styles["SLBody"]))
    story.append(Spacer(1, 14))
    story.append(Paragraph(
        f"Report generated by SentinelLog on {datetime.now().isoformat(timespec='seconds')}.",
        styles["SLFooter"],
    ))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return output_path


def _styled_table(rows, col_widths):
    t = Table(rows, colWidths=col_widths)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK_NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_ROW]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


def _esc(text):
    return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _recommendations(summary, alerts):
    recs = []
    types = {a["alert_type"] for a in alerts}
    if "brute_force" in types:
        recs.append("Enable account lockout policies and rate-limiting on authentication endpoints.")
    if "password_spray" in types:
        recs.append("Enforce multi-factor authentication to blunt password spray attempts.")
    if "credential_stuffing" in types:
        recs.append("Deploy a web application firewall or bot-mitigation layer in front of login pages.")
    if "success_after_failure" in types:
        recs.append("Force password resets and review session activity for accounts flagged as possibly compromised.")
    if "distributed_attack" in types:
        recs.append("Consider geo-fencing or IP reputation blocking for the targeted account(s).")
    if summary.get("malicious_ips", 0) > 0:
        recs.append("Add confirmed malicious IPs to the blacklist and review firewall rules.")
    if not recs:
        recs.append("No high-priority remediation actions identified; continue routine monitoring.")
    recs.append("Retain logs for at least 90 days to support future incident investigations.")
    return recs


def generate_csv_export(events, output_path):
    """events: list of parsed_events rows (dicts)."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fieldnames = ["event_time", "log_type", "source_ip", "username", "event_type", "event_id", "raw_line"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for e in events:
            # Stop spreadsheet apps running log text as a formula.
            writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v
                             for k, v in e.items()})
    return output_path
