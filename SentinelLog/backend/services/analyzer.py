"""
analyzer.py
-----------
The detection engine. Takes normalized events (as produced by log_parser)
for a single upload and runs every detection rule against them, producing:

  - a list of alert dicts (ready to insert into `alerts`)
  - a dict of per-IP attacker rollups (ready to upsert into `attacker_profiles`)

Every rule is implemented as its own function operating on the same
in-memory event list so new rules can be added independently. Thresholds
are configurable constants at the top of the file.
"""

from collections import defaultdict
from datetime import datetime, timedelta
import json

# --------------------------------------------------------------------------
# Tunable thresholds
# --------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 100          # failed attempts from one IP
REPEATED_IP_THRESHOLD = 20           # attempts from one IP to flag as "repeated"
PASSWORD_SPRAY_MIN_USERS = 5         # same password against N+ usernames
CREDENTIAL_STUFFING_MIN_USERS = 10   # distinct usernames from one IP, short window
CREDENTIAL_STUFFING_WINDOW_MIN = 10  # minutes
BOT_INTERVAL_SECONDS = 1.0           # attempts faster than this = bot-like
DISTRIBUTED_ATTACK_MIN_IPS = 5       # one username targeted from N+ IPs
BUSINESS_HOURS_START = 9
BUSINESS_HOURS_END = 18

SUSPICIOUS_USERNAMES = {
    "root", "admin", "administrator", "guest", "test", "sudo",
    "service", "backup",
}
PRIVILEGED_TERMS = {"root", "sudo", "administrator", "admin"}
SERVICE_ACCOUNT_TERMS = {"service", "daemon", "system", "svc", "backup"}


def _parse_time(t):
    if not t:
        return None
    try:
        return datetime.fromisoformat(t)
    except Exception:
        for fmt in ("%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
            try:
                return datetime.strptime(t, fmt)
            except Exception:
                continue
    return None


def analyze_events(events):
    """
    events: list of normalized event dicts (see log_parser docstring)
    returns: (alerts: list[dict], attacker_profiles: dict[ip -> dict])
    """
    alerts = []

    by_ip = defaultdict(list)
    by_user = defaultdict(list)
    for e in events:
        if e.get("source_ip"):
            by_ip[e["source_ip"]].append(e)
        if e.get("username"):
            by_user[e["username"]].append(e)

    alerts += _detect_brute_force(by_ip)
    alerts += _detect_repeated_ip(by_ip)
    alerts += _detect_password_spray(events)
    alerts += _detect_credential_stuffing(by_ip)
    alerts += _detect_success_after_failure(by_ip)
    alerts += _detect_privilege_escalation(events)
    alerts += _detect_service_account_abuse(events)
    alerts += _detect_bot_activity(by_ip)
    alerts += _detect_distributed_attack(by_user)
    alerts += _detect_after_hours(events)
    alerts += _detect_suspicious_usernames(events)

    profiles = _build_attacker_profiles(by_ip, alerts)
    return alerts, profiles


def _mk_alert(alert_type, severity, title, description, ip=None, username=None, event_time=None, meta=None):
    return {
        "alert_type": alert_type,
        "severity": severity,
        "title": title,
        "description": description,
        "source_ip": ip,
        "username": username,
        "event_time": event_time,
        "meta_json": json.dumps(meta or {}),
    }


# --------------------------------------------------------------------------
# Individual detection rules
# --------------------------------------------------------------------------

def _detect_brute_force(by_ip):
    alerts = []
    for ip, evs in by_ip.items():
        failed = [e for e in evs if e["event_type"] == "login_failed"]
        if len(failed) >= BRUTE_FORCE_THRESHOLD:
            alerts.append(_mk_alert(
                "brute_force", "critical",
                f"Brute force attack from {ip}",
                f"{len(failed)} failed login attempts detected from {ip}, exceeding the "
                f"{BRUTE_FORCE_THRESHOLD}-attempt threshold.",
                ip=ip, meta={"failed_count": len(failed)},
            ))
    return alerts


def _detect_repeated_ip(by_ip):
    alerts = []
    for ip, evs in by_ip.items():
        auth_events = [e for e in evs if e["event_type"] in ("login_failed", "login_success")]
        if len(auth_events) >= REPEATED_IP_THRESHOLD:
            alerts.append(_mk_alert(
                "repeated_ip", "medium",
                f"Excessive authentication attempts from {ip}",
                f"{ip} generated {len(auth_events)} authentication attempts, well above normal "
                f"single-user activity.",
                ip=ip, meta={"attempt_count": len(auth_events)},
            ))
    return alerts


def _detect_password_spray(events):
    """Heuristic: since raw logs rarely capture the attempted password, we
    approximate 'password spray' as: one IP failing logins against many
    distinct usernames within a short window, each username tried only a
    handful of times (as opposed to credential stuffing's much larger
    username count). Extend with the actual password field if the log
    source captures it (custom logs can map it via `extra`)."""
    alerts = []
    by_ip_time = defaultdict(list)
    for e in events:
        if e["event_type"] == "login_failed" and e.get("source_ip") and e.get("username"):
            by_ip_time[e["source_ip"]].append(e)

    for ip, evs in by_ip_time.items():
        usernames = {e["username"] for e in evs}
        if len(usernames) >= PASSWORD_SPRAY_MIN_USERS:
            attempts_per_user = len(evs) / max(len(usernames), 1)
            if attempts_per_user <= 3:  # low attempts per user = spraying, not brute force
                alerts.append(_mk_alert(
                    "password_spray", "high",
                    f"Possible password spray from {ip}",
                    f"{ip} attempted logins against {len(usernames)} distinct usernames "
                    f"with very few attempts per account, a pattern consistent with password spraying.",
                    ip=ip, meta={"usernames": sorted(usernames)[:50]},
                ))
    return alerts


def _detect_credential_stuffing(by_ip):
    alerts = []
    for ip, evs in by_ip.items():
        timed = [(_parse_time(e["event_time"]), e) for e in evs if e.get("username")]
        timed = [(t, e) for t, e in timed if t is not None]
        timed.sort(key=lambda x: x[0])
        if not timed:
            usernames = {e["username"] for e in evs if e.get("username")}
            if len(usernames) >= CREDENTIAL_STUFFING_MIN_USERS:
                alerts.append(_mk_alert(
                    "credential_stuffing", "high",
                    f"Possible credential stuffing from {ip}",
                    f"{ip} attempted {len(usernames)} distinct usernames.",
                    ip=ip, meta={"unique_usernames": len(usernames)},
                ))
            continue

        window = timedelta(minutes=CREDENTIAL_STUFFING_WINDOW_MIN)
        start_idx = 0
        for end_idx in range(len(timed)):
            while timed[end_idx][0] - timed[start_idx][0] > window:
                start_idx += 1
            window_slice = timed[start_idx:end_idx + 1]
            usernames = {e["username"] for _, e in window_slice}
            if len(usernames) >= CREDENTIAL_STUFFING_MIN_USERS:
                alerts.append(_mk_alert(
                    "credential_stuffing", "high",
                    f"Credential stuffing from {ip}",
                    f"{ip} attempted {len(usernames)} distinct usernames within a "
                    f"{CREDENTIAL_STUFFING_WINDOW_MIN}-minute window.",
                    ip=ip, event_time=window_slice[-1][0].isoformat(),
                    meta={"unique_usernames": len(usernames)},
                ))
                break  # one alert per IP is enough
    return alerts


def _detect_success_after_failure(by_ip):
    alerts = []
    for ip, evs in by_ip.items():
        timed = [(_parse_time(e["event_time"]), e) for e in evs]
        timed = [(t, e) for t, e in timed if t is not None]
        timed.sort(key=lambda x: x[0])
        fail_streak = 0
        for t, e in timed:
            if e["event_type"] == "login_failed":
                fail_streak += 1
            elif e["event_type"] == "login_success":
                if fail_streak >= 3:
                    alerts.append(_mk_alert(
                        "success_after_failure", "critical",
                        f"Possible account compromise: {ip}",
                        f"{fail_streak} failed logins from {ip} were immediately followed by a "
                        f"successful login for user '{e.get('username')}'. Treat this account as "
                        f"potentially compromised.",
                        ip=ip, username=e.get("username"), event_time=t.isoformat(),
                        meta={"fail_streak": fail_streak},
                    ))
                fail_streak = 0
    return alerts


def _detect_privilege_escalation(events):
    alerts = []
    seen = set()
    for e in events:
        uname = (e.get("username") or "").lower()
        if uname in PRIVILEGED_TERMS and e["event_type"] in ("login_failed", "login_success",
                                                              "special_privileges_assigned"):
            key = (e.get("source_ip"), uname, e["event_type"])
            if key in seen:
                continue
            seen.add(key)
            alerts.append(_mk_alert(
                "privilege_escalation", "high",
                f"Privileged account activity: {uname}",
                f"Login activity involving privileged account '{uname}' detected from "
                f"{e.get('source_ip', 'unknown IP')}.",
                ip=e.get("source_ip"), username=uname, event_time=e.get("event_time"),
            ))
    return alerts


def _detect_service_account_abuse(events):
    alerts = []
    seen = set()
    for e in events:
        uname = (e.get("username") or "").lower()
        if any(term in uname for term in SERVICE_ACCOUNT_TERMS) and e["event_type"] == "login_failed":
            key = (e.get("source_ip"), uname)
            if key in seen:
                continue
            seen.add(key)
            alerts.append(_mk_alert(
                "service_account_abuse", "medium",
                f"Service account targeted: {uname}",
                f"Unexpected login attempt against service/system account '{uname}' from "
                f"{e.get('source_ip', 'unknown IP')}.",
                ip=e.get("source_ip"), username=uname, event_time=e.get("event_time"),
            ))
    return alerts


def _detect_bot_activity(by_ip):
    alerts = []
    for ip, evs in by_ip.items():
        timed = sorted([_parse_time(e["event_time"]) for e in evs if _parse_time(e["event_time"])])
        if len(timed) < 3:
            continue
        fast_count = sum(
            1 for i in range(1, len(timed))
            if (timed[i] - timed[i - 1]).total_seconds() < BOT_INTERVAL_SECONDS
        )
        if fast_count >= 3:
            alerts.append(_mk_alert(
                "bot_activity", "medium",
                f"Bot-like activity from {ip}",
                f"{ip} made {fast_count} login attempts less than {BOT_INTERVAL_SECONDS:.0f} second(s) "
                f"apart, consistent with automated/scripted activity.",
                ip=ip, meta={"fast_attempt_count": fast_count},
            ))
    return alerts


def _detect_distributed_attack(by_user):
    alerts = []
    for user, evs in by_user.items():
        ips = {e["source_ip"] for e in evs if e.get("source_ip")}
        if len(ips) >= DISTRIBUTED_ATTACK_MIN_IPS:
            alerts.append(_mk_alert(
                "distributed_attack", "high",
                f"Distributed attack targeting '{user}'",
                f"Account '{user}' was targeted from {len(ips)} distinct IP addresses, "
                f"indicating a coordinated/distributed attack.",
                username=user, meta={"ip_count": len(ips), "ips": sorted(ips)[:50]},
            ))
    return alerts


def _detect_after_hours(events):
    alerts = []
    seen = set()
    for e in events:
        t = _parse_time(e.get("event_time"))
        if not t or e["event_type"] != "login_success":
            continue
        if t.hour < BUSINESS_HOURS_START or t.hour >= BUSINESS_HOURS_END:
            key = (e.get("source_ip"), e.get("username"), t.date())
            if key in seen:
                continue
            seen.add(key)
            alerts.append(_mk_alert(
                "after_hours_login", "low",
                f"After-hours login: {e.get('username', 'unknown')}",
                f"Successful login for '{e.get('username')}' from {e.get('source_ip')} occurred at "
                f"{t.strftime('%H:%M')}, outside business hours "
                f"({BUSINESS_HOURS_START}:00-{BUSINESS_HOURS_END}:00).",
                ip=e.get("source_ip"), username=e.get("username"), event_time=t.isoformat(),
            ))
    return alerts


def _detect_suspicious_usernames(events):
    alerts = []
    seen = set()
    for e in events:
        uname = (e.get("username") or "").lower()
        if uname in SUSPICIOUS_USERNAMES and e["event_type"] == "login_failed":
            key = (e.get("source_ip"), uname)
            if key in seen:
                continue
            seen.add(key)
            alerts.append(_mk_alert(
                "suspicious_username", "low",
                f"Suspicious username targeted: {uname}",
                f"Failed login attempt using commonly-targeted username '{uname}' from "
                f"{e.get('source_ip', 'unknown IP')}.",
                ip=e.get("source_ip"), username=uname, event_time=e.get("event_time"),
            ))
    return alerts


# --------------------------------------------------------------------------
# Attacker profile rollup
# --------------------------------------------------------------------------

def _build_attacker_profiles(by_ip, alerts):
    profiles = {}
    alert_ips = defaultdict(list)
    for a in alerts:
        if a.get("source_ip"):
            alert_ips[a["source_ip"]].append(a["alert_type"])

    for ip, evs in by_ip.items():
        failed = [e for e in evs if e["event_type"] == "login_failed"]
        success = [e for e in evs if e["event_type"] == "login_success"]
        usernames = sorted({e["username"] for e in evs if e.get("username")})
        times = sorted([_parse_time(e["event_time"]) for e in evs if _parse_time(e["event_time"])])

        tags = sorted(set(alert_ips.get(ip, [])))
        behavior_score = _behavior_score(len(failed), len(success), len(usernames), tags)

        profiles[ip] = {
            "ip": ip,
            "total_attempts": len(evs),
            "failed_attempts": len(failed),
            "success_attempts": len(success),
            "unique_usernames": len(usernames),
            "usernames_json": json.dumps(usernames[:100]),
            "first_seen": times[0].isoformat() if times else None,
            "last_seen": times[-1].isoformat() if times else None,
            "behavior_score": behavior_score,
            "threat_score": behavior_score,  # equal to behavior_score until threat intel is enabled
            "classification": _classify(behavior_score),
            "tags_json": json.dumps(tags),
        }
    return profiles


def _behavior_score(failed, success, unique_usernames, tags):
    """A 0-100 score derived purely from local log behavior. This is
    intentionally separate from the future threat-intelligence blend
    (see risk_engine.py) so the system produces useful risk scores even
    before AbuseIPDB/IPQualityScore/VirusTotal integration is enabled."""
    score = 0
    score += min(failed, 200) * 0.25          # up to 50 points from volume
    score += 15 if "brute_force" in tags else 0
    score += 12 if "credential_stuffing" in tags else 0
    score += 12 if "password_spray" in tags else 0
    score += 15 if "success_after_failure" in tags else 0
    score += 8 if "distributed_attack" in tags else 0
    score += 5 if "bot_activity" in tags else 0
    score += 5 if unique_usernames >= 10 else 0
    return round(min(score, 100), 1)


def _classify(score):
    if score >= 75:
        return "critical"
    if score >= 51:
        return "high_risk"
    if score >= 26:
        return "suspicious"
    return "clean"
