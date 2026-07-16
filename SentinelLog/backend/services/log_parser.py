"""
log_parser.py
-------------
Auto-detects the format of an uploaded log file and parses it into a
normalized list of event dicts:

    {
        "log_type":   "ssh" | "windows" | "apache" | "nginx" | "custom" | "unknown",
        "raw_line":   original text,
        "event_time": ISO8601 string or None,
        "source_ip":  str or None,
        "username":   str or None,
        "event_type": "login_failed" | "login_success" | "http_request" | ...,
        "event_id":   windows event id / http status code / None,
        "extra":      dict of any additional fields,
    }

No user configuration is required for the built-in formats. A
CUSTOM_PATTERNS list is provided as an extension point for user-supplied
regexes (feature #5 "Custom Application Logs" in the spec).
"""

import re
import csv
import io
from datetime import datetime

# ---------------------------------------------------------------------------
# Custom, user-configurable regex patterns.
# Each entry: (name, compiled_regex, group_map) where group_map tells the
# parser which named regex groups map to which normalized field.
# Populate this list at runtime (e.g. from a settings table) to support
# arbitrary application logs without touching this file.
# ---------------------------------------------------------------------------
CUSTOM_PATTERNS = []


# ---------------------------------------------------------------------------
# Built-in format signatures used for auto-detection.
# We sample the first N non-empty lines of a file and score each format;
# whichever format matches the most lines wins.
# ---------------------------------------------------------------------------
SSH_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?P<result>Failed|Accepted)\s+password\s+for\s+(invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)

APACHE_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})'
)

NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+-\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})'
)

NGINX_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]"
)

WINDOWS_IMPORTANT_EVENT_IDS = {"4624", "4625", "4634", "4648", "4672"}
WINDOWS_EVENT_MEANING = {
    "4624": "login_success",
    "4625": "login_failed",
    "4634": "logoff",
    "4648": "explicit_credential_logon",
    "4672": "special_privileges_assigned",
}


def _sample_lines(text, n=200):
    lines = [l for l in text.splitlines() if l.strip()]
    return lines[:n], lines


def detect_log_type(text, filename=""):
    """Return one of: ssh, windows, apache, nginx, custom, unknown."""
    sample, _ = _sample_lines(text)
    if not sample:
        return "unknown"

    # Windows exports are typically CSV with an EventID-ish column, or the
    # filename itself hints at it.
    if filename.lower().endswith(".csv") or _looks_like_windows_csv(sample):
        return "windows"

    scores = {
        "ssh": sum(1 for l in sample if SSH_RE.search(l)),
        "apache": sum(1 for l in sample if APACHE_RE.search(l)),
        "nginx": sum(1 for l in sample if NGINX_ACCESS_RE.search(l) or NGINX_ERROR_RE.search(l)),
    }

    for name, pattern, _ in CUSTOM_PATTERNS:
        scores[name] = sum(1 for l in sample if pattern.search(l))

    best_type, best_score = max(scores.items(), key=lambda kv: kv[1])
    if best_score == 0:
        return "unknown"
    # Require at least a small fraction of lines to actually match.
    if best_score / len(sample) < 0.05:
        return "unknown"
    return best_type if best_type not in dict((n, None) for n, _, _ in CUSTOM_PATTERNS) else "custom"


def _looks_like_windows_csv(sample_lines):
    header = sample_lines[0].lower()
    tokens = ["eventid", "event id", "keywords", "logon type", "account name", "task category"]
    return any(t in header for t in tokens)


def _normalize_month_day_time(month, day, time_str, year=None):
    try:
        year = year or datetime.now().year
        dt = datetime.strptime(f"{year} {month} {int(day):02d} {time_str}", "%Y %b %d %H:%M:%S")
        return dt.isoformat()
    except Exception:
        return None


def _normalize_apache_time(time_str):
    # e.g. 12/Jul/2025:10:33:02 +0000  OR the simplified 12/Jul/2025 seen in the spec
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y"):
        try:
            return datetime.strptime(time_str, fmt).isoformat()
        except Exception:
            continue
    return None


def parse_ssh(lines):
    events = []
    for line in lines:
        m = SSH_RE.search(line)
        if not m:
            continue
        result = m.group("result")
        events.append({
            "log_type": "ssh",
            "raw_line": line,
            "event_time": _normalize_month_day_time(m.group("month"), m.group("day"), m.group("time")),
            "source_ip": m.group("ip"),
            "username": m.group("user"),
            "event_type": "login_success" if result == "Accepted" else "login_failed",
            "event_id": None,
            "extra": {"port": m.group("port")},
        })
    return events


def parse_apache_or_nginx(lines, log_type):
    events = []
    pattern = APACHE_RE if log_type == "apache" else NGINX_ACCESS_RE
    for line in lines:
        m = pattern.search(line)
        if m:
            status = m.group("status")
            events.append({
                "log_type": log_type,
                "raw_line": line,
                "event_time": _normalize_apache_time(m.group("time")),
                "source_ip": m.group("ip"),
                "username": None,
                "event_type": "login_failed" if status == "401" else "http_request",
                "event_id": status,
                "extra": {"method": m.group("method"), "path": m.group("path")},
            })
            continue
        if log_type == "nginx":
            em = NGINX_ERROR_RE.search(line)
            if em:
                events.append({
                    "log_type": "nginx",
                    "raw_line": line,
                    "event_time": None,
                    "source_ip": None,
                    "username": None,
                    "event_type": f"error_{em.group('level')}",
                    "event_id": None,
                    "extra": {},
                })
    return events


def parse_windows_csv(text):
    """
    Expects an exported Windows Security log in CSV form with at minimum an
    EventID-like column. Column names are matched case-insensitively and
    loosely so exports from Event Viewer / PowerShell / Wazuh all work.
    """
    events = []
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return events

    field_map = {f.lower().strip(): f for f in reader.fieldnames}

    def pick(row, *candidates):
        for c in candidates:
            key = field_map.get(c)
            if key and row.get(key):
                return row.get(key)
        return None

    for row in reader:
        event_id = pick(row, "eventid", "event id", "id")
        if event_id is None:
            continue
        event_id = str(event_id).strip()
        if event_id not in WINDOWS_IMPORTANT_EVENT_IDS:
            # still record it, but classify generically
            event_type = "windows_event"
        else:
            event_type = WINDOWS_EVENT_MEANING[event_id]

        raw_time = pick(row, "timecreated", "time created", "date and time", "date", "timestamp")
        ip = pick(row, "ipaddress", "ip address", "source network address", "source ip", "network address")
        user = pick(row, "accountname", "account name", "targetusername", "target user name", "user")

        events.append({
            "log_type": "windows",
            "raw_line": ",".join(row.values()),
            "event_time": raw_time,
            "source_ip": ip,
            "username": user,
            "event_type": event_type,
            "event_id": event_id,
            "extra": {k: v for k, v in row.items()},
        })
    return events


def parse_custom(lines, name, pattern, group_map):
    events = []
    for line in lines:
        m = pattern.search(line)
        if not m:
            continue
        gd = m.groupdict()
        events.append({
            "log_type": "custom",
            "raw_line": line,
            "event_time": gd.get(group_map.get("event_time")),
            "source_ip": gd.get(group_map.get("source_ip")),
            "username": gd.get(group_map.get("username")),
            "event_type": gd.get(group_map.get("event_type")) or "custom_event",
            "event_id": gd.get(group_map.get("event_id")),
            "extra": gd,
        })
    return events


def parse_log_file(text, filename=""):
    """
    Main entry point. Returns (log_type, events).
    """
    log_type = detect_log_type(text, filename)
    _, all_lines = _sample_lines(text, n=10 ** 9)

    if log_type == "ssh":
        return log_type, parse_ssh(all_lines)
    if log_type in ("apache", "nginx"):
        return log_type, parse_apache_or_nginx(all_lines, log_type)
    if log_type == "windows":
        return log_type, parse_windows_csv(text)
    for name, pattern, group_map in CUSTOM_PATTERNS:
        if name == log_type:
            return "custom", parse_custom(all_lines, name, pattern, group_map)
    return "unknown", []
