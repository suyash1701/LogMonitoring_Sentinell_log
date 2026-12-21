"""
risk_engine.py
---------------
Turns raw signals (local log behavior + external threat intelligence) into
a single 0-100 threat score and a classification label, and turns alert
severities into an overall incident risk level.

Threat Intelligence weighting (per project spec):
    AbuseIPDB       40%
    IPQualityScore  35%
    VirusTotal      25%

IMPORTANT: Threat Intelligence integration is currently DISABLED (per
explicit instruction — see backend/services/threat_intel.py). Until it is
turned on, `combine_scores()` simply returns the local behavior score
unchanged, so the rest of the system (alerts, dashboard, reports) is fully
usable today and will seamlessly pick up real threat-intel data the moment
that module is switched on — no other code needs to change.
"""

ABUSEIPDB_WEIGHT = 0.40
IPQS_WEIGHT = 0.35
VIRUSTOTAL_WEIGHT = 0.25

CLASSIFICATION_BANDS = (
    (75, 100, "critical"),
    (51, 74, "high_risk"),
    (26, 50, "suspicious"),
    (0, 25, "clean"),
)

ALERT_SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def classify(score):
    for lo, hi, label in CLASSIFICATION_BANDS:
        if lo <= score <= hi:
            return label
    return "clean"


def combine_scores(behavior_score, threat_intel=None):
    """
    behavior_score: 0-100 float from analyzer.py (local log-derived score)
    threat_intel:   optional dict {"abuseipdb": 0-100, "ipqs": 0-100, "virustotal": 0-100}
                     Left as None while Threat Intelligence integration is disabled.

    Returns (final_score: float, classification: str)
    """
    if not threat_intel:
        score = behavior_score
    else:
        ti_score = (
            threat_intel.get("abuseipdb", 0) * ABUSEIPDB_WEIGHT +
            threat_intel.get("ipqs", 0) * IPQS_WEIGHT +
            threat_intel.get("virustotal", 0) * VIRUSTOTAL_WEIGHT
        )
        # Blend local behavior evidence with external reputation, weighting
        # each equally so a clean IP with terrible local behavior still
        # surfaces as risky, and vice versa.
        score = round((behavior_score + ti_score) / 2, 1)

    return score, classify(score)


def overall_incident_risk(alerts):
    """Roll a list of alert dicts up into a single headline risk level for
    a dashboard summary card."""
    if not alerts:
        return "low"
    weight = max(ALERT_SEVERITY_WEIGHT.get(a["severity"], 1) for a in alerts)
    critical_count = sum(1 for a in alerts if a["severity"] == "critical")
    if weight >= 4 and critical_count >= 1:
        return "critical"
    if weight >= 3:
        return "high"
    if weight >= 2:
        return "medium"
    return "low"
