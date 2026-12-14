from __future__ import annotations

from collections import Counter

from sqlalchemy.orm import Session

from app.models.threat_event import ThreatEvent
from app.services.lockdown_controller import get_security_state
from app.services.threat_event_filter import exclude_simulated_threat_events


def _severity(probability: int) -> str:
    if probability >= 85:
        return "CRITICAL"
    if probability >= 65:
        return "HIGH"
    if probability >= 35:
        return "MEDIUM"
    return "LOW"


def predict_threat(db: Session, telemetry: dict | None = None) -> dict:
    telemetry = telemetry or {}
    supplied_fields = {key for key, value in telemetry.items() if value is not None}
    recent = (
        exclude_simulated_threat_events(db.query(ThreatEvent))
        .order_by(ThreatEvent.created_at.desc())
        .limit(50)
        .all()
    )
    mode = get_security_state().get("mode", "MONITORING")
    has_observations = bool(recent or supplied_fields)
    if not has_observations:
        return {
            "available": False,
            "reason": "No non-simulated threat events or operator-supplied telemetry are available.",
            "prediction": "Insufficient data for a threat forecast",
            "probability_score": None,
            "score_kind": "unavailable",
            "severity": "UNAVAILABLE",
            "recommended_action": "Connect an observed telemetry source or provide explicit telemetry inputs.",
            "failed_logins": None,
            "suspicious_ips": None,
            "active_threats": None,
            "mode": mode,
            "prediction_cards": [],
            "source": None,
        }

    severity_counts = Counter(item.severity.lower() for item in recent)
    failed_logins = int(telemetry.get("failed_logins", severity_counts.get("high", 0) + severity_counts.get("critical", 0)))
    suspicious_ips = int(telemetry.get("suspicious_ips", len({item.source_ip for item in recent[:12] if item.source_ip})))
    active_threats = int(telemetry.get("active_threats", severity_counts.get("high", 0) + severity_counts.get("critical", 0)))

    probability = 0
    if failed_logins > 10:
        probability += 35
    if suspicious_ips >= 3:
        probability += 18
    if active_threats >= 5:
        probability += 18
    probability = min(99, probability)

    if failed_logins > 10:
        prediction = "Possible brute force activity based on supplied signals"
        action = "Review the authentication source and apply the organization’s verified access controls."
    elif suspicious_ips >= 4:
        prediction = "Distributed reconnaissance may be present in the supplied signals"
        action = "Review the observed source addresses and preserve the supporting records."
    elif active_threats >= 3:
        prediction = "Recorded threat activity may require further review"
        action = "Review the underlying alerts and supporting evidence."
    else:
        prediction = "No configured rule threshold was reached by the available signals"
        action = "Continue collecting telemetry; this rule result does not establish that the network is threat-free."

    return {
        "available": True,
        "reason": None,
        "prediction": prediction,
        "probability_score": probability,
        "score_kind": "local_rule_score_not_calibrated_probability",
        "severity": _severity(probability),
        "recommended_action": action,
        "failed_logins": failed_logins,
        "suspicious_ips": suspicious_ips,
        "active_threats": active_threats,
        "mode": mode,
        "source": "operator_supplied_telemetry" if supplied_fields else "non_simulated_threat_events",
        "method": "local_rule_thresholds",
        "prediction_cards": [
            {"title": "Failed Logins", "value": failed_logins, "hint": "Input or event-derived count; source is returned above"},
            {"title": "Suspicious IPs", "value": suspicious_ips, "hint": "Unique non-simulated event sources or explicit input"},
            {"title": "Rule Score", "value": probability, "hint": "Local threshold output, not model confidence"},
        ],
    }
