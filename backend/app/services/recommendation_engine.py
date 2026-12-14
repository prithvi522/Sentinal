from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.threat_event import ThreatEvent
from app.services.lockdown_controller import get_security_state
from app.services.threat_event_filter import exclude_simulated_threat_events


def build_recommendations(db: Session, telemetry: dict | None = None) -> dict:
    telemetry = telemetry or {}
    supplied_fields = {key for key, value in telemetry.items() if value is not None}
    risk_score = telemetry.get("risk_score")
    risk_score = int(risk_score) if risk_score is not None else None
    recent_threats = exclude_simulated_threat_events(db.query(ThreatEvent)).order_by(ThreatEvent.created_at.desc()).limit(25).all()
    high_threats = sum(1 for item in recent_threats if item.severity.lower() in {"high", "critical"})
    critical_threats = sum(1 for item in recent_threats if item.severity.lower() == "critical")
    mode = get_security_state().get("mode", "MONITORING")

    recommendations: list[dict] = []

    if risk_score is not None and risk_score > 80:
        recommendations.append({"priority": "critical", "text": "Enable firewall lockdown mode"})
    if high_threats >= 3:
        recommendations.append({"priority": "high", "text": "Restrict external API traffic"})
    if critical_threats >= 2:
        recommendations.append({"priority": "high", "text": "Block suspicious IP activity"})
    if telemetry.get("malware_hits") or critical_threats > 0:
        recommendations.append({"priority": "critical", "text": "Run malware isolation scan"})
    available = bool(recent_threats or supplied_fields)
    if available and not recommendations:
        recommendations.append({"priority": "info", "text": "No recommendation rule matched the available records; review source coverage before drawing conclusions."})

    return {
        "available": available,
        "reason": None if available else "No non-simulated threat events or operator-supplied telemetry are available.",
        "mode": mode,
        "risk_score": risk_score,
        "high_threats": high_threats,
        "critical_threats": critical_threats,
        "recommendations": recommendations[:6],
        "recommended_actions": [item["text"] for item in recommendations[:6]],
        "source": "operator_supplied_telemetry" if supplied_fields else "non_simulated_threat_events" if recent_threats else None,
    }
