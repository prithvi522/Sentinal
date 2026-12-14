from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.threat_event import ThreatEvent
from app.models.user import User
from app.models.vulnerability import VulnerabilityScan
from app.services.security_dashboard import SecurityDashboard
from app.services.threat_event_filter import exclude_simulated_threat_events, serialize_threat_event


router = APIRouter()


@router.get("/metrics")
def dashboard_metrics(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    total_scans = db.query(func.count(VulnerabilityScan.id)).scalar() or 0
    avg_risk = db.query(func.avg(VulnerabilityScan.risk_score)).scalar()
    real_threats = exclude_simulated_threat_events(db.query(ThreatEvent))
    total_threats = real_threats.count()

    severity_distribution = (
        real_threats.with_entities(ThreatEvent.severity, func.count(ThreatEvent.id))
        .group_by(ThreatEvent.severity)
        .all()
    )
    severity_counts = {str(severity).lower(): count for severity, count in severity_distribution}
    active_threats = severity_counts.get("high", 0) + severity_counts.get("critical", 0)
    critical_alerts = severity_counts.get("critical", 0)
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    recorded_severities = [severity for severity in severity_counts if severity in severity_rank]
    highest_severity = max(recorded_severities, key=severity_rank.get) if recorded_severities else None

    recent_threats = (
        real_threats
        .order_by(ThreatEvent.created_at.desc())
        .limit(15)
        .all()
    )
    recent_attacks_marked_blocked = sum(
        1 for event in recent_threats
        if isinstance(event.event_metadata, dict)
        and isinstance(event.event_metadata.get("attack"), dict)
        and str(event.event_metadata["attack"].get("status", "")).lower() == "blocked"
    )

    security_score = SecurityDashboard.derive_security_score(total_scans, avg_risk, total_threats)
    score_available = security_score is not None
    score_basis = []
    if total_scans:
        score_basis.append("vulnerability_scan_risk_average")
    if total_threats:
        score_basis.append("non_simulated_threat_event_count")
    return {
        "security_score": security_score,
        "security_score_available": score_available,
        "security_score_method": "derived_snapshot_v1" if score_available else None,
        "security_score_formula": "max(0, 100 - int(avg_scan_risk * 0.85) - min(25, non_simulated_event_count // 4))" if score_available else None,
        "security_score_basis": score_basis,
        "active_scans": None,
        "total_scans": total_scans,
        "high_scans": db.query(func.count(VulnerabilityScan.id)).filter(VulnerabilityScan.severity.in_(["high", "critical"])).scalar() or 0,
        "avg_risk": round(float(avg_risk), 2) if avg_risk is not None else None,
        "total_threats": total_threats,
        "total_attacks_blocked": None,
        "recent_attacks_marked_blocked": recent_attacks_marked_blocked,
        "active_threats": active_threats,
        "ai_risk_score": None,
        "critical_alerts": critical_alerts,
        "firewall_status": None,
        "ai_threat_level": highest_severity.upper() if highest_severity else "UNAVAILABLE",
        "system_integrity": None,
        "vulnerabilities_detected": None,
        "scan_status": {
            "available": score_available,
            "healthy": None,
            "message": "Derived from stored scan and non-simulated event records" if score_available else "No scan or non-simulated threat records are available",
        },
        "severity_distribution": [{"severity": s, "count": c} for s, c in severity_distribution],
        "recent_threats": [serialize_threat_event(t) for t in recent_threats],
    }


@router.get("/enterprise")
async def enterprise_dashboard(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return await SecurityDashboard.build_overview(db)
