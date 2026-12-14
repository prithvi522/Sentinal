"""Helpers for keeping demo and simulator rows out of security metrics."""

from sqlalchemy import or_

from app.models.threat_event import ThreatEvent


SIMULATED_EVENT_ORIGINS = frozenset({
    "attack_simulator",
    "demo_feed",
    "demo_simulation",
    "sih_benchmark",
    "sih_demo",
    "sih_replay",
    "synthetic_demo",
})


def exclude_simulated_threat_events(query):
    """Filter newly tagged demo records and legacy simulator row shapes."""
    metadata = ThreatEvent.event_metadata
    origin = metadata["origin"].as_string()
    simulated = metadata["simulated"].as_boolean()

    return query.filter(
        simulated.is_not(True),
        or_(origin.is_(None), ~origin.in_(SIMULATED_EVENT_ORIGINS)),
        metadata["attack"].as_string().is_(None),
        metadata["attack_type"].as_string().is_(None),
        metadata["attempts"].as_integer().is_(None),
    )


def serialize_threat_event(event: ThreatEvent) -> dict:
    metadata = event.event_metadata or {}
    evidence = metadata.get("evidence") or {}
    origin = metadata.get("origin")
    if not origin and metadata.get("flow_id") and evidence:
        origin = "sih26145"
    supporting_features = metadata.get("supporting_features") or evidence.get("supporting_features") or []
    return {
        "id": event.id,
        "event_type": event.event_type,
        "threat_class": metadata.get("threat_class") or event.event_type,
        "source_ip": event.source_ip,
        "severity": event.severity,
        "confidence": event.confidence,
        "description": event.description,
        "created_at": event.created_at.isoformat(),
        "timestamp": metadata.get("timestamp") or event.created_at.isoformat(),
        "flow_id": metadata.get("flow_id"),
        "origin": origin or "other_security_module",
        "simulated": metadata.get("simulated") is True,
        "supporting_features": supporting_features,
        "evidence": evidence,
    }
