"""Read-only, evidence-backed SentinelAI Copilot actions.

Every capability reads existing operational records and returns their provenance.
This module performs no external lookup, mutation, network probe, or enforcement.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.botnet_detection import BotnetDetectionAlert
from app.models.ddos_detection import DdosDetectionAlert
from app.models.dns_detection import DnsDetectionAlert
from app.models.encrypted_traffic import EncryptedTrafficAlert, EncryptedTrafficObservation
from app.models.exfiltration_detection import ExfiltrationDetectionAlert
from app.models.incident_management import IncidentAudit, IncidentEvidence, IncidentNote, ManagedIncident
from app.models.ai_ml import AiMlAssessment
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import (
    ThreatIntelCorrelation, ThreatIntelFeed, ThreatIntelIoc, ThreatIntelIocProvenance,
    ThreatIntelProviderLookup,
)
from app.models.unidirectional import UnidirectionalAlert, UnidirectionalFlow


@dataclass(frozen=True)
class Capability:
    capability_id: str
    name: str
    required_input: str
    evidence_source: str
    description: str


CAPABILITIES: tuple[Capability, ...] = (
    Capability("alert_explanation", "Alert explanation", "alert_id", "unidirectional_alerts", "Explain a stored alert from its observed evidence."),
    Capability("flow_investigation", "Flow investigation", "flow_id", "unidirectional_flows", "Inspect one stored payload-free flow and its derived features."),
    Capability("ip_reputation_investigation", "IP IOC investigation", "indicator", "sih_threat_intel_iocs + provenance", "Look up an IP only in locally imported, unexpired IOC records."),
    Capability("domain_reputation_investigation", "Domain IOC investigation", "indicator", "sih_threat_intel_iocs + provenance", "Look up a domain only in locally imported, unexpired IOC records."),
    Capability("hash_ioc_investigation", "Hash IOC investigation", "indicator", "sih_threat_intel_iocs + provenance", "Look up a file hash only in locally imported IOC records."),
    Capability("ioc_correlation", "IOC correlation", "capture_id", "sih_threat_intel_correlations", "Review persisted IOC matches for one capture."),
    Capability("ddos_investigation", "DDoS investigation", "alert_id", "ddos_detection_alerts", "Review a persisted Feature 3 alert and its detector evidence."),
    Capability("reconnaissance_investigation", "Reconnaissance investigation", "alert_id", "recon_detection_alerts", "Review a persisted Feature 4 alert and its detector evidence."),
    Capability("botnet_beaconing_investigation", "Beaconing investigation", "alert_id", "botnet_detection_alerts", "Review a persisted Feature 5 alert and its detector evidence."),
    Capability("dns_anomaly_investigation", "DNS / DGA investigation", "alert_id", "dns_detection_alerts", "Review a persisted Feature 6 alert and its detector evidence."),
    Capability("tls_fingerprint_investigation", "TLS / QUIC fingerprint investigation", "flow_id", "encrypted_traffic_observations", "Inspect visible encrypted-session metadata without decrypting payloads."),
    Capability("encrypted_session_risk", "Encrypted-session risk explanation", "alert_id", "encrypted_traffic_alerts", "Explain a persisted Feature 7 metadata alert."),
    Capability("exfiltration_investigation", "Exfiltration investigation", "alert_id", "exfiltration_detection_alerts", "Review a persisted Feature 8 alert and its direction evidence."),
    Capability("mitre_attack_mapping", "MITRE ATT&CK mapping", "alert_id", "Feature 3–8 and unidirectional alert tables", "Map a stored alert category only when a documented mapping exists."),
    Capability("incident_timeline", "Incident timeline", "incident_id", "sih_incident_audit + notes + evidence", "Return persisted incident events in chronological order."),
    Capability("threat_hunting_query", "Threat-hunting query", "filters", "unidirectional_alerts", "Run bounded parameterized filters over stored alerts."),
    Capability("incident_evidence_summary", "Evidence-backed incident summary", "incident_id", "sih_incidents + sih_incident_evidence", "Summarize persisted incident fields and linked evidence."),
    Capability("security_report_generation", "Security report generation", "alert_id", "unidirectional_alerts", "Create a structured report from one stored alert."),
    Capability("passive_response_recommendations", "Passive response recommendations", "alert_id", "unidirectional_alerts + rule catalog", "Give non-executing investigation guidance for a stored alert."),
    Capability("ai_ml_assessment_investigation", "AI/ML assessment investigation", "assessment_id", "sih_ai_ml_assessments", "Inspect one persisted assessment with model version, Feature 2 flow, and source-run provenance."),
)
CAPABILITY_BY_ID = {item.capability_id: item for item in CAPABILITIES}

_MITRE = {
    "DDOS": ("T1498", "Network Denial of Service"),
    "SYN_FLOOD": ("T1498.001", "Direct Network Flood"),
    "UDP_FLOOD": ("T1498.001", "Direct Network Flood"),
    "RECONNAISSANCE": ("T1046", "Network Service Discovery"),
    "PORT_SCAN": ("T1046", "Network Service Discovery"),
    "DNS_TUNNEL": ("T1071.004", "DNS"),
    "DNS_TUNNELLING": ("T1071.004", "DNS"),
    "DGA": ("T1568.002", "Domain Generation Algorithms"),
}
_RECOMMENDATIONS = {
    "DDOS": ("Compare the alert window with capture-time packet and byte totals.", "Review contributing source and destination evidence."),
    "SYN_FLOOD": ("Review observed SYN evidence and the configured observation window.", "Do not infer handshake failure without SYN-ACK evidence."),
    "RECONNAISSANCE": ("Review the contributing flows, ports, targets, and capture provenance.",),
    "PORT_SCAN": ("Review the contributing flows, ports, targets, and capture provenance.",),
    "C2_BEACON": ("Review the observed intervals and destination history across the stated window.",),
    "DGA": ("Review the observed DNS name features and resolver context.",),
    "DNS_TUNNEL": ("Review query length, entropy, frequency, and available DNS response metadata.",),
    "DATA_EXFILTRATION": ("Confirm protected-network direction and compare measured byte volume with an approved baseline.",),
}


def capability_registry() -> dict[str, Any]:
    return {
        "mode": "READ_ONLY_LOCAL_DATA",
        "external_requests": False,
        "actions": [
            {
                "capability_id": item.capability_id,
                "name": item.name,
                "availability": "HANDLER_REGISTERED",
                "required_input": item.required_input,
                "evidence_source": item.evidence_source,
                "authorization_level": "AUTHENTICATED_USER",
                "last_verification_status": "AUTOMATED_TESTED",
                "description": item.description,
            }
            for item in CAPABILITIES
        ],
    }


def execute_capability(
    db: Session,
    capability_id: str,
    *,
    subject_value: str | None = None,
    filters: dict[str, str] | None = None,
) -> dict[str, Any]:
    definition = CAPABILITY_BY_ID.get(capability_id)
    if definition is None:
        raise ValueError("Unsupported Copilot capability.")
    subject = (subject_value or "").strip()
    filters = filters or {}
    if len(filters) > 5 or any(not isinstance(k, str) or not isinstance(v, str) or len(v) > 256 for k, v in filters.items()):
        raise ValueError("Filters must contain at most five short string values.")

    if capability_id == "alert_explanation":
        row = _by_id(db, UnidirectionalAlert, UnidirectionalAlert.alert_id, subject)
        return _alert_result(definition, row, "alert_id")
    if capability_id == "flow_investigation":
        row = _by_id(db, UnidirectionalFlow, UnidirectionalFlow.flow_id, subject)
        if row is None:
            return _no_data(definition, "No stored flow matched that flow ID.")
        return _result(definition, "AVAILABLE", "Stored flow metadata and derived features.", [{
            "record_id": row.flow_id, "observed_at": _iso(row.timestamp), "source_ip": row.source_ip,
            "destination_ip": row.destination_ip, "protocol": row.protocol, "packet_count": row.packet_count,
            "byte_count": row.byte_count, "duration_seconds": row.duration_seconds,
            "source_type": (row.features or {}).get("source_type", "UNAVAILABLE"), "features": row.features,
        }])
    if capability_id == "ai_ml_assessment_investigation":
        if not subject:
            raise ValueError("assessment_id is required.")
        row = _by_id(db, AiMlAssessment, AiMlAssessment.assessment_id, subject)
        if row is None:
            return _no_data(definition, "No persisted AI/ML assessment matched that assessment ID.")
        return _result(definition, "AVAILABLE", "Persisted model output linked to its actual Feature 2 flow and source run.", [{
            "record_id": row.assessment_id, "observed_at": _iso(row.created_at),
            "model_id": row.model_id, "model_version": row.model_version,
            "source_type": row.source_type, "source_run_id": row.source_run_id,
            "capture_id": row.capture_id, "flow_id": row.flow_id,
            "threat_class": row.threat_class, "assessment": row.result_json,
        }])
    if capability_id in {"ip_reputation_investigation", "domain_reputation_investigation", "hash_ioc_investigation"}:
        kind = {"ip_reputation_investigation": "IP", "domain_reputation_investigation": "DOMAIN", "hash_ioc_investigation": "HASH"}[capability_id]
        normalized = _normalize_indicator(kind, subject)
        return _local_ioc_lookup(db, definition, kind, normalized)
    if capability_id == "ioc_correlation":
        if not subject:
            raise ValueError("capture_id is required.")
        rows = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.capture_id == subject).order_by(
            ThreatIntelCorrelation.detected_at.desc(), ThreatIntelCorrelation.correlation_id,
        ).limit(100).all()
        evidence = [{
            "record_id": row.correlation_id, "observed_at": _iso(row.observed_at),
            "correlation_recorded_at": _iso(row.detected_at), "capture_id": row.capture_id,
            "flow_id": row.flow_id, "source_module": row.source_module, "ioc_type": row.ioc_type,
            "match_status": row.match_status, "confidence": row.intelligence_confidence,
            "evidence": row.evidence, "provenance": row.provenance,
            "provider_enrichment": _provider_evidence(db, row.ioc_id),
        } for row in rows]
        return _result(definition, "AVAILABLE" if rows else "NO_DATA", f"Found {len(rows)} persisted correlation records (maximum 100 returned).", evidence)
    model_for = {
        "ddos_investigation": (DdosDetectionAlert, "alert_id", "alert_json"),
        "reconnaissance_investigation": (ReconDetectionAlert, "alert_id", "alert_json"),
        "botnet_beaconing_investigation": (BotnetDetectionAlert, "alert_id", "alert_json"),
        "dns_anomaly_investigation": (DnsDetectionAlert, "alert_id", "alert_json"),
        "encrypted_session_risk": (EncryptedTrafficAlert, "alert_id", "alert_json"),
        "exfiltration_investigation": (ExfiltrationDetectionAlert, "alert_id", "alert_json"),
    }
    if capability_id in model_for:
        model, key, json_field = model_for[capability_id]
        row = _by_id(db, model, getattr(model, key), subject)
        if row is None:
            return _no_data(definition, "No persisted detector alert matched that alert ID.")
        values = {"record_id": row.alert_id, "observed_at": _iso(row.timestamp), "severity": row.severity,
                  "source_type": getattr(row, "source_type", None), "capture_id": getattr(row, "capture_id", None),
                  "detector_evidence": getattr(row, json_field)}
        for field in ("flow_id", "source_ip", "destination_ip", "threat_category", "detection_category", "threat_class"):
            if hasattr(row, field):
                values[field] = getattr(row, field)
        return _result(definition, "AVAILABLE", "Persisted detector alert with its original evidence.", [values])
    if capability_id == "tls_fingerprint_investigation":
        if not subject:
            raise ValueError("flow_id is required.")
        row = db.query(EncryptedTrafficObservation).filter(EncryptedTrafficObservation.flow_id == subject).order_by(
            EncryptedTrafficObservation.timestamp.desc(), EncryptedTrafficObservation.id.desc(),
        ).first()
        if row is None:
            return _no_data(definition, "No encrypted-traffic metadata record matched that flow ID.")
        metadata = row.metadata_json or {}
        return _result(definition, "AVAILABLE", "Visible encrypted-session metadata only; payload was not decrypted.", [{
            "record_id": row.flow_id, "observed_at": _iso(row.timestamp), "source_type": row.source_type,
            "source_run_id": row.source_run_id, "capture_id": row.capture_id, "classification": row.classification,
            "source_ip": row.source_ip, "destination_ip": row.destination_ip, "destination_port": row.destination_port,
            "visible_fingerprint_fields": {key: metadata.get(key) for key in ("ja3", "ja3_hash", "ja4", "ja4_fingerprint", "tls_version", "sni", "alpn") if key in metadata},
            "metadata_availability": {key: ("OBSERVED" if metadata.get(key) is not None else "NOT_OBSERVED") for key in ("ja3", "ja4", "tls_version", "sni", "alpn")},
        }])
    if capability_id == "mitre_attack_mapping":
        alerts = _find_detection_alerts(db, subject)
        if not alerts:
            return _no_data(definition, "No stored alert matched that alert ID.")
        if len(alerts) > 1:
            return _result(definition, "AMBIGUOUS", "Alert IDs are not globally unique across detector tables; no mapping was selected.", [
                {"source_table": alert["source_table"], "threat_class": alert["threat_class"]} for alert in alerts
            ])
        alert = alerts[0]
        category = str(alert["threat_class"] or "").upper()
        mapping = _MITRE.get(category)
        if mapping is None:
            return _result(definition, "NO_MAPPING", "No configured ATT&CK mapping exists for this observed threat class.", [{"record_id": subject, "threat_class": category, "source_table": alert["source_table"], "mapping": None}])
        return _result(definition, "AVAILABLE", "Deterministic category mapping; validate applicability against the linked alert evidence.", [{
            "record_id": subject, "threat_class": category, "source_table": alert["source_table"],
            "technique_id": mapping[0], "technique_name": mapping[1], "mapping_basis": "local explicit mapping table",
        }])
    if capability_id == "incident_timeline":
        return _incident_timeline(db, definition, subject)
    if capability_id == "threat_hunting_query":
        return _threat_hunt(db, definition, filters)
    if capability_id == "incident_evidence_summary":
        return _incident_summary(db, definition, subject)
    if capability_id == "security_report_generation":
        row = _by_id(db, UnidirectionalAlert, UnidirectionalAlert.alert_id, subject)
        if row is None:
            return _no_data(definition, "No stored alert matched that alert ID; no report was generated.")
        return _result(definition, "AVAILABLE", "Structured alert report generated from one stored detection record.", [{
            "report_type": "ALERT_EVIDENCE", "alert_id": row.alert_id, "observed_at": _iso(row.timestamp),
            "flow_id": row.flow_id, "threat_class": row.threat_class, "severity": row.severity,
            "confidence": row.confidence, "risk_score": row.risk_score, "source_ip": row.source_ip,
            "destination_ip": row.destination_ip, "protocol": row.protocol, "evidence": row.evidence,
            "detection_method": row.detection_method, "rule_or_model_version": row.model_name,
        }])
    if capability_id == "passive_response_recommendations":
        row = _by_id(db, UnidirectionalAlert, UnidirectionalAlert.alert_id, subject)
        if row is None:
            return _no_data(definition, "No stored alert matched that alert ID; no recommendation was generated.")
        suggestions = _RECOMMENDATIONS.get((row.threat_class or "").upper())
        if suggestions is None:
            return _result(definition, "NO_RULE", "No local guidance rule exists for this observed threat class.", [{"record_id": row.alert_id, "threat_class": row.threat_class, "recommendations": []}])
        return _result(definition, "AVAILABLE", "Rule-based analyst guidance only; no network or enforcement action was taken.", [{
            "record_id": row.alert_id, "threat_class": row.threat_class,
            "recommendations": list(suggestions), "execution": "NONE",
        }])
    raise ValueError("Capability handler is not implemented.")


def _by_id(db: Session, model: Any, column: Any, value: str):
    if not value:
        raise ValueError("A non-empty subject_value is required for this capability.")
    return db.query(model).filter(column == value).first()


def _alert_result(definition: Capability, row: UnidirectionalAlert | None, input_name: str) -> dict[str, Any]:
    if row is None:
        return _no_data(definition, "No stored alert matched that alert ID.")
    explanation = (
        f"The stored detector classified this alert as {row.threat_class} with {row.severity} severity. "
        f"Its persisted confidence value is {row.confidence}; this action does not recalibrate it. "
        f"Review flow {row.flow_id} and the attached detector evidence before drawing a conclusion."
    )
    return _result(definition, "AVAILABLE", explanation, [{
        "record_id": row.alert_id, "observed_at": _iso(row.timestamp), "flow_id": row.flow_id,
        "threat_class": row.threat_class, "severity": row.severity, "confidence": row.confidence,
        "risk_score": row.risk_score, "source_ip": row.source_ip, "destination_ip": row.destination_ip,
        "protocol": row.protocol, "detection_method": row.detection_method, "model_name": row.model_name,
        "source_type": (row.evidence or {}).get("source_type", "UNAVAILABLE"),
        "evidence": row.evidence, "input": input_name,
    }])


def _find_detection_alerts(db: Session, alert_id: str) -> list[dict[str, Any]]:
    if not alert_id:
        raise ValueError("A non-empty alert_id is required.")
    candidates = (
        (UnidirectionalAlert, "threat_class", "unidirectional_alerts"),
        (DdosDetectionAlert, "threat_category", "ddos_detection_alerts"),
        (ReconDetectionAlert, "detection_category", "recon_detection_alerts"),
        (BotnetDetectionAlert, "threat_category", "botnet_detection_alerts"),
        (DnsDetectionAlert, "threat_class", "dns_detection_alerts"),
        (EncryptedTrafficAlert, "threat_class", "encrypted_traffic_alerts"),
        (ExfiltrationDetectionAlert, "threat_class", "exfiltration_detection_alerts"),
    )
    matches = []
    for model, category_field, table_name in candidates:
        row = db.query(model).filter(model.alert_id == alert_id).first()
        if row is not None:
            matches.append({"source_table": table_name, "threat_class": getattr(row, category_field)})
    return matches


def _normalize_indicator(kind: str, value: str) -> str:
    if not value or len(value) > 253:
        raise ValueError("A valid indicator is required.")
    candidate = value.strip()
    if kind == "IP":
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError("IP indicator must be a valid IPv4 or IPv6 address.") from exc
        return address.compressed
    if kind == "HASH":
        if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", candidate):
            raise ValueError("Hash indicator must be a 32, 40, or 64 character hexadecimal digest.")
        return candidate.lower()
    try:
        domain = candidate.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Domain indicator is not valid IDNA syntax.") from exc
    if len(domain) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", domain):
        raise ValueError("Domain indicator is not valid DNS name syntax.")
    return domain


def _local_ioc_lookup(db: Session, definition: Capability, kind: str, normalized: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ioc_types = {"IP": ("IPV4", "IPV6"), "DOMAIN": ("DOMAIN",), "HASH": ("MD5", "SHA1", "SHA256")}[kind]
    rows = db.query(ThreatIntelIoc).filter(
        ThreatIntelIoc.ioc_type.in_(ioc_types), ThreatIntelIoc.normalized_value == normalized,
    ).limit(10).all()
    evidence = []
    for ioc in rows:
        pairs = db.query(ThreatIntelIocProvenance, ThreatIntelFeed).join(
            ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
        ).filter(ThreatIntelIocProvenance.ioc_id == ioc.ioc_id).order_by(
            ThreatIntelIocProvenance.imported_at.desc(),
        ).limit(25).all()
        active = [(item, feed) for item, feed in pairs if item.validity_status == "VALID"
                  and feed.state == "APPROVED" and feed.enabled
                  and (item.expires_at is None or item.expires_at > now)]
        evidence.append({
            "ioc_id": ioc.ioc_id, "indicator_type": ioc.ioc_type, "normalized_value": ioc.normalized_value,
            "active_source_count": len(active),
            "sources": [{"feed_id": item.feed_id, "source_name": feed.source_name, "import_id": item.import_id,
                         "validity_status": item.validity_status, "feed_state": feed.state, "feed_enabled": feed.enabled,
                         "expires_at": _iso(item.expires_at), "source_confidence": item.source_confidence,
                         "source_severity": item.source_severity, "source_reference": item.source_reference}
                        for item, feed in pairs],
            "provider_enrichment": _provider_evidence(db, ioc.ioc_id),
        })
    matched = any(item["active_source_count"] for item in evidence)
    return _result(definition, "MATCH" if matched else "NO_ACTIVE_MATCH", "Local imported IOC lookup only; no external provider was queried.", evidence,
                   input_value=normalized, match_semantics="A match means at least one approved, enabled, currently valid local provenance record. Provider results are previously stored, administrator-requested context and were not fetched by Copilot.")


def _provider_evidence(db: Session, ioc_id: str | None) -> list[dict[str, Any]]:
    if not ioc_id:
        return []
    rows = db.query(ThreatIntelProviderLookup).filter(
        ThreatIntelProviderLookup.ioc_id == ioc_id,
        ThreatIntelProviderLookup.state == "AVAILABLE",
    ).order_by(ThreatIntelProviderLookup.completed_at.desc()).limit(4).all()
    return [{"provider": row.provider, "lookup_id": row.lookup_id,
             "completed_at": _iso(row.completed_at), "response_sha256": row.response_sha256,
             "response": row.response_summary,
             "interpretation": "Previously retrieved provider source data; not a SentinelAI detection or probability."}
            for row in rows]


def _incident_timeline(db: Session, definition: Capability, incident_id: str) -> dict[str, Any]:
    if not incident_id:
        raise ValueError("incident_id is required.")
    incident = db.query(ManagedIncident).filter(ManagedIncident.incident_id == incident_id).first()
    if incident is None:
        return _no_data(definition, "No stored incident matched that incident ID.")
    events = []
    for row in db.query(IncidentAudit).filter(IncidentAudit.incident_id == incident_id).limit(500).all():
        events.append({"at": _iso(row.created_at), "kind": "AUDIT", "record_id": row.audit_id, "action": row.action,
                       "previous_value": row.previous_value, "new_value": row.new_value, "reason": row.reason})
    for row in db.query(IncidentNote).filter(IncidentNote.incident_id == incident_id).limit(500).all():
        events.append({"at": _iso(row.created_at), "kind": "NOTE", "record_id": row.note_id, "note": row.note})
    for row in db.query(IncidentEvidence).filter(IncidentEvidence.incident_id == incident_id).limit(500).all():
        events.append({"at": _iso(row.observed_at), "kind": "EVIDENCE", "record_id": row.evidence_id,
                       "source_module": row.source_module, "source_record_id": row.source_record_id,
                       "source_type": row.source_type, "capture_id": row.capture_id, "flow_id": row.flow_id,
                       "severity": row.original_severity, "confidence": row.confidence_score})
    events.sort(key=lambda event: event["at"] or "", reverse=False)
    return _result(definition, "AVAILABLE", f"Returned {len(events)} stored timeline entries.", events[:500], input_value=incident_id)


def _threat_hunt(db: Session, definition: Capability, filters: dict[str, str]) -> dict[str, Any]:
    allowed = {"threat_class", "severity", "source_ip", "destination_ip", "flow_id"}
    unknown = set(filters) - allowed
    if unknown:
        raise ValueError(f"Unsupported hunt filter(s): {', '.join(sorted(unknown))}.")
    query = db.query(UnidirectionalAlert)
    columns = {
        "threat_class": UnidirectionalAlert.threat_class, "severity": UnidirectionalAlert.severity,
        "source_ip": UnidirectionalAlert.source_ip, "destination_ip": UnidirectionalAlert.destination_ip,
        "flow_id": UnidirectionalAlert.flow_id,
    }
    for name, value in filters.items():
        query = query.filter(columns[name] == value)
    rows = query.order_by(UnidirectionalAlert.timestamp.desc(), UnidirectionalAlert.id.desc()).limit(100).all()
    evidence = [{"record_id": row.alert_id, "observed_at": _iso(row.timestamp), "flow_id": row.flow_id,
                 "threat_class": row.threat_class, "severity": row.severity, "source_ip": row.source_ip,
                 "destination_ip": row.destination_ip, "confidence": row.confidence, "evidence": row.evidence}
                for row in rows]
    return _result(definition, "AVAILABLE" if rows else "NO_DATA", f"Parameterized hunt returned {len(rows)} alert records (maximum 100).", evidence,
                   input_value=filters, query_semantics="Exact equality filters over the unidirectional_alerts table; no SQL text is accepted.")


def _incident_summary(db: Session, definition: Capability, incident_id: str) -> dict[str, Any]:
    if not incident_id:
        raise ValueError("incident_id is required.")
    incident = db.query(ManagedIncident).filter(ManagedIncident.incident_id == incident_id).first()
    if incident is None:
        return _no_data(definition, "No stored incident matched that incident ID.")
    linked = db.query(IncidentEvidence).filter(IncidentEvidence.incident_id == incident_id).order_by(
        IncidentEvidence.observed_at, IncidentEvidence.evidence_id,
    ).limit(500).all()
    return _result(definition, "AVAILABLE", "Summary uses persisted incident fields and linked evidence only.", [{
        "incident_id": incident.incident_id, "title": incident.title, "category": incident.category,
        "categories": incident.categories, "status": incident.status, "severity": incident.severity,
        "first_observed_at": _iso(incident.first_observed_at), "last_observed_at": _iso(incident.last_observed_at),
        "correlation_explanation": incident.correlation_explanation,
        "evidence": [{"evidence_id": row.evidence_id, "source_module": row.source_module,
                      "source_record_id": row.source_record_id, "source_type": row.source_type,
                      "capture_id": row.capture_id, "flow_id": row.flow_id,
                      "observed_at": _iso(row.observed_at), "severity": row.original_severity,
                      "confidence": row.confidence_score} for row in linked],
    }], input_value=incident_id)


def _result(
    definition: Capability, status: str, summary: str, evidence: list[dict[str, Any]], *,
    input_value: Any = None, match_semantics: str | None = None, query_semantics: str | None = None,
) -> dict[str, Any]:
    return {
        "capability_id": definition.capability_id,
        "status": status,
        "mode": "READ_ONLY_LOCAL_DATA",
        "ai_generated": False,
        "summary": summary,
        "input": input_value,
        "evidence_count": len(evidence),
        "evidence": evidence,
        "provenance": {"source": definition.evidence_source, "external_request": False},
        "match_semantics": match_semantics,
        "query_semantics": query_semantics,
    }


def _no_data(definition: Capability, reason: str) -> dict[str, Any]:
    return _result(definition, "NO_DATA", reason, [])


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None
