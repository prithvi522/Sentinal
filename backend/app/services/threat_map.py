"""Authenticated persisted SIH event aggregation and verified IP geolocation."""

from __future__ import annotations

import math
import asyncio
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.ai_ml import AiMlAssessment
from app.models.botnet_detection import BotnetDetectionAlert
from app.models.ddos_detection import DdosDetectionAlert
from app.models.dns_detection import DnsDetectionAlert
from app.models.encrypted_traffic import EncryptedTrafficAlert
from app.models.exfiltration_detection import ExfiltrationDetectionAlert
from app.models.incident_management import IncidentEvidence, ManagedIncident
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import ThreatIntelCorrelation
from app.models.threat_event import ThreatEvent
from app.models.traffic_capture import LiveCaptureSession, TrafficCapture
from app.services.geolocation import geolocation_service, is_public_ip
from app.services.threat_event_filter import SIMULATED_EVENT_ORIGINS


MAX_EVENT_SCAN = 5000
MAX_INCIDENT_EVIDENCE_SCAN = 1000
MAX_MAP_RESULTS = 100
MAX_MAP_OFFSET = 5000
_DETECTION_EVENT_SOURCES = (
    ("FEATURE3", DdosDetectionAlert, DdosDetectionAlert.timestamp),
    ("FEATURE4", ReconDetectionAlert, ReconDetectionAlert.timestamp),
    ("FEATURE5", BotnetDetectionAlert, BotnetDetectionAlert.timestamp),
    ("FEATURE6", DnsDetectionAlert, DnsDetectionAlert.timestamp),
    ("FEATURE7", EncryptedTrafficAlert, EncryptedTrafficAlert.timestamp),
    ("FEATURE8", ExfiltrationDetectionAlert, ExfiltrationDetectionAlert.timestamp),
)
_SYNTHETIC_PROVENANCE = {"SYNTHETIC_FIXTURE", "DEMO", "SIMULATED", "ATTACK_SIMULATOR"}
_PROVENANCE_ALIASES = {
    "DEMO": "DEMO",
    "SIMULATED": "SIMULATED",
    "ATTACK_SIMULATOR": "ATTACK_SIMULATOR",
    "LIVE": "LIVE_CAPTURE",
    "LIVE_SENSOR": "LIVE_CAPTURE",
    "LIVE_CAPTURE": "LIVE_CAPTURE",
    "OFFLINE_REPLAY": "OFFLINE_REPLAY",
    "OFFLINE_PCAP_REPLAY": "OFFLINE_REPLAY",
    "PCAP_REPLAY": "OFFLINE_REPLAY",
    "REPLAY": "OFFLINE_REPLAY",
    "HISTORICAL_CAPTURE": "HISTORICAL",
    "SYNTHETIC_FIXTURE": "SYNTHETIC_FIXTURE",
    "HISTORICAL": "HISTORICAL",
    "MIXED": "MIXED",
    "UNKNOWN": "UNKNOWN",
}


def _nonempty_string(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:255] if value else None


def _public_ip(value: Any) -> bool:
    try:
        return ip_address(str(value)).is_global
    except (TypeError, ValueError):
        return False


def _coordinate(value: Any, minimum: float, maximum: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    numeric = float(value)
    return numeric if math.isfinite(numeric) and minimum <= numeric <= maximum else None


def _bounded_evidence(value: Any, depth: int = 0, budget: list[int] | None = None) -> Any:
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > 2000 or depth > 6:
        return "[evidence truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:2048]
    if isinstance(value, dict):
        items = list(value.items())[:100]
        result = {str(key)[:128]: _bounded_evidence(item, depth + 1, budget) for key, item in items}
        if len(value) > len(items):
            result["_truncated"] = True
        return result
    if isinstance(value, (list, tuple)):
        items = list(value)[:100]
        result = [_bounded_evidence(item, depth + 1, budget) for item in items]
        if len(value) > len(items):
            result.append("[evidence list truncated]")
        return result
    return str(value)[:512]


def _provenance(metadata: dict[str, Any]) -> str:
    for field in ("source_provenance", "observation_classification", "source_type", "capture_source"):
        value = metadata.get(field)
        if isinstance(value, str) and value.strip():
            normalized = _PROVENANCE_ALIASES.get(value.strip().upper())
            if normalized:
                return normalized
    # A persisted event is historical unless explicit capture metadata says
    # that it came from an active sensor or offline replay.
    return "HISTORICAL"


def _geo_candidates(metadata: dict[str, Any], source_ip: str, destination_ip: str | None) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for key in ("source_geolocation", "destination_geolocation", "geolocation"):
        candidate = metadata.get(key)
        if isinstance(candidate, dict):
            candidates.append(candidate)

    # Compatibility with the existing ThreatMap event contract. The explicit
    # geolocation_ip field is required to associate the point with an endpoint.
    if any(key in metadata for key in ("lat", "latitude", "lon", "longitude")):
        candidates.append(metadata)

    locations: list[dict[str, Any]] = []
    seen: set[tuple[str, float, float, str]] = set()
    for candidate in candidates:
        # A provider name is descriptive metadata; only the enrichment step's
        # explicit verification marker authorizes coordinates to reach the map.
        if candidate.get("geolocation_verified") is not True:
            continue
        associated_ip = (
            candidate.get("ip_address")
            or candidate.get("subject_ip")
            or candidate.get("geolocation_ip")
            or candidate.get("location_ip")
        )
        if not _public_ip(associated_ip):
            continue
        associated_ip = str(associated_ip)
        if associated_ip not in {source_ip, destination_ip}:
            continue

        lat = _coordinate(candidate.get("latitude", candidate.get("lat")), -90, 90)
        lon = _coordinate(candidate.get("longitude", candidate.get("lon")), -180, 180)
        provider = _nonempty_string(
            candidate.get("provider")
            or candidate.get("source")
            or metadata.get("geolocation_source")
        )
        if lat is None or lon is None or provider is None:
            continue

        if associated_ip == source_ip and associated_ip == destination_ip:
            location_role = "SOURCE_AND_DESTINATION"
        elif associated_ip == source_ip:
            location_role = "SOURCE"
        else:
            location_role = "DESTINATION"

        location = {
            "location_ip": associated_ip,
            "location_role": location_role,
            "latitude": lat,
            "longitude": lon,
            "country": _nonempty_string(candidate.get("country") or metadata.get("country")),
            "country_code": _nonempty_string(candidate.get("country_code") or metadata.get("country_code")),
            "geolocation_source": provider,
            "geolocation_verified": True,
        }
        identity = (associated_ip, lat, lon, provider)
        if identity not in seen:
            locations.append(location)
            seen.add(identity)
    return locations


def _event_map_item(event: ThreatEvent, metadata: dict[str, Any], locations: list[dict[str, Any]]) -> dict[str, Any]:
    source_ip = str(event.source_ip)
    destination_ip = metadata.get("destination_ip") or metadata.get("destination")
    evidence = metadata.get("evidence")
    timestamp = metadata.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        timestamp = event.created_at.isoformat()

    return {
        "id": f"threat-event-{event.id}",
        "event_id": event.id,
        "flow_id": _nonempty_string(metadata.get("flow_id")),
        "threat_class": _nonempty_string(metadata.get("threat_class")) or event.event_type,
        "severity": event.severity.upper(),
        "confidence": event.confidence,
        "description": event.description,
        "timestamp": timestamp,
        "recorded_at": event.created_at.isoformat(),
        "source_ip": source_ip,
        "destination_ip": str(destination_ip) if destination_ip is not None else None,
        **locations[0],
        "locations": locations,
        "origin": "sih26145",
        "simulated": False,
        "source_provenance": _provenance(metadata),
        "capture_provenance": _nonempty_string(metadata.get("source_provenance") or metadata.get("source_type")),
        "capture_id": _nonempty_string(metadata.get("capture_id")),
        "source_run_id": _nonempty_string(metadata.get("source_run_id")),
        "evidence": _bounded_evidence(evidence) if isinstance(evidence, (dict, list)) else {},
        "supporting_features": metadata.get("supporting_features") if isinstance(metadata.get("supporting_features"), list) else [],
    }


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _walk_dicts(value: Any, *, maximum: int = 256) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    stack = [value]
    while stack and len(found) < maximum:
        current = stack.pop()
        if isinstance(current, dict):
            found.append(current)
            stack.extend(item for item in current.values() if isinstance(item, (dict, list)))
        elif isinstance(current, list):
            stack.extend(item for item in current[:maximum] if isinstance(item, (dict, list)))
    return found


def _first_ip(payload: Any, direct_value: Any, keys: set[str]) -> str | None:
    candidates = [direct_value]
    for current in _walk_dicts(payload):
        for key, value in current.items():
            if str(key).casefold() in keys:
                candidates.extend(value if isinstance(value, list) else [value])
    for value in candidates:
        if isinstance(value, str):
            try:
                return str(ip_address(value.strip()))
            except ValueError:
                continue
    return None


def _is_synthetic_payload(source_type: Any, metadata: Any) -> bool:
    if str(source_type or "").upper() in _SYNTHETIC_PROVENANCE:
        return True
    if not isinstance(metadata, (dict, list)):
        return False
    for item in _walk_dicts(metadata):
        if item.get("simulated") is True:
            return True
        origin = str(item.get("origin") or item.get("source") or "").strip().lower()
        if origin in SIMULATED_EVENT_ORIGINS | {"feature_demo_center", "synthetic_demo", "sih_benchmark"}:
            return True
        if "attack" in item or "attack_type" in item:
            return True
    return False


def _map_candidate(
    *,
    module: str,
    record_id: Any,
    timestamp: Any,
    source_type: Any,
    source_run_id: Any,
    capture_id: Any,
    flow_id: Any,
    source_ip: Any,
    destination_ip: Any,
    category: Any,
    severity: Any,
    confidence: Any,
    description: Any,
    payload: Any,
    evidence: Any,
    evidence_references: list[dict[str, Any]] | None = None,
    ioc_ip: Any = None,
) -> dict[str, Any]:
    metadata = payload if isinstance(payload, dict) else {}
    source = _first_ip(metadata, source_ip, {"source_ip", "src_ip", "observed_source_ip", "client_ip"})
    destination = _first_ip(metadata, destination_ip, {"destination_ip", "dst_ip", "observed_destination_ip", "resolver_ip", "server_ip"})
    ioc_address = _first_ip({}, ioc_ip, {"ip"})
    source_ips = list(dict.fromkeys([value for value in (source,) if value]))
    destination_ips = list(dict.fromkeys([value for value in (destination,) if value]))
    event_time = timestamp if isinstance(timestamp, datetime) else None
    if event_time is None and isinstance(timestamp, str):
        try:
            event_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            event_time = None
    if event_time is not None and event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=timezone.utc)
    if event_time is not None:
        event_time = event_time.astimezone(timezone.utc)
    try:
        confidence_value = float(confidence) if confidence is not None else None
        if confidence_value is not None and not math.isfinite(confidence_value):
            confidence_value = None
    except (TypeError, ValueError, OverflowError):
        confidence_value = None

    provenance_value = source_type if isinstance(source_type, str) else None
    canonical_provenance = _PROVENANCE_ALIASES.get(str(provenance_value or "").strip().upper()) or _provenance(metadata)
    event_id = str(record_id)
    return {
        "id": f"{module.lower()}:{event_id}",
        "event_id": event_id,
        "source_module": module,
        "detection_engine": module if module.startswith("FEATURE") else _nonempty_string(metadata.get("detection_engine")),
        "flow_id": _nonempty_string(flow_id or metadata.get("flow_id")),
        "threat_class": _nonempty_string(category) or "UNKNOWN",
        "severity": _nonempty_string(severity).upper() if _nonempty_string(severity) else "UNKNOWN",
        "confidence": confidence_value,
        "description": _nonempty_string(description) or _nonempty_string(metadata.get("description")),
        "timestamp": event_time.isoformat() if event_time else None,
        "recorded_at": event_time.isoformat() if event_time else None,
        "source_ip": source,
        "destination_ip": destination,
        "source_ips": source_ips,
        "destination_ips": destination_ips,
        "ioc_ip": ioc_address,
        "origin": "sih26145",
        "simulated": False,
        "source_provenance": canonical_provenance,
        "capture_provenance": _nonempty_string(source_type),
        "source_run_id": _nonempty_string(source_run_id),
        "capture_id": _nonempty_string(capture_id),
        "evidence": _bounded_evidence(evidence) if isinstance(evidence, (dict, list)) else {},
        "evidence_references": evidence_references or [],
        "supporting_features": metadata.get("supporting_features") if isinstance(metadata.get("supporting_features"), list) else [],
        "metadata": metadata,
        "source_geolocation": None,
        "destination_geolocation": None,
        "locations": [],
        "location_status": "PENDING",
        "location_reason": None,
    }


def _record_is_synthetic(source_type: Any, payload: Any) -> bool:
    return _is_synthetic_payload(source_type, payload)


def _capture_provenance(db: Session, capture_ids: set[str]) -> dict[str, str]:
    """Resolve provenance from existing capture records where an alert lacks it."""
    if not capture_ids:
        return {}
    live_ids = {
        row.capture_session_id
        for row in db.query(LiveCaptureSession.capture_session_id)
        .filter(LiveCaptureSession.capture_session_id.in_(capture_ids)).all()
    }
    replay_ids = {
        row.capture_id
        for row in db.query(TrafficCapture.capture_id)
        .filter(TrafficCapture.capture_id.in_(capture_ids)).all()
    }
    return {
        capture_id: "LIVE_CAPTURE" if capture_id in live_ids else "OFFLINE_REPLAY"
        for capture_id in capture_ids
        if capture_id in live_ids or capture_id in replay_ids
    }


def _collect_operational_events(db: Session) -> tuple[list[dict[str, Any]], dict[str, int], bool]:
    """Read persisted detection/incident sources without creating duplicate rows."""
    source_count = len(_DETECTION_EVENT_SOURCES) + 4  # Feature 9, 10, 11, legacy ThreatEvent.
    per_source_limit = MAX_EVENT_SCAN // source_count
    events: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    truncated = False
    excluded_synthetic = 0
    scanned_records = 0
    canonical_alert_ids: set[str] = set()

    for module, model, timestamp_column in _DETECTION_EVENT_SOURCES:
        rows = db.query(model).order_by(desc(timestamp_column), desc(model.id)).limit(per_source_limit + 1).all()
        scanned_records += len(rows)
        if len(rows) > per_source_limit:
            truncated = True
            rows = rows[:per_source_limit]
        added = 0
        for row in rows:
            payload = row.alert_json if isinstance(row.alert_json, dict) else {}
            source_type = getattr(row, "source_type", None) or payload.get("source_type")
            if _record_is_synthetic(source_type, payload):
                excluded_synthetic += 1
                continue
            alert_id = _nonempty_string(getattr(row, "alert_id", None))
            if not alert_id:
                continue
            canonical_alert_ids.add(alert_id)
            category = (
                getattr(row, "threat_category", None)
                or getattr(row, "detection_category", None)
                or getattr(row, "threat_class", None)
                or payload.get("threat_class")
                or payload.get("threat_category")
                or payload.get("detection_category")
            )
            flow_ids = payload.get("flow_ids")
            flow_id = getattr(row, "flow_id", None) or payload.get("flow_id") or (flow_ids[0] if isinstance(flow_ids, list) and flow_ids else None)
            event = _map_candidate(
                module=module,
                record_id=alert_id,
                timestamp=getattr(row, "timestamp", None),
                source_type=source_type,
                source_run_id=getattr(row, "source_run_id", None) or payload.get("source_run_id"),
                capture_id=getattr(row, "capture_id", None) or payload.get("capture_id"),
                flow_id=flow_id,
                source_ip=getattr(row, "source_ip", None) or payload.get("source_ip"),
                destination_ip=(getattr(row, "destination_ip", None) or getattr(row, "resolver_ip", None)
                                or payload.get("destination_ip") or payload.get("resolver_ip")),
                category=category,
                severity=getattr(row, "severity", None) or payload.get("severity"),
                confidence=payload.get("confidence_score", payload.get("confidence")),
                description=payload.get("description") or f"Persisted {module} detection event",
                payload=payload,
                evidence=payload.get("evidence", payload),
                evidence_references=[{"source_module": module, "source_record_id": alert_id,
                                      "capture_id": getattr(row, "capture_id", None), "flow_id": flow_id}],
            )
            events.append(event)
            added += 1
        counts[module] = added

    ai_rows = db.query(AiMlAssessment).filter(AiMlAssessment.threat_class.is_not(None)).order_by(
        desc(AiMlAssessment.created_at), desc(AiMlAssessment.assessment_id),
    ).limit(per_source_limit + 1).all()
    scanned_records += len(ai_rows)
    if len(ai_rows) > per_source_limit:
        truncated = True
        ai_rows = ai_rows[:per_source_limit]
    ai_count = 0
    for row in ai_rows:
        payload = row.result_json if isinstance(row.result_json, dict) else {}
        if payload.get("alert_published") is not True or _record_is_synthetic(row.source_type, payload):
            excluded_synthetic += int(_record_is_synthetic(row.source_type, payload))
            continue
        events.append(_map_candidate(
            module="FEATURE9", record_id=row.assessment_id, timestamp=payload.get("timestamp") or row.created_at,
            source_type=row.source_type, source_run_id=row.source_run_id, capture_id=row.capture_id,
            flow_id=row.flow_id, source_ip=payload.get("source_ip"), destination_ip=payload.get("destination_ip"),
            category=row.threat_class, severity=payload.get("severity"), confidence=payload.get("confidence_score"),
            description=payload.get("description") or "Published Feature 9 detection assessment",
            payload=payload, evidence=payload.get("evidence", payload),
            evidence_references=[{"source_module": module, "source_record_id": row.assessment_id,
                                  "capture_id": row.capture_id, "flow_id": row.flow_id,
                                  "model_id": row.model_id, "model_version": row.model_version}],
        ))
        ai_count += 1
    counts["FEATURE9"] = ai_count

    intel_rows = db.query(ThreatIntelCorrelation).filter(
        ThreatIntelCorrelation.match_status == "MATCH_CONFIRMED",
    ).order_by(desc(ThreatIntelCorrelation.detected_at), desc(ThreatIntelCorrelation.correlation_id)).limit(per_source_limit + 1).all()
    scanned_records += len(intel_rows)
    if len(intel_rows) > per_source_limit:
        truncated = True
        intel_rows = intel_rows[:per_source_limit]
    capture_provenance = _capture_provenance(
        db, {row.capture_id for row in intel_rows if row.capture_id},
    )
    intel_count = 0
    for row in intel_rows:
        evidence = row.evidence if isinstance(row.evidence, dict) else {}
        if _record_is_synthetic(row.source_module, evidence):
            excluded_synthetic += 1
            continue
        matched_ip = row.matched_observed_value if row.ioc_type in {"IPV4", "IPV6"} else None
        events.append(_map_candidate(
            module="FEATURE10", record_id=row.correlation_id, timestamp=row.observed_at or row.detected_at,
            source_type=(evidence.get("source_type") or capture_provenance.get(row.capture_id)
                         or "HISTORICAL"), source_run_id=row.job_id,
            capture_id=row.capture_id, flow_id=row.flow_id,
            source_ip=evidence.get("source_ip"), destination_ip=evidence.get("destination_ip"),
            category=f"IOC_{row.match_status}", severity=evidence.get("severity"), confidence=None,
            description="Confirmed threat-intelligence correlation with an observed capture value",
            payload=evidence, evidence=evidence, ioc_ip=matched_ip,
            evidence_references=[{"source_module": row.source_module, "source_record_id": row.flow_id or row.capture_id,
                                  "capture_id": row.capture_id, "flow_id": row.flow_id, "ioc_id": row.ioc_id}],
        ))
        intel_count += 1
    counts["FEATURE10"] = intel_count

    incident_rows = db.query(ManagedIncident).filter(ManagedIncident.merged_into_incident_id.is_(None)).order_by(
        desc(ManagedIncident.updated_at), desc(ManagedIncident.incident_id),
    ).limit(per_source_limit + 1).all()
    scanned_records += len(incident_rows)
    if len(incident_rows) > per_source_limit:
        truncated = True
        incident_rows = incident_rows[:per_source_limit]
    incident_count = 0
    incident_evidence_budget = MAX_INCIDENT_EVIDENCE_SCAN
    for row in incident_rows:
        if incident_evidence_budget <= 0:
            truncated = True
            break
        evidence_limit = min(100, incident_evidence_budget)
        evidence_rows = db.query(IncidentEvidence).filter(IncidentEvidence.incident_id == row.incident_id).order_by(
            IncidentEvidence.created_at.asc(), IncidentEvidence.evidence_id.asc(),
        ).limit(evidence_limit + 1).all()
        scanned_records += len(evidence_rows)
        if len(evidence_rows) > evidence_limit:
            truncated = True
            evidence_rows = evidence_rows[:evidence_limit]
        incident_evidence_budget -= len(evidence_rows)
        usable_evidence = [item for item in evidence_rows if not _record_is_synthetic(item.source_type, item.source_payload)]
        excluded_synthetic += len(evidence_rows) - len(usable_evidence)
        if not usable_evidence:
            continue
        source_ips = sorted({
            ip for item in usable_evidence
            if (ip := _first_ip(item.source_payload, None, {"source_ip", "src_ip", "observed_source_ip", "client_ip"}))
        })
        destination_ips = sorted({
            ip for item in usable_evidence
            if (ip := _first_ip(item.source_payload, None, {"destination_ip", "dst_ip", "observed_destination_ip", "resolver_ip", "server_ip"}))
        })
        # Incident evidence can contain multiple records; preserve all observed
        # endpoints in arrays while keeping scalar fields only when unambiguous.
        evidence_source_types = {
            _PROVENANCE_ALIASES.get(str(item.source_type or "").strip().upper())
            for item in usable_evidence
        }
        evidence_source_types.discard(None)
        incident_provenance = (
            next(iter(evidence_source_types)) if len(evidence_source_types) == 1
            else "MIXED" if len(evidence_source_types) > 1
            else "HISTORICAL"
        )
        evidence_capture_ids = {item.capture_id for item in usable_evidence if item.capture_id}
        evidence_flow_ids = {item.flow_id for item in usable_evidence if item.flow_id}
        incident = _map_candidate(
            module="FEATURE11", record_id=row.incident_id, timestamp=row.last_observed_at or row.updated_at,
            source_type=incident_provenance, source_run_id=None,
            capture_id=next(iter(evidence_capture_ids)) if len(evidence_capture_ids) == 1 else None,
            flow_id=next(iter(evidence_flow_ids)) if len(evidence_flow_ids) == 1 else None,
            source_ip=None, destination_ip=None, category=row.category, severity=row.severity,
            confidence=None, description=row.title, payload=row.evidence_summary,
            evidence=row.evidence_summary,
            evidence_references=[{"source_module": item.source_module, "source_record_id": item.source_record_id,
                                  "source_type": item.source_type, "capture_id": item.capture_id,
                                  "flow_id": item.flow_id}
                                 for item in usable_evidence],
        )
        incident["source_ips"] = source_ips
        incident["destination_ips"] = destination_ips
        incident["source_ip"] = source_ips[0] if len(source_ips) == 1 else None
        incident["destination_ip"] = destination_ips[0] if len(destination_ips) == 1 else None
        incident["source_provenance"] = incident_provenance
        incident["evidence"] = {"summary": row.evidence_summary, "references": incident["evidence_references"]}
        incident["incident_status"] = row.status
        incident["categories"] = row.categories
        incident["endpoint_ips"] = [("SOURCE", ip) for ip in source_ips] + [("DESTINATION", ip) for ip in destination_ips]
        events.append(incident)
        incident_count += 1
    counts["FEATURE11"] = incident_count

    legacy_rows = db.query(ThreatEvent).order_by(desc(ThreatEvent.created_at), desc(ThreatEvent.id)).limit(per_source_limit + 1).all()
    scanned_records += len(legacy_rows)
    if len(legacy_rows) > per_source_limit:
        truncated = True
        legacy_rows = legacy_rows[:per_source_limit]
    legacy_count = 0
    for row in legacy_rows:
        metadata = row.event_metadata if isinstance(row.event_metadata, dict) else {}
        alert_id = _nonempty_string(metadata.get("alert_id"))
        if alert_id and alert_id in canonical_alert_ids:
            continue
        source_type = metadata.get("source_type") or metadata.get("observation_classification")
        if _record_is_synthetic(source_type, metadata):
            excluded_synthetic += 1
            continue
        if str(metadata.get("origin") or "").strip().lower() != "sih26145":
            continue
        events.append(_map_candidate(
            module="SIH_EVENT", record_id=row.id, timestamp=metadata.get("timestamp") or row.created_at,
            source_type=source_type, source_run_id=metadata.get("source_run_id"), capture_id=metadata.get("capture_id"),
            flow_id=metadata.get("flow_id"), source_ip=row.source_ip,
            destination_ip=metadata.get("destination_ip") or metadata.get("resolver_ip"),
            category=metadata.get("threat_class") or row.event_type, severity=row.severity,
            confidence=row.confidence, description=row.description, payload=metadata,
            evidence=metadata.get("evidence", metadata),
            evidence_references=[{"source_module": "SIH_EVENT", "source_record_id": str(row.id),
                                  "alert_id": metadata.get("alert_id"), "capture_id": metadata.get("capture_id"),
                                  "flow_id": metadata.get("flow_id")}],
        ))
        legacy_count += 1
    counts["SIH_EVENT"] = legacy_count
    counts["EXCLUDED_SYNTHETIC"] = excluded_synthetic
    counts["_SCANNED_RECORDS"] = scanned_records
    return events, counts, truncated


async def build_threat_map_response(
    db: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    threat_class: str | None = None,
    engine: str | None = None,
    source_type: str | None = None,
    since: datetime | None = None,
) -> dict[str, Any]:
    """Return bounded persisted operational events with verified and unknown locations."""
    limit = max(1, min(int(limit), MAX_MAP_RESULTS))
    offset = max(0, min(int(offset), MAX_MAP_OFFSET))
    events, source_counts, scan_truncated = _collect_operational_events(db)
    severity_filter = severity.strip().upper() if severity and severity.strip() else None
    class_filter = threat_class.strip().casefold() if threat_class and threat_class.strip() else None
    engine_filter = engine.strip().upper() if engine and engine.strip() else None
    source_filter = _PROVENANCE_ALIASES.get(source_type.strip().upper()) if source_type and source_type.strip() else None
    since_utc = _as_utc(since)

    matched = []
    for event in events:
        event_time = _as_utc(datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))) if event.get("timestamp") else None
        if since_utc and (event_time is None or event_time < since_utc):
            continue
        if severity_filter and event.get("severity") != severity_filter:
            continue
        if class_filter and class_filter not in str(event.get("threat_class") or "").casefold():
            continue
        if engine_filter and event.get("source_module") != engine_filter:
            continue
        if source_filter and event.get("source_provenance") != source_filter:
            continue
        matched.append(event)

    matched.sort(key=lambda item: (
        item.get("timestamp") is not None,
        item.get("timestamp") or "",
        item.get("id") or "",
    ), reverse=True)
    page_events = matched[offset:offset + limit]

    endpoint_ips = []
    for event in page_events:
        endpoint_ips.extend(event.get("source_ips", []))
        endpoint_ips.extend(event.get("destination_ips", []))
        if event.get("ioc_ip"):
            endpoint_ips.append(event["ioc_ip"])
        for endpoint in event.get("endpoint_ips", []):
            if isinstance(endpoint, (tuple, list)) and len(endpoint) == 2:
                endpoint_ips.append(endpoint[1])
    endpoint_ips = list(dict.fromkeys(ip for ip in endpoint_ips if is_public_ip(ip)))

    try:
        geo_results = await geolocation_service.lookup_many(endpoint_ips)
        provider_status = geolocation_service.status()
    except Exception as exc:
        geo_results = {ip: {"location_ip": ip, "status": "UNAVAILABLE", "reason": f"LOOKUP_FAILED_{type(exc).__name__}",
                            "latitude": None, "longitude": None, "geolocation_verified": False,
                            "geolocation_source": None, "precision": "UNKNOWN", "accuracy": "UNKNOWN"}
                       for ip in endpoint_ips}
        provider_status = {"status": "ERROR", "active_provider": None,
                           "reason": f"Geolocation lookup failed ({type(exc).__name__})."}
    if any(
        result.get("reason") in {"IPINFO_LOOKUP_FAILED", "IPINFO_PROVIDER_UNAVAILABLE"}
        for result in geo_results.values() if isinstance(result, dict)
    ):
        provider_status = {
            **provider_status,
            "status": "UNAVAILABLE",
            "active_provider": "IPINFO_CORE",
            "reason": "IPinfo Core is configured but its lookup request did not return usable data.",
        }

    items: list[dict[str, Any]] = []
    events_without_verified_location = 0
    geolocated_event_count = 0
    for event in page_events:
        metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
        locations = _geo_candidates(metadata, event.get("source_ip") or "", event.get("destination_ip"))
        location_by_role: dict[str, dict[str, Any] | None] = {"SOURCE": None, "DESTINATION": None}
        candidate_roles: list[tuple[str, str]] = []
        candidate_roles.extend(("SOURCE", ip) for ip in event.get("source_ips", []))
        candidate_roles.extend(("DESTINATION", ip) for ip in event.get("destination_ips", []))
        if event.get("ioc_ip"):
            candidate_roles.append(("IOC_MATCH", event["ioc_ip"]))
        candidate_roles.extend(
            (str(role), str(ip)) for role, ip in event.get("endpoint_ips", [])
            if isinstance(role, str) and isinstance(ip, str)
        )

        for role, ip in candidate_roles:
            result = geo_results.get(ip)
            if not is_public_ip(ip):
                result = {"location_ip": ip, "status": "UNKNOWN", "reason": "PRIVATE_OR_NONPUBLIC_IP",
                          "geolocation_verified": False, "latitude": None, "longitude": None,
                          "geolocation_source": None, "precision": "UNKNOWN", "accuracy": "UNKNOWN"}
            if result is None:
                result = {"location_ip": ip, "status": "UNKNOWN", "reason": "GEOLOCATION_UNAVAILABLE",
                          "geolocation_verified": False, "latitude": None, "longitude": None,
                          "geolocation_source": None, "precision": "UNKNOWN", "accuracy": "UNKNOWN"}
            enriched = {**result, "location_ip": ip, "location_role": role}
            if role == "SOURCE":
                location_by_role["SOURCE"] = enriched
            elif role == "DESTINATION":
                location_by_role["DESTINATION"] = enriched
            if result.get("geolocation_verified") is True:
                locations.append(enriched)

        # Preserve verified coordinates already attached by an earlier approved
        # enrichment path; do not invent replacements for old event metadata.
        unique_locations: list[dict[str, Any]] = []
        seen_location_keys = set()
        for location in locations:
            key = (location.get("location_ip"), location.get("location_role"), location.get("latitude"), location.get("longitude"), location.get("geolocation_source"))
            if key not in seen_location_keys:
                unique_locations.append(location)
                seen_location_keys.add(key)

        event["locations"] = unique_locations
        event["source_geolocation"] = location_by_role["SOURCE"]
        event["destination_geolocation"] = location_by_role["DESTINATION"]
        if unique_locations:
            event["location_status"] = "VERIFIED"
            event["location_reason"] = None
            geolocated_event_count += 1
        else:
            event["location_status"] = "UNKNOWN"
            reasons = [
                (location_by_role.get(role) or {}).get("reason")
                for role, _ in candidate_roles
                if (location_by_role.get(role) or {}).get("reason")
            ]
            reasons.extend(
                (geo_results.get(ip) or {}).get("reason")
                for _, ip in candidate_roles
                if (geo_results.get(ip) or {}).get("reason")
            )
            event["location_reason"] = reasons[0] if reasons else (
                "NO_PUBLIC_ENDPOINT_IP" if not candidate_roles else "LOCATION_NOT_VERIFIED"
            )
            events_without_verified_location += 1
        event.pop("metadata", None)
        items.append(event)

    if geolocated_event_count and events_without_verified_location:
        status = "PARTIAL"
    elif geolocated_event_count:
        status = "AVAILABLE"
    elif page_events:
        status = "GEOLOCATION_UNAVAILABLE"
    else:
        status = "EMPTY"

    provider_failure_reasons = {
        str(result.get("reason")) for result in geo_results.values()
        if isinstance(result, dict) and result.get("status") == "UNKNOWN" and result.get("reason")
    }
    provider_reason = provider_status.get("reason")
    if provider_reason is None and provider_failure_reasons:
        provider_reason = sorted(provider_failure_reasons)[0]
    has_more = offset + len(page_events) < len(matched)

    return {
        "status": status,
        "geolocation_provider_status": provider_status.get("status", "UNAVAILABLE"),
        "geolocation_provider": provider_status,
        "geolocation_provider_reason": provider_reason,
        "items": items,
        "counts": {
            "records_scanned": source_counts.get("_SCANNED_RECORDS", 0),
            "operational_events_matching_filters": len(matched),
            "geolocated_events_returned": geolocated_event_count,
            "events_without_verified_location": events_without_verified_location,
            "unknown_location_events_returned": events_without_verified_location,
            "page_returned": len(items),
            "offset": offset,
            "next_offset": offset + len(items) if has_more else None,
            "has_more": has_more,
            "excluded_synthetic_events": source_counts.get("EXCLUDED_SYNTHETIC", 0),
            "source_counts": {key: value for key, value in source_counts.items()
                               if not key.startswith("_") and key != "EXCLUDED_SYNTHETIC"},
            "scan_limit": MAX_EVENT_SCAN,
            "scan_truncated": scan_truncated,
        },
        "filters": {
            "limit": limit,
            "offset": offset,
            "severity": severity_filter,
            "threat_class": threat_class.strip() if threat_class and threat_class.strip() else None,
            "engine": engine_filter,
            "source_type": source_filter,
            "since": since_utc.isoformat() if since_utc else None,
        },
    }
