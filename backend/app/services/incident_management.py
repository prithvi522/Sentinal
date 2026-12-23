"""Evidence-only incident correlation and case workflow for Feature 11."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models.ai_ml import AiMlAssessment
from app.models.botnet_detection import BotnetDetectionAlert
from app.models.ddos_detection import DdosDetectionAlert
from app.models.dns_detection import DnsDetectionAlert
from app.models.encrypted_traffic import EncryptedTrafficAlert
from app.models.exfiltration_detection import ExfiltrationDetectionAlert
from app.models.incident_management import (
    IncidentAudit, IncidentCorrelationDecision, IncidentCorrelationPolicy, IncidentCorrelationRun,
    IncidentEvidence, IncidentNote, ManagedIncident,
)
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import ThreatIntelCorrelation, ThreatIntelProviderLookup
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.incident_management import IncidentCorrelationPolicyPayload


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value is not None else None


def _json_safe(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return _iso(value)
    if depth >= 8:
        return str(value)[:1000]
    if isinstance(value, dict):
        return {str(key)[:128]: _json_safe(item, depth + 1) for key, item in list(value.items())[:512]}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item, depth + 1) for item in value[:512]]
    return str(value)[:2000]


def _digest(value: Any) -> str:
    raw = json.dumps(_json_safe(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_simulated(source_type: Any, payload: Any) -> bool:
    source = str(source_type or "").upper()
    if any(token in source for token in ("SIMULAT", "DEMO", "ATTACK_TEST")):
        return True
    for key, value in _walk(payload):
        if key == "simulated" and value is True:
            return True
        if key in {"origin", "source"} and str(value or "").strip().lower() in {
            "demo", "sih_demo", "attack_simulator", "sih_benchmark", "simulated",
        }:
            return True
    return False


def _walk(payload: Any) -> Iterable[tuple[str, Any]]:
    stack: list[tuple[Any, int]] = [(payload, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > 7:
            continue
        if isinstance(current, dict):
            for key, value in list(current.items())[:512]:
                yield str(key).lower(), value
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(current, list):
            for value in current[:256]:
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))


def _string_values(payload: Any, keys: set[str]) -> set[str]:
    values: set[str] = set()
    for key, value in _walk(payload):
        if key not in keys:
            continue
        candidates = value if isinstance(value, list) else [value]
        for item in candidates[:256]:
            if isinstance(item, str) and item.strip():
                values.add(item.strip()[:2048])
    return values


def _normal(values: Iterable[str]) -> set[str]:
    return {value.strip().lower().rstrip(".") for value in values if value.strip()}


@dataclass
class SourceRecord:
    source_module: str
    source_record_id: str
    source_record_key: str
    source_type: str | None
    capture_id: str | None
    flow_ids: set[str]
    source_ips: set[str]
    domains: set[str]
    tls_fingerprints: set[str]
    ioc_ids: set[str]
    references: set[str]
    observed_at: datetime | None
    category: str | None
    severity: str | None
    confidence_score: float | None
    evidence_type: str
    source_payload: dict[str, Any]
    missing_evidence: list[str] = field(default_factory=list)


def _make_source_record(
    *, source_module: str, source_record_id: str, source_type: str | None, capture_id: str | None,
    flow_id: str | None, observed_at: Any, category: str | None, severity: str | None,
    confidence_score: Any, source_payload: dict[str, Any], ioc_id: str | None = None,
    evidence_type: str = "DETECTION",
) -> SourceRecord:
    values = _string_values(source_payload, {
        "source_ip", "src_ip", "observed_source_ip", "destination_ip", "dst_ip",
        "observed_destination_ip", "ip_address", "ip",
    })
    values.update(item for item in (source_payload.get("source_ip"), source_payload.get("destination_ip")) if isinstance(item, str))
    flows = _string_values(source_payload, {
        "flow_id", "flow_ids", "flow_references", "actual_flow_ids", "contributing_flow_ids",
    })
    if flow_id:
        flows.add(str(flow_id))
    iocs = _string_values(source_payload, {"ioc_id", "ioc_ids", "matched_ioc_id", "threat_intel_ioc_id"})
    if ioc_id:
        iocs.add(str(ioc_id))
    domains = _normal(_string_values(source_payload, {
        "domain", "domain_name", "dns_name", "query_name", "queried_domain", "qname", "hostname", "sni",
    }))
    tls = _normal(_string_values(source_payload, {"ja3", "ja3s", "ja4", "tls_fingerprint", "fingerprint_value"}))
    references: set[str] = set()
    for key, value in _walk(source_payload):
        if key not in {"related_alert_ids", "supporting_alert_ids", "source_alert_ids", "evidence_refs", "related_evidence"}:
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and ":" in item:
                references.add(item.strip().upper())
            elif isinstance(item, dict):
                module = item.get("source_module") or item.get("module")
                record_id = item.get("source_record_id") or item.get("alert_id") or item.get("record_id")
                if module and record_id:
                    references.add(f"{str(module).upper()}:{record_id}")
    event_time = _parse_time(observed_at)
    key = f"{source_module}:{source_record_id}"
    missing = []
    if not event_time:
        missing.append("event_timestamp")
    if not values:
        missing.append("source_or_destination_ip")
    if not flows:
        missing.append("flow_id")
    if not iocs:
        missing.append("ioc_id")
    try:
        confidence = float(confidence_score) if confidence_score is not None else None
    except (ValueError, TypeError, OverflowError):
        confidence = None
    evidence_snapshot = _json_safe(source_payload)
    evidence_snapshot["_feature11_evidence_refs"] = {
        "flow_ids": sorted(str(item)[:128] for item in flows if item),
        "ioc_ids": sorted(str(item)[:128] for item in iocs if item),
        "source_ips": sorted(_normal(values)),
        "domains": sorted(domains),
        "tls_fingerprints": sorted(tls),
        "source_references": sorted(references),
    }
    return SourceRecord(
        source_module=source_module, source_record_id=str(source_record_id)[:255],
        source_record_key=hashlib.sha256(key.encode("utf-8")).hexdigest(),
        source_type=str(source_type).upper() if source_type else None,
        capture_id=str(capture_id)[:64] if capture_id else None,
        flow_ids={str(item)[:128] for item in flows if item} | ({str(flow_id)[:128]} if flow_id else set()),
        source_ips=_normal(values), domains=domains, tls_fingerprints=tls, ioc_ids=iocs,
        references=references, observed_at=event_time, category=str(category).strip()[:128] if category else None,
        severity=str(severity).strip().upper()[:16] if severity else None,
        confidence_score=confidence, evidence_type=evidence_type,
        source_payload=evidence_snapshot, missing_evidence=missing,
    )


def _candidate_from_alert_row(module: str, row: Any) -> SourceRecord | None:
    payload = row.alert_json if isinstance(getattr(row, "alert_json", None), dict) else {}
    source_type = getattr(row, "source_type", None) or payload.get("source_type")
    if _is_simulated(source_type, payload):
        return None
    record_id = getattr(row, "alert_id", None)
    if not record_id:
        return None
    category = (getattr(row, "threat_category", None) or getattr(row, "detection_category", None)
                or getattr(row, "threat_class", None) or payload.get("threat_class") or payload.get("threat_category"))
    return _make_source_record(
        source_module=module, source_record_id=str(record_id), source_type=source_type,
        capture_id=getattr(row, "capture_id", None) or payload.get("capture_id"),
        flow_id=getattr(row, "flow_id", None) or payload.get("flow_id"),
        observed_at=getattr(row, "timestamp", None), category=category,
        severity=getattr(row, "severity", None) or payload.get("severity"),
        confidence_score=payload.get("confidence_score"),
        source_payload={"source_table": row.__class__.__tablename__, "source_record": payload,
                        "source_columns": {name: getattr(row, name, None) for name in (
                            "alert_id", "source_type", "source_run_id", "capture_id", "flow_id", "source_ip",
                            "destination_ip", "resolver_ip", "threat_category", "detection_category", "threat_class",
                            "severity", "timestamp",
                        ) if hasattr(row, name)}},
    )


_DETECTION_SOURCES = [
    ("FEATURE3", DdosDetectionAlert, DdosDetectionAlert.timestamp),
    ("FEATURE4", ReconDetectionAlert, ReconDetectionAlert.timestamp),
    ("FEATURE5", BotnetDetectionAlert, BotnetDetectionAlert.timestamp),
    ("FEATURE6", DnsDetectionAlert, DnsDetectionAlert.timestamp),
    ("FEATURE7", EncryptedTrafficAlert, EncryptedTrafficAlert.timestamp),
    ("FEATURE8", ExfiltrationDetectionAlert, ExfiltrationDetectionAlert.timestamp),
]
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_ALLOWED_TRANSITIONS = {
    "NEW": {"OPEN", "INVESTIGATING"},
    "OPEN": {"INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED", "CLOSED"},
    "INVESTIGATING": {"OPEN", "CONTAINMENT_RECOMMENDED", "RESOLVED", "CLOSED"},
    "CONTAINMENT_RECOMMENDED": {"INVESTIGATING", "RESOLVED", "CLOSED"},
    "RESOLVED": {"REOPENED", "CLOSED"},
    "CLOSED": {"REOPENED"},
    "REOPENED": {"OPEN", "INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED", "CLOSED"},
}
_ANALYST_TRANSITIONS = {
    "NEW": {"OPEN", "INVESTIGATING"},
    "OPEN": {"INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED"},
    "INVESTIGATING": {"OPEN", "CONTAINMENT_RECOMMENDED", "RESOLVED"},
    "CONTAINMENT_RECOMMENDED": {"INVESTIGATING", "RESOLVED"},
    "RESOLVED": {"REOPENED"},
    "CLOSED": {"REOPENED"},
    "REOPENED": {"OPEN", "INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED"},
}


class IncidentService:
    @staticmethod
    def get_policy(db: Session) -> tuple[IncidentCorrelationPolicyPayload | None, int | None, list[str]]:
        row = db.get(IncidentCorrelationPolicy, 1)
        if row is None:
            return None, None, ["An administrator has not configured the incident correlation policy."]
        try:
            return IncidentCorrelationPolicyPayload.model_validate(row.payload), row.version, []
        except ValidationError as exc:
            return None, row.version, [f"{'.'.join(str(part) for part in item['loc'])}: {item['msg']}" for item in exc.errors()]

    @staticmethod
    def save_policy(db: Session, payload: IncidentCorrelationPolicyPayload, user: User) -> int:
        row = db.get(IncidentCorrelationPolicy, 1)
        version = row.version + 1 if row else 1
        if row is None:
            row = IncidentCorrelationPolicy(id=1, version=version, payload=payload.model_dump(mode="json"), updated_by=user.email)
            db.add(row)
        else:
            row.version = version
            row.payload = payload.model_dump(mode="json")
            row.updated_by = user.email
            row.updated_at = _utcnow_naive()
        db.commit()
        return version

    @staticmethod
    def _source_record_key(candidate: SourceRecord) -> str:
        return candidate.source_record_key

    @staticmethod
    def _load_detection_candidates(db: Session, maximum: int) -> tuple[list[SourceRecord], bool, dict[str, int]]:
        candidates: list[SourceRecord] = []
        source_counts: dict[str, int] = {}
        total_sources = len(_DETECTION_SOURCES) + 2
        base_quota, remainder = divmod(maximum, total_sources)
        allocations = [base_quota + (1 if index < remainder else 0) for index in range(total_sources)]
        truncated = False
        source_index = 0
        for module, model, timestamp_column in _DETECTION_SOURCES:
            quota = allocations[source_index]
            source_index += 1
            if quota <= 0:
                continue
            query = db.query(model).order_by(timestamp_column.desc(), model.id.desc())
            rows = query.limit(quota + 1).all()
            if len(rows) > quota:
                truncated = True
                rows = rows[:quota]
            picked = [record for row in rows if (record := _candidate_from_alert_row(module, row)) is not None]
            candidates.extend(picked)
            source_counts[module] = len(picked)

        quota = allocations[source_index]
        source_index += 1
        ai_rows = db.query(AiMlAssessment).filter(AiMlAssessment.threat_class.is_not(None)).order_by(
            AiMlAssessment.created_at.desc(), AiMlAssessment.assessment_id.desc(),
        ).limit(quota + 1).all() if quota > 0 else []
        if len(ai_rows) > quota:
            truncated = True
            ai_rows = ai_rows[:quota]
        ai_count = 0
        for row in ai_rows:
            payload = row.result_json if isinstance(row.result_json, dict) else {}
            if payload.get("alert_published") is not True or _is_simulated(row.source_type, payload):
                continue
            candidates.append(_make_source_record(
                source_module="FEATURE9", source_record_id=row.assessment_id, source_type=row.source_type,
                capture_id=row.capture_id, flow_id=row.flow_id,
                observed_at=payload.get("timestamp"), category=row.threat_class,
                severity=payload.get("severity"), confidence_score=payload.get("confidence_score"),
                source_payload={"source_table": AiMlAssessment.__tablename__, "source_record": payload,
                                "source_columns": {"assessment_id": row.assessment_id, "model_id": row.model_id,
                                                   "model_version": row.model_version, "source_run_id": row.source_run_id,
                                                   "capture_id": row.capture_id, "flow_id": row.flow_id,
                                                   "threat_class": row.threat_class}},
            ))
            ai_count += 1
        source_counts["FEATURE9"] = ai_count

        quota = allocations[source_index]
        ti_rows = db.query(ThreatIntelCorrelation).filter(
            ThreatIntelCorrelation.match_status == "MATCH_CONFIRMED",
        ).order_by(ThreatIntelCorrelation.detected_at.desc(), ThreatIntelCorrelation.correlation_id.desc()).limit(quota + 1).all() if quota > 0 else []
        if len(ti_rows) > quota:
            truncated = True
            ti_rows = ti_rows[:quota]
        ti_count = 0
        for row in ti_rows:
            evidence = row.evidence if isinstance(row.evidence, dict) else {}
            if _is_simulated(evidence.get("source_type"), evidence):
                continue
            value_type = row.ioc_type
            value = row.matched_observed_value
            provider_rows = db.query(ThreatIntelProviderLookup).filter(
                ThreatIntelProviderLookup.ioc_id == row.ioc_id,
                ThreatIntelProviderLookup.state == "AVAILABLE",
            ).order_by(ThreatIntelProviderLookup.completed_at.desc()).limit(4).all() if row.ioc_id else []
            provider_evidence = [{"provider": item.provider, "lookup_id": item.lookup_id,
                                  "completed_at": _iso(item.completed_at),
                                  "response_sha256": item.response_sha256,
                                  "response": item.response_summary}
                                 for item in provider_rows]
            payload = {"source_table": ThreatIntelCorrelation.__tablename__, "source_record": evidence,
                       "source_columns": {"correlation_id": row.correlation_id, "ioc_id": row.ioc_id,
                                          "capture_id": row.capture_id, "flow_id": row.flow_id,
                                          "source_module": row.source_module, "match_status": row.match_status,
                                          "ioc_type": value_type, "matched_observed_value": value,
                                          "intelligence_confidence": row.intelligence_confidence,
                                          "observed_at": _iso(row.observed_at)},
                       "provider_enrichment_evidence": provider_evidence}
            candidate = _make_source_record(
                source_module="FEATURE10", source_record_id=row.correlation_id,
                source_type=row.source_module, capture_id=row.capture_id, flow_id=row.flow_id,
                observed_at=row.observed_at, category=f"IOC_{row.match_status}", severity=None,
                confidence_score=None, source_payload=payload, ioc_id=row.ioc_id, evidence_type="IOC_MATCH",
            )
            if value and value_type in {"IPV4", "IPV6", "CIDR"}:
                candidate.source_ips.add(str(value).lower())
            if value and value_type == "DOMAIN":
                candidate.domains.add(str(value).lower().rstrip("."))
            if value and value_type in {"JA3", "JA3S", "JA4"}:
                candidate.tls_fingerprints.add(str(value).lower())
            candidates.append(candidate)
            ti_count += 1
        source_counts["FEATURE10"] = ti_count
        return candidates[:maximum], truncated, source_counts

    @staticmethod
    def _correlate(candidates: list[SourceRecord], policy: IncidentCorrelationPolicyPayload) -> tuple[list[list[int]], list[dict[str, Any]]]:
        parent = list(range(len(candidates)))

        def find(item: int) -> int:
            while parent[item] != item:
                parent[item] = parent[parent[item]]
                item = parent[item]
            return item

        def union(left: int, right: int) -> None:
            left_root, right_root = find(left), find(right)
            if left_root != right_root:
                parent[max(left_root, right_root)] = min(left_root, right_root)

        edges: dict[tuple[int, int, str], dict[str, Any]] = {}

        def add_edge(left: int, right: int, rule: str, support: dict[str, Any]) -> None:
            if left == right:
                return
            a, b = sorted((left, right))
            union(a, b)
            edge = edges.setdefault((a, b, rule), {"supporting_evidence": [], "missing_evidence": []})
            if support not in edge["supporting_evidence"]:
                edge["supporting_evidence"].append(support)
            missing = set(candidates[a].missing_evidence + candidates[b].missing_evidence)
            edge["missing_evidence"] = sorted(missing)

        rules = set(policy.correlation_rules)
        for rule, attr, label in (("SHARED_FLOW_ID", "flow_ids", "flow_id"), ("SHARED_IOC_ID", "ioc_ids", "ioc_id")):
            if rule not in rules:
                continue
            buckets: dict[str, list[int]] = defaultdict(list)
            for index, candidate in enumerate(candidates):
                for value in getattr(candidate, attr):
                    buckets[value].append(index)
            for value, indices in buckets.items():
                if len(indices) > 1:
                    anchor = indices[0]
                    for index in indices[1:]:
                        add_edge(anchor, index, rule, {label: value, "match": "exact"})

        if "EXPLICIT_EVIDENCE_REFERENCE" in rules:
            by_key = {f"{item.source_module}:{item.source_record_id}".upper(): index for index, item in enumerate(candidates)}
            for index, candidate in enumerate(candidates):
                for reference in candidate.references:
                    other = by_key.get(reference)
                    if other is not None and other != index:
                        add_edge(index, other, "EXPLICIT_EVIDENCE_REFERENCE", {"reference": reference})

        temporal_rules = (
            ("SHARED_CAPTURE_IP_WITHIN_WINDOW", "source_ips", "ip"),
            ("SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW", "domains", "domain"),
            ("SHARED_CAPTURE_TLS_WITHIN_WINDOW", "tls_fingerprints", "tls_fingerprint"),
        )
        for rule, attr, label in temporal_rules:
            if rule not in rules:
                continue
            buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
            for index, candidate in enumerate(candidates):
                if not candidate.capture_id or candidate.observed_at is None:
                    continue
                for value in getattr(candidate, attr):
                    buckets[(candidate.capture_id, value)].append(index)
            for (capture_id, value), indices in buckets.items():
                ordered = sorted(indices, key=lambda index: candidates[index].observed_at or datetime.min)
                anchor_position = 0
                while anchor_position < len(ordered):
                    anchor = ordered[anchor_position]
                    anchor_time = candidates[anchor].observed_at
                    if anchor_time is None:
                        anchor_position += 1
                        continue
                    next_position = anchor_position + 1
                    while next_position < len(ordered):
                        other = ordered[next_position]
                        other_time = candidates[other].observed_at
                        if other_time is None or (other_time - anchor_time).total_seconds() > policy.correlation_window_seconds:
                            break
                        add_edge(anchor, other, rule, {
                            "capture_id": capture_id, label: value,
                            "left_observed_at": _iso(anchor_time), "right_observed_at": _iso(other_time),
                            "delta_seconds": (other_time - anchor_time).total_seconds(),
                            "window_seconds": policy.correlation_window_seconds,
                        })
                        next_position += 1
                    anchor_position = max(anchor_position + 1, next_position)

        groups: dict[int, list[int]] = defaultdict(list)
        for index in range(len(candidates)):
            groups[find(index)].append(index)
        components = list(groups.values())
        component_by_index = {index: group_id for group_id, group in enumerate(components) for index in group}
        decisions = []
        for (left, right, rule), data in edges.items():
            decisions.append({
                "left": left, "right": right, "rule": rule,
                "supporting_evidence": data["supporting_evidence"],
                "missing_evidence": data["missing_evidence"],
                "source_modules": sorted({candidates[left].source_module, candidates[right].source_module}),
            })
        for index, candidate in enumerate(candidates):
            if not any(edge[0] == index or edge[1] == index for edge in edges):
                decisions.append({
                    "left": index, "right": None, "rule": "NO_RELATIONSHIP",
                    "supporting_evidence": [{"source_record": f"{candidate.source_module}:{candidate.source_record_id}",
                                             "explanation": "No configured correlation rule linked this record to another retained detection record."}],
                    "missing_evidence": candidate.missing_evidence,
                    "source_modules": [candidate.source_module],
                })
        return components, decisions

    @staticmethod
    def _append_audit(db: Session, incident_id: str, user_id: int | None, action: str,
                      previous: dict | None, new: dict | None, reason: str | None) -> IncidentAudit:
        audit = IncidentAudit(
            audit_id=uuid.uuid4().hex, incident_id=incident_id, user_id=user_id, action=action,
            previous_value=_json_safe(previous) if previous is not None else None,
            new_value=_json_safe(new) if new is not None else None, reason=reason,
        )
        db.add(audit)
        return audit

    @staticmethod
    def _evidence_row(incident_id: str, candidate: SourceRecord, *, source_record_key: str | None = None) -> IncidentEvidence:
        return IncidentEvidence(
            evidence_id=uuid.uuid4().hex, incident_id=incident_id,
            source_module=candidate.source_module, source_record_id=candidate.source_record_id,
            source_record_key=source_record_key, source_record_hash=_digest(candidate.source_payload),
            evidence_type=candidate.evidence_type, source_type=candidate.source_type,
            capture_id=candidate.capture_id, flow_id=next(iter(sorted(candidate.flow_ids)), None),
            ioc_id=next(iter(sorted(candidate.ioc_ids)), None), observed_at=candidate.observed_at,
            original_severity=candidate.severity, confidence_score=candidate.confidence_score,
            source_payload=candidate.source_payload,
        )

    @staticmethod
    def _capture_and_flow_evidence(db: Session, candidates: list[SourceRecord], maximum: int) -> tuple[dict[str, list[SourceRecord]], bool]:
        captures = sorted({candidate.capture_id for candidate in candidates if candidate.capture_id})
        if not captures:
            return {}, False
        flows_by_capture: dict[str, set[str]] = defaultdict(set)
        for candidate in candidates:
            if candidate.capture_id:
                flows_by_capture[candidate.capture_id].update(candidate.flow_ids)
        extras: dict[str, list[SourceRecord]] = defaultdict(list)
        visited_flows = 0
        truncated = False
        # Capture rows hold flow summaries as JSON. Fetch small capture batches and
        # retain only summaries directly referenced by correlated detections.
        for start in range(0, len(captures), 25):
            rows = db.query(TrafficCapture).filter(
                TrafficCapture.capture_id.in_(captures[start:start + 25]),
            ).all()
            for capture in rows:
                capture_id = capture.capture_id
                capture_payload = {
                    "source_table": TrafficCapture.__tablename__, "capture_id": capture.capture_id,
                    "file_name": capture.file_name, "status": capture.status,
                    "packet_count": capture.packet_count, "byte_count": capture.byte_count,
                    "flow_count": capture.flow_count, "packet_metadata_count": capture.packet_metadata_count,
                    "packet_metadata_truncated": capture.packet_metadata_truncated,
                    "directional_statistics": _json_safe(capture.directional_statistics),
                    "created_at": _iso(capture.created_at), "started_at": _iso(capture.started_at),
                    "completed_at": _iso(capture.completed_at),
                }
                extras[capture_id].append(_make_source_record(
                    source_module="FEATURE1", source_record_id=capture_id, source_type="CAPTURE_METADATA",
                    capture_id=capture_id, flow_id=None, observed_at=None, category=None,
                    severity=None, confidence_score=None, source_payload=capture_payload, evidence_type="CAPTURE",
                ))
                wanted = flows_by_capture.get(capture_id, set())
                for summary in capture.flow_summaries or []:
                    if visited_flows >= maximum:
                        truncated = True
                        break
                    if not isinstance(summary, dict):
                        continue
                    feature = summary.get("feature_record")
                    if not isinstance(feature, dict):
                        continue
                    flow_id = str(feature.get("flow_id") or summary.get("flow_id") or "")
                    if not flow_id or flow_id not in wanted:
                        continue
                    visited_flows += 1
                    extras[capture_id].append(_make_source_record(
                        source_module="FEATURE2", source_record_id=flow_id, source_type="FLOW_METADATA",
                        capture_id=capture_id, flow_id=flow_id,
                        observed_at=feature.get("first_observation") or feature.get("first_seen"),
                        category=None, severity=None, confidence_score=None,
                        source_payload={"source_table": TrafficCapture.__tablename__,
                                        "capture_id": capture_id, "feature_record": _json_safe(feature)},
                        evidence_type="FLOW",
                    ))
                if truncated:
                    break
            if truncated:
                break
        return extras, truncated

    @staticmethod
    def _incident_severity(candidates: list[SourceRecord], existing: list[IncidentEvidence] = ()) -> str:
        values = [candidate.severity for candidate in candidates]
        values.extend(row.original_severity for row in existing)
        recognized = [value for value in values if value in _SEVERITY_RANK]
        return max(recognized, key=lambda value: _SEVERITY_RANK[value]) if recognized else "UNAVAILABLE"

    @staticmethod
    def _incident_categories(candidates: list[SourceRecord], existing: ManagedIncident | None = None) -> list[str]:
        values = set(existing.categories if existing and isinstance(existing.categories, list) else [])
        values.update(candidate.category for candidate in candidates if candidate.category)
        return sorted(values)

    @staticmethod
    def _component_records(candidates: list[SourceRecord], indices: list[int]) -> list[SourceRecord]:
        return [candidates[index] for index in indices]

    @staticmethod
    def _find_incident_for_sources(db: Session, candidates: list[SourceRecord]) -> dict[str, IncidentEvidence]:
        keys = [candidate.source_record_key for candidate in candidates]
        found: dict[str, IncidentEvidence] = {}
        for start in range(0, len(keys), 400):
            rows = db.query(IncidentEvidence).filter(IncidentEvidence.source_record_key.in_(keys[start:start + 400])).all()
            found.update((row.source_record_key, row) for row in rows if row.source_record_key)
        return found

    @staticmethod
    def _add_candidate_evidence(db: Session, incident: ManagedIncident, candidate: SourceRecord,
                                actor_id: int, reason: str) -> bool:
        digest = _digest(candidate.source_payload)
        existing = db.query(IncidentEvidence).filter(
            IncidentEvidence.incident_id == incident.incident_id,
            IncidentEvidence.source_module == candidate.source_module,
            IncidentEvidence.source_record_id == candidate.source_record_id,
            IncidentEvidence.source_record_hash == digest,
        ).first()
        if existing:
            return False
        key_occupied = db.query(IncidentEvidence.evidence_id).filter(
            IncidentEvidence.source_record_key == candidate.source_record_key,
        ).first()
        record_key = candidate.source_record_key if key_occupied is None else None
        db.add(IncidentService._evidence_row(incident.incident_id, candidate, source_record_key=record_key))
        IncidentService._append_audit(
            db, incident.incident_id, actor_id, "EVIDENCE_LINKED", None,
            {"source_module": candidate.source_module, "source_record_id": candidate.source_record_id,
             "source_record_hash": digest, "evidence_type": candidate.evidence_type}, reason,
        )
        return True

    @staticmethod
    def _capture_flow_by_component(extras: dict[str, list[SourceRecord]], records: list[SourceRecord]) -> list[SourceRecord]:
        capture_ids = {candidate.capture_id for candidate in records if candidate.capture_id}
        flow_ids = {flow for candidate in records for flow in candidate.flow_ids}
        return [item for capture_id in capture_ids for item in extras.get(capture_id or "", [])
                if item.evidence_type == "CAPTURE" or (item.evidence_type == "FLOW" and item.source_record_id in flow_ids)]

    @staticmethod
    def run_correlation(db: Session, user: User, reason: str) -> dict[str, Any]:
        policy, policy_version, errors = IncidentService.get_policy(db)
        if policy is None or policy_version is None:
            raise ValueError("A valid administrator incident correlation policy is required: " + "; ".join(errors))
        candidates, truncated, source_counts = IncidentService._load_detection_candidates(db, policy.max_records_per_run)
        extras, capture_flows_truncated = IncidentService._capture_and_flow_evidence(
            db, candidates, policy.max_capture_flows_per_run,
        )
        truncated = truncated or capture_flows_truncated
        components, decisions = IncidentService._correlate(candidates, policy)
        candidate_incidents = IncidentService._find_incident_for_sources(db, candidates)
        run_id = uuid.uuid4().hex
        run = IncidentCorrelationRun(
            run_id=run_id, requested_by=user.email, policy_version=policy_version,
            state="RUNNING", records_considered=len(candidates), incidents_created=0,
            incidents_updated=0, decisions_recorded=0, records_truncated=truncated,
            source_counts=source_counts,
        )
        db.add(run)
        db.flush()
        component_incident_ids: dict[int, str] = {}
        created = updated = decisions_added = 0
        now = _utcnow_naive()
        try:
            for component_index, indices in enumerate(components):
                records = IncidentService._component_records(candidates, indices)
                existing_rows = [candidate_incidents[item.source_record_key] for item in records
                                 if item.source_record_key in candidate_incidents]
                existing_ids = sorted({row.incident_id for row in existing_rows})
                case_ids_for_component: set[str] = set()
                changed = False
                creation_audit: IncidentAudit | None = None
                is_existing_case = bool(existing_ids)
                if existing_ids:
                    roots: dict[str, ManagedIncident] = {}
                    for existing_id in existing_ids:
                        root, _ = IncidentService._canonical_incident(db, existing_id)
                        if root is not None:
                            roots[root.incident_id] = root
                    existing_cases = sorted(roots.values(), key=lambda item: (item.created_at, item.incident_id))
                    incident = existing_cases[0]
                    case_ids_for_component.add(incident.incident_id)
                    for secondary in existing_cases[1:]:
                        if secondary.merged_into_incident_id != incident.incident_id:
                            previous = {"merged_into_incident_id": secondary.merged_into_incident_id}
                            secondary.merged_into_incident_id = incident.incident_id
                            secondary.updated_at = now
                            IncidentService._append_audit(db, secondary.incident_id, user.id,
                                "CORRELATION_MERGED_INTO", previous,
                                {"merged_into_incident_id": incident.incident_id}, reason)
                            changed = True
                        case_ids_for_component.add(secondary.incident_id)
                else:
                    correlation_key = _digest(sorted(item.source_record_key for item in records))
                    incident = db.query(ManagedIncident).filter_by(correlation_key=correlation_key).first()
                    if incident is None:
                        incident_id = uuid.uuid4().hex
                        categories = IncidentService._incident_categories(records)
                        category = categories[0] if len(categories) == 1 else "MULTI_CATEGORY" if categories else "UNAVAILABLE"
                        incident = ManagedIncident(
                            incident_id=incident_id, correlation_key=correlation_key,
                            title="SentinelAI Incident: " + (categories[0] if len(categories) == 1 else "Multiple Detection Categories" if categories else "Unclassified Detection"),
                            category=category, categories=categories, status="NEW",
                            severity=IncidentService._incident_severity(records),
                            first_observed_at=min((item.observed_at for item in records if item.observed_at), default=None),
                            last_observed_at=max((item.observed_at for item in records if item.observed_at), default=None),
                            assigned_analyst_id=None, resolution_notes=None,
                            evidence_summary={}, correlation_explanation={}, created_at=now, updated_at=now,
                        )
                        db.add(incident)
                        db.flush()
                        creation_audit = IncidentService._append_audit(db, incident_id, user.id,
                            "INCIDENT_CREATED", None,
                            {"status": "NEW", "source_records": [f"{item.source_module}:{item.source_record_id}" for item in records]},
                            reason)
                        created += 1
                        changed = True
                    else:
                        is_existing_case = True
                    case_ids_for_component.add(incident.incident_id)
                component_incident_ids[component_index] = incident.incident_id

                for candidate in records:
                    changed = IncidentService._add_candidate_evidence(db, incident, candidate, user.id,
                        f"Explicit correlation run {run_id}: {reason}") or changed
                for extra in IncidentService._capture_flow_by_component(extras, records):
                    changed = IncidentService._add_candidate_evidence(db, incident, extra, user.id,
                        f"Capture/flow metadata referenced by correlated records in run {run_id}.") or changed

                db.flush()
                all_evidence = db.query(IncidentEvidence).filter(
                    IncidentEvidence.incident_id.in_(case_ids_for_component),
                ).all()
                previous_severity = incident.severity
                incident.severity = IncidentService._incident_severity(records, all_evidence)
                if previous_severity != incident.severity:
                    changed = True
                    IncidentService._append_audit(db, incident.incident_id, user.id, "SEVERITY_INHERITED",
                        {"severity": previous_severity}, {"severity": incident.severity},
                        "Derived from the highest recognized severity in retained supporting source records.")
                previous_case_summary = {
                    "title": incident.title, "category": incident.category, "categories": incident.categories,
                    "first_observed_at": _iso(incident.first_observed_at),
                    "last_observed_at": _iso(incident.last_observed_at),
                    "evidence_summary": incident.evidence_summary,
                    "correlation_explanation": incident.correlation_explanation,
                }
                categories = set(incident.categories if isinstance(incident.categories, list) else [])
                for case_id in case_ids_for_component:
                    related_case = db.get(ManagedIncident, case_id)
                    if related_case and isinstance(related_case.categories, list):
                        categories.update(related_case.categories)
                categories.update(item.category for item in records if item.category)
                categories = sorted(categories)
                incident.categories = categories
                incident.category = categories[0] if len(categories) == 1 else "MULTI_CATEGORY" if categories else "UNAVAILABLE"
                observed = [row.observed_at for row in all_evidence if row.observed_at]
                observed.extend(item.observed_at for item in records if item.observed_at)
                incident.first_observed_at = min(observed, default=incident.first_observed_at)
                incident.last_observed_at = max(observed, default=incident.last_observed_at)
                incident.title = "SentinelAI Incident: " + (categories[0] if len(categories) == 1 else "Multiple Detection Categories" if categories else "Unclassified Detection")
                evidence_ids = [row.evidence_id for row in all_evidence]
                incident.evidence_summary = {
                    "evidence_count": len(all_evidence),
                    "alert_count": sum(row.evidence_type == "DETECTION" for row in all_evidence),
                    "capture_ids": sorted({row.capture_id for row in all_evidence if row.capture_id}),
                    "flow_ids": sorted({flow_id for row in all_evidence
                                         for flow_id in IncidentService._public_evidence(row)["flow_ids"]}),
                    "ioc_ids": sorted({ioc_id for row in all_evidence
                                        for ioc_id in IncidentService._public_evidence(row)["ioc_ids"]}),
                    "source_modules": sorted({row.source_module for row in all_evidence}),
                    "evidence_ids": evidence_ids,
                }
                component_decisions = [item for item in decisions if item["left"] in indices and (item["right"] is None or item["right"] in indices)]
                relationship_summaries = []
                for item in component_decisions:
                    left = candidates[item["left"]]
                    right = candidates[item["right"]] if item["right"] is not None else None
                    left_ref = f"{left.source_module}:{left.source_record_id}"
                    right_ref = f"{right.source_module}:{right.source_record_id}" if right else None
                    pair_key = _digest({"left": min(left_ref, right_ref or left_ref),
                                        "right": max(left_ref, right_ref or left_ref), "rule": item["rule"]})
                    existing_decision = db.query(IncidentCorrelationDecision).filter_by(decision_key=pair_key).first()
                    if existing_decision is None:
                        relationship_time = now
                        db.add(IncidentCorrelationDecision(
                            decision_id=uuid.uuid4().hex, decision_key=pair_key,
                            incident_id=incident.incident_id,
                            left_source_module=left.source_module, left_source_record_id=left.source_record_id,
                            right_source_module=right.source_module if right else left.source_module,
                            right_source_record_id=right.source_record_id if right else left.source_record_id,
                            rule_applied=item["rule"],
                            supporting_evidence={"considered_records": [left_ref] + ([right_ref] if right_ref else []),
                                                 "evidence": item["supporting_evidence"]},
                            missing_evidence=item["missing_evidence"], source_modules=item["source_modules"],
                            correlated_at=now,
                        ))
                        decisions_added += 1
                        changed = True
                        relationship_evidence = item["supporting_evidence"]
                        missing_evidence = item["missing_evidence"]
                        relationship_modules = item["source_modules"]
                    else:
                        relationship_time = existing_decision.correlated_at
                        relationship_evidence = (existing_decision.supporting_evidence or {}).get("evidence", [])
                        missing_evidence = existing_decision.missing_evidence
                        relationship_modules = existing_decision.source_modules
                    relationship_summaries.append({
                        "considered_records": [left_ref] + ([right_ref] if right_ref else []),
                        "rule_applied": item["rule"], "supporting_evidence": relationship_evidence,
                        "missing_evidence": missing_evidence, "source_modules": relationship_modules,
                        "correlation_timestamp": _iso(relationship_time),
                    })
                next_explanation = {
                    "policy_version": policy_version, "correlation_window_seconds": policy.correlation_window_seconds,
                    "relationships": relationship_summaries,
                    "records_considered": [f"{item.source_module}:{item.source_record_id}" for item in records],
                    "missing_evidence": {f"{item.source_module}:{item.source_record_id}": item.missing_evidence for item in records if item.missing_evidence},
                    "severity_rule": "highest recognized source severity; UNAVAILABLE when no supporting source record supplies a recognized severity",
                    "confidence_semantics": "No incident confidence is calculated; source confidence remains attached to its immutable evidence record.",
                }
                incident.correlation_explanation = next_explanation
                incident.title = "SentinelAI Incident: " + (categories[0] if len(categories) == 1 else "Multiple Detection Categories" if categories else "Unclassified Detection")
                next_case_summary = {
                    "title": incident.title, "category": incident.category, "categories": incident.categories,
                    "first_observed_at": _iso(incident.first_observed_at),
                    "last_observed_at": _iso(incident.last_observed_at),
                    "evidence_summary": incident.evidence_summary,
                    "correlation_explanation": incident.correlation_explanation,
                }
                if creation_audit is not None:
                    creation_audit.new_value = _json_safe({
                        **next_case_summary, "incident_id": incident.incident_id,
                        "status": incident.status, "severity": incident.severity,
                        "assigned_analyst_id": incident.assigned_analyst_id,
                        "resolution_notes": incident.resolution_notes,
                    })
                if _digest(previous_case_summary) != _digest(next_case_summary):
                    changed = True
                    if is_existing_case:
                        IncidentService._append_audit(db, incident.incident_id, user.id,
                            "CORRELATION_EVIDENCE_UPDATED", previous_case_summary, next_case_summary,
                            f"Incident refreshed by explicit correlation run {run_id}: {reason}")
                if is_existing_case and changed:
                    updated += 1
                if changed:
                    incident.updated_at = now

            run.state = "COMPLETED"
            run.incidents_created = created
            run.incidents_updated = updated
            run.decisions_recorded = decisions_added
            db.commit()
        except Exception:
            db.rollback()
            raise
        return {
            "run_id": run_id, "state": "COMPLETED", "policy_version": policy_version,
            "records_considered": len(candidates), "incidents_created": created,
            "incidents_updated": updated, "decisions_recorded": decisions_added,
            "records_truncated": truncated, "source_counts": source_counts,
            "relationship_rules": sorted({item["rule"] for item in decisions if item["rule"] != "NO_RELATIONSHIP"}),
            "correlation_timestamp": _iso(now),
        }

    @staticmethod
    def _canonical_incident(db: Session, incident_id: str) -> tuple[ManagedIncident | None, list[str]]:
        incident = db.get(ManagedIncident, incident_id)
        if incident is None:
            return None, []
        root = incident
        visited = {incident.incident_id}
        while root.merged_into_incident_id and root.merged_into_incident_id not in visited:
            visited.add(root.incident_id)
            next_row = db.get(ManagedIncident, root.merged_into_incident_id)
            if next_row is None:
                break
            root = next_row
        case_ids = [root.incident_id]
        frontier = [root.incident_id]
        while frontier:
            children = [row.incident_id for row in db.query(ManagedIncident.incident_id).filter(
                ManagedIncident.merged_into_incident_id.in_(frontier),
            ).all()]
            frontier = [child_id for child_id in children if child_id not in visited]
            visited.update(frontier)
            case_ids.extend(frontier)
        return root, case_ids

    @staticmethod
    def _public_evidence(row: IncidentEvidence) -> dict[str, Any]:
        normalized = row.source_payload.get("_feature11_evidence_refs", {}) if isinstance(row.source_payload, dict) else {}
        flow_ids = set(normalized.get("flow_ids", [])) if isinstance(normalized, dict) else set()
        ioc_ids = set(normalized.get("ioc_ids", [])) if isinstance(normalized, dict) else set()
        if row.flow_id:
            flow_ids.add(row.flow_id)
        if row.ioc_id:
            ioc_ids.add(row.ioc_id)
        return {
            "evidence_id": row.evidence_id, "source_module": row.source_module,
            "source_record_id": row.source_record_id, "evidence_type": row.evidence_type,
            "source_type": row.source_type, "capture_id": row.capture_id, "flow_id": row.flow_id,
            "flow_ids": sorted(flow_ids), "ioc_id": row.ioc_id, "ioc_ids": sorted(ioc_ids),
            "observed_at": _iso(row.observed_at),
            "original_severity": row.original_severity,
            "confidence_score": row.confidence_score,
            "source_record_hash": row.source_record_hash,
            "source_payload": row.source_payload,
            "created_at": _iso(row.created_at),
        }

    @staticmethod
    def _public_incident(db: Session, row: ManagedIncident, *, detail: bool = False) -> dict[str, Any]:
        assigned = db.get(User, row.assigned_analyst_id) if row.assigned_analyst_id else None
        canonical, case_ids = IncidentService._canonical_incident(db, row.incident_id)
        if canonical is not None and canonical.incident_id != row.incident_id:
            case_ids = [row.incident_id, canonical.incident_id] + [item for item in case_ids if item not in {row.incident_id, canonical.incident_id}]
        return {
            "incident_id": row.incident_id, "canonical_incident_id": canonical.incident_id if canonical else row.incident_id,
            "merged_into_incident_id": row.merged_into_incident_id,
            "title": row.title, "category": row.category, "categories": row.categories,
            "status": row.status, "severity": row.severity,
            "first_observed_at": _iso(row.first_observed_at), "last_observed_at": _iso(row.last_observed_at),
            "created_at": _iso(row.created_at), "updated_at": _iso(row.updated_at),
            "assigned_analyst": ({"id": assigned.id, "email": assigned.email, "full_name": assigned.full_name} if assigned else None),
            "resolution_notes": row.resolution_notes, "evidence_summary": row.evidence_summary,
            "correlation_explanation": row.correlation_explanation,
            "merged_case_ids": case_ids if len(case_ids) > 1 else [],
        }

    @staticmethod
    def dashboard(db: Session, *, assigned_analyst_id: int | None = None) -> dict[str, Any]:
        canonical = ManagedIncident.merged_into_incident_id.is_(None)
        visible = db.query(ManagedIncident).filter(canonical)
        if assigned_analyst_id is not None:
            visible = visible.filter(ManagedIncident.assigned_analyst_id == assigned_analyst_id)
        total = visible.with_entities(func.count(ManagedIncident.incident_id)).scalar() or 0
        by_status = dict(visible.with_entities(ManagedIncident.status, func.count(ManagedIncident.incident_id)).group_by(ManagedIncident.status).all())
        by_severity = dict(visible.with_entities(ManagedIncident.severity, func.count(ManagedIncident.incident_id)).group_by(ManagedIncident.severity).all())
        by_category = dict(visible.with_entities(ManagedIncident.category, func.count(ManagedIncident.incident_id)).group_by(ManagedIncident.category).all())
        unassigned = 0 if assigned_analyst_id is not None else visible.filter(
            ManagedIncident.assigned_analyst_id.is_(None),
        ).count()
        recent = visible.order_by(ManagedIncident.updated_at.desc()).limit(10).all()
        return {
            "state": "AVAILABLE" if total else "NO_INCIDENTS_AVAILABLE", "total_incidents": int(total),
            "new_incidents": int(by_status.get("NEW", 0)), "open_incidents": int(by_status.get("OPEN", 0)),
            "investigating_incidents": int(by_status.get("INVESTIGATING", 0)),
            "resolved_incidents": int(by_status.get("RESOLVED", 0)),
            "closed_incidents": int(by_status.get("CLOSED", 0)),
            "containment_recommended_incidents": int(by_status.get("CONTAINMENT_RECOMMENDED", 0)),
            "reopened_incidents": int(by_status.get("REOPENED", 0)),
            "incidents_by_severity": {key: int(value) for key, value in by_severity.items()},
            "incidents_by_category": {key: int(value) for key, value in by_category.items()},
            "unassigned_incidents": int(unassigned),
            "recently_updated": [IncidentService._public_incident(db, row) for row in recent],
        }

    @staticmethod
    def list_incidents(db: Session, *, limit: int, offset: int, q: str | None = None,
                       status: str | None = None, severity: str | None = None, category: str | None = None,
                       assigned_analyst_id: int | None = None, start_time: datetime | None = None,
                       end_time: datetime | None = None) -> dict[str, Any]:
        query = db.query(ManagedIncident).filter(ManagedIncident.merged_into_incident_id.is_(None))
        if q:
            term = f"%{q.strip()}%"
            query = query.filter(or_(ManagedIncident.incident_id.ilike(term), ManagedIncident.title.ilike(term), ManagedIncident.category.ilike(term)))
        if status:
            query = query.filter(ManagedIncident.status == status)
        if severity:
            query = query.filter(ManagedIncident.severity == severity)
        if category:
            query = query.filter(ManagedIncident.category.ilike(category))
        if assigned_analyst_id is not None:
            query = query.filter(ManagedIncident.assigned_analyst_id == assigned_analyst_id)
        if start_time:
            query = query.filter(ManagedIncident.last_observed_at >= start_time)
        if end_time:
            query = query.filter(ManagedIncident.first_observed_at <= end_time)
        total = query.count()
        rows = query.order_by(ManagedIncident.updated_at.desc(), ManagedIncident.incident_id.asc()).offset(offset).limit(limit).all()
        return {"items": [IncidentService._public_incident(db, row) for row in rows], "total": int(total), "limit": limit, "offset": offset}

    @staticmethod
    def detail(db: Session, incident_id: str) -> dict[str, Any] | None:
        row, case_ids = IncidentService._canonical_incident(db, incident_id)
        if row is None:
            return None
        payload = IncidentService._public_incident(db, row, detail=True)
        evidence_rows = db.query(IncidentEvidence).filter(IncidentEvidence.incident_id.in_(case_ids)).order_by(
            IncidentEvidence.observed_at.asc().nullslast(), IncidentEvidence.created_at.asc(),
        ).limit(2000).all()
        decisions = db.query(IncidentCorrelationDecision).filter(IncidentCorrelationDecision.incident_id.in_(case_ids)).order_by(
            IncidentCorrelationDecision.correlated_at.asc(),
        ).limit(2000).all()
        notes = db.query(IncidentNote).filter(IncidentNote.incident_id.in_(case_ids)).order_by(IncidentNote.created_at.asc()).limit(1000).all()
        audits = db.query(IncidentAudit).filter(
            IncidentAudit.incident_id.in_(case_ids), IncidentAudit.action.in_(
                ("STATUS_CHANGED", "INCIDENT_CREATED", "CORRELATION_MERGED_INTO"),
            ),
        ).order_by(IncidentAudit.created_at.asc()).limit(1000).all()
        assignment_audits = db.query(IncidentAudit).filter(
            IncidentAudit.incident_id.in_(case_ids), IncidentAudit.action == "ASSIGNED",
        ).order_by(IncidentAudit.created_at.asc()).limit(1000).all()
        payload.update({
            "evidence": [IncidentService._public_evidence(item) for item in evidence_rows],
            "related_alerts": [IncidentService._public_evidence(item) for item in evidence_rows if item.evidence_type == "DETECTION"],
            "related_flows": [IncidentService._public_evidence(item) for item in evidence_rows if item.evidence_type == "FLOW"],
            "related_captures": [IncidentService._public_evidence(item) for item in evidence_rows if item.evidence_type == "CAPTURE"],
            "related_iocs": [IncidentService._public_evidence(item) for item in evidence_rows
                             if item.ioc_id or (isinstance(item.source_payload, dict)
                                                and (item.source_payload.get("_feature11_evidence_refs") or {}).get("ioc_ids"))],
            "correlation_decisions": [{
                "left_source_module": item.left_source_module, "left_source_record_id": item.left_source_record_id,
                "right_source_module": item.right_source_module, "right_source_record_id": item.right_source_record_id,
                "rule_applied": item.rule_applied, "supporting_evidence": item.supporting_evidence,
                "missing_evidence": item.missing_evidence, "source_modules": item.source_modules,
                "correlation_timestamp": _iso(item.correlated_at),
            } for item in decisions],
            "notes": [IncidentService._public_note(db, item) for item in notes],
            "status_history": [IncidentService._public_audit(db, item) for item in audits],
            "assignment_history": [IncidentService._public_audit(db, item) for item in assignment_audits],
        })
        return payload

    @staticmethod
    def _public_note(db: Session, row: IncidentNote) -> dict[str, Any]:
        user = db.get(User, row.user_id) if row.user_id else None
        return {"note_id": row.note_id, "user": user.email if user else None, "note": row.note, "created_at": _iso(row.created_at)}

    @staticmethod
    def _public_audit(db: Session, row: IncidentAudit) -> dict[str, Any]:
        user = db.get(User, row.user_id) if row.user_id else None
        payload = {"audit_id": row.audit_id, "user": user.email if user else None, "action": row.action,
                   "previous_value": row.previous_value, "new_value": row.new_value, "reason": row.reason,
                   "created_at": _iso(row.created_at)}
        if row.action == "ASSIGNED":
            previous_id = (row.previous_value or {}).get("assigned_analyst_id")
            new_id = (row.new_value or {}).get("assigned_analyst_id")
            previous_user = db.get(User, previous_id) if previous_id else None
            new_user = db.get(User, new_id) if new_id else None
            payload["assignment"] = {
                "previous_analyst": previous_user.email if previous_user else (f"User #{previous_id} (unavailable)" if previous_id else None),
                "new_analyst": new_user.email if new_user else (f"User #{new_id} (unavailable)" if new_id else None),
            }
        return payload

    @staticmethod
    def audit_history(db: Session, incident_id: str, *, limit: int, offset: int) -> dict[str, Any] | None:
        _, ids = IncidentService._canonical_incident(db, incident_id)
        if not ids:
            return None
        query = db.query(IncidentAudit).filter(IncidentAudit.incident_id.in_(ids))
        total = query.count()
        rows = query.order_by(IncidentAudit.created_at.desc(), IncidentAudit.audit_id.desc()).offset(offset).limit(limit).all()
        return {"items": [IncidentService._public_audit(db, item) for item in rows], "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def _case(db: Session, incident_id: str) -> ManagedIncident | None:
        return db.get(ManagedIncident, incident_id)

    @staticmethod
    def assign(db: Session, incident_id: str, analyst_id: int | None, actor: User, reason: str) -> ManagedIncident:
        row = IncidentService._case(db, incident_id)
        if row is None:
            raise KeyError("Incident was not found")
        if row.merged_into_incident_id:
            raise ValueError(f"This case is correlated into incident {row.merged_into_incident_id}; assign the canonical incident.")
        if analyst_id is not None:
            analyst = db.get(User, analyst_id)
            if analyst is None or not analyst.is_active or analyst.role != "analyst":
                raise ValueError("assigned analyst must be an active database user with the analyst role")
        previous = {"assigned_analyst_id": row.assigned_analyst_id}
        row.assigned_analyst_id = analyst_id
        row.updated_at = _utcnow_naive()
        IncidentService._append_audit(db, row.incident_id, actor.id, "ASSIGNED", previous,
            {"assigned_analyst_id": analyst_id}, reason)
        db.commit()
        db.refresh(row)
        return row

    @staticmethod
    def change_status(db: Session, incident_id: str, new_status: str, actor: User, reason: str) -> ManagedIncident:
        row = IncidentService._case(db, incident_id)
        if row is None:
            raise KeyError("Incident was not found")
        if row.merged_into_incident_id:
            raise ValueError(f"This case is correlated into incident {row.merged_into_incident_id}; update the canonical incident.")
        transitions = _ALLOWED_TRANSITIONS if actor.role == "admin" else _ANALYST_TRANSITIONS
        if new_status == row.status or new_status not in transitions.get(row.status, set()):
            raise ValueError(f"Status transition {row.status} -> {new_status} is not allowed for role {actor.role}.")
        if new_status in {"RESOLVED", "CLOSED"} and len(reason.strip()) < 10:
            raise ValueError(f"A reason of at least 10 characters is required to mark an incident {new_status.lower()}.")
        previous = {"status": row.status}
        row.status = new_status
        if new_status in {"RESOLVED", "CLOSED"}:
            row.resolution_notes = reason.strip()
        row.updated_at = _utcnow_naive()
        IncidentService._append_audit(db, row.incident_id, actor.id, "STATUS_CHANGED", previous,
            {"status": new_status}, reason)
        db.commit()
        db.refresh(row)
        return row

    @staticmethod
    def add_note(db: Session, incident_id: str, actor: User, note: str) -> dict[str, Any]:
        row = IncidentService._case(db, incident_id)
        if row is None:
            raise KeyError("Incident was not found")
        if row.merged_into_incident_id:
            raise ValueError(f"This case is correlated into incident {row.merged_into_incident_id}; add notes to the canonical incident.")
        now = _utcnow_naive()
        note_row = IncidentNote(note_id=uuid.uuid4().hex, incident_id=row.incident_id, user_id=actor.id, note=note.strip(), created_at=now)
        db.add(note_row)
        row.updated_at = now
        IncidentService._append_audit(db, row.incident_id, actor.id, "NOTE_ADDED", None,
            {"note_id": note_row.note_id}, note.strip())
        db.commit()
        return IncidentService._public_note(db, note_row)

    @staticmethod
    def add_evidence_reference(db: Session, incident_id: str, module: str, source_record_id: str,
                               capture_id: str | None, actor: User, reason: str) -> IncidentEvidence:
        row = IncidentService._case(db, incident_id)
        if row is None:
            raise KeyError("Incident was not found")
        if row.merged_into_incident_id:
            raise ValueError(f"This case is correlated into incident {row.merged_into_incident_id}; link evidence to the canonical incident.")
        candidate = IncidentService.fetch_source_record(db, module, source_record_id, capture_id)
        if candidate is None:
            raise KeyError("The requested original source record was not found or is not available for evidence linking")
        added = IncidentService._add_candidate_evidence(db, row, candidate, actor.id, reason)
        if not added:
            db.rollback()
            existing = db.query(IncidentEvidence).filter_by(
                incident_id=row.incident_id, source_module=module, source_record_id=source_record_id,
                source_record_hash=_digest(candidate.source_payload),
            ).first()
            if existing is None:
                raise ValueError("Source record already belongs to another incident; correlation is required to relate the cases.")
            return existing
        row.updated_at = _utcnow_naive()
        db.commit()
        return db.query(IncidentEvidence).filter_by(
            incident_id=row.incident_id, source_module=module, source_record_id=source_record_id,
            source_record_hash=_digest(candidate.source_payload),
        ).one()

    @staticmethod
    def fetch_source_record(db: Session, module: str, source_record_id: str, capture_id: str | None = None) -> SourceRecord | None:
        model_map = {name: model for name, model, _ in _DETECTION_SOURCES}
        if module in model_map:
            model = model_map[module]
            row = db.query(model).filter(model.alert_id == source_record_id).first()
            return _candidate_from_alert_row(module, row) if row else None
        if module == "FEATURE9":
            row = db.get(AiMlAssessment, source_record_id)
            if not row or not row.threat_class:
                return None
            payload = row.result_json if isinstance(row.result_json, dict) else {}
            if payload.get("alert_published") is not True or _is_simulated(row.source_type, payload):
                return None
            return _make_source_record(source_module=module, source_record_id=row.assessment_id,
                source_type=row.source_type, capture_id=row.capture_id, flow_id=row.flow_id,
                observed_at=payload.get("timestamp"), category=row.threat_class,
                severity=payload.get("severity"), confidence_score=payload.get("confidence_score"),
                source_payload={"source_table": AiMlAssessment.__tablename__, "source_record": payload})
        if module == "FEATURE10":
            row = db.get(ThreatIntelCorrelation, source_record_id)
            if row is None or row.match_status not in {"MATCH_CONFIRMED", "IOC_EXPIRED"}:
                return None
            evidence = row.evidence if isinstance(row.evidence, dict) else {}
            return _make_source_record(source_module=module, source_record_id=row.correlation_id,
                source_type=row.source_module, capture_id=row.capture_id, flow_id=row.flow_id,
                observed_at=row.observed_at, category=f"IOC_{row.match_status}", severity=None,
                confidence_score=None, source_payload={"source_table": ThreatIntelCorrelation.__tablename__,
                    "source_record": evidence, "source_columns": {"ioc_id": row.ioc_id,
                    "matched_observed_value": row.matched_observed_value, "match_status": row.match_status}},
                ioc_id=row.ioc_id)
        if module == "FEATURE1" and source_record_id == capture_id:
            row = db.get(TrafficCapture, source_record_id)
            if row:
                return _make_source_record(source_module="FEATURE1", source_record_id=row.capture_id,
                    source_type="CAPTURE_METADATA", capture_id=row.capture_id, flow_id=None,
                    observed_at=None, category=None, severity=None, confidence_score=None,
                    source_payload={"source_table": TrafficCapture.__tablename__, "capture_id": row.capture_id,
                        "file_name": row.file_name, "status": row.status, "packet_count": row.packet_count,
                        "byte_count": row.byte_count, "flow_count": row.flow_count}, evidence_type="CAPTURE")
        if module == "FEATURE2" and capture_id:
            capture = db.get(TrafficCapture, capture_id)
            if capture:
                for item in capture.flow_summaries or []:
                    feature = item.get("feature_record") if isinstance(item, dict) else None
                    if isinstance(feature, dict) and str(feature.get("flow_id")) == source_record_id:
                        return _make_source_record(source_module="FEATURE2", source_record_id=source_record_id,
                            source_type="FLOW_METADATA", capture_id=capture_id, flow_id=source_record_id,
                            observed_at=feature.get("first_observation") or feature.get("first_seen"), category=None,
                            severity=None, confidence_score=None,
                            source_payload={"source_table": TrafficCapture.__tablename__, "capture_id": capture_id,
                                            "feature_record": _json_safe(feature)}, evidence_type="FLOW")
        return None
