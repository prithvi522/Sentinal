"""Offline-only Feature 10 repository and capture correlation service."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import queue
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models.ai_ml import AiMlAssessment
from app.models.threat_intelligence_ioc import (
    ThreatIntelConfiguration, ThreatIntelCorrelation, ThreatIntelCorrelationJob,
    ThreatIntelCorrelationJobEvent, ThreatIntelCorrelationJobMetadata,
    ThreatIntelFeed, ThreatIntelImportHistory, ThreatIntelIoc, ThreatIntelIocProvenance,
    ThreatIntelProviderLookup,
)
from app.models.traffic_capture import TrafficCapture
from app.schemas.threat_intelligence_ioc import CsvColumnMapping, ThreatIntelConfigurationPayload
from app.services.threat_intel_ioc_parsing import (
    ParsedIocRecord, ThreatIntelImportError, normalize_ioc, parse_import,
)


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError):
        return None


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat() + ("Z" if value.tzinfo is None else "")
    if isinstance(value, dict):
        return {str(key)[:128]: _json_safe(item) for key, item in list(value.items())[:256]}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value[:256]]
    return str(value)[:2048]


def _record_ref(record: dict[str, Any], fallback: str) -> str:
    for key in ("alert_id", "incident_id", "assessment_id", "flow_id", "packet_number", "id"):
        value = record.get(key)
        if value is not None:
            return str(value)[:255]
    return fallback[:255]


def _source_classification(record: dict[str, Any]) -> str | None:
    for key in ("threat_classification", "classification", "threat_type", "malware_family", "malware"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:128]
    return None


def _record_metadata_hash(record: dict[str, Any]) -> str:
    canonical = json.dumps(_json_safe(record), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_synthetic_source(record: dict[str, Any]) -> bool:
    source_values = [record.get(key) for key in ("source_type", "source_mode", "source_provenance", "origin")]
    normalized = {str(value).strip().upper().replace("-", "_") for value in source_values if value is not None}
    return record.get("simulated") is True or any(
        value.startswith(("SYNTHETIC", "DEMO", "ATTACK_SIMULATOR")) or value in {"SIMULATED", "SAMPLE_FIXTURE"}
        for value in normalized
    )


def _domain_candidates(value: str) -> list[str]:
    normalized = normalize_ioc("DOMAIN", value)[1]
    labels = normalized.split(".")
    return [".".join(labels[index:]) for index in range(len(labels))]


class SihThreatIntelligence:
    def __init__(self) -> None:
        self._instance_id = uuid.uuid4().hex
        self._jobs: dict[str, asyncio.Task] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._active_job_id: str | None = None
        self._job_lock = asyncio.Lock()
        self._live_lock = threading.RLock()
        self._live_queue: queue.Queue[dict[str, Any]] | None = None
        self._live_thread: threading.Thread | None = None
        self._live_stop_event: threading.Event | None = None
        self._live_job_id: str | None = None
        self._live_capture_id: str | None = None
        self._live_metrics: dict[str, Any] = self._empty_live_metrics("NOT_CONFIGURED")

    @staticmethod
    def _empty_live_metrics(state: str, reason: str | None = None) -> dict[str, Any]:
        return {"state": state, "capture_id": None, "worker_count": 0, "records_queued": 0,
                "records_processed": 0, "matches": 0, "queue_drops": 0,
                "last_processed_at": None, "last_error": reason}

    @staticmethod
    def _append_job_event(db: Session, job_id: str, event_type: str, state: str,
                          processing_stage: str, *, actor: str | None = None,
                          details: dict[str, Any] | None = None) -> None:
        db.add(ThreatIntelCorrelationJobEvent(
            event_id=uuid.uuid4().hex, job_id=job_id, event_type=event_type,
            state=state, processing_stage=processing_stage, actor=actor,
            details=_json_safe(details or {}),
        ))

    @classmethod
    def _create_job_metadata(cls, db: Session, *, job_id: str, source_mode: str,
                             capture_id: str, requested_by: str,
                             configuration_version: int | None,
                             worker_id: str,
                             start_at: datetime | None = None,
                             end_at: datetime | None = None,
                             state: str = "QUEUED", stage: str = "QUEUED") -> None:
        now = _utcnow_naive()
        db.add(ThreatIntelCorrelationJobMetadata(
            job_id=job_id, source_mode=source_mode, capture_reference=capture_id,
            analysis_start_at=start_at, analysis_end_at=end_at,
            configuration_version=configuration_version, worker_id=worker_id,
            worker_heartbeat_at=now, created_at=now,
            processing_started_at=now if state == "RUNNING" else None,
            processing_stage=stage, result_state="RECOVERING", updated_at=now,
            dropped_records=0,
        ))
        cls._append_job_event(db, job_id, "JOB_CREATED", state, stage,
                              actor=requested_by, details={"source_mode": source_mode, "capture_reference": capture_id})

    @staticmethod
    def _job_result_state(*, matches: int, records_received: int,
                          no_matches: int, unavailable_count: int,
                          insufficient_data: int, state: str) -> str:
        if state == "FAILED":
            return "FAILED"
        if state == "INTERRUPTED":
            return "INTERRUPTED"
        if state == "CANCELLED":
            return "CANCELLED"
        if matches:
            return "MATCHES_FOUND"
        if records_received == 0:
            return "NO_DATA"
        if unavailable_count and no_matches == 0:
            return "UNAVAILABLE"
        if insufficient_data and no_matches == 0:
            return "UNAVAILABLE"
        return "NO_MATCHES"

    @classmethod
    def _finish_job(cls, db: Session, job: ThreatIntelCorrelationJob, *, state: str,
                    result_state: str, stage: str, reason: str | None = None,
                    error_count: int | None = None, actor: str | None = None) -> None:
        now = _utcnow_naive()
        job.state = state
        job.completed_at = now
        metadata = db.get(ThreatIntelCorrelationJobMetadata, job.job_id)
        if metadata:
            metadata.processing_completed_at = now
            metadata.processing_stage = stage
            metadata.result_state = result_state
            metadata.completion_reason = (reason or "")[:1000] or None
            metadata.updated_at = now
            if error_count is not None:
                metadata.error_count = error_count
        cls._append_job_event(db, job.job_id, "JOB_" + stage, state, stage,
                              actor=actor, details={"result_state": result_state, "reason": reason})

    def _refresh_job_heartbeat(self, job_id: str) -> None:
        """Refresh this process's active job lease without reviving terminal work."""
        db = SessionLocal()
        try:
            job = db.get(ThreatIntelCorrelationJob, job_id)
            metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
            if (job is None or metadata is None or job.state not in {"QUEUED", "RUNNING"}
                    or metadata.worker_id != self._instance_id):
                return
            now = _utcnow_naive()
            metadata.worker_heartbeat_at = now
            metadata.updated_at = now
            db.commit()
        except Exception:
            db.rollback()
            # Processing will report failures through its regular database path.
        finally:
            db.close()

    @staticmethod
    def reconcile_interrupted_jobs(db: Session, *, stale_after_seconds: int = 300) -> int:
        """Mark only stale queued/running jobs; never interrupt a fresh peer worker."""
        if stale_after_seconds < 0:
            raise ValueError("stale_after_seconds must not be negative")
        rows = db.query(ThreatIntelCorrelationJob).filter(
            ThreatIntelCorrelationJob.state.in_(("QUEUED", "RUNNING")),
        ).all()
        reconciled = 0
        now = _utcnow_naive()
        for job in rows:
            metadata = db.get(ThreatIntelCorrelationJobMetadata, job.job_id)
            last_seen = (metadata.worker_heartbeat_at or metadata.updated_at or metadata.created_at) if metadata else job.started_at
            if last_seen is not None and (now - last_seen).total_seconds() < stale_after_seconds:
                continue
            job.state = "INTERRUPTED"
            job.completed_at = now
            job.error = "Backend process stopped before completion; this job was not restarted."
            if metadata:
                metadata.worker_heartbeat_at = now
                metadata.processing_completed_at = now
                metadata.processing_stage = "INTERRUPTED"
                metadata.result_state = "INTERRUPTED"
                metadata.completion_reason = job.error
                metadata.updated_at = now
            SihThreatIntelligence._append_job_event(
                db, job.job_id, "JOB_INTERRUPTED", "INTERRUPTED", "INTERRUPTED",
                details={"reason": "Backend process stopped; no external requests or correlation work were replayed."},
            )
            reconciled += 1
        if reconciled:
            db.commit()
        return reconciled

    @staticmethod
    def load_configuration() -> tuple[ThreatIntelConfigurationPayload | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(ThreatIntelConfiguration, 1)
            if row is None:
                return None, None, ["Threat intelligence configuration has not been saved by an administrator."]
            try:
                return ThreatIntelConfigurationPayload.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                errors = [f"{'.'.join(str(part) for part in item['loc'])}: {item['msg']}" for item in exc.errors()]
                return None, row.version, errors
        except Exception as exc:
            return None, None, [f"Threat intelligence storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def save_configuration(payload: ThreatIntelConfigurationPayload, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(ThreatIntelConfiguration, 1)
            version = row.version + 1 if row else 1
            if row is None:
                db.add(ThreatIntelConfiguration(id=1, version=version, payload=payload.model_dump(mode="json"), updated_by=updated_by))
            else:
                row.version = version
                row.payload = payload.model_dump(mode="json")
                row.updated_by = updated_by
                row.updated_at = _utcnow_naive()
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def status(self) -> dict[str, Any]:
        configuration, version, errors = self.load_configuration()
        db = SessionLocal()
        try:
            now = _utcnow_naive()
            feed_count = db.query(func.count(ThreatIntelFeed.feed_id)).scalar() or 0
            enabled_feeds = db.query(func.count(ThreatIntelFeed.feed_id)).filter(
                ThreatIntelFeed.enabled.is_(True), ThreatIntelFeed.state == "APPROVED",
            ).scalar() or 0
            valid_iocs = db.query(func.count(func.distinct(ThreatIntelIoc.ioc_id))).join(
                ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
            ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                ThreatIntelIocProvenance.validity_status == "VALID",
            ).scalar() or 0
            active_iocs = db.query(func.count(func.distinct(ThreatIntelIoc.ioc_id))).join(
                ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
            ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                ThreatIntelFeed.enabled.is_(True), ThreatIntelFeed.state == "APPROVED",
                ThreatIntelIocProvenance.validity_status == "VALID",
                or_(ThreatIntelIocProvenance.expires_at.is_(None), ThreatIntelIocProvenance.expires_at > now),
            ).scalar() or 0
            counts_by_type = dict(db.query(ThreatIntelIoc.ioc_type, func.count(func.distinct(ThreatIntelIoc.ioc_id))).join(
                ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
            ).filter(ThreatIntelIocProvenance.validity_status == "VALID").group_by(ThreatIntelIoc.ioc_type).all())
            expired_count = db.query(func.count(ThreatIntelIocProvenance.provenance_id)).join(
                ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
            ).filter(ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                     ThreatIntelIocProvenance.validity_status == "VALID",
                     ThreatIntelIocProvenance.expires_at.is_not(None), ThreatIntelIocProvenance.expires_at <= now).scalar() or 0
            invalid_count = db.query(func.count(ThreatIntelIocProvenance.provenance_id)).filter(
                ThreatIntelIocProvenance.validity_status == "INVALID",
            ).scalar() or 0
            last_import = db.query(func.max(ThreatIntelImportHistory.imported_at)).filter(
                ThreatIntelImportHistory.state.in_(("PENDING_REVIEW", "APPROVED")),
            ).scalar()
            from app.services.threat_intel_providers import threat_intel_providers
            provider_status = threat_intel_providers.status(db, configuration)
            correlation_count = db.query(func.count(ThreatIntelCorrelation.correlation_id)).scalar() or 0
            matched_count = db.query(func.count(ThreatIntelCorrelation.correlation_id)).filter(
                ThreatIntelCorrelation.match_status == "MATCH_CONFIRMED",
            ).scalar() or 0
            if feed_count == 0:
                state = "NO_INTELLIGENCE_IMPORTED"
            elif enabled_feeds == 0 or active_iocs == 0:
                state = "INTELLIGENCE_UNAVAILABLE"
            else:
                state = "AVAILABLE"
            return {
                "feature": 10, "state": state, "configuration_state": "CONFIGURED" if configuration else "UNCONFIGURED",
                "configuration_version": version, "configuration_errors": errors,
                "total_valid_imported_iocs": int(valid_iocs), "active_valid_ioc_count": int(active_iocs),
                "ioc_counts_by_type": {key: int(value) for key, value in counts_by_type.items()},
                "feed_count": int(feed_count), "enabled_approved_feed_count": int(enabled_feeds),
                "expired_ioc_count": int(expired_count), "invalid_ioc_count": int(invalid_count),
                "correlation_count": int(correlation_count), "matched_ioc_count": int(matched_count),
                "last_successful_import_at": last_import.isoformat() + "Z" if last_import else None,
                "last_import_is_successful": bool(last_import),
                "active_correlation_job_count": int(bool(self._active_job_id) or self._live_thread is not None),
                "outbound_feed_requests_enabled": False,
                "provider_status": provider_status,
                "live_worker": dict(self._live_metrics),
                "source_modes": ["LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_ANALYSIS", "SYNTHETIC_DEMO"],
                "status_semantics": "No reputation, score, malicious verdict, or freshness timestamp is generated without an imported source record.",
            }
        except Exception as exc:
            return {"feature": 10, "state": "INTELLIGENCE_UNAVAILABLE", "configuration_state": "UNAVAILABLE",
                    "configuration_version": version, "configuration_errors": errors,
                    "reason": f"Threat intelligence storage is unavailable: {type(exc).__name__}: {exc}",
                    "total_valid_imported_iocs": None, "active_valid_ioc_count": None,
                    "ioc_counts_by_type": {}, "feed_count": None, "enabled_approved_feed_count": None,
                    "expired_ioc_count": None, "invalid_ioc_count": None, "correlation_count": None,
                    "matched_ioc_count": None, "last_successful_import_at": None,
                    "active_correlation_job_count": int(bool(self._active_job_id) or self._live_thread is not None),
                    "outbound_feed_requests_enabled": False, "provider_status": {"state": "UNAVAILABLE"},
                    "live_worker": dict(self._live_metrics)}
        finally:
            db.close()

    def validate_upload(self, data: bytes, *, file_name: str, requested_format: str,
                        csv_mapping: CsvColumnMapping | None) -> dict[str, Any]:
        configuration, _, errors = self.load_configuration()
        if configuration is None:
            raise ThreatIntelImportError("Valid administrator import configuration is required: " + "; ".join(errors))
        if len(data) > configuration.max_upload_bytes:
            raise ThreatIntelImportError(f"File exceeds configured max_upload_bytes={configuration.max_upload_bytes}.")
        source_format, records = parse_import(data, file_name=file_name, requested_format=requested_format,
                                              csv_mapping=csv_mapping, max_records=configuration.max_records_per_import)
        valid = sum(record.validity_status == "VALID" for record in records)
        preview = [self._parsed_public(item) for item in records[:25]]
        return {"source_format": source_format, "record_count": len(records), "valid_record_count": valid,
                "invalid_record_count": len(records) - valid, "unique_valid_ioc_count": len({(item.ioc_type, item.normalized_value) for item in records if item.ioc_type}),
                "preview": preview, "outbound_requests": 0}

    @staticmethod
    def _parsed_public(item: ParsedIocRecord) -> dict[str, Any]:
        return {"record_index": item.record_index, "original_value": item.original_value,
                "normalized_value": item.normalized_value, "ioc_type": item.ioc_type,
                "source_reference": item.source_reference, "first_seen": item.first_seen.isoformat() + "Z" if item.first_seen else None,
                "last_seen": item.last_seen.isoformat() + "Z" if item.last_seen else None,
                "expires_at": item.expires_at.isoformat() + "Z" if item.expires_at else None,
                "source_confidence": item.confidence, "source_severity": item.severity,
                "validity_status": item.validity_status, "parsing_status": item.parsing_status,
                "parsing_error": item.parsing_error}

    def import_upload(self, data: bytes, *, file_name: str, source_name: str, requested_format: str,
                      csv_mapping: CsvColumnMapping | None, imported_by: str) -> dict[str, Any]:
        configuration, _, errors = self.load_configuration()
        if configuration is None:
            raise ThreatIntelImportError("Valid administrator import configuration is required: " + "; ".join(errors))
        if len(data) > configuration.max_upload_bytes:
            raise ThreatIntelImportError(f"File exceeds configured max_upload_bytes={configuration.max_upload_bytes}.")
        safe_name = file_name.replace("\\", "/").split("/")[-1][:255] or "offline-import"
        source_format, records = parse_import(data, file_name=safe_name, requested_format=requested_format,
                                              csv_mapping=csv_mapping, max_records=configuration.max_records_per_import)
        source_name = source_name.strip()
        if not source_name or len(source_name) > 255:
            raise ThreatIntelImportError("source_name must contain 1 to 255 characters.")
        feed_id, import_id = uuid.uuid4().hex, uuid.uuid4().hex
        valid_count = sum(item.validity_status == "VALID" for item in records)
        invalid_count = len(records) - valid_count
        unique_values = {(item.ioc_type, item.normalized_value) for item in records if item.ioc_type and item.normalized_value}
        state = "PENDING_REVIEW" if valid_count else "FAILED"
        db = SessionLocal()
        try:
            feed = ThreatIntelFeed(feed_id=feed_id, source_name=source_name, source_format=source_format,
                                   state=state, enabled=False, imported_by=imported_by,
                                   valid_record_count=valid_count, invalid_record_count=invalid_count,
                                   unique_ioc_count=len(unique_values),
                                   error_summary=[item.parsing_error for item in records if item.parsing_error][:50])
            history = ThreatIntelImportHistory(import_id=import_id, feed_id=feed_id, source_name=source_name,
                                               source_format=source_format, state=state, imported_by=imported_by,
                                               valid_record_count=valid_count, invalid_record_count=invalid_count,
                                               unique_ioc_count=len(unique_values),
                                               errors=[item.parsing_error for item in records if item.parsing_error][:100])
            db.add_all([feed, history])
            db.flush()
            identity_map: dict[tuple[str, str], ThreatIntelIoc] = {}
            candidates = sorted(unique_values)
            for start in range(0, len(candidates), 400):
                chunk = candidates[start:start + 400]
                if not chunk:
                    continue
                values_by_type: dict[str, list[str]] = {}
                for ioc_type, normalized in chunk:
                    values_by_type.setdefault(ioc_type, []).append(normalized)
                for ioc_type, values in values_by_type.items():
                    for existing in db.query(ThreatIntelIoc).filter(
                        ThreatIntelIoc.ioc_type == ioc_type, ThreatIntelIoc.normalized_value.in_(values),
                    ).all():
                        identity_map[(existing.ioc_type, existing.normalized_value)] = existing
            to_add: list[ThreatIntelIoc] = []
            for ioc_type, normalized in candidates:
                if (ioc_type, normalized) not in identity_map:
                    indicator = ThreatIntelIoc(ioc_id=uuid.uuid4().hex, ioc_type=ioc_type, normalized_value=normalized)
                    identity_map[(ioc_type, normalized)] = indicator
                    to_add.append(indicator)
            db.add_all(to_add)
            db.flush()
            provenance_rows = []
            for item in records:
                indicator = identity_map.get((item.ioc_type, item.normalized_value)) if item.ioc_type else None
                original_record = _json_safe(item.original_record)
                original_record["_sentinelai_provenance"] = {
                    "metadata_sha256": _record_metadata_hash(item.original_record),
                    "metadata_version": 1,
                    "threat_classification": _source_classification(item.original_record),
                }
                provenance_rows.append(ThreatIntelIocProvenance(
                    provenance_id=uuid.uuid4().hex, ioc_id=indicator.ioc_id if indicator else None,
                    feed_id=feed_id, import_id=import_id, record_index=item.record_index,
                    original_value=item.original_value, raw_ioc_type=item.raw_ioc_type,
                    source_reference=item.source_reference, first_seen=item.first_seen, last_seen=item.last_seen,
                    expires_at=item.expires_at, source_confidence=item.confidence, source_severity=item.severity,
                    validity_status=item.validity_status, parsing_status=item.parsing_status,
                    parsing_error=item.parsing_error, original_record=original_record,
                ))
            for start in range(0, len(provenance_rows), 500):
                db.add_all(provenance_rows[start:start + 500])
                db.flush()
            db.commit()
            return {"feed_id": feed_id, "import_id": import_id, "state": state, "source_name": source_name,
                    "source_format": source_format, "record_count": len(records), "valid_record_count": valid_count,
                    "invalid_record_count": invalid_count, "unique_ioc_count": len(unique_values),
                    "approved": False, "enabled": False,
                    "message": "Imported offline records are pending administrator review and are not used for matching yet."}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def list_feeds(db: Session, *, limit: int, offset: int, include_pending: bool) -> dict[str, Any]:
        query = db.query(ThreatIntelFeed)
        if not include_pending:
            query = query.filter(ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True))
        total = query.count()
        rows = query.order_by(ThreatIntelFeed.imported_at.desc()).offset(offset).limit(limit).all()
        return {"items": [{"feed_id": row.feed_id, "source_name": row.source_name, "source_format": row.source_format,
                           "state": row.state, "enabled": row.enabled, "imported_by": row.imported_by,
                           "approved_by": row.approved_by, "approved_at": row.approved_at.isoformat() + "Z" if row.approved_at else None,
                           "imported_at": row.imported_at.isoformat() + "Z", "valid_record_count": row.valid_record_count,
                           "invalid_record_count": row.invalid_record_count, "unique_ioc_count": row.unique_ioc_count,
                           "error_summary": row.error_summary or []} for row in rows], "total": total,
                "limit": limit, "offset": offset}

    @staticmethod
    def list_import_history(db: Session, *, limit: int, offset: int) -> dict[str, Any]:
        query = db.query(ThreatIntelImportHistory)
        total = query.count()
        rows = query.order_by(ThreatIntelImportHistory.imported_at.desc()).offset(offset).limit(limit).all()
        return {"items": [{"import_id": row.import_id, "feed_id": row.feed_id, "source_name": row.source_name,
                           "source_format": row.source_format, "state": row.state, "imported_by": row.imported_by,
                           "imported_at": row.imported_at.isoformat() + "Z", "valid_record_count": row.valid_record_count,
                           "invalid_record_count": row.invalid_record_count, "unique_ioc_count": row.unique_ioc_count,
                           "errors": row.errors or []} for row in rows], "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def list_iocs(db: Session, *, limit: int, offset: int, ioc_type: str | None,
                  query_text: str | None, include_unapproved: bool) -> dict[str, Any]:
        query = db.query(ThreatIntelIoc).join(ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id)
        if not include_unapproved:
            query = query.join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                ThreatIntelFeed.enabled.is_(True), ThreatIntelFeed.state == "APPROVED",
                ThreatIntelIocProvenance.validity_status == "VALID",
            )
        if ioc_type:
            query = query.filter(ThreatIntelIoc.ioc_type == ioc_type)
        if query_text:
            query = query.filter(ThreatIntelIoc.normalized_value.contains(query_text[:255]))
        total = query.distinct().count()
        rows = query.distinct().order_by(ThreatIntelIoc.ioc_type, ThreatIntelIoc.normalized_value).offset(offset).limit(limit).all()
        output = []
        for row in rows:
            source_count_query = db.query(func.count(func.distinct(ThreatIntelIocProvenance.feed_id))).filter(
                ThreatIntelIocProvenance.ioc_id == row.ioc_id,
            )
            if not include_unapproved:
                source_count_query = source_count_query.join(
                    ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
                ).filter(ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                         ThreatIntelIocProvenance.validity_status == "VALID")
            source_count = source_count_query.scalar() or 0
            provenance_rows = db.query(ThreatIntelIocProvenance, ThreatIntelFeed).join(
                ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
            ).filter(ThreatIntelIocProvenance.ioc_id == row.ioc_id)
            if not include_unapproved:
                provenance_rows = provenance_rows.filter(ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                                                         ThreatIntelIocProvenance.validity_status == "VALID")
            provenance = provenance_rows.order_by(ThreatIntelIocProvenance.imported_at.desc()).limit(20).all()
            output.append({"ioc_id": row.ioc_id, "ioc_type": row.ioc_type, "normalized_value": row.normalized_value,
                           "source_count": int(source_count),
                           "sources": [{"feed_id": feed.feed_id, "source_name": feed.source_name,
                                        "source_reference": item.source_reference, "original_value": item.original_value,
                                        "first_seen": item.first_seen.isoformat() + "Z" if item.first_seen else None,
                                        "last_seen": item.last_seen.isoformat() + "Z" if item.last_seen else None,
                                        "expires_at": item.expires_at.isoformat() + "Z" if item.expires_at else None,
                                        "confidence": item.source_confidence, "severity": item.source_severity,
                                        "threat_classification": (item.original_record or {}).get("_sentinelai_provenance", {}).get("threat_classification"),
                                        "metadata_sha256": (item.original_record or {}).get("_sentinelai_provenance", {}).get("metadata_sha256"),
                                        "metadata_version": (item.original_record or {}).get("_sentinelai_provenance", {}).get("metadata_version")}
                                       for item, feed in provenance]})
        return {"items": output, "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def approve_feed(db: Session, feed_id: str, approved_by: str) -> dict[str, Any]:
        row = db.get(ThreatIntelFeed, feed_id)
        if row is None:
            raise KeyError("Threat intelligence feed was not found")
        if row.state not in {"PENDING_REVIEW", "APPROVED"}:
            raise ValueError(f"Feed in state {row.state} cannot be approved")
        if row.valid_record_count <= 0:
            raise ValueError("Feed contains no valid IOC records")
        row.state = "APPROVED"
        row.approved_by = approved_by
        row.approved_at = _utcnow_naive()
        db.commit()
        return {"feed_id": row.feed_id, "state": row.state, "enabled": row.enabled,
                "approved_by": row.approved_by, "approved_at": row.approved_at.isoformat() + "Z"}

    @staticmethod
    def set_feed_enabled(db: Session, feed_id: str, enabled: bool) -> dict[str, Any]:
        row = db.get(ThreatIntelFeed, feed_id)
        if row is None:
            raise KeyError("Threat intelligence feed was not found")
        if enabled and row.state != "APPROVED":
            raise ValueError("Feed must be approved before it can be enabled")
        row.enabled = enabled
        db.commit()
        return {"feed_id": row.feed_id, "state": row.state, "enabled": row.enabled}

    @staticmethod
    def delete_feed(db: Session, feed_id: str) -> dict[str, Any]:
        row = db.get(ThreatIntelFeed, feed_id)
        if row is None:
            raise KeyError("Threat intelligence feed was not found")
        provenance = db.query(ThreatIntelIocProvenance).filter(ThreatIntelIocProvenance.feed_id == feed_id).all()
        affected_ids = {item.ioc_id for item in provenance if item.ioc_id}
        db.query(ThreatIntelIocProvenance).filter(ThreatIntelIocProvenance.feed_id == feed_id).delete(synchronize_session=False)
        db.delete(row)
        db.flush()
        for ioc_id in affected_ids:
            if not db.query(ThreatIntelIocProvenance.provenance_id).filter(ThreatIntelIocProvenance.ioc_id == ioc_id).first():
                db.query(ThreatIntelIoc).filter(ThreatIntelIoc.ioc_id == ioc_id).delete(synchronize_session=False)
        db.commit()
        return {"feed_id": feed_id, "deleted": True}

    @staticmethod
    def delete_ioc(db: Session, ioc_id: str) -> dict[str, Any]:
        row = db.get(ThreatIntelIoc, ioc_id)
        if row is None:
            raise KeyError("IOC was not found")
        row_provenance = db.query(ThreatIntelIocProvenance).filter(ThreatIntelIocProvenance.ioc_id == ioc_id).all()
        for item in row_provenance:
            item.ioc_id = None
            item.validity_status = "REMOVED"
            item.parsing_error = "IOC removed by an administrator; import provenance retained."
        db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.ioc_id == ioc_id).update(
            {ThreatIntelCorrelation.ioc_id: None}, synchronize_session=False,
        )
        db.delete(row)
        db.commit()
        return {"ioc_id": ioc_id, "deleted": True, "provenance_retained": len(row_provenance)}

    @staticmethod
    def prune_retention(db: Session, configuration: ThreatIntelConfigurationPayload) -> dict[str, int]:
        now = _utcnow_naive()
        corr_cutoff = now - timedelta(days=configuration.correlation_retention_days)
        import_cutoff = now - timedelta(days=configuration.import_history_retention_days)
        invalid_cutoff = now - timedelta(days=configuration.invalid_ioc_retention_days)
        expired_cutoff = now - timedelta(days=configuration.expired_ioc_retention_days)
        correlation_count = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.detected_at < corr_cutoff).delete(synchronize_session=False)
        old_imports = [row.import_id for row in db.query(ThreatIntelImportHistory.import_id).filter(ThreatIntelImportHistory.imported_at < import_cutoff).all()]
        old_feeds = [row.feed_id for row in db.query(ThreatIntelFeed.feed_id).filter(ThreatIntelFeed.imported_at < import_cutoff).all()]
        if old_feeds:
            db.query(ThreatIntelIocProvenance).filter(ThreatIntelIocProvenance.feed_id.in_(old_feeds)).delete(synchronize_session=False)
            db.query(ThreatIntelFeed).filter(ThreatIntelFeed.feed_id.in_(old_feeds)).delete(synchronize_session=False)
        if old_imports:
            db.query(ThreatIntelIocProvenance).filter(ThreatIntelIocProvenance.import_id.in_(old_imports)).delete(synchronize_session=False)
            db.query(ThreatIntelImportHistory).filter(ThreatIntelImportHistory.import_id.in_(old_imports)).delete(synchronize_session=False)
        invalid_count = db.query(ThreatIntelIocProvenance).filter(
            ThreatIntelIocProvenance.validity_status == "INVALID", ThreatIntelIocProvenance.imported_at < invalid_cutoff,
        ).delete(synchronize_session=False)
        expired_count = db.query(ThreatIntelIocProvenance).filter(
            ThreatIntelIocProvenance.validity_status == "VALID", ThreatIntelIocProvenance.expires_at.is_not(None),
            ThreatIntelIocProvenance.expires_at < expired_cutoff,
        ).delete(synchronize_session=False)
        orphan_ids = [row.ioc_id for row in db.query(ThreatIntelIoc.ioc_id).outerjoin(
            ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
        ).filter(ThreatIntelIocProvenance.provenance_id.is_(None)).all()]
        if orphan_ids:
            db.query(ThreatIntelIoc).filter(ThreatIntelIoc.ioc_id.in_(orphan_ids)).delete(synchronize_session=False)
        db.commit()
        return {"correlations_removed": correlation_count, "old_feeds_removed": len(old_feeds),
                "old_imports_removed": len(old_imports), "invalid_provenance_removed": invalid_count,
                "expired_provenance_removed": expired_count,
                "orphan_indicators_removed": len(orphan_ids)}

    async def create_correlation_job(self, *, capture_id: str, requested_by: str,
                                    source_mode: str = "PCAP_REPLAY",
                                    start_at: datetime | None = None,
                                    end_at: datetime | None = None) -> dict[str, Any]:
        if source_mode not in {"PCAP_REPLAY", "HISTORICAL_ANALYSIS"}:
            raise ValueError("Capture correlation supports PCAP_REPLAY or HISTORICAL_ANALYSIS only.")
        start_at = _parse_datetime(start_at)
        end_at = _parse_datetime(end_at)
        if source_mode == "HISTORICAL_ANALYSIS" and (start_at is None or end_at is None or end_at <= start_at):
            raise ValueError("Historical analysis requires a valid start_at/end_at range.")
        if source_mode == "PCAP_REPLAY" and (start_at is not None or end_at is not None):
            raise ValueError("PCAP_REPLAY does not accept a historical time range.")
        async with self._job_lock:
            if self._live_thread is not None:
                raise RuntimeError("Stop the active Feature 10 LIVE_SENSOR worker before starting capture correlation.")
            if self._active_job_id:
                task = self._jobs.get(self._active_job_id)
                if task and not task.done():
                    raise RuntimeError("A Feature 10 correlation job is already active.")
            configuration, configuration_version, errors = self.load_configuration()
            if configuration is None:
                raise ValueError("Valid administrator Feature 10 configuration is required: " + "; ".join(errors))
            db = SessionLocal()
            try:
                capture = db.get(TrafficCapture, capture_id)
                if capture is None:
                    raise KeyError("Capture was not found")
                if capture.status != "COMPLETED":
                    raise ValueError("IOC correlation requires a COMPLETED capture.")
                job_id = uuid.uuid4().hex
                db.add(ThreatIntelCorrelationJob(job_id=job_id, capture_id=capture_id, state="QUEUED", requested_by=requested_by))
                db.flush()
                self._create_job_metadata(
                    db, job_id=job_id, source_mode=source_mode, capture_id=capture_id,
                    requested_by=requested_by, configuration_version=configuration_version,
                    worker_id=self._instance_id,
                    start_at=start_at, end_at=end_at,
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
            cancel_event = threading.Event()
            self._cancel_events[job_id] = cancel_event
            self._active_job_id = job_id
            task = asyncio.create_task(
                self._run_correlation_job(job_id, cancel_event, source_mode, start_at, end_at),
                name=f"sih-threat-intel-{job_id}",
            )
            self._jobs[job_id] = task
            return {"job_id": job_id, "capture_id": capture_id, "state": "QUEUED", "source_mode": source_mode,
                    "analysis_window": {"start_at": start_at.isoformat() + "Z", "end_at": end_at.isoformat() + "Z"}
                    if start_at and end_at else None}

    def start_live_capture(self, capture_id: str, requested_by: str) -> dict[str, Any]:
        """Start bounded, local-only IOC matching for an authorized live capture."""
        with self._live_lock:
            if self._live_thread is not None:
                return {**self._live_metrics, "reason": "A Feature 10 live worker is already running."}
            if self._active_job_id:
                return {**self._empty_live_metrics("NOT_CONFIGURED", "A historical/replay correlation job is active."),
                        "capture_id": capture_id}
            configuration, configuration_version, errors = self.load_configuration()
            if configuration is None:
                self._live_metrics = self._empty_live_metrics("NOT_CONFIGURED", "; ".join(errors))
                self._live_metrics["capture_id"] = capture_id
                return dict(self._live_metrics)
            db = SessionLocal()
            try:
                now = _utcnow_naive()
                active = db.query(ThreatIntelIoc.ioc_id).join(
                    ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
                ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                    ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                    ThreatIntelIocProvenance.validity_status == "VALID",
                    or_(ThreatIntelIocProvenance.expires_at.is_(None), ThreatIntelIocProvenance.expires_at > now),
                ).first()
                if active is None:
                    self._live_metrics = self._empty_live_metrics(
                        "NOT_CONFIGURED", "No approved, enabled, unexpired local IOC source is available.",
                    )
                    self._live_metrics["capture_id"] = capture_id
                    return dict(self._live_metrics)
                job_id = uuid.uuid4().hex
                db.add(ThreatIntelCorrelationJob(job_id=job_id, capture_id=capture_id, state="RUNNING",
                                                 requested_by=requested_by, started_at=now))
                db.flush()
                self._create_job_metadata(
                    db, job_id=job_id, source_mode="LIVE_SENSOR", capture_id=capture_id,
                    requested_by=requested_by, configuration_version=configuration_version,
                    worker_id=self._instance_id,
                    state="RUNNING", stage="WAITING_FOR_TRAFFIC",
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
            self._live_queue = queue.Queue(maxsize=min(5000, max(16, configuration.correlation_batch_size * 4)))
            self._live_stop_event = threading.Event()
            self._live_job_id = job_id
            self._live_capture_id = capture_id
            self._live_metrics = {**self._empty_live_metrics("WAITING_FOR_TRAFFIC"), "capture_id": capture_id,
                                  "worker_count": 1, "job_id": job_id, "source_mode": "LIVE_SENSOR"}
            worker = threading.Thread(target=self._live_worker_loop, args=(job_id, capture_id, configuration),
                                      name=f"sih-feature10-live-{capture_id[:12]}", daemon=True)
            self._live_thread = worker
            worker.start()
            return dict(self._live_metrics)

    def submit_live_record_threadsafe(self, packet: dict[str, Any], feature: dict[str, Any]) -> bool:
        with self._live_lock:
            capture_id = str(packet.get("capture_id") or "")
            observation_id = str(packet.get("live_observation_id") or "")
            valid = (self._live_thread is not None and capture_id == self._live_capture_id
                     and packet.get("source_provenance") == "LIVE_CAPTURE"
                     and feature.get("source_provenance") == "LIVE_CAPTURE"
                     and feature.get("observation_classification") == "LIVE_CAPTURE"
                     and str(feature.get("capture_id") or "") == capture_id
                     and observation_id.startswith(f"{capture_id}:")
                     and packet.get("simulated") is not True)
            if not valid or self._live_queue is None:
                return False
            try:
                self._live_queue.put_nowait({"packet": dict(packet), "feature": dict(feature)})
            except queue.Full:
                self._live_metrics["queue_drops"] += 1
                self._live_metrics["state"] = "DEGRADED"
                self._live_metrics["last_error"] = "Feature 10 live correlation queue reached its configured bound."
                return False
            self._live_metrics["records_queued"] += 1
            if self._live_metrics["state"] == "WAITING_FOR_TRAFFIC":
                self._live_metrics["state"] = "ACTIVE"
            return True

    def _live_worker_loop(self, job_id: str, capture_id: str,
                          configuration: ThreatIntelConfigurationPayload) -> None:
        stop_event = self._live_stop_event
        source_index = self._load_cidr_index("LIVE_SENSOR")
        counts = {"observations_evaluated": 0, "records_created": 0, "matches": 0,
                  "no_matches": 0, "expired_matches": 0, "insufficient_data": 0,
                  "unavailable_count": 0, "invalid_count": 0, "records_received": 0,
                  "records_processed": 0}
        signatures: set[tuple[Any, ...]] = set()
        last_heartbeat = time.monotonic()
        try:
            db = SessionLocal()
            try:
                metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
                if metadata and metadata.processing_stage == "WAITING_FOR_TRAFFIC":
                    metadata.processing_stage = "CORRELATING"
                    metadata.worker_heartbeat_at = _utcnow_naive()
                    metadata.updated_at = _utcnow_naive()
                    self._append_job_event(db, job_id, "PROCESSING_STARTED", "RUNNING", "CORRELATING")
                    db.commit()
            finally:
                db.close()
            while stop_event is not None and (not stop_event.is_set() or (self._live_queue and not self._live_queue.empty())):
                try:
                    item = self._live_queue.get(timeout=0.2) if self._live_queue is not None else None
                except queue.Empty:
                    # A quiet live sensor is still a healthy worker. Refresh its
                    # durable lease while waiting without creating traffic.
                    if time.monotonic() - last_heartbeat >= 60:
                        self._refresh_job_heartbeat(job_id)
                        last_heartbeat = time.monotonic()
                    continue
                if item is None:
                    continue
                packet = item["packet"]
                feature = item["feature"]
                record = dict(feature)
                record["timestamp"] = feature.get("last_observation") or feature.get("timestamp") or feature.get("first_observation")
                reference = str(feature.get("flow_id") or packet.get("live_observation_id") or "live-flow")
                observation = self._record_observation("FEATURE2", capture_id, record, reference)
                observation["source_mode"] = "LIVE_SENSOR"
                self._process_correlation_batch(job_id, [observation], configuration, counts, signatures,
                                                source_mode="LIVE_SENSOR", cidr_index=source_index)
                with self._live_lock:
                    self._live_metrics["records_processed"] += 1
                    self._live_metrics["matches"] = counts["matches"]
                    self._live_metrics["last_processed_at"] = _utcnow_naive().isoformat() + "Z"
                    if self._live_metrics["state"] != "DEGRADED":
                        self._live_metrics["state"] = "ACTIVE"
        except Exception as exc:
            with self._live_lock:
                self._live_metrics["state"] = "DEGRADED"
                self._live_metrics["last_error"] = f"{type(exc).__name__}: local IOC correlation failed."[:512]
            db = SessionLocal()
            try:
                job = db.get(ThreatIntelCorrelationJob, job_id)
                if job:
                    job.error = f"{type(exc).__name__}: local live correlation failed."[:1000]
                    self._finish_job(db, job, state="FAILED", result_state="FAILED", stage="FAILED",
                                     reason="Local live correlation failed.", error_count=1)
                    db.commit()
            finally:
                db.close()
        else:
            db = SessionLocal()
            try:
                job = db.get(ThreatIntelCorrelationJob, job_id)
                if job:
                    job.observations_evaluated = counts["observations_evaluated"]
                    job.matches = counts["matches"]
                    job.no_matches = counts["no_matches"]
                    job.expired_matches = counts["expired_matches"]
                    job.insufficient_data = counts["insufficient_data"]
                    metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
                    result_state = self._job_result_state(
                        matches=counts["matches"], records_received=metadata.records_received if metadata else 0,
                        no_matches=counts["no_matches"], unavailable_count=counts["unavailable_count"],
                        insufficient_data=counts["insufficient_data"], state="COMPLETED",
                    )
                    if metadata:
                        metadata.dropped_records = self._live_metrics["queue_drops"]
                    self._finish_job(db, job, state="COMPLETED", result_state=result_state,
                                     stage="COMPLETED", reason="Live processing stopped and queued records were drained.")
                    db.commit()
            finally:
                db.close()
        finally:
            with self._live_lock:
                self._live_metrics["worker_count"] = 0
                if self._live_metrics["state"] != "DEGRADED":
                    self._live_metrics["state"] = "STOPPED"
                if self._live_thread is threading.current_thread():
                    self._live_thread = None

    def stop_live_capture(self, capture_id: str | None) -> dict[str, Any]:
        with self._live_lock:
            if self._live_thread is None or (capture_id and capture_id != self._live_capture_id):
                return dict(self._live_metrics)
            stop_event, worker = self._live_stop_event, self._live_thread
            if stop_event:
                stop_event.set()
        if worker is not threading.current_thread():
            worker.join(timeout=10)
        with self._live_lock:
            if worker.is_alive():
                self._live_metrics["state"] = "DEGRADED"
                self._live_metrics["last_error"] = "Feature 10 worker did not terminate within the shutdown bound."
            elif self._live_metrics["state"] != "DEGRADED":
                self._live_metrics["state"] = "STOPPED"
                self._live_metrics["worker_count"] = 0
            return dict(self._live_metrics)

    async def _run_correlation_job(self, job_id: str, cancel_event: threading.Event,
                                   source_mode: str = "PCAP_REPLAY",
                                   start_at: datetime | None = None,
                                   end_at: datetime | None = None) -> None:
        try:
            await asyncio.to_thread(self._run_correlation_job_sync, job_id, cancel_event, source_mode, start_at, end_at)
            await self._publish_map_refresh_if_confirmed(job_id)
        finally:
            self._jobs.pop(job_id, None)
            self._cancel_events.pop(job_id, None)
            if self._active_job_id == job_id:
                self._active_job_id = None

    async def _publish_map_refresh_if_confirmed(self, job_id: str) -> None:
        """Invalidate authenticated map views after confirmed IOC rows persist."""
        db = SessionLocal()
        try:
            job = db.get(ThreatIntelCorrelationJob, job_id)
            if job is None or job.state != "COMPLETED" or job.matches < 1:
                return
            from app.services.websocket_manager import ws_manager

            await ws_manager.broadcast_json({
                "type": "threat_map_refresh",
                "channel": "threat_map_refresh",
                "payload": {"source_module": "FEATURE10", "job_id": job_id},
            })
        except Exception:
            # Persisted correlations remain available to the bounded polling
            # recovery path when the shared alert socket is unavailable.
            return
        finally:
            db.close()

    def _run_correlation_job_sync(self, job_id: str, cancel_event: threading.Event,
                                  source_mode: str = "PCAP_REPLAY",
                                  start_at: datetime | None = None,
                                  end_at: datetime | None = None) -> None:
        configuration, _, errors = self.load_configuration()
        db = SessionLocal()
        try:
            job = db.get(ThreatIntelCorrelationJob, job_id)
            if job is None:
                return
            if configuration is None:
                job.error = "Feature 10 configuration was unavailable before processing."
                self._finish_job(db, job, state="FAILED", result_state="UNAVAILABLE", stage="FAILED",
                                 reason="Configuration unavailable before processing.", error_count=1)
                db.commit()
                return
            job.state = "RUNNING"
            job.started_at = _utcnow_naive()
            metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
            if metadata:
                metadata.processing_started_at = job.started_at
                metadata.processing_stage = "LOAD_CAPTURE"
                metadata.worker_heartbeat_at = job.started_at
                metadata.updated_at = job.started_at
                self._append_job_event(db, job_id, "PROCESSING_STARTED", "RUNNING", "LOAD_CAPTURE")
            db.commit()
            capture = db.get(TrafficCapture, job.capture_id)
            if capture is None:
                job.error = "Capture disappeared before correlation began."
                self._finish_job(db, job, state="FAILED", result_state="FAILED", stage="FAILED",
                                 reason="Authorized capture reference was missing before processing.", error_count=1)
                db.commit()
                return
            if not capture.packet_metadata_count and not capture.flow_summaries:
                job.error = "Capture has no retained Feature 1 packet metadata or Feature 2 flow records."
                job.insufficient_data = 1
                self._finish_job(db, job, state="INSUFFICIENT_DATA", result_state="NO_DATA",
                                 stage="COMPLETED", reason=job.error)
                db.commit()
                return
            db.expunge(capture)
        finally:
            db.close()

        pending: list[dict[str, Any]] = []
        signatures: set[tuple[Any, ...]] = set()
        counts = {"observations_evaluated": 0, "records_created": 0, "matches": 0,
                  "no_matches": 0, "expired_matches": 0, "insufficient_data": 0,
                  "unavailable_count": 0, "invalid_count": 0, "records_received": 0,
                  "records_processed": 0}
        truncated = False
        try:
            cidr_index = self._load_cidr_index(source_mode)
            observation_iter = iter(self._iter_capture_observations(job.capture_id, capture))
            for observation in observation_iter:
                if cancel_event.is_set():
                    break
                observation["source_mode"] = source_mode
                if source_mode == "HISTORICAL_ANALYSIS":
                    event_time = _parse_datetime(observation.get("timestamp"))
                    if event_time is None or event_time < start_at or event_time > end_at:
                        continue
                    observation["analysis_window"] = {"start_at": start_at.isoformat() + "Z", "end_at": end_at.isoformat() + "Z"}
                pending.append(observation)
                counts["records_received"] += 1
                if len(pending) >= configuration.correlation_batch_size:
                    truncated = self._process_correlation_batch(job_id, pending, configuration, counts, signatures,
                                                                source_mode=source_mode, cidr_index=cidr_index) or truncated
                    pending.clear()
                    if counts["records_created"] >= configuration.max_correlations_per_run:
                        try:
                            next(observation_iter)
                        except StopIteration:
                            pass
                        else:
                            truncated = True
                        break
            if pending and not cancel_event.is_set() and counts["records_created"] < configuration.max_correlations_per_run:
                truncated = self._process_correlation_batch(job_id, pending, configuration, counts, signatures,
                                                            source_mode=source_mode, cidr_index=cidr_index) or truncated
            elif pending:
                truncated = True
        except Exception as exc:
            db = SessionLocal()
            try:
                row = db.get(ThreatIntelCorrelationJob, job_id)
                if row:
                    row.error = f"{type(exc).__name__}: {exc}"[:1000]
                    metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
                    if metadata:
                        metadata.records_received = counts["records_received"]
                        metadata.records_processed = counts["records_processed"]
                        metadata.error_count += 1
                    self._finish_job(db, row, state="FAILED", result_state="FAILED", stage="FAILED",
                                     reason=f"{type(exc).__name__}: correlation processing failed.", error_count=1)
                    db.commit()
            finally:
                db.close()
            return
        db = SessionLocal()
        try:
            row = db.get(ThreatIntelCorrelationJob, job_id)
            if row:
                final_state = "CANCELLED" if cancel_event.is_set() else "COMPLETED"
                row.observations_evaluated = counts["observations_evaluated"]
                row.matches = counts["matches"]
                row.no_matches = counts["no_matches"]
                row.expired_matches = counts["expired_matches"]
                row.insufficient_data = counts["insufficient_data"]
                row.records_truncated = truncated
                metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
                if metadata:
                    metadata.records_received = counts["records_received"]
                    metadata.records_processed = counts["records_processed"]
                    metadata.unavailable_count = counts["unavailable_count"]
                    metadata.invalid_count = counts["invalid_count"]
                    metadata.dropped_records = 0
                result_state = self._job_result_state(
                    matches=counts["matches"], records_received=counts["records_received"],
                    no_matches=counts["no_matches"], unavailable_count=counts["unavailable_count"],
                    insufficient_data=counts["insufficient_data"], state=final_state,
                )
                self._finish_job(
                    db, row, state=final_state, result_state=result_state,
                    stage="CANCELLED" if cancel_event.is_set() else "COMPLETED",
                    reason="Correlation cancelled by administrator." if cancel_event.is_set()
                    else "Capture observation processing completed.",
                )
                db.commit()
        finally:
            db.close()

    def _iter_capture_observations(self, capture_id: str, capture: TrafficCapture) -> Iterable[dict[str, Any]]:
        from app.services.unidirectional import ingestion

        if capture.packet_metadata_count > 0:
            for packet in ingestion.iter_packet_metadata(capture_id, capture.packet_metadata_count):
                if not _is_synthetic_source(packet):
                    yield self._packet_observation(capture_id, packet)
        for item in capture.flow_summaries or []:
            record = item.get("feature_record") if isinstance(item, dict) else None
            if isinstance(record, dict) and not _is_synthetic_source(record):
                yield self._record_observation("FEATURE2", capture_id, record, _record_ref(record, "feature2-flow"))

        for source_module, records in self._detector_history(capture_id):
            for index, record in enumerate(records):
                if isinstance(record, dict) and not _is_synthetic_source(record):
                    yield self._record_observation(source_module, capture_id, record, _record_ref(record, f"{source_module.lower()}-{index}"))

        db = SessionLocal()
        try:
            rows = db.query(AiMlAssessment).filter(AiMlAssessment.capture_id == capture_id).order_by(AiMlAssessment.created_at.asc()).yield_per(500)
            for row in rows:
                result = row.result_json or {}
                if not _is_synthetic_source(result) and not _is_synthetic_source({"source_type": row.source_type}):
                    yield self._record_observation("FEATURE9", capture_id, result, row.assessment_id)
        finally:
            db.close()

    @staticmethod
    def _detector_history(capture_id: str) -> list[tuple[str, list[dict[str, Any]]]]:
        from app.services.unidirectional.ddos_detection import ddos_detection_engine
        from app.services.unidirectional.recon_detection import recon_detection_engine
        from app.services.unidirectional.botnet_detection import botnet_detection_engine
        from app.services.unidirectional.dns_detection import dns_detection_engine
        from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
        from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine

        groups: list[tuple[str, list[dict[str, Any]]]] = []
        ddos = ddos_detection_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE3", [dict(item) for item in ddos]))
        recon = recon_detection_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE4", [dict(item) for item in recon.get("items", [])]))
        botnet = botnet_detection_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE5", [dict(item) for item in botnet.get("items", [])]))
        dns = dns_detection_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE6", [dict(item) for item in dns.get("items", [])]))
        encrypted = encrypted_traffic_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE7", [dict(item) for item in encrypted.get("items", [])]))
        encrypted_obs = encrypted_traffic_engine.observations(limit=1000, capture_id=capture_id)
        groups.append(("FEATURE7", [dict(item) for item in encrypted_obs.get("items", [])]))
        exfil = exfiltration_detection_engine.history(limit=500, capture_id=capture_id)
        groups.append(("FEATURE8", [dict(item) for item in exfil.get("items", [])]))
        exfil_flows = exfiltration_detection_engine.flow_history(limit=1000, capture_id=capture_id)
        groups.append(("FEATURE8", [dict(item) for item in exfil_flows.get("items", [])]))
        return groups

    @staticmethod
    def _packet_observation(capture_id: str, packet: dict[str, Any]) -> dict[str, Any]:
        fields = []
        for key in ("source_ip", "destination_ip"):
            if packet.get(key) is not None:
                fields.append({"field": key, "value": packet[key], "type": "IP"})
        for key in ("url", "observed_url", "request_url"):
            if packet.get(key) is not None:
                fields.append({"field": key, "value": packet[key], "type": "URL"})
        for key in ("ja3", "ja3s", "ja4"):
            if packet.get(key) is not None:
                fields.append({"field": f"encrypted_transport_metadata.{key}", "value": packet[key], "type": key.upper()})
        nested = packet.get("encrypted_transport_metadata")
        if isinstance(nested, dict):
            for key in ("ja3", "ja3s", "ja4", "sni"):
                if nested.get(key) is not None:
                    kind = "DOMAIN" if key == "sni" else key.upper()
                    fields.append({"field": f"encrypted_transport_metadata.{key}", "value": nested[key], "type": kind})
        dns_items = packet.get("dns_queries") or packet.get("dns_packet_metadata")
        if isinstance(dns_items, dict):
            dns_items = dns_items.get("queries") or dns_items.get("questions") or [dns_items]
        if isinstance(dns_items, list):
            for index, item in enumerate(dns_items[:25]):
                value = item if isinstance(item, str) else next((item.get(key) for key in ("name", "query", "qname", "domain") if item.get(key)), None) if isinstance(item, dict) else None
                if value:
                    fields.append({"field": f"dns_queries[{index}]", "value": value, "type": "DOMAIN"})
        return {"capture_id": capture_id, "flow_id": packet.get("flow_id"),
                "timestamp": packet.get("timestamp"), "source_module": "FEATURE1",
                "source_reference": f"packet/{packet.get('packet_number', 'unknown')}",
                "fields": fields, "source_record": _json_safe(packet)}

    @staticmethod
    def _record_observation(source_module: str, capture_id: str, record: dict[str, Any], reference: str) -> dict[str, Any]:
        allowed = {
            "source_ip": "IP", "src_ip": "IP", "observed_source_ip": "IP",
            "destination_ip": "IP", "dst_ip": "IP", "observed_destination_ip": "IP",
            "ip_address": "IP", "ip": "IP",
            "domain": "DOMAIN", "domain_name": "DOMAIN", "query_name": "DOMAIN", "queried_domain": "DOMAIN",
            "dns_name": "DOMAIN", "qname": "DOMAIN", "hostname": "DOMAIN", "sni": "DOMAIN",
            "url": "URL", "observed_url": "URL", "request_url": "URL",
            "ja3": "JA3", "ja3s": "JA3S", "ja4": "JA4",
            "md5": "MD5", "sha1": "SHA1", "sha256": "SHA256",
        }
        fields: list[dict[str, Any]] = []
        stack: list[tuple[Any, str, int]] = [(record, "", 0)]
        while stack and len(fields) < 25:
            current, path, depth = stack.pop()
            if depth > 6:
                continue
            if isinstance(current, dict):
                for key, value in list(current.items())[:256]:
                    normalized_key = str(key).lower()
                    next_path = f"{path}.{key}" if path else str(key)
                    kind = allowed.get(normalized_key)
                    if kind and isinstance(value, str) and value.strip():
                        fields.append({"field": next_path, "value": value, "type": kind})
                    elif normalized_key in {"dns_queries", "queries", "questions"} and isinstance(value, list):
                        for index, item in enumerate(value[:100]):
                            if isinstance(item, str):
                                fields.append({"field": f"{next_path}[{index}]", "value": item, "type": "DOMAIN"})
                            elif isinstance(item, dict):
                                name = next((item.get(name_key) for name_key in ("name", "query", "qname", "domain") if item.get(name_key)), None)
                                if isinstance(name, str):
                                    fields.append({"field": f"{next_path}[{index}].name", "value": name, "type": "DOMAIN"})
                    elif isinstance(value, (dict, list)):
                        stack.append((value, next_path, depth + 1))
            elif isinstance(current, list):
                for index, value in enumerate(current[:100]):
                    if isinstance(value, (dict, list)):
                        stack.append((value, f"{path}[{index}]", depth + 1))
        return {"capture_id": capture_id, "flow_id": record.get("flow_id"),
                "timestamp": record.get("timestamp") or record.get("detected_at") or record.get("first_seen"),
                "source_module": source_module, "source_reference": reference,
                "fields": fields, "source_record": _json_safe(record)}

    @staticmethod
    def _load_cidr_index(source_mode: str) -> dict[tuple[int, int, int], list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]]:
        db = SessionLocal()
        try:
            query = db.query(ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed).join(
                ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
            ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                ThreatIntelIoc.ioc_type == "CIDR",
                ThreatIntelIocProvenance.validity_status == "VALID",
                ThreatIntelFeed.state == "APPROVED",
            )
            if source_mode != "HISTORICAL_ANALYSIS":
                query = query.filter(ThreatIntelFeed.enabled.is_(True))
            index: dict[tuple[int, int, int], list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]] = {}
            for indicator, provenance, feed in query.yield_per(500):
                try:
                    network = ipaddress.ip_network(indicator.normalized_value, strict=False)
                except ValueError:
                    continue
                key = (network.version, network.prefixlen, int(network.network_address))
                index.setdefault(key, []).append((indicator, provenance, feed))
            return index
        finally:
            db.close()

    @staticmethod
    def _cidr_matches(value: str, index: dict[tuple[int, int, int], list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]]) -> list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return []
        maximum = address.max_prefixlen
        integer = int(address)
        found = []
        for prefix in range(maximum + 1):
            mask = ((1 << prefix) - 1) << (maximum - prefix) if prefix else 0
            found.extend(index.get((address.version, prefix, integer & mask), ()))
        return found

    @staticmethod
    def _provenance_time_status(provenance: ThreatIntelIocProvenance, observed_at: datetime | None,
                                source_mode: str, now: datetime) -> str:
        if source_mode == "HISTORICAL_ANALYSIS":
            if observed_at is None:
                return "INSUFFICIENT_TIME"
            valid_from = provenance.first_seen or provenance.imported_at
            if observed_at < valid_from:
                return "NOT_VALID_AT_EVENT_TIME"
            if provenance.expires_at is not None and observed_at >= provenance.expires_at:
                return "EXPIRED"
            return "VALID"
        if provenance.expires_at is not None and provenance.expires_at <= now:
            return "EXPIRED"
        if provenance.first_seen is not None and provenance.first_seen > now:
            return "NOT_VALID_AT_EVENT_TIME"
        return "VALID"

    def _process_correlation_batch(self, job_id: str, batch: list[dict[str, Any]],
                                   configuration: ThreatIntelConfigurationPayload,
                                   counts: dict[str, int], signatures: set[tuple[Any, ...]],
                                   *, source_mode: str = "PCAP_REPLAY",
                                   cidr_index: dict[tuple[int, int, int], list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]] | None = None) -> bool:
        now = _utcnow_naive()
        counts.setdefault("records_created", 0)
        counts.setdefault("records_received", 0)
        counts.setdefault("records_processed", 0)
        counts.setdefault("unavailable_count", 0)
        counts.setdefault("invalid_count", 0)
        if source_mode == "LIVE_SENSOR":
            counts["records_received"] += len(batch)
        cidr_index = cidr_index if cidr_index is not None else self._load_cidr_index(source_mode)
        prepared: list[tuple[dict[str, Any], dict[str, Any] | None, str | None, list[str]]] = []
        lookup: dict[str, set[str]] = {}
        for observation in batch:
            if not observation["fields"]:
                prepared.append((observation, None, None, []))
                continue
            for field in observation["fields"]:
                try:
                    ioc_type, normalized = normalize_ioc(field.get("type"), field.get("value"))
                    field_copy = dict(field, normalized_value=normalized)
                    candidates = _domain_candidates(normalized) if ioc_type == "DOMAIN" else [normalized]
                    for candidate in candidates:
                        lookup.setdefault(ioc_type, set()).add(candidate)
                    prepared.append((observation, field_copy, ioc_type, candidates))
                except (ValueError, TypeError, OverflowError) as exc:
                    prepared.append((observation, dict(field, parse_error=str(exc)), None, []))

        db = SessionLocal()
        try:
            matched: dict[tuple[str, str], list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]] = {}
            current_intelligence_available = db.query(ThreatIntelIoc.ioc_id).join(
                ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
            ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                ThreatIntelFeed.state == "APPROVED",
                ThreatIntelIocProvenance.validity_status == "VALID",
            ).filter(*([ThreatIntelFeed.enabled.is_(True),
                        or_(ThreatIntelIocProvenance.expires_at.is_(None), ThreatIntelIocProvenance.expires_at > now)]
                       if source_mode != "HISTORICAL_ANALYSIS" else [])).first() is not None
            for ioc_type, values in lookup.items():
                candidates = list(values)
                for start in range(0, len(candidates), 400):
                    rows = db.query(ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed).join(
                        ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
                    ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                        ThreatIntelIoc.ioc_type == ioc_type,
                        ThreatIntelIoc.normalized_value.in_(candidates[start:start + 400]),
                        ThreatIntelIocProvenance.validity_status == "VALID",
                        ThreatIntelFeed.state == "APPROVED",
                    ).filter(*([ThreatIntelFeed.enabled.is_(True)] if source_mode != "HISTORICAL_ANALYSIS" else [])).all()
                    for ioc, provenance, feed in rows:
                        matched.setdefault((ioc.ioc_type, ioc.normalized_value), []).append((ioc, provenance, feed))

            records: list[ThreatIntelCorrelation] = []
            is_truncated = False
            processed_references: set[int] = set()
            for observation, field, ioc_type, candidates in prepared:
                if counts["records_created"] >= configuration.max_correlations_per_run:
                    is_truncated = True
                    break
                processed_references.add(id(observation))
                counts["observations_evaluated"] += 1
                if field is None:
                    normalized = None
                    signature = (observation["source_module"], observation["source_reference"], "INSUFFICIENT_DATA")
                    if signature in signatures:
                        continue
                    signatures.add(signature)
                    outcomes = [("INSUFFICIENT_DATA", None, None, [], {
                        "explanation": "Source record contains no supported, observed IOC fields.",
                        "source_record": observation["source_record"],
                    })]
                elif ioc_type is None:
                    normalized = str(field.get("value") or "")[:2048]
                    signature = (observation["source_module"], observation.get("flow_id") or observation["source_reference"],
                                 field.get("field"), field.get("type"), normalized)
                    if signature in signatures:
                        continue
                    signatures.add(signature)
                    outcomes = [("IOC_INVALID", None, None, [], {
                        "field": field.get("field"), "observed_value": normalized,
                        "explanation": "Observed metadata could not be normalized as the declared indicator type.",
                        "validation_error": field.get("parse_error"),
                    })]
                else:
                    normalized = field["normalized_value"]
                    signature = (observation["source_module"], observation.get("flow_id") or observation["source_reference"],
                                 field.get("field"), ioc_type, normalized)
                    if signature in signatures:
                        continue
                    signatures.add(signature)
                    rows_found = []
                    for candidate in candidates:
                        rows_found.extend(matched.get((ioc_type, candidate), []))
                    if ioc_type in {"IPV4", "IPV6"}:
                        rows_found.extend(self._cidr_matches(normalized, cidr_index))
                    if not rows_found:
                        outcome_status = "NO_MATCH" if current_intelligence_available else "INTELLIGENCE_UNAVAILABLE"
                        explanation = (
                            "Observed value was checked against enabled, approved, unexpired IOC sources; no indicator matched."
                            if current_intelligence_available else
                            "No enabled, approved, unexpired IOC source was available to evaluate this observed value."
                        )
                        outcomes = [(outcome_status, None, None, [], {
                            "field": field.get("field"), "observed_value": field.get("value"),
                            "normalized_value": normalized, "explanation": explanation,
                        })]
                    else:
                        grouped_rows: dict[str, list[tuple[ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed]]] = {}
                        for item in rows_found:
                            grouped_rows.setdefault(item[0].ioc_id, []).append(item)
                        outcomes = []
                        observed_at = _parse_datetime(observation.get("timestamp"))
                        for group in grouped_rows.values():
                            validity = [(item, self._provenance_time_status(item[1], observed_at, source_mode, now))
                                        for item in group]
                            valid_rows = [item for item, time_state in validity if time_state == "VALID"]
                            expired_rows = [item for item, time_state in validity if time_state == "EXPIRED"]
                            unknown_time = any(time_state == "INSUFFICIENT_TIME" for _, time_state in validity)
                            status = ("MATCH_CONFIRMED" if valid_rows else "IOC_EXPIRED" if expired_rows else
                                      "INSUFFICIENT_DATA" if unknown_time else "IOC_NOT_VALID_AT_EVENT_TIME")
                            eligible_rows = valid_rows or expired_rows or group
                            indicator = eligible_rows[0][0]
                            source_rows = [(provenance, feed) for _, provenance, feed in eligible_rows]
                            method = "CIDR_CONTAINS" if indicator.ioc_type == "CIDR" else "EXACT"
                            evidence = {"field": field.get("field"), "observed_value": field.get("value"),
                                        "normalized_value": normalized,
                                        "indicator_value": indicator.normalized_value,
                                        "matching_method": method, "source_mode": source_mode,
                                        "validity_basis": "event_time" if source_mode == "HISTORICAL_ANALYSIS" else "correlation_time",
                                        "analysis_window": observation.get("analysis_window"),
                                        "explanation": ("Observed metadata matched an imported IOC valid at the event time."
                                                        if valid_rows and source_mode == "HISTORICAL_ANALYSIS" else
                                                        "Observed value matched an active imported IOC." if valid_rows else
                                                        "Observed value matched an IOC that had expired at correlation time." if expired_rows else
                                                        "Observed value matched an IOC, but its source validity did not cover the event time.")}
                            outcomes.append((status, indicator, indicator.ioc_type, source_rows, evidence))
                for status, ioc, outcome_type, provenance_rows, evidence in outcomes:
                    if counts["records_created"] >= configuration.max_correlations_per_run:
                        is_truncated = True
                        break
                    counts["records_created"] += 1
                    if status == "MATCH_CONFIRMED":
                        counts["matches"] += 1
                    elif status == "NO_MATCH":
                        counts["no_matches"] += 1
                    elif status == "INTELLIGENCE_UNAVAILABLE":
                        counts["unavailable_count"] += 1
                    elif status == "IOC_INVALID":
                        counts["invalid_count"] += 1
                    elif status == "IOC_EXPIRED":
                        counts["expired_matches"] += 1
                    elif status == "INSUFFICIENT_DATA":
                        counts["insufficient_data"] += 1
                    confidence_values = [item.source_confidence for item, _ in provenance_rows if item.source_confidence is not None]
                    intelligence_confidence = confidence_values[0] if len(confidence_values) == 1 else None
                    provenance = [{"feed_id": feed.feed_id, "source_name": feed.source_name,
                                   "source_reference": item.source_reference, "original_value": item.original_value,
                                   "first_seen": item.first_seen.isoformat() + "Z" if item.first_seen else None,
                                   "last_seen": item.last_seen.isoformat() + "Z" if item.last_seen else None,
                                   "expires_at": item.expires_at.isoformat() + "Z" if item.expires_at else None,
                                   "source_confidence": item.source_confidence, "source_severity": item.source_severity}
                                  for item, feed in provenance_rows]
                    observed_at = _parse_datetime(observation.get("timestamp"))
                    records.append(ThreatIntelCorrelation(
                        correlation_id=uuid.uuid4().hex, job_id=job_id, detected_at=now,
                        observed_at=observed_at, ioc_id=ioc.ioc_id if ioc else None,
                        ioc_type=ioc.ioc_type if ioc else outcome_type or ioc_type,
                        matched_observed_value=normalized, capture_id=observation["capture_id"],
                        flow_id=str(observation.get("flow_id"))[:128] if observation.get("flow_id") else None,
                        incident_reference=observation.get("source_reference"),
                        source_module=observation["source_module"], match_status=status,
                        intelligence_confidence=intelligence_confidence,
                        evidence={**evidence, "capture_id": observation["capture_id"],
                                  "flow_id": observation.get("flow_id"), "source_module": observation["source_module"],
                                  "source_reference": observation.get("source_reference"),
                                  "source_mode": source_mode,
                                  "observed_at": observed_at.isoformat() + "Z" if observed_at else None},
                        provenance=provenance,
                    ))
                if is_truncated:
                    break
            counts["records_processed"] += len(processed_references)
            db.add_all(records)
            job = db.get(ThreatIntelCorrelationJob, job_id)
            if job:
                job.observations_evaluated = counts["observations_evaluated"]
                job.matches = counts["matches"]
                job.no_matches = counts["no_matches"]
                job.expired_matches = counts["expired_matches"]
                job.insufficient_data = counts["insufficient_data"]
            metadata = db.get(ThreatIntelCorrelationJobMetadata, job_id)
            if metadata:
                metadata.records_received = counts["records_received"]
                metadata.records_processed = counts["records_processed"]
                metadata.unavailable_count = counts["unavailable_count"]
                metadata.invalid_count = counts["invalid_count"]
                if metadata.processing_stage != "CORRELATING":
                    self._append_job_event(
                        db, job_id, "PROCESSING_STAGE_CHANGED", "RUNNING", "CORRELATING",
                        details={"previous_stage": metadata.processing_stage},
                    )
                metadata.processing_stage = "CORRELATING"
                metadata.worker_heartbeat_at = now
                metadata.updated_at = now
                if metadata.processing_started_at is None:
                    metadata.processing_started_at = now
                    self._append_job_event(db, job_id, "PROCESSING_STARTED", "RUNNING", "CORRELATING")
            db.commit()
            return is_truncated
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def cancel_job(self, job_id: str, reason: str) -> dict[str, Any]:
        event = self._cancel_events.get(job_id)
        task = self._jobs.get(job_id)
        if event is None or task is None:
            db = SessionLocal()
            try:
                row = db.get(ThreatIntelCorrelationJob, job_id)
                if row is None:
                    raise KeyError("Correlation job was not found")
                return {"job_id": job_id, "state": row.state, "cancelled": False}
            finally:
                db.close()
        event.set()
        await asyncio.gather(task, return_exceptions=True)
        db = SessionLocal()
        try:
            row = db.get(ThreatIntelCorrelationJob, job_id)
            if row:
                row.error = f"Cancelled by administrator: {reason}"[:1000]
                if row.state not in {"COMPLETED", "FAILED", "INTELLIGENCE_UNAVAILABLE"}:
                    row.state = "CANCELLED"
                db.commit()
                return {"job_id": job_id, "state": row.state, "cancelled": row.state == "CANCELLED"}
            raise KeyError("Correlation job was not found")
        finally:
            db.close()

    @staticmethod
    def list_correlations(db: Session, *, limit: int, offset: int, capture_id: str | None,
                          status: str | None, ioc_type: str | None) -> dict[str, Any]:
        query = db.query(ThreatIntelCorrelation)
        if capture_id:
            query = query.filter(ThreatIntelCorrelation.capture_id == capture_id)
        if status:
            query = query.filter(ThreatIntelCorrelation.match_status == status)
        if ioc_type:
            query = query.filter(ThreatIntelCorrelation.ioc_type == ioc_type)
        total = query.count()
        rows = query.order_by(ThreatIntelCorrelation.detected_at.desc(), ThreatIntelCorrelation.correlation_id).offset(offset).limit(limit).all()
        return {"items": [SihThreatIntelligence.correlation_public(row) for row in rows], "total": total,
                "limit": limit, "offset": offset}

    @staticmethod
    def correlation_public(row: ThreatIntelCorrelation) -> dict[str, Any]:
        return {"correlation_id": row.correlation_id, "job_id": row.job_id,
                "detection_timestamp": row.detected_at.isoformat() + "Z",
                "observed_timestamp": row.observed_at.isoformat() + "Z" if row.observed_at else None,
                "ioc_id": row.ioc_id, "ioc_type": row.ioc_type,
                "matched_observed_value": row.matched_observed_value,
                "capture_id": row.capture_id, "flow_id": row.flow_id,
                "incident_reference": row.incident_reference, "source_module": row.source_module,
                "intelligence_source": row.provenance, "source_record_reference": row.incident_reference,
                "source_confidence": row.intelligence_confidence,
                "match_status": row.match_status, "evidence": row.evidence,
                "provenance": row.provenance,
                "interpretation": "A match confirms only that observed metadata equals an imported indicator; it does not prove compromise or malicious activity."}

    @staticmethod
    def get_correlation(db: Session, correlation_id: str) -> ThreatIntelCorrelation | None:
        return db.get(ThreatIntelCorrelation, correlation_id)

    def list_jobs(self, db: Session, *, limit: int, offset: int) -> dict[str, Any]:
        # Recovery is also checked on the authenticated history path so a
        # process that restarted within the stale lease window is reconciled
        # after that window expires, without interrupting fresh peer workers.
        self.reconcile_interrupted_jobs(db)
        query = db.query(ThreatIntelCorrelationJob)
        total = query.count()
        rows = query.order_by(ThreatIntelCorrelationJob.started_at.desc(), ThreatIntelCorrelationJob.job_id).offset(offset).limit(limit).all()
        items = []
        for row in rows:
            metadata = db.get(ThreatIntelCorrelationJobMetadata, row.job_id)
            analysis_window = None
            if metadata and (metadata.analysis_start_at or metadata.analysis_end_at):
                analysis_window = {
                    "start_at": metadata.analysis_start_at.isoformat() + "Z" if metadata.analysis_start_at else None,
                    "end_at": metadata.analysis_end_at.isoformat() + "Z" if metadata.analysis_end_at else None,
                }
            items.append({"job_id": row.job_id, "capture_id": row.capture_id, "state": row.state,
                           "requested_by": row.requested_by,
                           "source_mode": metadata.source_mode if metadata else "LEGACY_UNKNOWN",
                           "capture_reference": metadata.capture_reference if metadata else row.capture_id,
                           "analysis_window": analysis_window,
                           "configuration_version": metadata.configuration_version if metadata else None,
                           "created_at": metadata.created_at.isoformat() + "Z" if metadata else None,
                           "started_at": row.started_at.isoformat() + "Z" if row.started_at else None,
                           "completed_at": row.completed_at.isoformat() + "Z" if row.completed_at else None,
                           "processing_started_at": metadata.processing_started_at.isoformat() + "Z" if metadata and metadata.processing_started_at else None,
                           "processing_completed_at": metadata.processing_completed_at.isoformat() + "Z" if metadata and metadata.processing_completed_at else None,
                           "processing_stage": metadata.processing_stage if metadata else "LEGACY_UNKNOWN",
                           "result_state": metadata.result_state if metadata else "UNAVAILABLE",
                           "completion_reason": metadata.completion_reason if metadata else "Job predates durable source and result metadata.",
                           "records_received": metadata.records_received if metadata else None,
                           "records_processed": metadata.records_processed if metadata else None,
                           "unavailable_count": metadata.unavailable_count if metadata else None,
                           "invalid_count": metadata.invalid_count if metadata else None,
                           "error_count": metadata.error_count if metadata else None,
                           "dropped_records": metadata.dropped_records if metadata else None,
                           "observations_evaluated": row.observations_evaluated, "matches": row.matches,
                           "no_matches": row.no_matches, "expired_matches": row.expired_matches,
                           "insufficient_data": row.insufficient_data, "records_truncated": row.records_truncated,
                           "error": row.error})
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def list_job_events(db: Session, job_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        if db.get(ThreatIntelCorrelationJob, job_id) is None:
            raise KeyError("Correlation job was not found")
        rows = db.query(ThreatIntelCorrelationJobEvent).filter(
            ThreatIntelCorrelationJobEvent.job_id == job_id,
        ).order_by(ThreatIntelCorrelationJobEvent.created_at.asc(),
                   ThreatIntelCorrelationJobEvent.event_id.asc()).limit(limit).all()
        return [{"event_id": row.event_id, "job_id": row.job_id, "event_type": row.event_type,
                 "state": row.state, "processing_stage": row.processing_stage,
                 "actor": row.actor, "created_at": row.created_at.isoformat() + "Z",
                 "details": row.details or {}} for row in rows]


sih_threat_intelligence = SihThreatIntelligence()

