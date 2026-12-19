"""Offline-only Feature 10 repository and capture correlation service."""
from __future__ import annotations

import asyncio
import threading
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
    ThreatIntelFeed, ThreatIntelImportHistory, ThreatIntelIoc, ThreatIntelIocProvenance,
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


def _domain_candidates(value: str) -> list[str]:
    normalized = normalize_ioc("DOMAIN", value)[1]
    labels = normalized.split(".")
    return [".".join(labels[index:]) for index in range(len(labels))]


class SihThreatIntelligence:
    def __init__(self) -> None:
        self._jobs: dict[str, asyncio.Task] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._active_job_id: str | None = None
        self._job_lock = asyncio.Lock()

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
                "active_correlation_job_count": int(bool(self._active_job_id)),
                "outbound_feed_requests_enabled": False,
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
                    "active_correlation_job_count": int(bool(self._active_job_id)),
                    "outbound_feed_requests_enabled": False}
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
                provenance_rows.append(ThreatIntelIocProvenance(
                    provenance_id=uuid.uuid4().hex, ioc_id=indicator.ioc_id if indicator else None,
                    feed_id=feed_id, import_id=import_id, record_index=item.record_index,
                    original_value=item.original_value, raw_ioc_type=item.raw_ioc_type,
                    source_reference=item.source_reference, first_seen=item.first_seen, last_seen=item.last_seen,
                    expires_at=item.expires_at, source_confidence=item.confidence, source_severity=item.severity,
                    validity_status=item.validity_status, parsing_status=item.parsing_status,
                    parsing_error=item.parsing_error, original_record=_json_safe(item.original_record),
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
                                        "confidence": item.source_confidence, "severity": item.source_severity}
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

    async def create_correlation_job(self, *, capture_id: str, requested_by: str) -> dict[str, Any]:
        async with self._job_lock:
            if self._active_job_id:
                task = self._jobs.get(self._active_job_id)
                if task and not task.done():
                    raise RuntimeError("A Feature 10 correlation job is already active.")
            configuration, _, errors = self.load_configuration()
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
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
            cancel_event = threading.Event()
            self._cancel_events[job_id] = cancel_event
            self._active_job_id = job_id
            task = asyncio.create_task(self._run_correlation_job(job_id, cancel_event), name=f"sih-threat-intel-{job_id}")
            self._jobs[job_id] = task
            return {"job_id": job_id, "capture_id": capture_id, "state": "QUEUED"}

    async def _run_correlation_job(self, job_id: str, cancel_event: threading.Event) -> None:
        try:
            await asyncio.to_thread(self._run_correlation_job_sync, job_id, cancel_event)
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

    def _run_correlation_job_sync(self, job_id: str, cancel_event: threading.Event) -> None:
        configuration, _, errors = self.load_configuration()
        db = SessionLocal()
        try:
            job = db.get(ThreatIntelCorrelationJob, job_id)
            if job is None or configuration is None:
                return
            job.state = "RUNNING"
            job.started_at = _utcnow_naive()
            db.commit()
            capture = db.get(TrafficCapture, job.capture_id)
            if capture is None:
                raise RuntimeError("Capture disappeared before correlation began.")
            if not capture.packet_metadata_count and not capture.flow_summaries:
                job.state = "INSUFFICIENT_DATA"
                job.error = "Capture has no retained Feature 1 packet metadata or Feature 2 flow records."
                job.insufficient_data = 1
                job.completed_at = _utcnow_naive()
                db.commit()
                return
            db.expunge(capture)
        finally:
            db.close()

        pending: list[dict[str, Any]] = []
        signatures: set[tuple[Any, ...]] = set()
        counts = {"observations_evaluated": 0, "records_created": 0, "matches": 0,
                  "no_matches": 0, "expired_matches": 0, "insufficient_data": 0}
        truncated = False
        try:
            observation_iter = iter(self._iter_capture_observations(job.capture_id, capture))
            for observation in observation_iter:
                if cancel_event.is_set():
                    break
                pending.append(observation)
                if len(pending) >= configuration.correlation_batch_size:
                    truncated = self._process_correlation_batch(job_id, pending, configuration, counts, signatures) or truncated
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
                truncated = self._process_correlation_batch(job_id, pending, configuration, counts, signatures) or truncated
            elif pending:
                truncated = True
        except Exception as exc:
            db = SessionLocal()
            try:
                row = db.get(ThreatIntelCorrelationJob, job_id)
                if row:
                    row.state = "FAILED"
                    row.error = f"{type(exc).__name__}: {exc}"[:1000]
                    row.completed_at = _utcnow_naive()
                    db.commit()
            finally:
                db.close()
            return
        db = SessionLocal()
        try:
            row = db.get(ThreatIntelCorrelationJob, job_id)
            if row:
                row.state = "CANCELLED" if cancel_event.is_set() else "COMPLETED"
                row.completed_at = _utcnow_naive()
                row.observations_evaluated = counts["observations_evaluated"]
                row.matches = counts["matches"]
                row.no_matches = counts["no_matches"]
                row.expired_matches = counts["expired_matches"]
                row.insufficient_data = counts["insufficient_data"]
                row.records_truncated = truncated
                db.commit()
        finally:
            db.close()

    def _iter_capture_observations(self, capture_id: str, capture: TrafficCapture) -> Iterable[dict[str, Any]]:
        from app.services.unidirectional import ingestion

        if capture.packet_metadata_count > 0:
            for packet in ingestion.iter_packet_metadata(capture_id, capture.packet_metadata_count):
                yield self._packet_observation(capture_id, packet)
        for item in capture.flow_summaries or []:
            record = item.get("feature_record") if isinstance(item, dict) else None
            if isinstance(record, dict):
                yield self._record_observation("FEATURE2", capture_id, record, _record_ref(record, "feature2-flow"))

        for source_module, records in self._detector_history(capture_id):
            for index, record in enumerate(records):
                if isinstance(record, dict):
                    yield self._record_observation(source_module, capture_id, record, _record_ref(record, f"{source_module.lower()}-{index}"))

        db = SessionLocal()
        try:
            rows = db.query(AiMlAssessment).filter(AiMlAssessment.capture_id == capture_id).order_by(AiMlAssessment.created_at.asc()).yield_per(500)
            for row in rows:
                result = row.result_json or {}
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

    def _process_correlation_batch(self, job_id: str, batch: list[dict[str, Any]],
                                   configuration: ThreatIntelConfigurationPayload,
                                   counts: dict[str, int], signatures: set[tuple[Any, ...]]) -> bool:
        now = _utcnow_naive()
        counts.setdefault("records_created", 0)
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
                ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                ThreatIntelIocProvenance.validity_status == "VALID",
                or_(ThreatIntelIocProvenance.expires_at.is_(None), ThreatIntelIocProvenance.expires_at > now),
            ).first() is not None
            for ioc_type, values in lookup.items():
                candidates = list(values)
                for start in range(0, len(candidates), 400):
                    rows = db.query(ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelFeed).join(
                        ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
                    ).join(ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id).filter(
                        ThreatIntelIoc.ioc_type == ioc_type,
                        ThreatIntelIoc.normalized_value.in_(candidates[start:start + 400]),
                        ThreatIntelIocProvenance.validity_status == "VALID",
                        ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                    ).all()
                    for ioc, provenance, feed in rows:
                        matched.setdefault((ioc.ioc_type, ioc.normalized_value), []).append((ioc, provenance, feed))

            records: list[ThreatIntelCorrelation] = []
            is_truncated = False
            for observation, field, ioc_type, candidates in prepared:
                if counts["records_created"] >= configuration.max_correlations_per_run:
                    is_truncated = True
                    break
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
                        for group in grouped_rows.values():
                            live_rows = [item for item in group if item[1].expires_at is None or item[1].expires_at > now]
                            status = "MATCH_CONFIRMED" if live_rows else "IOC_EXPIRED"
                            eligible_rows = live_rows if live_rows else group
                            indicator = eligible_rows[0][0]
                            source_rows = [(provenance, feed) for _, provenance, feed in eligible_rows]
                            evidence = {"field": field.get("field"), "observed_value": field.get("value"),
                                        "normalized_value": normalized,
                                        "indicator_value": indicator.normalized_value,
                                        "explanation": "Observed value matched an imported IOC." if live_rows else "Observed value matched only expired imported IOC records."}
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
                                  "observed_at": observed_at.isoformat() + "Z" if observed_at else None},
                        provenance=provenance,
                    ))
                if is_truncated:
                    break
            db.add_all(records)
            job = db.get(ThreatIntelCorrelationJob, job_id)
            if job:
                job.observations_evaluated = counts["observations_evaluated"]
                job.matches = counts["matches"]
                job.no_matches = counts["no_matches"]
                job.expired_matches = counts["expired_matches"]
                job.insufficient_data = counts["insufficient_data"]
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

    @staticmethod
    def list_jobs(db: Session, *, limit: int, offset: int) -> dict[str, Any]:
        query = db.query(ThreatIntelCorrelationJob)
        total = query.count()
        rows = query.order_by(ThreatIntelCorrelationJob.started_at.desc(), ThreatIntelCorrelationJob.job_id).offset(offset).limit(limit).all()
        return {"items": [{"job_id": row.job_id, "capture_id": row.capture_id, "state": row.state,
                           "requested_by": row.requested_by,
                           "started_at": row.started_at.isoformat() + "Z" if row.started_at else None,
                           "completed_at": row.completed_at.isoformat() + "Z" if row.completed_at else None,
                           "observations_evaluated": row.observations_evaluated, "matches": row.matches,
                           "no_matches": row.no_matches, "expired_matches": row.expired_matches,
                           "insufficient_data": row.insufficient_data, "records_truncated": row.records_truncated,
                           "error": row.error} for row in rows], "total": total, "limit": limit, "offset": offset}


sih_threat_intelligence = SihThreatIntelligence()

