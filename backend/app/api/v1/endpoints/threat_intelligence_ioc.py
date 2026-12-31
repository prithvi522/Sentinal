"""Administrator-controlled offline IOC repository and correlation APIs."""
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.threat_intelligence_ioc import (
    ThreatIntelConfiguration, ThreatIntelCorrelation, ThreatIntelCorrelationJob, ThreatIntelFeed,
    ThreatIntelIoc, ThreatIntelIocProvenance,
)
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.threat_intelligence_ioc import (
    CancelCorrelationRequest, CorrelationRunRequest, CsvColumnMapping,
    FeedStatePayload, ProviderLookupRequest, ThreatIntelConfigurationPayload, ThreatIntelProvider,
)
from app.services.sih_threat_intelligence import SihThreatIntelligence, sih_threat_intelligence
from app.services.threat_intel_ioc_parsing import ThreatIntelImportError
from app.services.threat_intel_providers import threat_intel_providers
from app.services.detector_configuration import (
    configuration_reason,
    configuration_state,
    saved_configuration_metadata,
    visible_configuration_errors,
)


router = APIRouter()
require_admin = require_role({"admin"})


def _csv_mapping(raw: str | None) -> CsvColumnMapping | None:
    if raw is None or not raw.strip():
        return None
    try:
        return CsvColumnMapping.model_validate_json(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"column_mapping must match the supported CSV mapping schema: {exc}") from exc


async def _read_upload(upload: UploadFile) -> tuple[bytes, str]:
    configuration, _, errors = sih_threat_intelligence.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Configure Feature 10 upload limits before importing: " + "; ".join(errors))
    max_bytes = configuration.max_upload_bytes
    chunks: list[bytes] = []
    size = 0
    try:
        while True:
            chunk = await upload.read(min(65536, max_bytes + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise HTTPException(status_code=413, detail=f"Upload exceeds configured max_upload_bytes={max_bytes}.")
            chunks.append(chunk)
    finally:
        await upload.close()
    name = (upload.filename or "offline-import.json").replace("\\", "/").split("/")[-1][:255]
    return b"".join(chunks), name


@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return sih_threat_intelligence.status()


@router.get("/configuration")
def get_configuration(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    payload, version, errors = sih_threat_intelligence.load_configuration()
    state = "CONFIGURED" if payload else "UNCONFIGURED" if version is None else "INVALID"
    if any("storage is unavailable" in item.lower() for item in errors):
        state = "UNAVAILABLE"
    normalized = configuration_state(payload, version, errors)
    errors = visible_configuration_errors(errors, normalized)
    metadata = saved_configuration_metadata(db, ThreatIntelConfiguration, version, user.role == "admin")
    return {"state": state, "configuration_state": normalized,
            "configuration_saved": version is not None, "configuration_reason": configuration_reason(normalized),
            "configuration_valid": payload is not None and not errors,
            "configuration_version": version,
            "configuration": payload.model_dump(mode="json") if payload else None, "errors": errors,
            **metadata}


@router.get("/providers/status")
def provider_status(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = sih_threat_intelligence.load_configuration()
    status = threat_intel_providers.status(db, configuration, include_policy=True)
    return {"configuration_state": "CONFIGURED" if configuration else "UNCONFIGURED",
            "configuration_errors": errors, **status}


@router.get("/providers/lookups")
def provider_lookup_history(limit: int = Query(50, ge=1, le=200),
                            _: User = Depends(require_admin), db: Session = Depends(get_db)):
    return {"items": threat_intel_providers.history(db, limit=limit)}


@router.post("/providers/{provider}/lookup")
async def provider_lookup(provider: ThreatIntelProvider, payload: ProviderLookupRequest,
                          user: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = sih_threat_intelligence.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Valid Feature 10 configuration is required: " + "; ".join(errors))
    try:
        return await threat_intel_providers.lookup(
            db, provider=provider, ioc_id=payload.ioc_id, requested_by=user.email,
            configuration=configuration,
        )
    except Exception as exc:
        from app.services.threat_intel_providers import ProviderLookupError
        if isinstance(exc, ProviderLookupError):
            status_code = (429 if exc.state == "RATE_LIMITED" else
                           422 if exc.code in {"INDICATOR_NOT_PUBLIC", "IOC_TYPE_UNSUPPORTED"} else
                           503 if exc.state in {"TEMPORARILY_UNAVAILABLE", "ERROR", "AUTHENTICATION_FAILED", "RESPONSE_INVALID"} else 409)
            raise HTTPException(status_code=status_code, detail={"state": exc.state, "code": exc.code, "message": str(exc)}) from exc
        raise


@router.put("/configuration")
def save_configuration(payload: ThreatIntelConfigurationPayload, user: User = Depends(require_admin)):
    if sih_threat_intelligence._active_job_id:
        raise HTTPException(status_code=409, detail="Wait for the active IOC correlation job to finish before changing limits.")
    try:
        version = sih_threat_intelligence.save_configuration(payload, user.email)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Feature 10 configuration could not be saved: {type(exc).__name__}: {exc}") from exc
    return {"state": "CONFIGURED", "configuration_version": version,
            "configuration": payload.model_dump(mode="json"), "updated_by": user.email}


@router.get("/feeds")
def feeds(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
          user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return SihThreatIntelligence.list_feeds(db, limit=limit, offset=offset, include_pending=user.role == "admin")


@router.post("/imports/validate")
async def validate_import(file: UploadFile = File(...), source_format: str = Form("AUTO"),
                          column_mapping: str | None = Form(None), _: User = Depends(require_admin)):
    data, name = await _read_upload(file)
    try:
        return sih_threat_intelligence.validate_upload(data, file_name=name, requested_format=source_format,
                                                        csv_mapping=_csv_mapping(column_mapping))
    except ThreatIntelImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/imports", status_code=201)
async def import_intelligence(file: UploadFile = File(...), source_name: str = Form(..., min_length=1, max_length=255),
                              source_format: str = Form("AUTO"), column_mapping: str | None = Form(None),
                              user: User = Depends(require_admin)):
    data, name = await _read_upload(file)
    try:
        return sih_threat_intelligence.import_upload(data, file_name=name, source_name=source_name,
                                                     requested_format=source_format,
                                                     csv_mapping=_csv_mapping(column_mapping), imported_by=user.email)
    except ThreatIntelImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=409, detail=f"Offline IOC import was rolled back: {type(exc).__name__}: {exc}") from exc


@router.get("/imports/history")
def import_history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                   _: User = Depends(require_admin), db: Session = Depends(get_db)):
    return SihThreatIntelligence.list_import_history(db, limit=limit, offset=offset)


@router.post("/feeds/{feed_id}/approve")
def approve_feed(feed_id: str, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    if sih_threat_intelligence._active_job_id:
        raise HTTPException(status_code=409, detail="Wait for active IOC correlation before changing feed approval.")
    try:
        return SihThreatIntelligence.approve_feed(db, feed_id, user.email)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.patch("/feeds/{feed_id}")
def update_feed(feed_id: str, payload: FeedStatePayload, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if sih_threat_intelligence._active_job_id:
        raise HTTPException(status_code=409, detail="Wait for active IOC correlation before changing feed state.")
    try:
        return SihThreatIntelligence.set_feed_enabled(db, feed_id, payload.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.delete("/feeds/{feed_id}")
def delete_feed(feed_id: str, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        return SihThreatIntelligence.delete_feed(db, feed_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/iocs")
def iocs(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
         ioc_type: str | None = Query(None, pattern="^(IPV4|IPV6|CIDR|DOMAIN|URL|MD5|SHA1|SHA256|JA3|JA3S|JA4)$"),
         search: str | None = Query(None, min_length=1, max_length=255),
         user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return SihThreatIntelligence.list_iocs(db, limit=limit, offset=offset, ioc_type=ioc_type,
                                           query_text=search, include_unapproved=user.role == "admin")


@router.get("/iocs/{ioc_id}")
def ioc_detail(ioc_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    record = db.get(ThreatIntelIoc, ioc_id)
    if record is None:
        raise HTTPException(status_code=404, detail="IOC was not found")
    source_query = db.query(ThreatIntelIocProvenance, ThreatIntelFeed).join(
        ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
    ).filter(ThreatIntelIocProvenance.ioc_id == ioc_id)
    if user.role != "admin":
        source_query = source_query.filter(ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                                           ThreatIntelIocProvenance.validity_status == "VALID")
    sources = source_query.order_by(ThreatIntelIocProvenance.imported_at.desc()).limit(100).all()
    if not sources:
        raise HTTPException(status_code=404, detail="IOC is not available to this user")
    return {"ioc_id": record.ioc_id, "ioc_type": record.ioc_type, "normalized_value": record.normalized_value,
            "source_count": len({feed.feed_id for _, feed in sources}),
            "source_records": [{"provenance_id": row.provenance_id, "feed_id": row.feed_id,
                                "import_id": row.import_id, "record_index": row.record_index,
                                "source_name": feed.source_name, "original_value": row.original_value,
                                "source_reference": row.source_reference,
                                "first_seen": row.first_seen.isoformat() + "Z" if row.first_seen else None,
                                "last_seen": row.last_seen.isoformat() + "Z" if row.last_seen else None,
                                "expires_at": row.expires_at.isoformat() + "Z" if row.expires_at else None,
                                "confidence": row.source_confidence, "severity": row.source_severity,
                                "threat_classification": (row.original_record or {}).get("_sentinelai_provenance", {}).get("threat_classification"),
                                "metadata_sha256": (row.original_record or {}).get("_sentinelai_provenance", {}).get("metadata_sha256"),
                                "metadata_version": (row.original_record or {}).get("_sentinelai_provenance", {}).get("metadata_version"),
                                "original_record": row.original_record, "parsing_status": row.parsing_status,
                                "validity_status": row.validity_status, "parsing_error": row.parsing_error}
                               for row, feed in sources]}


@router.delete("/iocs/{ioc_id}")
def delete_ioc(ioc_id: str, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        return SihThreatIntelligence.delete_ioc(db, ioc_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/correlations")
def correlations(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                 capture_id: str | None = Query(None, min_length=1, max_length=64),
                 match_status: str | None = Query(None, pattern="^(MATCH_CONFIRMED|NO_MATCH|INSUFFICIENT_DATA|INTELLIGENCE_UNAVAILABLE|IOC_EXPIRED|IOC_INVALID|IOC_NOT_VALID_AT_EVENT_TIME)$"),
                 ioc_type: str | None = Query(None, pattern="^(IPV4|IPV6|CIDR|DOMAIN|URL|MD5|SHA1|SHA256|JA3|JA3S|JA4)$"),
                 _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return SihThreatIntelligence.list_correlations(db, limit=limit, offset=offset, capture_id=capture_id,
                                                   status=match_status, ioc_type=ioc_type)


@router.get("/correlations/{correlation_id}/evidence")
def correlation_evidence(correlation_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = SihThreatIntelligence.get_correlation(db, correlation_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Correlation record was not found")
    return SihThreatIntelligence.correlation_public(row)


@router.post("/correlations/run", status_code=202)
async def run_correlations(payload: CorrelationRunRequest, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    capture = db.get(TrafficCapture, payload.capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture was not found")
    if capture.status != "COMPLETED":
        raise HTTPException(status_code=409, detail="IOC correlation requires a COMPLETED capture")
    try:
        return await sih_threat_intelligence.create_correlation_job(
            capture_id=payload.capture_id, requested_by=user.email, source_mode=payload.analysis_mode,
            start_at=payload.start_at, end_at=payload.end_at,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/correlations/jobs")
def correlation_jobs(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                     _: User = Depends(require_admin), db: Session = Depends(get_db)):
    return sih_threat_intelligence.list_jobs(db, limit=limit, offset=offset)


@router.get("/correlations/jobs/{job_id}/events")
def correlation_job_events(job_id: str, limit: int = Query(100, ge=1, le=500),
                           _: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        return {"items": sih_threat_intelligence.list_job_events(db, job_id, limit=limit)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/correlations/jobs/{job_id}/cancel")
async def cancel_correlation(job_id: str, payload: CancelCorrelationRequest, _: User = Depends(require_admin)):
    try:
        return await sih_threat_intelligence.cancel_job(job_id, payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/retention/prune")
def prune_retention(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = sih_threat_intelligence.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Valid Feature 10 configuration is required: " + "; ".join(errors))
    return SihThreatIntelligence.prune_retention(db, configuration)

