"""Authenticated Feature 7 metadata, configuration, intelligence, and history APIs."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration, FingerprintIntelligenceRecord
from app.models.encrypted_traffic import EncryptedTrafficConfig
from app.services.unidirectional import ingestion
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.detector_configuration import (
    configuration_reason,
    configuration_state,
    normalized_detector_status,
    readiness_state,
    saved_configuration_metadata,
    visible_configuration_errors,
)


router = APIRouter()
require_admin = require_role({"admin"})


@router.get("/status")
def encrypted_traffic_status(_: User = Depends(get_current_user)):
    return normalized_detector_status(encrypted_traffic_engine.status())


@router.get("/configuration")
def get_configuration(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    configuration, version, errors = encrypted_traffic_engine.load_configuration()
    detector_status = normalized_detector_status(encrypted_traffic_engine.status())
    config_state = configuration_state(
        configuration,
        version,
        errors,
        enabled=configuration.enabled if configuration else None,
    )
    state = "CONFIGURED" if configuration and configuration.enabled else "DISABLED" if configuration else "UNCONFIGURED" if version is None else "INVALID"
    errors = visible_configuration_errors(errors, config_state)
    return {"state": state, "configuration_state": config_state,
            "readiness_state": readiness_state(detector_status, config_state),
            "configuration_saved": version is not None, "configuration_reason": configuration_reason(config_state),
            "configured": version is not None, "configuration_valid": configuration is not None,
            "configuration_version": version, "configuration": configuration.model_dump(mode="json") if configuration else None,
            "errors": errors, **saved_configuration_metadata(db, EncryptedTrafficConfig, version, user.role == "admin")}


@router.put("/configuration")
def put_configuration(payload: EncryptedTrafficConfiguration, user: User = Depends(require_admin)):
    if encrypted_traffic_engine.status().get("active_sources"):
        raise HTTPException(status_code=409, detail="Stop active encrypted traffic analysis before changing configuration.")
    try:
        version = encrypted_traffic_engine.persist_configuration(payload, updated_by=user.email)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Encrypted traffic configuration could not be saved: {type(exc).__name__}: {exc}") from exc
    return {"configured": True, "configuration_valid": True, "configuration_version": version,
            "configuration": payload.model_dump(mode="json"), "updated_by": user.email}


@router.get("/flows")
def flow_history(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    source_type: str | None = Query(None, pattern="^(LIVE_SENSOR|PCAP_REPLAY|HISTORICAL_CAPTURE)$"),
    capture_id: str | None = Query(None, min_length=1, max_length=64), _: User = Depends(get_current_user),
):
    return encrypted_traffic_engine.observations(limit=limit, offset=offset, source_type=source_type, capture_id=capture_id)


@router.get("/history")
def alert_history(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    source_type: str | None = Query(None, pattern="^(LIVE_SENSOR|PCAP_REPLAY|HISTORICAL_CAPTURE)$"),
    capture_id: str | None = Query(None, min_length=1, max_length=64),
    threat_class: str | None = Query(None, pattern="^(TLS_METADATA_ANOMALY|UNUSUAL_TLS_FINGERPRINT|SUSPICIOUS_ENCRYPTED_FLOW|QUIC_METADATA_ANOMALY|ENCRYPTED_TRAFFIC_BEHAVIOR_ANOMALY)$"),
    _: User = Depends(get_current_user),
):
    return encrypted_traffic_engine.history(limit=limit, offset=offset, source_type=source_type,
                                            capture_id=capture_id, threat_class=threat_class)


@router.get("/alerts/{alert_id}/evidence")
def alert_evidence(alert_id: str, _: User = Depends(get_current_user)):
    alert = encrypted_traffic_engine.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Encrypted traffic alert was not found")
    return {"alert_id": alert_id, "threat_class": alert["threat_class"], "evidence": alert["evidence"], "alert": alert}


@router.get("/intelligence")
def fingerprint_intelligence(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), _: User = Depends(get_current_user),
):
    return encrypted_traffic_engine.list_intelligence(limit=limit, offset=offset)


@router.post("/intelligence")
def add_fingerprint_intelligence(record: FingerprintIntelligenceRecord, user: User = Depends(require_admin)):
    try:
        return encrypted_traffic_engine.upsert_intelligence(record, updated_by=user.email)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Fingerprint intelligence could not be stored: {type(exc).__name__}: {exc}") from exc


@router.post("/captures/{capture_id}/analyze")
async def analyze_completed_capture(capture_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if capture.status != "COMPLETED":
        raise HTTPException(status_code=409, detail=f"Historical analysis requires a COMPLETED capture; current status is {capture.status}.")
    if capture.packet_metadata_count <= 0:
        raise HTTPException(status_code=409, detail="This capture has no retained Feature 1 packet metadata.")
    try:
        return await encrypted_traffic_engine.analyze_historical(
            capture_id, ingestion.iter_packet_metadata(capture_id, capture.packet_metadata_count),
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Retained capture metadata could not be analyzed: {exc}") from exc
