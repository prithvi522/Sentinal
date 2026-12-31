"""Authenticated APIs for passive data-transfer anomaly analysis."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
from app.models.exfiltration_detection import ExfiltrationDetectionConfig
from app.services.unidirectional import ingestion
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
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
SOURCE_PATTERN = "^(LIVE_SENSOR|PCAP_REPLAY|HISTORICAL_CAPTURE)$"
THREAT_PATTERN = "^(SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR|UNUSUAL_OUTBOUND_BYTE_RATE|ASYMMETRIC_TRAFFIC_INDICATOR|REPEATED_LARGE_TRANSFER|DESTINATION_CONCENTRATION_ANOMALY|BASELINE_TRANSFER_DEVIATION|SUSPICIOUS_TRANSFER_BURST)$"


@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return normalized_detector_status(exfiltration_detection_engine.status())


@router.get("/configuration")
def get_configuration(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    configuration, version, errors = exfiltration_detection_engine.load_configuration()
    detector_status = normalized_detector_status(exfiltration_detection_engine.status())
    config_state = configuration_state(
        configuration,
        version,
        errors,
        enabled=configuration.enabled if configuration else None,
    )
    if configuration is not None:
        state = "CONFIGURED" if configuration.enabled else "DISABLED"
    elif version is not None:
        state = "INVALID"
    elif any("unavailable" in error.lower() for error in errors):
        state = "UNAVAILABLE"
    else:
        state = "UNCONFIGURED"
    errors = visible_configuration_errors(errors, config_state)
    return {"state": state, "configuration_state": config_state,
            "readiness_state": readiness_state(detector_status, config_state),
            "configuration_saved": version is not None, "configuration_reason": configuration_reason(config_state),
            "configured": version is not None, "configuration_valid": configuration is not None,
            "configuration_version": version, "configuration": configuration.model_dump(mode="json") if configuration else None,
            "errors": errors, **saved_configuration_metadata(db, ExfiltrationDetectionConfig, version, user.role == "admin")}


@router.put("/configuration")
def put_configuration(payload: ExfiltrationDetectionConfiguration, user: User = Depends(require_admin)):
    if exfiltration_detection_engine.status().get("active_sources"):
        raise HTTPException(status_code=409, detail="Stop active data exfiltration analysis before changing detector configuration.")
    try:
        version = exfiltration_detection_engine.persist_configuration(payload, updated_by=user.email)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Data exfiltration configuration could not be saved: {type(exc).__name__}: {exc}") from exc
    return {"configured": True, "configuration_valid": True, "configuration_version": version,
            "configuration": payload.model_dump(mode="json"), "updated_by": user.email}


@router.get("/flows")
def flow_history(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    source_type: str | None = Query(None, pattern=SOURCE_PATTERN),
    capture_id: str | None = Query(None, min_length=1, max_length=64),
    _: User = Depends(get_current_user),
):
    return exfiltration_detection_engine.flow_history(limit=limit, offset=offset, source_type=source_type, capture_id=capture_id)


@router.get("/history")
def alert_history(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    source_type: str | None = Query(None, pattern=SOURCE_PATTERN),
    capture_id: str | None = Query(None, min_length=1, max_length=64),
    threat_class: str | None = Query(None, pattern=THREAT_PATTERN),
    _: User = Depends(get_current_user),
):
    return exfiltration_detection_engine.history(limit=limit, offset=offset, source_type=source_type,
                                                 capture_id=capture_id, threat_class=threat_class)


@router.get("/alerts/{alert_id}/evidence")
def alert_evidence(alert_id: str, _: User = Depends(get_current_user)):
    alert = exfiltration_detection_engine.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Data exfiltration indicator was not found")
    return {"alert_id": alert_id, "threat_class": alert["threat_class"], "evidence": alert["evidence"], "alert": alert}


@router.post("/captures/{capture_id}/analyze")
async def analyze_completed_capture(capture_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if capture.status != "COMPLETED":
        raise HTTPException(status_code=409, detail=f"Historical analysis requires a COMPLETED capture; current status is {capture.status}.")
    if capture.packet_metadata_count <= 0:
        raise HTTPException(status_code=409, detail="This capture has no retained Feature 1 packet metadata.")
    feature2 = {
        str(item.get("flow_id")): item.get("feature_record")
        for item in (capture.flow_summaries or [])
        if item.get("flow_id") and isinstance(item.get("feature_record"), dict)
    }
    try:
        return await exfiltration_detection_engine.analyze_historical(
            capture_id, ingestion.iter_packet_metadata(capture_id, capture.packet_metadata_count), feature2_by_flow=feature2,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Retained capture metadata could not be analyzed: {exc}") from exc


@router.post("/sources/{source_type}/stop")
async def stop_source(source_type: str, _: User = Depends(get_current_user)):
    source = source_type.upper()
    if source not in {"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"}:
        raise HTTPException(status_code=422, detail="Unsupported exfiltration analysis source")
    if source not in exfiltration_detection_engine.status().get("active_sources", []):
        return {"stopped": False, "source_type": source, "reason": "Source is not active."}
    await exfiltration_detection_engine.stop_source(source, cancelled=True)
    return {"stopped": True, "source_type": source, "state": "CANCELLED"}
