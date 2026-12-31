"""Authenticated APIs for passive Botnet C2 detection."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.botnet_detection import BotnetDetectionConfiguration
from app.models.botnet_detection import BotnetDetectionConfig
from app.services.unidirectional import ingestion
from app.services.unidirectional.botnet_detection import botnet_detection_engine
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
def botnet_status(user: User = Depends(get_current_user)):
    status = botnet_detection_engine.status()
    if user.role != "admin":
        status.pop("memory_limits", None)
    return normalized_detector_status(status)


@router.get("/configuration")
def get_configuration(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    configuration, version, errors = botnet_detection_engine.load_configuration()
    detector_status = normalized_detector_status(botnet_detection_engine.status())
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
    elif any("storage is unavailable" in error.lower() for error in errors):
        state = "UNAVAILABLE"
    else:
        state = "UNCONFIGURED"
    errors = visible_configuration_errors(errors, config_state)
    return {
        "state": state,
        "configuration_state": config_state,
        "readiness_state": readiness_state(detector_status, config_state),
        "configuration_saved": version is not None,
        "configuration_reason": configuration_reason(config_state),
        "configured": version is not None,
        "configuration_valid": configuration is not None,
        "configuration_version": version,
        "configuration": configuration.model_dump(mode="json") if configuration else None,
        "errors": errors,
        **saved_configuration_metadata(db, BotnetDetectionConfig, version, user.role == "admin"),
    }


@router.put("/configuration")
def update_configuration(payload: BotnetDetectionConfiguration, user: User = Depends(require_admin)):
    if botnet_detection_engine.status().get("active_sources"):
        raise HTTPException(status_code=409, detail="Stop active live or replay Botnet C2 sources before changing detection configuration.")
    try:
        version = botnet_detection_engine.persist_configuration(payload, updated_by=user.email)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Botnet C2 configuration could not be saved: {type(exc).__name__}: {exc}") from exc
    return {
        "configured": True,
        "configuration_valid": True,
        "configuration_version": version,
        "configuration": payload.model_dump(mode="json"),
        "updated_by": user.email,
    }


@router.get("/history")
def botnet_history(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    source_type: str | None = Query(None, pattern="^(LIVE_SENSOR|PCAP_REPLAY|HISTORICAL_CAPTURE)$"),
    capture_id: str | None = Query(None, min_length=1, max_length=64),
    _: User = Depends(get_current_user),
):
    return botnet_detection_engine.history(limit=limit, offset=offset, source_type=source_type, capture_id=capture_id)


@router.post("/captures/{capture_id}/analyze")
async def analyze_historical_capture(
    capture_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if capture.status != "COMPLETED":
        raise HTTPException(status_code=409, detail=f"Historical analysis requires a COMPLETED capture; current status is {capture.status}.")
    if capture.packet_metadata_count <= 0:
        raise HTTPException(status_code=409, detail="This capture has no retained Feature 1 packet metadata for Botnet C2 analysis.")
    try:
        result = await botnet_detection_engine.analyze_historical_packets(
            capture_id,
            ingestion.iter_packet_metadata(capture_id, capture.packet_metadata_count),
            metadata_truncated=capture.packet_metadata_truncated,
            expected_packet_count=capture.packet_count,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Retained capture metadata could not be analyzed: {exc}") from exc
    return result
