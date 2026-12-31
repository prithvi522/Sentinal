"""Authenticated APIs for passive PCAP/PCAPNG capture ingestion."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.core.config import settings
from app.db.session import get_db
from app.models.traffic_capture import TrafficCapture
from app.models.protected_network import ProtectedNetworkSetting
from app.models.user import User
from app.schemas.protected_network import ProtectedNetworkConfigurationUpdate
from app.services.unidirectional import ingestion
from app.services.unidirectional.features import normalize_feature_record_availability
from app.services.unidirectional.protected_networks import (
    get_protected_network_configuration,
    set_database_protected_networks,
)


router = APIRouter()
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
require_protected_network_admin = require_role({"admin"})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def capture_payload(capture: TrafficCapture) -> dict:
    return {
        "capture_id": capture.capture_id,
        "source_type": "OFFLINE_REPLAY",
        "source_provenance": "OFFLINE_REPLAY",
        "observation_classification": "HISTORICAL",
        "source_origin_status": "NOT_RECORDED",
        "file_name": capture.file_name,
        "status": capture.status,
        "file_size_bytes": capture.file_size_bytes,
        "processed_bytes": capture.processed_bytes,
        "progress_percent": capture.progress_percent,
        "packet_count": capture.packet_count,
        "byte_count": capture.byte_count,
        "protocol_distribution": capture.protocol_distribution or {},
        "unique_source_count": capture.unique_source_count,
        "unique_destination_count": capture.unique_destination_count,
        "flow_count": capture.flow_count,
        "directional_statistics": capture.directional_statistics,
        "flow_summaries": [
            {key: value for key, value in item.items() if key != "feature_record"}
            for item in (capture.flow_summaries or [])
        ],
        "packet_metadata_count": capture.packet_metadata_count,
        "packet_metadata_truncated": capture.packet_metadata_truncated,
        "error_count": capture.error_count,
        "errors": capture.errors or [],
        "metadata_only": capture.metadata_only,
        "created_at": _iso(capture.created_at),
        "started_at": _iso(capture.started_at),
        "completed_at": _iso(capture.completed_at),
    }


def _recover_stale_processing(capture: TrafficCapture, db: Session) -> None:
    if capture.status in {"QUEUED", "PROCESSING"} and not ingestion.is_processing(capture.capture_id):
        capture.status = "FAILED"
        capture.progress_percent = 100
        capture.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        capture.error_count += 1
        capture.errors = [*(capture.errors or []), "Processing worker stopped before this capture completed."][:20]
        db.commit()


def _prune_history(db: Session) -> None:
    retention = max(1, settings.pcap_capture_retention_count)
    captures = db.query(TrafficCapture).order_by(TrafficCapture.created_at.desc()).all()
    keep_count = max(0, retention - 1)
    keep_ids = {item.capture_id for item in captures[:keep_count]}
    for capture in captures[keep_count:]:
        if capture.status == "PROCESSING" or ingestion.is_processing(capture.capture_id):
            continue
        if capture.capture_id not in keep_ids:
            ingestion.cleanup_capture_files(capture.capture_id)
            db.delete(capture)
    db.commit()


@router.get("/captures/health")
def ingestion_health(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    health = ingestion.check_storage_health()
    try:
        db.execute(text("SELECT 1"))
        health["database"] = "healthy"
    except Exception as exc:
        db.rollback()
        health["database"] = "unavailable"
        health["database_reason"] = f"{type(exc).__name__}: {exc}"[:300]
        health["status"] = "unavailable"
        health["reason"] = "; ".join(filter(None, (health.get("reason"), health["database_reason"])))
    return health


@router.get("/configuration")
def protected_network_configuration(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return configuration values only to administrators and readiness to readers."""
    configuration = get_protected_network_configuration()
    payload = configuration.public_payload()
    setting = db.get(ProtectedNetworkSetting, 1)
    if user.role != "admin":
        payload.pop("configured_cidrs", None)
        if configuration.errors:
            safe_error = "One or more protected-network entries are invalid; administrator review is required."
            payload["configuration_errors"] = [safe_error]
            payload["errors"] = [safe_error]
    payload["configuration_saved"] = setting is not None
    payload["configuration_updated_at"] = (
        setting.updated_at.isoformat() if setting is not None and setting.updated_at else None
    )
    if user.role == "admin":
        payload["configuration_updated_by"] = setting.updated_by if setting is not None else None
    return payload


@router.put("/configuration")
def update_protected_network_configuration(
    payload: ProtectedNetworkConfigurationUpdate,
    user: User = Depends(require_protected_network_admin),
    db: Session = Depends(get_db),
):
    """Validate and persist protected networks without changing environment settings."""
    from app.services.realtime.manager import live_capture
    from app.services.unidirectional.ddos_detection import ddos_detection_engine
    from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
    from app.services.unidirectional.replay import pcap_replay

    if ddos_detection_engine.status().get("active_sources"):
        raise HTTPException(status_code=409, detail="Stop active DDoS capture or replay sources before changing protected networks.")
    if exfiltration_detection_engine.status().get("active_sources"):
        raise HTTPException(status_code=409, detail="Stop active data exfiltration analysis before changing protected networks.")
    if ingestion.processing_active():
        raise HTTPException(status_code=409, detail="Wait for the active Feature 1 capture to finish before changing protected networks.")
    if str(live_capture.status).upper() in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}:
        raise HTTPException(status_code=409, detail="Stop the live sensor before changing protected networks.")
    if pcap_replay.task and not pcap_replay.task.done():
        raise HTTPException(status_code=409, detail="Stop PCAP replay before changing protected networks.")

    try:
        setting = db.get(ProtectedNetworkSetting, 1)
        if setting is None:
            setting = ProtectedNetworkSetting(id=1, cidrs=payload.cidrs, updated_by=user.email)
            db.add(setting)
        else:
            setting.cidrs = payload.cidrs
            setting.updated_by = user.email
        db.commit()
        db.refresh(setting)
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail=f"Protected network configuration could not be saved: {type(exc).__name__}",
        ) from exc

    set_database_protected_networks(setting.cidrs)
    return get_protected_network_configuration().public_payload()


@router.post("/captures", status_code=202)
async def create_capture(
    file: UploadFile = File(...),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if ingestion.PcapReader is None:
        raise HTTPException(status_code=503, detail=ingestion.PARSER_INITIALIZATION_ERROR or "PCAP parser is unavailable")
    if ingestion.processing_active():
        raise HTTPException(status_code=409, detail="Another capture is currently processing")
    file_name = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if not file_name or Path(file_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=415, detail="Upload a .pcap or .pcapng capture file")

    signature = await file.read(4)
    await file.seek(0)
    if not ingestion.is_supported_pcap_signature(signature):
        raise HTTPException(status_code=415, detail="File signature is not PCAP or PCAPNG")

    upload_directory = ingestion.upload_storage_dir()
    capture_id = str(uuid4())
    upload_path = upload_directory / f"{capture_id}.upload"
    file_size = 0
    try:
        with upload_path.open("xb") as output:
            while chunk := await file.read(ingestion.UPLOAD_CHUNK_BYTES):
                file_size += len(chunk)
                if file_size > settings.max_pcap_size_bytes:
                    raise HTTPException(status_code=413, detail="Capture exceeds the configured upload size limit")
                output.write(chunk)
        if file_size < 4:
            raise HTTPException(status_code=415, detail="Capture file is empty or incomplete")
    except Exception:
        upload_path.unlink(missing_ok=True)
        raise

    try:
        _prune_history(db)
        capture = TrafficCapture(
            capture_id=capture_id,
            file_name=file_name[:255],
            status="QUEUED",
            file_size_bytes=file_size,
        )
        db.add(capture)
        db.commit()
        db.refresh(capture)
        try:
            started = ingestion.start_processing(capture_id, upload_path)
        except RuntimeError as exc:
            db.delete(capture)
            db.commit()
            upload_path.unlink(missing_ok=True)
            raise HTTPException(status_code=503, detail="Capture processing worker is unavailable") from exc
        if not started:
            db.delete(capture)
            db.commit()
            upload_path.unlink(missing_ok=True)
            raise HTTPException(status_code=409, detail="Another capture started processing; retry after it completes")
        return capture_payload(capture)
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        upload_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Unable to create capture history record")


@router.get("/captures")
def capture_history(
    limit: int = Query(20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items = db.query(TrafficCapture).order_by(TrafficCapture.created_at.desc()).limit(limit).all()
    for capture in items:
        _recover_stale_processing(capture, db)
    return {"items": [capture_payload(item) for item in items]}


@router.get("/captures/{capture_id}")
def get_capture(
    capture_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    _recover_stale_processing(capture, db)
    return capture_payload(capture)


@router.get("/captures/{capture_id}/packets")
def capture_packets(
    capture_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    _recover_stale_processing(capture, db)
    total = capture.packet_metadata_count
    offset = (page - 1) * page_size
    items = ingestion.read_packet_page(capture_id, offset, page_size)
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total_items": total,
        "total_pages": (total + page_size - 1) // page_size,
        "truncated": capture.packet_metadata_truncated,
    }


@router.get("/captures/{capture_id}/features")
def capture_features(
    capture_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    _recover_stale_processing(capture, db)
    if capture.status not in {"QUEUED", "PROCESSING", "COMPLETED"}:
        raise HTTPException(
            status_code=409,
            detail=f"Feature records are unavailable for capture status {capture.status}.",
        )
    summaries = capture.flow_summaries or []
    records = [item["feature_record"] for item in summaries if item.get("feature_record")]
    directional_statistics = capture.directional_statistics
    if capture.status == "COMPLETED" and not records and directional_statistics is None and capture.packet_metadata_count > 0:
        try:
            rebuilt_summaries, rebuilt_statistics, processed_packets = ingestion.extract_retained_feature_snapshot(
                capture_id, capture.packet_metadata_count,
            )
        except (OSError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=f"Retained packet metadata could not be extracted: {exc}") from exc
        if processed_packets:
            rebuilt_statistics["metadata_complete"] = (
                processed_packets == capture.packet_count
                and not capture.packet_metadata_truncated
            )
            rebuilt_statistics["retained_packet_metadata_count"] = capture.packet_metadata_count
            rebuilt_statistics["capture_packet_count"] = capture.packet_count
            capture.flow_summaries = rebuilt_summaries
            capture.directional_statistics = rebuilt_statistics
            db.commit()
            summaries = rebuilt_summaries
            records = [item["feature_record"] for item in summaries if item.get("feature_record")]
            directional_statistics = rebuilt_statistics
    offset = (page - 1) * page_size
    feature_source = directional_statistics.get("source") if directional_statistics else None
    capture_statistics = {
        "packet_count": capture.packet_count,
        "byte_count": capture.byte_count,
        "average_packet_size_bytes": (
            round(capture.byte_count / capture.packet_count, 6) if capture.packet_count else None
        ),
        "flow_count": capture.flow_count,
        "protocol_distribution": capture.protocol_distribution or {},
        "packet_metadata_count": capture.packet_metadata_count,
        "packet_metadata_truncated": capture.packet_metadata_truncated,
    }
    feature_unavailable_reason = None
    if not records:
        if capture.packet_metadata_count == 0:
            feature_unavailable_reason = "No retained packet metadata is available for Feature 2 extraction."
        elif capture.flow_count == 0:
            feature_unavailable_reason = "Retained packets contain no flows with both source and destination IP addresses."
        else:
            feature_unavailable_reason = "No retained Feature 2 flow records could be built from the available packet metadata."
    return {
        "capture_id": capture_id,
        "source_type": "OFFLINE_REPLAY",
        "source_provenance": "OFFLINE_REPLAY",
        "observation_classification": "HISTORICAL",
        "source_origin_status": "NOT_RECORDED",
        "capture_status": capture.status,
        "feature_schema_version": ingestion.FEATURE_SCHEMA_VERSION,
        "time_metric_semantics": "Flow rates use packet capture timestamps and the observed timestamp span; replay processing throughput is reported separately. Missing timestamps remain unavailable.",
        "window_seconds": settings.pcap_feature_window_seconds,
        "window_packet_limit": settings.pcap_feature_window_packet_limit,
        "publish_interval_packets": settings.pcap_feature_publish_interval_packets,
        "feature_state_limit": settings.pcap_feature_flow_state_limit,
        "record_limit": settings.pcap_feature_record_limit,
        "total_flow_count": capture.flow_count,
        "capture_statistics": capture_statistics,
        "directional_statistics": directional_statistics,
        "feature_source": feature_source,
        "feature_packets_processed": directional_statistics.get("packets_processed", 0) if directional_statistics else 0,
        "feature_data_complete": directional_statistics.get("metadata_complete", False) if directional_statistics else False,
        "feature_unavailable_reason": feature_unavailable_reason,
        "retained_feature_count": len(records),
        "feature_records_available": bool(records),
        "records_truncated": bool(records) and capture.flow_count > len(records),
        "items": [
            {
                **normalize_feature_record_availability(record),
                "source_type": "OFFLINE_REPLAY",
                "source_provenance": "OFFLINE_REPLAY",
                "observation_classification": "HISTORICAL",
                "source_origin_status": "NOT_RECORDED",
                "source_capture": capture_id,
            }
            for record in records[offset:offset + page_size]
        ],
        "page": page,
        "page_size": page_size,
        "total_items": len(records),
        "total_pages": (len(records) + page_size - 1) // page_size,
        "updated_at": _iso(capture.completed_at) if capture.completed_at else _iso(capture.started_at),
    }


@router.post("/captures/{capture_id}/cancel")
def cancel_capture(
    capture_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if not ingestion.cancel_processing(capture_id):
        raise HTTPException(status_code=409, detail="Capture is no longer processing")
    return {"capture_id": capture_id, "status": "CANCELLATION_REQUESTED"}
