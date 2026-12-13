"""Authenticated APIs for passive PCAP/PCAPNG capture ingestion."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.db.session import get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.services.unidirectional import ingestion


router = APIRouter()
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def capture_payload(capture: TrafficCapture) -> dict:
    return {
        "capture_id": capture.capture_id,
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
        "flow_summaries": capture.flow_summaries or [],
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

    ingestion.CAPTURE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    capture_id = str(uuid4())
    upload_path = ingestion.CAPTURE_STORAGE_DIR / f"{capture_id}.upload"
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
