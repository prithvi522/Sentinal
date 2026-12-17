import hashlib
from pathlib import Path
from uuid import uuid4
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.traffic_capture import LiveCaptureInterfaceApproval, LiveCaptureSession
from app.models.user import User
from app.services.unidirectional.engine import SCENARIOS, traffic_engine
from app.schemas.unidirectional import LiveCaptureInterfaceApprovalRequest, NormalizedFlow, ReplayRequest
from app.core.config import settings
from app.services.realtime.manager import live_capture
from app.services.unidirectional import ingestion
from app.services.unidirectional.replay import pcap_replay
from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.recon_detection import recon_detection_engine
from app.services.unidirectional.botnet_detection import botnet_detection_engine
from app.services.unidirectional.dns_detection import dns_detection_engine
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.realtime.interface_approvals import interface_approval_sets
from app.services.websocket_tickets import accept_ticketed_websocket


router = APIRouter()
live_capture.set_packet_sink(ddos_detection_engine.submit_packet_threadsafe)
require_live_capture_admin = require_role({"admin"})
require_simulation_admin = require_role({"admin"})


def _load_live_interface_approvals(db: Session) -> dict:
    approvals = interface_approval_sets(db)
    live_capture.set_approved_interface_ids(approvals["approved"], approvals["deployment"])
    return approvals


def _live_session_payload(session: LiveCaptureSession, include_features: bool = False) -> dict:
    feature_records = session.feature_records or []
    payload = {
        "capture_session_id": session.capture_session_id,
        "source_provenance": session.source_provenance,
        "interface_id": session.interface_id,
        "interface_name": session.interface_name,
        "status": session.status,
        "started_at": session.started_at.isoformat() if session.started_at else None,
        "stopped_at": session.stopped_at.isoformat() if session.stopped_at else None,
        "packets_received": session.packets_received,
        "bytes_received": session.bytes_received,
        "packets_processed": session.packets_processed,
        "packets_validated": session.packets_validated,
        "queue_drops": session.queue_drops,
        "processing_errors": session.processing_errors,
        "provider_drops": session.provider_drops,
        "last_packet_timestamp": session.last_packet_timestamp,
        "last_error": session.last_error,
        "feature_records_count": len(feature_records),
        "feature_records_truncated": session.feature_records_truncated,
    }
    if include_features:
        payload["feature_records"] = feature_records
    return payload


class DemoRequest(BaseModel):
    scenario: str = Field("normal")
    speed: float = Field(1.0, ge=0.5, le=5.0)


@router.get("/overview")
def overview(_: User = Depends(get_current_user)):
    return traffic_engine.overview()

@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return traffic_engine.overview()

@router.get("/metrics")
def metrics(_: User = Depends(get_current_user)):
    return {"traffic": traffic_engine.overview()["traffic"], "pipeline": traffic_engine.overview()["pipeline"]}

@router.get("/flows")
def flows(_: User = Depends(get_current_user)):
    return {"items": traffic_engine.overview()["flows"], "metadata_only": True}

@router.get("/alerts")
def alerts(_: User = Depends(get_current_user)):
    return {"items": traffic_engine.overview()["alerts"]}

@router.get("/alerts/{alert_id}")
def alert(alert_id: str, _: User = Depends(get_current_user)):
    for item in traffic_engine.alerts:
        if item["alert_id"] == alert_id: return item
    raise HTTPException(status_code=404, detail="Alert not found")

@router.get("/threats")
def threats(_: User = Depends(get_current_user)):
    return {"items": traffic_engine.overview()["alerts"]}

@router.get("/timeline")
def timeline(_: User = Depends(get_current_user)):
    return {"items": traffic_engine.overview()["timeline"]}

@router.get("/top-talkers")
def top_talkers(_: User = Depends(get_current_user)):
    flows = traffic_engine.overview()["flows"]
    ranked = sorted(flows, key=lambda item: item["byte_count"], reverse=True)[:10]
    return {"items": [{"source": item["source_ip"], "destination": item["destination_ip"], "bytes": item["byte_count"]} for item in ranked]}

class LiveFeedRequest(BaseModel):
    interface: str

class FlowBatch(BaseModel):
    flows: list[NormalizedFlow] = Field(min_length=1, max_length=1000)

@router.get("/live/status")
def live_status(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    approvals = _load_live_interface_approvals(db)
    return live_capture.overview(approvals["approved"])

@router.get("/live/interfaces")
def live_interfaces(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    approvals = _load_live_interface_approvals(db)
    is_admin = user.role == "admin"
    result = live_capture.interfaces(
        approvals["approved"], approvals["deployment"], include_unapproved=is_admin,
    )
    result["can_manage"] = is_admin
    result["approval_database_available"] = approvals["database_available"]
    result["capture_notice"] = (
        "This normal Wi-Fi adapter is a local development observation point. The application cannot verify receive-only hardware or network-wide visibility."
    )
    return result


@router.put("/live/interfaces/approval")
def set_live_interface_approval(
    payload: LiveCaptureInterfaceApprovalRequest,
    user: User = Depends(require_live_capture_admin),
    db: Session = Depends(get_db),
):
    approvals = _load_live_interface_approvals(db)
    discovered = live_capture.interfaces(
        approvals["approved"], approvals["deployment"], include_unapproved=True,
    )
    selected = next((item for item in discovered["detected_interfaces"] if item["identifier"] == payload.interface_id), None)
    if payload.approved:
        if selected is None:
            raise HTTPException(status_code=404, detail="The requested interface is not currently detected by Scapy/Npcap.")
        if selected["loopback"] or selected["connected"] is not True or not selected["eligible"]:
            raise HTTPException(status_code=409, detail="Only connected, non-loopback interfaces with a verified active provider can be approved.")
        if selected["approval_source"] == "DEPLOYMENT":
            return {"interface_id": payload.interface_id, "approved": True, "approval_source": "DEPLOYMENT"}
        row = db.get(LiveCaptureInterfaceApproval, payload.interface_id)
        if row is None:
            db.add(LiveCaptureInterfaceApproval(interface_id=payload.interface_id, approved_by_user_id=user.id))
        else:
            row.approved_by_user_id = user.id
        db.commit()
    else:
        if selected and selected["approval_source"] == "DEPLOYMENT":
            raise HTTPException(status_code=409, detail="This interface remains approved by deployment configuration; remove it from UNIDIRECTIONAL_ALLOWED_INTERFACES to revoke that approval.")
        row = db.get(LiveCaptureInterfaceApproval, payload.interface_id)
        if row is not None:
            db.delete(row)
            db.commit()

    approvals = _load_live_interface_approvals(db)
    refreshed = live_capture.interfaces(
        approvals["approved"], approvals["deployment"], include_unapproved=True,
    )
    selected = next((item for item in refreshed["detected_interfaces"] if item["identifier"] == payload.interface_id), None)
    return {
        "interface_id": payload.interface_id,
        "approved": bool(selected and selected["approved"]),
        "approval_source": selected.get("approval_source") if selected else None,
        "approved_by_user_id": user.id if payload.approved and selected and selected["approval_source"] == "ADMIN" else None,
    }

@router.post("/live/start")
async def live_start(
    payload: LiveFeedRequest,
    user: User = Depends(require_live_capture_admin),
    db: Session = Depends(get_db),
):
    """Start an explicitly approved passive capture; no capture begins at startup."""
    approvals = _load_live_interface_approvals(db)
    pipeline: dict[str, Any] = {"attempted": False}

    async def prepare_pipeline() -> None:
        pipeline["attempted"] = True
        pipeline["ddos"] = await ddos_detection_engine.start_source("LIVE_SENSOR")
        pipeline["recon"] = await recon_detection_engine.start_source("LIVE_SENSOR")
        pipeline["botnet"] = await botnet_detection_engine.start_source("LIVE_SENSOR")
        pipeline["dns"] = await dns_detection_engine.start_source("LIVE_SENSOR")
        pipeline["encrypted"] = await encrypted_traffic_engine.start_source("LIVE_SENSOR")
        pipeline["exfiltration"] = await exfiltration_detection_engine.start_source("LIVE_SENSOR")
        await traffic_engine.start_workers("live_sensor")
        pipeline["feature9"] = await hybrid_ai_ml_engine.start_source(
            "LIVE_SENSOR", source_run_id=str(live_capture.capture_session_id),
            capture_id=live_capture.capture_session_id,
        )

    result = await live_capture.start(
        payload.interface, approvals["approved"], before_capture_start=prepare_pipeline,
    )
    if result.get("request_status") == "INTERFACE_IN_USE":
        raise HTTPException(status_code=409, detail=result.get("request_error"))
    if result.get("session_started") and not result.get("capture_active") and pipeline["attempted"]:
        run_id = str(live_capture.capture_session_id or "live-sensor")
        await hybrid_ai_ml_engine.stop_source("LIVE_SENSOR", source_run_id=run_id)
        await traffic_engine.stop_workers("live_sensor")
        await ddos_detection_engine.stop_source("LIVE_SENSOR")
        await recon_detection_engine.stop_source("LIVE_SENSOR")
        await botnet_detection_engine.stop_source("LIVE_SENSOR")
        await dns_detection_engine.stop_source("LIVE_SENSOR")
        await encrypted_traffic_engine.stop_source("LIVE_SENSOR")
        await exfiltration_detection_engine.stop_source("LIVE_SENSOR", cancelled=True)
    if pipeline["attempted"] and result.get("capture_active"):
        result["reconnaissance"] = {
            "started": pipeline["recon"].get("started", False),
            "reason": pipeline["recon"].get("reason"),
            "status": recon_detection_engine.status(),
        }
        result["botnet_c2"] = {"started": pipeline["botnet"].get("started", False), "reason": pipeline["botnet"].get("reason"), "status": botnet_detection_engine.status()}
        result["dns_detection"] = {"started": pipeline["dns"].get("started", False), "reason": pipeline["dns"].get("reason"), "status": dns_detection_engine.status()}
        result["encrypted_traffic"] = {"started": pipeline["encrypted"].get("started", False), "reason": pipeline["encrypted"].get("reason")}
        result["data_exfiltration_detection"] = {"started": pipeline["exfiltration"].get("started", False), "reason": pipeline["exfiltration"].get("reason")}
        result["ai_ml_detection"] = pipeline["feature9"]
    return result

@router.post("/live/stop")
async def live_stop(_: User = Depends(require_live_capture_admin)):
    feature9_run_id = str(live_capture.capture_session_id or "live-sensor")
    result = await live_capture.stop()
    await hybrid_ai_ml_engine.stop_source("LIVE_SENSOR", source_run_id=feature9_run_id)
    await traffic_engine.stop_workers("live_sensor")
    await ddos_detection_engine.stop_source("LIVE_SENSOR")
    await recon_detection_engine.stop_source("LIVE_SENSOR")
    await botnet_detection_engine.stop_source("LIVE_SENSOR")
    await dns_detection_engine.stop_source("LIVE_SENSOR")
    await encrypted_traffic_engine.stop_source("LIVE_SENSOR")
    await exfiltration_detection_engine.stop_source("LIVE_SENSOR")
    return result


@router.get("/live/sessions")
def live_capture_sessions(
    limit: int = Query(20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(LiveCaptureSession).order_by(LiveCaptureSession.started_at.desc()).limit(limit).all()
    return {"items": [_live_session_payload(row) for row in rows], "limit": limit}


@router.get("/live/sessions/{capture_session_id}/features")
def live_capture_features(
    capture_session_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session = db.get(LiveCaptureSession, capture_session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Live capture session not found")
    return {
        "capture_session_id": session.capture_session_id,
        "source_provenance": session.source_provenance,
        "feature_schema_version": ingestion.FEATURE_SCHEMA_VERSION,
        "items": session.feature_records or [],
        "total_items": len(session.feature_records or []),
        "truncated": session.feature_records_truncated,
    }

@router.post("/analyze-flow")
async def analyze_flow(payload: NormalizedFlow, _: User = Depends(get_current_user)):
    return await traffic_engine.analyse(payload.model_dump(mode="json"))

@router.post("/ingest/flows")
async def ingest_flow_records(payload: FlowBatch, _: User = Depends(get_current_user)):
    """NetFlow/IPFIX/sFlow adapters can POST their normalized records here; no reverse connection is made."""
    await traffic_engine.start_workers("flow_ingest")
    accepted = sum(await traffic_engine.submit(flow.model_dump(mode="json"), "flow_record") for flow in payload.flows)
    if accepted != len(payload.flows):
        raise HTTPException(status_code=503, detail="Passive analysis queue is full; retry the unaccepted records")
    return {"accepted": accepted, "queue_depth": traffic_engine.queue.qsize(), "read_only": True}

@router.post("/analyze-pcap")
async def analyze_pcap(file: UploadFile = File(...), user: User = Depends(get_current_user)):
    """Analyze uploaded captures through the packet-level replay and Feature 3 pipeline."""
    await pcap_replay_start(file=file, speed=0, _=user)
    replay_task = pcap_replay.task
    if replay_task is not None:
        await replay_task
    result = pcap_replay.overview()
    if result.get("state") != "COMPLETED":
        raise HTTPException(status_code=422, detail=result.get("error") or "PCAP analysis did not complete")
    metrics = result.get("metrics") or {}
    return {
        "source": "OFFLINE_PCAP_REPLAY",
        "label": "OFFLINE PCAP REPLAY — NOT LIVE SENSOR",
        "file_name": result.get("file_name"),
        "capture_id": result.get("replay_id"),
        "packets_processed": metrics.get("packets_processed", 0),
        "flows_analyzed": metrics.get("flow_records_submitted", 0),
        "alerts_generated": metrics.get("alerts_generated", 0),
        "reconnaissance": metrics.get("reconnaissance", {}),
        "capture_timestamp_span_seconds": metrics.get("capture_timestamp_span_seconds"),
        "processing_packets_per_second": metrics.get("packets_per_second"),
        "alert_count_semantics": "Aggregated Feature 3 incident alerts; one alert per destination/category/window/source provenance incident.",
        "metadata_only": True,
        "alerts": ddos_detection_engine.history(limit=100, source_type="PCAP_REPLAY", capture_id=result.get("replay_id")),
    }


@router.get("/replay/pcap/status")
def pcap_replay_status(_: User = Depends(get_current_user)):
    return pcap_replay.overview()


@router.post("/replay/pcap/start", status_code=202)
async def pcap_replay_start(
    file: UploadFile = File(...),
    speed: float = Form(settings.unidirectional_replay_speed, ge=0, le=100),
    _: User = Depends(get_current_user),
):
    if pcap_replay.overview()["running"]:
        raise HTTPException(status_code=409, detail="A PCAP replay is already running")
    if ingestion.PcapReader is None:
        raise HTTPException(status_code=503, detail=ingestion.PARSER_INITIALIZATION_ERROR or "PCAP parser is unavailable")
    filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(filename).suffix.lower()
    if suffix not in {".pcap", ".pcapng", ".cap"}:
        raise HTTPException(status_code=415, detail="Upload a .pcap, .pcapng, or .cap file")
    signature = await file.read(4)
    await file.seek(0)
    if not ingestion.is_supported_pcap_signature(signature):
        raise HTTPException(status_code=415, detail="File signature is not PCAP or PCAPNG")

    ingestion.CAPTURE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    replay_path = ingestion.CAPTURE_STORAGE_DIR / f"replay-{uuid4().hex}{suffix}"
    digest = hashlib.sha256()
    file_size = 0
    try:
        with replay_path.open("xb") as output:
            while chunk := await file.read(ingestion.UPLOAD_CHUNK_BYTES):
                file_size += len(chunk)
                if file_size > settings.max_pcap_size_bytes:
                    raise HTTPException(status_code=413, detail="Capture exceeds the configured upload size limit")
                digest.update(chunk)
                output.write(chunk)
        if file_size < 4:
            raise HTTPException(status_code=415, detail="Capture file is empty or incomplete")
    except Exception:
        replay_path.unlink(missing_ok=True)
        raise
    try:
        await traffic_engine.start_workers("pcap_replay")
        return await pcap_replay.start(
            replay_path,
            file_name=filename,
            file_sha256=digest.hexdigest(),
            speed=speed,
            owns_file=True,
        )
    except ValueError as exc:
        replay_path.unlink(missing_ok=True)
        await traffic_engine.stop_workers("pcap_replay")
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        replay_path.unlink(missing_ok=True)
        await traffic_engine.stop_workers("pcap_replay")
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/replay/pcap/pause")
async def pcap_replay_pause(_: User = Depends(get_current_user)):
    return await pcap_replay.pause()


@router.post("/replay/pcap/resume")
async def pcap_replay_resume(_: User = Depends(get_current_user)):
    return await pcap_replay.resume()


@router.post("/replay/pcap/cancel")
async def pcap_replay_cancel(_: User = Depends(get_current_user)):
    return await pcap_replay.cancel()

@router.post("/replay/start")
async def replay_start(payload: ReplayRequest, _: User = Depends(get_current_user)):
    try: return await traffic_engine.start_replay(payload.scenarios, payload.speed)
    except ValueError as exc: raise HTTPException(status_code=409, detail=str(exc)) from exc

@router.post("/replay/stop")
async def replay_stop(_: User = Depends(get_current_user)):
    return await traffic_engine.stop()

@router.post("/dataset/generate")
def dataset_generate(_: User = Depends(get_current_user)):
    return {"flows": [traffic_engine.synthetic_flow(name) for name in SCENARIOS], "label": "synthetic-demo", "warning": "Synthetic traffic is for functional demonstrations only; it is not a trained-model accuracy dataset."}

@router.post("/benchmark")
async def benchmark(flows: int = 100, _: User = Depends(require_simulation_admin)):
    if not 1 <= flows <= 1000: raise HTTPException(status_code=422, detail="flows must be between 1 and 1000")
    return await traffic_engine.benchmark(flows)

@router.get("/benchmark")
def benchmark_results(_: User = Depends(get_current_user)):
    return {"items": list(traffic_engine.benchmarks), "demo_items": list(traffic_engine.demo_benchmarks)}


@router.get("/scenarios")
def scenarios(_: User = Depends(get_current_user)):
    return {"scenarios": SCENARIOS, "speeds": [0.5, 1, 2, 5]}


@router.post("/demo/start")
async def start_demo(payload: DemoRequest, _: User = Depends(require_simulation_admin)):
    try:
        return await traffic_engine.start(payload.scenario, payload.speed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/demo/pause")
async def pause_demo(_: User = Depends(require_simulation_admin)):
    return await traffic_engine.pause()


@router.post("/demo/stop")
async def stop_demo(_: User = Depends(require_simulation_admin)):
    return await traffic_engine.stop()


@router.post("/demo/reset")
def reset_demo(_: User = Depends(require_simulation_admin)):
    return traffic_engine.reset()


@router.websocket("/ws")
async def traffic_socket(websocket: WebSocket):
    user_id = await accept_ticketed_websocket(websocket, {"admin"})
    if user_id is None:
        return
    await traffic_engine.ws.connect(websocket, user_id=user_id)
    try:
        await websocket.send_json({"channel": "unidirectional_update", "payload": traffic_engine.overview()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        traffic_engine.ws.disconnect(websocket)
