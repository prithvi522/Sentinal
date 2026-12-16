import hashlib
from pathlib import Path
from uuid import uuid4
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from app.api.deps import get_current_user
from app.models.user import User
from app.services.unidirectional.engine import SCENARIOS, traffic_engine
from app.schemas.unidirectional import NormalizedFlow, ReplayRequest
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


router = APIRouter()
live_capture.set_packet_sink(ddos_detection_engine.submit_packet_threadsafe)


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
def live_status(_: User = Depends(get_current_user)):
    return live_capture.overview()

@router.get("/live/interfaces")
def live_interfaces(_: User = Depends(get_current_user)):
    return live_capture.interfaces()

@router.post("/live/start")
async def live_start(payload: LiveFeedRequest, _: User = Depends(get_current_user)):
    """Start observation on a local TAP/data-diode ingest NIC only."""
    interface_status = live_capture.interfaces()
    if not interface_status.get("available") or payload.interface not in interface_status.get("approved_interfaces", []):
        return await live_capture.start(payload.interface)
    ddos_start = await ddos_detection_engine.start_source("LIVE_SENSOR")
    recon_start = await recon_detection_engine.start_source("LIVE_SENSOR")
    botnet_start = await botnet_detection_engine.start_source("LIVE_SENSOR")
    dns_start = await dns_detection_engine.start_source("LIVE_SENSOR")
    encrypted_start = await encrypted_traffic_engine.start_source("LIVE_SENSOR")
    exfiltration_start = await exfiltration_detection_engine.start_source("LIVE_SENSOR")
    await traffic_engine.start_workers("live_sensor")
    result = await live_capture.start(payload.interface)
    feature9_start = await hybrid_ai_ml_engine.start_source(
        "LIVE_SENSOR", source_run_id=str(live_capture.capture_session_id or "live-sensor"),
        capture_id=live_capture.capture_session_id,
    )
    if result.get("status") not in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE"}:
        if feature9_start.get("started"):
            await hybrid_ai_ml_engine.stop_source("LIVE_SENSOR", source_run_id=feature9_start["source_run_id"])
        await traffic_engine.stop_workers("live_sensor")
        if ddos_start.get("started"):
            await ddos_detection_engine.stop_source("LIVE_SENSOR")
        if recon_start.get("started"):
            await recon_detection_engine.stop_source("LIVE_SENSOR")
        if botnet_start.get("started"):
            await botnet_detection_engine.stop_source("LIVE_SENSOR")
        if dns_start.get("started"):
            await dns_detection_engine.stop_source("LIVE_SENSOR")
        if encrypted_start.get("started"):
            await encrypted_traffic_engine.stop_source("LIVE_SENSOR")
        if exfiltration_start.get("started"):
            await exfiltration_detection_engine.stop_source("LIVE_SENSOR", cancelled=True)
    result["reconnaissance"] = {
        "started": recon_start.get("started", False),
        "reason": recon_start.get("reason"),
        "status": recon_detection_engine.status(),
    }
    result["botnet_c2"] = {
        "started": botnet_start.get("started", False),
        "reason": botnet_start.get("reason"),
        "status": botnet_detection_engine.status(),
    }
    result["dns_detection"] = {
        "started": dns_start.get("started", False),
        "reason": dns_start.get("reason"),
        "status": dns_detection_engine.status(),
    }
    result["encrypted_traffic"] = {"started": encrypted_start.get("started", False), "reason": encrypted_start.get("reason")}
    result["data_exfiltration_detection"] = {
        "started": exfiltration_start.get("started", False), "reason": exfiltration_start.get("reason"),
    }
    result["ai_ml_detection"] = feature9_start
    return result

@router.post("/live/stop")
async def live_stop(_: User = Depends(get_current_user)):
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
async def benchmark(flows: int = 100, _: User = Depends(get_current_user)):
    if not 1 <= flows <= 1000: raise HTTPException(status_code=422, detail="flows must be between 1 and 1000")
    return await traffic_engine.benchmark(flows)

@router.get("/benchmark")
def benchmark_results(_: User = Depends(get_current_user)):
    return {"items": list(traffic_engine.benchmarks), "demo_items": list(traffic_engine.demo_benchmarks)}


@router.get("/scenarios")
def scenarios(_: User = Depends(get_current_user)):
    return {"scenarios": SCENARIOS, "speeds": [0.5, 1, 2, 5]}


@router.post("/demo/start")
async def start_demo(payload: DemoRequest, _: User = Depends(get_current_user)):
    try:
        return await traffic_engine.start(payload.scenario, payload.speed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/demo/pause")
async def pause_demo(_: User = Depends(get_current_user)):
    return await traffic_engine.pause()


@router.post("/demo/stop")
async def stop_demo(_: User = Depends(get_current_user)):
    return await traffic_engine.stop()


@router.post("/demo/reset")
def reset_demo(_: User = Depends(get_current_user)):
    return traffic_engine.reset()


@router.websocket("/ws")
async def traffic_socket(websocket: WebSocket):
    await traffic_engine.ws.connect(websocket)
    try:
        await websocket.send_json({"channel": "unidirectional_update", "payload": traffic_engine.overview()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        traffic_engine.ws.disconnect(websocket)
