import asyncio
import os
from pathlib import Path
from datetime import datetime, timezone

# Scapy probes its XDG config folder while importing. Keep the default probe
# within the backend workspace instead of failing when the host profile is
# unavailable to a service process; respect an operator-provided XDG path.
if not os.environ.get("XDG_CONFIG_HOME"):
    scapy_config_home = Path(__file__).resolve().parents[1] / ".cache"
    scapy_config_home.mkdir(parents=True, exist_ok=True)
    os.environ["XDG_CONFIG_HOME"] = str(scapy_config_home)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.api.v1.router import api_router
from app.core.config import settings
from app.db.migrations import ensure_capture_directional_statistics_column, ensure_vulnerability_scan_owner_nullable
from app.db.session import Base, SessionLocal, engine
from app.models.traffic_capture import LiveCaptureSession
from app.middleware.security import SecurityMiddleware
from app.services.websocket_manager import ws_manager
from app.services.unidirectional.engine import traffic_engine
from app.services.unidirectional.replay import pcap_replay
from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.recon_detection import recon_detection_engine
from app.services.unidirectional.botnet_detection import botnet_detection_engine
from app.services.unidirectional.dns_detection import dns_detection_engine
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
from app.services.unidirectional.live_detection_dispatch import live_detection_dispatcher
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import (
    classify_packet_direction,
    get_protected_network_configuration,
    load_database_protected_networks,
)
from app.services.realtime.manager import live_capture
from app.services.realtime.interface_approvals import interface_approval_sets
from app.services.performance_evaluation import performance_coordinator
from app.services.unidirectional import ingestion

_live_feature_extractor: StreamingFeatureExtractor | None = None
_live_feature_capture_id: str | None = None


def _submit_live_packet_to_sih(packet: dict) -> bool:
    """Build Feature 2 once and hand its live record to bounded passive detector queues."""
    global _live_feature_extractor, _live_feature_capture_id
    packet = dict(packet)
    capture_id = str(packet.get("capture_id") or "")
    feature_record = None
    if capture_id and capture_id != _live_feature_capture_id:
        _live_feature_capture_id = capture_id
        _live_feature_extractor = StreamingFeatureExtractor(
            capture_id=capture_id, window_seconds=settings.pcap_feature_window_seconds,
            max_flows=settings.pcap_feature_flow_state_limit,
            max_window_packets=settings.pcap_feature_window_packet_limit,
            direction_classification_status=get_protected_network_configuration().status,
        )
    if _live_feature_extractor is not None and capture_id == _live_feature_capture_id:
        packet.setdefault("direction", classify_packet_direction(packet.get("source_ip"), packet.get("destination_ip")))
        try:
            feature_record = _live_feature_extractor.consume(packet)
            if feature_record is not None:
                feature_record["capture_id"] = capture_id
                feature_record["source_type"] = "LIVE_CAPTURE"
                feature_record["source_provenance"] = "LIVE_CAPTURE"
                feature_record["observation_classification"] = "LIVE_CAPTURE"
                live_capture.record_feature_record(feature_record)
                hybrid_ai_ml_engine.submit_record_threadsafe(
                    feature_record, source_type="LIVE_SENSOR", source_run_id=capture_id, capture_id=capture_id,
                )
        except (TypeError, ValueError):
            # Feature 9 vectorization must not block or disrupt passive capture.
            pass
    if feature_record is None:
        return False
    segment = packet.pop("_encrypted_transport_segment", None)
    encrypted_packet = {**packet, "_encrypted_transport_segment": segment} if segment is not None else packet
    if packet.get("capture_timestamp_available") is False:
        # General live telemetry keeps its display fallback, but SIH rates and
        # alerts must only use a timestamp actually supplied by the capture.
        encrypted_packet["timestamp"] = None
    dispatch = live_detection_dispatcher.dispatch(
        packet, feature_record, engine_packets={"feature_7": encrypted_packet},
    )
    return bool(dispatch.get("accepted"))


def _session_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)


def _persist_live_capture_session(snapshot: dict) -> None:
    """Upsert bounded, payload-free session state from the existing capture manager."""
    db = SessionLocal()
    try:
        capture_id = str(snapshot["capture_session_id"])
        row = db.get(LiveCaptureSession, capture_id)
        if row is None:
            row = LiveCaptureSession(
                capture_session_id=capture_id,
                source_provenance="LIVE_CAPTURE",
                interface_id=str(snapshot.get("interface_id") or "")[:512],
                interface_name=str(snapshot.get("interface_name") or "")[:255],
                status=str(snapshot.get("status") or "STARTING"),
                started_at=_session_datetime(snapshot.get("started_at")) or datetime.now(timezone.utc).replace(tzinfo=None),
            )
            db.add(row)
        row.status = str(snapshot.get("status") or row.status)[:32]
        row.stopped_at = _session_datetime(snapshot.get("stopped_at"))
        row.packets_received = max(0, int(snapshot.get("packets_received") or 0))
        row.bytes_received = max(0, int(snapshot.get("bytes_received") or 0))
        row.packets_processed = max(0, int(snapshot.get("packets_processed") or 0))
        row.packets_validated = max(0, int(snapshot.get("packets_validated") or 0))
        row.queue_drops = max(0, int(snapshot.get("queue_drops") or 0))
        row.processing_errors = max(0, int(snapshot.get("processing_errors") or 0))
        row.provider_drops = snapshot.get("provider_drops")
        row.last_packet_timestamp = snapshot.get("last_packet_timestamp")
        row.last_error = str(snapshot.get("last_error"))[:512] if snapshot.get("last_error") else None
        row.feature_records = snapshot.get("feature_records") or []
        row.feature_records_truncated = bool(snapshot.get("feature_records_truncated"))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _refresh_live_interface_approvals() -> dict:
    db = SessionLocal()
    try:
        approvals = interface_approval_sets(db)
    finally:
        db.close()
    live_capture.set_approved_interface_ids(approvals["approved"], approvals["deployment"])
    return approvals


def _recover_interrupted_live_capture_sessions() -> None:
    db = SessionLocal()
    try:
        rows = db.query(LiveCaptureSession).filter(
            LiveCaptureSession.status.in_({"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"})
        ).all()
        stopped_at = datetime.now(timezone.utc).replace(tzinfo=None)
        for row in rows:
            row.status = "FAILED"
            row.stopped_at = stopped_at
            row.last_error = "Backend restarted before this live capture session recorded a clean stop."
        if rows:
            db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

app = FastAPI(title=settings.app_name)

# Allow the frontend during development. Be restrictive in production.
if settings.environment == "development":
    allow_origins = [
        settings.frontend_origin,
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:5174",
        "http://localhost:5174",
        # Added your Network IPs from Vite's server outputs:
        "http://192.168.31.40:5173", 
        "http://192.168.31.40:5174",
    ]
else:
    allow_origins = [settings.frontend_origin]

# CORSMiddleware must be evaluated cleanly by the browser
app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# During development, Vite may pick random localhost ports (5173, 5174, 5175, 5176, etc.).
# Allow any localhost origin on any port using a regex so preflight checks succeed.
if settings.environment == "development":
    # note: allow_origin_regex is evaluated when allow_origins is empty or used alongside it.
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^http://localhost(:[0-9]+)?$|^http://127.0.0.1(:[0-9]+)?$",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

app.add_middleware(SecurityMiddleware)

app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
def health():
    database_status = "connected"
    completed_capture_at = None
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
            try:
                row = connection.exec_driver_sql(
                    "SELECT completed_at FROM traffic_captures "
                    "WHERE status = 'COMPLETED' AND completed_at IS NOT NULL "
                    "ORDER BY completed_at DESC LIMIT 1"
                ).first()
                completed_capture_at = row[0].isoformat() if row and row[0] else None
            except Exception:
                # Older databases may not have the additive capture table yet.
                completed_capture_at = None
    except Exception:
        database_status = "unavailable"

    capture_status = live_capture.status.lower()
    pcap_status = ingestion.check_storage_health()
    websocket_connections = len(ws_manager.active_connections)
    try:
        approvals = _refresh_live_interface_approvals()
    except Exception:
        approvals = {"approved": set(), "deployment": set()}
    provider_status = live_capture.interfaces(approvals["approved"], approvals["deployment"])
    provider_status["permission_status"] = live_capture.permission_status
    provider_status["permission_interface"] = live_capture.permission_interface
    live_sensor_available = bool(
        provider_status.get("available")
        and provider_status.get("allowlist_configured")
        and provider_status.get("approved_interfaces")
    )
    live_sensor_reason = provider_status.get("reason")
    if provider_status.get("available") and not provider_status.get("approved_interfaces") and not live_sensor_reason:
        live_sensor_reason = "No approved passive interface is available."
    replay_available = pcap_status["status"] == "healthy"
    ddos_status = ddos_detection_engine.status()
    recon_status = recon_detection_engine.status()
    botnet_status = botnet_detection_engine.status()
    dns_status = dns_detection_engine.status()
    encrypted_traffic_status = encrypted_traffic_engine.status()
    exfiltration_status = exfiltration_detection_engine.status()
    ai_ml_status = hybrid_ai_ml_engine.status()
    worker_counts = {
        "sih_analysis_tasks": sum(not task.done() for task in traffic_engine.worker_tasks),
        **{f"live_{name}": count for name, count in live_capture.active_worker_counts().items()},
        "feature_1_pcap_ingestion": int(ingestion.processing_active()),
        "pcap_replay_task": int(bool(pcap_replay.task and not pcap_replay.task.done())),
        "sih_ddos_detection": ddos_status["active_worker_count"],
        "sih_recon_detection": recon_status["active_worker_count"],
        "sih_botnet_detection": botnet_status["active_worker_count"],
        "sih_dns_detection": dns_status["active_worker_count"],
        "sih_encrypted_traffic_detection": encrypted_traffic_status["active_worker_count"],
        "sih_data_exfiltration_detection": exfiltration_status["active_worker_count"],
        "sih_ai_ml_inference": ai_ml_status["source_status"]["active_worker_count"],
    }
    successful_ingestions = [
        (traffic_engine.last_successful_ingestion_at, "sih_flow_pipeline"),
        (pcap_replay.last_successful_ingestion_at, "pcap_replay"),
        (completed_capture_at, "completed_pcap_ingestion"),
    ]
    last_successful_ingestion = max(
        (item for item in successful_ingestions if item[0]),
        key=lambda item: item[0],
        default=(None, None),
    )
    ready = database_status == "connected" and pcap_status["status"] == "healthy"
    reasons = [pcap_status.get("reason")]
    if database_status != "connected":
        reasons.append("Database health query failed")
    return {
        "status": "ready" if ready else "degraded",
        "service": settings.app_name,
        "backend": "responding",
        "database": database_status,
        "capture": {
            "status": capture_status,
            "interface": live_capture.interface,
            "interface_name": live_capture.interface_name,
            "capture_session_id": live_capture.capture_session_id,
            "records_received": live_capture.captured,
            "bytes_received": live_capture.bytes_captured,
            "records_processed": live_capture.processed,
            "records_validated": live_capture.validated,
            "queue_drops": live_capture.dropped,
            "provider_drops": live_capture.provider_dropped_packets,
            "processing_errors": live_capture.processing_errors,
            "session_started_at": live_capture.started_at_utc.isoformat() if live_capture.started_at_utc else None,
            "session_stopped_at": live_capture.stopped_at_utc.isoformat() if live_capture.stopped_at_utc else None,
            "error": live_capture.error,
            "last_received_packet_timestamp": live_capture.last_received_packet_timestamp,
            "approved_interfaces": provider_status.get("approved_interfaces", []),
            "provider": provider_status,
            "permission_status": provider_status.get("permission_status", live_capture.permission_status),
        },
        "live_sensor": {
            "available": live_sensor_available,
            "status": "available" if live_sensor_available else "unavailable",
            "reason": live_sensor_reason,
        },
        "pcap_replay": {
            "available": replay_available,
            "reason": None if replay_available else pcap_status.get("reason"),
            "status": pcap_replay.overview(),
        },
        "pcap_parser": pcap_status["parser"],
        "pcap_parser_reason": pcap_status.get("parser_reason"),
        "ddos_detection": ddos_status,
        "recon_detection": recon_status,
        "botnet_detection": botnet_status,
        "dns_detection": dns_status,
        "encrypted_traffic_detection": encrypted_traffic_status,
        "data_exfiltration_detection": exfiltration_status,
        "live_detection_dispatch": live_detection_dispatcher.status(),
        "hybrid_ai_ml_engine": ai_ml_status,
        "metadata_storage": pcap_status["metadata_storage"],
        "metadata_storage_reason": pcap_status.get("metadata_storage_reason"),
        "reason": "; ".join(reason for reason in reasons if reason) or None,
        "websocket": {
            "status": "connected" if websocket_connections else "idle",
            "active_connections": websocket_connections,
        },
        "sih_workers": worker_counts["sih_analysis_tasks"],
        "worker_counts": worker_counts,
        "active_worker_count": sum(worker_counts.values()),
        "last_successful_ingestion_at": last_successful_ingestion[0],
        "last_successful_ingestion_source": last_successful_ingestion[1],
        "physical_one_way_isolation": "not_verified_by_software",
    }


@app.on_event("startup")
async def on_startup():
    Base.metadata.create_all(bind=engine)
    ensure_capture_directional_statistics_column(engine)
    ensure_vulnerability_scan_owner_nullable(engine)
    load_database_protected_networks()
    _refresh_live_interface_approvals()
    _recover_interrupted_live_capture_sessions()
    # The existing passive capture manager forwards only aggregate metadata into
    # the SIH engine. It never gives the engine a transmit/control capability.
    # Worker tasks are acquired only by an authorized explicit capture, replay, or ingest action.
    live_capture.set_flow_sink(traffic_engine.submit)
    live_capture.set_packet_sink(_submit_live_packet_to_sih)
    live_capture.set_session_sink(_persist_live_capture_session)
    def feature9_broadcaster(delegate):
        async def publish(event):
            await delegate(event)
            await hybrid_ai_ml_engine.observe_detector_event(event)
        return publish
    ddos_detection_engine.set_broadcaster(feature9_broadcaster(traffic_engine.ws.broadcast_json))
    recon_detection_engine.set_broadcaster(feature9_broadcaster(ws_manager.broadcast_json))
    botnet_detection_engine.set_broadcaster(feature9_broadcaster(ws_manager.broadcast_json))
    dns_detection_engine.set_broadcaster(feature9_broadcaster(ws_manager.broadcast_json))
    encrypted_traffic_engine.set_broadcaster(feature9_broadcaster(ws_manager.broadcast_json))
    exfiltration_detection_engine.set_broadcaster(feature9_broadcaster(ws_manager.broadcast_json))


@app.on_event("shutdown")
async def on_shutdown():
    await asyncio.to_thread(performance_coordinator.shutdown)
    await hybrid_ai_ml_engine.shutdown()
    await pcap_replay.shutdown()
    await live_capture.stop()
    await ddos_detection_engine.shutdown()
    await recon_detection_engine.shutdown()
    await botnet_detection_engine.shutdown()
    await dns_detection_engine.shutdown()
    await encrypted_traffic_engine.shutdown()
    await exfiltration_detection_engine.shutdown()
    await traffic_engine.shutdown()


# In the hosted single-container build, FastAPI serves the compiled React app.
# API and WebSocket routes are registered above, so this fallback never replaces them.
web_dist_setting = os.environ.get("WEB_DIST_DIR")
web_dist_dir = Path(web_dist_setting) if web_dist_setting else None
if web_dist_dir and web_dist_dir.is_dir():
    @app.get("/{client_path:path}", include_in_schema=False)
    async def frontend_application(client_path: str):
        assert web_dist_dir is not None
        requested_file = web_dist_dir / client_path
        if requested_file.is_file():
            return FileResponse(requested_file)
        else:
            return FileResponse(web_dist_dir / "index.html")
