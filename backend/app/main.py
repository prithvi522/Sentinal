import os
from pathlib import Path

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
from app.db.session import Base, engine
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
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import classify_packet_direction, load_database_protected_networks
from app.services.realtime.manager import live_capture
from app.services.unidirectional import ingestion

_live_feature_extractor: StreamingFeatureExtractor | None = None
_live_feature_capture_id: str | None = None


def _submit_live_packet_to_sih(packet: dict) -> bool:
    """Fan observed metadata into active passive detectors without packet transmission."""
    global _live_feature_extractor, _live_feature_capture_id
    packet = dict(packet)
    capture_id = str(packet.get("capture_id") or "")
    if capture_id and capture_id != _live_feature_capture_id:
        _live_feature_capture_id = capture_id
        _live_feature_extractor = StreamingFeatureExtractor(
            capture_id=capture_id, window_seconds=settings.pcap_feature_window_seconds,
            max_flows=settings.pcap_feature_flow_state_limit,
            max_window_packets=settings.pcap_feature_window_packet_limit,
        )
    if _live_feature_extractor is not None and capture_id == _live_feature_capture_id:
        packet.setdefault("direction", classify_packet_direction(packet.get("source_ip"), packet.get("destination_ip")))
        try:
            feature_record = _live_feature_extractor.consume(packet)
            if feature_record is not None:
                hybrid_ai_ml_engine.submit_record_threadsafe(
                    feature_record, source_type="LIVE_SENSOR", source_run_id=capture_id, capture_id=capture_id,
                )
        except (TypeError, ValueError):
            # Feature 9 vectorization must not block or disrupt passive capture.
            pass
    segment = packet.pop("_encrypted_transport_segment", None)
    ddos_accepted = ddos_detection_engine.submit_packet_threadsafe(packet)
    recon_accepted = recon_detection_engine.submit_packet_threadsafe(packet, "LIVE_SENSOR")
    botnet_accepted = botnet_detection_engine.submit_packet_threadsafe(packet, "LIVE_SENSOR")
    dns_accepted = dns_detection_engine.submit_packet_threadsafe(packet, "LIVE_SENSOR")
    encrypted_packet = {**packet, "_encrypted_transport_segment": segment} if segment is not None else packet
    if packet.get("capture_timestamp_available") is False:
        # General live telemetry keeps its display fallback, but SIH rates and
        # alerts must only use a timestamp actually supplied by the capture.
        encrypted_packet["timestamp"] = None
    encrypted_accepted = encrypted_traffic_engine.submit_packet_threadsafe(encrypted_packet, "LIVE_SENSOR")
    exfiltration_accepted = exfiltration_detection_engine.submit_packet_threadsafe(packet, "LIVE_SENSOR")
    return ddos_accepted or recon_accepted or botnet_accepted or dns_accepted or encrypted_accepted or exfiltration_accepted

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
    provider_status = live_capture.interfaces()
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
            "records_received": live_capture.captured,
            "records_validated": live_capture.validated,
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
        "botnet_detection": botnet_status,
        "dns_detection": dns_status,
        "encrypted_traffic_detection": encrypted_traffic_status,
        "data_exfiltration_detection": exfiltration_status,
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
    # The existing passive capture manager forwards only aggregate metadata into
    # the SIH engine. It never gives the engine a transmit/control capability.
    # Worker tasks are acquired only by an authorized explicit capture, replay, or ingest action.
    live_capture.set_flow_sink(traffic_engine.submit)
    live_capture.set_packet_sink(_submit_live_packet_to_sih)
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
