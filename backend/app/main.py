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
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_router
from app.core.config import settings, validate_jwt_secret
from app.db.migrations import (
    mark_persisted_enforcement_operations_unverified,
)
from app.db.deployment_migrations import is_schema_current
from app.db.session import Base, SessionLocal, engine
from app.models.traffic_capture import LiveCaptureSession
from app.middleware.security import (
    SecurityMiddleware,
    parse_trusted_hosts,
    validate_deployment_configuration,
    validate_rate_limit_configuration,
    validate_response_security_configuration,
)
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
from app.services.sih_threat_intelligence import sih_threat_intelligence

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
        # General live telemetry keeps its display fallback, but detection rates and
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
if settings.environment.strip().lower() in {"production", "prod"} and settings.trusted_hosts.strip():
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(parse_trusted_hosts(settings.trusted_hosts)))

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


def _readiness_snapshot() -> tuple[bool, dict[str, str]]:
    database_available = True
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
    except Exception:
        database_available = False
    schema_ready = database_available and is_schema_current(engine)
    try:
        ingestion_status = ingestion.check_storage_health()
        persistent_storage = ingestion_status.get("metadata_storage") == "writable"
        temporary_storage = ingestion_status.get("temporary_upload_storage") == "writable"
        parser_available = ingestion_status.get("parser") == "available"
    except Exception:
        persistent_storage = temporary_storage = parser_available = False
    try:
        validate_jwt_secret(settings.jwt_secret, settings.environment)
        validate_rate_limit_configuration(settings)
        validate_response_security_configuration(settings)
        validate_deployment_configuration(settings)
        configuration_valid = True
    except Exception:
        configuration_valid = False

    checks = {
        "database": "available" if database_available else "unavailable",
        "schema": "current" if schema_ready else "pending",
        "persistent_storage": "writable" if persistent_storage else "unavailable",
        "temporary_upload_storage": "writable" if temporary_storage else "unavailable",
        "configuration": "valid" if configuration_valid else "invalid",
        "pcap_parser": "available" if parser_available else "unavailable",
    }
    ready = database_available and schema_ready and persistent_storage and temporary_storage and configuration_valid
    return ready, checks


@app.get("/livez")
def liveness():
    return {"status": "alive"}


@app.get("/readyz")
def readiness():
    ready, checks = _readiness_snapshot()
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ready" if ready else "degraded",
            "checks": checks,
        },
    )


@app.get("/health")
def health():
    ready, _ = _readiness_snapshot()
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "degraded", "service": settings.app_name,
                 "backend": "responding"},
    )


@app.on_event("startup")
async def on_startup():
    # Validate security before opening the database. Schema changes are applied
    # only by the explicit `python -m app.db.migrate upgrade` operation.
    validate_jwt_secret(settings.jwt_secret, settings.environment)
    validate_rate_limit_configuration(settings)
    validate_response_security_configuration(settings)
    validate_deployment_configuration(settings)
    try:
        ingestion.cleanup_stale_upload_files()
    except OSError:
        # Readiness reports a storage failure; startup must remain available
        # for liveness and diagnostics when optional temp storage is read-only.
        pass
    if is_schema_current(engine):
        mark_persisted_enforcement_operations_unverified(engine, SessionLocal)
        with SessionLocal() as db:
            performance_coordinator.recover_interrupted_runs(db)
            sih_threat_intelligence.reconcile_interrupted_jobs(db)
        load_database_protected_networks()
        _refresh_live_interface_approvals()
        _recover_interrupted_live_capture_sessions()
    else:
        # Stay available for liveness and explicit readiness diagnostics, but
        # do not touch tables or start DB-dependent recovery before migration.
        live_capture.set_approved_interface_ids(set(), set())
    # The existing passive capture manager forwards only aggregate metadata into
    # the detection engine. It never gives the engine a transmit/control capability.
    # Worker tasks are acquired only by an authorized explicit capture, replay, or ingest action.
    live_capture.set_flow_sink(traffic_engine.submit)
    live_capture.set_packet_sink(_submit_live_packet_to_sih)
    live_capture.set_session_sink(_persist_live_capture_session)
    def feature9_broadcaster(delegate):
        async def publish(event):
            await delegate(event)
            await hybrid_ai_ml_engine.observe_detector_event(event)
        return publish
    async def publish_ddos_alert(event):
        # Keep the existing admin traffic stream and notify the shared,
        # role-validated alert stream so the analyst/admin Threat Map can
        # recover the persisted record through its authenticated API.
        await traffic_engine.ws.broadcast_json(event)
        payload = event.get("payload") or event.get("data") or {}
        await ws_manager.broadcast_json({
            "type": "threat_map_refresh",
            "channel": "threat_map_refresh",
            "payload": {
                "source_module": "FEATURE3",
                "event_id": payload.get("alert_id") if isinstance(payload, dict) else None,
            },
        })
    ddos_detection_engine.set_broadcaster(feature9_broadcaster(publish_ddos_alert))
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
