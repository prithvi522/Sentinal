import asyncio
import hashlib
import shutil
from pathlib import Path
from uuid import uuid4
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.botnet_detection import BotnetDetectionConfig
from app.models.ddos_detection import DdosDetectionConfig
from app.models.dns_detection import DnsDetectionConfig
from app.models.encrypted_traffic import EncryptedTrafficConfig
from app.models.exfiltration_detection import ExfiltrationDetectionConfig
from app.models.incident_management import IncidentCorrelationRun, ManagedIncident
from app.models.one_way_safety import SafetyVerificationRun
from app.models.performance_evaluation import PerformanceBenchmarkConfiguration, PerformanceBenchmarkRun
from app.models.recon_detection import ReconDetectionConfig
from app.models.traffic_capture import LiveCaptureInterfaceApproval, LiveCaptureSession, TrafficCapture
from app.models.user import User
from app.services.unidirectional.engine import SCENARIOS, traffic_engine
from app.schemas.unidirectional import LiveCaptureInterfaceApprovalRequest, NormalizedFlow, ReplayRequest
from app.core.config import settings
from app.services.realtime.manager import live_capture
from app.services.unidirectional import ingestion
from app.services.unidirectional.features import normalize_feature_record_availability
from app.services.unidirectional.replay import pcap_replay
from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.recon_detection import recon_detection_engine
from app.services.unidirectional.botnet_detection import botnet_detection_engine
from app.services.unidirectional.dns_detection import dns_detection_engine
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
from app.services.unidirectional.live_detection_dispatch import live_detection_dispatcher
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.realtime.interface_approvals import interface_approval_sets
from app.services.websocket_tickets import accept_ticketed_websocket
from app.services.incident_management import IncidentService
from app.services.sih_threat_intelligence import sih_threat_intelligence


router = APIRouter()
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


def _detection_configuration_metadata(db: Session, model) -> dict:
    """Read persisted version and UTC update time without initializing configuration."""
    try:
        row = db.get(model, 1)
    except Exception:
        db.rollback()
        return {"configuration_version": None, "configuration_updated_at": None}
    if row is None:
        return {"configuration_version": None, "configuration_updated_at": None}
    updated_at = row.updated_at
    if updated_at is None:
        updated_at_iso = None
    elif updated_at.tzinfo is None:
        updated_at_iso = updated_at.isoformat() + "Z"
    else:
        updated_at_iso = updated_at.isoformat()
    return {"configuration_version": row.version, "configuration_updated_at": updated_at_iso}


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


def _live_module_state(status: dict, *, active_source: bool, observed_count: int | None) -> str:
    """Map existing service facts into the shared live-operations state vocabulary."""
    declared_readiness = str(status.get("readiness") or "").upper()
    if declared_readiness == "MODEL_NOT_READY":
        return declared_readiness
    config_state = str(status.get("configuration_state") or "").upper()
    if config_state in {"UNCONFIGURED", "INVALID", "UNAVAILABLE"}:
        return config_state
    if status.get("configuration_valid") is False and config_state:
        return config_state
    if active_source:
        return "ACTIVE" if observed_count and observed_count > 0 else "WAITING_FOR_TRAFFIC"
    raw = str(status.get("readiness") or status.get("state") or status.get("status") or status.get("health") or "UNAVAILABLE").upper()
    if raw in {"OBSERVING", "RUNNING", "CAPTURING"}:
        return "ACTIVE"
    if raw in {"READY", "AVAILABLE", "CONFIGURED"}:
        return "READY"
    if raw in {"WAITING_FOR_TRAFFIC", "WAITING_FOR_DNS_TRAFFIC"}:
        return "WAITING_FOR_TRAFFIC"
    if raw in {"STOPPED", "DISABLED"}:
        return "STOPPED"
    if raw in {"DEGRADED", "FAILED", "UNAVAILABLE", "MODEL_NOT_READY", "NO_INTELLIGENCE_IMPORTED"}:
        return raw
    return "UNAVAILABLE"


def _live_source_details(status: dict) -> tuple[bool, int | None, int | None]:
    """Return live-source activity and only counters actually provided by an engine."""
    active_sources = status.get("active_sources") or []
    if not active_sources and isinstance(status.get("source_status"), dict):
        active_sources = status["source_status"].get("active_sources") or []
    active_names = {
        item.get("source_type") if isinstance(item, dict) else item
        for item in active_sources
    }
    active = bool({"LIVE_SENSOR", "LIVE_CAPTURE"}.intersection(active_names))
    source = status.get("sources", {}).get("LIVE_SENSOR") if isinstance(status.get("sources"), dict) else None
    source = source if isinstance(source, dict) else {}
    source_metrics = status.get("source_metrics", {}).get("LIVE_SENSOR") if isinstance(status.get("source_metrics"), dict) else None
    metrics = source.get("metrics") if isinstance(source.get("metrics"), dict) else source_metrics if isinstance(source_metrics, dict) else source
    observed = next((metrics.get(key) for key in (
        "packets_processed", "observations_processed", "records_processed", "flows_processed",
    ) if isinstance(metrics.get(key), int)), None)
    workers = status.get("active_worker_count")
    if workers is None and isinstance(status.get("source_status"), dict):
        workers = status["source_status"].get("active_worker_count")
    return active, observed, workers if isinstance(workers, int) else None


def _live_detector_component(
    key: str, name: str, status: dict, capture_id: str | None, *, capture_active: bool = False,
    capture_prerequisites: dict | None = None,
) -> dict:
    """Expose saved configuration readiness and matching LIVE_SENSOR work only."""
    config_state = str(
        status.get("configuration_state") or status.get("state")
        or status.get("health") or status.get("status") or "UNAVAILABLE"
    ).upper()
    configuration_valid = status.get("configuration_valid") is True
    configuration_saved = bool(
        status.get("configured") is True
        or status.get("configuration_version") is not None
        or configuration_valid
    )
    if key == "feature_3":
        enabled = bool(status.get("enabled_detectors"))
        if configuration_valid:
            config_state = "CONFIGURED" if enabled else "DISABLED"
    elif key == "feature_4":
        # The strict Feature 4 schema requires at least one enabled rule.
        enabled = configuration_valid
    else:
        enabled = status.get("configuration_enabled")
        if not isinstance(enabled, bool):
            enabled = config_state in {"CONFIGURED", "READY", "AVAILABLE"}
    if configuration_valid and config_state in {"READY", "AVAILABLE", "WAITING_FOR_TRAFFIC", "RUNNING", "OBSERVING"}:
        config_state = "CONFIGURED" if enabled else "DISABLED"

    sources = status.get("sources") if isinstance(status.get("sources"), dict) else {}
    source = sources.get("LIVE_SENSOR") if isinstance(sources.get("LIVE_SENSOR"), dict) else {}
    if key == "feature_3":
        source = status.get("source_metrics", {}).get("LIVE_SENSOR", {})
        source_capture_id = status.get("source_capture_ids", {}).get("LIVE_SENSOR")
    else:
        source_capture_id = source.get("capture_id")
    metrics = source.get("metrics") if isinstance(source.get("metrics"), dict) else source

    def actual_counter(*names):
        return next((metrics[item] for item in names if isinstance(metrics.get(item), int)), None)

    received = actual_counter("packets_received", "records_received", "observations_received")
    processed = actual_counter("packets_processed", "records_processed", "observations_processed")
    errors = actual_counter("processing_errors")
    drops = actual_counter("queue_drops", "dropped_records")
    alerts = actual_counter("alerts_generated")
    last_observation = next((metrics.get(item) for item in (
        "last_packet_timestamp", "last_observation_timestamp", "last_processed_observation_timestamp",
    ) if metrics.get(item) is not None), None)
    if last_observation is None:
        latest = source.get("latest_observations")
        if isinstance(latest, list) and latest:
            last_observation = next((item.get("last_observation") for item in latest
                                     if isinstance(item, dict) and item.get("last_observation") is not None), None)

    active_sources = status.get("active_sources") or []
    if isinstance(active_sources, dict):
        active_sources = list(active_sources)
    if not active_sources and isinstance(status.get("source_status"), dict):
        active_sources = status["source_status"].get("active_sources") or []
    live_declared = any(
        (item.get("source_type") if isinstance(item, dict) else item) == "LIVE_SENSOR"
        for item in active_sources
    )
    source_matches_capture = bool(capture_id and source_capture_id == capture_id)
    live_active = bool(live_declared and source_matches_capture)
    worker_count = status.get("active_worker_count")
    worker_count = worker_count if isinstance(worker_count, int) else None
    worker_status = (
        "ACTIVE" if live_active and worker_count and worker_count > 0
        else "FAILED" if live_active and worker_count == 0
        else "STOPPED" if not live_active else "UNAVAILABLE"
    )

    errors_list = status.get("configuration_errors") or status.get("errors") or []
    service_errors = [str(item) for item in errors_list if item]
    if status.get("service_reason"):
        service_errors.append(str(status["service_reason"]))
    parser = status.get("parser")
    if isinstance(parser, dict) and parser.get("available") is False and parser.get("reason"):
        service_errors.append(str(parser["reason"]))
    storage = status.get("metadata_storage")
    if isinstance(storage, dict) and storage.get("available") is False:
        service_errors.append(str(storage.get("error") or "Metadata storage is unavailable."))
    if not configuration_valid:
        if not configuration_saved and config_state in {"UNCONFIGURED", "NOT_CONFIGURED", "", "UNAVAILABLE"}:
            state = "DEGRADED" if any("storage is unavailable" in error.lower() for error in service_errors) else "UNCONFIGURED"
        elif any("storage is unavailable" in error.lower() for error in service_errors):
            state = "DEGRADED"
        else:
            state = "INVALID_CONFIGURATION"
    elif not enabled or config_state == "DISABLED":
        state = "DISABLED"
    elif service_errors:
        state = "DEGRADED"
    elif live_active and worker_count == 0:
        state = "DEGRADED"
    elif live_active and errors is not None and errors > 0:
        state = "DEGRADED"
    elif live_active and processed is not None and processed > 0:
        state = "ACTIVE"
    elif capture_active and configuration_valid and enabled and not live_active:
        state = "DEGRADED"
        service_errors.append("The active capture session has no matching LIVE_SENSOR detector run.")
    elif live_active:
        state = "WAITING_FOR_TRAFFIC"
    elif not capture_active:
        state = "READY"
    else:
        state = "WAITING_FOR_TRAFFIC"

    if not configuration_valid or not enabled or not source_matches_capture:
        received = processed = errors = drops = alerts = last_observation = None
    queue = status.get("queue") if isinstance(status.get("queue"), dict) else {}
    queue_depth = queue.get("depth", status.get("queue_depth"))
    queue_capacity = queue.get("capacity", status.get("queue_capacity"))
    alert_state = (
        "NO_ALERTS_OBSERVED" if processed is not None and processed > 0 and alerts == 0
        else "ALERTS_OBSERVED" if alerts is not None and alerts > 0
        else "WAITING_FOR_RECORDS" if alerts is not None
        else "UNAVAILABLE"
    )
    dispatch_metrics = live_detection_dispatcher.status().get("engines", {}).get(key, {})
    enabled_detectors = status.get("enabled_detectors")
    if not isinstance(enabled_detectors, list):
        configured_detectors = status.get("configured_detectors")
        enabled_detectors = (
            [detector for detector, value in configured_detectors.items() if value is True]
            if isinstance(configured_detectors, dict) else []
        )
    dependencies = [
        "Valid enabled administrator configuration",
        "Feature 1 active LIVE_SENSOR capture",
        "Feature 2 LIVE_CAPTURE packet metadata with the matching capture session ID",
        "Available passive capture provider",
        "At least one explicitly administrator-approved passive interface",
        "Read-only capture access verified for the selected interface",
    ]
    dependency_errors: list[str] = []
    if key in {"feature_3", "feature_8"}:
        dependencies.append("Valid, explicitly configured protected network CIDRs for direction classification")
        protected = status.get("protected_network_configuration")
        if not isinstance(protected, dict):
            protected = status.get("direction_classification")
        protected_ready = (
            protected.get("valid") is True and protected.get("configured") is True
            if "valid" in protected and "configured" in protected
            else protected.get("available") is True
        ) if isinstance(protected, dict) else False
        if not protected_ready:
            dependency_errors.append("Protected network CIDR configuration is missing or invalid.")
    if key == "feature_6":
        dependencies.append("Scapy DNS and DNS question parser components")
        parser = status.get("parser")
        if not isinstance(parser, dict) or parser.get("available") is not True:
            dependency_errors.append(
                parser.get("reason") if isinstance(parser, dict) and parser.get("reason")
                else "DNS parser availability is not verified."
            )
    if key == "feature_7":
        dependencies.append("Passive TLS/QUIC metadata parser; encrypted payloads remain unavailable")
        parser_names = []
        if any(item in enabled_detectors for item in ("tls_metadata", "tls_fingerprint_analysis", "tls_metadata_anomaly")):
            parser_names.append("tls_parser")
        if "quic_metadata" in enabled_detectors:
            parser_names.append("quic_parser")
        for parser_name in parser_names:
            parser = status.get(parser_name)
            if isinstance(parser, dict) and parser.get("available") is not True:
                dependency_errors.append(f"{parser_name} is unavailable.")
    if dependency_errors and state not in {"UNCONFIGURED", "INVALID_CONFIGURATION", "DISABLED"}:
        state = "DEGRADED"
        service_errors.extend(item for item in dependency_errors if item not in service_errors)
    configuration_eligible = bool(
        configuration_saved and configuration_valid and enabled and not dependency_errors
    )
    capture_prerequisites = capture_prerequisites or {}
    capture_errors = []
    if capture_prerequisites.get("provider_available") is not True:
        capture_errors.append(str(capture_prerequisites.get("provider_reason") or "Capture provider availability is not verified."))
    if not capture_prerequisites.get("approved_interface_available"):
        capture_errors.append("No explicitly approved passive capture interface is available.")
    if capture_prerequisites.get("permission_status") != "CAPTURE_ACCESS_VERIFIED":
        capture_errors.append("Read-only capture access has not been verified for an approved interface.")
    if capture_errors and configuration_eligible and state not in {"UNCONFIGURED", "INVALID_CONFIGURATION", "DISABLED"}:
        state = "DEGRADED"
        service_errors.extend(item for item in capture_errors if item not in service_errors)
    live_sensor_eligible = configuration_eligible and not capture_errors
    if not configuration_saved:
        eligibility_reason = "Save an administrator configuration before starting a live detector run."
    elif not configuration_valid:
        eligibility_reason = "The saved configuration is invalid and cannot start a live detector run."
    elif not enabled:
        eligibility_reason = "The saved configuration has no enabled detector."
    elif dependency_errors:
        eligibility_reason = " ".join(dependency_errors)
    elif capture_errors:
        eligibility_reason = " ".join(capture_errors)
    else:
        eligibility_reason = "Configuration, feature dependencies and passive capture prerequisites are ready; an administrator must explicitly start capture."
    return {
        "name": name, "state": state, "configuration_status": config_state,
        "configuration_saved": configuration_saved,
        "configuration_valid": configuration_valid,
        "configuration_version": status.get("configuration_version"),
        "configuration_updated_at": status.get("configuration_updated_at"),
        "enabled": enabled if configuration_valid else None,
        "enabled_detectors": enabled_detectors if configuration_valid else [],
        "required_dependencies": dependencies,
        "configuration_eligible_for_live_sensor": configuration_eligible,
        "live_sensor_eligible": live_sensor_eligible,
        "capture_prerequisites": {
            "provider_available": capture_prerequisites.get("provider_available"),
            "approved_interface_available": capture_prerequisites.get("approved_interface_available"),
            "permission_status": capture_prerequisites.get("permission_status"),
        },
        "eligibility_reason": eligibility_reason,
        "worker_status": worker_status, "worker_count": worker_count if live_active else 0,
        "source": "LIVE_CAPTURE" if live_active else None,
        "capture_session_id": source_capture_id,
        "records_received": received, "records_processed": processed,
        "queue_depth": queue_depth, "queue_capacity": queue_capacity,
        "queue_scope": "SHARED_ENGINE_QUEUE_ACROSS_ACTIVE_SOURCES",
        "queue_drops": drops, "processing_errors": errors,
        "last_processed_observation_timestamp": last_observation,
        "last_processed_live_record": last_observation if processed is not None and processed > 0 else None,
        "alerts_generated": alerts, "alert_state": alert_state,
        "dispatch": dispatch_metrics,
        "reason": service_errors[0] if service_errors else None,
    }


@router.get("/live/operations/status")
def live_operations_status(
    _: User = Depends(require_live_capture_admin),
    db: Session = Depends(get_db),
):
    """Admin-only readiness snapshot for existing live services; it starts no workers."""
    try:
        db.execute(text("SELECT 1"))
        database = {"state": "AVAILABLE", "error": None}
    except Exception as exc:
        database = {"state": "UNAVAILABLE", "error": f"{type(exc).__name__}: {exc}"}

    approvals = _load_live_interface_approvals(db)
    capture = live_capture.overview(approvals["approved"])
    interfaces = live_capture.interfaces(
        approvals["approved"], approvals["deployment"], include_unapproved=False,
    )
    provider = capture.get("provider") or {}
    capture_prerequisites = {
        "provider_available": provider.get("available") is True,
        "provider_reason": provider.get("reason"),
        "approved_interface_available": bool(capture.get("approved_interfaces")),
        "permission_status": provider.get("permission_status"),
    }
    capture_active = bool(capture.get("capture_active"))
    capture_metrics = capture.get("metrics") or {}
    feature1_state = (
        "ACTIVE" if capture_active else "UNAVAILABLE" if not provider.get("available")
        else "READY" if interfaces.get("approved_interfaces") else "STOPPED"
    )
    feature1_reason = None
    if not provider.get("available"):
        feature1_reason = provider.get("reason")
    elif not interfaces.get("approved_interfaces"):
        feature1_reason = "No explicitly approved passive interface is available in the active database."
    elif provider.get("permission_status") != "CAPTURE_ACCESS_VERIFIED" and not capture_active:
        feature1_state = "DEGRADED"
        feature1_reason = "Capture permission has not been verified by a successful session; provider availability alone does not prove capture permission."

    feature_records = capture.get("feature_records_count")
    feature2_state = (
        "STOPPED" if not capture_active else
        "ACTIVE" if isinstance(feature_records, int) and feature_records > 0 else "WAITING_FOR_TRAFFIC"
    )
    components: dict[str, dict] = {
        "feature_1": {
            "name": "Feature 1 · Passive ingestion",
            "state": feature1_state,
            "source": "LIVE_CAPTURE",
            "worker_count": sum(live_capture.active_worker_counts().values()),
            "processed_packets": capture_metrics.get("packets_processed"),
            "received_packets": capture_metrics.get("packets_received"),
            "received_bytes": capture_metrics.get("bytes_received"),
            "reason": feature1_reason,
        },
        "feature_2": {
            "name": "Feature 2 · Streaming extraction",
            "state": feature2_state,
            "source": "LIVE_CAPTURE" if capture_active else None,
            "worker_count": 0,
            "records_processed": feature_records,
            "capture_session_id": capture.get("capture_session_id"),
            "reason": None if capture_active else "No active live capture session.",
        },
    }

    detector_services = (
        ("feature_3", "Feature 3 · DDoS", ddos_detection_engine.status()),
        ("feature_4", "Feature 4 · Reconnaissance", recon_detection_engine.status()),
        ("feature_5", "Feature 5 · Botnet C2", botnet_detection_engine.status()),
        ("feature_6", "Feature 6 · DNS / DGA", dns_detection_engine.status()),
        ("feature_7", "Feature 7 · Encrypted traffic", encrypted_traffic_engine.status()),
        ("feature_8", "Feature 8 · Exfiltration", exfiltration_detection_engine.status()),
        ("feature_9", "Feature 9 · AI/ML", hybrid_ai_ml_engine.status()),
    )
    detector_configuration_models = {
        "feature_3": DdosDetectionConfig,
        "feature_4": ReconDetectionConfig,
        "feature_5": BotnetDetectionConfig,
        "feature_6": DnsDetectionConfig,
        "feature_7": EncryptedTrafficConfig,
        "feature_8": ExfiltrationDetectionConfig,
    }
    for key, name, service_status in detector_services:
        if key in {"feature_3", "feature_4", "feature_5", "feature_6", "feature_7", "feature_8"}:
            service_status = {
                **service_status,
                **_detection_configuration_metadata(db, detector_configuration_models[key]),
            }
            components[key] = _live_detector_component(
                key, name, service_status, capture.get("capture_session_id"),
                capture_active=capture_active, capture_prerequisites=capture_prerequisites,
            )
            continue
        active, observed, workers = _live_source_details(service_status)
        state = _live_module_state(service_status, active_source=active, observed_count=observed)
        components[key] = {
            "name": name,
            "state": state,
            "source": "LIVE_CAPTURE" if active else None,
            "worker_count": workers if workers is not None else 0,
            "records_processed": observed,
            "configuration_state": service_status.get("configuration_state"),
            "reason": next(iter(service_status.get("configuration_errors") or service_status.get("errors") or []), None),
        }

    intel_status = sih_threat_intelligence.status()
    if intel_status.get("state") == "NO_INTELLIGENCE_IMPORTED":
        intel_readiness = "NO_INTELLIGENCE_IMPORTED"
    elif intel_status.get("state") in {"INTELLIGENCE_UNAVAILABLE"}:
        intel_readiness = "UNAVAILABLE"
    else:
        intel_readiness = "READY"
    components["feature_10"] = {
        "name": "Feature 10 · Threat intelligence",
        "state": intel_status.get("live_worker", {}).get("state", intel_readiness),
        "source": "LIVE_SENSOR" if intel_status.get("live_worker", {}).get("capture_id") else "HISTORICAL_CAPTURE" if intel_status.get("correlation_count", 0) else None,
        "worker_count": intel_status.get("active_correlation_job_count") or 0,
        "records_processed": intel_status.get("live_worker", {}).get("records_processed") if intel_status.get("live_worker", {}).get("capture_id") else intel_status.get("correlation_count"),
        "live_integration": "CONNECTED" if intel_status.get("live_worker", {}).get("worker_count") else "WAITING_FOR_AUTHORIZED_CAPTURE",
        "last_processed_at": intel_status.get("live_worker", {}).get("last_processed_at"),
        "reason": intel_status.get("live_worker", {}).get("last_error") or "Live local IOC matching starts only during an explicitly authorized capture and only when an approved enabled IOC feed is available.",
    }

    policy, policy_version, policy_errors = IncidentService.get_policy(db)
    incident_count = db.query(ManagedIncident).count() if database["state"] == "AVAILABLE" else None
    correlation_run_count = db.query(IncidentCorrelationRun).count() if database["state"] == "AVAILABLE" else None
    components["feature_11"] = {
        "name": "Feature 11 · Incident management",
        "state": "READY" if policy else "UNCONFIGURED" if not policy_version else "INVALID",
        "source": "HISTORICAL_DETECTION_RECORDS" if policy else None,
        "worker_count": 0,
        "records_processed": incident_count,
        "correlation_runs": correlation_run_count,
        "automatic_live_correlation": "MANUAL_RUN_ONLY",
        "reason": (policy_errors[0] if policy_errors else
                   "Live automatic incident correlation is not enabled; configured policy runs remain administrator-triggered."),
    }

    try:
        benchmark_configuration = db.get(PerformanceBenchmarkConfiguration, 1)
        benchmark_runs = db.query(PerformanceBenchmarkRun).count()
        feature12_state = "READY" if database["state"] == "AVAILABLE" else "UNAVAILABLE"
        feature12_error = None
    except Exception as exc:
        benchmark_configuration = None
        benchmark_runs = None
        feature12_state = "UNAVAILABLE"
        feature12_error = f"{type(exc).__name__}: {exc}"
    components["feature_12"] = {
        "name": "Feature 12 · Performance",
        "state": feature12_state,
        "source": "LIVE_CAPTURE" if capture_active else None,
        "worker_count": 0,
        "records_processed": capture_metrics.get("packets_processed") if capture_active else None,
        "live_measurements": live_capture.performance_snapshot() if capture_active else None,
        "benchmark_configuration_state": "CONFIGURED" if benchmark_configuration else "UNCONFIGURED",
        "benchmark_run_count": benchmark_runs,
        "reason": feature12_error or "Live values are read-only sensor counter snapshots; no continuous benchmark collector is running.",
    }

    safety_run = None
    if database["state"] == "AVAILABLE":
        safety_run = db.query(SafetyVerificationRun).order_by(
            SafetyVerificationRun.created_at.desc(), SafetyVerificationRun.run_id.desc(),
        ).first()
    safety_state = "UNAVAILABLE" if database["state"] != "AVAILABLE" else "STOPPED" if safety_run is None else (
        "READY" if safety_run.assessment == "SOFTWARE_CHECKS_PASSED" else "DEGRADED"
    )
    components["feature_13"] = {
        "name": "Feature 13 · One-way safety",
        "state": safety_state,
        "source": "LATEST_READ_ONLY_ASSESSMENT" if safety_run else None,
        "worker_count": 0,
        "assessment": safety_run.assessment if safety_run else None,
        "hardware_status": safety_run.hardware_status if safety_run else "NOT_VERIFIED",
        "last_run_at": safety_run.created_at.isoformat() + "Z" if safety_run else None,
        "reason": "Checks are explicit and read-only; hardware isolation is not verified by software." if safety_run else "No saved safety verification run is available.",
    }

    return {
        "backend": "RESPONDING",
        "database": database,
        "capture": {
            "state": capture.get("ui_state"),
            "provider": provider,
            "approved_interfaces": interfaces.get("approved_interfaces", []),
            "approved_interface_count": len(interfaces.get("approved_interfaces", [])),
            "capture_session_id": capture.get("capture_session_id"),
            "source_provenance": "LIVE_CAPTURE",
            "active": capture_active,
            "metrics": capture_metrics,
            "last_received_packet_timestamp": capture.get("last_received_packet_timestamp"),
            "error": capture.get("error") or feature1_reason,
        },
        "components": components,
        "live_detection_dispatch": live_detection_dispatcher.status(),
        "active_worker_count": sum(live_capture.active_worker_counts().values()) + sum(
            components[key].get("worker_count", 0)
            for key in ("feature_3", "feature_4", "feature_5", "feature_6", "feature_7", "feature_8", "feature_9", "feature_10")
            if isinstance(components[key].get("worker_count"), int)
        ),
        "automatic_startup": "DISABLED",
        "operations_start_action": "EXISTING_ADMIN_LIVE_CAPTURE_ENDPOINT",
        "physical_one_way_isolation": "NOT_VERIFIED_BY_SOFTWARE",
    }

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


@router.post("/live/preflight")
def live_capture_preflight(
    payload: LiveFeedRequest,
    _: User = Depends(require_live_capture_admin),
    db: Session = Depends(get_db),
):
    """Check one approved interface by opening and closing a non-promiscuous capture handle."""
    approvals = _load_live_interface_approvals(db)
    result = live_capture.check_interface_capture_access(
        payload.interface, approvals["approved"], approvals["deployment"],
    )
    return {
        "interface": payload.interface,
        "provider": live_capture.capture_provider_status(live_capture.permission_status),
        **result,
    }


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
        capture_id = live_capture.capture_session_id
        try:
            pipeline["feature_10"] = sih_threat_intelligence.start_live_capture(capture_id, user.email)
        except Exception as exc:
            pipeline["feature_10"] = {"state": "DEGRADED", "capture_id": capture_id, "worker_count": 0,
                                      "reason": f"Feature 10 live correlation could not start ({type(exc).__name__})."}
        live_detection_dispatcher.begin_capture(capture_id)
        pipeline["ddos"] = await ddos_detection_engine.start_source("LIVE_SENSOR", capture_id=capture_id)
        pipeline["recon"] = await recon_detection_engine.start_source("LIVE_SENSOR", capture_id=capture_id)
        pipeline["botnet"] = await botnet_detection_engine.start_source("LIVE_SENSOR", capture_id=capture_id)
        pipeline["dns"] = await dns_detection_engine.start_source(
            "LIVE_SENSOR", source_run_id=capture_id, capture_id=capture_id,
        )
        pipeline["encrypted"] = await encrypted_traffic_engine.start_source(
            "LIVE_SENSOR", source_run_id=capture_id, capture_id=capture_id,
        )
        pipeline["exfiltration"] = await exfiltration_detection_engine.start_source(
            "LIVE_SENSOR", source_run_id=capture_id, capture_id=capture_id,
        )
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
        sih_threat_intelligence.stop_live_capture(live_capture.capture_session_id)
        live_detection_dispatcher.end_capture(live_capture.capture_session_id)
    if pipeline["attempted"] and result.get("capture_active"):
        result["live_detection"] = {
            "feature_3": pipeline["ddos"],
            "feature_4": pipeline["recon"],
            "feature_5": pipeline["botnet"],
            "feature_6": pipeline["dns"],
            "feature_7": pipeline["encrypted"],
            "feature_8": pipeline["exfiltration"],
        }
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
        result["feature_10_threat_intelligence"] = pipeline["feature_10"]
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
    result["feature_10_threat_intelligence"] = sih_threat_intelligence.stop_live_capture(feature9_run_id)
    live_detection_dispatcher.end_capture(live_capture.capture_session_id)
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
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    session = db.get(LiveCaptureSession, capture_session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Live capture session not found")
    records = [normalize_feature_record_availability(item) for item in (session.feature_records or [])]
    return {
        "capture_session_id": session.capture_session_id,
        "source_type": "LIVE_CAPTURE",
        "source_provenance": session.source_provenance,
        "observation_classification": "LIVE_CAPTURE",
        "capture_status": session.status,
        "packets_received": session.packets_received,
        "bytes_received": session.bytes_received,
        "packets_processed": session.packets_processed,
        "feature_schema_version": ingestion.FEATURE_SCHEMA_VERSION,
        "time_metric_semantics": "Flow rates use packet capture timestamps and the observed timestamp span; live processing throughput is reported separately. Missing timestamps remain unavailable.",
        "items": records[(page - 1) * page_size:page * page_size],
        "page": page,
        "page_size": page_size,
        "total_items": len(records),
        "total_pages": (len(records) + page_size - 1) // page_size,
        "retained_feature_count": len(records),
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
async def analyze_pcap(
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyze uploaded captures through the packet-level replay and Feature 3 pipeline."""
    await pcap_replay_start(file=file, speed=0, _=user, db=db)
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
        "alert_count_semantics": "Aggregated Feature 3 incident alerts; destination/category scope combines overlapping windows within the same source provenance incident.",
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
    db: Session = Depends(get_db),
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
    if ingestion.processing_active():
        raise HTTPException(status_code=409, detail="Another Feature 1 capture is currently processing")

    ingestion.CAPTURE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    capture_id = str(uuid4())
    replay_path = ingestion.CAPTURE_STORAGE_DIR / f"replay-{capture_id.replace('-', '')}{suffix}"
    feature1_path = ingestion.CAPTURE_STORAGE_DIR / f"{capture_id}.upload"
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
        from app.api.v1.endpoints.traffic_ingestion import _prune_history

        _prune_history(db)
        capture = TrafficCapture(
            capture_id=capture_id,
            file_name=filename[:255],
            status="QUEUED",
            file_size_bytes=file_size,
        )
        db.add(capture)
        db.commit()
        db.refresh(capture)
        await asyncio.to_thread(shutil.copyfile, replay_path, feature1_path)
        if not ingestion.start_processing(capture_id, feature1_path):
            db.delete(capture)
            db.commit()
            feature1_path.unlink(missing_ok=True)
            replay_path.unlink(missing_ok=True)
            raise HTTPException(status_code=409, detail="Another Feature 1 capture started processing; retry after it completes")

        await traffic_engine.start_workers("pcap_replay")
        return await pcap_replay.start(
            replay_path,
            file_name=filename,
            file_sha256=digest.hexdigest(),
            speed=speed,
            capture_id=capture_id,
            owns_file=True,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        ingestion.cancel_processing(capture_id)
        replay_path.unlink(missing_ok=True)
        await traffic_engine.stop_workers("pcap_replay")
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        ingestion.cancel_processing(capture_id)
        replay_path.unlink(missing_ok=True)
        await traffic_engine.stop_workers("pcap_replay")
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        ingestion.cancel_processing(capture_id)
        replay_path.unlink(missing_ok=True)
        feature1_path.unlink(missing_ok=True)
        db.rollback()
        capture = db.get(TrafficCapture, capture_id)
        if capture is not None and capture.status == "QUEUED":
            db.delete(capture)
            db.commit()
        await traffic_engine.stop_workers("pcap_replay")
        raise HTTPException(status_code=503, detail=f"PCAP replay could not initialize the linked Feature 1 capture: {type(exc).__name__}") from exc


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
