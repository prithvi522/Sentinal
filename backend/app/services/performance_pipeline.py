"""Isolated benchmark execution through Feature 1, replay and detector services."""
from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.pool import NullPool
from sqlalchemy.orm import Session, sessionmaker

from app.db.session import Base, bind_session_factory
from app.models.botnet_detection import BotnetDetectionAlert, BotnetDetectionConfig
from app.models.ddos_detection import DdosDetectionAlert, DdosDetectionConfig
from app.models.dns_detection import DnsDetectionAlert, DnsDetectionConfig
from app.models.encrypted_traffic import EncryptedTrafficAlert, EncryptedTrafficConfig
from app.models.exfiltration_detection import ExfiltrationDetectionAlert, ExfiltrationDetectionConfig
from app.models.incident_management import (
    IncidentCorrelationDecision, IncidentCorrelationPolicy, IncidentCorrelationRun, IncidentEvidence, ManagedIncident,
)
from app.models.performance_evaluation import PerformanceBenchmarkRun
from app.models.recon_detection import ReconDetectionAlert, ReconDetectionConfig
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.botnet_detection import BotnetDetectionConfiguration
from app.schemas.ddos_detection import DdosConfigurationPayload
from app.schemas.dns_detection import DnsDetectionConfiguration
from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration
from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
from app.schemas.incident_management import IncidentCorrelationPolicyPayload
from app.schemas.recon_detection import ReconConfigurationPayload
from app.services.incident_management import IncidentService
from app.services.performance_pcap import write_synthetic_capture
from app.services.unidirectional import ingestion
from app.services.unidirectional.botnet_detection import BotnetDetectionEngine
from app.services.unidirectional.ddos_detection import DdosDetectionEngine
from app.services.unidirectional.dns_detection import DnsDetectionEngine
from app.services.unidirectional.encrypted_traffic import EncryptedTrafficEngine
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional.exfiltration_detection import DataExfiltrationDetectionEngine
from app.services.unidirectional.recon_detection import ReconnaissanceDetectionEngine
from app.services.unidirectional.replay import PcapReplayManager
from app.services.unidirectional.protected_networks import get_protected_network_configuration


_CONFIGURATION_TABLES = {
    "FEATURE3": (DdosDetectionConfig, DdosConfigurationPayload),
    "FEATURE4": (ReconDetectionConfig, ReconConfigurationPayload),
    "FEATURE5": (BotnetDetectionConfig, BotnetDetectionConfiguration),
    "FEATURE6": (DnsDetectionConfig, DnsDetectionConfiguration),
    "FEATURE7": (EncryptedTrafficConfig, EncryptedTrafficConfiguration),
    "FEATURE8": (ExfiltrationDetectionConfig, ExfiltrationDetectionConfiguration),
}
_ALERT_MODELS = (
    DdosDetectionAlert, ReconDetectionAlert, BotnetDetectionAlert, DnsDetectionAlert,
    EncryptedTrafficAlert, ExfiltrationDetectionAlert,
)
_ALERT_MODEL_NAMES = {model.__name__ for model in _ALERT_MODELS}
_ALERT_FEATURE_BY_MODEL = {
    "DdosDetectionAlert": "FEATURE3", "ReconDetectionAlert": "FEATURE4",
    "BotnetDetectionAlert": "FEATURE5", "DnsDetectionAlert": "FEATURE6",
    "EncryptedTrafficAlert": "FEATURE7", "ExfiltrationDetectionAlert": "FEATURE8",
}
_INCIDENT_MODEL_NAMES = {
    ManagedIncident.__name__, IncidentEvidence.__name__, IncidentCorrelationDecision.__name__,
    IncidentCorrelationRun.__name__,
}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def _latency(values: list[float]) -> dict[str, Any]:
    count = len(values)
    if not count:
        return {"sample_count": 0, "minimum_ms": None, "mean_ms": None, "maximum_ms": None,
                "p50_ms": None, "p95_ms": None, "p99_ms": None,
                "percentile_reason": "No stage timing samples were recorded."}
    return {
        "sample_count": count,
        "minimum_ms": min(values), "mean_ms": sum(values) / count, "maximum_ms": max(values),
        "p50_ms": _percentile(values, 0.5) if count >= 2 else None,
        "p95_ms": _percentile(values, 0.95) if count >= 20 else None,
        "p99_ms": _percentile(values, 0.99) if count >= 20 else None,
        "percentile_reason": None if count >= 20 else "P95/P99 require at least 20 measured samples.",
    }


def _stage(
    *, name: str, started_at: str | None, ended_at: str | None, duration_seconds: float | None,
    input_records: int | None, processed_records: int | None, output_records: int | None,
    latency_samples_ms: list[float] | None = None, errors: int | None = 0, drops: int | None = 0,
    state: str = "MEASURED", reason: str | None = None, queue: dict[str, Any] | None = None,
    resources: dict[str, Any] | None = None,
) -> dict[str, Any]:
    duration_available = isinstance(duration_seconds, (int, float)) and duration_seconds > 0
    throughput = processed_records / duration_seconds if processed_records is not None and duration_available else None
    return {
        "name": name, "state": state, "reason": reason,
        "started_at": started_at, "ended_at": ended_at,
        "duration_seconds": duration_seconds if duration_available else None,
        "duration_availability": "AVAILABLE" if duration_available else "UNAVAILABLE",
        "duration_reason": None if duration_available else "No positive monotonic stage duration was measured.",
        "input_records": input_records, "processed_records": processed_records, "output_records": output_records,
        "throughput_records_per_second": throughput,
        "throughput_availability": "AVAILABLE" if throughput is not None else "UNAVAILABLE",
        "latency": _latency(latency_samples_ms or []),
        "errors": errors, "dropped_records": drops, "queue": queue or {
            "depth": None, "peak_depth": None, "drops": None,
            "availability": "UNAVAILABLE", "reason": "This stage does not expose a processing queue.",
        },
        "resources": resources or {
            "cpu_thread_seconds": None, "cpu_availability": "UNAVAILABLE",
            "cpu_reason": "Stage-specific CPU time was not exposed by the existing worker.",
            "memory": None, "memory_availability": "UNAVAILABLE",
            "memory_reason": "A stage-specific memory sample was not available.",
        },
    }


class _IsolatedBenchmarkSession(Session):
    """A temporary-db session that records actual alert/incident commit latency."""


@event.listens_for(_IsolatedBenchmarkSession, "before_flush")
def _track_pipeline_persistence(session: Session, _flush_context: Any, _instances: Any) -> None:
    changed = set(session.new).union(session.dirty).union(session.deleted)
    alert_features = {
        _ALERT_FEATURE_BY_MODEL[type(item).__name__] for item in changed
        if type(item).__name__ in _ALERT_MODEL_NAMES
    }
    if alert_features:
        session.info["_alert_commit_pending"] = True
        session.info.setdefault("_alert_commit_features", set()).update(alert_features)
    if any(type(item).__name__ in _INCIDENT_MODEL_NAMES for item in changed):
        session.info["_incident_commit_pending"] = True


@event.listens_for(_IsolatedBenchmarkSession, "before_commit")
def _start_persistence_timer(session: Session) -> None:
    now = time.perf_counter_ns()
    if session.info.pop("_alert_commit_pending", False):
        session.info["_alert_commit_started_ns"] = now
        session.info["_alert_commit_started_features"] = session.info.pop("_alert_commit_features", set())
    if session.info.pop("_incident_commit_pending", False):
        session.info["_incident_commit_started_ns"] = now


@event.listens_for(_IsolatedBenchmarkSession, "after_commit")
def _finish_persistence_timer(session: Session) -> None:
    now = time.perf_counter_ns()
    for key, sink_key in (("_alert_commit_started_ns", "alert_persistence_samples_ms"),
                          ("_incident_commit_started_ns", "incident_persistence_samples_ms")):
        started = session.info.pop(key, None)
        if started is not None:
            sink = session.info.get(sink_key)
            if isinstance(sink, list):
                elapsed_ms = (now - started) / 1_000_000
                sink.append(elapsed_ms)
                if key == "_alert_commit_started_ns":
                    feature_sinks = session.info.get("alert_persistence_samples_by_feature")
                    features = session.info.pop("_alert_commit_started_features", set())
                    if isinstance(feature_sinks, dict):
                        for feature in features:
                            feature_sinks.setdefault(feature, []).append(elapsed_ms)


def _configuration_states(snapshots: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result = {}
    for feature, (model, schema) in _CONFIGURATION_TABLES.items():
        snapshot = snapshots.get(feature)
        if not isinstance(snapshot, dict):
            result[feature] = {"state": "UNCONFIGURED", "configuration_valid": False, "configuration_version": None,
                               "configuration_sha256": None, "reason": "No persisted administrator configuration was present at benchmark start."}
            continue
        try:
            parsed = schema.model_validate(snapshot.get("payload"))
            valid = True
            reason = None
            payload = parsed.model_dump(mode="json")
        except Exception as exc:
            valid = False
            reason = f"Stored configuration failed its existing schema: {type(exc).__name__}."
            payload = snapshot.get("payload")
        state = "INVALID_CONFIGURATION" if not valid else "CONFIGURED" if _configuration_enabled(feature, payload) else "DISABLED"
        result[feature] = {
            "state": state, "configuration_valid": valid,
            "configuration_version": snapshot.get("version"),
            "configuration_sha256": snapshot.get("sha256") or _digest(payload),
            "reason": reason, "payload": payload if valid else None,
            "updated_by": snapshot.get("updated_by"),
        }
    policy = snapshots.get("FEATURE11")
    if isinstance(policy, dict):
        try:
            parsed = IncidentCorrelationPolicyPayload.model_validate(policy.get("payload"))
            result["FEATURE11"] = {
                "state": "CONFIGURED", "configuration_valid": True,
                "configuration_version": policy.get("version"),
                "configuration_sha256": policy.get("sha256") or _digest(parsed.model_dump(mode="json")),
                "reason": None, "payload": parsed.model_dump(mode="json"),
                "updated_by": policy.get("updated_by"),
            }
        except Exception as exc:
            result["FEATURE11"] = {"state": "INVALID_CONFIGURATION", "configuration_valid": False,
                                   "configuration_version": policy.get("version"),
                                   "configuration_sha256": policy.get("sha256"),
                                   "reason": f"Stored incident policy failed its existing schema: {type(exc).__name__}.",
                                   "payload": None}
    else:
        result["FEATURE11"] = {"state": "UNCONFIGURED", "configuration_valid": False,
                               "configuration_version": None, "configuration_sha256": None,
                               "reason": "No persisted administrator incident-correlation policy was present at benchmark start."}
    return result


def _configuration_enabled(feature: str, payload: dict[str, Any]) -> bool:
    if feature == "FEATURE3":
        return any(isinstance(payload.get(key), dict) and payload[key].get("enabled") is True
                   for key in ("volumetric", "syn_flood", "udp_flood", "destination_fan_in",
                               "destination_concentration", "flow_surge", "source_distribution",
                               "udp_reflection_indicator", "baseline_burst"))
    if feature == "FEATURE4":
        return any(isinstance(payload.get(key), dict) and payload[key].get("enabled") is True for key in (
            "tcp_port_scan", "horizontal_scan", "vertical_scan", "udp_scan", "host_discovery",
        ))
    if feature == "FEATURE6":
        return bool(payload.get("enabled") and any(payload.get(key) is True for key in (
            "dga_enabled", "tunnelling_enabled", "query_anomaly_enabled",
        )))
    if feature == "FEATURE7":
        return bool(payload.get("enabled") and any(payload.get(key) is True for key in ("tls_enabled", "quic_enabled")))
    return payload.get("enabled") is True


def _seed_isolated_configuration(db: Session, snapshots: dict[str, Any], states: dict[str, Any]) -> None:
    for feature, (model, _) in _CONFIGURATION_TABLES.items():
        snapshot = snapshots.get(feature)
        if not isinstance(snapshot, dict) or states[feature]["state"] == "INVALID_CONFIGURATION":
            continue
        updated_at = snapshot.get("updated_at")
        if isinstance(updated_at, str):
            try:
                updated_at = datetime.fromisoformat(updated_at.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                updated_at = None
        db.add(model(
            id=1, version=int(snapshot.get("version") or 1), payload=snapshot["payload"],
            updated_by=str(snapshot.get("updated_by") or "isolated-benchmark-configuration"),
            updated_at=updated_at,
        ))
    policy = snapshots.get("FEATURE11")
    if isinstance(policy, dict) and states["FEATURE11"]["state"] == "CONFIGURED":
        updated_at = policy.get("updated_at")
        if isinstance(updated_at, str):
            try:
                updated_at = datetime.fromisoformat(updated_at.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                updated_at = None
        db.add(IncidentCorrelationPolicy(
            id=1, version=int(policy.get("version") or 1), payload=policy["payload"],
            updated_by=str(policy.get("updated_by") or "isolated-benchmark-configuration"),
            updated_at=updated_at,
        ))
    db.commit()


def _detector_result(feature: str, status: dict[str, Any], alerts_persisted: int | None,
    alert_latency: list[float], config: dict[str, Any]) -> dict[str, Any]:
    source = status
    metrics = status.get("metrics") if isinstance(status.get("metrics"), dict) else {}
    configured_state = str(config.get("state") or "UNCONFIGURED")
    state = str(status.get("state") or "UNAVAILABLE")
    processed = status.get("packets_processed", metrics.get("packets_processed"))
    received = status.get("packets_received", metrics.get("packets_received"))
    errors = status.get("processing_errors", metrics.get("processing_errors"))
    drops = status.get("queue_drops", metrics.get("queue_drops"))
    latency_total = None
    latency_count = None
    latency_max = None
    if feature == "FEATURE3":
        metrics = status.get("metrics") or {}
        received, processed = metrics.get("packets_received"), metrics.get("packets_processed")
        errors, drops = metrics.get("processing_errors"), metrics.get("queue_drops")
        latency_total = metrics.get("processing_latency_ms_total")
        latency_count = metrics.get("processing_latency_count")
        latency_max = metrics.get("processing_latency_ms_max")
    elif feature == "FEATURE4":
        received = status.get("packets_received")
        latency_average = status.get("average_processing_latency_ms")
        latency_count = processed
        latency_total = latency_average * processed if isinstance(latency_average, (int, float)) and processed else None
        latency_max = status.get("maximum_processing_latency_ms")
    elif feature == "FEATURE5":
        received, processed = metrics.get("packets_received"), metrics.get("packets_processed")
        errors, drops = metrics.get("processing_errors"), metrics.get("queue_drops")
        latency_total = metrics.get("worker_processing_latency_ms_total")
        latency_count = metrics.get("worker_processing_count")
        latency_max = metrics.get("worker_processing_latency_ms_max")
    elif feature == "FEATURE6":
        received, processed = metrics.get("packets_received"), metrics.get("packets_processed")
        errors, drops = metrics.get("processing_errors"), metrics.get("queue_drops")
        latency_total = metrics.get("worker_latency_ms_total")
        latency_count = metrics.get("worker_latency_count")
        latency_max = metrics.get("worker_latency_ms_max")
    elif feature == "FEATURE7":
        received, processed = metrics.get("packets_received"), metrics.get("packets_processed")
        errors, drops = metrics.get("processing_errors"), metrics.get("queue_drops")
        latency_total = metrics.get("detection_latency_ms_total")
        latency_count = metrics.get("detection_latency_count")
        latency_max = metrics.get("detection_latency_ms_max")
    elif feature == "FEATURE8":
        received, processed = metrics.get("packets_received"), metrics.get("packets_processed")
        errors, drops = metrics.get("processing_errors"), metrics.get("queue_drops")
        latency_total = metrics.get("processing_latency_ms_total")
        latency_count = metrics.get("processing_latency_count")
        latency_max = metrics.get("processing_latency_ms_max")
    stage_duration = (float(latency_total) / 1000) if isinstance(latency_total, (int, float)) else None
    mean_latency = (float(latency_total) / int(latency_count)) if isinstance(latency_total, (int, float)) and latency_count else None
    if configured_state in {"UNCONFIGURED", "INVALID_CONFIGURATION", "DISABLED"}:
        state = configured_state
    elif configured_state == "NOT_SELECTED":
        state = "NOT_SELECTED"
    elif isinstance(processed, (int, float)) and processed > 0:
        state = "MEASURED"
    else:
        state = "NOT_MEASURED"
    return {
        "state": state,
        "reason": (status.get("reason") or config.get("reason") or
                   ("No input records were processed by this configured engine." if state == "NOT_MEASURED" else None)),
        "configuration_version": config.get("configuration_version"),
        "configuration_sha256": config.get("configuration_sha256"),
        "records_received": received, "records_processed": processed,
        "input_metrics": metrics,
        "processing_duration_seconds": stage_duration,
        "records_per_processing_second": processed / stage_duration if processed and stage_duration and stage_duration > 0 else None,
        "processing_latency": {"sample_count": latency_count, "mean_ms": mean_latency,
                               "maximum_ms": latency_max, "p50_ms": None, "p95_ms": None, "p99_ms": None,
                               "percentile_reason": "This engine exposes aggregate mean/maximum timing only; percentile samples are not retained."},
        "alerts_persisted": alerts_persisted,
        "alerts_created_by_engine": status.get("alerts_generated", metrics.get("alerts_generated")),
        "alerts_updated": status.get("alerts_updated", metrics.get("alerts_updated")),
        "evidence_linked_alerts": status.get("evidence_linked_alerts"),
        "errors": errors, "dropped_records": drops,
        "queue_depth": status.get("queue_depth", status.get("queue", {}).get("depth") if isinstance(status.get("queue"), dict) else None),
        "queue_peak": metrics.get("queue_depth_peak", metrics.get("queue_depth_peak_sampled")),
        "alert_persistence_latency": _latency(alert_latency),
    }


def _detector_source_status(feature: str, detector: Any) -> dict[str, Any]:
    """Read the existing engine's completed source counters after replay drain."""
    if feature == "FEATURE3":
        status = detector.status()
        metrics = status.get("source_metrics", {}).get("PCAP_REPLAY", {})
        return {
            "state": status.get("status"),
            "reason": "; ".join(status.get("errors", [])) or None,
            "metrics": metrics,
            "alerts_generated": metrics.get("alerts_generated"),
            "alerts_updated": metrics.get("alerts_updated"),
        }
    if feature == "FEATURE4":
        return detector.source_status("PCAP_REPLAY")
    if feature == "FEATURE5":
        return detector.status().get("sources", {}).get("PCAP_REPLAY", {})
    return detector.source_status("PCAP_REPLAY")


def _alert_has_flow_evidence(alert: Any) -> bool:
    if not isinstance(alert, dict):
        return False
    evidence = alert.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    references = (
        alert.get("flow_id"), alert.get("flow_ids"), alert.get("contributing_flow_ids"),
        evidence.get("flow_id"), evidence.get("flow_ids"), evidence.get("contributing_flow_ids"),
    )
    return any(
        isinstance(value, str) and bool(value) or isinstance(value, list) and any(isinstance(item, str) and item for item in value)
        for value in references
    )


def _run_parser(
    path: Path, record_limit: int, cancelled: threading.Event, deadline: float,
) -> tuple[dict[str, Any], list[float], int, int, list[str]]:
    started_at = _iso_now()
    start = time.perf_counter_ns()
    cpu_start = time.thread_time()
    latencies: list[float] = []
    processed = errors = 0
    messages: list[str] = []
    if ingestion.PcapReader is None:
        end = time.perf_counter_ns()
        stage = _stage(name="PCAP parser", started_at=started_at, ended_at=_iso_now(),
                       duration_seconds=(end - start) / 1e9, input_records=None, processed_records=0,
                       output_records=0, state="UNAVAILABLE", reason=ingestion.PARSER_INITIALIZATION_ERROR or "Parser unavailable.",
                       resources={"cpu_thread_seconds": max(0.0, time.thread_time() - cpu_start),
                                  "cpu_availability": "AVAILABLE", "memory": None,
                                  "memory_availability": "UNAVAILABLE",
                                  "memory_reason": "No stage-specific memory sample was collected."})
        return stage, latencies, processed, errors, [stage["reason"]]
    reader = ingestion.PcapReader(str(path))
    try:
        iterator = iter(reader)
        while processed + errors < record_limit:
            if time.monotonic() >= deadline:
                cancelled.set()
            if cancelled.is_set():
                break
            item_start = time.perf_counter_ns()
            try:
                next(iterator)
            except StopIteration:
                break
            except Exception as exc:
                errors += 1
                if len(messages) < 20:
                    messages.append(f"{type(exc).__name__}: {exc}")
                break
            latencies.append((time.perf_counter_ns() - item_start) / 1_000_000)
            processed += 1
        if processed == record_limit and not cancelled.is_set():
            try:
                next(iterator)
            except StopIteration:
                pass
            except Exception as exc:
                errors += 1
                messages.append(f"{type(exc).__name__}: {exc}")
            else:
                errors += 1
                messages.append(
                    f"Capture exceeds the administrator-supplied record_limit ({record_limit}); no pipeline stages were started."
                )
    finally:
        reader.close()
    duration = max(0.0, (time.perf_counter_ns() - start) / 1_000_000_000)
    stage = _stage(name="PCAP/PCAPNG reading and parsing", started_at=started_at, ended_at=_iso_now(),
                   duration_seconds=duration, input_records=processed + errors, processed_records=processed,
                   output_records=processed, latency_samples_ms=latencies, errors=errors, drops=0,
                   state=("CANCELLED" if cancelled.is_set() else
                          "LIMIT_EXCEEDED" if messages and "record_limit" in messages[-1] else
                          "PARSE_ERROR" if errors else "MEASURED"),
                   resources={"cpu_thread_seconds": max(0.0, time.thread_time() - cpu_start),
                              "cpu_availability": "AVAILABLE", "memory": None,
                              "memory_availability": "UNAVAILABLE",
                              "memory_reason": "No stage-specific memory sample was collected."})
    return stage, latencies, processed, errors, messages


async def _run_replay(
    *, capture_id: str, path: Path, file_hash: str, file_name: str, enabled_detectors: set[str],
    cancel_event: threading.Event, deadline: float,
) -> tuple[dict[str, Any], PcapReplayManager, PassiveTrafficEngine, dict[str, Any]]:
    engine = PassiveTrafficEngine()
    detector_instances = {
        "feature_3": DdosDetectionEngine(), "feature_4": ReconnaissanceDetectionEngine(),
        "feature_5": BotnetDetectionEngine(), "feature_6": DnsDetectionEngine(),
        "feature_7": EncryptedTrafficEngine(), "feature_8": DataExfiltrationDetectionEngine(),
    }
    manager = PcapReplayManager(
        engine, detectors=detector_instances, include_ai_ml=False, enabled_detectors=enabled_detectors,
    )
    await engine.start_workers("pcap_replay")
    try:
        await manager.start(
            path, file_name=file_name, file_sha256=file_hash, speed=0,
            capture_id=capture_id, owns_file=False,
        )
        while manager.task is not None and not manager.task.done():
            if cancel_event.is_set() or time.monotonic() >= deadline:
                cancel_event.set()
                await manager.cancel()
                break
            await asyncio.sleep(0.005)
        if manager.task is not None:
            await asyncio.gather(manager.task, return_exceptions=True)
        if engine.queue is not None:
            await engine.queue.join()
        overview = manager.overview()
        return overview, manager, engine, detector_instances
    except BaseException:
        cancel_event.set()
        await manager.shutdown()
        await engine.shutdown()
        for detector in detector_instances.values():
            await detector.shutdown()
        raise


def execute_pipeline_benchmark(
    *, run_id: str, capture_id: str, requested_by: str, request_json: dict[str, Any],
    cancelled: threading.Event, maximum_duration_seconds: int, maximum_capture_bytes: int,
) -> dict[str, Any]:
    """Execute requested stages with isolated SQLite, files, engines and detector output."""
    source_classification = str(request_json.get("source_classification") or "")
    is_synthetic = source_classification == "SYNTHETIC_PIPELINE_BENCHMARK"
    profile_model = None
    if is_synthetic:
        from app.schemas.performance_evaluation import SyntheticWorkloadPayload
        profile_model = SyntheticWorkloadPayload.model_validate(request_json["synthetic_workload"])
    elif source_classification != "REAL_PCAP_PIPELINE":
        raise ValueError("Unsupported pipeline benchmark source classification")
    overall_deadline = time.monotonic() + maximum_duration_seconds
    selected = set(request_json.get("stages") or [])
    full_requested = "END_TO_END_REPLAY" in selected
    snapshots = request_json.get("detector_configuration_snapshots") or {}
    configuration = _configuration_states(snapshots)
    protected = get_protected_network_configuration()
    protected_required = bool(profile_model and profile_model.direction_mode != "EXTERNAL")
    if protected_required and (not protected.valid or not protected.networks):
        raise ValueError("This workload's direction_mode requires valid PROTECTED_NETWORK_CIDRS or an authorized protected-network configuration.")

    parser_requested = "PCAP_PARSER" in selected or "END_TO_END_REPLAY" in selected
    ingestion_requested = "FEATURE1_INGESTION" in selected or "END_TO_END_REPLAY" in selected
    replay_requested = bool(selected.intersection({
        "FEATURE2_EXTRACTION", "FEATURE3_DETECTION", "FEATURE4_DETECTION", "FEATURE5_DETECTION",
        "FEATURE6_DETECTION", "FEATURE7_DETECTION", "FEATURE8_DETECTION", "ALERT_PERSISTENCE",
        "FEATURE11_INCIDENT_CORRELATION", "END_TO_END_REPLAY",
    }))
    requested_detector_stages = {f"FEATURE{index}_DETECTION" for index in range(3, 9)} & selected
    detector_keys = {f"feature_{int(stage[7])}" for stage in requested_detector_stages}
    if selected.intersection({"ALERT_PERSISTENCE", "FEATURE11_INCIDENT_CORRELATION", "END_TO_END_REPLAY"}):
        detector_keys = {f"feature_{index}" for index in range(3, 9)}

    start_all = _iso_now()
    start_ns = time.perf_counter_ns()
    cpu_started = time.process_time()
    resource_stop = threading.Event()
    memory_samples: list[tuple[float, int]] = []
    sample_interval = max(0.1, int(request_json["configuration"]["resource_sample_interval_ms"]) / 1000)

    def sample_memory() -> None:
        while not resource_stop.is_set():
            value, _ = _sample_process_memory()
            if value is not None:
                memory_samples.append((time.monotonic(), value))
            resource_stop.wait(sample_interval)

    sampler = threading.Thread(target=sample_memory, name=f"feature12-resource-{run_id[:8]}", daemon=True)
    sampler.start()
    results: dict[str, Any] = {}
    errors: list[str] = []
    warnings: list[str] = [
        ("SYNTHETIC_BENCHMARK packet data" if is_synthetic else "Uploaded REAL_PCAP_PIPELINE detector records")
        + " are isolated in a per-run temporary SQLite database.",
        "Feature 9 inference is NOT_AVAILABLE because the production model state is MODEL_NOT_READY.",
        "Offline processing sends no packets and does not access a live capture interface.",
    ]
    stage_measurements: dict[str, Any] = {
        "pcap_parser": None, "feature1_ingestion": None, "feature2_extraction": None,
        "replay": None, "detection_engines": {}, "alert_persistence": None,
        "incident_correlation": None, "pipeline_end_to_end": None,
    }
    capture_details: dict[str, Any] = {}
    generated_metadata: dict[str, Any] = {}
    file_hash: str | None = None
    alert_commit_samples: list[float] = []
    alert_commit_samples_by_feature: dict[str, list[float]] = {
        f"FEATURE{index}": [] for index in range(3, 9)
    }
    incident_commit_samples: list[float] = []
    incident_result: dict[str, Any] | None = None
    isolated_engine = None

    try:
        from app.services.performance_evaluation import _memory_snapshot
        from tempfile import TemporaryDirectory
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        with TemporaryDirectory(prefix=f"sentinel-feature12-{run_id[:8]}-") as directory:
            root = Path(directory)
            if is_synthetic:
                assert profile_model is not None
                capture_format = profile_model.capture_format
                workload_id = profile_model.workload_id
                input_path = root / f"workload.{capture_format.lower()}"
                generation_started_at = _iso_now()
                generation_started_ns = time.perf_counter_ns()
                generated_metadata = write_synthetic_capture(
                    profile_model, input_path, protected_networks=protected.networks,
                    max_capture_bytes=maximum_capture_bytes,
                )
                capture_preparation_duration = (time.perf_counter_ns() - generation_started_ns) / 1_000_000_000
                generated_metadata["generation_duration_seconds"] = capture_preparation_duration
                if time.monotonic() >= overall_deadline:
                    cancelled.set()
            else:
                source_path = Path(str(request_json.get("_uploaded_capture_path") or ""))
                file_name = Path(str(request_json.get("_uploaded_capture_file_name") or "capture.pcap")).name[:255]
                source_sha256 = str(request_json.get("_uploaded_capture_sha256") or "")
                declared_size = int(request_json.get("_uploaded_capture_size_bytes") or 0)
                capture_format = "PCAPNG" if source_path.suffix.lower() == ".pcapng" else "PCAP"
                workload_id = Path(file_name).stem[:128] or "uploaded-capture"
                if source_path.suffix.lower() not in {".pcap", ".pcapng"} or not source_path.is_file():
                    raise ValueError("The temporary uploaded capture is unavailable or has an unsupported format")
                if source_path.stat().st_size != declared_size or declared_size > maximum_capture_bytes:
                    raise ValueError("The temporary uploaded capture size failed its bounded-input check")
                input_path = root / f"uploaded-input.{capture_format.lower()}"
                shutil.copyfile(source_path, input_path)
                capture_preparation_duration = None
                generated_metadata = {
                    "provenance": "REAL_PCAP_PIPELINE", "source_file_name": file_name,
                    "file_size_bytes": declared_size, "capture_format": capture_format,
                    "packet_transmission": "NONE", "network_access": "NONE",
                    "input_sha256": source_sha256,
                }
            file_hash = _sha256_file(input_path)
            if not is_synthetic and file_hash != source_sha256:
                raise ValueError("Uploaded capture SHA-256 did not match its upload digest")
            generated_metadata["input_sha256"] = file_hash
            generated_metadata["protected_direction_configuration"] = {
                "status": protected.status.upper(), "network_count": protected.network_count,
                "configuration_sha256": _digest(list(protected.configured_cidrs)) if protected.networks else None,
                "cidrs_disclosed": False,
            }
            if is_synthetic:
                generated_metadata["packet_count"] = int(generated_metadata.get("packet_count") or 0)
                stage_measurements["workload_generation"] = _stage(
                    name="Seeded synthetic PCAP generation", started_at=generation_started_at, ended_at=_iso_now(),
                    duration_seconds=capture_preparation_duration, input_records=0,
                    processed_records=generated_metadata["packet_count"],
                    output_records=generated_metadata["packet_count"], errors=0, drops=0,
                )

            isolated_path = root / "benchmark-isolated.sqlite"
            isolated_engine = create_engine(
                f"sqlite:///{isolated_path.as_posix()}",
                connect_args={"check_same_thread": False},
                poolclass=NullPool,
            )
            Base.metadata.create_all(isolated_engine)
            alert_sink: list[float] = alert_commit_samples
            incident_sink: list[float] = incident_commit_samples
            isolated_factory = sessionmaker(
                bind=isolated_engine, autoflush=False, autocommit=False,
                class_=_IsolatedBenchmarkSession,
                info={
                    "alert_persistence_samples_ms": alert_sink,
                    "incident_persistence_samples_ms": incident_sink,
                    "alert_persistence_samples_by_feature": alert_commit_samples_by_feature,
                },
            )
            with bind_session_factory(isolated_factory):
                with isolated_factory() as db:
                    _seed_isolated_configuration(db, snapshots, configuration)
                    db.add(TrafficCapture(
                        capture_id=capture_id,
                        file_name=(f"{workload_id}.{capture_format.lower()}" if is_synthetic else file_name),
                        status="QUEUED", file_size_bytes=int(generated_metadata.get("file_size_bytes") or input_path.stat().st_size),
                    ))
                    db.commit()

                pipeline_started_ns = time.perf_counter_ns()
                parser_samples: list[float] = []
                if parser_requested:
                    parser_stage, parser_samples, parser_processed, parser_errors, parser_messages = _run_parser(
                        input_path, int(request_json["record_limit"]),
                        cancelled, overall_deadline,
                    )
                    stage_measurements["pcap_parser"] = parser_stage
                    errors.extend(parser_messages)
                    if parser_stage.get("state") != "MEASURED":
                        raise ValueError(parser_messages[0] if parser_messages else
                                         f"PCAP parser stage ended as {parser_stage.get('state')}")
                else:
                    parser_processed = parser_errors = 0

                ingest_input = root / f"feature1-{capture_id}.{capture_format.lower()}"
                replay_input = root / f"replay-{capture_id}.{capture_format.lower()}"
                run_ingestion = ingestion_requested
                run_replay = replay_requested
                if run_ingestion:
                    ingest_input.write_bytes(input_path.read_bytes())
                if run_replay:
                    replay_input.write_bytes(input_path.read_bytes())
                ingestion_measurements: dict[str, Any] = {}
                replay_overview: dict[str, Any] = {}
                replay_manager: PcapReplayManager | None = None
                traffic_engine: PassiveTrafficEngine | None = None
                detection_engines: dict[str, Any] = {}
                replay_started_at: str | None = None
                replay_finished_at: str | None = None
                replay_duration: float | None = None
                replay_event_loop_cpu_seconds: float | None = None

                async def run_pipeline_paths() -> None:
                    nonlocal replay_overview, replay_manager, traffic_engine, detection_engines
                    nonlocal replay_started_at, replay_finished_at, replay_duration
                    nonlocal replay_event_loop_cpu_seconds
                    ingestion_task = None
                    try:
                        if run_ingestion:
                            ingestion_task = asyncio.create_task(asyncio.to_thread(
                                ingestion._process_capture, capture_id, ingest_input, cancelled,
                                storage_dir=root / "feature1-metadata", stage_measurements=ingestion_measurements,
                            ))
                        if run_replay:
                            traffic_engine = PassiveTrafficEngine()
                            detection_engines = {
                                "feature_3": DdosDetectionEngine(), "feature_4": ReconnaissanceDetectionEngine(),
                                "feature_5": BotnetDetectionEngine(), "feature_6": DnsDetectionEngine(),
                                "feature_7": EncryptedTrafficEngine(), "feature_8": DataExfiltrationDetectionEngine(),
                            }
                            replay_manager = PcapReplayManager(
                                traffic_engine, detectors=detection_engines, include_ai_ml=False,
                                enabled_detectors=detector_keys,
                            )
                            replay_cpu_started = time.thread_time()
                            await traffic_engine.start_workers("pcap_replay")
                            await replay_manager.start(
                                replay_input, file_name=input_path.name, file_sha256=file_hash,
                                speed=0, capture_id=capture_id, owns_file=False,
                            )
                            while replay_manager.task is not None and not replay_manager.task.done():
                                if cancelled.is_set() or time.monotonic() >= overall_deadline:
                                    cancelled.set()
                                    await replay_manager.cancel()
                                    break
                                await asyncio.sleep(0.005)
                            if replay_manager.task is not None:
                                await asyncio.gather(replay_manager.task, return_exceptions=True)
                            replay_overview = replay_manager.overview()
                            replay_started_at = replay_manager._started_at
                            replay_finished_at = replay_manager._finished_at
                            if replay_manager._started_monotonic is not None and replay_manager._finished_monotonic is not None:
                                replay_duration = max(
                                    0.0, replay_manager._finished_monotonic - replay_manager._started_monotonic,
                                )
                            replay_event_loop_cpu_seconds = max(0.0, time.thread_time() - replay_cpu_started)
                        if ingestion_task is not None:
                            while not ingestion_task.done():
                                if time.monotonic() >= overall_deadline:
                                    cancelled.set()
                                await asyncio.sleep(0.005)
                            await ingestion_task
                    except BaseException:
                        cancelled.set()
                        if replay_manager is not None:
                            await replay_manager.shutdown()
                        if ingestion_task is not None and not ingestion_task.done():
                            await asyncio.gather(ingestion_task, return_exceptions=True)
                        raise
                    finally:
                        if replay_manager is not None:
                            await replay_manager.shutdown()
                        if traffic_engine is not None:
                            await traffic_engine.shutdown()
                        for detector in detection_engines.values():
                            await detector.shutdown()

                if run_ingestion or run_replay:
                    asyncio.run(run_pipeline_paths())

                if run_ingestion:
                    with isolated_factory() as db:
                        capture = db.get(TrafficCapture, capture_id)
                        capture_details = {
                            "state": capture.status if capture else "UNAVAILABLE",
                            "packet_count": capture.packet_count if capture else None,
                            "byte_count": capture.byte_count if capture else None,
                            "metadata_count": capture.packet_metadata_count if capture else None,
                            "flow_count": capture.flow_count if capture else None,
                            "errors": capture.error_count if capture else None,
                            "error_messages": capture.errors if capture else [],
                            "dropped": None,
                            "directional_statistics": capture.directional_statistics if capture else None,
                        }
                    capture_started = None
                    capture_ended = None
                    if capture is not None and capture.started_at and capture.completed_at:
                        capture_started = capture.started_at.replace(tzinfo=timezone.utc).isoformat()
                        capture_ended = capture.completed_at.replace(tzinfo=timezone.utc).isoformat()
                        ingest_elapsed = max(0.0, (capture.completed_at - capture.started_at).total_seconds())
                    else:
                        ingest_elapsed = None
                    ingest_latencies = ingestion_measurements.get("feature1_metadata_latency_ms", [])
                    stage_measurements["feature1_ingestion"] = _stage(
                        name="Feature 1 registration, parsing, metadata storage and completion",
                        started_at=capture_started,
                        ended_at=capture_ended,
                        duration_seconds=ingest_elapsed,
                        input_records=parser_processed,
                        processed_records=int(capture_details.get("packet_count") or 0),
                        output_records=int(capture_details.get("metadata_count") or 0),
                        latency_samples_ms=ingest_latencies,
                        errors=capture_details.get("errors"),
                        drops=0 if capture_details.get("state") == "COMPLETED" else None,
                        state="MEASURED" if capture_details.get("state") == "COMPLETED" else str(capture_details.get("state")),
                        reason=("; ".join(capture_details.get("error_messages") or []) or None)
                        if capture_details.get("state") != "COMPLETED" else None,
                        resources={
                            "cpu_thread_seconds": ingestion_measurements.get("worker_thread_cpu_seconds"),
                            "cpu_availability": "AVAILABLE" if ingestion_measurements.get("worker_thread_cpu_seconds") is not None else "UNAVAILABLE",
                            "cpu_reason": None if ingestion_measurements.get("worker_thread_cpu_seconds") is not None else "Feature 1 worker-thread CPU time was not recorded.",
                            "memory": None, "memory_availability": "UNAVAILABLE",
                            "memory_reason": "Feature 1 stage-specific memory was not sampled.",
                        },
                    )
                    ingestion_feature2_samples = ingestion_measurements.get("feature2_extraction_latency_ms", [])
                    stage_measurements["feature2_feature1_path"] = {
                        **_stage(
                            name="Feature 2 extraction inside Feature 1 ingestion",
                            started_at=capture_started, ended_at=capture_ended,
                            duration_seconds=sum(ingestion_feature2_samples) / 1000 if ingestion_feature2_samples else None,
                            input_records=len(ingestion_feature2_samples) if ingestion_feature2_samples else None,
                            processed_records=len(ingestion_feature2_samples) if ingestion_feature2_samples else None,
                            output_records=capture_details.get("flow_count"),
                            latency_samples_ms=ingestion_feature2_samples,
                            errors=0 if capture_details.get("state") == "COMPLETED" else capture_details.get("errors"),
                            drops=0 if capture_details.get("state") == "COMPLETED" else None,
                            state="MEASURED" if ingestion_feature2_samples else "NOT_MEASURED",
                            reason=None if ingestion_feature2_samples else "Feature 2 consume timing samples were not recorded.",
                            resources={
                                "cpu_thread_seconds": ingestion_measurements.get("feature2_extraction_cpu_seconds"),
                                "cpu_availability": "AVAILABLE" if ingestion_measurements.get("feature2_extraction_cpu_seconds") is not None else "UNAVAILABLE",
                                "cpu_reason": None if ingestion_measurements.get("feature2_extraction_cpu_seconds") is not None else "Feature 2 worker-thread CPU time was not recorded.",
                                "memory": None, "memory_availability": "UNAVAILABLE",
                                "memory_reason": "Feature 2 stage-specific memory was not sampled.",
                            },
                        ),
                        "measurement_basis": "sum of monotonic durations around the existing Feature 1 StreamingFeatureExtractor.consume calls",
                    }
                    commit_samples = ingestion_measurements.get("metadata_storage_commit_ms", [])
                    stage_measurements["metadata_storage"] = {
                        "state": "MEASURED" if commit_samples else "UNAVAILABLE",
                        "commit_count": len(commit_samples) if commit_samples else None,
                        "commit_latency": _latency(commit_samples),
                        "mean_commit_ms": sum(commit_samples) / len(commit_samples) if commit_samples else None,
                        "reason": None if commit_samples else "No Feature 1 metadata-store commit sample was recorded.",
                    }
                elif "FEATURE1_INGESTION" in selected:
                    stage_measurements["feature1_ingestion"] = {"state": "NOT_MEASURED", "reason": "Feature 1 ingestion was not started."}

                if run_replay and replay_manager is not None:
                    replay_metrics = replay_overview.get("metrics") or {}
                    replay_started_at = replay_started_at or replay_overview.get("started_at")
                    replay_finished_at = replay_finished_at or replay_overview.get("finished_at")
                    replay_duration = replay_duration if replay_duration is not None else None
                    parser_latency = list(replay_manager._pcap_parser_latency_samples_ms)
                    feature_latency = list(replay_manager._feature2_latency_samples_ms)
                    stage_measurements["replay"] = _stage(
                        name="Existing incremental PCAP replay path", started_at=replay_started_at,
                        ended_at=replay_finished_at, duration_seconds=replay_duration,
                        input_records=int(replay_metrics.get("packets_processed") or 0),
                        processed_records=int(replay_metrics.get("packets_processed") or 0),
                        output_records=int(replay_metrics.get("flow_records_submitted") or 0),
                        latency_samples_ms=list(replay_manager._detection_handoff_latency_samples_ms),
                        errors=int(replay_metrics.get("processing_errors_total") or 0),
                        drops=int(replay_metrics.get("flow_records_dropped") or 0),
                        state=str(replay_overview.get("state") or "UNAVAILABLE"),
                        reason=replay_overview.get("error"),
                        queue={"depth": replay_metrics.get("queue_depth_current"),
                               "peak_depth": replay_metrics.get("queue_depth_peak_sampled"),
                               "drops": replay_metrics.get("queue_drops_total"), "availability": "AVAILABLE",
                               "capacity": traffic_engine.queue.maxsize if traffic_engine is not None else None},
                        resources={
                            "cpu_thread_seconds": replay_event_loop_cpu_seconds,
                            "cpu_availability": "AVAILABLE" if replay_event_loop_cpu_seconds is not None else "UNAVAILABLE",
                            "cpu_scope": "replay asyncio event-loop thread; Feature 1 runs in a separate thread",
                            "memory": {
                                "baseline_working_set_bytes": replay_metrics.get("process_working_set_baseline_bytes"),
                                "peak_sampled_working_set_bytes": replay_metrics.get("process_working_set_peak_sampled_bytes"),
                            },
                            "memory_availability": "AVAILABLE" if replay_metrics.get("process_working_set_peak_sampled_bytes") is not None else "UNAVAILABLE",
                            "memory_reason": None if replay_metrics.get("process_working_set_peak_sampled_bytes") is not None else "Replay manager did not collect a working-set sample.",
                        },
                    )
                    replay_bytes = int(replay_metrics.get("bytes_processed") or 0)
                    stage_measurements["replay"]["processed_bytes"] = replay_bytes if replay_duration else None
                    stage_measurements["replay"]["processing_megabits_per_second"] = (
                        replay_bytes * 8 / replay_duration / 1_000_000
                        if replay_duration and replay_duration > 0 else None
                    )
                    stage_measurements["replay_parser_latency"] = _latency(parser_latency)
                    stage_measurements["feature2_extraction"] = {
                        **_stage(name="Feature 2 StreamingFeatureExtractor.consume", started_at=replay_started_at,
                                 ended_at=replay_finished_at,
                                 duration_seconds=sum(feature_latency) / 1000,
                                 input_records=len(feature_latency) if feature_latency else None,
                                 processed_records=len(feature_latency) if feature_latency else None,
                                 output_records=int(replay_metrics.get("flow_records_submitted") or 0),
                                 latency_samples_ms=feature_latency, errors=0,
                                 drops=int(replay_metrics.get("flow_records_dropped") or 0),
                                 state="MEASURED" if feature_latency else "NOT_MEASURED",
                                 reason=None if feature_latency else "No Feature 2 consume timing samples were recorded.",
                                 resources={
                                     "cpu_thread_seconds": replay_manager._feature2_cpu_time_seconds,
                                     "cpu_availability": "AVAILABLE" if feature_latency else "UNAVAILABLE",
                                     "cpu_reason": None if feature_latency else "Feature 2 consume calls did not run.",
                                     "memory": None, "memory_availability": "UNAVAILABLE",
                                     "memory_reason": "No Feature 2 stage-specific memory sample was collected.",
                                 }),
                        "measurement_basis": "sum of monotonic durations around the existing extractor consume calls; queue wait and replay parser time are excluded",
                    }

                    alert_counts: dict[str, int] = {}
                    evidence_counts: dict[str, int] = {}
                    with isolated_factory() as db:
                        for feature, model in zip(("FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6", "FEATURE7", "FEATURE8"), _ALERT_MODELS):
                            alerts = db.query(model.alert_json).filter(model.capture_id == capture_id).all()
                            alert_counts[feature] = len(alerts)
                            evidence_counts[feature] = sum(_alert_has_flow_evidence(row[0]) for row in alerts)
                    detector_objects = {
                        "FEATURE3": detection_engines["feature_3"], "FEATURE4": detection_engines["feature_4"],
                        "FEATURE5": detection_engines["feature_5"], "FEATURE6": detection_engines["feature_6"],
                        "FEATURE7": detection_engines["feature_7"], "FEATURE8": detection_engines["feature_8"],
                    }
                    overview_status_keys = {
                        "FEATURE3": None, "FEATURE4": "reconnaissance", "FEATURE5": "botnet_c2",
                        "FEATURE6": "dns_detection", "FEATURE7": "encrypted_traffic",
                        "FEATURE8": "data_exfiltration_detection",
                    }
                    for feature, detector in detector_objects.items():
                        status = _detector_source_status(feature, detector)
                        overview_key = overview_status_keys[feature]
                        if overview_key:
                            fallback = replay_metrics.get(overview_key) or {}
                            if not status.get("reason"):
                                status["reason"] = fallback.get("reason")
                        feature_config = dict(configuration.get(feature, {}))
                        if f"feature_{int(feature[-1])}" not in detector_keys:
                            feature_config["state"] = "NOT_SELECTED"
                            feature_config["reason"] = "Detector stage was not requested."
                        status["evidence_linked_alerts"] = evidence_counts.get(feature, 0)
                        stage_measurements["detection_engines"][feature] = _detector_result(
                            feature, status, alert_counts.get(feature),
                            alert_commit_samples_by_feature.get(feature, []), feature_config,
                        )
                    if "ALERT_PERSISTENCE" in selected or "END_TO_END_REPLAY" in selected:
                        all_alert_count = sum(alert_counts.values())
                        stage_measurements["alert_persistence"] = _stage(
                            name="Feature 3-8 evidence-backed alert persistence", started_at=replay_started_at,
                            ended_at=replay_finished_at,
                            duration_seconds=sum(alert_commit_samples) / 1000,
                            input_records=sum(int(item.get("records_processed") or 0)
                                              for item in stage_measurements["detection_engines"].values()),
                            processed_records=len(alert_commit_samples), output_records=all_alert_count,
                            latency_samples_ms=alert_commit_samples, errors=0, drops=0,
                            state="MEASURED" if alert_commit_samples else "NO_ALERT_COMMIT",
                            reason=None if alert_commit_samples else "No detection alert was persisted; alert commit latency is unavailable.",
                        )
                    else:
                        stage_measurements["alert_persistence"] = {"state": "NOT_REQUESTED"}

                if "FEATURE11_INCIDENT_CORRELATION" in selected or "END_TO_END_REPLAY" in selected:
                    if configuration["FEATURE11"]["state"] != "CONFIGURED":
                        stage_measurements["incident_correlation"] = {
                            "state": configuration["FEATURE11"]["state"],
                            "reason": configuration["FEATURE11"].get("reason") or "Valid Feature 11 policy is required.",
                            "records_considered": None, "incidents_created": None,
                            "processing_duration_seconds": None,
                        }
                    elif not run_replay:
                        stage_measurements["incident_correlation"] = {
                            "state": "NOT_MEASURED", "reason": "No Feature 3-8 replay evidence was processed.",
                            "records_considered": None, "incidents_created": None,
                        }
                    else:
                        incident_started_at = _iso_now()
                        incident_started_ns = time.perf_counter_ns()
                        with isolated_factory() as db:
                            administrator = User(id=1, email=requested_by, full_name="Isolated benchmark administrator",
                                                 password_hash="not-used", role="admin", is_active=True)
                            incident_result = IncidentService.run_correlation(
                                db, administrator, "Authorized isolated Feature 12 benchmark correlation",
                            )
                        duration = (time.perf_counter_ns() - incident_started_ns) / 1_000_000_000
                        stage_measurements["incident_correlation"] = {
                            "state": "MEASURED", "started_at": incident_started_at, "ended_at": _iso_now(),
                            "processing_duration_seconds": duration,
                            "records_considered": incident_result.get("records_considered"),
                            "incidents_created": incident_result.get("incidents_created"),
                            "incidents_updated": incident_result.get("incidents_updated"),
                            "decisions_recorded": incident_result.get("decisions_recorded"),
                            "persistence_latency": _latency(incident_commit_samples),
                            "provenance": f"{source_classification} isolated SQLite only",
                        }

                pipeline_duration = max(0.0, (time.perf_counter_ns() - pipeline_started_ns) / 1_000_000_000)
                pipeline_records = int((replay_overview.get("metrics") or {}).get("packets_processed") or 0)
                pipeline_flow_records = int((replay_overview.get("metrics") or {}).get("flow_records_submitted") or 0)
                stage_measurements["pipeline_end_to_end"] = _stage(
                    name="Selected parser, ingestion, feature, detection and incident stages",
                    started_at=(stage_measurements.get("pcap_parser") or {}).get("started_at")
                    or (stage_measurements.get("feature1_ingestion") or {}).get("started_at")
                    or replay_started_at,
                    ended_at=_iso_now(), duration_seconds=pipeline_duration,
                    input_records=parser_processed if parser_requested else pipeline_records,
                    processed_records=pipeline_records if replay_requested else parser_processed,
                    output_records=pipeline_flow_records if replay_requested else parser_processed,
                    errors=sum(int(item.get("errors") or 0) for item in stage_measurements["detection_engines"].values()),
                    drops=int((replay_overview.get("metrics") or {}).get("flow_records_dropped") or 0),
                    state="CANCELLED" if cancelled.is_set() else "MEASURED",
                    reason=None if not cancelled.is_set() else "Cancellation was requested during the selected pipeline stages.",
                )

                if full_requested:
                    replay_metrics = replay_overview.get("metrics") or {}
                    stage_measurements["end_to_end_replay"] = _stage(
                        name="End-to-end PCAP replay through Feature 2 and requested detectors",
                        started_at=replay_started_at, ended_at=replay_finished_at,
                        duration_seconds=replay_duration,
                        input_records=int(replay_metrics.get("packets_processed") or 0),
                        processed_records=int(replay_metrics.get("packets_processed") or 0),
                        output_records=int(replay_metrics.get("flow_records_submitted") or 0),
                        latency_samples_ms=list(replay_manager._detection_handoff_latency_samples_ms)
                        if replay_manager is not None else [],
                        errors=int(replay_metrics.get("processing_errors_total") or 0),
                        drops=int(replay_metrics.get("flow_records_dropped") or 0),
                        state="MEASURED" if replay_overview.get("state") == "COMPLETED" else
                              str(replay_overview.get("state") or "NOT_MEASURED"),
                        reason=None if replay_overview.get("state") == "COMPLETED" else
                               (replay_overview.get("error") or "Replay did not complete."),
                        queue={"depth": replay_metrics.get("queue_depth_current"),
                               "peak_depth": replay_metrics.get("queue_depth_peak_sampled"),
                               "drops": replay_metrics.get("queue_drops_total"), "availability": "AVAILABLE",
                               "capacity": traffic_engine.queue.maxsize if traffic_engine is not None else None},
                        resources={
                            "cpu_thread_seconds": replay_event_loop_cpu_seconds,
                            "cpu_availability": "AVAILABLE" if replay_event_loop_cpu_seconds is not None else "UNAVAILABLE",
                            "cpu_scope": "replay asyncio event-loop thread",
                            "memory": {
                                "baseline_working_set_bytes": replay_metrics.get("process_working_set_baseline_bytes"),
                                "peak_sampled_working_set_bytes": replay_metrics.get("process_working_set_peak_sampled_bytes"),
                            },
                            "memory_availability": "AVAILABLE" if replay_metrics.get("process_working_set_peak_sampled_bytes") is not None else "UNAVAILABLE",
                            "memory_reason": None if replay_metrics.get("process_working_set_peak_sampled_bytes") is not None else "Replay manager did not collect a working-set sample.",
                        },
                    )
                    e2e_bytes = int(replay_metrics.get("bytes_processed") or 0)
                    stage_measurements["end_to_end_replay"]["processed_bytes"] = e2e_bytes if replay_duration else None
                    stage_measurements["end_to_end_replay"]["processing_megabits_per_second"] = (
                        e2e_bytes * 8 / replay_duration / 1_000_000
                        if replay_duration and replay_duration > 0 else None
                    )

                stage_measurements["feature9_inference"] = {
                    "state": "NOT_AVAILABLE", "reason": "MODEL_NOT_READY; no substitute or synthetic inference output is created.",
                }
                stage_measurements["feature10_ioc_correlation"] = {
                    "state": "NOT_MEASURED", "reason": "The incremental PCAP replay path does not run Feature 10 IOC correlation.",
                }
                stage_measurements["isolation"] = {
                    "database": "PER_RUN_TEMPORARY_SQLITE", "alerts_and_incidents_written_to_operational_database": False,
                    "models_or_production_metrics_modified": False, "temporary_capture_storage": True,
                }

    except Exception as exc:
        errors.append(f"{type(exc).__name__}: {exc}"[:1000])
        raise
    finally:
        resource_stop.set()
        sampler.join(timeout=max(1.0, sample_interval * 2))
        if isolated_engine is not None:
            isolated_engine.dispose()

    duration_seconds = max(0.0, (time.perf_counter_ns() - start_ns) / 1_000_000_000)
    cpu_seconds = max(0.0, time.process_time() - cpu_started)
    if memory_samples:
        sizes = [item[1] for item in memory_samples]
        memory_result = {"sample_count": len(sizes), "sampling_interval_ms": sample_interval * 1000,
                         "average_sampled_working_set_bytes": sum(sizes) / len(sizes),
                         "peak_sampled_working_set_bytes": max(sizes),
                         "semantics": "maximum of periodic OS working-set samples; short peaks between samples may be missed"}
    else:
        memory_result = {"sample_count": 0, "sampling_interval_ms": sample_interval * 1000,
                         "average_sampled_working_set_bytes": None, "peak_sampled_working_set_bytes": None,
                         "semantics": "UNAVAILABLE: operating-system process memory sampling returned no values"}
    replay_stage = stage_measurements.get("replay") or {}
    replay_metrics = replay_overview.get("metrics") or {}
    packet_count = int(replay_metrics.get("packets_processed") or 0)
    processed_bytes = int(replay_metrics.get("bytes_processed") or 0)
    replay_processing_seconds = replay_stage.get("duration_seconds")
    processing_seconds = (stage_measurements.get("pipeline_end_to_end") or {}).get("duration_seconds")
    processing_mbps = (processed_bytes * 8 / processing_seconds / 1_000_000
                       if processing_seconds and processing_seconds > 0 else None)
    executed_detector_stages = [name for name, data in stage_measurements["detection_engines"].items()
                                if data.get("state") == "MEASURED"]
    measured_stages = [name for name, result in stage_measurements.items()
                       if isinstance(result, dict) and result.get("state") in {"MEASURED", "COMPLETED", "COMPLETED_WITH_ERRORS", "NO_ALERT_COMMIT"}]
    required_detector_features = ("FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6", "FEATURE7", "FEATURE8")
    detector_stages_complete = all(
        configuration.get(feature, {}).get("state") == "CONFIGURED"
        and stage_measurements["detection_engines"].get(feature, {}).get("state") == "MEASURED"
        for feature in required_detector_features
    )
    alert_stage_measured = (stage_measurements.get("alert_persistence") or {}).get("state") == "MEASURED"
    incident_is_configured = configuration.get("FEATURE11", {}).get("state") == "CONFIGURED"
    incident_stage_measured = (stage_measurements.get("incident_correlation") or {}).get("state") == "MEASURED"
    end_to_end_ready = bool(
        full_requested
        and stage_measurements.get("pcap_parser", {}).get("state") == "MEASURED"
        and stage_measurements.get("feature1_ingestion", {}).get("state") == "MEASURED"
        and stage_measurements.get("feature2_extraction", {}).get("state") == "MEASURED"
        and stage_measurements.get("end_to_end_replay", {}).get("state") == "MEASURED"
        and stage_measurements.get("pipeline_end_to_end", {}).get("state") == "MEASURED"
        and detector_stages_complete and alert_stage_measured
        and incident_stage_measured
    )
    full_pipeline_blockers: list[str] = []
    if full_requested:
        for stage_name in ("pcap_parser", "feature1_ingestion", "feature2_extraction", "end_to_end_replay"):
            stage_state = (stage_measurements.get(stage_name) or {}).get("state")
            if stage_state != "MEASURED":
                full_pipeline_blockers.append(f"{stage_name}: {stage_state or 'NOT_MEASURED'}.")
        for feature in required_detector_features:
            stage = stage_measurements["detection_engines"].get(feature) or {}
            if configuration.get(feature, {}).get("state") != "CONFIGURED":
                full_pipeline_blockers.append(
                    f"{feature}: {configuration.get(feature, {}).get('state', 'UNCONFIGURED')} configuration."
                )
            elif stage.get("state") != "MEASURED":
                full_pipeline_blockers.append(f"{feature}: {stage.get('state', 'NOT_MEASURED')}.")
        if not alert_stage_measured:
            full_pipeline_blockers.append(
                (stage_measurements.get("alert_persistence") or {}).get("reason")
                or "Alert persistence was not measured."
            )
        if not incident_is_configured:
            full_pipeline_blockers.append("FEATURE11: no valid saved incident-correlation policy was available.")
        elif not incident_stage_measured:
            full_pipeline_blockers.append("FEATURE11: incident correlation did not complete.")
    workload_details = {**generated_metadata, "workload_id": workload_id,
                        "source_mode": source_classification}
    if profile_model is not None:
        workload_details.update({"random_seed": profile_model.random_seed,
                                 "flow_count_requested": profile_model.flow_count,
                                 "packets_per_flow": profile_model.packets_per_flow})
    else:
        workload_details["packets_processed_by_parser"] = stage_measurements.get("pcap_parser", {}).get("processed_records")
    results = {
        "workload": workload_details,
        "configuration_snapshots": {feature: {key: value for key, value in item.items() if key != "payload"}
                                    for feature, item in configuration.items()},
        "stages": stage_measurements,
        "stage_coverage": {
            "requested_stages": list(request_json.get("stages") or []),
            "measured_stages": measured_stages,
            "configured_detector_stages_processed": executed_detector_stages,
            "end_to_end_status": "MEASURED" if end_to_end_ready else "PARTIAL_OR_NOT_REQUESTED",
            "full_pipeline_claim_allowed": end_to_end_ready,
            "full_pipeline_blockers": full_pipeline_blockers,
            "not_measured": {
                "FEATURE9_INFERENCE": "MODEL_NOT_READY; no substitute model was used.",
                "FEATURE10_IOC_CORRELATION": "The existing PCAP replay path does not call Feature 10.",
                "PHYSICAL_NETWORK_THROUGHPUT": "Offline file processing does not measure NIC line rate.",
                "CAPTURE_TIMESTAMP_TO_ALERT_LATENCY": "Synthetic capture timestamps are historical fixture timestamps and cannot be compared to current persistence wall time.",
                "DATABASE_WAIT_TIME_PER_STAGE": "Stage-specific database wait is not exposed by all detector services; measured alert and incident commit samples are reported separately.",
            },
        },
        "end_to_end": {
            "state": "MEASURED" if end_to_end_ready else "PARTIAL_OR_NOT_REQUESTED",
            "duration_seconds": processing_seconds,
            "packets_processed": packet_count if end_to_end_ready else None,
            "processed_bytes": processed_bytes if end_to_end_ready else None,
            "processing_packets_per_second": packet_count / processing_seconds
            if end_to_end_ready and processing_seconds and processing_seconds > 0 else None,
            "processing_megabits_per_second": processing_mbps if end_to_end_ready else None,
            "alerts_persisted": sum(int(item.get("alerts_persisted") or 0)
                                     for item in stage_measurements["detection_engines"].values()) if end_to_end_ready else None,
            "incidents_created": (stage_measurements.get("incident_correlation") or {}).get("incidents_created"),
            "capture_time_rate": None,
            "replay_duration_seconds": replay_processing_seconds,
            "capture_time_rate_reason": ("Synthetic workload timestamp span is reported in workload metadata; processing time uses monotonic wall time."
                                         if is_synthetic else
                                         "Capture-time rate is unavailable until timestamp-span aggregation is measured independently."),
        },
        "resources": {"cpu_process_seconds": cpu_seconds, "cpu_scope": "whole process CPU clock; concurrent API service threads may contribute",
                      "process_working_set": memory_result},
        "proposal_targets": {
            "flows_per_second_15000": {
                "requested_workload_rate": None,
                "actual_input_flows_per_second": (
                    stage_measurements.get("replay", {}).get("output_records") / processing_seconds
                    if stage_measurements.get("replay", {}).get("output_records") is not None
                    and processing_seconds and processing_seconds > 0 else None
                ),
                "actual_processed_flows_per_second": (stage_measurements.get("replay", {}).get("output_records") / processing_seconds
                                                       if end_to_end_ready else None),
                "successfully_processed_flows": (stage_measurements.get("replay", {}).get("output_records") if end_to_end_ready else None),
                "target": 15_000, "status": "NOT_MEASURED" if not end_to_end_ready else
                          "REACHED" if (stage_measurements.get("replay", {}).get("throughput_records_per_second") or 0) >= 15_000 else "BELOW_TARGET",
            },
            "processing_100_mbps": {
                "processed_bytes": processed_bytes if end_to_end_ready else None,
                "processing_duration_seconds": replay_stage.get("duration_seconds") if end_to_end_ready else None,
                "measured_mbps": processing_mbps if end_to_end_ready else None,
                "throughput_kind": "OFFLINE_PROCESSING_THROUGHPUT",
                "target": 100, "status": "NOT_MEASURED" if not end_to_end_ready else
                          "REACHED" if (processing_mbps or 0) >= 100 else "BELOW_TARGET",
            },
            "physical_nic_line_rate": {"status": "NOT_MEASURED", "reason": "No physical interface rate was measured."},
        },
        "provenance": {
            "capture_id": capture_id, "workload_source": source_classification,
            "capture_sha256": file_hash, "capture_format": capture_format,
            "network_access": "NONE", "packet_transmission": "NONE", "detector_alerts_isolated": True,
            "protected_network_configuration": generated_metadata.get("protected_direction_configuration"),
        },
        "processing_errors": errors,
        "warnings": warnings,
    }
    return {"state": "CANCELLED" if cancelled.is_set() else "COMPLETED", "results": results,
            "errors": errors, "warnings": warnings, "provenance": results["provenance"]}


def _sample_process_memory() -> tuple[int | None, str]:
    from app.services.performance_evaluation import _memory_snapshot
    return _memory_snapshot()

