"""Bounded, administrator-triggered Feature 12 measurements and isolated offline pipelines."""
from __future__ import annotations

import hashlib
import json
import platform
import os
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.ai_ml import AiMlAssessment, AiMlModelRegistry
from app.models.botnet_detection import BotnetDetectionAlert, BotnetDetectionConfig
from app.models.ddos_detection import DdosDetectionAlert, DdosDetectionConfig
from app.models.dns_detection import DnsDetectionAlert, DnsDetectionConfig
from app.models.encrypted_traffic import EncryptedTrafficAlert, EncryptedTrafficObservation, EncryptedTrafficConfig
from app.models.exfiltration_detection import ExfiltrationDetectionAlert, ExfiltrationFlowObservation, ExfiltrationDetectionRun, ExfiltrationDetectionConfig
from app.models.incident_management import IncidentCorrelationPolicy, IncidentEvidence, ManagedIncident
from app.models.performance_evaluation import PerformanceBenchmarkConfiguration, PerformanceBenchmarkRun
from app.models.recon_detection import ReconDetectionAlert, ReconDetectionConfig
from app.models.threat_intelligence_ioc import ThreatIntelCorrelationJob
from app.models.traffic_capture import TrafficCapture
from app.schemas.performance_evaluation import BenchmarkConfigurationPayload, BenchmarkStartRequest
from app.services.realtime.manager import live_capture
from app.services.unidirectional.replay import pcap_replay
from app.services.unidirectional import ingestion
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import classify_packet_direction, get_protected_network_configuration
from app.services.performance_workload import build_synthetic_workload


_MAX_PROGRESS_WRITES_PER_RUN = 100


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def _measure(value: Any, unit: str, *, reason: str | None = None, availability: str | None = None) -> dict[str, Any]:
    state = availability or ("AVAILABLE" if value is not None else "UNAVAILABLE")
    return {"value": value, "unit": unit, "availability": state, "reason": reason}


def _unavailable(unit: str, reason: str) -> dict[str, Any]:
    return _measure(None, unit, reason=reason, availability="UNAVAILABLE")


def _quantile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def latency_summary(values: Iterable[float], minimum_percentile_samples: int = 20) -> dict[str, Any]:
    samples = [float(item) for item in values]
    if not samples:
        empty = _unavailable("ms", "No stage timing samples were recorded.")
        return {"sample_count": 0, "minimum": empty, "mean": empty, "median": empty,
                "p95": empty, "p99": empty, "maximum": empty}
    result = {
        "sample_count": len(samples),
        "minimum": _measure(min(samples), "ms"),
        "mean": _measure(statistics.fmean(samples), "ms"),
        "median": _measure(statistics.median(samples), "ms"),
        "p50": _measure(statistics.median(samples), "ms"),
        "maximum": _measure(max(samples), "ms"),
    }
    if len(samples) < minimum_percentile_samples:
        insufficient = _measure(None, "ms", reason=f"At least {minimum_percentile_samples} samples are required for percentiles.", availability="INSUFFICIENT_SAMPLES")
        result.update({"p95": insufficient, "p99": insufficient})
    else:
        result["p95"] = _measure(_quantile(samples, 0.95), "ms")
        result["p99"] = _measure(_quantile(samples, 0.99), "ms")
    return result


def throughput_metrics(packet_count: int, byte_count: int | None, elapsed_seconds: float) -> dict[str, Any]:
    duration = elapsed_seconds if elapsed_seconds > 0 else None
    if duration is None:
        reason = "Monotonic processing duration was zero or unavailable."
        return {
            "successfully_processed_packets": _measure(packet_count, "packets"),
            "successfully_processed_bytes": _measure(byte_count, "bytes", reason="Processed byte count is unavailable." if byte_count is None else None),
            "processing_duration_seconds": _unavailable("s", reason),
            "processing_packets_per_second": _unavailable("packets/s", reason),
            "processing_bytes_per_second": _unavailable("bytes/s", reason),
            "processing_megabits_per_second": _unavailable("Mbps", reason),
        }
    return {
        "successfully_processed_packets": _measure(packet_count, "packets"),
        "successfully_processed_bytes": _measure(byte_count, "bytes", reason="No processed-byte counter is exposed for this source." if byte_count is None else None),
        "processing_duration_seconds": _measure(duration, "s"),
        "processing_packets_per_second": _measure(packet_count / duration, "packets/s"),
        "processing_bytes_per_second": _measure(byte_count / duration, "bytes/s") if byte_count is not None else _unavailable("bytes/s", "No processed-byte counter is exposed for this source."),
        "processing_megabits_per_second": _measure(byte_count * 8 / duration / 1_000_000, "Mbps") if byte_count is not None else _unavailable("Mbps", "No processed-byte counter is exposed for this source."),
    }


def flow_throughput_metrics(flow_count: int | None, elapsed_seconds: float) -> dict[str, Any]:
    if flow_count is None:
        return {"flows_processed": _unavailable("flows", "Feature 2 flow output was not selected or exposed."),
                "processing_flows_per_second": _unavailable("flows/s", "Feature 2 flow output was not selected or exposed.")}
    if elapsed_seconds <= 0:
        reason = "Monotonic processing duration was zero or unavailable."
        return {"flows_processed": _measure(flow_count, "flows"),
                "processing_flows_per_second": _unavailable("flows/s", reason)}
    return {"flows_processed": _measure(flow_count, "flows"),
            "processing_flows_per_second": _measure(flow_count / elapsed_seconds, "flows/s")}


def _proposal_target(measurement: dict[str, Any], target: float, unit: str) -> dict[str, Any]:
    value = measurement.get("value") if isinstance(measurement, dict) else None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return {"target": target, "unit": unit, "status": "NOT_MEASURED", "measured": None,
                "reason": measurement.get("reason") if isinstance(measurement, dict) else "Measurement unavailable."}
    return {"target": target, "unit": unit,
            "status": "MEETS_OR_EXCEEDS" if value >= target else "BELOW_TARGET", "measured": value,
            "reason": "Processing measurement; not physical NIC line-rate or live-sensor evidence." if unit == "Mbps" else None}


def capture_rate_metrics(packet_count: int, byte_count: int, timestamps: list[float], source: str) -> dict[str, Any]:
    if len(timestamps) < 2:
        reason = "Fewer than two valid packet capture timestamps were observed."
        return {"timestamp_source": source, "duration_seconds": _unavailable("s", reason),
                "packets_per_second": _unavailable("packets/s", reason),
                "bytes_per_second": _unavailable("bytes/s", reason)}
    duration = max(timestamps) - min(timestamps)
    if duration <= 0:
        reason = "Capture timestamp span is zero or invalid."
        return {"timestamp_source": source, "duration_seconds": _unavailable("s", reason),
                "packets_per_second": _unavailable("packets/s", reason),
                "bytes_per_second": _unavailable("bytes/s", reason)}
    return {"timestamp_source": source, "duration_seconds": _measure(duration, "s"),
            "packets_per_second": _measure(packet_count / duration, "packets/s"),
            "bytes_per_second": _measure(byte_count / duration, "bytes/s")}


def _timestamp_epoch(value: Any) -> float | None:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        if isinstance(value, datetime):
            parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        elif isinstance(value, str):
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            return None
        return parsed.astimezone(timezone.utc).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _environment() -> dict[str, Any]:
    try:
        repository_root = Path(__file__).resolve().parents[3]
        revision = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=repository_root,
            capture_output=True, text=True, timeout=1, check=False,
        ).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        revision = None
    available_ram, ram_source = _system_memory_available()
    return {"platform": platform.platform(), "system": platform.system(), "machine": platform.machine(),
            "python": platform.python_version(), "logical_cpu_count": os.cpu_count(),
            "cpu_model": platform.processor() or None,
            "system_available_ram_bytes": available_ram,
            "system_available_ram_unavailable_reason": ram_source if available_ram is None else None,
            "application_revision": revision, "cpu_measurement_scope": "benchmark worker thread, normalized to one logical CPU"}


def _memory_snapshot() -> tuple[int | None, str]:
    try:
        if platform.system() == "Windows":
            import ctypes

            class MemoryCounters(ctypes.Structure):
                _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
            value = MemoryCounters(); value.cb = ctypes.sizeof(value)
            get_process = ctypes.windll.kernel32.GetCurrentProcess
            get_process.restype = ctypes.c_void_p
            get_memory = ctypes.windll.psapi.GetProcessMemoryInfo
            get_memory.argtypes = [ctypes.c_void_p, ctypes.POINTER(MemoryCounters), ctypes.c_ulong]
            get_memory.restype = ctypes.c_int
            if get_memory(get_process(), ctypes.byref(value), ctypes.sizeof(value)):
                return int(value.WorkingSetSize), "Windows PSAPI process working set"
        elif platform.system() == "Linux":
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024, "Linux /proc/self/status VmRSS"
        elif platform.system() == "Darwin":
            import resource
            return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss), "macOS process peak RSS (not current working set)"
    except (OSError, AttributeError, ValueError, OverflowError, ImportError):
        pass
    return None, f"Process memory measurement is unavailable on {platform.system() or 'this platform'}."


def _system_memory_available() -> tuple[int | None, str]:
    try:
        if platform.system() == "Linux":
            for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024, "Linux /proc/meminfo MemAvailable"
        elif platform.system() == "Windows":
            import ctypes

            class MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            value = MemoryStatus(); value.dwLength = ctypes.sizeof(value)
            get_memory_status = ctypes.windll.kernel32.GlobalMemoryStatusEx
            get_memory_status.argtypes = [ctypes.POINTER(MemoryStatus)]
            get_memory_status.restype = ctypes.c_int
            if get_memory_status(ctypes.byref(value)):
                return int(value.ullAvailPhys), "Windows GlobalMemoryStatusEx"
    except (OSError, AttributeError, ValueError):
        pass
    return None, f"System available memory measurement is unavailable on {platform.system() or 'this platform'}."


def _latency_payload(samples: dict[str, list[float]]) -> dict[str, Any]:
    return {stage: latency_summary(values) for stage, values in samples.items()}


def _stage_throughput(sample_count: int, stage_duration_ms: float, byte_count: int | None = None) -> dict[str, Any]:
    if stage_duration_ms <= 0:
        reason = "No positive monotonic stage duration was recorded."
        return {"records_processed": _measure(sample_count, "records"),
                "duration": _unavailable("ms", reason),
                "records_per_second": _unavailable("records/s", reason),
                "megabits_per_second": _unavailable("Mbps", reason)}
    seconds = stage_duration_ms / 1000
    return {"records_processed": _measure(sample_count, "records"),
            "duration": _measure(stage_duration_ms, "ms"),
            "records_per_second": _measure(sample_count / seconds, "records/s"),
            "megabits_per_second": _measure(byte_count * 8 / seconds / 1_000_000, "Mbps") if byte_count is not None else _unavailable("Mbps", "Processed stage bytes were not separately counted.")}


def _db_duration_metric(value: float | None, reason: str) -> dict[str, Any]:
    return _measure(value, "ms") if value is not None else _unavailable("ms", reason)


def _unavailable_throughput(reason: str) -> dict[str, Any]:
    return {
        "successfully_processed_packets": _unavailable("packets", reason),
        "successfully_processed_bytes": _unavailable("bytes", reason),
        "processing_duration_seconds": _unavailable("s", reason),
        "processing_packets_per_second": _unavailable("packets/s", reason),
        "processing_bytes_per_second": _unavailable("bytes/s", reason),
        "processing_megabits_per_second": _unavailable("Mbps", reason),
    }


def capture_feature_metrics(db: Session, capture_id: str, maximum_samples: int) -> dict[str, Any]:
    """Read source-specific stored counts and only persisted timings with matching provenance."""
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        return {f"FEATURE{number}": {"state": "UNAVAILABLE", "reason": "Capture metadata was not found."}
                for number in range(1, 12)}
    output: dict[str, Any] = {
        "FEATURE1": {"state": "AVAILABLE", "source": "traffic_captures", "packets_parsed": capture.packet_count,
                     "bytes_parsed": capture.byte_count, "metadata_records_retained": capture.packet_metadata_count,
                     "metadata_truncated": capture.packet_metadata_truncated, "flows_retained": capture.flow_count,
                     "ingestion_errors": capture.error_count, "parser_duration": _unavailable("ms", "Monotonic parser duration is not persisted by Feature 1.")},
        "FEATURE2": {"state": "AVAILABLE" if capture.flow_summaries else "UNAVAILABLE",
                     "source": "persisted capture flow_summaries", "flows_extracted": capture.flow_count if capture.flow_summaries else None,
                     "extraction_duration": _unavailable("ms", "Monotonic extraction duration is not persisted by Feature 2.")},
    }
    alert_models = [
        ("FEATURE3", DdosDetectionAlert), ("FEATURE4", ReconDetectionAlert),
        ("FEATURE5", BotnetDetectionAlert), ("FEATURE6", DnsDetectionAlert),
        ("FEATURE7", EncryptedTrafficAlert), ("FEATURE8", ExfiltrationDetectionAlert),
    ]
    for feature, model in alert_models:
        count = db.query(func.count(model.id)).filter(model.capture_id == capture_id).scalar()
        output[feature] = {"state": "AVAILABLE" if count else "NO_MATCHING_RUN_DATA", "source": model.__tablename__,
                           "alerts_persisted": int(count or 0),
                           "evaluation_duration": _unavailable("ms", "This feature does not persist monotonic per-capture evaluation samples.")}
    encrypted_observations = db.query(func.count(EncryptedTrafficObservation.id)).filter(
        EncryptedTrafficObservation.capture_id == capture_id,
    ).scalar()
    output["FEATURE7"] = {**output["FEATURE7"], "encrypted_metadata_observations": int(encrypted_observations or 0),
                           "tls_quic_processing_duration": _unavailable("ms", "Feature 7 does not persist monotonic per-capture extraction samples.")}
    exfiltration_flows = db.query(func.count(ExfiltrationFlowObservation.id)).filter(
        ExfiltrationFlowObservation.capture_id == capture_id,
    ).scalar()
    exfiltration_runs = db.query(ExfiltrationDetectionRun).filter(
        ExfiltrationDetectionRun.capture_id == capture_id,
    ).all()
    output["FEATURE8"] = {**output["FEATURE8"], "flows_evaluated": int(exfiltration_flows or 0),
                           "detection_runs": len(exfiltration_runs),
                           "evaluation_duration": _unavailable("ms", "Feature 8 does not persist monotonic per-capture evaluation samples.")}
    assessments = db.query(AiMlAssessment).filter(AiMlAssessment.capture_id == capture_id).order_by(
        AiMlAssessment.created_at.asc(), AiMlAssessment.assessment_id.asc(),
    ).limit(maximum_samples + 1).all()
    assessment_truncated = len(assessments) > maximum_samples
    assessments = assessments[:maximum_samples]
    inference_samples = [float(row.result_json["inference_latency_ms"]) for row in assessments
                         if isinstance(row.result_json, dict) and isinstance(row.result_json.get("inference_latency_ms"), (int, float))]
    active_models = db.query(AiMlModelRegistry).filter(AiMlModelRegistry.status == "ACTIVE").all()
    output["FEATURE9"] = {"state": "AVAILABLE" if assessments else "NO_MATCHING_RUN_DATA",
                           "assessments": len(assessments), "assessment_count_total": db.query(func.count(AiMlAssessment.assessment_id)).filter(AiMlAssessment.capture_id == capture_id).scalar() or 0,
                           "latency_samples_truncated": assessment_truncated,
                           "model_versions": sorted({f"{row.model_id}:{row.model_version}" for row in assessments}),
                           "active_promoted_models": [{"model_id": row.model_id, "version": row.model_version} for row in active_models],
                           "inference_latency": latency_summary(inference_samples) if inference_samples else _unavailable("ms", "No persisted inference latency samples for this capture.")}
    from app.models.threat_intelligence_ioc import ThreatIntelCorrelationJob
    ti_jobs = db.query(ThreatIntelCorrelationJob).filter(ThreatIntelCorrelationJob.capture_id == capture_id).all()
    output["FEATURE10"] = {"state": "AVAILABLE" if ti_jobs else "NO_MATCHING_RUN_DATA", "correlation_jobs": len(ti_jobs),
                           "observations_evaluated": sum(row.observations_evaluated for row in ti_jobs),
                           "matched_fields": sum(row.matches + row.expired_matches for row in ti_jobs),
                           "unmatched_fields": sum(row.no_matches for row in ti_jobs),
                           "correlation_duration": _unavailable("ms", "Feature 10 job timestamps use wall-clock time, not a monotonic duration.")}
    incident_ids = [row[0] for row in db.query(IncidentEvidence.incident_id).filter(
        IncidentEvidence.capture_id == capture_id,
    ).distinct().limit(maximum_samples + 1).all()]
    output["FEATURE11"] = {"state": "AVAILABLE" if incident_ids else "NO_MATCHING_RUN_DATA",
                           "incidents_with_capture_evidence": db.query(func.count(ManagedIncident.incident_id)).filter(
                               ManagedIncident.incident_id.in_(incident_ids), ManagedIncident.merged_into_incident_id.is_(None),
                           ).scalar() if incident_ids else 0,
                           "correlation_duration": _unavailable("ms", "Feature 11 does not persist monotonic run-duration samples.")}
    return output


def _feature_unavailable(feature_code: str, reason: str) -> dict[str, Any]:
    return {"feature_code": feature_code, "state": "UNAVAILABLE", "reason": reason,
            "measurement": _unavailable("ms", reason)}


def _active_detection_workers() -> list[str]:
    """Inspect existing task handles without querying metrics or starting engines."""
    from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
    from app.services.unidirectional.botnet_detection import botnet_detection_engine
    from app.services.unidirectional.ddos_detection import ddos_detection_engine
    from app.services.unidirectional.dns_detection import dns_detection_engine
    from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
    from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
    from app.services.unidirectional.recon_detection import recon_detection_engine

    handles = {
        "FEATURE3": ddos_detection_engine._worker_task,
        "FEATURE4": recon_detection_engine._worker_task,
        "FEATURE5": botnet_detection_engine._worker_task,
        "FEATURE6": dns_detection_engine._worker_task,
        "FEATURE7": encrypted_traffic_engine._task,
        "FEATURE8": exfiltration_detection_engine._task,
        "FEATURE9": hybrid_ai_ml_engine._worker_task,
    }
    return [feature for feature, task in handles.items() if task is not None and not task.done()]


def _pipeline_configuration_snapshots(db: Session) -> dict[str, Any]:
    models = {
        "FEATURE3": DdosDetectionConfig, "FEATURE4": ReconDetectionConfig,
        "FEATURE5": BotnetDetectionConfig, "FEATURE6": DnsDetectionConfig,
        "FEATURE7": EncryptedTrafficConfig, "FEATURE8": ExfiltrationDetectionConfig,
        "FEATURE11": IncidentCorrelationPolicy,
    }
    snapshots: dict[str, Any] = {}
    for feature, model in models.items():
        row = db.get(model, 1)
        if row is None:
            continue
        payload = row.payload
        snapshots[feature] = {
            "version": row.version, "payload": payload, "updated_by": row.updated_by,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "sha256": hashlib.sha256(json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")).hexdigest(),
        }
    return snapshots


class PerformanceCoordinator:
    def __init__(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sih-performance")
        self._lock = threading.RLock()
        self._cancel: dict[str, threading.Event] = {}
        self._upload_directories: dict[str, tempfile.TemporaryDirectory[str]] = {}
        self._closed = False

    def active_run_id(self) -> str | None:
        with self._lock:
            return next(iter(self._cancel), None)

    def submit(self, run_id: str) -> bool:
        with self._lock:
            if self._closed or self._cancel:
                return False
            event = threading.Event()
            self._cancel[run_id] = event
            try:
                self._executor.submit(self._execute, run_id, event)
            except RuntimeError:
                self._cancel.pop(run_id, None)
                return False
            return True

    def cancel(self, run_id: str) -> bool:
        with self._lock:
            event = self._cancel.get(run_id)
            if event is None:
                return False
            event.set()
            return True

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            events = list(self._cancel.values())
        for event in events:
            event.set()
        self._executor.shutdown(wait=True, cancel_futures=False)

    @staticmethod
    def recover_interrupted_runs(db: Session) -> int:
        """Fail closed on persisted work left queued/running by a prior process."""
        rows = db.query(PerformanceBenchmarkRun).filter(
            PerformanceBenchmarkRun.state.in_(("QUEUED", "RUNNING")),
        ).all()
        if not rows:
            return 0
        now = _utcnow()
        for row in rows:
            row.state = "FAILED"
            row.errors = [*(row.errors or []), "Benchmark worker was interrupted by application shutdown or process restart; the run was not resumed."]
            row.warnings = [*(row.warnings or []), "Partial measurements, if present, must not be treated as a completed run."]
            row.completed_at = now
            row.updated_at = now
            row.progress = {**(row.progress or {}), "phase": "FAILED", "updated_at": _iso(now)}
        db.commit()
        return len(rows)

    @staticmethod
    def _progress(db: Session, run: PerformanceBenchmarkRun, done: int, total: int, phase: str) -> None:
        run.progress = {"phase": phase, "records_processed": done, "records_total": total,
                        "percent": round(done * 100 / total, 2) if total else None, "updated_at": _iso(_utcnow())}
        run.updated_at = _utcnow()
        db.commit()

    def _execute_pipeline_benchmark(self, run_id: str, cancelled: threading.Event) -> None:
        db = SessionLocal()
        try:
            run = db.get(PerformanceBenchmarkRun, run_id)
            if run is None:
                return
            run.state = "RUNNING"
            run.started_at = _utcnow()
            run.progress = {"phase": ("VALIDATING_UPLOADED_CAPTURE" if run.source_classification == "REAL_PCAP_PIPELINE"
                                      else "GENERATING_SYNTHETIC_CAPTURE"), "records_processed": 0,
                            "records_total": run.request_json.get("record_limit"), "percent": 0}
            request_json = dict(run.request_json)
            capture_id = run.capture_id or uuid.uuid4().hex
            requested_by = run.requested_by
            duration_limit = int(run.request_json["duration_seconds"])
            config = BenchmarkConfigurationPayload.model_validate(run.request_json["configuration"])
            run.capture_id = capture_id
            run.provenance = {**(run.provenance or {}), "capture_id": capture_id,
                              "detector_configuration_versions": {
                                  feature: {"version": value.get("version"), "sha256": value.get("sha256")}
                                  for feature, value in (request_json.get("detector_configuration_snapshots") or {}).items()
                              }}
            run.updated_at = _utcnow()
            db.commit()
        finally:
            db.close()

        try:
            from app.services.performance_pipeline import execute_pipeline_benchmark
            outcome = execute_pipeline_benchmark(
                run_id=run_id, capture_id=capture_id, requested_by=requested_by,
                request_json=request_json, cancelled=cancelled,
                maximum_duration_seconds=min(duration_limit, config.maximum_duration_seconds),
                maximum_capture_bytes=int(settings.max_pcap_size_bytes),
            )
            final_state = outcome.get("state") or "COMPLETED"
        except Exception as exc:
            outcome = {"results": None, "errors": [f"{type(exc).__name__}: {exc}"[:1000]],
                       "warnings": [], "provenance": {}}
            final_state = "FAILED"

        db = SessionLocal()
        try:
            run = db.get(PerformanceBenchmarkRun, run_id)
            if run is None:
                return
            completed_at = _utcnow()
            request_json = dict(run.request_json or {})
            for private_key in ("_uploaded_capture_path", "_uploaded_capture_file_name",
                                "_uploaded_capture_sha256", "_uploaded_capture_size_bytes"):
                request_json.pop(private_key, None)
            run.request_json = request_json
            run.state = final_state
            run.cancelled = final_state == "CANCELLED"
            run.results = outcome.get("results")
            run.errors = list(outcome.get("errors") or [])
            run.warnings = list(outcome.get("warnings") or [])
            run.provenance = {**(run.provenance or {}), **(outcome.get("provenance") or {})}
            run.completed_at = completed_at
            run.updated_at = completed_at
            run.progress = {"phase": final_state,
                            "records_processed": (run.results or {}).get("end_to_end", {}).get("packets_processed"),
                            "records_total": run.request_json.get("record_limit"),
                            "percent": 100 if final_state in {"COMPLETED", "CANCELLED", "FAILED"} else None,
                            "updated_at": _iso(completed_at)}
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _execute(self, run_id: str, cancelled: threading.Event) -> None:
        db = SessionLocal()
        pipeline_run = db.get(PerformanceBenchmarkRun, run_id)
        is_pipeline_run = pipeline_run is not None and pipeline_run.source_classification in {
            "SYNTHETIC_PIPELINE_BENCHMARK", "REAL_PCAP_PIPELINE",
        }
        db.close()
        if is_pipeline_run:
            try:
                self._execute_pipeline_benchmark(run_id, cancelled)
            finally:
                with self._lock:
                    self._cancel.pop(run_id, None)
                    upload_directory = self._upload_directories.pop(run_id, None)
                if upload_directory is not None:
                    upload_directory.cleanup()
            return
        db = SessionLocal()
        try:
            run = db.get(PerformanceBenchmarkRun, run_id)
            if run is None:
                return
            config = BenchmarkConfigurationPayload.model_validate(run.request_json["configuration"])
            run.state = "RUNNING"
            run.started_at = _utcnow()
            run.progress = {"phase": "STARTING", "records_processed": 0, "records_total": run.request_json["record_limit"], "percent": 0}
            db.commit()
            wall_start_ns = time.perf_counter_ns()
            thread_cpu_start = time.thread_time()
            memory_start, memory_method = _memory_snapshot()
            system_memory_start, system_memory_start_method = _system_memory_available()
            memory_peak = memory_start
            memory_samples = int(memory_start is not None)
            memory_sample_total = memory_start or 0
            next_memory_sample = time.perf_counter() + config.resource_sample_interval_ms / 1000
            max_duration_ns = int(run.request_json["duration_seconds"] * 1_000_000_000)
            deadline_ns = wall_start_ns + max_duration_ns
            record_limit = run.request_json["record_limit"]
            packet_count = byte_count = processing_errors = 0
            extraction_samples: list[float] = []
            metadata_read_samples: list[float] = []
            capture_timestamps: list[float] = []
            errors: list[str] = []
            warnings = list(run.warnings or [])
            query_ms = run.provenance.get("capture_lookup_ms")
            feature_outputs: dict[str, Any] = {}
            synthetic_workload: dict[str, Any] | None = None
            synthetic_packets: list[dict[str, Any]] | None = None
            processed_flow_count: int | None = None
            feature2_flow_drops: dict[str, Any] = _unavailable("flows", "Feature 2 flow-state drops were not measured.")
            input_digest = hashlib.sha256()
            progress_persistence_count = 0
            capture_ref = run.capture_id
            extractor = None
            selected_stages = set(run.stages)
            feature2_enabled = "FEATURE2_EXTRACTION" in selected_stages
            snapshot_only = selected_stages == {"EXISTING_RUNTIME_METRICS"}
            capture = db.get(TrafficCapture, capture_ref) if capture_ref and run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"} else None
            if run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"} and capture is None:
                raise RuntimeError("Completed capture metadata disappeared before the benchmark started.")
            if feature2_enabled:
                protected = get_protected_network_configuration()
                extractor = StreamingFeatureExtractor(
                    capture_ref, window_seconds=settings.pcap_feature_window_seconds,
                    max_flows=max(1, min(settings.pcap_feature_flow_state_limit, record_limit)),
                    max_window_packets=max(1, min(settings.pcap_feature_window_packet_limit, record_limit)),
                    direction_classification_status=protected.status,
                )

            total_records = record_limit
            if capture is not None:
                if snapshot_only:
                    total_records = 0
                    warnings.append("Existing Feature 3–11 metrics were snapshotted; no packet metadata was reprocessed.")
                else:
                    total_records = min(record_limit, capture.packet_metadata_count)
                    if capture.packet_metadata_truncated or total_records < capture.packet_count:
                        warnings.append("Input contains only retained packet metadata; original capture records may be truncated.")
            last_progress = 0
            if run.source_classification == "LIVE_CAPTURE":
                result = self._sample_live(db, run, cancelled, config, deadline_ns, wall_start_ns)
                processing_wall_seconds = result["duration_seconds"]
                packet_count = result["packets_validated"]
                processing_errors = max(0, result["packets_processed"] - result["packets_validated"])
                total_records = result["records_expected"]
                byte_count = None
                feature_outputs = result["live_metrics"]
                progress_persistence_count = result["progress_persistence_count"]
                memory_start = result["process_memory_start"]
                memory_peak = result["process_memory_peak"]
                memory_end = result["process_memory_end"]
                memory_samples = result["memory_sample_count"]
                memory_sample_total = result["process_memory_sample_total_bytes"]
                memory_method = result["memory_method"]
                memory_end_method = result["memory_method"]
            elif run.source_classification in {"SYNTHETIC_FIXTURE", "SYNTHETIC_BENCHMARK"}:
                if run.source_classification == "SYNTHETIC_BENCHMARK":
                    from app.schemas.performance_evaluation import SyntheticWorkloadPayload

                    profile = SyntheticWorkloadPayload.model_validate(run.request_json["synthetic_workload"])
                    synthetic_packets, synthetic_workload = build_synthetic_workload(profile)
                    if len(synthetic_packets) != record_limit:
                        raise RuntimeError("Generated workload count does not match the validated request record_limit.")
                    input_digest.update(synthetic_workload["input_sha256"].encode("ascii"))
                    if profile.warmup_records:
                        warmup_extractor = StreamingFeatureExtractor(
                            f"{run_id}-warmup", max_flows=min(profile.flow_count, settings.pcap_feature_flow_state_limit),
                            max_window_packets=max(1, min(profile.warmup_records, settings.pcap_feature_window_packet_limit)),
                            direction_classification_status="NOT_CONFIGURED",
                        )
                        warmup_start_ns = time.perf_counter_ns()
                        for packet in synthetic_packets[:profile.warmup_records]:
                            warmup_extractor.consume(packet)
                        synthetic_workload["warmup_duration_seconds"] = (time.perf_counter_ns() - warmup_start_ns) / 1_000_000_000
                    else:
                        synthetic_workload["warmup_duration_seconds"] = 0.0
                    synthetic_workload["warmup_records"] = profile.warmup_records
                    extractor = StreamingFeatureExtractor(
                        f"{run_id}-measurement", max_flows=min(profile.flow_count, settings.pcap_feature_flow_state_limit),
                        max_window_packets=max(1, min(record_limit, settings.pcap_feature_window_packet_limit)),
                        direction_classification_status="NOT_CONFIGURED",
                    )
                    total_records = record_limit
                    # Input generation and warm-up are recorded separately from timed extraction.
                    wall_start_ns = time.perf_counter_ns()
                    thread_cpu_start = time.thread_time()
                    deadline_ns = wall_start_ns + max_duration_ns
                    memory_start, memory_method = _memory_snapshot()
                    system_memory_start, system_memory_start_method = _system_memory_available()
                    memory_peak = memory_start
                    memory_samples = int(memory_start is not None)
                    memory_sample_total = memory_start or 0
                    next_memory_sample = time.perf_counter() + config.resource_sample_interval_ms / 1000
                timestamp_base = 1_700_000_000.0
                if synthetic_packets is None:
                    synthetic_packets = []
                    for index in range(record_limit):
                        synthetic_packets.append({
                            "flow_id": f"fixture-flow-{index % min(record_limit, 257)}",
                            "timestamp": timestamp_base + index / 1000,
                            "source_ip": f"192.0.2.{1 + index % 250}",
                            "destination_ip": f"198.51.100.{1 + index % 250}",
                            "source_port": 1024 + index % 50_000, "destination_port": 443,
                            "protocol": "TCP", "packet_size_bytes": 64 + index % 1400,
                            "tcp_flags": "PA", "direction": "UNKNOWN",
                        })
                for index, packet in enumerate(synthetic_packets):
                    if cancelled.is_set() or time.perf_counter_ns() >= deadline_ns:
                        break
                    started = time.perf_counter_ns()
                    if extractor is not None:
                        extractor.consume(packet)
                        extraction_samples.append((time.perf_counter_ns() - started) / 1_000_000)
                    packet_count += 1
                    byte_count += packet["packet_size_bytes"]
                    if (packet_count - last_progress >= config.progress_update_interval_records
                            and progress_persistence_count < _MAX_PROGRESS_WRITES_PER_RUN):
                        self._progress(db, run, packet_count, record_limit, "FEATURE2_EXTRACTION")
                        last_progress = packet_count
                        progress_persistence_count += 1
                    if time.perf_counter() >= next_memory_sample:
                        memory_now, _ = _memory_snapshot()
                        if memory_now is not None:
                            memory_peak = max(memory_peak or memory_now, memory_now)
                            memory_samples += 1
                            memory_sample_total += memory_now
                        next_memory_sample = time.perf_counter() + config.resource_sample_interval_ms / 1000
                processing_wall_seconds = max(0.0, (time.perf_counter_ns() - wall_start_ns) / 1_000_000_000)

            elif not snapshot_only:
                packet_iter = iter(ingestion.iter_packet_metadata(capture_ref, total_records))
                while packet_count + processing_errors < total_records:
                    if cancelled.is_set() or time.perf_counter_ns() >= deadline_ns:
                        break
                    read_start = time.perf_counter_ns()
                    try:
                        packet = next(packet_iter)
                    except StopIteration:
                        break
                    except (OSError, ValueError) as exc:
                        processing_errors += 1
                        if len(errors) < 20:
                            errors.append(f"Metadata read failed: {type(exc).__name__}: {exc}"[:500])
                        break
                    read_ms = (time.perf_counter_ns() - read_start) / 1_000_000
                    metadata_read_samples.append(read_ms)
                    input_digest.update(json.dumps(packet, sort_keys=True, separators=(",", ":"),
                                                  ensure_ascii=False, allow_nan=False, default=str).encode("utf-8"))
                    input_digest.update(b"\n")
                    epoch = _timestamp_epoch(packet.get("timestamp"))
                    packet_size = packet.get("packet_size_bytes")
                    if not isinstance(packet_size, int) or isinstance(packet_size, bool) or packet_size < 0:
                        processing_errors += 1
                        if len(errors) < 20:
                            errors.append("Packet metadata had no valid nonnegative packet_size_bytes.")
                        continue
                    try:
                        if extractor is not None:
                            stage_start = time.perf_counter_ns()
                            extractor.consume({
                                "flow_id": packet.get("flow_id"), "timestamp": packet.get("timestamp"),
                                "source_ip": packet.get("source_ip"), "destination_ip": packet.get("destination_ip"),
                                "source_port": packet.get("source_port") or 0,
                                "destination_port": packet.get("destination_port") or 0,
                                "protocol": packet.get("protocol") or "OTHER", "packet_size_bytes": packet_size,
                                "tcp_flags": packet.get("tcp_flags"), "direction": packet.get("direction") or
                                classify_packet_direction(packet.get("source_ip"), packet.get("destination_ip"), protected),
                                "dns": packet.get("dns"), "encrypted_metadata": packet.get("encrypted_metadata"),
                            })
                            extraction_samples.append((time.perf_counter_ns() - stage_start) / 1_000_000)
                        packet_count += 1
                        byte_count += packet_size
                        if epoch is not None:
                            capture_timestamps.append(epoch)
                    except (TypeError, ValueError, OverflowError) as exc:
                        processing_errors += 1
                        if len(errors) < 20:
                            errors.append(f"Feature extraction failed: {type(exc).__name__}: {exc}"[:500])
                    if (packet_count + processing_errors - last_progress >= config.progress_update_interval_records
                            and progress_persistence_count < _MAX_PROGRESS_WRITES_PER_RUN):
                        self._progress(db, run, packet_count + processing_errors, total_records, "PACKET_METADATA_SCAN")
                        last_progress = packet_count + processing_errors
                        progress_persistence_count += 1
                    if time.perf_counter() >= next_memory_sample:
                        memory_now, _ = _memory_snapshot()
                        if memory_now is not None:
                            memory_peak = max(memory_peak or memory_now, memory_now)
                            memory_samples += 1
                            memory_sample_total += memory_now
                        next_memory_sample = time.perf_counter() + config.resource_sample_interval_ms / 1000
                processing_wall_seconds = max(0.0, (time.perf_counter_ns() - wall_start_ns) / 1_000_000_000)
            else:
                processing_wall_seconds = 0.0

            extractor_snapshot = None
            feature2_snapshot_ms = 0.0
            if extractor is not None and feature2_enabled:
                snapshot_started_ns = time.perf_counter_ns()
                extractor_snapshot = extractor.snapshot(max(1, settings.pcap_feature_flow_state_limit))
                feature2_snapshot_ms = (time.perf_counter_ns() - snapshot_started_ns) / 1_000_000
                processing_wall_seconds += feature2_snapshot_ms / 1000
                processed_flow_count = int(extractor_snapshot.get("tracked_flow_count", 0))
                untracked_packets = int(extractor_snapshot.get("untracked_packet_count", 0))
                if run.source_classification == "SYNTHETIC_BENCHMARK":
                    requested_flows = int(synthetic_workload["flow_count_requested"]) if synthetic_workload else 0
                    feature2_flow_drops = _measure(max(0, requested_flows - processed_flow_count), "flows")
                elif untracked_packets == 0:
                    feature2_flow_drops = _measure(0, "flows")
                else:
                    feature2_flow_drops = _unavailable("flows", "Feature 2 exposes untracked packet count but does not identify unique dropped flow IDs.")
            processing_thread_cpu_seconds = max(0.0, time.thread_time() - thread_cpu_start)

            if run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"}:
                feature_snapshot_start = time.perf_counter_ns()
                feature_outputs = capture_feature_metrics(db, capture_ref, min(config.maximum_records_per_run, 10_000))
                feature_db_ms = (time.perf_counter_ns() - feature_snapshot_start) / 1_000_000
            else:
                feature_db_ms = None
            if run.source_classification in {"SYNTHETIC_FIXTURE", "SYNTHETIC_BENCHMARK"}:
                warnings.append("Synthetic deterministic records do not estimate production capacity or represent observed traffic.")
                feature_outputs = {
                    "FEATURE2": {"state": "AVAILABLE", "measurement_source": run.source_classification,
                                 "records_processed": packet_count, "bytes_processed": byte_count,
                                 "flows_processed": processed_flow_count,
                                 "untracked_packet_records": int(extractor_snapshot.get("untracked_packet_count", 0)) if extractor_snapshot else None,
                                 "extraction_duration": _measure(processing_wall_seconds, "s"),
                                 "extraction_latency": latency_summary(extraction_samples)},
                    **{f"FEATURE{number}": _feature_unavailable(f"FEATURE{number}", "Detection was not executed against synthetic benchmark records.")
                       for number in range(1, 12) if number != 2},
                }
            if run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"}:
                warnings.append("The original PCAP file is not retained by Feature 1; this run measures stored packet-metadata reads and optional Feature 2 extraction, not parser throughput.")
            if progress_persistence_count >= _MAX_PROGRESS_WRITES_PER_RUN:
                warnings.append(f"Progress persistence was capped at {_MAX_PROGRESS_WRITES_PER_RUN} updates to limit database write overhead.")

            processing_wall_seconds = max(processing_wall_seconds, 0.0)
            memory_end, memory_end_method = _memory_snapshot()
            if memory_end is not None:
                memory_peak = max(memory_peak or memory_end, memory_end)
                memory_samples += 1
                memory_sample_total += memory_end
            cpu_percent = (processing_thread_cpu_seconds / processing_wall_seconds * 100) if processing_wall_seconds > 0 else None
            source_is_real = run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"}
            system_memory_available, system_memory_reason = _system_memory_available()
            capture_rates = capture_rate_metrics(packet_count, byte_count, capture_timestamps, "stored packet capture timestamps in UTC") if source_is_real else {
                "timestamp_source": "no observed capture-time source",
                "duration_seconds": _unavailable("s", "Synthetic fixture or live sample does not provide a completed capture timestamp range."),
                "packets_per_second": _unavailable("packets/s", "Capture-time rate is unavailable for this benchmark source."),
                "bytes_per_second": _unavailable("bytes/s", "Capture-time rate is unavailable for this benchmark source."),
            }
            results = {
                "measurement_definitions": {
                    "processing_duration": "time.perf_counter_ns elapsed around benchmark work",
                    "processing_pps": "successfully processed packet metadata records / monotonic scan-and-extraction duration including Feature 2 snapshot materialization when selected",
                    "processing_flows_per_second": "tracked Feature 2 directional flow outputs / the same monotonic scan-and-extraction duration; untracked state is reported separately",
                    "processing_mbps": "successfully processed packet bytes * 8 / monotonic scan-and-extraction duration / 1,000,000",
                    "capture_time_rate": "processed records and bytes / min-to-max observed packet timestamps; never replay speed",
                    "latency_percentiles": "linear interpolation over recorded per-record stage samples; p95/p99 require at least 20 samples",
                },
                "packet_processing": _unavailable_throughput("No packet processing stage was selected for this persisted-metrics snapshot.")
                                      if snapshot_only else throughput_metrics(packet_count, byte_count, processing_wall_seconds),
                "flow_processing": flow_throughput_metrics(processed_flow_count, processing_wall_seconds),
                "flow_drops": feature2_flow_drops,
                "stage_coverage": {
                    "requested_stages": list(run.stages),
                    "measured_stages": (["SYNTHETIC_WORKLOAD_GENERATION", "FEATURE2_EXTRACTION"]
                                         if run.source_classification == "SYNTHETIC_BENCHMARK" else
                                         [stage for stage in run.stages if stage in {"METADATA_SCAN", "FEATURE2_EXTRACTION", "LIVE_CAPTURE_SNAPSHOT", "EXISTING_RUNTIME_METRICS"}]),
                    "not_measured": {
                        "FEATURE1_INGESTION": "Original PCAP bytes are not retained by Feature 1; ingestion and raw parser throughput cannot be replayed by this benchmark service.",
                        "FEATURE3_TO_FEATURE8_DETECTION": "Detection engines are not executed by Feature 12; only already persisted capture-correlated results can be snapshotted.",
                        "FEATURE9_INFERENCE": "MODEL_NOT_READY; no genuinely promoted production model is available for benchmarking.",
                        "FEATURE10_TO_FEATURE11_ALERT_AND_INCIDENT_CREATION": "Feature 12 does not create operational alerts or incidents.",
                        "END_TO_END": "A full ingestion-to-alert stage is not measured by the currently retained input and isolated benchmark architecture.",
                    },
                },
                "synthetic_workload": synthetic_workload,
                "input_record_sha256": (synthetic_workload.get("input_sha256") if synthetic_workload else
                                         input_digest.hexdigest() if run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"}
                                         and metadata_read_samples else None),
                "processing_errors": _unavailable("records", "No packet processing stage was selected for this persisted-metrics snapshot.")
                                      if snapshot_only else _measure(processing_errors, "records"),
                "dropped_packets": _measure(feature_outputs["capture"]["dropped_packets"], "packets") if run.source_classification == "LIVE_CAPTURE" else
                                   _unavailable("packets", "No packet-drop counter is exposed by offline metadata iteration or isolated feature extraction."),
                "capture_time_rate": capture_rates,
                "latency": {"metadata_read": latency_summary(metadata_read_samples),
                            "feature2_extraction": latency_summary(extraction_samples),
                            "feature2_snapshot_materialization": latency_summary([feature2_snapshot_ms] if extractor_snapshot is not None else [])},
                "stage_throughput": {
                    "metadata_scan": _stage_throughput(len(metadata_read_samples), sum(metadata_read_samples), byte_count if metadata_read_samples else None),
                    "feature2_extraction": _stage_throughput(len(extraction_samples), sum(extraction_samples), byte_count if extraction_samples else None),
                },
                "queue": ({"current_depth": feature_outputs["queue"]["current_depth"],
                           "maximum_observed_depth": feature_outputs["queue"]["maximum_sampled_depth"],
                           "capacity": feature_outputs["queue"]["capacity"], "enqueued": feature_outputs["queue"]["enqueued"],
                           "processed": feature_outputs["queue"]["processed"], "dropped": feature_outputs["queue"]["dropped"],
                           "queue_wait_time": feature_outputs["queue"]["queue_wait_time"],
                           "backpressure_events": feature_outputs["queue"]["backpressure_events"]}
                          if run.source_classification == "LIVE_CAPTURE" else {
                          "current_depth": _unavailable("records", "No benchmark-owned queue is used."),
                          "maximum_observed_depth": _unavailable("records", "No benchmark-owned queue is used."),
                          "capacity": _unavailable("records", "No benchmark-owned queue is used."),
                          "enqueued": _unavailable("records", "No benchmark-owned queue is used."),
                          "processed": _unavailable("records", "No benchmark-owned queue is used."),
                          "dropped": _unavailable("records", "No benchmark-owned queue is used."),
                          "queue_wait_time": _unavailable("ms", "No benchmark-owned queue is used."),
                          "backpressure_events": _unavailable("events", "No benchmark-owned queue is used.")}),
                "resources": {
                    "cpu_utilization": _measure(cpu_percent, "% of one logical CPU",
                        reason=None if cpu_percent is not None else "Worker thread CPU clock or elapsed time is unavailable."),
                    "cpu_scope": "benchmark worker thread; other server threads and total system CPU are excluded",
                    "cpu_sampling_interval": "start/end thread CPU clock for the bounded benchmark run",
                    "process_memory_start": _measure(memory_start, "bytes", reason=memory_method if memory_start is None else None),
                    "process_memory_peak_sampled": _measure(memory_peak, "bytes", reason=memory_method if memory_peak is None else None),
                    "process_memory_average_sampled": _measure(memory_sample_total / memory_samples, "bytes") if memory_samples else _unavailable("bytes", memory_method),
                    "process_memory_end": _measure(memory_end, "bytes", reason=memory_end_method if memory_end is None else None),
                    "memory_sample_count": memory_samples,
                    "memory_sampling_interval_ms": config.resource_sample_interval_ms,
                    "system_memory_available_at_start": _measure(system_memory_start, "bytes", reason=system_memory_start_method if system_memory_start is None else None),
                    "system_memory_available_at_end": _measure(system_memory_available, "bytes", reason=system_memory_reason if system_memory_available is None else None),
                    "peak_memory_semantics": memory_end_method if platform.system() == "Darwin" else "maximum of sampled process working-set values",
                },
                "database": {"capture_lookup_duration": _db_duration_metric(query_ms, "No capture lookup was performed."),
                             "feature_metric_snapshot_duration": _db_duration_metric(feature_db_ms, "No matching persisted feature snapshot was queried."),
                             "progress_persistence_count": progress_persistence_count,
                             "benchmark_run_insert_duration": _db_duration_metric(run.provenance.get("run_insert_ms"), "Benchmark run insertion timing was not recorded."),
                             "final_result_commit_duration": _unavailable("ms", "The benchmark summary has not yet been committed."),
                             "database_errors": 0},
                "feature_wise": ({
                    "FEATURE1": {"state": "AVAILABLE", "source": "active passive sensor counters",
                                 "packets_received": feature_outputs["capture"]["packets_received"],
                                 "packets_processed": feature_outputs["capture"]["packets_processed"],
                                 "packets_dropped": feature_outputs["capture"]["dropped_packets"],
                                 "processing_duration": feature_outputs["capture"]["measurement_duration_seconds"],
                                 "bytes_processed": _unavailable("bytes", "The sensor exposes received bytes but no processed-byte counter.")},
                    **{f"FEATURE{number}": _feature_unavailable(f"FEATURE{number}", "No per-feature live timing or processing counter is exposed.")
                       for number in range(2, 12)},
                } if run.source_classification == "LIVE_CAPTURE" else feature_outputs) if feature_outputs else {
                    f"FEATURE{number}": _feature_unavailable(f"FEATURE{number}", "No feature-specific persisted measurement is associated with this source.")
                    for number in range(1, 12)},
                "source_measurement": {"classification": run.source_classification, "capture_id": capture_ref,
                                       "records_requested": 0 if snapshot_only else record_limit, "records_available": total_records,
                                       "records_processed": packet_count, "capture_timestamp_sample_count": len(capture_timestamps),
                                       "capture_metadata_truncated": bool(capture and capture.packet_metadata_truncated)},
                "measurement_overhead": "NOT_EVALUATED",
            }
            results["proposal_targets"] = {
                "flows_per_second_15000": _proposal_target(results["flow_processing"]["processing_flows_per_second"], 15_000, "flows/s"),
                "processing_100_mbps": _proposal_target(results["packet_processing"]["processing_megabits_per_second"], 100, "Mbps"),
                "live_nic_line_rate": {"status": "NOT_MEASURED", "reason": "Offline processing throughput and live sensor counters do not establish physical NIC line rate."},
            }
            if synthetic_workload:
                run.provenance = {**run.provenance,
                                  "workload_source": "SYNTHETIC_BENCHMARK",
                                  "input_record_sha256": synthetic_workload.get("input_sha256"),
                                  "workload_details": synthetic_workload}
            elif run.source_classification in {"REAL_PCAP", "REAL_PCAPNG"} and metadata_read_samples:
                run.provenance = {**run.provenance, "input_record_sha256": input_digest.hexdigest(),
                                  "input_record_hash_scope": "canonical successfully iterated Feature 1 metadata records; original PCAP file hash unavailable"}
            if run.source_classification == "LIVE_CAPTURE":
                results["live_capture"] = feature_outputs
            if cancelled.is_set():
                state = "CANCELLED"
            elif run.source_classification == "LIVE_CAPTURE":
                state = "COMPLETED" if result["stop_reason"] in {"record_limit", "duration_elapsed"} and not processing_errors else "PARTIAL"
            else:
                state = "COMPLETED" if snapshot_only else "PARTIAL" if processing_errors or packet_count < total_records else "COMPLETED"
            if packet_count < total_records and state == "PARTIAL":
                warnings.append("Run ended at its duration or record bound before processing all requested source records.")
            run.state = state
            run.cancelled = state == "CANCELLED"
            run.results = results
            run.errors = errors
            run.warnings = warnings
            run.completed_at = _utcnow()
            run.progress = {"phase": state, "records_processed": packet_count + processing_errors,
                            "records_total": total_records, "percent": 100.0 if total_records == 0 else
                            round((packet_count + processing_errors) * 100 / total_records, 2),
                            "updated_at": _iso(run.completed_at)}
            run.updated_at = run.completed_at
            run.results = results
            final_commit_start = time.perf_counter_ns()
            db.commit()
            result_commit_ms = (time.perf_counter_ns() - final_commit_start) / 1_000_000
            results["database"]["final_result_commit_duration"] = _measure(result_commit_ms, "ms")
            run = db.get(PerformanceBenchmarkRun, run_id)
            if run is not None:
                run.results = {**results, "database": dict(results["database"])}
                db.commit()
        except Exception as exc:
            db.rollback()
            run = db.get(PerformanceBenchmarkRun, run_id)
            if run is not None:
                run.state = "FAILED"
                run.errors = [*(run.errors or []), f"{type(exc).__name__}: {exc}"[:1000]]
                run.completed_at = _utcnow()
                run.updated_at = run.completed_at
                try:
                    db.commit()
                except Exception:
                    db.rollback()
        finally:
            db.close()
            with self._lock:
                self._cancel.pop(run_id, None)

    @staticmethod
    def _sample_live(db: Session, run: PerformanceBenchmarkRun, cancelled: threading.Event, config: BenchmarkConfigurationPayload,
                     deadline_ns: int, wall_start_ns: int) -> dict[str, Any]:
        start = live_capture.performance_snapshot()
        expected_capture = run.capture_id
        if start.get("capture_session_id") != expected_capture or start.get("status") not in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}:
            raise RuntimeError("The selected passive capture is no longer active; no live capture was started by Feature 12.")
        initial_packets = int(start.get("captured", 0))
        memory_start, memory_method = _memory_snapshot()
        memory_peak = memory_start
        memory_samples = int(memory_start is not None)
        memory_sample_total = memory_start or 0
        maximum_queue_depth = int(start.get("queue_depth", 0))
        progress_persistence_count = 0
        last_progress_count = 0
        while not cancelled.is_set() and time.perf_counter_ns() < deadline_ns:
            current = live_capture.performance_snapshot()
            maximum_queue_depth = max(maximum_queue_depth, int(current.get("queue_depth", 0)))
            if current.get("capture_session_id") != expected_capture or current.get("status") not in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}:
                break
            if int(current.get("captured", 0)) - initial_packets >= run.request_json["record_limit"]:
                break
            cancelled.wait(config.resource_sample_interval_ms / 1000)
            current = live_capture.performance_snapshot()
            received_now = max(0, int(current.get("captured", 0)) - initial_packets)
            maximum_queue_depth = max(maximum_queue_depth, int(current.get("queue_depth", 0)))
            memory_now, _ = _memory_snapshot()
            if memory_now is not None:
                memory_peak = max(memory_peak or memory_now, memory_now)
                memory_samples += 1
                memory_sample_total += memory_now
            self_progress = (received_now - last_progress_count >= config.progress_update_interval_records
                             and progress_persistence_count < _MAX_PROGRESS_WRITES_PER_RUN)
            if self_progress:
                PerformanceCoordinator._progress(db, run, received_now, run.request_json["record_limit"], "LIVE_CAPTURE_SNAPSHOT")
                last_progress_count = received_now
                progress_persistence_count += 1
        end = live_capture.performance_snapshot()
        duration = max(0.0, (time.perf_counter_ns() - wall_start_ns) / 1_000_000_000)
        received = max(0, int(end.get("captured", 0)) - initial_packets)
        processed = max(0, int(end.get("processed", 0)) - int(start.get("processed", 0)))
        validated = max(0, int(end.get("validated", 0)) - int(start.get("validated", 0)))
        bytes_received = max(0, int(end.get("bytes_captured", 0)) - int(start.get("bytes_captured", 0)))
        dropped = max(0, int(end.get("dropped", 0)) - int(start.get("dropped", 0)))
        elapsed = duration if duration > 0 else None
        if cancelled.is_set():
            stop_reason = "cancelled"
        elif received >= run.request_json["record_limit"]:
            stop_reason = "record_limit"
        elif time.perf_counter_ns() >= deadline_ns:
            stop_reason = "duration_elapsed"
        else:
            stop_reason = "source_stopped"
        records_expected = validated + max(0, processed - validated)
        memory_end, _ = _memory_snapshot()
        if memory_end is not None:
            memory_peak = max(memory_peak or memory_end, memory_end)
            memory_samples += 1
            memory_sample_total += memory_end
        return {
            "duration_seconds": duration, "packets_processed": processed, "packets_validated": validated,
            "records_expected": records_expected, "stop_reason": stop_reason, "bytes_processed": None,
            "progress_persistence_count": progress_persistence_count,
            "process_memory_start": memory_start, "process_memory_peak": memory_peak,
            "process_memory_sample_total_bytes": memory_sample_total,
            "process_memory_end": memory_end, "memory_sample_count": memory_samples, "memory_method": memory_method,
            "live_metrics": {
                "capture": {"packets_received": received, "packets_processed": processed,
                            "packets_validated": validated, "bytes_received": bytes_received, "dropped_packets": dropped,
                            "measurement_duration_seconds": _measure(duration, "s"),
                            "processing_packets_per_second": _measure(processed / elapsed, "packets/s") if elapsed else _unavailable("packets/s", "Zero sampling duration."),
                            "receive_packets_per_second": _measure(received / elapsed, "packets/s") if elapsed else _unavailable("packets/s", "Zero sampling duration."),
                            "receive_bytes_per_second": _measure(bytes_received / elapsed, "bytes/s") if elapsed else _unavailable("bytes/s", "Zero sampling duration.")},
                "queue": {"current_depth": _measure(end.get("queue_depth"), "records"),
                          "maximum_sampled_depth": _measure(maximum_queue_depth, "records"),
                          "capacity": _measure(end.get("queue_capacity"), "records"),
                          "enqueued": _measure(max(0, received - dropped), "records"),
                          "processed": _measure(processed, "records"), "dropped": _measure(dropped, "records"),
                          "queue_wait_time": _unavailable("ms", "The passive capture queue does not expose queue-wait samples."),
                          "backpressure_events": _unavailable("events", "Only dropped packet count is exposed; backpressure event count is unavailable.")},
                "timestamp_source": "live sensor counters sampled during the explicit measurement interval",
            },
        }

    def start(
        self, db: Session, user: Any, request: BenchmarkStartRequest,
        uploaded_capture: tuple[Path, str, str, int] | None = None,
    ) -> dict[str, Any]:
        config_payload, config_version, config_errors = self.get_configuration(db)
        if config_payload is None:
            raise ValueError("A valid administrator benchmark configuration is required: " + "; ".join(config_errors))
        if request.record_limit > config_payload.maximum_records_per_run:
            raise ValueError("record_limit exceeds the configured maximum_records_per_run")
        if request.duration_seconds > config_payload.maximum_duration_seconds:
            raise ValueError("duration_seconds exceeds the configured maximum_duration_seconds")
        if self.active_run_id():
            raise RuntimeError("A Feature 12 benchmark is already active")
        live_status = live_capture.performance_snapshot().get("status")
        if request.source_classification != "LIVE_CAPTURE" and live_status not in {None, "STOPPED", "ERROR"}:
            raise RuntimeError("Offline and synthetic benchmarks are paused while the passive live sensor is active")
        if request.source_classification != "LIVE_CAPTURE" and (
            ingestion.processing_active() or (pcap_replay.task is not None and not pcap_replay.task.done())
        ):
            raise RuntimeError("Offline and synthetic benchmarks are paused while capture ingestion or replay is active")
        active_detectors = _active_detection_workers() if request.source_classification != "LIVE_CAPTURE" else []
        if active_detectors:
            raise RuntimeError("Offline and synthetic benchmarks are paused while detector workers are active: " + ", ".join(active_detectors))
        capture: TrafficCapture | None = None
        capture_lookup_ms = None
        provenance: dict[str, Any] = {"classification_basis": request.source_classification}
        source_classification = request.source_classification
        capture_id = request.capture_id
        detector_configuration_snapshots: dict[str, Any] = {}
        run_temp_directory: tempfile.TemporaryDirectory[str] | None = None
        if source_classification in {"REAL_PCAP", "REAL_PCAPNG"}:
            start = time.perf_counter_ns()
            capture = db.get(TrafficCapture, capture_id)
            capture_lookup_ms = (time.perf_counter_ns() - start) / 1_000_000
            if capture is None:
                raise KeyError("Completed capture was not found")
            if capture.status != "COMPLETED":
                raise ValueError("Only completed capture metadata can be benchmarked")
            suffix = Path(capture.file_name).suffix.lower()
            actual_source = ".pcap" if suffix == ".pcap" else ".pcapng" if suffix == ".pcapng" else None
            if actual_source is None:
                source_classification = "SOURCE_UNVERIFIED"
            elif (source_classification == "REAL_PCAP" and actual_source != ".pcap") or (source_classification == "REAL_PCAPNG" and actual_source != ".pcapng"):
                raise ValueError("source_classification does not match the stored completed capture file type")
            packet_path, offsets_path = ingestion.capture_paths(capture.capture_id)
            if not packet_path.is_file() or not offsets_path.is_file() or capture.packet_metadata_count <= 0:
                source_classification = "SOURCE_UNVERIFIED"
            provenance.update({"source_table": TrafficCapture.__tablename__, "capture_id": capture.capture_id,
                               "file_name": capture.file_name, "capture_status": capture.status,
                               "file_size_bytes": capture.file_size_bytes, "packet_count": capture.packet_count,
                               "byte_count": capture.byte_count, "packet_metadata_count": capture.packet_metadata_count,
                               "packet_metadata_truncated": capture.packet_metadata_truncated,
                               "source_path_retained": False, "capture_lookup_ms": capture_lookup_ms,
                               "source_unverified_reason": "Capture file type or retained metadata sidecar could not be verified." if source_classification == "SOURCE_UNVERIFIED" else None})
            capture_id = capture.capture_id
        elif source_classification == "LIVE_CAPTURE":
            snapshot = live_capture.performance_snapshot()
            if snapshot.get("status") not in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"} or not snapshot.get("capture_session_id"):
                raise ValueError("LIVE_CAPTURE requires an already active authorized passive capture; Feature 12 does not start sensors")
            capture_id = str(snapshot["capture_session_id"])
            provenance.update({"capture_session_id": capture_id, "sensor_status": snapshot.get("status"),
                               "passive_source": True, "sensor_started_at": snapshot.get("started_at")})
        elif source_classification == "SYNTHETIC_BENCHMARK":
            if request.synthetic_workload is None:
                raise ValueError("SYNTHETIC_BENCHMARK requires an explicit bounded synthetic_workload profile")
            provenance.update({"workload_id": request.synthetic_workload.workload_id,
                               "workload_source": "SYNTHETIC_BENCHMARK",
                               "random_seed": request.synthetic_workload.random_seed,
                               "network_access": "none", "packet_transmission": "none",
                               "measurement_stages": list(request.stages)})
        elif source_classification == "SYNTHETIC_PIPELINE_BENCHMARK":
            if request.synthetic_workload is None:
                raise ValueError("SYNTHETIC_PIPELINE_BENCHMARK requires an explicit bounded synthetic_workload profile")
            if ingestion.PcapReader is None:
                raise ValueError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")
            profile = request.synthetic_workload
            if profile.direction_mode != "EXTERNAL":
                protected = get_protected_network_configuration()
                if not protected.valid or not protected.networks:
                    raise ValueError("A protected direction workload requires configured and valid protected network CIDRs")
            detector_configuration_snapshots = _pipeline_configuration_snapshots(db)
            capture_id = uuid.uuid4().hex
            provenance.update({
                "workload_id": profile.workload_id, "workload_source": "SYNTHETIC_BENCHMARK",
                "capture_format": profile.capture_format, "random_seed": profile.random_seed,
                "measurement_stages": list(request.stages), "network_access": "none",
                "packet_transmission": "none", "isolated_detector_database": True,
                "detector_configuration_versions": {
                    feature: {"version": value.get("version"), "sha256": value.get("sha256")}
                    for feature, value in detector_configuration_snapshots.items()
                },
            })
        elif source_classification == "REAL_PCAP_PIPELINE":
            if uploaded_capture is None:
                raise ValueError("REAL_PCAP_PIPELINE requires an uploaded PCAP or PCAPNG file")
            if ingestion.PcapReader is None:
                raise ValueError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")
            source_path, file_name, file_sha256, file_size = uploaded_capture
            suffix = Path(file_name).suffix.lower()
            if suffix not in {".pcap", ".pcapng"}:
                raise ValueError("Uploaded pipeline input must be a .pcap or .pcapng file")
            if file_size <= 0 or file_size > int(settings.max_pcap_size_bytes):
                raise ValueError("Uploaded capture is empty or exceeds the configured upload size limit")
            if not source_path.is_file():
                raise ValueError("Uploaded capture temporary file is unavailable")
            run_temp_directory = tempfile.TemporaryDirectory(prefix="sentinel-feature12-upload-")
            stored_path = Path(run_temp_directory.name) / f"input{suffix}"
            try:
                shutil.copyfile(source_path, stored_path)
            except Exception:
                run_temp_directory.cleanup()
                raise
            detector_configuration_snapshots = _pipeline_configuration_snapshots(db)
            capture_id = uuid.uuid4().hex
            provenance.update({
                "workload_source": "REAL_PCAP_UPLOAD", "file_name": Path(file_name).name[:255],
                "capture_format": suffix[1:].upper(), "file_size_bytes": file_size,
                "capture_sha256": file_sha256, "network_access": "none",
                "packet_transmission": "none", "isolated_detector_database": True,
                "detector_configuration_versions": {
                    feature: {"version": value.get("version"), "sha256": value.get("sha256")}
                    for feature, value in detector_configuration_snapshots.items()
                },
            })
        else:
            capture_id = None
            provenance.update({"fixture_kind": "deterministic metadata records processed by an isolated StreamingFeatureExtractor",
                               "network_access": "none", "packet_transmission": "none"})
        run_id = uuid.uuid4().hex
        internal_request = {**request.model_dump(mode="json"), "configuration_version": config_version,
                            "configuration": config_payload.model_dump(mode="json"),
                            "detector_configuration_snapshots": detector_configuration_snapshots,
                            "record_limit": request.record_limit, "duration_seconds": request.duration_seconds}
        if source_classification == "REAL_PCAP_PIPELINE":
            internal_request.update({"_uploaded_capture_path": str(stored_path),
                                     "_uploaded_capture_file_name": Path(file_name).name[:255],
                                     "_uploaded_capture_sha256": file_sha256,
                                     "_uploaded_capture_size_bytes": file_size})
        run = PerformanceBenchmarkRun(
            run_id=run_id, source_classification=source_classification, capture_id=capture_id,
            feature_code=request.feature_code, stages=request.stages, state="FAILED" if source_classification == "SOURCE_UNVERIFIED" else "QUEUED",
            requested_by=user.email,
            request_json=internal_request,
            provenance={**provenance, "run_insert_ms": None}, environment=_environment(),
            progress={"phase": "FAILED" if source_classification == "SOURCE_UNVERIFIED" else "QUEUED",
                      "records_processed": 0, "records_total": request.record_limit, "percent": 0},
            results=None, errors=[provenance["source_unverified_reason"]] if source_classification == "SOURCE_UNVERIFIED" else [],
            warnings=[], cancelled=False,
            completed_at=_utcnow() if source_classification == "SOURCE_UNVERIFIED" else None,
        )
        insert_started = time.perf_counter_ns()
        try:
            db.add(run)
            db.flush()
            run.provenance = {**provenance, "run_insert_ms": (time.perf_counter_ns() - insert_started) / 1_000_000,
                              "configuration_version": config_version}
            db.commit()
        except Exception:
            db.rollback()
            if run_temp_directory is not None:
                run_temp_directory.cleanup()
            raise
        if source_classification == "REAL_PCAP_PIPELINE":
            assert run_temp_directory is not None
            with self._lock:
                self._upload_directories[run_id] = run_temp_directory
        initial_response = self.public_run(run)
        if source_classification != "SOURCE_UNVERIFIED" and not self.submit(run_id):
            with self._lock:
                upload_directory = self._upload_directories.pop(run_id, None)
            if upload_directory is not None:
                upload_directory.cleanup()
            run = db.get(PerformanceBenchmarkRun, run_id)
            run.state = "FAILED"
            run.errors = ["Benchmark worker could not be scheduled because the coordinator is busy or shutting down."]
            run.completed_at = _utcnow()
            db.commit()
            raise RuntimeError("Benchmark worker could not be scheduled")
        return initial_response

    @staticmethod
    def get_configuration(db: Session) -> tuple[BenchmarkConfigurationPayload | None, int | None, list[str]]:
        row = db.get(PerformanceBenchmarkConfiguration, 1)
        if row is None:
            return None, None, ["An administrator has not configured benchmark safety limits."]
        try:
            return BenchmarkConfigurationPayload.model_validate(row.payload), row.version, []
        except Exception as exc:
            return None, row.version, [f"Stored benchmark configuration is invalid: {type(exc).__name__}"]

    @staticmethod
    def save_configuration(db: Session, user: Any, payload: BenchmarkConfigurationPayload) -> int:
        row = db.get(PerformanceBenchmarkConfiguration, 1)
        version = row.version + 1 if row else 1
        if row is None:
            row = PerformanceBenchmarkConfiguration(id=1, version=version, payload=payload.model_dump(mode="json"), updated_by=user.email)
            db.add(row)
        else:
            row.version = version; row.payload = payload.model_dump(mode="json"); row.updated_by = user.email; row.updated_at = _utcnow()
        db.commit()
        return version

    @staticmethod
    def public_run(row: PerformanceBenchmarkRun) -> dict[str, Any]:
        public_request = dict(row.request_json or {})
        # Feature configurations are admin-only; stage results and config digests
        # remain visible to analyst readers without exposing threshold payloads.
        public_request.pop("detector_configuration_snapshots", None)
        for private_key in ("_uploaded_capture_path", "_uploaded_capture_file_name",
                            "_uploaded_capture_sha256", "_uploaded_capture_size_bytes"):
            public_request.pop(private_key, None)
        return {"run_id": row.run_id, "source_classification": row.source_classification,
                "capture_id": row.capture_id, "feature_code": row.feature_code, "stages": row.stages,
                "state": row.state, "requested_by": row.requested_by, "request": public_request,
                "provenance": row.provenance, "environment": row.environment, "progress": row.progress,
                "results": row.results, "errors": row.errors, "warnings": row.warnings,
                "cancelled": row.cancelled, "started_at": _iso(row.started_at),
                "completed_at": _iso(row.completed_at), "created_at": _iso(row.created_at)}

    @staticmethod
    def history(db: Session, *, limit: int, offset: int, source: str | None = None,
                feature: str | None = None, start: datetime | None = None, end: datetime | None = None) -> dict[str, Any]:
        query = db.query(PerformanceBenchmarkRun)
        if source:
            query = query.filter(PerformanceBenchmarkRun.source_classification == source)
        if feature:
            query = query.filter(PerformanceBenchmarkRun.feature_code == feature)
        if start:
            query = query.filter(PerformanceBenchmarkRun.created_at >= start.replace(tzinfo=None))
        if end:
            query = query.filter(PerformanceBenchmarkRun.created_at <= end.replace(tzinfo=None))
        total = query.count()
        rows = query.order_by(PerformanceBenchmarkRun.created_at.desc(), PerformanceBenchmarkRun.run_id.desc()).offset(offset).limit(limit).all()
        return {"items": [PerformanceCoordinator.public_run(row) for row in rows], "total": int(total), "limit": limit, "offset": offset}

    @staticmethod
    def compare(db: Session, baseline_id: str, candidate_id: str) -> dict[str, Any]:
        baseline = db.get(PerformanceBenchmarkRun, baseline_id)
        candidate = db.get(PerformanceBenchmarkRun, candidate_id)
        if baseline is None or candidate is None:
            raise KeyError("Both benchmark runs must exist")
        comparable_fields = ("source_classification", "capture_id", "feature_code", "stages", "request_json", "environment")
        mismatches = []
        for field in comparable_fields:
            left, right = getattr(baseline, field), getattr(candidate, field)
            if field == "capture_id" and baseline.source_classification in {
                "SYNTHETIC_BENCHMARK", "SYNTHETIC_PIPELINE_BENCHMARK", "REAL_PCAP_PIPELINE", "SYNTHETIC_FIXTURE",
            }:
                continue
            if field == "request_json":
                comparison_keys = (
                    "record_limit", "duration_seconds", "configuration",
                    "synthetic_workload", "detector_configuration_snapshots",
                )
                if baseline.source_classification == "REAL_PCAP_PIPELINE":
                    comparison_keys = (*comparison_keys, "_uploaded_capture_sha256", "_uploaded_capture_size_bytes")
                left = {key: left.get(key) for key in comparison_keys}
                right = {key: right.get(key) for key in comparison_keys}
            if field == "environment":
                left = {key: left.get(key) for key in ("system", "machine", "cpu_model", "python", "logical_cpu_count", "application_revision")}
                right = {key: right.get(key) for key in ("system", "machine", "cpu_model", "python", "logical_cpu_count", "application_revision")}
            if left != right:
                mismatches.append(field)
        compatible = not mismatches and baseline.state == candidate.state == "COMPLETED"
        def measure_value(run: PerformanceBenchmarkRun, path: tuple[str, ...]) -> float | None:
            node: Any = run.results
            for key in path:
                node = node.get(key) if isinstance(node, dict) else None
            value = node.get("value") if isinstance(node, dict) else node
            return float(value) if isinstance(value, (float, int)) else None
        metric_paths = {
            "processing_packets_per_second": ("packet_processing", "processing_packets_per_second"),
            "processing_megabits_per_second": ("packet_processing", "processing_megabits_per_second"),
            "average_feature2_latency_ms": ("latency", "feature2_extraction", "mean"),
            "median_feature2_latency_ms": ("latency", "feature2_extraction", "median"),
            "p95_feature2_latency_ms": ("latency", "feature2_extraction", "p95"),
            "p99_feature2_latency_ms": ("latency", "feature2_extraction", "p99"),
            "cpu_utilization_percent": ("resources", "cpu_utilization"),
            "process_memory_peak_bytes": ("resources", "process_memory_peak_sampled"),
        }
        if baseline.source_classification in {"SYNTHETIC_PIPELINE_BENCHMARK", "REAL_PCAP_PIPELINE"}:
            metric_paths.update({
                "pipeline_replay_packets_per_second": ("stages", "replay", "throughput_records_per_second"),
                "pipeline_replay_megabits_per_second": ("stages", "replay", "processing_megabits_per_second"),
                "end_to_end_packets_per_second": ("end_to_end", "processing_packets_per_second"),
                "end_to_end_megabits_per_second": ("end_to_end", "processing_megabits_per_second"),
            })
            for stage_name in sorted(set((baseline.results or {}).get("stages", {})).intersection(
                (candidate.results or {}).get("stages", {}),
            )):
                base_stage = (baseline.results or {}).get("stages", {}).get(stage_name)
                candidate_stage = (candidate.results or {}).get("stages", {}).get(stage_name)
                if isinstance(base_stage, dict) and isinstance(candidate_stage, dict):
                    metric_paths[f"{stage_name}_records_per_second"] = (
                        "stages", stage_name, "throughput_records_per_second",
                    )
                    metric_paths[f"{stage_name}_latency_p50_ms"] = ("stages", stage_name, "latency", "p50_ms")
        comparisons = {}
        for name, path in metric_paths.items():
            left = measure_value(baseline, path); right = measure_value(candidate, path)
            diff = right - left if compatible and left is not None and right is not None else None
            percent = ((right - left) / left * 100) if compatible and left not in (None, 0) and right is not None else None
            comparisons[name] = {"baseline": left, "candidate": right, "difference": diff,
                                 "improvement_percent": percent,
                                 "availability": "AVAILABLE" if diff is not None else "UNAVAILABLE",
                                 "reason": None if diff is not None else "Runs are incompatible or one measurement is unavailable; zero baselines have no percentage."}
        return {"compatible": compatible, "incompatibilities": mismatches if mismatches else ([] if compatible else ["Both runs must be COMPLETED"]),
                "baseline": PerformanceCoordinator.public_run(baseline), "candidate": PerformanceCoordinator.public_run(candidate),
                "comparisons": comparisons,
                "comparison_method": "Exact workload, stage, source, capture and environment matching; no pass/fail rating."}


performance_coordinator = PerformanceCoordinator()
