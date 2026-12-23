"""Explicit offline PCAP replay through the bounded Feature 2 and detection pipelines."""
from __future__ import annotations

import asyncio
import ctypes
import hashlib
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.unidirectional import ingestion
from app.services.unidirectional.engine import traffic_engine
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.recon_detection import recon_detection_engine
from app.services.unidirectional.botnet_detection import botnet_detection_engine
from app.services.unidirectional.dns_detection import dns_detection_engine
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser
from app.services.unidirectional.protected_networks import (
    classify_packet_direction,
    get_protected_network_configuration,
)


def _process_working_set_bytes() -> int | None:
    """Read this process's working set without adding a runtime dependency."""
    try:
        if platform.system() == "Windows":
            class ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ProcessMemoryCounters), ctypes.c_ulong,
            ]
            ctypes.windll.psapi.GetProcessMemoryInfo.restype = ctypes.c_int
            process = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(process, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
            return None
        if platform.system() == "Linux":
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
            return None
        import resource
        value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return value if platform.system() == "Darwin" else value * 1024
    except (OSError, AttributeError, ValueError, ImportError):
        return None


class PcapReplayManager:
    """Read a PCAP one packet at a time, preserving capture timestamps."""

    ACTIVE_STATES = {"STARTING", "RUNNING", "PAUSED"}

    def __init__(self, traffic_engine: Any, *, detectors: dict[str, Any] | None = None,
                 ai_ml_engine: Any | None = None, include_ai_ml: bool = True,
                 enabled_detectors: set[str] | None = None) -> None:
        self.engine = traffic_engine
        self.detectors = detectors
        self._selected_detectors: dict[str, Any] | None = None
        self._explicit_ai_ml_engine = ai_ml_engine
        self.ai_ml_engine = hybrid_ai_ml_engine if include_ai_ml and ai_ml_engine is None else ai_ml_engine
        self.include_ai_ml = include_ai_ml
        self.enabled_detectors = set(enabled_detectors) if enabled_detectors is not None else {
            "feature_3", "feature_4", "feature_5", "feature_6", "feature_7", "feature_8",
        }

        self.task: asyncio.Task | None = None
        self._resume_event: asyncio.Event | None = None
        self._file_path: Path | None = None
        self._owns_file = False
        self._state = "STOPPED"
        self._error: str | None = None
        self._run_id: str | None = None
        self._file_name: str | None = None
        self._file_sha256: str | None = None
        self._ddos_started = False
        self._ddos_metrics_start: dict[str, Any] = {}
        self._recon_started = False
        self._recon_start_reason: str | None = None
        self._botnet_started = False
        self._botnet_start_reason: str | None = None
        self._dns_started = False
        self._dns_start_reason: str | None = None
        self._encrypted_started = False
        self._encrypted_start_reason: str | None = None
        self._exfiltration_started = False
        self._ai_ml_started = False
        self._ai_ml_start_reason: str | None = None
        self._exfiltration_start_reason: str | None = None
        self._file_size_bytes: int | None = None
        self._speed = 1.0
        self._started_at: str | None = None
        self._finished_at: str | None = None
        self._started_monotonic: float | None = None
        self._finished_monotonic: float | None = None
        self._packets = self._bytes = self._flow_updates = 0
        self._flow_records_submitted = self._dropped_records = self._windows = 0
        self._last_packet_timestamp: str | None = None
        self.last_successful_ingestion_at: str | None = None
        self._first_packet_timestamp: str | None = None
        self._first_packet_epoch: float | None = None
        self._capture_timestamp_span: float | None = None
        self._processing_latency_sum_ms = self._processing_latency_max_ms = 0.0
        self._pcap_parser_latency_samples_ms: list[float] = []
        self._feature2_latency_samples_ms: list[float] = []
        self._feature2_cpu_time_seconds = 0.0
        self._detection_handoff_latency_samples_ms: list[float] = []
        self._queue_depth_max = 0
        self._cpu_started = 0.0
        self._cpu_finished: float | None = None
        self._working_set_baseline: int | None = None
        self._working_set_peak: int | None = None
        self._resource_task: asyncio.Task | None = None
        self._source_metrics_start: dict[str, float] = {}
        self._feature_records_truncated = False

    def _engine(self, name: str) -> Any:
        if self._selected_detectors is not None:
            return self._selected_detectors[name]
        if self.detectors is not None:
            return self.detectors[name]
        return {
            "feature_3": ddos_detection_engine,
            "feature_4": recon_detection_engine,
            "feature_5": botnet_detection_engine,
            "feature_6": dns_detection_engine,
            "feature_7": encrypted_traffic_engine,
            "feature_8": exfiltration_detection_engine,
        }[name]

    def overview(self) -> dict[str, Any]:
        measurement_end = self._finished_monotonic if self._finished_monotonic is not None else time.monotonic()
        elapsed = max(0.0, measurement_end - self._started_monotonic) if self._started_monotonic else 0.0
        engine_metrics = self.engine.source_metrics["pcap_replay"]
        ddos_engine = self._engine("feature_3")
        recon_engine = self._engine("feature_4")
        botnet_engine = self._engine("feature_5")
        dns_engine = self._engine("feature_6")
        encrypted_engine = self._engine("feature_7")
        exfiltration_engine = self._engine("feature_8")
        ddos_metrics = ddos_engine._metrics["PCAP_REPLAY"]
        recon_status = recon_engine.source_status("PCAP_REPLAY")
        botnet_status = botnet_engine.status()
        botnet_source = botnet_status.get("sources", {}).get("PCAP_REPLAY", {})
        dns_status = dns_engine.status()
        dns_source = dns_status.get("sources", {}).get("PCAP_REPLAY", {})
        encrypted_status = encrypted_engine.status()
        encrypted_source = encrypted_status.get("sources", {}).get("PCAP_REPLAY", {})
        exfiltration_status = exfiltration_engine.status()
        exfiltration_source = exfiltration_status.get("sources", {}).get("PCAP_REPLAY", {})
        if "feature_4" not in self.enabled_detectors:
            recon_status = {"state": "NOT_SELECTED", "reason": "Detector stage was not requested."}
        if "feature_5" not in self.enabled_detectors:
            botnet_source = {"state": "NOT_SELECTED", "reason": "Detector stage was not requested."}
        if "feature_6" not in self.enabled_detectors:
            dns_source = {"state": "NOT_SELECTED", "reason": "Detector stage was not requested."}
        if "feature_7" not in self.enabled_detectors:
            encrypted_source = {"state": "NOT_SELECTED", "reason": "Detector stage was not requested."}
        if "feature_8" not in self.enabled_detectors:
            exfiltration_source = {"state": "NOT_SELECTED", "reason": "Detector stage was not requested."}
        if recon_status.get("capture_id") != self._run_id:
            recon_status = {
                "state": (
                    "WAITING_FOR_TRAFFIC" if self._run_id is None
                    else "UNCONFIGURED" if "not been configured" in (self._recon_start_reason or "").lower()
                    else "UNAVAILABLE"
                ),
                "reason": self._recon_start_reason,
                "configuration_version": None,
                "packets_processed": 0,
                "alerts_generated": 0,
                "alerts_updated": 0,
                "tracked_sources": 0,
                "tracked_destinations": 0,
                "tracked_ports": 0,
                "queue_drops": 0,
                "average_processing_latency_ms": None,
                "average_alert_publication_latency_ms": None,
            }
        if botnet_source.get("capture_id") != self._run_id:
            botnet_source = {
                "state": "WAITING_FOR_TRAFFIC" if self._run_id is None
                else "UNCONFIGURED" if botnet_status.get("configuration_state") == "UNCONFIGURED"
                else "DISABLED" if botnet_status.get("configuration_state") == "DISABLED"
                else "UNAVAILABLE",
                "reason": "; ".join(botnet_status.get("configuration_errors", [])) or self._botnet_start_reason,
                "source_run_id": None, "capture_id": self._run_id, "packets_processed": 0,
                "bytes_processed": 0, "metrics": {}, "latest_observations": [],
            }
        botnet_metrics = botnet_source.get("metrics") or {}
        if dns_source.get("capture_id") != self._run_id:
            dns_source = {
                "state": "WAITING_FOR_DNS_TRAFFIC" if self._run_id is None
                else "UNCONFIGURED" if dns_status.get("configuration_state") == "UNCONFIGURED"
                else "DISABLED" if dns_status.get("configuration_state") == "DISABLED"
                else "UNAVAILABLE",
                "reason": "; ".join(dns_status.get("configuration_errors", [])) or self._dns_start_reason,
                "capture_id": self._run_id, "metrics": {}, "observation_windows": {},
            }
        dns_metrics = dns_source.get("metrics") or {}
        if encrypted_source.get("capture_id") != self._run_id:
            encrypted_source = {
                "state": "WAITING_FOR_TRAFFIC" if self._run_id is None
                else "UNCONFIGURED" if encrypted_status.get("configuration_state") == "UNCONFIGURED"
                else "DISABLED" if encrypted_status.get("configuration_state") == "DISABLED"
                else "UNAVAILABLE",
                "reason": "; ".join(encrypted_status.get("configuration_errors", [])) or self._encrypted_start_reason,
                "capture_id": self._run_id, "metrics": {}, "flows": [],
            }
        encrypted_metrics = encrypted_source.get("metrics") or {}
        if exfiltration_source.get("capture_id") != self._run_id:
            configuration_state = str(exfiltration_status.get("state") or "UNAVAILABLE").upper()
            if configuration_state not in {"UNCONFIGURED", "INVALID", "DISABLED", "UNAVAILABLE"}:
                configuration_state = "UNAVAILABLE" if self._exfiltration_start_reason else "WAITING_FOR_TRAFFIC"
            exfiltration_source = {
                "state": configuration_state,
                "reason": self._exfiltration_start_reason or "; ".join(exfiltration_status.get("configuration_errors", [])) or None,
                "capture_id": self._run_id,
                "packets_processed": 0,
                "outbound_bytes": None,
                "metrics": {},
            }
        botnet_elapsed = botnet_source.get("processing_duration_seconds") or 0.0
        alert_count = max(0, ddos_metrics["alerts_generated"] - self._ddos_metrics_start.get("alerts_generated", 0))
        alert_latency_total = max(0.0, ddos_metrics["alert_generation_latency_ms_total"] - self._ddos_metrics_start.get("alert_generation_latency_ms_total", 0.0))
        cpu_end = self._cpu_finished if self._cpu_finished is not None else time.process_time()
        cpu_seconds = max(0.0, cpu_end - self._cpu_started) if self._started_monotonic else 0.0
        return {
            "source": "OFFLINE_PCAP_REPLAY",
            "label": "PCAP REPLAY — NOT LIVE SENSOR",
            "state": self._state,
            "running": self._state in self.ACTIVE_STATES,
            "paused": self._state == "PAUSED",
            "replay_id": self._run_id,
            "file_name": self._file_name,
            "file_size_bytes": self._file_size_bytes,
            "file_sha256": self._file_sha256,
            "speed": self._speed,
            "error": self._error,
            "started_at": self._started_at,
            "finished_at": self._finished_at,
            "last_packet_timestamp": self._last_packet_timestamp,
                "first_packet_timestamp": self._first_packet_timestamp,
            "metrics": {
                "packets_processed": self._packets,
                "bytes_processed": self._bytes,
                "packets_per_second": round(self._packets / elapsed, 3) if elapsed > 0 else None,
                "processing_packets_per_second": round(self._packets / elapsed, 3) if elapsed > 0 else None,
                "packets_per_second_semantics": "Replay processing throughput over backend wall-clock measurement time; not capture-time traffic rate.",
                "flows_per_second": round(self._flow_records_submitted / elapsed, 3) if elapsed > 0 else None,
                "megabits_per_second": round(self._bytes * 8 / elapsed / 1_000_000, 6) if elapsed > 0 else None,
                "flow_updates_published": self._flow_updates,
                "feature_windows_completed": self._windows,
                "flow_records_submitted": self._flow_records_submitted,
                "flow_records_dropped": self._dropped_records,
                "feature_records_truncated_by_config": self._feature_records_truncated,
                "average_packet_processing_latency_ms": round(self._processing_latency_sum_ms / self._packets, 6) if self._packets else None,
                "maximum_packet_processing_latency_ms": round(self._processing_latency_max_ms, 6) if self._packets else None,
                "alerts_generated": alert_count,
                "alerts_updated": max(0, ddos_metrics["alerts_updated"] - self._ddos_metrics_start.get("alerts_updated", 0)),
                "reconnaissance": {
                    "state": recon_status.get("state", "WAITING_FOR_TRAFFIC"),
                    "reason": recon_status.get("reason"),
                    "source_run_id": recon_status.get("source_run_id"),
                    "configuration_version": recon_status.get("configuration_version"),
                    "packets_processed": recon_status.get("packets_processed", 0),
                    "alerts_generated": recon_status.get("alerts_generated", 0),
                    "alerts_updated": recon_status.get("alerts_updated", 0),
                    "tracked_sources": recon_status.get("tracked_sources", 0),
                    "tracked_destinations": recon_status.get("tracked_destinations", 0),
                    "tracked_ports": recon_status.get("tracked_ports", 0),
                    "queue_drops": recon_status.get("queue_drops", 0),
                    "average_processing_latency_ms": recon_status.get("average_processing_latency_ms"),
                    "average_alert_publication_latency_ms": recon_status.get("average_alert_publication_latency_ms"),
                },
                "botnet_c2": {
                    "state": botnet_source.get("state", "WAITING_FOR_TRAFFIC"),
                    "reason": botnet_source.get("reason"),
                    "source_run_id": botnet_source.get("source_run_id"),
                    "capture_id": botnet_source.get("capture_id"),
                    "packets_processed": botnet_source.get("packets_processed", 0),
                    "bytes_processed": botnet_source.get("bytes_processed", 0),
                    "alerts_generated": botnet_metrics.get("alerts_generated", 0),
                    "alerts_updated": botnet_metrics.get("alerts_updated", 0),
                    "observation_events_processed": botnet_metrics.get("observation_events_processed", 0),
                    "observation_events_per_processing_second": (
                        round(botnet_metrics.get("observation_events_processed", 0) / botnet_elapsed, 3)
                        if botnet_elapsed > 0 else None
                    ),
                    "communication_events_started": botnet_metrics.get("communication_events_started", 0),
                    "periodicity_calculation_count": botnet_metrics.get("periodicity_calculation_count", 0),
                    "periodicity_calculation_latency_ms_max": botnet_metrics.get("periodicity_calculation_latency_ms_max"),
                    "alert_generation_latency_ms_max": botnet_metrics.get("alert_generation_latency_ms_max"),
                    "alert_publication_duration_ms_max": botnet_metrics.get("alert_publication_duration_ms_max"),
                    "queue_depth_peak": botnet_metrics.get("queue_depth_peak", 0),
                    "queue_drops": botnet_metrics.get("queue_drops", 0),
                    "state_capacity_drops": botnet_metrics.get("state_capacity_drops", 0),
                    "observation_capacity_drops": botnet_metrics.get("observation_capacity_drops", 0),
                    "processing_errors": botnet_metrics.get("processing_errors", 0),
                },
                "dns_detection": {
                    "state": dns_source.get("state", "WAITING_FOR_DNS_TRAFFIC"),
                    "reason": dns_source.get("reason"),
                    "source_run_id": dns_source.get("source_run_id"),
                    "capture_id": dns_source.get("capture_id"),
                    "dns_queries": dns_metrics.get("dns_queries", 0),
                    "dns_responses_observed": dns_metrics.get("dns_responses_observed", 0),
                    "malformed_dns_packets": dns_metrics.get("malformed_dns_packets", 0),
                    "alerts_generated": dns_metrics.get("alerts_generated", 0),
                    "alerts_updated": dns_metrics.get("alerts_updated", 0),
                    "queue_drops": dns_metrics.get("queue_drops", 0),
                    "observation_windows": dns_source.get("observation_windows", {}),
                    "dga_feature_extraction_latency_ms_max": dns_metrics.get("dga_feature_latency_ms_max"),
                    "tunnelling_feature_extraction_latency_ms_max": dns_metrics.get("tunnelling_feature_latency_ms_max"),
                    "alert_generation_latency_ms_max": dns_metrics.get("alert_generation_latency_ms_max"),
                    "alert_publication_duration_ms_max": dns_metrics.get("alert_publication_duration_ms_max"),
                    "worker_latency_ms_max": dns_metrics.get("worker_latency_ms_max"),
                    "queue_depth_peak": dns_metrics.get("queue_depth_peak", 0),
                },
                "encrypted_traffic": {
                    "state": encrypted_source.get("state", "WAITING_FOR_TRAFFIC"),
                    "reason": encrypted_source.get("reason"),
                    "source_run_id": encrypted_source.get("source_run_id"),
                    "capture_id": encrypted_source.get("capture_id"),
                    "packets_processed": encrypted_metrics.get("packets_processed", 0),
                    "tls_handshakes_processed": encrypted_metrics.get("tls_handshakes_processed", 0),
                    "client_hellos": encrypted_metrics.get("client_hellos", 0),
                    "server_hellos": encrypted_metrics.get("server_hellos", 0),
                    "ja3_calculated": encrypted_metrics.get("ja3_calculated", 0),
                    "ja3s_calculated": encrypted_metrics.get("ja3s_calculated", 0),
                    "ja4_calculated": encrypted_metrics.get("ja4_calculated", 0),
                    "quic_headers_parsed": encrypted_metrics.get("quic_headers_parsed", 0),
                    "alerts_generated": encrypted_metrics.get("alerts_generated", 0),
                    "queue_drops": encrypted_metrics.get("queue_drops", 0),
                    "processing_errors": encrypted_metrics.get("processing_errors", 0),
                },
                "data_exfiltration_detection": {
                    "state": exfiltration_source.get("state", "WAITING_FOR_TRAFFIC" if self._run_id is None else "UNAVAILABLE"),
                    "reason": exfiltration_source.get("reason", self._exfiltration_start_reason),
                    "source_run_id": exfiltration_source.get("source_run_id"),
                    "capture_id": exfiltration_source.get("capture_id"),
                    "packets_processed": exfiltration_source.get("packets_processed", 0),
                    "outbound_bytes": exfiltration_source.get("outbound_bytes"),
                    "alerts_generated": exfiltration_source.get("metrics", {}).get("alerts_generated", 0),
                    "queue_drops": exfiltration_source.get("metrics", {}).get("queue_drops", 0),
                },
                "average_alert_generation_latency_ms": round(alert_latency_total / alert_count, 6) if alert_count else None,
                "cpu_time_seconds": round(cpu_seconds, 6) if self._started_monotonic else None,
                "cpu_utilization_one_core_percent": round(cpu_seconds / elapsed * 100, 3) if elapsed > 0 else None,
                "process_working_set_baseline_bytes": self._working_set_baseline,
                "process_working_set_peak_sampled_bytes": self._working_set_peak,
                "queue_depth_current": self.engine.queue.qsize(),
                "queue_depth_peak_sampled": self._queue_depth_max,
                "queue_drops_total": max(0, engine_metrics["queue_drops"] - self._source_metrics_start.get("queue_drops", 0)),
                "processing_errors_total": max(0, engine_metrics["processing_errors"] - self._source_metrics_start.get("processing_errors", 0)),
                "measurement_duration_seconds": round(elapsed, 6),
                "capture_timestamp_span_seconds": self._capture_timestamp_span,
            },
            "benchmark_context": {
                "operating_system": platform.platform(),
                "architecture": platform.machine(),
                "processor": platform.processor() or None,
                "logical_cpu_count": __import__("os").cpu_count(),
                "python_version": platform.python_version(),
                "feature_window_seconds": settings.pcap_feature_window_seconds,
                "flow_state_limit": settings.pcap_feature_flow_state_limit,
                "window_packet_limit": settings.pcap_feature_window_packet_limit,
                "feature_record_limit": settings.pcap_feature_record_limit,
                "queue_capacity": self.engine.queue.maxsize,
                "dataset_name": self._file_name,
                "dataset_sha256": self._file_sha256,
                "dataset_size_bytes": self._file_size_bytes,
                "replay_speed_multiplier": self._speed,
                "reconnaissance_configuration_version": recon_status.get("configuration_version"),
                "botnet_configuration_version": botnet_source.get("configuration_version"),
                "dns_configuration_version": dns_source.get("configuration_version"),
            },
            "ai_ml_detection": {
                "started": self._ai_ml_started,
                "state": "RUNNING" if self._ai_ml_started else "MODEL_NOT_READY_OR_DISABLED",
                "reason": self._ai_ml_start_reason,
                "source_type": "PCAP_REPLAY",
                "source_run_id": self._run_id,
            },
            "live_sensor_metrics_separate": True,
            "physical_one_way_isolation": "NOT_VERIFIED_BY_SOFTWARE",
        }

    async def start(
        self,
        file_path: Path,
        *,
        file_name: str,
        file_sha256: str,
        speed: float,
        capture_id: str | None = None,
        owns_file: bool = True,
    ) -> dict[str, Any]:
        if self._state in self.ACTIVE_STATES:
            raise RuntimeError("A PCAP replay is already running")
        if ingestion.PcapReader is None:
            raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")
        if speed < 0 or speed > 100:
            raise ValueError("Replay speed must be between 0 (as fast as possible) and 100x")

        self._run_id = capture_id or __import__("uuid").uuid4().hex
        self._recon_started = False
        self._recon_start_reason = None
        self._botnet_started = False
        self._botnet_start_reason = None
        self._dns_started = False
        self._dns_start_reason = None
        self._encrypted_started = False
        self._encrypted_start_reason = None
        self._file_path = file_path
        self._owns_file = owns_file
        self._file_name = file_name[:255]
        self._file_sha256 = file_sha256
        self._file_size_bytes = file_path.stat().st_size
        self._speed = float(speed)
        self._ai_ml_started = False
        self._ai_ml_start_reason = None
        self._state = "STARTING"
        self._error = None
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._finished_at = None
        self._started_monotonic = time.monotonic()
        self._finished_monotonic = None
        self._packets = self._bytes = self._flow_updates = 0
        self._flow_records_submitted = self._dropped_records = self._windows = 0
        self._last_packet_timestamp = None
        self._first_packet_timestamp = None
        self._first_packet_epoch = None
        self._capture_timestamp_span = None
        self._processing_latency_sum_ms = self._processing_latency_max_ms = 0.0
        self._pcap_parser_latency_samples_ms.clear()
        self._feature2_latency_samples_ms.clear()
        self._feature2_cpu_time_seconds = 0.0
        self._detection_handoff_latency_samples_ms.clear()
        self._queue_depth_max = self.engine.queue.qsize()
        self._cpu_started = time.process_time()
        self._cpu_finished = None
        self._working_set_baseline = _process_working_set_bytes()
        self._working_set_peak = self._working_set_baseline
        self._feature_records_truncated = False
        self._source_metrics_start = dict(self.engine.source_metrics["pcap_replay"])
        self._resume_event = asyncio.Event()
        self._resume_event.set()
        self._state = "RUNNING"
        ddos_engine = self._engine("feature_3")
        recon_engine = self._engine("feature_4")
        botnet_engine = self._engine("feature_5")
        dns_engine = self._engine("feature_6")
        encrypted_engine = self._engine("feature_7")
        exfiltration_engine = self._engine("feature_8")
        if "feature_3" in self.enabled_detectors:
            ddos_result = await ddos_engine.start_source("PCAP_REPLAY", self._run_id)
            self._ddos_started = bool(ddos_result.get("started"))
            self._ddos_metrics_start = dict(ddos_engine._metrics["PCAP_REPLAY"])
        else:
            self._recon_start_reason = "Detector stage was not requested."
        if "feature_4" in self.enabled_detectors:
            recon_result = await recon_engine.start_source("PCAP_REPLAY", self._run_id)
            self._recon_started = bool(recon_result.get("started"))
            self._recon_start_reason = recon_result.get("reason")
        else:
            self._recon_start_reason = "Detector stage was not requested."
        if "feature_5" in self.enabled_detectors:
            botnet_result = await botnet_engine.start_source("PCAP_REPLAY", self._run_id, self._run_id)
            self._botnet_started = bool(botnet_result.get("started"))
            self._botnet_start_reason = botnet_result.get("reason")
        else:
            self._botnet_start_reason = "Detector stage was not requested."
        if "feature_6" in self.enabled_detectors:
            dns_result = await dns_engine.start_source("PCAP_REPLAY", self._run_id, self._run_id)
            self._dns_started = bool(dns_result.get("started"))
            self._dns_start_reason = dns_result.get("reason")
        else:
            self._dns_start_reason = "Detector stage was not requested."
        if "feature_7" in self.enabled_detectors:
            encrypted_result = await encrypted_engine.start_source("PCAP_REPLAY", source_run_id=self._run_id, capture_id=self._run_id)
            self._encrypted_started = bool(encrypted_result.get("started"))
            self._encrypted_start_reason = encrypted_result.get("reason")
        else:
            self._encrypted_start_reason = "Detector stage was not requested."
        if "feature_8" in self.enabled_detectors:
            exfiltration_result = await exfiltration_engine.start_source("PCAP_REPLAY", source_run_id=self._run_id, capture_id=self._run_id)
            self._exfiltration_started = bool(exfiltration_result.get("started"))
            self._exfiltration_start_reason = exfiltration_result.get("reason")
        else:
            self._exfiltration_start_reason = "Detector stage was not requested."
        if self.ai_ml_engine is not None:
            ai_ml_result = await self.ai_ml_engine.start_source("PCAP_REPLAY", source_run_id=self._run_id, capture_id=self._run_id)
            self._ai_ml_started = bool(ai_ml_result.get("started"))
            self._ai_ml_start_reason = ai_ml_result.get("reason")
        else:
            self._ai_ml_started = False
            self._ai_ml_start_reason = "Feature 9 is excluded from this benchmark because the approved model is MODEL_NOT_READY."
        self._resource_task = asyncio.create_task(self._sample_resources())
        self.task = asyncio.create_task(self._run())
        return self.overview()

    async def pause(self) -> dict[str, Any]:
        if self._state == "RUNNING" and self._resume_event is not None:
            self._resume_event.clear()
            self._state = "PAUSED"
        return self.overview()

    async def resume(self) -> dict[str, Any]:
        if self._state == "PAUSED" and self._resume_event is not None:
            self._state = "RUNNING"
            self._resume_event.set()
        return self.overview()

    async def cancel(self) -> dict[str, Any]:
        if self.task and not self.task.done():
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
        return self.overview()

    async def shutdown(self) -> None:
        await self.cancel()
        if self._resource_task:
            self._resource_task.cancel()
            await asyncio.gather(self._resource_task, return_exceptions=True)

    async def _sample_resources(self) -> None:
        while self._state in self.ACTIVE_STATES:
            value = _process_working_set_bytes()
            if value is not None:
                self._working_set_peak = max(self._working_set_peak or value, value)
            self._queue_depth_max = max(self._queue_depth_max, self.engine.queue.qsize())
            await asyncio.sleep(0.2)

    async def _wait_for_replay_delay(self, delay: float) -> None:
        if delay <= 0:
            await asyncio.sleep(0)
            return
        remaining = delay
        while remaining > 0:
            assert self._resume_event is not None
            await self._resume_event.wait()
            started = time.monotonic()
            await asyncio.sleep(min(remaining, 0.05))
            elapsed = time.monotonic() - started
            if self._resume_event.is_set():
                remaining = max(0.0, remaining - elapsed)

    def _new_extractor(self, window_index: int) -> StreamingFeatureExtractor:
        configuration = get_protected_network_configuration()
        return StreamingFeatureExtractor(
            f"{self._run_id}:{window_index}",
            window_seconds=settings.pcap_feature_window_seconds,
            max_flows=settings.pcap_feature_flow_state_limit,
            max_window_packets=settings.pcap_feature_window_packet_limit,
            direction_classification_status=configuration.status,
        )

    @staticmethod
    def _packet_metadata(packet: Any) -> dict[str, Any]:
        ip_layer = packet[ingestion.IP] if ingestion.IP is not None and packet.haslayer(ingestion.IP) else (
            packet[ingestion.IPv6] if ingestion.IPv6 is not None and packet.haslayer(ingestion.IPv6) else None
        )
        protocol, source_port, destination_port, tcp_flags, _, _ = ingestion._packet_protocol(packet, ip_layer)
        source_ip = str(ip_layer.src) if ip_layer is not None else None
        destination_ip = str(ip_layer.dst) if ip_layer is not None else None
        timestamp = float(packet.time)
        timestamp_iso = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        original = getattr(packet, "original", None)
        size = int(len(original) if original is not None else len(packet))
        dns_packet_metadata = ingestion._dns_packet_metadata(packet)
        dns_queries = ingestion._dns_query_questions(dns_packet_metadata)
        return {
            "timestamp": timestamp,
            "timestamp_iso": timestamp_iso,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "packet_size_bytes": size,
            "tcp_flags": tcp_flags,
            "dns_queries": dns_queries,
            "dns_packet_metadata": dns_packet_metadata,
            "transport_protocol": "TCP" if ingestion.TCP is not None and packet.haslayer(ingestion.TCP) else "UDP" if ingestion.UDP is not None and packet.haslayer(ingestion.UDP) else None,
            "encrypted_dns_candidate": dns_packet_metadata.get("encrypted_candidate"),
            "direction": classify_packet_direction(source_ip, destination_ip),
        }

    async def _publish_window(self, extractor: StreamingFeatureExtractor, window_index: int) -> None:
        snapshot = extractor.snapshot(max(1, int(settings.pcap_feature_record_limit)))
        self._windows += 1
        self._feature_records_truncated = self._feature_records_truncated or bool(snapshot.get("records_truncated"))
        records = snapshot.get("records", [])
        for record in records:
            flow = record["flow"]
            groups = record["feature_groups"]
            volume = groups["traffic_volume"]["cumulative"]
            timing = groups["timing"]["cumulative_interarrival"]
            directional = groups["directional_volume"]
            source_behavior = groups["source_behavior"]
            dns_names = [item.get("name") for item in groups["dns"].get("name_samples", []) if item.get("name")]
            feature = {
                "replay_id": self._run_id,
                "window_index": window_index,
                "flow_id": record["flow_id"],
                "timestamp": record["last_observation"],
                "flow": flow,
                "feature_record": record,
            }
            await self.engine.ws.broadcast_json({
                "type": "pcap_replay_window",
                "source": "OFFLINE_PCAP_REPLAY",
                "simulated": False,
                "payload": feature,
            })
            raw = {
                "capture_id": self._run_id,
                "flow_id": f"{record['flow_id']}:window:{window_index}",
                "timestamp": record["last_observation"],
                "source_ip": flow["source_ip"],
                "destination_ip": flow["destination_ip"],
                "source_port": flow["source_port"],
                "destination_port": flow["destination_port"],
                "protocol": flow["protocol"],
                "packet_count": volume["packet_count"],
                "byte_count": volume["byte_count"],
                "duration_seconds": (
                    volume["duration_seconds"]
                    if volume.get("duration_seconds") is not None and volume["duration_seconds"] > 0
                    else None
                ),
                "iat_mean": timing.get("mean_seconds"),
                "iat_std": timing.get("stddev_seconds"),
                "syn_rate": groups["tcp"].get("syn_rate_per_second"),
                "unique_ports": source_behavior.get("window_unique_destination_ports"),
                "unique_destinations": source_behavior.get("window_unique_destination_hosts"),
                "inbound_bytes": directional["window"].get("inbound_bytes"),
                "outbound_bytes": directional["window"].get("outbound_bytes"),
                "dns_queries": dns_names,
                "ja3": groups["encrypted_transport"].get("metadata", {}).get("ja3"),
                "tls_version": groups["encrypted_transport"].get("metadata", {}).get("tls_version"),
                "cipher": groups["encrypted_transport"].get("metadata", {}).get("cipher"),
                "direction": flow.get("direction"),
            }
            if await self.engine.submit(raw, source="sih_replay"):
                self._flow_records_submitted += 1
            else:
                self._dropped_records += 1
            self._queue_depth_max = max(self._queue_depth_max, self.engine.queue.qsize())
        await self.engine.ws.broadcast_json({
            "type": "pcap_replay_window_complete",
            "source": "OFFLINE_PCAP_REPLAY",
            "replay_id": self._run_id,
            "window_index": window_index,
            "feature_flow_count": len(records),
            "untracked_packet_count": snapshot.get("untracked_packet_count", 0),
        })

    async def _run(self) -> None:
        reader = None
        extractor = self._new_extractor(0)
        window_index = 0
        window_start: float | None = None
        previous_timestamp: float | None = None
        try:
            if ingestion.PcapReader is None:
                raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")
            reader = ingestion.PcapReader(str(self._file_path))
            for packet in reader:
                assert self._resume_event is not None
                await self._resume_event.wait()
                packet_started = time.perf_counter()
                metadata = self._packet_metadata(packet)
                parse_latency_ms = (time.perf_counter() - packet_started) * 1000
                self._pcap_parser_latency_samples_ms.append(parse_latency_ms)
                timestamp = metadata["timestamp"]
                if previous_timestamp is not None and self._speed > 0:
                    await self._wait_for_replay_delay(max(0.0, timestamp - previous_timestamp) / self._speed)
                if window_start is None:
                    window_start = timestamp
                elif timestamp - window_start >= settings.pcap_feature_window_seconds:
                    await self._publish_window(extractor, window_index)
                    window_index += 1
                    window_start = timestamp
                    extractor = self._new_extractor(window_index)

                feature_packet = {key: value for key, value in metadata.items() if key != "timestamp_iso"}
                feature_packet["flow_id"] = None
                feature_packet["direction"] = classify_packet_direction(metadata["source_ip"], metadata["destination_ip"])
                feature_started = time.perf_counter()
                feature2_started = time.perf_counter()
                feature2_cpu_started = time.thread_time()
                feature_record = extractor.consume(feature_packet)
                self._feature2_latency_samples_ms.append((time.perf_counter() - feature2_started) * 1000)
                self._feature2_cpu_time_seconds += max(0.0, time.thread_time() - feature2_cpu_started)
                detection_handoff_started = time.perf_counter()
                if feature_record is not None:
                    feature_packet["flow_id"] = feature_record.get("flow_id")
                    if self.ai_ml_engine is not None:
                        await self.ai_ml_engine.submit_record(
                            feature_record, source_type="PCAP_REPLAY", source_run_id=self._run_id,
                            capture_id=self._run_id, wait_for_capacity=True,
                        )
                if "feature_3" in self.enabled_detectors:
                    await self._engine("feature_3").submit_packet(
                        feature_packet, "PCAP_REPLAY", feature_record=feature_record, capture_id=self._run_id,
                    )
                if "feature_4" in self.enabled_detectors:
                    await self._engine("feature_4").submit_packet(
                        feature_packet, "PCAP_REPLAY", feature_record=feature_record, capture_id=self._run_id,
                    )
                if "feature_5" in self.enabled_detectors:
                    await self._engine("feature_5").submit_packet(
                        feature_packet, "PCAP_REPLAY", feature_record=feature_record, capture_id=self._run_id,
                    )
                if "feature_6" in self.enabled_detectors:
                    await self._engine("feature_6").submit_packet(
                        feature_packet, "PCAP_REPLAY", capture_id=self._run_id,
                    )
                if "feature_7" in self.enabled_detectors:
                    encrypted_segment = PassiveEncryptedPacketParser.packet_segment(packet)
                    # The existing Feature 7 parser receives visible transport metadata only.
                    await self._engine("feature_7").submit_packet(
                        {**feature_packet, "_encrypted_transport_segment": encrypted_segment},
                        "PCAP_REPLAY", capture_id=self._run_id,
                    )
                if "feature_8" in self.enabled_detectors:
                    await self._engine("feature_8").submit_packet(
                        feature_packet, "PCAP_REPLAY", capture_id=self._run_id, feature_record=feature_record,
                    )
                self._detection_handoff_latency_samples_ms.append(
                    (time.perf_counter() - detection_handoff_started) * 1000,
                )
                latency_ms = parse_latency_ms + (time.perf_counter() - feature_started) * 1000
                self._processing_latency_sum_ms += latency_ms
                self._processing_latency_max_ms = max(self._processing_latency_max_ms, latency_ms)
                self._packets += 1
                self._bytes += metadata["packet_size_bytes"]
                self._last_packet_timestamp = metadata["timestamp_iso"]
                if self._first_packet_timestamp is None:
                    self._first_packet_timestamp = metadata["timestamp_iso"]
                    self._first_packet_epoch = timestamp
                if self._first_packet_epoch is not None:
                    self._capture_timestamp_span = max(self._capture_timestamp_span or 0.0, timestamp - self._first_packet_epoch, 0.0)
                await self.engine.ws.broadcast_json({
                    "type": "pcap_replay_packet",
                    "source": "OFFLINE_PCAP_REPLAY",
                    "simulated": False,
                    "payload": {"replay_id": self._run_id, "packet_number": self._packets, **metadata},
                })
                if feature_record is not None:
                    self._flow_updates += 1
                    await self.engine.ws.broadcast_json({
                        "type": "pcap_replay_flow_update",
                        "source": "OFFLINE_PCAP_REPLAY",
                        "simulated": False,
                        "payload": {"replay_id": self._run_id, "feature_record": feature_record},
                    })
                previous_timestamp = timestamp
                if self._packets % 100 == 0:
                    self._queue_depth_max = max(self._queue_depth_max, self.engine.queue.qsize())

            if self._packets:
                await self._publish_window(extractor, window_index)
            await self.engine.queue.join()
            self._state = "COMPLETED"
        except asyncio.CancelledError:
            self._state = "CANCELLED"
            raise
        except Exception as exc:
            self._state = "FAILED"
            self._error = f"{type(exc).__name__}: {exc}"[:500]
        finally:
            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass
            self._finished_at = datetime.now(timezone.utc).isoformat()
            self._finished_monotonic = time.monotonic()
            self._cpu_finished = time.process_time()
            final_working_set = _process_working_set_bytes()
            if final_working_set is not None:
                self._working_set_peak = max(self._working_set_peak or final_working_set, final_working_set)
            if self._state == "COMPLETED" and self._packets:
                self.last_successful_ingestion_at = self._finished_at
            if self._resource_task:
                self._resource_task.cancel()
                await asyncio.gather(self._resource_task, return_exceptions=True)
                self._resource_task = None
            await self.engine.stop_workers("pcap_replay")
            if self._ddos_started:
                await self._engine("feature_3").stop_source("PCAP_REPLAY")
                self._ddos_started = False
            if self._recon_started:
                await self._engine("feature_4").stop_source("PCAP_REPLAY")
                self._recon_started = False
            if self._botnet_started:
                await self._engine("feature_5").stop_source("PCAP_REPLAY")
                self._botnet_started = False
            if self._dns_started:
                await self._engine("feature_6").stop_source("PCAP_REPLAY")
                self._dns_started = False
            if self._encrypted_started:
                await self._engine("feature_7").stop_source("PCAP_REPLAY")
                self._encrypted_started = False
            if self._exfiltration_started:
                await self._engine("feature_8").stop_source("PCAP_REPLAY", cancelled=self._state != "COMPLETED")
                self._exfiltration_started = False
            if self._ai_ml_started and self.ai_ml_engine is not None:
                await self.ai_ml_engine.stop_source("PCAP_REPLAY", source_run_id=self._run_id)
                self._ai_ml_started = False
            if self._owns_file and self._file_path is not None:
                self._file_path.unlink(missing_ok=True)
            await self.engine.ws.broadcast_json({
                "type": "pcap_replay_state",
                "source": "OFFLINE_PCAP_REPLAY",
                "payload": self.overview(),
            })
            self.task = None


pcap_replay = PcapReplayManager(traffic_engine)

__all__ = ["PcapReplayManager", "pcap_replay"]
