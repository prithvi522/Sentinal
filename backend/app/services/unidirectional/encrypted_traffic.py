"""Passive, metadata-only TLS/QUIC analysis service."""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import queue
import statistics
import time
import uuid
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy import desc, select

from app.db.session import SessionLocal as _default_session_factory, contextual_session_factory
SessionLocal = contextual_session_factory(_default_session_factory)
from app.models.encrypted_traffic import (
    EncryptedFingerprintIntelligence, EncryptedTrafficAlert, EncryptedTrafficConfig,
    EncryptedTrafficObservation,
)
from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration
from app.services.unidirectional.encrypted_protocols import PARSER_VERSION, PassiveEncryptedPacketParser


SOURCES = frozenset({"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"})
SIMULATED = frozenset({"demo", "demo_feed", "demo_simulation", "attack_simulator", "sih_demo", "simulated", "sih_benchmark"})
MAX_FLOW_SAMPLES = 4096
MAX_HISTORY_PAGE = 500
MAX_DISTRIBUTION_VALUES = 4096
MAX_WINDOW_SUMMARY_VALUES = 500
MAX_FLOW_ALERT_REFERENCES = 128
MAX_FINGERPRINT_INTELLIGENCE_RECORDS = 100_000


def parse_timestamp(value: Any) -> tuple[float, str] | None:
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            stamp = float(value)
            if not math.isfinite(stamp):
                return None
            dt = datetime.fromtimestamp(stamp, timezone.utc)
        elif isinstance(value, str) and value.strip():
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
        elif isinstance(value, datetime):
            dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            dt = dt.astimezone(timezone.utc)
        else:
            return None
        return dt.timestamp(), dt.isoformat()
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _summary(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"available": False, "count": 0, "minimum": None, "maximum": None, "mean": None,
                "median": None, "standard_deviation": None, "coefficient_of_variation": None,
                "reason": "INSUFFICIENT_DATA"}
    mean = statistics.fmean(values)
    stddev = statistics.pstdev(values) if len(values) > 1 else None
    return {"available": True, "count": len(values), "minimum": min(values), "maximum": max(values),
            "mean": mean, "median": statistics.median(values), "standard_deviation": stddev,
            "coefficient_of_variation": stddev / mean if stddev is not None and mean > 0 else None,
            "reason": None if len(values) > 1 else "INSUFFICIENT_DATA_FOR_VARIANCE"}


def _new_metrics() -> dict[str, Any]:
    return {
        "packets_received": 0, "packets_processed": 0, "tls_candidate_packets": 0,
        "quic_candidate_packets": 0, "tls_handshakes_processed": 0, "client_hellos": 0,
        "server_hellos": 0, "ja3_calculated": 0, "ja3s_calculated": 0, "ja4_calculated": 0,
        "ja3_unavailable": 0, "ja3s_not_observed": 0, "ja4_unavailable": 0,
        "quic_headers_parsed": 0, "quic_truncated_packets": 0, "quic_unsupported_versions": 0,
        "invalid_or_incomplete_tls": 0, "missing_timestamps": 0, "queue_drops": 0,
        "processing_errors": 0, "flow_state_evictions": 0, "window_state_evictions": 0, "alerts_generated": 0,
        "alerts_updated": 0, "metrics_publish_count": 0, "queue_depth_peak": 0,
        "last_packet_timestamp": None, "last_processing_error": None,
        "encrypted_payloads_inspected": 0, "payload_decryption": "DISABLED",
        "tls_version_counts": {}, "cipher_suite_counts": {}, "alpn_counts": {},
        "fingerprint_counts": {}, "classification_counts": {},
        "distribution_overflow_counts": {"tls_version_counts": 0, "cipher_suite_counts": 0,
                                          "alpn_counts": 0, "fingerprint_counts": 0},
        "tls_extraction_latency_ms_total": 0.0, "tls_extraction_latency_ms_max": 0.0,
        "tls_extraction_latency_count": 0, "quic_extraction_latency_ms_total": 0.0,
        "quic_extraction_latency_ms_max": 0.0, "quic_extraction_latency_count": 0,
        "detection_latency_ms_total": 0.0, "detection_latency_ms_max": 0.0,
        "detection_latency_count": 0, "alert_publication_ms_total": 0.0,
        "alert_publication_ms_max": 0.0, "alert_publication_count": 0,
    }


class EncryptedTrafficEngine:
    def __init__(self, *, queue_capacity: int = 10_000) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(1, queue_capacity))
        self.queue_capacity = max(1, queue_capacity)
        self._runs: dict[str, dict[str, Any]] = {}
        self._latest: dict[str, dict[str, Any]] = {}
        self._task: asyncio.Task | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake: asyncio.Event | None = None
        self._broadcaster = None

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def _increment_distribution(metrics: dict[str, Any], name: str, value: Any) -> None:
        key = str(value)
        values = metrics[name]
        if key in values:
            values[key] += 1
        elif len(values) < MAX_DISTRIBUTION_VALUES:
            values[key] = 1
        else:
            metrics["distribution_overflow_counts"][name] += 1

    @staticmethod
    def load_configuration() -> tuple[EncryptedTrafficConfiguration | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(EncryptedTrafficConfig, 1)
            if row is None:
                return None, None, ["Encrypted traffic configuration has not been saved by an administrator."]
            try:
                return EncryptedTrafficConfiguration.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                return None, row.version, [
                    f"{'.'.join(map(str, item['loc']))}: {item['msg']}" for item in exc.errors()
                ]
        except Exception as exc:
            return None, None, [f"Encrypted traffic storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(configuration: EncryptedTrafficConfiguration, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(EncryptedTrafficConfig, 1)
            version = row.version + 1 if row else 1
            payload = configuration.model_dump(mode="json")
            if row:
                row.version, row.payload, row.updated_by = version, payload, updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            else:
                db.add(EncryptedTrafficConfig(id=1, version=version, payload=payload, updated_by=updated_by))
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def start_source(self, source_type: str, *, source_run_id: str | None = None,
                           capture_id: str | None = None) -> dict[str, Any]:
        source = source_type.upper()
        if source not in SOURCES:
            raise ValueError("Only explicit LIVE_SENSOR, PCAP_REPLAY, or HISTORICAL_CAPTURE actions are accepted")
        if source in self._runs:
            return {"started": False, "reason": f"{source} analysis is already active."}
        config, version, errors = self.load_configuration()
        if config is None or version is None:
            return {"started": False, "reason": "; ".join(errors)}
        if not config.enabled:
            return {"started": False, "reason": "Encrypted traffic analysis is disabled by administrator configuration."}
        run = {
            "source_type": source, "source_run_id": source_run_id or uuid.uuid4().hex,
            "capture_id": capture_id, "configuration": config, "configuration_version": version,
            "active": True, "sequence": 0, "parser": PassiveEncryptedPacketParser(max_streams=config.maximum_tracked_flows),
            "flows": OrderedDict(), "alerts": OrderedDict(), "last_alerts": {}, "dirty_alerts": OrderedDict(),
            "events": deque(), "watermark": None,
            "metrics": _new_metrics(), "started_at": datetime.now(timezone.utc).isoformat(),
            "last_publish_packet": 0,
        }
        self._runs[source] = run
        self._latest[source] = run
        if self._task is None or self._task.done():
            self._loop = asyncio.get_running_loop()
            self._wake = asyncio.Event()
            self._task = asyncio.create_task(self._worker(), name="sih26145-encrypted-traffic-worker")
        return {"started": True, "source_type": source, "source_run_id": run["source_run_id"],
                "capture_id": capture_id, "configuration_version": version}

    def _enqueue(self, packet: dict[str, Any], source: str, capture_id: str | None = None,
                 feature_record: dict[str, Any] | None = None) -> bool:
        run = self._runs.get(source.upper())
        if run is None or self._loop is None or self._wake is None:
            return False
        origin = str(packet.get("origin") or "").lower().replace("-", "_")
        if packet.get("simulated") is True or origin in SIMULATED:
            return False
        run["metrics"]["packets_received"] += 1
        try:
            self.queue.put_nowait({"packet": dict(packet),
                                   "feature_record": dict(feature_record) if isinstance(feature_record, dict) else None,
                                   "source": source.upper(),
                                   "capture_id": capture_id or packet.get("capture_id"),
                                   "enqueued": time.perf_counter()})
            run["metrics"]["queue_depth_peak"] = max(run["metrics"]["queue_depth_peak"], self.queue.qsize())
            self._loop.call_soon_threadsafe(self._wake.set)
            return True
        except (queue.Full, RuntimeError):
            run["metrics"]["queue_drops"] += 1
            return False

    async def submit_packet(self, packet: dict[str, Any], source_type: str, *, capture_id: str | None = None) -> bool:
        return self._enqueue(packet, source_type, capture_id)

    def submit_packet_threadsafe(self, packet: dict[str, Any], source_type: str = "LIVE_SENSOR",
                                 *, capture_id: str | None = None,
                                 feature_record: dict[str, Any] | None = None) -> bool:
        return self._enqueue(packet, source_type, capture_id, feature_record)

    async def _worker(self) -> None:
        assert self._wake is not None
        wake = self._wake
        while True:
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                wake.clear()
                if not self.queue.empty():
                    continue
                await wake.wait()
                continue
            try:
                await self._process_item(item)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run = self._runs.get(item["source"])
                if run:
                    run["metrics"]["processing_errors"] += 1
                    run["metrics"]["last_processing_error"] = f"{type(exc).__name__}: {exc}"[:300]
            finally:
                self.queue.task_done()

    async def _process_item(self, item: dict[str, Any]) -> None:
        run = self._runs.get(item["source"])
        if run is None:
            return
        packet = item["packet"]
        metrics = run["metrics"]
        metrics["packets_processed"] += 1
        parsed_timestamp = parse_timestamp(packet.get("timestamp", packet.get("time")))
        if parsed_timestamp is None:
            metrics["missing_timestamps"] += 1
        else:
            metrics["last_packet_timestamp"] = parsed_timestamp[1]
        started = time.perf_counter()
        parser = run["parser"]
        if packet.get("encrypted_transport_metadata") and not packet.get("_encrypted_transport_segment"):
            metadata = dict(packet["encrypted_transport_metadata"])
        else:
            config = run["configuration"]
            metadata = parser.inspect(
                packet, tls_enabled=config.tls_enabled, quic_enabled=config.quic_enabled,
                ja3_enabled=config.ja3_enabled, ja3s_enabled=config.ja3s_enabled,
                ja4_enabled=config.ja4_enabled,
            )
        config = run["configuration"]
        classification = str(metadata.get("classification") or "UNKNOWN").upper()
        if (classification in {"TLS", "TLS_CANDIDATE"} and not config.tls_enabled) or (
            classification in {"QUIC", "QUIC_CANDIDATE"} and not config.quic_enabled
        ):
            metadata = {"classification": "UNKNOWN", "status": "DISABLED_BY_CONFIGURATION"}
        metadata = self._safe_metadata(metadata, run["configuration"])
        classification = str(metadata.get("classification") or "UNKNOWN").upper()
        metrics["classification_counts"][classification] = metrics["classification_counts"].get(classification, 0) + 1
        if classification == "TLS_CANDIDATE" or classification == "TLS":
            metrics["tls_candidate_packets"] += 1
        if classification == "QUIC_CANDIDATE" or classification == "QUIC":
            metrics["quic_candidate_packets"] += 1
        if metadata.get("hello_type") in {"CLIENT_HELLO", "SERVER_HELLO"}:
            metrics["tls_handshakes_processed"] += 1
        if metadata.get("hello_type") == "CLIENT_HELLO":
            metrics["client_hellos"] += 1
        if metadata.get("hello_type") == "SERVER_HELLO":
            metrics["server_hellos"] += 1
        if metadata.get("ja3"):
            metrics["ja3_calculated"] += 1
        elif metadata.get("hello_type") == "CLIENT_HELLO":
            metrics["ja3_unavailable"] += 1
        if metadata.get("ja3s"):
            metrics["ja3s_calculated"] += 1
        if metadata.get("hello_type") == "CLIENT_HELLO" and not metadata.get("ja4"):
            metrics["ja4_unavailable"] += 1
        if metadata.get("ja4"):
            metrics["ja4_calculated"] += 1
        if classification in {"QUIC", "QUIC_CANDIDATE"}:
            if metadata.get("status") in {"AVAILABLE", "VERSION_NEGOTIATION", "SHORT_HEADER_METADATA_LIMITED"}:
                metrics["quic_headers_parsed"] += 1
            if metadata.get("status") == "TRUNCATED_PACKET":
                metrics["quic_truncated_packets"] += 1
            if metadata.get("status") == "UNSUPPORTED_QUIC_VERSION":
                metrics["quic_unsupported_versions"] += 1
        if metadata.get("status") in {"UNSUPPORTED_TLS_STRUCTURE", "TRUNCATED_RECORD", "INCOMPLETE_HANDSHAKE"}:
            metrics["invalid_or_incomplete_tls"] += 1

        if classification in {"UNKNOWN", "NOT_ENCRYPTED_CANDIDATE"}:
            await self._publish_metrics_if_due(run)
            return

        flow_id = str(packet.get("flow_id") or "|".join((
            str(packet.get("source_ip", packet.get("source"))),
            str(packet.get("destination_ip", packet.get("destination"))),
            str(packet.get("source_port") or 0), str(packet.get("destination_port") or 0),
            str(packet.get("transport_protocol") or packet.get("protocol") or "UNKNOWN"),
        )))[:128]
        flow = run["flows"].get(flow_id)
        if flow is None:
            if len(run["flows"]) >= run["configuration"].maximum_tracked_flows:
                _, evicted = run["flows"].popitem(last=False)
                await asyncio.to_thread(self._persist_observation, run, evicted)
                metrics["flow_state_evictions"] += 1
            flow = {
                "flow_id": flow_id, "source_ip": packet.get("source_ip", packet.get("source")),
                "destination_ip": packet.get("destination_ip", packet.get("destination")),
                "source_port": packet.get("source_port"), "destination_port": packet.get("destination_port"),
                "transport_protocol": packet.get("transport_protocol") or packet.get("protocol"),
                "protocol_classification": classification, "source_type": run["source_type"],
                "source_run_id": run["source_run_id"], "capture_id": item["capture_id"],
                "packet_count": 0, "byte_count": 0, "packet_sizes": deque(maxlen=MAX_FLOW_SAMPLES),
                "timestamped_packet_count": 0, "timestamped_byte_count": 0,
                "samples": deque(maxlen=MAX_FLOW_SAMPLES),
                "timestamps": deque(maxlen=MAX_FLOW_SAMPLES), "first_observation": None, "last_observation": None,
                "tls_metadata": [], "quic_metadata": [], "alert_ids": [],
            }
            run["flows"][flow_id] = flow
        else:
            flow["protocol_classification"] = classification if classification != "UNKNOWN" else flow["protocol_classification"]
        run["flows"].move_to_end(flow_id)
        flow["packet_count"] += 1
        packet_size = packet.get("packet_size_bytes") or packet.get("size")
        if isinstance(packet_size, (int, float)) and not isinstance(packet_size, bool) and packet_size >= 0:
            flow["byte_count"] += int(packet_size)
            flow["packet_sizes"].append(float(packet_size))
        if parsed_timestamp:
            flow["timestamps"].append(parsed_timestamp[0])
            flow["timestamped_packet_count"] += 1
            flow["timestamped_byte_count"] += int(packet_size or 0)
            flow["samples"].append({"timestamp_epoch": parsed_timestamp[0], "timestamp": parsed_timestamp[1],
                                    "packet_size_bytes": int(packet_size or 0), "flow_id": flow_id,
                                    "source_ip": flow.get("source_ip"), "destination_ip": flow.get("destination_ip"),
                                    "classification": classification})
            first_seen = parse_timestamp(flow.get("first_observation"))
            last_seen = parse_timestamp(flow.get("last_observation"))
            if first_seen is None or parsed_timestamp[0] < first_seen[0]:
                flow["first_observation"] = parsed_timestamp[1]
            if last_seen is None or parsed_timestamp[0] > last_seen[0]:
                flow["last_observation"] = parsed_timestamp[1]
            run["watermark"] = parsed_timestamp[0] if run["watermark"] is None else max(run["watermark"], parsed_timestamp[0])
            run["events"].append({"timestamp_epoch": parsed_timestamp[0], "timestamp": parsed_timestamp[1],
                                  "flow_id": flow_id, "source_ip": flow.get("source_ip"),
                                  "destination_ip": flow.get("destination_ip"), "classification": classification,
                                  "metadata": self._safe_metadata(metadata, run["configuration"]),
                                  "packet_size_bytes": int(packet_size or 0)})
            maximum_window = max(run["configuration"].observation_windows_seconds)
            cutoff = run["watermark"] - maximum_window
            while run["events"] and run["events"][0]["timestamp_epoch"] < cutoff:
                run["events"].popleft()
            while len(run["events"]) > run["configuration"].maximum_retained_observations:
                run["events"].popleft()
                metrics["window_state_evictions"] += 1
        if metadata.get("hello_type") or metadata.get("tls_record_type"):
            safe = self._safe_metadata(metadata, run["configuration"])
            flow["tls_metadata"].append(safe)
            del flow["tls_metadata"][:-16]
            for key, label, target in (("tls_version", None, "tls_version_counts"),
                                       ("ja3", "JA3", "fingerprint_counts"),
                                       ("ja3s", "JA3S", "fingerprint_counts"),
                                       ("ja4", "JA4", "fingerprint_counts")):
                value = safe.get(key)
                if value:
                    metric_key = f"{label}:{value}" if label else str(value)
                    self._increment_distribution(metrics, target, metric_key)
            for cipher in safe.get("cipher_suites", []):
                self._increment_distribution(metrics, "cipher_suite_counts", cipher)
            for protocol in safe.get("alpn", []):
                self._increment_distribution(metrics, "alpn_counts", protocol)
        if classification in {"QUIC", "QUIC_CANDIDATE"}:
            safe = self._safe_metadata(metadata, run["configuration"])
            flow["quic_metadata"].append(safe)
            del flow["quic_metadata"][:-64]

        analysis = self._flow_analysis(flow)
        latency = max(0.0, (time.perf_counter() - started) * 1000)
        if classification in {"TLS", "TLS_CANDIDATE"}:
            metrics["tls_extraction_latency_ms_total"] += latency
            metrics["tls_extraction_latency_ms_max"] = max(metrics["tls_extraction_latency_ms_max"], latency)
            metrics["tls_extraction_latency_count"] += 1
        elif classification in {"QUIC", "QUIC_CANDIDATE"}:
            metrics["quic_extraction_latency_ms_total"] += latency
            metrics["quic_extraction_latency_ms_max"] = max(metrics["quic_extraction_latency_ms_max"], latency)
            metrics["quic_extraction_latency_count"] += 1

        if parsed_timestamp:
            detection_started = time.perf_counter()
            for window_seconds in run["configuration"].observation_windows_seconds:
                await self._evaluate_alerts(run, flow, metadata, analysis, packet, window_seconds)
            detection_latency = max(0.0, (time.perf_counter() - detection_started) * 1000)
            metrics["detection_latency_ms_total"] += detection_latency
            metrics["detection_latency_ms_max"] = max(metrics["detection_latency_ms_max"], detection_latency)
            metrics["detection_latency_count"] += 1
        await self._publish_metrics_if_due(run, flow, analysis)
        if segment := packet.get("_encrypted_transport_segment"):
            flags = int(segment.get("flags") or 0)
            if flags & 0x05:  # FIN or RST; drop buffered stream state without retaining payload.
                parser._streams.pop(flow_id, None)

    async def _publish_metrics_if_due(self, run: dict[str, Any], flow: dict[str, Any] | None = None,
                                      analysis: dict[str, Any] | None = None) -> None:
        interval = run["configuration"].metrics_publish_interval_packets
        processed = run["metrics"]["packets_processed"]
        if processed == 0 or processed % interval:
            return
        run["metrics"]["metrics_publish_count"] += 1
        if self._broadcaster:
            try:
                await self._broadcaster({"type": "encrypted_traffic_metrics", "channel": "unidirectional_alert",
                                         "payload": {"source_type": run["source_type"], "capture_id": run["capture_id"],
                                                     "metrics": run["metrics"],
                                                     "flow": self._public_flow(flow, analysis) if flow else None}})
            except Exception:
                pass
        if run["dirty_alerts"]:
            await asyncio.to_thread(self._flush_alert_updates, run)

    @staticmethod
    def _safe_metadata(metadata: dict[str, Any], config: EncryptedTrafficConfiguration) -> dict[str, Any]:
        allowed = {
            "status", "hello_type", "transport", "legacy_version", "tls_version", "supported_versions",
            "server_hello_present", "client_hello_present", "ja3_status", "ja3s_status", "ja4_status",
            "ja4_reason", "cipher_suites", "cipher_suite_count", "extension_ids", "supported_groups",
            "ec_point_formats", "signature_algorithms", "alpn", "sni", "sni_status",
            "encrypted_client_hello_indicator", "session_id_length", "session_id_present", "handshake_message_length",
            "tls_record_type", "tls_record_type_name", "tls_record_version", "tls_record_length_bytes",
            "metadata_source", "parser_version", "ja3", "ja3_canonical", "ja3s", "ja3s_canonical",
            "ja4", "classification", "reason", "header_form", "fixed_bit_observed", "quic_version",
            "packet_type", "supported_versions_observed", "destination_connection_id_length",
            "source_connection_id_length", "header_length_bytes", "packet_size_bytes", "encrypted_payload",
            "spin_bit", "payload_decryption", "timestamp", "flow_id",
        }
        if not config.ja3_enabled:
            allowed.discard("ja3")
            allowed.discard("ja3_canonical")
        if not config.ja3s_enabled:
            allowed.discard("ja3s")
            allowed.discard("ja3s_canonical")
        if not config.ja4_enabled:
            allowed.discard("ja4")
        return {key: value for key, value in metadata.items() if key in allowed and isinstance(value, (str, int, float, bool, list, type(None)))}

    @staticmethod
    def _flow_analysis(flow: dict[str, Any]) -> dict[str, Any]:
        sizes = list(flow["packet_sizes"])
        timestamps = sorted(flow["timestamps"])
        intervals = [right - left for left, right in zip(timestamps, timestamps[1:]) if right >= left]
        first = parse_timestamp(flow.get("first_observation"))
        last = parse_timestamp(flow.get("last_observation"))
        duration = (last[0] - first[0]) if first and last else None
        return {
            "packet_size": _summary(sizes), "inter_arrival_seconds": _summary(intervals),
            "flow_duration_seconds": duration if duration is not None and duration >= 0 else None,
            "packet_sizes_observed": len(sizes), "timestamps_observed": len(timestamps),
            "packet_size_samples": sizes[-128:], "interarrival_samples_seconds": intervals[-128:],
            "timestamp_source": "observed packet capture timestamps; replay processing speed excluded",
        }

    async def _evaluate_alerts(self, run: dict[str, Any], flow: dict[str, Any], metadata: dict[str, Any],
                              analysis: dict[str, Any], packet: dict[str, Any], window_seconds: int) -> None:
        config = run["configuration"]
        cutoff = (run["watermark"] or 0) - window_seconds
        window_events = [item for item in run["events"] if item["timestamp_epoch"] >= cutoff]
        flow_events = [item for item in window_events if item["flow_id"] == flow["flow_id"]]
        handshake_events = [item for item in window_events if item["metadata"].get("hello_type")]
        window_sizes = [float(item["packet_size_bytes"]) for item in flow_events]
        window_times = sorted(float(item["timestamp_epoch"]) for item in flow_events)
        window_intervals = [right - left for left, right in zip(window_times, window_times[1:])]
        window_analysis = {"packet_size": _summary(window_sizes), "inter_arrival_seconds": _summary(window_intervals),
                           "flow_duration_seconds": window_times[-1] - window_times[0] if len(window_times) > 1 else None,
                           "packet_sizes_observed": len(window_sizes), "timestamps_observed": len(window_times),
                           "packet_size_samples": window_sizes[-128:], "interarrival_samples_seconds": window_intervals[-128:],
                           "timestamp_source": "observed packet capture timestamps; replay processing speed excluded"}
        common = {"flow_id": flow["flow_id"], "flow_references": [flow["flow_id"]],
                  "tls_metadata": flow["tls_metadata"][-1] if flow["tls_metadata"] else None,
                  "quic_metadata": flow["quic_metadata"][-1] if flow["quic_metadata"] else None,
                  "flow_analysis": window_analysis, "packet_count": len(flow_events),
                  "byte_count": sum(int(item["packet_size_bytes"]) for item in flow_events), "source_type": flow["source_type"],
                  "source_run_id": flow["source_run_id"], "capture_id": flow["capture_id"]}
        if config.fingerprint_analysis_enabled:
            for fingerprint_type, field in (("JA3", "ja3"), ("JA3S", "ja3s"), ("JA4", "ja4")):
                fingerprint = metadata.get(field)
                if not fingerprint:
                    continue
                seen = sum(1 for item in handshake_events if item["metadata"].get(field) == fingerprint)
                total = len(handshake_events)
                if total >= config.minimum_observation_count and seen <= config.rare_fingerprint_maximum_occurrences:
                    await self._emit_alert(run, flow, "UNUSUAL_TLS_FINGERPRINT", config.fingerprint_severity,
                                           {**common, "fingerprint_type": fingerprint_type, "fingerprint": fingerprint,
                                            "fingerprint_count_in_window": seen,
                                            "handshake_observations_in_window": total,
                                            "configured_maximum_occurrences": config.rare_fingerprint_maximum_occurrences,
                                            "intelligence": self._lookup_intelligence(fingerprint_type, fingerprint),
                                            "observation_window_seconds": window_seconds}, window_seconds)
        if config.metadata_anomaly_analysis_enabled and metadata.get("status") in {
            "UNSUPPORTED_TLS_STRUCTURE", "TRUNCATED_RECORD",
        }:
            anomalies = [item for item in window_events if item["metadata"].get("status") in {
                "UNSUPPORTED_TLS_STRUCTURE", "TRUNCATED_RECORD",
            }]
            if len(anomalies) >= config.tls_metadata_anomaly_minimum_observations:
                await self._emit_alert(run, flow, "TLS_METADATA_ANOMALY", config.tls_metadata_anomaly_severity,
                                       {**common, "status": metadata.get("status"), "reason": metadata.get("reason"),
                                        "observed_anomalies_in_window": len(anomalies),
                                        "configured_minimum_observations": config.tls_metadata_anomaly_minimum_observations,
                                        "observation_window_seconds": window_seconds}, window_seconds)
        if config.behavior_analysis_enabled and len(flow_events) >= config.minimum_packets_for_behavior:
            size_cv = window_analysis["packet_size"].get("coefficient_of_variation")
            timing_cv = window_analysis["inter_arrival_seconds"].get("coefficient_of_variation")
            reasons = []
            if size_cv is not None and size_cv >= config.packet_size_cv_threshold:
                reasons.append("packet_size_coefficient_of_variation_threshold")
            if timing_cv is not None and timing_cv >= config.interarrival_cv_threshold:
                reasons.append("interarrival_coefficient_of_variation_threshold")
            destinations = [item["destination_ip"] for item in window_events if item.get("source_ip") == flow.get("source_ip")]
            concentration = Counter(destinations).most_common(1)[0][1] / len(destinations) if destinations else None
            if concentration is not None and concentration >= config.destination_concentration_threshold:
                reasons.append("destination_concentration_threshold")
            if reasons:
                await self._emit_alert(run, flow, "ENCRYPTED_TRAFFIC_BEHAVIOR_ANOMALY", config.behavior_severity,
                                       {**common, "matched_indicators": reasons, "packet_size_cv": size_cv,
                                        "interarrival_cv": timing_cv, "source_destination_concentration": concentration,
                                        "destination_observation_count": len(destinations),
                                        "observation_window_seconds": window_seconds}, window_seconds)
        if config.quic_enabled and metadata.get("classification") in {"QUIC", "QUIC_CANDIDATE"}:
            if metadata.get("status") in {"TRUNCATED_PACKET", "UNSUPPORTED_QUIC_VERSION"}:
                occurrences = sum(1 for item in window_events if item["metadata"].get("status") == metadata.get("status")
                                  and item["classification"] in {"QUIC", "QUIC_CANDIDATE"})
                if occurrences >= config.quic_metadata_anomaly_minimum_observations:
                    await self._emit_alert(run, flow, "QUIC_METADATA_ANOMALY", config.quic_severity,
                                           {**common, "metadata_status": metadata.get("status"),
                                            "occurrences_in_retained_observations": occurrences,
                                            "threshold": config.quic_metadata_anomaly_minimum_observations,
                                            "observation_window_seconds": window_seconds,
                                            "payload_decryption": "DISABLED"}, window_seconds)

    async def _emit_alert(self, run: dict[str, Any], flow: dict[str, Any], threat_class: str,
                          severity: str, evidence: dict[str, Any], window_seconds: int) -> None:
        key = (flow["flow_id"], threat_class, window_seconds)
        prior = run["last_alerts"].get(key)
        timestamp = parse_timestamp(flow.get("last_observation"))
        if timestamp is None:
            return
        alert_epoch = timestamp[0]
        alert_time = timestamp[1]
        cooldown = run["configuration"].alert_cooldown_seconds
        if prior and cooldown and alert_epoch - prior["last_epoch"] < cooldown:
            alert = prior["alert"]
            alert["last_observation"] = max(alert["last_observation"], alert_time)
            alert["evidence"] = evidence
            prior["last_epoch"] = max(alert_epoch, prior["last_epoch"])
            run["dirty_alerts"][key] = prior
            run["metrics"]["alerts_updated"] += 1
        else:
            maximum_alerts = run["configuration"].maximum_retained_alerts
            while len(run["alerts"]) >= maximum_alerts:
                evicted_id, evicted = run["alerts"].popitem(last=False)
                evicted_key = (evicted.get("flow_id"), evicted.get("threat_class"), evicted.get("observation_window_seconds"))
                evicted_prior = run["last_alerts"].get(evicted_key)
                if evicted_prior and evicted_prior["alert"].get("alert_id") == evicted_id:
                    run["last_alerts"].pop(evicted_key, None)
                run["dirty_alerts"].pop(evicted_key, None)
            alert_id = uuid.uuid4().hex
            alert = {
                "alert_id": alert_id, "aggregate_incident_id": alert_id, "timestamp": alert_time,
                "first_observation": alert_time, "last_observation": alert_time,
                "threat_class": threat_class, "confidence_score": None,
                "confidence_interpretation": "No statistical probability is assigned; indicators and measurements are supplied in evidence.",
                "severity": severity, "source_type": run["source_type"], "source_run_id": run["source_run_id"],
                "capture_id": run["capture_id"], "flow_id": flow["flow_id"],
                "observation_window_seconds": window_seconds,
                "flow_references": [flow["flow_id"]], "source_ip": flow.get("source_ip"),
                "destination_ip": flow.get("destination_ip"), "protocol_classification": flow.get("protocol_classification"),
                "detector_version": PARSER_VERSION, "evidence": evidence,
                "origin": "sih26145", "simulated": False, "payload_decryption": "DISABLED",
            }
            dedupe_key = hashlib.sha256(f"{run['source_run_id']}|{key}".encode()).hexdigest()
            prior = {"alert": alert, "dedupe_key": dedupe_key, "scope_key": key, "last_epoch": alert_epoch}
            run["last_alerts"][key] = prior
            run["alerts"][alert_id] = alert
            flow["alert_ids"].append(alert_id)
            del flow["alert_ids"][:-MAX_FLOW_ALERT_REFERENCES]
            run["metrics"]["alerts_generated"] += 1
            await asyncio.to_thread(self._persist_alert, alert, run["configuration"].maximum_retained_alerts)
        if self._broadcaster:
            try:
                started = time.perf_counter()
                await self._broadcaster({"type": "encrypted_traffic_alert", "channel": "unidirectional_alert", "payload": alert})
                elapsed = max(0.0, (time.perf_counter() - started) * 1000)
                run["metrics"]["alert_publication_ms_total"] += elapsed
                run["metrics"]["alert_publication_ms_max"] = max(run["metrics"]["alert_publication_ms_max"], elapsed)
                run["metrics"]["alert_publication_count"] += 1
            except Exception:
                pass

    async def _publish_flow(self, run: dict[str, Any], flow: dict[str, Any]) -> None:
        await asyncio.to_thread(self._persist_observation, run, flow)

    @staticmethod
    def _public_flow(flow: dict[str, Any], analysis: dict[str, Any] | None = None) -> dict[str, Any]:
        values = {key: value for key, value in flow.items() if key not in {"packet_sizes", "timestamps"}}
        values.pop("samples", None)
        computed = analysis or EncryptedTrafficEngine._flow_analysis(flow)
        values["packet_size"] = computed["packet_size"]
        values["inter_arrival_seconds"] = computed["inter_arrival_seconds"]
        values["flow_duration_seconds"] = computed["flow_duration_seconds"]
        values["packet_size_samples"] = list(flow["packet_sizes"])[-128:]
        values["interarrival_samples_seconds"] = computed["interarrival_samples_seconds"]
        values["capture_time_packets_per_second"] = (
            flow.get("timestamped_packet_count", len(flow.get("timestamps", []))) / computed["flow_duration_seconds"]
            if computed["flow_duration_seconds"] and computed["flow_duration_seconds"] > 0 else None
        )
        values["capture_time_bytes_per_second"] = (
            flow.get("timestamped_byte_count", flow["byte_count"]) / computed["flow_duration_seconds"]
            if computed["flow_duration_seconds"] and computed["flow_duration_seconds"] > 0 else None
        )
        values["rate_timestamp_source"] = "capture packet timestamps; replay processing throughput excluded"
        return values

    @staticmethod
    def _persist_observation(run: dict[str, Any], flow: dict[str, Any]) -> None:
        db = SessionLocal()
        try:
            query = db.query(EncryptedTrafficObservation).filter(
                EncryptedTrafficObservation.source_type == run["source_type"],
                EncryptedTrafficObservation.source_run_id == run["source_run_id"],
                EncryptedTrafficObservation.flow_id == flow["flow_id"],
            )
            row = query.first()
            parsed = parse_timestamp(flow.get("last_observation"))
            stamp = datetime.fromtimestamp(parsed[0], timezone.utc).replace(tzinfo=None) if parsed else datetime.now(timezone.utc).replace(tzinfo=None)
            values = EncryptedTrafficEngine._public_flow(flow)
            if row:
                row.timestamp, row.metadata_json = stamp, values
            else:
                db.add(EncryptedTrafficObservation(
                    timestamp=stamp, source_type=run["source_type"], source_run_id=run["source_run_id"],
                    capture_id=flow.get("capture_id"), flow_id=flow["flow_id"],
                    source_ip=flow.get("source_ip"), destination_ip=flow.get("destination_ip"),
                    destination_port=flow.get("destination_port"), classification=flow["protocol_classification"],
                    metadata_json=values,
                ))
            # Bulk deletes do not reliably flush pending ORM state first.
            # Flush before selecting retained IDs so the newly written row is
            # included in the configured retention window.
            db.flush()
            retained = select(EncryptedTrafficObservation.id).order_by(desc(EncryptedTrafficObservation.timestamp), desc(EncryptedTrafficObservation.id)).limit(run["configuration"].maximum_retained_observations)
            db.query(EncryptedTrafficObservation).filter(~EncryptedTrafficObservation.id.in_(retained)).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _persist_alert(alert: dict[str, Any], maximum: int) -> None:
        db = SessionLocal()
        try:
            db.add(EncryptedTrafficAlert(
                alert_id=alert["alert_id"], timestamp=datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None),
                source_type=alert["source_type"], source_run_id=alert["source_run_id"], capture_id=alert.get("capture_id"),
                flow_id=alert["flow_id"], threat_class=alert["threat_class"], severity=alert["severity"],
                alert_json=json.loads(json.dumps(alert)),
            ))
            # Make the new alert visible to the retention subquery before its
            # bulk delete executes.
            db.flush()
            retained = select(EncryptedTrafficAlert.id).order_by(desc(EncryptedTrafficAlert.timestamp), desc(EncryptedTrafficAlert.id)).limit(maximum)
            db.query(EncryptedTrafficAlert).filter(~EncryptedTrafficAlert.id.in_(retained)).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _flush_alert_updates(self, run: dict[str, Any]) -> None:
        # Alerts are immutable rows; cooldown updates are represented as fresh
        # retained versions under the same incident identifier.
        for prior in run["dirty_alerts"].values():
            self._update_persisted_alert(prior["alert"])
        run["dirty_alerts"].clear()

    @staticmethod
    def _update_persisted_alert(alert: dict[str, Any]) -> None:
        db = SessionLocal()
        try:
            row = db.query(EncryptedTrafficAlert).filter_by(alert_id=alert["alert_id"]).first()
            if row:
                row.alert_json = json.loads(json.dumps(alert))
                parsed = parse_timestamp(alert["last_observation"])
                if parsed:
                    row.timestamp = datetime.fromtimestamp(parsed[0], timezone.utc).replace(tzinfo=None)
                db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _lookup_intelligence(fingerprint_type: str, fingerprint_value: str) -> dict[str, Any]:
        db = SessionLocal()
        try:
            rows = db.query(EncryptedFingerprintIntelligence).filter_by(
                fingerprint_type=fingerprint_type, fingerprint_value=fingerprint_value,
            ).all()
            return {"state": "CONFIGURED_MATCH" if rows else "NO_MATCH",
                    "records": [{"source": row.source, "dataset_version": row.dataset_version,
                                 "known_application_label": row.known_application_label,
                                 "provenance": row.provenance, "reliability": row.reliability,
                                 "last_updated": row.last_updated.isoformat()} for row in rows]}
        except Exception:
            return {"state": "INTELLIGENCE_NOT_CONFIGURED", "records": []}
        finally:
            db.close()

    async def stop_source(self, source_type: str) -> None:
        source = source_type.upper()
        run = self._runs.get(source)
        if run is None:
            return
        await asyncio.to_thread(self.queue.join)
        run["active"] = False
        self._runs.pop(source, None)
        for flow in run["flows"].values():
            await self._publish_flow(run, flow)
        if run["dirty_alerts"]:
            await asyncio.to_thread(self._flush_alert_updates, run)
        if self._runs:
            return
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = self._loop = self._wake = None

    async def analyze_historical(self, capture_id: str, packets: Iterable[dict[str, Any]]) -> dict[str, Any]:
        if self._runs:
            raise RuntimeError("Stop other encrypted traffic sources before historical analysis")
        started = await self.start_source("HISTORICAL_CAPTURE", source_run_id=f"historical-{capture_id}", capture_id=capture_id)
        if not started.get("started"):
            raise RuntimeError(started.get("reason") or "Encrypted traffic analysis is not configured")
        try:
            for packet in packets:
                item = dict(packet)
                item["capture_id"] = capture_id
                if not await self.submit_packet(item, "HISTORICAL_CAPTURE", capture_id=capture_id):
                    raise RuntimeError("Historical analysis queue rejected an observation")
            await asyncio.to_thread(self.queue.join)
        finally:
            await self.stop_source("HISTORICAL_CAPTURE")
        return self.source_status("HISTORICAL_CAPTURE")

    async def shutdown(self) -> None:
        for source in list(self._runs):
            await self.stop_source(source)

    def source_status(self, source_type: str) -> dict[str, Any]:
        source = source_type.upper()
        run = self._runs.get(source) or self._latest.get(source)
        if run is None:
            return {"source_type": source, "state": "WAITING_FOR_TRAFFIC", "metrics": _new_metrics(), "flows": []}
        return self._source_status(run)

    @classmethod
    def _source_status(cls, run: dict[str, Any]) -> dict[str, Any]:
        flows = [cls._public_flow(flow) for flow in run["flows"].values()]
        return {"source_type": run["source_type"], "source_run_id": run["source_run_id"],
                "capture_id": run["capture_id"], "state": "RUNNING" if run["active"] else "COMPLETED",
                "configuration_version": run["configuration_version"], "metrics": dict(run["metrics"]),
                "flows": flows[-100:], "flow_count_retained": len(run["flows"]),
                "alerts": list(run["alerts"].values())[-100:], "timestamp_source": "capture packet timestamp in UTC",
            "observation_windows": cls._window_summary(run),
                "payload_decryption": "DISABLED"}

    @staticmethod
    def _window_summary(run: dict[str, Any]) -> dict[str, Any]:
        def bounded(counter: Counter) -> tuple[dict[str, int], int, bool]:
            selected = counter.most_common(MAX_WINDOW_SUMMARY_VALUES)
            return dict(selected), len(counter), len(counter) > MAX_WINDOW_SUMMARY_VALUES

        output = {}
        watermark = run["watermark"]
        for seconds in run["configuration"].observation_windows_seconds:
            selected = [event for event in run["events"] if watermark is not None and event["timestamp_epoch"] >= watermark - seconds]
            versions = Counter(str(event["metadata"].get("tls_version")) for event in selected if event["metadata"].get("tls_version"))
            fingerprints = Counter(f"{label}:{event['metadata'].get(key)}" for event in selected
                                   for key, label in (("ja3", "JA3"), ("ja3s", "JA3S"), ("ja4", "JA4"))
                                   if event["metadata"].get(key))
            alpns = Counter(str(value) for event in selected for value in event["metadata"].get("alpn", []))
            ciphers = Counter(str(value) for event in selected for value in event["metadata"].get("cipher_suites", []))
            destinations = Counter(str(event["destination_ip"]) for event in selected if event.get("destination_ip"))
            sizes = [float(event["packet_size_bytes"]) for event in selected]
            times = sorted(float(event["timestamp_epoch"]) for event in selected)
            intervals = [right - left for left, right in zip(times, times[1:])]
            version_values, version_unique, version_truncated = bounded(versions)
            fingerprint_values, fingerprint_unique, fingerprint_truncated = bounded(fingerprints)
            alpn_values, alpn_unique, alpn_truncated = bounded(alpns)
            cipher_values, cipher_unique, cipher_truncated = bounded(ciphers)
            destination_values, destination_unique, destination_truncated = bounded(destinations)
            output[str(seconds)] = {
                "observation_count": len(selected), "tls_version_counts": version_values,
                "fingerprint_counts": fingerprint_values, "alpn_counts": alpn_values,
                "cipher_suite_counts": cipher_values, "destination_counts": destination_values,
                "distribution_unique_counts": {"tls_versions": version_unique, "fingerprints": fingerprint_unique,
                                                "alpn": alpn_unique, "cipher_suites": cipher_unique,
                                                "destinations": destination_unique},
                "distribution_truncated": {"tls_versions": version_truncated, "fingerprints": fingerprint_truncated,
                                            "alpn": alpn_truncated, "cipher_suites": cipher_truncated,
                                            "destinations": destination_truncated},
                "packet_size": _summary(sizes), "inter_arrival_seconds": _summary(intervals),
                "timestamp_source": "capture packet timestamps in UTC; replay speed excluded",
            }
        return output

    def status(self) -> dict[str, Any]:
        configuration, version, errors = self.load_configuration()
        state = "CONFIGURED" if configuration and configuration.enabled else "DISABLED" if configuration else "UNCONFIGURED" if version is None else "INVALID"
        if any("unavailable" in error.lower() for error in errors):
            state = "UNAVAILABLE"
        db = SessionLocal()
        try:
            intel_count = db.query(EncryptedFingerprintIntelligence).count()
            intel_status = "CONFIGURED" if intel_count else "INTELLIGENCE_NOT_CONFIGURED"
        except Exception as exc:
            intel_count, intel_status = None, f"UNAVAILABLE: {type(exc).__name__}: {exc}"
        finally:
            db.close()
        return {"service": "Feature 7 Encrypted Traffic Analysis Engine", "detector_version": PARSER_VERSION,
                "status": "available" if configuration and configuration.enabled else "unavailable",
                "configuration_state": state, "configuration_valid": configuration is not None,
                "configuration_enabled": configuration.enabled if configuration is not None else None,
                "enabled_detectors": [name for name, enabled in (
                    ("tls_metadata", configuration.tls_enabled if configuration else False),
                    ("quic_metadata", configuration.quic_enabled if configuration else False),
                    ("tls_fingerprint_analysis", configuration.fingerprint_analysis_enabled if configuration else False),
                    ("tls_metadata_anomaly", configuration.metadata_anomaly_analysis_enabled if configuration else False),
                    ("encrypted_flow_behavior", configuration.behavior_analysis_enabled if configuration else False),
                ) if enabled],
                "configuration_version": version, "configuration_errors": errors,
                "payload_decryption": "DISABLED_BY_IMPLEMENTATION",
                "privacy_contract": "No TLS/QUIC payload decryption, key extraction, interception, probing, or outbound connections.",
                "tls_parser": {"available": True, "name": PARSER_VERSION, "visible_handshakes_only": True,
                               "ja3": "implemented from complete visible ClientHello fields",
                               "ja3s": "implemented from complete visible ServerHello fields",
                               "ja4": "JA4-compatible TLS-over-TCP ClientHello implementation; QUIC JA4 unavailable without handshake decryption"},
                "quic_parser": {"available": True, "fields": "invariant long-header fields only; short-header metadata limited",
                                "payload": "encrypted and unavailable; never decrypted"},
                "fingerprint_intelligence": {"state": intel_status, "record_count": intel_count,
                                              "source": "administrator-imported local records only; no mandatory external calls"},
                "active_worker_count": int(bool(self._task and not self._task.done())),
                "active_sources": sorted(self._runs), "queue": {"depth": self.queue.qsize(), "capacity": self.queue_capacity},
                "sources": {source: self.source_status(source) for source in SOURCES}}

    def history(self, *, limit: int = 100, offset: int = 0, source_type: str | None = None,
                capture_id: str | None = None, threat_class: str | None = None) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(EncryptedTrafficAlert)
            if source_type:
                query = query.filter(EncryptedTrafficAlert.source_type == source_type)
            if capture_id:
                query = query.filter(EncryptedTrafficAlert.capture_id == capture_id)
            if threat_class:
                query = query.filter(EncryptedTrafficAlert.threat_class == threat_class)
            total = query.count()
            rows = query.order_by(desc(EncryptedTrafficAlert.timestamp), desc(EncryptedTrafficAlert.id)).offset(offset).limit(min(limit, MAX_HISTORY_PAGE)).all()
            return {"items": [row.alert_json for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    def observations(self, *, limit: int = 100, offset: int = 0, source_type: str | None = None,
                     capture_id: str | None = None) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(EncryptedTrafficObservation)
            if source_type:
                query = query.filter(EncryptedTrafficObservation.source_type == source_type)
            if capture_id:
                query = query.filter(EncryptedTrafficObservation.capture_id == capture_id)
            total = query.count()
            rows = query.order_by(desc(EncryptedTrafficObservation.timestamp), desc(EncryptedTrafficObservation.id)).offset(offset).limit(min(limit, MAX_HISTORY_PAGE)).all()
            return {"items": [row.metadata_json for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        db = SessionLocal()
        try:
            row = db.query(EncryptedTrafficAlert).filter_by(alert_id=alert_id).first()
            return row.alert_json if row else None
        finally:
            db.close()

    @staticmethod
    def list_intelligence(limit: int = 100, offset: int = 0) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(EncryptedFingerprintIntelligence)
            total = query.count()
            rows = query.order_by(EncryptedFingerprintIntelligence.fingerprint_type,
                                  EncryptedFingerprintIntelligence.fingerprint_value).offset(offset).limit(min(limit, MAX_HISTORY_PAGE)).all()
            return {"items": [{"fingerprint_type": row.fingerprint_type, "fingerprint_value": row.fingerprint_value,
                                "source": row.source, "dataset_version": row.dataset_version,
                                "known_application_label": row.known_application_label, "provenance": row.provenance,
                                "reliability": row.reliability, "last_updated": row.last_updated.isoformat()} for row in rows],
                    "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    @staticmethod
    def upsert_intelligence(record, *, updated_by: str) -> dict[str, Any]:
        db = SessionLocal()
        try:
            row = db.query(EncryptedFingerprintIntelligence).filter_by(
                fingerprint_type=record.fingerprint_type, fingerprint_value=record.fingerprint_value,
                source=record.source, dataset_version=record.dataset_version,
            ).first()
            if row is None and db.query(EncryptedFingerprintIntelligence).count() >= MAX_FINGERPRINT_INTELLIGENCE_RECORDS:
                raise ValueError(f"Local fingerprint intelligence reached the bounded limit of {MAX_FINGERPRINT_INTELLIGENCE_RECORDS} records.")
            values = record.model_dump()
            if row:
                for field, value in values.items():
                    setattr(row, field, value)
                row.last_updated = datetime.now(timezone.utc).replace(tzinfo=None)
            else:
                row = EncryptedFingerprintIntelligence(**values)
                db.add(row)
            db.commit()
            return {**values, "last_updated": row.last_updated.isoformat(), "updated_by": updated_by}
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


encrypted_traffic_engine = EncryptedTrafficEngine()
