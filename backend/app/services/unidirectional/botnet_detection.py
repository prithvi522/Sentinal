"""Bounded, passive Feature 5 periodic-communication indicator engine."""
from __future__ import annotations

import asyncio
import bisect
import hashlib
import ipaddress
import json
import math
import queue
import statistics
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy import desc, select

from app.db.session import SessionLocal as _default_session_factory, contextual_session_factory
SessionLocal = contextual_session_factory(_default_session_factory)
from app.models.botnet_detection import BotnetDetectionAlert, BotnetDetectionConfig
from app.schemas.botnet_detection import BotnetDetectionConfiguration


DETECTOR_VERSION = "sih26145-botnet-c2-1.0.0"
SOURCE_TYPES = ("LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE")
SIMULATED_ORIGINS = frozenset({
    "attack_simulator", "demo", "demo_feed", "demo_simulation", "sih_demo", "sih_benchmark", "simulated",
})
MAX_QUEUE_CAPACITY = 10_000
MAX_ALERT_FLOW_REFERENCES = 2_000
MAX_HISTORY_PAGE_SIZE = 500
VALID_DIRECTIONS = frozenset({"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL", "UNKNOWN"})


def parse_observation_time(value: Any) -> tuple[float, str] | None:
    """Parse an observed packet timestamp as UTC epoch and ISO text; never invent one."""
    try:
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            timestamp = float(value)
            if not math.isfinite(timestamp):
                return None
            parsed = datetime.fromtimestamp(timestamp, timezone.utc)
        elif isinstance(value, datetime):
            parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
        elif isinstance(value, str) and value.strip():
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
        else:
            return None
        return parsed.timestamp(), parsed.isoformat()
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def calculate_interarrival_statistics(timestamps: Iterable[float]) -> dict[str, Any]:
    """Calculate exact timestamp deltas in chronological order, including duplicates."""
    valid = []
    for value in timestamps:
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(number):
            valid.append(number)
    ordered = sorted(valid)
    if len(ordered) < 2:
        return {
            "status": "INSUFFICIENT_DATA", "observation_count": len(ordered),
            "interval_count": 0, "intervals_seconds": [], "mean_interval_seconds": None,
            "median_interval_seconds": None, "minimum_interval_seconds": None,
            "maximum_interval_seconds": None, "standard_deviation_seconds": None,
            "coefficient_of_variation": None, "median_absolute_deviation_seconds": None,
            "median_absolute_deviation_ratio": None, "timing_jitter_seconds": None,
            "observed_span_seconds": None,
        }
    intervals = [right - left for left, right in zip(ordered, ordered[1:])]
    mean = statistics.fmean(intervals)
    median = statistics.median(intervals)
    stddev = statistics.pstdev(intervals)
    mad = statistics.median(abs(value - median) for value in intervals)
    return {
        "status": "AVAILABLE" if mean > 0 else "ZERO_DURATION",
        "observation_count": len(ordered),
        "interval_count": len(intervals),
        "intervals_seconds": intervals,
        "mean_interval_seconds": mean,
        "median_interval_seconds": median,
        "minimum_interval_seconds": min(intervals),
        "maximum_interval_seconds": max(intervals),
        "standard_deviation_seconds": stddev,
        "coefficient_of_variation": stddev / mean if mean > 0 else None,
        "median_absolute_deviation_seconds": mad,
        "median_absolute_deviation_ratio": mad / median if median > 0 else None,
        "timing_jitter_seconds": mad,
        "observed_span_seconds": ordered[-1] - ordered[0],
    }


@dataclass(frozen=True)
class _Observation:
    timestamp: float | None
    timestamp_iso: str | None
    timestamp_source: str
    sequence: int
    flow_id: str
    communication_id: str
    flow_first_timestamp: float | None
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    direction: str
    packet_count: int
    byte_count: int | None


@dataclass
class _KeyState:
    events: list[tuple[float, int, _Observation]] = field(default_factory=list)
    first_seen_by_flow: dict[str, float] = field(default_factory=dict)
    watermark: float | None = None
    discarded_observations: int = 0
    out_of_order_observations: int = 0
    duplicate_timestamp_pairs: int = 0


@dataclass
class _DestinationWindowState:
    events: list[tuple[float, int, _Observation]] = field(default_factory=list)
    destination_packet_counts: Counter[str] = field(default_factory=Counter)
    destination_port_counts: Counter[int] = field(default_factory=Counter)
    total_packets: int = 0


@dataclass
class _SourceRun:
    source_type: str
    source_run_id: str
    capture_id: str | None
    configuration: BotnetDetectionConfiguration
    configuration_version: int
    active: bool = True
    sequence: int = 0
    states: OrderedDict[tuple[str, str, int, str], _KeyState] = field(default_factory=OrderedDict)
    source_events: OrderedDict[str, list[tuple[float, int, _Observation]]] = field(default_factory=OrderedDict)
    source_watermarks: dict[str, float] = field(default_factory=dict)
    destination_windows: dict[tuple[str, int], _DestinationWindowState] = field(default_factory=dict)
    last_alert_published_packets: int = 0
    metrics: dict[str, Any] = field(default_factory=dict)
    latest_observations: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=250))
    alerts: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=250))
    incidents: dict[tuple[Any, ...], dict[str, Any]] = field(default_factory=dict)
    final_analysis_levels: dict[str, Any] | None = None
    final_tracked_communication_keys: int = 0
    final_tracked_sources: int = 0
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_monotonic: float = field(default_factory=time.perf_counter)


def _new_metrics() -> dict[str, Any]:
    return {
        "packets_received": 0,
        "packets_processed": 0,
        "bytes_processed": 0,
        "timestamped_observations": 0,
        "missing_timestamp_observations": 0,
        "missing_endpoint_observations": 0,
        "invalid_endpoint_observations": 0,
        "late_observations_excluded": 0,
        "out_of_order_observations": 0,
        "duplicate_timestamps": 0,
        "queue_drops": 0,
        "state_capacity_drops": 0,
        "observation_capacity_drops": 0,
        "processing_errors": 0,
        "last_processing_error": None,
        "feature_updates_consumed": 0,
        "observation_events_processed": 0,
        "communication_events_started": 0,
        "alerts_generated": 0,
        "alerts_updated": 0,
        "queue_depth_peak": 0,
        "worker_processing_latency_ms_total": 0.0,
        "worker_processing_latency_ms_max": 0.0,
        "worker_processing_count": 0,
        "periodicity_calculation_latency_ms_total": 0.0,
        "periodicity_calculation_latency_ms_max": 0.0,
        "periodicity_calculation_count": 0,
        "alert_generation_latency_ms_total": 0.0,
        "alert_generation_latency_ms_max": 0.0,
        "alert_generation_count": 0,
        "alert_publication_duration_ms_total": 0.0,
        "alert_publication_duration_ms_max": 0.0,
        "alert_publication_count": 0,
        "last_packet_timestamp": None,
        "last_alert_timestamp": None,
        "last_metrics_published_at": None,
    }


class BotnetDetectionEngine:
    """Separate bounded state per source run, using only observed metadata."""

    def __init__(self, *, queue_capacity: int = MAX_QUEUE_CAPACITY) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_capacity)
        self.queue_capacity = queue_capacity
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._worker_task: asyncio.Task | None = None
        self._runs: dict[str, _SourceRun] = {}
        self._latest_runs: dict[str, _SourceRun] = {}
        self._broadcaster = None

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def _is_simulated(packet: dict[str, Any]) -> bool:
        origin = str(packet.get("origin") or "").strip().lower().replace("-", "_")
        return packet.get("simulated") is True or origin in SIMULATED_ORIGINS

    @staticmethod
    def load_configuration() -> tuple[BotnetDetectionConfiguration | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(BotnetDetectionConfig, 1)
            if row is None:
                return None, None, ["Botnet C2 detection configuration has not been saved by an administrator."]
            try:
                return BotnetDetectionConfiguration.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                return None, row.version, [
                    f"{'.'.join(str(part) for part in error.get('loc', ())) or 'configuration'}: {error['msg']}"
                    for error in exc.errors()
                ]
        except Exception as exc:
            return None, None, [f"Botnet C2 configuration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(payload: BotnetDetectionConfiguration, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(BotnetDetectionConfig, 1)
            version = row.version + 1 if row else 1
            values = payload.model_dump(mode="json")
            if row is None:
                db.add(BotnetDetectionConfig(id=1, version=version, payload=values, updated_by=updated_by))
            else:
                row.version = version
                row.payload = values
                row.updated_by = updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            BotnetDetectionEngine._trim_alert_history(db, payload.maximum_retained_alerts)
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def start_source(
        self, source_type: str, source_run_id: str | None = None, capture_id: str | None = None,
    ) -> dict[str, Any]:
        source_type = str(source_type).upper()
        if source_type not in {"LIVE_SENSOR", "PCAP_REPLAY"}:
            raise ValueError("Only explicit LIVE_SENSOR or PCAP_REPLAY actions can start a background detector")
        if source_type in self._runs:
            return {"started": False, "source_type": source_type, "reason": "A detector run for this source is already active."}
        configuration, version, errors = self.load_configuration()
        if configuration is None or version is None:
            return {"started": False, "source_type": source_type, "reason": "; ".join(errors)}
        if not configuration.enabled:
            return {"started": False, "source_type": source_type, "reason": "Botnet C2 detection is disabled in administrator configuration."}
        run_id = str(source_run_id or uuid.uuid4().hex)
        run = _SourceRun(source_type, run_id, capture_id, configuration, version, metrics=_new_metrics())
        self._runs[source_type] = run
        self._latest_runs[source_type] = run
        if self._worker_task is None or self._worker_task.done():
            self._loop = asyncio.get_running_loop()
            self._wake_event = asyncio.Event()
            self._worker_task = asyncio.create_task(self._worker(), name="sih26145-botnet-worker")
        return {
            "started": True, "source_type": source_type, "source_run_id": run_id,
            "capture_id": capture_id, "configuration_version": version,
            "queue_capacity": self.queue_capacity,
        }

    async def stop_source(self, source_type: str) -> None:
        source_type = str(source_type).upper()
        run = self._runs.get(source_type)
        if run is None:
            return
        await asyncio.to_thread(self.queue.join)
        await self._flush_incidents(run, publish=True)
        run.active = False
        self._finalize_run(run)
        self._runs.pop(source_type, None)
        if self._runs:
            return
        if self._worker_task is not None:
            self._worker_task.cancel()
            await asyncio.gather(self._worker_task, return_exceptions=True)
        self._worker_task = None
        self._wake_event = None
        self._loop = None

    async def shutdown(self) -> None:
        for source_type in list(self._runs):
            await self.stop_source(source_type)

    def _enqueue(self, packet: dict[str, Any], source_type: str, feature_record: dict[str, Any] | None, capture_id: str | None) -> bool:
        run = self._runs.get(source_type)
        if run is None or self._worker_task is None or self._loop is None or self._wake_event is None:
            return False
        if self._is_simulated(packet):
            return False
        try:
            self.queue.put_nowait({
                "packet": dict(packet), "feature_record": dict(feature_record) if isinstance(feature_record, dict) else None,
                "source_type": source_type, "capture_id": capture_id,
                "enqueued_monotonic": time.perf_counter(),
            })
        except queue.Full:
            run.metrics["queue_drops"] += 1
            return False
        try:
            run.metrics["queue_depth_peak"] = max(run.metrics["queue_depth_peak"], self.queue.qsize())
            self._loop.call_soon_threadsafe(self._wake_event.set)
        except RuntimeError:
            run.metrics["queue_drops"] += 1
            return False
        return True

    async def submit_packet(
        self, packet: dict[str, Any], source_type: str,
        *, feature_record: dict[str, Any] | None = None, capture_id: str | None = None,
    ) -> bool:
        return self._enqueue(packet, str(source_type).upper(), feature_record, capture_id or packet.get("capture_id"))

    def submit_packet_threadsafe(
        self, packet: dict[str, Any], source_type: str = "LIVE_SENSOR",
        *, feature_record: dict[str, Any] | None = None, capture_id: str | None = None,
    ) -> bool:
        return self._enqueue(packet, str(source_type).upper(), feature_record, capture_id or packet.get("capture_id"))

    async def _worker(self) -> None:
        assert self._wake_event is not None
        wake_event = self._wake_event
        while True:
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                wake_event.clear()
                if not self.queue.empty():
                    continue
                await wake_event.wait()
                continue
            try:
                processing_started = time.perf_counter()
                await self._process_queued_item(item)
                run = self._runs.get(item["source_type"])
                if run is not None:
                    processing_ms = max(0.0, (time.perf_counter() - processing_started) * 1000)
                    run.metrics["worker_processing_latency_ms_total"] += processing_ms
                    run.metrics["worker_processing_latency_ms_max"] = max(
                        run.metrics["worker_processing_latency_ms_max"], processing_ms,
                    )
                    run.metrics["worker_processing_count"] += 1
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run = self._runs.get(item["source_type"])
                if run is not None:
                    run.metrics["processing_errors"] += 1
                    run.metrics["last_processing_error"] = f"{type(exc).__name__}: {exc}"[:300]
            finally:
                self.queue.task_done()

    @staticmethod
    def _packet_endpoints(packet: dict[str, Any], feature_record: dict[str, Any] | None) -> tuple[Any, Any, dict[str, Any]]:
        flow = feature_record.get("flow") if isinstance(feature_record, dict) else None
        flow = flow if isinstance(flow, dict) else {}
        source = packet.get("source_ip", packet.get("source", flow.get("source_ip")))
        destination = packet.get("destination_ip", packet.get("destination", flow.get("destination_ip")))
        return source, destination, flow

    def _normalize(self, packet: dict[str, Any], feature_record: dict[str, Any] | None, capture_id: str | None) -> tuple[_Observation | None, str | None]:
        source, destination, flow = self._packet_endpoints(packet, feature_record)
        if not source or not destination:
            return None, "missing_endpoint"
        try:
            source = str(ipaddress.ip_address(str(source)))
            destination = str(ipaddress.ip_address(str(destination)))
        except ValueError:
            return None, "invalid_endpoint"
        timestamp_value = packet.get("timestamp", packet.get("timestamp_iso", packet.get("time")))
        timestamp_source = "packet_metadata.timestamp"
        if timestamp_value is None and feature_record:
            timestamp_value = feature_record.get("last_observation") or feature_record.get("timestamp")
            timestamp_source = "feature_record.last_observation"
        parsed = parse_observation_time(timestamp_value)
        timestamp = parsed[0] if parsed else None
        timestamp_iso = parsed[1] if parsed else None
        flow_timestamp_value = (feature_record or {}).get("first_observation") or flow.get("first_seen")
        flow_first_parsed = parse_observation_time(flow_timestamp_value) if flow_timestamp_value is not None else None
        flow_first = flow_first_parsed[0] if flow_first_parsed else timestamp
        if timestamp is not None and flow_first is not None:
            flow_first = min(flow_first, timestamp)
        flow_id_value = (feature_record or {}).get("flow_id") or packet.get("flow_id") or flow.get("flow_id")
        from app.services.unidirectional.features import StreamingFeatureExtractor
        if not flow_id_value:
            flow_id_value = StreamingFeatureExtractor.directional_flow_id(capture_id, {
                "source_ip": source, "destination_ip": destination,
                "source_port": packet.get("source_port", flow.get("source_port", 0)),
                "destination_port": packet.get("destination_port", flow.get("destination_port", 0)),
                "protocol": packet.get("protocol", flow.get("protocol", "OTHER")),
            })
        try:
            source_port = int(packet.get("source_port", flow.get("source_port", 0)) or 0)
            destination_port = int(packet.get("destination_port", packet.get("port", flow.get("destination_port", 0))) or 0)
            packet_count = int(packet.get("packet_count", 1) or 0)
            if not 0 <= source_port <= 65535 or not 0 <= destination_port <= 65535 or packet_count < 1:
                raise ValueError("port or observed packet count is outside its valid range")
            raw_bytes = packet.get("byte_count")
            if raw_bytes is None:
                raw_bytes = packet.get("packet_size_bytes", packet.get("size"))
            byte_count = int(raw_bytes) if raw_bytes is not None else None
            if byte_count is not None and byte_count < 0:
                raise ValueError("observed byte count cannot be negative")
        except (TypeError, ValueError, OverflowError) as exc:
            return None, f"invalid_packet:{exc}"
        if packet_count > 1 and packet.get("byte_count") is None and packet.get("packet_size_bytes") is not None:
            # A single packet size cannot be multiplied into a truthful aggregate byte count.
            byte_count = None
        protocol = str(packet.get("protocol", flow.get("protocol", "OTHER")) or "OTHER").upper()[:16]
        communication_id = StreamingFeatureExtractor.directional_flow_id(capture_id, {
            "source_ip": source, "destination_ip": destination,
            "source_port": source_port, "destination_port": destination_port,
            "protocol": protocol,
        })
        direction = str(packet.get("direction") or "UNKNOWN").upper()
        if direction not in VALID_DIRECTIONS:
            direction = "UNKNOWN"
        return _Observation(
            timestamp=timestamp, timestamp_iso=timestamp_iso, timestamp_source=timestamp_source,
            sequence=0, flow_id=str(flow_id_value), communication_id=communication_id,
            flow_first_timestamp=flow_first,
            source_ip=source, destination_ip=destination,
            source_port=source_port, destination_port=destination_port,
            protocol=protocol, direction=direction, packet_count=packet_count, byte_count=byte_count,
        ), None

    @staticmethod
    def _prune_key(state: _KeyState, cutoff: float) -> None:
        first_kept = bisect.bisect_left(state.events, (cutoff, -1, None))
        if first_kept:
            removed = state.events[:first_kept]
            del state.events[:first_kept]
            retained_ids = {item.communication_id for _, _, item in state.events}
            for _, _, item in removed:
                if item.communication_id not in retained_ids:
                    state.first_seen_by_flow.pop(item.communication_id, None)

    def _add_observation(self, run: _SourceRun, observation: _Observation) -> tuple[_KeyState | None, _Observation]:
        run.sequence += 1
        observation = _Observation(**{**observation.__dict__, "sequence": run.sequence})
        key = (observation.source_ip, observation.destination_ip, observation.destination_port, observation.protocol)
        state = run.states.get(key)
        if state is None:
            if len(run.states) >= run.configuration.maximum_communication_keys:
                run.metrics["state_capacity_drops"] += 1
                return None, observation
            state = _KeyState()
            run.states[key] = state
        else:
            run.states.move_to_end(key)
        if observation.timestamp is None:
            return state, observation
        if state.watermark is not None and observation.timestamp < state.watermark:
            state.out_of_order_observations += 1
            run.metrics["out_of_order_observations"] += 1
        previous_watermark = state.watermark
        state.watermark = observation.timestamp if previous_watermark is None else max(previous_watermark, observation.timestamp)
        max_window = max(run.configuration.observation_windows_seconds)
        cutoff = state.watermark - max_window
        if observation.timestamp < cutoff:
            run.metrics["late_observations_excluded"] += 1
            state.discarded_observations += 1
            return state, observation
        duplicate_index = bisect.bisect_left(state.events, (observation.timestamp, -1, None))
        if duplicate_index < len(state.events) and state.events[duplicate_index][0] == observation.timestamp:
            state.duplicate_timestamp_pairs += 1
            run.metrics["duplicate_timestamps"] += 1
        is_new_flow = observation.communication_id not in state.first_seen_by_flow
        bisect.insort(state.events, (observation.timestamp, observation.sequence, observation))
        if is_new_flow:
            run.metrics["communication_events_started"] += 1
        state.first_seen_by_flow[observation.communication_id] = min(
            state.first_seen_by_flow.get(observation.communication_id, observation.flow_first_timestamp or observation.timestamp),
            observation.flow_first_timestamp if observation.flow_first_timestamp is not None else observation.timestamp,
        )
        self._prune_key(state, cutoff)
        max_events = run.configuration.maximum_observations_per_key
        capacity_drop_counted = False
        if len(state.events) > max_events:
            state.events.pop(0)
            state.discarded_observations += 1
            run.metrics["observation_capacity_drops"] += 1
            capacity_drop_counted = True
            active_flows = {item.communication_id for _, _, item in state.events}
            state.first_seen_by_flow = {flow_id: first for flow_id, first in state.first_seen_by_flow.items() if flow_id in active_flows}

        source_list = run.source_events.get(observation.source_ip)
        if source_list is None:
            if len(run.source_events) >= run.configuration.maximum_tracked_sources:
                run.metrics["state_capacity_drops"] += 1
                return state, observation
            source_list = []
            run.source_events[observation.source_ip] = source_list
        else:
            run.source_events.move_to_end(observation.source_ip)
        current_source_watermark = run.source_watermarks.get(observation.source_ip)
        run.source_watermarks[observation.source_ip] = (
            observation.timestamp if current_source_watermark is None
            else max(current_source_watermark, observation.timestamp)
        )
        source_watermark = run.source_watermarks[observation.source_ip]
        source_cutoff = source_watermark - max_window
        if observation.timestamp >= source_cutoff:
            bisect.insort(source_list, (observation.timestamp, observation.sequence, observation))
            first_source_event = bisect.bisect_left(source_list, (source_cutoff, -1, None))
            if first_source_event:
                del source_list[:first_source_event]
            if len(source_list) > max_events:
                excess = len(source_list) - max_events
                del source_list[:excess]
                if not capacity_drop_counted:
                    run.metrics["observation_capacity_drops"] += excess
                    capacity_drop_counted = True
            for window in run.configuration.observation_windows_seconds:
                destination_state = run.destination_windows.setdefault(
                    (observation.source_ip, window), _DestinationWindowState(),
                )
                window_cutoff = source_watermark - window
                if observation.timestamp >= window_cutoff:
                    bisect.insort(
                        destination_state.events,
                        (observation.timestamp, observation.sequence, observation),
                    )
                    destination_state.destination_packet_counts[observation.destination_ip] += observation.packet_count
                    destination_state.total_packets += observation.packet_count
                    if observation.destination_port:
                        destination_state.destination_port_counts[observation.destination_port] += 1
                    first_kept = bisect.bisect_left(destination_state.events, (window_cutoff, -1, None))
                    if first_kept:
                        expired = destination_state.events[:first_kept]
                        del destination_state.events[:first_kept]
                        for _, _, old in expired:
                            destination_state.destination_packet_counts[old.destination_ip] -= old.packet_count
                            if destination_state.destination_packet_counts[old.destination_ip] <= 0:
                                del destination_state.destination_packet_counts[old.destination_ip]
                            destination_state.total_packets -= old.packet_count
                            if old.destination_port:
                                destination_state.destination_port_counts[old.destination_port] -= 1
                                if destination_state.destination_port_counts[old.destination_port] <= 0:
                                    del destination_state.destination_port_counts[old.destination_port]
                if len(destination_state.events) > max_events:
                    excess = len(destination_state.events) - max_events
                    removed = destination_state.events[:excess]
                    del destination_state.events[:excess]
                    for _, _, old in removed:
                        destination_state.destination_packet_counts[old.destination_ip] -= old.packet_count
                        if destination_state.destination_packet_counts[old.destination_ip] <= 0:
                            del destination_state.destination_packet_counts[old.destination_ip]
                        destination_state.total_packets -= old.packet_count
                        if old.destination_port:
                            destination_state.destination_port_counts[old.destination_port] -= 1
                            if destination_state.destination_port_counts[old.destination_port] <= 0:
                                del destination_state.destination_port_counts[old.destination_port]
                    if not capacity_drop_counted:
                        run.metrics["observation_capacity_drops"] += excess
                        capacity_drop_counted = True
        return state, observation

    @staticmethod
    def _destination_statistics(run: _SourceRun, source_ip: str, destination_ip: str, window: int) -> dict[str, Any]:
        destination_state = run.destination_windows.get((source_ip, window))
        if destination_state is None:
            return {"unique_destination_ip_count": 0, "unique_destination_port_count": 0,
                    "destination_packet_share": None, "destination_entropy_bits": None,
                    "repeated_destination_packet_count": 0}
        destination_packets = destination_state.destination_packet_counts
        all_packets = destination_state.total_packets
        share = destination_packets[destination_ip] / all_packets if all_packets else None
        entropy = -sum((count / all_packets) * math.log2(count / all_packets)
                       for count in destination_packets.values() if all_packets and count > 0)
        return {
            "unique_destination_ip_count": len(destination_packets),
            "unique_destination_port_count": len(destination_state.destination_port_counts),
            "destination_packet_share": share,
            "destination_entropy_bits": entropy if all_packets else None,
            "repeated_destination_packet_count": destination_packets[destination_ip],
            "source_window_packet_count": all_packets,
        }

    @staticmethod
    def _select_timing_observations(
        run: _SourceRun, state: _KeyState, events: list[_Observation], cutoff: float,
    ) -> tuple[list[_Observation], str, int]:
        flow_starts: dict[str, float] = {}
        event_by_flow: dict[str, _Observation] = {}
        for event in events:
            flow_start = state.first_seen_by_flow.get(event.communication_id, event.flow_first_timestamp or event.timestamp)
            if flow_start is not None:
                previous = flow_starts.get(event.communication_id)
                if previous is None or flow_start < previous:
                    flow_starts[event.communication_id] = flow_start
                    event_by_flow[event.communication_id] = event
        start_series = [
            (flow_starts[flow_id], event_by_flow[flow_id])
            for flow_id in flow_starts if flow_starts[flow_id] >= cutoff
        ]
        start_series.sort(key=lambda item: (item[0], item[1].sequence))
        config = run.configuration
        if len(start_series) >= config.minimum_communication_events and len(start_series) >= config.minimum_observation_count:
            return [event for _, event in start_series], "DIRECTIONAL_FLOW_STARTS", len(start_series)

        by_flow: dict[str, list[_Observation]] = {}
        for event in events:
            by_flow.setdefault(event.communication_id, []).append(event)
        best_flow_id, best_events = max(by_flow.items(), key=lambda item: len(item[1]), default=(None, []))
        if len(by_flow) == 1 and len(best_events) >= 2:
            return best_events, "WITHIN_FLOW_PACKET_TIMING", 1
        if start_series:
            return [event for _, event in start_series], "DIRECTIONAL_FLOW_STARTS", len(start_series)
        return [], "INSUFFICIENT_DATA", len(start_series)

    def _evaluate_window(
        self, run: _SourceRun, key: tuple[str, str, int, str], state: _KeyState, window: int,
    ) -> dict[str, Any]:
        source_ip, destination_ip, destination_port, protocol = key
        watermark = state.watermark
        cutoff = watermark - window if watermark is not None else 0.0
        events = [event for timestamp, _, event in state.events if timestamp >= cutoff]
        timing_events, observation_basis, communication_count = self._select_timing_observations(run, state, events, cutoff)
        timestamps = [event.timestamp for event in timing_events if event.timestamp is not None]
        timing = calculate_interarrival_statistics(timestamps)
        config = run.configuration
        enough = len(timing_events) >= config.minimum_observation_count and timing["interval_count"] >= config.minimum_observation_count - 1
        destination = self._destination_statistics(run, source_ip, destination_ip, window)
        interval_cv = timing["coefficient_of_variation"]
        mad_ratio = timing["median_absolute_deviation_ratio"]
        periodicity_score = None
        if interval_cv is not None and mad_ratio is not None:
            periodicity_score = max(0.0, 1.0 - max(interval_cv, mad_ratio))
        periodic = bool(
            enough and interval_cv is not None and mad_ratio is not None
            and interval_cv <= config.maximum_coefficient_of_variation
            and mad_ratio <= config.maximum_median_absolute_deviation_ratio
            and (timing["timing_jitter_seconds"] or 0.0) <= config.maximum_timing_jitter_seconds
            and periodicity_score is not None and periodicity_score >= config.minimum_periodicity_score
        )
        repeated_count = communication_count if observation_basis == "DIRECTIONAL_FLOW_STARTS" else len(timing_events)
        repeated = repeated_count >= config.minimum_repeated_destination_count
        concentrated = (
            destination["destination_packet_share"] is not None
            and destination["destination_packet_share"] >= config.minimum_destination_concentration
        )
        detected = bool(config.enabled and periodic and repeated and concentrated)
        status = "INSUFFICIENT_DATA" if not enough else "INDICATOR" if detected else "OBSERVED_PATTERN"
        observed_packets = sum(event.packet_count for event in events)
        available_bytes = [event.byte_count for event in events if event.byte_count is not None]
        first_time = timestamps[0] if timestamps else None
        last_time = timestamps[-1] if timestamps else None
        event_frequency = (len(timestamps) / (timestamps[-1] - timestamps[0])) if len(timestamps) > 1 and timestamps[-1] > timestamps[0] else None
        unique_ports = len({event.destination_port for event in events if event.destination_port})
        flow_ids = list(dict.fromkeys(event.flow_id for event in events))
        sorted_intervals = timing["intervals_seconds"]
        interval_limit = min(256, len(sorted_intervals))
        return {
            "status": status,
            "threat_class": "PERIODIC_BEACONING_INDICATOR" if detected else None,
            "source_type": run.source_type,
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "destination_port": destination_port or None,
            "protocol": protocol,
            "direction": events[-1].direction if events else "UNKNOWN",
            "observation_window_seconds": window,
            "observation_basis": observation_basis,
            "observation_count": len(timing_events),
            "communication_event_count": communication_count,
            "distinct_directional_flow_count": len({event.flow_id for event in events}),
            "distinct_communication_stream_count": len({event.communication_id for event in events}),
            "observed_packet_count": observed_packets,
            "observed_byte_count": sum(available_bytes) if len(available_bytes) == len(events) else None,
            "byte_count_complete": len(available_bytes) == len(events),
            "first_observation": datetime.fromtimestamp(first_time, timezone.utc).isoformat() if first_time is not None else None,
            "last_observation": datetime.fromtimestamp(last_time, timezone.utc).isoformat() if last_time is not None else None,
            "timestamp_source": events[-1].timestamp_source if events else "unavailable",
            "observed_span_seconds": timing["observed_span_seconds"],
            "communication_events_per_second": event_frequency,
            "mean_interval_seconds": timing["mean_interval_seconds"],
            "median_interval_seconds": timing["median_interval_seconds"],
            "minimum_interval_seconds": timing["minimum_interval_seconds"],
            "maximum_interval_seconds": timing["maximum_interval_seconds"],
            "standard_deviation_seconds": timing["standard_deviation_seconds"],
            "coefficient_of_variation": interval_cv,
            "median_absolute_deviation_seconds": timing["median_absolute_deviation_seconds"],
            "median_absolute_deviation_ratio": mad_ratio,
            "timing_jitter_seconds": timing["timing_jitter_seconds"],
            "periodicity_score": periodicity_score,
            "interarrival_intervals_seconds": sorted_intervals[:interval_limit],
            "interarrival_intervals_truncated": len(sorted_intervals) > interval_limit,
            "unique_destination_ip_count": destination["unique_destination_ip_count"],
            "unique_destination_port_count": destination["unique_destination_port_count"],
            "destination_concentration": destination["destination_packet_share"],
            "destination_entropy_bits": destination["destination_entropy_bits"],
            "repeated_destination_count": repeated_count,
            "flow_ids": flow_ids[:MAX_ALERT_FLOW_REFERENCES],
            "flow_references_total": len(flow_ids),
            "flow_references_truncated": len(flow_ids) > MAX_ALERT_FLOW_REFERENCES,
            "out_of_order_observations": state.out_of_order_observations,
            "duplicate_timestamps": state.duplicate_timestamp_pairs,
            "discarded_observations": state.discarded_observations,
            "configuration_version": run.configuration_version,
            "detector_version": DETECTOR_VERSION,
        }

    @staticmethod
    def _make_alert(snapshot: dict[str, Any], run: _SourceRun, flow_ids: list[str]) -> dict[str, Any]:
        cv = snapshot["coefficient_of_variation"]
        mad_ratio = snapshot["median_absolute_deviation_ratio"]
        score = snapshot["periodicity_score"]
        sample_strength = min(1.0, snapshot["observation_count"] / run.configuration.minimum_observation_count)
        concentration = snapshot["destination_concentration"] or 0.0
        concentration_strength = min(1.0, concentration / run.configuration.minimum_destination_concentration) if run.configuration.minimum_destination_concentration > 0 else concentration
        evidence_strength = round((score + max(0.0, 1.0 - cv) + max(0.0, 1.0 - mad_ratio) + sample_strength + concentration_strength) / 5, 4)
        now_iso = datetime.now(timezone.utc).isoformat()
        category = "PERIODIC_BEACONING_INDICATOR"
        return {
            "alert_id": uuid.uuid4().hex,
            "aggregate_incident_id": uuid.uuid4().hex,
            "timestamp": now_iso,
            "first_observation": snapshot["first_observation"],
            "last_observation": snapshot["last_observation"],
            "flow_id": flow_ids[0] if flow_ids else "",
            "flow_ids": flow_ids[:MAX_ALERT_FLOW_REFERENCES],
            "flow_references_total": len(flow_ids),
            "flow_references_truncated": len(flow_ids) > MAX_ALERT_FLOW_REFERENCES,
            "threat_class": category,
            "severity": run.configuration.severity,
            "confidence_score": evidence_strength,
            "confidence_interpretation": "Uncalibrated evidence-strength heuristic; not a statistical probability or botnet attribution.",
            "confidence_formula": "mean(periodicity_score, max(0,1-CV), max(0,1-MAD_ratio), sample_strength, concentration_strength), rounded to four decimals.",
            "source_type": run.source_type,
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "source_ip": snapshot["source_ip"],
            "destination_ip": snapshot["destination_ip"],
            "destination_port": snapshot["destination_port"],
            "protocol": snapshot["protocol"],
            "observation_window_seconds": snapshot["observation_window_seconds"],
            "description": "Observed repeated destination communication with timestamp periodicity that met administrator-configured thresholds. This is an indicator, not proof of botnet infection or C2 attribution.",
            "evidence": {
                "items": [
                    {"feature": "observation_basis", "observed_value": snapshot["observation_basis"], "threshold": None},
                    {"feature": "observation_count", "observed_value": snapshot["observation_count"], "threshold": run.configuration.minimum_observation_count},
                    {"feature": "communication_event_count", "observed_value": snapshot["communication_event_count"], "threshold": run.configuration.minimum_communication_events if snapshot["observation_basis"] == "DIRECTIONAL_FLOW_STARTS" else None},
                    {"feature": "median_interarrival_seconds", "observed_value": snapshot["median_interval_seconds"], "threshold": None},
                    {"feature": "coefficient_of_variation", "observed_value": cv, "threshold": run.configuration.maximum_coefficient_of_variation},
                    {"feature": "median_absolute_deviation_ratio", "observed_value": mad_ratio, "threshold": run.configuration.maximum_median_absolute_deviation_ratio},
                    {"feature": "timing_jitter_seconds", "observed_value": snapshot["timing_jitter_seconds"], "threshold": run.configuration.maximum_timing_jitter_seconds},
                    {"feature": "destination_concentration", "observed_value": concentration, "threshold": run.configuration.minimum_destination_concentration},
                    {"feature": "observed_packets", "observed_value": snapshot["observed_packet_count"], "threshold": None},
                    {"feature": "observed_bytes", "observed_value": snapshot["observed_byte_count"], "threshold": None},
                ],
                "interarrival_intervals_seconds": snapshot["interarrival_intervals_seconds"],
                "interarrival_intervals_truncated": snapshot["interarrival_intervals_truncated"],
                "unique_destination_ip_count": snapshot["unique_destination_ip_count"],
                "unique_destination_port_count": snapshot["unique_destination_port_count"],
                "destination_entropy_bits": snapshot["destination_entropy_bits"],
                "actual_flow_ids": flow_ids[:MAX_ALERT_FLOW_REFERENCES],
            },
            "supporting_features": [{"features": {
                "periodicity_score": score,
                "median_interval_seconds": snapshot["median_interval_seconds"],
                "coefficient_of_variation": cv,
                "timing_jitter_seconds": snapshot["timing_jitter_seconds"],
                "destination_concentration": concentration,
                "observation_basis": snapshot["observation_basis"],
            }}],
            "severity_interpretation": "Severity is the administrator-configured detector policy.",
            "metadata_only": True,
            "origin": "sih26145",
            "simulated": False,
            "detector_version": DETECTOR_VERSION,
        }

    @staticmethod
    def _trim_alert_history(db, maximum_retained_alerts: int) -> None:
        retained_ids = select(BotnetDetectionAlert.id).order_by(
            desc(BotnetDetectionAlert.timestamp), desc(BotnetDetectionAlert.id),
        ).limit(maximum_retained_alerts)
        db.query(BotnetDetectionAlert).filter(~BotnetDetectionAlert.id.in_(retained_ids)).delete(synchronize_session=False)

    @staticmethod
    def _persist_alert(
        alert: dict[str, Any], dedupe_key: str, maximum_retained_alerts: int | None = None,
    ) -> None:
        db = SessionLocal()
        try:
            row = db.query(BotnetDetectionAlert).filter(BotnetDetectionAlert.dedupe_key == dedupe_key).first()
            if row is None:
                db.add(BotnetDetectionAlert(
                    alert_id=alert["alert_id"], dedupe_key=dedupe_key,
                    timestamp=datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")).replace(tzinfo=None),
                    source_type=alert["source_type"], source_run_id=alert["source_run_id"],
                    capture_id=alert.get("capture_id"), source_ip=alert["source_ip"],
                    destination_ip=alert["destination_ip"], destination_port=alert.get("destination_port"),
                    protocol=alert.get("protocol"), threat_category=alert["threat_class"],
                    observation_window_seconds=alert["observation_window_seconds"],
                    severity=alert["severity"], alert_json=dict(alert),
                ))
            else:
                row.timestamp = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")).replace(tzinfo=None)
                row.alert_json = dict(alert)
            db.commit()
            if maximum_retained_alerts is not None:
                BotnetDetectionEngine._trim_alert_history(db, maximum_retained_alerts)
                db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def _emit_alert(
        self, run: _SourceRun, snapshot: dict[str, Any], flow_ids: list[str], event_epoch: float | None,
        enqueued_monotonic: float | None = None,
    ) -> None:
        if not snapshot.get("threat_class"):
            return
        config = run.configuration
        scope = config.deduplication_scope
        key: tuple[Any, ...] = (
            run.source_type, run.source_run_id, run.capture_id, snapshot["source_ip"],
            snapshot["destination_ip"], snapshot["threat_class"], snapshot["observation_window_seconds"],
        )
        if scope == "source_destination_service":
            key += (snapshot.get("destination_port"), snapshot.get("protocol"))
        existing = run.incidents.get(key)
        if existing is not None:
            last_epoch = existing.get("last_event_epoch")
            within_cooldown = (
                event_epoch is not None and last_epoch is not None
                and abs(event_epoch - last_epoch) <= config.alert_cooldown_seconds
            )
            if within_cooldown:
                prior_alert = existing["alert"]
                combined = list(dict.fromkeys((prior_alert.get("flow_ids") or []) + flow_ids))
                alert = self._make_alert(snapshot, run, combined)
                alert["alert_id"] = prior_alert["alert_id"]
                alert["aggregate_incident_id"] = prior_alert["aggregate_incident_id"]
                alert["timestamp"] = prior_alert["timestamp"]
                alert["first_observation"] = min(
                    value for value in (prior_alert.get("first_observation"), snapshot.get("first_observation")) if value
                )
                alert["flow_ids"] = combined[:MAX_ALERT_FLOW_REFERENCES]
                alert["flow_references_total"] = len(combined)
                alert["flow_references_truncated"] = len(combined) > MAX_ALERT_FLOW_REFERENCES
                alert["evidence"]["actual_flow_ids"] = combined[:MAX_ALERT_FLOW_REFERENCES]
                existing["last_event_epoch"] = max(event_epoch, last_epoch)
                existing["alert"] = alert
                existing["dirty"] = True
                run.metrics["alerts_updated"] += 1
                run.alerts = deque(
                    [dict(alert) if item.get("alert_id") == alert["alert_id"] else item for item in run.alerts],
                    maxlen=run.alerts.maxlen,
                )
                publish_interval = config.metrics_publish_interval_packets
                publish_update = run.metrics["packets_processed"] - run.last_alert_published_packets >= publish_interval
                if publish_update:
                    self._persist_alert(alert, existing["dedupe_key"])
                    existing["dirty"] = False
                    run.last_alert_published_packets = run.metrics["packets_processed"]
                    should_publish = True
                else:
                    should_publish = False
            else:
                existing = None
        if existing is None:
            alert = self._make_alert(snapshot, run, flow_ids)
            dedupe_key = hashlib.sha256((alert["alert_id"] + "|" + "|".join(map(str, key))).encode()).hexdigest()
            run.incidents[key] = {"alert": alert, "dedupe_key": dedupe_key, "last_event_epoch": event_epoch, "dirty": False}
            run.alerts.appendleft(dict(alert))
            run.metrics["alerts_generated"] += 1
            self._persist_alert(alert, dedupe_key, config.maximum_retained_alerts)
            run.metrics["last_alert_timestamp"] = alert["timestamp"]
            run.last_alert_published_packets = run.metrics["packets_processed"]
            should_publish = True
        if enqueued_monotonic is not None:
            generation_ms = max(0.0, (time.perf_counter() - enqueued_monotonic) * 1000)
            run.metrics["alert_generation_latency_ms_total"] += generation_ms
            run.metrics["alert_generation_latency_ms_max"] = max(run.metrics["alert_generation_latency_ms_max"], generation_ms)
            run.metrics["alert_generation_count"] += 1
        elif existing is None:
            run.metrics["alert_generation_count"] += 1
        if self._broadcaster is not None and should_publish:
            try:
                publication_started = time.perf_counter()
                await self._broadcaster({
                    "type": "botnet_detection_alert", "channel": "unidirectional_alert",
                    "payload": existing["alert"] if existing is not None else alert,
                })
                publication_ms = max(0.0, (time.perf_counter() - publication_started) * 1000)
                run.metrics["alert_publication_duration_ms_total"] += publication_ms
                run.metrics["alert_publication_duration_ms_max"] = max(run.metrics["alert_publication_duration_ms_max"], publication_ms)
                run.metrics["alert_publication_count"] += 1
            except Exception:
                pass

    async def _flush_incidents(self, run: _SourceRun, *, publish: bool) -> None:
        for incident in run.incidents.values():
            if not incident.get("dirty"):
                continue
            self._persist_alert(incident["alert"], incident["dedupe_key"])
            incident["dirty"] = False
            if publish and self._broadcaster is not None:
                try:
                    publication_started = time.perf_counter()
                    await self._broadcaster({
                        "type": "botnet_detection_alert", "channel": "unidirectional_alert",
                        "payload": incident["alert"],
                    })
                    publication_ms = max(0.0, (time.perf_counter() - publication_started) * 1000)
                    run.metrics["alert_publication_duration_ms_total"] += publication_ms
                    run.metrics["alert_publication_duration_ms_max"] = max(run.metrics["alert_publication_duration_ms_max"], publication_ms)
                    run.metrics["alert_publication_count"] += 1
                except Exception:
                    pass

    @staticmethod
    def _finalize_run(run: _SourceRun) -> None:
        run.final_analysis_levels = BotnetDetectionEngine._analysis_levels(run)
        run.final_tracked_communication_keys = len(run.states)
        run.final_tracked_sources = len(run.source_events)
        run.states.clear()
        run.source_events.clear()
        run.source_watermarks.clear()
        run.destination_windows.clear()
        run.incidents.clear()

    async def _process_packet(
        self, run: _SourceRun, packet: dict[str, Any], feature_record: dict[str, Any] | None,
        capture_id: str | None, enqueued_monotonic: float | None = None,
    ) -> None:
        if self._is_simulated(packet):
            return
        run.metrics["packets_received"] += 1
        observation, error = self._normalize(packet, feature_record, capture_id or run.capture_id)
        if observation is None:
            if error == "missing_endpoint":
                run.metrics["missing_endpoint_observations"] += 1
            elif error == "invalid_endpoint":
                run.metrics["invalid_endpoint_observations"] += 1
            else:
                run.metrics["processing_errors"] += 1
                run.metrics["last_processing_error"] = error
            return
        run.metrics["packets_processed"] += observation.packet_count
        if observation.byte_count is not None:
            run.metrics["bytes_processed"] += observation.byte_count
        if feature_record is not None:
            run.metrics["feature_updates_consumed"] += 1
        if observation.timestamp is None:
            run.metrics["missing_timestamp_observations"] += 1
            return
        run.metrics["timestamped_observations"] += 1
        run.metrics["observation_events_processed"] += 1
        run.metrics["last_packet_timestamp"] = observation.timestamp_iso
        key = (observation.source_ip, observation.destination_ip, observation.destination_port, observation.protocol)
        state, sequenced = self._add_observation(run, observation)
        if state is None:
            return
        max_windows = run.configuration.observation_windows_seconds
        for window in max_windows:
            calculation_started = time.perf_counter()
            snapshot = self._evaluate_window(run, key, state, window)
            calculation_ms = max(0.0, (time.perf_counter() - calculation_started) * 1000)
            run.metrics["periodicity_calculation_latency_ms_total"] += calculation_ms
            run.metrics["periodicity_calculation_latency_ms_max"] = max(
                run.metrics["periodicity_calculation_latency_ms_max"], calculation_ms,
            )
            run.metrics["periodicity_calculation_count"] += 1
            run.latest_observations.appendleft(snapshot)
            if snapshot["status"] == "INSUFFICIENT_DATA":
                continue
            if snapshot.get("threat_class"):
                ids = list(snapshot.get("flow_ids") or [])
                await self._emit_alert(run, snapshot, ids, sequenced.timestamp, enqueued_monotonic)
        interval = run.configuration.metrics_publish_interval_packets
        previous_packet_count = run.metrics["packets_processed"] - observation.packet_count
        if previous_packet_count // interval != run.metrics["packets_processed"] // interval:
            run.metrics["last_metrics_published_at"] = datetime.now(timezone.utc).isoformat()
            if self._broadcaster is not None:
                await self._broadcaster({
                    "type": "botnet_metrics", "channel": "botnet_metrics",
                    "payload": {"source_type": run.source_type, "source_run_id": run.source_run_id,
                                "metrics": dict(run.metrics), "queue_depth": self.queue.qsize(),
                                "queue_capacity": self.queue_capacity},
                })

    async def _process_queued_item(self, item: dict[str, Any]) -> None:
        run = self._runs.get(item["source_type"])
        if run is not None and run.active:
            await self._process_packet(
                run, item["packet"], item.get("feature_record"), item.get("capture_id"),
                item.get("enqueued_monotonic"),
            )

    async def analyze_historical_packets(
        self, capture_id: str, packets: Iterable[dict[str, Any]], *, metadata_truncated: bool = False,
        expected_packet_count: int | None = None,
    ) -> dict[str, Any]:
        """Explicitly analyze retained Feature 1 sidecar records; does not reopen the PCAP."""
        if self._runs or self._worker_task is not None:
            raise RuntimeError("Stop live and PCAP replay detection sources before historical Botnet C2 analysis.")
        configuration, version, errors = self.load_configuration()
        if configuration is None or version is None:
            raise RuntimeError("; ".join(errors))
        if not configuration.enabled:
            raise RuntimeError("Botnet C2 detection is disabled in administrator configuration.")
        run = _SourceRun("HISTORICAL_CAPTURE", uuid.uuid4().hex, capture_id, configuration, version, metrics=_new_metrics())
        self._latest_runs["HISTORICAL_CAPTURE"] = run
        try:
            for index, packet in enumerate(packets, start=1):
                await self._process_packet(
                    run, {**packet, "capture_id": capture_id}, None, capture_id, time.perf_counter(),
                )
                if index % 500 == 0:
                    await asyncio.sleep(0)
        finally:
            await self._flush_incidents(run, publish=True)
            run.active = False
            self._finalize_run(run)
        processed = run.metrics["packets_received"]
        return {
            "capture_id": capture_id, "source_type": "HISTORICAL_CAPTURE", "source_run_id": run.source_run_id,
            "status": "COMPLETED" if run.metrics["packets_received"] else "INSUFFICIENT_DATA",
            "configuration_version": version, "detector_version": DETECTOR_VERSION,
            "metrics": dict(run.metrics), "metadata_truncated": metadata_truncated,
            "expected_packet_count": expected_packet_count,
            "metadata_complete": bool(not metadata_truncated and (expected_packet_count is None or processed == expected_packet_count)),
            "latest_observations": list(run.latest_observations)[:100],
            "analysis_levels": run.final_analysis_levels,
            "alerts": list(run.alerts), "alerts_generated": run.metrics["alerts_generated"],
            "provenance": {"source_type": "HISTORICAL_CAPTURE", "capture_id": capture_id},
        }

    def history(
        self, *, limit: int = 100, offset: int = 0, source_type: str | None = None, capture_id: str | None = None,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), MAX_HISTORY_PAGE_SIZE))
        offset = max(0, int(offset))
        db = SessionLocal()
        try:
            query = db.query(BotnetDetectionAlert)
            if source_type:
                query = query.filter(BotnetDetectionAlert.source_type == source_type)
            if capture_id:
                query = query.filter(BotnetDetectionAlert.capture_id == capture_id)
            total = query.count()
            rows = query.order_by(desc(BotnetDetectionAlert.timestamp), desc(BotnetDetectionAlert.id)).offset(offset).limit(limit).all()
            return {"items": [dict(row.alert_json) for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    @staticmethod
    def _analysis_levels(run: _SourceRun) -> dict[str, Any]:
        groups: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = {
            "SOURCE_TO_DESTINATION": {},
            "SOURCE_TO_DESTINATION_PORT": {},
            "SOURCE_TO_DESTINATION_SERVICE": {},
        }
        for source_events in run.source_events.values():
            for _, _, event in source_events:
                keys = {
                    "SOURCE_TO_DESTINATION": (event.source_ip, event.destination_ip),
                    "SOURCE_TO_DESTINATION_PORT": (event.source_ip, event.destination_ip, event.destination_port),
                    "SOURCE_TO_DESTINATION_SERVICE": (event.source_ip, event.destination_ip, event.protocol),
                }
                for scope, key in keys.items():
                    bucket = groups[scope].setdefault(key, {
                        "source_ip": event.source_ip, "destination_ip": event.destination_ip,
                        "destination_port": event.destination_port if scope == "SOURCE_TO_DESTINATION_PORT" else None,
                        "protocol": event.protocol if scope == "SOURCE_TO_DESTINATION_SERVICE" else None,
                        "observed_packets": 0, "observed_bytes": 0, "byte_count_complete": True,
                        "observation_count": 0, "flow_ids": set(),
                    })
                    bucket["observed_packets"] += event.packet_count
                    bucket["observation_count"] += 1
                    bucket["flow_ids"].add(event.flow_id)
                    if event.byte_count is None:
                        bucket["byte_count_complete"] = False
                    else:
                        bucket["observed_bytes"] += event.byte_count
        output = {}
        for scope, items in groups.items():
            ordered = sorted(items.values(), key=lambda item: (item["observed_packets"], item["observation_count"]), reverse=True)[:50]
            output[scope] = {
                "group_count": len(items),
                "items": [{
                    **{key: value for key, value in item.items() if key != "flow_ids"},
                    "observed_bytes": item["observed_bytes"] if item["byte_count_complete"] else None,
                    "directional_flow_count": len(item["flow_ids"]),
                } for item in ordered],
                "truncated": len(items) > 50,
            }
        return output

    @staticmethod
    def _run_status(run: _SourceRun | None, active: bool) -> dict[str, Any]:
        if run is None:
            return {"state": "WAITING_FOR_TRAFFIC", "source_type": None, "source_run_id": None,
                    "capture_id": None, "packets_processed": 0, "bytes_processed": 0,
                    "latest_observations": [], "metrics": _new_metrics()}
        return {
            "state": "PROCESSING" if active else "COMPLETED",
            "source_type": run.source_type,
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "configuration_version": run.configuration_version,
            "packets_processed": run.metrics["packets_processed"],
            "bytes_processed": run.metrics["bytes_processed"],
            "tracked_communication_keys": len(run.states) if active else run.final_tracked_communication_keys,
            "tracked_sources": len(run.source_events) if active else run.final_tracked_sources,
            "processing_duration_seconds": max(0.0, time.perf_counter() - run.started_monotonic),
            "latest_observations": list(run.latest_observations)[:100],
            "analysis_levels": run.final_analysis_levels if not active else BotnetDetectionEngine._analysis_levels(run),
            "metrics": dict(run.metrics),
        }

    def status(self) -> dict[str, Any]:
        configuration, version, errors = self.load_configuration()
        if configuration is not None and configuration.enabled:
            config_state = "CONFIGURED"
        elif configuration is not None:
            config_state = "DISABLED"
        elif version is not None:
            config_state = "INVALID"
        elif any("storage is unavailable" in error.lower() for error in errors):
            config_state = "UNAVAILABLE"
        else:
            config_state = "UNCONFIGURED"
        sources = {}
        for source_type in SOURCE_TYPES:
            run = self._runs.get(source_type) or self._latest_runs.get(source_type)
            sources[source_type] = self._run_status(run, source_type in self._runs)
        return {
            "service": "Feature 5 Botnet Command and Control Detection Engine",
            "health": "READY" if configuration is not None and configuration.enabled else config_state,
            "configuration_state": config_state,
            "configuration_valid": configuration is not None,
            "configuration_enabled": configuration.enabled if configuration is not None else None,
            "enabled_detectors": ["periodic_beaconing"] if configuration is not None and configuration.enabled else [],
            "configuration_version": version,
            "configuration_errors": errors,
            "active_sources": sorted(self._runs),
            "active_worker_count": int(self._worker_task is not None and not self._worker_task.done()),
            "queue_depth": self.queue.qsize(),
            "queue_capacity": self.queue_capacity,
            "sources": sources,
            "enrichment_status": "NOT_AVAILABLE",
            "detection_claim": "Periodic communication is an indicator only; this engine does not attribute botnet infection or C2 without independent evidence.",
            "memory_limits": {
                "maximum_tracked_sources": configuration.maximum_tracked_sources if configuration else None,
                "maximum_communication_keys": configuration.maximum_communication_keys if configuration else None,
                "maximum_observations_per_key": configuration.maximum_observations_per_key if configuration else None,
                "maximum_retained_alerts": configuration.maximum_retained_alerts if configuration else None,
                "queue_capacity": self.queue_capacity,
            },
        }


botnet_detection_engine = BotnetDetectionEngine()

__all__ = [
    "BotnetDetectionEngine", "botnet_detection_engine", "calculate_interarrival_statistics",
    "parse_observation_time", "DETECTOR_VERSION", "SOURCE_TYPES",
]
