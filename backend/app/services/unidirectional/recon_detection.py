"""Bounded, passive Feature 4 reconnaissance indicators over observed packet metadata."""
from __future__ import annotations

import asyncio
import hashlib
import heapq
import ipaddress
import json
import math
import queue
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError

from app.db.session import SessionLocal as _default_session_factory, contextual_session_factory
SessionLocal = contextual_session_factory(_default_session_factory)
from app.models.recon_detection import ReconDetectionAlert, ReconDetectionConfig
from app.models.threat_event import ThreatEvent
from app.schemas.recon_detection import ReconConfigurationPayload
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import (
    classify_packet_direction,
    get_protected_network_configuration,
)


DETECTOR_VERSION = "sih26145-recon-1.0.0"
SOURCE_TYPES = ("LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE")
SIMULATED_ORIGINS = frozenset({
    "attack_simulator", "demo", "demo_feed", "demo_simulation", "sih_demo", "sih_benchmark", "simulated",
})
_MAX_QUEUE_SIZE = 10000
_MAX_TRACKED_SOURCES_PER_RUN = 4096
_MAX_EVENTS_PER_SOURCE_WINDOW = 10000
_MAX_ALERT_FLOW_REFERENCES = 2000
_MAX_SOURCE_STATS = 100


def _parse_time(value: Any) -> tuple[float, str] | None:
    try:
        if isinstance(value, (int, float)):
            timestamp = float(value)
            if not math.isfinite(timestamp):
                return None
            return timestamp, datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
        return parsed.timestamp(), parsed.isoformat()
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _dec(counter: Counter, key: Any, amount: int = 1) -> None:
    if key is None:
        return
    counter[key] -= amount
    if counter[key] <= 0:
        del counter[key]


@dataclass(frozen=True)
class _Observation:
    timestamp: float
    timestamp_iso: str
    sequence: int
    flow_id: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_size_bytes: int
    direction: str
    feature_values: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Window:
    seconds: int
    events: list[tuple[float, int, _Observation]] = field(default_factory=list)
    packet_count: int = 0
    byte_count: int = 0
    protocol_packets: Counter = field(default_factory=Counter)
    protocol_destinations: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    protocol_ports: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    protocol_destination_ports: dict[str, dict[str, Counter]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(Counter)))
    protocol_flows: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    destination_packets: Counter = field(default_factory=Counter)
    destination_ports: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    destination_flows: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    all_flows: Counter = field(default_factory=Counter)
    directions: Counter = field(default_factory=Counter)
    truncated_until: float | None = None

    def _adjust(self, event: _Observation, amount: int) -> None:
        self.packet_count += amount
        self.byte_count += amount * event.packet_size_bytes
        self.protocol_packets[event.protocol] += max(amount, 0)
        self.protocol_destinations[event.protocol][event.destination_ip] += max(amount, 0)
        self.destination_packets[event.destination_ip] += max(amount, 0)
        self.directions[event.direction] += max(amount, 0)
        self.all_flows[event.flow_id] += max(amount, 0)
        self.protocol_flows[event.protocol][event.flow_id] += max(amount, 0)
        self.destination_flows[event.destination_ip][event.flow_id] += max(amount, 0)
        if event.destination_port > 0:
            self.protocol_ports[event.protocol][event.destination_port] += max(amount, 0)
            self.protocol_destination_ports[event.protocol][event.destination_ip][event.destination_port] += max(amount, 0)
            self.destination_ports[event.destination_ip][event.destination_port] += max(amount, 0)
        for counter, key in (
            (self.protocol_packets, event.protocol),
            (self.protocol_destinations[event.protocol], event.destination_ip),
            (self.destination_packets, event.destination_ip),
            (self.directions, event.direction),
            (self.all_flows, event.flow_id),
            (self.protocol_flows[event.protocol], event.flow_id),
            (self.destination_flows[event.destination_ip], event.flow_id),
        ):
            if amount < 0:
                _dec(counter, key, -amount)
        if event.destination_port > 0 and amount < 0:
            _dec(self.protocol_ports[event.protocol], event.destination_port)
            _dec(self.protocol_destination_ports[event.protocol][event.destination_ip], event.destination_port)
            _dec(self.destination_ports[event.destination_ip], event.destination_port)
            if not self.protocol_destination_ports[event.protocol][event.destination_ip]:
                self.protocol_destination_ports[event.protocol].pop(event.destination_ip, None)
            if not self.destination_ports[event.destination_ip]:
                self.destination_ports.pop(event.destination_ip, None)
        if amount < 0:
            for mapping, outer_key in (
                (self.protocol_destinations, event.protocol),
                (self.protocol_ports, event.protocol),
                (self.protocol_flows, event.protocol),
                (self.protocol_destination_ports, event.protocol),
                (self.destination_flows, event.destination_ip),
            ):
                if not mapping.get(outer_key):
                    mapping.pop(outer_key, None)

    def expire(self, cutoff: float) -> None:
        while self.events and self.events[0][0] < cutoff:
            _, _, event = heapq.heappop(self.events)
            self._adjust(event, -1)
        if not self.events:
            self.truncated_until = None

    def add(self, event: _Observation, watermark: float) -> bool:
        cutoff = watermark - self.seconds
        self.expire(cutoff)
        if event.timestamp < cutoff:
            return False
        heapq.heappush(self.events, (event.timestamp, event.sequence, event))
        self._adjust(event, 1)
        if len(self.events) > _MAX_EVENTS_PER_SOURCE_WINDOW:
            timestamp, _, removed = heapq.heappop(self.events)
            self._adjust(removed, -1)
            self.truncated_until = max(self.truncated_until or 0.0, timestamp + self.seconds)
        return True

    def complete(self, watermark: float) -> bool:
        return self.truncated_until is None or watermark >= self.truncated_until


@dataclass
class _SourceState:
    source_ip: str
    windows: dict[int, _Window]
    packet_count: int = 0
    byte_count: int = 0
    last_timestamp: float | None = None
    out_of_order_count: int = 0
    late_packet_count: int = 0


@dataclass
class _SourceRun:
    source_type: str
    source_run_id: str
    capture_id: str | None
    configuration: ReconConfigurationPayload
    configuration_version: int
    sources: dict[str, _SourceState] = field(default_factory=dict)
    watermark: float | None = None
    packets_received: int = 0
    packets_processed: int = 0
    byte_count: int = 0
    packets_without_endpoints: int = 0
    queue_drops: int = 0
    source_capacity_drops: int = 0
    processing_errors: int = 0
    last_processing_error: str | None = None
    alerts_generated: int = 0
    alerts_updated: int = 0
    processing_latency_total_ms: float = 0.0
    processing_latency_max_ms: float = 0.0
    alert_publication_latency_total_ms: float = 0.0
    alert_publication_count: int = 0
    last_packet_timestamp: str | None = None
    active: bool = True


class ReconnaissanceDetectionEngine:
    """Per-source sliding-window statistics with explicit source lifecycle and bounded state."""

    def __init__(self, *, queue_capacity: int = _MAX_QUEUE_SIZE) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_capacity)
        self.queue_capacity = queue_capacity
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._worker_task: asyncio.Task | None = None
        self._runs: dict[str, _SourceRun] = {}
        self._latest_runs: dict[str, _SourceRun] = {}
        self._active_incidents: dict[str, dict[str, Any]] = {}
        self._retained_alerts: list[dict[str, Any]] = []
        self._broadcaster = None
        self._last_configuration_errors: list[str] = []

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def _is_simulated(packet: dict[str, Any]) -> bool:
        origin = str(packet.get("origin") or "").strip().lower().replace("-", "_")
        return packet.get("simulated") is True or origin in SIMULATED_ORIGINS

    @staticmethod
    def load_configuration() -> tuple[ReconConfigurationPayload | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(ReconDetectionConfig, 1)
            if row is None:
                return None, None, ["Reconnaissance thresholds have not been configured by an administrator."]
            try:
                return ReconConfigurationPayload.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                errors = []
                for item in exc.errors():
                    location = ".".join(str(part) for part in item.get("loc", ())) or "configuration"
                    errors.append(f"{location}: {item['msg']}")
                return None, row.version, errors
        except Exception as exc:
            return None, None, [f"Reconnaissance configuration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(payload: ReconConfigurationPayload, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(ReconDetectionConfig, 1)
            version = row.version + 1 if row else 1
            values = payload.model_dump(mode="json", exclude_none=True)
            if row is None:
                db.add(ReconDetectionConfig(id=1, version=version, payload=values, updated_by=updated_by))
            else:
                row.version = version
                row.payload = values
                row.updated_by = updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def start_source(self, source_type: str, capture_id: str | None = None) -> dict[str, Any]:
        source_type = str(source_type).upper()
        if source_type not in {"LIVE_SENSOR", "PCAP_REPLAY"}:
            raise ValueError("Only explicit LIVE_SENSOR and PCAP_REPLAY actions can start a background worker")
        config, version, errors = self.load_configuration()
        self._last_configuration_errors = errors
        if config is None or version is None:
            return {"started": False, "source_type": source_type, "reason": "; ".join(errors)}
        if source_type in self._runs:
            return {"started": False, "source_type": source_type, "reason": "A reconnaissance run for this source is already active."}
        run = _SourceRun(
            source_type=source_type, source_run_id=uuid.uuid4().hex, capture_id=capture_id,
            configuration=config, configuration_version=version,
        )
        self._runs[source_type] = run
        self._latest_runs[source_type] = run
        if self._worker_task is None or self._worker_task.done():
            self._loop = asyncio.get_running_loop()
            self._wake_event = asyncio.Event()
            self._worker_task = asyncio.create_task(self._worker(), name="sih26145-recon-worker")
        return {"started": True, "source_type": source_type, "source_run_id": run.source_run_id,
                "configuration_version": version, "queue_capacity": self.queue_capacity}

    async def stop_source(self, source_type: str) -> None:
        source_type = str(source_type).upper()
        run = self._runs.get(source_type)
        if run is None:
            return
        await asyncio.to_thread(self.queue.join)
        await self._flush_run_incidents(run)
        run.active = False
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

    def _queue_item(
        self, packet: dict[str, Any], source_type: str, feature_record: dict[str, Any] | None,
        capture_id: str | None,
    ) -> dict[str, Any] | None:
        source_type = str(source_type).upper()
        run = self._runs.get(source_type)
        if run is None or self._worker_task is None:
            return None
        if self._is_simulated(packet):
            return None
        return {
            "packet": dict(packet), "source_type": source_type,
            "feature_record": dict(feature_record) if isinstance(feature_record, dict) else None,
            "capture_id": capture_id or packet.get("capture_id") or run.capture_id,
        }

    async def submit_packet(
        self, packet: dict[str, Any], source_type: str, *,
        feature_record: dict[str, Any] | None = None, capture_id: str | None = None,
    ) -> bool:
        item = self._queue_item(packet, source_type, feature_record, capture_id)
        if item is None:
            return False
        run = self._runs[item["source_type"]]
        run.packets_received += 1
        try:
            await asyncio.to_thread(self.queue.put, item, True, 0.25)
        except queue.Full:
            run.queue_drops += 1
            return False
        if self._loop is not None and self._wake_event is not None:
            self._loop.call_soon(self._wake_event.set)
        return True

    def submit_packet_threadsafe(
        self, packet: dict[str, Any], source_type: str = "LIVE_SENSOR",
        feature_record: dict[str, Any] | None = None,
    ) -> bool:
        item = self._queue_item(packet, source_type, feature_record, packet.get("capture_id"))
        if item is None:
            return False
        run = self._runs[item["source_type"]]
        run.packets_received += 1
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            run.queue_drops += 1
            return False
        if self._loop is not None and self._wake_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._wake_event.set)
            except RuntimeError:
                run.queue_drops += 1
                return False
        return True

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
                started = time.perf_counter()
                await self._process_item(item)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run = self._runs.get(item["source_type"])
                if run is not None:
                    run.processing_errors += 1
                    run.last_processing_error = f"{type(exc).__name__}: {exc}"[:300]
            finally:
                run = self._runs.get(item["source_type"])
                if run is not None:
                    elapsed_ms = (time.perf_counter() - started) * 1000
                    run.processing_latency_total_ms += elapsed_ms
                    run.processing_latency_max_ms = max(run.processing_latency_max_ms, elapsed_ms)
                self.queue.task_done()

    def _normalize(self, item: dict[str, Any], run: _SourceRun) -> _Observation | None:
        packet = item["packet"]
        if run.capture_id is None and item.get("capture_id"):
            run.capture_id = str(item["capture_id"])
        parsed = _parse_time(packet.get("timestamp", packet.get("time")))
        source_ip = packet.get("source_ip", packet.get("source"))
        destination_ip = packet.get("destination_ip", packet.get("destination"))
        if parsed is None or not source_ip or not destination_ip:
            run.packets_without_endpoints += 1
            return None
        source_ip, destination_ip = str(source_ip), str(destination_ip)
        try:
            ipaddress.ip_address(source_ip)
            ipaddress.ip_address(destination_ip)
            source_port = max(0, int(packet.get("source_port") or 0))
            destination_port = max(0, int(packet.get("destination_port", packet.get("port", 0)) or 0))
            size = int(packet.get("packet_size_bytes", packet.get("size", packet.get("byte_count", 0))) or 0)
        except (TypeError, ValueError, OverflowError):
            run.packets_without_endpoints += 1
            return None
        if size < 0 or source_port > 65535 or destination_port > 65535:
            run.packets_without_endpoints += 1
            return None
        timestamp, timestamp_iso = parsed
        if run.watermark is None or timestamp > run.watermark:
            run.watermark = timestamp
        protocol = str(packet.get("transport_protocol") or packet.get("protocol") or "OTHER").upper()
        if protocol in {"DNS", "TLS", "QUIC"}:
            protocol = str(packet.get("transport_protocol") or "OTHER").upper()
        flow_id = packet.get("flow_id")
        if not flow_id:
            flow_id = StreamingFeatureExtractor.directional_flow_id(item.get("capture_id"), {
                "source_ip": source_ip, "destination_ip": destination_ip,
                "source_port": source_port, "destination_port": destination_port, "protocol": protocol,
            })
        feature_record = item.get("feature_record") or {}
        features = {
            key: feature_record.get(key)
            for key in ("packet_count", "byte_count", "duration_seconds", "packets_per_second", "bytes_per_second", "direction")
            if feature_record.get(key) is not None
        }
        protected = get_protected_network_configuration()
        supplied_direction = str(packet.get("direction") or "").upper()
        direction = supplied_direction if supplied_direction in {"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL", "UNKNOWN"} else classify_packet_direction(source_ip, destination_ip, protected)
        return _Observation(
            timestamp=timestamp, timestamp_iso=timestamp_iso,
            sequence=run.packets_processed + 1, flow_id=str(flow_id),
            source_ip=source_ip, destination_ip=destination_ip,
            source_port=source_port, destination_port=destination_port,
            protocol=protocol, packet_size_bytes=size, direction=direction,
            feature_values=features,
        )

    async def _process_item(self, item: dict[str, Any]) -> None:
        source_type = item["source_type"]
        run = self._runs.get(source_type)
        if run is None:
            return
        run.packets_processed += 1
        observation = self._normalize(item, run)
        if observation is None:
            return
        run.last_packet_timestamp = observation.timestamp_iso
        run.byte_count += observation.packet_size_bytes
        state = run.sources.get(observation.source_ip)
        if state is None:
            if len(run.sources) >= _MAX_TRACKED_SOURCES_PER_RUN:
                run.source_capacity_drops += 1
                return
            state = _SourceState(
                source_ip=observation.source_ip,
                windows={seconds: _Window(seconds) for seconds in run.configuration.observation_windows_seconds},
            )
            run.sources[observation.source_ip] = state
        state.packet_count += 1
        state.byte_count += observation.packet_size_bytes
        watermark = run.watermark if run.watermark is not None else observation.timestamp
        if state.last_timestamp is not None and observation.timestamp < state.last_timestamp:
            state.out_of_order_count += 1
        state.last_timestamp = max(state.last_timestamp or observation.timestamp, observation.timestamp)
        eligible = False
        for window in state.windows.values():
            accepted = window.add(observation, watermark)
            eligible = accepted or eligible
        if not eligible:
            state.late_packet_count += 1
            return
        candidates = self._detect(run, state, observation, watermark)
        for alert, group_key in candidates:
            await self._aggregate_and_publish(run, group_key, alert, watermark)
        if run.configuration.metrics_publish_interval_packets and run.packets_processed % run.configuration.metrics_publish_interval_packets == 0:
            await self._publish_status(run)

    @staticmethod
    def _selected_events(window: _Window, protocol: str | None, destination_ip: str | None) -> list[_Observation]:
        values = [entry[2] for entry in window.events
                  if (protocol is None or entry[2].protocol == protocol)
                  and (destination_ip is None or entry[2].destination_ip == destination_ip)]
        values.sort(key=lambda event: (event.timestamp, event.sequence))
        return values

    @staticmethod
    def _entropy(counter: Counter) -> float | None:
        total = sum(counter.values())
        if total <= 0:
            return None
        return -sum((count / total) * math.log2(count / total) for count in counter.values() if count > 0)

    def _snapshot(
        self, run: _SourceRun, state: _SourceState, window: _Window, watermark: float,
        *, protocol: str | None = None, destination_ip: str | None = None,
        include_references: bool = True,
    ) -> dict[str, Any]:
        events = self._selected_events(window, protocol, destination_ip)
        packet_count = len(events)
        byte_count = sum(event.packet_size_bytes for event in events)
        if protocol is None:
            destination_counts = Counter(event.destination_ip for event in events)
            port_counts = Counter(event.destination_port for event in events if event.destination_port > 0)
            protocol_counts = Counter(event.protocol for event in events)
        else:
            destination_counts = Counter(event.destination_ip for event in events)
            port_counts = Counter(event.destination_port for event in events if event.destination_port > 0)
            protocol_counts = Counter(event.protocol for event in events)
        timestamps = [event.timestamp for event in events]
        first_time = min(timestamps) if timestamps else None
        last_time = max(timestamps) if timestamps else None
        span = last_time - first_time if first_time is not None and last_time is not None else 0.0
        unique_ports = len(port_counts)
        unique_hosts = len(destination_counts)
        packet_rate = packet_count / span if span > 0 else None
        port_rate = unique_ports / span if span > 0 else None
        host_rate = unique_hosts / span if span > 0 else None
        top_destination_count = max(destination_counts.values(), default=0)
        port_values = [event.destination_port for event in events if event.destination_port > 0]
        ordered_ports = sorted(zip(timestamps, [event.sequence for event in events], [event.destination_port for event in events]))
        port_values_ordered = [item[2] for item in ordered_ports if item[2] > 0]
        transitions = max(0, len(port_values_ordered) - 1)
        sequential = sum(1 for left, right in zip(port_values_ordered, port_values_ordered[1:]) if abs(right - left) == 1)
        references: dict[str, dict[str, Any]] = {}
        unique_flow_ids = {event.flow_id for event in events}
        for event in events:
            if not include_references:
                continue
            ref = references.get(event.flow_id)
            if ref is None:
                references[event.flow_id] = {
                    "flow_id": event.flow_id,
                    "source_ip": event.source_ip,
                    "destination_ip": event.destination_ip,
                    "source_port": event.source_port,
                    "destination_port": event.destination_port if event.destination_port else None,
                    "protocol": event.protocol,
                    "direction": event.direction,
                    "packet_count": 1,
                    "byte_count": event.packet_size_bytes,
                    "first_observation": event.timestamp_iso,
                    "last_observation": event.timestamp_iso,
                    "feature_values": event.feature_values,
                }
            else:
                ref["packet_count"] += 1
                ref["byte_count"] += event.packet_size_bytes
                ref["last_observation"] = event.timestamp_iso
        sorted_refs = list(references.values())
        truncated_refs = len(sorted_refs) > _MAX_ALERT_FLOW_REFERENCES
        shown_refs = sorted_refs[:_MAX_ALERT_FLOW_REFERENCES]
        shown_hosts = sorted(destination_counts.items(), key=lambda item: (-item[1], item[0]))[:1000]
        shown_ports = sorted(port_counts.items(), key=lambda item: (-item[1], item[0]))[:1024]
        return {
            "source_type": run.source_type,
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "source_ip": state.source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol or (next(iter(protocol_counts)) if len(protocol_counts) == 1 else "MULTIPLE"),
            "window_seconds": window.seconds,
            "window_start": datetime.fromtimestamp(first_time, timezone.utc).isoformat() if first_time is not None else None,
            "window_end": datetime.fromtimestamp(last_time, timezone.utc).isoformat() if last_time is not None else None,
            "timestamp_source": "Observed packet capture timestamps; event-time window ends at the latest included timestamp.",
            "rate_semantics": "Count divided by the positive span from the earliest to latest included observed capture timestamp; unavailable for zero-duration windows.",
            "observed_span_seconds": span if span > 0 else None,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "packets_per_second": packet_rate,
            "unique_destination_host_count": unique_hosts,
            "unique_destination_port_count": unique_ports,
            "new_destination_host_count_in_window": unique_hosts,
            "new_destination_port_count_in_window": unique_ports,
            "host_exploration_rate_per_second": host_rate,
            "port_exploration_rate_per_second": port_rate,
            "destination_port_distribution": {str(port): count for port, count in sorted(shown_ports)},
            "destination_port_distribution_total": len(port_counts),
            "destination_port_distribution_truncated": len(port_counts) > len(shown_ports),
            "destination_host_distribution": dict(sorted(shown_hosts)),
            "destination_host_distribution_total": len(destination_counts),
            "destination_host_distribution_truncated": len(destination_counts) > len(shown_hosts),
            "protocol_distribution": dict(sorted(protocol_counts.items())),
            "port_distribution_entropy_bits": self._entropy(port_counts),
            "repeated_destination_port_observations": max(0, len(port_values) - unique_ports),
            "sequential_port_transitions": sequential,
            "nonsequential_port_transitions": max(0, transitions - sequential),
            "top_destination_packet_share": top_destination_count / packet_count if packet_count else None,
            "unique_directional_flow_count": len(unique_flow_ids),
            "flow_ids": list(references)[:_MAX_ALERT_FLOW_REFERENCES],
            "directional_flow_references": shown_refs,
            "flow_references_total": len(unique_flow_ids),
            "flow_references_truncated": truncated_refs,
            "direction_distribution": dict(sorted(Counter(event.direction for event in events).items())),
            "window_complete": window.complete(watermark),
        }

    @staticmethod
    def _rule_matches(rule: Any, snapshot: dict[str, Any], *, fields: tuple[str, ...]) -> tuple[bool, list[dict[str, Any]]]:
        evidence = []
        matched = True
        for field_name in fields:
            threshold = getattr(rule, field_name, None)
            if threshold is None:
                continue
            metric_name = {
                "minimum_packets": "packet_count",
                "minimum_unique_destination_ports": "unique_destination_port_count",
                "minimum_unique_destination_hosts": "unique_destination_host_count",
                "minimum_port_exploration_rate": "port_exploration_rate_per_second",
                "minimum_host_exploration_rate": "host_exploration_rate_per_second",
                "minimum_dominant_destination_port_share": "top_destination_port_share",
                "minimum_port_entropy_bits": "port_distribution_entropy_bits",
            }[field_name]
            observed = snapshot.get(metric_name)
            passed = observed is not None and observed >= threshold
            evidence.append({"feature": metric_name, "observed_value": observed, "threshold": threshold, "matched": passed,
                             "time_window": f"{snapshot['window_seconds']}s"})
            matched = matched and passed
        return matched, evidence

    def _detect(
        self, run: _SourceRun, state: _SourceState, observation: _Observation, watermark: float,
    ) -> list[tuple[dict[str, Any], str]]:
        results: list[tuple[dict[str, Any], str]] = []
        config = run.configuration
        for seconds, window in state.windows.items():
            if not window.complete(watermark) or not window.events:
                continue
            rules = (
                ("tcp_port_scan", config.tcp_port_scan, "TCP"),
                ("horizontal_scan", config.horizontal_scan, "TCP"),
                ("vertical_scan", config.vertical_scan, "TCP"),
                ("udp_scan", config.udp_scan, "UDP"),
            )
            for rule_name, rule, protocol in rules:
                if rule is None or not rule.enabled:
                    continue
                if rule_name == "vertical_scan":
                    destinations = list(window.protocol_destinations[protocol])
                else:
                    destinations = [None]
                for destination in destinations:
                    snapshot = self._snapshot(run, state, window, watermark, protocol=protocol, destination_ip=destination)
                    if snapshot["packet_count"] < (rule.minimum_packets or 1):
                        continue
                    if rule_name == "tcp_port_scan":
                        fields = ("minimum_packets", "minimum_unique_destination_ports", "minimum_port_exploration_rate")
                    elif rule_name == "horizontal_scan":
                        fields = ("minimum_packets", "minimum_unique_destination_hosts", "minimum_host_exploration_rate", "minimum_dominant_destination_port_share")
                        ports = Counter(event.destination_port for event in self._selected_events(window, protocol, destination) if event.destination_port > 0)
                        top_share = max(ports.values(), default=0) / max(1, sum(ports.values()))
                        snapshot["top_destination_port_share"] = top_share if ports else None
                    elif rule_name == "vertical_scan":
                        fields = ("minimum_packets", "minimum_unique_destination_ports", "minimum_port_exploration_rate")
                    else:
                        fields = ()
                    matched, evidence = self._rule_matches(rule, snapshot, fields=fields)
                    if rule_name == "udp_scan":
                        udp_events = self._selected_events(window, "UDP", None)
                        port_counts = Counter(event.destination_port for event in udp_events if event.destination_port > 0)
                        tests = []
                        for field_name, metric_name in (
                            ("minimum_packets", "packet_count"),
                            ("minimum_unique_destination_ports", "unique_destination_port_count"),
                            ("minimum_unique_destination_hosts", "unique_destination_host_count"),
                            ("minimum_port_entropy_bits", "port_distribution_entropy_bits"),
                        ):
                            threshold = getattr(rule, field_name, None)
                            if threshold is None:
                                continue
                            observed = snapshot.get(metric_name)
                            passed = observed is not None and observed >= threshold
                            evidence.append({"feature": metric_name, "observed_value": observed, "threshold": threshold,
                                             "matched": passed, "time_window": f"{seconds}s"})
                            tests.append(passed)
                        matched = bool(tests) and all(tests)
                        snapshot["port_distribution_entropy_bits"] = self._entropy(port_counts)
                    if not matched:
                        continue
                    category = {
                        "tcp_port_scan": "PORT_SCAN_INDICATOR",
                        "horizontal_scan": "HORIZONTAL_SCAN_INDICATOR",
                        "vertical_scan": "VERTICAL_SCAN_INDICATOR",
                        "udp_scan": "UDP_SCAN_INDICATOR",
                    }[rule_name]
                    alert = self._build_alert(run, state, observation, category, snapshot, evidence, rule.severity or "MEDIUM")
                    results.append((alert, self._incident_group_key(run, alert, config.deduplication_scope)))

            rule = config.host_discovery
            if rule is not None and rule.enabled:
                protocols = set(rule.protocols or [])
                selected = [event for event in self._selected_events(window, None, None) if event.protocol in protocols]
                if selected:
                    snapshot = self._snapshot_for_events(run, state, window, watermark, selected)
                    matched, evidence = self._rule_matches(rule, snapshot, fields=(
                        "minimum_packets", "minimum_unique_destination_hosts", "minimum_host_exploration_rate",
                    ))
                    if matched:
                        alert = self._build_alert(run, state, observation, "HOST_DISCOVERY_INDICATOR", snapshot, evidence, rule.severity or "MEDIUM")
                        results.append((alert, self._incident_group_key(run, alert, config.deduplication_scope)))
        return results

    def _snapshot_for_events(
        self, run: _SourceRun, state: _SourceState, window: _Window,
        watermark: float, events: list[_Observation],
    ) -> dict[str, Any]:
        selected = _Window(window.seconds)
        for event in events:
            heapq.heappush(selected.events, (event.timestamp, event.sequence, event))
            selected._adjust(event, 1)
        return self._snapshot(run, state, selected, watermark)

    def _build_alert(
        self, run: _SourceRun, state: _SourceState, observation: _Observation,
        category: str, snapshot: dict[str, Any], evidence_items: list[dict[str, Any]], severity: str,
    ) -> dict[str, Any]:
        observed = [item.get("observed_value") / item.get("threshold") for item in evidence_items
                    if isinstance(item.get("observed_value"), (int, float))
                    and isinstance(item.get("threshold"), (int, float)) and item.get("threshold") > 0]
        ratio = max(observed, default=1.0)
        confidence = round(min(0.99, 0.5 + 0.49 * min(max(ratio - 1.0, 0.0), 1.0)), 3)
        flows = snapshot["directional_flow_references"]
        first_flow = flows[0]["flow_id"] if flows else observation.flow_id
        destination = snapshot.get("destination_ip")
        source_mode = {"LIVE_SENSOR": "LIVE_SENSOR", "PCAP_REPLAY": "OFFLINE_PCAP_REPLAY", "HISTORICAL_CAPTURE": "HISTORICAL_CAPTURE"}[run.source_type]
        return {
            "alert_id": f"RECON-{uuid.uuid4().hex[:24].upper()}",
            "aggregate_flow_id": f"recon-{hashlib.sha256((run.source_run_id + category + str(snapshot['window_seconds']) + (destination or 'source-wide')).encode()).hexdigest()[:24]}",
            "timestamp": observation.timestamp_iso,
            "first_observation": snapshot.get("window_start") or observation.timestamp_iso,
            "last_observation": snapshot.get("window_end") or observation.timestamp_iso,
            "flow_id": first_flow,
            "flow_ids": snapshot["flow_ids"],
            "directional_flow_references": flows,
            "flow_references_total": snapshot["flow_references_total"],
            "flow_references_truncated": snapshot["flow_references_truncated"],
            "threat_class": category,
            "detection_category": category,
            "severity": severity,
            "severity_interpretation": "Administrator-selected detector severity; not inferred from confidence.",
            "confidence": confidence,
            "confidence_score": confidence,
            "confidence_interpretation": "Deterministic normalized rule-evidence strength; not a calibrated statistical probability.",
            "confidence_formula": "round(min(0.99, 0.50 + 0.49 * min(max(max(observed/threshold)-1, 0), 1)), 3); applicable measured thresholds only.",
            "risk_score": round(confidence * 100),
            "source": observation.source_ip,
            "source_ip": observation.source_ip,
            "destination": destination,
            "destination_ip": destination,
            "destination_ips": sorted(snapshot["destination_host_distribution"]),
            "destination_port": (
                int(next(iter(snapshot["destination_port_distribution"])))
                if len(snapshot["destination_port_distribution"]) == 1 else None
            ),
            "protocol": snapshot.get("protocol") or observation.protocol,
            "source_type": run.source_type,
            "source_kind": "live_passive_feed" if run.source_type == "LIVE_SENSOR" else "sih_replay" if run.source_type == "PCAP_REPLAY" else "historical_capture",
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "sensor_mode": source_mode,
            "detector_version": DETECTOR_VERSION,
            "model": DETECTOR_VERSION,
            "detection_method": "configured_reconnaissance_sliding_windows",
            "origin": "sih26145",
            "simulated": False,
            "label": "SENTINELAI DETECTION",
            "observation_window_seconds": snapshot["window_seconds"],
            "contributing_packet_count": snapshot["packet_count"],
            "packet_count_semantics": "Observed packets in the latest matching source and observation window.",
            "supporting_features": [{"detector": category, "features": snapshot}],
            "evidence": {
                "items": evidence_items,
                "supporting_features": [{"detector": category, "features": snapshot}],
                "confidence_interpretation": "Deterministic normalized rule-evidence strength; not a calibrated statistical probability.",
                "flow_ids": snapshot["flow_ids"],
                "flow_references": flows,
                "timestamp_source": snapshot["timestamp_source"],
                "rate_semantics": snapshot["rate_semantics"],
                "window_complete": snapshot["window_complete"],
                "unidirectional_limitation": "Only observed packet metadata is used; no reverse traffic, response, or host-availability inference is made.",
            },
            "description": f"Observed {category.lower()} indicator from actual {run.source_type.lower()} packet metadata.",
            "metadata_only": True,
            "payload_decryption": "DISABLED",
        }

    @staticmethod
    def _incident_group_key(run: _SourceRun, alert: dict[str, Any], scope: str) -> str:
        parts: list[Any] = [
            run.source_type, run.source_run_id, run.capture_id or "",
            alert["detection_category"], alert["observation_window_seconds"], alert["source_ip"],
        ]
        if alert.get("destination_ip"):
            parts.append(alert["destination_ip"])
        elif scope == "source_destination_category":
            parts.append("source-wide")
        return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()

    @staticmethod
    def _merge_incident(existing: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
        refs = {item["flow_id"]: item for item in existing.get("directional_flow_references", [])}
        refs.update({item["flow_id"]: item for item in update.get("directional_flow_references", [])})
        existing["directional_flow_references"] = list(refs.values())[:_MAX_ALERT_FLOW_REFERENCES]
        existing["flow_references_total"] = max(existing.get("flow_references_total", 0), len(refs))
        existing["flow_references_truncated"] = existing["flow_references_truncated"] or update["flow_references_truncated"] or len(refs) > _MAX_ALERT_FLOW_REFERENCES
        existing["flow_ids"] = list(refs)[:_MAX_ALERT_FLOW_REFERENCES]
        existing["last_observation"] = update["last_observation"]
        existing["timestamp"] = update["timestamp"]
        existing["confidence"] = existing["confidence_score"] = update["confidence"]
        existing["risk_score"] = update["risk_score"]
        existing["contributing_packet_count"] = update.get("contributing_packet_count", existing["contributing_packet_count"])
        existing["packet_count_semantics"] = update.get("packet_count_semantics", existing.get("packet_count_semantics"))
        existing["destination_ips"] = list(dict.fromkeys([*existing.get("destination_ips", []), *update.get("destination_ips", [])]))
        existing["supporting_features"] = update["supporting_features"]
        evidence = existing["evidence"]
        evidence["items"] = update["evidence"]["items"]
        evidence["supporting_features"] = update["evidence"]["supporting_features"]
        evidence["flow_ids"] = existing["flow_ids"]
        evidence["flow_references"] = existing["directional_flow_references"]
        evidence["window_complete"] = update["evidence"]["window_complete"]
        return existing

    async def _aggregate_and_publish(
        self, run: _SourceRun, group_key: str, alert: dict[str, Any], timestamp: float,
    ) -> None:
        alert_started = time.perf_counter()
        previous = self._active_incidents.get(group_key)
        cooldown = max(run.configuration.alert_cooldown_seconds, alert["observation_window_seconds"])
        if previous is not None and 0 <= timestamp - previous["last_timestamp"] <= cooldown:
            previous["last_timestamp"] = max(previous["last_timestamp"], timestamp)
            self._merge_incident(previous["alert"], alert)
            previous["dirty"] = True
            run.alerts_updated += 1
            if run.packets_processed % run.configuration.metrics_publish_interval_packets == 0:
                await self._persist(previous["alert"], update=True)
                previous["dirty"] = False
                await self._broadcast(previous["alert"], update=True)
            run.alert_publication_latency_total_ms += (time.perf_counter() - alert_started) * 1000
            run.alert_publication_count += 1
            return
        if previous is not None and previous.get("dirty"):
            await self._persist(previous["alert"], update=True)
        parsed = _parse_time(alert.get("timestamp"))
        start_timestamp = parsed[0] if parsed else timestamp
        incident_dedupe = hashlib.sha256(f"{group_key}|{start_timestamp:.9f}".encode()).hexdigest()
        alert["deduplication_key"] = incident_dedupe
        if await self._persist(alert, update=False):
            run.alerts_generated += 1
            self._retained_alerts.insert(0, alert)
            del self._retained_alerts[500:]
            self._active_incidents[group_key] = {
                "last_timestamp": timestamp, "alert": alert, "dirty": False,
            }
            await self._broadcast(alert, update=False)
        run.alert_publication_latency_total_ms += (time.perf_counter() - alert_started) * 1000
        run.alert_publication_count += 1

    async def _broadcast(self, alert: dict[str, Any], *, update: bool) -> None:
        if self._broadcaster is None:
            return
        try:
            await self._broadcaster({
                "channel": "unidirectional_alert",
                "type": "incident_update" if update else "alert",
                "payload": alert,
            })
        except Exception:
            pass

    async def _persist(self, alert: dict[str, Any], *, update: bool) -> bool:
        db = SessionLocal()
        try:
            existing = db.query(ReconDetectionAlert).filter(ReconDetectionAlert.dedupe_key == alert["deduplication_key"]).first()
            if update and existing is None:
                return False
            if not update and existing is not None:
                return False
            timestamp = _parse_time(alert["timestamp"])
            recorded_at = datetime.fromtimestamp(timestamp[0], timezone.utc).replace(tzinfo=None) if timestamp else datetime.now(timezone.utc).replace(tzinfo=None)
            if update:
                existing.timestamp = recorded_at
                existing.severity = alert["severity"]
                existing.alert_json = dict(alert)
                event = db.query(ThreatEvent).filter(ThreatEvent.event_metadata["alert_id"].as_string() == alert["alert_id"]).first()
                if event is not None:
                    event.severity = alert["severity"]
                    event.confidence = alert["confidence"]
                    event.event_metadata = dict(alert)
            else:
                db.add(ReconDetectionAlert(
                    alert_id=alert["alert_id"], dedupe_key=alert["deduplication_key"], timestamp=recorded_at,
                    source_type=alert["source_type"], source_run_id=alert["source_run_id"], capture_id=alert.get("capture_id"),
                    source_ip=alert["source_ip"], destination_ip=alert.get("destination_ip"),
                    detection_category=alert["detection_category"], observation_window_seconds=alert["observation_window_seconds"],
                    severity=alert["severity"], alert_json=dict(alert),
                ))
                db.add(ThreatEvent(
                    event_type=alert["detection_category"], source_ip=alert["source_ip"],
                    severity=alert["severity"], confidence=alert["confidence"],
                    description=alert["description"], event_metadata=dict(alert),
                ))
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def _flush_run_incidents(self, run: _SourceRun) -> None:
        for group_key, incident in list(self._active_incidents.items()):
            if incident["alert"].get("source_run_id") != run.source_run_id or not incident.get("dirty"):
                continue
            if await self._persist(incident["alert"], update=True):
                incident["dirty"] = False
                await self._broadcast(incident["alert"], update=True)
        self._active_incidents = {
            key: value for key, value in self._active_incidents.items()
            if value["alert"].get("source_run_id") != run.source_run_id
        }

    async def _publish_status(self, run: _SourceRun) -> None:
        if self._broadcaster is None:
            return
        await self._broadcaster({
            "channel": "recon_detection_metrics",
            "payload": {"source_type": run.source_type, "source_run_id": run.source_run_id,
                        "packets_processed": run.packets_processed, "alerts_generated": run.alerts_generated,
                        "queue_depth": self.queue.qsize()},
        })

    async def analyze_historical_packets(
        self, capture_id: str, packets: Iterable[dict[str, Any]], *, metadata_truncated: bool = False,
    ) -> dict[str, Any]:
        config, version, errors = self.load_configuration()
        self._last_configuration_errors = errors
        if config is None or version is None:
            raise RuntimeError("; ".join(errors))
        run = _SourceRun(
            source_type="HISTORICAL_CAPTURE", source_run_id=uuid.uuid4().hex,
            capture_id=capture_id, configuration=config, configuration_version=version,
        )
        self._latest_runs["HISTORICAL_CAPTURE"] = run
        for index, packet in enumerate(packets, 1):
            normalized_packet = dict(packet)
            if self._is_simulated(normalized_packet):
                continue
            normalized_packet.setdefault("flow_id", StreamingFeatureExtractor.directional_flow_id(capture_id, normalized_packet))
            normalized_packet["direction"] = classify_packet_direction(
                normalized_packet.get("source_ip"), normalized_packet.get("destination_ip"),
            )
            item = {"packet": normalized_packet, "source_type": "HISTORICAL_CAPTURE",
                    "feature_record": None, "capture_id": capture_id}
            run.packets_received += 1
            run.packets_processed = index
            observation = self._normalize(item, run)
            if observation is None:
                continue
            run.last_packet_timestamp = observation.timestamp_iso
            state = run.sources.get(observation.source_ip)
            if state is None:
                if len(run.sources) >= _MAX_TRACKED_SOURCES_PER_RUN:
                    run.source_capacity_drops += 1
                    continue
                state = _SourceState(observation.source_ip, {seconds: _Window(seconds) for seconds in config.observation_windows_seconds})
                run.sources[observation.source_ip] = state
            state.packet_count += 1
            state.byte_count += observation.packet_size_bytes
            state.last_timestamp = max(state.last_timestamp or observation.timestamp, observation.timestamp)
            watermark = run.watermark or observation.timestamp
            run.byte_count += observation.packet_size_bytes
            eligible = False
            for window in state.windows.values():
                accepted = window.add(observation, watermark)
                eligible = accepted or eligible
            if not eligible:
                state.late_packet_count += 1
                continue
            for alert, group_key in self._detect(run, state, observation, watermark):
                await self._aggregate_and_publish(run, group_key, alert, watermark)
            if run.packets_processed % config.metrics_publish_interval_packets == 0:
                await self._publish_status(run)
        await self._flush_run_incidents(run)
        run.active = False
        return {
            "status": "COMPLETED",
            "source_type": "HISTORICAL_CAPTURE",
            "capture_id": capture_id,
            "source_run_id": run.source_run_id,
            "configuration_version": version,
            "packets_processed": run.packets_processed,
            "sources_tracked": len(run.sources),
            "source_capacity_drops": run.source_capacity_drops,
            "metadata_truncated": metadata_truncated,
            "alerts_generated": run.alerts_generated,
            "alerts_updated": run.alerts_updated,
            "items": self.history(limit=500, source_type="HISTORICAL_CAPTURE", capture_id=capture_id)["items"],
        }

    def history(
        self, *, limit: int = 100, offset: int = 0,
        source_type: str | None = None, capture_id: str | None = None,
    ) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(ReconDetectionAlert)
            if source_type:
                query = query.filter(ReconDetectionAlert.source_type == source_type)
            if capture_id:
                query = query.filter(ReconDetectionAlert.capture_id == capture_id)
            total = query.count()
            rows = query.order_by(ReconDetectionAlert.timestamp.desc(), ReconDetectionAlert.id.desc()).offset(offset).limit(limit).all()
            return {"items": [dict(row.alert_json) for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    def source_status(self, source_type: str) -> dict[str, Any]:
        source_type = str(source_type).upper()
        return self._source_stats(self._runs.get(source_type) or self._latest_runs.get(source_type))

    def _source_stats(self, run: _SourceRun | None) -> dict[str, Any]:
        if run is None:
            return {"state": "WAITING_FOR_TRAFFIC", "packets_processed": 0, "alerts_generated": 0, "tracked_sources": 0,
                    "tracked_destinations": 0, "tracked_ports": 0, "source_statistics": [], "latest_observations": []}
        sources = []
        destinations: set[str] = set()
        ports: set[tuple[str, int]] = set()
        latest = []
        for source, state in run.sources.items():
            if not state.windows:
                continue
            watermark = run.watermark if run.watermark is not None else state.last_timestamp or 0
            window_snapshots = {
                f"{seconds}s": self._snapshot(run, state, window, watermark, include_references=False)
                for seconds, window in sorted(state.windows.items())
            }
            snapshot = window_snapshots[f"{max(state.windows)}s"]
            current_window = state.windows[max(state.windows)]
            destinations.update(event.destination_ip for _, _, event in current_window.events)
            ports.update((source, event.destination_port) for _, _, event in current_window.events if event.destination_port > 0)
            sources.append({
                "source_ip": source,
                "packets": state.packet_count,
                "bytes": state.byte_count,
                "unique_destination_hosts": snapshot["unique_destination_host_count"],
                "unique_destination_ports": snapshot["unique_destination_port_count"],
                "unique_directional_flows": snapshot["unique_directional_flow_count"],
                "host_exploration_rate_per_second": snapshot["host_exploration_rate_per_second"],
                "port_exploration_rate_per_second": snapshot["port_exploration_rate_per_second"],
                "destination_port_distribution": snapshot["destination_port_distribution"],
                "destination_port_distribution_total": snapshot["destination_port_distribution_total"],
                "destination_port_distribution_truncated": snapshot["destination_port_distribution_truncated"],
                "destination_host_distribution": snapshot["destination_host_distribution"],
                "destination_host_distribution_total": snapshot["destination_host_distribution_total"],
                "destination_host_distribution_truncated": snapshot["destination_host_distribution_truncated"],
                "protocol_distribution": snapshot["protocol_distribution"],
                "windows": window_snapshots,
                "last_observation": state.last_timestamp,
                "out_of_order_packets": state.out_of_order_count,
                "late_packets_outside_window": state.late_packet_count,
            })
            latest.extend(window_snapshots.values())
        sources.sort(key=lambda item: item["packets"], reverse=True)
        latest.sort(key=lambda item: item["packet_count"], reverse=True)
        return {
            "state": (
                "WAITING_FOR_TRAFFIC" if run.active and run.packets_processed == 0
                else "RUNNING" if run.active
                else "WAITING_FOR_TRAFFIC" if run.packets_processed == 0
                else "READY"
            ),
            "source_run_id": run.source_run_id,
            "capture_id": run.capture_id,
            "configuration_version": run.configuration_version,
            "packets_received": run.packets_received,
            "packets_processed": run.packets_processed,
            "packets_without_endpoints": run.packets_without_endpoints,
            "bytes_processed": getattr(run, "byte_count", 0),
            "queue_drops": run.queue_drops,
            "queue_depth": self.queue.qsize(),
            "queue_capacity": self.queue_capacity,
            "source_capacity_drops": run.source_capacity_drops,
            "processing_errors": run.processing_errors,
            "last_processing_error": run.last_processing_error,
            "last_packet_timestamp": run.last_packet_timestamp,
            "alerts_generated": run.alerts_generated,
            "alerts_updated": run.alerts_updated,
            "average_processing_latency_ms": (
                round(run.processing_latency_total_ms / run.packets_processed, 6) if run.packets_processed else None
            ),
            "maximum_processing_latency_ms": round(run.processing_latency_max_ms, 6) if run.packets_processed else None,
            "average_alert_publication_latency_ms": (
                round(run.alert_publication_latency_total_ms / run.alert_publication_count, 6)
                if run.alert_publication_count else None
            ),
            "tracked_sources": len(run.sources),
            "tracked_destinations": len(destinations),
            "tracked_ports": len(ports),
            "source_statistics": sources[:_MAX_SOURCE_STATS],
            "latest_observations": latest[:_MAX_SOURCE_STATS],
        }

    def status(self) -> dict[str, Any]:
        config, version, errors = self.load_configuration()
        self._last_configuration_errors = errors
        protected = get_protected_network_configuration()
        if config is None:
            if any("storage is unavailable" in error.lower() for error in errors):
                state = "UNAVAILABLE"
            else:
                state = "UNCONFIGURED" if version is None else "INVALID"
        else:
            state = "READY"
        source_status = {source: self._source_stats(self._runs.get(source) or self._latest_runs.get(source)) for source in SOURCE_TYPES}
        active = [source for source, run in self._runs.items() if run.active]
        has_packets = any(item["packets_processed"] for item in source_status.values())
        if config is None:
            service_state = state
        elif active:
            service_state = "RUNNING"
        elif has_packets:
            service_state = "READY"
        else:
            service_state = "WAITING_FOR_TRAFFIC"
        return {
            "service": "Reconnaissance Detection Engine",
            "state": service_state,
            "health": "AVAILABLE" if config is not None else state,
            "configuration_state": state,
            "configuration_valid": config is not None,
            "configuration_version": version,
            "configuration_errors": errors,
            "detector_version": DETECTOR_VERSION,
            "implemented_categories": ["PORT_SCAN_INDICATOR", "HORIZONTAL_SCAN_INDICATOR", "VERTICAL_SCAN_INDICATOR", "UDP_SCAN_INDICATOR", "HOST_DISCOVERY_INDICATOR"],
            "enabled_detectors": [name for name in (
                "tcp_port_scan", "horizontal_scan", "vertical_scan", "udp_scan", "host_discovery",
            ) if config is not None and getattr(config, name) is not None and getattr(config, name).enabled],
            "source_provenance_separated": True,
            "simulated_events_included": False,
            "direction_classification_status": protected.status,
            "direction_classification_available": protected.valid and bool(protected.networks),
            "active_sources": active,
            "active_worker_count": int(self._worker_task is not None and not self._worker_task.done()),
            "queue_depth": self.queue.qsize(),
            "queue_capacity": self.queue_capacity,
            "tracked_state_limits": {"sources_per_run": _MAX_TRACKED_SOURCES_PER_RUN, "events_per_source_window": _MAX_EVENTS_PER_SOURCE_WINDOW,
                                     "alert_flow_references": _MAX_ALERT_FLOW_REFERENCES},
            "sources": source_status,
        }


recon_detection_engine = ReconnaissanceDetectionEngine()

