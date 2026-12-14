"""Incremental, passive Feature 3 DDoS indicators over actual Feature 2 updates."""
from __future__ import annotations

import asyncio
import hashlib
import heapq
import math
import queue
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError

from app.db.session import SessionLocal
from app.models.ddos_detection import DdosDetectionAlert, DdosDetectionConfig
from app.models.threat_event import ThreatEvent
from app.models.unidirectional import UnidirectionalAlert
from app.schemas.ddos_detection import DdosConfigurationPayload
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import (
    ProtectedNetworkConfiguration,
    classify_packet_direction,
    get_protected_network_configuration,
)


DETECTOR_VERSION = "sih26145-ddos-1.0.0"
SOURCE_TYPES = ("LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE")
SIMULATED_ORIGINS = frozenset({"attack_simulator", "demo_feed", "demo_simulation", "sih_demo", "sih_benchmark"})
_MAX_QUEUE_SIZE = 10000
_MAX_TRACKED_TARGETS = 4096
_MAX_EVENTS_PER_WINDOW = 100000
_MAX_ALERTS_IN_RESPONSE = 100
_ALLOWED_FLAGS = frozenset("FSRPAUEC")


def _epoch(value: Any) -> tuple[float, str] | None:
    try:
        if isinstance(value, (int, float)):
            number = float(value)
            if not math.isfinite(number):
                return None
            return number, datetime.fromtimestamp(number, timezone.utc).isoformat()
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        normalized = parsed.astimezone(timezone.utc)
        return normalized.timestamp(), normalized.isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


@dataclass(frozen=True)
class _Observation:
    timestamp: float
    timestamp_iso: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_size_bytes: int
    tcp_flags: str
    flow_id: str
    feature_id: str | None
    capture_id: str | None

    @property
    def syn(self) -> bool:
        return self.protocol == "TCP" and "S" in self.tcp_flags

    @property
    def syn_only(self) -> bool:
        return self.syn and "A" not in self.tcp_flags and not any(flag in self.tcp_flags for flag in "FRP U".replace(" ", ""))


class _WindowCounters:
    """A bounded, event-driven time window with incremental counters."""

    def __init__(self, seconds: int) -> None:
        self.seconds = seconds
        self.events: deque[_Observation] = deque()
        self.packets = 0
        self.byte_count = 0
        self.syn_count = 0
        self.syn_only_count = 0
        self.udp_packets = 0
        self.udp_bytes = 0
        self.sources: Counter[str] = Counter()
        self.destination_ports: Counter[int] = Counter()
        self.flows: Counter[str] = Counter()
        self.destinations: Counter[str] = Counter()
        self._source_heap: list[tuple[int, str]] = []
        self._port_heap: list[tuple[int, int]] = []
        self._source_total = 0
        self._source_weighted_log_counts = 0.0
        self.first_timestamp: float | None = None
        self.last_timestamp: float | None = None
        self.saturated = False
        self.saturated_until: float | None = None
        self.baseline_samples: deque[float] = deque(maxlen=256)
        self.last_baseline_sample_timestamp: float | None = None
        self.last_observation: dict[str, Any] | None = None

    def clear(self) -> None:
        self.events.clear()
        self.packets = self.byte_count = self.syn_count = self.syn_only_count = 0
        self.udp_packets = self.udp_bytes = 0
        self.sources.clear()
        self.destination_ports.clear()
        self.flows.clear()
        self.destinations.clear()
        self._source_heap.clear()
        self._port_heap.clear()
        self._source_total = 0
        self._source_weighted_log_counts = 0.0
        self.first_timestamp = self.last_timestamp = None
        self.saturated = False
        self.saturated_until = None

    @staticmethod
    def _decrement(counter: Counter, key: Any) -> None:
        counter[key] -= 1
        if counter[key] <= 0:
            del counter[key]

    @staticmethod
    def _weighted_log(value: int) -> float:
        return value * math.log2(value) if value > 0 else 0.0

    def _change_source_count(self, source: str, delta: int) -> None:
        previous = self.sources.get(source, 0)
        updated = previous + delta
        self._source_total += delta
        self._source_weighted_log_counts += self._weighted_log(updated) - self._weighted_log(previous)
        if updated > 0:
            self.sources[source] = updated
            heapq.heappush(self._source_heap, (-updated, source))
        else:
            self.sources.pop(source, None)
        self._bound_heap(self._source_heap, self.sources)

    def _change_port_count(self, port: int, delta: int) -> None:
        updated = self.destination_ports.get(port, 0) + delta
        if updated > 0:
            self.destination_ports[port] = updated
            heapq.heappush(self._port_heap, (-updated, port))
        else:
            self.destination_ports.pop(port, None)
        self._bound_heap(self._port_heap, self.destination_ports)

    @staticmethod
    def _bound_heap(heap: list, counter: Counter) -> None:
        if len(heap) > max(32, len(counter) * 4):
            heap[:] = [(-count, key) for key, count in counter.items()]
            heapq.heapify(heap)

    @staticmethod
    def _top_items(heap: list, counter: Counter, limit: int) -> dict[str, int]:
        selected = []
        held = []
        while heap and len(selected) < limit:
            negative_count, key = heapq.heappop(heap)
            if counter.get(key, 0) == -negative_count:
                selected.append((key, -negative_count))
                held.append((negative_count, key))
        for item in held:
            heapq.heappush(heap, item)
        return {str(key): count for key, count in selected}

    def _remove(self, event: _Observation) -> None:
        self.packets -= 1
        self.byte_count -= event.packet_size_bytes
        self.syn_count -= int(event.syn)
        self.syn_only_count -= int(event.syn_only)
        self.udp_packets -= int(event.protocol == "UDP")
        self.udp_bytes -= event.packet_size_bytes if event.protocol == "UDP" else 0
        self._change_source_count(event.source_ip, -1)
        self._change_port_count(event.destination_port, -1)
        self._decrement(self.flows, event.flow_id)
        self._decrement(self.destinations, event.destination_ip)

    def add(self, event: _Observation) -> bool:
        if self.saturated:
            if self.saturated_until is not None and event.timestamp >= self.saturated_until:
                self.clear()
            else:
                return False
        cutoff = event.timestamp - self.seconds
        while self.events and self.events[0].timestamp < cutoff:
            self._remove(self.events.popleft())
        if len(self.events) >= _MAX_EVENTS_PER_WINDOW:
            self.saturated = True
            self.saturated_until = event.timestamp + self.seconds
            self.events.clear()
            self.packets = self.byte_count = self.syn_count = self.syn_only_count = 0
            self.udp_packets = self.udp_bytes = 0
            self.sources.clear()
            self.destination_ports.clear()
            self.flows.clear()
            self.destinations.clear()
            self.first_timestamp = self.last_timestamp = None
            return False
        self.events.append(event)
        self.packets += 1
        self.byte_count += event.packet_size_bytes
        self.syn_count += int(event.syn)
        self.syn_only_count += int(event.syn_only)
        self.udp_packets += int(event.protocol == "UDP")
        self.udp_bytes += event.packet_size_bytes if event.protocol == "UDP" else 0
        self._change_source_count(event.source_ip, 1)
        self._change_port_count(event.destination_port, 1)
        self.flows[event.flow_id] += 1
        self.destinations[event.destination_ip] += 1
        self.first_timestamp = self.events[0].timestamp if self.events else event.timestamp
        self.last_timestamp = event.timestamp
        return True

    @property
    def span_seconds(self) -> float | None:
        if self.packets < 2 or self.first_timestamp is None or self.last_timestamp is None:
            return None
        span = self.last_timestamp - self.first_timestamp
        return span if span > 0 else None

    def rate(self, count: int) -> float | None:
        span = self.span_seconds
        return count / span if span is not None else None

    def snapshot(self) -> dict[str, Any]:
        entropy = (
            math.log2(self._source_total) - self._source_weighted_log_counts / self._source_total
            if self._source_total else None
        )
        top_source = self._top_items(self._source_heap, self.sources, 1)
        top_source_ip, top_source_count = next(iter(top_source.items()), (None, 0))
        return {
            "window_seconds": self.seconds,
            "window_start": datetime.fromtimestamp(self.first_timestamp, timezone.utc).isoformat() if self.first_timestamp is not None else None,
            "window_end": datetime.fromtimestamp(self.last_timestamp, timezone.utc).isoformat() if self.last_timestamp is not None else None,
            "observed_span_seconds": self.span_seconds,
            "packet_count": self.packets,
            "byte_count": self.byte_count,
            "packets_per_second": self.rate(self.packets),
            "bytes_per_second": self.rate(self.byte_count),
            "syn_packet_count": self.syn_count,
            "syn_only_packet_count": self.syn_only_count,
            "syn_packets_per_second": self.rate(self.syn_count),
            "syn_ratio": self.syn_count / self.packets if self.packets else None,
            "udp_packet_count": self.udp_packets,
            "udp_byte_count": self.udp_bytes,
            "udp_packets_per_second": self.rate(self.udp_packets),
            "udp_bytes_per_second": self.rate(self.udp_bytes),
            "unique_source_ip_count": len(self.sources),
            "source_ip_entropy_bits": entropy,
            "top_source_ip": top_source_ip,
            "top_source_contribution": top_source_count / self._source_total if self._source_total else None,
            "unique_flow_count": len(self.flows),
            "unique_destination_count": len(self.destinations),
            "destination_port_distribution": self._top_items(self._port_heap, self.destination_ports, 20),
            "available": not self.saturated,
            "unavailable_reason": "The bounded time-window state capacity was reached." if self.saturated else None,
            "baseline_sample_count": len(self.baseline_samples),
            "baseline_mean_packets_per_second": (
                sum(self.baseline_samples) / len(self.baseline_samples) if self.baseline_samples else None
            ),
        }


@dataclass
class _TargetState:
    windows: dict[int, _WindowCounters]
    last_timestamp: float | None = None


@dataclass
class _SourceState:
    source_type: str
    capture_id: str | None
    windows: dict[int, _WindowCounters]
    destinations: dict[str, _TargetState] = field(default_factory=dict)
    reflectors: dict[tuple[str, int], _TargetState] = field(default_factory=dict)
    last_timestamp: float | None = None
    extractor: StreamingFeatureExtractor | None = None
    packets_processed: int = 0
    unknown_direction_packets: int = 0
    out_of_order_packets: int = 0
    dropped_target_state_events: int = 0
    latest_observation: dict[str, Any] | None = None


def _make_windows(seconds: Iterable[int]) -> dict[int, _WindowCounters]:
    return {int(window): _WindowCounters(int(window)) for window in seconds}


class DdosDetectionEngine:
    """One bounded worker shared by explicitly started passive data sources."""

    def __init__(self, *, queue_capacity: int = _MAX_QUEUE_SIZE) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_capacity)
        self.queue_capacity = queue_capacity
        self._worker_task: asyncio.Task | None = None
        self._wake_event: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._active_sources: set[str] = set()
        self._source_states: dict[str, _SourceState] = {}
        self._configuration: DdosConfigurationPayload | None = None
        self._configuration_version: int | None = None
        self._protected_networks: ProtectedNetworkConfiguration | None = None
        self._broadcaster = None
        self._metrics = {source: self._new_source_metrics() for source in SOURCE_TYPES}
        self._cooldowns: dict[str, float] = {}
        self._retained_alerts: deque[dict[str, Any]] = deque(maxlen=500)

    @staticmethod
    def _new_source_metrics() -> dict[str, Any]:
        return {
                "packets_received": 0,
                "packets_processed": 0,
                "bytes_processed": 0,
                "feature_updates_consumed": 0,
                "simulated_events_excluded": 0,
                "queue_drops": 0,
                "queue_depth_peak_sampled": 0,
                "out_of_order_packets": 0,
                "unknown_direction_packets": 0,
                "target_state_capacity_drops": 0,
                "processing_errors": 0,
                "last_processing_error": None,
                "alerts_generated": 0,
                "alerts_suppressed": 0,
                "alert_broadcast_errors": 0,
                "last_packet_timestamp": None,
                "last_alert_timestamp": None,
                "alert_generation_latency_ms_total": 0.0,
            }

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def load_configuration() -> tuple[DdosConfigurationPayload | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(DdosDetectionConfig, 1)
            if row is None:
                return None, None, ["DDoS thresholds have not been configured by an administrator."]
            try:
                parsed = DdosConfigurationPayload.model_validate(row.payload)
            except ValidationError as exc:
                errors = []
                for item in exc.errors():
                    location = ".".join(str(part) for part in item.get("loc", ())) or "configuration"
                    errors.append(f"{location}: {item['msg']}")
                if (
                    isinstance(row.payload, dict)
                    and "metrics_publishing_interval_seconds" in row.payload
                    and "metrics_publish_interval_packets" not in row.payload
                ):
                    errors.append(
                        "metrics_publish_interval_packets: administrator configuration required; "
                        "the stored seconds value was not converted to packets."
                    )
                return None, row.version, errors
            return parsed, row.version, []
        except Exception as exc:
            return None, None, [f"DDoS configuration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(payload: DdosConfigurationPayload, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(DdosDetectionConfig, 1)
            next_version = (row.version + 1) if row else 1
            values = payload.model_dump(mode="json", exclude_none=True)
            if row is None:
                row = DdosDetectionConfig(id=1, version=next_version, payload=values, updated_by=updated_by)
                db.add(row)
            else:
                row.version = next_version
                row.payload = values
                row.updated_by = updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            return next_version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _check_readiness(self) -> tuple[DdosConfigurationPayload | None, int | None, ProtectedNetworkConfiguration, list[str]]:
        configuration, version, errors = self.load_configuration()
        protected = get_protected_network_configuration()
        if not protected.valid:
            errors.extend(protected.errors)
        elif not protected.networks:
            errors.append("Protected network CIDRs are not configured; inbound DDoS direction is unavailable.")
        return configuration, version, protected, errors

    async def start_source(self, source_type: str, capture_id: str | None = None) -> dict[str, Any]:
        source_type = str(source_type).upper()
        if source_type not in {"LIVE_SENSOR", "PCAP_REPLAY"}:
            raise ValueError("Only explicitly started LIVE_SENSOR and PCAP_REPLAY sources can start a background worker")
        configuration, version, protected, errors = self._check_readiness()
        if configuration is None or errors:
            return {"started": False, "source_type": source_type, "reason": "; ".join(errors)}
        if source_type in self._active_sources:
            return {"started": True, "source_type": source_type, "configuration_version": self._configuration_version,
                    "queue_capacity": self.queue_capacity, "already_active": True}
        if self._active_sources and (
            self._configuration_version != version
            or self._configuration is None
            or self._configuration.model_dump(mode="json") != configuration.model_dump(mode="json")
        ):
            return {"started": False, "source_type": source_type, "reason": "Detection configuration changed while another source is active; stop active sources first."}
        self._configuration = configuration
        self._configuration_version = version
        self._protected_networks = protected
        self._metrics[source_type] = self._new_source_metrics()
        self._active_sources.add(source_type)
        self._source_states[source_type] = _SourceState(
            source_type=source_type,
            capture_id=capture_id,
            windows=_make_windows(configuration.observation_windows_seconds),
            extractor=StreamingFeatureExtractor(
                f"ddos:{source_type}:{capture_id or uuid.uuid4().hex}",
                window_seconds=max(configuration.observation_windows_seconds),
                direction_classification_status=protected.status,
            ),
        )
        if self._worker_task is None or self._worker_task.done():
            self._loop = asyncio.get_running_loop()
            self._wake_event = asyncio.Event()
            self._worker_task = asyncio.create_task(self._worker(), name="sih26145-ddos-worker")
        return {"started": True, "source_type": source_type, "configuration_version": version, "queue_capacity": self.queue_capacity}

    async def stop_source(self, source_type: str) -> None:
        self._active_sources.discard(str(source_type).upper())
        if self._active_sources:
            return
        if self._worker_task is not None:
            await asyncio.to_thread(self.queue.join)
            self._worker_task.cancel()
            await asyncio.gather(self._worker_task, return_exceptions=True)
            self._worker_task = None
            self._wake_event = None
            self._loop = None

    async def shutdown(self) -> None:
        self._active_sources.clear()
        if self._worker_task is not None:
            await asyncio.to_thread(self.queue.join)
            self._worker_task.cancel()
            await asyncio.gather(self._worker_task, return_exceptions=True)
            self._worker_task = None
            self._wake_event = None
            self._loop = None

    def _queue_item(self, packet: dict[str, Any], source_type: str, feature_record: dict[str, Any] | None, capture_id: str | None) -> dict[str, Any] | None:
        source_type = str(source_type).upper()
        if source_type not in SOURCE_TYPES or source_type not in self._active_sources or self._worker_task is None:
            return None
        if packet.get("simulated") is True or packet.get("origin") in SIMULATED_ORIGINS:
            self._metrics[source_type]["simulated_events_excluded"] += 1
            return None
        return {"packet": dict(packet), "source_type": source_type, "feature_record": feature_record,
                "capture_id": capture_id or packet.get("capture_id") or self._source_states[source_type].capture_id}

    async def submit_packet(
        self, packet: dict[str, Any], source_type: str, *,
        feature_record: dict[str, Any] | None = None, capture_id: str | None = None,
    ) -> bool:
        item = self._queue_item(packet, source_type, feature_record, capture_id)
        if item is None:
            return False
        metrics = self._metrics[item["source_type"]]
        metrics["packets_received"] += 1
        try:
            await asyncio.to_thread(self.queue.put, item, True, 0.25)
        except queue.Full:
            metrics["queue_drops"] += 1
            return False
        if self._loop and self._wake_event:
            self._loop.call_soon(self._wake_event.set)
        metrics["queue_depth_peak_sampled"] = max(metrics["queue_depth_peak_sampled"], self.queue.qsize())
        return True

    def submit_packet_threadsafe(self, packet: dict[str, Any]) -> bool:
        """Non-blocking live-capture handoff. Queue overflow is counted and visible."""
        item = self._queue_item(packet, "LIVE_SENSOR", None, packet.get("capture_id"))
        if item is None:
            return False
        metrics = self._metrics["LIVE_SENSOR"]
        metrics["packets_received"] += 1
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            metrics["queue_drops"] += 1
            return False
        if self._loop and self._wake_event:
            try:
                self._loop.call_soon_threadsafe(self._wake_event.set)
            except RuntimeError:
                metrics["queue_drops"] += 1
                return False
        metrics["queue_depth_peak_sampled"] = max(metrics["queue_depth_peak_sampled"], self.queue.qsize())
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
                await self._process_queued_item(item)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                metric = self._metrics[item["source_type"]]
                metric["processing_errors"] += 1
                metric["last_processing_error"] = f"{type(exc).__name__}: {exc}"[:300]
            finally:
                self.queue.task_done()

    async def _process_queued_item(self, item: dict[str, Any]) -> None:
        source_type = item["source_type"]
        state = self._source_states.get(source_type)
        if state is None:
            return
        observation, feature_record, direction = self._normalize_observation(
            item["packet"], source_type, state, item.get("feature_record"), item.get("capture_id"),
        )
        metrics = self._metrics[source_type]
        metrics["packets_processed"] += 1
        if feature_record is not None:
            metrics["feature_updates_consumed"] += 1
        if observation is None:
            state.unknown_direction_packets += 1
            metrics["unknown_direction_packets"] += 1
        else:
            metrics["last_packet_timestamp"] = observation.timestamp_iso
            metrics["bytes_processed"] += observation.packet_size_bytes
            alerts = self._evaluate_observation(state, observation, direction, feature_record)
            for alert in alerts:
                await self._emit_alert(alert, source_type)
        cfg = self._configuration
        if cfg is not None and metrics["packets_processed"] % cfg.metrics_publish_interval_packets == 0:
            await self._publish_metrics(source_type)

    def _normalize_observation(
        self, packet: dict[str, Any], source_type: str, state: _SourceState,
        feature_record: dict[str, Any] | None, capture_id: str | None,
    ) -> tuple[_Observation | None, dict[str, Any] | None, str]:
        timestamp_value = packet.get("timestamp", packet.get("time"))
        parsed_time = _epoch(timestamp_value)
        if parsed_time is None:
            raise ValueError("packet timestamp is missing or invalid")
        timestamp, timestamp_iso = parsed_time
        source_ip = packet.get("source_ip", packet.get("source"))
        destination_ip = packet.get("destination_ip", packet.get("destination"))
        if not source_ip or not destination_ip:
            return None, feature_record, "UNKNOWN"
        source_ip, destination_ip = str(source_ip), str(destination_ip)
        protocol = str(packet.get("transport_protocol") or packet.get("protocol") or "OTHER").upper()
        if protocol in {"DNS", "TLS", "QUIC"}:
            protocol = str(packet.get("transport_protocol") or "OTHER").upper()
        size = int(packet.get("packet_size_bytes", packet.get("size", packet.get("byte_count", 0))) or 0)
        if size < 0:
            raise ValueError("packet size cannot be negative")
        source_port = max(0, int(packet.get("source_port") or 0))
        destination_port = max(0, int(packet.get("destination_port", packet.get("port", 0)) or 0))
        flags = "".join(flag for flag in str(packet.get("tcp_flags") or "").upper() if flag in _ALLOWED_FLAGS)
        direction = classify_packet_direction(source_ip, destination_ip, self._protected_networks)
        if feature_record is None and state.extractor is not None:
            feature_record = state.extractor.consume({
                "timestamp": timestamp,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "source_port": source_port,
                "destination_port": destination_port,
                "protocol": protocol,
                "packet_size_bytes": size,
                "tcp_flags": flags,
                "direction": direction,
            })
        feature_id = None
        if feature_record:
            feature_id = str(feature_record.get("feature_id") or feature_record.get("flow_id") or "") or None
            flow_id = str(feature_record.get("flow_id") or feature_record.get("feature_id") or "")
        else:
            flow_id = str(packet.get("flow_id") or "")
        if not flow_id:
            flow_id = StreamingFeatureExtractor.directional_flow_id(None, {
                "source_ip": source_ip, "destination_ip": destination_ip,
                "source_port": source_port, "destination_port": destination_port, "protocol": protocol,
            })
        return _Observation(
            timestamp=timestamp, timestamp_iso=timestamp_iso,
            source_ip=source_ip, destination_ip=destination_ip,
            source_port=source_port, destination_port=destination_port,
            protocol=protocol, packet_size_bytes=size, tcp_flags=flags,
            flow_id=flow_id, feature_id=feature_id, capture_id=capture_id,
        ), feature_record, direction

    def _target(self, state: _SourceState, key: Any, *, reflector: bool = False) -> _TargetState | None:
        store = state.reflectors if reflector else state.destinations
        if key in store:
            return store[key]
        if len(store) >= _MAX_TRACKED_TARGETS:
            state.dropped_target_state_events += 1
            self._metrics[state.source_type]["target_state_capacity_drops"] += 1
            return None
        configuration = self._configuration
        assert configuration is not None
        target = _TargetState(windows=_make_windows(configuration.observation_windows_seconds))
        store[key] = target
        return target

    def _evaluate_observation(
        self, state: _SourceState, observation: _Observation, direction: str,
        feature_record: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        if state.last_timestamp is not None and observation.timestamp < state.last_timestamp:
            state.out_of_order_packets += 1
            self._metrics[state.source_type]["out_of_order_packets"] += 1
            return []
        state.last_timestamp = observation.timestamp
        state.packets_processed += 1
        if direction == "UNKNOWN":
            state.unknown_direction_packets += 1
            self._metrics[state.source_type]["unknown_direction_packets"] += 1
            return []
        config = self._configuration
        if config is None:
            return []
        observed_windows: dict[str, Any] = {}
        detections: list[tuple[str, str, str, int, dict[str, Any], list[dict[str, Any]], str]] = []
        if direction == "INBOUND":
            global_target = self._target(state, "__all_inbound__")
            destination_target = self._target(state, observation.destination_ip)
            if global_target is None or destination_target is None:
                return []
            for window_seconds in config.observation_windows_seconds:
                global_window = global_target.windows[window_seconds]
                destination_window = destination_target.windows[window_seconds]
                global_window.add(observation)
                destination_window.add(observation)
                global_snapshot = global_window.snapshot()
                destination_snapshot = destination_window.snapshot()
                key = f"{window_seconds}s"
                observed_windows[key] = {"network": global_snapshot, "destination": destination_snapshot}
                evidence_base = self._feature_evidence(feature_record, observation)
                self._evaluate_inbound_detectors(
                    detections, config, state, observation, window_seconds,
                    global_window, destination_window, global_snapshot, destination_snapshot, evidence_base,
                )
                self._sample_baselines(global_window, destination_window, observation.timestamp)
            state.latest_observation = {
                "source_type": state.source_type,
                "timestamp": observation.timestamp_iso,
                "direction": direction,
                "destination_ip": observation.destination_ip,
                "windows": observed_windows,
                "state": "OBSERVED" if any(item["destination"]["available"] for item in observed_windows.values()) else "INSUFFICIENT_DATA",
            }
        elif direction == "OUTBOUND" and observation.protocol == "UDP":
            reflection = config.udp_reflection_indicator
            if reflection and reflection.enabled and observation.source_port in (reflection.service_source_ports or []):
                reflector = self._target(state, (observation.source_ip, observation.source_port), reflector=True)
                if reflector is not None:
                    for window_seconds in config.observation_windows_seconds:
                        window = reflector.windows[window_seconds]
                        window.add(observation)
                        snapshot = window.snapshot()
                        if not snapshot["available"] or snapshot["packet_count"] < (reflection.minimum_packets or 0):
                            continue
                        byte_rate = snapshot["bytes_per_second"]
                        unique_destinations = len(window.destinations)
                        if (
                            byte_rate is not None
                            and byte_rate >= (reflection.minimum_bytes_per_second or float("inf"))
                            and unique_destinations >= (reflection.minimum_unique_destinations or math.inf)
                        ):
                            values = [
                                self._evidence("udp_reflection_indicator_bytes_per_second", byte_rate, reflection.minimum_bytes_per_second, window_seconds),
                                self._evidence("udp_reflection_unique_external_destinations", unique_destinations, reflection.minimum_unique_destinations, window_seconds),
                                self._evidence("udp_reflection_configured_source_service_port", observation.source_port, reflection.service_source_ports, window_seconds),
                            ]
                            extra = self._feature_evidence(feature_record, observation)
                            detections.append(("UDP_REFLECTION_AMPLIFICATION_INDICATOR", observation.source_ip,
                                               observation.destination_ip, window_seconds, snapshot, values + extra,
                                               reflection.severity or "MEDIUM"))
                    last_snapshot = reflector.windows[config.observation_windows_seconds[0]].snapshot()
                    observed_windows = {
                        f"{window_seconds}s": {
                            "network": reflector.windows[window_seconds].snapshot(),
                            "destination": reflector.windows[window_seconds].snapshot(),
                        }
                        for window_seconds in config.observation_windows_seconds
                    }
                    state.latest_observation = {
                        "source_type": state.source_type,
                        "timestamp": observation.timestamp_iso,
                        "direction": direction,
                        "destination_ip": observation.destination_ip,
                        "windows": observed_windows,
                        "state": "OBSERVED" if last_snapshot["available"] else "INSUFFICIENT_DATA",
                    }
        alerts = []
        for category, destination, affected_ip, window_seconds, snapshot, evidence, severity in detections:
            alert = self._build_alert(
                state, observation, category, destination, affected_ip, window_seconds,
                snapshot, evidence, severity, feature_record,
            )
            if self._should_emit(alert, config, observation.timestamp):
                alerts.append(alert)
            else:
                self._metrics[state.source_type]["alerts_suppressed"] += 1
        return alerts

    @staticmethod
    def _evidence(feature: str, observed: Any, threshold: Any, window: int) -> dict[str, Any]:
        return {"feature": feature, "observed_value": observed, "threshold": threshold, "time_window": f"{window}s"}

    @staticmethod
    def _feature_evidence(feature_record: dict[str, Any] | None, observation: _Observation) -> list[dict[str, Any]]:
        if not feature_record:
            return [{"feature": "packet_metadata", "observed_value": {
                "packet_size_bytes": observation.packet_size_bytes,
                "source_port": observation.source_port,
                "destination_port": observation.destination_port,
                "protocol": observation.protocol,
                "tcp_flags": observation.tcp_flags,
            }, "threshold": None, "time_window": "packet"}]
        groups = feature_record.get("feature_groups") or {}
        volume = groups.get("traffic_volume", {})
        tcp = groups.get("tcp", {})
        source = groups.get("source_behavior", {})
        selected = {
            "feature_id": feature_record.get("feature_id") or feature_record.get("flow_id"),
            "packet_count": volume.get("cumulative", {}).get("packet_count"),
            "packets_per_second": volume.get("window", {}).get("packets_per_second"),
            "bytes_per_second": volume.get("window", {}).get("bytes_per_second"),
            "syn_count": tcp.get("window_syn_count", tcp.get("syn_count")),
            "syn_rate_per_second": tcp.get("window_syn_rate_per_second", tcp.get("syn_rate_per_second")),
            "source_ip_entropy_bits": source.get("source_ip_entropy_bits"),
        }
        return [{"feature": name, "observed_value": value, "threshold": None, "time_window": "Feature 2 observed update"}
                for name, value in selected.items() if value is not None]

    def _evaluate_inbound_detectors(
        self, detections: list, config: DdosConfigurationPayload, state: _SourceState,
        observation: _Observation, window_seconds: int, global_window: _WindowCounters,
        destination_window: _WindowCounters, global_snapshot: dict[str, Any],
        destination_snapshot: dict[str, Any], feature_evidence: list[dict[str, Any]],
    ) -> None:
        if destination_snapshot["available"] is False or destination_snapshot["packet_count"] <= 0:
            return
        volumetric = config.volumetric
        if volumetric and volumetric.enabled:
            matches = []
            if volumetric.minimum_packets_per_second is not None:
                value = destination_snapshot["packets_per_second"]
                if value is not None and value >= volumetric.minimum_packets_per_second:
                    matches.append(self._evidence("inbound_packets_per_second", value, volumetric.minimum_packets_per_second, window_seconds))
            if volumetric.minimum_bytes_per_second is not None:
                value = destination_snapshot["bytes_per_second"]
                if value is not None and value >= volumetric.minimum_bytes_per_second:
                    matches.append(self._evidence("inbound_bytes_per_second", value, volumetric.minimum_bytes_per_second, window_seconds))
            if destination_snapshot["packet_count"] >= (volumetric.minimum_packets or math.inf) and matches:
                detections.append(("VOLUMETRIC_SURGE", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, matches + feature_evidence, volumetric.severity or "MEDIUM"))

        syn = config.syn_flood
        if syn and syn.enabled:
            syn_rate = destination_snapshot["syn_packets_per_second"]
            syn_ratio = destination_snapshot["syn_ratio"]
            if (
                destination_snapshot["packet_count"] >= (syn.minimum_packets or math.inf)
                and syn_rate is not None and syn_rate >= (syn.minimum_syn_packets_per_second or math.inf)
                and syn_ratio is not None and syn_ratio >= (syn.minimum_syn_ratio or math.inf)
            ):
                values = [self._evidence("syn_packets_per_second", syn_rate, syn.minimum_syn_packets_per_second, window_seconds),
                          self._evidence("syn_ratio", syn_ratio, syn.minimum_syn_ratio, window_seconds),
                          self._evidence("syn_packet_count", destination_snapshot["syn_packet_count"], syn.minimum_packets, window_seconds),
                          self._evidence("syn_only_packet_count", destination_snapshot["syn_only_packet_count"], "observed flags without ACK/FIN/RST/PSH/URG", window_seconds)]
                detections.append(("SYN_FLOOD_INDICATOR", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, values + feature_evidence, syn.severity or "MEDIUM"))

        udp = config.udp_flood
        if udp and udp.enabled:
            matches = []
            if udp.minimum_udp_packets_per_second is not None:
                value = destination_snapshot["udp_packets_per_second"]
                if value is not None and value >= udp.minimum_udp_packets_per_second:
                    matches.append(self._evidence("udp_packets_per_second", value, udp.minimum_udp_packets_per_second, window_seconds))
            if udp.minimum_udp_bytes_per_second is not None:
                value = destination_snapshot["udp_bytes_per_second"]
                if value is not None and value >= udp.minimum_udp_bytes_per_second:
                    matches.append(self._evidence("udp_bytes_per_second", value, udp.minimum_udp_bytes_per_second, window_seconds))
            if destination_snapshot["udp_packet_count"] >= (udp.minimum_packets or math.inf) and matches:
                port_distribution = destination_snapshot["destination_port_distribution"]
                matches.append(self._evidence("udp_destination_port_distribution", port_distribution, "observed distribution", window_seconds))
                detections.append(("UDP_FLOOD_INDICATOR", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, matches + feature_evidence, udp.severity or "MEDIUM"))

        fan_in = config.destination_fan_in
        if fan_in and fan_in.enabled:
            packets_ok = destination_snapshot["packet_count"] >= (fan_in.minimum_packets or math.inf)
            sources_ok = destination_snapshot["unique_source_ip_count"] >= (fan_in.minimum_unique_sources or math.inf)
            pps_ok = fan_in.minimum_packets_per_second is None or (
                destination_snapshot["packets_per_second"] is not None
                and destination_snapshot["packets_per_second"] >= fan_in.minimum_packets_per_second
            )
            bps_ok = fan_in.minimum_bytes_per_second is None or (
                destination_snapshot["bytes_per_second"] is not None
                and destination_snapshot["bytes_per_second"] >= fan_in.minimum_bytes_per_second
            )
            if packets_ok and sources_ok and pps_ok and bps_ok:
                values = [self._evidence("unique_external_source_ips", destination_snapshot["unique_source_ip_count"], fan_in.minimum_unique_sources, window_seconds),
                          self._evidence("destination_packets", destination_snapshot["packet_count"], fan_in.minimum_packets, window_seconds)]
                if fan_in.minimum_packets_per_second is not None:
                    values.append(self._evidence("destination_packets_per_second", destination_snapshot["packets_per_second"], fan_in.minimum_packets_per_second, window_seconds))
                if fan_in.minimum_bytes_per_second is not None:
                    values.append(self._evidence("destination_bytes_per_second", destination_snapshot["bytes_per_second"], fan_in.minimum_bytes_per_second, window_seconds))
                values.extend([
                    self._evidence("source_ip_entropy_bits", destination_snapshot["source_ip_entropy_bits"], "measured; not independently dispositive", window_seconds),
                    self._evidence("top_source_contribution", destination_snapshot["top_source_contribution"], "measured; not independently dispositive", window_seconds),
                ])
                detections.append(("DESTINATION_FAN_IN", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, values + feature_evidence, fan_in.severity or "MEDIUM"))

        concentration = config.destination_concentration
        if concentration and concentration.enabled and global_snapshot["packet_count"] >= (concentration.minimum_packets or math.inf):
            shares = global_window.destinations
            total = sum(shares.values())
            target_share = shares.get(observation.destination_ip, 0) / total if total else None
            if target_share is not None and target_share >= (concentration.minimum_destination_share or math.inf):
                values = [self._evidence("destination_packet_share", target_share, concentration.minimum_destination_share, window_seconds),
                          self._evidence("destination_flow_count", len(destination_window.flows), "observed unique flow count", window_seconds)]
                detections.append(("DESTINATION_CONCENTRATION", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, values + feature_evidence, concentration.severity or "MEDIUM"))

        flow_surge = config.flow_surge
        if flow_surge and flow_surge.enabled:
            flow_rate = destination_snapshot["unique_flow_count"] / destination_snapshot["observed_span_seconds"] if destination_snapshot["observed_span_seconds"] else None
            if (
                destination_snapshot["packet_count"] >= (flow_surge.minimum_packets or math.inf)
                and flow_rate is not None and flow_rate >= (flow_surge.minimum_flows_per_second or math.inf)
            ):
                values = [self._evidence("destination_packet_count", destination_snapshot["packet_count"], flow_surge.minimum_packets, window_seconds),
                          self._evidence("destination_unique_flow_count", destination_snapshot["unique_flow_count"], "observed flow count", window_seconds),
                          self._evidence("destination_flows_per_second", flow_rate, flow_surge.minimum_flows_per_second, window_seconds)]
                detections.append(("FLOW_SURGE", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, values + feature_evidence, flow_surge.severity or "MEDIUM"))

        distribution = config.source_distribution
        if distribution and distribution.enabled and destination_snapshot["packet_count"] >= (distribution.minimum_packets or math.inf):
            source_count = destination_snapshot["unique_source_ip_count"]
            entropy = destination_snapshot["source_ip_entropy_bits"]
            top_share = destination_snapshot["top_source_contribution"]
            conditions = []
            if distribution.minimum_entropy_bits is not None:
                conditions.append(entropy is not None and entropy >= distribution.minimum_entropy_bits)
            if distribution.maximum_top_source_share is not None:
                conditions.append(top_share is not None and top_share <= distribution.maximum_top_source_share)
            if source_count >= (distribution.minimum_unique_sources or math.inf) and conditions and all(conditions):
                values = [self._evidence("unique_source_ip_count", source_count, distribution.minimum_unique_sources, window_seconds),
                          self._evidence("source_ip_entropy_bits", entropy, distribution.minimum_entropy_bits, window_seconds),
                          self._evidence("top_source_contribution", top_share, distribution.maximum_top_source_share, window_seconds)]
                detections.append(("SOURCE_DISTRIBUTION_ANOMALY", observation.destination_ip, observation.source_ip, window_seconds,
                                   destination_snapshot, values + feature_evidence, distribution.severity or "MEDIUM"))

        baseline = config.baseline_burst
        if baseline and baseline.enabled and destination_snapshot["packet_count"] >= (baseline.minimum_packets or math.inf):
            rate = destination_snapshot["packets_per_second"]
            mean = destination_window.windows[window_seconds].baseline_samples
            if rate is not None and len(mean) >= (baseline.baseline_minimum_samples or math.inf):
                baseline_mean = sum(mean) / len(mean)
                if baseline_mean > 0 and rate >= baseline_mean * (baseline.minimum_rate_multiplier or math.inf):
                    values = [self._evidence("rate_to_baseline_multiplier", rate / baseline_mean, baseline.minimum_rate_multiplier, window_seconds),
                              self._evidence("baseline_mean_packets_per_second", baseline_mean, "measured baseline", window_seconds),
                              self._evidence("baseline_sample_count", len(mean), baseline.baseline_minimum_samples, window_seconds)]
                    detections.append(("BASELINE_TRAFFIC_BURST", observation.destination_ip, observation.source_ip, window_seconds,
                                       destination_snapshot, values + feature_evidence, baseline.severity or "MEDIUM"))

    @staticmethod
    def _sample_baselines(global_window: _WindowCounters, destination_window: _WindowCounters, timestamp: float) -> None:
        for counter in (global_window, destination_window):
            if counter.saturated or counter.packets < 2:
                continue
            rate = counter.rate(counter.packets)
            if rate is None:
                continue
            if counter.last_baseline_sample_timestamp is None or timestamp - counter.last_baseline_sample_timestamp >= counter.seconds:
                counter.baseline_samples.append(rate)
                counter.last_baseline_sample_timestamp = timestamp

    @staticmethod
    def _normalized_confidence(snapshot: dict[str, Any], evidence: list[dict[str, Any]]) -> float:
        """Evidence-strength indicator: threshold crossings are normalized, never a calibrated probability."""
        ratios = []
        for item in evidence:
            observed, threshold = item.get("observed_value"), item.get("threshold")
            if isinstance(observed, (int, float)) and isinstance(threshold, (int, float)) and threshold > 0:
                ratios.append(float(observed) / float(threshold))
        ratio = max(ratios, default=1.0)
        return round(min(0.99, 0.5 + 0.49 * min(max(ratio - 1.0, 0.0), 1.0)), 3)

    def _build_alert(
        self, state: _SourceState, observation: _Observation, category: str, destination_ip: str,
        affected_ip: str, window_seconds: int, snapshot: dict[str, Any], evidence_items: list[dict[str, Any]],
        severity: str, feature_record: dict[str, Any] | None,
    ) -> dict[str, Any]:
        timestamp = observation.timestamp_iso
        aggregate_material = f"{state.source_type}|{state.capture_id or ''}|{category}|{destination_ip}|{window_seconds}|{timestamp}"
        aggregate_id = f"aggregate-{hashlib.sha256(aggregate_material.encode()).hexdigest()[:24]}"
        feature_ids = [observation.feature_id] if observation.feature_id else []
        evidence = {
            "items": evidence_items,
            "supporting_features": [{"detector": category, "features": {
                "packet_rate": snapshot.get("packets_per_second"),
                "byte_rate": snapshot.get("bytes_per_second"),
                "syn_packet_count": snapshot.get("syn_packet_count"),
                "syn_only_packet_count": snapshot.get("syn_only_packet_count"),
                "udp_packet_count": snapshot.get("udp_packet_count"),
                "unique_source_ip_count": snapshot.get("unique_source_ip_count"),
                "source_ip_entropy_bits": snapshot.get("source_ip_entropy_bits"),
                "top_source_contribution": snapshot.get("top_source_contribution"),
                "unique_flow_count": snapshot.get("unique_flow_count"),
                "destination_port_distribution": snapshot.get("destination_port_distribution"),
                "observed_span_seconds": snapshot.get("observed_span_seconds"),
            }}],
            "feature_references": feature_ids,
            "feature_schema_version": feature_record.get("feature_schema_version") if feature_record else None,
            "confidence_interpretation": "Normalized rule evidence strength; not a calibrated probability.",
            "unidirectional_limitation": "No missing SYN-ACK or completed-handshake inference is used.",
        }
        confidence = self._normalized_confidence(snapshot, evidence_items)
        source_type = state.source_type
        mode = {"LIVE_SENSOR": "LIVE_SENSOR", "PCAP_REPLAY": "OFFLINE_PCAP_REPLAY", "HISTORICAL_CAPTURE": "HISTORICAL_CAPTURE"}[source_type]
        return {
            "alert_id": f"DDOS-{uuid.uuid4().hex[:24].upper()}",
            "timestamp": timestamp,
            "first_observation": snapshot.get("window_start"),
            "last_observation": snapshot.get("window_end"),
            "flow_id": observation.flow_id or aggregate_id,
            "directional_flow_reference": {
                "flow_id": observation.flow_id or aggregate_id,
                "direction": "INBOUND" if category != "UDP_REFLECTION_AMPLIFICATION_INDICATOR" else "OUTBOUND",
                "source_ip": observation.source_ip,
                "destination_ip": observation.destination_ip,
            },
            "aggregate_flow_id": aggregate_id,
            "capture_id": state.capture_id or observation.capture_id,
            "configuration_version": self._configuration_version,
            "threat_class": "DDOS",
            "detection_category": category,
            "confidence": confidence,
            "confidence_score": confidence,
            "severity": severity,
            "risk_score": round(confidence * 100),
            "source": observation.source_ip,
            "source_ip": observation.source_ip,
            "destination": observation.destination_ip,
            "destination_ip": observation.destination_ip,
            "detection_target_ip": destination_ip,
            "affected_ip": affected_ip,
            "protocol": observation.protocol,
            "affected_source_count": snapshot.get("unique_source_ip_count") if category != "UDP_REFLECTION_AMPLIFICATION_INDICATOR" else None,
            "affected_destination_count": snapshot.get("unique_destination_count") if category == "UDP_REFLECTION_AMPLIFICATION_INDICATOR" else None,
            "source_type": source_type,
            "source_kind": "live_passive_feed" if source_type == "LIVE_SENSOR" else "sih_replay" if source_type == "PCAP_REPLAY" else "historical_capture",
            "sensor_mode": mode,
            "detector_version": DETECTOR_VERSION,
            "model": DETECTOR_VERSION,
            "detection_method": "configured_sliding_window_rules",
            "origin": "sih26145",
            "simulated": False,
            "label": "SIH26145 DETECTION",
            "direction": "INBOUND" if category != "UDP_REFLECTION_AMPLIFICATION_INDICATOR" else "OUTBOUND",
            "observation_window_seconds": window_seconds,
            "evidence": evidence,
            "supporting_features": evidence["supporting_features"],
            "explanation": self._explanation(category, source_type, snapshot),
            "metadata_only": True,
            "payload_decryption": "DISABLED",
        }

    @staticmethod
    def _explanation(category: str, source_type: str, snapshot: dict[str, Any]) -> str:
        if category == "UDP_REFLECTION_AMPLIFICATION_INDICATOR":
            return "Observed UDP traffic from a protected service address matched administrator-configured response-port, byte-rate, and destination-spread indicators. Reflection attribution and amplification ratio are not confirmed by this evidence alone."
        return (f"Actual {source_type.lower()} packet metadata met the configured {category.lower()} "
                f"condition in a {snapshot.get('window_seconds')} second observation window. This is a passive indicator, not proof of intent.")

    def _dedupe_key(self, alert: dict[str, Any], scope: str) -> str:
        base = [alert["source_type"], alert["detection_category"], alert.get("detection_target_ip") or alert["destination_ip"]]
        if scope == "source_destination_category":
            base.append(alert["source_ip"])
        if alert.get("capture_id"):
            base.append(alert["capture_id"])
        cooldown = (self._configuration.alert_cooldown_seconds if self._configuration else 0)
        parsed = _epoch(alert.get("timestamp"))
        if parsed:
            base.append(str(int(parsed[0] // cooldown)) if cooldown else alert["timestamp"])
        material = "|".join(map(str, base))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _should_emit(self, alert: dict[str, Any], configuration: DdosConfigurationPayload, timestamp: float) -> bool:
        key = self._dedupe_key(alert, configuration.deduplication_scope)
        previous = self._cooldowns.get(key)
        if previous is not None and timestamp - previous < configuration.alert_cooldown_seconds:
            return False
        self._cooldowns[key] = timestamp
        if len(self._cooldowns) > 10000:
            cutoff = timestamp - max(configuration.alert_cooldown_seconds * 2, 3600)
            self._cooldowns = {item: seen for item, seen in self._cooldowns.items() if seen >= cutoff}
        alert["deduplication_key"] = key
        return True

    def _persist_alert(self, alert: dict[str, Any]) -> bool:
        db = SessionLocal()
        dedupe_key = str(alert["deduplication_key"])
        try:
            if db.query(DdosDetectionAlert).filter(DdosDetectionAlert.dedupe_key == dedupe_key).first():
                return False
            timestamp_value = _epoch(alert["timestamp"])
            timestamp = datetime.fromtimestamp(timestamp_value[0], timezone.utc).replace(tzinfo=None) if timestamp_value else datetime.utcnow()
            event_metadata = dict(alert)
            event_metadata["evidence"] = alert.get("evidence") or {}
            db.add(DdosDetectionAlert(
                alert_id=alert["alert_id"], dedupe_key=dedupe_key, timestamp=timestamp,
                source_type=alert["source_type"], capture_id=alert.get("capture_id"),
                flow_id=alert["flow_id"], destination_ip=alert["destination_ip"],
                threat_category=alert["detection_category"], severity=alert["severity"],
                alert_json=alert,
            ))
            db.add(UnidirectionalAlert(
                alert_id=alert["alert_id"], flow_id=alert["flow_id"],
                threat_class="DDOS", severity=alert["severity"], confidence=alert["confidence"],
                risk_score=alert["risk_score"], source_ip=alert["source_ip"],
                destination_ip=alert["destination_ip"], protocol=alert["protocol"],
                evidence=alert["evidence"], detection_method=alert["detection_method"],
                model_name=DETECTOR_VERSION,
            ))
            db.add(ThreatEvent(
                event_type="DDOS", source_ip=alert["source_ip"], severity=alert["severity"],
                confidence=alert["confidence"],
                description=f"SIH26145 {alert['detection_category']} passive detection indicator",
                event_metadata=event_metadata,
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

    async def _emit_alert(self, alert: dict[str, Any], source_type: str) -> bool:
        started = time.perf_counter()
        if not self._persist_alert(alert):
            self._metrics[source_type]["alerts_suppressed"] += 1
            return False
        self._retained_alerts.appendleft(alert)
        metrics = self._metrics[source_type]
        metrics["alerts_generated"] += 1
        metrics["last_alert_timestamp"] = alert["timestamp"]
        metrics["alert_generation_latency_ms_total"] += (time.perf_counter() - started) * 1000
        if self._broadcaster is not None:
            try:
                await self._broadcaster({"type": "alert", "channel": "unidirectional_alert", "data": alert, "payload": alert})
            except Exception:
                metrics["alert_broadcast_errors"] += 1
        return True

    async def _publish_metrics(self, source_type: str) -> None:
        if self._broadcaster is None:
            return
        await self._broadcaster({
            "type": "ddos_metrics", "channel": "ddos_metrics",
            "payload": {"source_type": source_type, "metrics": self._metrics[source_type],
                        "queue_depth": self.queue.qsize(), "queue_capacity": self.queue_capacity},
        })

    async def analyze_historical_packets(
        self, capture_id: str, packets: Iterable[dict[str, Any]], *, metadata_complete: bool,
        metadata_truncated: bool, expected_packet_count: int,
    ) -> dict[str, Any]:
        """Explicit historical operation over retained Feature 1 metadata; never reparses the PCAP."""
        if self._active_sources or self._worker_task is not None:
            raise RuntimeError("Stop active live or replay sources before starting historical DDoS analysis.")
        configuration, version, protected, errors = self._check_readiness()
        if configuration is None or errors:
            raise RuntimeError("; ".join(errors))
        state = _SourceState(
            source_type="HISTORICAL_CAPTURE", capture_id=capture_id,
            windows=_make_windows(configuration.observation_windows_seconds),
            extractor=StreamingFeatureExtractor(
                f"historical:{capture_id}", window_seconds=max(configuration.observation_windows_seconds),
                direction_classification_status=protected.status,
            ),
        )
        previous_retained = self._configuration
        previous_version = self._configuration_version
        previous_networks = self._protected_networks
        self._configuration, self._configuration_version, self._protected_networks = configuration, version, protected
        self._metrics["HISTORICAL_CAPTURE"] = self._new_source_metrics()
        alerts: list[dict[str, Any]] = []
        generated_before = self._metrics["HISTORICAL_CAPTURE"]["alerts_generated"]
        processed = 0
        try:
            for packet in packets:
                feature_packet = {
                    "timestamp": packet.get("timestamp"),
                    "source_ip": packet.get("source_ip"),
                    "destination_ip": packet.get("destination_ip"),
                    "source_port": packet.get("source_port") or 0,
                    "destination_port": packet.get("destination_port") or 0,
                    "protocol": packet.get("protocol") or "OTHER",
                    "packet_size_bytes": packet.get("packet_size_bytes", 0),
                    "tcp_flags": packet.get("tcp_flags"),
                    "direction": classify_packet_direction(packet.get("source_ip"), packet.get("destination_ip"), protected),
                }
                feature_record = state.extractor.consume(feature_packet) if state.extractor else None
                observation, feature_record, direction = self._normalize_observation(
                    {**packet, "capture_id": capture_id}, "HISTORICAL_CAPTURE", state, feature_record, capture_id,
                )
                if observation is not None:
                    self._metrics["HISTORICAL_CAPTURE"]["bytes_processed"] += observation.packet_size_bytes
                    new_alerts = self._evaluate_observation(state, observation, direction, feature_record)
                    for alert in new_alerts:
                        if await self._emit_alert(alert, "HISTORICAL_CAPTURE"):
                            alerts.append(alert)
                else:
                    state.unknown_direction_packets += 1
                    self._metrics["HISTORICAL_CAPTURE"]["unknown_direction_packets"] += 1
                processed += 1
                self._metrics["HISTORICAL_CAPTURE"]["packets_received"] += 1
                self._metrics["HISTORICAL_CAPTURE"]["packets_processed"] += 1
                if feature_record is not None:
                    self._metrics["HISTORICAL_CAPTURE"]["feature_updates_consumed"] += 1
                if processed % 500 == 0:
                    await asyncio.sleep(0)
        finally:
            self._configuration, self._configuration_version, self._protected_networks = previous_retained, previous_version, previous_networks
        self._source_states["HISTORICAL_CAPTURE"] = state
        return {
            "capture_id": capture_id,
            "source_type": "HISTORICAL_CAPTURE",
            "status": "COMPLETED" if processed else "INSUFFICIENT_DATA",
            "configuration_version": version,
            "detector_version": DETECTOR_VERSION,
            "packets_processed": processed,
            "expected_packet_count": expected_packet_count,
            "metadata_complete": bool(metadata_complete and processed == expected_packet_count),
            "metadata_truncated": bool(metadata_truncated),
            "direction_classification_status": protected.status,
            "unknown_direction_packets": state.unknown_direction_packets,
            "out_of_order_packets": state.out_of_order_packets,
            "alerts_generated": self._metrics["HISTORICAL_CAPTURE"]["alerts_generated"] - generated_before,
            "alerts": alerts[-_MAX_ALERTS_IN_RESPONSE:],
            "alert_count_total": len(alerts),
            "latest_observation": state.latest_observation,
            "windows_seconds": configuration.observation_windows_seconds,
            "note": None if metadata_complete and processed == expected_packet_count else "Results use only the retained packet metadata shown; the original capture metadata is incomplete or truncated.",
        }

    def status(self) -> dict[str, Any]:
        configuration, version, protected, errors = self._check_readiness()
        public_errors = []
        if not protected.valid:
            readiness = "UNAVAILABLE"
            public_errors.append("Protected network CIDR configuration is invalid; administrator review is required.")
        elif not protected.networks:
            readiness = "UNCONFIGURED"
            public_errors.append("Protected network CIDRs are not configured; inbound direction is unavailable.")
        if configuration is None:
            if protected.valid and protected.networks:
                readiness = "UNCONFIGURED"
            public_errors.extend(
                ["DDoS configuration storage is unavailable."]
                if any("storage is unavailable" in item.lower() for item in errors)
                else errors
            )
        elif protected.valid and protected.networks and any(metric["packets_processed"] for metric in self._metrics.values()):
            readiness = "OBSERVING"
        elif protected.valid and protected.networks:
            readiness = "WAITING_FOR_TRAFFIC"
        latest = {
            source: self._source_states[source].latest_observation
            for source in SOURCE_TYPES if source in self._source_states and self._source_states[source].latest_observation
        }
        return {
            "module": "SIH26145 Feature 3 DDoS Detection Engine",
            "status": readiness,
            "configured": configuration is not None,
            "configuration_valid": configuration is not None,
            "configuration_version": version,
            "detector_version": DETECTOR_VERSION,
            "enabled_detectors": [name for name in (
                "volumetric", "syn_flood", "udp_flood", "destination_fan_in", "destination_concentration",
                "flow_surge", "source_distribution", "udp_reflection_indicator", "baseline_burst",
            ) if configuration and getattr(configuration, name) and getattr(configuration, name).enabled],
            "observation_windows_seconds": configuration.observation_windows_seconds if configuration else [],
            "protected_network_configuration": {
                "valid": protected.valid,
                "configured": bool(protected.networks),
                "network_count": protected.network_count,
                "direction_classification_status": protected.status,
                "error_count": len(protected.errors),
            },
            "errors": public_errors,
            "active_sources": sorted(self._active_sources),
            "active_worker_count": int(bool(self._worker_task and not self._worker_task.done())),
            "queue": {"depth": self.queue.qsize(), "capacity": self.queue_capacity},
            "source_metrics": {source: dict(values) for source, values in self._metrics.items()},
            "latest_observations": latest,
            "recent_alerts": list(self._retained_alerts)[:50],
            "thresholds_are_configured_not_defaults": True,
            "simulated_events_included": False,
            "simulated_events_excluded": sum(item["simulated_events_excluded"] for item in self._metrics.values()),
            "confidence_interpretation": "Normalized rule evidence strength; not a calibrated probability.",
            "one_way_safety": {"passive_metadata_only": True, "outbound_connections": 0,
                               "active_scans": 0, "packet_injection": 0,
                               "physical_one_way_isolation": "NOT_VERIFIED_BY_SOFTWARE"},
        }

    @staticmethod
    def history(*, limit: int = 100, source_type: str | None = None, capture_id: str | None = None) -> list[dict[str, Any]]:
        db = SessionLocal()
        try:
            query = db.query(DdosDetectionAlert).order_by(DdosDetectionAlert.timestamp.desc(), DdosDetectionAlert.id.desc())
            if source_type:
                query = query.filter(DdosDetectionAlert.source_type == source_type.upper())
            if capture_id:
                query = query.filter(DdosDetectionAlert.capture_id == capture_id)
            return [dict(row.alert_json) for row in query.limit(limit).all()]
        finally:
            db.close()


ddos_detection_engine = DdosDetectionEngine()

__all__ = ["DETECTOR_VERSION", "DdosDetectionEngine", "ddos_detection_engine"]

