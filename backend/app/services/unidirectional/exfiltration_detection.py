"""Incremental, passive outbound-transfer anomaly analysis."""
from __future__ import annotations

import asyncio
import hashlib
import heapq
import json
import math
import queue
import statistics
import time
import uuid
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable

from pydantic import ValidationError
from sqlalchemy import desc, select

from app.db.session import SessionLocal as _default_session_factory, contextual_session_factory
SessionLocal = contextual_session_factory(_default_session_factory)
from app.models.exfiltration_detection import (
    ExfiltrationDetectionAlert, ExfiltrationDetectionConfig, ExfiltrationDetectionRun,
    ExfiltrationFlowObservation,
)
from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
from app.services.unidirectional.protected_networks import (
    ProtectedNetworkConfiguration, classify_packet_direction, get_protected_network_configuration,
)


SOURCES = frozenset({"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"})
SIMULATED_ORIGINS = frozenset({"demo", "demo_feed", "demo_simulation", "attack_simulator", "sih_demo", "simulated", "sih_benchmark"})
DETECTOR_VERSION = "sih26145-exfiltration-metadata-1.0.0"
MAX_HISTORY_PAGE = 500
MAX_ALERT_FLOW_REFERENCES = 256


def _timestamp(value: Any) -> tuple[float, str] | None:
    try:
        if isinstance(value, (float, int)) and not isinstance(value, bool):
            epoch = float(value)
            if not math.isfinite(epoch):
                return None
            parsed = datetime.fromtimestamp(epoch, timezone.utc)
        elif isinstance(value, str) and value.strip():
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
            epoch = parsed.timestamp()
        elif isinstance(value, datetime):
            parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
            epoch = parsed.timestamp()
        else:
            return None
        return epoch, parsed.isoformat()
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _new_metrics() -> dict[str, Any]:
    return {
        "packets_received": 0, "packets_processed": 0, "bytes_observed": 0,
        "flows_observed": 0, "processing_latency_ms_total": 0.0,
        "processing_latency_ms_max": 0.0, "processing_latency_count": 0,
        "missing_timestamps": 0, "missing_packet_sizes": 0, "late_observations": 0,
        "queue_drops": 0, "processing_errors": 0, "last_processing_error": None,
        "cancelled_records": 0, "records_rejected_after_stop": 0,
        "flow_state_evictions": 0, "window_state_evictions": 0, "window_truncations": 0,
        "alerts_generated": 0, "alerts_updated": 0, "metrics_publish_count": 0,
        "queue_depth_peak": 0, "last_packet_timestamp": None,
        "directional_totals": {
            direction: {"packet_count": 0, "byte_count": 0, "unknown_size_packets": 0}
            for direction in ("INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL", "UNKNOWN")
        },
    }


def _window_state() -> dict[str, Any]:
    return {
        "events": {}, "expiry": [], "watermark": None, "packets": Counter(), "bytes": Counter(),
        "unknown_size": Counter(), "source_bytes": Counter(), "source_packets": Counter(),
        "destination_bytes": Counter(), "destination_packets": Counter(), "flow_bytes": Counter(),
        "flow_packets": Counter(), "source_flow_bytes": Counter(), "destination_flow_bytes": Counter(),
        "flow_endpoints": {},
        "time_bounds": {}, "destination_weighted_log": 0.0, "destination_heap": [],
        "large_flow_count": 0, "evictions": 0, "truncated": False,
    }


def _inc(counter: Counter, key: Any, delta: int) -> None:
    if delta:
        counter[key] += delta
        if counter[key] <= 0:
            counter.pop(key, None)


class DataExfiltrationDetectionEngine:
    """Consumes observed packet metadata using a bounded, per-source worker."""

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
    def load_configuration() -> tuple[ExfiltrationDetectionConfiguration | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(ExfiltrationDetectionConfig, 1)
            if row is None:
                return None, None, ["Data exfiltration configuration has not been saved by an administrator."]
            try:
                return ExfiltrationDetectionConfiguration.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                return None, row.version, [
                    f"{'.'.join(map(str, item['loc']))}: {item['msg']}" for item in exc.errors()
                ]
        except Exception as exc:
            return None, None, [f"Data exfiltration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(configuration: ExfiltrationDetectionConfiguration, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(ExfiltrationDetectionConfig, 1)
            version = row.version + 1 if row else 1
            payload = configuration.model_dump(mode="json")
            if row:
                row.version, row.payload, row.updated_by = version, payload, updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            else:
                db.add(ExfiltrationDetectionConfig(id=1, version=version, payload=payload, updated_by=updated_by))
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _load_completed_baselines(maximum: int) -> tuple[dict[tuple[str, str], list[float]], set[str], int]:
        db = SessionLocal()
        try:
            rows = (
                db.query(ExfiltrationFlowObservation)
                .join(ExfiltrationDetectionRun, ExfiltrationDetectionRun.source_run_id == ExfiltrationFlowObservation.source_run_id)
                .filter(ExfiltrationDetectionRun.state == "COMPLETED", ExfiltrationFlowObservation.direction == "OUTBOUND")
                .order_by(desc(ExfiltrationFlowObservation.timestamp), desc(ExfiltrationFlowObservation.id))
                .limit(maximum).all()
            )
            grouped: dict[tuple[str, str], list[float]] = defaultdict(list)
            for row in rows:
                if row.source_ip and row.flow_json.get("byte_count_complete") is True:
                    grouped[(row.source_ip, (row.protocol or "UNKNOWN").upper())].append(float(row.byte_count))
            return dict(grouped), {row.destination_ip for row in rows if row.destination_ip}, len(rows)
        finally:
            db.close()

    async def start_source(self, source_type: str, *, source_run_id: str | None = None,
                           capture_id: str | None = None) -> dict[str, Any]:
        source = str(source_type).upper()
        if source not in SOURCES:
            raise ValueError("Only explicit LIVE_SENSOR, PCAP_REPLAY, or HISTORICAL_CAPTURE actions are accepted")
        if source in self._runs:
            return {"started": False, "reason": f"{source} analysis is already active."}
        configuration, version, errors = self.load_configuration()
        if configuration is None or version is None:
            return {"started": False, "reason": "; ".join(errors)}
        if not configuration.enabled:
            return {"started": False, "reason": "Data exfiltration analysis is disabled by administrator configuration."}
        run_id = str(source_run_id or uuid.uuid4().hex)[:64]
        try:
            baselines, known_destinations, prior_completed_flow_count = await asyncio.to_thread(
                self._load_completed_baselines, configuration.maximum_retained_observations,
            )
            protected = get_protected_network_configuration()
            started_at = datetime.now(timezone.utc).isoformat()
            self._persist_run_start(run_id, source, capture_id, started_at)
        except Exception as exc:
            return {"started": False, "reason": f"Data exfiltration storage or baseline is unavailable: {type(exc).__name__}: {exc}"}
        run = {
            "source_type": source, "source_run_id": run_id, "capture_id": capture_id,
            "configuration": configuration, "configuration_version": version, "protected": protected,
            "active": True, "stopping": False, "cancelled": False, "metrics": _new_metrics(),
            "flows": OrderedDict(), "flow_keys": {}, "source_totals": {}, "destination_totals": {},
            "windows": {seconds: _window_state() for seconds in configuration.observation_windows_seconds},
            "watermark": None, "baselines": baselines, "alerts": OrderedDict(), "incidents": OrderedDict(),
            "known_destinations": known_destinations,
            "baseline_history_available": prior_completed_flow_count > 0,
            "prior_completed_flow_count": prior_completed_flow_count,
            "untracked_source_observations": 0, "untracked_destination_observations": 0,
            "dirty_flows": set(), "sequence": 0, "last_publish_packet": 0,
            "started_at": started_at, "last_metrics": {},
        }
        self._runs[source] = run
        self._latest[source] = run
        if self._task is None or self._task.done():
            self._loop = asyncio.get_running_loop()
            self._wake = asyncio.Event()
            self._task = asyncio.create_task(self._worker(), name="sih26145-exfiltration-worker")
        return {"started": True, "source_type": source, "source_run_id": run_id,
                "capture_id": capture_id, "configuration_version": version,
                "direction_classification_available": protected.valid and bool(protected.networks)}

    def _persist_run_start(self, run_id: str, source: str, capture_id: str | None, started_at: str) -> None:
        db = SessionLocal()
        try:
            existing = db.get(ExfiltrationDetectionRun, run_id)
            if existing is not None:
                raise ValueError("The supplied source run ID has already been used")
            parsed = _timestamp(started_at)
            db.add(ExfiltrationDetectionRun(
                source_run_id=run_id, source_type=source, capture_id=capture_id, state="RUNNING",
                started_at=datetime.fromtimestamp(parsed[0], timezone.utc).replace(tzinfo=None), summary_json={},
            ))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _enqueue(self, packet: dict[str, Any], source: str, capture_id: str | None,
                 feature_record: dict[str, Any] | None = None) -> bool:
        source = source.upper()
        run = self._runs.get(source)
        if run is None:
            return False
        if run["cancelled"]:
            run["metrics"]["cancelled_records"] += 1
            return False
        if run["stopping"]:
            run["metrics"]["records_rejected_after_stop"] += 1
            return False
        if self._loop is None or self._wake is None:
            return False
        origin = str(packet.get("origin") or "").lower().replace("-", "_")
        if packet.get("simulated") is True or origin in SIMULATED_ORIGINS:
            return False
        run["metrics"]["packets_received"] += 1
        try:
            self.queue.put_nowait({"packet": dict(packet), "feature_record": feature_record,
                                   "source": source, "capture_id": capture_id or packet.get("capture_id"),
                                   "enqueued_at": time.perf_counter()})
            run["metrics"]["queue_depth_peak"] = max(run["metrics"]["queue_depth_peak"], self.queue.qsize())
            self._loop.call_soon_threadsafe(self._wake.set)
            return True
        except (queue.Full, RuntimeError):
            run["metrics"]["queue_drops"] += 1
            return False

    async def submit_packet(self, packet: dict[str, Any], source_type: str, *, capture_id: str | None = None,
                            feature_record: dict[str, Any] | None = None) -> bool:
        return self._enqueue(packet, source_type, capture_id, feature_record)

    def submit_packet_threadsafe(self, packet: dict[str, Any], source_type: str = "LIVE_SENSOR",
                                 *, capture_id: str | None = None,
                                 feature_record: dict[str, Any] | None = None) -> bool:
        return self._enqueue(packet, source_type, capture_id, feature_record)

    async def _worker(self) -> None:
        assert self._wake is not None
        wake = self._wake
        while True:
            await wake.wait()
            wake.clear()
            while True:
                try:
                    item = self.queue.get_nowait()
                except queue.Empty:
                    break
                processed = False
                try:
                    processed = await self._process_item(item)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    processed = False
                    run = self._runs.get(item["source"])
                    if run:
                        run["metrics"]["processing_errors"] += 1
                        run["metrics"]["last_processing_error"] = f"{type(exc).__name__}: {exc}"[:300]
                finally:
                    run = self._runs.get(item["source"])
                    if run and processed:
                        elapsed_ms = max(0.0, (time.perf_counter() - item["enqueued_at"]) * 1000)
                        run["metrics"]["processing_latency_ms_total"] += elapsed_ms
                        run["metrics"]["processing_latency_ms_max"] = max(
                            run["metrics"]["processing_latency_ms_max"], elapsed_ms,
                        )
                        run["metrics"]["processing_latency_count"] += 1
                    processed = False
                    self.queue.task_done()

    @staticmethod
    def _flow_key(packet: dict[str, Any]) -> str:
        provided = packet.get("flow_id")
        if provided:
            return str(provided)[:128]
        return "|".join(str(packet.get(key) or "") for key in
                        ("source_ip", "destination_ip", "source_port", "destination_port", "protocol", "transport_protocol"))[:128]

    async def _process_item(self, item: dict[str, Any]) -> bool:
        run = self._runs.get(item["source"])
        if run is None:
            return False
        if not run["active"]:
            run["metrics"]["cancelled_records"] += 1
            return False
        packet = item["packet"]
        metrics = run["metrics"]
        metrics["packets_processed"] += 1
        src = packet.get("source_ip") or packet.get("source")
        dst = packet.get("destination_ip") or packet.get("destination")
        protocol = str(packet.get("transport_protocol") or packet.get("protocol") or "UNKNOWN").upper()
        destination_port = packet.get("destination_port")
        flow_id = self._flow_key(packet)
        if not flow_id.strip("|"):
            flow_id = f"unknown-endpoints:{run['source_run_id']}:{metrics['packets_processed']}"
        stamp = _timestamp(packet.get("timestamp", packet.get("time")))
        if stamp:
            epoch, timestamp_iso = stamp
            metrics["last_packet_timestamp"] = timestamp_iso
            run["watermark"] = epoch if run["watermark"] is None else max(run["watermark"], epoch)
        else:
            epoch = timestamp_iso = None
            metrics["missing_timestamps"] += 1
        raw_size = packet.get("packet_size_bytes", packet.get("size"))
        size_known = (
            isinstance(raw_size, (int, float)) and not isinstance(raw_size, bool)
            and math.isfinite(float(raw_size)) and raw_size >= 0 and float(raw_size).is_integer()
        )
        size = int(raw_size) if size_known else None
        if size is None:
            metrics["missing_packet_sizes"] += 1
        else:
            metrics["bytes_observed"] += size
        direction = classify_packet_direction(src, dst, run["protected"])
        bucket = metrics["directional_totals"][direction]
        bucket["packet_count"] += 1
        if size is None:
            bucket["unknown_size_packets"] += 1
        else:
            bucket["byte_count"] += size

        flow = run["flows"].get(flow_id)
        if flow is None:
            if len(run["flows"]) >= run["configuration"].maximum_tracked_flows:
                _, evicted = run["flows"].popitem(last=False)
                run["metrics"]["flow_state_evictions"] += 1
                run["dirty_flows"].discard(evicted["flow_id"])
                await asyncio.to_thread(self._persist_flow_batch, run, [evicted], False)
            flow = {
                "flow_id": flow_id, "source_ip": src, "destination_ip": dst,
                "source_port": packet.get("source_port"), "destination_port": destination_port,
                "protocol": protocol, "direction": direction, "source_type": run["source_type"],
                "source_run_id": run["source_run_id"], "capture_id": item["capture_id"],
                "packet_count": 0, "byte_count": 0, "byte_count_complete": True,
                "timestamped_packet_count": 0, "timestamped_byte_count": 0,
                "first_observation": None, "last_observation": None, "feature2": None,
                "alert_ids": [],
            }
            run["flows"][flow_id] = flow
            metrics["flows_observed"] += 1
            if direction == "OUTBOUND":
                self._ensure_flow_totals(run, src, dst, flow_id)
        flow["packet_count"] += 1
        if size is None:
            flow["byte_count_complete"] = False
            if direction == "OUTBOUND":
                self._add_flow_totals(run, src, dst, None, stamp)
        else:
            flow["byte_count"] += size
            if direction == "OUTBOUND":
                self._add_flow_totals(run, src, dst, size, stamp)
        if stamp:
            flow["timestamped_packet_count"] += 1
            if size is not None:
                flow["timestamped_byte_count"] += size
            if flow["first_observation"] is None or epoch < _timestamp(flow["first_observation"])[0]:
                flow["first_observation"] = timestamp_iso
            if flow["last_observation"] is None or epoch > _timestamp(flow["last_observation"])[0]:
                flow["last_observation"] = timestamp_iso
        if isinstance(item.get("feature_record"), dict):
            # Retain only the Feature 2 aggregate snapshot, never packet bytes.
            feature = item["feature_record"]
            groups = feature.get("feature_groups") if isinstance(feature.get("feature_groups"), dict) else {}
            volume = groups.get("traffic_volume") if isinstance(groups.get("traffic_volume"), dict) else {}
            timing = groups.get("timing") if isinstance(groups.get("timing"), dict) else {}
            flow["feature2"] = {
                "feature_schema_version": feature.get("feature_schema_version"),
                "flow": feature.get("flow") if isinstance(feature.get("flow"), dict) else None,
                "traffic_volume": volume.get("cumulative") if isinstance(volume.get("cumulative"), dict) else None,
                "timing": timing.get("cumulative_interarrival") if isinstance(timing.get("cumulative_interarrival"), dict) else None,
            }
        run["flows"].move_to_end(flow_id)
        run["dirty_flows"].add(flow_id)

        event = {"timestamp": epoch, "flow_id": flow_id, "source_ip": src, "destination_ip": dst,
                 "protocol": protocol, "direction": direction, "packet_count": 1, "byte_count": size,
                 "size_known": size is not None}
        if epoch is not None:
            accepted = False
            for window_seconds, window in run["windows"].items():
                if self._update_window(run, window_seconds, window, event):
                    accepted = True
            if not accepted:
                metrics["late_observations"] += 1
            else:
                await self._evaluate(run, flow, window_seconds_list=list(run["windows"]))

        interval = run["configuration"].metrics_publish_interval_packets
        if metrics["packets_processed"] - run["last_publish_packet"] >= interval:
            await self._publish(run)
        return True

    @staticmethod
    def _entity_total(run: dict[str, Any], kind: str, address: str | None) -> dict[str, Any] | None:
        if address is None:
            return None
        name = "source_totals" if kind == "source" else "destination_totals"
        totals = run[name]
        if address in totals:
            return totals[address]
        if len(totals) >= run["configuration"].maximum_tracked_flows:
            run[f"untracked_{kind}_observations"] += 1
            return None
        totals[address] = {
            "packet_count": 0, "byte_count": 0, "flow_count_observed": 0,
            "byte_count_complete": True, "timestamp_complete": True,
            "timestamped_packet_count": 0, "first_observation": None, "last_observation": None,
        }
        return totals[address]

    def _ensure_flow_totals(self, run: dict[str, Any], source: str | None, destination: str | None, flow_id: str) -> None:
        source_total = self._entity_total(run, "source", source)
        destination_total = self._entity_total(run, "destination", destination)
        if source_total is not None:
            source_total["flow_count_observed"] += 1
        if destination_total is not None:
            destination_total["flow_count_observed"] += 1

    def _add_flow_totals(self, run: dict[str, Any], source: str | None, destination: str | None,
                         size: int | None, stamp: tuple[float, str] | None) -> None:
        source_total = self._entity_total(run, "source", source)
        destination_total = self._entity_total(run, "destination", destination)
        for total in (source_total, destination_total):
            if total is not None:
                total["packet_count"] += 1
                if size is not None:
                    total["byte_count"] += size
                else:
                    total["byte_count_complete"] = False
                if stamp is None:
                    total["timestamp_complete"] = False
                else:
                    total["timestamped_packet_count"] += 1
                    first = _timestamp(total["first_observation"])
                    last = _timestamp(total["last_observation"])
                    if first is None or stamp[0] < first[0]:
                        total["first_observation"] = stamp[1]
                    if last is None or stamp[0] > last[0]:
                        total["last_observation"] = stamp[1]

    @staticmethod
    def _scope_keys(event: dict[str, Any]) -> list[tuple[str, str]]:
        keys = [("all", "*"), ("source", str(event.get("source_ip") or "")),
                ("destination", str(event.get("destination_ip") or "")),
                ("flow", str(event["flow_id"]))]
        if event["direction"] == "OUTBOUND":
            keys.extend((("outbound_all", "*"), ("outbound_source", str(event.get("source_ip") or "")),
                         ("outbound_destination", str(event.get("destination_ip") or "")),
                         ("outbound_flow", str(event["flow_id"]))))
        return keys

    @staticmethod
    def _change(counter: Counter, key: Any, amount: int) -> None:
        if amount:
            _inc(counter, key, amount)

    def _update_window(self, run: dict[str, Any], window_seconds: int, window: dict[str, Any], event: dict[str, Any]) -> bool:
        config = run["configuration"]
        watermark = run["watermark"]
        cutoff = watermark - window_seconds if watermark is not None else event["timestamp"] - window_seconds
        window["watermark"] = watermark
        while window["expiry"] and window["expiry"][0][0] < cutoff:
            _, sequence = heapq.heappop(window["expiry"])
            removed = window["events"].pop(sequence, None)
            if removed:
                self._remove_window_event(window, sequence, removed, config.minimum_outbound_bytes)
        if event["timestamp"] < cutoff:
            return False
        run["sequence"] += 1
        sequence = run["sequence"]
        stored = {**event, "sequence": sequence}
        window["events"][sequence] = stored
        heapq.heappush(window["expiry"], (event["timestamp"], sequence))
        self._apply_window_counters(window, stored, 1, config.minimum_outbound_bytes)
        if event["direction"] == "OUTBOUND":
            for scope in self._scope_keys(stored):
                heaps = window["time_bounds"].setdefault(scope, [[], []])
                heapq.heappush(heaps[0], (event["timestamp"], sequence))
                heapq.heappush(heaps[1], (-event["timestamp"], sequence))
        while len(window["events"]) > config.maximum_retained_observations:
            _, oldest_sequence = heapq.heappop(window["expiry"])
            removed = window["events"].pop(oldest_sequence, None)
            if removed:
                self._remove_window_event(window, oldest_sequence, removed, config.minimum_outbound_bytes)
                window["evictions"] += 1
                window["truncated"] = True
                run["metrics"]["window_state_evictions"] += 1
                run["metrics"]["window_truncations"] += 1
        return True

    def _apply_window_counters(self, window: dict[str, Any], event: dict[str, Any], sign: int,
                               large_transfer_threshold: int) -> None:
        direction = event["direction"]
        self._change(window["packets"], direction, sign)
        size = event["byte_count"]
        if not event["size_known"]:
            self._change(window["unknown_size"], direction, sign)
        else:
            self._change(window["bytes"], direction, sign * size)
        if direction == "OUTBOUND":
            source, destination, flow_id = event.get("source_ip"), event.get("destination_ip"), event["flow_id"]
            if source:
                self._change(window["source_packets"], source, sign)
                if event["size_known"]:
                    self._change(window["source_bytes"], source, sign * size)
                self._change(window["source_flow_bytes"], (source, flow_id), sign * (size or 0))
            if destination:
                self._change(window["destination_packets"], destination, sign)
                if event["size_known"]:
                    previous = window["destination_bytes"].get(destination, 0)
                    updated = previous + sign * size
                    if previous > 0:
                        window["destination_weighted_log"] -= previous * math.log(previous)
                    if updated > 0:
                        window["destination_weighted_log"] += updated * math.log(updated)
                    self._change(window["destination_bytes"], destination, sign * size)
                    if updated > 0:
                        heapq.heappush(window["destination_heap"], (-updated, destination))
                self._change(window["destination_flow_bytes"], (destination, flow_id), sign * (size or 0))
            self._change(window["flow_packets"], flow_id, sign)
            if sign > 0:
                window["flow_endpoints"][flow_id] = (source, destination)
            elif window["flow_packets"].get(flow_id, 0) <= 0:
                window["flow_endpoints"].pop(flow_id, None)
            if event["size_known"]:
                previous_flow_bytes = window["flow_bytes"].get(flow_id, 0)
                updated_flow_bytes = previous_flow_bytes + sign * size
                if previous_flow_bytes >= large_transfer_threshold:
                    window["large_flow_count"] -= 1
                if updated_flow_bytes >= large_transfer_threshold:
                    window["large_flow_count"] += 1
                self._change(window["flow_bytes"], flow_id, sign * size)
            self._compact_destination_heap(window)

    @staticmethod
    def _compact_destination_heap(window: dict[str, Any]) -> None:
        heap = window["destination_heap"]
        maximum = max(32, 2 * len(window["destination_bytes"]))
        if len(heap) > maximum:
            window["destination_heap"] = [
                (-byte_count, destination)
                for destination, byte_count in window["destination_bytes"].items()
                if byte_count > 0
            ]
            heapq.heapify(window["destination_heap"])

    def _remove_window_event(self, window: dict[str, Any], sequence: int, event: dict[str, Any],
                             large_transfer_threshold: int) -> None:
        self._apply_window_counters(window, event, -1, large_transfer_threshold)
        if event["direction"] == "OUTBOUND":
            for scope in self._scope_keys(event):
                remaining = self._scope_active_packets(window, scope)
                if remaining <= 0:
                    window["time_bounds"].pop(scope, None)
                elif any(len(heap) > max(32, 2 * remaining) for heap in window["time_bounds"].get(scope, [])):
                    minimum, maximum = [], []
                    for active_sequence, active_event in window["events"].items():
                        if active_event["direction"] == "OUTBOUND" and scope in self._scope_keys(active_event):
                            timestamp = active_event["timestamp"]
                            minimum.append((timestamp, active_sequence))
                            maximum.append((-timestamp, active_sequence))
                    heapq.heapify(minimum)
                    heapq.heapify(maximum)
                    window["time_bounds"][scope] = [minimum, maximum]

    @staticmethod
    def _scope_active_packets(window: dict[str, Any], scope: tuple[str, str]) -> int:
        if scope[0] in {"all", "outbound_all"}:
            return window["packets"].get("OUTBOUND", 0)
        if scope[0] in {"source", "outbound_source"}:
            return window["source_packets"].get(scope[1], 0)
        if scope[0] in {"destination", "outbound_destination"}:
            return window["destination_packets"].get(scope[1], 0)
        return window["flow_packets"].get(scope[1], 0)

    @staticmethod
    def _bounds(window: dict[str, Any], scope: tuple[str, str]) -> tuple[float, float] | None:
        heaps = window["time_bounds"].get(scope)
        if not heaps:
            return None
        minimum, maximum = heaps
        active = window["events"]
        while minimum and minimum[0][1] not in active:
            heapq.heappop(minimum)
        while maximum and maximum[0][1] not in active:
            heapq.heappop(maximum)
        if not minimum or not maximum:
            return None
        return minimum[0][0], -maximum[0][0]

    @staticmethod
    def _top_destination(window: dict[str, Any]) -> tuple[str | None, int]:
        heap, totals = window["destination_heap"], window["destination_bytes"]
        while heap and totals.get(heap[0][1]) != -heap[0][0]:
            heapq.heappop(heap)
        return (heap[0][1], -heap[0][0]) if heap else (None, 0)

    @staticmethod
    def _window_entropy(window: dict[str, Any]) -> float | None:
        total = sum(window["destination_bytes"].values())
        if total <= 0:
            return None
        return (math.log(total) - window["destination_weighted_log"] / total) / math.log(2)

    def _scope_rate(self, window: dict[str, Any], scope: tuple[str, str], byte_count: int,
                    byte_complete: bool) -> dict[str, Any]:
        bounds = self._bounds(window, scope)
        span = bounds[1] - bounds[0] if bounds else None
        if not byte_complete:
            return {"bytes_per_second": None, "duration_seconds": span,
                    "reason": "PACKET_SIZE_METADATA_INCOMPLETE"}
        if span is None or span <= 0:
            return {"bytes_per_second": None, "duration_seconds": span,
                    "reason": "INSUFFICIENT_DISTINCT_CAPTURE_TIMESTAMPS"}
        return {"bytes_per_second": byte_count / span, "duration_seconds": span, "reason": None}

    def _scope_packet_rate(self, window: dict[str, Any], scope: tuple[str, str],
                           packet_count: int) -> dict[str, Any]:
        bounds = self._bounds(window, scope)
        span = bounds[1] - bounds[0] if bounds else None
        if span is None or span <= 0:
            return {"packets_per_second": None, "duration_seconds": span,
                    "reason": "INSUFFICIENT_DISTINCT_CAPTURE_TIMESTAMPS"}
        return {"packets_per_second": packet_count / span, "duration_seconds": span, "reason": None}

    def _window_report(self, run: dict[str, Any], seconds: int, window: dict[str, Any]) -> dict[str, Any]:
        protected: ProtectedNetworkConfiguration = run["protected"]
        direction_available = protected.valid and bool(protected.networks)
        packets = window["packets"]
        byte_counts = window["bytes"]
        unknown_sizes = window["unknown_size"]

        def direction(name: str):
            if not direction_available and name in {"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL"}:
                return None
            return {"observed": packets.get(name, 0) > 0, "packets": packets.get(name, 0),
                    "bytes": byte_counts.get(name, 0), "unknown_size_packets": unknown_sizes.get(name, 0),
                    "bytes_complete": unknown_sizes.get(name, 0) == 0}

        inbound = direction("INBOUND")
        outbound = direction("OUTBOUND")
        if not direction_available:
            ratio = {"available": False, "value": None,
                     "reason": "PROTECTED_NETWORK_CIDRS_UNCONFIGURED_OR_INVALID"}
        elif not packets.get("INBOUND", 0) or not packets.get("OUTBOUND", 0):
            ratio = {"available": False, "value": None, "reason": "BOTH_DIRECTIONS_NOT_OBSERVED"}
        elif byte_counts.get("INBOUND", 0) == 0:
            ratio = {"available": False, "value": None, "reason": "ZERO_INBOUND_BYTES_RATIO_UNDEFINED"}
        elif unknown_sizes.get("INBOUND", 0) or unknown_sizes.get("OUTBOUND", 0):
            ratio = {"available": False, "value": None, "reason": "PACKET_SIZE_METADATA_INCOMPLETE"}
        else:
            ratio = {"available": True, "value": byte_counts.get("OUTBOUND", 0) / byte_counts["INBOUND"],
                     "reason": None, "scope": "same capture source run and observation window"}
        if (not direction_available or not packets.get("INBOUND", 0) or not packets.get("OUTBOUND", 0)
                or unknown_sizes.get("INBOUND", 0) or unknown_sizes.get("OUTBOUND", 0)):
            reverse_ratio = {"available": False, "value": None, "reason": "DIRECTIONS_OR_COMPLETE_BYTE_COUNTS_UNAVAILABLE"}
        elif byte_counts.get("OUTBOUND", 0) == 0:
            reverse_ratio = {"available": False, "value": None, "reason": "ZERO_OUTBOUND_BYTES_RATIO_UNDEFINED"}
        else:
            reverse_ratio = {"available": True, "value": byte_counts.get("INBOUND", 0) / byte_counts["OUTBOUND"],
                             "reason": None, "scope": "same capture source run and observation window"}
        out_bytes = byte_counts.get("OUTBOUND", 0)
        out_complete = unknown_sizes.get("OUTBOUND", 0) == 0
        rates = self._scope_rate(window, ("outbound_all", "*"), out_bytes, out_complete)
        packet_rates = self._scope_packet_rate(window, ("outbound_all", "*"), packets.get("OUTBOUND", 0))
        total_destination_bytes = sum(window["destination_bytes"].values())
        top_destination, top_bytes = self._top_destination(window)
        entropy = self._window_entropy(window)
        source_values = {key: value for key, value in window["source_bytes"].items() if value > 0}
        ranked_sources = dict(sorted(source_values.items(), key=lambda item: item[1], reverse=True)[:100])
        ranked_destinations = dict(sorted(window["destination_bytes"].items(), key=lambda item: item[1], reverse=True)[:100])
        source_rates = {ip: self._scope_rate(window, ("outbound_source", ip), value,
                                             unknown_sizes.get("OUTBOUND", 0) == 0)
                        for ip, value in ranked_sources.items()}
        source_packet_rates = {ip: self._scope_packet_rate(window, ("outbound_source", ip),
                                                            window["source_packets"].get(ip, 0))
                               for ip in ranked_sources}
        destination_rates = {ip: self._scope_rate(window, ("outbound_destination", ip), value,
                                                  unknown_sizes.get("OUTBOUND", 0) == 0)
                             for ip, value in ranked_destinations.items()}
        destination_packet_rates = {ip: self._scope_packet_rate(window, ("outbound_destination", ip),
                                                                 window["destination_packets"].get(ip, 0))
                                    for ip in ranked_destinations}
        return {
            "window_seconds": seconds, "observation_count": len(window["events"]),
            "direction_classification_available": direction_available,
            "direction_classification_status": protected.status.upper(),
            "directional_totals": {"inbound": inbound, "outbound": outbound,
                                   "internal": direction("INTERNAL"), "external": direction("EXTERNAL"),
                                   "unknown": direction("UNKNOWN")},
            "outbound_bytes": out_bytes if direction_available else None,
            "outbound_packets": packets.get("OUTBOUND", 0) if direction_available else None,
            "outbound_bytes_complete": out_complete if direction_available else False,
            "outbound_bytes_per_second": rates,
            "outbound_packets_per_second": packet_rates,
            "unique_outbound_sources": len(source_values) if direction_available else None,
            "unique_outbound_destinations": len(window["destination_bytes"]) if direction_available else None,
            "bytes_by_source": ranked_sources, "bytes_by_destination": ranked_destinations,
            "bytes_per_second_by_source": source_rates, "bytes_per_second_by_destination": destination_rates,
            "packets_per_second_by_source": source_packet_rates,
            "packets_per_second_by_destination": destination_packet_rates,
            "destination_concentration": top_bytes / total_destination_bytes if total_destination_bytes else None,
            "top_destination": top_destination, "destination_distribution_entropy_bits": entropy,
            "outbound_to_inbound_byte_ratio": ratio, "inbound_to_outbound_byte_ratio": reverse_ratio,
            "window_truncated": window["truncated"], "state_evictions": window["evictions"],
            "timestamp_source": "observed packet capture timestamps in UTC; replay processing speed excluded",
        }

    def _flow_public(self, flow: dict[str, Any]) -> dict[str, Any]:
        first, last = _timestamp(flow.get("first_observation")), _timestamp(flow.get("last_observation"))
        duration = max(0.0, last[0] - first[0]) if first and last else None
        enough_times = (flow["timestamped_packet_count"] >= 2
                        and flow["timestamped_packet_count"] == flow["packet_count"]
                        and duration is not None and duration > 0)
        rate_reason = (
            "INCOMPLETE_CAPTURE_TIMESTAMPS" if flow["timestamped_packet_count"] != flow["packet_count"]
            else "INSUFFICIENT_DISTINCT_CAPTURE_TIMESTAMPS" if not enough_times else None
        )
        return {
            key: flow.get(key) for key in (
                "flow_id", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "direction",
                "source_type", "source_run_id", "capture_id", "packet_count", "byte_count", "byte_count_complete",
                "timestamped_packet_count", "first_observation", "last_observation", "feature2", "alert_ids",
            )
        } | {
            "flow_duration_seconds": duration if enough_times else None,
            "packets_per_second": flow["packet_count"] / duration if enough_times else None,
            "bytes_per_second": flow["byte_count"] / duration if enough_times and flow["byte_count_complete"] else None,
            "rate_reason": rate_reason,
            "bytes_rate_reason": "PACKET_SIZE_METADATA_INCOMPLETE" if not flow["byte_count_complete"] else rate_reason,
            "timestamp_source": "capture packet timestamps in UTC; replay speed excluded",
        }

    def _summary(self, run: dict[str, Any]) -> dict[str, Any]:
        metrics = run["metrics"]
        protected: ProtectedNetworkConfiguration = run["protected"]
        direction_available = protected.valid and bool(protected.networks)
        directional = metrics["directional_totals"]
        directional_copy = {}
        for key, value in directional.items():
            if not direction_available and key in {"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL"}:
                directional_copy[key] = None
            else:
                directional_copy[key] = {"packets": value["packet_count"], "bytes": value["byte_count"],
                                          "observed": value["packet_count"] > 0,
                                          "unknown_size_packets": value["unknown_size_packets"],
                                          "bytes_complete": value["unknown_size_packets"] == 0}
        ratios = {}
        windows = {}
        for seconds, state in run["windows"].items():
            report = self._window_report(run, seconds, state)
            windows[str(seconds)] = report
            ratios[str(seconds)] = report["outbound_to_inbound_byte_ratio"]
        sources = []
        for ip, values in sorted(run["source_totals"].items(), key=lambda item: item[1]["byte_count"], reverse=True)[:100]:
            first, last = _timestamp(values["first_observation"]), _timestamp(values["last_observation"])
            duration = last[0] - first[0] if first and last and last[0] > first[0] else None
            rates_available = values["timestamp_complete"] and values["timestamped_packet_count"] >= 2 and duration is not None
            sources.append({"source_ip": ip, "outbound_packets": values["packet_count"],
                            "outbound_bytes": values["byte_count"], "flow_observation_count": values["flow_count_observed"],
                            "transfer_duration_seconds": duration if rates_available else None,
                            "outbound_packets_per_second": values["packet_count"] / duration if rates_available else None,
                            "outbound_bytes_per_second": values["byte_count"] / duration if rates_available and values["byte_count_complete"] else None,
                            "byte_count_complete": values["byte_count_complete"],
                            "source_type": run["source_type"], "source_run_id": run["source_run_id"]})
        destinations = []
        total_outbound = directional["OUTBOUND"]["byte_count"]
        destination_state_complete = run["untracked_destination_observations"] == 0
        for ip, values in sorted(run["destination_totals"].items(), key=lambda item: item[1]["byte_count"], reverse=True)[:100]:
            first, last = _timestamp(values["first_observation"]), _timestamp(values["last_observation"])
            duration = last[0] - first[0] if first and last and last[0] > first[0] else None
            rates_available = values["timestamp_complete"] and values["timestamped_packet_count"] >= 2 and duration is not None
            destinations.append({"destination_ip": ip, "outbound_packets": values["packet_count"],
                                 "outbound_bytes": values["byte_count"], "flow_observation_count": values["flow_count_observed"],
                                 "previously_observed_in_completed_runs": (
                                     ip in run["known_destinations"] if run["baseline_history_available"] else None
                                 ),
                                 "destination_observation_status": (
                                     "PREVIOUSLY_OBSERVED_IN_COMPLETED_RUNS" if ip in run["known_destinations"]
                                     else "NOT_SEEN_IN_RETAINED_COMPLETED_RUNS"
                                 ) if run["baseline_history_available"] else "BASELINE_UNAVAILABLE",
                                 "transfer_duration_seconds": duration if rates_available else None,
                                 "outbound_packets_per_second": values["packet_count"] / duration if rates_available else None,
                                 "outbound_bytes_per_second": values["byte_count"] / duration if rates_available and values["byte_count_complete"] else None,
                                 "byte_count_complete": values["byte_count_complete"],
                                 "concentration": values["byte_count"] / total_outbound if destination_state_complete and total_outbound else None,
                                 "source_type": run["source_type"], "source_run_id": run["source_run_id"]})
        return {
            "source_type": run["source_type"], "source_run_id": run["source_run_id"], "capture_id": run["capture_id"],
            "state": (
                "CANCELLED" if run["cancelled"] else "STOPPING" if run.get("stopping") and run["active"]
                else "RUNNING" if run["active"] else "COMPLETED"
            ),
            "configuration_version": run["configuration_version"], "detector_version": DETECTOR_VERSION,
            "packets_received": metrics["packets_received"], "packets_processed": metrics["packets_processed"],
            "bytes_observed": metrics["bytes_observed"], "flows_retained": len(run["flows"]),
            "active_flow_state_limit": run["configuration"].maximum_tracked_flows,
            "direction_classification": {
                "available": direction_available,
                "status": protected.status.upper(),
                "configured_network_count": protected.network_count,
                "ipv4_supported": True, "ipv6_supported": True,
                "reason": None if direction_available else "Protected network CIDRs are not configured or valid; direction-dependent totals are unavailable.",
            },
            "directional_totals": {"available": direction_available, "directions": directional_copy,
                                    "unknown_packets": directional["UNKNOWN"]["packet_count"],
                                    "unknown_bytes": directional["UNKNOWN"]["byte_count"]},
            "outbound_bytes": directional["OUTBOUND"]["byte_count"] if direction_available else None,
            "inbound_bytes": directional["INBOUND"]["byte_count"] if direction_available else None,
            "outbound_to_inbound_byte_ratios": ratios,
            "observation_windows": windows,
            "source_transfers": sources, "destination_transfers": destinations,
            "source_destination_state_truncated": bool(run["untracked_source_observations"] or run["untracked_destination_observations"]),
            "destination_concentration_available": destination_state_complete and direction_available,
            "destination_concentration_unavailable_reason": None if destination_state_complete else "DESTINATION_STATE_LIMIT_REACHED",
            "untracked_source_observations": run["untracked_source_observations"],
            "untracked_destination_observations": run["untracked_destination_observations"],
            "flows": [self._flow_public(flow) for flow in list(run["flows"].values())[-100:]],
            "alerts": list(run["alerts"].values())[-100:],
            "metrics": metrics,
            "queue": {"depth": self.queue.qsize(), "capacity": self.queue_capacity,
                      "depth_peak": metrics["queue_depth_peak"], "dropped_records": metrics["queue_drops"]},
            "timestamp_source": "capture packet timestamps in UTC; replay speed excluded",
            "baseline_status": "AVAILABLE" if run["baselines"] else "BASELINE_UNAVAILABLE",
            "baseline_scope": "completed prior runs, grouped by source IP and protocol; current run excluded",
        }

    async def _evaluate(self, run: dict[str, Any], current_flow: dict[str, Any], window_seconds_list: list[int]) -> None:
        config = run["configuration"]
        for seconds in window_seconds_list:
            window = run["windows"][seconds]
            if window["truncated"] or len(window["events"]) < config.minimum_observation_count:
                continue
            protected: ProtectedNetworkConfiguration = run["protected"]
            if not protected.valid or not protected.networks:
                continue
            flow_id = current_flow["flow_id"]
            source = current_flow.get("source_ip")
            destination = current_flow.get("destination_ip")
            flow_bytes = window["flow_bytes"].get(flow_id, 0)
            flow_packets = window["flow_packets"].get(flow_id, 0)
            outbound_sizes_complete = window["unknown_size"].get("OUTBOUND", 0) == 0
            timestamp_value = _timestamp(current_flow.get("last_observation"))
            if timestamp_value is None:
                continue
            epoch = timestamp_value[0]
            # Volume is a measured indicator only. It is not a conclusion that data was exfiltrated.
            if outbound_sizes_complete and flow_bytes >= config.minimum_outbound_bytes and flow_packets:
                await self._emit_alert(run, "SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR", config.volume_severity,
                                       source, destination, seconds, epoch,
                                       {"scope": "directional_flow", "observed_outbound_bytes": flow_bytes,
                                        "configured_minimum_outbound_bytes": config.minimum_outbound_bytes,
                                        "flow_id": flow_id, "observation_count": flow_packets}, [flow_id])
            source_bytes = window["source_bytes"].get(source, 0) if source else 0
            source_incomplete = bool(window["unknown_size"].get("OUTBOUND", 0))
            source_rate = self._scope_rate(window, ("source", str(source or "")), source_bytes, not source_incomplete)
            if source_rate["bytes_per_second"] is not None and source_rate["bytes_per_second"] >= config.minimum_outbound_bytes_per_second:
                await self._emit_alert(run, "UNUSUAL_OUTBOUND_BYTE_RATE", config.byte_rate_severity,
                                       source, destination, seconds, epoch,
                                       {"scope": "source_ip", "observed_outbound_bytes_per_second": source_rate["bytes_per_second"],
                                        "observed_outbound_bytes": source_bytes,
                                        "configured_minimum_bytes_per_second": config.minimum_outbound_bytes_per_second,
                                        "duration_seconds": source_rate["duration_seconds"], "timestamp_source": "capture timestamps"},
                                       self._flow_references(window, source=source))
            directional_packets = window["packets"]
            directional_bytes = window["bytes"]
            directional_unknown_sizes = window["unknown_size"]
            if not directional_packets.get("INBOUND", 0) or not directional_packets.get("OUTBOUND", 0):
                ratio_value = None
            elif (directional_bytes.get("INBOUND", 0) == 0 or directional_unknown_sizes.get("INBOUND", 0)
                  or directional_unknown_sizes.get("OUTBOUND", 0)):
                ratio_value = None
            else:
                ratio_value = directional_bytes.get("OUTBOUND", 0) / directional_bytes["INBOUND"]
            if ratio_value is not None and ratio_value >= config.outbound_to_inbound_ratio_threshold:
                await self._emit_alert(run, "ASYMMETRIC_TRAFFIC_INDICATOR", config.asymmetry_severity,
                                       None, None, seconds, epoch,
                                       {"outbound_bytes": directional_bytes.get("OUTBOUND", 0),
                                        "inbound_bytes": directional_bytes.get("INBOUND", 0),
                                        "outbound_packets": directional_packets.get("OUTBOUND", 0),
                                        "inbound_packets": directional_packets.get("INBOUND", 0),
                                        "outbound_to_inbound_byte_ratio": ratio_value,
                                        "configured_ratio_threshold": config.outbound_to_inbound_ratio_threshold,
                                        "observation_scope": "same source run and sliding window"},
                                       self._flow_references(window))
            large_flow_count = window["large_flow_count"]
            if outbound_sizes_complete and large_flow_count >= config.minimum_repeated_large_transfers:
                await self._emit_alert(run, "REPEATED_LARGE_TRANSFER", config.repeated_transfer_severity,
                                       source, destination, seconds, epoch,
                                       {"large_outbound_flow_count": large_flow_count,
                                        "configured_minimum_repeated_transfers": config.minimum_repeated_large_transfers,
                                        "per_flow_minimum_bytes": config.minimum_outbound_bytes},
                                       self._flow_references(window, source=source, destination=destination))
            total_outbound_bytes = directional_bytes.get("OUTBOUND", 0)
            top_destination, top_destination_bytes = self._top_destination(window)
            concentration = top_destination_bytes / total_outbound_bytes if total_outbound_bytes else None
            if (outbound_sizes_complete and concentration is not None and total_outbound_bytes >= config.minimum_outbound_bytes
                    and concentration >= config.destination_concentration_threshold):
                await self._emit_alert(run, "DESTINATION_CONCENTRATION_ANOMALY", config.destination_concentration_severity,
                                       None, top_destination, seconds, epoch,
                                       {"destination_ip": top_destination, "destination_concentration": concentration,
                                        "destination_outbound_bytes": top_destination_bytes,
                                        "total_outbound_bytes": total_outbound_bytes,
                                        "destination_distribution_entropy_bits": self._window_entropy(window),
                                        "configured_concentration_threshold": config.destination_concentration_threshold},
                                       self._flow_references(window, destination=top_destination))
            bounds = self._bounds(window, ("outbound_flow", flow_id))
            flow_duration = bounds[1] - bounds[0] if bounds else None
            flow_rate = (flow_bytes / flow_duration) if flow_duration and flow_duration > 0 else None
            if outbound_sizes_complete and flow_rate is not None and flow_rate >= config.minimum_outbound_bytes_per_second:
                await self._emit_alert(run, "UNUSUAL_OUTBOUND_BYTE_RATE", config.byte_rate_severity,
                                       source, destination, seconds, epoch,
                                       {"scope": "directional_flow", "observed_outbound_bytes_per_second": flow_rate,
                                        "observed_outbound_bytes": flow_bytes,
                                        "configured_minimum_bytes_per_second": config.minimum_outbound_bytes_per_second,
                                        "duration_seconds": flow_duration, "timestamp_source": "capture timestamps"}, [flow_id])
            burst_bounds = self._bounds(window, ("outbound_destination", str(destination or "")))
            burst_duration = burst_bounds[1] - burst_bounds[0] if burst_bounds else None
            destination_bytes = window["destination_bytes"].get(destination, 0) if destination else 0
            destination_packets = window["destination_packets"].get(destination, 0) if destination else 0
            if (outbound_sizes_complete and destination_bytes >= config.burst_minimum_outbound_bytes
                    and destination_packets >= config.minimum_observation_count
                    and burst_duration is not None and 0 < burst_duration <= config.burst_maximum_duration_seconds):
                await self._emit_alert(run, "SUSPICIOUS_TRANSFER_BURST", config.burst_severity,
                                       None, destination, seconds, epoch,
                                       {"destination_outbound_bytes": destination_bytes,
                                        "destination_packet_count": destination_packets,
                                        "burst_duration_seconds": burst_duration,
                                        "configured_minimum_bytes": config.burst_minimum_outbound_bytes,
                                        "configured_maximum_duration_seconds": config.burst_maximum_duration_seconds},
                                       self._flow_references(window, destination=destination))
            baseline = run["baselines"].get((str(source), current_flow["protocol"]), []) if source else []
            if outbound_sizes_complete and len(baseline) >= config.minimum_baseline_samples and flow_bytes > 0:
                median = statistics.median(baseline)
                mad = statistics.median(abs(value - median) for value in baseline)
                average = statistics.fmean(baseline)
                standard_deviation = statistics.stdev(baseline)
                baseline_limit = median + config.baseline_deviation_multiplier * mad
                if flow_bytes > baseline_limit:
                    await self._emit_alert(run, "BASELINE_TRANSFER_DEVIATION", config.baseline_deviation_severity,
                                           source, destination, seconds, epoch,
                                           {"current_flow_outbound_bytes": flow_bytes, "baseline_sample_count": len(baseline),
                                            "baseline_average_bytes": average,
                                            "baseline_standard_deviation_bytes": standard_deviation,
                                            "baseline_median_bytes": median, "baseline_median_absolute_deviation_bytes": mad,
                                            "configured_deviation_multiplier": config.baseline_deviation_multiplier,
                                            "threshold_bytes": baseline_limit,
                                            "baseline_scope": "completed prior runs by source IP and protocol; current run excluded"}, [flow_id])

    @staticmethod
    def _flow_references(window: dict[str, Any], *, source: str | None = None,
                         destination: str | None = None) -> list[str]:
        if source is not None and destination is not None:
            candidates = ((flow_id, value) for (ip, flow_id), value in window["source_flow_bytes"].items()
                          if ip == source and window["flow_endpoints"].get(flow_id, (None, None))[1] == destination)
        elif source is not None:
            candidates = ((flow_id, value) for (ip, flow_id), value in window["source_flow_bytes"].items() if ip == source)
        elif destination is not None:
            candidates = ((flow_id, value) for (ip, flow_id), value in window["destination_flow_bytes"].items() if ip == destination)
        else:
            candidates = iter(window["flow_bytes"].items())
        selected = []
        for flow_id, value in candidates:
            if value > 0:
                selected.append(flow_id)
                if len(selected) >= MAX_ALERT_FLOW_REFERENCES:
                    break
        return selected

    async def _emit_alert(self, run: dict[str, Any], threat_class: str, severity: str,
                          source: str | None, destination: str | None, window_seconds: int,
                          epoch: float, evidence: dict[str, Any], flow_references: list[str]) -> None:
        timestamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat()
        key = (run["source_run_id"], threat_class, source, destination, window_seconds)
        prior = run["incidents"].get(key)
        cooldown = run["configuration"].alert_cooldown_seconds
        if prior and (cooldown == 0 or epoch - prior["last_epoch"] < cooldown):
            alert = prior["alert"]
            alert["last_observation"] = max(alert["last_observation"], timestamp)
            alert["evidence"] = evidence
            references = alert["flow_references"]
            for flow_id in flow_references:
                if flow_id not in references and len(references) < MAX_ALERT_FLOW_REFERENCES:
                    references.append(flow_id)
            prior["last_epoch"] = max(epoch, prior["last_epoch"])
            run["incidents"].move_to_end(key)
            run["metrics"]["alerts_updated"] += 1
            await asyncio.to_thread(self._persist_alert, alert, run["configuration"].maximum_retained_alerts)
        else:
            alert_id = uuid.uuid4().hex
            alert = {
                "alert_id": alert_id, "aggregate_incident_id": alert_id, "timestamp": timestamp,
                "first_observation": timestamp, "last_observation": timestamp,
                "threat_class": threat_class, "confidence_score": None,
                "confidence_interpretation": "No calibrated probability is assigned; this is a configured anomaly indicator supported by measured evidence.",
                "severity": severity, "source_type": run["source_type"], "source_run_id": run["source_run_id"],
                "capture_id": run["capture_id"], "flow_references": list(dict.fromkeys(flow_references))[:MAX_ALERT_FLOW_REFERENCES],
                "source_ip": source, "destination_ip": destination,
                "outbound_bytes": evidence.get("outbound_bytes", evidence.get("observed_outbound_bytes",
                                               evidence.get("current_flow_outbound_bytes", evidence.get("destination_outbound_bytes")))),
                "inbound_bytes": evidence.get("inbound_bytes"), "observation_window_seconds": window_seconds,
                "detector_version": DETECTOR_VERSION, "evidence": evidence,
                "origin": "sih26145", "simulated": False,
                "classification": "SUSPICIOUS_TRANSFER_BEHAVIOR; not a confirmation of data exfiltration",
            }
            run["incidents"][key] = {"alert": alert, "last_epoch": epoch}
            run["alerts"][alert_id] = alert
            for flow_id in alert["flow_references"]:
                flow = run["flows"].get(flow_id)
                if flow is not None:
                    flow["alert_ids"].append(alert_id)
                    del flow["alert_ids"][:-MAX_ALERT_FLOW_REFERENCES]
            while len(run["alerts"]) > run["configuration"].maximum_retained_alerts:
                run["alerts"].popitem(last=False)
            while len(run["incidents"]) > run["configuration"].maximum_retained_alerts:
                run["incidents"].popitem(last=False)
            run["metrics"]["alerts_generated"] += 1
            await asyncio.to_thread(self._persist_alert, alert, run["configuration"].maximum_retained_alerts)
        if self._broadcaster:
            started = time.perf_counter()
            try:
                await self._broadcaster({"type": "exfiltration_detection_alert", "channel": "unidirectional_alert", "payload": alert})
            except Exception:
                return
            elapsed = (time.perf_counter() - started) * 1000
            run["metrics"].setdefault("alert_publication_latency_ms_total", 0.0)
            run["metrics"].setdefault("alert_publication_latency_ms_max", 0.0)
            run["metrics"].setdefault("alert_publication_count", 0)
            run["metrics"]["alert_publication_latency_ms_total"] += elapsed
            run["metrics"]["alert_publication_latency_ms_max"] = max(run["metrics"]["alert_publication_latency_ms_max"], elapsed)
            run["metrics"]["alert_publication_count"] += 1

    async def _publish(self, run: dict[str, Any]) -> None:
        run["last_publish_packet"] = run["metrics"]["packets_processed"]
        run["metrics"]["metrics_publish_count"] += 1
        dirty = [run["flows"][flow_id] for flow_id in run["dirty_flows"] if flow_id in run["flows"]]
        await asyncio.to_thread(self._persist_flow_batch, run, dirty, False)
        run["dirty_flows"].clear()
        payload = self._summary(run)
        run["last_metrics"] = payload
        if self._broadcaster:
            try:
                await self._broadcaster({"type": "exfiltration_detection_metrics", "channel": "unidirectional_metrics", "payload": payload})
            except Exception:
                pass

    def _persist_flow_batch(self, run: dict[str, Any], flows: list[dict[str, Any]], complete: bool) -> None:
        db = SessionLocal()
        try:
            for flow in flows:
                row = db.query(ExfiltrationFlowObservation).filter_by(
                    source_run_id=run["source_run_id"], flow_id=flow["flow_id"],
                ).first()
                public = DataExfiltrationDetectionEngine._flow_report_from(flow)
                stamp = _timestamp(flow.get("last_observation"))
                values = {
                    "source_run_id": run["source_run_id"], "source_type": run["source_type"],
                    "capture_id": run["capture_id"], "flow_id": flow["flow_id"],
                    "timestamp": datetime.fromtimestamp(stamp[0], timezone.utc).replace(tzinfo=None) if stamp else None,
                    "source_ip": flow.get("source_ip"), "destination_ip": flow.get("destination_ip"),
                    "destination_port": flow.get("destination_port"), "protocol": flow.get("protocol"),
                    "direction": flow.get("direction") or "UNKNOWN", "packet_count": flow["packet_count"],
                    "byte_count": flow["byte_count"], "duration_seconds": public["flow_duration_seconds"],
                    "flow_json": public,
                }
                if row:
                    for key, value in values.items():
                        setattr(row, key, value)
                else:
                    db.add(ExfiltrationFlowObservation(**values))
            db.flush()
            maximum = run["configuration"].maximum_retained_observations
            retained = select(ExfiltrationFlowObservation.id).order_by(
                desc(ExfiltrationFlowObservation.timestamp), desc(ExfiltrationFlowObservation.id),
            ).limit(maximum)
            db.query(ExfiltrationFlowObservation).filter(~ExfiltrationFlowObservation.id.in_(retained)).delete(synchronize_session=False)
            if complete:
                db.query(ExfiltrationDetectionRun).filter_by(source_run_id=run["source_run_id"]).update({
                    "state": "CANCELLED" if run["cancelled"] else "COMPLETED",
                    "completed_at": datetime.now(timezone.utc).replace(tzinfo=None),
                    "summary_json": self._summary(run),
                })
                db.flush()
                retained_other_runs = select(ExfiltrationDetectionRun.source_run_id).filter(
                    ExfiltrationDetectionRun.source_run_id != run["source_run_id"],
                ).order_by(
                    desc(ExfiltrationDetectionRun.started_at), desc(ExfiltrationDetectionRun.source_run_id),
                ).limit(max(0, run["configuration"].maximum_retained_runs - 1))
                for model in (ExfiltrationFlowObservation, ExfiltrationDetectionAlert):
                    db.query(model).filter(
                        model.source_run_id != run["source_run_id"],
                        ~model.source_run_id.in_(retained_other_runs),
                    ).delete(synchronize_session=False)
                db.query(ExfiltrationDetectionRun).filter(
                    ExfiltrationDetectionRun.source_run_id != run["source_run_id"],
                    ~ExfiltrationDetectionRun.source_run_id.in_(retained_other_runs),
                ).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _flow_report_from(flow: dict[str, Any]) -> dict[str, Any]:
        first, last = _timestamp(flow.get("first_observation")), _timestamp(flow.get("last_observation"))
        duration = last[0] - first[0] if first and last and last[0] > first[0] else None
        enough = (flow["timestamped_packet_count"] >= 2
                  and flow["timestamped_packet_count"] == flow["packet_count"] and duration is not None)
        rate_reason = (
            "INCOMPLETE_CAPTURE_TIMESTAMPS" if flow["timestamped_packet_count"] != flow["packet_count"]
            else "INSUFFICIENT_DISTINCT_CAPTURE_TIMESTAMPS" if not enough else None
        )
        return {
            key: flow.get(key) for key in (
                "flow_id", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "direction",
                "source_type", "source_run_id", "capture_id", "packet_count", "byte_count", "byte_count_complete",
                "timestamped_packet_count", "first_observation", "last_observation", "feature2", "alert_ids",
            )
        } | {
            "flow_duration_seconds": duration if enough else None,
            "packets_per_second": flow["packet_count"] / duration if enough else None,
            "bytes_per_second": flow["byte_count"] / duration if enough and flow["byte_count_complete"] else None,
            "rate_reason": rate_reason,
            "bytes_rate_reason": "PACKET_SIZE_METADATA_INCOMPLETE" if not flow["byte_count_complete"] else rate_reason,
            "timestamp_source": "capture packet timestamps in UTC; replay speed excluded",
        }

    @staticmethod
    def _persist_alert(alert: dict[str, Any], maximum: int) -> None:
        db = SessionLocal()
        try:
            row = db.query(ExfiltrationDetectionAlert).filter_by(alert_id=alert["alert_id"]).first()
            stamp = _timestamp(alert["last_observation"])
            timestamp = datetime.fromtimestamp(stamp[0], timezone.utc).replace(tzinfo=None) if stamp else datetime.now(timezone.utc).replace(tzinfo=None)
            if row:
                row.timestamp = timestamp
                row.alert_json = json.loads(json.dumps(alert))
            else:
                db.add(ExfiltrationDetectionAlert(
                    alert_id=alert["alert_id"], timestamp=timestamp, source_type=alert["source_type"],
                    source_run_id=alert["source_run_id"], capture_id=alert.get("capture_id"),
                    source_ip=alert.get("source_ip"), destination_ip=alert.get("destination_ip"),
                    threat_class=alert["threat_class"], severity=alert["severity"],
                    alert_json=json.loads(json.dumps(alert)),
                ))
            db.flush()
            retained = select(ExfiltrationDetectionAlert.id).order_by(
                desc(ExfiltrationDetectionAlert.timestamp), desc(ExfiltrationDetectionAlert.id),
            ).limit(maximum)
            db.query(ExfiltrationDetectionAlert).filter(~ExfiltrationDetectionAlert.id.in_(retained)).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def stop_source(self, source_type: str, *, cancelled: bool = False) -> None:
        source = source_type.upper()
        run = self._runs.get(source)
        if run is None:
            return
        run["stopping"] = True
        if cancelled:
            run["active"] = False
            run["cancelled"] = True
        await asyncio.to_thread(self.queue.join)
        if self._runs.get(source) is not run:
            return
        run["active"] = False
        self._runs.pop(source, None)
        dirty = [run["flows"][flow_id] for flow_id in run["dirty_flows"] if flow_id in run["flows"]]
        await asyncio.to_thread(self._persist_flow_batch, run, dirty, True)
        run["dirty_flows"].clear()
        if self._runs:
            return
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = self._loop = self._wake = None

    async def analyze_historical(self, capture_id: str, packets: Iterable[dict[str, Any]], *,
                                 feature2_by_flow: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        run_id = uuid.uuid4().hex
        started = await self.start_source("HISTORICAL_CAPTURE", source_run_id=run_id, capture_id=capture_id)
        if not started.get("started"):
            raise RuntimeError(started.get("reason") or "Data exfiltration analysis is not configured")
        try:
            for packet in packets:
                active = self._runs.get("HISTORICAL_CAPTURE")
                if active is None or active["source_run_id"] != run_id:
                    raise RuntimeError("Historical analysis was cancelled")
                flow_id = self._flow_key(packet)
                feature_record = (feature2_by_flow or {}).get(flow_id)
                if not await self.submit_packet(packet, "HISTORICAL_CAPTURE", capture_id=capture_id,
                                                feature_record=feature_record):
                    raise RuntimeError("Historical analysis queue rejected a packet")
            await asyncio.to_thread(self.queue.join)
        except Exception:
            await self.stop_source("HISTORICAL_CAPTURE", cancelled=True)
            raise
        await self.stop_source("HISTORICAL_CAPTURE")
        return self.source_status("HISTORICAL_CAPTURE")

    async def shutdown(self) -> None:
        for source in list(self._runs):
            await self.stop_source(source, cancelled=True)

    def source_status(self, source_type: str) -> dict[str, Any]:
        source = source_type.upper()
        run = self._runs.get(source) or self._latest.get(source)
        if run is None:
            return {"source_type": source, "state": "WAITING_FOR_TRAFFIC", "metrics": _new_metrics(), "flows": [],
                    "direction_classification": self._direction_status(get_protected_network_configuration())}
        return self._summary(run)

    @staticmethod
    def _direction_status(protected: ProtectedNetworkConfiguration) -> dict[str, Any]:
        available = protected.valid and bool(protected.networks)
        # CIDR values and parse errors can disclose protected topology; only a
        # count and configuration state are included in authenticated status.
        return {"available": available, "status": protected.status.upper(),
                "configured_network_count": protected.network_count, "ipv4_supported": True,
                "ipv6_supported": True,
                "reason": None if available else "Protected network CIDRs are not configured or valid; directional classification is unavailable."}

    def status(self) -> dict[str, Any]:
        configuration, version, errors = self.load_configuration()
        protected = get_protected_network_configuration()
        db = SessionLocal()
        try:
            db.query(ExfiltrationDetectionRun).limit(1).all()
            storage = {"available": True, "error": None}
        except Exception as exc:
            storage = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            db.close()
        state = "CONFIGURED" if configuration and configuration.enabled else "DISABLED" if configuration else "UNCONFIGURED" if version is None else "INVALID"
        if not storage["available"] or any("unavailable" in error.lower() for error in errors):
            state = "UNAVAILABLE"
        sources = {source: self.source_status(source) for source in SOURCES}
        return {
            "service": "Feature 8 Data Exfiltration Detection Engine", "detector_version": DETECTOR_VERSION,
            "state": state, "configuration_valid": configuration is not None,
            "configuration_enabled": configuration.enabled if configuration is not None else None,
            "enabled_detectors": [name for name in (
                "outbound_volume", "outbound_byte_rate", "outbound_inbound_asymmetry",
                "repeated_large_transfers", "destination_concentration",
                "baseline_transfer_deviation", "transfer_burst",
            )] if configuration is not None and configuration.enabled else [],
            "configuration_version": version, "configuration_errors": errors,
            "metadata_storage": storage, "direction_classification": self._direction_status(protected),
            "retention_limits": {
                "flow_observations": configuration.maximum_retained_observations if configuration else None,
                "alerts": configuration.maximum_retained_alerts if configuration else None,
                "source_runs": configuration.maximum_retained_runs if configuration else None,
            },
            "source_types": sorted(SOURCES), "active_sources": sorted(self._runs),
            "active_worker_count": int(bool(self._task and not self._task.done())),
            "queue": {"depth": self.queue.qsize(), "capacity": self.queue_capacity},
            "sources": sources, "simulated_input_excluded": True,
            "detection_semantics": "Configured anomalous transfer indicators; not confirmation of data exfiltration.",
        }

    def history(self, *, limit: int = 100, offset: int = 0, source_type: str | None = None,
                capture_id: str | None = None, threat_class: str | None = None) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(ExfiltrationDetectionAlert)
            if source_type:
                query = query.filter(ExfiltrationDetectionAlert.source_type == source_type)
            if capture_id:
                query = query.filter(ExfiltrationDetectionAlert.capture_id == capture_id)
            if threat_class:
                query = query.filter(ExfiltrationDetectionAlert.threat_class == threat_class)
            total = query.count()
            rows = query.order_by(desc(ExfiltrationDetectionAlert.timestamp), desc(ExfiltrationDetectionAlert.id)).offset(offset).limit(min(limit, MAX_HISTORY_PAGE)).all()
            return {"items": [row.alert_json for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    def flow_history(self, *, limit: int = 100, offset: int = 0, source_type: str | None = None,
                     capture_id: str | None = None) -> dict[str, Any]:
        db = SessionLocal()
        try:
            query = db.query(ExfiltrationFlowObservation)
            if source_type:
                query = query.filter(ExfiltrationFlowObservation.source_type == source_type)
            if capture_id:
                query = query.filter(ExfiltrationFlowObservation.capture_id == capture_id)
            total = query.count()
            rows = query.order_by(desc(ExfiltrationFlowObservation.timestamp), desc(ExfiltrationFlowObservation.id)).offset(offset).limit(min(limit, MAX_HISTORY_PAGE)).all()
            return {"items": [row.flow_json for row in rows], "total": total, "limit": limit, "offset": offset}
        finally:
            db.close()

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        db = SessionLocal()
        try:
            row = db.query(ExfiltrationDetectionAlert).filter_by(alert_id=alert_id).first()
            return row.alert_json if row else None
        finally:
            db.close()


exfiltration_detection_engine = DataExfiltrationDetectionEngine()
