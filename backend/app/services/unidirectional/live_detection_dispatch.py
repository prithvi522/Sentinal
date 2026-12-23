"""Bounded, provenance-checked handoff from live Feature 2 records to detectors."""
from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any, Callable


class LiveDetectionDispatcher:
    """Fan actual live Feature 2 observations into existing detector queues.

    Detection engines own their bounded queues and workers. This class validates
    provenance, suppresses recently repeated capture observation IDs, and
    reports handoff outcomes; it does not perform detection itself.
    """

    def __init__(self, subscribers: dict[str, Callable[[dict[str, Any], dict[str, Any]], bool | None]],
                 *, deduplication_capacity: int = 100_000) -> None:
        self._subscribers = dict(subscribers)
        self._deduplication_capacity = max(1, int(deduplication_capacity))
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()
        self._capture_session_id: str | None = None
        self._capture_active = False
        self._metrics = self._empty_metrics()

    def _empty_metrics(self) -> dict[str, Any]:
        return {
            "observations_seen": 0,
            "duplicate_observations_suppressed": 0,
            "rejected_missing_provenance": 0,
            "engines": {
                name: {"handoff_attempts": 0, "handoff_accepted": 0,
                      "handoff_not_accepted": 0, "dispatch_errors": 0}
                for name in self._subscribers
            },
        }

    def begin_capture(self, capture_session_id: str | None) -> None:
        if not capture_session_id:
            return
        with self._lock:
            self._seen.clear()
            self._capture_session_id = str(capture_session_id)
            self._capture_active = True
            self._metrics = self._empty_metrics()

    def end_capture(self, capture_session_id: str | None) -> None:
        with self._lock:
            session_id = str(capture_session_id or self._capture_session_id or "")
            if session_id and self._capture_session_id == session_id:
                self._capture_active = False
                self._seen.clear()

    def dispatch(self, packet: dict[str, Any], feature_record: dict[str, Any] | None,
                 *, engine_packets: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
        packet = dict(packet)
        feature = dict(feature_record) if isinstance(feature_record, dict) else None
        capture_id = str(packet.get("capture_id") or "")
        observation_id = str(packet.get("live_observation_id") or "")
        origin = str(packet.get("origin") or "").strip().lower().replace("-", "_")
        valid_provenance = (
            bool(capture_id)
            and packet.get("source_provenance") == "LIVE_CAPTURE"
            and feature is not None
            and feature.get("source_provenance") == "LIVE_CAPTURE"
            and feature.get("observation_classification") == "LIVE_CAPTURE"
            and str(feature.get("capture_id") or capture_id) == capture_id
            and bool(observation_id)
            and observation_id.startswith(f"{capture_id}:")
            and packet.get("simulated") is not True
            and origin not in {"demo", "demo_feed", "demo_simulation", "attack_simulator", "sih_demo", "sih_benchmark", "simulated"}
        )
        if not valid_provenance:
            with self._lock:
                self._metrics["rejected_missing_provenance"] += 1
            return {"accepted": False, "reason": "LIVE_CAPTURE Feature 2 provenance and observation ID are required."}

        with self._lock:
            if self._capture_session_id != capture_id:
                self._seen.clear()
                self._capture_session_id = capture_id
                self._capture_active = True
                self._metrics = self._empty_metrics()
            if observation_id in self._seen:
                self._metrics["duplicate_observations_suppressed"] += 1
                return {"accepted": False, "duplicate": True, "observation_id": observation_id}
            self._seen[observation_id] = None
            if len(self._seen) > self._deduplication_capacity:
                self._seen.popitem(last=False)
            self._metrics["observations_seen"] += 1
        accepted: dict[str, bool | None] = {}
        for name, submit in self._subscribers.items():
            try:
                engine_packet = (engine_packets or {}).get(name, packet)
                submitted = submit(dict(engine_packet), dict(feature))
                if submitted is None:
                    accepted[name] = None
                    continue
                accepted[name] = bool(submitted)
                with self._lock:
                    self._metrics["engines"][name]["handoff_attempts"] += 1
            except Exception:
                accepted[name] = False
                with self._lock:
                    self._metrics["engines"][name]["handoff_attempts"] += 1
                    self._metrics["engines"][name]["dispatch_errors"] += 1
            if accepted[name] is None:
                continue
            with self._lock:
                key = "handoff_accepted" if accepted[name] else "handoff_not_accepted"
                self._metrics["engines"][name][key] += 1
        return {"accepted": any(value is True for value in accepted.values()),
                "observation_id": observation_id, "engines": accepted}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "capture_session_id": self._capture_session_id,
                "capture_active": self._capture_active,
                "deduplication_capacity": self._deduplication_capacity,
                "observations_seen": self._metrics["observations_seen"],
                "duplicate_observations_suppressed": self._metrics["duplicate_observations_suppressed"],
                "rejected_missing_provenance": self._metrics["rejected_missing_provenance"],
                "engines": {name: dict(values) for name, values in self._metrics["engines"].items()},
            }


__all__ = ["LiveDetectionDispatcher"]


from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.recon_detection import recon_detection_engine
from app.services.unidirectional.botnet_detection import botnet_detection_engine
from app.services.unidirectional.dns_detection import dns_detection_engine
from app.services.unidirectional.encrypted_traffic import encrypted_traffic_engine
from app.services.unidirectional.exfiltration_detection import exfiltration_detection_engine
from app.services.sih_threat_intelligence import sih_threat_intelligence


def _live_source_matches(engine: Any, capture_id: str | None) -> bool:
    if not capture_id:
        return False
    active_sources = getattr(engine, "_active_sources", None)
    if active_sources is not None:
        if "LIVE_SENSOR" not in active_sources:
            return False
        run = getattr(engine, "_source_states", {}).get("LIVE_SENSOR")
        return bool(run is not None and getattr(run, "capture_id", None) == capture_id)
    run = getattr(engine, "_runs", {}).get("LIVE_SENSOR")
    if run is None:
        return False
    run_capture_id = run.get("capture_id") if isinstance(run, dict) else getattr(run, "capture_id", None)
    return run_capture_id == capture_id


def _submit_if_live(engine: Any, submit: Callable, packet: dict[str, Any], feature: dict[str, Any], *args, **kwargs):
    if not _live_source_matches(engine, packet.get("capture_id")):
        return None
    return submit(packet, *args, feature_record=feature, **kwargs)


live_detection_dispatcher = LiveDetectionDispatcher({
    "feature_10": lambda packet, feature: sih_threat_intelligence.submit_live_record_threadsafe(packet, feature),
    "feature_3": lambda packet, feature: _submit_if_live(
        ddos_detection_engine, ddos_detection_engine.submit_packet_threadsafe, packet, feature,
    ),
    "feature_4": lambda packet, feature: _submit_if_live(
        recon_detection_engine, recon_detection_engine.submit_packet_threadsafe, packet, feature, "LIVE_SENSOR",
    ),
    "feature_5": lambda packet, feature: _submit_if_live(
        botnet_detection_engine, botnet_detection_engine.submit_packet_threadsafe, packet, feature,
        "LIVE_SENSOR", capture_id=packet.get("capture_id"),
    ),
    "feature_6": lambda packet, feature: _submit_if_live(
        dns_detection_engine, dns_detection_engine.submit_packet_threadsafe, packet, feature,
        "LIVE_SENSOR", capture_id=packet.get("capture_id"),
    ),
    "feature_7": lambda packet, feature: _submit_if_live(
        encrypted_traffic_engine, encrypted_traffic_engine.submit_packet_threadsafe, packet, feature,
        "LIVE_SENSOR", capture_id=packet.get("capture_id"),
    ),
    "feature_8": lambda packet, feature: _submit_if_live(
        exfiltration_detection_engine, exfiltration_detection_engine.submit_packet_threadsafe, packet, feature,
        "LIVE_SENSOR", capture_id=packet.get("capture_id"),
    ),
})

__all__.append("live_detection_dispatcher")
