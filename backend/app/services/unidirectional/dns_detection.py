"""Bounded, passive DNS metadata analysis for DGA and tunnelling indicators."""
from __future__ import annotations

import asyncio
import bisect
import hashlib
import heapq
import ipaddress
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
from app.models.dns_detection import DnsDetectionAlert, DnsDetectionConfig
from app.schemas.dns_detection import DnsDetectionConfiguration


DETECTOR_VERSION = "sih26145-dga-dns-1.0.0"
SOURCE_TYPES = frozenset({"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"})
SIMULATED_ORIGINS = frozenset({"attack_simulator", "demo", "demo_feed", "demo_simulation", "sih_demo", "sih_benchmark", "simulated"})
MAX_QUEUE_CAPACITY = 10_000
MAX_EVIDENCE_FLOW_IDS = 2_000
MAX_HISTORY_PAGE_SIZE = 500


def parse_timestamp(value: Any) -> tuple[float, str] | None:
    """Parse a packet observation timestamp without substituting wall-clock time."""
    try:
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            epoch = float(value)
            if not math.isfinite(epoch):
                return None
            parsed = datetime.fromtimestamp(epoch, timezone.utc)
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


def normalize_dns_name(value: Any) -> dict[str, Any]:
    """Normalize a visible DNS name while returning explicit invalid/unavailable states."""
    if value is None:
        return {"status": "UNAVAILABLE", "original": None, "normalized": None, "error": "query name was not present"}
    original = str(value)
    candidate = original[:-1] if original.endswith(".") else original
    if not candidate:
        return {"status": "INVALID", "original": original, "normalized": None, "error": "query name is empty"}
    labels = candidate.split(".")
    if any(not label for label in labels):
        return {"status": "INVALID", "original": original, "normalized": None, "error": "DNS name contains an empty label"}
    encoded: list[str] = []
    try:
        for label in labels:
            ascii_label = label.encode("idna").decode("ascii").lower()
            raw = ascii_label.encode("ascii")
            if not raw or len(raw) > 63:
                raise ValueError("DNS label must contain between 1 and 63 octets")
            if any(byte < 0x21 or byte > 0x7e for byte in raw):
                raise ValueError("DNS label contains a non-printable octet")
            encoded.append(ascii_label)
    except (UnicodeError, ValueError) as exc:
        return {"status": "INVALID", "original": original, "normalized": None, "error": str(exc)}
    normalized = ".".join(encoded)
    if len(normalized.encode("ascii")) > 253:
        return {"status": "INVALID", "original": original, "normalized": None, "error": "DNS query name exceeds 253 octets"}
    return {"status": "VALID", "original": original, "normalized": normalized, "error": None}


def shannon_entropy(value: str) -> float | None:
    if not value:
        return None
    counts = Counter(value.lower())
    size = len(value)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


def character_ngrams(value: str, n: int) -> Counter[str]:
    if n not in (2, 3):
        raise ValueError("only character bigrams and trigrams are supported")
    text = value.lower()
    return Counter(text[index:index + n] for index in range(max(0, len(text) - n + 1)))


def _domain_parts(name: str) -> tuple[str, str]:
    labels = name.split(".")
    # This intentionally uses the final two labels as a grouping key. It is not
    # a public-suffix/registrable-domain calculation and is surfaced as such.
    base = ".".join(labels[-2:]) if len(labels) >= 2 else name
    subdomain = ".".join(labels[:-2]) if len(labels) > 2 else ""
    return base, subdomain


def _categorical_entropy(counts: Counter[str]) -> float | None:
    total = sum(counts.values())
    if not total:
        return None
    return -sum((count / total) * math.log2(count / total) for count in counts.values() if count)


def _new_metrics() -> dict[str, Any]:
    return {
        "packets_received": 0, "packets_processed": 0, "dns_candidate_packets": 0,
        "dns_queries": 0, "dns_responses_observed": 0, "malformed_dns_packets": 0,
        "invalid_query_names": 0, "empty_question_packets": 0, "dns_query_anomaly_observations": 0,
        "missing_packet_timestamps": 0,
        "missing_endpoint_observations": 0, "out_of_order_timestamps": 0,
        "duplicate_timestamps": 0, "late_observations_excluded": 0,
        "queue_drops": 0, "observation_capacity_drops": 0, "processing_errors": 0,
        "observations_expired": 0,
        "last_processing_error": None, "alerts_generated": 0, "alerts_updated": 0,
        "queue_depth_peak": 0, "last_packet_timestamp": None, "last_alert_timestamp": None,
        "last_metrics_published_at": None, "encrypted_dns_candidates": {"dns_over_tls": 0, "https_or_quic": 0},
        "query_type_counts": {}, "worker_latency_ms_total": 0.0,
        "worker_latency_ms_max": 0.0, "worker_latency_count": 0,
        "dga_feature_latency_ms_total": 0.0, "dga_feature_latency_ms_max": 0.0, "dga_feature_latency_count": 0,
        "tunnelling_feature_latency_ms_total": 0.0, "tunnelling_feature_latency_ms_max": 0.0,
        "tunnelling_feature_latency_count": 0,
        "alert_generation_latency_ms_total": 0.0, "alert_generation_latency_ms_max": 0.0,
        "alert_generation_count": 0, "alert_publication_duration_ms_total": 0.0,
        "alert_publication_duration_ms_max": 0.0, "alert_publication_count": 0,
    }


class DnsDetectionEngine:
    """One queue worker; bounded, provenance-separated state per explicitly started source."""

    def __init__(self, *, queue_capacity: int = MAX_QUEUE_CAPACITY) -> None:
        self.queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_capacity)
        self.queue_capacity = queue_capacity
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._worker_task: asyncio.Task | None = None
        self._runs: dict[str, dict[str, Any]] = {}
        self._latest: dict[str, dict[str, Any]] = {}
        self._broadcaster = None

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def load_configuration() -> tuple[DnsDetectionConfiguration | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(DnsDetectionConfig, 1)
            if row is None:
                return None, None, ["DNS detection configuration has not been saved by an administrator."]
            try:
                return DnsDetectionConfiguration.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                errors = [
                    f"{'.'.join(str(part) for part in item.get('loc', ())) or 'configuration'}: {item['msg']}"
                    for item in exc.errors()
                ]
                return None, row.version, errors
        except Exception as exc:
            return None, None, [f"DNS configuration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(payload: DnsDetectionConfiguration, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(DnsDetectionConfig, 1)
            version = row.version + 1 if row else 1
            values = payload.model_dump(mode="json")
            if row is None:
                db.add(DnsDetectionConfig(id=1, version=version, payload=values, updated_by=updated_by))
            else:
                row.version = version
                row.payload = values
                row.updated_by = updated_by
                row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            DnsDetectionEngine._trim_alerts(db, payload.maximum_retained_alerts)
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def start_source(self, source_type: str, source_run_id: str | None = None, capture_id: str | None = None) -> dict[str, Any]:
        source_type = str(source_type).upper()
        if source_type not in SOURCE_TYPES:
            raise ValueError("Only explicit LIVE_SENSOR, PCAP_REPLAY, or HISTORICAL_CAPTURE actions can start DNS analysis")
        if source_type in self._runs:
            return {"started": False, "source_type": source_type, "reason": "A DNS analysis run for this source is already active."}
        from app.services.unidirectional import ingestion
        if ingestion.DNS is None or ingestion.DNSQR is None:
            return {"started": False, "source_type": source_type,
                    "reason": ingestion.PARSER_INITIALIZATION_ERROR or "Scapy DNS parser components are unavailable."}
        config, version, errors = self.load_configuration()
        if config is None or version is None:
            return {"started": False, "source_type": source_type, "reason": "; ".join(errors)}
        if not config.enabled:
            return {"started": False, "source_type": source_type, "reason": "DNS detection is disabled in administrator configuration."}
        run_id = str(source_run_id or uuid.uuid4().hex)
        run = {
            "source_type": source_type, "source_run_id": run_id, "capture_id": capture_id,
            "configuration": config, "configuration_version": version, "active": True,
            "sequence": 0, "watermark": None, "observations": OrderedDict(),
            "timestamp_counts": Counter(),
            "expiry_heap": [], "anomaly_observations": OrderedDict(), "anomaly_expiry_heap": [],
            "anomaly_events_by_source": {}, "domain_ref_counts": Counter(), "subdomain_ref_counts": Counter(),
            "source_ref_counts": Counter(),
            "source_events": {}, "domain_events": {}, "tunnel_events": {},
            "last_alerts": OrderedDict(), "incident_numbers": Counter(), "alerts": deque(maxlen=250),
            "last_alert_published_packet": 0, "dirty_alerts": OrderedDict(),
            "query_names": OrderedDict(), "subdomains": OrderedDict(), "unique_sources": OrderedDict(),
            "metrics": _new_metrics(), "latest_observations": deque(maxlen=250),
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        self._runs[source_type] = run
        self._latest[source_type] = run
        if self._worker_task is None or self._worker_task.done():
            self._loop = asyncio.get_running_loop()
            self._wake_event = asyncio.Event()
            self._worker_task = asyncio.create_task(self._worker(), name="sih26145-dns-detection-worker")
        return {"started": True, "source_type": source_type, "source_run_id": run_id, "capture_id": capture_id, "configuration_version": version}

    def _enqueue(self, packet: dict[str, Any], source_type: str, capture_id: str | None = None,
                 feature_record: dict[str, Any] | None = None) -> bool:
        run = self._runs.get(source_type)
        if run is None or self._worker_task is None or self._loop is None or self._wake_event is None:
            return False
        origin = str(packet.get("origin") or "").strip().lower().replace("-", "_")
        if packet.get("simulated") is True or origin in SIMULATED_ORIGINS:
            return False
        run["metrics"]["packets_received"] += 1
        try:
            self.queue.put_nowait({"packet": dict(packet),
                                   "feature_record": dict(feature_record) if isinstance(feature_record, dict) else None,
                                   "source_type": source_type, "capture_id": capture_id or packet.get("capture_id"),
                                   "enqueued": time.perf_counter()})
            run["metrics"]["queue_depth_peak"] = max(run["metrics"]["queue_depth_peak"], self.queue.qsize())
            self._loop.call_soon_threadsafe(self._wake_event.set)
            return True
        except (queue.Full, RuntimeError):
            run["metrics"]["queue_drops"] += 1
            return False

    async def submit_packet(self, packet: dict[str, Any], source_type: str, *, capture_id: str | None = None) -> bool:
        return self._enqueue(packet, str(source_type).upper(), capture_id)

    def submit_packet_threadsafe(self, packet: dict[str, Any], source_type: str = "LIVE_SENSOR", *,
                                 capture_id: str | None = None,
                                 feature_record: dict[str, Any] | None = None) -> bool:
        return self._enqueue(packet, str(source_type).upper(), capture_id, feature_record)

    async def _worker(self) -> None:
        assert self._wake_event is not None
        wake = self._wake_event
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
                started = time.perf_counter()
                await self._process_packet(item)
                run = self._runs.get(item["source_type"])
                if run:
                    elapsed = max(0.0, (time.perf_counter() - started) * 1000)
                    run["metrics"]["worker_latency_ms_total"] += elapsed
                    run["metrics"]["worker_latency_ms_max"] = max(run["metrics"]["worker_latency_ms_max"], elapsed)
                    run["metrics"]["worker_latency_count"] += 1
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run = self._runs.get(item["source_type"])
                if run:
                    run["metrics"]["processing_errors"] += 1
                    run["metrics"]["last_processing_error"] = f"{type(exc).__name__}: {exc}"[:300]
            finally:
                self.queue.task_done()

    @staticmethod
    def _window(events: list[tuple[float, int, dict[str, Any]]], now: float, seconds: int) -> list[dict[str, Any]]:
        first = bisect.bisect_left(events, (now - seconds, -1, {}), key=lambda item: (item[0], item[1]))
        return [item[2] for item in events[first:] if item[0] <= now]

    @staticmethod
    def _append_event(events: list[tuple[float, int, dict[str, Any]]], event: dict[str, Any]) -> None:
        bisect.insort(events, (event["timestamp_epoch"], event["sequence"], event), key=lambda item: (item[0], item[1]))

    def _remove_oldest(self, run: dict[str, Any]) -> None:
        observations = run["observations"]
        anomalies = run["anomaly_observations"]
        if len(observations) + len(anomalies) < run["configuration"].maximum_retained_observations:
            return
        normal_sequence = next(iter(observations), None)
        anomaly_sequence = next(iter(anomalies), None)
        if anomaly_sequence is not None and (normal_sequence is None or anomaly_sequence < normal_sequence):
            old = anomalies.pop(anomaly_sequence)
            DnsDetectionEngine._evict_anomaly(run, old)
            run["metrics"]["observation_capacity_drops"] += 1
            return
        _, old = observations.popitem(last=False)
        run["metrics"]["observation_capacity_drops"] += 1
        self._evict_observation(run, old)

    @staticmethod
    def _evict_observation(run: dict[str, Any], old: dict[str, Any]) -> None:
        run["timestamp_counts"][old["timestamp_epoch"]] -= 1
        if run["timestamp_counts"][old["timestamp_epoch"]] <= 0:
            run["timestamp_counts"].pop(old["timestamp_epoch"], None)
        for key, mapping in ((old["source_ip"], run["source_events"]),
                             ((old["source_ip"], old["domain"]), run["domain_events"]),
                             ((old["source_ip"], old["base_domain"]), run["tunnel_events"])):
            events = mapping.get(key, [])
            pair = (old["timestamp_epoch"], old["sequence"])
            index = bisect.bisect_left(events, pair, key=lambda item: (item[0], item[1]))
            if index < len(events) and events[index][1] == old["sequence"]:
                events.pop(index)
            if not events:
                mapping.pop(key, None)
        for key, mapping, references in ((old["domain"], run["query_names"], run["domain_ref_counts"]),
                                         (old["subdomain"], run["subdomains"], run["subdomain_ref_counts"]),
                                         (old["source_ip"], run["unique_sources"], run["source_ref_counts"])):
            references[key] -= 1
            if references[key] <= 0:
                references.pop(key, None)
                mapping.pop(key, None)

    def _expire_old_observations(self, run: dict[str, Any]) -> None:
        watermark = run["watermark"]
        if watermark is None:
            return
        cutoff = watermark - max(run["configuration"].observation_windows_seconds)
        heap = run["expiry_heap"]
        while heap and heap[0][0] < cutoff:
            _, sequence = heapq.heappop(heap)
            observations = run["observations"]
            event = observations.pop(sequence, None)
            if event is not None:
                self._evict_observation(run, event)
                run["metrics"]["observations_expired"] += 1
        anomaly_heap = run["anomaly_expiry_heap"]
        while anomaly_heap and anomaly_heap[0][0] < cutoff:
            _, sequence = heapq.heappop(anomaly_heap)
            event = run["anomaly_observations"].pop(sequence, None)
            if event is not None:
                self._evict_anomaly(run, event)
                run["metrics"]["observations_expired"] += 1

    @staticmethod
    def _evict_anomaly(run: dict[str, Any], event: dict[str, Any]) -> None:
        source_events = run["anomaly_events_by_source"].get(event["source_ip"], [])
        key = (event["timestamp_epoch"], event["sequence"])
        index = bisect.bisect_left(source_events, key, key=lambda item: (item[0], item[1]))
        if index < len(source_events) and source_events[index][1] == event["sequence"]:
            source_events.pop(index)
        if not source_events:
            run["anomaly_events_by_source"].pop(event["source_ip"], None)

    async def _record_anomaly(self, run: dict[str, Any], packet: dict[str, Any], capture_id: str | None,
                              anomaly_type: str, reason: str | None, domain: str | None = None,
                              query_type: Any = None) -> dict[str, Any] | None:
        parsed = parse_timestamp(packet.get("timestamp", packet.get("timestamp_iso", packet.get("time"))))
        try:
            source = str(ipaddress.ip_address(str(packet.get("source_ip", packet.get("source")))))
            resolver = str(ipaddress.ip_address(str(packet.get("destination_ip", packet.get("destination")))))
        except (ValueError, TypeError):
            return None
        if parsed is None:
            return None
        run["sequence"] += 1
        epoch, timestamp = parsed
        event = {
            "sequence": run["sequence"], "timestamp_epoch": epoch, "timestamp": timestamp,
            "source_type": run["source_type"], "source_run_id": run["source_run_id"],
            "capture_id": capture_id, "source_ip": source, "resolver_ip": resolver,
            "domain": domain, "query_type": query_type, "anomaly_type": anomaly_type,
            "reason": reason, "flow_id": packet.get("flow_id"),
        }
        run["watermark"] = epoch if run["watermark"] is None else max(run["watermark"], epoch)
        self._expire_old_observations(run)
        self._remove_oldest(run)
        run["anomaly_observations"][event["sequence"]] = event
        heapq.heappush(run["anomaly_expiry_heap"], (epoch, event["sequence"]))
        if len(run["anomaly_expiry_heap"]) > run["configuration"].maximum_retained_observations * 2:
            run["anomaly_expiry_heap"] = [(item["timestamp_epoch"], item["sequence"]) for item in run["anomaly_observations"].values()]
            heapq.heapify(run["anomaly_expiry_heap"])
        self._append_event(run["anomaly_events_by_source"].setdefault(source, []), event)
        run["metrics"]["dns_query_anomaly_observations"] += 1
        await self._evaluate_query_anomaly(run, event)
        return event

    async def _evaluate_query_anomaly(self, run: dict[str, Any], event: dict[str, Any]) -> None:
        config = run["configuration"]
        if not config.query_anomaly_enabled:
            return
        thresholds = {
            "MALFORMED_DNS_PACKET": config.query_anomaly_minimum_malformed_packets,
            "INVALID_QUERY_NAME": config.query_anomaly_minimum_invalid_query_names,
            "EMPTY_DNS_QUESTION": config.query_anomaly_minimum_empty_questions,
        }
        for seconds in config.observation_windows_seconds:
            events = self._window(run["anomaly_events_by_source"].get(event["source_ip"], []), run["watermark"], seconds)
            matching = [item for item in events if item["anomaly_type"] == event["anomaly_type"]]
            threshold = thresholds.get(event["anomaly_type"])
            if threshold is None or len(matching) < threshold:
                continue
            identity = ("DNS_QUERY_ANOMALY", event["source_ip"], event["anomaly_type"], seconds)
            counts = Counter(item["anomaly_type"] for item in events)
            evidence = {
                "anomaly_type": event["anomaly_type"], "reason": event.get("reason"),
                "anomaly_count_in_window": len(matching), "configured_threshold": threshold,
                "anomaly_counts_by_type": dict(counts), "window": self._rate(events, seconds),
                "resolver_destination_ip": event["resolver_ip"],
                "flow_ids": self._flow_ids(matching), "flow_references_total": self._flow_count(matching),
                "flow_references_truncated": self._flow_count(matching) > MAX_EVIDENCE_FLOW_IDS,
                "observed_timestamps": [item["timestamp"] for item in matching[-100:]],
            }
            await self._emit_alert(
                run, identity, event, seconds, config.query_anomaly_minimum_severity,
                1, 1, evidence,
            )

    @staticmethod
    def _char_features(name: str, events: list[dict[str, Any]], ngram_sizes: list[int],
                       ngram_corpus_events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        labels = name.split(".")
        text = "".join(labels).lower()
        counts = Counter(text)
        length = len(text)
        alpha_count = sum(char.isalpha() for char in text)
        digit_count = sum(char.isdigit() for char in text)
        vowels = sum(char in "aeiou" for char in text)
        consonants = sum(char.isalpha() and char not in "aeiou" for char in text)
        bigrams = character_ngrams(text, 2)
        trigrams = character_ngrams(text, 3)
        ngrams = {str(size): character_ngrams(text, size) for size in ngram_sizes}
        corpus = Counter()
        for item in ngram_corpus_events if ngram_corpus_events is not None else events:
            observed_text = "".join(item["domain"].split("."))
            for size in ngram_sizes:
                corpus.update(character_ngrams(observed_text, size))
        total_grams = sum(sum(grams.values()) for grams in ngrams.values())
        rare_count = sum(count for grams in ngrams.values() for gram, count in grams.items() if corpus[gram] <= 1)
        max_consonant_run = max((len(part) for part in __import__("re").findall(r"[^aeiou0-9]+", text)), default=0)
        return {
            "domain_length": len(name), "labels": labels, "label_count": len(labels),
            "maximum_label_length": max(map(len, labels), default=0),
            "average_label_length": (sum(map(len, labels)) / len(labels)) if labels else None,
            "maximum_subdomain_length": max((len(label) for label in labels[:-1]), default=0),
            "numeric_label_ratio": sum(label.isdigit() for label in labels) / len(labels) if labels else 0.0,
            "digit_count": digit_count, "unique_character_count": len(counts),
            "character_frequency": dict(counts), "character_entropy_bits": shannon_entropy(text),
            "digit_ratio": digit_count / length if length else 0.0,
            "alphabetic_ratio": alpha_count / length if length else 0.0,
            "vowel_ratio": vowels / alpha_count if alpha_count else 0.0,
            "consonant_ratio": consonants / alpha_count if alpha_count else 0.0,
            "maximum_consonant_run": max_consonant_run,
            "bigrams": dict(bigrams), "trigrams": dict(trigrams),
            "rare_trigram_ratio": rare_count / total_grams if total_grams else 0.0,
            "configured_ngram_sizes": list(ngram_sizes),
            "configured_ngram_frequencies": {size: dict(grams) for size, grams in ngrams.items()},
            "rare_ngram_ratio": rare_count / total_grams if total_grams else 0.0,
            "ngram_observation_count": len(events),
        }

    @staticmethod
    def _rate(events: list[dict[str, Any]], window_seconds: int) -> dict[str, Any]:
        times = sorted(event["timestamp_epoch"] for event in events)
        span = times[-1] - times[0] if len(times) > 1 else 0.0
        intervals = [right - left for left, right in zip(times, times[1:])]
        mean_interval = statistics.fmean(intervals) if intervals else None
        interval_cv = (statistics.pstdev(intervals) / mean_interval) if mean_interval and mean_interval > 0 else None
        return {
            "query_count": len(events),
            "timestamp_source": "packet capture timestamp (UTC); PCAP replay speed is excluded",
            "observation_span_seconds": span if len(times) > 1 else None,
            "queries_per_second_observed_span": (len(events) / span) if span > 0 else None,
            "queries_per_second_window": len(events) / window_seconds if window_seconds > 0 else None,
            "rate_window_seconds": window_seconds,
            "rate_semantics": "observed queries in the timestamp-anchored sliding window divided by its configured duration",
            "duplicate_timestamp_count": sum(1 for a, b in zip(times, times[1:]) if a == b),
            "mean_interarrival_seconds": mean_interval,
            "interarrival_coefficient_of_variation": interval_cv,
        }

    def _insert_observation(self, run: dict[str, Any], event: dict[str, Any]) -> None:
        self._expire_old_observations(run)
        self._remove_oldest(run)
        for key, mapping in ((event["source_ip"], run["source_events"]),
                             ((event["source_ip"], event["domain"]), run["domain_events"]),
                             ((event["source_ip"], event["base_domain"]), run["tunnel_events"])):
            events = mapping.setdefault(key, [])
            self._append_event(events, event)
        run["observations"][event["sequence"]] = event
        heapq.heappush(run["expiry_heap"], (event["timestamp_epoch"], event["sequence"]))
        if len(run["expiry_heap"]) > run["configuration"].maximum_retained_observations * 2:
            run["expiry_heap"] = [(item["timestamp_epoch"], item["sequence"]) for item in run["observations"].values()]
            heapq.heapify(run["expiry_heap"])
        run["timestamp_counts"][event["timestamp_epoch"]] += 1
        for key, target in ((event["domain"], run["query_names"]), (event["subdomain"], run["subdomains"]),
                            (event["source_ip"], run["unique_sources"])):
            target[key] = None
            target.move_to_end(key)
        run["domain_ref_counts"][event["domain"]] += 1
        run["subdomain_ref_counts"][event["subdomain"]] += 1
        run["source_ref_counts"][event["source_ip"]] += 1

    @staticmethod
    def _source_window(run: dict[str, Any], source_ip: str, now: float, seconds: int) -> list[dict[str, Any]]:
        return DnsDetectionEngine._window(run["source_events"].get(source_ip, []), now, seconds)

    async def _process_packet(self, item: dict[str, Any]) -> None:
        run = self._runs.get(item["source_type"])
        if run is None:
            return
        packet = item["packet"]
        metrics = run["metrics"]
        metrics["packets_processed"] += 1
        metadata = packet.get("dns_packet_metadata")
        if not isinstance(metadata, dict) or not metadata.get("candidate"):
            encrypted_candidate = packet.get("encrypted_dns_candidate") or (metadata or {}).get("encrypted_candidate")
            if encrypted_candidate in {"DNS_OVER_TLS", "HTTPS_OR_QUIC"}:
                key = "dns_over_tls" if encrypted_candidate == "DNS_OVER_TLS" else "https_or_quic"
                metrics["encrypted_dns_candidates"][key] += 1
            await self._publish_metrics_if_due(run)
            return
        metrics["dns_candidate_packets"] += 1
        parse_status = str(metadata.get("parse_status") or "INSUFFICIENT_DATA").upper()
        message_type = str(metadata.get("message_type") or "UNKNOWN").upper()
        if parse_status == "MALFORMED":
            metrics["malformed_dns_packets"] += 1
            if message_type == "QUERY":
                await self._record_anomaly(
                    run, packet, item["capture_id"], "MALFORMED_DNS_PACKET", metadata.get("reason"),
                )
        queries = metadata.get("questions") or []
        if not isinstance(queries, list):
            queries = []
        if message_type == "RESPONSE":
            metrics["dns_responses_observed"] += 1
        if not queries:
            if message_type == "QUERY" and parse_status == "PARSED":
                metrics["empty_question_packets"] += 1
                await self._record_anomaly(
                    run, packet, item["capture_id"], "EMPTY_DNS_QUESTION",
                    metadata.get("reason") or "DNS query has no question section",
                )
            run["latest_observations"].appendleft({
                "source_type": run["source_type"], "capture_id": item["capture_id"],
                "timestamp": packet.get("timestamp"), "parse_status": parse_status,
                "message_type": message_type, "response_code": metadata.get("response_code"),
                "query_name_status": "UNAVAILABLE", "reason": metadata.get("reason"),
            })
        for query in queries:
            if not isinstance(query, dict):
                continue
            normalized = normalize_dns_name(query.get("name"))
            timestamp_value = packet.get("timestamp", packet.get("timestamp_iso", packet.get("time")))
            parsed = parse_timestamp(timestamp_value)
            if parsed is None:
                metrics["missing_packet_timestamps"] += 1
            source = packet.get("source_ip", packet.get("source"))
            resolver = packet.get("destination_ip", packet.get("destination"))
            try:
                source = str(ipaddress.ip_address(str(source))) if source else None
                resolver = str(ipaddress.ip_address(str(resolver))) if resolver else None
            except ValueError:
                source = resolver = None
            if not source or not resolver:
                metrics["missing_endpoint_observations"] += 1
            latest = {
                "source_type": run["source_type"], "capture_id": item["capture_id"],
                "timestamp": parsed[1] if parsed else None, "timestamp_source": "packet capture timestamp",
                "source_ip": source, "resolver_ip": resolver,
                "source_port": packet.get("source_port"), "destination_port": packet.get("destination_port"),
                "transport_protocol": metadata.get("transport_protocol") or packet.get("transport_protocol"),
                "message_type": message_type, "query_name_status": normalized["status"],
                "original_name": normalized["original"], "domain": normalized["normalized"],
                "query_type": query.get("qtype"), "query_class": query.get("qclass"),
                "transaction_id": metadata.get("transaction_id"), "dns_parse_status": parse_status,
                "response_code": metadata.get("response_code") if message_type == "RESPONSE" else None,
                "flow_id": packet.get("flow_id"), "packet_size_bytes": packet.get("packet_size_bytes"),
            }
            if normalized["status"] != "VALID":
                metrics["invalid_query_names"] += 1
                latest["reason"] = normalized["error"]
                await self._record_anomaly(
                    run, packet, item["capture_id"], "INVALID_QUERY_NAME", normalized["error"],
                    domain=normalized.get("original"), query_type=query.get("qtype"),
                )
                run["latest_observations"].appendleft(latest)
                continue
            if message_type != "QUERY":
                run["latest_observations"].appendleft(latest)
                continue
            if parsed is None or source is None or resolver is None:
                run["latest_observations"].appendleft(latest)
                continue
            epoch, timestamp_iso = parsed
            metrics["dns_queries"] += 1
            run["sequence"] += 1
            previous_watermark = run["watermark"]
            if previous_watermark is not None and epoch < previous_watermark:
                metrics["out_of_order_timestamps"] += 1
                maximum_window = max(run["configuration"].observation_windows_seconds)
                if epoch < previous_watermark - maximum_window:
                    metrics["late_observations_excluded"] += 1
                    run["latest_observations"].appendleft(latest)
                    continue
            if run["timestamp_counts"].get(epoch, 0) > 0:
                metrics["duplicate_timestamps"] += 1
            run["watermark"] = epoch if previous_watermark is None else max(previous_watermark, epoch)
            base_domain, subdomain = _domain_parts(normalized["normalized"])
            event = {
                "sequence": run["sequence"], "timestamp_epoch": epoch, "timestamp": timestamp_iso,
                "source_type": run["source_type"], "source_run_id": run["source_run_id"],
                "capture_id": item["capture_id"], "source_ip": source, "resolver_ip": resolver,
                "domain": normalized["normalized"], "original_name": normalized["original"],
                "base_domain": base_domain, "subdomain": subdomain,
                "query_type": query.get("qtype"), "query_class": query.get("qclass"),
                "transaction_id": metadata.get("transaction_id"),
                "transport_protocol": metadata.get("transport_protocol") or packet.get("transport_protocol"),
                "packet_size_bytes": packet.get("packet_size_bytes"),
                "flow_id": packet.get("flow_id"), "packet_number": packet.get("packet_number"),
            }
            self._insert_observation(run, event)
            metrics["last_packet_timestamp"] = timestamp_iso
            qtype = str(query.get("qtype", "UNKNOWN"))
            metrics["query_type_counts"][qtype] = metrics["query_type_counts"].get(qtype, 0) + 1
            latest.update({"timestamp": timestamp_iso, "source_ip": source, "resolver_ip": resolver,
                           "domain": normalized["normalized"], "base_domain": base_domain, "subdomain": subdomain})
            run["latest_observations"].appendleft(latest)
            for window in run["configuration"].observation_windows_seconds:
                await self._evaluate_window(run, event, window)
        await self._publish_metrics_if_due(run)

    async def _publish_metrics_if_due(self, run: dict[str, Any]) -> None:
        interval = run["configuration"].metrics_publish_interval_packets
        packets = run["metrics"]["packets_processed"]
        if packets == 0 or packets % interval:
            return
        run["metrics"]["last_metrics_published_at"] = datetime.now(timezone.utc).isoformat()
        if self._broadcaster is not None:
            try:
                await self._broadcaster({
                    "type": "dns_detection_metrics", "channel": "unidirectional_alert",
                    "payload": self._source_status(run),
                })
            except Exception:
                pass
        if run["dirty_alerts"]:
            await asyncio.to_thread(self._flush_alert_updates, run)

    @staticmethod
    def _flush_alert_updates(run: dict[str, Any]) -> None:
        dirty_alerts = run["dirty_alerts"]
        for identity, prior in list(dirty_alerts.items()):
            DnsDetectionEngine._persist_alert(
                prior["alert"], prior["dedupe_key"], run["configuration"].maximum_retained_alerts,
            )
            dirty_alerts.pop(identity, None)

    async def _evaluate_window(self, run: dict[str, Any], event: dict[str, Any], seconds: int) -> None:
        config = run["configuration"]
        now = run["watermark"]
        source_events = self._window(run["source_events"].get(event["source_ip"], []), now, seconds)
        domain_events = self._window(run["domain_events"].get((event["source_ip"], event["domain"]), []), now, seconds)
        tunnel_events = self._window(run["tunnel_events"].get((event["source_ip"], event["base_domain"]), []), now, seconds)
        if len(source_events) < config.minimum_dns_queries:
            return
        dga_key = ("DGA_SUSPICIOUS_DOMAIN_INDICATOR", event["source_ip"], event["domain"], seconds)
        if config.dga_enabled and len(domain_events) >= config.minimum_dns_queries:
            feature_started = time.perf_counter()
            features = self._char_features(event["domain"], domain_events, config.ngram_sizes, source_events)
            checks = {
                "high_character_entropy": features["character_entropy_bits"] >= config.dga_entropy_threshold,
                "high_digit_ratio": features["digit_ratio"] >= config.dga_digit_ratio_threshold,
                "low_vowel_ratio": features["vowel_ratio"] <= config.dga_maximum_vowel_ratio,
                "rare_ngram_distribution": features["rare_ngram_ratio"] >= config.dga_rare_ngram_ratio_threshold,
                "long_label": features["maximum_label_length"] >= config.dga_minimum_label_length,
            }
            satisfied = [name for name, value in checks.items() if value]
            dga_latency = max(0.0, (time.perf_counter() - feature_started) * 1000)
            run["metrics"]["dga_feature_latency_ms_total"] += dga_latency
            run["metrics"]["dga_feature_latency_ms_max"] = max(run["metrics"]["dga_feature_latency_ms_max"], dga_latency)
            run["metrics"]["dga_feature_latency_count"] += 1
            if len(satisfied) >= config.dga_minimum_indicators:
                rate = self._rate(domain_events, seconds)
                resolver_counts = Counter(item["resolver_ip"] for item in domain_events)
                evidence = {"domain_features": features, "indicator_checks": checks, "matched_indicators": satisfied,
                           "minimum_indicators": config.dga_minimum_indicators, "window": rate,
                           "query_types": dict(Counter(str(item["query_type"]) for item in domain_events)),
                           "domain_query_count": len(domain_events), "resolver_query_counts": dict(resolver_counts),
                           "resolver_concentration": max(resolver_counts.values()) / len(domain_events),
                           "flow_ids": self._flow_ids(domain_events),
                           "flow_references_total": self._flow_count(domain_events),
                           "flow_references_truncated": self._flow_count(domain_events) > MAX_EVIDENCE_FLOW_IDS}
                await self._emit_alert(run, dga_key, event, seconds, config.dga_minimum_severity,
                                       len(satisfied), len(checks), evidence)
        tunnel_key = ("DNS_TUNNELLING_INDICATOR", event["source_ip"], event["base_domain"], seconds)
        if config.tunnelling_enabled and len(tunnel_events) >= config.minimum_dns_queries:
            feature_started = time.perf_counter()
            subdomains = {item["subdomain"] for item in tunnel_events if item["subdomain"]}
            query_names = {item["domain"] for item in tunnel_events}
            query_lengths = [len(item["domain"]) for item in tunnel_events]
            subdomain_labels = [label for item in tunnel_events for label in item["subdomain"].split(".") if label]
            label_entropies = [shannon_entropy(label) for label in subdomain_labels]
            label_entropies = [value for value in label_entropies if value is not None]
            rate = self._rate(tunnel_events, seconds)
            qtypes = Counter(str(item["query_type"]) for item in tunnel_events)
            resolver_counts = Counter(item["resolver_ip"] for item in source_events)
            txt_proportion = qtypes.get("16", 0) / len(tunnel_events) if tunnel_events else 0.0
            average_label_entropy = statistics.fmean(label_entropies) if label_entropies else None
            checks = {
                "long_label_observed": any(len(label) >= config.tunnelling_maximum_label_length for label in subdomain_labels),
                "long_query_observed": max(query_lengths, default=0) >= config.tunnelling_maximum_query_length,
                "unique_subdomain_count": len(subdomains) >= config.tunnelling_minimum_unique_subdomains,
                "query_rate_per_window": (rate["queries_per_second_window"] or 0) >= config.tunnelling_minimum_queries_per_second,
                "high_label_entropy": average_label_entropy is not None and average_label_entropy >= config.tunnelling_label_entropy_threshold,
                "high_txt_query_proportion": txt_proportion >= config.tunnelling_txt_query_proportion_threshold,
            }
            satisfied = [name for name, value in checks.items() if value]
            tunnel_latency = max(0.0, (time.perf_counter() - feature_started) * 1000)
            run["metrics"]["tunnelling_feature_latency_ms_total"] += tunnel_latency
            run["metrics"]["tunnelling_feature_latency_ms_max"] = max(run["metrics"]["tunnelling_feature_latency_ms_max"], tunnel_latency)
            run["metrics"]["tunnelling_feature_latency_count"] += 1
            if len(satisfied) >= config.tunnelling_minimum_indicators:
                evidence = {
                    "base_domain_grouping": "last_two_labels; not public-suffix aware",
                    "base_domain": event["base_domain"], "query_length_mean": statistics.fmean(query_lengths),
                    "query_length_maximum": max(query_lengths), "query_length_values": query_lengths[-100:],
                    "unique_query_name_count": len(query_names),
                    "unique_query_name_ratio": len(query_names) / len(tunnel_events),
                    "unique_subdomain_count": len(subdomains),
                    "subdomain_ratio": len(subdomains) / len(tunnel_events), "label_entropy_mean_bits": average_label_entropy,
                    "label_entropy_values_bits": label_entropies[-100:], "window": rate,
                    "query_type_counts": dict(qtypes), "txt_query_count": qtypes.get("16", 0),
                    "txt_query_proportion": txt_proportion,
                    "indicator_checks": checks, "matched_indicators": satisfied,
                    "minimum_indicators": config.tunnelling_minimum_indicators,
                    "resolver_concentration": max(resolver_counts.values()) / len(tunnel_events) if tunnel_events else None,
                    "resolver_destination_ip": max(resolver_counts, key=resolver_counts.get) if resolver_counts else None,
                    "source_resolver_query_counts": dict(resolver_counts),
                    "flow_ids": self._flow_ids(tunnel_events),
                    "flow_references_total": self._flow_count(tunnel_events),
                    "flow_references_truncated": self._flow_count(tunnel_events) > MAX_EVIDENCE_FLOW_IDS,
                }
                await self._emit_alert(run, tunnel_key, event, seconds, config.tunnelling_minimum_severity,
                                       len(satisfied), len(checks), evidence)

    @staticmethod
    def _flow_ids(events: list[dict[str, Any]]) -> list[str]:
        return list(dict.fromkeys(str(item["flow_id"]) for item in events if item.get("flow_id")))[:MAX_EVIDENCE_FLOW_IDS]

    @staticmethod
    def _flow_count(events: list[dict[str, Any]]) -> int:
        return len({str(item["flow_id"]) for item in events if item.get("flow_id")})

    async def _emit_alert(self, run: dict[str, Any], identity: tuple[Any, ...], event: dict[str, Any], seconds: int,
                          severity: str, matched: int, possible: int, evidence: dict[str, Any]) -> None:
        generation_started = time.perf_counter()
        config = run["configuration"]
        timestamp_epoch = event["timestamp_epoch"]
        prior = run["last_alerts"].get(identity)
        now_iso = event["timestamp"]
        update_existing = bool(prior and config.alert_cooldown_seconds > 0
                               and timestamp_epoch - prior["last_epoch"] < config.alert_cooldown_seconds)
        if update_existing:
            alert = prior["alert"]
            alert["last_observation"] = max(alert["last_observation"], now_iso)
            alert["updated_at"] = now_iso
            alert["evidence"] = evidence
            alert["confidence_score"] = round(matched / possible, 4) if possible else None
            alert["confidence_interpretation"] = "Heuristic evidence coverage (matched indicators divided by evaluated indicators); not a probability."
            flow_ids = list(dict.fromkeys(alert.get("contributing_flow_ids", []) + evidence.get("flow_ids", [])))
            alert["contributing_flow_ids"] = flow_ids[:MAX_EVIDENCE_FLOW_IDS]
            alert["flow_references_total"] = max(
                int(alert.get("flow_references_total", 0)), int(evidence.get("flow_references_total", 0)), len(flow_ids),
            )
            alert["flow_references_truncated"] = (
                alert["flow_references_total"] > MAX_EVIDENCE_FLOW_IDS
                or bool(evidence.get("flow_references_truncated"))
            )
            prior["last_epoch"] = max(prior["last_epoch"], timestamp_epoch)
            run["dirty_alerts"][identity] = prior
            run["metrics"]["alerts_updated"] += 1
        else:
            run["incident_numbers"][identity] += 1
            incident_no = run["incident_numbers"][identity]
            alert_id = uuid.uuid4().hex
            dedupe_key = hashlib.sha256((alert_id + "|" + repr(identity) + "|" + str(incident_no)).encode()).hexdigest()
            alert = {
                "alert_id": alert_id, "aggregate_incident_id": alert_id,
                "timestamp": now_iso, "first_observation": now_iso, "last_observation": now_iso,
                "updated_at": None, "threat_class": identity[0], "confidence_score": round(matched / possible, 4) if possible else None,
                "confidence_interpretation": "Heuristic evidence coverage (matched indicators divided by evaluated indicators); not a probability.",
                "severity": severity, "source_type": run["source_type"], "source_run_id": run["source_run_id"],
                "source_provenance": {"source_type": run["source_type"], "source_run_id": run["source_run_id"], "capture_id": event.get("capture_id")},
                "capture_id": event.get("capture_id"), "source_ip": event.get("source_ip"),
                "resolver_destination_ip": evidence.get("resolver_destination_ip") or event["resolver_ip"],
                "observed_domain": event.get("domain"), "query_type": event.get("query_type"),
                "observation_window_seconds": seconds, "detector_version": DETECTOR_VERSION,
                "contributing_flow_ids": evidence.get("flow_ids", [])[:MAX_EVIDENCE_FLOW_IDS],
                "flow_references_total": evidence.get("flow_references_total", len(evidence.get("flow_ids", []))),
                "flow_references_truncated": bool(evidence.get("flow_references_truncated")), "evidence": evidence,
                "origin": "sih26145", "simulated": False,
            }
            run["last_alerts"][identity] = {"alert": alert, "last_epoch": timestamp_epoch, "dedupe_key": dedupe_key}
            run["metrics"]["alerts_generated"] += 1
            run["metrics"]["last_alert_timestamp"] = now_iso
            await asyncio.to_thread(self._persist_alert, alert, dedupe_key, config.maximum_retained_alerts)
        run["alerts"].appendleft(dict(alert))
        generation_ms = max(0.0, (time.perf_counter() - generation_started) * 1000)
        run["metrics"]["alert_generation_latency_ms_total"] += generation_ms
        run["metrics"]["alert_generation_latency_ms_max"] = max(run["metrics"]["alert_generation_latency_ms_max"], generation_ms)
        run["metrics"]["alert_generation_count"] += 1
        run["last_alerts"].move_to_end(identity)
        while len(run["last_alerts"]) > config.maximum_retained_alerts:
            expired_identity, _ = run["last_alerts"].popitem(last=False)
            run["incident_numbers"].pop(expired_identity, None)
        publish_update = (not update_existing or run["metrics"]["packets_processed"] - run["last_alert_published_packet"]
                          >= config.metrics_publish_interval_packets)
        if self._broadcaster is not None and publish_update:
            try:
                publication_started = time.perf_counter()
                await self._broadcaster({"type": "dns_detection_alert", "channel": "unidirectional_alert", "payload": alert})
                duration = max(0.0, (time.perf_counter() - publication_started) * 1000)
                run["metrics"]["alert_publication_duration_ms_total"] += duration
                run["metrics"]["alert_publication_duration_ms_max"] = max(run["metrics"]["alert_publication_duration_ms_max"], duration)
                run["metrics"]["alert_publication_count"] += 1
                run["last_alert_published_packet"] = run["metrics"]["packets_processed"]
            except Exception:
                pass

    @staticmethod
    def _trim_alerts(db, maximum: int) -> None:
        retained = select(DnsDetectionAlert.id).order_by(desc(DnsDetectionAlert.timestamp), desc(DnsDetectionAlert.id)).limit(maximum)
        db.query(DnsDetectionAlert).filter(~DnsDetectionAlert.id.in_(retained)).delete(synchronize_session=False)

    @staticmethod
    def _persist_alert(alert: dict[str, Any], dedupe_key: str, maximum: int) -> None:
        db = SessionLocal()
        try:
            row = db.query(DnsDetectionAlert).filter(DnsDetectionAlert.alert_id == alert["alert_id"]).first()
            values = json.loads(json.dumps(alert))
            timestamp = parse_timestamp(alert["timestamp"])
            parsed_dt = datetime.fromtimestamp(timestamp[0], timezone.utc).replace(tzinfo=None) if timestamp else datetime.now(timezone.utc).replace(tzinfo=None)
            if row:
                row.timestamp = parsed_dt
                row.alert_json = values
            else:
                db.add(DnsDetectionAlert(
                    alert_id=alert["alert_id"], dedupe_key=dedupe_key, timestamp=parsed_dt,
                    source_type=alert["source_type"], source_run_id=alert["source_run_id"], capture_id=alert.get("capture_id"),
                    source_ip=alert["source_ip"], resolver_ip=alert.get("resolver_destination_ip"),
                    threat_class=alert["threat_class"], observation_window_seconds=alert["observation_window_seconds"],
                    severity=alert["severity"], alert_json=values,
                ))
            DnsDetectionEngine._trim_alerts(db, maximum)
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def stop_source(self, source_type: str) -> None:
        source_type = str(source_type).upper()
        run = self._runs.get(source_type)
        if run is None:
            return
        await asyncio.to_thread(self.queue.join)
        if run["dirty_alerts"]:
            await asyncio.to_thread(self._flush_alert_updates, run)
        run["active"] = False
        self._runs.pop(source_type, None)
        if self._runs:
            return
        if self._worker_task:
            self._worker_task.cancel()
            await asyncio.gather(self._worker_task, return_exceptions=True)
        self._worker_task = self._wake_event = self._loop = None

    async def shutdown(self) -> None:
        for source in list(self._runs):
            await self.stop_source(source)

    async def analyze_historical_packets(self, capture_id: str, packets: Iterable[dict[str, Any]], *, metadata_truncated: bool = False,
                                         expected_packet_count: int | None = None) -> dict[str, Any]:
        if self._runs:
            raise RuntimeError("Stop live and replay DNS sources before historical capture analysis.")
        started = await self.start_source("HISTORICAL_CAPTURE", f"historical-{capture_id}", capture_id)
        if not started.get("started"):
            raise RuntimeError(started.get("reason") or "DNS detection could not start")
        accepted = 0
        try:
            for packet in packets:
                item = dict(packet)
                item["capture_id"] = capture_id
                item["dns_packet_metadata"] = item.get("dns_packet_metadata") or item.get("dns_metadata") or {
                    "candidate": bool(item.get("dns_queries")), "parse_status": "PARSED" if item.get("dns_queries") else "INSUFFICIENT_DATA",
                    "message_type": "QUERY", "questions": [
                        query if isinstance(query, dict) else {"name": query, "qtype": None, "qclass": None}
                        for query in item.get("dns_queries", [])
                    ],
                    "transport_protocol": item.get("transport_protocol") or item.get("protocol"),
                }
                if await self.submit_packet(item, "HISTORICAL_CAPTURE", capture_id=capture_id):
                    accepted += 1
                else:
                    raise RuntimeError("DNS analysis queue is full; historical analysis stopped without dropping metadata silently.")
                if self.queue.qsize() >= max(1, self.queue_capacity - 1):
                    await asyncio.to_thread(self.queue.join)
            await asyncio.to_thread(self.queue.join)
            run = self._runs.get("HISTORICAL_CAPTURE")
            if run:
                run["metrics"]["metadata_truncated"] = bool(metadata_truncated)
                run["metrics"]["expected_capture_packet_count"] = expected_packet_count
                run["metrics"]["historical_packets_accepted"] = accepted
                run["active"] = False
            return self._source_status(run) if run else self.source_status("HISTORICAL_CAPTURE")
        finally:
            await self.stop_source("HISTORICAL_CAPTURE")

    @staticmethod
    def _source_status(run: dict[str, Any]) -> dict[str, Any]:
        metrics = dict(run["metrics"])
        source_events = [event for events in run["source_events"].values() for _, _, event in events]
        watermark = run["watermark"]
        windows = {}
        for seconds in run["configuration"].observation_windows_seconds:
            selected = [event for event in source_events if watermark is not None and event["timestamp_epoch"] >= watermark - seconds]
            qtypes = Counter(str(item["query_type"]) for item in selected)
            names = {item["domain"] for item in selected}
            resolvers = Counter(item["resolver_ip"] for item in selected)
            sources = Counter(item["source_ip"] for item in selected)
            labels = [label for item in selected for label in item["domain"].split(".")]
            sizes = [len(item["domain"]) for item in selected]
            ordered_times = sorted(item["timestamp_epoch"] for item in selected)
            intervals = [right - left for left, right in zip(ordered_times, ordered_times[1:])]
            windows[str(seconds)] = {
                **DnsDetectionEngine._rate(selected, seconds),
                "unique_domain_count": len(names), "repeated_query_count": len(selected) - len(names),
                "unique_query_name_ratio": len(names) / len(selected) if selected else None,
                "unique_subdomain_count": len({item["subdomain"] for item in selected if item["subdomain"]}),
                "average_query_length": statistics.fmean(sizes) if sizes else None,
                "query_length_standard_deviation": statistics.pstdev(sizes) if len(sizes) > 1 else None,
                "maximum_query_length": max(sizes) if sizes else None,
                "query_type_counts": dict(qtypes),
                "query_type_entropy_bits": _categorical_entropy(qtypes),
                "resolver_query_counts": dict(resolvers),
                "top_resolver_share": max(resolvers.values()) / len(selected) if selected else None,
                "source_query_counts": dict(sources),
                "top_source_share": max(sources.values()) / len(selected) if selected else None,
                "interarrival_coefficient_of_variation": (
                    statistics.pstdev(intervals) / statistics.fmean(intervals)
                    if intervals and statistics.fmean(intervals) > 0 else None
                ),
                "label_entropy_mean_bits": statistics.fmean(entropy for label in labels if (entropy := shannon_entropy(label)) is not None) if labels else None,
            }
        longest_window = max(run["configuration"].observation_windows_seconds)
        active_events = [item for item in source_events if watermark is not None and item["timestamp_epoch"] >= watermark - longest_window]
        grouped: OrderedDict[tuple[str, str, str], list[dict[str, Any]]] = OrderedDict()
        for item in active_events:
            grouped.setdefault((item["source_ip"], item["resolver_ip"], item["domain"]), []).append(item)
        domain_samples = []
        for (source, resolver, name), events in list(grouped.items())[-100:]:
            char_features = DnsDetectionEngine._char_features(name, events, run["configuration"].ngram_sizes, active_events)
            domain_samples.append({
                "source_ip": source, "resolver_ip": resolver, "domain": name,
                "query_count": len(events), "query_type_counts": dict(Counter(str(item["query_type"]) for item in events)),
                "first_observation": min(item["timestamp"] for item in events),
                "last_observation": max(item["timestamp"] for item in events),
                "flow_ids": DnsDetectionEngine._flow_ids(events), "features": char_features,
            })
        timeline: Counter[int] = Counter()
        for item in active_events:
            timeline[int(item["timestamp_epoch"] // 60) * 60] += 1
        query_lengths = [len(item["domain"]) for item in active_events]
        label_lengths = [len(label) for item in active_events for label in item["domain"].split(".")]
        active_qtypes = Counter(str(item["query_type"]) for item in active_events)
        names = list(run["query_names"].keys())
        summary = {
            "source_type": run["source_type"], "source_run_id": run["source_run_id"],
            "capture_id": run["capture_id"], "state": (
                "WAITING_FOR_DNS_TRAFFIC" if not metrics["dns_queries"] else "COMPLETED" if not run["active"] else "RUNNING"
            ),
            "configuration_version": run["configuration_version"], "observation_windows": windows,
            "unique_domain_count_retained": len(names), "unique_domains": names[-100:],
            "unique_source_count_retained": len(run["unique_sources"]),
            "analysis_window_seconds": longest_window,
            "analysis_features": {
                "active_window_query_count": len(active_events), "unique_domain_count": len({item["domain"] for item in active_events}),
                "repeated_query_count": len(active_events) - len({item["domain"] for item in active_events}),
                "query_type_counts": dict(active_qtypes), "query_type_entropy_bits": _categorical_entropy(active_qtypes),
                "query_length_distribution": {"observed_count": len(query_lengths), "values": query_lengths[-500:],
                                               "mean": statistics.fmean(query_lengths) if query_lengths else None,
                                               "maximum": max(query_lengths) if query_lengths else None},
                "label_length_distribution": {"observed_count": len(label_lengths), "values": label_lengths[-1000:],
                                               "mean": statistics.fmean(label_lengths) if label_lengths else None,
                                               "maximum": max(label_lengths) if label_lengths else None},
                "query_timeline_per_minute": [{"minute_epoch": bucket, "query_count": count} for bucket, count in sorted(timeline.items())],
                "domain_samples": domain_samples,
                "analysis_basis": "Actual normalized query names and capture packet timestamps in the configured observation window.",
            },
            "source_to_domain_samples": list(run["latest_observations"])[:100],
            "latest_observations": list(run["latest_observations"])[:100],
            "metrics": metrics, "alerts": list(run["alerts"]),
            "bounded_observation_count": len(run["observations"]) + len(run["anomaly_observations"]),
            "timestamp_semantics": "All query rates and windows use observed PCAP packet timestamps in UTC; replay processing speed is not used.",
        }
        return summary

    def source_status(self, source_type: str) -> dict[str, Any]:
        run = self._runs.get(source_type.upper()) or self._latest.get(source_type.upper())
        if run is None:
            return {"source_type": source_type.upper(), "state": "WAITING_FOR_DNS_TRAFFIC", "metrics": _new_metrics(), "observation_windows": {}}
        return self._source_status(run)

    def status(self) -> dict[str, Any]:
        from app.services.unidirectional import ingestion
        parser_available = ingestion.DNS is not None and ingestion.DNSQR is not None
        parser_reason = ingestion.PARSER_INITIALIZATION_ERROR if not parser_available else None
        config, version, errors = self.load_configuration()
        state = "CONFIGURED" if config and config.enabled else "DISABLED" if config else "INVALID" if version else "UNCONFIGURED"
        if any("storage is unavailable" in item.lower() for item in errors):
            state = "UNAVAILABLE"
        sources = {name: self.source_status(name) for name in SOURCE_TYPES}
        return {
            "service": "Feature 6 DGA and DNS Tunnelling Detection Engine", "detector_version": DETECTOR_VERSION,
            "status": "available" if config is not None and config.enabled and parser_available
            else "disabled" if config is not None and not config.enabled else "unavailable",
            "configuration_state": state,
            "service_reason": parser_reason,
            "configuration_valid": config is not None, "configuration_version": version,
            "configuration_enabled": config.enabled if config is not None else None,
            "configuration_errors": errors, "configured_detectors": {
                "dga": bool(config and config.dga_enabled), "dns_tunnelling": bool(config and config.tunnelling_enabled),
                "dns_query_anomaly": bool(config and config.query_anomaly_enabled),
            },
            "parser": {"available": parser_available, "name": "Scapy DNS dissector", "reason": parser_reason, "metadata_only": True,
                       "dns_udp_tcp_port_53": "parsed when Scapy exposes a valid DNS layer",
                       "encrypted_dns_content": "not decrypted; metadata unavailable"},
            "active_worker_count": int(bool(self._worker_task and not self._worker_task.done())),
            "active_sources": sorted(self._runs), "queue": {"depth": self.queue.qsize(), "capacity": self.queue_capacity},
            "sources": sources,
            "normalization": "lowercase IDNA ASCII/punycode, remove one DNS root dot; malformed names are retained as invalid observations",
            "base_domain_grouping": "last two labels for tunnelling aggregation; not public-suffix aware",
            "confidence_interpretation": "Matched configured indicators / evaluated indicators; an uncalibrated evidence-coverage heuristic, not probability.",
        }

    def history(self, *, limit: int = 100, offset: int = 0, source_type: str | None = None,
                capture_id: str | None = None, threat_class: str | None = None) -> dict[str, Any]:
        if not 1 <= limit <= MAX_HISTORY_PAGE_SIZE or offset < 0:
            raise ValueError("history limit or offset is outside its allowed range")
        db = SessionLocal()
        try:
            query = db.query(DnsDetectionAlert)
            if source_type:
                query = query.filter(DnsDetectionAlert.source_type == source_type.upper())
            if capture_id:
                query = query.filter(DnsDetectionAlert.capture_id == capture_id)
            if threat_class:
                query = query.filter(DnsDetectionAlert.threat_class == threat_class)
            total = query.count()
            rows = query.order_by(desc(DnsDetectionAlert.timestamp), desc(DnsDetectionAlert.id)).offset(offset).limit(limit).all()
            return {"items": [row.alert_json for row in rows], "total": total, "limit": limit, "offset": offset,
                    "source_type": source_type, "capture_id": capture_id, "threat_class": threat_class}
        finally:
            db.close()

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        db = SessionLocal()
        try:
            row = db.query(DnsDetectionAlert).filter(DnsDetectionAlert.alert_id == alert_id).first()
            return row.alert_json if row else None
        finally:
            db.close()


dns_detection_engine = DnsDetectionEngine()

__all__ = ["DnsDetectionEngine", "dns_detection_engine", "normalize_dns_name", "shannon_entropy", "character_ngrams"]
