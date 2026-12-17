"""Incremental, payload-free network feature extraction for passive traffic."""
from __future__ import annotations

import hashlib
import math
from copy import deepcopy
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

FEATURE_SCHEMA_VERSION = "1.0"
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_MAX_FLOWS = 10_000
DEFAULT_MAX_WINDOW_PACKETS = 100_000
DEFAULT_DNS_SAMPLE_LIMIT = 50
_ENCRYPTED_METADATA_KEYS = frozenset({
    "tls_version", "ja3", "ja3s", "ja4", "sni", "alpn", "cipher", "cipher_suites",
    "quic_version", "packet_type", "hello_type",
})
DIRECTION_BUCKETS = ("INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL", "UNKNOWN")


def shannon_entropy(values: list[str]) -> float:
    text = "".join(values)
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())


def ngram_score(label: str) -> float:
    """Return a simple character rarity measure for a DNS label, not a verdict."""
    if len(label) < 3:
        return 0.0
    uncommon = sum(1 for char in label.lower() if char.isdigit() or char in "qzxjkv")
    return min(1.0, uncommon / len(label) * 2)


def normalize_feature_record_availability(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize legacy snapshots so single-packet zero spans are not shown as measurements."""
    result = deepcopy(record)
    groups = result.get("feature_groups") or {}
    volume = groups.get("traffic_volume") or {}
    for key, count_key, rate_reason in (
        ("cumulative", "packet_count", "At least two packet capture timestamps are required to establish a flow span."),
        ("window", "packet_count", "At least two timestamped packets are required in the current window."),
    ):
        metrics = volume.get(key)
        if not isinstance(metrics, dict):
            continue
        packet_count = int(metrics.get(count_key) or 0)
        missing_count = int(metrics.get("missing_timestamp_count") or 0)
        duration = metrics.get("duration_seconds")
        unavailable_span = (
            packet_count < 2 or missing_count > 0 or duration is None
            or metrics.get("duration_available") is False
        )
        if unavailable_span:
            metrics["duration_seconds"] = None
            metrics["duration_available"] = False
            metrics["duration_unavailable_reason"] = (
                "Capture timestamps are missing for one or more packets in this flow."
                if missing_count else rate_reason
            )
        else:
            metrics.setdefault("duration_available", True)
        if not metrics.get("duration_available") or duration == 0:
            metrics["rate_available"] = False
            metrics["packets_per_second"] = None
            metrics["bytes_per_second"] = None
            metrics.setdefault("rate_unavailable_reason", (
                "The observed capture-time span is zero; a rate cannot be calculated."
                if duration == 0 and packet_count >= 2
                else rate_reason
            ))

    timing = groups.get("timing") or {}
    if isinstance(timing, dict):
        for key in ("cumulative_interarrival", "window_interarrival"):
            metric = timing.get(key)
            if isinstance(metric, dict) and int(metric.get("sample_count") or 0) == 0:
                metric.update({
                    "available": False,
                    "mean_seconds": None,
                    "stddev_seconds": None,
                    "min_seconds": None,
                    "max_seconds": None,
                    "coefficient_of_variation": None,
                })
                metric.setdefault("unavailable_reason", "At least two ordered packet capture timestamps are required.")
    return result


def _timestamp(value: Any) -> tuple[float, str]:
    try:
        if isinstance(value, datetime):
            parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
        elif isinstance(value, (int, float)):
            parsed = datetime.fromtimestamp(float(value), timezone.utc)
        elif isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            parsed = parsed.astimezone(timezone.utc)
        else:
            raise ValueError("expected an epoch, datetime, or ISO-8601 string")
    except (OverflowError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid packet timestamp: {exc}") from exc
    return parsed.timestamp(), parsed.isoformat()


def _safe_encrypted_metadata(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    safe: dict[str, Any] = {}
    for key in _ENCRYPTED_METADATA_KEYS:
        item = value.get(key)
        if isinstance(item, (str, int, float)) and not isinstance(item, bool):
            safe[key] = item[:256] if isinstance(item, str) else item
        elif isinstance(item, list):
            safe[key] = [str(entry)[:128] for entry in item[:32]]
    return safe


@dataclass
class _FlowState:
    flow_id: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_count: int = 0
    byte_count: int = 0
    timestamped_packet_count: int = 0
    missing_timestamp_count: int = 0
    first_timestamp: str | None = None
    last_timestamp: str | None = None
    first_epoch: float | None = None
    last_epoch: float | None = None
    minimum_epoch: float | None = None
    maximum_epoch: float | None = None
    previous_epoch: float | None = None
    interarrival_count: int = 0
    interarrival_sum: float = 0.0
    interarrival_sum_squares: float = 0.0
    interarrival_min: float | None = None
    interarrival_max: float | None = None
    out_of_order_timestamps: int = 0
    syn_count: int = 0
    tcp_flags: Counter = field(default_factory=Counter)
    packet_size_min: int | None = None
    packet_size_max: int = 0
    dns_query_count: int = 0
    dns_queries: deque = field(default_factory=deque)
    dns_qtypes: Counter = field(default_factory=Counter)
    encrypted_metadata: dict[str, Any] = field(default_factory=dict)
    encrypted_candidate_packets: int = 0
    inbound_bytes: int = 0
    outbound_bytes: int = 0
    unknown_direction_bytes: int = 0
    direction_observed: bool = False
    direction_counts: Counter = field(default_factory=Counter)
    direction_bytes: Counter = field(default_factory=Counter)
    window_packets: int = 0
    window_bytes: int = 0
    window_timestamps: deque = field(default_factory=deque)
    window_out_of_order_packet_count: int = 0
    window_syn_count: int = 0
    window_dns_query_count: int = 0
    window_encrypted_candidate_packets: int = 0
    window_inbound_bytes: int = 0
    window_outbound_bytes: int = 0
    window_unknown_direction_bytes: int = 0
    window_direction_counts: Counter = field(default_factory=Counter)
    window_direction_bytes: Counter = field(default_factory=Counter)
    window_iat_count: int = 0
    window_iat_sum: float = 0.0
    window_iat_sum_squares: float = 0.0


class StreamingFeatureExtractor:
    """Build flow and time-window records one observed packet at a time.

    State is bounded by ``max_flows`` and ``max_window_packets``. Packets for new
    flows beyond the state limit still contribute to capture-wide windows and
    increment ``untracked_packet_count`` so output truncation is explicit.
    """

    def __init__(
        self,
        capture_id: str | None = None,
        *,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_flows: int = DEFAULT_MAX_FLOWS,
        max_window_packets: int = DEFAULT_MAX_WINDOW_PACKETS,
        dns_sample_limit: int = DEFAULT_DNS_SAMPLE_LIMIT,
        direction_classification_status: str = "unknown",
    ) -> None:
        if window_seconds <= 0 or max_flows <= 0 or max_window_packets <= 0 or dns_sample_limit <= 0:
            raise ValueError("feature window, state, and sample limits must be greater than zero")
        self.capture_id = capture_id
        self.window_seconds = float(window_seconds)
        self.max_flows = int(max_flows)
        self.max_window_packets = int(max_window_packets)
        self.dns_sample_limit = int(dns_sample_limit)
        self.direction_classification_status = direction_classification_status
        self._flows: dict[str, _FlowState] = {}
        self._events: deque[tuple[Any, ...]] = deque()
        self._source_counts: Counter = Counter()
        self._source_total = 0
        self._source_weighted_log_counts = 0.0
        self._source_destinations: Counter = Counter()
        self._source_ports: Counter = Counter()
        self._window_protocol_counts: Counter = Counter()
        self._capture_direction_packets: Counter = Counter()
        self._capture_direction_bytes: Counter = Counter()
        self._window_direction_packets: Counter = Counter()
        self._window_direction_bytes: Counter = Counter()
        self._destinations_by_source: dict[str, set[str]] = {}
        self._ports_by_source: dict[str, set[int]] = {}
        self._watermark: float | None = None
        self._capture_timestamped_packets = 0
        self._capture_missing_timestamp_packets = 0
        self.untracked_packet_count = 0
        self.out_of_order_window_packet_count = 0

    @staticmethod
    def directional_flow_id(capture_id: str | None, packet: dict[str, Any]) -> str:
        supplied = packet.get("flow_id")
        if supplied:
            return str(supplied)
        key = "|".join(str(packet.get(name) or "") for name in (
            "source_ip", "destination_ip", "source_port", "destination_port", "protocol",
        ))
        prefix = f"{capture_id}|" if capture_id else ""
        return hashlib.sha256(f"{prefix}{key}".encode("utf-8")).hexdigest()

    def consume(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        """Consume normalized observed packet metadata and return its flow snapshot."""
        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")
        try:
            timestamp_value = packet.get("timestamp")
            if timestamp_value is None:
                timestamp, timestamp_iso = None, None
            else:
                timestamp, timestamp_iso = _timestamp(timestamp_value)
            size = max(0, int(packet.get("packet_size_bytes", packet.get("byte_count", 0))))
            source_port = max(0, int(packet.get("source_port") or 0))
            destination_port = max(0, int(packet.get("destination_port") or 0))
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"invalid packet feature input: {exc}") from exc

        protocol = str(packet.get("protocol") or "OTHER").upper()
        if timestamp is None:
            self._capture_missing_timestamp_packets += 1
        else:
            self._capture_timestamped_packets += 1
        has_endpoints = bool(source_ip and destination_ip)
        direction = str(packet.get("direction") or "UNKNOWN").upper()
        if not has_endpoints or direction not in DIRECTION_BUCKETS:
            direction = "UNKNOWN"
        self._capture_direction_packets[direction] += 1
        self._capture_direction_bytes[direction] += size

        flow_id = self.directional_flow_id(self.capture_id, packet) if has_endpoints else None
        state = self._flows.get(flow_id)
        if flow_id is not None and state is None and len(self._flows) < self.max_flows:
            state = _FlowState(flow_id, str(source_ip), str(destination_ip), source_port, destination_port, protocol)
            self._flows[flow_id] = state
        elif flow_id is not None and state is None:
            self.untracked_packet_count += 1

        interval = 0.0
        has_interval = False
        dns_query_count = 0
        syn_observed = False
        encrypted_candidate = self._encrypted_transport_hint(protocol, source_port, destination_port) is not None
        if state is not None:
            state.packet_count += 1
            state.byte_count += size
            if timestamp is None:
                state.missing_timestamp_count += 1
                # Do not bridge an inter-arrival interval across an untimestamped packet.
                state.previous_epoch = None
            else:
                state.timestamped_packet_count += 1
                if state.first_timestamp is None:
                    state.first_timestamp, state.first_epoch = timestamp_iso, timestamp
                state.last_timestamp, state.last_epoch = timestamp_iso, timestamp
                state.minimum_epoch = timestamp if state.minimum_epoch is None else min(state.minimum_epoch, timestamp)
                state.maximum_epoch = timestamp if state.maximum_epoch is None else max(state.maximum_epoch, timestamp)
                if state.previous_epoch is not None:
                    delta = timestamp - state.previous_epoch
                    if delta < 0:
                        state.out_of_order_timestamps += 1
                    else:
                        interval = delta
                        has_interval = True
                        state.interarrival_count += 1
                        state.interarrival_sum += delta
                        state.interarrival_sum_squares += delta * delta
                        state.interarrival_min = delta if state.interarrival_min is None else min(state.interarrival_min, delta)
                        state.interarrival_max = delta if state.interarrival_max is None else max(state.interarrival_max, delta)
                state.previous_epoch = timestamp
            state.packet_size_min = size if state.packet_size_min is None else min(state.packet_size_min, size)
            state.packet_size_max = max(state.packet_size_max, size)
            flags = str(packet.get("tcp_flags") or "").upper()
            for flag in flags:
                if flag in "FSRPAUEC":
                    state.tcp_flags[flag] += 1
            if "S" in flags:
                state.syn_count += 1
                syn_observed = protocol == "TCP"
            previous_dns_count = state.dns_query_count
            self._consume_dns(state, packet.get("dns_queries") or [])
            dns_query_count = state.dns_query_count - previous_dns_count
            encrypted = _safe_encrypted_metadata(packet.get("encrypted_metadata"))
            if encrypted:
                state.encrypted_metadata.update(encrypted)
            if encrypted_candidate:
                state.encrypted_candidate_packets += 1
            state.direction_counts[direction] += 1
            state.direction_bytes[direction] += size
            if direction != "UNKNOWN":
                state.direction_observed = True
            if direction == "INBOUND":
                state.inbound_bytes += size
            elif direction == "OUTBOUND":
                state.outbound_bytes += size
            elif direction == "UNKNOWN":
                state.unknown_direction_bytes += size

        if timestamp is not None:
            self._add_window_event(timestamp, flow_id if state is not None else None,
                                   str(source_ip) if source_ip else None,
                                   str(destination_ip) if destination_ip else None,
                                   destination_port, protocol, size, interval,
                                   bool(state is not None and has_interval),
                                   dns_query_count, syn_observed, encrypted_candidate, direction)
        if state is None:
            return None
        return self._record(state, timestamp_iso)

    def _consume_dns(self, state: _FlowState, queries: Any) -> None:
        if isinstance(queries, (str, dict)):
            queries = [queries]
        if not isinstance(queries, (list, tuple)):
            return
        for query in queries:
            if isinstance(query, str):
                name, qtype = query.rstrip("."), None
            elif isinstance(query, dict):
                name = str(query.get("name") or query.get("qname") or "").rstrip(".")
                qtype = query.get("qtype")
            else:
                continue
            if not name:
                continue
            state.dns_query_count += 1
            if qtype is not None:
                state.dns_qtypes[str(qtype)] += 1
            if len(state.dns_queries) < self.dns_sample_limit:
                label = name.split(".", 1)[0]
                state.dns_queries.append({
                    "name": name[:253], "query_length": len(name), "label_length": len(label),
                    "label_entropy": round(shannon_entropy([label]), 6),
                    "label_ngram_score": round(ngram_score(label), 6), "qtype": qtype,
                })

    @staticmethod
    def _encrypted_transport_hint(protocol: str, source_port: int, destination_port: int) -> str | None:
        ports = {source_port, destination_port}
        if protocol == "UDP" and 443 in ports:
            return "QUIC_CANDIDATE"
        if protocol == "TCP" and ports.intersection({443, 853, 8443}):
            return "TLS_CANDIDATE"
        return None

    def _add_window_event(self, timestamp: float, flow_id: str | None, source_ip: str | None,
                          destination_ip: str | None, destination_port: int, protocol: str,
                          size: int, interval: float, has_interval: bool,
                          dns_query_count: int, syn_observed: bool, encrypted_candidate: bool,
                          direction: str) -> None:
        late_event = self._watermark is not None and timestamp < self._watermark
        self._watermark = timestamp if self._watermark is None else max(self._watermark, timestamp)
        cutoff = self._watermark - self.window_seconds
        if late_event:
            self.out_of_order_window_packet_count += 1
            state = self._flows.get(flow_id) if flow_id else None
            if state is not None:
                state.window_out_of_order_packet_count += 1
        elif timestamp >= cutoff:
            self._events.append((timestamp, flow_id, source_ip, destination_ip, destination_port,
                                 protocol, size, interval, has_interval, dns_query_count,
                                 syn_observed, encrypted_candidate, direction))
            self._window_direction_packets[direction] += 1
            self._window_direction_bytes[direction] += size
            if source_ip is not None:
                self._adjust_source_count(source_ip, 1)
            if source_ip is not None and destination_ip is not None:
                self._source_destinations[(source_ip, destination_ip)] += 1
                self._source_ports[(source_ip, destination_port)] += 1
                self._destinations_by_source.setdefault(source_ip, set()).add(destination_ip)
                self._ports_by_source.setdefault(source_ip, set()).add(destination_port)
            self._window_protocol_counts[protocol] += 1
            state = self._flows.get(flow_id) if flow_id else None
            if state is not None:
                state.window_packets += 1
                state.window_bytes += size
                state.window_timestamps.append(timestamp)
                state.window_dns_query_count += dns_query_count
                state.window_syn_count += int(syn_observed)
                state.window_encrypted_candidate_packets += int(encrypted_candidate)
                state.window_direction_counts[direction] += 1
                state.window_direction_bytes[direction] += size
                if direction == "INBOUND":
                    state.window_inbound_bytes += size
                elif direction == "OUTBOUND":
                    state.window_outbound_bytes += size
                elif direction == "UNKNOWN":
                    state.window_unknown_direction_bytes += size
                if has_interval:
                    state.window_iat_count += 1
                    state.window_iat_sum += interval
                    state.window_iat_sum_squares += interval * interval
        while self._events and (self._events[0][0] < cutoff or len(self._events) > self.max_window_packets):
            old = self._events.popleft()
            (_, old_flow_id, old_source, old_destination, old_port, old_protocol, old_size,
             old_interval, old_has_interval, old_dns_count, old_syn, old_encrypted, old_direction) = old
            if old_source is not None:
                self._adjust_source_count(old_source, -1)
                self._decrement(self._source_destinations, (old_source, old_destination))
                self._decrement(self._source_ports, (old_source, old_port))
                if (old_source, old_destination) not in self._source_destinations:
                    self._destinations_by_source.get(old_source, set()).discard(old_destination)
                if (old_source, old_port) not in self._source_ports:
                    self._ports_by_source.get(old_source, set()).discard(old_port)
                if not self._destinations_by_source.get(old_source):
                    self._destinations_by_source.pop(old_source, None)
                if not self._ports_by_source.get(old_source):
                    self._ports_by_source.pop(old_source, None)
            self._decrement(self._window_protocol_counts, old_protocol)
            self._decrement(self._window_direction_packets, old_direction)
            self._decrement(self._window_direction_bytes, old_direction, old_size)
            old_state = self._flows.get(old_flow_id) if old_flow_id else None
            if old_state is not None:
                old_state.window_packets = max(0, old_state.window_packets - 1)
                old_state.window_bytes = max(0, old_state.window_bytes - old_size)
                if old_state.window_timestamps:
                    old_state.window_timestamps.popleft()
                old_state.window_dns_query_count = max(0, old_state.window_dns_query_count - old_dns_count)
                old_state.window_syn_count = max(0, old_state.window_syn_count - int(old_syn))
                old_state.window_encrypted_candidate_packets = max(
                    0, old_state.window_encrypted_candidate_packets - int(old_encrypted),
                )
                self._decrement(old_state.window_direction_counts, old_direction)
                self._decrement(old_state.window_direction_bytes, old_direction, old_size)
                if old_direction == "INBOUND":
                    old_state.window_inbound_bytes = max(0, old_state.window_inbound_bytes - old_size)
                elif old_direction == "OUTBOUND":
                    old_state.window_outbound_bytes = max(0, old_state.window_outbound_bytes - old_size)
                else:
                    old_state.window_unknown_direction_bytes = max(0, old_state.window_unknown_direction_bytes - old_size)
                if old_has_interval and old_state.window_iat_count:
                    old_state.window_iat_count -= 1
                    old_state.window_iat_sum -= old_interval
                    old_state.window_iat_sum_squares -= old_interval * old_interval

    @staticmethod
    def _decrement(counter: Counter, key: Any, amount: int = 1) -> None:
        counter[key] -= amount
        if counter[key] <= 0:
            del counter[key]

    def _adjust_source_count(self, source_ip: str | None, delta: int) -> None:
        if source_ip is None:
            return
        previous = self._source_counts.get(source_ip, 0)
        updated = previous + delta
        weighted = lambda count: count * math.log2(count) if count > 0 else 0.0
        self._source_weighted_log_counts += weighted(updated) - weighted(previous)
        self._source_total += delta
        if updated > 0:
            self._source_counts[source_ip] = updated
        else:
            self._source_counts.pop(source_ip, None)

    @staticmethod
    def _iat_summary(count: int, total: float, total_squares: float,
                     minimum: float | None, maximum: float | None) -> dict[str, Any]:
        if not count:
            return {"sample_count": 0, "mean_seconds": None, "stddev_seconds": None,
                    "min_seconds": None, "max_seconds": None, "coefficient_of_variation": None,
                    "available": False,
                    "unavailable_reason": "At least two in-order packet timestamps are required."}
        mean = total / count
        stddev = math.sqrt(max(0.0, total_squares / count - mean * mean))
        return {"sample_count": count, "mean_seconds": round(mean, 6),
                "stddev_seconds": round(stddev, 6), "min_seconds": round(minimum or 0.0, 6),
                "max_seconds": round(maximum or 0.0, 6),
                "coefficient_of_variation": round(stddev / mean, 6) if mean > 0 else None,
                "available": True, "unavailable_reason": None}

    def _record(self, state: _FlowState, timestamp_iso: str | None) -> dict[str, Any]:
        elapsed = (
            max(0.0, state.maximum_epoch - state.minimum_epoch)
            if state.maximum_epoch is not None and state.minimum_epoch is not None else None
        )
        duration_available = (
            state.timestamped_packet_count >= 2
            and state.missing_timestamp_count == 0
            and elapsed is not None
        )
        rate_available = bool(duration_available and elapsed is not None and elapsed > 0)
        if state.missing_timestamp_count:
            rate_unavailable_reason = "Capture timestamps are missing for one or more packets in this flow."
        elif state.timestamped_packet_count < 2:
            rate_unavailable_reason = "At least two packet capture timestamps are required to establish a flow span."
        elif elapsed == 0:
            rate_unavailable_reason = "The observed capture-time span is zero; a rate cannot be calculated."
        else:
            rate_unavailable_reason = None
        window_duration = (
            max(0.0, state.window_timestamps[-1] - state.window_timestamps[0])
            if state.window_packets > 1 else None
        )
        window_duration_available = window_duration is not None
        window_rate_available = bool(window_duration_available and window_duration is not None and window_duration > 0)
        if state.missing_timestamp_count:
            window_rate_unavailable_reason = (
                f"{state.missing_timestamp_count} flow packet(s) have no capture timestamp and cannot be assigned to a time window; "
                "at least two timestamped packets are required for a window rate."
            )
        elif state.window_packets < 2:
            window_rate_unavailable_reason = "At least two timestamped packets are required in the current window."
        elif window_duration == 0:
            window_rate_unavailable_reason = "The observed window capture-time span is zero; a rate cannot be calculated."
        else:
            window_rate_unavailable_reason = None
        dns_available = state.dns_query_count > 0
        encrypted_hint = self._encrypted_transport_hint(state.protocol, state.source_port, state.destination_port)
        encrypted_available = bool(state.encrypted_metadata)
        direction_available = state.packet_count > 0 and state.direction_counts.get("UNKNOWN", 0) == 0
        inbound_bytes = state.inbound_bytes if direction_available else None
        outbound_bytes = state.outbound_bytes if direction_available else None
        ratio = outbound_bytes / max(inbound_bytes, 1) if direction_available else None
        window_direction_available = bool(state.window_packets) and state.window_direction_counts.get("UNKNOWN", 0) == 0
        direction_packet_counts = {name: int(state.direction_counts.get(name, 0)) for name in DIRECTION_BUCKETS}
        direction_byte_counts = {name: int(state.direction_bytes.get(name, 0)) for name in DIRECTION_BUCKETS}
        window_direction_packet_counts = {
            name: int(state.window_direction_counts.get(name, 0)) for name in DIRECTION_BUCKETS
        }
        window_direction_byte_counts = {
            name: int(state.window_direction_bytes.get(name, 0)) for name in DIRECTION_BUCKETS
        }
        destinations = self._destinations_by_source.get(state.source_ip, set())
        ports = self._ports_by_source.get(state.source_ip, set())
        direction = next(iter(state.direction_counts)) if len(state.direction_counts) == 1 else "MIXED_OR_UNKNOWN"
        cumulative_interarrival = self._iat_summary(state.interarrival_count, state.interarrival_sum,
            state.interarrival_sum_squares, state.interarrival_min, state.interarrival_max)
        window_interarrival = self._iat_summary(state.window_iat_count, state.window_iat_sum,
            state.window_iat_sum_squares, None, None)
        if state.missing_timestamp_count:
            for metric in (cumulative_interarrival, window_interarrival):
                metric.update({
                    "available": False,
                    "mean_seconds": None,
                    "stddev_seconds": None,
                    "min_seconds": None,
                    "max_seconds": None,
                    "coefficient_of_variation": None,
                    "unavailable_reason": "At least one packet in this flow has no capture timestamp, so complete inter-arrival measurements are unavailable.",
                })
        return {
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_id": state.flow_id,
            "timestamp": timestamp_iso,
            "source_type": "OFFLINE_REPLAY" if self.capture_id else None,
            "source_provenance": "OFFLINE_REPLAY" if self.capture_id else None,
            "direction_classification_status": self.direction_classification_status,
            "source_capture": self.capture_id,
            "flow_id": state.flow_id,
            "first_observation": state.first_timestamp,
            "last_observation": state.last_timestamp,
            "window_start": datetime.fromtimestamp(self._watermark - self.window_seconds, timezone.utc).isoformat() if self._watermark is not None else None,
            "window_end": datetime.fromtimestamp(self._watermark, timezone.utc).isoformat() if self._watermark is not None else None,
            "flow": {"source_ip": state.source_ip, "destination_ip": state.destination_ip,
                     "source_port": state.source_port, "destination_port": state.destination_port,
                     "protocol": state.protocol, "direction": direction},
            "feature_groups": {
                "traffic_volume": {
                    "cumulative": {"packet_count": state.packet_count, "byte_count": state.byte_count,
                                    "timestamped_packet_count": state.timestamped_packet_count,
                                    "missing_timestamp_count": state.missing_timestamp_count,
                                    "duration_seconds": round(elapsed, 6) if duration_available else None,
                                    "duration_available": duration_available,
                                    "duration_unavailable_reason": None if duration_available else (
                                        "Capture timestamps are missing for one or more packets in this flow." if state.missing_timestamp_count
                                        else "At least two valid packet capture timestamps are required to establish flow duration."
                                    ),
                                    "packets_per_second": round(state.packet_count / elapsed, 6) if rate_available else None,
                                    "bytes_per_second": round(state.byte_count / elapsed, 6) if rate_available else None,
                                    "rate_available": rate_available,
                                    "rate_unavailable_reason": None if rate_available else rate_unavailable_reason},
                    "window": {"duration_seconds": round(window_duration, 6) if window_duration_available else None,
                               "duration_available": window_duration_available,
                               "configured_window_seconds": self.window_seconds,
                               "packet_count": state.window_packets,
                               "timestamped_packet_count": state.window_packets,
                               "untimestamped_flow_packet_count": state.missing_timestamp_count,
                               "byte_count": state.window_bytes,
                               "packets_per_second": round(state.window_packets / window_duration, 6) if window_rate_available else None,
                               "bytes_per_second": round(state.window_bytes / window_duration, 6) if window_rate_available else None,
                               "rate_available": window_rate_available,
                               "rate_unavailable_reason": None if window_rate_available else window_rate_unavailable_reason},
                },
                "timing": {
                    "timestamp_semantics": "Packet capture timestamps are used; no wall-clock or replay-processing timestamps substitute for missing capture times.",
                    "cumulative_interarrival": cumulative_interarrival,
                    "window_interarrival": window_interarrival,
                    "out_of_order_timestamp_count": state.out_of_order_timestamps,
                "out_of_order_window_packet_count": state.window_out_of_order_packet_count,
                },
                "tcp": {"syn_count": state.syn_count,
                        "syn_ratio": round(state.syn_count / state.packet_count, 6) if state.packet_count else 0.0,
                        "syn_rate_per_second": round(state.syn_count / elapsed, 6) if rate_available and elapsed is not None else None,
                        "window_syn_count": state.window_syn_count,
                        "window_syn_rate_per_second": round(state.window_syn_count / window_duration, 6) if window_rate_available and window_duration is not None else None,
                        "flags_observed": dict(state.tcp_flags)},
                "dns": {"available": dns_available,
                        "unavailable_reason": None if dns_available else "No DNS query names were observed in this flow.",
                        "query_count": state.dns_query_count,
                        "window_query_count": state.window_dns_query_count,
                        "qtype_counts": dict(state.dns_qtypes),
                        "name_samples": list(state.dns_queries), "sample_limit": self.dns_sample_limit,
                        "samples_truncated": state.dns_query_count > len(state.dns_queries)},
                "encrypted_transport": {
                    "transport_hint": encrypted_hint, "candidate_packet_count": state.encrypted_candidate_packets,
                    "window_candidate_packet_count": state.window_encrypted_candidate_packets,
                    "metadata_available": encrypted_available,
                    "unavailable_reason": None if encrypted_available else (
                        "No TLS or QUIC handshake metadata was exposed by the packet parser." if encrypted_hint
                        else "No TLS or QUIC transport candidate was observed."),
                    "metadata": dict(state.encrypted_metadata), "payload_decryption": "DISABLED",
                },
                "source_behavior": {
                    "source_ip_entropy_bits": round(
                        math.log2(self._source_total) - self._source_weighted_log_counts / self._source_total
                        if self._source_total else 0.0, 6,
                    ),
                    "window_unique_destination_hosts": len(destinations),
                    "window_unique_destination_ports": len(ports),
                    "window_source_packet_count": self._source_counts.get(state.source_ip, 0),
                    "window_protocol_distribution": dict(self._window_protocol_counts),
                    "out_of_order_window_packet_count": self.out_of_order_window_packet_count,
                },
                "directional_volume": {
                    "available": direction_available,
                    "unavailable_reason": None if direction_available else "Protected network direction is not configured or cannot be inferred for every packet in this flow.",
                    "direction": direction, "inbound_bytes": inbound_bytes, "outbound_bytes": outbound_bytes,
                    "internal_bytes": state.direction_bytes.get("INTERNAL", 0),
                    "external_bytes": state.direction_bytes.get("EXTERNAL", 0),
                    "known_inbound_bytes": state.inbound_bytes,
                    "known_outbound_bytes": state.outbound_bytes,
                    "unknown_direction_bytes": state.unknown_direction_bytes,
                    "packet_counts": direction_packet_counts,
                    "byte_counts": direction_byte_counts,
                    "outbound_inbound_ratio": round(ratio, 6) if ratio is not None else None,
                    "window": {
                        "available": window_direction_available,
                        "inbound_bytes": state.window_inbound_bytes if window_direction_available else None,
                        "outbound_bytes": state.window_outbound_bytes if window_direction_available else None,
                        "unknown_direction_bytes": state.window_unknown_direction_bytes,
                        "packet_counts": window_direction_packet_counts,
                        "byte_counts": window_direction_byte_counts,
                        "outbound_inbound_ratio": (
                            round(state.window_outbound_bytes / max(state.window_inbound_bytes, 1), 6)
                            if window_direction_available else None
                        ),
                    },
                },
                "packet_size": {"minimum_bytes": state.packet_size_min, "maximum_bytes": state.packet_size_max,
                                "mean_bytes": round(state.byte_count / state.packet_count, 6) if state.packet_count else None},
            },
            "availability": {"dns": "available" if dns_available else "not_observed",
                             "encrypted_transport_metadata": "available" if encrypted_available else "not_observed",
                             "directional_bytes": "available" if direction_available else "not_configured_or_unknown"},
        }

    def snapshot(self, limit: int = 100) -> dict[str, Any]:
        if limit <= 0:
            raise ValueError("feature record limit must be greater than zero")
        states = sorted(self._flows.values(), key=lambda item: (item.byte_count, item.packet_count), reverse=True)
        records = [self._record(state, state.last_timestamp or "") for state in states[:limit]]
        cumulative = {
            name: {"packets": int(self._capture_direction_packets.get(name, 0)),
                   "bytes": int(self._capture_direction_bytes.get(name, 0))}
            for name in DIRECTION_BUCKETS
        }
        window = {
            name: {"packets": int(self._window_direction_packets.get(name, 0)),
                   "bytes": int(self._window_direction_bytes.get(name, 0))}
            for name in DIRECTION_BUCKETS
        }
        return {"feature_schema_version": FEATURE_SCHEMA_VERSION, "window_seconds": self.window_seconds,
                "tracked_flow_count": len(self._flows), "untracked_packet_count": self.untracked_packet_count,
                "out_of_order_window_packet_count": self.out_of_order_window_packet_count,
                "capture_directional_statistics": {
                    "classification_status": self.direction_classification_status,
                    "window_seconds": self.window_seconds,
                    "window_packet_limit": self.max_window_packets,
                    "cumulative": cumulative,
                    "window": window,
                "timestamped_packet_count": self._capture_timestamped_packets,
                "missing_timestamp_count": self._capture_missing_timestamp_packets,
                "untimestamped_packets_excluded_from_window": self._capture_missing_timestamp_packets,
                "window_timestamp_semantics": "Only packets with valid capture timestamps can be assigned to the sliding time window.",
                },
                "record_limit": limit, "records_truncated": len(self._flows) > limit or self.untracked_packet_count > 0,
                "records": records}


def direction_bytes(source_is_protected: bool | None, total: int) -> tuple[int | None, int | None, str | None]:
    """Return directional bytes only when the monitored network boundary is known."""
    if source_is_protected is True:
        return 0, total, "OUTBOUND"
    if source_is_protected is False:
        return total, 0, "INBOUND"
    return None, None, None
