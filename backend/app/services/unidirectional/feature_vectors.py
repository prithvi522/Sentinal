"""Versioned, payload-free vectors built from the actual Feature 2 contract."""
from __future__ import annotations

import math
from typing import Any

FEATURE_SCHEMA_VERSION = "sih26145-hybrid-v1"
INPUT_FEATURE_SCHEMA_VERSION = "1.0"

# Names and units are a stable public model contract. Missing observations remain
# None in the vector and receive a separate mask only inside the trained model.
FEATURE_UNITS: dict[str, str] = {
    "packet_count": "packets", "byte_count": "bytes", "duration_seconds": "seconds",
    "packets_per_second": "packets/second", "bytes_per_second": "bytes/second",
    "packet_size_minimum_bytes": "bytes", "packet_size_maximum_bytes": "bytes",
    "packet_size_mean_bytes": "bytes", "interarrival_mean_seconds": "seconds",
    "interarrival_stddev_seconds": "seconds", "interarrival_cv": "ratio",
    "syn_count": "packets", "syn_ratio": "ratio", "syn_rate_per_second": "packets/second",
    "dns_query_count": "queries", "source_ip_entropy_bits": "bits",
    "unique_destination_hosts": "hosts", "unique_destination_ports": "ports",
    "source_packet_count": "packets", "encrypted_candidate_packet_count": "packets",
    "encrypted_metadata_available": "boolean-as-number", "direction_inbound_packets": "packets",
    "direction_outbound_packets": "packets", "direction_internal_packets": "packets",
    "direction_external_packets": "packets", "direction_unknown_packets": "packets",
    "direction_inbound_bytes": "bytes", "direction_outbound_bytes": "bytes",
    "direction_internal_bytes": "bytes", "direction_external_bytes": "bytes",
    "direction_unknown_bytes": "bytes", "protocol_tcp": "boolean-as-number",
    "protocol_udp": "boolean-as-number", "protocol_icmp": "boolean-as-number",
    "protocol_dns": "boolean-as-number", "protocol_tls_quic": "boolean-as-number",
    "protocol_other": "boolean-as-number",
}
FEATURE_NAMES = tuple(FEATURE_UNITS)


class FeatureVectorError(ValueError):
    def __init__(self, code: str, detail: str):
        self.code = code
        super().__init__(detail)


def _number(value: Any, path: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FeatureVectorError("INVALID_FEATURE_VALUE", f"{path} must be a finite number or null")
    number = float(value)
    if not math.isfinite(number):
        raise FeatureVectorError("INVALID_FEATURE_VALUE", f"{path} must be finite")
    return number


def build_feature_vector(
    record: dict[str, Any], *, capture_id: str | None = None, source_type: str | None = None,
) -> dict[str, Any]:
    """Validate and flatten a Feature 2 record without converting missing values to zero."""
    if not isinstance(record, dict):
        raise FeatureVectorError("INVALID_FEATURE_RECORD", "Feature record must be an object")
    source_version = record.get("feature_schema_version")
    if source_version != INPUT_FEATURE_SCHEMA_VERSION:
        raise FeatureVectorError(
            "FEATURE_SCHEMA_VERSION_MISMATCH",
            f"Expected Feature 2 schema {INPUT_FEATURE_SCHEMA_VERSION}, received {source_version!r}",
        )
    flow_id = record.get("flow_id") or record.get("feature_id")
    if not isinstance(flow_id, str) or not flow_id.strip():
        raise FeatureVectorError("FLOW_REFERENCE_MISSING", "Feature 2 record has no flow_id")
    groups = record.get("feature_groups")
    if not isinstance(groups, dict):
        raise FeatureVectorError("FEATURE_GROUPS_MISSING", "Feature 2 record has no feature_groups object")

    traffic = groups.get("traffic_volume") if isinstance(groups.get("traffic_volume"), dict) else {}
    cumulative = traffic.get("cumulative") if isinstance(traffic.get("cumulative"), dict) else {}
    timing = groups.get("timing") if isinstance(groups.get("timing"), dict) else {}
    iat = timing.get("cumulative_interarrival") if isinstance(timing.get("cumulative_interarrival"), dict) else {}
    tcp = groups.get("tcp") if isinstance(groups.get("tcp"), dict) else {}
    dns = groups.get("dns") if isinstance(groups.get("dns"), dict) else {}
    encrypted = groups.get("encrypted_transport") if isinstance(groups.get("encrypted_transport"), dict) else {}
    behavior = groups.get("source_behavior") if isinstance(groups.get("source_behavior"), dict) else {}
    directional = groups.get("directional_volume") if isinstance(groups.get("directional_volume"), dict) else {}
    direction_packets = directional.get("packet_counts") if isinstance(directional.get("packet_counts"), dict) else {}
    direction_bytes = directional.get("byte_counts") if isinstance(directional.get("byte_counts"), dict) else {}
    packet_size = groups.get("packet_size") if isinstance(groups.get("packet_size"), dict) else {}
    flow = record.get("flow") if isinstance(record.get("flow"), dict) else {}

    values: dict[str, float | None] = {
        "packet_count": _number(cumulative.get("packet_count"), "traffic_volume.cumulative.packet_count"),
        "byte_count": _number(cumulative.get("byte_count"), "traffic_volume.cumulative.byte_count"),
        "duration_seconds": _number(cumulative.get("duration_seconds"), "traffic_volume.cumulative.duration_seconds"),
        "packets_per_second": _number(cumulative.get("packets_per_second"), "traffic_volume.cumulative.packets_per_second"),
        "bytes_per_second": _number(cumulative.get("bytes_per_second"), "traffic_volume.cumulative.bytes_per_second"),
        "packet_size_minimum_bytes": _number(packet_size.get("minimum_bytes"), "packet_size.minimum_bytes"),
        "packet_size_maximum_bytes": _number(packet_size.get("maximum_bytes"), "packet_size.maximum_bytes"),
        "packet_size_mean_bytes": _number(packet_size.get("mean_bytes"), "packet_size.mean_bytes"),
        "interarrival_mean_seconds": _number(iat.get("mean_seconds"), "timing.cumulative_interarrival.mean_seconds"),
        "interarrival_stddev_seconds": _number(iat.get("stddev_seconds"), "timing.cumulative_interarrival.stddev_seconds"),
        "interarrival_cv": _number(iat.get("coefficient_of_variation"), "timing.cumulative_interarrival.coefficient_of_variation"),
        "syn_count": _number(tcp.get("syn_count"), "tcp.syn_count"),
        "syn_ratio": _number(tcp.get("syn_ratio"), "tcp.syn_ratio"),
        "syn_rate_per_second": _number(tcp.get("syn_rate_per_second"), "tcp.syn_rate_per_second"),
        "dns_query_count": _number(dns.get("query_count"), "dns.query_count"),
        "source_ip_entropy_bits": _number(behavior.get("source_ip_entropy_bits"), "source_behavior.source_ip_entropy_bits"),
        "unique_destination_hosts": _number(behavior.get("window_unique_destination_hosts"), "source_behavior.window_unique_destination_hosts"),
        "unique_destination_ports": _number(behavior.get("window_unique_destination_ports"), "source_behavior.window_unique_destination_ports"),
        "source_packet_count": _number(behavior.get("window_source_packet_count"), "source_behavior.window_source_packet_count"),
        "encrypted_candidate_packet_count": _number(encrypted.get("candidate_packet_count"), "encrypted_transport.candidate_packet_count"),
        "encrypted_metadata_available": 1.0 if encrypted.get("metadata_available") is True else 0.0 if encrypted.get("metadata_available") is False else None,
        "direction_inbound_packets": _number(direction_packets.get("INBOUND"), "directional_volume.packet_counts.INBOUND"),
        "direction_outbound_packets": _number(direction_packets.get("OUTBOUND"), "directional_volume.packet_counts.OUTBOUND"),
        "direction_internal_packets": _number(direction_packets.get("INTERNAL"), "directional_volume.packet_counts.INTERNAL"),
        "direction_external_packets": _number(direction_packets.get("EXTERNAL"), "directional_volume.packet_counts.EXTERNAL"),
        "direction_unknown_packets": _number(direction_packets.get("UNKNOWN"), "directional_volume.packet_counts.UNKNOWN"),
        "direction_inbound_bytes": _number(direction_bytes.get("INBOUND"), "directional_volume.byte_counts.INBOUND"),
        "direction_outbound_bytes": _number(direction_bytes.get("OUTBOUND"), "directional_volume.byte_counts.OUTBOUND"),
        "direction_internal_bytes": _number(direction_bytes.get("INTERNAL"), "directional_volume.byte_counts.INTERNAL"),
        "direction_external_bytes": _number(direction_bytes.get("EXTERNAL"), "directional_volume.byte_counts.EXTERNAL"),
        "direction_unknown_bytes": _number(direction_bytes.get("UNKNOWN"), "directional_volume.byte_counts.UNKNOWN"),
    }
    protocol = str(flow.get("protocol") or "").upper()
    if not protocol:
        for key in ("protocol_tcp", "protocol_udp", "protocol_icmp", "protocol_dns", "protocol_tls_quic", "protocol_other"):
            values[key] = None
        protocol_family = {}
    else:
        protocol_family = {
            "protocol_tcp": protocol in {"TCP", "TLS"},
            "protocol_udp": protocol == "UDP",
            "protocol_icmp": protocol in {"ICMP", "ICMPV6", "ICMP6"},
            "protocol_dns": protocol == "DNS",
            "protocol_tls_quic": protocol in {"TLS", "QUIC"},
        }
    for key, observed in protocol_family.items():
        values[key] = 1.0 if observed else 0.0
    if protocol:
        values["protocol_other"] = 1.0 if not any(protocol_family.values()) else 0.0

    availability: dict[str, str] = {}
    statuses = record.get("availability") if isinstance(record.get("availability"), dict) else {}
    for name, value in values.items():
        if value is not None:
            availability[name] = "OBSERVED"
        elif name.startswith("direction_"):
            availability[name] = "UNOBSERVED_DIRECTION"
        elif name.startswith("encrypted_"):
            availability[name] = str(statuses.get("encrypted_transport_metadata") or "UNSUPPORTED_OR_NOT_OBSERVED").upper()
        else:
            availability[name] = "MISSING"

    source_type = str(source_type or record.get("source_type") or "").upper() or None
    supported_groups = {"traffic_volume", "timing", "tcp", "dns", "encrypted_transport", "source_behavior", "directional_volume", "packet_size"}
    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "input_feature_schema_version": source_version,
        "feature_names": list(FEATURE_NAMES),
        "units": dict(FEATURE_UNITS),
        "values": values,
        "availability": availability,
        "unsupported_input_feature_groups": sorted(set(groups) - supported_groups),
        "capture_id": capture_id or record.get("source_capture"),
        "flow_id": flow_id,
        "source_type": source_type,
        "timestamp": record.get("last_observation") or record.get("timestamp"),
        "direction": flow.get("direction"),
        "feature_extraction_version": record.get("feature_schema_version"),
    }
