from datetime import datetime, timedelta, timezone

import pytest

from app.services.unidirectional.features import (
    FEATURE_SCHEMA_VERSION,
    StreamingFeatureExtractor,
    normalize_feature_record_availability,
)


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _packet(offset, **overrides):
    packet = {
        "timestamp": BASE + timedelta(seconds=offset),
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "source_port": 53000,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_size_bytes": 100,
    }
    packet.update(overrides)
    return packet


def test_streaming_records_have_standard_schema_and_accurate_flow_features():
    extractor = StreamingFeatureExtractor("capture-1", window_seconds=10)
    first = extractor.consume(_packet(0, tcp_flags="S", direction="OUTBOUND"))
    current = extractor.consume(_packet(
        0.5,
        packet_size_bytes=300,
        tcp_flags="A",
        direction="OUTBOUND",
        dns_queries=[{"name": "example.com", "qtype": 1}],
        encrypted_metadata={"tls_version": "TLS 1.3", "ja3": "abc", "payload": "must-not-be-retained"},
    ))

    assert first["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert current["source_capture"] == "capture-1"
    assert current["flow_id"] == first["flow_id"]
    assert current["first_observation"] == first["first_observation"]
    groups = current["feature_groups"]
    assert groups["traffic_volume"]["cumulative"]["packet_count"] == 2
    assert groups["traffic_volume"]["cumulative"]["byte_count"] == 400
    assert groups["traffic_volume"]["window"]["packets_per_second"] == 4
    assert groups["timing"]["cumulative_interarrival"]["mean_seconds"] == 0.5
    assert groups["tcp"]["syn_count"] == 1
    assert groups["tcp"]["syn_ratio"] == 0.5
    assert groups["tcp"]["window_syn_count"] == 1
    assert groups["tcp"]["window_syn_rate_per_second"] == 2
    assert groups["dns"]["name_samples"][0]["name"] == "example.com"
    assert groups["dns"]["name_samples"][0]["qtype"] == 1
    assert groups["dns"]["window_query_count"] == 1
    assert groups["encrypted_transport"]["metadata"] == {"tls_version": "TLS 1.3", "ja3": "abc"}
    assert groups["encrypted_transport"]["window_candidate_packet_count"] == 2
    assert groups["encrypted_transport"]["payload_decryption"] == "DISABLED"
    assert groups["directional_volume"]["outbound_bytes"] == 400
    assert groups["directional_volume"]["window"]["outbound_bytes"] == 400
    assert groups["source_behavior"]["window_protocol_distribution"] == {"TCP": 2}
    assert groups["source_behavior"]["source_ip_entropy_bits"] == 0
    assert current["availability"]["directional_bytes"] == "available"


def test_sliding_window_expires_old_packet_contributions_and_tracks_source_fanout():
    extractor = StreamingFeatureExtractor(window_seconds=5, max_window_packets=10)
    first = extractor.consume(_packet(0))
    extractor.consume(_packet(1, destination_ip="198.51.100.21", destination_port=80))
    latest = extractor.consume(_packet(6.1, packet_size_bytes=50))

    source = latest["feature_groups"]["source_behavior"]
    volume = latest["feature_groups"]["traffic_volume"]["window"]
    assert volume["packet_count"] == 1
    assert volume["byte_count"] == 50
    assert source["window_unique_destination_hosts"] == 1
    assert source["window_unique_destination_ports"] == 1
    assert source["source_ip_entropy_bits"] == 0
    assert latest["flow_id"] == first["flow_id"]


def test_source_ip_entropy_is_incremental_and_windowed():
    extractor = StreamingFeatureExtractor(window_seconds=5)
    extractor.consume(_packet(0))
    second = extractor.consume(_packet(1, source_ip="192.0.2.11", source_port=53001))
    assert second["feature_groups"]["source_behavior"]["source_ip_entropy_bits"] == 1
    latest = extractor.consume(_packet(6.1, source_ip="192.0.2.11", source_port=53001))
    assert latest["feature_groups"]["source_behavior"]["source_ip_entropy_bits"] == 0


def test_unknown_direction_and_missing_protocol_evidence_are_explicit():
    record = StreamingFeatureExtractor().consume(_packet(0))
    groups = record["feature_groups"]
    assert groups["directional_volume"]["available"] is False
    assert groups["directional_volume"]["inbound_bytes"] is None
    assert groups["dns"]["available"] is False
    assert groups["dns"]["unavailable_reason"]
    assert groups["encrypted_transport"]["transport_hint"] == "TLS_CANDIDATE"
    assert groups["encrypted_transport"]["metadata_available"] is False
    assert groups["encrypted_transport"]["payload_decryption"] == "DISABLED"
    assert groups["traffic_volume"]["cumulative"]["duration_seconds"] is None
    assert groups["traffic_volume"]["cumulative"]["duration_available"] is False
    assert groups["traffic_volume"]["cumulative"]["duration_unavailable_reason"]
    assert groups["traffic_volume"]["cumulative"]["packets_per_second"] is None
    assert groups["traffic_volume"]["window"]["packets_per_second"] is None
    assert groups["timing"]["cumulative_interarrival"]["available"] is False
    assert groups["timing"]["cumulative_interarrival"]["mean_seconds"] is None


def test_missing_capture_timestamp_is_counted_without_fabricating_time_metrics():
    extractor = StreamingFeatureExtractor("live-session-1", direction_classification_status="enabled")
    record = extractor.consume(_packet(0, timestamp=None, direction="OUTBOUND", packet_size_bytes=54))

    assert record is not None
    cumulative = record["feature_groups"]["traffic_volume"]["cumulative"]
    window = record["feature_groups"]["traffic_volume"]["window"]
    assert cumulative["packet_count"] == 1
    assert cumulative["byte_count"] == 54
    assert cumulative["timestamped_packet_count"] == 0
    assert cumulative["missing_timestamp_count"] == 1
    assert cumulative["duration_seconds"] is None
    assert cumulative["packets_per_second"] is None
    assert cumulative["rate_available"] is False
    assert "missing" in cumulative["rate_unavailable_reason"].lower()
    assert window["packet_count"] == 0
    assert window["duration_seconds"] is None
    assert window["packets_per_second"] is None
    assert record["window_start"] is None
    assert record["window_end"] is None
    assert record["feature_groups"]["directional_volume"]["byte_counts"]["OUTBOUND"] == 54
    assert extractor.snapshot()["capture_directional_statistics"]["missing_timestamp_count"] == 1


def test_missing_timestamp_breaks_interarrival_chain_and_invalidates_flow_rate():
    extractor = StreamingFeatureExtractor()
    extractor.consume(_packet(0))
    extractor.consume(_packet(1, timestamp=None))
    record = extractor.consume(_packet(2))

    cumulative = record["feature_groups"]["traffic_volume"]["cumulative"]
    interarrival = record["feature_groups"]["timing"]["cumulative_interarrival"]
    assert cumulative["packet_count"] == 3
    assert cumulative["duration_seconds"] is None
    assert cumulative["packets_per_second"] is None
    assert cumulative["missing_timestamp_count"] == 1
    assert interarrival["sample_count"] == 0
    assert interarrival["mean_seconds"] is None
    assert interarrival["available"] is False


def test_zero_capture_time_span_is_measured_but_rate_remains_unavailable():
    extractor = StreamingFeatureExtractor()
    extractor.consume(_packet(1))
    record = extractor.consume(_packet(1, packet_size_bytes=100))

    cumulative = record["feature_groups"]["traffic_volume"]["cumulative"]
    assert cumulative["duration_available"] is True
    assert cumulative["duration_seconds"] == 0
    assert cumulative["rate_available"] is False
    assert cumulative["packets_per_second"] is None
    assert "zero" in cumulative["rate_unavailable_reason"].lower()


def test_legacy_single_packet_snapshot_normalizes_zero_duration_to_unavailable():
    legacy = {
        "feature_groups": {
            "traffic_volume": {
                "cumulative": {"packet_count": 1, "duration_seconds": 0, "rate_available": False},
                "window": {"packet_count": 1, "duration_seconds": 0, "rate_available": False},
            },
            "timing": {
                "cumulative_interarrival": {"sample_count": 0, "mean_seconds": None},
                "window_interarrival": {"sample_count": 0, "mean_seconds": None},
            },
        },
    }

    result = normalize_feature_record_availability(legacy)
    assert result["feature_groups"]["traffic_volume"]["cumulative"]["duration_seconds"] is None
    assert result["feature_groups"]["traffic_volume"]["cumulative"]["duration_available"] is False
    assert result["feature_groups"]["traffic_volume"]["window"]["duration_seconds"] is None
    assert result["feature_groups"]["timing"]["cumulative_interarrival"]["available"] is False
    assert legacy["feature_groups"]["traffic_volume"]["cumulative"]["duration_seconds"] == 0

def test_direction_totals_are_unavailable_when_any_packet_direction_is_unknown():
    extractor = StreamingFeatureExtractor()
    extractor.consume(_packet(0, direction="INBOUND"))
    record = extractor.consume(_packet(1, direction="UNKNOWN"))
    directional = record["feature_groups"]["directional_volume"]
    assert directional["available"] is False
    assert directional["inbound_bytes"] is None
    assert directional["known_inbound_bytes"] == 100
    assert directional["unknown_direction_bytes"] == 100
    assert directional["unavailable_reason"]


def test_capture_direction_totals_include_all_classes_and_slide_with_time_window():
    extractor = StreamingFeatureExtractor(
        "direction-capture", window_seconds=2, direction_classification_status="enabled",
    )
    extractor.consume(_packet(0, direction="INBOUND", packet_size_bytes=110))
    extractor.consume(_packet(1, direction="OUTBOUND", packet_size_bytes=220))
    extractor.consume(_packet(4, direction="INTERNAL", packet_size_bytes=330))
    extractor.consume(_packet(4.5, direction="EXTERNAL", packet_size_bytes=440))
    extractor.consume(_packet(5, direction="UNKNOWN", packet_size_bytes=550))
    extractor.consume(_packet(5.5, source_ip=None, direction="OUTBOUND", packet_size_bytes=660))

    stats = extractor.snapshot()["capture_directional_statistics"]
    assert stats["classification_status"] == "enabled"
    assert stats["cumulative"] == {
        "INBOUND": {"packets": 1, "bytes": 110},
        "OUTBOUND": {"packets": 1, "bytes": 220},
        "INTERNAL": {"packets": 1, "bytes": 330},
        "EXTERNAL": {"packets": 1, "bytes": 440},
        "UNKNOWN": {"packets": 2, "bytes": 1210},
    }
    assert stats["window"] == {
        "INBOUND": {"packets": 0, "bytes": 0},
        "OUTBOUND": {"packets": 0, "bytes": 0},
        "INTERNAL": {"packets": 1, "bytes": 330},
        "EXTERNAL": {"packets": 1, "bytes": 440},
        "UNKNOWN": {"packets": 2, "bytes": 1210},
    }


def test_state_and_window_limits_report_omitted_feature_flows():
    extractor = StreamingFeatureExtractor(max_flows=1, max_window_packets=1)
    first = extractor.consume(_packet(0))
    second = extractor.consume(_packet(
        1,
        source_ip="192.0.2.11",
        source_port=53001,
        destination_ip="198.51.100.30",
        destination_port=80,
    ))

    snapshot = extractor.snapshot(limit=1)
    assert first is not None
    assert second is None
    assert snapshot["tracked_flow_count"] == 1
    assert snapshot["untracked_packet_count"] == 1
    assert snapshot["records_truncated"] is True
    assert len(snapshot["records"]) == 1
    assert snapshot["records"][0]["feature_groups"]["traffic_volume"]["window"]["packet_count"] == 0


def test_late_capture_timestamps_are_counted_and_excluded_from_time_window():
    extractor = StreamingFeatureExtractor(window_seconds=10)
    extractor.consume(_packet(2))
    record = extractor.consume(_packet(1))
    assert record["feature_groups"]["traffic_volume"]["cumulative"]["packet_count"] == 2
    assert record["feature_groups"]["traffic_volume"]["window"]["packet_count"] == 1
    assert record["feature_groups"]["timing"]["out_of_order_timestamp_count"] == 1
    assert record["feature_groups"]["timing"]["cumulative_interarrival"]["sample_count"] == 0
    assert record["feature_groups"]["timing"]["cumulative_interarrival"]["mean_seconds"] is None
    assert record["feature_groups"]["timing"]["out_of_order_window_packet_count"] == 1
    assert extractor.snapshot()["out_of_order_window_packet_count"] == 1


def test_invalid_timestamp_and_zero_limits_are_rejected():
    with pytest.raises(ValueError, match="timestamp"):
        StreamingFeatureExtractor().consume(_packet(0, timestamp="not-a-timestamp"))
    with pytest.raises(ValueError, match="limits"):
        StreamingFeatureExtractor(max_flows=0)
