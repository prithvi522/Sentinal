from __future__ import annotations

import time
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import ARP, DNS, DNSQR, Ether, ICMP, ICMPv6EchoRequest, IP, IPv6, Raw, TCP, UDP, wrpcap
from scapy.utils import PcapNgWriter
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints.traffic_ingestion import router
from app.core.config import settings
from app.db.session import Base, get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.services.unidirectional import ingestion


def _packet_set():
    return [
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=41000, dport=443, flags="S") / Raw(load=b"one-way"),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="198.51.100.21") / TCP(sport=41001, dport=443, flags="S") / Raw(load=b"no handshake"),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IPv6(src="2001:db8::10", dst="2001:db8::20") / UDP(sport=53000, dport=53) / Raw(load=b"dns"),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="192.0.2.11", dst="198.51.100.22") / ICMP(type=8),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IPv6(src="2001:db8::11", dst="2001:db8::21") / ICMPv6EchoRequest(),
    ]


@pytest.fixture
def capture_client(tmp_path, monkeypatch):
    database = create_engine(f"sqlite:///{tmp_path / 'capture-test.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=database)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=database)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "capture-files")
    monkeypatch.setattr(settings, "pcap_upload_temp_dir", str(tmp_path / "upload-temp"))
    monkeypatch.setattr(ingestion, "SessionLocal", session_factory)

    app = FastAPI()
    app.include_router(router, prefix="/api/v1/unidirectional")
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, email="analyst@example.test", full_name="Test Analyst", password_hash="not-used"
    )

    def get_test_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    client = TestClient(app)
    try:
        yield client, session_factory, tmp_path
    finally:
        client.close()
        database.dispose()


def _wait_until_complete(client: TestClient, capture_id: str, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/unidirectional/captures/{capture_id}")
        assert response.status_code == 200
        capture = response.json()
        if capture["status"] not in {"QUEUED", "PROCESSING"}:
            return capture
        time.sleep(0.01)
    raise AssertionError("capture did not finish before the test timeout")


def test_pcap_upload_extracts_ipv4_ipv6_one_way_metadata_and_paginates(capture_client, tmp_path):
    client, _, _ = capture_client
    packets = _packet_set()
    pcap_path = tmp_path / "one-way.pcap"
    wrpcap(str(pcap_path), packets)

    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("one-way.pcap", pcap_path.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert response.status_code == 202
    capture_id = response.json()["capture_id"]
    result = _wait_until_complete(client, capture_id)

    assert result["status"] == "COMPLETED"
    assert result["packet_count"] == len(packets)
    assert result["byte_count"] == sum(len(packet) for packet in packets)
    assert result["protocol_distribution"] == {"TCP": 2, "UDP": 1, "ICMP": 1, "ICMPv6": 1}
    assert result["unique_source_count"] == 4
    assert result["unique_destination_count"] == 5
    assert result["flow_count"] == 5
    assert result["packet_metadata_count"] == 5
    assert any(flow["protocol"] == "TCP" and flow["tcp_syn_count"] == 1 for flow in result["flow_summaries"])

    history = client.get("/api/v1/unidirectional/captures")
    assert history.status_code == 200
    assert history.json()["items"][0]["capture_id"] == capture_id

    features = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features?page=1&page_size=2")
    assert features.status_code == 200
    assert features.json()["source_type"] == "OFFLINE_REPLAY"
    assert features.json()["source_provenance"] == "OFFLINE_REPLAY"
    assert features.json()["observation_classification"] == "HISTORICAL"
    assert features.json()["source_origin_status"] == "NOT_RECORDED"
    assert features.json()["feature_schema_version"] == "1.0"
    assert features.json()["total_flow_count"] == 5
    assert features.json()["retained_feature_count"] == 5
    assert features.json()["feature_records_available"] is True
    assert features.json()["window_packet_limit"] > 0
    assert features.json()["total_pages"] == 3
    record = features.json()["items"][0]
    assert record["source_capture"] == capture_id
    assert record["source_type"] == "OFFLINE_REPLAY"
    assert record["observation_classification"] == "HISTORICAL"
    assert record["feature_groups"]["traffic_volume"]["cumulative"]["packet_count"] >= 1
    assert record["feature_groups"]["encrypted_transport"]["payload_decryption"] == "DISABLED"

    page = client.get(f"/api/v1/unidirectional/captures/{capture_id}/packets?page=1&page_size=2")
    assert page.status_code == 200
    assert page.json()["total_items"] == 5
    assert page.json()["total_pages"] == 3
    assert page.json()["items"][0]["source_ip"] == "192.0.2.10"
    assert page.json()["items"][0]["tcp_flags"] == "S"
    assert page.json()["items"][1]["flow_id"] != page.json()["items"][0]["flow_id"]
    second_page = client.get(f"/api/v1/unidirectional/captures/{capture_id}/packets?page=2&page_size=2")
    assert len(second_page.json()["items"]) == 2
    assert second_page.json()["items"][0]["packet_number"] == 3


def test_pcapng_upload_is_parsed(capture_client, tmp_path):
    client, _, _ = capture_client
    pcapng_path = tmp_path / "capture.pcapng"
    writer = PcapNgWriter(str(pcapng_path))
    writer.write(IP(src="203.0.113.4", dst="203.0.113.8") / UDP(sport=1234, dport=53))
    writer.close()

    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("capture.pcapng", pcapng_path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 202
    result = _wait_until_complete(client, response.json()["capture_id"])
    assert result["status"] == "COMPLETED"
    assert result["packet_count"] == 1
    assert result["protocol_distribution"] == {"UDP": 1}


def test_dns_question_is_extracted_as_metadata_only_feature(capture_client, tmp_path):
    client, session_factory, _ = capture_client
    pcap_path = tmp_path / "dns-feature.pcap"
    packet = IP(src="192.0.2.25", dst="198.51.100.53") / UDP(sport=53000, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="telemetry.example.net", qtype="A"),
    )
    wrpcap(str(pcap_path), [packet])
    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": (pcap_path.name, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 202
    capture_id = response.json()["capture_id"]
    assert _wait_until_complete(client, capture_id)["status"] == "COMPLETED"

    result = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features")
    record = result.json()["items"][0]
    dns = record["feature_groups"]["dns"]
    assert dns["available"] is True
    assert dns["query_count"] == 1
    assert dns["name_samples"][0]["name"] == "telemetry.example.net"
    assert dns["name_samples"][0]["qtype"] == 1
    retained = next(ingestion.iter_packet_metadata(capture_id, 1))
    assert retained["dns_packet_metadata"]["candidate"] is True
    assert retained["dns_packet_metadata"]["message_type"] == "QUERY"
    assert retained["dns_packet_metadata"]["questions"][0]["name"] == "telemetry.example.net."
    assert retained["dns_packet_metadata"]["questions"][0]["qclass"] == 1

    # Rebuild a Feature 2 record from retained Feature 1 packet metadata.
    with session_factory() as db:
        capture = db.get(TrafficCapture, capture_id)
        capture.flow_summaries = [
            {key: value for key, value in item.items() if key != "feature_record"}
            for item in capture.flow_summaries
        ]
        capture.directional_statistics = None
        db.commit()
    rebuilt = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features")
    assert rebuilt.status_code == 200
    assert rebuilt.json()["items"][0]["feature_groups"]["dns"]["available"] is True
    assert rebuilt.json()["items"][0]["feature_groups"]["dns"]["name_samples"][0]["name"] == "telemetry.example.net"
    assert retained["transport_protocol"] == "UDP"


def test_invalid_signature_is_rejected_without_creating_history(capture_client):
    client, session_factory, _ = capture_client
    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("not-a-capture.pcap", b"this is not a pcap", "application/octet-stream")},
    )
    assert response.status_code == 415
    with session_factory() as db:
        assert db.query(TrafficCapture).count() == 0


def test_cancellation_stops_a_slow_packet_stream(capture_client, tmp_path, monkeypatch):
    client, _, _ = capture_client
    packet = IP(src="192.0.2.1", dst="198.51.100.1") / UDP(sport=1000, dport=2000)

    class SlowReader:
        f = None

        def __iter__(self):
            for _ in range(500):
                time.sleep(0.004)
                yield packet

        def close(self):
            return None

    monkeypatch.setattr(ingestion, "PcapReader", lambda _path: SlowReader())
    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("slow.pcap", b"\xd4\xc3\xb2\xa1data", "application/octet-stream")},
    )
    assert response.status_code == 202
    capture_id = response.json()["capture_id"]
    cancel = client.post(f"/api/v1/unidirectional/captures/{capture_id}/cancel")
    assert cancel.status_code == 200
    result = _wait_until_complete(client, capture_id)
    assert result["status"] == "CANCELLED"
    assert result["packet_count"] < 500
    assert client.get(f"/api/v1/unidirectional/captures/{capture_id}/features").status_code == 409


def test_feature_records_are_available_while_capture_is_processing(capture_client, monkeypatch):
    client, _, _ = capture_client
    monkeypatch.setattr(ingestion.settings, "pcap_feature_publish_interval_packets", 40)
    packet = _packet_set()[0]

    class SlowReader:
        def __init__(self):
            self.remaining = 400

        def __iter__(self):
            return self

        def __next__(self):
            if self.remaining <= 0:
                raise StopIteration
            self.remaining -= 1
            time.sleep(0.002)
            return packet

        def close(self):
            return None

    monkeypatch.setattr(ingestion, "PcapReader", lambda _path: SlowReader())
    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("incremental.pcap", b"\xd4\xc3\xb2\xa1data", "application/octet-stream")},
    )
    assert response.status_code == 202
    capture_id = response.json()["capture_id"]

    deadline = time.monotonic() + 3
    streamed = None
    while time.monotonic() < deadline:
        result = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features")
        assert result.status_code == 200
        streamed = result.json()
        if streamed["capture_status"] == "PROCESSING" and streamed["retained_feature_count"]:
            break
        time.sleep(0.01)

    assert streamed["capture_status"] == "PROCESSING"
    assert streamed["retained_feature_count"] == 1
    assert streamed["items"][0]["feature_groups"]["traffic_volume"]["cumulative"]["packet_count"] >= 40
    assert client.post(f"/api/v1/unidirectional/captures/{capture_id}/cancel").status_code == 200
    assert _wait_until_complete(client, capture_id)["status"] == "CANCELLED"


def test_metadata_retention_limit_keeps_aggregate_counts_accurate(capture_client, tmp_path, monkeypatch):
    client, _, _ = capture_client
    monkeypatch.setattr(ingestion.settings, "pcap_metadata_packet_limit", 2)
    packets = _packet_set()
    pcap_path = tmp_path / "bounded.pcap"
    wrpcap(str(pcap_path), packets)

    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("bounded.pcap", pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 202
    result = _wait_until_complete(client, response.json()["capture_id"])
    assert result["packet_count"] == len(packets)
    assert result["packet_metadata_count"] == 2
    assert result["packet_metadata_truncated"] is True


def test_truncated_capture_records_error_without_crashing_api(capture_client):
    client, _, _ = capture_client
    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": ("truncated.pcap", b"\xd4\xc3\xb2\xa1", "application/octet-stream")},
    )
    assert response.status_code == 202
    result = _wait_until_complete(client, response.json()["capture_id"])
    assert result["status"] == "FAILED"
    assert result["error_count"] >= 1
    assert result["errors"]


def test_signature_validator_accepts_supported_magic_bytes():
    assert ingestion.is_supported_pcap_signature(b"\xd4\xc3\xb2\xa1")
    assert ingestion.is_supported_pcap_signature(b"\x0a\x0d\x0d\x0a")
    assert not ingestion.is_supported_pcap_signature(b"PK\x03\x04")


def test_stale_temp_upload_cleanup_handles_interrupted_runs_and_preserves_recent_files(tmp_path, monkeypatch):
    old_file = tmp_path / "old-capture.upload"
    recent_file = tmp_path / "recent-capture.upload"
    active_file = tmp_path / "active-capture.upload"
    for path in (old_file, recent_file, active_file):
        path.write_bytes(b"temporary-test-data")
    now = time.time()
    old_timestamp = now - ingestion.STALE_UPLOAD_SECONDS - 60
    import os
    os.utime(old_file, (old_timestamp, old_timestamp))
    monkeypatch.setattr(ingestion, "_active_capture_id", "active-capture")

    removed = ingestion.cleanup_stale_upload_files(tmp_path, now=now)

    assert removed == 1
    assert not old_file.exists()
    assert recent_file.exists()
    assert active_file.exists()


def test_health_reports_parser_storage_and_database(capture_client):
    client, _, _ = capture_client
    response = client.get("/api/v1/unidirectional/captures/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "healthy"
    assert response.json()["read_only"] is True
    assert response.json()["feature_extraction"] == "available"
    assert response.json()["feature_schema_version"] == "1.0"
    assert response.json()["feature_configuration"]["window_seconds"] > 0


def test_upload_persists_actual_ipv4_ipv6_directional_totals_and_admin_config(capture_client, tmp_path, monkeypatch):
    client, _, _ = capture_client
    monkeypatch.setattr(settings, "protected_network_cidrs", "192.0.2.0/24,2001:db8:2::/48")
    packets = [
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="198.51.100.10") / UDP(sport=1000, dport=2000),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="203.0.113.10", dst="192.0.2.11") / UDP(sport=1001, dport=2001),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="192.0.2.12") / UDP(sport=1002, dport=2002),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IPv6(src="2001:db8:2::10", dst="2001:db8:ffff::10") / UDP(sport=1003, dport=2003),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IPv6(src="2001:db8:ffff::11", dst="2001:db8:2::11") / UDP(sport=1004, dport=2004),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="203.0.113.20", dst="198.51.100.20") / UDP(sport=1005, dport=2005),
        Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / ARP(psrc="192.0.2.1", pdst="192.0.2.2"),
    ]
    pcap_path = tmp_path / "directional-reproducible.pcap"
    wrpcap(str(pcap_path), packets)

    response = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": (pcap_path.name, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 202
    capture = _wait_until_complete(client, response.json()["capture_id"])
    assert capture["status"] == "COMPLETED"
    assert capture["byte_count"] == sum(len(packet) for packet in packets)

    stats = capture["directional_statistics"]
    expected = {
        "INBOUND": {"packets": 2, "bytes": len(packets[1]) + len(packets[4])},
        "OUTBOUND": {"packets": 2, "bytes": len(packets[0]) + len(packets[3])},
        "INTERNAL": {"packets": 1, "bytes": len(packets[2])},
        "EXTERNAL": {"packets": 1, "bytes": len(packets[5])},
        "UNKNOWN": {"packets": 1, "bytes": len(packets[6])},
    }
    assert stats["classification_status"] == "enabled"
    assert stats["cumulative"] == expected
    assert stats["window"] == expected

    features = client.get(f"/api/v1/unidirectional/captures/{capture['capture_id']}/features")
    assert features.status_code == 200
    assert features.json()["directional_statistics"]["cumulative"] == expected

    analyst_configuration = client.get("/api/v1/unidirectional/configuration")
    assert analyst_configuration.status_code == 200
    assert "configured_cidrs" not in analyst_configuration.json()
    assert analyst_configuration.json()["configuration_saved"] is False
    client.app.dependency_overrides[get_current_user] = lambda: User(
        id=2, email="admin@example.test", full_name="Test Admin", password_hash="not-used", role="admin",
    )
    config = client.get("/api/v1/unidirectional/configuration")
    assert config.status_code == 200
    assert config.json()["configured_cidrs"] == ["192.0.2.0/24", "2001:db8:2::/48"]
    assert config.json()["configuration_valid"] is True
    assert config.json()["network_count"] == 2
    assert config.json()["ipv4_supported"] is True
    assert config.json()["ipv6_supported"] is True
    assert config.json()["ipv4_configured"] is True
    assert config.json()["ipv6_configured"] is True
    assert config.json()["classification_available"] is True

    monkeypatch.setattr(settings, "protected_network_cidrs", "192.0.2.1/24")
    invalid_config = client.get("/api/v1/unidirectional/configuration")
    assert invalid_config.status_code == 200
    assert invalid_config.json()["configuration_valid"] is False
    assert invalid_config.json()["direction_classification_status"] == "invalid"
    assert "192.0.2.1/24" in invalid_config.json()["errors"][0]
    safe_health = client.get("/api/v1/unidirectional/captures/health")
    assert safe_health.json()["direction_classification_status"] == "invalid"
    assert "configured_cidrs" not in safe_health.json()


def test_completed_feature1_capture_builds_feature2_from_retained_packet_metadata(capture_client, tmp_path, monkeypatch):
    client, session_factory, _ = capture_client
    monkeypatch.setattr(settings, "protected_network_cidrs", "192.0.2.0/24")
    packets = _packet_set()
    repeated = packets[0].copy()
    repeated.time = float(packets[0].time) + 2.0
    packets.insert(1, repeated)
    pcap_path = tmp_path / "legacy-feature1.pcap"
    wrpcap(str(pcap_path), packets)

    upload = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": (pcap_path.name, pcap_path.read_bytes(), "application/octet-stream")},
    )
    assert upload.status_code == 202
    capture_id = upload.json()["capture_id"]
    completed = _wait_until_complete(client, capture_id)
    assert completed["status"] == "COMPLETED"

    # Simulate a completed Feature 1 record created before Feature 2 was stored.
    with session_factory() as db:
        capture = db.get(TrafficCapture, capture_id)
        capture.flow_summaries = [
            {key: value for key, value in item.items() if key != "feature_record"}
            for item in capture.flow_summaries
        ]
        capture.directional_statistics = None
        db.commit()

    result = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features")
    assert result.status_code == 200
    body = result.json()
    assert body["capture_status"] == "COMPLETED"
    assert body["feature_source"] == "retained_packet_metadata"
    assert body["feature_data_complete"] is True
    assert body["feature_packets_processed"] == len(packets)
    assert body["capture_statistics"]["packet_count"] == len(packets)
    assert body["capture_statistics"]["byte_count"] == sum(len(packet) for packet in packets)
    assert body["capture_statistics"]["average_packet_size_bytes"] == round(
        sum(len(packet) for packet in packets) / len(packets), 6,
    )
    assert body["capture_statistics"]["protocol_distribution"] == {
        "TCP": 3, "UDP": 1, "ICMP": 1, "ICMPv6": 1,
    }
    assert body["retained_feature_count"] == 5

    repeated_flow = next(
        item for item in body["items"]
        if item["feature_groups"]["traffic_volume"]["cumulative"]["packet_count"] == 2
    )
    groups = repeated_flow["feature_groups"]
    assert groups["traffic_volume"]["cumulative"]["byte_count"] == len(packets[0]) + len(repeated)
    assert groups["traffic_volume"]["cumulative"]["duration_seconds"] == 2.0
    assert groups["traffic_volume"]["cumulative"]["packets_per_second"] == 1.0
    assert groups["traffic_volume"]["cumulative"]["bytes_per_second"] == round(
        (len(packets[0]) + len(repeated)) / 2.0, 6,
    )
    assert groups["packet_size"]["mean_bytes"] == round((len(packets[0]) + len(repeated)) / 2, 6)
    assert groups["timing"]["cumulative_interarrival"]["mean_seconds"] == 2.0
    assert groups["timing"]["cumulative_interarrival"]["available"] is True
    assert groups["directional_volume"]["packet_counts"]["OUTBOUND"] == 2
    assert repeated_flow["flow"]["protocol"] == "TCP"

    packet_page = client.get(f"/api/v1/unidirectional/captures/{capture_id}/packets?page=1&page_size=20")
    assert packet_page.status_code == 200
    assert packet_page.json()["total_items"] == len(packets)
    assert packet_page.json()["items"][0]["packet_size_bytes"] == len(packets[0])
