from __future__ import annotations

import time
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, ICMP, ICMPv6EchoRequest, IP, IPv6, Raw, TCP, UDP, wrpcap
from scapy.utils import PcapNgWriter
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints.traffic_ingestion import router
from app.db.session import Base, get_db
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.services.unidirectional import ingestion


def _packet_set():
    return [
        Ether(dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=41000, dport=443, flags="S") / Raw(load=b"one-way"),
        Ether(dst="00:11:22:33:44:55") / IP(src="192.0.2.10", dst="198.51.100.21") / TCP(sport=41001, dport=443, flags="S") / Raw(load=b"no handshake"),
        Ether(dst="00:11:22:33:44:55") / IPv6(src="2001:db8::10", dst="2001:db8::20") / UDP(sport=53000, dport=53) / Raw(load=b"dns"),
        Ether(dst="00:11:22:33:44:55") / IP(src="192.0.2.11", dst="198.51.100.22") / ICMP(type=8),
        Ether(dst="00:11:22:33:44:55") / IPv6(src="2001:db8::11", dst="2001:db8::21") / ICMPv6EchoRequest(),
    ]


@pytest.fixture
def capture_client(tmp_path, monkeypatch):
    database = create_engine(f"sqlite:///{tmp_path / 'capture-test.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=database)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=database)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "capture-files")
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


def test_health_reports_parser_storage_and_database(capture_client):
    client, _, _ = capture_client
    response = client.get("/api/v1/unidirectional/captures/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "healthy"
    assert response.json()["read_only"] is True
