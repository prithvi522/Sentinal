from __future__ import annotations

import asyncio
import hashlib
import json
import struct
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from scapy.all import Ether, IP, Raw, TCP, wrpcap
from scapy.utils import PcapReader

from app.api.deps import get_current_user
from app.api.v1.endpoints import encrypted_traffic as encrypted_endpoint
from app.api.v1.endpoints import websocket as websocket_endpoint
from app.db.session import Base, get_db
from app.models.encrypted_traffic import EncryptedTrafficObservation
from app.models.user import User
from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration
from app.services.unidirectional import encrypted_traffic as encrypted_service
from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser, parse_quic_header
from app.services import websocket_tickets
from app.services.websocket_manager import ws_manager
from app.core.config import settings
from app.services.realtime.manager import LiveCaptureManager


def _extension(identifier: int, value: bytes = b"") -> bytes:
    return struct.pack("!HH", identifier, len(value)) + value


def _client_hello(*, tls13: bool = True, grease: bool = False, reference_ja4: bool = False,
                  include_sni: bool = True) -> bytes:
    if reference_ja4:
        ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9,
                   0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
        extension_ids = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
                         0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
    else:
        ciphers = [0x1301, 0x1302]
        extension_ids = [0, 10, 11, 13, 16] + ([43] if tls13 else [])
    if not include_sni:
        extension_ids = [identifier for identifier in extension_ids if identifier != 0]
    if grease:
        ciphers.insert(0, 0x0A0A)
        extension_ids.insert(1, 0x1A1A)
    cipher_vector = b"".join(struct.pack("!H", item) for item in ciphers)
    extensions = []
    for identifier in extension_ids:
        if identifier == 0:
            host = b"example.test"
            name = b"\x00" + struct.pack("!H", len(host)) + host
            value = struct.pack("!H", len(name)) + name
        elif identifier == 10:
            groups = struct.pack("!HH", 0x001D, 0x0017)
            value = struct.pack("!H", len(groups)) + groups
        elif identifier == 11:
            value = b"\x01\x00"
        elif identifier == 13:
            signatures = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601] if reference_ja4 else [0x0403, 0x0804]
            signature_bytes = b"".join(struct.pack("!H", item) for item in signatures)
            value = struct.pack("!H", len(signature_bytes)) + signature_bytes
        elif identifier == 16:
            protocol = b"h2"
            alpn = bytes([len(protocol)]) + protocol
            value = struct.pack("!H", len(alpn)) + alpn
        elif identifier == 43:
            versions = [0x0304, 0x0303] if tls13 else [0x0303]
            version_bytes = b"".join(struct.pack("!H", item) for item in versions)
            value = bytes([len(version_bytes)]) + version_bytes
        else:
            value = b""
        extensions.append(_extension(identifier, value))
    if grease:
        extensions[1] = _extension(0x1A1A, b"")
    ext_bytes = b"".join(extensions)
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", len(cipher_vector))
            + cipher_vector + b"\x01\x00" + struct.pack("!H", len(ext_bytes)) + ext_bytes)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _server_hello() -> bytes:
    extensions = _extension(43, b"\x03\x04") + _extension(0x0A0A, b"")
    body = b"\x03\x03" + bytes(range(32, 64)) + b"\x00\x13\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def _packet(payload: bytes, *, flow_id: str = "client-flow", sequence: int = 1, timestamp: float = 1_700_000_000,
            source_port: int = 51514, destination_port: int = 443) -> dict:
    return {
        "flow_id": flow_id, "timestamp": timestamp, "source_ip": "192.0.2.10", "destination_ip": "198.51.100.20",
        "source_port": source_port, "destination_port": destination_port, "transport_protocol": "TCP",
        "packet_size_bytes": len(payload) + 54,
        "_encrypted_transport_segment": {"transport": "TCP", "sequence": sequence, "flags": 0, "payload": payload},
    }


def valid_configuration(**overrides) -> EncryptedTrafficConfiguration:
    values = {
        "enabled": True, "tls_enabled": True, "quic_enabled": False,
        "fingerprint_analysis_enabled": True, "ja3_enabled": True, "ja3s_enabled": True, "ja4_enabled": True,
        "behavior_analysis_enabled": False, "observation_windows_seconds": [10, 60],
        "minimum_observation_count": 2, "maximum_tracked_flows": 1000,
        "maximum_retained_observations": 5000, "maximum_retained_alerts": 500,
        "alert_cooldown_seconds": 30, "deduplication_scope": "directional_flow_category",
        "metrics_publish_interval_packets": 2, "rare_fingerprint_maximum_occurrences": 1,
        "fingerprint_severity": "MEDIUM", "metadata_anomaly_analysis_enabled": False,
        "tls_metadata_anomaly_minimum_observations": None, "tls_metadata_anomaly_severity": None,
        "minimum_packets_for_behavior": None, "packet_size_cv_threshold": None,
        "interarrival_cv_threshold": None, "destination_concentration_threshold": None,
        "behavior_severity": None, "quic_metadata_anomaly_minimum_observations": None, "quic_severity": None,
    }
    values.update(overrides)
    return EncryptedTrafficConfiguration.model_validate(values)


@pytest.fixture
def encrypted_store(tmp_path, monkeypatch):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'encrypted-traffic.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(encrypted_service, "SessionLocal", factory)
    try:
        yield factory
    finally:
        database_engine.dispose()


def test_tls_clienthello_ja3_grease_and_ja4_reference_vector():
    parser = PassiveEncryptedPacketParser()
    result = parser.inspect(_packet(_client_hello(reference_ja4=True), timestamp=1_700_000_000))
    assert result["hello_type"] == "CLIENT_HELLO"
    assert result["tls_version"] == "TLS 1.3"
    assert result["sni"] == "example.test"
    assert result["ja3_canonical"] == (
        "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,"
        "27-0-51-16-17513-23-45-13-5-35-18-43-65281-11-10-21,29-23,0"
    )
    assert result["ja3"] == hashlib.md5(result["ja3_canonical"].encode("ascii"), usedforsecurity=False).hexdigest()
    assert result["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert result["ja4_status"] == "AVAILABLE"
    grease = parser.inspect(_packet(_client_hello(grease=True), flow_id="greased-flow", sequence=10000))
    assert 0x0A0A not in grease["cipher_suites"]
    assert 0x1A1A not in grease["extension_ids"]


def test_tls_serverhello_ja3s_and_disabled_fingerprint_switches():
    parser = PassiveEncryptedPacketParser()
    result = parser.inspect(_packet(_server_hello(), flow_id="server-flow", source_port=443, destination_port=51514))
    assert result["hello_type"] == "SERVER_HELLO"
    assert result["ja3s_canonical"] == "771,4865,43"
    assert result["ja3s"] == hashlib.md5(b"771,4865,43", usedforsecurity=False).hexdigest()
    disabled = PassiveEncryptedPacketParser().inspect(
        _packet(_client_hello(), flow_id="disabled-flow"), ja3_enabled=False, ja4_enabled=False,
    )
    assert disabled["ja3"] is None and disabled["ja3_status"] == "DISABLED_BY_CONFIGURATION"
    assert disabled["ja4"] is None and disabled["ja4_status"] == "DISABLED_BY_CONFIGURATION"


def test_tls12_split_handshake_partial_and_encrypted_record_are_reported_without_payload():
    parser = PassiveEncryptedPacketParser()
    hello = _client_hello(tls13=False)
    split = len(hello) // 2
    first = parser.inspect(_packet(hello[:split], sequence=100, timestamp=1_700_000_000))
    second = parser.inspect(_packet(hello[split:], sequence=100 + split, timestamp=1_700_000_001))
    assert first["status"] == "INCOMPLETE_HANDSHAKE"
    assert "ja3" not in first
    assert second["hello_type"] == "CLIENT_HELLO"
    assert second["tls_version"] == "TLS 1.2"
    app_record = b"\x17\x03\x03\x00\x06" + b"secret"
    encrypted = parser.inspect(_packet(app_record, flow_id="application-data", sequence=5000))
    assert encrypted["status"] == "ENCRYPTED_CONTENT_UNAVAILABLE"
    assert encrypted["tls_record_type_name"] == "APPLICATION_DATA"
    assert "secret" not in json.dumps(encrypted)
    assert encrypted["payload_decryption"] == "DISABLED"


def test_real_pcap_reader_supplies_observed_tls_packet_incrementally(tmp_path):
    capture_path = tmp_path / "visible-clienthello.pcap"
    packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51514, dport=443, seq=1000, flags="PA") / Raw(load=_client_hello())
    packet.time = 1_700_000_000.125
    wrpcap(str(capture_path), [packet])
    parser = PassiveEncryptedPacketParser()
    with PcapReader(str(capture_path)) as reader:
        observed = next(iter(reader))
        ip = observed[IP]
        tcp = observed[TCP]
        parsed_packet = {
            "timestamp": float(observed.time), "source_ip": ip.src, "destination_ip": ip.dst,
            "source_port": int(tcp.sport), "destination_port": int(tcp.dport),
            "transport_protocol": "TCP", "packet_size_bytes": len(observed), "flow_id": "pcap-visible-flow",
            "_encrypted_transport_segment": parser.packet_segment(observed),
        }
        metadata = parser.inspect(parsed_packet)
    assert metadata["hello_type"] == "CLIENT_HELLO"
    assert metadata["ja3"]
    assert metadata["timestamp"] == 1_700_000_000.125


def test_live_recent_packet_view_does_not_retain_transient_transport_payload():
    manager = LiveCaptureManager()
    packet = Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51514, dport=443, seq=1000, flags="PA") / Raw(load=_client_hello())
    packet.time = 1_700_000_000.125
    normalized = manager._normalize(packet)
    assert normalized and normalized["_encrypted_transport_segment"]["payload"]
    manager._update_flow(normalized)
    assert manager.recent_packets
    assert "_encrypted_transport_segment" not in manager.recent_packets[-1]


def test_truncated_and_malformed_tls_are_safe():
    parser = PassiveEncryptedPacketParser()
    truncated = parser.inspect(_packet(b"\x16\x03\x03\x00", flow_id="truncated"))
    assert truncated["status"] == "TRUNCATED_RECORD"
    malformed = b"\x16\x03\x03\x00\x04\x01\x00\x00\x00"
    bad = parser.inspect(_packet(malformed, flow_id="malformed", sequence=1000))
    assert bad["status"] == "UNSUPPORTED_TLS_STRUCTURE"
    observed_sni = parser.inspect(_packet(_client_hello(), flow_id="sni-observed", sequence=10000))
    missing_sni = parser.inspect(_packet(_client_hello(include_sni=False), flow_id="sni-missing", sequence=20000))
    assert observed_sni["sni"] == "example.test" and observed_sni["sni_status"] == "OBSERVED"
    assert missing_sni["sni"] is None and missing_sni["sni_status"] == "NOT_OBSERVED"


def test_quic_invariant_header_versions_and_safe_truncation():
    v1 = parse_quic_header(bytes.fromhex("c00000000102010203040506"))
    assert v1["status"] == "AVAILABLE" and v1["packet_type"] == "INITIAL"
    assert v1["destination_connection_id_length"] == 2 and v1["source_connection_id_length"] == 3
    assert v1["payload_decryption"] == "DISABLED"
    v2 = parse_quic_header(bytes.fromhex("d06b3343cf0000"))
    assert v2["packet_type"] == "INITIAL"
    unsupported = parse_quic_header(bytes.fromhex("c0000000990000"))
    assert unsupported["status"] == "UNSUPPORTED_QUIC_VERSION"
    short = parse_quic_header(bytes.fromhex("400102030405"))
    assert short["status"] == "SHORT_HEADER_METADATA_LIMITED"
    assert short["spin_bit"] == "UNAVAILABLE_HEADER_PROTECTED"
    assert parse_quic_header(b"\xc0\x00")["status"] == "TRUNCATED_PACKET"


def test_configuration_schema_rejects_missing_invalid_and_unbounded_values():
    base = valid_configuration().model_dump()
    for change in [
        {"metrics_publish_interval_packets": 0}, {"metrics_publish_interval_packets": -1},
        {"metrics_publish_interval_packets": 1.5}, {"metrics_publish_interval_packets": "10"},
        {"metrics_publish_interval_packets": None}, {"metrics_publish_interval_packets": 1_000_001},
        {"observation_windows_seconds": [2, 2]}, {"deduplication_scope": "destination"},
    ]:
        with pytest.raises(Exception):
            EncryptedTrafficConfiguration.model_validate({**base, **change})
    missing = dict(base)
    del missing["metrics_publish_interval_packets"]
    with pytest.raises(Exception):
        EncryptedTrafficConfiguration.model_validate(missing)


def test_admin_configuration_api_persists_and_analyst_is_forbidden(encrypted_store):
    admin = User(id=1, email="admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    current = {"user": admin}
    app = FastAPI()
    app.include_router(encrypted_endpoint.router, prefix="/api/v1/unidirectional/encrypted")
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    def override_db():
        db = encrypted_store()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    try:
        path = "/api/v1/unidirectional/encrypted/configuration"
        unconfigured = client.get(path)
        assert unconfigured.status_code == 200
        assert unconfigured.json()["state"] == "UNCONFIGURED"
        assert unconfigured.json()["configuration"] is None
        assert client.get("/api/v1/unidirectional/encrypted/status").json()["active_worker_count"] == 0
        configuration = valid_configuration().model_dump(mode="json")
        saved = client.put(path, json=configuration)
        assert saved.status_code == 200, saved.text
        assert saved.json()["configuration"] == configuration
        retrieved = client.get(path)
        assert retrieved.status_code == 200
        assert retrieved.json()["configuration"] == configuration
        invalid = {**configuration, "metrics_publish_interval_packets": 0}
        rejected = client.put(path, json=invalid)
        assert rejected.status_code == 422
        assert any("metrics_publish_interval_packets" in ".".join(str(part) for part in issue["loc"])
                   for issue in rejected.json()["detail"])
        restarted = encrypted_service.EncryptedTrafficEngine()
        loaded, version, errors = restarted.load_configuration()
        assert errors == [] and loaded is not None and version == 1
        current["user"] = analyst
        analyst_config = client.get(path)
        assert analyst_config.status_code == 200
        assert analyst_config.json()["configuration"] == configuration
        assert client.put(path, json=configuration).status_code == 403
    finally:
        client.close()


def test_incremental_engine_alert_evidence_persistence_metrics_and_no_payload_storage(encrypted_store):
    engine = encrypted_service.EncryptedTrafficEngine(queue_capacity=32)
    emitted = []

    async def broadcaster(event):
        emitted.append(event)

    engine.set_broadcaster(broadcaster)
    engine.persist_configuration(valid_configuration(maximum_retained_alerts=1), updated_by="test-admin")

    async def run():
        started = await engine.start_source("PCAP_REPLAY", source_run_id="test-run", capture_id="test-capture")
        assert started["started"] is True
        for index, hello in enumerate((_client_hello(tls13=True), _client_hello(tls13=False))):
            packet = {
                "timestamp": 1_700_000_000 + index,
                "source_ip": f"192.0.2.{10 + index}", "destination_ip": "198.51.100.20",
                "source_port": 50000 + index, "destination_port": 443, "transport_protocol": "TCP",
                "flow_id": f"flow-{index}", "packet_size_bytes": 100,
                "_encrypted_transport_segment": {"transport": "TCP", "sequence": 1, "flags": 0, "payload": hello},
            }
            assert await engine.submit_packet(packet, "PCAP_REPLAY", capture_id="test-capture")
        await asyncio.to_thread(engine.queue.join)
        active = engine.source_status("PCAP_REPLAY")
        assert active["metrics"]["packets_processed"] == 2
        assert active["metrics"]["metrics_publish_count"] == 1
        assert active["metrics"]["alerts_generated"] >= 1
        assert len(active["alerts"]) <= 1
        assert len(engine._runs["PCAP_REPLAY"]["last_alerts"]) <= 1
        assert all(flow["capture_time_packets_per_second"] is None for flow in active["flows"])
        await engine.stop_source("PCAP_REPLAY")
        result = engine.history(limit=10, capture_id="test-capture")
        assert result["total"] == 1
        alert = result["items"][0]
        assert alert["source_type"] == "PCAP_REPLAY"
        assert alert["flow_references"]
        assert alert["confidence_score"] is None
        assert emitted
        observation = engine.observations(limit=10, capture_id="test-capture")["items"][0]
        stored = json.dumps(observation)
        assert "_encrypted_transport_segment" not in stored
        assert "payload" not in observation

    asyncio.run(run())


def test_missing_capture_timestamps_and_simulated_input_do_not_create_detection_alerts(encrypted_store):
    engine = encrypted_service.EncryptedTrafficEngine(queue_capacity=8)
    engine.persist_configuration(valid_configuration(), updated_by="test-admin")

    async def run():
        await engine.start_source("PCAP_REPLAY", source_run_id="missing-time-run", capture_id="missing-time-capture")
        for index in range(2):
            packet = {
                "source_ip": f"192.0.2.{30 + index}", "destination_ip": "198.51.100.40",
                "source_port": 51000 + index, "destination_port": 443, "transport_protocol": "TCP",
                "flow_id": f"missing-time-{index}", "packet_size_bytes": 80,
                "encrypted_transport_metadata": {"classification": "TLS", "status": "AVAILABLE",
                    "hello_type": "CLIENT_HELLO", "ja3": f"missing-time-{index}",
                    "tls_version": "TLS 1.3", "payload_decryption": "DISABLED"},
            }
            assert await engine.submit_packet(packet, "PCAP_REPLAY", capture_id="missing-time-capture")
        assert not await engine.submit_packet({"simulated": True, "timestamp": 1_700_000_000}, "PCAP_REPLAY")
        await asyncio.to_thread(engine.queue.join)
        source = engine.source_status("PCAP_REPLAY")
        assert source["metrics"]["missing_timestamps"] == 2
        assert source["metrics"]["alerts_generated"] == 0
        assert all(flow["capture_time_packets_per_second"] is None for flow in source["flows"])
        await engine.stop_source("PCAP_REPLAY")
        assert engine.history(limit=10, capture_id="missing-time-capture")["total"] == 0

    asyncio.run(run())


def test_feature7_alert_reaches_existing_authenticated_websocket_manager(encrypted_store, monkeypatch):
    database = encrypted_store()
    database.add(User(id=77, email="feature7-admin@example.test", full_name="Feature7 Admin",
                      password_hash="unused", role="admin", is_active=True))
    database.commit()
    database.close()
    engine = encrypted_service.EncryptedTrafficEngine(queue_capacity=16)
    engine.persist_configuration(valid_configuration(), updated_by="feature7-admin")
    engine.set_broadcaster(ws_manager.broadcast_json)
    app = FastAPI()
    app.include_router(encrypted_endpoint.router, prefix="/api/v1/unidirectional/encrypted")
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    app.dependency_overrides[get_current_user] = lambda: User(
        id=77, email="feature7-admin@example.test", full_name="Feature7 Admin", password_hash="unused", role="admin", is_active=True,
    )

    @app.post("/_test/publish-feature7-alert")
    async def publish_feature7_alert():
        await engine.start_source("PCAP_REPLAY", source_run_id="websocket-feature7-run", capture_id="websocket-feature7-capture")
        for index, hello in enumerate((_client_hello(tls13=True), _client_hello(tls13=False))):
            packet = _packet(hello, flow_id=f"ws-flow-{index}", sequence=1,
                             timestamp=1_700_000_100 + index)
            packet["source_ip"] = f"192.0.2.{60 + index}"
            packet["_encrypted_transport_segment"]["sequence"] = 1
            await engine.submit_packet(packet, "PCAP_REPLAY", capture_id="websocket-feature7-capture")
        await asyncio.to_thread(engine.queue.join)
        await engine.stop_source("PCAP_REPLAY")
        return {"alerts": engine.source_status("PCAP_REPLAY")["metrics"]["alerts_generated"]}

    websocket_tickets.websocket_ticket_store.clear()
    monkeypatch.setattr(websocket_tickets, "SessionLocal", encrypted_store)
    client = TestClient(app)
    try:
        ticket_response = client.post("/api/v1/ws/ticket", headers={"Origin": settings.frontend_origin})
        assert ticket_response.status_code == 200
        with client.websocket_connect(f"/api/v1/ws/alerts?ticket={ticket_response.json()['ticket']}",
                                      headers={"Origin": settings.frontend_origin}) as socket:
            published = client.post("/_test/publish-feature7-alert")
            assert published.status_code == 200 and published.json()["alerts"] >= 1
            event = socket.receive_json()
            assert event["type"] == "encrypted_traffic_alert"
            assert event["payload"]["origin"] == "sih26145"
            assert event["payload"]["simulated"] is False
            assert event["payload"]["payload_decryption"] == "DISABLED"
    finally:
        client.close()
        websocket_tickets.websocket_ticket_store.clear()


def test_metadata_storage_model_is_registered_and_timestamp_parsing_rejects_missing_values():
    assert EncryptedTrafficObservation.__tablename__ == "encrypted_traffic_observations"
    assert encrypted_service.parse_timestamp(None) is None
    assert encrypted_service.parse_timestamp("not-a-timestamp") is None
    assert encrypted_service.parse_timestamp(datetime.now(timezone.utc)) is not None
