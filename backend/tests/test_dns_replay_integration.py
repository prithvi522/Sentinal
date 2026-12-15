from __future__ import annotations

import asyncio
import hashlib

from scapy.all import DNS, DNSQR, IP, UDP, wrpcap
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.api.deps import get_current_user
from app.api.v1.endpoints import websocket as websocket_endpoint
from app.core.config import settings
from app.models.user import User
from app.services import websocket_tickets
from app.services.websocket_manager import ws_manager
from app.services.unidirectional import ingestion
from app.services.unidirectional import dns_detection as dns_service
from app.services.unidirectional import dns_detection as dns_service
from app.services.unidirectional import replay as replay_module
from app.schemas.dns_detection import DnsDetectionConfiguration
from app.services.unidirectional.dns_detection import DnsDetectionEngine
from app.schemas.dns_detection import DnsDetectionConfiguration


def _config():
    return DnsDetectionConfiguration.model_validate({
        "enabled": True, "dga_enabled": True, "tunnelling_enabled": True,
        "observation_windows_seconds": [10, 60], "minimum_dns_queries": 2, "ngram_sizes": [2, 3],
        "dga_entropy_threshold": 0.0, "dga_digit_ratio_threshold": 0.0,
        "dga_maximum_vowel_ratio": 1.0, "dga_rare_ngram_ratio_threshold": 0.0,
        "dga_minimum_label_length": 1, "dga_minimum_indicators": 1, "dga_minimum_severity": "MEDIUM",
        "tunnelling_maximum_label_length": 1, "tunnelling_maximum_query_length": 1,
        "tunnelling_minimum_unique_subdomains": 2, "tunnelling_minimum_queries_per_second": 0.01,
        "tunnelling_label_entropy_threshold": 0.0, "tunnelling_txt_query_proportion_threshold": 0.0,
        "tunnelling_minimum_indicators": 1, "tunnelling_minimum_severity": "HIGH",
        "alert_cooldown_seconds": 5, "deduplication_scope": "source_domain_category",
        "metrics_publish_interval_packets": 2, "maximum_retained_observations": 100,
        "maximum_retained_alerts": 100,
    })


class _Websocket:
    async def broadcast_json(self, _message):
        return None


class _TrafficEngine:
    def __init__(self):
        self.source_metrics = {"pcap_replay": {"queue_drops": 0, "processing_errors": 0}}
        self.queue = asyncio.Queue(maxsize=8)
        self.ws = _Websocket()

    async def submit(self, _record, source=None):
        return source == "sih_replay"

    async def stop_workers(self, _source):
        return None


class _NoopDetector:
    def __init__(self):
        self._metrics = {"PCAP_REPLAY": {"alerts_generated": 0, "alerts_updated": 0, "alert_generation_latency_ms_total": 0.0}}

    async def start_source(self, *_args):
        return {"started": False, "reason": "not configured for this integration test"}

    async def submit_packet(self, *_args, **_kwargs):
        return False

    async def stop_source(self, *_args):
        return None

    def source_status(self, source):
        return {"state": "UNCONFIGURED", "capture_id": source}

    def status(self):
        return {"sources": {"PCAP_REPLAY": {"state": "UNCONFIGURED"}}, "configuration_state": "UNCONFIGURED", "configuration_errors": [], "active_worker_count": 0}


def _database(monkeypatch, tmp_path):
    database_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(dns_service, "SessionLocal", factory)
    return factory, database_engine


def test_incremental_real_dns_pcap_replay_generates_persisted_evidence(tmp_path, monkeypatch):
    factory, database_engine = _database(monkeypatch, tmp_path)
    capture_path = tmp_path / "offline-dns-test.pcap"
    packets = []
    for index, timestamp in enumerate([1_700_000_000, 1_700_000_001, 1_700_000_003, 1_700_000_008]):
        packet = IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=53000 + index, dport=53) / DNS(
            id=100 + index, rd=1, qd=DNSQR(qname="x7k29asd91kqz8vn4m2.example.test", qtype=16 if index == 3 else 1),
        )
        packet.time = timestamp
        packets.append(packet)
    wrpcap(str(capture_path), packets)
    detector = DnsDetectionEngine(queue_capacity=32)
    detector.persist_configuration(_config(), updated_by="offline-test-admin")
    monkeypatch.setattr(replay_module, "dns_detection_engine", detector)
    monkeypatch.setattr(replay_module, "ddos_detection_engine", _NoopDetector())
    monkeypatch.setattr(replay_module, "recon_detection_engine", _NoopDetector())
    monkeypatch.setattr(replay_module, "botnet_detection_engine", _NoopDetector())
    monkeypatch.setattr(replay_module.settings, "pcap_feature_window_seconds", 3.0)
    manager = replay_module.PcapReplayManager(_TrafficEngine())

    async def execute():
        started = await manager.start(capture_path, file_name=capture_path.name,
                                      file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(), speed=0, owns_file=False)
        await manager.task
        return started, manager.overview()

    try:
        started, result = asyncio.run(execute())
        run = detector.source_status("PCAP_REPLAY")
        alerts = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id=started["replay_id"])["items"]
        assert result["state"] == "COMPLETED", result["error"]
        assert result["metrics"]["packets_processed"] == 4
        assert result["metrics"]["dns_detection"]["dns_queries"] == 4
        assert run["state"] == "COMPLETED"
        assert run["metrics"]["dns_queries"] == 4
        assert run["observation_windows"]["10"]["query_count"] == 4
        assert run["observation_windows"]["10"]["queries_per_second_observed_span"] == 4 / 8
        assert any(alert["threat_class"] == "DGA_SUSPICIOUS_DOMAIN_INDICATOR" for alert in alerts)
        alert = next(alert for alert in alerts if alert["threat_class"] == "DGA_SUSPICIOUS_DOMAIN_INDICATOR")
        assert alert["source_type"] == "PCAP_REPLAY"
        assert alert["capture_id"] == started["replay_id"]
        assert alert["contributing_flow_ids"]
        assert alert["evidence"]["domain_features"]["character_entropy_bits"] is not None
        assert result["metrics"]["dns_detection"]["queue_drops"] == 0
    finally:
        database_engine.dispose()


def test_historical_analysis_uses_retained_dns_metadata_and_separates_provenance(tmp_path, monkeypatch):
    factory, database_engine = _database(monkeypatch, tmp_path)
    detector = DnsDetectionEngine(queue_capacity=16)
    detector.persist_configuration(_config(), updated_by="offline-test-admin")
    observations = []
    for index, timestamp in enumerate([1_700_001_000, 1_700_001_001, 1_700_001_002]):
        observations.append({
            "timestamp": timestamp, "source_ip": "192.0.2.15", "destination_ip": "198.51.100.53",
            "source_port": 53000 + index, "destination_port": 53, "protocol": "UDP",
            "packet_size_bytes": 76, "flow_id": f"historical-flow-{index}",
            "dns_packet_metadata": {"candidate": True, "parse_status": "PARSED", "message_type": "QUERY",
                                    "transport_protocol": "UDP", "questions": [{"name": "z9k7q1.example.test", "qtype": 1, "qclass": 1}]},
        })

    async def run():
        return await detector.analyze_historical_packets("historical-capture-1", iter(observations),
                                                         metadata_truncated=True, expected_packet_count=4)

    try:
        result = asyncio.run(run())
        alerts = detector.history(limit=10, source_type="HISTORICAL_CAPTURE", capture_id="historical-capture-1")["items"]
        assert result["state"] == "COMPLETED"
        assert result["metrics"]["dns_queries"] == 3
        assert result["metrics"]["metadata_truncated"] is True
        assert result["metrics"]["expected_capture_packet_count"] == 4
        assert result["metrics"]["historical_packets_accepted"] == 3
        assert alerts and alerts[0]["source_type"] == "HISTORICAL_CAPTURE"
        assert alerts[0]["capture_id"] == "historical-capture-1"
    finally:
        database_engine.dispose()


def test_evidence_alert_is_delivered_over_existing_authenticated_websocket(tmp_path, monkeypatch):
    factory, database_engine = _database(monkeypatch, tmp_path)
    monkeypatch.setattr(websocket_tickets, "SessionLocal", factory)
    user = User(id=703, email="dns-ws-admin@example.test", full_name="DNS Admin", password_hash="unused", role="admin", is_active=True)
    db = factory()
    db.add(user)
    db.commit()
    db.close()
    websocket_tickets.websocket_ticket_store.clear()
    detector = DnsDetectionEngine(queue_capacity=16)
    config = _config().model_dump(mode="json")
    config["observation_windows_seconds"] = [60]
    detector.persist_configuration(DnsDetectionConfiguration.model_validate(config), updated_by=user.email)
    detector.set_broadcaster(ws_manager.broadcast_json)
    app = FastAPI()
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    app.dependency_overrides[get_current_user] = lambda: user
    monkeypatch.setattr(dns_service, "dns_detection_engine", detector)

    @app.post("/_test/emit-dns-alert")
    async def emit_dns_alert():
        await detector.start_source("PCAP_REPLAY", "ws-dns-run", "ws-dns-capture")
        for index in range(2):
            packet = IP(src="192.0.2.70", dst="198.51.100.53") / UDP(sport=53000 + index, dport=53) / DNS(
                id=index + 1, rd=1, qd=DNSQR(qname="x7k29asd91kqz8vn4m2.example.test", qtype="A"),
            )
            packet.time = 1_700_002_000 + index
            metadata = ingestion._dns_packet_metadata(packet)
            accepted = await detector.submit_packet({
                "timestamp": float(packet.time), "source_ip": "192.0.2.70", "destination_ip": "198.51.100.53",
                "source_port": 53000 + index, "destination_port": 53, "protocol": "UDP", "transport_protocol": "UDP",
                "flow_id": f"ws-flow-{index}", "packet_size_bytes": len(packet), "dns_packet_metadata": metadata,
            }, "PCAP_REPLAY", capture_id="ws-dns-capture")
            assert accepted
        await asyncio.to_thread(detector.queue.join)
        await detector.stop_source("PCAP_REPLAY")
        return {"alerts": detector.history(limit=5, source_type="PCAP_REPLAY", capture_id="ws-dns-capture")["total"]}

    client = TestClient(app)
    baseline = len(ws_manager.active_connections)
    try:
        ticket_response = client.post("/api/v1/ws/ticket", headers={"Origin": settings.frontend_origin})
        assert ticket_response.status_code == 200, ticket_response.text
        ticket = ticket_response.json()["ticket"]
        with client.websocket_connect(f"/api/v1/ws/alerts?ticket={ticket}", headers={"Origin": settings.frontend_origin}) as socket:
            assert len(ws_manager.active_connections) == baseline + 1
            assert client.post("/_test/emit-dns-alert").json() == {"alerts": 2}
            events = [socket.receive_json() for _ in range(3)]
            alert_event = next(item for item in events if item.get("type") == "dns_detection_alert")
            assert alert_event["channel"] == "unidirectional_alert"
            assert alert_event["payload"]["origin"] == "sih26145"
            assert alert_event["payload"]["simulated"] is False
            assert alert_event["payload"]["source_type"] == "PCAP_REPLAY"
            assert alert_event["payload"]["evidence"]["domain_features"]["character_entropy_bits"] is not None
        assert len(ws_manager.active_connections) == baseline
    finally:
        websocket_tickets.websocket_ticket_store.clear()
        client.close()
        database_engine.dispose()
