from __future__ import annotations

import asyncio
import hashlib
import json

from scapy.all import IP, TCP, Raw, wrpcap
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.deps import get_current_user
from app.api.v1.endpoints import websocket as websocket_endpoint
from app.core.config import settings
from app.db.session import Base
from app.models.user import User
from app.schemas.botnet_detection import BotnetDetectionConfiguration
from app.services import websocket_tickets
from app.services.unidirectional import botnet_detection as botnet_service
from app.services.unidirectional import replay as replay_module
from app.services.unidirectional.botnet_detection import BotnetDetectionEngine
from app.services.websocket_manager import ws_manager
from scripts.benchmark_botnet_detection import run_benchmark


@pytest.fixture
def botnet_db(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'botnet-replay-test.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(botnet_service, "SessionLocal", factory)
    yield factory
    database_engine.dispose()


class _ReplayWebSocket:
    async def broadcast_json(self, _message):
        return None


class _ReplayTrafficEngine:
    def __init__(self):
        self.source_metrics = {"pcap_replay": {"queue_drops": 0, "processing_errors": 0}}
        self.queue = asyncio.Queue(maxsize=8)
        self.ws = _ReplayWebSocket()

    async def submit(self, _record, source=None):
        return source == "sih_replay"

    async def stop_workers(self, _source):
        return None


class _DisabledDetector:
    def __init__(self):
        self._metrics = {"PCAP_REPLAY": {
            "alerts_generated": 0, "alerts_updated": 0,
            "alert_generation_latency_ms_total": 0.0,
        }}
        self.capture_id = None
        self.run_id = None

    async def start_source(self, source_type, run_id):
        self.capture_id, self.run_id = run_id, run_id
        return {"started": False, "reason": "not configured in integration test"}

    async def submit_packet(self, *_args, **_kwargs):
        return False

    async def stop_source(self, *_args, **_kwargs):
        return None

    def source_status(self, _source_type):
        return {"state": "UNCONFIGURED", "capture_id": self.capture_id}


def _config():
    return {
        "enabled": True,
        "observation_windows_seconds": [60],
        "minimum_observation_count": 3,
        "minimum_communication_events": 3,
        "maximum_coefficient_of_variation": 0.2,
        "maximum_median_absolute_deviation_ratio": 0.2,
        "maximum_timing_jitter_seconds": 1.0,
        "minimum_periodicity_score": 0.8,
        "minimum_repeated_destination_count": 3,
        "minimum_destination_concentration": 0.75,
        "alert_cooldown_seconds": 20,
        "deduplication_scope": "source_destination_service",
        "metrics_publish_interval_packets": 2,
        "maximum_tracked_sources": 10,
        "maximum_communication_keys": 100,
        "maximum_observations_per_key": 100,
        "maximum_retained_alerts": 100,
        "severity": "HIGH",
    }


def test_real_pcap_replay_runs_feature2_and_feature5_incrementally_with_local_side_effects_only(tmp_path, monkeypatch, botnet_db):
    capture_path = tmp_path / "periodic-tcp-test.pcap"
    packets = []
    base = 1_700_000_000
    for index in range(4):
        packet = IP(src="203.0.113.20", dst="198.51.100.10") / TCP(sport=40123, dport=443, flags="PA") / Raw(load=b"offline-test")
        packet.time = base + index * 10
        packets.append(packet)
    wrpcap(str(capture_path), packets)
    capture_hash = hashlib.sha256(capture_path.read_bytes()).hexdigest()

    detector = BotnetDetectionEngine()
    detector.persist_configuration(
        BotnetDetectionConfiguration.model_validate(_config()), updated_by="integration-test-admin",
    )
    monkeypatch.setattr(replay_module, "botnet_detection_engine", detector)
    monkeypatch.setattr(replay_module, "ddos_detection_engine", _DisabledDetector())
    monkeypatch.setattr(replay_module, "recon_detection_engine", _DisabledDetector())
    monkeypatch.setattr(replay_module.settings, "pcap_feature_window_seconds", 15.0)
    manager = replay_module.PcapReplayManager(_ReplayTrafficEngine())

    async def execute():
        started = await manager.start(
            capture_path, file_name=capture_path.name, file_sha256=capture_hash, speed=0, owns_file=False,
        )
        await manager.task
        return started, manager.overview()

    started, overview = asyncio.run(execute())
    source = detector.status()["sources"]["PCAP_REPLAY"]
    alerts = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id=started["replay_id"])["items"]

    assert overview["state"] == "COMPLETED", overview["error"]
    assert overview["label"].startswith("PCAP REPLAY")
    assert overview["metrics"]["packets_processed"] == 4
    assert overview["metrics"]["botnet_c2"]["alerts_generated"] == 1
    assert source["metrics"]["feature_updates_consumed"] == 4
    assert source["metrics"]["communication_events_started"] == 1
    assert source["metrics"]["timestamped_observations"] == 4
    assert source["metrics"]["worker_processing_count"] == 4
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source_type"] == "PCAP_REPLAY"
    assert alert["capture_id"] == started["replay_id"]
    assert alert["flow_ids"]
    assert alert["flow_references_total"] == 2  # Feature 2 window IDs are both preserved.
    assert alert["evidence"]["items"]
    median = next(item["observed_value"] for item in alert["evidence"]["items"] if item["feature"] == "median_interarrival_seconds")
    assert median == 10
    assert overview["physical_one_way_isolation"] == "NOT_VERIFIED_BY_SOFTWARE"

    configuration_path = tmp_path / "explicit-test-config.json"
    configuration_path.write_text(json.dumps(_config()), encoding="utf-8")
    benchmark = asyncio.run(run_benchmark(capture_path, configuration_path, 0))
    assert benchmark["dataset"]["packets_read"] == 4
    assert benchmark["throughput"]["replay_packets_per_second"] > 0
    assert benchmark["throughput"]["capture_timestamp_packets_per_second"] == round(4 / 30, 6)
    assert benchmark["detector"]["alerts_generated"] == 1
    assert benchmark["detector"]["persistence"] == "isolated temporary SQLite database; removed on exit"
    assert "NOT_USED" in benchmark["external_network_access"]


def test_botnet_evidence_alert_reaches_existing_ticket_authenticated_websocket(monkeypatch, botnet_db):
    monkeypatch.setattr(websocket_tickets, "SessionLocal", botnet_db)
    websocket_tickets.websocket_ticket_store.clear()
    db = botnet_db()
    user = User(id=71, email="botnet-ws-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    db.add(user)
    db.commit()
    db.close()

    detector = BotnetDetectionEngine()
    detector.persist_configuration(BotnetDetectionConfiguration.model_validate(_config()), updated_by=user.email)
    detector.set_broadcaster(ws_manager.broadcast_json)
    app = FastAPI()
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    app.dependency_overrides[get_current_user] = lambda: user

    @app.post("/_test/publish-botnet-alert")
    async def publish_botnet_alert():
        await detector.start_source("PCAP_REPLAY", "ws-run", "ws-capture")
        for index, timestamp in enumerate([1_700_000_000, 1_700_000_010, 1_700_000_020]):
            await detector.submit_packet({
                "timestamp": timestamp, "source_ip": "203.0.113.25", "destination_ip": "198.51.100.25",
                "source_port": 42000 + index, "destination_port": 443, "protocol": "TCP",
                "packet_count": 1, "byte_count": 100,
            }, "PCAP_REPLAY", capture_id="ws-capture")
        await asyncio.to_thread(detector.queue.join)
        await detector.stop_source("PCAP_REPLAY")
        return {"alert_count": detector.history(limit=5, source_type="PCAP_REPLAY", capture_id="ws-capture")["total"]}

    client = TestClient(app)
    origin = settings.frontend_origin
    baseline = len(ws_manager.active_connections)
    try:
        ticket_response = client.post("/api/v1/ws/ticket", headers={"Origin": origin})
        assert ticket_response.status_code == 200, ticket_response.text
        ticket = ticket_response.json()["ticket"]
        with client.websocket_connect(f"/api/v1/ws/alerts?ticket={ticket}", headers={"Origin": origin}) as socket:
            assert len(ws_manager.active_connections) == baseline + 1
            assert client.post("/_test/publish-botnet-alert").json() == {"alert_count": 1}
            events = [socket.receive_json() for _ in range(2)]
            alert_event = next(item for item in events if item.get("channel") == "unidirectional_alert")
            assert alert_event["payload"]["origin"] == "sih26145"
            assert alert_event["payload"]["simulated"] is False
            assert alert_event["payload"]["source_type"] == "PCAP_REPLAY"
            assert alert_event["payload"]["evidence"]["items"]
        assert len(ws_manager.active_connections) == baseline
    finally:
        websocket_tickets.websocket_ticket_store.clear()
        client.close()
        if detector._worker_task is not None:
            asyncio.run(detector.shutdown())
