from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, UDP, ICMP, wrpcap
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import recon_detection as recon_endpoint
from app.core.config import settings
from app.db.session import Base, get_db
from app.models.recon_detection import ReconDetectionAlert
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.recon_detection import ReconConfigurationPayload
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional import protected_networks
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional.recon_detection import ReconnaissanceDetectionEngine
from app.services.realtime.manager import LiveCaptureManager
from app.services import websocket_tickets
from app.services.websocket_manager import ws_manager


@pytest.fixture
def recon_db(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'recon-test.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr("app.services.unidirectional.recon_detection.SessionLocal", factory)
    yield factory
    database_engine.dispose()


def _rule_config(rule="tcp_port_scan", **rule_fields):
    thresholds = {
        "tcp_port_scan": {"minimum_unique_destination_ports": 3, "minimum_port_exploration_rate": None},
        "horizontal_scan": {"minimum_unique_destination_hosts": 3, "minimum_host_exploration_rate": None},
        "vertical_scan": {"minimum_unique_destination_ports": 3, "minimum_port_exploration_rate": None},
        "udp_scan": {"minimum_unique_destination_ports": 3, "minimum_unique_destination_hosts": None, "minimum_port_entropy_bits": None},
        "host_discovery": {"minimum_unique_destination_hosts": 3, "minimum_host_exploration_rate": None, "protocols": ["ICMP"]},
    }[rule]
    config_keys = {"observation_windows_seconds", "alert_cooldown_seconds", "deduplication_scope", "metrics_publish_interval_packets"}
    config_overrides = {key: rule_fields.pop(key) for key in list(rule_fields) if key in config_keys}
    thresholds.update(rule_fields)
    result = {
        "observation_windows_seconds": [1],
        "alert_cooldown_seconds": 1,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 1,
        rule: {"enabled": True, "minimum_packets": 2, "severity": "HIGH", **thresholds},
    }
    result.update(config_overrides)
    return ReconConfigurationPayload.model_validate(result)


def _complete_configuration_payload():
    contract_fixture = Path(__file__).with_name("recon_configuration_expected.json")
    return json.loads(contract_fixture.read_text(encoding="utf-8"))


def _packet(index, *, timestamp=None, source="203.0.113.7", destination="198.51.100.10", port=80,
            protocol="TCP", source_port=None, flow_id=None, size=60, flags="S"):
    return {
        "timestamp": 1_700_000_000 + index * 0.1 if timestamp is None else timestamp,
        "source_ip": source,
        "destination_ip": destination,
        "source_port": source_port or 41000 + index,
        "destination_port": port,
        "protocol": protocol,
        "transport_protocol": protocol,
        "packet_size_bytes": size,
        "tcp_flags": flags,
        "flow_id": flow_id or f"flow-{index}",
    }


def test_complete_configuration_schema_uses_canonical_names_and_all_detector_models():
    raw = _complete_configuration_payload()
    parsed = ReconConfigurationPayload.model_validate(raw)
    serialized = parsed.model_dump(mode="json", exclude_none=True)
    assert set(serialized) >= {
        "observation_windows_seconds", "alert_cooldown_seconds", "deduplication_scope",
        "metrics_publish_interval_packets", "tcp_port_scan", "horizontal_scan",
        "vertical_scan", "udp_scan", "host_discovery",
    }
    assert "detectors" not in serialized
    assert serialized["tcp_port_scan"]["minimum_unique_destination_ports"] == 4
    assert serialized["horizontal_scan"]["minimum_dominant_destination_port_share"] == 0.75
    assert serialized["vertical_scan"]["minimum_unique_destination_ports"] == 5
    assert serialized["udp_scan"]["minimum_port_entropy_bits"] == 2.5
    assert serialized["host_discovery"]["protocols"] == ["ICMP"]


@pytest.mark.parametrize("field", [
    "observation_windows_seconds", "alert_cooldown_seconds", "deduplication_scope",
    "metrics_publish_interval_packets",
])
def test_configuration_schema_requires_every_canonical_global_field(field):
    payload = _complete_configuration_payload()
    del payload[field]
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate(payload)


@pytest.mark.parametrize("forbidden", [
    "sliding_windows", "cooldown_seconds", "metrics_interval_seconds", "detectors",
])
def test_configuration_schema_rejects_legacy_and_forbidden_keys(forbidden):
    payload = _complete_configuration_payload()
    payload[forbidden] = {} if forbidden == "detectors" else 1
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate(payload)


@pytest.mark.parametrize("interval", [0, -1, 1.5, "250", None])
def test_configuration_schema_rejects_invalid_packet_count(interval):
    payload = _complete_configuration_payload()
    payload["metrics_publish_interval_packets"] = interval
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate(payload)


@pytest.mark.parametrize("field,value", [
    ("tcp_port_scan", {"enabled": True, "minimum_packets": 0, "severity": "HIGH", "minimum_unique_destination_ports": 4}),
    ("horizontal_scan", {"enabled": True, "minimum_packets": 4, "severity": "HIGH", "minimum_unique_destination_hosts": 1}),
    ("vertical_scan", {"enabled": True, "minimum_packets": 4, "severity": "HIGH", "minimum_unique_destination_ports": 1}),
    ("udp_scan", {"enabled": True, "minimum_packets": 4, "severity": "HIGH", "minimum_port_entropy_bits": 17}),
    ("host_discovery", {"enabled": True, "minimum_packets": 4, "severity": "HIGH", "minimum_unique_destination_hosts": 3, "protocols": []}),
])
def test_each_detector_schema_rejects_invalid_thresholds(field, value):
    payload = _complete_configuration_payload()
    payload[field] = value
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate(payload)


@pytest.mark.parametrize("windows", [[2], [], [1, 1], [1.5]])
def test_configuration_schema_rejects_invalid_observation_windows(windows):
    payload = _complete_configuration_payload()
    payload["observation_windows_seconds"] = windows
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate(payload)


def _engine(database, config=None, *, capacity=64):
    detector = ReconnaissanceDetectionEngine(queue_capacity=capacity)
    detector.persist_configuration(config or _rule_config(), updated_by="recon-test-admin")
    detector.set_broadcaster(lambda _message: asyncio.sleep(0))
    return detector


def test_tcp_port_exploration_aggregates_actual_flows_and_evidence(recon_db):
    detector = _engine(recon_db)

    async def run():
        assert (await detector.start_source("PCAP_REPLAY", "capture-a"))["started"]
        for index, port in enumerate((22, 80, 443, 8443)):
            packet = _packet(index, port=port)
            feature = {"flow_id": packet["flow_id"], "packet_count": 1, "byte_count": 60}
            await detector.submit_packet(packet, "PCAP_REPLAY", feature_record=feature, capture_id="capture-a")
        await detector.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    result = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-a")
    assert result["total"] == 1
    alert = result["items"][0]
    assert alert["threat_class"] == "PORT_SCAN_INDICATOR"
    assert alert["source_type"] == "PCAP_REPLAY"
    assert alert["capture_id"] == "capture-a"
    assert set(alert["flow_ids"]) == {f"flow-{index}" for index in range(4)}
    snapshot = alert["supporting_features"][0]["features"]
    assert snapshot["unique_destination_port_count"] == 4
    assert snapshot["destination_port_distribution"] == {"22": 1, "80": 1, "443": 1, "8443": 1}
    assert snapshot["port_exploration_rate_per_second"] == pytest.approx(4 / 0.3)
    assert alert["confidence_interpretation"].endswith("not a calibrated statistical probability.")


def test_horizontal_scan_uses_observed_hosts_and_common_port(recon_db):
    detector = _engine(recon_db, _rule_config(
        "horizontal_scan", minimum_unique_destination_hosts=3, minimum_dominant_destination_port_share=0.75,
    ))

    async def run():
        await detector.start_source("LIVE_SENSOR")
        for index in range(4):
            await detector.submit_packet(_packet(index, destination=f"198.51.100.{10 + index}", port=445), "LIVE_SENSOR")
        await detector.stop_source("LIVE_SENSOR")

    asyncio.run(run())
    alerts = detector.history(limit=10, source_type="LIVE_SENSOR")["items"]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["threat_class"] == "HORIZONTAL_SCAN_INDICATOR"
    features = alert["supporting_features"][0]["features"]
    assert features["unique_destination_host_count"] == 4
    assert features["top_destination_port_share"] == 1
    assert set(alert["destination_ips"]) == {f"198.51.100.{10 + index}" for index in range(4)}


def test_vertical_scan_udp_indicator_and_host_discovery(recon_db):
    vertical = _engine(recon_db, _rule_config("vertical_scan"))
    udp = _engine(recon_db, _rule_config("udp_scan"))
    host = _engine(recon_db, _rule_config("host_discovery"))

    async def run(detector, rule_name, source_type, protocol, destinations, ports):
        detector.persist_configuration(_rule_config(rule_name), updated_by="recon-test-admin")
        started = await detector.start_source(source_type, "capture-pattern")
        assert started["started"], started
        for index, (destination, port) in enumerate(zip(destinations, ports)):
            await detector.submit_packet(_packet(index, destination=destination, port=port, protocol=protocol), source_type, capture_id="capture-pattern")
        await detector.stop_source(source_type)
        assert detector.source_status(source_type)["packets_processed"] == len(ports)
        status = detector.source_status(source_type)
        assert status["alerts_generated"] > 0, status

    asyncio.run(run(vertical, "vertical_scan", "PCAP_REPLAY", "TCP", ["198.51.100.20"] * 4, [21, 22, 23, 24]))
    asyncio.run(run(udp, "udp_scan", "PCAP_REPLAY", "UDP", ["198.51.100.30"] * 4, [53, 123, 161, 500]))
    host.persist_configuration(_rule_config("host_discovery"), updated_by="recon-test-admin")
    host_packets = [_packet(index, destination=f"198.51.100.{40+i}", port=0, protocol="ICMP")
                    for index, i in enumerate(range(4))]
    asyncio.run(host.analyze_historical_packets("capture-pattern", iter(host_packets)))

    replay_alerts = (
        vertical.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-pattern")["items"]
        + udp.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-pattern")["items"]
    )
    assert {item["threat_class"] for item in replay_alerts} >= {"VERTICAL_SCAN_INDICATOR", "UDP_SCAN_INDICATOR"}
    udp_alert = next(item for item in replay_alerts if item["threat_class"] == "UDP_SCAN_INDICATOR")
    assert udp_alert["supporting_features"][0]["features"]["port_distribution_entropy_bits"] == 2
    host_alerts = host.history(limit=10, source_type="HISTORICAL_CAPTURE", capture_id="capture-pattern")["items"]
    assert len(host_alerts) == 1 and host_alerts[0]["threat_class"] == "HOST_DISCOVERY_INDICATOR"
    assert host_alerts[0]["source_type"] == "HISTORICAL_CAPTURE"


def test_normal_single_port_traffic_and_single_timestamp_rates_are_not_alerted(recon_db):
    detector = _engine(recon_db, _rule_config(observation_windows_seconds=[1, 5]))

    async def run():
        await detector.start_source("PCAP_REPLAY", "normal-capture")
        for index in range(5):
            await detector.submit_packet(_packet(index, port=443), "PCAP_REPLAY", capture_id="normal-capture")
        await detector.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    assert detector.history(limit=10)["total"] == 0
    snapshot = detector.status()["sources"]["PCAP_REPLAY"]["latest_observations"]
    five = next(item for item in snapshot if item["window_seconds"] == 5)
    assert five["unique_destination_port_count"] == 1
    assert five["packets_per_second"] == pytest.approx(12.5)


def test_sliding_window_expiration_and_out_of_order_timestamps(recon_db):
    detector = _engine(recon_db, _rule_config(observation_windows_seconds=[1, 5]))

    async def run():
        await detector.start_source("PCAP_REPLAY", "window-capture")
        for index, timestamp in enumerate((1_700_000_000, 1_700_000_002, 1_700_000_001)):
            await detector.submit_packet(_packet(index, timestamp=timestamp, port=443), "PCAP_REPLAY", capture_id="window-capture")
        await detector.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    source = detector.status()["sources"]["PCAP_REPLAY"]
    stats = source["source_statistics"][0]
    assert stats["out_of_order_packets"] == 1
    one = stats["windows"]["1s"]
    five = stats["windows"]["5s"]
    assert one["packet_count"] == 2
    assert one["observed_span_seconds"] == pytest.approx(1)
    assert one["packets_per_second"] == pytest.approx(2)
    assert five["packet_count"] == 3
    assert five["observed_span_seconds"] == pytest.approx(2)
    assert five["packets_per_second"] == pytest.approx(1.5)


def test_missing_metadata_simulated_events_and_source_provenance_are_separated(recon_db):
    detector = _engine(recon_db)

    async def run():
        await detector.start_source("LIVE_SENSOR", "live-run")
        await detector.start_source("PCAP_REPLAY", "replay-run")
        assert not await detector.submit_packet({**_packet(1), "simulated": True}, "LIVE_SENSOR")
        assert await detector.submit_packet({"timestamp": 1_700_000_000, "source_ip": None}, "LIVE_SENSOR")
        assert await detector.submit_packet(_packet(2), "PCAP_REPLAY", capture_id="replay-run")
        await detector.stop_source("LIVE_SENSOR")
        await detector.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    status = detector.status()
    assert status["sources"]["LIVE_SENSOR"]["packets_without_endpoints"] == 1
    assert status["sources"]["LIVE_SENSOR"]["packets_processed"] == 1
    assert status["sources"]["PCAP_REPLAY"]["packets_processed"] == 1
    assert status["sources"]["LIVE_SENSOR"]["source_run_id"] != status["sources"]["PCAP_REPLAY"]["source_run_id"]
    assert status["simulated_events_included"] is False


def test_incident_cooldown_updates_then_allows_independent_later_incident(recon_db):
    detector = _engine(recon_db, _rule_config(observation_windows_seconds=[1], alert_cooldown_seconds=1))

    async def run():
        await detector.start_source("PCAP_REPLAY", "repeat-capture")
        sequence = [(0, 80), (0.1, 81), (0.2, 82), (0.3, 83),
                    (5, 90), (5.1, 91), (5.2, 92)]
        for index, (offset, port) in enumerate(sequence):
            packet = _packet(index, timestamp=1_700_000_000 + offset, port=port)
            await detector.submit_packet(packet, "PCAP_REPLAY", capture_id="repeat-capture")
        await detector.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    result = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id="repeat-capture")
    assert result["total"] == 2
    assert detector.status()["sources"]["PCAP_REPLAY"]["alerts_updated"] > 0
    assert recon_db().query(ReconDetectionAlert).count() == 2


def test_explicit_historical_analysis_uses_metadata_and_persists_results(recon_db):
    detector = _engine(recon_db)
    packets = [_packet(index, port=port) for index, port in enumerate((22, 23, 24))]
    result = asyncio.run(detector.analyze_historical_packets("retained-capture", iter(packets)))
    assert result["status"] == "COMPLETED"
    assert result["source_type"] == "HISTORICAL_CAPTURE"
    assert result["packets_processed"] == 3
    assert result["alerts_generated"] == 1
    assert result["items"][0]["capture_id"] == "retained-capture"


def test_historical_analysis_excludes_simulated_records_from_alerts_and_metrics(recon_db):
    detector = _engine(recon_db)
    packets = [_packet(index, port=port) for index, port in enumerate((22, 23, 24))]
    packets.append({**_packet(4, port=25), "origin": "attack-simulator", "simulated": True})
    result = asyncio.run(detector.analyze_historical_packets("real-metadata-only", iter(packets)))
    assert result["packets_processed"] == 3
    assert result["alerts_generated"] == 1
    assert result["items"][0]["contributing_packet_count"] == 3
    assert result["items"][0]["flow_references_total"] == 3


def test_live_packet_handoff_uses_same_detector_and_flow_metadata(recon_db):
    detector = _engine(recon_db)

    async def run():
        await detector.start_source("LIVE_SENSOR", "sensor-capture")
        for index, port in enumerate((22, 23, 24)):
            raw = Ether() / IP(src="203.0.113.7", dst="198.51.100.10") / TCP(
                sport=41000, dport=port, flags="S",
            )
            raw.time = 1_700_000_000 + index * 0.1
            packet = LiveCaptureManager()._normalize(raw)
            assert packet is not None
            assert packet["flow_id"] == f"203.0.113.7-198.51.100.10-41000-{port}-TCP"
            packet["capture_id"] = "sensor-capture"
            assert detector.submit_packet_threadsafe(packet, "LIVE_SENSOR")
        await asyncio.to_thread(detector.queue.join)
        await detector.stop_source("LIVE_SENSOR")

    asyncio.run(run())
    alerts = detector.history(limit=10, source_type="LIVE_SENSOR", capture_id="sensor-capture")["items"]
    assert len(alerts) == 1
    assert alerts[0]["flow_ids"] == [
        "203.0.113.7-198.51.100.10-41000-22-TCP",
        "203.0.113.7-198.51.100.10-41000-23-TCP",
        "203.0.113.7-198.51.100.10-41000-24-TCP",
    ]
    assert alerts[0]["sensor_mode"] == "LIVE_SENSOR"


def test_recon_alert_uses_existing_authenticated_websocket(recon_db, monkeypatch):
    from app.api.v1.endpoints import websocket as websocket_endpoint

    monkeypatch.setattr(websocket_tickets, "SessionLocal", recon_db)
    websocket_tickets.websocket_ticket_store.clear()
    db = recon_db()
    analyst = User(id=8, email="recon-socket@example.test", full_name="Analyst",
                   password_hash="unused", role="analyst", is_active=True)
    db.add(analyst)
    db.commit()
    db.close()

    detector = _engine(recon_db)
    detector.set_broadcaster(ws_manager.broadcast_json)
    app = FastAPI()
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    app.dependency_overrides[get_current_user] = lambda: analyst

    @app.post("/_test/recon-alert")
    async def publish_recon_alert():
        await detector.start_source("PCAP_REPLAY", "recon-websocket-capture")
        for index, port in enumerate((22, 23, 24)):
            await detector.submit_packet(
                _packet(index, port=port),
                "PCAP_REPLAY", capture_id="recon-websocket-capture",
            )
        await detector.stop_source("PCAP_REPLAY")
        return {"alerts": detector.history(limit=10, capture_id="recon-websocket-capture")["total"]}

    try:
        with TestClient(app) as client:
            origin = settings.frontend_origin
            ticket_response = client.post("/api/v1/ws/ticket", headers={"Origin": origin})
            assert ticket_response.status_code == 200, ticket_response.text
            with client.websocket_connect(
                f"/api/v1/ws/alerts?ticket={ticket_response.json()['ticket']}",
                headers={"Origin": origin},
            ) as socket:
                published = client.post("/_test/recon-alert")
                assert published.status_code == 200, published.text
                assert published.json()["alerts"] == 1
                event = None
                for _ in range(10):
                    message = socket.receive_json()
                    if message.get("channel") == "unidirectional_alert":
                        event = message
                        break
                assert event is not None
                assert event["payload"]["threat_class"] == "PORT_SCAN_INDICATOR"
                assert event["payload"]["source_type"] == "PCAP_REPLAY"
                assert event["payload"]["origin"] == "sih26145"
                assert event["payload"]["simulated"] is False
                assert event["payload"]["evidence"]["flow_ids"]
    finally:
        websocket_tickets.websocket_ticket_store.clear()


def test_pcap_replay_runs_feature4_incrementally_with_real_feature2_flow_ids(recon_db, tmp_path, monkeypatch):
    from app.services.unidirectional import replay as replay_module
    from app.services.unidirectional.replay import PcapReplayManager

    detector = _engine(recon_db)
    monkeypatch.setattr(replay_module, "recon_detection_engine", detector)

    class NoDdos:
        _metrics = {"PCAP_REPLAY": {"alerts_generated": 0, "alerts_updated": 0,
                                     "alert_generation_latency_ms_total": 0.0}}

        async def start_source(self, *_args):
            return {"started": False}

        async def submit_packet(self, *_args, **_kwargs):
            return False

        async def stop_source(self, *_args):
            return None

    monkeypatch.setattr(replay_module, "ddos_detection_engine", NoDdos())
    capture_path = tmp_path / "recon-ports.pcap"
    packets = []
    for index, port in enumerate((22, 23, 24, 443)):
        packet = Ether() / IP(src="203.0.113.7", dst="198.51.100.10") / TCP(sport=41000 + index, dport=port, flags="S")
        packet.time = 1_700_000_000 + index * 0.1
        packets.append(packet)
    wrpcap(str(capture_path), packets)

    traffic = PassiveTrafficEngine()

    async def no_analysis(_raw, **_kwargs):
        return True

    traffic.analyse = no_analysis
    traffic.ws.broadcast_json = lambda _message: asyncio.sleep(0)
    manager = PcapReplayManager(traffic)

    async def run():
        await traffic.start_workers("pcap_replay")
        started = await manager.start(
            capture_path, file_name=capture_path.name,
            file_sha256="test-hash", speed=0, owns_file=False,
        )
        assert started["state"] == "RUNNING"
        assert manager.task is not None
        await manager.task
        await traffic.stop_workers("pcap_replay")

    asyncio.run(run())
    result = manager.overview()
    assert result["state"] == "COMPLETED"
    assert result["metrics"]["reconnaissance"]["packets_processed"] == 4
    assert result["metrics"]["reconnaissance"]["alerts_generated"] == 1
    alerts = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id=result["replay_id"])["items"]
    assert len(alerts) == 1
    expected_flow_ids = {
        StreamingFeatureExtractor.directional_flow_id(f"{result['replay_id']}:0", {
            "source_ip": "203.0.113.7", "destination_ip": "198.51.100.10",
            "source_port": 41000 + index, "destination_port": port, "protocol": "TCP",
        })
        for index, port in enumerate((22, 23, 24, 443))
    }
    assert set(alerts[0]["flow_ids"]) == expected_flow_ids


def test_replay_metrics_do_not_reuse_previous_recon_run(recon_db, monkeypatch):
    from app.services.unidirectional import replay as replay_module

    monkeypatch.setattr(replay_module, "recon_detection_engine", SimpleNamespace(source_status=lambda _source: {
        "state": "READY", "capture_id": "old-replay", "packets_processed": 12,
        "alerts_generated": 3, "alerts_updated": 2, "tracked_sources": 4,
        "tracked_destinations": 5, "tracked_ports": 6, "queue_drops": 0,
    }))
    manager = replay_module.PcapReplayManager(PassiveTrafficEngine())
    manager._run_id = "new-replay"
    manager._recon_start_reason = "Reconnaissance thresholds have not been configured by an administrator."
    metrics = manager.overview()["metrics"]["reconnaissance"]
    assert metrics["state"] == "UNCONFIGURED"
    assert metrics["reason"] == manager._recon_start_reason
    assert metrics["packets_processed"] == 0
    assert metrics["alerts_generated"] == 0


def test_invalid_or_missing_configuration_does_not_start_worker(recon_db):
    detector = ReconnaissanceDetectionEngine(queue_capacity=2)
    result = asyncio.run(detector.start_source("LIVE_SENSOR"))
    assert result["started"] is False
    assert "not been configured" in result["reason"]
    assert detector.status()["active_worker_count"] == 0
    with pytest.raises(Exception):
        ReconConfigurationPayload.model_validate({
            "observation_windows_seconds": [2], "alert_cooldown_seconds": 0,
            "deduplication_scope": "source_category", "metrics_publish_interval_packets": 1,
            "tcp_port_scan": {"enabled": True, "minimum_packets": 0, "severity": "HIGH",
                               "minimum_unique_destination_ports": 1},
        })


def test_admin_configuration_api_persistence_and_analyst_denial(recon_db):
    app = FastAPI()
    app.include_router(recon_endpoint.router, prefix="/api/v1/unidirectional/recon")
    admin = User(id=1, email="admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    current = {"user": admin}
    app.dependency_overrides[get_current_user] = lambda: current["user"]

    def override_db():
        db = recon_db()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    body = _complete_configuration_payload()
    initial = client.get("/api/v1/unidirectional/recon/configuration")
    assert initial.status_code == 200
    assert initial.json()["state"] == "UNCONFIGURED"
    saved = client.put("/api/v1/unidirectional/recon/configuration", json=body)
    assert saved.status_code == 200, saved.text
    assert saved.json()["configuration_version"] == 1
    assert recon_endpoint.recon_detection_engine.status()["active_worker_count"] == 0
    loaded = client.get("/api/v1/unidirectional/recon/configuration").json()
    expected = ReconConfigurationPayload.model_validate(body).model_dump(mode="json")
    assert loaded["configuration"] == expected
    assert loaded["configuration"]["tcp_port_scan"]["minimum_unique_destination_ports"] == 4
    reloaded_engine = ReconnaissanceDetectionEngine()
    persisted, persisted_version, errors = reloaded_engine.load_configuration()
    assert errors == []
    assert persisted_version == 1
    assert persisted is not None
    assert persisted.metrics_publish_interval_packets == 250
    assert persisted.host_discovery.protocols == ["ICMP"]
    invalid = {**body, "observation_windows_seconds": [3]}
    assert client.put("/api/v1/unidirectional/recon/configuration", json=invalid).status_code == 422
    forbidden = {**body, "detectors": {}}
    assert client.put("/api/v1/unidirectional/recon/configuration", json=forbidden).status_code == 422

    current["user"] = analyst
    assert client.get("/api/v1/unidirectional/recon/status").status_code == 200
    analyst_config = client.get("/api/v1/unidirectional/recon/configuration")
    assert analyst_config.status_code == 200
    assert analyst_config.json()["configuration"] == expected
    assert client.put("/api/v1/unidirectional/recon/configuration", json=body).status_code == 403
    client.close()


def test_historical_api_rejects_incomplete_capture_and_uses_retained_records(recon_db, monkeypatch):
    detector = _engine(recon_db)
    monkeypatch.setattr(recon_endpoint, "recon_detection_engine", detector)
    monkeypatch.setattr(recon_endpoint.ingestion, "iter_packet_metadata", lambda _capture, _limit: iter([
        _packet(index, port=port) for index, port in enumerate((22, 23, 24))
    ]))
    db = recon_db()
    db.add(TrafficCapture(capture_id="capture-complete", file_name="capture.pcap", status="COMPLETED",
                          packet_count=3, packet_metadata_count=3, packet_metadata_truncated=False))
    db.add(TrafficCapture(capture_id="capture-cancelled", file_name="cancel.pcap", status="CANCELLED",
                          packet_count=0, packet_metadata_count=0))
    db.commit()
    db.close()
    app = FastAPI()
    app.include_router(recon_endpoint.router, prefix="/api/v1/unidirectional/recon")
    analyst = User(id=5, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: analyst

    def override_db():
        session = recon_db()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        denied = client.post("/api/v1/unidirectional/recon/captures/capture-cancelled/analyze")
        assert denied.status_code == 409
        response = client.post("/api/v1/unidirectional/recon/captures/capture-complete/analyze")
        assert response.status_code == 200, response.text
        assert response.json()["source_type"] == "HISTORICAL_CAPTURE"
        assert response.json()["packets_processed"] == 3

