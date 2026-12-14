from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.v1.endpoints import attack_simulator as attack_simulator_endpoint
from app.api.v1.endpoints.dashboard import dashboard_metrics
from app.db.session import Base
from app.models.threat_event import ThreatEvent
from app.services.attack_simulator import generate_attack_event
from app.services.demo_feed import generate_demo_feed_item, generate_demo_notification
from app.services.simulation import simulated_attack_event
from app.services.threat_event_filter import exclude_simulated_threat_events
from app.services import threat_predictor
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional import engine as engine_module


def test_demo_sources_are_explicitly_marked():
    feed_item = generate_demo_feed_item()
    notification = generate_demo_notification(feed_item)
    simulation = simulated_attack_event()
    attack = generate_attack_event()

    for event in (feed_item, notification, simulation, attack):
        assert event["origin"] in {"demo_feed", "demo_simulation", "attack_simulator"}
        assert event["simulated"] is True
        assert event["label"] == "DEMO / SIMULATED"
    assert 3 <= feed_item["attack_count"] <= 42
    assert "DEMO / SIMULATED" in notification["title"]


def test_attack_simulator_route_keeps_its_demo_history(monkeypatch):
    event = {
        "attack": "Test Attack", "attack_type": "Test", "target": "test target",
        "source_ip": "192.0.2.10", "severity": "HIGH", "status": "Blocked",
        "risk_score": 80, "indicators": [], "timestamp": "2026-12-14 12:00:00",
        "origin": "attack_simulator", "simulated": True, "label": "DEMO / SIMULATED",
    }

    class FakeDB:
        def __init__(self):
            self.added = None
            self.committed = False

        def add(self, row):
            self.added = row

        def commit(self):
            self.committed = True

    class FakeSocket:
        def __init__(self):
            self.messages = []

        async def broadcast_json(self, message):
            self.messages.append(message)

    async def fake_analysis(_event):
        return {"what_it_is": "simulated"}

    monkeypatch.setattr(attack_simulator_endpoint, "generate_attack_event", lambda: event)
    monkeypatch.setattr(attack_simulator_endpoint, "build_ai_analysis", fake_analysis)
    monkeypatch.setattr(attack_simulator_endpoint, "build_terminal_logs", lambda _event: [])
    fake_socket = FakeSocket()
    monkeypatch.setattr(attack_simulator_endpoint, "ws_manager", fake_socket)
    db = FakeDB()

    payload = asyncio.run(attack_simulator_endpoint.simulate_attack(None, db))

    assert db.committed
    assert db.added.event_metadata["origin"] == "attack_simulator"
    assert db.added.event_metadata["simulated"] is True
    assert payload["label"] == "DEMO / SIMULATED"
    assert fake_socket.messages[0]["channel"] == "attack_simulation"


def test_detection_metrics_query_excludes_new_and_legacy_simulation_rows(tmp_path):
    database = create_engine(f"sqlite:///{tmp_path / 'provenance.sqlite'}")
    Base.metadata.create_all(database)
    session_factory = sessionmaker(bind=database)
    db = session_factory()
    rows = [
        ThreatEvent(event_type="demo", source_ip="192.0.2.1", severity="high", confidence=.9, description="demo", event_metadata={"origin": "demo_simulation", "simulated": True}),
        ThreatEvent(event_type="legacy-sim", source_ip="192.0.2.2", severity="high", confidence=.9, description="legacy demo", event_metadata={"attack": "ransomware"}),
        ThreatEvent(event_type="sih", source_ip="192.0.2.3", severity="high", confidence=.9, description="observed SIH", event_metadata={"origin": "sih26145", "simulated": False, "flow_id": "flow-1", "evidence": {"signals": [{"pps": 900}]}}),
        ThreatEvent(event_type="hunt", source_ip="192.0.2.4", severity="medium", confidence=.8, description="observed log hunt", event_metadata={"origin": "threat_hunter"}),
    ]
    db.add_all(rows)
    db.commit()
    try:
        visible = exclude_simulated_threat_events(db.query(ThreatEvent)).all()
        assert {row.event_type for row in visible} == {"sih", "hunt"}
        prediction = threat_predictor.predict_threat(db)
        assert prediction["failed_logins"] == 1
        assert prediction["suspicious_ips"] == 2

        metrics = dashboard_metrics(None, db)
        assert metrics["total_threats"] == 2
        assert {item["origin"] for item in metrics["recent_threats"]} == {"sih26145", "threat_hunter"}
    finally:
        db.close()
        database.dispose()


def test_simulated_sih_detection_uses_only_demo_state(monkeypatch):
    engine = PassiveTrafficEngine()
    broadcasts = []

    async def broadcast(message):
        broadcasts.append(message)

    monkeypatch.setattr(engine.ws, "broadcast_json", broadcast)
    monkeypatch.setattr(engine, "persist", lambda *_: pytest.fail("demo alert persisted as real"))
    monkeypatch.setattr(engine, "persist_flow", lambda *_: pytest.fail("demo flow persisted as real"))

    result = asyncio.run(engine.analyse(engine.synthetic_flow("syn_flood"), simulation="syn_flood", source="test_demo"))

    assert result["simulated"] is True
    assert result["alert"]["simulated"] is True
    assert result["alert"]["label"] == "DEMO / SIMULATED"
    assert engine.flow_count == engine.alert_count == 0
    assert not engine.flows and not engine.alerts
    assert len(engine.demo_flows) == len(engine.demo_alerts) == 1
    channels = {message.get("channel") for message in broadcasts}
    assert "unidirectional_demo_alert" in channels
    assert "unidirectional_alert" not in channels


def test_observed_sih_detection_has_evidence_and_uses_real_path(monkeypatch):
    engine = PassiveTrafficEngine()
    broadcasts = []
    persisted_alerts = []
    persisted_flows = []

    async def broadcast(message):
        broadcasts.append(message)

    monkeypatch.setattr(engine.ws, "broadcast_json", broadcast)
    monkeypatch.setattr(engine, "persist", persisted_alerts.append)
    monkeypatch.setattr(engine, "persist_flow", persisted_flows.append)
    monkeypatch.setattr(engine_module.anomaly_model, "learn", lambda _flow: None)
    monkeypatch.setattr(engine_module.anomaly_model, "score", lambda _flow: 0.1)

    result = asyncio.run(engine.analyse(engine.synthetic_flow("syn_flood"), source="test_capture"))
    alert = result["alert"]

    assert result["flow"]["origin"] == "sih26145"
    assert result["flow"]["simulated"] is False
    assert alert["origin"] == "sih26145"
    assert alert["simulated"] is False
    assert alert["timestamp"] and alert["flow_id"] and alert["threat_class"]
    assert alert["confidence"] > 0 and alert["severity"]
    assert alert["supporting_features"]
    assert alert["evidence"]["signals"]
    assert persisted_alerts == [alert]
    assert len(persisted_flows) == 1
    assert engine.flow_count == engine.alert_count == 1
    assert any(message.get("channel") == "unidirectional_alert" for message in broadcasts)
    assert not any(message.get("channel") == "unidirectional_demo_alert" for message in broadcasts)


def test_synthetic_benchmark_is_separate_from_observed_results(monkeypatch):
    engine = PassiveTrafficEngine()
    async def broadcast(_message):
        return None

    monkeypatch.setattr(engine.ws, "broadcast_json", broadcast)
    result = asyncio.run(engine.benchmark(2))

    assert result["simulated"] is True
    assert result["label"] == "DEMO / SIMULATED"
    assert "not a detection-accuracy" in result["note"]
    assert engine.flow_count == engine.alert_count == 0
    assert not engine.flows and not engine.alerts
    assert not engine.benchmarks
    assert list(engine.demo_benchmarks) == [result]
