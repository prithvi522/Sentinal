from __future__ import annotations

import asyncio
import hashlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import ddos_detection as ddos_endpoint
from app.api.v1.endpoints import unidirectional as unidirectional_endpoint
from app.core.config import settings
from app.db.session import Base, get_db
from app.models.ddos_detection import DdosDetectionAlert, DdosDetectionConfig
from app.models.threat_event import ThreatEvent
from app.models.traffic_capture import TrafficCapture
from app.models.unidirectional import UnidirectionalAlert
from app.models.user import User
from app.schemas.ddos_detection import DdosConfigurationPayload
from app.services.unidirectional import ddos_detection as ddos_module
from app.services.unidirectional import protected_networks
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional.pcap import extract_flows
from app.services.unidirectional.replay import PcapReplayManager
from app.services.unidirectional.replay import PcapReplayManager


@pytest.fixture
def database(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'ddos-test.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(ddos_module, "SessionLocal", factory)
    try:
        yield factory
    finally:
        database_engine.dispose()


@pytest.fixture
def protected_cidrs(monkeypatch):
    monkeypatch.setattr(settings, "protected_network_cidrs", "10.0.0.0/24")
    protected_networks._parse_cidr_list.cache_clear()
    yield
    protected_networks._parse_cidr_list.cache_clear()


def _config(**detectors):
    payload = {
        "observation_windows_seconds": [1, 5, 10, 60],
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 1,
        **detectors,
    }
    return DdosConfigurationPayload.model_validate(payload)


def _packet(index, *, source="198.51.100.10", destination="10.0.0.8", protocol="TCP", flags="S", size=60, port=443, time_step=0.05):
    return {
        "timestamp": 1_700_000_000 + index * time_step,
        "source_ip": source,
        "destination_ip": destination,
        "source_port": 40000 + index,
        "destination_port": port,
        "protocol": protocol,
        "packet_size_bytes": size,
        "tcp_flags": flags,
    }


def test_missing_thresholds_or_protected_networks_do_not_start_worker(database, monkeypatch):
    monkeypatch.setattr(settings, "protected_network_cidrs", "")
    protected_networks._parse_cidr_list.cache_clear()
    engine = ddos_module.DdosDetectionEngine(queue_capacity=8)

    async def run():
        status = engine.status()
        assert status["status"] == "UNCONFIGURED"
        assert status["configured"] is False
        assert status["active_worker_count"] == 0
        assert "thresholds" in " ".join(status["errors"]).lower()
        assert (await engine.start_source("PCAP_REPLAY", "replay-1"))["started"] is False
        assert engine._worker_task is None

    asyncio.run(run())


def test_threshold_schema_requires_explicit_values_and_supported_windows():
    with pytest.raises(ValueError):
        _config(volumetric={"enabled": True})
    with pytest.raises(ValueError):
        DdosConfigurationPayload.model_validate({
            "observation_windows_seconds": [2],
            "alert_cooldown_seconds": 1,
            "deduplication_scope": "destination_category",
            "metrics_publish_interval_packets": 1,
            "volumetric": {"enabled": True, "minimum_packets": 2,
                           "minimum_packets_per_second": 10, "severity": "HIGH"},
        })
    valid = _config(volumetric={"enabled": True, "minimum_packets": 2,
                                "minimum_packets_per_second": 10, "severity": "HIGH"})
    assert valid.observation_windows_seconds == [1, 5, 10, 60]


def test_live_readiness_exposes_persisted_configuration_version_and_timestamp(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=8)
    version = engine.persist_configuration(_config(volumetric={
        "enabled": True, "minimum_packets": 2,
        "minimum_packets_per_second": 10, "severity": "HIGH",
    }), updated_by="admin@test.invalid")
    db = database()
    try:
        metadata = unidirectional_endpoint._detection_configuration_metadata(db, DdosDetectionConfig)
    finally:
        db.close()
    component = unidirectional_endpoint._live_detector_component("feature_3", "Feature 3", {
        "configuration_valid": True,
        "configured": True,
        "configuration_version": metadata["configuration_version"],
        "configuration_updated_at": metadata["configuration_updated_at"],
        "enabled_detectors": ["volumetric"],
        "active_sources": [],
        "sources": {},
    }, None)
    assert version == component["configuration_version"] == 1
    assert component["configuration_updated_at"].endswith("Z")


def test_metrics_are_published_at_configured_packet_counts_for_each_replay_run(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=16)
    engine.persist_configuration(_config(
        metrics_publish_interval_packets=2,
        volumetric={
            "enabled": True, "minimum_packets": 1000,
            "minimum_packets_per_second": 10000, "severity": "HIGH",
        },
    ), updated_by="admin@test.invalid")
    published = []

    async def broadcast(message):
        if message.get("channel") == "ddos_metrics":
            published.append(message)

    engine.set_broadcaster(broadcast)

    async def run():
        for run_number in (1, 2):
            capture_id = f"metrics-run-{run_number}"
            result = await engine.start_source("PCAP_REPLAY", capture_id)
            assert result["started"] is True
            packet_one = _packet(0)
            packet_two = _packet(1)
            if run_number == 1:
                packet_two["source_ip"] = None  # Unknown direction still counts as processed input.
            assert await engine.submit_packet(packet_one, "PCAP_REPLAY", capture_id=capture_id)
            await asyncio.to_thread(engine.queue.join)
            assert len(published) == run_number - 1
            assert await engine.submit_packet(packet_two, "PCAP_REPLAY", capture_id=capture_id)
            await asyncio.to_thread(engine.queue.join)
            assert len(published) == run_number
            assert published[-1]["payload"]["source_type"] == "PCAP_REPLAY"
            assert published[-1]["payload"]["metrics"]["packets_processed"] == 2
            await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_volumetric_detection_is_evidence_backed_and_persisted(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=32)
    payload = _config(volumetric={
        "enabled": True, "minimum_packets": 2,
        "minimum_packets_per_second": 8, "minimum_bytes_per_second": 400,
        "severity": "HIGH",
    })
    engine.persist_configuration(payload, updated_by="admin@test.invalid")
    broadcasts = []

    async def broadcast(message):
        broadcasts.append(message)

    engine.set_broadcaster(broadcast)

    async def run():
        assert (await engine.start_source("PCAP_REPLAY", "pcap-run-1"))["started"]
        assert await engine.submit_packet(_packet(0), "PCAP_REPLAY", capture_id="pcap-run-1")
        assert await engine.submit_packet(_packet(1), "PCAP_REPLAY", capture_id="pcap-run-1")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    alerts = engine.history(limit=10)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["threat_class"] == "DDOS"
    assert alert["detection_category"] == "VOLUMETRIC_SURGE"
    assert alert["source_type"] == "PCAP_REPLAY"
    assert alert["capture_id"] == "pcap-run-1"
    assert alert["simulated"] is False
    assert alert["origin"] == "sih26145"
    assert alert["confidence_score"] >= 0.5
    assert alert["evidence"]["items"]
    assert alert["observation_windows_seconds"] == [1, 5, 10, 60]
    assert set(alert["evidence"]["window_observations"]) == {"1", "5", "10", "60"}
    assert any(item["feature"] == "inbound_packets_per_second" and item["observed_value"] == pytest.approx(40)
               for item in alert["evidence"]["items"])
    assert alert["flow_id"]
    assert any(item["channel"] == "unidirectional_alert" for item in broadcasts)

    db = database()
    try:
        assert db.query(DdosDetectionAlert).count() == 1
        assert db.query(UnidirectionalAlert).count() == 1
        rows = db.query(ThreatEvent).all()
        assert len(rows) == 1
        assert all(row.event_metadata["source_type"] == "PCAP_REPLAY" for row in rows)
        assert all(row.event_metadata["simulated"] is False for row in rows)
        assert rows[0].event_metadata["observation_windows_seconds"] == [1, 5, 10, 60]
    finally:
        db.close()


def test_syn_only_udp_entropy_fan_in_and_port_distribution_are_measured(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=64)
    engine.persist_configuration(_config(
        syn_flood={"enabled": True, "minimum_packets": 2, "minimum_syn_packets_per_second": 2,
                   "minimum_syn_ratio": 0.5, "severity": "HIGH"},
        udp_flood={"enabled": True, "minimum_packets": 2, "minimum_udp_packets_per_second": 2,
                   "severity": "MEDIUM"},
        destination_fan_in={"enabled": True, "minimum_packets": 2,
                            "minimum_unique_sources": 2, "severity": "HIGH"},
    ), updated_by="admin@test.invalid")

    async def run():
        assert (await engine.start_source("PCAP_REPLAY", "mixed-run"))["started"]
        # First flow contains SYN without ACK; the second source creates real fan-in.
        await engine.submit_packet(_packet(0, flags="S"), "PCAP_REPLAY", capture_id="mixed-run")
        await engine.submit_packet(_packet(1, source="198.51.100.11", flags="SA"), "PCAP_REPLAY", capture_id="mixed-run")
        # A second destination port distribution comes from actual UDP packets.
        await engine.submit_packet(_packet(2, source="198.51.100.10", protocol="UDP", flags="", size=1200, port=53), "PCAP_REPLAY", capture_id="mixed-run")
        await engine.submit_packet(_packet(3, source="198.51.100.11", protocol="UDP", flags="", size=1300, port=123), "PCAP_REPLAY", capture_id="mixed-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    alerts = engine.history(limit=20, capture_id="mixed-run")
    categories = {alert["detection_category"] for alert in alerts}
    assert "SYN_FLOOD_INDICATOR" in categories
    assert "DESTINATION_FAN_IN" in categories
    assert "UDP_FLOOD_INDICATOR" in categories
    syn_alert = next(alert for alert in alerts if alert["detection_category"] == "SYN_FLOOD_INDICATOR")
    assert any(item["feature"] == "syn_only_packet_count" and item["observed_value"] >= 1
               for item in syn_alert["evidence"]["items"])
    udp_alert = next(alert for alert in alerts if alert["detection_category"] == "UDP_FLOOD_INDICATOR")
    assert any(item["feature"] == "udp_destination_port_distribution"
               and isinstance(item["observed_value"], dict)
               for item in udp_alert["evidence"]["items"])
    status = engine.status()
    window = status["latest_observations"]["PCAP_REPLAY"]["windows"]["1s"]["destination"]
    assert window["unique_source_ip_count"] == 2
    assert window["source_ip_entropy_bits"] == pytest.approx(1.0)
    assert window["top_source_contribution"] == pytest.approx(0.5)


def test_unknown_direction_never_generates_inbound_ddos_alert(database, monkeypatch):
    monkeypatch.setattr(settings, "protected_network_cidrs", "")
    protected_networks._parse_cidr_list.cache_clear()
    engine = ddos_module.DdosDetectionEngine(queue_capacity=8)
    engine.persist_configuration(_config(volumetric={"enabled": True, "minimum_packets": 1,
                                                     "minimum_packets_per_second": 1, "severity": "HIGH"}),
                                 updated_by="admin@test.invalid")

    async def run():
        assert (await engine.start_source("PCAP_REPLAY", "unknown-run"))["started"] is False
        assert not engine._worker_task

    asyncio.run(run())
    assert engine.history(limit=10) == []


def test_simulated_inputs_are_excluded_from_sih_metrics(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=8)
    engine.persist_configuration(_config(volumetric={
        "enabled": True, "minimum_packets": 1, "minimum_packets_per_second": 1, "severity": "HIGH",
    }), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "isolated-fixture")
        accepted = await engine.submit_packet({**_packet(0), "simulated": True}, "PCAP_REPLAY", capture_id="isolated-fixture")
        await engine.stop_source("PCAP_REPLAY")
        return accepted

    assert asyncio.run(run()) is False
    metrics = engine.status()["source_metrics"]["PCAP_REPLAY"]
    assert metrics["simulated_events_excluded"] == 1
    assert metrics["packets_received"] == 0
    assert engine.history(limit=10) == []


def test_sliding_window_expiration_uses_capture_timestamps(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=32)
    engine.persist_configuration(_config(volumetric={"enabled": True, "minimum_packets": 100,
                                                     "minimum_packets_per_second": 1000, "severity": "LOW"}),
                                 updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "window-run")
        await engine.submit_packet(_packet(0, time_step=0), "PCAP_REPLAY", capture_id="window-run")
        await engine.submit_packet(_packet(1, time_step=0.4), "PCAP_REPLAY", capture_id="window-run")
        third = _packet(2)
        third["timestamp"] = 1_700_000_001.2
        await engine.submit_packet(third, "PCAP_REPLAY", capture_id="window-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    one_second = engine.status()["latest_observations"]["PCAP_REPLAY"]["windows"]["1s"]["destination"]
    five_seconds = engine.status()["latest_observations"]["PCAP_REPLAY"]["windows"]["5s"]["destination"]
    assert one_second["packet_count"] == 2
    assert one_second["observed_span_seconds"] == pytest.approx(0.8)
    assert five_seconds["packet_count"] == 3


def test_low_rate_traffic_does_not_alert_and_byte_rate_uses_actual_sizes(database, protected_cidrs):
    quiet = ddos_module.DdosDetectionEngine(queue_capacity=16)
    quiet.persist_configuration(_config(volumetric={
        "enabled": True, "minimum_packets": 2, "minimum_packets_per_second": 1000,
        "minimum_bytes_per_second": 100000, "severity": "LOW",
    }), updated_by="admin@test.invalid")

    async def run_quiet():
        await quiet.start_source("PCAP_REPLAY", "quiet-run")
        first = _packet(0, time_step=0)
        second = _packet(1, time_step=1)
        await quiet.submit_packet(first, "PCAP_REPLAY", capture_id="quiet-run")
        await quiet.submit_packet(second, "PCAP_REPLAY", capture_id="quiet-run")
        await quiet.stop_source("PCAP_REPLAY")

    asyncio.run(run_quiet())
    assert quiet.history(limit=10) == []

    byte_engine = ddos_module.DdosDetectionEngine(queue_capacity=16)
    byte_engine.persist_configuration(_config(volumetric={
        "enabled": True, "minimum_packets": 2, "minimum_packets_per_second": 10000,
        "minimum_bytes_per_second": 5000, "severity": "MEDIUM",
    }), updated_by="admin@test.invalid")

    async def run_byte_rate():
        await byte_engine.start_source("PCAP_REPLAY", "byte-run")
        await byte_engine.submit_packet(_packet(0, size=1000), "PCAP_REPLAY", capture_id="byte-run")
        await byte_engine.submit_packet(_packet(1, size=1000), "PCAP_REPLAY", capture_id="byte-run")
        await byte_engine.stop_source("PCAP_REPLAY")

    asyncio.run(run_byte_rate())
    alert = byte_engine.history(limit=10)[0]
    assert alert["detection_category"] == "VOLUMETRIC_SURGE"
    assert any(item["feature"] == "inbound_bytes_per_second" and item["observed_value"] >= 5000
               for item in alert["evidence"]["items"])


def test_destination_concentration_flow_surge_and_source_entropy_rules(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=64)
    engine.persist_configuration(_config(
        destination_concentration={"enabled": True, "minimum_packets": 2,
                                   "minimum_destination_share": 0.7, "severity": "HIGH"},
        flow_surge={"enabled": True, "minimum_packets": 2,
                    "minimum_flows_per_second": 2, "severity": "HIGH"},
        source_distribution={"enabled": True, "minimum_packets": 3,
                             "minimum_unique_sources": 2, "minimum_entropy_bits": 0.9,
                             "severity": "MEDIUM"},
    ), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "distribution-run")
        await engine.submit_packet(_packet(0, source="198.51.100.10"), "PCAP_REPLAY", capture_id="distribution-run")
        await engine.submit_packet(_packet(1, source="198.51.100.11"), "PCAP_REPLAY", capture_id="distribution-run")
        await engine.submit_packet(_packet(2, source="198.51.100.12"), "PCAP_REPLAY", capture_id="distribution-run")
        await engine.submit_packet(_packet(3, source="198.51.100.13", destination="10.0.0.9"), "PCAP_REPLAY", capture_id="distribution-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    categories = {item["detection_category"] for item in engine.history(limit=20, capture_id="distribution-run")}
    assert "DESTINATION_CONCENTRATION" in categories
    assert "FLOW_SURGE" in categories
    assert "SOURCE_DISTRIBUTION_ANOMALY" in categories


def test_baseline_rule_reports_insufficient_data_without_prior_samples(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=16)
    engine.persist_configuration(_config(baseline_burst={
        "enabled": True, "minimum_packets": 2, "baseline_minimum_samples": 2,
        "minimum_rate_multiplier": 2, "severity": "HIGH",
    }), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "baseline-run")
        await engine.submit_packet(_packet(0), "PCAP_REPLAY", capture_id="baseline-run")
        await engine.submit_packet(_packet(1), "PCAP_REPLAY", capture_id="baseline-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    assert engine.history(limit=10, capture_id="baseline-run") == []
    latest = engine.status()["latest_observations"]["PCAP_REPLAY"]["windows"]["1s"]["destination"]
    assert latest["baseline_sample_count"] < 2


def test_concentrated_source_distribution_is_measured_not_assumed(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=32)
    engine.persist_configuration(_config(source_distribution={
        "enabled": True, "minimum_packets": 4, "minimum_unique_sources": 2,
        "maximum_top_source_share": 0.5, "severity": "MEDIUM",
    }), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "concentrated-run")
        for index, source in enumerate(("198.51.100.10", "198.51.100.10", "198.51.100.10", "198.51.100.11")):
            await engine.submit_packet(_packet(index, source=source), "PCAP_REPLAY", capture_id="concentrated-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    assert engine.history(limit=10, capture_id="concentrated-run") == []
    window = engine.status()["latest_observations"]["PCAP_REPLAY"]["windows"]["1s"]["destination"]
    assert window["unique_source_ip_count"] == 2
    assert window["top_source_contribution"] == pytest.approx(0.75)


def test_udp_reflection_is_only_an_indicator_with_configured_ports(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=16)
    engine.persist_configuration(_config(udp_reflection_indicator={
        "enabled": True, "minimum_packets": 2, "service_source_ports": [53],
        "minimum_unique_destinations": 2, "minimum_bytes_per_second": 200,
        "severity": "MEDIUM",
    }), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "reflector-run")
        await engine.submit_packet(_packet(0, source="10.0.0.5", destination="198.51.100.1",
                                           protocol="UDP", flags="", size=1200, port=40000),
                                   "PCAP_REPLAY", capture_id="reflector-run")
        await engine.submit_packet(_packet(1, source="10.0.0.5", destination="203.0.113.5",
                                           protocol="UDP", flags="", size=1200, port=40000),
                                   "PCAP_REPLAY", capture_id="reflector-run")
        await engine.stop_source("PCAP_REPLAY")

    # The observation source port is configured via the packet's source port.
    # Build a second pair with DNS service source port metadata.
    async def run_configured_ports():
        await engine.start_source("PCAP_REPLAY", "reflector-run-2")
        first = _packet(0, source="10.0.0.5", destination="198.51.100.1", protocol="UDP", flags="", size=1200)
        second = _packet(1, source="10.0.0.5", destination="203.0.113.5", protocol="UDP", flags="", size=1200)
        first["source_port"] = second["source_port"] = 53
        await engine.submit_packet(first, "PCAP_REPLAY", capture_id="reflector-run-2")
        await engine.submit_packet(second, "PCAP_REPLAY", capture_id="reflector-run-2")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    asyncio.run(run_configured_ports())
    alerts = engine.history(limit=10, capture_id="reflector-run-2")
    assert len(alerts) == 1
    assert alerts[0]["observation_windows_seconds"] == [1, 5, 10, 60]
    assert alerts[0]["detection_category"] == "UDP_REFLECTION_AMPLIFICATION_INDICATOR"
    assert "not confirmed" in alerts[0]["explanation"].lower()
    assert not engine.history(limit=10, capture_id="reflector-run")


def test_bounded_live_handoff_counts_backpressure(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=1)
    engine.persist_configuration(_config(volumetric={"enabled": True, "minimum_packets": 100,
                                                     "minimum_packets_per_second": 1000, "severity": "LOW"}),
                                 updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("LIVE_SENSOR", "live-session")
        accepted = [engine.submit_packet_threadsafe(_packet(index)) for index in range(100)]
        await engine.stop_source("LIVE_SENSOR")
        return accepted

    accepted = asyncio.run(run())
    metrics = engine.status()["source_metrics"]["LIVE_SENSOR"]
    assert any(accepted)
    assert metrics["queue_drops"] > 0
    assert engine.queue.maxsize == 1
    assert engine._worker_task is None


def test_configuration_and_status_http_routes_require_auth_and_admin_for_thresholds(database, protected_cidrs):
    app = FastAPI()
    app.include_router(ddos_endpoint.router, prefix="/api/v1/unidirectional/ddos")
    admin = User(id=7, email="admin@test.invalid", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: admin
    def override_db():
        db = database()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    assert client.get("/api/v1/unidirectional/ddos/status").status_code == 200
    response = client.put("/api/v1/unidirectional/ddos/configuration", json={
        "observation_windows_seconds": [1, 5, 10, 60],
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 100,
        "volumetric": {"enabled": True, "minimum_packets": 2,
                       "minimum_packets_per_second": 20, "severity": "HIGH"},
    })
    assert response.status_code == 200, response.text
    assert response.json()["configuration_version"] == 1
    status = client.get("/api/v1/unidirectional/ddos/status").json()
    assert status["configured"] is True
    assert status["observation_windows_seconds"] == [1, 5, 10, 60]
    assert "configured_cidrs" not in status["protected_network_configuration"]
    assert client.get("/api/v1/unidirectional/ddos/history").json() == {"items": []}
    analyst = User(id=9, email="analyst@test.invalid", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: analyst
    analyst_config = client.get("/api/v1/unidirectional/ddos/configuration")
    assert analyst_config.status_code == 200
    assert analyst_config.json()["configuration_version"] == 1
    assert analyst_config.json()["configuration_updated_at"]
    assert client.put("/api/v1/unidirectional/ddos/configuration", json={
        "observation_windows_seconds": [1, 5, 10, 60],
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 100,
        "volumetric": {"enabled": True, "minimum_packets": 2,
                       "minimum_packets_per_second": 20, "severity": "HIGH"},
    }).status_code == 403
    client.close()


def test_historical_capture_api_uses_retained_feature1_metadata(database, protected_cidrs, monkeypatch):
    detector = ddos_module.DdosDetectionEngine(queue_capacity=16)
    detector.persist_configuration(_config(volumetric={
        "enabled": True, "minimum_packets": 2, "minimum_packets_per_second": 8, "severity": "HIGH",
    }), updated_by="admin@test.invalid")
    monkeypatch.setattr(ddos_endpoint, "ddos_detection_engine", detector)
    packets = [
        {"timestamp": 1_700_000_000 + index * 0.05, "source_ip": f"198.51.100.{index + 20}",
         "destination_ip": "10.0.0.8", "source_port": 41000 + index, "destination_port": 443,
         "protocol": "TCP", "packet_size_bytes": 60, "tcp_flags": "S"}
        for index in range(3)
    ]
    monkeypatch.setattr(ddos_endpoint.ingestion, "iter_packet_metadata", lambda _capture_id, _limit: iter(packets))
    session = database()
    try:
        session.add(TrafficCapture(
            capture_id="retained-capture-1", file_name="labelled-retained.pcap",
            status="COMPLETED", packet_count=3, packet_metadata_count=3,
            packet_metadata_truncated=False, flow_summaries=[],
        ))
        session.commit()
    finally:
        session.close()

    app = FastAPI()
    app.include_router(ddos_endpoint.router, prefix="/api/v1/unidirectional/ddos")
    analyst = User(id=8, email="analyst@test.invalid", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: analyst

    def override_get_db():
        db = database()
        try:
            yield db
        finally:
            db.close()

    from app.db.session import get_db
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    response = client.post("/api/v1/unidirectional/ddos/captures/retained-capture-1/analyze")
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["source_type"] == "HISTORICAL_CAPTURE"
    assert result["capture_id"] == "retained-capture-1"
    assert result["packets_processed"] == 3
    assert result["metadata_complete"] is True
    assert result["alerts_generated"] == 2
    assert result["alert_count_total"] == 2
    assert result["alerts"][0]["capture_id"] == "retained-capture-1"
    assert result["alerts"][0]["evidence"]["feature_references"]
    assert client.get("/api/v1/unidirectional/ddos/history").json()["items"][0]["source_type"] == "HISTORICAL_CAPTURE"
    client.close()


def test_incremental_pcap_replay_emits_ddos_alert_before_completed_state(tmp_path, database, protected_cidrs, monkeypatch):
    capture_path = tmp_path / "labelled-syn-indicator.pcap"
    packets = []
    for index in range(4):
        packet = (Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src=f"198.51.100.{10 + index}", dst="10.0.0.8") /
                  TCP(sport=41000 + index, dport=443, flags="S"))
        packet.time = 1_700_000_000 + index * 0.05
        packets.append(packet)
    wrpcap(str(capture_path), packets)

    detector = ddos_module.DdosDetectionEngine(queue_capacity=16)
    detector.persist_configuration(_config(syn_flood={
        "enabled": True, "minimum_packets": 2, "minimum_syn_packets_per_second": 2,
        "minimum_syn_ratio": 0.5, "severity": "HIGH",
    }), updated_by="admin@test.invalid")
    events = []
    async def broadcast(message):
        events.append(message)

    detector.set_broadcaster(broadcast)
    monkeypatch.setattr(ddos_module, "ddos_detection_engine", detector)
    # replay.py holds its module-level service reference, so replace that directly as well.
    import app.services.unidirectional.replay as replay_module
    monkeypatch.setattr(replay_module, "ddos_detection_engine", detector)
    engine = PassiveTrafficEngine()
    engine.persist = lambda _alert: None
    engine.persist_flow = lambda _flow: None
    engine.ws.broadcast_json = broadcast

    async def run():
        await engine.start_workers("pcap_replay")
        manager = PcapReplayManager(engine)
        await manager.start(capture_path, file_name=capture_path.name,
                            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
                            speed=0, owns_file=False)
        task = manager.task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        result = manager.overview()
        await engine.shutdown()
        return result

    result = asyncio.run(run())
    alert_index = next(index for index, event in enumerate(events) if event.get("channel") == "unidirectional_alert")
    completion_index = next(index for index, event in enumerate(events)
                            if event.get("type") == "pcap_replay_state" and event.get("payload", {}).get("state") == "COMPLETED")
    assert alert_index < completion_index
    assert result["state"] == "COMPLETED"
    assert result["metrics"]["packets_processed"] == len(packets)
    assert detector.history(limit=10)[0]["source_type"] == "PCAP_REPLAY"
    assert detector.history(limit=10)[0]["capture_id"] == result["replay_id"]


def test_single_packet_pcap_flow_has_no_invented_flow_or_syn_rate(tmp_path):
    capture_path = tmp_path / "single-syn.pcap"
    packet = Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src="198.51.100.10", dst="10.0.0.8") / TCP(sport=41000, dport=80, flags="S")
    packet.time = 1_700_000_000
    wrpcap(str(capture_path), [packet])

    flow = extract_flows(capture_path)[0]
    assert flow["packet_count"] == 1
    assert flow["duration_seconds"] == 0
    assert flow["syn_rate"] is None

    engine = PassiveTrafficEngine()
    engine.persist = lambda _alert: None
    engine.persist_flow = lambda _flow: None
    result = asyncio.run(engine.analyse(flow, source="sih_replay"))
    assert result["flow"]["packets_per_second"] is None
    assert result["flow"]["syn_rate"] is None
    assert result["alert"] is None


def test_one_hundred_syn_pcap_generates_destination_window_incidents(database, protected_cidrs, tmp_path, monkeypatch):
    from app.services.unidirectional import (
        ai_ml_engine, botnet_detection, dns_detection, encrypted_traffic,
        exfiltration_detection, ingestion, recon_detection, replay as replay_module,
    )

    monkeypatch.setattr(settings, "protected_network_cidrs", "198.51.100.10/32")
    protected_networks._parse_cidr_list.cache_clear()
    capture_path = tmp_path / "one-destination-100-syn.pcap"
    packets = []
    capture_start = 1_700_000_000.0
    for index in range(100):
        source = f"203.0.113.{index % 50 + 1}"
        packet = Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55") / IP(src=source, dst="198.51.100.10") / TCP(
            sport=41000 + index, dport=80, flags="S",
        )
        packet.time = capture_start + index * 0.02
        packets.append(packet)
    wrpcap(str(capture_path), packets)

    detector = ddos_module.DdosDetectionEngine(queue_capacity=256)
    detector.persist_configuration(_config(
        deduplication_scope="destination_category",
        syn_flood={
            "enabled": True, "minimum_packets": 2,
            "minimum_syn_packets_per_second": 20, "minimum_syn_ratio": 0.8,
            "severity": "MEDIUM",
        },
    ), updated_by="admin@test.invalid")
    detector.set_broadcaster(lambda _message: asyncio.sleep(0))
    monkeypatch.setattr(ddos_module, "ddos_detection_engine", detector)
    monkeypatch.setattr(replay_module, "ddos_detection_engine", detector)
    monkeypatch.setattr(unidirectional_endpoint, "ddos_detection_engine", detector)

    traffic_engine = PassiveTrafficEngine()
    traffic_engine.persist = lambda _alert: None
    traffic_engine.persist_flow = lambda _flow: None
    traffic_engine.ws.broadcast_json = lambda _message: asyncio.sleep(0)
    replay_manager = PcapReplayManager(traffic_engine)
    monkeypatch.setattr(unidirectional_endpoint, "traffic_engine", traffic_engine)
    monkeypatch.setattr(unidirectional_endpoint, "pcap_replay", replay_manager)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "temporary-captures")
    for module in (ai_ml_engine, botnet_detection, dns_detection, encrypted_traffic,
                   exfiltration_detection, ingestion, recon_detection):
        monkeypatch.setattr(module, "SessionLocal", database)

    app = FastAPI()
    app.include_router(unidirectional_endpoint.router, prefix="/api/v1/unidirectional")
    admin = User(id=10, email="admin@test.invalid", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: admin

    def get_test_db():
        db = database()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db

    capture_bytes = capture_path.read_bytes()
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/unidirectional/analyze-pcap",
            files={"file": (capture_path.name, capture_bytes, "application/vnd.tcpdump.pcap")},
        )
        first_metrics = replay_manager.overview()["metrics"]
        repeated_response = client.post(
            "/api/v1/unidirectional/analyze-pcap",
            files={"file": (capture_path.name, capture_bytes, "application/vnd.tcpdump.pcap")},
        )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["packets_processed"] == 100
    assert result["flows_analyzed"] == 100
    assert result["alerts_generated"] == 1  # one destination/category incident across overlapping windows
    assert result["capture_timestamp_span_seconds"] == pytest.approx(1.98)
    assert result["processing_packets_per_second"] == pytest.approx(
        100 / first_metrics["measurement_duration_seconds"], abs=1e-3,
    )
    assert repeated_response.status_code == 200, repeated_response.text
    repeated_result = repeated_response.json()
    assert repeated_result["alerts_generated"] == 1
    assert repeated_result["capture_id"] != result["capture_id"]
    assert "wall-clock" in replay_manager.overview()["metrics"]["packets_per_second_semantics"]
    assert traffic_engine.source_metrics["pcap_replay"]["alerts_generated"] == 0
    assert traffic_engine.mode == "STOPPED"  # no normal demo was started for verification

    status = detector.status()
    window = status["latest_observations"]["PCAP_REPLAY"]["windows"]["5s"]["destination"]
    assert window["packet_count"] == 100
    assert window["syn_packet_count"] == 100
    assert window["syn_only_packet_count"] == 100
    assert window["unique_source_ip_count"] == 50
    assert window["unique_flow_count"] == 100
    assert window["packets_per_second"] == pytest.approx(100 / 1.98)
    assert window["syn_packets_per_second"] == pytest.approx(100 / 1.98)
    assert window["source_ip_entropy_bits"] == pytest.approx(5.643856, abs=1e-5)
    assert window["destination_packet_share"] == pytest.approx(1.0)
    assert window["tcp_flag_distribution"] == {"S": 100}
    assert set(window["source_ip_distribution"].values()) == {2}
    one_second_window = status["latest_observations"]["PCAP_REPLAY"]["windows"]["1s"]["destination"]
    assert one_second_window["packet_count"] == 51
    assert one_second_window["observed_span_seconds"] == pytest.approx(1.0)
    assert one_second_window["packets_per_second"] == pytest.approx(51)
    assert window["rate_calculation"].startswith("observed packet count divided")

    alerts = detector.history(limit=10, source_type="PCAP_REPLAY", capture_id=result["capture_id"])
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["detection_category"] == "SYN_FLOOD_INDICATOR"
    assert alert["capture_id"] == result["capture_id"]
    assert len(alert["flow_ids"]) == 100
    assert len(alert["directional_flow_references"]) == 100
    assert all(reference["packet_count"] == 1 for reference in alert["directional_flow_references"])
    assert alert["contributing_packet_count"] == 100
    assert alert["observation_windows_seconds"] == [1, 5, 10, 60]
    assert set(alert["evidence"]["window_observations"]) == {"1", "5", "10", "60"}
    assert alert["evidence"]["confidence_interpretation"].endswith("not a calibrated probability.")


def test_legacy_heuristic_score_explanation_matches_formula():
    engine = PassiveTrafficEngine()
    alert = engine.fuse({"timestamp": "2026-12-15T00:00:00+00:00", "flow_id": "flow-1",
                         "source_ip": "198.51.100.1", "destination_ip": "10.0.0.8", "protocol": "TCP"},
                        [{"class": "SYN_FLOOD", "score": 1000 / 1500,
                          "method": "ddos_heuristic", "evidence": {"packets_per_second": 1000}}])
    assert alert["confidence"] == pytest.approx(0.813)
    assert alert["risk_score"] == 67
    assert alert["severity"] == "MEDIUM"
    assert "not a statistical probability" in alert["confidence_interpretation"]


def test_destination_incident_updates_within_cooldown_and_repeats_after_quiet_period(database, protected_cidrs):
    engine = ddos_module.DdosDetectionEngine(queue_capacity=16)
    engine.persist_configuration(_config(
        observation_windows_seconds=[1],
        alert_cooldown_seconds=2,
        deduplication_scope="destination_category",
        syn_flood={
            "enabled": True, "minimum_packets": 2,
            "minimum_syn_packets_per_second": 10, "minimum_syn_ratio": 0.8,
            "severity": "HIGH",
        },
    ), updated_by="admin@test.invalid")

    async def run():
        await engine.start_source("PCAP_REPLAY", "repeat-run")
        for index, timestamp in enumerate((1_700_000_000, 1_700_000_000.05, 1_700_000_000.1,
                                           1_700_000_005, 1_700_000_005.05)):
            packet = _packet(index, source=f"198.51.100.{index + 1}")
            packet["timestamp"] = timestamp
            await engine.submit_packet(packet, "PCAP_REPLAY", capture_id="repeat-run")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    alerts = engine.history(limit=10, source_type="PCAP_REPLAY", capture_id="repeat-run")
    assert len(alerts) == 2
    assert sorted(len(alert["flow_ids"]) for alert in alerts) == [2, 3]
    assert engine.status()["source_metrics"]["PCAP_REPLAY"]["alerts_generated"] == 2
    assert engine.status()["source_metrics"]["PCAP_REPLAY"]["alerts_updated"] == 1
    db = database()
    try:
        assert db.query(DdosDetectionAlert).count() == 2
        assert db.query(ThreatEvent).count() == 2
    finally:
        db.close()

