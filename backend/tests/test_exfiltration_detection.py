import asyncio
import json
import struct
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import exfiltration_detection as endpoint, websocket as websocket_endpoint
from app.db.session import Base, get_db
from app.models.exfiltration_detection import (
    ExfiltrationDetectionAlert,
    ExfiltrationDetectionRun,
    ExfiltrationFlowObservation,
)
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
from app.services.websocket_manager import ws_manager
from app.services import websocket_tickets
from app.services.websocket_tickets import websocket_ticket_store
from app.services.unidirectional import exfiltration_detection as exfil_service
from app.services.unidirectional import protected_networks


def config(**overrides):
    values = {
        "enabled": True,
        "observation_windows_seconds": [2, 10],
        "minimum_observation_count": 2,
        "minimum_outbound_bytes": 100,
        "minimum_outbound_bytes_per_second": 50.0,
        "outbound_to_inbound_ratio_threshold": 2.0,
        "destination_concentration_threshold": 0.8,
        "minimum_repeated_large_transfers": 2,
        "burst_minimum_outbound_bytes": 200,
        "burst_maximum_duration_seconds": 3,
        "minimum_baseline_samples": 3,
        "baseline_deviation_multiplier": 2.0,
        "alert_cooldown_seconds": 30,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 2,
        "maximum_tracked_flows": 100,
        "maximum_retained_observations": 100,
        "maximum_retained_alerts": 100,
        "maximum_retained_runs": 100,
        "volume_severity": "MEDIUM",
        "byte_rate_severity": "MEDIUM",
        "asymmetry_severity": "HIGH",
        "repeated_transfer_severity": "HIGH",
        "destination_concentration_severity": "MEDIUM",
        "baseline_deviation_severity": "HIGH",
        "burst_severity": "HIGH",
    }
    values.update(overrides)
    return ExfiltrationDetectionConfiguration.model_validate(values)


def pkt(flow_id="flow-1", *, source="10.0.0.10", destination="198.51.100.20", source_port=50000,
        destination_port=443, protocol="TCP", size=60, timestamp=1_700_000_000, **extra):
    value = {
        "flow_id": flow_id, "source_ip": source, "destination_ip": destination,
        "source_port": source_port, "destination_port": destination_port,
        "protocol": protocol, "transport_protocol": protocol,
        "packet_size_bytes": size, "timestamp": timestamp,
    }
    value.update(extra)
    return value


@pytest.fixture
def exfiltration_store(tmp_path, monkeypatch):
    db_engine = create_engine(f"sqlite:///{tmp_path / 'feature8.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(db_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=db_engine)
    monkeypatch.setattr(exfil_service, "SessionLocal", factory)
    configured = protected_networks._parse_cidr_list("10.0.0.0/24,2001:db8:1::/64", "TEST_ADMIN_CONFIGURATION")
    monkeypatch.setattr(exfil_service, "get_protected_network_configuration", lambda: configured)
    monkeypatch.setattr(endpoint.exfiltration_detection_engine, "load_configuration", exfil_service.DataExfiltrationDetectionEngine.load_configuration)
    try:
        yield factory
    finally:
        db_engine.dispose()


async def start_engine(engine, config_value=None, *, source="PCAP_REPLAY", run_id="test-run", capture_id="test-capture"):
    engine.persist_configuration(config_value or config(), updated_by="test-admin")
    result = await engine.start_source(source, source_run_id=run_id, capture_id=capture_id)
    assert result["started"] is True, result
    return result


async def drain(engine):
    await asyncio.to_thread(engine.queue.join)


def test_configuration_requires_explicit_positive_values_and_exact_names():
    complete = config()
    assert complete.metrics_publish_interval_packets == 2
    for field, value in [
        ("metrics_publish_interval_packets", 0), ("minimum_outbound_bytes", -1),
        ("burst_maximum_duration_seconds", 0), ("maximum_retained_observations", 99),
        ("maximum_retained_runs", 0),
        ("minimum_outbound_bytes_per_second", float("inf")),
        ("destination_concentration_threshold", 1.5),
        ("observation_windows_seconds", [10, 10]),
    ]:
        payload = complete.model_dump()
        payload[field] = value
        with pytest.raises(Exception):
            ExfiltrationDetectionConfiguration.model_validate(payload)
    payload = complete.model_dump()
    payload["sliding_windows"] = payload.pop("observation_windows_seconds")
    with pytest.raises(Exception):
        ExfiltrationDetectionConfiguration.model_validate(payload)


def test_classifier_uses_configured_ipv4_ipv6_and_never_guesses_private_networks(exfiltration_store, monkeypatch):
    cidrs = protected_networks._parse_cidr_list("10.0.0.0/24,2001:db8:1::/64", "TEST")
    assert protected_networks.classify_packet_direction("10.0.0.1", "198.51.100.1", cidrs) == "OUTBOUND"
    assert protected_networks.classify_packet_direction("198.51.100.1", "10.0.0.1", cidrs) == "INBOUND"
    assert protected_networks.classify_packet_direction("10.0.0.1", "10.0.0.2", cidrs) == "INTERNAL"
    assert protected_networks.classify_packet_direction("192.168.1.1", "198.51.100.1", cidrs) == "EXTERNAL"
    assert protected_networks.classify_packet_direction("2001:db8:1::1", "2001:db8:2::1", cidrs) == "OUTBOUND"
    assert protected_networks.classify_packet_direction(None, "10.0.0.1", cidrs) == "UNKNOWN"
    empty = protected_networks._parse_cidr_list("", "TEST")
    assert protected_networks.classify_packet_direction("10.0.0.1", "198.51.100.1", empty) == "UNKNOWN"


def test_incremental_volume_rates_directional_ratios_and_alert_evidence(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()
    events = []

    async def broadcast(event):
        events.append(event)

    engine.set_broadcaster(broadcast)

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=100, minimum_outbound_bytes_per_second=40.0))
        assert await engine.submit_packet(pkt(size=70, timestamp=1_700_000_000), "PCAP_REPLAY", capture_id="test-capture")
        assert await engine.submit_packet(pkt(size=70, timestamp=1_700_000_001), "PCAP_REPLAY", capture_id="test-capture")
        assert await engine.submit_packet(pkt("inbound", source="198.51.100.5", destination="10.0.0.8", size=50,
                                              timestamp=1_700_000_002), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        result = engine.source_status("PCAP_REPLAY")
        assert result["directional_totals"]["directions"]["OUTBOUND"]["bytes"] == 140
        assert result["directional_totals"]["directions"]["INBOUND"]["bytes"] == 50
        assert result["metrics"]["processing_latency_count"] == 3
        assert result["metrics"]["processing_latency_ms_total"] > 0
        assert result["metrics"]["metrics_publish_count"] == 1
        window = result["observation_windows"]["10"]
        assert window["outbound_to_inbound_byte_ratio"]["available"] is True
        assert window["outbound_to_inbound_byte_ratio"]["value"] == pytest.approx(2.8)
        assert window["outbound_packets_per_second"]["packets_per_second"] == 2
        flow = next(item for item in result["flows"] if item["flow_id"] == "flow-1")
        assert flow["flow_duration_seconds"] == 1
        assert flow["bytes_per_second"] == 140
        assert flow["packets_per_second"] == 2
        assert any(item["threat_class"] == "SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR" for item in result["alerts"])
        alert = next(item for item in result["alerts"] if item["threat_class"] == "SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR")
        assert alert["flow_references"] == ["flow-1"]
        assert alert["confidence_score"] is None
        assert "not a confirmation" in alert["classification"]
        assert events and events[0]["type"] in {"exfiltration_detection_alert", "exfiltration_detection_metrics"}
        await engine.stop_source("PCAP_REPLAY")
        assert engine.history(limit=20, capture_id="test-capture")["total"] >= 1

    asyncio.run(run())


def test_single_packet_and_zero_duration_rates_are_unavailable(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(minimum_observation_count=2))
        await engine.submit_packet(pkt(size=250, timestamp=1_700_000_000), "PCAP_REPLAY", capture_id="test-capture")
        await engine.submit_packet(pkt(size=250, timestamp=1_700_000_000), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        flow = engine.source_status("PCAP_REPLAY")["flows"][0]
        assert flow["flow_duration_seconds"] is None
        assert flow["packets_per_second"] is None
        assert flow["bytes_per_second"] is None
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_flow_with_any_missing_capture_timestamp_has_unavailable_rates(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=10_000))
        await engine.submit_packet(pkt("partly-timestamped", timestamp=1_700_000_000),
                                   "PCAP_REPLAY", capture_id="test-capture")
        await engine.submit_packet({**pkt("partly-timestamped", timestamp=1_700_000_001), "timestamp": None},
                                   "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        flow = engine.source_status("PCAP_REPLAY")["flows"][0]
        assert flow["packet_count"] == 2
        assert flow["timestamped_packet_count"] == 1
        assert flow["packets_per_second"] is None
        assert flow["bytes_per_second"] is None
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_missing_cidrs_keep_directional_totals_unavailable(exfiltration_store, monkeypatch):
    monkeypatch.setattr(exfil_service, "get_protected_network_configuration",
                        lambda: protected_networks._parse_cidr_list("", "TEST"))
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine)
        await engine.submit_packet(pkt(size=500), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        result = engine.source_status("PCAP_REPLAY")
        assert result["direction_classification"]["available"] is False
        assert result["outbound_bytes"] is None
        assert result["directional_totals"]["directions"]["OUTBOUND"] is None
        assert result["directional_totals"]["unknown_packets"] == 1
        assert not result["alerts"]
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_sliding_windows_expire_with_capture_watermark_and_keep_out_of_order_data(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(observation_windows_seconds=[2, 10], minimum_outbound_bytes=10_000,
                                          minimum_outbound_bytes_per_second=1e9))
        await engine.submit_packet(pkt(size=10, timestamp=100), "PCAP_REPLAY", capture_id="test-capture")
        await engine.submit_packet(pkt(size=10, timestamp=101), "PCAP_REPLAY", capture_id="test-capture")
        await engine.submit_packet(pkt(size=10, timestamp=105), "PCAP_REPLAY", capture_id="test-capture")
        await engine.submit_packet(pkt(size=10, timestamp=104), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        report = engine.source_status("PCAP_REPLAY")["observation_windows"]
        assert report["2"]["observation_count"] == 2
        assert report["10"]["observation_count"] == 4
        assert report["2"]["outbound_bytes"] == 20
        assert report["10"]["outbound_bytes"] == 40
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_simulated_input_excluded_queue_backpressure_and_cancelled_state(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine(queue_capacity=1)

    async def run():
        await start_engine(engine)
        assert not await engine.submit_packet(pkt(origin="attack_simulator"), "PCAP_REPLAY", capture_id="test-capture")
        accepted = await engine.submit_packet(pkt(), "PCAP_REPLAY", capture_id="test-capture")
        rejected = await engine.submit_packet(pkt("second"), "PCAP_REPLAY", capture_id="test-capture")
        assert accepted and not rejected
        await drain(engine)
        assert engine.source_status("PCAP_REPLAY")["metrics"]["queue_drops"] == 1
        await engine.stop_source("PCAP_REPLAY", cancelled=True)
        assert engine.source_status("PCAP_REPLAY")["state"] == "CANCELLED"

    asyncio.run(run())


def test_cancellation_stops_accepting_packets_and_discards_pending_queue(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine(queue_capacity=4)
    first_processed = asyncio.Event()
    release_first = asyncio.Event()
    original_process = engine._process_item

    async def hold_after_first_packet(item):
        processed = await original_process(item)
        if item["packet"].get("flow_id") == "cancel-flow-1":
            first_processed.set()
            await release_first.wait()
        return processed

    engine._process_item = hold_after_first_packet

    async def run():
        await start_engine(engine)
        assert await engine.submit_packet(pkt("cancel-flow-1"), "PCAP_REPLAY")
        await asyncio.wait_for(first_processed.wait(), timeout=5)
        assert await engine.submit_packet(pkt("cancel-flow-2"), "PCAP_REPLAY")
        stopping = asyncio.create_task(engine.stop_source("PCAP_REPLAY", cancelled=True))
        await asyncio.sleep(0)
        assert not await engine.submit_packet(pkt("cancel-flow-3"), "PCAP_REPLAY")
        release_first.set()
        await stopping
        result = engine.source_status("PCAP_REPLAY")
        assert result["state"] == "CANCELLED"
        assert result["packets_processed"] == 1
        assert result["metrics"]["cancelled_records"] >= 2

    asyncio.run(run())


def test_completed_run_baseline_excludes_current_run(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=1000, minimum_outbound_bytes_per_second=1e8), run_id="baseline-run")
        for index, size in enumerate((10, 20, 30)):
            await engine.submit_packet(pkt(f"baseline-{index}", source_port=51000 + index, size=size,
                                           timestamp=1_700_000_000 + index), "PCAP_REPLAY", capture_id="baseline-capture")
        await drain(engine)
        await engine.stop_source("PCAP_REPLAY")

        await start_engine(engine, config(minimum_outbound_bytes=100, minimum_outbound_bytes_per_second=1e8),
                           run_id="current-run", capture_id="current-capture")
        await engine.submit_packet(pkt("current", destination="198.51.100.99", source_port=52000,
                                       size=100, timestamp=1_700_001_000), "PCAP_REPLAY", capture_id="current-capture")
        await engine.submit_packet(pkt("current", destination="198.51.100.99", source_port=52000,
                                       size=100, timestamp=1_700_001_001), "PCAP_REPLAY", capture_id="current-capture")
        await drain(engine)
        alerts = engine.source_status("PCAP_REPLAY")["alerts"]
        baseline_alert = next(item for item in alerts if item["threat_class"] == "BASELINE_TRANSFER_DEVIATION")
        assert baseline_alert["evidence"]["baseline_sample_count"] == 3
        assert baseline_alert["evidence"]["baseline_median_bytes"] == 20
        assert baseline_alert["evidence"]["baseline_average_bytes"] == 20
        assert baseline_alert["evidence"]["baseline_standard_deviation_bytes"] == 10
        novel_destination = next(item for item in engine.source_status("PCAP_REPLAY")["destination_transfers"]
                                 if item["destination_ip"] == "198.51.100.99")
        assert novel_destination["destination_observation_status"] == "NOT_SEEN_IN_RETAINED_COMPLETED_RUNS"
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_alert_dedup_cooldown_and_independent_incident_after_expiry(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(observation_windows_seconds=[2], minimum_outbound_bytes=100, minimum_outbound_bytes_per_second=10.0,
                                          alert_cooldown_seconds=5))
        for timestamp in (100, 101, 102, 110, 111):
            await engine.submit_packet(pkt(size=80, timestamp=timestamp), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        result = engine.source_status("PCAP_REPLAY")
        volume_alerts = [item for item in result["alerts"] if item["threat_class"] == "SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR"]
        assert len(volume_alerts) == 2
        assert result["metrics"]["alerts_updated"] > 0
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_feature2_record_is_consumed_and_persisted_without_packet_payload(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()
    feature = {"feature_schema_version": "test", "flow": {"direction": "OUTBOUND"},
               "feature_groups": {"traffic_volume": {"cumulative": {"byte_count": 100}},
                                  "timing": {"cumulative_interarrival": {"mean_seconds": 1}}}}

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=10_000, minimum_outbound_bytes_per_second=1e9))
        await engine.submit_packet({**pkt(size=50), "payload": "sensitive-not-retained"}, "PCAP_REPLAY",
                                   capture_id="test-capture", feature_record=feature)
        await engine.submit_packet({**pkt(size=50, timestamp=1_700_000_001), "payload": "sensitive-not-retained"},
                                   "PCAP_REPLAY", capture_id="test-capture", feature_record=feature)
        await drain(engine)
        flow = engine.source_status("PCAP_REPLAY")["flows"][0]
        assert flow["feature2"]["traffic_volume"]["byte_count"] == 100
        await engine.stop_source("PCAP_REPLAY")
        stored = exfil_service.ExfiltrationFlowObservation
        db = exfil_service.SessionLocal()
        try:
            row = db.query(stored).filter_by(source_run_id="test-run", flow_id="flow-1").first()
            assert row is not None
            assert "payload" not in json.dumps(row.flow_json)
        finally:
            db.close()

    asyncio.run(run())


def test_retention_limit_is_applied_to_persisted_alerts(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=10, minimum_outbound_bytes_per_second=1e6,
                                          maximum_retained_alerts=1))
        for index in range(3):
            await engine.submit_packet(pkt(f"flow-{index}", source_port=51000 + index, size=20,
                                           timestamp=1_700_000_000 + index), "PCAP_REPLAY", capture_id="test-capture")
            await engine.submit_packet(pkt(f"flow-{index}", source_port=51000 + index, size=20,
                                           timestamp=1_700_000_001 + index), "PCAP_REPLAY", capture_id="test-capture")
        await drain(engine)
        await engine.stop_source("PCAP_REPLAY")
        assert engine.history(limit=10, capture_id="test-capture")["total"] == 1
        assert engine.flow_history(limit=10, capture_id="test-capture")["total"] <= 100

    asyncio.run(run())


def test_completed_run_and_related_records_obey_explicit_run_retention(exfiltration_store):
    engine = exfil_service.DataExfiltrationDetectionEngine()

    async def run():
        retention = config(maximum_retained_runs=1, minimum_outbound_bytes=10_000)
        await start_engine(engine, retention, run_id="retained-run-1", capture_id="retained-capture-1")
        await engine.submit_packet(pkt("retained-flow-1"), "PCAP_REPLAY", capture_id="retained-capture-1")
        await drain(engine)
        await engine.stop_source("PCAP_REPLAY")

        await start_engine(engine, retention, run_id="retained-run-2", capture_id="retained-capture-2")
        await engine.submit_packet(pkt("retained-flow-2"), "PCAP_REPLAY", capture_id="retained-capture-2")
        await drain(engine)
        await engine.stop_source("PCAP_REPLAY")

        db = exfiltration_store()
        try:
            assert [row.source_run_id for row in db.query(ExfiltrationDetectionRun).all()] == ["retained-run-2"]
            assert {row.source_run_id for row in db.query(ExfiltrationFlowObservation).all()} == {"retained-run-2"}
            assert db.query(ExfiltrationDetectionAlert).count() == 0
        finally:
            db.close()

    asyncio.run(run())


def test_admin_configuration_api_and_analyst_restrictions(exfiltration_store):
    admin = User(id=1, email="admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    active = {"user": admin}
    app = FastAPI()
    app.include_router(endpoint.router, prefix="/api/v1/unidirectional/exfiltration")
    app.dependency_overrides[get_current_user] = lambda: active["user"]
    def override_db():
        db = exfiltration_store()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        initial = client.get("/api/v1/unidirectional/exfiltration/configuration")
        assert initial.status_code == 200 and initial.json()["state"] == "UNCONFIGURED"
        saved = client.put("/api/v1/unidirectional/exfiltration/configuration", json=config().model_dump())
        assert saved.status_code == 200
        reread = client.get("/api/v1/unidirectional/exfiltration/configuration")
        assert reread.json()["configuration"] == saved.json()["configuration"]
        service_status = client.get("/api/v1/unidirectional/exfiltration/status").json()
        assert service_status["retention_limits"] == {"flow_observations": 100, "alerts": 100, "source_runs": 100}
        active["user"] = analyst
        analyst_config = client.get("/api/v1/unidirectional/exfiltration/configuration")
        assert analyst_config.status_code == 200
        assert analyst_config.json()["configuration"] == saved.json()["configuration"]
        assert client.put("/api/v1/unidirectional/exfiltration/configuration", json=config().model_dump()).status_code == 403
        active["user"] = admin
        invalid = config().model_dump()
        invalid["metrics_publish_interval_packets"] = 0
        assert client.put("/api/v1/unidirectional/exfiltration/configuration", json=invalid).status_code == 422


def test_live_pcapreader_replay_submits_actual_packet_timestamps(exfiltration_store, tmp_path):
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
    from scapy.utils import PcapReader

    engine = exfil_service.DataExfiltrationDetectionEngine()
    pcap = tmp_path / "outbound-transfer.pcap"
    packets = []
    for index in range(3):
        packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="198.51.100.20") / TCP(sport=50000, dport=443, seq=index * 20, flags="PA") / Raw(load=b"x" * 20)
        packet.time = 1_700_000_000 + index
        packets.append(packet)
    wrpcap(str(pcap), packets)

    async def run():
        await start_engine(engine, config(minimum_outbound_bytes=30, minimum_outbound_bytes_per_second=10.0),
                           run_id="fixture-replay", capture_id="fixture-capture")
        with PcapReader(str(pcap)) as reader:
            for index, raw in enumerate(reader):
                metadata = {"flow_id": "fixture-flow", "source_ip": raw[IP].src, "destination_ip": raw[IP].dst,
                            "source_port": raw[TCP].sport, "destination_port": raw[TCP].dport,
                            "protocol": "TCP", "transport_protocol": "TCP", "packet_size_bytes": len(raw),
                            "timestamp": float(raw.time), "origin": "sih26145", "simulated": False}
                assert await engine.submit_packet(metadata, "PCAP_REPLAY", capture_id="fixture-capture")
        await drain(engine)
        result = engine.source_status("PCAP_REPLAY")
        flow = result["flows"][0]
        assert result["packets_processed"] == 3
        assert flow["packet_count"] == 3
        assert flow["flow_duration_seconds"] == 2
        assert flow["bytes_per_second"] == pytest.approx(flow["byte_count"] / 2)
        assert result["source_type"] == "PCAP_REPLAY"
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())


def test_completed_capture_analysis_uses_feature1_metadata_and_feature2_records(exfiltration_store, monkeypatch):
    engine = exfil_service.DataExfiltrationDetectionEngine()
    engine.persist_configuration(config(minimum_outbound_bytes=10_000), updated_by="test-admin")
    monkeypatch.setattr(endpoint, "exfiltration_detection_engine", engine)
    packets = [
        pkt("historical-flow", size=60, timestamp=1_700_010_000),
        pkt("historical-flow", size=60, timestamp=1_700_010_001),
    ]
    monkeypatch.setattr(endpoint.ingestion, "iter_packet_metadata", lambda _capture_id, _count: iter(packets))
    feature_record = {
        "feature_schema_version": "feature2-test",
        "flow": {"direction": "OUTBOUND"},
        "feature_groups": {
            "traffic_volume": {"cumulative": {"byte_count": 120}},
            "timing": {"cumulative_interarrival": {"mean_seconds": 1}},
        },
    }

    def override_db():
        db = exfiltration_store()
        try:
            yield db
        finally:
            db.close()

    db = exfiltration_store()
    db.add(TrafficCapture(
        capture_id="completed-feature1-capture", file_name="completed.pcap", status="COMPLETED",
        packet_metadata_count=2, flow_summaries=[{"flow_id": "historical-flow", "feature_record": feature_record}],
    ))
    db.commit()
    db.close()
    app = FastAPI()
    app.include_router(endpoint.router, prefix="/api/v1/unidirectional/exfiltration")
    app.dependency_overrides[get_current_user] = lambda: User(
        id=10, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True,
    )
    app.dependency_overrides[endpoint.get_db] = override_db
    with TestClient(app) as client:
        response = client.post("/api/v1/unidirectional/exfiltration/captures/completed-feature1-capture/analyze")
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["source_type"] == "HISTORICAL_CAPTURE"
    assert result["capture_id"] == "completed-feature1-capture"
    assert result["packets_processed"] == 2
    assert result["flows"][0]["feature2"]["feature_schema_version"] == "feature2-test"
    assert result["flows"][0]["direction"] == "OUTBOUND"


def test_feature8_alert_uses_existing_authenticated_ticket_websocket(exfiltration_store, monkeypatch):
    from app.core.config import settings

    db = exfiltration_store()
    db.add(User(id=78, email="feature8-admin@example.test", full_name="Feature8 Admin",
                password_hash="unused", role="admin", is_active=True))
    db.commit()
    db.close()
    monkeypatch.setattr(websocket_tickets, "SessionLocal", exfiltration_store)
    engine = exfil_service.DataExfiltrationDetectionEngine(queue_capacity=16)
    engine.persist_configuration(config(minimum_outbound_bytes=100), updated_by="feature8-admin")
    engine.set_broadcaster(ws_manager.broadcast_json)
    app = FastAPI()
    app.include_router(endpoint.router, prefix="/api/v1/unidirectional/exfiltration")
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    app.dependency_overrides[get_current_user] = lambda: User(
        id=78, email="feature8-admin@example.test", full_name="Feature8 Admin",
        password_hash="unused", role="admin", is_active=True,
    )

    @app.post("/_test/publish-feature8-alert")
    async def publish_feature8_alert():
        await engine.start_source("PCAP_REPLAY", source_run_id="websocket-feature8-run", capture_id="websocket-feature8-capture")
        for index in range(2):
            await engine.submit_packet(pkt("websocket-flow", size=80, timestamp=1_700_020_000 + index),
                                       "PCAP_REPLAY", capture_id="websocket-feature8-capture")
        await asyncio.to_thread(engine.queue.join)
        await engine.stop_source("PCAP_REPLAY")
        return {"alerts": engine.source_status("PCAP_REPLAY")["metrics"]["alerts_generated"]}

    websocket_ticket_store.clear()
    client = TestClient(app)
    try:
        ticket_response = client.post("/api/v1/ws/ticket", headers={"Origin": settings.frontend_origin})
        assert ticket_response.status_code == 200
        with client.websocket_connect(f"/api/v1/ws/alerts?ticket={ticket_response.json()['ticket']}",
                                      headers={"Origin": settings.frontend_origin}) as socket:
            published = client.post("/_test/publish-feature8-alert")
            assert published.status_code == 200 and published.json()["alerts"] >= 1
            event = socket.receive_json()
            assert event["type"] == "exfiltration_detection_alert"
            assert event["payload"]["source_type"] == "PCAP_REPLAY"
            assert event["payload"]["simulated"] is False
            assert event["payload"]["flow_references"] == ["websocket-flow"]
    finally:
        client.close()
        websocket_ticket_store.clear()
