from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import botnet_detection as botnet_endpoint
from app.db.session import Base, get_db
from app.models.botnet_detection import BotnetDetectionAlert, BotnetDetectionConfig
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.botnet_detection import BotnetDetectionConfiguration
from app.services.unidirectional import botnet_detection as botnet_service
from app.services.unidirectional.botnet_detection import (
    BotnetDetectionEngine,
    calculate_interarrival_statistics,
    parse_observation_time,
)


@pytest.fixture
def botnet_db(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'botnet-test.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(botnet_service, "SessionLocal", factory)
    yield factory
    database_engine.dispose()


def configuration(**changes):
    payload = {
        "enabled": True,
        "observation_windows_seconds": [30, 60],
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
        "metrics_publish_interval_packets": 10,
        "maximum_tracked_sources": 10,
        "maximum_communication_keys": 100,
        "maximum_observations_per_key": 100,
        "maximum_retained_alerts": 100,
        "severity": "HIGH",
    }
    payload.update(changes)
    return BotnetDetectionConfiguration.model_validate(payload)


def packet(index, timestamp, *, source="203.0.113.20", destination="198.51.100.10", port=443,
           protocol="TCP", flow_id=None, direction="UNKNOWN", size=100):
    flow = flow_id or f"flow-{index}"
    epoch = float(timestamp)
    return ({
        "timestamp": epoch,
        "source_ip": source,
        "destination_ip": destination,
        "source_port": 40000 + index,
        "destination_port": port,
        "protocol": protocol,
        "direction": direction,
        "packet_count": 1,
        "byte_count": size,
        "packet_size_bytes": size,
        "flow_id": flow,
    }, {
        "flow_id": flow,
        "first_observation": datetime.fromtimestamp(epoch, timezone.utc).isoformat(),
    })


async def start_engine(engine, cfg=None, source_type="PCAP_REPLAY", run_id="test-run", capture_id="capture-a"):
    engine.persist_configuration(cfg or configuration(), updated_by="test-admin")
    result = await engine.start_source(source_type, run_id, capture_id)
    assert result["started"] is True, result
    return result


async def submit_series(engine, timestamps, *, flow_ids=None, source_type="PCAP_REPLAY", capture_id="capture-a",
                        source="203.0.113.20", destination="198.51.100.10", port=443, protocol="TCP"):
    for index, timestamp in enumerate(timestamps):
        flow_id = flow_ids[index] if flow_ids else f"flow-{index}"
        raw, feature = packet(index, timestamp, source=source, destination=destination,
                              port=port, protocol=protocol, flow_id=flow_id)
        assert await engine.submit_packet(raw, source_type, feature_record=feature, capture_id=capture_id)
    await asyncio.to_thread(engine.queue.join)


def test_timestamp_parsing_and_interarrival_statistics_sort_actual_times_and_keep_duplicates():
    parsed = parse_observation_time("2026-01-02T03:04:05+05:30")
    assert parsed is not None
    assert parsed[1] == "2026-01-01T21:34:05+00:00"
    assert parse_observation_time(None) is None
    result = calculate_interarrival_statistics([30, 10, 20, 20, None, float("nan")])
    assert result["intervals_seconds"] == [10, 0, 10]
    assert result["median_interval_seconds"] == 10
    assert result["median_absolute_deviation_seconds"] == 0
    assert result["timing_jitter_seconds"] == 0
    assert result["observation_count"] == 4
    assert calculate_interarrival_statistics([5])["status"] == "INSUFFICIENT_DATA"
    assert calculate_interarrival_statistics([5, 5])["coefficient_of_variation"] is None


@pytest.mark.parametrize("field,value", [
    ("enabled", "true"),
    ("observation_windows_seconds", [10, 10]),
    ("observation_windows_seconds", [1.5]),
    ("minimum_observation_count", 2),
    ("minimum_communication_events", 2),
    ("maximum_coefficient_of_variation", -0.1),
    ("maximum_median_absolute_deviation_ratio", 2.1),
    ("maximum_timing_jitter_seconds", -1),
    ("minimum_periodicity_score", 1.1),
    ("minimum_repeated_destination_count", 1),
    ("minimum_destination_concentration", 1.1),
    ("metrics_publish_interval_packets", 0),
    ("deduplication_scope", "global"),
    ("severity", "UNCONFIGURED"),
    ("extra_threshold", 5),
])
def test_configuration_rejects_invalid_or_unrecognized_values(field, value):
    payload = configuration().model_dump(mode="json")
    payload[field] = value
    with pytest.raises(Exception):
        BotnetDetectionConfiguration.model_validate(payload)


def test_configuration_requires_retention_at_least_as_large_as_detection_minima():
    with pytest.raises(ValueError, match="maximum_observations_per_key"):
        configuration(maximum_observations_per_key=3, minimum_communication_events=5)


def test_configuration_rejects_excessive_combined_state_even_when_each_limit_is_valid():
    with pytest.raises(ValueError, match="250000 event-reference limit"):
        configuration(maximum_tracked_sources=10_000, maximum_observations_per_key=100, observation_windows_seconds=[10, 20, 30])


def test_ipv4_ipv6_protocols_and_unknown_direction_are_kept_as_observed(botnet_db):
    engine = BotnetDetectionEngine()
    raw4, feature4 = packet(1, 100.0)
    observation4, error4 = engine._normalize(raw4, feature4, "cap-v4")
    assert error4 is None and observation4.source_ip == "203.0.113.20"
    raw6, feature6 = packet(2, 101.0, source="2001:db8::1", destination="2001:db8::2", protocol="UDP", direction="UNKNOWN")
    observation6, error6 = engine._normalize(raw6, feature6, "cap-v6")
    assert error6 is None
    assert observation6.source_ip == "2001:db8::1"
    assert observation6.protocol == "UDP"
    assert observation6.direction == "UNKNOWN"


def test_regular_distinct_flow_starts_generate_evidence_backed_aggregate_alert(botnet_db):
    engine = BotnetDetectionEngine()
    messages = []

    async def broadcast(message):
        messages.append(message)

    engine.set_broadcaster(broadcast)

    async def run():
        await start_engine(engine)
        base = 1_700_000_000
        await submit_series(engine, [base, base + 10, base + 20, base + 30])
        status = engine.status()
        source = status["sources"]["PCAP_REPLAY"]
        observations = [item for item in source["latest_observations"] if item["observation_window_seconds"] == 30]
        await engine.stop_source("PCAP_REPLAY")
        alert_items = engine.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-a")["items"]
        return source, observations, alert_items

    source, observations, alerts = asyncio.run(run())
    assert source["packets_processed"] == 4
    assert any(item["status"] == "INDICATOR" for item in observations)
    assert len(alerts) == 2  # Distinct configured windows are distinct deduplication scopes.
    assert {alert["observation_window_seconds"] for alert in alerts} == {30, 60}
    alert = next(item for item in alerts if item["observation_window_seconds"] == 30)
    assert alert["threat_class"] == "PERIODIC_BEACONING_INDICATOR"
    assert alert["source_type"] == "PCAP_REPLAY"
    assert alert["capture_id"] == "capture-a"
    assert alert["flow_references_total"] == 4
    assert alert["flow_ids"] == ["flow-0", "flow-1", "flow-2", "flow-3"]
    assert alert["evidence"]["items"]
    assert alert["confidence_interpretation"].endswith("not a statistical probability or botnet attribution.")
    assert alert["confidence_score"] == pytest.approx(1.0)
    assert any(message["channel"] == "unidirectional_alert" for message in messages)


def test_single_and_two_observations_are_insufficient_and_do_not_alert(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        await submit_series(engine, [1_700_000_000, 1_700_000_010])
        source = engine.status()["sources"]["PCAP_REPLAY"]
        alerts = engine.history(limit=10)["total"]
        await engine.stop_source("PCAP_REPLAY")
        return source, alerts

    source, alerts = asyncio.run(run())
    assert alerts == 0
    assert all(item["status"] == "INSUFFICIENT_DATA" for item in source["latest_observations"])


def test_sliding_window_expiration_returns_to_insufficient_data(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine, configuration(observation_windows_seconds=[30]))
        base = 1_700_000_000
        await submit_series(engine, [base, base + 10, base + 20, base + 50])
        source = engine.status()["sources"]["PCAP_REPLAY"]
        latest = source["latest_observations"][0]
        await engine.stop_source("PCAP_REPLAY")
        return latest

    latest = asyncio.run(run())
    assert latest["status"] == "INSUFFICIENT_DATA"
    assert latest["observation_count"] == 2
    assert latest["observed_span_seconds"] == 30


def test_cooldown_allows_a_later_independent_incident(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine, configuration(observation_windows_seconds=[120], alert_cooldown_seconds=5))
        base = 1_700_000_000
        await submit_series(engine, [base, base + 10, base + 20, base + 30])
        await engine.stop_source("PCAP_REPLAY")
        return engine.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-a")["items"]

    alerts = asyncio.run(run())
    assert len(alerts) == 2
    assert alerts[0]["aggregate_incident_id"] != alerts[1]["aggregate_incident_id"]
    assert alerts[0]["source_run_id"] == alerts[1]["source_run_id"]


def test_alert_history_retention_is_administrator_configured_and_module_local(botnet_db):
    engine = BotnetDetectionEngine()
    engine.persist_configuration(
        configuration(observation_windows_seconds=[120], alert_cooldown_seconds=5, maximum_retained_alerts=10),
        updated_by="test-admin",
    )
    db = botnet_db()
    db.add(TrafficCapture(capture_id="unrelated-capture", file_name="kept.pcap", status="COMPLETED", packet_count=0))
    db.commit()
    db.close()

    async def run():
        await engine.start_source("PCAP_REPLAY", "retention-run", "retention-capture")
        await submit_series(engine, [1_700_000_000, 1_700_000_010, 1_700_000_020, 1_700_000_030], capture_id="retention-capture")
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    assert engine.history(limit=10)["total"] == 2
    engine.persist_configuration(
        configuration(observation_windows_seconds=[120], alert_cooldown_seconds=5, maximum_retained_alerts=1),
        updated_by="test-admin",
    )
    assert engine.history(limit=10)["total"] == 1
    db = botnet_db()
    try:
        assert db.get(TrafficCapture, "unrelated-capture") is not None
    finally:
        db.close()


def test_single_long_lived_flow_uses_packet_timing_without_calling_packets_new_connections(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        timestamps = [1_700_000_000, 1_700_000_010, 1_700_000_020, 1_700_000_030]
        for index, timestamp in enumerate(timestamps):
            raw, feature = packet(index, timestamp, flow_id="persistent-flow")
            raw["source_port"] = 41000
            await engine.submit_packet(raw, "PCAP_REPLAY", feature_record=feature, capture_id="capture-a")
        await asyncio.to_thread(engine.queue.join)
        source = engine.status()["sources"]["PCAP_REPLAY"]
        alerts = engine.history(limit=10)["items"]
        await engine.stop_source("PCAP_REPLAY")
        return source, alerts

    source, alerts = asyncio.run(run())
    assert alerts
    assert alerts[0]["evidence"]["items"][0]["observed_value"] == "WITHIN_FLOW_PACKET_TIMING"
    observation = next(item for item in source["latest_observations"] if item["status"] == "INDICATOR")
    assert observation["distinct_directional_flow_count"] == 1
    assert observation["communication_event_count"] == 1


def test_irregular_timing_does_not_alert_and_reports_actual_variability(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine, configuration(observation_windows_seconds=[300]))
        base = 1_700_000_000
        await submit_series(engine, [base, base + 10, base + 40, base + 90])
        source = engine.status()["sources"]["PCAP_REPLAY"]
        alerts = engine.history(limit=10)["total"]
        await engine.stop_source("PCAP_REPLAY")
        return source, alerts

    source, alerts = asyncio.run(run())
    assert alerts == 0
    latest = source["latest_observations"][0]
    assert latest["median_interval_seconds"] == 30
    assert latest["coefficient_of_variation"] > 0.2
    assert latest["periodicity_score"] < 0.8


def test_out_of_order_events_are_sorted_and_duplicate_times_are_counted(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        base = 1_700_000_000
        await submit_series(engine, [base, base + 20, base + 10, base + 30])
        source = engine.status()["sources"]["PCAP_REPLAY"]
        result = next(item for item in source["latest_observations"] if item["observation_window_seconds"] == 30)
        out_of_order_count = source["metrics"]["out_of_order_observations"]
        await engine.stop_source("PCAP_REPLAY")
        return result, out_of_order_count

    result, out_of_order_count = asyncio.run(run())
    assert out_of_order_count == 1
    assert result["median_interval_seconds"] == 10
    assert result["interarrival_intervals_seconds"] == [10, 10, 10]

    duplicated = calculate_interarrival_statistics([0, 10, 10, 20])
    assert duplicated["intervals_seconds"] == [10, 0, 10]
    assert duplicated["coefficient_of_variation"] > 0


def test_repeated_destination_concentration_uses_source_window_packets(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        cfg = configuration(
            observation_windows_seconds=[300], minimum_observation_count=4,
            minimum_communication_events=4, minimum_repeated_destination_count=4,
            minimum_destination_concentration=0.8,
        )
        await start_engine(engine, cfg)
        base = 1_700_000_000
        for index, (ts, dest) in enumerate([
            (base, "198.51.100.10"), (base + 10, "198.51.100.10"),
            (base + 20, "198.51.100.10"), (base + 30, "198.51.100.20"),
        ]):
            raw, feature = packet(index, ts, destination=dest)
            await engine.submit_packet(raw, "PCAP_REPLAY", feature_record=feature, capture_id="capture-a")
        await asyncio.to_thread(engine.queue.join)
        source = engine.status()["sources"]["PCAP_REPLAY"]
        alerts = engine.history(limit=10)["total"]
        await engine.stop_source("PCAP_REPLAY")
        return source, alerts

    source, alerts = asyncio.run(run())
    assert alerts == 0
    pattern = next(item for item in source["latest_observations"] if item["destination_ip"] == "198.51.100.20")
    assert pattern["destination_concentration"] == 0.25
    assert pattern["unique_destination_ip_count"] == 2


def test_missing_timestamps_and_endpoints_are_counted_without_inventing_rates(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        missing_time = {"source_ip": "203.0.113.20", "destination_ip": "198.51.100.10", "packet_count": 1, "byte_count": 60}
        missing_endpoint = {"timestamp": 1_700_000_000, "destination_ip": "198.51.100.10", "packet_count": 1, "byte_count": 60}
        await engine.submit_packet(missing_time, "PCAP_REPLAY", capture_id="capture-a")
        await engine.submit_packet(missing_endpoint, "PCAP_REPLAY", capture_id="capture-a")
        await asyncio.to_thread(engine.queue.join)
        metrics = engine.status()["sources"]["PCAP_REPLAY"]["metrics"]
        await engine.stop_source("PCAP_REPLAY")
        return metrics

    metrics = asyncio.run(run())
    assert metrics["missing_timestamp_observations"] == 1
    assert metrics["missing_endpoint_observations"] == 1
    assert metrics["timestamped_observations"] == 0
    assert metrics["alerts_generated"] == 0


def test_simulated_input_is_excluded_and_source_provenance_stays_separate(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine, source_type="PCAP_REPLAY", run_id="replay-run", capture_id="capture-r")
        await start_engine(engine, source_type="LIVE_SENSOR", run_id="live-run", capture_id="live-run")
        raw, feature = packet(1, 1_700_000_000)
        assert not await engine.submit_packet({**raw, "simulated": True}, "PCAP_REPLAY", feature_record=feature)
        for source_type, capture_id, prefix, offset in [
            ("PCAP_REPLAY", "capture-r", "replay", 0), ("LIVE_SENSOR", "live-run", "live", 100),
        ]:
            for index in range(3):
                raw_event, feature_event = packet(index, 1_700_001_000 + offset + index * 10, flow_id=f"{prefix}-{index}")
                await engine.submit_packet(raw_event, source_type, feature_record=feature_event, capture_id=capture_id)
        await asyncio.to_thread(engine.queue.join)
        replay = engine.status()["sources"]["PCAP_REPLAY"]
        live = engine.status()["sources"]["LIVE_SENSOR"]
        alerts = engine.history(limit=10)["items"]
        await engine.stop_source("PCAP_REPLAY")
        await engine.stop_source("LIVE_SENSOR")
        return replay, live, alerts

    replay, live, alerts = asyncio.run(run())
    assert replay["source_run_id"] == "replay-run"
    assert live["source_run_id"] == "live-run"
    assert replay["metrics"]["packets_processed"] == 3
    assert live["metrics"]["packets_processed"] == 3
    assert {item["source_type"] for item in alerts} == {"LIVE_SENSOR", "PCAP_REPLAY"}
    assert all(item["simulated"] is False for item in alerts)


def test_replay_and_historical_capture_are_independent_and_historical_is_explicit(botnet_db):
    engine = BotnetDetectionEngine()
    engine.persist_configuration(configuration(), updated_by="test-admin")
    packets = [packet(index, 1_700_000_000 + index * 10)[0] for index in range(4)]
    result = asyncio.run(engine.analyze_historical_packets("historical-capture", iter(packets), expected_packet_count=4))
    assert result["status"] == "COMPLETED"
    assert result["metadata_complete"] is True
    assert result["source_type"] == "HISTORICAL_CAPTURE"
    assert result["metrics"]["packets_processed"] == 4
    assert result["alerts_generated"] >= 1
    with pytest.raises(RuntimeError, match="Stop live and PCAP replay"):
        async def active_then_historical():
            await engine.start_source("PCAP_REPLAY", "active-run", "active-capture")
            return await engine.analyze_historical_packets("historical-2", iter(packets))
        asyncio.run(active_then_historical())
    asyncio.run(engine.stop_source("PCAP_REPLAY"))


def test_retention_is_bounded_and_metrics_publish_after_configured_packet_count(botnet_db):
    engine = BotnetDetectionEngine()
    messages = []

    async def broadcast(message):
        messages.append(message)

    engine.set_broadcaster(broadcast)

    async def run():
        await start_engine(engine, configuration(maximum_observations_per_key=3, metrics_publish_interval_packets=2))
        await submit_series(engine, [1_700_000_000 + index * 10 for index in range(5)])
        run = engine._runs["PCAP_REPLAY"]
        key_state = next(iter(run.states.values()))
        result = (len(key_state.events), key_state.discarded_observations, run.metrics["observation_capacity_drops"],
                  [item for item in messages if item["channel"] == "botnet_metrics"])
        await engine.stop_source("PCAP_REPLAY")
        return result

    retained, discarded, metric_drops, metric_events = asyncio.run(run())
    assert retained == 3
    assert discarded == 2
    assert metric_drops == 2
    assert len(metric_events) == 2


def test_stop_cancels_worker_and_clears_active_source(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        raw, feature = packet(1, 1_700_000_000)
        assert await engine.submit_packet(raw, "PCAP_REPLAY", feature_record=feature)
        await engine.stop_source("PCAP_REPLAY")
        completed_run = engine._latest_runs["PCAP_REPLAY"]
        assert completed_run.states == {}
        assert completed_run.destination_windows == {}
        assert completed_run.incidents == {}
        return engine.status()

    result = asyncio.run(run())
    assert result["active_sources"] == []
    assert result["active_worker_count"] == 0
    assert result["sources"]["PCAP_REPLAY"]["state"] == "COMPLETED"
    assert result["sources"]["PCAP_REPLAY"]["tracked_communication_keys"] == 1


def test_queue_backpressure_is_bounded_and_counts_dropped_records(botnet_db):
    engine = BotnetDetectionEngine(queue_capacity=1)

    async def run():
        await start_engine(engine)
        started = asyncio.Event()
        release = asyncio.Event()
        original = engine._process_packet
        first = True

        async def block_first(run, raw, feature, capture_id, enqueued_monotonic=None):
            nonlocal first
            if first:
                first = False
                started.set()
                await release.wait()
            await original(run, raw, feature, capture_id, enqueued_monotonic)

        engine._process_packet = block_first
        raw0, feature0 = packet(0, 1_700_000_000)
        assert await engine.submit_packet(raw0, "PCAP_REPLAY", feature_record=feature0)
        await started.wait()
        raw1, feature1 = packet(1, 1_700_000_010)
        raw2, feature2 = packet(2, 1_700_000_020)
        assert await engine.submit_packet(raw1, "PCAP_REPLAY", feature_record=feature1)
        assert not await engine.submit_packet(raw2, "PCAP_REPLAY", feature_record=feature2)
        release.set()
        await asyncio.to_thread(engine.queue.join)
        metrics = engine.status()["sources"]["PCAP_REPLAY"]["metrics"]
        await engine.stop_source("PCAP_REPLAY")
        return metrics

    metrics = asyncio.run(run())
    assert metrics["queue_drops"] == 1
    assert metrics["queue_depth_peak"] == 1


def _configuration_payload():
    return configuration().model_dump(mode="json")


def test_admin_configuration_api_persists_complete_configuration_and_denies_analysts(botnet_db, monkeypatch):
    engine = BotnetDetectionEngine()
    monkeypatch.setattr(botnet_endpoint, "botnet_detection_engine", engine)
    admin = User(id=1, email="botnet-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=2, email="botnet-analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    current = {"user": admin}
    app = FastAPI()
    app.include_router(botnet_endpoint.router, prefix="/api/v1/unidirectional/botnet")
    app.dependency_overrides[get_current_user] = lambda: current["user"]

    def override_db():
        db = botnet_db()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    initial = client.get("/api/v1/unidirectional/botnet/configuration")
    assert initial.status_code == 200 and initial.json()["state"] == "UNCONFIGURED"
    body = _configuration_payload()
    saved = client.put("/api/v1/unidirectional/botnet/configuration", json=body)
    assert saved.status_code == 200, saved.text
    assert saved.json()["configuration_version"] == 1
    loaded = client.get("/api/v1/unidirectional/botnet/configuration")
    assert loaded.status_code == 200
    assert loaded.json()["configuration"] == body
    reloaded_engine = BotnetDetectionEngine()
    persisted, version, errors = reloaded_engine.load_configuration()
    assert errors == [] and version == 1 and persisted is not None
    assert persisted.maximum_observations_per_key == 100

    invalid = {**body, "minimum_observation_count": 1}
    assert client.put("/api/v1/unidirectional/botnet/configuration", json=invalid).status_code == 422
    current["user"] = analyst
    analyst_status = client.get("/api/v1/unidirectional/botnet/status")
    assert analyst_status.status_code == 200
    assert "memory_limits" not in analyst_status.json()
    analyst_config = client.get("/api/v1/unidirectional/botnet/configuration")
    assert analyst_config.status_code == 200
    assert analyst_config.json()["configuration"] == body
    assert client.put("/api/v1/unidirectional/botnet/configuration", json=body).status_code == 403
    client.close()


def test_endpoint_only_analyzes_completed_captures_from_retained_feature1_metadata(botnet_db, monkeypatch):
    engine = BotnetDetectionEngine()
    engine.persist_configuration(configuration(), updated_by="test-admin")
    monkeypatch.setattr(botnet_endpoint, "botnet_detection_engine", engine)
    monkeypatch.setattr(botnet_endpoint.ingestion, "iter_packet_metadata", lambda _capture, _limit: iter([
        packet(index, 1_700_000_000 + index * 10)[0] for index in range(4)
    ]))
    db = botnet_db()
    db.add(TrafficCapture(capture_id="capture-good", file_name="good.pcap", status="COMPLETED", packet_count=4,
                          packet_metadata_count=4, packet_metadata_truncated=False))
    db.add(TrafficCapture(capture_id="capture-bad", file_name="bad.pcap", status="CANCELLED", packet_count=0,
                          packet_metadata_count=0))
    db.commit()
    db.close()
    app = FastAPI()
    app.include_router(botnet_endpoint.router, prefix="/api/v1/unidirectional/botnet")
    analyst = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: analyst

    def override_db():
        session = botnet_db()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    assert client.post("/api/v1/unidirectional/botnet/captures/capture-bad/analyze").status_code == 409
    result = client.post("/api/v1/unidirectional/botnet/captures/capture-good/analyze")
    assert result.status_code == 200, result.text
    assert result.json()["source_type"] == "HISTORICAL_CAPTURE"
    assert result.json()["metadata_complete"] is True
    assert result.json()["metrics"]["packets_processed"] == 4
    client.close()


def test_persistence_rows_are_additive_and_alert_history_keeps_source_filters(botnet_db):
    engine = BotnetDetectionEngine()

    async def run():
        await start_engine(engine)
        await submit_series(engine, [1_700_000_000, 1_700_000_010, 1_700_000_020])
        await engine.stop_source("PCAP_REPLAY")

    asyncio.run(run())
    db = botnet_db()
    try:
        assert db.query(BotnetDetectionConfig).count() == 1
        assert db.query(BotnetDetectionAlert).count() == 2
        alert = db.query(BotnetDetectionAlert).first()
        assert alert.source_type == "PCAP_REPLAY"
        assert alert.alert_json["metadata_only"] is True
        assert engine.history(limit=10, source_type="LIVE_SENSOR")["total"] == 0
        assert engine.history(limit=10, source_type="PCAP_REPLAY", capture_id="capture-a")["total"] == 2
    finally:
        db.close()
