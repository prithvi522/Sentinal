from __future__ import annotations

import time
import inspect as pyinspect
import json
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import performance_evaluation as performance_api
from app.api.v1.endpoints import traffic_ingestion
from app.core.config import settings
from app.db.session import Base, contextual_session_factory, get_db
from app.models.performance_evaluation import PerformanceBenchmarkRun
from app.models.ddos_detection import DdosDetectionConfig, DdosDetectionAlert
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.models.user import User
from app.schemas.performance_evaluation import BenchmarkConfigurationPayload, BenchmarkStartRequest, SyntheticWorkloadPayload
from app.services import performance_evaluation as performance_service
from app.services.performance_evaluation import _measure, _unavailable, capture_rate_metrics, flow_throughput_metrics, latency_summary, throughput_metrics
from app.services import performance_pipeline
from app.services.performance_pcap import write_synthetic_capture
from app.services.performance_workload import build_synthetic_workload
from app.services.unidirectional import ingestion
from app.services.unidirectional import botnet_detection, ddos_detection, dns_detection, encrypted_traffic, exfiltration_detection, recon_detection, replay
from app.services.unidirectional import protected_networks
from app.services.unidirectional.protected_networks import classify_packet_direction


PREFIX = "/api/v1/unidirectional/performance"
CONFIG = {
    "maximum_records_per_run": 128,
    "maximum_duration_seconds": 10,
    "progress_update_interval_records": 4,
    "resource_sample_interval_ms": 100,
}


@pytest.fixture
def performance_client(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'feature12.sqlite'}", connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(settings, "pcap_upload_temp_dir", str(tmp_path / "pcap-uploads"))
    monkeypatch.setattr(performance_service, "SessionLocal", factory)
    monkeypatch.setattr(ingestion, "SessionLocal", contextual_session_factory(factory))
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "capture-metadata")
    monkeypatch.setattr(ingestion, "processing_active", lambda: False)
    protected_networks_for_test = protected_networks._parse_cidr_list("10.0.0.0/24", "SYNTHETIC_TEST_FIXTURE")
    for module in (
        performance_pipeline, ingestion, botnet_detection, ddos_detection, dns_detection,
        encrypted_traffic, exfiltration_detection, recon_detection,
    ):
        monkeypatch.setattr(module, "get_protected_network_configuration", lambda: protected_networks_for_test, raising=False)
    monkeypatch.setattr(replay, "classify_packet_direction", lambda source, destination: classify_packet_direction(
        source, destination, protected_networks_for_test,
    ))
    monkeypatch.setattr(performance_service.pcap_replay, "task", None)
    monkeypatch.setattr(performance_service.live_capture, "performance_snapshot", lambda: {
        "status": "STOPPED", "capture_session_id": None, "captured": 0, "processed": 0,
        "validated": 0, "dropped": 0, "bytes_captured": 0, "queue_depth": 0,
        "queue_capacity": 10_000,
    })

    db = factory()
    existing_user = User(email="preserved@example.test", full_name="Existing", password_hash="unused", role="analyst")
    db.add(existing_user)
    db.commit()
    db.close()

    app = FastAPI()
    app.include_router(performance_api.router, prefix=PREFIX)
    app.include_router(traffic_ingestion.router, prefix="/api/v1/unidirectional")
    current_user = {"value": User(
        id=1, email="benchmark-admin@example.test", full_name="Benchmark Admin",
        password_hash="unused", role="admin", is_active=True,
    )}
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]

    def get_test_db():
        test_db = factory()
        try:
            yield test_db
        finally:
            test_db.close()

    app.dependency_overrides[get_db] = get_test_db
    try:
        with TestClient(app) as client:
            yield client, factory, current_user, database_engine, tmp_path
    finally:
        database_engine.dispose()


def _configure(client: TestClient):
    response = client.put(f"{PREFIX}/configuration", json=CONFIG)
    assert response.status_code == 200, response.text
    return response.json()


def _wait_for_run(client: TestClient, run_id: str, timeout: float = 10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"{PREFIX}/benchmarks/{run_id}")
        assert response.status_code == 200
        run = response.json()
        if run["state"] not in {"QUEUED", "RUNNING"}:
            return run
        time.sleep(0.01)
    raise AssertionError("Feature 12 benchmark did not finish before the timeout")


def test_throughput_capture_rate_and_latency_statistics_are_actual_and_distinct():
    throughput = throughput_metrics(25, 2500, 2.0)
    assert throughput["processing_packets_per_second"]["value"] == 12.5
    assert throughput["processing_bytes_per_second"]["value"] == 1250
    assert throughput["processing_megabits_per_second"]["value"] == 0.01
    unavailable_bytes = throughput_metrics(25, None, 2.0)
    assert unavailable_bytes["processing_packets_per_second"]["value"] == 12.5
    assert unavailable_bytes["processing_bytes_per_second"]["availability"] == "UNAVAILABLE"
    zero_duration = throughput_metrics(25, 2500, 0)
    assert zero_duration["processing_packets_per_second"]["availability"] == "UNAVAILABLE"

    capture_rate = capture_rate_metrics(3, 300, [100.0, 100.2, 100.4], "packet timestamps")
    assert capture_rate["packets_per_second"]["value"] == pytest.approx(7.5)
    assert capture_rate["bytes_per_second"]["value"] == pytest.approx(750)
    assert capture_rate_metrics(1, 100, [100.0], "packet timestamps")["packets_per_second"]["availability"] == "UNAVAILABLE"
    assert capture_rate_metrics(2, 200, [100.0, 100.0], "packet timestamps")["duration_seconds"]["availability"] == "UNAVAILABLE"

    summary = latency_summary(range(20))
    assert summary["sample_count"] == 20
    assert summary["mean"]["value"] == 9.5
    assert summary["median"]["value"] == 9.5
    assert summary["p50"]["value"] == 9.5
    assert summary["p95"]["value"] == pytest.approx(18.05)
    assert summary["p99"]["value"] == pytest.approx(18.81)
    assert latency_summary([1, 2])["p95"]["availability"] == "INSUFFICIENT_SAMPLES"
    assert latency_summary([])["mean"]["availability"] == "UNAVAILABLE"


def test_unavailable_measurement_is_distinct_from_a_measured_zero():
    unavailable = _unavailable("ms", "No commit timing was provided.")
    measured_zero = _measure(0, "ms")

    assert unavailable["value"] is None
    assert unavailable["availability"] == "UNAVAILABLE"
    assert unavailable["reason"] == "No commit timing was provided."
    assert measured_zero["value"] == 0
    assert measured_zero["availability"] == "AVAILABLE"
    assert measured_zero["reason"] is None


def test_synthetic_workload_is_reproducible_bounded_and_never_transmitted():
    profile = SyntheticWorkloadPayload.model_validate({
        "workload_id": "repeatable-test", "random_seed": 9182,
        "flow_count": 24, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 3, "UDP": 1},
        "packet_size_min_bytes": 64, "packet_size_max_bytes": 1400,
        "warmup_records": 4,
    })
    first, first_metadata = build_synthetic_workload(profile)
    second, second_metadata = build_synthetic_workload(profile)
    assert first == second
    assert first_metadata["input_sha256"] == second_metadata["input_sha256"]
    assert first_metadata["workload_source"] == "SYNTHETIC_BENCHMARK"
    assert first_metadata["flow_count_requested"] == 24
    assert first_metadata["packet_count_requested"] == 48
    assert first_metadata["network_access"] == "none"
    assert first_metadata["packet_transmission"] == "none"
    assert first_metadata["concurrency"] == 1
    assert {packet["protocol"] for packet in first}.issubset({"TCP", "UDP"})
    assert all(packet["source_ip"].startswith("192.0.2.") for packet in first)
    assert all(packet["destination_ip"].startswith("198.51.100.") for packet in first)
    assert flow_throughput_metrics(24, 2.0)["processing_flows_per_second"]["value"] == 12
    with pytest.raises(Exception):
        SyntheticWorkloadPayload.model_validate({
            "workload_id": "too-large", "random_seed": 1, "flow_count": 20001, "packets_per_flow": 1,
            "protocol_weights": {"TCP": 1}, "packet_size_min_bytes": 64, "packet_size_max_bytes": 64,
        })


def test_configuration_permissions_additive_schema_and_deterministic_synthetic_benchmark(performance_client):
    client, factory, current, db_engine, _ = performance_client
    assert "users" in inspect(db_engine).get_table_names()
    assert {"sih_performance_configuration", "sih_performance_runs"}.issubset(inspect(db_engine).get_table_names())

    unconfigured = client.get(f"{PREFIX}/configuration")
    assert unconfigured.status_code == 200
    assert unconfigured.json()["state"] == "UNCONFIGURED"
    assert client.get(f"{PREFIX}/status").json()["history"]["state"] == "NO_PERFORMANCE_DATA"

    current["value"].role = "analyst"
    analyst_config = client.get(f"{PREFIX}/configuration")
    assert analyst_config.status_code == 200
    assert analyst_config.json()["configuration"] is None
    assert client.put(f"{PREFIX}/configuration", json=CONFIG).status_code == 403
    assert client.post(f"{PREFIX}/benchmarks", json={}).status_code == 403
    current["value"].role = "admin"

    invalid = {**CONFIG, "maximum_records_per_run": 0}
    assert client.put(f"{PREFIX}/configuration", json=invalid).status_code == 422
    assert _configure(client)["version"] == 1
    saved = client.get(f"{PREFIX}/configuration").json()
    assert saved["configuration"] == CONFIG
    current["value"].role = "analyst"
    assert client.get(f"{PREFIX}/status").json()["configuration"]["values"] == CONFIG
    current["value"].role = "admin"
    db = factory()
    try:
        assert db.query(User).filter(User.email == "preserved@example.test").one().role == "analyst"
    finally:
        db.close()

    worker_source = pyinspect.getsource(performance_service.PerformanceCoordinator._execute)
    assert "socket" not in worker_source.lower()
    assert "requests." not in worker_source.lower()
    request = {
        "source_classification": "SYNTHETIC_FIXTURE", "feature_code": "FEATURE2",
        "stages": ["FEATURE2_EXTRACTION"], "record_limit": 32, "duration_seconds": 2,
    }
    started = client.post(f"{PREFIX}/benchmarks", json=request)
    assert started.status_code == 202, started.text
    run = _wait_for_run(client, started.json()["run_id"])
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["source_classification"] == "SYNTHETIC_FIXTURE"
    assert run["results"]["source_measurement"]["records_processed"] == 32
    assert run["results"]["packet_processing"]["successfully_processed_bytes"]["value"] > 0
    assert run["results"]["capture_time_rate"]["packets_per_second"]["availability"] == "UNAVAILABLE"
    assert run["results"]["queue"]["dropped"]["availability"] == "UNAVAILABLE"
    assert run["results"]["feature_wise"]["FEATURE3"]["state"] == "UNAVAILABLE"
    final_commit_duration = run["results"]["database"]["final_result_commit_duration"]
    if final_commit_duration["availability"] == "UNAVAILABLE":
        assert final_commit_duration["value"] is None
        assert final_commit_duration["reason"]
    else:
        assert final_commit_duration["availability"] == "AVAILABLE"
        assert isinstance(final_commit_duration["value"], (int, float))
        assert final_commit_duration["value"] >= 0
    assert run["results"]["database"]["benchmark_run_insert_duration"]["value"] >= 0
    assert run["results"]["measurement_overhead"] == "NOT_EVALUATED"
    assert run["provenance"]["network_access"] == "none"

    page = client.get(f"{PREFIX}/benchmarks?source=SYNTHETIC_FIXTURE&feature=FEATURE2&limit=1&offset=0")
    assert page.status_code == 200
    assert page.json()["total"] == 1
    assert page.json()["items"][0]["run_id"] == run["run_id"]
    assert client.get(f"{PREFIX}/benchmarks?source=not-a-source").status_code == 422
    assert client.post(f"{PREFIX}/benchmarks/compare", json={
        "baseline_run_id": run["run_id"], "candidate_run_id": run["run_id"],
    }).status_code == 422

    for fmt in ("json", "csv", "pdf"):
        exported = client.get(f"{PREFIX}/benchmarks/{run['run_id']}/export/{fmt}")
        assert exported.status_code == 200, exported.text[:500]
        assert len(exported.content) > 0


def test_synthetic_benchmark_persists_hash_flow_rate_and_unavailable_pipeline_stages(performance_client):
    client, _, _, _, _ = performance_client
    _configure(client)
    profile = {
        "workload_id": "feature12-repro", "random_seed": 2718,
        "flow_count": 40, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 80, "UDP": 20},
        "packet_size_min_bytes": 96, "packet_size_max_bytes": 1200,
        "warmup_records": 4,
    }
    response = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "SYNTHETIC_BENCHMARK", "feature_code": "FEATURE2",
        "stages": ["FEATURE2_EXTRACTION"], "record_limit": 80, "duration_seconds": 2,
        "synthetic_workload": profile,
    })
    assert response.status_code == 202, response.text
    run = _wait_for_run(client, response.json()["run_id"])
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["source_classification"] == "SYNTHETIC_BENCHMARK"
    assert run["provenance"]["workload_id"] == "feature12-repro"
    assert run["provenance"]["network_access"] == "none"
    assert run["provenance"]["input_record_sha256"] == run["results"]["input_record_sha256"]
    assert run["results"]["source_measurement"]["records_processed"] == 80
    assert run["results"]["flow_processing"]["flows_processed"]["value"] == 40
    assert run["results"]["flow_processing"]["processing_flows_per_second"]["value"] > 0
    assert run["results"]["flow_drops"]["value"] == 0
    assert run["results"]["resources"]["process_memory_average_sampled"]["availability"] in {"AVAILABLE", "UNAVAILABLE"}
    assert run["results"]["synthetic_workload"]["warmup_records"] == 4
    assert run["results"]["input_record_sha256"] == run["results"]["synthetic_workload"]["input_sha256"]
    assert run["results"]["capture_time_rate"]["packets_per_second"]["availability"] == "UNAVAILABLE"
    assert run["results"]["feature_wise"]["FEATURE3"]["state"] == "UNAVAILABLE"
    assert run["results"]["stage_coverage"]["not_measured"]["FEATURE9_INFERENCE"].startswith("MODEL_NOT_READY")
    assert run["results"]["proposal_targets"]["flows_per_second_15000"]["measured"] > 0
    assert run["results"]["proposal_targets"]["live_nic_line_rate"]["status"] == "NOT_MEASURED"


@pytest.mark.parametrize("capture_format", ["PCAP", "PCAPNG"])
def test_synthetic_pipeline_capture_writer_produces_parseable_timestamped_packets(tmp_path, capture_format):
    profile = SyntheticWorkloadPayload.model_validate({
        "workload_id": f"pipeline-{capture_format.lower()}", "random_seed": 8128,
        "flow_count": 4, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 1, "UDP": 1},
        "application_weights": {"DNS": 1, "TLS": 1, "QUIC": 1, "GENERIC": 1},
        "packet_size_min_bytes": 64, "packet_size_max_bytes": 1400,
        "capture_format": capture_format, "packet_interval_microseconds": 25_000,
    })
    path = tmp_path / f"generated.{capture_format.lower()}"
    metadata = write_synthetic_capture(profile, path)

    reader = ingestion.PcapReader(str(path))
    try:
        packets = list(reader)
    finally:
        reader.close()
    timestamps = [float(packet.time) for packet in packets]
    assert len(packets) == 8
    assert metadata["packet_count"] == 8
    assert metadata["flow_count_generated"] == 4
    assert metadata["provenance"] == "SYNTHETIC_BENCHMARK"
    assert metadata["packet_transmission"] == "NONE"
    assert timestamps == sorted(timestamps)
    assert timestamps[-1] - timestamps[0] == pytest.approx(7 * 0.025)
    assert set(metadata["protocol_distribution"]).issubset({"TCP", "UDP", "ICMP", "OTHER"})


def test_pipeline_benchmark_measures_existing_ingestion_and_replay_without_operational_writes(performance_client):
    client, factory, _, _, _ = performance_client
    _configure(client)
    profile = {
        "workload_id": "phase-7-1-small-pipeline", "random_seed": 173,
        "flow_count": 4, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 1, "UDP": 1},
        "packet_size_min_bytes": 64, "packet_size_max_bytes": 512,
        "capture_format": "PCAP", "packet_interval_microseconds": 20_000,
    }
    response = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "SYNTHETIC_PIPELINE_BENCHMARK",
        "feature_code": "END_TO_END",
        "stages": ["PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE2_EXTRACTION"],
        "record_limit": 8, "duration_seconds": 5, "synthetic_workload": profile,
    })
    assert response.status_code == 202, response.text
    run = _wait_for_run(client, response.json()["run_id"], timeout=15)
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["source_classification"] == "SYNTHETIC_PIPELINE_BENCHMARK"
    assert run["results"]["provenance"]["network_access"] == "NONE"
    assert run["results"]["provenance"]["packet_transmission"] == "NONE"
    assert len(run["results"]["provenance"]["capture_sha256"]) == 64
    stages = run["results"]["stages"]
    assert stages["pcap_parser"]["processed_records"] == 8
    assert stages["feature1_ingestion"]["processed_records"] == 8, stages
    assert stages["feature1_ingestion"]["state"] == "MEASURED"
    assert stages["feature2_extraction"]["processed_records"] == 8
    assert stages["feature2_feature1_path"]["processed_records"] == 8
    assert stages["replay"]["processed_records"] == 8
    assert stages["replay"]["duration_seconds"] is not None
    assert stages["detection_engines"]["FEATURE3"]["state"] == "NOT_SELECTED"
    assert run["results"]["stage_coverage"]["full_pipeline_claim_allowed"] is False
    assert run["results"]["end_to_end"]["packets_processed"] is None

    db = factory()
    try:
        assert db.query(TrafficCapture).count() == 0
    finally:
        db.close()


def test_uploaded_real_pcap_pipeline_runs_actual_stages_in_isolated_storage(performance_client, tmp_path):
    client, factory, _, _, _ = performance_client
    _configure(client)
    profile = SyntheticWorkloadPayload.model_validate({
        "workload_id": "phase71-upload-source", "random_seed": 173,
        "flow_count": 4, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 1, "UDP": 1},
        "packet_size_min_bytes": 64, "packet_size_max_bytes": 512,
        "capture_format": "PCAPNG",
    })
    source_path = tmp_path / "uploaded-source.pcapng"
    write_synthetic_capture(profile, source_path)
    request_json = {
        "source_classification": "REAL_PCAP_PIPELINE", "feature_code": "END_TO_END",
        "stages": ["PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE2_EXTRACTION", "END_TO_END_REPLAY"],
        "record_limit": 8, "duration_seconds": 5,
    }
    with source_path.open("rb") as capture_file:
        response = client.post(f"{PREFIX}/benchmarks/pcap", data={"request_json": json.dumps(request_json)},
                               files={"file": ("actual-upload.pcapng", capture_file, "application/octet-stream")})
    assert response.status_code == 202, response.text
    run = _wait_for_run(client, response.json()["run_id"], timeout=15)
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["source_classification"] == "REAL_PCAP_PIPELINE"
    assert run["request"].get("_uploaded_capture_path") is None
    assert run["results"]["workload"]["source_mode"] == "REAL_PCAP_PIPELINE"
    assert run["results"]["provenance"]["workload_source"] == "REAL_PCAP_PIPELINE"
    assert run["results"]["provenance"]["capture_format"] == "PCAPNG"
    assert run["results"]["provenance"]["capture_sha256"] == run["provenance"]["capture_sha256"]
    stages = run["results"]["stages"]
    assert stages["pcap_parser"]["processed_records"] == 8
    assert stages["feature1_ingestion"]["processed_records"] == 8
    assert stages["feature2_extraction"]["processed_records"] == 8
    assert stages["replay"]["processed_records"] == 8
    assert run["results"]["stage_coverage"]["full_pipeline_claim_allowed"] is False
    db = factory()
    try:
        assert db.query(TrafficCapture).count() == 0
        assert db.query(DdosDetectionAlert).count() == 0
        persisted = db.get(PerformanceBenchmarkRun, run["run_id"])
        assert "_uploaded_capture_path" not in persisted.request_json
    finally:
        db.close()


def test_uploaded_real_pcap_record_limit_rejects_before_feature_processing(performance_client, tmp_path):
    client, factory, _, _, _ = performance_client
    _configure(client)
    profile = SyntheticWorkloadPayload.model_validate({
        "workload_id": "phase71-limit-source", "random_seed": 3,
        "flow_count": 2, "packets_per_flow": 2, "protocol_weights": {"TCP": 1},
        "packet_size_min_bytes": 64, "packet_size_max_bytes": 128,
    })
    source_path = tmp_path / "limit-source.pcap"
    write_synthetic_capture(profile, source_path)
    request_json = {
        "source_classification": "REAL_PCAP_PIPELINE", "feature_code": "END_TO_END",
        "stages": ["PCAP_PARSER", "FEATURE1_INGESTION"], "record_limit": 3,
        "duration_seconds": 5,
    }
    with source_path.open("rb") as capture_file:
        response = client.post(f"{PREFIX}/benchmarks/pcap", data={"request_json": json.dumps(request_json)},
                               files={"file": ("too-many.pcap", capture_file, "application/octet-stream")})
    assert response.status_code == 202, response.text
    run = _wait_for_run(client, response.json()["run_id"], timeout=15)
    assert run["state"] == "FAILED"
    assert any("record_limit (3)" in error for error in run["errors"])
    db = factory()
    try:
        assert db.query(TrafficCapture).count() == 0
    finally:
        db.close()


def test_pipeline_benchmark_uses_configured_feature3_engine_and_preserves_test_provenance(performance_client):
    client, factory, _, _, _ = performance_client
    _configure(client)
    payload = {
        "observation_windows_seconds": [1], "alert_cooldown_seconds": 0,
        "deduplication_scope": "destination_category", "metrics_publish_interval_packets": 1,
        "volumetric": {
            "enabled": True, "minimum_packets": 1_000_000, "severity": "LOW",
            "minimum_packets_per_second": 1e12, "minimum_bytes_per_second": None,
        },
    }
    db = factory()
    try:
        db.add(DdosDetectionConfig(
            id=1, version=7, payload=payload, updated_by="phase71-test-admin",
        ))
        db.commit()
    finally:
        db.close()
    profile = {
        "workload_id": "phase71-feature3-fixture", "random_seed": 92,
        "flow_count": 4, "packets_per_flow": 2,
        "protocol_weights": {"TCP": 1}, "packet_size_min_bytes": 64,
        "packet_size_max_bytes": 128, "direction_mode": "EXTERNAL_TO_PROTECTED",
    }
    response = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "SYNTHETIC_PIPELINE_BENCHMARK",
        "feature_code": "END_TO_END", "stages": ["FEATURE3_DETECTION"],
        "record_limit": 8, "duration_seconds": 5, "synthetic_workload": profile,
    })
    assert response.status_code == 202, response.text
    run = _wait_for_run(client, response.json()["run_id"], timeout=15)
    assert run["state"] == "COMPLETED", run["errors"]
    result = run["results"]["stages"]["detection_engines"]["FEATURE3"]
    assert result["state"] == "MEASURED"
    assert result["configuration_version"] == 7
    assert len(result["configuration_sha256"]) == 64
    assert result["records_processed"] == 8
    assert result["alerts_persisted"] == 0
    assert run["results"]["provenance"]["workload_source"] == "SYNTHETIC_PIPELINE_BENCHMARK"
    assert run["results"]["provenance"]["packet_transmission"] == "NONE"
    db = factory()
    try:
        assert db.query(DdosDetectionAlert).count() == 0
        assert db.query(TrafficCapture).count() == 0
    finally:
        db.close()


def test_pipeline_comparison_requires_matching_workload_and_compares_actual_stage_metrics(performance_client):
    _, factory, _, _, _ = performance_client
    workload = {
        "workload_id": "compare-pipeline", "random_seed": 11, "flow_count": 4,
        "packets_per_flow": 2, "protocol_weights": {"TCP": 1},
        "application_weights": {"GENERIC": 1}, "packet_size_min_bytes": 64,
        "packet_size_max_bytes": 128, "warmup_records": 0, "capture_format": "PCAP",
        "source_count": 1, "destination_count": 1, "direction_mode": "EXTERNAL",
        "packet_interval_microseconds": 20_000,
    }
    request_json = {
        "record_limit": 8, "duration_seconds": 5, "configuration": CONFIG,
        "synthetic_workload": workload, "detector_configuration_snapshots": {},
    }
    db = factory()
    try:
        for run_id, capture_id, pps in (("pipeline-base", "unique-capture-a", 100.0),
                                        ("pipeline-candidate", "unique-capture-b", 125.0)):
            db.add(PerformanceBenchmarkRun(
                run_id=run_id, source_classification="SYNTHETIC_PIPELINE_BENCHMARK",
                capture_id=capture_id, feature_code="END_TO_END",
                stages=["PCAP_PARSER", "END_TO_END_REPLAY"], state="COMPLETED",
                requested_by="benchmark-admin@example.test", request_json=request_json,
                provenance={"workload_source": "SYNTHETIC_BENCHMARK"}, environment={
                    "system": "test", "machine": "test", "cpu_model": "test",
                    "python": "3", "logical_cpu_count": 1, "application_revision": "test",
                },
                progress={"phase": "COMPLETED"}, results={
                    "stages": {"replay": {"throughput_records_per_second": pps,
                                           "processing_megabits_per_second": pps / 10}},
                    "end_to_end": {"processing_packets_per_second": None,
                                   "processing_megabits_per_second": None},
                },
                errors=[], warnings=[], cancelled=False,
            ))
        db.commit()
        comparison = performance_service.PerformanceCoordinator.compare(db, "pipeline-base", "pipeline-candidate")
        assert comparison["compatible"] is True
        assert comparison["comparisons"]["pipeline_replay_packets_per_second"]["difference"] == 25.0
        assert comparison["comparisons"]["pipeline_replay_megabits_per_second"]["candidate"] == 12.5
    finally:
        db.close()


def test_uploaded_pipeline_comparison_uses_capture_digest_not_ephemeral_capture_id(performance_client):
    _, factory, _, _, _ = performance_client
    db = factory()
    try:
        for run_id, capture_id, digest in (
            ("real-pcap-base", "ephemeral-a", "same-capture-sha256"),
            ("real-pcap-candidate", "ephemeral-b", "same-capture-sha256"),
            ("real-pcap-different", "ephemeral-c", "different-capture-sha256"),
        ):
            db.add(PerformanceBenchmarkRun(
                run_id=run_id, source_classification="REAL_PCAP_PIPELINE", capture_id=capture_id,
                feature_code="END_TO_END", stages=["PCAP_PARSER", "END_TO_END_REPLAY"],
                state="COMPLETED", requested_by="benchmark-admin@example.test",
                request_json={"record_limit": 8, "duration_seconds": 5, "configuration": CONFIG,
                              "detector_configuration_snapshots": {}, "synthetic_workload": None,
                              "_uploaded_capture_sha256": digest, "_uploaded_capture_size_bytes": 128},
                provenance={"capture_sha256": digest}, environment={
                    "system": "test", "machine": "test", "cpu_model": "test",
                    "python": "3", "logical_cpu_count": 1, "application_revision": "test",
                }, progress={"phase": "COMPLETED"}, results={
                    "stages": {"replay": {"throughput_records_per_second": 80.0}},
                    "end_to_end": {"processing_packets_per_second": 70.0},
                }, errors=[], warnings=[], cancelled=False,
            ))
        db.commit()
        comparable = performance_service.PerformanceCoordinator.compare(db, "real-pcap-base", "real-pcap-candidate")
        mismatch = performance_service.PerformanceCoordinator.compare(db, "real-pcap-base", "real-pcap-different")
        assert comparable["compatible"] is True
        assert comparable["comparisons"]["end_to_end_packets_per_second"]["difference"] == 0.0
        assert mismatch["compatible"] is False
        assert "request_json" in mismatch["incompatibilities"]
    finally:
        db.close()
def test_interrupted_queued_and_running_benchmarks_recover_as_failed_without_resume(performance_client):
    _, factory, _, _, _ = performance_client
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db = factory()
    try:
        for run_id, state in (("recover-queued", "QUEUED"), ("recover-running", "RUNNING"), ("keep-completed", "COMPLETED")):
            db.add(PerformanceBenchmarkRun(
                run_id=run_id, source_classification="SYNTHETIC_BENCHMARK", capture_id=None,
                feature_code="FEATURE2", stages=["FEATURE2_EXTRACTION"], state=state,
                requested_by="admin@example.test", request_json={}, provenance={}, environment={},
                progress={"phase": state, "records_processed": 2}, results=None,
                errors=[], warnings=[], cancelled=False, started_at=now if state == "RUNNING" else None,
                completed_at=now if state == "COMPLETED" else None,
            ))
        db.commit()
        assert performance_service.PerformanceCoordinator.recover_interrupted_runs(db) == 2
        assert db.get(PerformanceBenchmarkRun, "recover-queued").state == "FAILED"
        assert db.get(PerformanceBenchmarkRun, "recover-running").state == "FAILED"
        assert "not resumed" in db.get(PerformanceBenchmarkRun, "recover-running").errors[-1]
        assert db.get(PerformanceBenchmarkRun, "keep-completed").state == "COMPLETED"
        assert performance_service.PerformanceCoordinator.recover_interrupted_runs(db) == 0
    finally:
        db.close()


def test_live_counter_benchmark_uses_only_mocked_existing_sensor_deltas(performance_client, monkeypatch):
    client, _, _, _, _ = performance_client
    _configure(client)
    snapshots = iter([
        {"status": "RECEIVING", "capture_session_id": "sensor-test-run", "captured": 100, "processed": 90,
         "validated": 90, "bytes_captured": 10_000, "dropped": 2, "queue_depth": 1, "queue_capacity": 100},
        {"status": "RECEIVING", "capture_session_id": "sensor-test-run", "captured": 100, "processed": 90,
         "validated": 90, "bytes_captured": 10_000, "dropped": 2, "queue_depth": 1, "queue_capacity": 100},
        {"status": "RECEIVING", "capture_session_id": "sensor-test-run", "captured": 100, "processed": 90,
         "validated": 90, "bytes_captured": 10_000, "dropped": 2, "queue_depth": 1, "queue_capacity": 100},
        {"status": "RECEIVING", "capture_session_id": "sensor-test-run", "captured": 101, "processed": 91,
         "validated": 91, "bytes_captured": 10_100, "dropped": 3, "queue_depth": 4, "queue_capacity": 100},
        {"status": "RECEIVING", "capture_session_id": "sensor-test-run", "captured": 101, "processed": 91,
         "validated": 91, "bytes_captured": 10_100, "dropped": 3, "queue_depth": 2, "queue_capacity": 100},
    ])
    monkeypatch.setattr(performance_service.live_capture, "performance_snapshot", lambda: next(snapshots))
    started = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "LIVE_CAPTURE", "feature_code": "FEATURE1",
        "stages": ["LIVE_CAPTURE_SNAPSHOT"], "record_limit": 1, "duration_seconds": 2,
    })
    assert started.status_code == 202, started.text
    run = _wait_for_run(client, started.json()["run_id"])
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["results"]["live_capture"]["capture"]["packets_received"] == 1
    assert run["results"]["live_capture"]["capture"]["bytes_received"] == 100
    assert run["results"]["dropped_packets"]["value"] == 1
    assert run["results"]["queue"]["maximum_observed_depth"]["value"] == 4
    assert run["results"]["packet_processing"]["processing_megabits_per_second"]["availability"] == "UNAVAILABLE"


def test_processing_exception_persists_failed_run_without_partial_success_claim(performance_client, monkeypatch):
    client, _, _, _, _ = performance_client
    _configure(client)

    def fail_consume(_extractor, _packet):
        raise ValueError("controlled extractor failure")

    monkeypatch.setattr(performance_service.StreamingFeatureExtractor, "consume", fail_consume)
    started = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "SYNTHETIC_FIXTURE", "feature_code": "FEATURE2",
        "stages": ["FEATURE2_EXTRACTION"], "record_limit": 8, "duration_seconds": 2,
    })
    assert started.status_code == 202, started.text
    failed = _wait_for_run(client, started.json()["run_id"])
    assert failed["state"] == "FAILED"
    assert failed["results"] is None
    assert any("controlled extractor failure" in item for item in failed["errors"])


def test_real_pcap_provenance_uses_completed_upload_metadata(performance_client):
    client, _, _, _, tmp_path = performance_client
    _configure(client)
    packet_file = tmp_path / "small-real-test.pcap"
    packets = [
        Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=40001, dport=443, flags="S"),
        Ether() / IP(src="192.0.2.11", dst="198.51.100.20") / TCP(sport=40002, dport=443, flags="A"),
    ]
    packets[0].time = 1_700_000_000.0
    packets[1].time = 1_700_000_001.0
    wrpcap(str(packet_file), packets)
    uploaded = client.post(
        "/api/v1/unidirectional/captures",
        files={"file": (packet_file.name, packet_file.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert uploaded.status_code == 202, uploaded.text
    capture_id = uploaded.json()["capture_id"]
    deadline = time.monotonic() + 10
    capture_result = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/unidirectional/captures/{capture_id}")
        assert response.status_code == 200
        capture_result = response.json()
        if capture_result["status"] not in {"QUEUED", "PROCESSING"}:
            break
        time.sleep(0.02)
    assert capture_result and capture_result["status"] == "COMPLETED", capture_result
    assert capture_result["packet_metadata_count"] == 2
    assert (ingestion.CAPTURE_STORAGE_DIR / f"{capture_id}.packets.jsonl").is_file()

    request = {
        "source_classification": "REAL_PCAP", "capture_id": capture_id, "feature_code": "FEATURE2",
        "stages": ["METADATA_SCAN", "FEATURE2_EXTRACTION"], "record_limit": 2, "duration_seconds": 3,
    }
    started = client.post(f"{PREFIX}/benchmarks", json=request)
    assert started.status_code == 202, started.text
    run = _wait_for_run(client, started.json()["run_id"])
    assert run["state"] == "COMPLETED", run["errors"]
    assert run["source_classification"] == "REAL_PCAP"
    assert run["provenance"]["capture_status"] == "COMPLETED"
    assert run["provenance"]["packet_metadata_count"] == 2
    assert run["results"]["source_measurement"]["capture_id"] == capture_id
    assert run["results"]["capture_time_rate"]["packets_per_second"]["availability"] == "AVAILABLE"
    assert run["results"]["latency"]["feature2_extraction"]["sample_count"] == 2
    assert "not parser throughput" in " ".join(run["warnings"])

    feature3_snapshot = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "REAL_PCAP", "capture_id": capture_id, "feature_code": "FEATURE3",
        "stages": ["EXISTING_RUNTIME_METRICS"], "record_limit": 2, "duration_seconds": 3,
    })
    assert feature3_snapshot.status_code == 202, feature3_snapshot.text
    snapshot = _wait_for_run(client, feature3_snapshot.json()["run_id"])
    assert snapshot["state"] == "COMPLETED"
    assert snapshot["results"]["source_measurement"]["records_processed"] == 0
    assert snapshot["results"]["packet_processing"]["processing_packets_per_second"]["availability"] == "UNAVAILABLE"
    assert snapshot["results"]["feature_wise"]["FEATURE1"]["packets_parsed"] == 2


def test_comparison_requires_compatible_runs_and_omits_zero_baseline_percentage(performance_client):
    client, factory, _, _, _ = performance_client
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    request = {"record_limit": 1, "duration_seconds": 1, "configuration": CONFIG}
    environment = {"system": "Windows", "machine": "test", "python": "3.12", "logical_cpu_count": 8,
                   "application_revision": "revision"}
    def result(pps):
        return {"packet_processing": {
            "processing_packets_per_second": {"value": pps, "unit": "packets/s", "availability": "AVAILABLE", "reason": None},
            "processing_megabits_per_second": {"value": None, "unit": "Mbps", "availability": "UNAVAILABLE", "reason": "not measured"},
        }, "latency": {}, "resources": {}}

    db = factory()
    try:
        db.add_all([
            PerformanceBenchmarkRun(
                run_id="baseline-zero", source_classification="SYNTHETIC_FIXTURE", capture_id=None,
                feature_code="FEATURE2", stages=["FEATURE2_EXTRACTION"], state="COMPLETED",
                requested_by="admin@example.test", request_json=request, provenance={}, environment=environment,
                progress={}, results=result(0), errors=[], warnings=[], cancelled=False,
                started_at=now, completed_at=now,
            ),
            PerformanceBenchmarkRun(
                run_id="candidate-one", source_classification="SYNTHETIC_FIXTURE", capture_id=None,
                feature_code="FEATURE2", stages=["FEATURE2_EXTRACTION"], state="COMPLETED",
                requested_by="admin@example.test", request_json=request, provenance={}, environment=environment,
                progress={}, results=result(1), errors=[], warnings=[], cancelled=False,
                started_at=now, completed_at=now,
            ),
        ])
        db.commit()
        compared = performance_service.PerformanceCoordinator.compare(db, "baseline-zero", "candidate-one")
        assert compared["compatible"] is True
        metric = compared["comparisons"]["processing_packets_per_second"]
        assert metric["difference"] == 1
        assert metric["improvement_percent"] is None
        candidate = db.get(PerformanceBenchmarkRun, "candidate-one")
        candidate.source_classification = "LIVE_CAPTURE"
        candidate.capture_id = "live-session"
        db.commit()
        incompatible = performance_service.PerformanceCoordinator.compare(db, "baseline-zero", "candidate-one")
        assert incompatible["compatible"] is False
        assert "source_classification" in incompatible["incompatibilities"]
    finally:
        db.close()


def test_cancellation_stops_the_benchmark_worker(performance_client, monkeypatch):
    client, _, _, _, _ = performance_client
    _configure(client)
    entered = __import__("threading").Event()
    release = __import__("threading").Event()
    original = performance_service.StreamingFeatureExtractor.consume

    def wait_then_consume(extractor, packet):
        entered.set()
        assert release.wait(5)
        return original(extractor, packet)

    monkeypatch.setattr(performance_service.StreamingFeatureExtractor, "consume", wait_then_consume)
    response = client.post(f"{PREFIX}/benchmarks", json={
        "source_classification": "SYNTHETIC_FIXTURE", "feature_code": "FEATURE2",
        "stages": ["FEATURE2_EXTRACTION"], "record_limit": 128, "duration_seconds": 5,
    })
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    assert entered.wait(3)
    cancel_response = client.post(f"{PREFIX}/benchmarks/{run_id}/cancel")
    assert cancel_response.status_code == 200
    release.set()
    run = _wait_for_run(client, run_id)
    assert run["state"] == "CANCELLED"
    assert run["cancelled"] is True


def test_source_classification_schema_requires_real_capture_provenance():
    with pytest.raises(Exception):
        BenchmarkStartRequest.model_validate({
            "source_classification": "REAL_PCAP", "feature_code": "FEATURE1",
            "stages": ["METADATA_SCAN"], "record_limit": 1, "duration_seconds": 1,
        })
    with pytest.raises(Exception):
        BenchmarkStartRequest.model_validate({
            "source_classification": "ISOLATED_TEST", "feature_code": "FEATURE2",
            "stages": ["FEATURE2_EXTRACTION"], "record_limit": 1, "duration_seconds": 1,
        })


@pytest.mark.parametrize("invalid_value", [0, -1, 1.25, "10", None, 100_001])
def test_configuration_requires_positive_bounded_strict_integers(invalid_value):
    payload = {**CONFIG, "maximum_records_per_run": invalid_value}
    with pytest.raises(Exception):
        BenchmarkConfigurationPayload.model_validate(payload)


def test_configuration_missing_fields_and_inconsistent_progress_limit_are_rejected():
    with pytest.raises(Exception):
        BenchmarkConfigurationPayload.model_validate({"maximum_records_per_run": 10})
    with pytest.raises(Exception):
        BenchmarkConfigurationPayload.model_validate({**CONFIG, "progress_update_interval_records": 129})
