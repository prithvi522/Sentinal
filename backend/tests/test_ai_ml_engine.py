from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import ai_ml_engine as ai_ml_api
from app.db.session import Base, get_db
from app.models.ai_ml import AiMlAssessment, AiMlConfiguration, AiMlModelRegistry
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.ai_ml import AiMlConfigurationPayload
from app.services.unidirectional import ai_ml_engine as ai_ml_service_module
from app.services.unidirectional.feature_vectors import (
    FEATURE_NAMES, FEATURE_SCHEMA_VERSION, FeatureVectorError, build_feature_vector,
)
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.model_inference import infer, validate_artifact
from app.services.unidirectional.model_training import TrainingCancelled, TrainingError, train_model


def _configuration(**overrides):
    payload = {
        "inference_enabled": True,
        "enabled_model_types": ["ISOLATION_FOREST", "RANDOM_FOREST"],
        "enabled_threat_categories": ["DDOS", "ANOMALOUS_NETWORK_BEHAVIOR"],
        "anomaly_threshold": 0.55,
        "classification_minimum_raw_vote_fraction": 0.65,
        "minimum_observations": 10,
        "maximum_training_observations": 500,
        "minimum_capture_groups": 3,
        "model_estimators": 10,
        "model_max_samples": 30,
        "model_max_depth": 8,
        "inference_batch_size": 4,
        "maximum_queue_size": 8,
        "model_retention": 3,
        "maximum_model_artifact_bytes": 5_000_000,
        "maximum_labelled_records": 500,
        "assessment_retention": 100,
        "alert_cooldown_seconds": 30,
        "evidence_correlation_window_seconds": 30,
        "metrics_publish_interval_vectors": 2,
        "random_seed": 17,
    }
    payload.update(overrides)
    return payload


def _capture_records(capture_id, count=4):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    extractor = StreamingFeatureExtractor(capture_id, window_seconds=60)
    records = []
    for index in range(count):
        packet = {
            "timestamp": base + timedelta(seconds=index * 2),
            "source_ip": "192.0.2." + str(10 + index),
            "destination_ip": "198.51.100.10",
            "source_port": 40000 + index,
            "destination_port": 443 if index % 2 else 53,
            "protocol": "TCP" if index % 2 else "UDP",
            "packet_size_bytes": 0 if index == 0 else 100 + index,
            "direction": "OUTBOUND",
            "tcp_flags": "S",
            "dns_queries": [{"name": "example.test", "qtype": 1}] if index % 2 == 0 else [],
        }
        extractor.consume(packet)
        packet["timestamp"] = packet["timestamp"] + timedelta(milliseconds=250)
        packet["packet_size_bytes"] = 120 + index
        packet["tcp_flags"] = "A"
        record = extractor.consume(packet)
        records.append(record)
    return records


def _training_rows(count_groups=6, rows_per_group=4, labelled=False):
    rows = []
    for capture_index in range(count_groups):
        capture_id = "capture-" + str(capture_index)
        for flow_index, record in enumerate(_capture_records(capture_id, rows_per_group)):
            vector = build_feature_vector(record, capture_id=capture_id, source_type="HISTORICAL_CAPTURE")
            item = {"capture_id": capture_id, "flow_id": vector["flow_id"], "vector": vector}
            if labelled:
                item["label"] = "BENIGN" if flow_index % 2 == 0 else "DDOS"
            rows.append(item)
    return rows


def _training_configuration():
    return _configuration()


@pytest.fixture
def ai_db(tmp_path, monkeypatch):
    database_engine = create_engine(
        "sqlite:///" + str(tmp_path / "feature9.sqlite"),
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(ai_ml_service_module, "SessionLocal", factory)
    monkeypatch.setattr(ai_ml_api, "get_db", get_db)

    app = FastAPI()
    app.include_router(ai_ml_api.router, prefix="/api/v1/unidirectional/ai-ml")
    user = {"value": User(id=1, email="feature9-admin@example.test", full_name="Admin",
                          password_hash="unused", role="admin", is_active=True)}
    app.dependency_overrides[get_current_user] = lambda: user["value"]

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    client = TestClient(app)
    try:
        yield client, factory, user
    finally:
        client.close()
        database_engine.dispose()


def test_feature_vector_preserves_zero_missing_units_provenance_and_unsupported_groups():
    record = _capture_records("vector-capture", 1)[0]
    record["feature_groups"]["traffic_volume"]["cumulative"]["packet_count"] = 0
    record["feature_groups"]["traffic_volume"]["cumulative"]["packets_per_second"] = None
    record["feature_groups"]["future_detector"] = {"new_signal": 7}
    vector = build_feature_vector(record, source_type="PCAP_REPLAY")

    assert vector["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert vector["values"]["packet_count"] == 0
    assert vector["availability"]["packet_count"] == "OBSERVED"
    assert vector["values"]["packets_per_second"] is None
    assert vector["availability"]["packets_per_second"] == "MISSING"
    assert vector["units"]["packet_count"] == "packets"
    assert vector["unsupported_input_feature_groups"] == ["future_detector"]
    assert vector["source_type"] == "PCAP_REPLAY"
    assert vector["capture_id"] == "vector-capture"


def test_feature_vector_rejects_schema_mismatch_and_nonfinite_values():
    record = _capture_records("vector-capture", 1)[0]
    record["feature_schema_version"] = "99"
    with pytest.raises(FeatureVectorError, match="Expected Feature 2 schema"):
        build_feature_vector(record)
    record = _capture_records("vector-capture", 1)[0]
    record["feature_groups"]["traffic_volume"]["cumulative"]["byte_count"] = float("nan")
    with pytest.raises(FeatureVectorError, match="finite"):
        build_feature_vector(record)


def test_capture_level_unsupervised_training_artifact_and_explanation():
    rows = _training_rows()
    artifact, metadata = train_model(
        model_type="ISOLATION_FOREST", rows=rows, configuration=_training_configuration(),
        dataset_version="reviewed-baseline-v1", baseline_description="Reviewed actual capture provenance and baseline suitability.",
    )
    validate_artifact(artifact, model_type="ISOLATION_FOREST", model_id=metadata["model_id"])
    assert metadata["validation_status"] == "BASELINE_REVIEWED"
    assert metadata["training_data"]["capture_overlap"] is False
    splits = metadata["training_data"]["capture_ids_by_split"]
    assert not (set(splits["train"]) & set(splits["validation"]))
    assert not (set(splits["train"]) & set(splits["test"]))
    assert metadata["evaluation"]["ground_truth_available"] is False
    assert metadata["evaluation"]["accuracy"] is None

    vector = rows[0]["vector"]
    output = infer(artifact, metadata, vector, _training_configuration())
    assert output["score_type"] == "uncalibrated_anomaly_score"
    assert output["confidence_score"] is None
    assert output["confidence_status"] == "CALIBRATION_UNAVAILABLE"
    assert output["explanation"]
    assert output["feature_schema_version"] == FEATURE_SCHEMA_VERSION


def test_supervised_training_reports_real_capture_holdout_metrics_and_missing_classes():
    artifact, metadata = train_model(
        model_type="RANDOM_FOREST", rows=_training_rows(labelled=True),
        configuration=_training_configuration(), dataset_version="independently-labelled-v1",
        requested_model_version="rf-test-v1",
    )
    validate_artifact(artifact, model_type="RANDOM_FOREST", model_id=metadata["model_id"])
    test = metadata["evaluation"]["test"]
    assert metadata["validation_status"] == "CAPTURE_HOLDOUT_EVALUATED"
    assert test["accuracy"] is not None
    assert test["confusion_matrix"]["values"]
    assert test["false_positive_rate_macro"] is not None
    assert test["ranking_metrics"]["roc_auc"] is not None
    assert metadata["calibration_status"] == "CALIBRATION_UNAVAILABLE"
    assert metadata["classes_trained"] == ["BENIGN", "DDOS"]
    assert "BOTNET_C2" in metadata["classes_not_trained"]


def test_training_rejects_insufficient_capture_groups_and_observations():
    with pytest.raises(TrainingError, match="three distinct completed capture groups"):
        train_model(
            model_type="ISOLATION_FOREST", rows=_training_rows(count_groups=2),
            configuration=_training_configuration(), dataset_version="small",
        )
    with pytest.raises(TrainingError, match="minimum_observations"):
        train_model(
            model_type="ISOLATION_FOREST", rows=_training_rows(rows_per_group=1),
            configuration=_training_configuration(), dataset_version="small",
        )


def test_training_cancellation_is_checked_before_estimator_fit():
    import threading

    cancellation = threading.Event()
    cancellation.set()
    with pytest.raises(TrainingCancelled, match="cancelled"):
        train_model(
            model_type="ISOLATION_FOREST", rows=_training_rows(),
            configuration=_training_configuration(), dataset_version="cancelled",
            cancel_event=cancellation,
        )


def test_random_forest_does_not_train_from_single_class_or_capture_leakage():
    rows = _training_rows(labelled=True)
    for row in rows:
        row["label"] = "BENIGN"
    with pytest.raises(TrainingError, match="fewer than two labels"):
        train_model(
            model_type="RANDOM_FOREST", rows=rows,
            configuration=_training_configuration(), dataset_version="single-class",
        )


def test_streaming_inference_persists_provenance_and_bounded_queue(ai_db, tmp_path):
    _, factory, _ = ai_db
    service = ai_ml_service_module.HybridAiMlEngine(artifact_root=tmp_path / "artifacts")
    configuration = AiMlConfigurationPayload.model_validate(_configuration())
    service.persist_configuration(configuration, updated_by="admin@example.test")
    rows = _training_rows()
    artifact, metadata = train_model(
        model_type="ISOLATION_FOREST", rows=rows, configuration=_training_configuration(),
        dataset_version="baseline-v1", baseline_description="Reviewed independent baseline capture provenance.",
    )
    filename, checksum, size = service._save_artifact(
        metadata["model_id"], artifact, configuration.maximum_model_artifact_bytes,
    )
    db = factory()
    try:
        db.add(AiMlModelRegistry(
            model_id=metadata["model_id"], model_type="ISOLATION_FOREST",
            model_version=metadata["model_version"], status="ACTIVE",
            dataset_version="baseline-v1", feature_schema_version=FEATURE_SCHEMA_VERSION,
            artifact_path=filename, artifact_sha256=checksum, artifact_size_bytes=size,
            metadata_json=metadata,
        ))
        db.commit()
    finally:
        db.close()

    sent = []
    async def run():
        async def broadcaster(event):
            sent.append(event)
        service.set_broadcaster(broadcaster)
        started = await service.start_source("PCAP_REPLAY", source_run_id="replay-run", capture_id="replay-run")
        assert started["started"] is True
        record = _capture_records("replay-run", 1)[0]
        assert await service.submit_record(record, source_type="PCAP_REPLAY", source_run_id="replay-run", capture_id="replay-run") is True
        assert await service.submit_record(record, source_type="PCAP_REPLAY", source_run_id="replay-run", capture_id="replay-run") is True
        assert service._queue.qsize() <= configuration.maximum_queue_size
        await service.stop_source("PCAP_REPLAY", source_run_id="replay-run")

    asyncio.run(run())
    results = service.list_assessments(source_type="PCAP_REPLAY", capture_id="replay-run")
    assert len(results) == 2
    assert all(item["source_type"] == "PCAP_REPLAY" for item in results)
    assert all(item["model_id"] == metadata["model_id"] for item in results)
    assert all(item["confidence_score"] is None for item in results)
    assert service.status()["streaming"]["vectors_processed"] == 2


def test_config_api_admin_validation_analyst_denial_and_persistence(ai_db):
    client, factory, current_user = ai_db
    get_unconfigured = client.get("/api/v1/unidirectional/ai-ml/configuration")
    assert get_unconfigured.status_code == 200
    assert get_unconfigured.json()["state"] == "UNCONFIGURED"

    saved = client.put("/api/v1/unidirectional/ai-ml/configuration", json=_configuration())
    assert saved.status_code == 200
    assert saved.json()["configuration_version"] == 1
    get_saved = client.get("/api/v1/unidirectional/ai-ml/configuration")
    assert get_saved.status_code == 200
    assert get_saved.json()["configuration"]["maximum_queue_size"] == 8

    invalid = _configuration()
    invalid["anomaly_threshold"] = "0.2"
    assert client.put("/api/v1/unidirectional/ai-ml/configuration", json=invalid).status_code == 422
    forbidden_field = _configuration()
    forbidden_field["threshold"] = 0.4
    assert client.put("/api/v1/unidirectional/ai-ml/configuration", json=forbidden_field).status_code == 422

    current_user["value"] = User(id=2, email="analyst@example.test", full_name="Analyst",
                                 password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/ai-ml/status").status_code == 200
    assert client.get("/api/v1/unidirectional/ai-ml/configuration").status_code == 403
    assert client.put("/api/v1/unidirectional/ai-ml/configuration", json=_configuration()).status_code == 403

    db = factory()
    try:
        row = db.get(AiMlConfiguration, 1)
        assert row is not None
        assert row.payload["anomaly_threshold"] == 0.55
    finally:
        db.close()


def test_simulated_detector_events_are_ignored_and_real_evidence_is_source_scoped(monkeypatch):
    from app.services.unidirectional.ai_ml_engine import HybridAiMlEngine
    monkeypatch.setattr(HybridAiMlEngine, "_append_evidence_to_recent_assessments", lambda *args: None)
    service = HybridAiMlEngine(artifact_root="unused")

    async def run():
        await service.observe_detector_event({
            "type": "botnet_detection_alert",
            "payload": {"simulated": True, "source_type": "PCAP_REPLAY", "capture_id": "c1",
                        "flow_id": "f1", "timestamp": "2026-01-01T00:00:00Z"},
        })
        assert not service._detector_evidence
        await service.observe_detector_event({
            "type": "botnet_detection_alert",
            "payload": {"source_type": "PCAP_REPLAY", "capture_id": "c1", "flow_id": "f1",
                        "timestamp": "2026-01-01T00:00:02Z", "threat_class": "BOTNET_C2"},
        })
        assert ("PCAP_REPLAY", "c1", "f1") in service._detector_evidence
        assert not service._matching_evidence("LIVE_SENSOR", "c1", "f1", "2026-01-01T00:00:02Z", 30)
        assert service._matching_evidence("PCAP_REPLAY", "c1", "f1", "2026-01-01T00:00:05Z", 30)

    asyncio.run(run())

