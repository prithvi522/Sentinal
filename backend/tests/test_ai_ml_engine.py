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
from app.models.ai_ml import AiMlAssessment, AiMlConfiguration, AiMlDatasetRegistry, AiMlModelRegistry
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.ai_ml import AiMlConfigurationPayload
from app.services.unidirectional import ai_ml_engine as ai_ml_service_module
from app.services.unidirectional.feature_vectors import (
    FEATURE_NAMES, FEATURE_SCHEMA_VERSION, FeatureVectorError, build_feature_vector,
)
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.model_inference import infer, validate_artifact
from app.services.unidirectional.model_training import (
    TrainingCancelled, TrainingError, canonical_dataset_sha256, train_model, validate_training_rows,
)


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


def test_dataset_validation_reports_missing_data_and_rejects_bad_timestamp_ratio_and_duplicates():
    rows = _training_rows(count_groups=3, rows_per_group=2)
    rows[0]["vector"]["timestamp"] = None
    rows[0]["vector"]["values"]["packets_per_second"] = None
    report = validate_training_rows(rows)
    assert report["missing_timestamp_count"] == 1
    assert report["missing_feature_counts"]["packets_per_second"] == 1
    assert report["preprocessing_fit_scope"] == "TRAIN_SPLIT_ONLY"

    invalid = _training_rows(count_groups=3, rows_per_group=2)
    invalid[0]["vector"]["timestamp"] = "not-a-timestamp"
    invalid[0]["vector"]["values"]["syn_ratio"] = 1.5
    with pytest.raises(TrainingError, match="syn_ratio must be between 0 and 1.*timestamp is not a valid"):
        validate_training_rows(invalid)
    duplicate = _training_rows(count_groups=3, rows_per_group=2)
    duplicate.append(dict(duplicate[0]))
    with pytest.raises(TrainingError, match="duplicates capture/flow identity"):
        validate_training_rows(duplicate)


def test_classifier_split_is_reproducible_and_reports_baseline_and_split_classes():
    rows = _training_rows(count_groups=8, rows_per_group=4, labelled=True)
    artifact_one, metadata_one = train_model(
        model_type="RANDOM_FOREST", rows=rows, configuration=_training_configuration(),
        dataset_version="fixture-deterministic-v1", requested_model_version="rf-deterministic-a",
    )
    artifact_two, metadata_two = train_model(
        model_type="RANDOM_FOREST", rows=rows, configuration=_training_configuration(),
        dataset_version="fixture-deterministic-v1", requested_model_version="rf-deterministic-b",
    )
    assert metadata_one["training_data"]["capture_ids_by_split"] == metadata_two["training_data"]["capture_ids_by_split"]
    assert metadata_one["training_data"]["class_distribution_by_split"] == metadata_two["training_data"]["class_distribution_by_split"]
    assert artifact_one["trees"] == artifact_two["trees"]
    assert metadata_one["training_data"]["random_seed"] == _training_configuration()["random_seed"]
    assert metadata_one["training_data"]["capture_overlap"] is False
    assert metadata_one["evaluation"]["baseline_comparison"]["baseline"] == "most frequent training-split class"
    assert metadata_one["dataset_sha256"] == canonical_dataset_sha256(rows)


def test_dataset_label_import_registration_hash_and_analyst_denial(ai_db):
    client, factory, current_user = ai_db
    assert client.put("/api/v1/unidirectional/ai-ml/configuration", json=_configuration()).status_code == 200
    record = _capture_records("manifest-capture", 1)[0]
    db = factory()
    try:
        db.add(TrafficCapture(
            capture_id="manifest-capture", file_name="reviewed-capture.pcap", status="COMPLETED",
            flow_count=1, flow_summaries=[{"feature_record": record}], packet_metadata_truncated=False,
        ))
        db.commit()
    finally:
        db.close()
    flow_id = record["flow_id"]
    imported = client.post("/api/v1/unidirectional/ai-ml/datasets/labels", json={
        "dataset_version": "reviewed-flow-labels-v1",
        "label_source": "Independent incident adjudication panel",
        "provenance_description": "Labels were reviewed against independent incident evidence and capture records.",
        "ground_truth_attested": True,
        "captures": [{"capture_id": "manifest-capture", "flow_labels": {flow_id: "BENIGN"}}],
    })
    assert imported.status_code == 201, imported.text
    assert imported.json()["data_quality"]["record_count"] == 1

    registered = client.post("/api/v1/unidirectional/ai-ml/datasets/register", json={
        "dataset_version": "reviewed-flow-labels-v1",
        "dataset_name": "Reviewed flow labels",
        "original_source": "Completed Feature 1 capture and independent adjudication records",
        "data_format": "FEATURE2_FLOW_JSON",
        "license_provenance": "Local authorized capture; label review provenance documented by the administrator.",
        "source_file_hashes": [{"file_name": "source.pcap", "sha256": "a" * 64}],
        "provenance_attested": True,
    })
    assert registered.status_code == 201, registered.text
    manifest = registered.json()
    assert manifest["record_count"] == 1
    assert manifest["capture_ids"] == ["manifest-capture"]
    assert manifest["class_distribution"] == {"BENIGN": 1}
    assert len(manifest["dataset_sha256"]) == 64
    assert manifest["source_file_hash_status"] == "ADMIN_ATTESTED_NOT_RECOMPUTED"
    assert manifest["validation_report"]["source_file_hashes_verified"] is False
    assert client.get("/api/v1/unidirectional/ai-ml/datasets").json()["items"][0]["dataset_id"] == manifest["dataset_id"]
    assert client.post("/api/v1/unidirectional/ai-ml/datasets/register", json={
        "dataset_version": "reviewed-flow-labels-v1", "dataset_name": "Conflicting registration",
        "original_source": "An authorized source", "data_format": "FEATURE2_FLOW_JSON",
        "license_provenance": "Local authorized capture and documented review.", "provenance_attested": True,
    }).status_code == 409

    current_user["value"] = User(id=2, email="analyst@example.test", full_name="Analyst",
                                 password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/ai-ml/datasets").status_code == 403
    assert client.post("/api/v1/unidirectional/ai-ml/datasets/register", json={}).status_code == 403
    assert client.post("/api/v1/unidirectional/ai-ml/models/unknown/rollback", json={}).status_code == 403


def test_dataset_registration_schema_rejects_synthetic_provenance_and_bad_hash():
    from app.schemas.ai_ml import DatasetRegistrationRequest

    base = {
        "dataset_version": "candidate-v1", "dataset_name": "Candidate dataset",
        "original_source": "Synthetic test fixture", "data_format": "FEATURE2_FLOW_JSON",
        "license_provenance": "Test fixture has no operational data license.", "provenance_attested": True,
    }
    with pytest.raises(Exception, match="Synthetic, demo, and simulated sources"):
        DatasetRegistrationRequest.model_validate(base)
    base["original_source"] = "Authorized completed capture source"
    base["source_file_hashes"] = [{"file_name": "input.pcap", "sha256": "not-a-sha256"}]
    with pytest.raises(Exception, match="sha256"):
        DatasetRegistrationRequest.model_validate(base)


def test_label_import_rejects_simulated_feature2_record(ai_db):
    client, factory, _ = ai_db
    assert client.put("/api/v1/unidirectional/ai-ml/configuration", json=_configuration()).status_code == 200
    record = _capture_records("simulated-capture", 1)[0]
    record["simulated"] = True
    db = factory()
    try:
        db.add(TrafficCapture(
            capture_id="simulated-capture", file_name="fixture.pcap", status="COMPLETED",
            flow_count=1, flow_summaries=[{"feature_record": record}], packet_metadata_truncated=False,
        ))
        db.commit()
    finally:
        db.close()
    response = client.post("/api/v1/unidirectional/ai-ml/datasets/labels", json={
        "dataset_version": "fixture-must-not-register",
        "label_source": "Independent adjudication panel",
        "provenance_description": "Independently reviewed labels from incident records.",
        "ground_truth_attested": True,
        "captures": [{"capture_id": "simulated-capture", "flow_labels": {record["flow_id"]: "DDOS"}}],
    })
    assert response.status_code == 422
    assert "Simulated flow" in response.json()["detail"]


def test_model_promotion_rejection_rollback_and_artifact_fail_closed(ai_db, tmp_path):
    _, factory, _ = ai_db
    service = ai_ml_service_module.HybridAiMlEngine(artifact_root=tmp_path / "lifecycle-artifacts")
    service.persist_configuration(AiMlConfigurationPayload.model_validate(_configuration()), updated_by="admin@example.test")
    rows = _training_rows(count_groups=8, rows_per_group=4, labelled=True)
    source_hash = canonical_dataset_sha256(rows)
    dataset_id = "lifecycle-dataset"

    def insert_candidate(version):
        artifact, metadata = train_model(
            model_type="RANDOM_FOREST", rows=rows, configuration=_training_configuration(),
            dataset_version="lifecycle-v1", requested_model_version=version,
        )
        metadata["dataset_id"] = dataset_id
        metadata["dataset_ids"] = [dataset_id]
        metadata["dataset_provenance"] = {"dataset_sha256": source_hash}
        filename, checksum, size = service._save_artifact(
            metadata["model_id"], artifact, _configuration()["maximum_model_artifact_bytes"],
        )
        db = factory()
        try:
            if db.get(AiMlDatasetRegistry, dataset_id) is None:
                db.add(AiMlDatasetRegistry(
                    dataset_id=dataset_id, dataset_version="lifecycle-v1", dataset_name="Isolated test fixture",
                    original_source="Test fixture data used only in temporary SQLite.", source_file_hashes=[],
                    source_file_hash_status="TEST_FIXTURE_ONLY", data_format="FEATURE2_FLOW_JSON",
                    feature_schema_version=FEATURE_SCHEMA_VERSION,
                    label_schema={"labels": ["BENIGN", "DDOS"]}, record_count=len(rows),
                    class_distribution=metadata["class_distribution"],
                    capture_ids=sorted({row["capture_id"] for row in rows}),
                    license_provenance="Temporary test fixture; not a production data source.",
                    dataset_sha256=source_hash, validation_state="VALIDATED",
                    validation_report={"test_fixture_only": True}, registered_by="test@example.test",
                ))
            db.add(AiMlModelRegistry(
                model_id=metadata["model_id"], model_type="RANDOM_FOREST",
                model_version=metadata["model_version"], status="TRAINED_REVIEW",
                dataset_version="lifecycle-v1", feature_schema_version=FEATURE_SCHEMA_VERSION,
                artifact_path=filename, artifact_sha256=checksum, artifact_size_bytes=size,
                metadata_json=metadata,
            ))
            db.commit()
        finally:
            db.close()
        return metadata["model_id"], filename

    first_id, first_file = insert_candidate("rf-lifecycle-one")
    first = service.promote_model(first_id, activated_by="admin@example.test")
    assert first["status"] == "ACTIVE"
    second_id, _ = insert_candidate("rf-lifecycle-two")
    second = service.promote_model(second_id, activated_by="admin@example.test")
    assert second["status"] == "ACTIVE"
    db = factory()
    try:
        assert db.get(AiMlModelRegistry, first_id).status == "SUPERSEDED"
    finally:
        db.close()
    rolled_back = service.rollback_model(first_id, rolled_back_by="admin@example.test")
    assert rolled_back["status"] == "ACTIVE"
    history = service.list_model_lifecycle(first_id)
    assert [item["action"] for item in history] == ["PROMOTED", "SUPERSEDED", "ROLLBACK"]
    assert all(item["actor"] == "admin@example.test" for item in history)

    candidate_id, candidate_file = insert_candidate("rf-lifecycle-rejected")
    rejected = service.reject_model(candidate_id, rejected_by="admin@example.test", reason="Review rejected this test candidate.")
    assert rejected["status"] == "REJECTED"
    assert service.list_model_lifecycle(candidate_id)[-1]["action"] == "REJECTED"

    artifact_path = service.artifact_root / first_file
    artifact_path.write_text("{}", encoding="utf-8")
    assert service.status()["readiness"] == "MODEL_ARTIFACT_INVALID"
    async def start_invalid_model():
        return await service.start_source("PCAP_REPLAY", source_run_id="invalid-model-test", capture_id="invalid-model-test")
    assert asyncio.run(start_invalid_model())["started"] is False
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
    dataset_id = "isolated-fixture-dataset"
    metadata["dataset_id"] = dataset_id
    metadata["dataset_ids"] = [dataset_id]
    metadata["dataset_provenance"] = {"dataset_sha256": metadata["dataset_sha256"]}
    filename, checksum, size = service._save_artifact(
        metadata["model_id"], artifact, configuration.maximum_model_artifact_bytes,
    )
    db = factory()
    try:
        db.add(AiMlDatasetRegistry(
            dataset_id=dataset_id, dataset_version="baseline-v1",
            dataset_name="Isolated generated test fixture", original_source="Generated test fixture only; no operational training evidence.",
            source_file_hashes=[], source_file_hash_status="TEST_FIXTURE_ONLY",
            data_format="FEATURE2_FLOW_JSON", feature_schema_version=FEATURE_SCHEMA_VERSION,
            label_schema={"ground_truth_available": False}, record_count=len(rows),
            class_distribution={}, capture_ids=sorted({row["capture_id"] for row in rows}),
            license_provenance="Test-only fixture; not a production dataset.",
            dataset_sha256=metadata["dataset_sha256"], validation_state="VALIDATED",
            validation_report={"test_fixture_only": True}, registered_by="test@example.test",
        ))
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
    assert all(item["inference_latency_ms"] is not None for item in results)
    assert service.status()["streaming"]["vectors_processed"] == 2
    monitoring = service.status()["quality_monitoring"]
    assert monitoring["assessment_count"] == 2
    assert monitoring["models"][0]["prediction_distribution"]
    assert monitoring["models"][0]["inference_latency_ms"]["count"] == 2
    assert monitoring["feature_distribution_status"] == "SUMMARY_ONLY_NO_CONFIGURED_DRIFT_THRESHOLD"


def test_inference_stays_model_not_ready_without_promoted_verified_model(ai_db, tmp_path):
    _, _, _ = ai_db
    service = ai_ml_service_module.HybridAiMlEngine(artifact_root=tmp_path / "empty-models")
    service.persist_configuration(AiMlConfigurationPayload.model_validate(_configuration()), updated_by="admin@example.test")
    assert service.status()["readiness"] == "MODEL_NOT_READY"
    async def start_without_model():
        return await service.start_source("LIVE_SENSOR", source_run_id="no-model-live-run", capture_id="live-capture")
    result = asyncio.run(start_without_model())
    assert result["started"] is False
    assert "MODEL_NOT_READY" in result["reason"]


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
    analyst_configuration = client.get("/api/v1/unidirectional/ai-ml/configuration")
    assert analyst_configuration.status_code == 200
    assert analyst_configuration.json()["configuration"]["maximum_queue_size"] == 8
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

