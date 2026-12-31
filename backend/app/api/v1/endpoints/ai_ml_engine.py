"""Authenticated Feature 9 configuration, dataset, training, and inference APIs."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
import uuid

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.ai_ml import AiMlConfiguration, AiMlDatasetRegistry, AiMlLabelledRecord, AiMlModelRegistry
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.ai_ml import (
    AiMlConfigurationPayload, AnomalyTrainingRequest, CancelTrainingRequest,
    ClassifierTrainingRequest, DatasetRegistrationRequest, LabelledDatasetRequest,
    RejectModelRequest,
)
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.unidirectional.feature_vectors import FeatureVectorError, build_feature_vector
from app.services.unidirectional.model_training import (
    ALLOWED_LABELS, TrainingError, canonical_dataset_sha256, validate_training_rows,
)
from app.services.detector_configuration import (
    configuration_reason,
    configuration_state,
    saved_configuration_metadata,
    visible_configuration_errors,
)


router = APIRouter()
require_admin = require_role({"admin"})


@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return hybrid_ai_ml_engine.status()


@router.get("/configuration")
def get_configuration(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    configuration, version, errors = hybrid_ai_ml_engine.load_configuration()
    state = configuration_state(
        configuration,
        version,
        errors,
        enabled=configuration.inference_enabled if configuration else None,
    )
    errors = visible_configuration_errors(errors, state)
    return {
        "state": "CONFIGURED" if configuration else "INVALID" if version is not None else "UNCONFIGURED",
        "configuration_state": state,
        "configuration_saved": version is not None,
        "configuration_reason": configuration_reason(state),
        "configured": version is not None,
        "configuration_valid": configuration is not None,
        "configuration_version": version,
        "configuration": configuration.model_dump(mode="json") if configuration else None,
        "errors": errors,
        **saved_configuration_metadata(db, AiMlConfiguration, version, user.role == "admin"),
    }


@router.put("/configuration")
def update_configuration(payload: AiMlConfigurationPayload, user: User = Depends(require_admin)):
    if hybrid_ai_ml_engine.status()["source_status"]["active_sources"]:
        raise HTTPException(status_code=409, detail="Stop active Feature 9 sources before changing inference configuration.")
    try:
        version = hybrid_ai_ml_engine.persist_configuration(payload, updated_by=user.email)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Feature 9 configuration could not be persisted: {type(exc).__name__}: {exc}") from exc
    return {"configured": True, "configuration_valid": True, "configuration_version": version,
            "configuration": payload.model_dump(mode="json"), "updated_by": user.email}


@router.get("/models")
def models(_: User = Depends(get_current_user), limit: int = Query(100, ge=1, le=500)):
    return {"items": hybrid_ai_ml_engine.list_models(limit)}


@router.get("/jobs")
def jobs(_: User = Depends(require_admin), limit: int = Query(100, ge=1, le=500)):
    return {"items": hybrid_ai_ml_engine.list_jobs(limit)}


@router.get("/datasets")
def datasets(_: User = Depends(require_admin), limit: int = Query(100, ge=1, le=500)):
    return {"items": hybrid_ai_ml_engine.list_datasets(limit)}


@router.post("/datasets/labels", status_code=201)
def import_labels(payload: LabelledDatasetRequest, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = hybrid_ai_ml_engine.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Configure Feature 9 limits before importing labelled records: " + "; ".join(errors))
    if len(payload.captures) != len({item.capture_id for item in payload.captures}):
        raise HTTPException(status_code=422, detail="Each capture_id may appear only once in a labelled dataset request.")
    existing_count = db.query(AiMlLabelledRecord).count()
    requested_count = sum(len(item.flow_labels) for item in payload.captures)
    if existing_count + requested_count > configuration.maximum_labelled_records:
        raise HTTPException(status_code=413, detail=f"Labelled record limit is {configuration.maximum_labelled_records}; current {existing_count}, requested {requested_count}.")

    pending: list[AiMlLabelledRecord] = []
    provenance = {"label_source": payload.label_source, "description": payload.provenance_description,
                  "ground_truth_attested": True, "source_type": "HISTORICAL_CAPTURE"}
    for item in payload.captures:
        capture = db.get(TrafficCapture, item.capture_id)
        if capture is None:
            raise HTTPException(status_code=404, detail=f"Capture {item.capture_id!r} was not found.")
        if capture.status != "COMPLETED":
            raise HTTPException(status_code=409, detail=f"Capture {item.capture_id} must be COMPLETED before labeling.")
        summaries = capture.flow_summaries or []
        feature_records = {
            str(summary["feature_record"].get("flow_id")): summary["feature_record"]
            for summary in summaries if isinstance(summary, dict) and isinstance(summary.get("feature_record"), dict)
            and summary["feature_record"].get("flow_id")
        }
        if capture.packet_metadata_truncated or capture.flow_count != len(feature_records):
            raise HTTPException(status_code=409, detail=f"Capture {item.capture_id} has incomplete or truncated Feature 2 records and cannot be labeled for model training.")
        for flow_id, label in item.flow_labels.items():
            record = feature_records.get(flow_id)
            if record is None:
                raise HTTPException(status_code=422, detail=f"flow_id {flow_id!r} is not a retained Feature 2 flow in capture {item.capture_id}.")
            if record.get("simulated") is True or str(record.get("origin") or "").lower() in {"demo", "sih_demo", "attack_simulator", "sih_benchmark", "simulation"}:
                raise HTTPException(status_code=422, detail=f"Simulated flow {flow_id!r} cannot be included in Feature 9 datasets.")
            try:
                vector = build_feature_vector(record, capture_id=item.capture_id, source_type="HISTORICAL_CAPTURE")
            except FeatureVectorError as exc:
                raise HTTPException(status_code=422, detail=f"Invalid Feature 2 record for flow {flow_id!r}: {exc}") from exc
            pending.append(AiMlLabelledRecord(
                dataset_version=payload.dataset_version, capture_id=item.capture_id,
                flow_id=flow_id, label=label, label_source=payload.label_source,
                provenance=provenance, feature_vector=vector,
            ))
    rows_for_validation = [
        {"capture_id": row.capture_id, "flow_id": row.flow_id,
         "label": row.label, "vector": row.feature_vector}
        for row in pending
    ]
    try:
        quality = validate_training_rows(rows_for_validation, require_labels=True)
    except TrainingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        db.add_all(pending)
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=f"Labelled dataset was not saved; verify duplicate dataset/flow records: {type(exc).__name__}.") from exc
    return {"dataset_version": payload.dataset_version, "records_added": len(pending),
            "capture_count": len(payload.captures), "class_distribution": {
                label: sum(1 for row in pending if row.label == label)
                for label in sorted({row.label for row in pending})
            }, "label_source": payload.label_source, "source_type": "HISTORICAL_CAPTURE",
            "weak_labels_used": False, "data_quality": quality,
            "registration_required": True}


@router.post("/datasets/register", status_code=201)
def register_dataset(
    payload: DatasetRegistrationRequest, user: User = Depends(require_admin), db: Session = Depends(get_db),
):
    if db.query(AiMlDatasetRegistry).filter(AiMlDatasetRegistry.dataset_version == payload.dataset_version).first():
        raise HTTPException(status_code=409, detail="A dataset manifest already exists for this dataset_version; manifests are immutable.")
    records = db.query(AiMlLabelledRecord).filter(
        AiMlLabelledRecord.dataset_version == payload.dataset_version,
    ).order_by(AiMlLabelledRecord.capture_id, AiMlLabelledRecord.flow_id).all()
    if not records:
        raise HTTPException(status_code=409, detail="Register only after independently labelled Feature 2 records have been imported for this dataset_version.")
    rows = [{"capture_id": item.capture_id, "flow_id": item.flow_id,
             "label": item.label, "vector": item.feature_vector} for item in records]
    for capture_id in sorted({row["capture_id"] for row in rows}):
        capture = db.get(TrafficCapture, capture_id)
        if capture is None or capture.status != "COMPLETED":
            raise HTTPException(status_code=409, detail=f"Dataset capture {capture_id} is missing or not completed.")
        feature_records = [item["feature_record"] for item in (capture.flow_summaries or [])
                           if isinstance(item, dict) and isinstance(item.get("feature_record"), dict)]
        if capture.packet_metadata_truncated or capture.flow_count != len(feature_records):
            raise HTTPException(status_code=409, detail=f"Dataset capture {capture_id} has incomplete Feature 2 metadata.")
        if any(item.get("simulated") is True or str(item.get("origin") or "").lower() in {"demo", "sih_demo", "attack_simulator", "sih_benchmark", "simulation"}
               for item in feature_records):
            raise HTTPException(status_code=422, detail=f"Dataset capture {capture_id} contains simulated or demo records.")
    try:
        quality = validate_training_rows(rows, require_labels=True)
        dataset_hash = canonical_dataset_sha256(rows)
    except TrainingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    source_hashes = [item.model_dump(mode="json") for item in payload.source_file_hashes]
    registry = AiMlDatasetRegistry(
        dataset_id=uuid.uuid4().hex, dataset_version=payload.dataset_version,
        dataset_name=payload.dataset_name, original_source=payload.original_source,
        source_file_hashes=source_hashes,
        source_file_hash_status="ADMIN_ATTESTED_NOT_RECOMPUTED" if source_hashes else "SOURCE_FILE_NOT_RETAINED",
        data_format=payload.data_format, feature_schema_version=rows[0]["vector"]["feature_schema_version"],
        label_schema={"name": "Feature 9 independently reviewed labels v1", "labels": sorted(ALLOWED_LABELS)},
        record_count=len(rows), class_distribution=quality["class_distribution"],
        capture_ids=sorted({row["capture_id"] for row in rows}),
        license_provenance=payload.license_provenance, dataset_sha256=dataset_hash,
        validation_state="VALIDATED", validation_report={
            **quality, "source_file_hashes_verified": False,
            "source_file_hash_limitation": "Original dataset files are not retained by the capture ingestion service. Supplied source hashes are administrator-attested; dataset_sha256 is recomputed from persisted Feature 2 vectors and labels.",
        }, registered_by=user.email,
    )
    db.add(registry)
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=f"Dataset manifest could not be persisted: {type(exc).__name__}.") from exc
    db.refresh(registry)
    return hybrid_ai_ml_engine._dataset_public(registry)


@router.post("/training/anomaly", status_code=202)
async def train_anomaly(payload: AnomalyTrainingRequest, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = hybrid_ai_ml_engine.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Feature 9 administrator configuration is required: " + "; ".join(errors))
    if len(payload.capture_ids) < configuration.minimum_capture_groups:
        raise HTTPException(status_code=422, detail="Selected capture count is below configured minimum_capture_groups.")
    rows: list[dict] = []
    for capture_id in payload.capture_ids:
        capture = db.get(TrafficCapture, capture_id)
        if capture is None:
            raise HTTPException(status_code=404, detail=f"Capture {capture_id!r} was not found.")
        if capture.status != "COMPLETED":
            raise HTTPException(status_code=409, detail=f"Capture {capture_id} must be COMPLETED before baseline training.")
        summaries = capture.flow_summaries or []
        records = [item["feature_record"] for item in summaries if isinstance(item, dict) and isinstance(item.get("feature_record"), dict)]
        if capture.packet_metadata_truncated or capture.flow_count != len(records):
            raise HTTPException(status_code=409, detail=f"Capture {capture_id} has incomplete Feature 2 records; incomplete baselines are not allowed.")
        for record in records:
            if record.get("simulated") is True or str(record.get("origin") or "").lower() in {"demo", "sih_demo", "attack_simulator", "sih_benchmark", "simulation"}:
                raise HTTPException(status_code=422, detail=f"Capture {capture_id} contains simulated or demo Feature 2 records and cannot be used as an operational baseline.")
            try:
                vector = build_feature_vector(record, capture_id=capture_id, source_type="HISTORICAL_CAPTURE")
            except FeatureVectorError as exc:
                raise HTTPException(status_code=422, detail=f"Capture {capture_id} contains an invalid Feature 2 record: {exc}") from exc
            rows.append({"capture_id": capture_id, "flow_id": vector["flow_id"], "vector": vector})
    if len(rows) > configuration.maximum_training_observations:
        raise HTTPException(status_code=413, detail=f"Selected baseline exceeds maximum_training_observations={configuration.maximum_training_observations}.")
    try:
        quality = validate_training_rows(rows)
        dataset_hash = canonical_dataset_sha256(rows)
    except TrainingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    manifest = db.query(AiMlDatasetRegistry).filter(
        AiMlDatasetRegistry.dataset_version == payload.dataset_version,
    ).first()
    if manifest is not None and manifest.dataset_sha256 != dataset_hash:
        raise HTTPException(status_code=409, detail="dataset_version is already registered with different immutable content.")
    if manifest is None:
        manifest = AiMlDatasetRegistry(
            dataset_id=uuid.uuid4().hex, dataset_version=payload.dataset_version,
            dataset_name=f"Reviewed baseline {payload.dataset_version}",
            original_source="Administrator-selected completed Feature 1 captures; provenance recorded in the training request.",
            source_file_hashes=[], source_file_hash_status="SOURCE_FILE_NOT_RETAINED",
            data_format="FEATURE2_FLOW_JSON", feature_schema_version=rows[0]["vector"]["feature_schema_version"],
            label_schema={"name": "Unlabelled anomaly baseline", "ground_truth_available": False, "labels": []},
            record_count=len(rows), class_distribution={},
            capture_ids=sorted({row["capture_id"] for row in rows}),
            license_provenance=payload.baseline_description,
            dataset_sha256=dataset_hash, validation_state="VALIDATED",
            validation_report={**quality, "baseline_reviewed": True, "ground_truth_available": False,
                               "source_file_hashes_verified": False,
                               "source_file_hash_limitation": "Original source PCAP files are not retained; this hash identifies the canonical persisted Feature 2 vector set."},
            registered_by=user.email,
        )
        db.add(manifest)
        try:
            db.commit()
            db.refresh(manifest)
        except Exception as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail=f"Baseline dataset manifest could not be persisted: {type(exc).__name__}.") from exc
    try:
        return await hybrid_ai_ml_engine.create_training_job(
            model_type="ISOLATION_FOREST", requested_by=user.email,
            request=payload.model_dump(mode="json"), rows=rows,
            baseline_description=payload.baseline_description, dataset_version=payload.dataset_version,
            dataset_provenance={
                "dataset_id": manifest.dataset_id, "dataset_sha256": manifest.dataset_sha256,
                "source_file_hashes": manifest.source_file_hashes,
                "source_file_hash_status": manifest.source_file_hash_status,
            },
        )
    except (RuntimeError, TrainingError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/training/classifier", status_code=202)
async def train_classifier(payload: ClassifierTrainingRequest, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = hybrid_ai_ml_engine.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Feature 9 administrator configuration is required: " + "; ".join(errors))
    manifests = db.query(AiMlDatasetRegistry).filter(
        AiMlDatasetRegistry.dataset_version.in_(payload.dataset_versions),
    ).all()
    manifests_by_version = {item.dataset_version: item for item in manifests}
    missing_manifests = sorted(set(payload.dataset_versions) - set(manifests_by_version))
    if missing_manifests:
        raise HTTPException(status_code=409, detail=f"Dataset registration is required for: {', '.join(missing_manifests)}.")
    invalid_manifests = sorted(
        version for version, item in manifests_by_version.items()
        if item.validation_state != "VALIDATED" or not (item.label_schema or {}).get("labels")
        or (item.label_schema or {}).get("ground_truth_available") is False
    )
    if invalid_manifests:
        raise HTTPException(status_code=409, detail=f"Dataset validation is not complete for: {', '.join(invalid_manifests)}.")
    rows_db = db.query(AiMlLabelledRecord).filter(AiMlLabelledRecord.dataset_version.in_(payload.dataset_versions)).order_by(
        AiMlLabelledRecord.capture_id, AiMlLabelledRecord.flow_id,
    ).limit(configuration.maximum_training_observations + 1).all()
    identities = [(row.capture_id, row.flow_id) for row in rows_db]
    if len(identities) != len(set(identities)):
        raise HTTPException(status_code=409, detail="Selected dataset versions contain duplicate capture/flow records; select non-overlapping versions before training.")
    rows = [{"capture_id": row.capture_id, "flow_id": row.flow_id, "label": row.label,
             "vector": row.feature_vector} for row in rows_db]
    if not rows:
        raise HTTPException(status_code=409, detail="DATASET_NOT_CONFIGURED: no independently labelled Feature 2 records exist for these dataset versions.")
    if len(rows) > configuration.maximum_training_observations:
        raise HTTPException(status_code=413, detail=f"Selected labelled data exceeds maximum_training_observations={configuration.maximum_training_observations}.")
    try:
        quality = validate_training_rows(rows, require_labels=True)
        for version, manifest in manifests_by_version.items():
            version_rows = [{"capture_id": source.capture_id, "flow_id": source.flow_id,
                             "label": source.label, "vector": source.feature_vector}
                            for source in rows_db if source.dataset_version == version]
            if canonical_dataset_sha256(version_rows) != manifest.dataset_sha256:
                raise HTTPException(status_code=409, detail=f"Registered dataset {version} content hash no longer matches persisted labels/features.")
    except TrainingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    dataset_version = ",".join(payload.dataset_versions)
    try:
        return await hybrid_ai_ml_engine.create_training_job(
            model_type="RANDOM_FOREST", requested_by=user.email,
            request=payload.model_dump(mode="json"), rows=rows,
            dataset_version=dataset_version, requested_model_version=payload.model_version,
            dataset_provenance={
                "dataset_ids": [manifests_by_version[value].dataset_id for value in payload.dataset_versions],
                "dataset_hashes": {value: manifests_by_version[value].dataset_sha256 for value in payload.dataset_versions},
                "source_file_hashes": [file_hash for value in payload.dataset_versions
                                        for file_hash in manifests_by_version[value].source_file_hashes],
                "source_file_hash_status": "MIXED_OR_UNVERIFIED_ADMIN_ATTESTATIONS",
                "data_quality": quality,
            },
        )
    except (RuntimeError, TrainingError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/training/{job_id}/cancel")
async def cancel_training(job_id: str, payload: CancelTrainingRequest, _: User = Depends(require_admin)):
    try:
        return await hybrid_ai_ml_engine.cancel_training_job(job_id, reason=payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/models/{model_id}/promote")
def promote_model(model_id: str, user: User = Depends(require_admin)):
    try:
        return hybrid_ai_ml_engine.promote_model(model_id, activated_by=user.email)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/models/{model_id}/reject")
def reject_model(model_id: str, payload: RejectModelRequest, user: User = Depends(require_admin)):
    try:
        return hybrid_ai_ml_engine.reject_model(model_id, rejected_by=user.email, reason=payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/models/{model_id}/rollback")
def rollback_model(model_id: str, user: User = Depends(require_admin)):
    try:
        return hybrid_ai_ml_engine.rollback_model(model_id, rolled_back_by=user.email)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/models/{model_id}/lifecycle")
def model_lifecycle(model_id: str, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.get(AiMlModelRegistry, model_id) is None:
        raise HTTPException(status_code=404, detail="Model was not found.")
    return {"items": hybrid_ai_ml_engine.list_model_lifecycle(model_id)}


@router.get("/assessments")
def assessments(
    limit: int = Query(100, ge=1, le=500),
    source_type: str | None = Query(None, pattern="^(LIVE_SENSOR|PCAP_REPLAY|HISTORICAL_CAPTURE)$"),
    capture_id: str | None = Query(None, min_length=1, max_length=64),
    _: User = Depends(get_current_user),
):
    return {"items": hybrid_ai_ml_engine.list_assessments(limit=limit, source_type=source_type, capture_id=capture_id)}


@router.post("/captures/{capture_id}/analyze")
async def analyze_capture(capture_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)):
    capture = db.get(TrafficCapture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    if capture.status != "COMPLETED":
        raise HTTPException(status_code=409, detail="Historical Feature 9 analysis requires a COMPLETED capture.")
    records = [item["feature_record"] for item in (capture.flow_summaries or [])
               if isinstance(item, dict) and isinstance(item.get("feature_record"), dict)]
    if not records:
        raise HTTPException(status_code=409, detail="WAITING_FOR_FEATURES: this capture has no retained Feature 2 records.")
    if capture.packet_metadata_truncated or capture.flow_count != len(records):
        raise HTTPException(status_code=409, detail="Historical analysis requires complete, non-truncated Feature 2 records.")
    result = await hybrid_ai_ml_engine.analyze_historical_records(capture_id=capture_id, records=records)
    if result["status"] != "COMPLETED":
        raise HTTPException(status_code=409, detail=result["status"])
    return result

