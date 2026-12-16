"""Authenticated Feature 9 configuration, dataset, training, and inference APIs."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.ai_ml import AiMlLabelledRecord
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.ai_ml import (
    AiMlConfigurationPayload, AnomalyTrainingRequest, CancelTrainingRequest,
    ClassifierTrainingRequest, LabelledDatasetRequest,
)
from app.services.unidirectional.ai_ml_engine import hybrid_ai_ml_engine
from app.services.unidirectional.feature_vectors import FeatureVectorError, build_feature_vector
from app.services.unidirectional.model_training import TrainingError


router = APIRouter()
require_admin = require_role({"admin"})


@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return hybrid_ai_ml_engine.status()


@router.get("/configuration")
def get_configuration(_: User = Depends(require_admin)):
    configuration, version, errors = hybrid_ai_ml_engine.load_configuration()
    return {
        "state": "CONFIGURED" if configuration else "INVALID" if version is not None else "UNCONFIGURED",
        "configured": version is not None,
        "configuration_valid": configuration is not None,
        "configuration_version": version,
        "configuration": configuration.model_dump(mode="json") if configuration else None,
        "errors": errors,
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
            if record.get("simulated") is True or str(record.get("origin") or "").lower() in {"demo", "sih_demo", "attack_simulator", "sih_benchmark"}:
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
            "weak_labels_used": False}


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
            try:
                vector = build_feature_vector(record, capture_id=capture_id, source_type="HISTORICAL_CAPTURE")
            except FeatureVectorError as exc:
                raise HTTPException(status_code=422, detail=f"Capture {capture_id} contains an invalid Feature 2 record: {exc}") from exc
            rows.append({"capture_id": capture_id, "flow_id": vector["flow_id"], "vector": vector})
    if len(rows) > configuration.maximum_training_observations:
        raise HTTPException(status_code=413, detail=f"Selected baseline exceeds maximum_training_observations={configuration.maximum_training_observations}.")
    try:
        return await hybrid_ai_ml_engine.create_training_job(
            model_type="ISOLATION_FOREST", requested_by=user.email,
            request=payload.model_dump(mode="json"), rows=rows,
            baseline_description=payload.baseline_description, dataset_version=payload.dataset_version,
        )
    except (RuntimeError, TrainingError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/training/classifier", status_code=202)
async def train_classifier(payload: ClassifierTrainingRequest, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    configuration, _, errors = hybrid_ai_ml_engine.load_configuration()
    if configuration is None:
        raise HTTPException(status_code=409, detail="Feature 9 administrator configuration is required: " + "; ".join(errors))
    rows_db = db.query(AiMlLabelledRecord).filter(AiMlLabelledRecord.dataset_version.in_(payload.dataset_versions)).limit(configuration.maximum_training_observations + 1).all()
    identities = [(row.capture_id, row.flow_id) for row in rows_db]
    if len(identities) != len(set(identities)):
        raise HTTPException(status_code=409, detail="Selected dataset versions contain duplicate capture/flow records; select non-overlapping versions before training.")
    rows = [{"capture_id": row.capture_id, "flow_id": row.flow_id, "label": row.label,
             "vector": row.feature_vector} for row in rows_db]
    if not rows:
        raise HTTPException(status_code=409, detail="DATASET_NOT_CONFIGURED: no independently labelled Feature 2 records exist for these dataset versions.")
    if len(rows) > configuration.maximum_training_observations:
        raise HTTPException(status_code=413, detail=f"Selected labelled data exceeds maximum_training_observations={configuration.maximum_training_observations}.")
    dataset_version = ",".join(payload.dataset_versions)
    try:
        return await hybrid_ai_ml_engine.create_training_job(
            model_type="RANDOM_FOREST", requested_by=user.email,
            request=payload.model_dump(mode="json"), rows=rows,
            dataset_version=dataset_version, requested_model_version=payload.model_version,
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

