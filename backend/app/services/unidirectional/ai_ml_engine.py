"""Isolated, administrator-controlled hybrid AI/ML lifecycle for SIH26145."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import desc

from app.db.session import SessionLocal
from app.models.ai_ml import AiMlAssessment, AiMlConfiguration, AiMlLabelledRecord, AiMlModelRegistry, AiMlTrainingJob
from app.schemas.ai_ml import AiMlConfigurationPayload
from app.services.unidirectional.feature_vectors import FEATURE_SCHEMA_VERSION, FeatureVectorError, build_feature_vector
from app.services.unidirectional.model_inference import ArtifactError, infer, validate_artifact
from app.services.unidirectional.model_training import TrainingCancelled, TrainingError, train_model
from app.services.websocket_manager import ws_manager

ALLOWED_SOURCES = {"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"}
SIMULATED_ORIGINS = {"demo", "sih_demo", "sih_benchmark", "attack_simulator", "simulation"}


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


class HybridAiMlEngine:
    def __init__(self, *, artifact_root: str | Path | None = None) -> None:
        self.artifact_root = Path(artifact_root) if artifact_root else Path(__file__).resolve().parents[3] / "data" / "sih26145_ai_ml" / "models"
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue[dict[str, Any]] | None = None
        self._worker_task: asyncio.Task | None = None
        self._active_sources: dict[tuple[str, str], str | None] = {}
        self._broadcaster = ws_manager.broadcast_json
        self._artifact_cache: OrderedDict[str, tuple[dict[str, Any], dict[str, Any]]] = OrderedDict()
        self._artifact_lock = threading.Lock()
        self._detector_evidence: OrderedDict[tuple[str, str, str], list[dict[str, Any]]] = OrderedDict()
        self._last_alert_times: dict[tuple[str, str, str, str], float] = {}
        self._training_task: asyncio.Task | None = None
        self._training_job_id: str | None = None
        self._training_tasks: dict[str, asyncio.Task] = {}
        self._training_cancel_events: dict[str, threading.Event] = {}
        self._pending_assessments: list[dict[str, Any]] = []
        self._metrics = {
            "vectors_submitted": 0, "vectors_processed": 0, "queue_drops": 0,
            "processing_errors": 0, "queue_depth_peak": 0,
            "inference_latency_total_ms": 0.0, "inference_latency_max_ms": 0.0,
            "model_load_count": 0, "model_load_latency_total_ms": 0.0,
            "model_load_latency_max_ms": 0.0,
            "last_inference_at": None, "last_error": None,
        }

    def set_broadcaster(self, broadcaster) -> None:
        self._broadcaster = broadcaster

    @staticmethod
    def load_configuration() -> tuple[AiMlConfigurationPayload | None, int | None, list[str]]:
        db = SessionLocal()
        try:
            row = db.get(AiMlConfiguration, 1)
            if row is None:
                return None, None, ["Feature 9 configuration has not been saved by an administrator."]
            try:
                return AiMlConfigurationPayload.model_validate(row.payload), row.version, []
            except ValidationError as exc:
                errors = [
                    f"{'.'.join(str(part) for part in item.get('loc', ())) or 'configuration'}: {item['msg']}"
                    for item in exc.errors()
                ]
                return None, row.version, errors
        except Exception as exc:
            return None, None, [f"Feature 9 configuration storage is unavailable: {type(exc).__name__}: {exc}"]
        finally:
            db.close()

    @staticmethod
    def persist_configuration(payload: AiMlConfigurationPayload, *, updated_by: str) -> int:
        db = SessionLocal()
        try:
            row = db.get(AiMlConfiguration, 1)
            version = row.version + 1 if row else 1
            values = payload.model_dump(mode="json")
            if row is None:
                db.add(AiMlConfiguration(id=1, version=version, payload=values, updated_by=updated_by))
            else:
                row.version = version
                row.payload = values
                row.updated_by = updated_by
                row.updated_at = _utcnow_naive()
            db.commit()
            return version
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _active_model_rows(self, db, configuration: dict[str, Any]) -> list[AiMlModelRegistry]:
        return db.query(AiMlModelRegistry).filter(
            AiMlModelRegistry.status == "ACTIVE",
            AiMlModelRegistry.model_type.in_(configuration.get("enabled_model_types", [])),
        ).order_by(AiMlModelRegistry.created_at.desc()).all()

    def status(self) -> dict[str, Any]:
        configuration, version, errors = self.load_configuration()
        db = SessionLocal()
        try:
            config = configuration.model_dump(mode="json") if configuration else {}
            models = db.query(AiMlModelRegistry).order_by(AiMlModelRegistry.created_at.desc()).limit(100).all()
            active = [row for row in models if row.status == "ACTIVE"]
            enabled_active = [row for row in active if row.model_type in config.get("enabled_model_types", [])]
            if configuration is None:
                readiness = "MODEL_NOT_READY"
            elif not configuration.inference_enabled:
                readiness = "INFERENCE_DISABLED"
            elif not enabled_active:
                readiness = "MODEL_NOT_READY"
            elif any(row.model_type == "RANDOM_FOREST" and row.metadata_json.get("validation_status") != "CAPTURE_HOLDOUT_EVALUATED" for row in enabled_active):
                readiness = "MODEL_NOT_VALIDATED"
            else:
                readiness = "READY"
            active_workers = int(bool(self._worker_task and not self._worker_task.done()))
            queue_depth = self._queue.qsize() if self._queue is not None else 0
            return {
                "engine": "Hybrid AI/ML Threat Detection Engine", "feature": 9,
                "readiness": readiness, "configuration_state": "CONFIGURED" if configuration else "UNCONFIGURED",
                "configuration_version": version, "configuration_errors": errors,
                "inference_enabled": bool(configuration and configuration.inference_enabled),
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "input_feature_schema_version": "1.0",
                "model_registry_count": len(models), "active_model_count": len(active),
                "enabled_active_models": [self._model_public(row) for row in enabled_active],
                "source_status": {"active_sources": [
                    {"source_type": source, "source_run_id": run_id}
                    for (source, run_id) in self._active_sources
                ], "active_worker_count": active_workers},
                "streaming": {**self._metrics, "queue_depth": queue_depth,
                              "maximum_queue_size": configuration.maximum_queue_size if configuration else None},
                "score_semantics": {
                    "calibration_status": "CALIBRATION_UNAVAILABLE",
                    "confidence_score": None,
                    "detail": "Anomaly scores and classifier vote fractions are raw model outputs, not probabilities.",
                },
                "rule_evidence": "Features 3–8 remain separate detector evidence and are correlated only by matching source, capture, flow, and timestamp.",
            }
        finally:
            db.close()

    @staticmethod
    def _model_public(row: AiMlModelRegistry) -> dict[str, Any]:
        metadata = row.metadata_json or {}
        return {
            "model_id": row.model_id, "model_type": row.model_type,
            "model_version": row.model_version, "status": row.status,
            "dataset_version": row.dataset_version,
            "feature_schema_version": row.feature_schema_version,
            "validation_status": metadata.get("validation_status"),
            "trained_at": metadata.get("trained_at"), "activated_at": row.activated_at.isoformat() + "Z" if row.activated_at else None,
            "training_duration_seconds": metadata.get("training_duration_seconds"),
            "artifact_sha256": row.artifact_sha256, "artifact_size_bytes": row.artifact_size_bytes,
            "training_data": metadata.get("training_data"), "evaluation": metadata.get("evaluation"),
            "class_distribution": metadata.get("class_distribution"),
            "classes_trained": metadata.get("classes_trained"),
            "required_sih26145_threat_classes": metadata.get("required_sih26145_threat_classes"),
            "classes_not_trained": metadata.get("classes_not_trained"),
            "classes_missing_from_test": metadata.get("classes_missing_from_test"),
            "calibration_status": metadata.get("calibration_status"),
            "confidence_score_available": metadata.get("confidence_score_available", False),
            "explanation_method": metadata.get("explanation_method"),
            "feature_importance": metadata.get("feature_importance"),
        }

    def list_models(self, limit: int = 100) -> list[dict[str, Any]]:
        db = SessionLocal()
        try:
            rows = db.query(AiMlModelRegistry).order_by(AiMlModelRegistry.created_at.desc()).limit(limit).all()
            return [self._model_public(row) for row in rows]
        finally:
            db.close()

    def list_jobs(self, limit: int = 100) -> list[dict[str, Any]]:
        db = SessionLocal()
        try:
            rows = db.query(AiMlTrainingJob).order_by(AiMlTrainingJob.created_at.desc()).limit(limit).all()
            return [{
                "job_id": row.job_id, "model_type": row.model_type, "status": row.status,
                "requested_by": row.requested_by, "request": row.request_json,
                "result": row.result_json, "error": row.error,
                "created_at": row.created_at.isoformat() + "Z",
                "started_at": row.started_at.isoformat() + "Z" if row.started_at else None,
                "completed_at": row.completed_at.isoformat() + "Z" if row.completed_at else None,
            } for row in rows]
        finally:
            db.close()

    def list_datasets(self, limit: int = 100) -> list[dict[str, Any]]:
        from sqlalchemy import func
        db = SessionLocal()
        try:
            rows = db.query(
                AiMlLabelledRecord.dataset_version, AiMlLabelledRecord.label,
                AiMlLabelledRecord.capture_id, func.count(AiMlLabelledRecord.id),
            ).group_by(AiMlLabelledRecord.dataset_version, AiMlLabelledRecord.label,
                       AiMlLabelledRecord.capture_id).order_by(AiMlLabelledRecord.dataset_version.desc()).limit(10_000).all()
            grouped: dict[str, dict[str, Any]] = {}
            for version, label, capture, count in rows:
                item = grouped.setdefault(version, {"dataset_version": version, "record_count": 0,
                                                     "capture_ids": set(), "class_distribution": {}})
                item["record_count"] += int(count)
                item["capture_ids"].add(capture)
                item["class_distribution"][label] = item["class_distribution"].get(label, 0) + 1
            return [{**item, "capture_ids": sorted(item["capture_ids"])} for item in list(grouped.values())[:limit]]
        finally:
            db.close()

    def list_assessments(self, *, limit: int = 100, source_type: str | None = None, capture_id: str | None = None) -> list[dict[str, Any]]:
        db = SessionLocal()
        try:
            query = db.query(AiMlAssessment)
            if source_type:
                query = query.filter(AiMlAssessment.source_type == source_type)
            if capture_id:
                query = query.filter(AiMlAssessment.capture_id == capture_id)
            rows = query.order_by(desc(AiMlAssessment.created_at)).limit(limit).all()
            return [row.result_json for row in rows]
        finally:
            db.close()

    def _ensure_worker(self, config: AiMlConfigurationPayload) -> None:
        self._loop = asyncio.get_running_loop()
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=config.maximum_queue_size)
        elif self._queue.maxsize != config.maximum_queue_size:
            if not self._queue.empty():
                raise RuntimeError("Wait for queued inference to drain before changing maximum_queue_size.")
            self._queue = asyncio.Queue(maxsize=config.maximum_queue_size)
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._worker(), name="sih26145-ai-ml-inference")

    async def start_source(self, source_type: str, *, source_run_id: str, capture_id: str | None = None) -> dict[str, Any]:
        source_type = str(source_type).upper()
        if source_type not in ALLOWED_SOURCES:
            return {"started": False, "reason": f"Unsupported source type {source_type!r}.", "source_type": source_type}
        config, version, errors = self.load_configuration()
        if config is None or version is None:
            return {"started": False, "reason": "; ".join(errors), "source_type": source_type}
        if not config.inference_enabled:
            return {"started": False, "reason": "Feature 9 inference is disabled in administrator configuration.", "source_type": source_type}
        db = SessionLocal()
        try:
            active = self._active_model_rows(db, config.model_dump(mode="json"))
            if not active:
                return {"started": False, "reason": "No promoted model is enabled for inference.", "source_type": source_type}
        finally:
            db.close()
        key = (source_type, str(source_run_id))
        if key in self._active_sources:
            return {"started": False, "reason": "Feature 9 already processes this source run.", "source_type": source_type}
        try:
            self._ensure_worker(config)
        except RuntimeError as exc:
            return {"started": False, "reason": str(exc), "source_type": source_type}
        self._active_sources[key] = capture_id
        return {"started": True, "source_type": source_type, "source_run_id": str(source_run_id),
                "capture_id": capture_id, "configuration_version": version,
                "queue_capacity": config.maximum_queue_size}

    def _make_item(self, feature_record: dict[str, Any], *, source_type: str, source_run_id: str,
                   capture_id: str | None) -> dict[str, Any]:
        if feature_record.get("simulated") is True or str(feature_record.get("origin") or "").lower() in SIMULATED_ORIGINS:
            raise FeatureVectorError("SIMULATED_INPUT_REJECTED", "Simulated or demo feature records are excluded from SIH Feature 9.")
        vector = build_feature_vector(feature_record, capture_id=capture_id, source_type=source_type)
        vector["source_type"] = source_type
        if not vector.get("capture_id"):
            vector["capture_id"] = capture_id
        return {"vector": vector, "source_type": source_type, "source_run_id": str(source_run_id),
                "capture_id": capture_id or vector.get("capture_id")}

    def _enqueue(self, item: dict[str, Any]) -> bool:
        queue = self._queue
        if queue is None or (item["source_type"], item["source_run_id"]) not in self._active_sources:
            return False
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            self._metrics["queue_drops"] += 1
            return False
        self._metrics["vectors_submitted"] += 1
        self._metrics["queue_depth_peak"] = max(self._metrics["queue_depth_peak"], queue.qsize())
        return True

    async def submit_record(self, feature_record: dict[str, Any], *, source_type: str,
                            source_run_id: str, capture_id: str | None = None,
                            wait_for_capacity: bool = False) -> bool:
        source_type = str(source_type).upper()
        if source_type not in ALLOWED_SOURCES:
            return False
        try:
            item = self._make_item(feature_record, source_type=source_type,
                                   source_run_id=source_run_id, capture_id=capture_id)
        except FeatureVectorError as exc:
            self._metrics["processing_errors"] += 1
            self._metrics["last_error"] = f"{exc.code}: {exc}"
            return False
        if wait_for_capacity:
            queue = self._queue
            if queue is None or (source_type, str(source_run_id)) not in self._active_sources:
                return False
            await queue.put(item)
            self._metrics["vectors_submitted"] += 1
            self._metrics["queue_depth_peak"] = max(self._metrics["queue_depth_peak"], queue.qsize())
            return True
        return self._enqueue(item)

    def submit_record_threadsafe(self, feature_record: dict[str, Any], *, source_type: str,
                                 source_run_id: str, capture_id: str | None = None) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            item = self._make_item(feature_record, source_type=str(source_type).upper(),
                                   source_run_id=source_run_id, capture_id=capture_id)
        except FeatureVectorError as exc:
            self._metrics["processing_errors"] += 1
            self._metrics["last_error"] = f"{exc.code}: {exc}"
            return
        loop.call_soon_threadsafe(self._enqueue, item)

    async def _worker(self) -> None:
        assert self._queue is not None
        while self._active_sources or not self._queue.empty():
            try:
                item = await asyncio.wait_for(self._queue.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            batch = [item]
            configuration, _, _ = self.load_configuration()
            batch_limit = configuration.inference_batch_size if configuration else 1
            while len(batch) < batch_limit:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            previous_count = self._metrics["vectors_processed"]
            try:
                results = await asyncio.to_thread(self._infer_batch, batch)
                self._metrics["vectors_processed"] += len(batch)
                for result in results:
                    self._metrics["inference_latency_total_ms"] += float(result.get("inference_latency_ms") or 0.0)
                    self._metrics["inference_latency_max_ms"] = max(self._metrics["inference_latency_max_ms"], float(result.get("inference_latency_ms") or 0.0))
                    self._metrics["last_inference_at"] = datetime.now(timezone.utc).isoformat()
                    self._pending_assessments.append(result)
                    if result.get("alert_published"):
                        await self._broadcast_assessment(result)
                config, _, _ = self.load_configuration()
                crossed_interval = config and (
                    self._metrics["vectors_processed"] // config.metrics_publish_interval_vectors
                    > previous_count // config.metrics_publish_interval_vectors
                )
                if crossed_interval and self._pending_assessments:
                    await self._flush_assessments()
            except Exception as exc:
                self._metrics["processing_errors"] += 1
                self._metrics["last_error"] = f"{type(exc).__name__}: {exc}"[:500]
            finally:
                for _ in batch:
                    self._queue.task_done()
        self._worker_task = None

    def _infer_batch(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for item in items:
            results.extend(self._infer_item(item))
        return results

    def _cached_artifact(self, row: AiMlModelRegistry) -> tuple[dict[str, Any], dict[str, Any]]:
        with self._artifact_lock:
            cached = self._artifact_cache.get(row.model_id)
            if cached:
                self._artifact_cache.move_to_end(row.model_id)
                return cached
        load_started = time.perf_counter()
        root = self.artifact_root.resolve()
        path = (root / row.artifact_path).resolve()
        if not path.is_relative_to(root):
            raise ArtifactError("Registered model path escapes the Feature 9 artifact directory")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row.artifact_sha256:
            raise ArtifactError("Model artifact checksum does not match its registry entry")
        artifact = json.loads(raw.decode("utf-8"))
        validate_artifact(artifact, model_type=row.model_type, model_id=row.model_id)
        cached = (artifact, row.metadata_json)
        load_duration_ms = max(0.0, (time.perf_counter() - load_started) * 1000.0)
        self._metrics["model_load_count"] += 1
        self._metrics["model_load_latency_total_ms"] += load_duration_ms
        self._metrics["model_load_latency_max_ms"] = max(self._metrics["model_load_latency_max_ms"], load_duration_ms)
        with self._artifact_lock:
            self._artifact_cache[row.model_id] = cached
            while len(self._artifact_cache) > 100:
                self._artifact_cache.popitem(last=False)
        return cached

    def _matching_evidence(self, source_type: str, capture_id: str | None, flow_id: str,
                           observed_timestamp: str | None, correlation_window: int) -> list[dict[str, Any]]:
        key = (source_type, str(capture_id or ""), str(flow_id))
        events = self._detector_evidence.get(key, [])
        current_time = _parse_time(observed_timestamp)
        if current_time is None:
            return []
        matched: list[dict[str, Any]] = []
        for event in events:
            event_time = _parse_time(event.get("timestamp"))
            if event_time is None or abs((current_time - event_time).total_seconds()) > correlation_window:
                continue
            matched.append(event)
        return matched

    def _infer_item(self, item: dict[str, Any]) -> list[dict[str, Any]]:
        configuration, _, errors = self.load_configuration()
        if configuration is None or not configuration.inference_enabled:
            return []
        db = SessionLocal()
        try:
            models = self._active_model_rows(db, configuration.model_dump(mode="json"))
            results: list[dict[str, Any]] = []
            for row in models:
                try:
                    artifact, metadata = self._cached_artifact(row)
                    result = infer(artifact, metadata, item["vector"], configuration.model_dump(mode="json"))
                except (OSError, ValueError, TypeError, ArtifactError, json.JSONDecodeError) as exc:
                    self._metrics["processing_errors"] += 1
                    self._metrics["last_error"] = f"{type(exc).__name__}: {exc}"[:500]
                    continue
                result["assessment_id"] = uuid.uuid4().hex
                result["incident_id"] = None
                result["alert_published"] = False
                result["alert_suppression_reason"] = None
                if result.get("threat_class"):
                    key = (item["source_type"], str(item.get("capture_id") or ""), row.model_id, result["threat_class"])
                    now = time.monotonic()
                    previous = self._last_alert_times.get(key)
                    cooldown = configuration.alert_cooldown_seconds
                    if previous is None or cooldown == 0 or now - previous >= cooldown:
                        result["alert_published"] = True
                        result["incident_id"] = result["assessment_id"]
                        self._last_alert_times[key] = now
                    else:
                        result["alert_suppression_reason"] = "Same source, capture, model, and threat category remain inside the administrator configured alert cooldown."
                if len(self._last_alert_times) > 20_000:
                    cutoff = time.monotonic() - 86_400
                    self._last_alert_times = {key: value for key, value in self._last_alert_times.items() if value >= cutoff}
                result["source_run_id"] = item["source_run_id"]
                result["contributing_detector_evidence"] = self._matching_evidence(
                    item["source_type"], item.get("capture_id"), result["flow_id"],
                    result.get("timestamp"), configuration.evidence_correlation_window_seconds,
                )
                result["evidence"] = result["contributing_detector_evidence"]
                db.add(AiMlAssessment(
                    assessment_id=result["assessment_id"], model_id=row.model_id,
                    model_version=row.model_version, source_type=item["source_type"],
                    source_run_id=item["source_run_id"], capture_id=item.get("capture_id"),
                    flow_id=result["flow_id"], threat_class=result.get("threat_class"), result_json=result,
                ))
                results.append(result)
            if results:
                db.commit()
                self._prune_assessments(db, configuration.assessment_retention)
            return results
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _prune_assessments(db, retention: int) -> None:
        ids = [row[0] for row in db.query(AiMlAssessment.assessment_id)
               .order_by(AiMlAssessment.created_at.desc()).offset(retention).all()]
        if ids:
            db.query(AiMlAssessment).filter(AiMlAssessment.assessment_id.in_(ids)).delete(synchronize_session=False)
            db.commit()

    async def _broadcast_assessment(self, result: dict[str, Any]) -> None:
        if self._broadcaster:
            await self._broadcaster({"channel": "ai_ml_assessment", "type": "ai_ml_assessment", "payload": result})

    async def _flush_assessments(self) -> None:
        if not self._pending_assessments:
            return
        batch = self._pending_assessments[:]
        self._pending_assessments.clear()
        if self._broadcaster:
            await self._broadcaster({"channel": "ai_ml_assessment_batch", "type": "ai_ml_assessment_batch", "payload": {"items": batch}})

    async def stop_source(self, source_type: str, *, source_run_id: str | None = None) -> None:
        source_type = str(source_type).upper()
        keys = [key for key in self._active_sources if key[0] == source_type and (source_run_id is None or key[1] == source_run_id)]
        for key in keys:
            self._active_sources.pop(key, None)
        if self._queue is not None and not self._active_sources:
            await self._queue.join()
            await self._flush_assessments()
            if self._worker_task and not self._worker_task.done():
                self._worker_task.cancel()
                await asyncio.gather(self._worker_task, return_exceptions=True)
            self._worker_task = None

    async def shutdown(self) -> None:
        for source_type, run_id in list(self._active_sources):
            await self.stop_source(source_type, source_run_id=run_id)
        for job_id, task in list(self._training_tasks.items()):
            if not task.done() and job_id in self._training_cancel_events:
                self._training_cancel_events[job_id].set()
        if self._training_tasks:
            await asyncio.gather(*self._training_tasks.values(), return_exceptions=True)
        self._training_tasks.clear()
        self._training_cancel_events.clear()

    def _save_artifact(self, model_id: str, artifact: dict[str, Any], maximum_bytes: int) -> tuple[str, str, int]:
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(artifact, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > maximum_bytes:
            raise ValueError(f"Model artifact size {len(raw)} exceeds configured maximum_model_artifact_bytes={maximum_bytes}.")
        filename = f"{model_id}.json"
        temporary = self.artifact_root / f".{filename}.{uuid.uuid4().hex}.tmp"
        target = self.artifact_root / filename
        with temporary.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        validate_artifact(artifact, model_type=artifact["model_type"], model_id=model_id)
        return filename, hashlib.sha256(raw).hexdigest(), len(raw)

    async def create_training_job(self, *, model_type: str, requested_by: str, request: dict[str, Any],
                                  rows: list[dict[str, Any]], baseline_description: str | None = None,
                                  dataset_version: str, requested_model_version: str | None = None) -> dict[str, Any]:
        if self._training_task and not self._training_task.done():
            raise RuntimeError("A Feature 9 training job is already running; cancel or wait for it before starting another.")
        config, config_version, errors = self.load_configuration()
        if config is None:
            raise RuntimeError("Administrator Feature 9 configuration is required before training: " + "; ".join(errors))
        if model_type not in config.enabled_model_types:
            raise RuntimeError(f"{model_type} is not enabled in administrator configuration.")
        job_id = uuid.uuid4().hex
        cancel_event = threading.Event()
        self._training_cancel_events[job_id] = cancel_event
        db = SessionLocal()
        try:
            db.add(AiMlTrainingJob(job_id=job_id, model_type=model_type, status="QUEUED",
                                   requested_by=requested_by, request_json={**request, "configuration_version": config_version},
                                   created_at=_utcnow_naive()))
            db.commit()
        finally:
            db.close()

        async def run_job() -> None:
            db_job = SessionLocal()
            try:
                row = db_job.get(AiMlTrainingJob, job_id)
                if row is None:
                    return
                row.status = "RUNNING"
                row.started_at = _utcnow_naive()
                db_job.commit()
            finally:
                db_job.close()
            try:
                training_started = time.perf_counter()
                artifact, metadata = await asyncio.to_thread(
                    train_model, model_type=model_type, rows=rows,
                    configuration=config.model_dump(mode="json"), dataset_version=dataset_version,
                    baseline_description=baseline_description,
                    requested_model_version=requested_model_version,
                    cancel_event=cancel_event,
                )
                metadata["training_duration_seconds"] = max(0.0, time.perf_counter() - training_started)
                if cancel_event.is_set():
                    raise TrainingCancelled("Training cancelled by administrator before artifact persistence.")
                model_id = metadata["model_id"]
                filename, checksum, size = await asyncio.to_thread(
                    self._save_artifact, model_id, artifact, config.maximum_model_artifact_bytes,
                )
                if cancel_event.is_set():
                    (self.artifact_root / filename).unlink(missing_ok=True)
                    raise TrainingCancelled("Training cancelled by administrator before model registration.")
                db = SessionLocal()
                try:
                    status = "TRAINED_REVIEW" if metadata.get("validation_status") in {"BASELINE_REVIEWED", "CAPTURE_HOLDOUT_EVALUATED"} else "VALIDATION_INCOMPLETE"
                    db.add(AiMlModelRegistry(
                        model_id=model_id, model_type=model_type, model_version=metadata["model_version"],
                        status=status, dataset_version=dataset_version,
                        feature_schema_version=FEATURE_SCHEMA_VERSION, artifact_path=filename,
                        artifact_sha256=checksum, artifact_size_bytes=size, metadata_json=metadata,
                    ))
                    job = db.get(AiMlTrainingJob, job_id)
                    if job:
                        job.status = "COMPLETED"
                        job.completed_at = _utcnow_naive()
                        job.result_json = {"model_id": model_id, "model_version": metadata["model_version"],
                                           "validation_status": metadata.get("validation_status"),
                                           "training_data": metadata.get("training_data"),
                                           "evaluation": metadata.get("evaluation"),
                                           "training_duration_seconds": metadata.get("training_duration_seconds"),
                                           "artifact_sha256": checksum, "artifact_size_bytes": size}
                    db.commit()
                    self._prune_models(db, config.model_retention)
                finally:
                    db.close()
            except TrainingCancelled as exc:
                db = SessionLocal()
                try:
                    job = db.get(AiMlTrainingJob, job_id)
                    if job:
                        job.status = "CANCELLED"
                        job.completed_at = _utcnow_naive()
                        job.error = str(exc)[:1000]
                        db.commit()
                finally:
                    db.close()
            except asyncio.CancelledError:
                db = SessionLocal()
                try:
                    job = db.get(AiMlTrainingJob, job_id)
                    if job:
                        job.status = "CANCELLED"
                        job.completed_at = _utcnow_naive()
                        job.error = "Cancelled by an administrator; no model was promoted."
                        db.commit()
                finally:
                    db.close()
                raise
            except Exception as exc:
                db = SessionLocal()
                try:
                    job = db.get(AiMlTrainingJob, job_id)
                    if job:
                        job.status = "FAILED"
                        job.completed_at = _utcnow_naive()
                        job.error = f"{type(exc).__name__}: {exc}"[:1000]
                        db.commit()
                finally:
                    db.close()
            finally:
                self._training_tasks.pop(job_id, None)
                self._training_cancel_events.pop(job_id, None)
                if self._training_job_id == job_id:
                    self._training_job_id = None
                    self._training_task = None

        task = asyncio.create_task(run_job(), name=f"sih26145-ai-ml-train-{job_id}")
        self._training_task = task
        self._training_job_id = job_id
        self._training_tasks[job_id] = task
        return {"job_id": job_id, "model_type": model_type, "status": "QUEUED"}

    def _prune_models(self, db, retention: int) -> None:
        for model_type in ("ISOLATION_FOREST", "RANDOM_FOREST"):
            rows = db.query(AiMlModelRegistry).filter(AiMlModelRegistry.model_type == model_type).order_by(AiMlModelRegistry.created_at.desc()).all()
            keep = 0
            for row in rows:
                if row.status == "ACTIVE":
                    continue
                keep += 1
                if keep <= retention:
                    continue
                # Registry history remains; artifact files are bounded by retention.
                root = self.artifact_root.resolve()
                path = (root / row.artifact_path).resolve()
                if path.is_relative_to(root):
                    path.unlink(missing_ok=True)
                row.status = "ARTIFACT_RETIRED"
            db.commit()

    async def cancel_training_job(self, job_id: str, *, reason: str) -> dict[str, Any]:
        task = self._training_tasks.get(job_id)
        if task is None or task.done():
            db = SessionLocal()
            try:
                row = db.get(AiMlTrainingJob, job_id)
                if row is None:
                    raise KeyError("Training job was not found")
                return {"job_id": job_id, "status": row.status, "cancelled": False}
            finally:
                db.close()
        cancel_event = self._training_cancel_events.get(job_id)
        if cancel_event is not None:
            cancel_event.set()
        await asyncio.gather(task, return_exceptions=True)
        db = SessionLocal()
        try:
            row = db.get(AiMlTrainingJob, job_id)
            if row:
                if row.status in {"QUEUED", "RUNNING"}:
                    row.status = "CANCELLED"
                    row.completed_at = _utcnow_naive()
                row.error = f"Cancelled by administrator: {reason}"[:1000]
                db.commit()
                self._training_tasks.pop(job_id, None)
                self._training_cancel_events.pop(job_id, None)
                return {"job_id": job_id, "status": row.status, "cancelled": row.status == "CANCELLED"}
            raise KeyError("Training job was not found")
        finally:
            db.close()

    def promote_model(self, model_id: str, *, activated_by: str) -> dict[str, Any]:
        db = SessionLocal()
        try:
            row = db.get(AiMlModelRegistry, model_id)
            if row is None:
                raise KeyError("Model was not found")
            validation_status = (row.metadata_json or {}).get("validation_status")
            if validation_status not in {"BASELINE_REVIEWED", "CAPTURE_HOLDOUT_EVALUATED"}:
                raise ValueError("Model cannot be promoted until its configured validation workflow completes.")
            config, _, errors = self.load_configuration()
            if config is None:
                raise ValueError("Valid administrator Feature 9 configuration is required before model promotion: " + "; ".join(errors))
            if row.model_type not in config.enabled_model_types:
                raise ValueError(f"{row.model_type} must be enabled in configuration before promotion.")
            root = self.artifact_root.resolve()
            path = (root / row.artifact_path).resolve()
            if not path.is_relative_to(root):
                raise ValueError("Registered model artifact path is invalid")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != row.artifact_sha256:
                raise ValueError("Model artifact checksum verification failed")
            artifact = json.loads(raw.decode("utf-8"))
            validate_artifact(artifact, model_type=row.model_type, model_id=row.model_id)
            for previous in db.query(AiMlModelRegistry).filter(
                AiMlModelRegistry.model_type == row.model_type, AiMlModelRegistry.status == "ACTIVE",
            ).all():
                previous.status = "SUPERSEDED"
            row.status = "ACTIVE"
            row.activated_at = _utcnow_naive()
            row.metadata_json = {**row.metadata_json, "activated_by": activated_by}
            db.commit()
            with self._artifact_lock:
                self._artifact_cache.pop(model_id, None)
            return self._model_public(row)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    async def analyze_historical_records(self, *, capture_id: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        run_id = f"historical-{capture_id}-{uuid.uuid4().hex[:12]}"
        started = await self.start_source("HISTORICAL_CAPTURE", source_run_id=run_id, capture_id=capture_id)
        if not started.get("started"):
            return {"status": started.get("reason") or "MODEL_NOT_READY", "source_type": "HISTORICAL_CAPTURE", "capture_id": capture_id, "submitted": 0, "results": []}
        submitted = 0
        for record in records:
            if await self.submit_record(record, source_type="HISTORICAL_CAPTURE", source_run_id=run_id,
                                        capture_id=capture_id, wait_for_capacity=True):
                submitted += 1
        await self.stop_source("HISTORICAL_CAPTURE", source_run_id=run_id)
        return {"status": "COMPLETED", "source_type": "HISTORICAL_CAPTURE", "source_run_id": run_id,
                "capture_id": capture_id, "feature_records_available": len(records), "submitted": submitted,
                "queue_drops": self._metrics["queue_drops"],
                "results": self.list_assessments(limit=min(max(submitted * 2, 1), 500), source_type="HISTORICAL_CAPTURE", capture_id=capture_id)}

    async def observe_detector_event(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else event.get("data")
        if not isinstance(payload, dict) or payload.get("simulated") is True:
            return
        origin = str(payload.get("origin") or "").lower()
        if origin in SIMULATED_ORIGINS:
            return
        source_type = str(payload.get("source_type") or payload.get("source") or "").upper()
        if source_type not in ALLOWED_SOURCES:
            return
        capture_id = payload.get("capture_id") or payload.get("source_run_id")
        timestamp = payload.get("timestamp")
        if not capture_id or not _parse_time(timestamp):
            return
        flows = payload.get("contributing_flow_ids") or payload.get("flow_ids") or [payload.get("flow_id")]
        if not isinstance(flows, list):
            return
        evidence = {"detector_id": payload.get("alert_id") or payload.get("incident_id"),
                    "detector": payload.get("detection_method") or payload.get("detector") or event.get("type"),
                    "threat_class": payload.get("threat_class"), "timestamp": timestamp,
                    "severity": payload.get("severity"), "evidence": payload.get("evidence")}
        for flow_id in flows:
            if not isinstance(flow_id, str) or not flow_id:
                continue
            key = (source_type, str(capture_id), flow_id)
            events = self._detector_evidence.setdefault(key, [])
            events.append(evidence)
            if len(events) > 20:
                del events[:-20]
            self._detector_evidence.move_to_end(key)
        while len(self._detector_evidence) > 5000:
            self._detector_evidence.popitem(last=False)
        await asyncio.to_thread(self._append_evidence_to_recent_assessments, source_type, str(capture_id), flows, evidence)

    @staticmethod
    def _append_evidence_to_recent_assessments(source_type: str, capture_id: str, flow_ids: list[Any], evidence: dict[str, Any]) -> None:
        db = SessionLocal()
        try:
            rows = db.query(AiMlAssessment).filter(
                AiMlAssessment.source_type == source_type, AiMlAssessment.capture_id == capture_id,
                AiMlAssessment.flow_id.in_([value for value in flow_ids if isinstance(value, str)]),
            ).order_by(AiMlAssessment.created_at.desc()).limit(500).all()
            event_time = _parse_time(evidence.get("timestamp"))
            configuration, _, _ = HybridAiMlEngine.load_configuration()
            window = configuration.evidence_correlation_window_seconds if configuration else 0
            changed = False
            for row in rows:
                result = dict(row.result_json or {})
                assessment_time = _parse_time(result.get("timestamp"))
                if event_time is None or assessment_time is None or abs((event_time - assessment_time).total_seconds()) > window:
                    continue
                current = list(result.get("contributing_detector_evidence") or [])
                if evidence not in current:
                    current.append(evidence)
                    result["contributing_detector_evidence"] = current
                    result["evidence"] = current
                    row.result_json = result
                    changed = True
            if changed:
                db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()


hybrid_ai_ml_engine = HybridAiMlEngine()
