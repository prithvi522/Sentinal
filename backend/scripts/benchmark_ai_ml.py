"""Benchmark Feature 9 against a completed, actual Feature 1 capture.

Example:
  python scripts/benchmark_ai_ml.py --capture-id <completed-capture-id

This command refuses incomplete captures and requires an enabled, promoted model.
It never creates synthetic traffic or starts a live sensor.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.db.session import SessionLocal
from app.models.ai_ml import AiMlAssessment, AiMlModelRegistry
from app.models.traffic_capture import TrafficCapture
from app.services.unidirectional.ai_ml_engine import HybridAiMlEngine


async def _run(capture_id: str) -> dict:
    db = SessionLocal()
    try:
        capture = db.get(TrafficCapture, capture_id)
        if capture is None:
            raise ValueError("Capture was not found.")
        if capture.status != "COMPLETED":
            raise ValueError("Benchmark requires a COMPLETED Feature 1 capture.")
        summaries = capture.flow_summaries or []
        records = [item["feature_record"] for item in summaries
                   if isinstance(item, dict) and isinstance(item.get("feature_record"), dict)]
        if not records or capture.packet_metadata_truncated or capture.flow_count != len(records):
            raise ValueError("Benchmark requires complete, non-truncated retained Feature 2 records.")
        active_models = db.query(AiMlModelRegistry).filter(AiMlModelRegistry.status == "ACTIVE").all()
        active_metadata = [row.metadata_json or {} for row in active_models]
        active_model_versions = [
            {"model_id": row.model_id, "model_type": row.model_type,
             "model_version": row.model_version, "artifact_size_bytes": row.artifact_size_bytes}
            for row in active_models
        ]
    finally:
        db.close()
    if not active_models:
        raise ValueError("No promoted Feature 9 model is active; benchmark cannot run.")

    engine = HybridAiMlEngine()
    before = dict(engine.status()["streaming"])
    cpu_started = time.process_time()
    wall_started = time.perf_counter()
    memory_samples: list[int] = []
    from app.services.unidirectional.replay import _process_working_set_bytes
    async def sample_memory():
        while True:
            amount = _process_working_set_bytes()
            if amount is not None:
                memory_samples.append(amount)
            await asyncio.sleep(0.05)
    sampler = asyncio.create_task(sample_memory())
    try:
        result = await engine.analyze_historical_records(capture_id=capture_id, records=records)
    finally:
        wall_elapsed = max(time.perf_counter() - wall_started, 0.0)
        cpu_elapsed = max(time.process_time() - cpu_started, 0.0)
        sampler.cancel()
        await asyncio.gather(sampler, return_exceptions=True)
    if result.get("status") != "COMPLETED":
        raise ValueError("Historical inference did not start: " + str(result.get("status")))
    run_id = result["source_run_id"]
    assessment_db = SessionLocal()
    try:
        assessments = [row[0] for row in assessment_db.query(AiMlAssessment.result_json)
                       .filter(AiMlAssessment.source_run_id == run_id)
                       .yield_per(1000)]
    finally:
        assessment_db.close()
    latencies = [float(item["inference_latency_ms"]) for item in assessments if item.get("inference_latency_ms") is not None]
    after = engine.status()["streaming"]
    vectors_processed = max(0, after["vectors_processed"] - before["vectors_processed"])
    model_load_count = max(0, after["model_load_count"] - before["model_load_count"])
    training_durations = [item.get("training_duration_seconds") for item in active_metadata
                          if item.get("training_duration_seconds") is not None]
    return {
        "benchmark_id": "feature9-" + run_id,
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "source_type": "HISTORICAL_CAPTURE",
        "source_run_id": run_id,
        "hardware": {
            "operating_system": platform.platform(), "architecture": platform.machine(),
            "processor": platform.processor() or None,
            "logical_cpu_count": __import__("os").cpu_count(),
            "python_version": platform.python_version(),
        },
        "dataset": {
            "capture_id": capture.capture_id, "file_name": capture.file_name,
            "file_size_bytes": capture.file_size_bytes, "packet_count": capture.packet_count,
            "feature_record_count": len(records), "flow_count": capture.flow_count,
            "feature_schema_version": "1.0", "complete": True,
        },
        "configuration": {
            "model_versions": active_model_versions,
            "feature_schema_version": "sih26145-hybrid-v1",
        },
        "duration_seconds": wall_elapsed,
        "vectors_processed": vectors_processed,
        "vectors_per_second": vectors_processed / wall_elapsed if wall_elapsed > 0 else None,
        "assessments_processed": len(assessments),
        "assessments_per_second": len(assessments) / wall_elapsed if wall_elapsed > 0 else None,
        "inference_latency_ms": {
            "count": len(latencies),
            "mean": statistics.fmean(latencies) if latencies else None,
            "p50": statistics.quantiles(latencies, n=100)[49] if len(latencies) > 1 else (latencies[0] if latencies else None),
            "p95": statistics.quantiles(latencies, n=100)[94] if len(latencies) > 1 else (latencies[0] if latencies else None),
            "maximum": max(latencies) if latencies else None,
        },
        "model_loading": {
            "loads": model_load_count,
            "elapsed_ms": max(0.0, after["model_load_latency_total_ms"] - before["model_load_latency_total_ms"]),
        },
        "cpu": {"process_cpu_seconds": cpu_elapsed, "one_core_utilization_percent": cpu_elapsed / wall_elapsed * 100 if wall_elapsed else None},
        "memory": {"working_set_baseline_bytes": memory_samples[0] if memory_samples else None,
                   "working_set_peak_sampled_bytes": max(memory_samples) if memory_samples else None},
        "queue": {
            "peak_depth_observed": after["queue_depth_peak"],
            "dropped_vectors": max(0, after["queue_drops"] - before["queue_drops"]),
        },
        "training_duration_seconds": training_durations,
        "limitation": "This is a measured run on one completed capture and the listed active models. It is not a production-capacity guarantee or model-accuracy claim.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-id", required=True, help="Completed Feature 1 capture identifier.")
    arguments = parser.parse_args()
    try:
        report = asyncio.run(_run(arguments.capture_id))
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

