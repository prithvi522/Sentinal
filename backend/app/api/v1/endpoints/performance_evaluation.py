"""Administrator-controlled Feature 12 performance evaluation API."""
from __future__ import annotations

import csv
import hashlib
import importlib.util
import io
import json
import tempfile
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.performance_evaluation import PerformanceBenchmarkConfiguration, PerformanceBenchmarkRun
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.performance_evaluation import (
    BenchmarkComparisonRequest,
    BenchmarkConfigurationPayload,
    BenchmarkStartRequest,
)
from app.services.performance_evaluation import PerformanceCoordinator, capture_feature_metrics, performance_coordinator
from app.services.realtime.manager import live_capture
from app.services.unidirectional import ingestion
from app.services.unidirectional.replay import pcap_replay
from app.services.detector_configuration import (
    configuration_reason,
    configuration_state,
    saved_configuration_metadata,
    visible_configuration_errors,
)


router = APIRouter()
administrator = require_role({"admin"})
reader = require_role({"admin", "analyst"})


def _get_run(db: Session, run_id: str) -> PerformanceBenchmarkRun:
    row = db.get(PerformanceBenchmarkRun, run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    return row


def _flatten_measurements(node: Any, path: str = ""):
    if isinstance(node, dict):
        if "availability" in node and "unit" in node:
            yield path, node
            return
        for key, value in node.items():
            yield from _flatten_measurements(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _flatten_measurements(value, f"{path}[{index}]")


@router.get("/status")
def performance_status(db: Session = Depends(get_db), user: User = Depends(reader)):
    try:
        db.execute(text("SELECT 1"))
        database = "AVAILABLE"
    except Exception:
        database = "UNAVAILABLE"
        live = live_capture.performance_snapshot()
        return {
            "module": "Feature 12", "status": "DEGRADED", "database": database,
            "configuration": {"state": "UNAVAILABLE", "version": None, "values": None,
                              "errors": ["Benchmark database status could not be read."]},
            "history": {"state": "UNAVAILABLE", "run_count": None}, "active_run": None,
            "sources": {"completed_capture_count": None,
                        "live_capture": {"status": live.get("status"), "available_for_sampling": live.get("status") in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"},
                                         "capture_session_id": live.get("capture_session_id")}},
            "capabilities": {"metadata_scan": False, "feature2_extraction": True,
                              "live_capture_snapshot": live.get("status") in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"},
                              "pdf_export": importlib.util.find_spec("reportlab") is not None},
            "measurement_policy": "Database-backed measurements are unavailable until the application database responds.",
        }
    config, config_version, config_errors = PerformanceCoordinator.get_configuration(db)
    run_count = int(db.query(PerformanceBenchmarkRun).count())
    active_id = performance_coordinator.active_run_id()
    active = db.get(PerformanceBenchmarkRun, active_id) if active_id else None
    completed_captures = int(db.query(TrafficCapture).filter(TrafficCapture.status == "COMPLETED").count())
    live = live_capture.performance_snapshot()
    metadata_storage_exists = ingestion.CAPTURE_STORAGE_DIR.is_dir()
    return {
        "module": "Feature 12",
        "status": "READY" if database == "AVAILABLE" else "DEGRADED",
        "database": database,
        "configuration": {"state": "CONFIGURED" if config else "UNCONFIGURED",
                           "version": config_version,
                           "values": config.model_dump(mode="json") if config else None,
                           "errors": config_errors},
        "history": {"state": "AVAILABLE" if run_count else "NO_PERFORMANCE_DATA", "run_count": run_count},
        "active_run": PerformanceCoordinator.public_run(active) if active else None,
        "sources": {
            "completed_capture_count": completed_captures,
            "real_pcap": "AVAILABLE_IF_COMPLETED_CAPTURE_AND_METADATA_SIDECAR_EXIST",
            "real_pcapng": "AVAILABLE_IF_COMPLETED_CAPTURE_AND_METADATA_SIDECAR_EXIST",
            "live_capture": {"status": live.get("status"), "available_for_sampling": live.get("status") in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"},
                             "capture_session_id": live.get("capture_session_id")},
            "synthetic_fixture": "ISOLATED_FEATURE2_EXTRACTOR_ONLY",
            "synthetic_benchmark": "BOUNDED_REPRODUCIBLE_ISOLATED_FEATURE2_WORKLOAD",
            "synthetic_pipeline_benchmark": "BOUNDED_GENERATED_PCAP_THROUGH_ISOLATED_FEATURE1_REPLAY_AND_CONFIGURED_DETECTORS",
            "real_pcap_pipeline": "BOUNDED_UPLOADED_PCAP_THROUGH_ISOLATED_FEATURE1_REPLAY_AND_CONFIGURED_DETECTORS",
            "isolated_test": "TESTS_ONLY_NOT_A_PRODUCTION_BENCHMARK_SOURCE",
        },
        "capabilities": {"metadata_scan": metadata_storage_exists,
                          "feature2_extraction": True,
                          "synthetic_benchmark": True,
                          "synthetic_pipeline_benchmark": ingestion.PcapReader is not None,
                          "real_pcap_pipeline": ingestion.PcapReader is not None,
                          "live_capture_snapshot": live.get("status") in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"},
                          "pdf_export": importlib.util.find_spec("reportlab") is not None},
        "measurement_policy": "Missing counters and timings remain UNAVAILABLE; explicit pipeline runs execute selected existing detector engines in isolated per-run SQLite only.",
    }


@router.get("/configuration")
def get_benchmark_configuration(db: Session = Depends(get_db), user: User = Depends(reader)):
    payload, version, errors = PerformanceCoordinator.get_configuration(db)
    state = configuration_state(payload, version, errors)
    errors = visible_configuration_errors(errors, state)
    legacy_state = "CONFIGURED" if payload else "INVALID" if version is not None else "UNCONFIGURED"
    return {"state": legacy_state, "configuration_state": state,
            "configuration_saved": version is not None, "configuration_reason": configuration_reason(state),
            "configuration_valid": payload is not None and not errors,
            "version": version, "configuration_version": version,
            "configuration": payload.model_dump(mode="json") if payload else None, "errors": errors,
            **saved_configuration_metadata(db, PerformanceBenchmarkConfiguration, version, user.role == "admin")}


@router.put("/configuration")
def put_benchmark_configuration(payload: BenchmarkConfigurationPayload, db: Session = Depends(get_db), user: User = Depends(administrator)):
    version = PerformanceCoordinator.save_configuration(db, user, payload)
    return {"state": "CONFIGURED", "version": version, "configuration": payload.model_dump(mode="json")}


@router.get("/captures")
def completed_capture_sources(
    limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db), _: User = Depends(reader),
):
    query = db.query(TrafficCapture).filter(TrafficCapture.status == "COMPLETED")
    total = query.count()
    captures = query.order_by(TrafficCapture.completed_at.desc(), TrafficCapture.capture_id.desc()).offset(offset).limit(limit).all()
    items = []
    for capture in captures:
        extension = Path(capture.file_name).suffix.lower()
        packet_path, offsets_path = ingestion.capture_paths(capture.capture_id)
        sidecar_available = packet_path.is_file() and offsets_path.is_file() and capture.packet_metadata_count > 0
        source = ".pcap" if extension == ".pcap" else ".pcapng" if extension == ".pcapng" else None
        items.append({"capture_id": capture.capture_id, "file_name": capture.file_name,
                      "source_classification": ("REAL_PCAP" if source == ".pcap" else "REAL_PCAPNG" if source == ".pcapng" else "SOURCE_UNVERIFIED"),
                      "provenance_verified": bool(source and sidecar_available),
                      "unavailable_reason": None if source and sidecar_available else "Capture type or retained metadata sidecar is unavailable.",
                      "completed_at": capture.completed_at.isoformat() + "Z" if capture.completed_at else None,
                      "packet_count": capture.packet_count, "byte_count": capture.byte_count,
                      "metadata_record_count": capture.packet_metadata_count,
                      "metadata_truncated": capture.packet_metadata_truncated})
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/features/{capture_id}")
def feature_metrics(capture_id: str, db: Session = Depends(get_db), _: User = Depends(reader)):
    if db.get(TrafficCapture, capture_id) is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    return {"capture_id": capture_id, "features": capture_feature_metrics(db, capture_id, 10_000)}


@router.post("/benchmarks", status_code=status.HTTP_202_ACCEPTED)
def start_benchmark(request: BenchmarkStartRequest, db: Session = Depends(get_db), user: User = Depends(administrator)):
    try:
        return performance_coordinator.start(db, user, request)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/benchmarks/pcap", status_code=status.HTTP_202_ACCEPTED)
async def start_uploaded_pcap_benchmark(
    file: UploadFile = File(...), request_json: str = Form(..., max_length=32_000),
    db: Session = Depends(get_db), user: User = Depends(administrator),
):
    """Run an uploaded offline capture through the isolated benchmark pipeline."""
    try:
        payload_data = json.loads(request_json)
        request = BenchmarkStartRequest.model_validate(payload_data)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid benchmark request_json: {exc}") from exc
    if request.source_classification != "REAL_PCAP_PIPELINE":
        raise HTTPException(status_code=422, detail="This upload endpoint requires REAL_PCAP_PIPELINE source classification")

    filename = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(filename).suffix.lower()
    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(status_code=415, detail="Upload a .pcap or .pcapng file")
    signature = await file.read(4)
    await file.seek(0)
    if not ingestion.is_supported_pcap_signature(signature):
        raise HTTPException(status_code=415, detail="File signature is not PCAP or PCAPNG")
    if ingestion.PcapReader is None:
        raise HTTPException(status_code=503, detail=ingestion.PARSER_INITIALIZATION_ERROR or "PCAP parser is unavailable")

    digest = hashlib.sha256()
    file_size = 0
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-feature12-upload-stage-") as directory:
            source_path = Path(directory) / f"capture{suffix}"
            with source_path.open("xb") as output:
                while chunk := await file.read(ingestion.UPLOAD_CHUNK_BYTES):
                    file_size += len(chunk)
                    if file_size > settings.max_pcap_size_bytes:
                        raise HTTPException(status_code=413, detail="Capture exceeds the configured upload size limit")
                    digest.update(chunk)
                    output.write(chunk)
            if file_size < 4:
                raise HTTPException(status_code=415, detail="Capture file is empty or incomplete")
            try:
                return performance_coordinator.start(
                    db, user, request,
                    uploaded_capture=(source_path, filename, digest.hexdigest(), file_size),
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            except RuntimeError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
    finally:
        await file.close()


@router.post("/benchmarks/{run_id}/cancel")
def cancel_benchmark(run_id: str, db: Session = Depends(get_db), _: User = Depends(administrator)):
    _get_run(db, run_id)
    if not performance_coordinator.cancel(run_id):
        raise HTTPException(status_code=409, detail="Benchmark is not currently cancellable")
    return {"run_id": run_id, "state": "CANCELLATION_REQUESTED"}


@router.get("/benchmarks")
def benchmark_history(
    limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0),
    source: str | None = None, feature: str | None = None,
    start: datetime | None = None, end: datetime | None = None,
    db: Session = Depends(get_db), _: User = Depends(reader),
):
    if source and source not in {"REAL_PCAP", "REAL_PCAPNG", "REAL_PCAP_PIPELINE", "LIVE_CAPTURE", "SYNTHETIC_BENCHMARK",
                                 "SYNTHETIC_PIPELINE_BENCHMARK", "SYNTHETIC_FIXTURE", "ISOLATED_TEST", "SOURCE_UNVERIFIED"}:
        raise HTTPException(status_code=422, detail="Unknown source classification")
    if feature and feature not in {*{f"FEATURE{number}" for number in range(1, 12)}, "END_TO_END"}:
        raise HTTPException(status_code=422, detail="Unknown feature code")
    if start and end and start > end:
        raise HTTPException(status_code=422, detail="start must be earlier than or equal to end")
    return PerformanceCoordinator.history(db, limit=limit, offset=offset, source=source,
                                          feature=feature, start=start, end=end)


@router.get("/benchmarks/{run_id}")
def benchmark_detail(run_id: str, db: Session = Depends(get_db), _: User = Depends(reader)):
    return PerformanceCoordinator.public_run(_get_run(db, run_id))


@router.get("/benchmarks/{run_id}/progress")
def benchmark_progress(run_id: str, db: Session = Depends(get_db), _: User = Depends(reader)):
    row = _get_run(db, run_id)
    return {"run_id": run_id, "state": row.state, "progress": row.progress,
            "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None}


@router.post("/benchmarks/compare")
def compare_benchmarks(request: BenchmarkComparisonRequest, db: Session = Depends(get_db), _: User = Depends(reader)):
    try:
        return PerformanceCoordinator.compare(db, request.baseline_run_id, request.candidate_run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/benchmarks/{run_id}/export/{format}")
def export_benchmark(run_id: str, format: str, db: Session = Depends(get_db), _: User = Depends(reader)):
    row = _get_run(db, run_id)
    if row.state != "COMPLETED" or row.results is None:
        raise HTTPException(status_code=409, detail="Only completed benchmark reports can be exported")
    report = PerformanceCoordinator.public_run(row)
    filename = f"sentinelai-performance-{row.run_id}"
    if format == "json":
        content = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return Response(content, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})
    if format == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["metric", "value", "unit", "availability", "reason"])
        for key in ("run_id", "source_classification", "capture_id", "feature_code", "stages", "state",
                    "created_at", "started_at", "completed_at", "request", "provenance", "environment"):
            writer.writerow([f"metadata.{key}", json.dumps(report.get(key), ensure_ascii=False), "", "AVAILABLE", ""])
        for key, definition in (row.results.get("measurement_definitions") or {}).items():
            writer.writerow([f"definition.{key}", definition, "", "AVAILABLE", ""])
        writer.writerow(["errors", json.dumps(row.errors, ensure_ascii=False), "", "AVAILABLE", ""])
        writer.writerow(["warnings", json.dumps(row.warnings, ensure_ascii=False), "", "AVAILABLE", ""])
        for name, measurement in _flatten_measurements(row.results):
            writer.writerow([name, measurement.get("value"), measurement.get("unit"),
                             measurement.get("availability"), measurement.get("reason") or ""])
        return Response(stream.getvalue().encode("utf-8"), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'})
    if format == "pdf":
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        except ImportError as exc:
            raise HTTPException(status_code=501, detail="PDF export requires the configured ReportLab dependency") from exc
        buffer = io.BytesIO()
        document = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm,
                                     topMargin=15 * mm, bottomMargin=15 * mm)
        styles = getSampleStyleSheet()
        content = [Paragraph("SentinelAI Performance Report · Feature 12", styles["Title"]),
                   Paragraph(f"Run: {escape(row.run_id)}", styles["Normal"]),
                   Paragraph(f"Source: {escape(row.source_classification)} | Feature: {escape(row.feature_code)} | State: {escape(row.state)}", styles["Normal"]),
                   Paragraph(f"Capture reference: {escape(row.capture_id or 'Not applicable')}", styles["Normal"]),
                   Paragraph(f"Started: {escape(row.started_at.isoformat() + 'Z' if row.started_at else 'Unavailable')} | Completed: {escape(row.completed_at.isoformat() + 'Z' if row.completed_at else 'Unavailable')}", styles["Normal"]),
                   Paragraph(f"Environment: {escape(str(row.environment))}", styles["Normal"]), Spacer(1, 8 * mm)]
        rows = [["Metric", "Value", "Unit", "Availability"]]
        for name, measurement in _flatten_measurements(row.results):
            value = measurement.get("value")
            rows.append([Paragraph(escape(name), styles["BodyText"]),
                         Paragraph(escape(str(value)) if value is not None else "Unavailable", styles["BodyText"]),
                         escape(str(measurement.get("unit") or "")), escape(str(measurement.get("availability") or ""))])
        table = Table(rows, repeatRows=1, colWidths=[75 * mm, 38 * mm, 28 * mm, 35 * mm])
        table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d7e9ee")),
                                   ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        content.append(table)
        content.extend([Spacer(1, 8 * mm), Paragraph("Measurement definitions", styles["Heading2"]),
                        Paragraph(escape(json.dumps(row.results.get("measurement_definitions") or {}, ensure_ascii=False)), styles["BodyText"]),
                        Spacer(1, 4 * mm), Paragraph("Errors and warnings", styles["Heading2"]),
                        Paragraph(escape(json.dumps({"errors": row.errors, "warnings": row.warnings}, ensure_ascii=False)), styles["BodyText"]),
                        Spacer(1, 4 * mm), Paragraph("Unavailability means a counter or monotonic timing was not exposed. Synthetic fixtures are isolated extractor tests and do not represent deployment capacity.", styles["BodyText"])])
        document.build(content)
        return Response(buffer.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'})
    raise HTTPException(status_code=422, detail="Export format must be json, csv, or pdf")
