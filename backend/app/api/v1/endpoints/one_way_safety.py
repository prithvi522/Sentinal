"""Administrator-triggered, evidence-backed SIH26145 safety verification API."""
from __future__ import annotations

import csv
import importlib.util
import io
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.db.session import get_db
from app.models.one_way_safety import SafetyHardwareEvidence, SafetyHardwareReview, SafetyVerificationRun
from app.models.user import User
from app.schemas.one_way_safety import (
    HardwareEvidenceReviewRequest,
    HardwareEvidenceSubmission,
    ReportFinalizationRequest,
    VerificationRequest,
)
from app.services.one_way_safety import (
    COMPONENTS,
    DISCLAIMER,
    TRUST_BOUNDARIES,
    audit_event,
    build_verification_report,
    canonical_digest,
    current_overview,
    hardware_evidence_public,
    public_run,
    verify_hardware_review_request,
)


router = APIRouter()
administrator = require_role({"admin"})
reader = require_role({"admin", "analyst"})


def _run_or_404(db: Session, run_id: str) -> SafetyVerificationRun:
    row = db.get(SafetyVerificationRun, run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Safety verification run not found")
    return row


def _latest_review(db: Session, evidence_id: str) -> SafetyHardwareReview | None:
    return db.query(SafetyHardwareReview).filter(SafetyHardwareReview.evidence_id == evidence_id).order_by(
        SafetyHardwareReview.created_at.desc(), SafetyHardwareReview.review_id.desc()).first()


@router.get("/overview")
def safety_overview(db: Session = Depends(get_db), user: User = Depends(reader)):
    return current_overview(db, user.role == "admin")


@router.get("/inventory")
def component_inventory(_: User = Depends(reader)):
    return {"components": list(COMPONENTS), "trust_boundaries": list(TRUST_BOUNDARIES)}


@router.get("/checks")
def check_definitions(_: User = Depends(reader)):
    definitions = [
        {"check_id": "SOURCE.STATIC_SCAN", "category": "STATIC_SOURCE_INSPECTION", "description": "Read-only Python AST scan of backend application source."},
        {"check_id": "SOURCE.PACKET_TRANSMISSION", "category": "PACKET_TRANSMISSION_AUDIT", "description": "Find direct packet send, injection and socket output call sites."},
        {"check_id": "SOURCE.ACTIVE_CONNECTIONS", "category": "OUTBOUND_COMMUNICATION_AUDIT", "description": "Classify HTTP, socket and DNS call sites by call path and trust boundary."},
        {"check_id": "CONFIG.CAPTURE_ALLOWLIST", "category": "CONFIGURATION_VERIFICATION", "description": "Read existing passive capture allow-list and provider status without starting capture."},
        {"check_id": "CONFIG.CAPTURE_PROVIDER", "category": "CONFIGURATION_VERIFICATION", "description": "Read capture provider name, version and availability without initializing capture."},
        {"check_id": "CONFIG.CAPTURE_PERMISSIONS", "category": "CONFIGURATION_VERIFICATION", "description": "Read provider-reported permission status without requesting elevation or opening an interface."},
        {"check_id": "CONFIG.PROTECTED_NETWORKS", "category": "CONFIGURATION_VERIFICATION", "description": "Read CIDR validity and address-family counts; CIDR values are redacted from safety reports."},
        {"check_id": "CONFIG.EXTERNAL_INTEGRATIONS", "category": "CONFIGURATION_VERIFICATION", "description": "Record configured integration presence without exposing secrets or contacting providers."},
        {"check_id": "RUNTIME.WORKERS", "category": "RUNTIME_CONFIGURATION", "description": "Snapshot existing capture, ingestion, replay and detector worker state."},
        {"check_id": "RUNTIME.REPLAY_INGESTION", "category": "REPLAY_AND_INGESTION_SAFETY", "description": "Read current replay/ingestion state and reviewed offline-reader paths; no replay is started."},
        {"check_id": "HARDWARE.DATA_DIODE", "category": "HARDWARE_DATA_DIODE", "description": "Hardware verification state is separate from application software checks."},
        *[{"check_id": f"SOURCE.{item['id']}", "category": "COMPONENT_STATIC_REVIEW", "description": item["name"]} for item in COMPONENTS],
        *[{"check_id": f"DYNAMIC.{item['id']}", "category": "CONTROLLED_EXECUTION", "description": f"Intercept network APIs during {item['name']} execution."} for item in COMPONENTS],
    ]
    return {"definitions": definitions, "possible_results": ["PASS", "FAIL", "NOT_TESTED", "INCONCLUSIVE", "NOT_APPLICABLE"],
            "overall_assessments": ["SOFTWARE_CHECKS_PASSED", "SOFTWARE_SAFETY_FAILURE", "PARTIALLY_VERIFIED", "INSUFFICIENT_EVIDENCE", "HARDWARE_VERIFICATION_PENDING"],
            "automatic_worker": "DISABLED"}


@router.post("/verify", status_code=status.HTTP_201_CREATED)
def execute_verification(payload: VerificationRequest, db: Session = Depends(get_db), user: User = Depends(administrator)):
    """Run a synchronous read-only source/config snapshot after an explicit admin action."""
    try:
        report = build_verification_report(db, payload.reason, user)
        row = SafetyVerificationRun(
            run_id=report["run_id"], requested_by_id=user.id, requested_by=user.email,
            assessment=report["software_assessment"], hardware_status=report["hardware_status"],
            application_revision=report["application_revision"], report=report,
            report_digest=canonical_digest(report), created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db.add(row)
        audit_event(db, user, "VERIFICATION_EXECUTED", row.run_id, {
            "reason": payload.reason, "assessment": report["software_assessment"],
            "check_count": report["summary"]["total_checks"], "scanner_version": report["source_scan"]["scanner_version"],
        })
        db.commit()
        db.refresh(row)
        return public_run(row, True)
    except Exception:
        db.rollback()
        raise


@router.get("/runs")
def verification_history(
    limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db), user: User = Depends(reader),
):
    query = db.query(SafetyVerificationRun)
    total = query.count()
    rows = query.order_by(SafetyVerificationRun.created_at.desc(), SafetyVerificationRun.run_id.desc()).offset(offset).limit(limit).all()
    return {"items": [public_run(row, user.role == "admin") for row in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/runs/{run_id}")
def verification_detail(run_id: str, db: Session = Depends(get_db), user: User = Depends(reader)):
    row = _run_or_404(db, run_id)
    report = public_run(row, user.role == "admin")
    if not report["integrity"]["stored_digest_matches"]:
        report["software_assessment"] = "SOFTWARE_SAFETY_FAILURE"
        report["integrity"]["result"] = "FAIL"
        report["integrity"]["reason"] = "Stored report does not match its recorded digest."
    return report


@router.get("/runs/{run_id}/checks/{check_id}")
def verification_check_detail(run_id: str, check_id: str, db: Session = Depends(get_db), _: User = Depends(reader)):
    row = _run_or_404(db, run_id)
    check = next((item for item in row.report.get("checks", []) if item.get("check_id") == check_id), None)
    if check is None:
        raise HTTPException(status_code=404, detail="Verification check not found")
    return check


@router.post("/runs/{run_id}/finalize")
def finalize_report(run_id: str, payload: ReportFinalizationRequest, db: Session = Depends(get_db), user: User = Depends(administrator)):
    row = _run_or_404(db, run_id)
    if canonical_digest(row.report) != row.report_digest:
        raise HTTPException(status_code=409, detail="Report integrity check failed; finalization is blocked")
    if row.finalized_at is not None:
        raise HTTPException(status_code=409, detail="Finalized verification reports are immutable")
    if row.assessment == "SOFTWARE_SAFETY_FAILURE":
        raise HTTPException(status_code=409, detail="A report with a failed required software check cannot be finalized as a successful verification")
    row.finalized_by_id = user.id
    row.finalized_by = user.email
    row.finalized_at = datetime.now(timezone.utc).replace(tzinfo=None)
    row.finalization_reason = payload.reason
    row.finalized_digest = row.report_digest
    audit_event(db, user, "REPORT_FINALIZED", row.run_id, {"reason": payload.reason, "assessment": row.assessment, "digest": row.report_digest})
    db.commit()
    db.refresh(row)
    return public_run(row, True)


@router.get("/runs/{run_id}/export/{format}")
def export_report(run_id: str, format: str, db: Session = Depends(get_db), user: User = Depends(reader)):
    row = _run_or_404(db, run_id)
    report = public_run(row, user.role == "admin")
    if not report.get("integrity", {}).get("stored_digest_matches"):
        raise HTTPException(status_code=409, detail="Report integrity check failed; export is blocked")
    base = f"sih-one-way-safety-{row.run_id}"
    audit_event(db, user, "REPORT_EXPORTED", row.run_id, {"format": format.lower(), "finalized": row.finalized_at is not None})
    if format.lower() == "json":
        db.commit()
        return Response(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{base}.json"'})
    if format.lower() == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["record_type", "field", "component", "result", "value", "evidence_references", "limitations"])
        for key in ("project", "run_id", "created_at", "application_revision", "software_assessment", "hardware_status", "required_disclaimer"):
            writer.writerow(["report", key, "", "", json.dumps(report.get(key), ensure_ascii=False), "", ""])
        writer.writerow(["report", "summary", "", "", json.dumps(report.get("summary"), ensure_ascii=False), "", ""])
        for boundary in report.get("trust_boundaries", []):
            writer.writerow(["trust_boundary", boundary.get("id"), boundary.get("classification"), "",
                             boundary.get("description"), boundary.get("components"), ""])
        for component in report.get("component_matrix", []):
            writer.writerow(["component", component.get("id"), component.get("name"), component.get("static_result"),
                             component.get("boundary"), json.dumps(component.get("files", []), ensure_ascii=False), ""])
        for check in report.get("checks", []):
            writer.writerow(["check", check.get("check_id"), check.get("component"), check.get("result"),
                             json.dumps({"category": check.get("category"), "description": check.get("description"),
                                         "method": check.get("verification_method")}, ensure_ascii=False),
                             json.dumps(check.get("evidence_references", []), ensure_ascii=False),
                             json.dumps(check.get("known_limitations", []), ensure_ascii=False)])
        writer.writerow(["hardware", "assessment", "", report.get("hardware_status"),
                         json.dumps(report.get("hardware_assessment"), ensure_ascii=False), "", ""])
        writer.writerow(["limitations", "report_limitations", "", "", "", "",
                         json.dumps(report.get("report_limitations", []), ensure_ascii=False)])
        db.commit()
        return Response(stream.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{base}.csv"'})
    if format.lower() == "pdf":
        if importlib.util.find_spec("reportlab") is None:
            db.rollback()
            raise HTTPException(status_code=501, detail="PDF export is unavailable because ReportLab is not installed")
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas

        output = io.BytesIO()
        pdf = canvas.Canvas(output, pagesize=letter)
        _, page_height = letter
        y = page_height - 48

        def write_line(value: str, bold: bool = False) -> None:
            nonlocal y
            if y < 48:
                pdf.showPage()
                y = page_height - 48
            pdf.setFont("Helvetica-Bold" if bold else "Helvetica", 9)
            safe = value.encode("latin-1", "replace").decode("latin-1")
            while safe:
                pdf.drawString(42, y, safe[:110])
                safe = safe[110:]
                y -= 13

        write_line(report.get("project", "One-Way Safety Verification"), True)
        write_line(f"Run: {row.run_id} | Created: {report.get('created_at')} | Assessment: {report.get('software_assessment')}")
        write_line(f"Hardware: {report.get('hardware_status')} | Revision: {report.get('application_revision') or 'Unavailable'}")
        write_line(f"Summary: {json.dumps(report.get('summary'), ensure_ascii=False)}")
        write_line(DISCLAIMER)
        write_line("Trust boundaries", True)
        for boundary in report.get("trust_boundaries", []):
            write_line(f"{boundary.get('classification')} — {boundary.get('components')}", True)
            write_line(boundary.get("description", ""))
        write_line("Component inventory", True)
        for component in report.get("component_matrix", []):
            write_line(f"{component.get('id')} [{component.get('static_result')}] — {component.get('name')}")
            for source_file in component.get("files", []):
                write_line(f"  Source: {source_file}")
        write_line("Checks", True)
        for check in report.get("checks", []):
            write_line(f"{check.get('check_id')} [{check.get('result')}] {check.get('component')}", True)
            write_line(check.get("description", ""))
            for ref in check.get("evidence_references", []):
                write_line(f"  Evidence: {ref if isinstance(ref, str) else json.dumps(ref, ensure_ascii=False)}")
            for limitation in check.get("known_limitations", []):
                write_line(f"  Limitation: {limitation}")
        write_line("Hardware assessment", True)
        write_line(json.dumps(report.get("hardware_assessment"), ensure_ascii=False))
        write_line("Unverified conditions and report limitations", True)
        for limitation in report.get("report_limitations", []):
            write_line(limitation)
        pdf.save()
        db.commit()
        return Response(output.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{base}.pdf"'})
    db.rollback()
    raise HTTPException(status_code=422, detail="format must be json, csv or pdf")


@router.get("/hardware")
def hardware_status(db: Session = Depends(get_db), user: User = Depends(reader)):
    evidence = db.query(SafetyHardwareEvidence).order_by(SafetyHardwareEvidence.created_at.desc(), SafetyHardwareEvidence.evidence_id.desc()).limit(50).all()
    items = [hardware_evidence_public(item, _latest_review(db, item.evidence_id), user.role == "admin") for item in evidence]
    latest = items[0] if items else {"status": "NOT_VERIFIED", "reason": "No hardware evidence has been submitted."}
    return {"current": latest, "history": items, "disclaimer": DISCLAIMER,
            "review_policy": "A VERIFIED_BY_AUTHORIZED_REVIEW outcome requires a different administrator from the submitter, recorded independent validation, physical inspection, and evidence references. The application does not authenticate the physical evidence."}


@router.post("/hardware/evidence", status_code=status.HTTP_201_CREATED)
def submit_hardware_evidence(payload: HardwareEvidenceSubmission, db: Session = Depends(get_db), user: User = Depends(administrator)):
    evidence = SafetyHardwareEvidence(
        evidence_id=str(uuid.uuid4()), submitted_by_id=user.id, submitted_by=user.email,
        **payload.model_dump(), created_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(evidence)
    audit_event(db, user, "HARDWARE_EVIDENCE_SUBMITTED", evidence.evidence_id, {
        "reference_count": len(payload.evidence_references), "operator_attestation": payload.operator_attestation,
        "physical_inspection_status": payload.physical_inspection_status,
        "independent_validation_status": payload.independent_validation_status,
    })
    db.commit()
    db.refresh(evidence)
    return hardware_evidence_public(evidence, None, True)


@router.post("/hardware/evidence/{evidence_id}/review", status_code=status.HTTP_201_CREATED)
def review_hardware_evidence(evidence_id: str, payload: HardwareEvidenceReviewRequest,
                            db: Session = Depends(get_db), user: User = Depends(administrator)):
    evidence = db.get(SafetyHardwareEvidence, evidence_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail="Hardware evidence record not found")
    previous_review = _latest_review(db, evidence_id)
    if previous_review and previous_review.status == "VERIFIED_BY_AUTHORIZED_REVIEW":
        raise HTTPException(status_code=409, detail="Verified hardware evidence is immutable; submit a new evidence record for a later review")
    try:
        verify_hardware_review_request(evidence, user, payload.status)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    review = SafetyHardwareReview(
        review_id=str(uuid.uuid4()), evidence_id=evidence_id, reviewer_id=user.id,
        reviewer=user.email, status=payload.status, reason=payload.reason,
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(review)
    audit_event(db, user, "HARDWARE_EVIDENCE_REVIEWED", evidence_id, {"status": payload.status, "reason": payload.reason})
    db.commit()
    db.refresh(review)
    return hardware_evidence_public(evidence, review, True)
