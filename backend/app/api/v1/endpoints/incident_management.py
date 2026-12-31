"""Authenticated Feature 11 incident dashboard and case-management API."""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.incident_management import IncidentCorrelationPolicy, IncidentCorrelationRun, ManagedIncident
from app.models.user import User
from app.schemas.incident_management import (
    CorrelationRunRequest, IncidentAssignmentPayload, IncidentCorrelationPolicyPayload,
    IncidentEvidenceLinkPayload, IncidentNotePayload, IncidentStatusPayload,
)
from app.services.incident_management import IncidentService
from app.services.websocket_manager import ws_manager
from app.services.detector_configuration import (
    configuration_reason,
    configuration_state,
    saved_configuration_metadata,
    visible_configuration_errors,
)


router = APIRouter()
require_incident_user = require_role({"admin", "analyst"})
require_admin = require_role({"admin"})


async def _publish_incident_refresh(incident_id: str, action: str) -> None:
    await ws_manager.broadcast_json_to_roles({
        "channel": "incident_update", "type": "incident_refresh",
        "payload": {"incident_id": incident_id, "action": action},
    }, {"admin", "analyst"})


def _require_incident_assignment(db: Session, incident_id: str, user: User) -> None:
    """Hide incident records and mutations that are not assigned to this analyst."""
    if user.role != "analyst":
        return
    row, _ = IncidentService._canonical_incident(db, incident_id)
    if row is None or row.assigned_analyst_id != user.id:
        raise HTTPException(status_code=404, detail="Incident was not found")


@router.get("/dashboard")
def dashboard(user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    return IncidentService.dashboard(db, assigned_analyst_id=user.id if user.role == "analyst" else None)


@router.get("/correlation-policy")
def get_policy(user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    payload, version, errors = IncidentService.get_policy(db)
    state = "CONFIGURED" if payload else "INVALID" if version is not None else "UNCONFIGURED"
    normalized = configuration_state(payload, version, errors)
    errors = visible_configuration_errors(errors, normalized)
    metadata = saved_configuration_metadata(db, IncidentCorrelationPolicy, version, user.role == "admin")
    return {"state": state, "configuration_state": normalized,
            "configuration_saved": version is not None, "configuration_reason": configuration_reason(normalized),
            "configuration_valid": payload is not None and not errors,
            "policy_version": version, "policy_updated_at": metadata["configuration_updated_at"],
            **({"policy_updated_by": metadata["configuration_updated_by"]} if user.role == "admin" else {}),
            "policy": payload.model_dump(mode="json") if payload else None, "errors": errors}


@router.put("/correlation-policy")
def put_policy(payload: IncidentCorrelationPolicyPayload, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        version = IncidentService.save_policy(db, payload, user)
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=f"Incident correlation policy could not be saved: {type(exc).__name__}") from exc
    return {"state": "CONFIGURED", "policy_version": version,
            "policy": payload.model_dump(mode="json"), "updated_by": user.email}


@router.post("/correlation/run", status_code=201)
async def run_correlation(payload: CorrelationRunRequest, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        result = IncidentService.run_correlation(db, user, payload.reason)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Incident correlation failed: {type(exc).__name__}") from exc
    await _publish_incident_refresh("", "CORRELATION_COMPLETED")
    return result


@router.get("/correlation/runs")
def correlation_runs(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                     _: User = Depends(require_admin), db: Session = Depends(get_db)):
    query = db.query(IncidentCorrelationRun)
    total = query.count()
    rows = query.order_by(IncidentCorrelationRun.created_at.desc()).offset(offset).limit(limit).all()
    return {"items": [{"run_id": row.run_id, "requested_by": row.requested_by,
                        "policy_version": row.policy_version, "state": row.state,
                        "records_considered": row.records_considered, "incidents_created": row.incidents_created,
                        "incidents_updated": row.incidents_updated, "decisions_recorded": row.decisions_recorded,
                        "records_truncated": row.records_truncated, "source_counts": row.source_counts,
                        "created_at": row.created_at.isoformat() + "Z"} for row in rows],
            "total": total, "limit": limit, "offset": offset}


@router.get("/analysts")
def analysts(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(User).filter(User.role == "analyst", User.is_active.is_(True)).order_by(User.email.asc()).all()
    return {"items": [{"id": row.id, "email": row.email, "full_name": row.full_name} for row in rows]}


@router.get("")
def list_incidents(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                   q: str | None = Query(None, min_length=1, max_length=255),
                   status: str | None = Query(None, pattern="^(NEW|OPEN|INVESTIGATING|CONTAINMENT_RECOMMENDED|RESOLVED|CLOSED|REOPENED)$"),
                   severity: str | None = Query(None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW|UNAVAILABLE)$"),
                   category: str | None = Query(None, min_length=1, max_length=128),
                   assigned_analyst_id: int | None = Query(None, ge=1),
                   start_time: datetime | None = Query(None), end_time: datetime | None = Query(None),
                   user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    if start_time and end_time and start_time > end_time:
        raise HTTPException(status_code=422, detail="start_time must be earlier than end_time")
    if user.role == "analyst":
        assigned_analyst_id = user.id
    return IncidentService.list_incidents(db, limit=limit, offset=offset, q=q, status=status,
        severity=severity, category=category, assigned_analyst_id=assigned_analyst_id,
        start_time=start_time, end_time=end_time)


@router.get("/{incident_id}/audit")
def audit_history(incident_id: str, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                  _: User = Depends(require_admin), db: Session = Depends(get_db)):
    result = IncidentService.audit_history(db, incident_id, limit=limit, offset=offset)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident was not found")
    return result


@router.get("/{incident_id}/evidence")
def evidence(incident_id: str, user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    result = IncidentService.detail(db, incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident was not found")
    return {"incident_id": result["incident_id"], "items": result["evidence"], "total": len(result["evidence"])}


@router.get("/{incident_id}/alerts")
def alerts(incident_id: str, user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    result = IncidentService.detail(db, incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident was not found")
    return {"incident_id": result["incident_id"], "items": result["related_alerts"], "total": len(result["related_alerts"])}


@router.get("/{incident_id}")
def incident_detail(incident_id: str, user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    result = IncidentService.detail(db, incident_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident was not found")
    return result


@router.patch("/{incident_id}/assignment")
async def assign_incident(incident_id: str, payload: IncidentAssignmentPayload,
                          user: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        row = IncidentService.assign(db, incident_id, payload.analyst_id, user, payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await _publish_incident_refresh(incident_id, "ASSIGNED")
    return IncidentService._public_incident(db, row)


@router.patch("/{incident_id}/status")
async def update_status(incident_id: str, payload: IncidentStatusPayload,
                        user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    try:
        row = IncidentService.change_status(db, incident_id, payload.status, user, payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await _publish_incident_refresh(incident_id, "STATUS_CHANGED")
    return IncidentService._public_incident(db, row)


@router.post("/{incident_id}/notes", status_code=201)
async def add_note(incident_id: str, payload: IncidentNotePayload,
                   user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    try:
        result = IncidentService.add_note(db, incident_id, user, payload.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await _publish_incident_refresh(incident_id, "NOTE_ADDED")
    return result


@router.post("/{incident_id}/evidence", status_code=201)
async def add_evidence(incident_id: str, payload: IncidentEvidenceLinkPayload,
                       user: User = Depends(require_incident_user), db: Session = Depends(get_db)):
    _require_incident_assignment(db, incident_id, user)
    try:
        row = IncidentService.add_evidence_reference(
            db, incident_id, payload.source_module, payload.source_record_id,
            payload.capture_id, user, payload.reason,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await _publish_incident_refresh(incident_id, "EVIDENCE_LINKED")
    return IncidentService._public_evidence(row)
