"""Administrator-only user provisioning and audit-log reader endpoints."""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.db.session import get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.utils.security import hash_password


router = APIRouter()
administrator = require_role({"admin"})


class AnalystProvisionRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12, max_length=128)


def _user_payload(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


@router.get("/users")
def list_users(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: User = Depends(administrator),
    db: Session = Depends(get_db),
):
    query = db.query(User)
    total = query.count()
    rows = query.order_by(User.created_at.desc(), User.id.desc()).offset(offset).limit(limit).all()
    return {"items": [_user_payload(user) for user in rows], "total": total, "limit": limit, "offset": offset}


@router.post("/users/analysts", status_code=status.HTTP_201_CREATED)
def create_analyst(
    payload: AnalystProvisionRequest,
    _: User = Depends(administrator),
    db: Session = Depends(get_db),
):
    email = str(payload.email).lower()
    existing = db.query(User.id).filter(User.email.ilike(email)).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="analyst",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _user_payload(user)


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    q: str | None = Query(None, min_length=1, max_length=255),
    role: str | None = Query(None, min_length=1, max_length=50),
    status_code: int | None = Query(None, ge=100, le=599),
    _: User = Depends(administrator),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog)
    if role:
        query = query.filter(AuditLog.role == role)
    if status_code is not None:
        query = query.filter(AuditLog.status_code == status_code)
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(or_(
            AuditLog.action.ilike(term), AuditLog.request_path.ilike(term),
            AuditLog.detail.ilike(term), AuditLog.ip_address.ilike(term),
        ))
    total = query.count()
    rows = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit).all()
    return {
        "items": [{
            "id": row.id,
            "user_id": row.user_id,
            "role": row.role,
            "action": row.action,
            "request_path": row.request_path,
            "request_method": row.request_method,
            "status_code": row.status_code,
            "ip_address": row.ip_address,
            "event_metadata": row.event_metadata,
            "detail": row.detail,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
