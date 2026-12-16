"""Read the explicit live-capture allow-list without exposing interface details."""
from __future__ import annotations

from typing import TypedDict

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.traffic_capture import LiveCaptureInterfaceApproval


class InterfaceApprovalSets(TypedDict):
    approved: set[str]
    deployment: set[str]
    database: set[str]
    database_available: bool


def deployment_interface_tokens() -> set[str]:
    return {
        value.strip()
        for value in settings.unidirectional_allowed_interfaces.split(",")
        if value.strip()
    }


def interface_approval_sets(db: Session | None = None) -> InterfaceApprovalSets:
    deployment = deployment_interface_tokens()
    own_session = db is None
    session = SessionLocal() if own_session else db
    approved: set[str] = set()
    database_available = False
    try:
        approved = {
            row[0]
            for row in session.query(LiveCaptureInterfaceApproval.interface_id).all()
            if row and row[0]
        }
        database_available = True
    except SQLAlchemyError:
        # Startup is additive; an older/unavailable database must not turn every
        # interface into an approval or prevent provider status from loading.
        session.rollback()
    finally:
        if own_session:
            session.close()
    return {
        "approved": deployment | approved,
        "deployment": deployment,
        "database": approved,
        "database_available": database_available,
    }
