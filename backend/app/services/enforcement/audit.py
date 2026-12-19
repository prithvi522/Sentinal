"""Append-only-at-application-level enforcement audit adapter.

This reuses the existing audit_logs table without a migration. Database
administrators can still alter these rows, and the current schema has no unique
approval nonce constraint, so it is not a tamper-proof or replay-safe action
store. Accordingly, this adapter intentionally cannot authorize firewall apply.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


class EnforcementAuditStore(Protocol):
    durable: bool
    atomic_approval_claims: bool

    def append_event(
        self,
        event: str,
        administrator_user_id: int,
        client_ip: str,
        metadata: dict[str, Any],
    ) -> None: ...

    def save_preview(self, preview_id: UUID, administrator_user_id: int, client_ip: str, preview: dict[str, Any]) -> None: ...

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None: ...

    def claim_approval(self, approval_id: UUID, administrator_user_id: int, client_ip: str, metadata: dict[str, Any]) -> bool: ...

    def load_action(self, action_id: UUID) -> dict[str, Any] | None: ...


class SQLAlchemyEnforcementAuditStore:
    """Store structured events in the existing audit_logs table.

    A later additive migration is required for an atomic approval claim and
    durable operation index. This implementation is therefore preview-capable
    but apply-disabled.
    """

    durable = True
    atomic_approval_claims = False

    def __init__(self, db: Session) -> None:
        self.db = db

    def append_event(
        self,
        event: str,
        administrator_user_id: int,
        client_ip: str,
        metadata: dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.add(AuditLog(
            user_id=administrator_user_id,
            request_path=f"/api/v1/enforcement/local-firewall/{event.lower().replace('_', '-')}",
            request_method="ENFORCEMENT",
            status_code=200,
            ip_address=client_ip[:100],
            role="admin",
            action=f"ENFORCEMENT_{event}"[:100],
            event_metadata=metadata,
            detail=f"Local firewall enforcement event: {event}"[:1000],
            created_at=now,
        ))
        self.db.commit()

    def save_preview(
        self,
        preview_id: UUID,
        administrator_user_id: int,
        client_ip: str,
        preview: dict[str, Any],
    ) -> None:
        self.append_event(
            "LOCAL_FIREWALL_PREVIEW",
            administrator_user_id,
            client_ip,
            {"preview_id": str(preview_id), "preview": preview},
        )

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None:
        rows = (
            self.db.query(AuditLog)
            .filter(AuditLog.action == "ENFORCEMENT_LOCAL_FIREWALL_PREVIEW")
            .order_by(AuditLog.id.desc())
            .limit(500)
            .all()
        )
        wanted = str(preview_id)
        for row in rows:
            metadata = row.event_metadata if isinstance(row.event_metadata, dict) else {}
            if metadata.get("preview_id") == wanted and isinstance(metadata.get("preview"), dict):
                return metadata["preview"]
        return None

    def claim_approval(
        self,
        approval_id: UUID,
        administrator_user_id: int,
        client_ip: str,
        metadata: dict[str, Any],
    ) -> bool:
        # Persist the attempted approval but refuse to treat a non-unique audit
        # row as an atomic replay guard. No firewall mutation may follow.
        self.append_event(
            "LOCAL_FIREWALL_APPROVAL_CLAIM_UNAVAILABLE",
            administrator_user_id,
            client_ip,
            {"approval_id": str(approval_id), **metadata},
        )
        return False

    def load_action(self, action_id: UUID) -> dict[str, Any] | None:
        rows = (
            self.db.query(AuditLog)
            .filter(AuditLog.action == "ENFORCEMENT_LOCAL_FIREWALL_ACTION")
            .order_by(AuditLog.id.desc())
            .limit(500)
            .all()
        )
        wanted = str(action_id)
        for row in rows:
            metadata = row.event_metadata if isinstance(row.event_metadata, dict) else {}
            action = metadata.get("action")
            if isinstance(action, dict) and action.get("action_id") == wanted:
                return action
        return None


class UnavailableEnforcementAuditStore:
    durable = False
    atomic_approval_claims = False

    def append_event(self, event: str, administrator_user_id: int, client_ip: str, metadata: dict[str, Any]) -> None:
        raise RuntimeError("Durable enforcement audit storage is unavailable.")

    def save_preview(self, preview_id: UUID, administrator_user_id: int, client_ip: str, preview: dict[str, Any]) -> None:
        raise RuntimeError("Durable enforcement audit storage is unavailable.")

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None:
        return None

    def claim_approval(self, approval_id: UUID, administrator_user_id: int, client_ip: str, metadata: dict[str, Any]) -> bool:
        return False

    def load_action(self, action_id: UUID) -> dict[str, Any] | None:
        return None
