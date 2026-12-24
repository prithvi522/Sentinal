"""Transactional persistence for enforcement approvals and non-operational requests."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID, NAMESPACE_URL, uuid5

from pydantic import ValidationError
from sqlalchemy import exists, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.services.enforcement.lease_handoff import (
    LeaseHandoffBinding,
    LeaseHandoffSnapshot,
    LeaseHandoffState,
    WatchdogLeaseAcknowledgement,
    acknowledgement_digest,
    serialize_handoff,
)


APPROVAL_LIFETIME_SECONDS = 30
SUPPORTED_ATOMIC_DIALECTS = frozenset({"sqlite", "postgresql"})
PHASE3_OPERATIONAL_GUARD = "Phase 3 persists approval/request state only; no Windows helper or firewall operation was invoked."


class UnsupportedDatabaseAtomicity(RuntimeError):
    """Raised when the active database cannot provide conditional claim semantics."""


class ApprovalPersistenceError(RuntimeError):
    """Raised for persistence errors; callers must never interpret this as success."""


class ApprovalRejected(RuntimeError):
    """Raised when an approval is invalid, expired, cancelled, or already consumed."""


class PreviewPersistenceError(RuntimeError):
    """Raised when a preview cannot be durably stored or bound."""


@dataclass(frozen=True)
class ApprovalClaim:
    approval_id: UUID
    requesting_admin_user_id: int
    operation_id: UUID
    policy_digest_sha256: str
    preview_digest_sha256: str
    target_host_identity: str
    target_scope_id: str
    claim_request_id: UUID
    claimed_at: datetime
    client_address: str | None = None


@dataclass(frozen=True)
class ClaimOutcome:
    claimed: bool
    duplicate: bool
    approval_status: str
    operation: dict[str, Any] | None
    reason: str | None = None


class EnforcementAuditStore(Protocol):
    durable: bool
    atomic_approval_claims: bool

    def append_event(
        self,
        event: str,
        administrator_user_id: int | None,
        client_ip: str | None,
        metadata: dict[str, Any],
        *,
        approval_id: UUID | None = None,
        operation_id: UUID | None = None,
        preview_id: UUID | None = None,
        event_id: UUID | None = None,
    ) -> None: ...

    def save_preview(self, preview_id: UUID, administrator_user_id: int, client_ip: str, preview: dict[str, Any]) -> None: ...

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None: ...

    def create_approval(
        self, preview_id: UUID, request_id: UUID, approval_id: UUID,
        administrator_user_id: int, client_ip: str | None = None,
        now: datetime | None = None, confirmation_reference: str | None = None,
    ) -> dict[str, Any]: ...

    def claim_approval(self, claim: ApprovalClaim) -> ClaimOutcome: ...

    def cancel_approval(
        self, approval_id: UUID, administrator_user_id: int, reason: str, client_ip: str | None = None,
    ) -> bool: ...

    def get_approval(self, approval_id: UUID) -> dict[str, Any] | None: ...

    def get_operation(self, operation_id: UUID) -> dict[str, Any] | None: ...

    def load_action(self, action_id: UUID) -> dict[str, Any] | None: ...

    def begin_lease_handoff(self, binding: LeaseHandoffBinding) -> LeaseHandoffSnapshot: ...

    def acknowledge_lease_handoff(
        self, binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement,
    ) -> LeaseHandoffSnapshot: ...

    def pending_lease_handoffs(self) -> tuple[LeaseHandoffBinding, ...]: ...


def utc_naive(value: datetime | None = None) -> datetime:
    instant = value or datetime.now(timezone.utc)
    if instant.tzinfo is None:
        return instant
    return instant.astimezone(timezone.utc).replace(tzinfo=None)


def utc_aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _event_uuid(event_type: str, idempotency_key: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"sentinelai-enforcement:{event_type}:{idempotency_key}"))


def _models():
    # Keep model imports lazy so the ordinary startup path does not accidentally
    # treat this separately migrated schema as part of Base.metadata.create_all.
    from app.models.enforcement import (
        EnforcementApprovalRecord,
        EnforcementAuditEvent,
        EnforcementOperationRecord,
        EnforcementPreviewRecord,
    )
    from app.models.user import User

    return EnforcementApprovalRecord, EnforcementAuditEvent, EnforcementOperationRecord, EnforcementPreviewRecord, User


def _lease_handoff_model():
    from app.models.enforcement import EnforcementLeaseHandoffRecord

    return EnforcementLeaseHandoffRecord


def _event_row(
    session: Session,
    event_type: str,
    actor_user_id: int | None,
    client_address: str | None,
    metadata: dict[str, Any],
    *,
    approval_id: str | None = None,
    operation_id: str | None = None,
    preview_id: str | None = None,
    event_id: UUID | str | None = None,
    created_at: datetime | None = None,
) -> None:
    _, EnforcementAuditEvent, _, _, _ = _models()
    event_uuid = str(event_id or uuid5(NAMESPACE_URL, f"sentinelai-enforcement:{event_type}:{approval_id}:{operation_id}:{preview_id}"))
    if session.query(EnforcementAuditEvent.id).filter(EnforcementAuditEvent.event_uuid == event_uuid).first():
        return
    session.add(EnforcementAuditEvent(
        event_uuid=event_uuid,
        approval_id=approval_id,
        operation_id=operation_id,
        preview_id=preview_id,
        actor_user_id=actor_user_id,
        event_type=event_type[:64],
        created_at=utc_naive(created_at),
        client_address=client_address[:100] if client_address else None,
        event_metadata=metadata,
    ))


class SQLAlchemyEnforcementAuditStore:
    """Atomic persistence on SQLite/PostgreSQL, fail-closed on other dialects.

    Audit events are ordered database records and transactional with approval
    state changes. They are not tamper-proof: a database administrator can
    alter rows or constraints.
    """

    durable = True

    def __init__(self, db: Session) -> None:
        self.db = db

    @property
    def dialect_name(self) -> str:
        try:
            return self.db.get_bind().dialect.name
        except Exception:
            return "unavailable"

    @property
    def atomic_approval_claims(self) -> bool:
        return self.dialect_name in SUPPORTED_ATOMIC_DIALECTS

    def _require_supported_atomicity(self) -> None:
        if not self.atomic_approval_claims:
            raise UnsupportedDatabaseAtomicity(
                f"Atomic approval claims are unsupported for database dialect {self.dialect_name}."
            )

    def append_event(
        self,
        event: str,
        administrator_user_id: int | None,
        client_ip: str | None,
        metadata: dict[str, Any],
        *,
        approval_id: UUID | None = None,
        operation_id: UUID | None = None,
        preview_id: UUID | None = None,
        event_id: UUID | None = None,
    ) -> None:
        try:
            self.db.rollback()
            with self.db.begin():
                _event_row(
                    self.db,
                    event,
                    administrator_user_id,
                    client_ip,
                    metadata,
                    approval_id=str(approval_id) if approval_id else None,
                    operation_id=str(operation_id) if operation_id else None,
                    preview_id=str(preview_id) if preview_id else None,
                    event_id=event_id,
                )
        except IntegrityError as exc:
            self.db.rollback()
            if event_id is not None:
                _, EnforcementAuditEvent, _, _, _ = _models()
                existing = self.db.query(EnforcementAuditEvent.id).filter(
                    EnforcementAuditEvent.event_uuid == str(event_id)
                ).first()
                self.db.rollback()
                if existing:
                    return
            raise ApprovalPersistenceError("Enforcement audit event could not be persisted.") from exc
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Enforcement audit event could not be persisted.") from exc

    def save_preview(self, preview_id: UUID, administrator_user_id: int, client_ip: str, preview: dict[str, Any]) -> None:
        _, _, _, EnforcementPreviewRecord, User = _models()
        try:
            operation_id = UUID(str(preview["operation_id"]))
            policy = preview["policy"]
            target = preview["target"]
            created_at = utc_naive(datetime.fromisoformat(str(preview["generated_at"]).replace("Z", "+00:00")))
            expires_at = utc_naive(datetime.fromisoformat(str(preview["expires_at"]).replace("Z", "+00:00")))
            policy_digest = str(preview["policy_digest_sha256"])
            target_id = str(target["target_id"])
            target_scope = str(policy["scope_id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PreviewPersistenceError("Preview is missing its operation, policy, target, or timestamp binding.") from exc
        preview_digest = canonical_digest(preview)
        if str(preview.get("preview_id")) != str(preview_id):
            raise PreviewPersistenceError("Preview ID does not match the supplied preview content.")
        if canonical_digest(policy) != policy_digest:
            raise PreviewPersistenceError("Policy digest does not match the exact persisted policy.")
        if str(policy.get("target_id")) != target_id:
            raise PreviewPersistenceError("Preview target does not match the policy target.")
        now = utc_naive(datetime.now(timezone.utc))
        if expires_at <= now:
            raise PreviewPersistenceError("Expired previews cannot be persisted for approval.")
        try:
            with self.db.begin():
                admin = self.db.get(User, administrator_user_id)
                if admin is None or not admin.is_active or admin.role != "admin":
                    raise PreviewPersistenceError("An active administrator is required to persist an enforcement preview.")
                existing = self.db.get(EnforcementPreviewRecord, str(preview_id))
                if existing:
                    if existing.preview_digest_sha256 != preview_digest or existing.created_by_user_id != administrator_user_id:
                        raise PreviewPersistenceError("Preview ID is already bound to different content or requester.")
                    return
                self.db.add(EnforcementPreviewRecord(
                    preview_id=str(preview_id),
                    operation_id=str(operation_id),
                    created_by_user_id=administrator_user_id,
                    policy_digest_sha256=policy_digest,
                    preview_digest_sha256=preview_digest,
                    target_host_identity=target_id,
                    target_scope_id=target_scope,
                    created_at=created_at,
                    expires_at=expires_at,
                    status="PREVIEW_READY",
                    preview_json=preview,
                ))
                # SessionLocal disables autoflush. Persist the parent row before
                # adding its audit event, whose preview_id has an immediate FK.
                self.db.flush()
                _event_row(
                    self.db, "PREVIEW_CREATED", administrator_user_id, client_ip,
                    {"operation_id": str(operation_id), "policy_digest_sha256": policy_digest,
                     "preview_digest_sha256": preview_digest,
                     "target_host_identity": target_id, "target_scope_id": target_scope},
                    preview_id=str(preview_id),
                    event_id=_event_uuid("PREVIEW_CREATED", str(preview_id)), created_at=created_at,
                )
        except PreviewPersistenceError:
            self.db.rollback()
            raise
        except IntegrityError as exc:
            self.db.rollback()
            existing = self.db.get(EnforcementPreviewRecord, str(preview_id))
            same_binding = bool(
                existing
                and existing.preview_digest_sha256 == preview_digest
                and existing.created_by_user_id == administrator_user_id
            )
            self.db.rollback()
            if same_binding:
                return
            raise PreviewPersistenceError("Preview ID is already bound to different content or requester.") from exc
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise PreviewPersistenceError("Enforcement preview could not be persisted.") from exc

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None:
        _, _, _, EnforcementPreviewRecord, _ = _models()
        try:
            record = self.db.get(EnforcementPreviewRecord, str(preview_id))
            return dict(record.preview_json) if record and isinstance(record.preview_json, dict) else None
        except SQLAlchemyError as exc:
            raise ApprovalPersistenceError("Durable preview storage is unavailable.") from exc
        finally:
            self.db.rollback()

    def create_approval(
        self,
        preview_id: UUID,
        request_id: UUID,
        approval_id: UUID,
        administrator_user_id: int,
        client_ip: str | None = None,
        now: datetime | None = None,
        confirmation_reference: str | None = None,
    ) -> dict[str, Any]:
        self._require_supported_atomicity()
        Approval, _, Operation, Preview, User = _models()
        instant = utc_naive(now)
        try:
            with self.db.begin():
                admin = self.db.get(User, administrator_user_id)
                if admin is None or not admin.is_active or admin.role != "admin":
                    raise ApprovalRejected("Only an active administrator may approve an enforcement preview.")
                prior_request = self.db.query(Approval).filter(Approval.request_id == str(request_id)).one_or_none()
                if prior_request:
                    if prior_request.preview_id != str(preview_id) or prior_request.requesting_admin_user_id != administrator_user_id:
                        raise ApprovalRejected("Approval idempotency key is already bound to a different request.")
                    return self._approval_dict(prior_request)

                preview = self.db.get(Preview, str(preview_id))
                if preview is None:
                    raise ApprovalRejected("Persisted preview was not found.")
                if preview.created_by_user_id != administrator_user_id:
                    raise ApprovalRejected("Only the administrator who created the preview may approve it.")
                if preview.status != "PREVIEW_READY":
                    raise ApprovalRejected("Preview is invalidated or already expired.")
                # PostgreSQL returns DateTime(timezone=True) values as aware,
                # while the store normalizes its comparison instant to UTC-naive.
                if utc_naive(preview.expires_at) <= instant:
                    preview.status = "EXPIRED"
                    _event_row(
                        self.db, "PREVIEW_EXPIRED", administrator_user_id, client_ip,
                        {"reason": "Preview expired before approval.", "operation_id": preview.operation_id},
                        preview_id=preview.preview_id,
                        event_id=_event_uuid("PREVIEW_EXPIRED", preview.preview_id), created_at=instant,
                    )
                    # Returning from inside the transaction commits this
                    # terminal expiry transition and its ordered audit event.
                    return {"status": "EXPIRED", "preview_id": preview.preview_id}
                existing_approval = self.db.query(Approval).filter(Approval.preview_id == str(preview_id)).one_or_none()
                if existing_approval:
                    raise ApprovalRejected("An approval record already exists for this preview.")

                approval_expiry = min(
                    utc_aware(preview.expires_at),
                    utc_aware(instant) + timedelta(seconds=APPROVAL_LIFETIME_SECONDS),
                )
                approval = Approval(
                    approval_id=str(approval_id),
                    request_id=str(request_id),
                    preview_id=preview.preview_id,
                    operation_id=preview.operation_id,
                    requesting_admin_user_id=administrator_user_id,
                    policy_digest_sha256=preview.policy_digest_sha256,
                    preview_digest_sha256=preview.preview_digest_sha256,
                    target_host_identity=preview.target_host_identity,
                    target_scope_id=preview.target_scope_id,
                    created_at=instant,
                    expires_at=utc_naive(approval_expiry),
                    status="APPROVED",
                )
                policy = preview.preview_json.get("policy", {})
                lease_seconds = int(policy.get("lease_seconds", 0))
                intended_expiry = utc_naive(instant + timedelta(seconds=max(lease_seconds, 0))) if lease_seconds else None
                operation = Operation(
                    operation_id=preview.operation_id,
                    approval_id=approval.approval_id,
                    preview_id=preview.preview_id,
                    requesting_admin_user_id=administrator_user_id,
                    policy_digest_sha256=preview.policy_digest_sha256,
                    preview_digest_sha256=preview.preview_digest_sha256,
                    target_host_identity=preview.target_host_identity,
                    target_scope_id=preview.target_scope_id,
                    state="AWAITING_APPROVAL",
                    created_at=instant,
                    updated_at=instant,
                    intended_expiry=intended_expiry,
                )
                self.db.add_all((approval, operation))
                # Audit events have immediate foreign keys to both rows and
                # SessionLocal disables autoflush in the deployed API.
                self.db.flush()
                metadata = {
                    "request_id": str(request_id),
                    "policy_digest_sha256": preview.policy_digest_sha256,
                    "preview_digest_sha256": preview.preview_digest_sha256,
                    "target_host_identity": preview.target_host_identity,
                    "target_scope_id": preview.target_scope_id,
                    "expires_at": utc_aware(approval.expires_at).isoformat(),
                    "confirmation_reference": confirmation_reference,
                }
                _event_row(
                    self.db, "APPROVAL_CREATED", administrator_user_id, client_ip, metadata,
                    approval_id=approval.approval_id, operation_id=approval.operation_id,
                    preview_id=approval.preview_id, event_id=_event_uuid("APPROVAL_CREATED", str(request_id)),
                    created_at=instant,
                )
                _event_row(
                    self.db, "OPERATION_CREATED", administrator_user_id, client_ip,
                        {"state": "AWAITING_APPROVAL", "intended_expiry": intended_expiry.isoformat() if intended_expiry else None},
                    approval_id=approval.approval_id, operation_id=approval.operation_id,
                    preview_id=approval.preview_id, event_id=_event_uuid("OPERATION_CREATED", str(request_id)),
                    created_at=instant,
                )
                self.db.flush()
                return self._approval_dict(approval)
        except ApprovalRejected as exc:
            self.db.rollback()
            try:
                self.append_event(
                    "APPROVAL_REJECTED", administrator_user_id, client_ip,
                    {"preview_id": str(preview_id), "request_id": str(request_id), "reason": str(exc)},
                    event_id=_event_uuid("APPROVAL_REJECTED", str(request_id)),
                )
            except ApprovalPersistenceError:
                raise
            raise
        except IntegrityError as exc:
            self.db.rollback()
            prior = self.db.query(Approval).filter(Approval.request_id == str(request_id)).one_or_none()
            if prior and prior.preview_id == str(preview_id) and prior.requesting_admin_user_id == administrator_user_id:
                return self._approval_dict(prior)
            raise ApprovalRejected("A concurrent approval request already consumed this preview or request key.") from exc
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Approval and operation records could not be committed.") from exc

    def claim_approval(self, claim: ApprovalClaim) -> ClaimOutcome:
        self._require_supported_atomicity()
        Approval, _, Operation, Preview, User = _models()
        for attempt in range(3):
            try:
                with self.db.begin():
                    admin = self.db.get(User, claim.requesting_admin_user_id)
                    if admin is None or not admin.is_active or admin.role != "admin":
                        raise ApprovalRejected("Current database role is not an active administrator.")
                    approval = self.db.get(Approval, str(claim.approval_id))
                    if approval is None:
                        raise ApprovalRejected("Approval record was not found.")
                    if approval.status == "CLAIMED":
                        if (
                            approval.claim_request_id == str(claim.claim_request_id)
                            and approval.requesting_admin_user_id == claim.requesting_admin_user_id
                            and approval.claimed_by_operation_id == str(claim.operation_id)
                        ):
                            operation = self.db.get(Operation, str(claim.operation_id))
                            _event_row(
                                self.db, "APPROVAL_CLAIM_RETRY", claim.requesting_admin_user_id, claim.client_address,
                                {"claim_request_id": str(claim.claim_request_id), "duplicate": True},
                                approval_id=approval.approval_id, operation_id=approval.operation_id,
                                preview_id=approval.preview_id,
                                event_id=_event_uuid("APPROVAL_CLAIM_RETRY", str(claim.claim_request_id)),
                                created_at=claim.claimed_at,
                            )
                            return ClaimOutcome(False, True, approval.status, self._operation_dict(operation))
                        _event_row(
                            self.db, "APPROVAL_CLAIM_REJECTED", claim.requesting_admin_user_id, claim.client_address,
                            {"reason": "Approval has already been consumed.", "claim_request_id": str(claim.claim_request_id)},
                            approval_id=approval.approval_id, operation_id=approval.operation_id,
                            preview_id=approval.preview_id,
                            event_id=_event_uuid("APPROVAL_CLAIM_REJECTED", str(claim.claim_request_id)),
                            created_at=claim.claimed_at,
                        )
                        return ClaimOutcome(False, False, approval.status, self._operation_dict(self.db.get(Operation, approval.operation_id)), "Approval has already been consumed.")
                    if approval.status != "APPROVED":
                        raise ApprovalRejected(f"Approval is {approval.status.lower()} and cannot be claimed.")
                    persisted_preview = self.db.get(Preview, approval.preview_id)
                    preview_json = persisted_preview.preview_json if persisted_preview else None
                    stored_policy = preview_json.get("policy") if isinstance(preview_json, dict) else None
                    preview_binding_is_valid = bool(
                        persisted_preview
                        and persisted_preview.status == "PREVIEW_READY"
                        and utc_naive(persisted_preview.expires_at) > utc_naive(claim.claimed_at)
                        and persisted_preview.preview_digest_sha256 == approval.preview_digest_sha256
                        and persisted_preview.policy_digest_sha256 == approval.policy_digest_sha256
                        and persisted_preview.target_host_identity == approval.target_host_identity
                        and persisted_preview.target_scope_id == approval.target_scope_id
                        and isinstance(preview_json, dict)
                        and canonical_digest(preview_json) == persisted_preview.preview_digest_sha256
                        and isinstance(stored_policy, dict)
                        and canonical_digest(stored_policy) == persisted_preview.policy_digest_sha256
                    )
                    if not preview_binding_is_valid:
                        preview_expired = bool(
                            persisted_preview
                            and persisted_preview.expires_at
                            and utc_naive(persisted_preview.expires_at) <= utc_naive(claim.claimed_at)
                        )
                        if preview_expired:
                            approval.status = "EXPIRED"
                            event_type = "APPROVAL_EXPIRED"
                            reason = "Persisted preview expired before claim."
                        else:
                            approval.status = "REJECTED"
                            approval.rejected_at = utc_naive(claim.claimed_at)
                            reason = "Persisted preview binding changed or was invalidated before claim."
                            event_type = "APPROVAL_REJECTED"
                        approval.rejection_reason = reason if approval.status == "REJECTED" else None
                        _event_row(
                            self.db, event_type, claim.requesting_admin_user_id, claim.client_address,
                            {"reason": reason, "claim_request_id": str(claim.claim_request_id)},
                            approval_id=approval.approval_id, operation_id=approval.operation_id,
                            preview_id=approval.preview_id,
                            event_id=_event_uuid(event_type, str(claim.claim_request_id)),
                            created_at=claim.claimed_at,
                        )
                        operation = self.db.get(Operation, approval.operation_id)
                        if operation and operation.state == "AWAITING_APPROVAL":
                            operation.state = "EXPIRED" if preview_expired else "FAILED"
                            operation.updated_at = utc_naive(claim.claimed_at)
                            operation.last_failure_reason = reason
                        return ClaimOutcome(False, False, approval.status, self._operation_dict(operation), reason)
                    bindings_match = (
                        approval.requesting_admin_user_id == claim.requesting_admin_user_id
                        and approval.operation_id == str(claim.operation_id)
                        and approval.policy_digest_sha256 == claim.policy_digest_sha256
                        and approval.preview_digest_sha256 == claim.preview_digest_sha256
                        and approval.target_host_identity == claim.target_host_identity
                        and approval.target_scope_id == claim.target_scope_id
                    )
                    if not bindings_match:
                        rejection_reason = "Approval binding mismatch during claim."
                        _event_row(
                            self.db, "APPROVAL_CLAIM_REJECTED", claim.requesting_admin_user_id, claim.client_address,
                            {"reason": rejection_reason, "claim_request_id": str(claim.claim_request_id)},
                            approval_id=approval.approval_id, operation_id=approval.operation_id,
                            preview_id=approval.preview_id,
                            event_id=_event_uuid("APPROVAL_CLAIM_REJECTED", str(claim.claim_request_id)),
                            created_at=claim.claimed_at,
                        )
                        operation = self.db.get(Operation, approval.operation_id)
                        return ClaimOutcome(False, False, approval.status, self._operation_dict(operation), rejection_reason)
                    if utc_naive(approval.expires_at) <= utc_naive(claim.claimed_at):
                        approval.status = "EXPIRED"
                        _event_row(
                            self.db, "APPROVAL_EXPIRED", claim.requesting_admin_user_id, claim.client_address,
                            {"reason": "Approval expired before claim."},
                            approval_id=approval.approval_id, operation_id=approval.operation_id,
                            preview_id=approval.preview_id,
                            event_id=_event_uuid("APPROVAL_EXPIRED", approval.approval_id),
                            created_at=claim.claimed_at,
                        )
                        operation = self.db.get(Operation, approval.operation_id)
                        if operation and operation.state == "AWAITING_APPROVAL":
                            operation.state = "EXPIRED"
                            operation.updated_at = utc_naive(claim.claimed_at)
                            operation.last_failure_reason = "Approval expired before claim."
                        return ClaimOutcome(False, False, approval.status, self._operation_dict(operation), "Approval has expired.")

                    _, _, _, _, _ = _models()
                    admin_is_valid = exists(select(User.id).where(
                        User.id == claim.requesting_admin_user_id,
                        User.is_active.is_(True),
                        User.role == "admin",
                    ))
                    preview_is_valid = exists(select(Preview.preview_id).where(
                        Preview.preview_id == approval.preview_id,
                        Preview.status == "PREVIEW_READY",
                        Preview.expires_at > utc_naive(claim.claimed_at),
                        Preview.policy_digest_sha256 == claim.policy_digest_sha256,
                        Preview.preview_digest_sha256 == claim.preview_digest_sha256,
                        Preview.target_host_identity == claim.target_host_identity,
                        Preview.target_scope_id == claim.target_scope_id,
                    ))
                    result = self.db.execute(
                        update(Approval)
                        .where(
                            Approval.approval_id == str(claim.approval_id),
                            Approval.status == "APPROVED",
                            Approval.expires_at > utc_naive(claim.claimed_at),
                            Approval.requesting_admin_user_id == claim.requesting_admin_user_id,
                            Approval.operation_id == str(claim.operation_id),
                            Approval.policy_digest_sha256 == claim.policy_digest_sha256,
                            Approval.preview_digest_sha256 == claim.preview_digest_sha256,
                            Approval.target_host_identity == claim.target_host_identity,
                            Approval.target_scope_id == claim.target_scope_id,
                            admin_is_valid,
                            preview_is_valid,
                        )
                        .values(
                            status="CLAIMED",
                            claimed_at=utc_naive(claim.claimed_at),
                            claimed_by_operation_id=str(claim.operation_id),
                            claim_request_id=str(claim.claim_request_id),
                        )
                    )
                    if result.rowcount != 1:
                        raise ApprovalRejected("Atomic approval claim did not update exactly one pending approval.")
                    operation_result = self.db.execute(
                        update(Operation)
                        .where(
                            Operation.operation_id == str(claim.operation_id),
                            Operation.approval_id == str(claim.approval_id),
                            Operation.preview_id == approval.preview_id,
                            Operation.state == "AWAITING_APPROVAL",
                            Operation.policy_digest_sha256 == claim.policy_digest_sha256,
                            Operation.preview_digest_sha256 == claim.preview_digest_sha256,
                            Operation.target_host_identity == claim.target_host_identity,
                            Operation.target_scope_id == claim.target_scope_id,
                        )
                        .values(
                            state="REQUESTED",
                            requested_at=utc_naive(claim.claimed_at),
                            updated_at=utc_naive(claim.claimed_at),
                            claim_request_id=str(claim.claim_request_id),
                            last_failure_reason=PHASE3_OPERATIONAL_GUARD,
                        )
                    )
                    if operation_result.rowcount != 1:
                        raise ApprovalPersistenceError("Associated operation record did not transition atomically.")
                    _event_row(
                        self.db, "APPROVAL_CLAIMED", claim.requesting_admin_user_id, claim.client_address,
                        {"claim_request_id": str(claim.claim_request_id), "state": "CLAIMED"},
                        approval_id=approval.approval_id, operation_id=approval.operation_id,
                        preview_id=approval.preview_id,
                        event_id=_event_uuid("APPROVAL_CLAIMED", str(claim.claim_request_id)),
                        created_at=claim.claimed_at,
                    )
                    _event_row(
                        self.db, "ENFORCEMENT_REQUEST_CREATED", claim.requesting_admin_user_id, claim.client_address,
                        {"state": "REQUESTED", "policy_digest_sha256": claim.policy_digest_sha256,
                         "preview_digest_sha256": claim.preview_digest_sha256},
                        approval_id=approval.approval_id, operation_id=approval.operation_id,
                        preview_id=approval.preview_id,
                        event_id=_event_uuid("ENFORCEMENT_REQUEST_CREATED", str(claim.claim_request_id)),
                        created_at=claim.claimed_at,
                    )
                    _event_row(
                        self.db, "PHASE3_OPERATIONAL_GUARD", claim.requesting_admin_user_id, claim.client_address,
                        {"state": "REQUESTED", "helper_invoked": False, "firewall_changed": False,
                         "reason": PHASE3_OPERATIONAL_GUARD},
                        approval_id=approval.approval_id, operation_id=approval.operation_id,
                        preview_id=approval.preview_id,
                        event_id=_event_uuid("PHASE3_OPERATIONAL_GUARD", str(claim.claim_request_id)),
                        created_at=claim.claimed_at,
                    )
                    operation = self.db.get(Operation, str(claim.operation_id))
                    return ClaimOutcome(True, False, "CLAIMED", self._operation_dict(operation), PHASE3_OPERATIONAL_GUARD)
            # with-block committed successfully before this return.
            except ApprovalRejected as exc:
                self.db.rollback()
                try:
                    self.append_event(
                        "APPROVAL_CLAIM_REJECTED", claim.requesting_admin_user_id,
                        claim.client_address,
                        {"approval_id": str(claim.approval_id),
                         "claim_request_id": str(claim.claim_request_id), "reason": str(exc)},
                        event_id=_event_uuid("APPROVAL_CLAIM_REJECTED", str(claim.claim_request_id)),
                    )
                except ApprovalPersistenceError:
                    raise
                approval = self.db.get(Approval, str(claim.approval_id))
                operation = self.db.get(Operation, str(claim.operation_id)) if approval else None
                if approval and approval.status == "CLAIMED":
                    duplicate = (
                        approval.claim_request_id == str(claim.claim_request_id)
                        and approval.requesting_admin_user_id == claim.requesting_admin_user_id
                        and approval.claimed_by_operation_id == str(claim.operation_id)
                    )
                    return ClaimOutcome(False, duplicate, approval.status, self._operation_dict(operation), None if duplicate else "Approval has already been consumed.")
                return ClaimOutcome(False, False, approval.status if approval else "REJECTED", self._operation_dict(operation), str(exc))
            except (ApprovalPersistenceError, UnsupportedDatabaseAtomicity):
                self.db.rollback()
                raise
            except OperationalError as exc:
                self.db.rollback()
                message = str(exc).lower()
                retryable = "locked" in message or "deadlock" in message or "serialization" in message
                if retryable and attempt < 2:
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                raise ApprovalPersistenceError("Database could not complete an atomic approval claim.") from exc
            except SQLAlchemyError as exc:
                self.db.rollback()
                raise ApprovalPersistenceError("Database could not complete an atomic approval claim.") from exc
            except Exception:
                self.db.rollback()
                raise
        raise ApprovalPersistenceError("Atomic approval claim retry limit was reached.")

    def cancel_approval(
        self, approval_id: UUID, administrator_user_id: int, reason: str, client_ip: str | None = None,
    ) -> bool:
        Approval, _, Operation, _, User = _models()
        reason = reason.strip()[:500] if isinstance(reason, str) else ""
        if not reason:
            raise ValueError("A cancellation reason is required.")
        now = datetime.now(timezone.utc)
        try:
            with self.db.begin():
                admin = self.db.get(User, administrator_user_id)
                approval = self.db.get(Approval, str(approval_id))
                if admin is None or not admin.is_active or admin.role != "admin" or approval is None:
                    return False
                if approval.requesting_admin_user_id != administrator_user_id or approval.status != "APPROVED":
                    return False
                approval.status = "CANCELLED"
                approval.cancelled_at = utc_naive(now)
                approval.cancellation_reason = reason
                operation = self.db.get(Operation, approval.operation_id)
                if operation and operation.state == "AWAITING_APPROVAL":
                    operation.state = "EXPIRED"
                    operation.updated_at = utc_naive(now)
                    operation.last_failure_reason = f"Approval cancelled: {reason}"
                _event_row(
                    self.db, "APPROVAL_CANCELLED", administrator_user_id, client_ip,
                    {"reason": reason}, approval_id=approval.approval_id,
                    operation_id=approval.operation_id, preview_id=approval.preview_id,
                    event_id=_event_uuid("APPROVAL_CANCELLED", approval.approval_id), created_at=now,
                )
                return True
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Approval cancellation could not be committed.") from exc

    def get_approval(self, approval_id: UUID) -> dict[str, Any] | None:
        Approval, _, _, _, _ = _models()
        try:
            record = self.db.get(Approval, str(approval_id))
            return self._approval_dict(record) if record else None
        except SQLAlchemyError as exc:
            raise ApprovalPersistenceError("Durable approval storage is unavailable.") from exc
        finally:
            self.db.rollback()

    def get_operation(self, operation_id: UUID) -> dict[str, Any] | None:
        _, _, Operation, _, _ = _models()
        try:
            record = self.db.get(Operation, str(operation_id))
            return self._operation_dict(record) if record else None
        except SQLAlchemyError as exc:
            raise ApprovalPersistenceError("Durable operation storage is unavailable.") from exc
        finally:
            self.db.rollback()

    def begin_lease_handoff(self, binding: LeaseHandoffBinding) -> LeaseHandoffSnapshot:
        """Persist the application-side outbox row before contacting watchdog SQLite."""
        self._require_supported_atomicity()
        Approval, _, Operation, _, User = _models()
        Handoff = _lease_handoff_model()
        binding_json = serialize_handoff(binding)
        digest = binding.binding_digest_sha256
        now = utc_naive(binding.requested_at)
        try:
            with self.db.begin():
                admin = self.db.get(User, binding.requesting_admin_user_id)
                approval = self.db.get(Approval, str(binding.approval_id))
                operation = self.db.get(Operation, str(binding.operation_id))
                if admin is None or not admin.is_active or admin.role != "admin":
                    raise ApprovalRejected("An active administrator is required for a lease handoff.")
                if approval is None or operation is None:
                    raise ApprovalRejected("Claimed approval or operation record is unavailable.")
                if (
                    approval.status != "CLAIMED"
                    or approval.claimed_by_operation_id != str(binding.operation_id)
                    or approval.claim_request_id != str(binding.claim_request_id)
                    or approval.requesting_admin_user_id != binding.requesting_admin_user_id
                    or operation.state != "REQUESTED"
                    or operation.claim_request_id != str(binding.claim_request_id)
                    or operation.approval_id != str(binding.approval_id)
                    or operation.policy_digest_sha256.casefold() != binding.policy_digest_sha256.casefold()
                    or operation.preview_digest_sha256.casefold() != binding.preview_digest_sha256.casefold()
                    or operation.target_host_identity != binding.target_host_identity
                    or operation.target_scope_id != binding.target_scope_id
                    or approval.policy_digest_sha256.casefold() != binding.policy_digest_sha256.casefold()
                    or approval.preview_digest_sha256.casefold() != binding.preview_digest_sha256.casefold()
                    or approval.target_host_identity != binding.target_host_identity
                    or approval.target_scope_id != binding.target_scope_id
                    or utc_naive(approval.expires_at) <= now
                ):
                    raise ApprovalRejected("Lease handoff does not match a current single-use claimed approval.")
                intended_expiry = operation.intended_expiry
                if intended_expiry is None or utc_naive(binding.rollback_deadline) > utc_naive(intended_expiry):
                    raise ApprovalRejected("Lease deadline is absent or exceeds the approved operation lease.")

                record = self.db.query(Handoff).filter(Handoff.operation_id == str(binding.operation_id)).one_or_none()
                if record is not None:
                    if (
                        record.handoff_id != str(binding.handoff_id)
                        or record.idempotency_request_id != str(binding.idempotency_request_id)
                        or record.binding_digest_sha256 != digest
                        or record.binding_json != binding_json
                    ):
                        raise ApprovalRejected("Operation already has a different lease handoff binding.")
                    if record.state == LeaseHandoffState.RECONCILIATION_REQUIRED.value:
                        record.state = LeaseHandoffState.PENDING.value
                        record.last_error_code = None
                        record.updated_at = now
                        _event_row(
                            self.db, "LEASE_HANDOFF_RETRY", binding.requesting_admin_user_id, None,
                            {"handoff_id": str(binding.handoff_id), "binding_digest_sha256": digest},
                            approval_id=str(binding.approval_id), operation_id=str(binding.operation_id),
                            preview_id=approval.preview_id,
                            event_id=_event_uuid("LEASE_HANDOFF_RETRY", str(binding.idempotency_request_id)),
                            created_at=now,
                        )
                    return self._lease_handoff_snapshot(record)

                record = Handoff(
                    handoff_id=str(binding.handoff_id),
                    idempotency_request_id=str(binding.idempotency_request_id),
                    operation_id=str(binding.operation_id),
                    approval_id=str(binding.approval_id),
                    requesting_admin_user_id=binding.requesting_admin_user_id,
                    claim_request_id=str(binding.claim_request_id),
                    binding_digest_sha256=digest,
                    binding_json=binding_json,
                    state=LeaseHandoffState.PENDING.value,
                    created_at=now,
                    updated_at=now,
                )
                self.db.add(record)
                _event_row(
                    self.db, "LEASE_HANDOFF_REQUESTED", binding.requesting_admin_user_id, None,
                    {"handoff_id": str(binding.handoff_id), "idempotency_request_id": str(binding.idempotency_request_id),
                     "binding_digest_sha256": digest},
                    approval_id=str(binding.approval_id), operation_id=str(binding.operation_id),
                    preview_id=approval.preview_id,
                    event_id=_event_uuid("LEASE_HANDOFF_REQUESTED", str(binding.idempotency_request_id)),
                    created_at=now,
                )
                return self._lease_handoff_snapshot(record)
        except (ApprovalRejected, UnsupportedDatabaseAtomicity):
            self.db.rollback()
            raise
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Lease handoff request could not be durably persisted.") from exc

    def acknowledge_lease_handoff(
        self, binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement,
    ) -> LeaseHandoffSnapshot:
        self._require_supported_atomicity()
        Handoff = _lease_handoff_model()
        if (
            acknowledgement.handoff_id != binding.handoff_id
            or acknowledgement.operation_id != binding.operation_id
            or acknowledgement.idempotency_request_id != binding.idempotency_request_id
            or acknowledgement.binding_digest_sha256.casefold() != binding.binding_digest_sha256.casefold()
            or acknowledgement.acknowledgement_digest_sha256.casefold() != acknowledgement_digest(
                binding, acknowledgement.watchdog_store_id, acknowledgement.acknowledged_at,
            ).casefold()
        ):
            raise ApprovalRejected("Watchdog acknowledgement is invalid or does not match the durable handoff request.")
        now = utc_naive(acknowledgement.acknowledged_at)
        try:
            with self.db.begin():
                record = self.db.get(Handoff, str(binding.handoff_id))
                if record is None or record.binding_digest_sha256 != binding.binding_digest_sha256:
                    raise ApprovalRejected("Pending lease handoff record is missing or has changed.")
                if record.state == LeaseHandoffState.ACKNOWLEDGED.value:
                    if record.acknowledgement_json != acknowledgement.model_dump(mode="json"):
                        raise ApprovalRejected("A different watchdog acknowledgement is already recorded.")
                    return self._lease_handoff_snapshot(record)
                if record.state not in {
                    LeaseHandoffState.PENDING.value,
                    LeaseHandoffState.RECONCILIATION_REQUIRED.value,
                }:
                    raise ApprovalRejected("Lease handoff is not in a recoverable state.")
                record.state = LeaseHandoffState.ACKNOWLEDGED.value
                record.watchdog_store_id = str(acknowledgement.watchdog_store_id)
                record.acknowledgement_digest_sha256 = acknowledgement.acknowledgement_digest_sha256
                record.acknowledgement_json = acknowledgement.model_dump(mode="json")
                record.acknowledged_at = now
                record.updated_at = now
                record.last_error_code = None
                _event_row(
                    self.db, "WATCHDOG_LEASE_ACKNOWLEDGED", record.requesting_admin_user_id, None,
                    {"handoff_id": record.handoff_id, "binding_digest_sha256": record.binding_digest_sha256,
                     "watchdog_store_id": record.watchdog_store_id,
                     "acknowledgement_digest_sha256": record.acknowledgement_digest_sha256},
                    approval_id=record.approval_id, operation_id=record.operation_id,
                    preview_id=record.binding_json.get("preview_id"),
                    event_id=_event_uuid("WATCHDOG_LEASE_ACKNOWLEDGED", record.handoff_id),
                    created_at=now,
                )
                return self._lease_handoff_snapshot(record)
        except (ApprovalRejected, UnsupportedDatabaseAtomicity):
            self.db.rollback()
            raise
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Watchdog acknowledgement could not be durably persisted.") from exc

    def fail_lease_handoff(self, binding: LeaseHandoffBinding, code: str) -> None:
        Handoff = _lease_handoff_model()
        try:
            with self.db.begin():
                record = self.db.get(Handoff, str(binding.handoff_id))
                if record is None or record.binding_digest_sha256 != binding.binding_digest_sha256:
                    raise ApprovalPersistenceError("Cannot mark a missing or mismatched lease handoff for reconciliation.")
                if record.state == LeaseHandoffState.ACKNOWLEDGED.value:
                    return
                record.state = LeaseHandoffState.RECONCILIATION_REQUIRED.value
                record.last_error_code = code[:80]
                record.updated_at = utc_naive()
                _event_row(
                    self.db, "LEASE_HANDOFF_RECONCILIATION_REQUIRED", record.requesting_admin_user_id, None,
                    {"handoff_id": record.handoff_id, "binding_digest_sha256": record.binding_digest_sha256,
                     "error_code": record.last_error_code},
                    approval_id=record.approval_id, operation_id=record.operation_id,
                    event_id=_event_uuid("LEASE_HANDOFF_RECONCILIATION_REQUIRED", f"{record.handoff_id}:{code}"),
                )
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Lease handoff failure state could not be persisted.") from exc

    def pending_lease_handoffs(self) -> tuple[LeaseHandoffBinding, ...]:
        Handoff = _lease_handoff_model()
        try:
            records = self.db.query(Handoff).filter(
                Handoff.state.in_((LeaseHandoffState.PENDING.value, LeaseHandoffState.RECONCILIATION_REQUIRED.value))
            ).order_by(Handoff.created_at, Handoff.handoff_id).all()
            result = tuple(LeaseHandoffBinding.model_validate(record.binding_json) for record in records)
            self.db.rollback()
            return result
        except (SQLAlchemyError, ValueError) as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Pending lease handoffs could not be read safely.") from exc

    def get_lease_handoff(self, handoff_id: UUID) -> LeaseHandoffSnapshot | None:
        Handoff = _lease_handoff_model()
        try:
            record = self.db.get(Handoff, str(handoff_id))
            snapshot = self._lease_handoff_snapshot(record) if record else None
            self.db.rollback()
            return snapshot
        except (SQLAlchemyError, ValueError) as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Lease handoff state could not be read safely.") from exc

    def claim_helper_authorization(self, approval_id: UUID, request_id: UUID, now: datetime) -> dict[str, Any]:
        """Durably bind one helper APPLY request to a claimed approval and acked lease."""
        self._require_supported_atomicity()
        Approval, _, Operation, _, User = _models()
        Handoff = _lease_handoff_model()
        if now.tzinfo is None:
            raise ApprovalRejected("Helper authorization issuance time must be timezone-aware.")
        instant = utc_naive(now)
        try:
            with self.db.begin():
                approval = self.db.get(Approval, str(approval_id))
                operation = self.db.get(Operation, approval.operation_id) if approval else None
                handoff = self.db.query(Handoff).filter(Handoff.operation_id == (operation.operation_id if operation else "")).one_or_none()
                admin = self.db.get(User, approval.requesting_admin_user_id) if approval else None
                if (
                    approval is None or operation is None or handoff is None
                    or admin is None or not admin.is_active or admin.role != "admin"
                    or approval.status != "CLAIMED"
                    or approval.claimed_by_operation_id != approval.operation_id
                    or operation.state != "REQUESTED"
                    or handoff.state != LeaseHandoffState.ACKNOWLEDGED.value
                    or approval.expires_at <= instant
                    or operation.claim_request_id != approval.claim_request_id
                    or handoff.claim_request_id != approval.claim_request_id
                    or handoff.approval_id != approval.approval_id
                ):
                    raise ApprovalRejected("A current claimed approval and acknowledged watchdog lease are required.")
                try:
                    binding = LeaseHandoffBinding.model_validate(handoff.binding_json)
                except (ValidationError, ValueError, TypeError) as exc:
                    raise ApprovalRejected("Persisted lease handoff binding is invalid.") from exc
                if (
                    handoff.binding_digest_sha256 != binding.binding_digest_sha256
                    or str(binding.approval_id) != approval.approval_id
                    or str(binding.operation_id) != operation.operation_id
                    or str(binding.claim_request_id) != approval.claim_request_id
                    or binding.requesting_admin_user_id != approval.requesting_admin_user_id
                    or binding.policy_digest_sha256.casefold() != approval.policy_digest_sha256.casefold()
                    or binding.policy_digest_sha256.casefold() != operation.policy_digest_sha256.casefold()
                    or binding.preview_digest_sha256.casefold() != approval.preview_digest_sha256.casefold()
                    or binding.preview_digest_sha256.casefold() != operation.preview_digest_sha256.casefold()
                    or binding.target_host_identity != approval.target_host_identity
                    or binding.target_host_identity != operation.target_host_identity
                    or binding.target_scope_id != approval.target_scope_id
                    or binding.target_scope_id != operation.target_scope_id
                    or utc_naive(binding.approval_expires_at) != utc_naive(approval.expires_at)
                    or operation.intended_expiry is None
                    or utc_naive(binding.rollback_deadline) > utc_naive(operation.intended_expiry)
                ):
                    raise ApprovalRejected("Persisted watchdog lease no longer matches the current approval and operation.")
                if operation.helper_correlation_id not in (None, str(request_id)):
                    raise ApprovalRejected("A different helper request already consumed this operation authorization.")
                if operation.helper_correlation_id is None:
                    operation.helper_correlation_id = str(request_id)
                    operation.updated_at = instant
                    _event_row(
                        self.db, "HELPER_AUTHORIZATION_ISSUED", approval.requesting_admin_user_id, None,
                        {"request_id": str(request_id), "handoff_id": handoff.handoff_id,
                         "binding_digest_sha256": handoff.binding_digest_sha256,
                         "watchdog_acknowledgement_digest_sha256": handoff.acknowledgement_digest_sha256},
                        approval_id=approval.approval_id, operation_id=operation.operation_id,
                        preview_id=approval.preview_id,
                        event_id=_event_uuid("HELPER_AUTHORIZATION_ISSUED", str(operation.operation_id)),
                        created_at=instant,
                    )
                if handoff.acknowledgement_json is None:
                    raise ApprovalRejected("Acknowledged handoff is missing its watchdog receipt.")
                try:
                    acknowledgement = WatchdogLeaseAcknowledgement.model_validate(handoff.acknowledgement_json)
                except (ValidationError, ValueError, TypeError) as exc:
                    raise ApprovalRejected("Persisted watchdog acknowledgement is invalid.") from exc
                if (
                    acknowledgement.handoff_id != binding.handoff_id
                    or acknowledgement.operation_id != binding.operation_id
                    or acknowledgement.idempotency_request_id != binding.idempotency_request_id
                    or acknowledgement.binding_digest_sha256 != binding.binding_digest_sha256
                    or str(acknowledgement.watchdog_store_id) != handoff.watchdog_store_id
                    or acknowledgement.acknowledgement_digest_sha256 != handoff.acknowledgement_digest_sha256
                    or acknowledgement.acknowledgement_digest_sha256 != acknowledgement_digest(
                        binding, acknowledgement.watchdog_store_id, acknowledgement.acknowledged_at,
                    )
                ):
                    raise ApprovalRejected("Persisted watchdog acknowledgement does not match the exact lease.")
                return {
                    "binding": binding.model_dump(mode="json"),
                    "acknowledgement": acknowledgement.model_dump(mode="json"),
                }
        except (ApprovalRejected, UnsupportedDatabaseAtomicity):
            self.db.rollback()
            raise
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Helper authorization proof could not be durably claimed.") from exc

    @staticmethod
    def _lease_handoff_snapshot(record) -> LeaseHandoffSnapshot:
        return LeaseHandoffSnapshot(
            binding=LeaseHandoffBinding.model_validate(record.binding_json),
            state=record.state,
            acknowledgement=(
                WatchdogLeaseAcknowledgement.model_validate(record.acknowledgement_json)
                if record.acknowledgement_json else None
            ),
            last_error_code=record.last_error_code,
        )

    def load_action(self, action_id: UUID) -> dict[str, Any] | None:
        # Phase 3 records are request metadata, not proof of a firewall action.
        return None

    def mark_interrupted_operations_unverified(self, *, reason: str | None = None) -> int:
        _, _, Operation, _, _ = _models()
        now = datetime.now(timezone.utc)
        detail = reason or "Backend restarted; actual Windows firewall state was not reverified."
        changed = 0
        try:
            self.db.rollback()
            with self.db.begin():
                rows = self.db.query(Operation).filter(
                    Operation.state.in_(("REQUESTED", "APPLYING", "ACTIVE_VERIFIED", "ROLLBACK_PENDING"))
                ).all()
                for operation in rows:
                    prior_state = operation.state
                    operation.state = "UNVERIFIED"
                    operation.updated_at = utc_naive(now)
                    operation.last_failure_reason = detail
                    _event_row(
                        self.db, "OPERATION_UNVERIFIED_AFTER_RESTART", None, None,
                        {"prior_state": prior_state, "state": "UNVERIFIED", "reason": detail,
                         "helper_invoked": False},
                        approval_id=operation.approval_id, operation_id=operation.operation_id,
                        preview_id=operation.preview_id,
                        event_id=_event_uuid("OPERATION_UNVERIFIED_AFTER_RESTART", operation.operation_id),
                        created_at=now,
                    )
                    changed += 1
            return changed
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise ApprovalPersistenceError("Interrupted operation recovery state could not be persisted.") from exc

    @staticmethod
    def _approval_dict(record) -> dict[str, Any]:
        return {
            "approval_id": record.approval_id,
            "request_id": record.request_id,
            "preview_id": record.preview_id,
            "operation_id": record.operation_id,
            "requesting_admin_user_id": record.requesting_admin_user_id,
            "policy_digest_sha256": record.policy_digest_sha256,
            "preview_digest_sha256": record.preview_digest_sha256,
            "target_host_identity": record.target_host_identity,
            "target_scope_id": record.target_scope_id,
            "created_at": utc_aware(record.created_at).isoformat(),
            "expires_at": utc_aware(record.expires_at).isoformat(),
            "status": record.status,
            "claimed_at": utc_aware(record.claimed_at).isoformat() if record.claimed_at else None,
            "claim_request_id": record.claim_request_id,
            "cancelled_at": utc_aware(record.cancelled_at).isoformat() if record.cancelled_at else None,
            "cancellation_reason": record.cancellation_reason,
            "rejected_at": utc_aware(record.rejected_at).isoformat() if record.rejected_at else None,
            "rejection_reason": record.rejection_reason,
        }

    @staticmethod
    def _operation_dict(record) -> dict[str, Any] | None:
        if record is None:
            return None
        return {
            "operation_id": record.operation_id,
            "approval_id": record.approval_id,
            "preview_id": record.preview_id,
            "requesting_admin_user_id": record.requesting_admin_user_id,
            "policy_digest_sha256": record.policy_digest_sha256,
            "preview_digest_sha256": record.preview_digest_sha256,
            "target_host_identity": record.target_host_identity,
            "target_scope_id": record.target_scope_id,
            "state": record.state,
            "created_at": utc_aware(record.created_at).isoformat(),
            "updated_at": utc_aware(record.updated_at).isoformat(),
            "requested_at": utc_aware(record.requested_at).isoformat() if record.requested_at else None,
            "intended_expiry": utc_aware(record.intended_expiry).isoformat() if record.intended_expiry else None,
            "rollback_deadline": utc_aware(record.rollback_deadline).isoformat() if record.rollback_deadline else None,
            "helper_correlation_id": record.helper_correlation_id,
            "verification_result_ref": record.verification_result_ref,
            "rollback_result_ref": record.rollback_result_ref,
            "last_failure_reason": record.last_failure_reason,
            "claim_request_id": record.claim_request_id,
        }


class UnavailableEnforcementAuditStore:
    durable = False
    atomic_approval_claims = False

    def append_event(self, event: str, administrator_user_id: int | None, client_ip: str | None, metadata: dict[str, Any], **kwargs) -> None:
        raise ApprovalPersistenceError("Durable enforcement audit storage is unavailable.")

    def save_preview(self, preview_id: UUID, administrator_user_id: int, client_ip: str, preview: dict[str, Any]) -> None:
        raise ApprovalPersistenceError("Durable enforcement preview storage is unavailable.")

    def load_preview(self, preview_id: UUID) -> dict[str, Any] | None:
        return None

    def create_approval(self, *args, **kwargs) -> dict[str, Any]:
        raise ApprovalPersistenceError("Durable enforcement approval storage is unavailable.")

    def claim_approval(self, claim: ApprovalClaim) -> ClaimOutcome:
        raise UnsupportedDatabaseAtomicity("Atomic approval storage is unavailable.")

    def cancel_approval(self, *args, **kwargs) -> bool:
        raise ApprovalPersistenceError("Durable enforcement approval storage is unavailable.")

    def get_approval(self, approval_id: UUID) -> dict[str, Any] | None:
        return None

    def get_operation(self, operation_id: UUID) -> dict[str, Any] | None:
        return None

    def load_action(self, action_id: UUID) -> dict[str, Any] | None:
        return None

    def mark_interrupted_operations_unverified(self, **kwargs) -> int:
        return 0
