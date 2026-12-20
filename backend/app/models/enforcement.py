"""Durable, additive records for the non-operational enforcement workflow."""
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.orm import DeclarativeBase

from app.models.user import User  # register users.id for FK resolution


class EnforcementBase(DeclarativeBase):
    """Separate metadata keeps the named migration as the only table creator."""


# The enforcement tables reference the application's existing users table,
# but are deliberately excluded from Base.metadata.create_all().
User.__table__.to_metadata(EnforcementBase.metadata)


class EnforcementPreviewRecord(EnforcementBase):
    __tablename__ = "enforcement_previews"
    __table_args__ = (
        UniqueConstraint("operation_id", name="uq_enforcement_previews_operation"),
        CheckConstraint("length(policy_digest_sha256) = 64", name="ck_enforcement_preview_policy_digest"),
        CheckConstraint("length(preview_digest_sha256) = 64", name="ck_enforcement_preview_digest"),
        CheckConstraint("expires_at > created_at", name="ck_enforcement_preview_expiry"),
        CheckConstraint("status IN ('PREVIEW_READY', 'EXPIRED', 'INVALIDATED')", name="ck_enforcement_preview_status"),
        Index("ix_enforcement_previews_created_by", "created_by_user_id"),
        Index("ix_enforcement_previews_expiry_status", "status", "expires_at"),
    )

    preview_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    operation_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    policy_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    preview_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    target_host_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    target_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PREVIEW_READY")
    preview_json: Mapped[dict] = mapped_column(JSON, nullable=False)


class EnforcementApprovalRecord(EnforcementBase):
    __tablename__ = "enforcement_approvals"
    __table_args__ = (
        UniqueConstraint("request_id", name="uq_enforcement_approvals_request_id"),
        UniqueConstraint("preview_id", name="uq_enforcement_approvals_preview_id"),
        UniqueConstraint("operation_id", name="uq_enforcement_approvals_operation_id"),
        UniqueConstraint("claim_request_id", name="uq_enforcement_approvals_claim_request_id"),
        CheckConstraint("length(policy_digest_sha256) = 64", name="ck_enforcement_approval_policy_digest"),
        CheckConstraint("length(preview_digest_sha256) = 64", name="ck_enforcement_approval_preview_digest"),
        CheckConstraint("expires_at > created_at", name="ck_enforcement_approval_expiry"),
        CheckConstraint("status IN ('APPROVED', 'CLAIMED', 'CANCELLED', 'REJECTED', 'EXPIRED')", name="ck_enforcement_approval_status"),
        CheckConstraint(
            "(status = 'CLAIMED' AND claimed_at IS NOT NULL AND claimed_by_operation_id = operation_id AND claim_request_id IS NOT NULL) "
            "OR (status <> 'CLAIMED' AND claimed_at IS NULL AND claimed_by_operation_id IS NULL AND claim_request_id IS NULL)",
            name="ck_enforcement_approval_claim_fields",
        ),
        CheckConstraint(
            "(status = 'CANCELLED' AND cancelled_at IS NOT NULL AND cancellation_reason IS NOT NULL) "
            "OR (status <> 'CANCELLED' AND cancelled_at IS NULL AND cancellation_reason IS NULL)",
            name="ck_enforcement_approval_cancel_fields",
        ),
        CheckConstraint(
            "(status = 'REJECTED' AND rejected_at IS NOT NULL AND rejection_reason IS NOT NULL) "
            "OR (status <> 'REJECTED' AND rejected_at IS NULL AND rejection_reason IS NULL)",
            name="ck_enforcement_approval_reject_fields",
        ),
        Index("ix_enforcement_approvals_status_expiry", "status", "expires_at"),
        Index("ix_enforcement_approvals_requester_created", "requesting_admin_user_id", "created_at"),
    )

    approval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    preview_id: Mapped[str] = mapped_column(ForeignKey("enforcement_previews.preview_id", ondelete="RESTRICT"), nullable=False)
    operation_id: Mapped[str] = mapped_column(ForeignKey("enforcement_previews.operation_id", ondelete="RESTRICT"), nullable=False)
    requesting_admin_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    policy_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    preview_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    target_host_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    target_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="APPROVED")
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_by_operation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    claim_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancellation_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    rejected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)


class EnforcementOperationRecord(EnforcementBase):
    __tablename__ = "enforcement_operations"
    __table_args__ = (
        UniqueConstraint("approval_id", name="uq_enforcement_operations_approval_id"),
        UniqueConstraint("preview_id", name="uq_enforcement_operations_preview_id"),
        CheckConstraint("length(policy_digest_sha256) = 64", name="ck_enforcement_operation_policy_digest"),
        CheckConstraint("length(preview_digest_sha256) = 64", name="ck_enforcement_operation_preview_digest"),
        CheckConstraint(
            "state IN ('NOT_CONFIGURED', 'UNSUPPORTED', 'AVAILABLE', 'PREVIEW_READY', 'AWAITING_APPROVAL', "
            "'REQUESTED', 'APPLYING', 'ACTIVE_VERIFIED', 'FAILED', 'UNVERIFIED', 'ROLLBACK_PENDING', 'ROLLED_BACK', 'EXPIRED')",
            name="ck_enforcement_operation_state",
        ),
        Index("ix_enforcement_operations_state_updated", "state", "updated_at"),
        Index("ix_enforcement_operations_target_created", "target_host_identity", "created_at"),
        Index("ix_enforcement_operations_rollback_deadline", "rollback_deadline"),
    )

    operation_id: Mapped[str] = mapped_column(ForeignKey("enforcement_approvals.operation_id", ondelete="RESTRICT"), primary_key=True)
    approval_id: Mapped[str] = mapped_column(ForeignKey("enforcement_approvals.approval_id", ondelete="RESTRICT"), nullable=False)
    preview_id: Mapped[str] = mapped_column(ForeignKey("enforcement_previews.preview_id", ondelete="RESTRICT"), nullable=False)
    requesting_admin_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    policy_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    preview_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    target_host_identity: Mapped[str] = mapped_column(String(128), nullable=False)
    target_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="PREVIEW_READY")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    intended_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rollback_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    helper_correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    verification_result_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    rollback_result_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    claim_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class EnforcementAuditEvent(EnforcementBase):
    __tablename__ = "enforcement_audit_events"
    __table_args__ = (
        UniqueConstraint("event_uuid", name="uq_enforcement_audit_event_uuid"),
        Index("ix_enforcement_audit_operation_order", "operation_id", "id"),
        Index("ix_enforcement_audit_approval_order", "approval_id", "id"),
        Index("ix_enforcement_audit_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uuid: Mapped[str] = mapped_column(String(36), nullable=False)
    preview_id: Mapped[str | None] = mapped_column(ForeignKey("enforcement_previews.preview_id", ondelete="RESTRICT"), nullable=True)
    approval_id: Mapped[str | None] = mapped_column(ForeignKey("enforcement_approvals.approval_id", ondelete="RESTRICT"), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(ForeignKey("enforcement_operations.operation_id", ondelete="RESTRICT"), nullable=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    client_address: Mapped[str | None] = mapped_column(String(100), nullable=True)
    event_metadata: Mapped[dict] = mapped_column(JSON, nullable=False)


class EnforcementLeaseHandoffRecord(EnforcementBase):
    """Application-side outbox record for the separate watchdog SQLite store."""

    __tablename__ = "enforcement_lease_handoffs"
    __table_args__ = (
        UniqueConstraint("idempotency_request_id", name="uq_enforcement_lease_handoff_request"),
        UniqueConstraint("operation_id", name="uq_enforcement_lease_handoff_operation"),
        CheckConstraint("length(binding_digest_sha256) = 64", name="ck_enforcement_lease_binding_digest"),
        CheckConstraint(
            "state IN ('PENDING', 'ACKNOWLEDGED', 'RECONCILIATION_REQUIRED')",
            name="ck_enforcement_lease_handoff_state",
        ),
        CheckConstraint(
            "(state = 'ACKNOWLEDGED' AND acknowledgement_json IS NOT NULL AND acknowledged_at IS NOT NULL) "
            "OR (state <> 'ACKNOWLEDGED' AND acknowledgement_json IS NULL AND acknowledged_at IS NULL)",
            name="ck_enforcement_lease_handoff_ack_fields",
        ),
        Index("ix_enforcement_lease_handoff_state_updated", "state", "updated_at"),
    )

    handoff_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    idempotency_request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    operation_id: Mapped[str] = mapped_column(ForeignKey("enforcement_operations.operation_id", ondelete="RESTRICT"), nullable=False)
    approval_id: Mapped[str] = mapped_column(ForeignKey("enforcement_approvals.approval_id", ondelete="RESTRICT"), nullable=False)
    requesting_admin_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    claim_request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    binding_digest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    binding_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    watchdog_store_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    acknowledgement_digest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    acknowledgement_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
