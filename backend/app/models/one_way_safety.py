"""Append-only evidence records for SIH26145 one-way safety reviews."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SafetyVerificationRun(Base):
    __tablename__ = "sih_safety_verification_runs"
    __table_args__ = (
        Index("ix_sih_safety_run_assessment_created", "assessment", "created_at"),
    )

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    assessment: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    hardware_status: Mapped[str] = mapped_column(String(48), nullable=False)
    application_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report: Mapped[dict] = mapped_column(JSON, nullable=False)
    report_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    finalized_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    finalized_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finalization_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    finalized_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class SafetyHardwareEvidence(Base):
    __tablename__ = "sih_safety_hardware_evidence"
    __table_args__ = (Index("ix_sih_safety_hardware_created", "created_at"),)

    evidence_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    submitted_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    submitted_by: Mapped[str] = mapped_column(String(255), nullable=False)
    manufacturer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device_identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sender_topology: Mapped[str | None] = mapped_column(Text, nullable=True)
    receiver_topology: Mapped[str | None] = mapped_column(Text, nullable=True)
    approved_connection_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    vendor_documentation_reference: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    physical_inspection_status: Mapped[str] = mapped_column(String(24), nullable=False)
    independent_validation_status: Mapped[str] = mapped_column(String(24), nullable=False)
    authorized_verifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    verification_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    evidence_references: Mapped[list] = mapped_column(JSON, nullable=False)
    outstanding_risks: Mapped[str | None] = mapped_column(Text, nullable=True)
    operator_attestation: Mapped[bool] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class SafetyHardwareReview(Base):
    __tablename__ = "sih_safety_hardware_reviews"
    __table_args__ = (Index("ix_sih_safety_hardware_review_time", "evidence_id", "created_at"),)

    review_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("sih_safety_hardware_evidence.evidence_id"), index=True, nullable=False)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewer: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(48), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class SafetyAuditEvent(Base):
    __tablename__ = "sih_safety_audit_events"
    __table_args__ = (Index("ix_sih_safety_audit_time", "created_at"),)

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
