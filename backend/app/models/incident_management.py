"""Additive persistence for evidence-backed SIH incident management."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class IncidentCorrelationPolicy(Base):
    __tablename__ = "sih_incident_correlation_policy"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class ManagedIncident(Base):
    __tablename__ = "sih_incidents"
    __table_args__ = (
        Index("ix_sih_incident_status_updated", "status", "updated_at"),
        Index("ix_sih_incident_severity_category", "severity", "category"),
        Index("ix_sih_incident_observed_range", "first_observed_at", "last_observed_at"),
    )

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    correlation_key: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    merged_into_incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("sih_incidents.incident_id", ondelete="SET NULL"), index=True, nullable=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    categories: Mapped[list] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    assigned_analyst_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True,
    )
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_summary: Mapped[dict] = mapped_column(JSON, nullable=False)
    correlation_explanation: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class IncidentEvidence(Base):
    __tablename__ = "sih_incident_evidence"
    __table_args__ = (
        Index("ix_sih_incident_evidence_capture_flow", "capture_id", "flow_id"),
        Index("ix_sih_incident_evidence_module_record", "source_module", "source_record_id"),
        Index("ix_sih_incident_evidence_ioc", "ioc_id"),
        UniqueConstraint("incident_id", "source_module", "source_record_id", "source_record_hash",
                         name="uq_sih_incident_evidence_snapshot"),
    )

    evidence_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("sih_incidents.incident_id"), index=True, nullable=False)
    source_module: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_record_id: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    source_record_key: Mapped[str | None] = mapped_column(String(64), unique=True, index=True, nullable=True)
    source_record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(24), nullable=False)
    source_type: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    capture_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    flow_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    ioc_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    original_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    source_payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class IncidentCorrelationDecision(Base):
    __tablename__ = "sih_incident_correlation_decisions"
    __table_args__ = (
        Index("ix_sih_incident_decision_timestamp", "incident_id", "correlated_at"),
        UniqueConstraint("decision_key", name="uq_sih_incident_decision_key"),
    )

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    decision_key: Mapped[str] = mapped_column(String(64), nullable=False)
    incident_id: Mapped[str] = mapped_column(ForeignKey("sih_incidents.incident_id"), index=True, nullable=False)
    left_source_module: Mapped[str] = mapped_column(String(32), nullable=False)
    left_source_record_id: Mapped[str] = mapped_column(String(255), nullable=False)
    right_source_module: Mapped[str] = mapped_column(String(32), nullable=False)
    right_source_record_id: Mapped[str] = mapped_column(String(255), nullable=False)
    rule_applied: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    supporting_evidence: Mapped[dict] = mapped_column(JSON, nullable=False)
    missing_evidence: Mapped[list] = mapped_column(JSON, nullable=False)
    source_modules: Mapped[list] = mapped_column(JSON, nullable=False)
    correlated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class IncidentNote(Base):
    __tablename__ = "sih_incident_notes"
    __table_args__ = (Index("ix_sih_incident_note_time", "incident_id", "created_at"),)

    note_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("sih_incidents.incident_id"), index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class IncidentAudit(Base):
    __tablename__ = "sih_incident_audit"
    __table_args__ = (Index("ix_sih_incident_audit_time", "incident_id", "created_at"),)

    audit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("sih_incidents.incident_id"), index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    previous_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    new_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class IncidentCorrelationRun(Base):
    __tablename__ = "sih_incident_correlation_runs"
    __table_args__ = (Index("ix_sih_incident_run_time", "created_at"),)

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    records_considered: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incidents_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incidents_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    decisions_recorded: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_truncated: Mapped[bool] = mapped_column(nullable=False, default=False)
    source_counts: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
