"""Persistent, source-preserving storage for offline SIH IOC intelligence."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ThreatIntelConfiguration(Base):
    __tablename__ = "sih_threat_intel_configuration"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class ThreatIntelFeed(Base):
    __tablename__ = "sih_threat_intel_feeds"
    __table_args__ = (
        Index("ix_sih_ti_feed_state_enabled", "state", "enabled"),
    )

    feed_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    source_format: Mapped[str] = mapped_column(String(16), nullable=False)
    state: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    imported_by: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    valid_record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    invalid_record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_ioc_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_summary: Mapped[list] = mapped_column(JSON, default=list, nullable=False)


class ThreatIntelImportHistory(Base):
    __tablename__ = "sih_threat_intel_import_history"
    __table_args__ = (
        Index("ix_sih_ti_imported_at_state", "imported_at", "state"),
    )

    import_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    feed_id: Mapped[str | None] = mapped_column(ForeignKey("sih_threat_intel_feeds.feed_id", ondelete="SET NULL"), index=True, nullable=True)
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_format: Mapped[str] = mapped_column(String(16), nullable=False)
    state: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    imported_by: Mapped[str] = mapped_column(String(255), nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    valid_record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    invalid_record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_ioc_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    errors: Mapped[list] = mapped_column(JSON, default=list, nullable=False)


class ThreatIntelIoc(Base):
    __tablename__ = "sih_threat_intel_iocs"
    __table_args__ = (
        UniqueConstraint("ioc_type", "normalized_value", name="uq_sih_ti_ioc_type_value"),
        Index("ix_sih_ti_ioc_lookup", "ioc_type", "normalized_value"),
    )

    ioc_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class ThreatIntelIocProvenance(Base):
    __tablename__ = "sih_threat_intel_ioc_provenance"
    __table_args__ = (
        UniqueConstraint("feed_id", "record_index", name="uq_sih_ti_feed_record"),
        Index("ix_sih_ti_provenance_ioc_feed", "ioc_id", "feed_id"),
        Index("ix_sih_ti_provenance_valid_expiry", "validity_status", "expires_at"),
    )

    provenance_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ioc_id: Mapped[str | None] = mapped_column(ForeignKey("sih_threat_intel_iocs.ioc_id", ondelete="SET NULL"), index=True, nullable=True)
    feed_id: Mapped[str] = mapped_column(ForeignKey("sih_threat_intel_feeds.feed_id", ondelete="CASCADE"), index=True, nullable=False)
    import_id: Mapped[str] = mapped_column(ForeignKey("sih_threat_intel_import_history.import_id", ondelete="CASCADE"), index=True, nullable=False)
    record_index: Mapped[int] = mapped_column(Integer, nullable=False)
    original_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_ioc_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_reference: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    source_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    source_severity: Mapped[str | None] = mapped_column(String(64), nullable=True)
    validity_status: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    parsing_status: Mapped[str] = mapped_column(String(24), nullable=False)
    parsing_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    original_record: Mapped[dict] = mapped_column(JSON, nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class ThreatIntelCorrelationJob(Base):
    __tablename__ = "sih_threat_intel_correlation_jobs"

    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    capture_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    state: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    observations_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    matches: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    no_matches: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expired_matches: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    insufficient_data: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error: Mapped[str | None] = mapped_column(String(1000), nullable=True)


class ThreatIntelCorrelation(Base):
    __tablename__ = "sih_threat_intel_correlations"
    __table_args__ = (
        Index("ix_sih_ti_corr_job_status", "job_id", "match_status"),
        Index("ix_sih_ti_corr_capture_time", "capture_id", "detected_at"),
        Index("ix_sih_ti_corr_ioc_time", "ioc_id", "detected_at"),
    )

    correlation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("sih_threat_intel_correlation_jobs.job_id", ondelete="CASCADE"), index=True, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ioc_id: Mapped[str | None] = mapped_column(ForeignKey("sih_threat_intel_iocs.ioc_id", ondelete="SET NULL"), index=True, nullable=True)
    ioc_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    matched_observed_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    capture_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    flow_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    incident_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_module: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    match_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    intelligence_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, nullable=False)
    provenance: Mapped[list] = mapped_column(JSON, nullable=False)

