"""Additive persistence for explicit SIH performance evaluation runs."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Index, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class PerformanceBenchmarkConfiguration(Base):
    __tablename__ = "sih_performance_configuration"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class PerformanceBenchmarkRun(Base):
    __tablename__ = "sih_performance_runs"
    __table_args__ = (
        Index("ix_sih_performance_source_created", "source_classification", "created_at"),
        Index("ix_sih_performance_state_created", "state", "created_at"),
        Index("ix_sih_performance_feature_created", "feature_code", "created_at"),
        Index("ix_sih_performance_capture", "capture_id"),
    )

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_classification: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    capture_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature_code: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    stages: Mapped[list] = mapped_column(JSON, nullable=False)
    state: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    request_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False)
    environment: Mapped[dict] = mapped_column(JSON, nullable=False)
    progress: Mapped[dict] = mapped_column(JSON, nullable=False)
    results: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    cancelled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)
