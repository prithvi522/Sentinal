"""Additive persistence for the Feature 9 model lifecycle."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AiMlConfiguration(Base):
    __tablename__ = "sih_ai_ml_configuration"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class AiMlTrainingJob(Base):
    __tablename__ = "sih_ai_ml_training_jobs"

    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    request_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AiMlModelRegistry(Base):
    __tablename__ = "sih_ai_ml_models"

    model_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(128), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AiMlLabelledRecord(Base):
    __tablename__ = "sih_ai_ml_labelled_records"
    __table_args__ = (UniqueConstraint("dataset_version", "flow_id", name="uq_sih_ai_ml_dataset_flow"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_version: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    capture_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    flow_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    label_source: Mapped[str] = mapped_column(String(255), nullable=False)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False)
    feature_vector: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class AiMlAssessment(Base):
    __tablename__ = "sih_ai_ml_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    capture_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    flow_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    threat_class: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    result_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class AiMlDatasetRegistry(Base):
    """Immutable provenance and validation manifest for one Feature 9 dataset version."""

    __tablename__ = "sih_ai_ml_datasets"
    __table_args__ = (UniqueConstraint("dataset_version", name="uq_sih_ai_ml_dataset_version"),)

    dataset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    dataset_version: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(255), nullable=False)
    original_source: Mapped[str] = mapped_column(String(1000), nullable=False)
    source_file_hashes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    source_file_hash_status: Mapped[str] = mapped_column(String(64), nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)
    data_format: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    label_schema: Mapped[dict] = mapped_column(JSON, nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    class_distribution: Mapped[dict] = mapped_column(JSON, nullable=False)
    capture_ids: Mapped[list] = mapped_column(JSON, nullable=False)
    license_provenance: Mapped[str] = mapped_column(Text, nullable=False)
    dataset_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_state: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    validation_report: Mapped[dict] = mapped_column(JSON, nullable=False)
    registered_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)


class AiMlModelLifecycleEvent(Base):
    """Append-only administrator decisions for promotion, rejection and rollback."""

    __tablename__ = "sih_ai_ml_model_lifecycle_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resulting_status: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
