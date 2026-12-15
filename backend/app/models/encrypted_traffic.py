"""Additive Feature 7 configuration, metadata, alerts, and local intel tables."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class EncryptedTrafficConfig(Base):
    __tablename__ = "encrypted_traffic_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class EncryptedTrafficObservation(Base):
    __tablename__ = "encrypted_traffic_observations"
    __table_args__ = (UniqueConstraint("source_type", "source_run_id", "flow_id", name="uq_encrypted_source_flow"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    capture_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    flow_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classification: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False)


class EncryptedTrafficAlert(Base):
    __tablename__ = "encrypted_traffic_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    capture_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    flow_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    threat_class: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    alert_json: Mapped[dict] = mapped_column(JSON, nullable=False)


class EncryptedFingerprintIntelligence(Base):
    __tablename__ = "encrypted_fingerprint_intelligence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint_type: Mapped[str] = mapped_column(String(8), index=True, nullable=False)
    fingerprint_value: Mapped[str] = mapped_column(String(256), index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(200), nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(100), nullable=False)
    known_application_label: Mapped[str] = mapped_column(String(200), nullable=False)
    provenance: Mapped[str] = mapped_column(String(1000), nullable=False)
    reliability: Mapped[float] = mapped_column(nullable=False)
    last_updated: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)
    __table_args__ = (UniqueConstraint("fingerprint_type", "fingerprint_value", "source", "dataset_version", name="uq_encrypted_intel_provenance"),)
