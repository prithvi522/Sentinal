"""Additive persistence for Feature 5 configuration and evidence-backed incidents."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class BotnetDetectionConfig(Base):
    __tablename__ = "botnet_detection_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class BotnetDetectionAlert(Base):
    __tablename__ = "botnet_detection_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_run_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    capture_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    threat_category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    observation_window_seconds: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    alert_json: Mapped[dict] = mapped_column(JSON, nullable=False)
