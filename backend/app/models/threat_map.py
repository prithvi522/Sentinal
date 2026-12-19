"""Bounded, non-event geolocation cache for the authenticated Threat Map."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ThreatMapGeolocationCache(Base):
    __tablename__ = "sih_threat_map_geolocation_cache"
    __table_args__ = (Index("ix_sih_threat_map_geo_expiry", "expires_at"),)

    ip_address: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    city: Mapped[str | None] = mapped_column(String(255), nullable=True)
    region: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country_code: Mapped[str | None] = mapped_column(String(16), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision: Mapped[str] = mapped_column(String(24), nullable=False)
    accuracy: Mapped[str] = mapped_column(String(24), nullable=False)
    accuracy_radius_km: Mapped[float | None] = mapped_column(Float, nullable=True)
    geolocation_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geolocation_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
