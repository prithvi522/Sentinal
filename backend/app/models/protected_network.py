"""Persisted administrator-selected protected network ranges."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ProtectedNetworkSetting(Base):
    __tablename__ = "protected_network_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidrs: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, onupdate=_utcnow_naive, nullable=False)
