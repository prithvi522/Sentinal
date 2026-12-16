"""Persistent capture-level metadata for passive PCAP ingestion."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class TrafficCapture(Base):
    __tablename__ = "traffic_captures"

    capture_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processed_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    progress_percent: Mapped[float] = mapped_column(Float, default=0, nullable=False)
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    byte_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol_distribution: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    unique_source_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_destination_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flow_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flow_summaries: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    directional_statistics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    packet_metadata_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packet_metadata_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    errors: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    metadata_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, index=True, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class LiveCaptureInterfaceApproval(Base):
    """Administrator-approved local interface identifiers; no adapter IP/MAC data is stored."""

    __tablename__ = "live_capture_interface_approvals"

    interface_id: Mapped[str] = mapped_column(String(512), primary_key=True)
    approved_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True,
    )
    approved_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow_naive, nullable=False)


class LiveCaptureSession(Base):
    """Payload-free lifecycle and Feature 2 snapshot for one explicitly started live capture."""

    __tablename__ = "live_capture_sessions"

    capture_session_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source_provenance: Mapped[str] = mapped_column(String(32), default="LIVE_CAPTURE", nullable=False)
    interface_id: Mapped[str] = mapped_column(String(512), nullable=False)
    interface_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime, index=True, nullable=False)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    packets_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packets_processed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packets_validated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    queue_drops: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processing_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    provider_drops: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_packet_timestamp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    feature_records: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    feature_records_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
