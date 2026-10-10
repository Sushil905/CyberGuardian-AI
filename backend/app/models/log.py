import uuid
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, DateTime, Enum, ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship, synonym

from app.db import Base

if TYPE_CHECKING:
    from app.models.security import Threat


class EventSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Log(Base):
    __tablename__ = "logs"
    __table_args__ = (
        Index("ix_logs_event_time", "event_time"),
        Index("ix_logs_event_type", "event_type"),
        Index("ix_logs_username", "username"),
        Index("ix_logs_source_ip", "source_ip"),
        Index("ix_logs_destination_ip", "destination_ip"),
        Index("ix_logs_created_at", "created_at"),
        Index("ix_logs_severity", "severity"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    uploaded_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_time: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.now()
    )
    event_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    username: Mapped[str | None] = mapped_column(String(320), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity: Mapped[EventSeverity] = mapped_column(
        Enum(EventSeverity, values_callable=lambda cls: [item.value for item in cls]),
        nullable=False,
        default=EventSeverity.LOW,
        server_default=EventSeverity.LOW.value,
    )
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    location: Mapped[str | None] = mapped_column(String(255), nullable=True)
    raw_event: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    raw_log = synonym("raw_event")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    threats: Mapped[list["Threat"]] = relationship(
        back_populates="log", cascade="all, delete-orphan"
    )
