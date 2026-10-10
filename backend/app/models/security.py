import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base

if TYPE_CHECKING:
    from app.models.log import Log
    from app.models.user import User


alert_logs = Table(
    "alert_logs",
    Base.metadata,
    Column("alert_id", String(36), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("log_id", String(36), ForeignKey("logs.id", ondelete="CASCADE"), primary_key=True),
    Index("ix_alert_logs_log_id", "log_id"),
)


class Severity(str, enum.Enum):  # noqa: UP042 - retain existing enum representation for DB/API compatibility
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, enum.Enum):  # noqa: UP042 - retain existing persisted status enum representation
    NEW = "new"
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Threat(Base):
    __tablename__ = "threats"
    __table_args__ = (
        UniqueConstraint("log_id", name="uq_threats_log_id"),
        Index("ix_threats_detected_at", "detected_at"),
        Index("ix_threats_type", "threat_type"),
        Index("ix_threats_anomaly", "is_anomaly"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    log_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("logs.id", ondelete="CASCADE"), nullable=False
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    threat_type: Mapped[str] = mapped_column(String(100), nullable=False)
    model_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(nullable=False, default=True)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    detection_version: Mapped[str] = mapped_column(String(80), nullable=False)
    log: Mapped["Log"] = relationship(back_populates="threats")
    risk_scores: Mapped[list["RiskScore"]] = relationship(
        back_populates="threat", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="threat", cascade="all, delete-orphan"
    )


class RiskScore(Base):
    __tablename__ = "risk_scores"
    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="ck_risk_scores_score_range"),
        Index("ix_risk_scores_severity", "severity"),
        Index("ix_risk_scores_scored_at", "scored_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    threat_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
    )
    factors: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    scoring_version: Mapped[str] = mapped_column(String(80), nullable=False)
    threat: Mapped[Threat] = relationship(back_populates="risk_scores")
    alert: Mapped["Alert | None"] = relationship(back_populates="risk_score", uselist=False)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("risk_score_id", name="uq_alerts_risk_score_id"),
        UniqueConstraint("correlation_key", name="uq_alerts_correlation_key"),
        Index("ix_alerts_status_created", "status", "created_at"),
        Index("ix_alerts_detection_rule_last_seen", "detection_rule", "last_seen"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    threat_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True
    )
    risk_score_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("risk_scores.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="severity", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
        default=Severity.LOW,
        server_default=Severity.LOW.value,
    )
    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, name="alert_status", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
        default=AlertStatus.NEW,
        server_default=AlertStatus.NEW.value,
    )
    assigned_to: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detection_rule: Mapped[str | None] = mapped_column(String(100), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    occurrence_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    correlation_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    related_logs: Mapped[list["Log"]] = relationship(secondary=alert_logs)
    threat: Mapped[Threat] = relationship(back_populates="alerts")
    risk_score: Mapped[RiskScore] = relationship(back_populates="alert")
    history: Mapped[list["AlertHistory"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )
    recommendations: Mapped[list["Recommendation"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )
    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class AlertHistory(Base):
    __tablename__ = "alert_history"
    __table_args__ = (
        Index("ix_alert_history_alert_time", "alert_id", "created_at"),
        Index("ix_alert_history_changed_by", "changed_by"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    changed_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    old_status: Mapped[AlertStatus | None] = mapped_column(
        Enum(AlertStatus, name="alert_status", values_callable=lambda cls: [e.value for e in cls]),
        nullable=True,
    )
    new_status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, name="alert_status", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    alert: Mapped[Alert] = relationship(back_populates="history")


class AIAnalysisHistory(Base):
    __tablename__ = "ai_analysis_history"
    __table_args__ = (
        Index("ix_ai_analysis_history_alert_created", "alert_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    requested_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    analysis_result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    model_id: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Recommendation(Base):
    __tablename__ = "recommendations"
    __table_args__ = (Index("ix_recommendations_alert", "alert_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    recommendation_type: Mapped[str] = mapped_column(String(100), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    alert: Mapped[Alert] = relationship(back_populates="recommendations")


class IncidentStatus(str, enum.Enum):  # noqa: UP042 - preserve existing status enum compatibility
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_created", "status", "created_at"),
        Index("ix_incidents_assigned_to", "assigned_to"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    response_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus, values_callable=lambda cls: [item.value for item in cls]),
        nullable=False,
        default=IncidentStatus.OPEN,
        server_default=IncidentStatus.OPEN.value,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    alert: Mapped[Alert] = relationship(back_populates="incidents")
    assignee: Mapped["User | None"] = relationship()
