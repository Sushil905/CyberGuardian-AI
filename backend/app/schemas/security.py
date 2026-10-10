from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.security import AlertStatus, Severity


class DetectionRequest(BaseModel):
    start_time: datetime | None = None
    end_time: datetime | None = None
    limit: int = Field(default=500, ge=5, le=5000)


class ThreatResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    log_id: str
    detected_at: datetime
    threat_type: str
    model_score: float
    is_anomaly: bool
    features: dict[str, Any]
    detection_version: str


class RiskScoreResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    threat_id: str
    score: int
    severity: Severity
    factors: dict[str, Any]
    scored_at: datetime
    scoring_version: str


class DetectionRunResponse(BaseModel):
    analyzed: int
    detections_created: int
    alerts_created: int
    threats: list[ThreatResponse]


class AlertUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus | None = None
    assigned_to: str | None = None
    note: str | None = Field(default=None, max_length=2000)


class AlertHistoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    changed_by: str | None
    old_status: AlertStatus | None
    new_status: AlertStatus
    note: str | None
    created_at: datetime


class RecommendationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    recommendation_type: str
    message: str
    created_at: datetime
    completed_at: datetime | None


class RecommendationUpdateRequest(BaseModel):
    completed: bool


class AlertResponse(BaseModel):
    id: str
    threat_id: str
    risk_score_id: str
    title: str
    description: str | None
    severity: Severity
    status: AlertStatus
    assigned_to: str | None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None
    risk_score: RiskScoreResponse
    history: list[AlertHistoryResponse] = Field(default_factory=list)
    recommendations: list[RecommendationResponse] = Field(default_factory=list)
    detection_rule: str | None = None
    source_ip: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    occurrence_count: int = 1
    evidence: dict[str, Any] | None = None
    related_log_ids: list[str] = Field(default_factory=list)


class AlertPage(BaseModel):
    items: list[AlertResponse]
    total: int
    limit: int
    offset: int
