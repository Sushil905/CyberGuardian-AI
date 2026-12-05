from datetime import date, datetime

from pydantic import BaseModel, ConfigDict


class SeverityCounts(BaseModel):
    low: int
    medium: int
    high: int
    critical: int


class RecentAlert(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    severity: str
    status: str
    created_at: datetime


class AIAnalysisStats(BaseModel):
    total_analyses: int
    risk_score_count: int
    average_risk_score: float | None
    minimum_risk_score: int | None
    maximum_risk_score: int | None


class DashboardSummary(BaseModel):
    # Legacy fields remain for clients already using the original summary endpoint.
    total_logs: int
    total_alerts: int
    total_threats: int
    open_alerts: int
    critical_alerts: int
    open_incidents: int
    resolved_incidents: int
    active_alerts: int
    severity_distribution: SeverityCounts
    recent_alerts: list[RecentAlert]
    recent_alert_count: int
    ai_analysis_stats: AIAnalysisStats


class TrendPoint(BaseModel):
    day: date
    logs: int
    threats: int
    alerts: int


class RiskDistributionItem(BaseModel):
    severity: str
    count: int


class RiskDistribution(BaseModel):
    items: list[RiskDistributionItem]
