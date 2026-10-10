from datetime import date

from pydantic import BaseModel


class DashboardSummary(BaseModel):
    total_logs: int
    total_alerts: int
    total_threats: int
    open_alerts: int
    critical_alerts: int
    open_incidents: int
    resolved_incidents: int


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
