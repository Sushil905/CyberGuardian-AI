from datetime import date, datetime, time, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.db import get_db
from app.models.user import User
from app.schemas.dashboard import (
    DashboardSummary,
    RiskDistribution,
    RiskDistributionItem,
    TrendPoint,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard Analytics"])


@router.get("/summary", response_model=DashboardSummary)
def summary(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    row = db.execute(
        text("""
            SELECT
              (SELECT COUNT(*) FROM logs) AS total_logs,
              (SELECT COUNT(*) FROM alerts) AS total_alerts,
              (SELECT COUNT(*) FROM threats WHERE is_anomaly = TRUE) AS total_threats,
              (SELECT COUNT(*) FROM alerts WHERE status IN ('new', 'open')) AS open_alerts,
              (SELECT COUNT(*) FROM alerts a
                JOIN risk_scores r ON r.id = a.risk_score_id
                WHERE r.severity = 'critical' AND a.status NOT IN ('resolved', 'false_positive')) AS critical_alerts,
              (SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating')) AS open_incidents,
              (SELECT COUNT(*) FROM incidents WHERE status = 'resolved') AS resolved_incidents
        """)
    ).mappings().one()
    return DashboardSummary(**row)


@router.get("/trends", response_model=list[TrendPoint])
def trends(
    days: int = Query(default=7, ge=1, le=90),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    utc_today = datetime.now(timezone.utc).date()
    start = datetime.combine(utc_today - timedelta(days=days - 1), time.min)
    rows = db.execute(
        text("""
            SELECT activity_day AS day,
                   SUM(log_count) AS logs,
                   SUM(threat_count) AS threats,
                   SUM(alert_count) AS alerts
            FROM (
              SELECT DATE(event_time) AS activity_day, COUNT(*) AS log_count,
                     0 AS threat_count, 0 AS alert_count
                FROM logs WHERE event_time >= :start AND event_time IS NOT NULL
                GROUP BY DATE(event_time)
              UNION ALL
              SELECT DATE(detected_at), 0, COUNT(*), 0
                FROM threats WHERE detected_at >= :start AND is_anomaly = TRUE
                GROUP BY DATE(detected_at)
              UNION ALL
              SELECT DATE(created_at), 0, 0, COUNT(*)
                FROM alerts WHERE created_at >= :start
                GROUP BY DATE(created_at)
            ) daily
            GROUP BY activity_day
            ORDER BY activity_day
        """),
        {"start": start},
    ).mappings().all()
    by_day = {row["day"]: row for row in rows}
    points = []
    for index in range(days):
        day = utc_today - timedelta(days=days - index - 1)
        row = by_day.get(day, {"day": day, "logs": 0, "threats": 0, "alerts": 0})
        points.append(TrendPoint(**row))
    return points


@router.get("/risk-distribution", response_model=RiskDistribution)
def risk_distribution(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    rows = db.execute(
        text("SELECT severity, COUNT(*) AS count FROM risk_scores GROUP BY severity")
    ).mappings().all()
    counts = {row["severity"]: int(row["count"]) for row in rows}
    severities = ("low", "medium", "high", "critical")
    return RiskDistribution(
        items=[RiskDistributionItem(severity=severity, count=counts.get(severity, 0)) for severity in severities]
    )
