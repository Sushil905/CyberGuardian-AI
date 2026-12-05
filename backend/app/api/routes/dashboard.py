from datetime import UTC, datetime, time, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db import get_db
from app.models.log import Log
from app.models.security import (
    AIAnalysisHistory,
    Alert,
    AlertStatus,
    Incident,
    IncidentStatus,
    RiskScore,
    Severity,
    Threat,
)
from app.models.user import User, UserRole
from app.schemas.dashboard import (
    AIAnalysisStats,
    DashboardSummary,
    RecentAlert,
    RiskDistribution,
    RiskDistributionItem,
    SeverityCounts,
    TrendPoint,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard Analytics"])
analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)
TERMINAL_ALERT_STATUSES = (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE)
SEVERITIES = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


@router.get("/summary", response_model=DashboardSummary)
def summary(db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    total_logs = db.query(func.count(Log.id)).scalar() or 0
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    active_alerts = (
        db.query(func.count(Alert.id))
        .filter(~Alert.status.in_(TERMINAL_ALERT_STATUSES))
        .scalar()
        or 0
    )
    status_open_alerts = db.query(func.count(Alert.id)).filter(
        Alert.status.in_((AlertStatus.NEW, AlertStatus.OPEN))
    ).scalar() or 0
    critical_alerts = db.query(func.count(Alert.id)).filter(
        Alert.severity == Severity.CRITICAL,
        ~Alert.status.in_(TERMINAL_ALERT_STATUSES),
    ).scalar() or 0

    severity_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    severity_counts = {severity.value: count for severity, count in severity_rows}

    now = datetime.now(UTC).replace(tzinfo=None)
    recent_cutoff = now - timedelta(hours=24)
    recent_alert_count = (
        db.query(func.count(Alert.id)).filter(Alert.created_at >= recent_cutoff).scalar() or 0
    )
    recent_alerts = (
        db.query(Alert)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(10)
        .all()
    )

    risk_value = AIAnalysisHistory.analysis_result["risk_score"].as_integer()
    analysis_row = db.query(
        func.count(AIAnalysisHistory.id),
        func.count(risk_value),
        func.avg(risk_value),
        func.min(risk_value),
        func.max(risk_value),
    ).one()

    open_incidents = db.query(func.count(Incident.id)).filter(
        Incident.status.in_((IncidentStatus.OPEN, IncidentStatus.INVESTIGATING))
    ).scalar() or 0
    resolved_incidents = db.query(func.count(Incident.id)).filter(
        Incident.status == IncidentStatus.RESOLVED
    ).scalar() or 0
    total_threats = (
        db.query(func.count(Threat.id)).filter(Threat.is_anomaly.is_(True)).scalar() or 0
    )

    return DashboardSummary(
        total_logs=total_logs,
        total_alerts=total_alerts,
        total_threats=total_threats,
        open_alerts=status_open_alerts,
        critical_alerts=critical_alerts,
        open_incidents=open_incidents,
        resolved_incidents=resolved_incidents,
        active_alerts=active_alerts,
        severity_distribution=SeverityCounts(**{
            severity.value: severity_counts.get(severity.value, 0) for severity in SEVERITIES
        }),
        # Return only non-sensitive display fields. Alert descriptions and log evidence are omitted.
        recent_alerts=[RecentAlert.model_validate(alert) for alert in recent_alerts],
        recent_alert_count=recent_alert_count,
        ai_analysis_stats=AIAnalysisStats(
            total_analyses=analysis_row[0],
            risk_score_count=analysis_row[1],
            average_risk_score=float(analysis_row[2]) if analysis_row[2] is not None else None,
            minimum_risk_score=analysis_row[3],
            maximum_risk_score=analysis_row[4],
        ),
    )


@router.get("/trends", response_model=list[TrendPoint])
def trends(
    days: int = Query(default=7, ge=1, le=90),
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    """Return daily UTC counts for the inclusive range ending today (1–90 days)."""
    utc_today = datetime.now(UTC).date()
    start_day = utc_today - timedelta(days=days - 1)
    start = datetime.combine(start_day, time.min)
    end = datetime.combine(utc_today + timedelta(days=1), time.min)
    rows = db.execute(
        text("""
            SELECT activity_day AS day,
                   SUM(log_count) AS logs,
                   SUM(threat_count) AS threats,
                   SUM(alert_count) AS alerts
            FROM (
              SELECT DATE(COALESCE(event_time, ingested_at)) AS activity_day,
                     COUNT(*) AS log_count, 0 AS threat_count, 0 AS alert_count
                FROM logs
               WHERE COALESCE(event_time, ingested_at) >= :start
                 AND COALESCE(event_time, ingested_at) < :end
               GROUP BY DATE(COALESCE(event_time, ingested_at))
              UNION ALL
              SELECT DATE(detected_at), 0, COUNT(*), 0
                FROM threats
               WHERE detected_at >= :start AND detected_at < :end AND is_anomaly = TRUE
               GROUP BY DATE(detected_at)
              UNION ALL
              SELECT DATE(created_at), 0, 0, COUNT(*)
                FROM alerts
               WHERE created_at >= :start AND created_at < :end
               GROUP BY DATE(created_at)
            ) daily
            GROUP BY activity_day
            ORDER BY activity_day
        """),
        {"start": start, "end": end},
    ).mappings().all()
    by_day = {row["day"]: row for row in rows}
    points = []
    for index in range(days):
        day = start_day + timedelta(days=index)
        row = by_day.get(day) or by_day.get(day.isoformat())
        points.append(
            TrendPoint(
                day=day,
                logs=int(row["logs"]) if row else 0,
                threats=int(row["threats"]) if row else 0,
                alerts=int(row["alerts"]) if row else 0,
            )
        )
    return points


@router.get("/risk-distribution", response_model=RiskDistribution)
def risk_distribution(db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    rows = db.query(RiskScore.severity, func.count(RiskScore.id)).group_by(RiskScore.severity).all()
    counts = {severity.value: count for severity, count in rows}
    return RiskDistribution(
        items=[
            RiskDistributionItem(severity=severity.value, count=counts.get(severity.value, 0))
            for severity in SEVERITIES
        ]
    )
