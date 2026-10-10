from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import IPvAnyAddress
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.api.dependencies import require_roles
from app.db import get_db
from app.models.security import (
    Alert,
    AlertHistory,
    AlertStatus,
    Recommendation,
    RiskScore,
    Severity,
)
from app.models.user import User, UserRole
from app.schemas.security import (
    AlertHistoryResponse,
    AlertPage,
    AlertResponse,
    AlertUpdateRequest,
    RecommendationResponse,
    RecommendationUpdateRequest,
)
from app.services.alert_service import (
    AlertNotFoundError,
    AlertService,
    InvalidAlertStatusTransition,
)

router = APIRouter(prefix="/alerts", tags=["Alert Management"])
analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)


def _alert_response(
    alert: Alert,
    risk_score: RiskScore,
    history: list[AlertHistory] | None = None,
    recommendations: list[Recommendation] | None = None,
) -> AlertResponse:
    return AlertResponse(
        id=alert.id,
        threat_id=alert.threat_id,
        risk_score_id=alert.risk_score_id,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status=alert.status,
        assigned_to=alert.assigned_to,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
        resolved_at=alert.resolved_at,
        risk_score=risk_score,
        history=[AlertHistoryResponse.model_validate(row) for row in history or []],
        recommendations=[
            RecommendationResponse.model_validate(row) for row in recommendations or []
        ],
        detection_rule=alert.detection_rule,
        source_ip=alert.source_ip,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        occurrence_count=alert.occurrence_count,
        evidence=alert.evidence,
        related_log_ids=[log.id for log in alert.related_logs],
    )


@router.get("", response_model=AlertPage)
def list_alerts(
    status_filter: AlertStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = None,
    assigned_to: str | None = Query(default=None, min_length=1, max_length=36),
    unassigned: bool = False,
    detection_rule: str | None = Query(default=None, min_length=1, max_length=100),
    source_ip: IPvAnyAddress | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    if assigned_to is not None and unassigned:
        raise HTTPException(
            status_code=422, detail="assigned_to and unassigned cannot be used together"
        )
    filters = []
    if status_filter:
        filters.append(Alert.status == status_filter)
    if severity:
        filters.append(Alert.severity == severity)
    if assigned_to is not None:
        filters.append(Alert.assigned_to == assigned_to)
    elif unassigned:
        filters.append(Alert.assigned_to.is_(None))
    if detection_rule:
        filters.append(Alert.detection_rule == detection_rule)
    if source_ip:
        filters.append(Alert.source_ip == str(source_ip))
    total = (
        db.scalar(
            select(func.count())
            .select_from(Alert)
            .join(RiskScore, Alert.risk_score_id == RiskScore.id)
            .where(*filters)
        )
        or 0
    )
    rows = db.execute(
        select(Alert, RiskScore)
        .options(selectinload(Alert.related_logs))
        .join(RiskScore, Alert.risk_score_id == RiskScore.id)
        .where(*filters)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return AlertPage(
        items=[_alert_response(alert, score) for alert, score in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{alert_id}", response_model=AlertResponse)
def get_alert(alert_id: str, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)):
    row = db.execute(
        select(Alert, RiskScore)
        .options(selectinload(Alert.related_logs))
        .join(RiskScore, Alert.risk_score_id == RiskScore.id)
        .where(Alert.id == alert_id)
    ).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert, risk_score = row
    history = db.scalars(
        select(AlertHistory)
        .where(AlertHistory.alert_id == alert_id)
        .order_by(AlertHistory.created_at)
    ).all()
    recommendations = db.scalars(
        select(Recommendation)
        .where(Recommendation.alert_id == alert_id)
        .order_by(Recommendation.created_at)
    ).all()
    return _alert_response(alert, risk_score, history, recommendations)


@router.patch("/{alert_id}", response_model=AlertResponse)
def update_alert(
    alert_id: str,
    payload: AlertUpdateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    old_status = alert.status
    old_assignee_id = alert.assigned_to
    status_changed = payload.status is not None and payload.status != old_status
    assignment_requested = "assigned_to" in payload.model_fields_set
    assignment_changed = assignment_requested and payload.assigned_to != old_assignee_id
    if "assigned_to" in payload.model_fields_set:
        if payload.assigned_to is not None:
            assignee = db.get(User, payload.assigned_to)
            if assignee is None or not assignee.is_active:
                raise HTTPException(status_code=422, detail="Assignee must be an active user")
    if not status_changed and not assignment_changed:
        raise HTTPException(status_code=422, detail="No alert changes supplied")
    history_note = (payload.note or "").strip() or None
    if assignment_changed:
        assignment_summary = (
            f"Assignee changed from {old_assignee_id or 'unassigned'} to "
            f"{payload.assigned_to or 'unassigned'}."
        )
        history_note = (
            f"{history_note} {assignment_summary}" if history_note else assignment_summary
        )
    if status_changed:
        try:
            AlertService(db).transition_status(alert.id, payload.status, user.id, history_note)
        except AlertNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Alert not found") from exc
        except InvalidAlertStatusTransition as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    if assignment_changed:
        alert.assigned_to = payload.assigned_to
        if not status_changed:
            db.add(
                AlertHistory(
                    alert_id=alert.id,
                    changed_by=user.id,
                    old_status=old_status,
                    new_status=old_status,
                    note=history_note,
                )
            )
    db.commit()
    return get_alert(alert_id, db, user)


@router.get("/{alert_id}/history", response_model=list[AlertHistoryResponse])
def get_alert_history(
    alert_id: str, db: Session = Depends(get_db), _: User = Depends(analyst_or_admin)
):
    if db.get(Alert, alert_id) is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return db.scalars(
        select(AlertHistory)
        .where(AlertHistory.alert_id == alert_id)
        .order_by(AlertHistory.created_at)
    ).all()


@router.patch(
    "/{alert_id}/recommendations/{recommendation_id}", response_model=RecommendationResponse
)
def update_recommendation(
    alert_id: str,
    recommendation_id: str,
    payload: RecommendationUpdateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    if db.get(Alert, alert_id) is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    recommendation = db.scalar(
        select(Recommendation).where(
            Recommendation.id == recommendation_id,
            Recommendation.alert_id == alert_id,
        )
    )
    if recommendation is None:
        raise HTTPException(status_code=404, detail="Recommendation not found")
    recommendation.completed_at = datetime.now(UTC) if payload.completed else None
    db.commit()
    db.refresh(recommendation)
    return recommendation
