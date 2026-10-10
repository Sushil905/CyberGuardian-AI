import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.config import settings
from app.db import get_db
from app.detection.isolation_forest import DETECTION_VERSION, IsolationForestDetector
from app.models.log import Log
from app.models.security import (
    Alert,
    AlertHistory,
    AlertStatus,
    Recommendation,
    RiskScore,
    Threat,
)
from app.models.user import User
from app.schemas.security import (
    DetectionRequest,
    DetectionRunResponse,
    RiskScoreResponse,
    ThreatResponse,
)
from app.services.recommendations import recommendations_for
from app.services.risk_scoring import SCORING_VERSION, score_threat

router = APIRouter(prefix="/detections", tags=["Threat Detection"])
threat_router = APIRouter(prefix="/threats", tags=["Threats"])
risk_router = APIRouter(prefix="/risk-scores", tags=["Risk Scores"])


def _risk_signals(log: Log, behavioral_anomaly: bool) -> dict[str, bool]:
    raw = log.raw_event if isinstance(log.raw_event, dict) else {}
    text = f"{log.event_type or ''} {raw}".casefold()
    login_event = any(term in text for term in ("login", "authentication", "auth"))
    failed_login = any(term in text for term in ("failed login", "login failed", "auth fail", "authentication failure"))
    unknown_location = str(log.location or raw.get("location") or "").casefold() in {
        "unknown", "unrecognized", "unrecognised", "new location"
    } or bool(raw.get("unknown_location"))
    sensitive = any(term in text for term in ("sensitive", "confidential", "restricted", ".pem", ".key", "payroll", "secret"))
    return {
        "failed_login": failed_login,
        "unknown_location_login": login_event and unknown_location,
        "sensitive_file_access": sensitive,
        "behavioral_anomaly": behavioral_anomaly,
    }


def _utc_naive(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


@router.post("", response_model=DetectionRunResponse)
def run_detection(
    payload: DetectionRequest,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if payload.start_time and payload.end_time:
        start_bound = _utc_naive(payload.start_time)
        end_bound = _utc_naive(payload.end_time)
        if start_bound > end_bound:
            raise HTTPException(status_code=422, detail="start_time must be earlier than or equal to end_time")
    start_time = _utc_naive(payload.start_time) if payload.start_time else (
        datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
    )
    query = select(Log).where(~select(Threat.id).where(Threat.log_id == Log.id).exists())
    query = query.where(Log.ingested_at >= start_time)
    if payload.end_time:
        query = query.where(Log.ingested_at <= _utc_naive(payload.end_time))
    logs = list(db.scalars(query.order_by(Log.ingested_at.desc()).limit(payload.limit)).all())
    detections = IsolationForestDetector().detect(logs)
    created_threats: list[Threat] = []
    created_alerts = 0
    try:
        for log, model_score, features in detections:
            threat = Threat(
                log_id=log.id,
                threat_type=features.pop("threat_type"),
                model_score=model_score,
                is_anomaly=True,
                features=features,
                detection_version=DETECTION_VERSION,
            )
            db.add(threat)
            db.flush()
            signals = _risk_signals(log, behavioral_anomaly=True)
            result = score_threat(**signals)
            risk_score = RiskScore(
                threat_id=threat.id,
                score=result.score,
                severity=result.severity,
                factors=result.factors,
                scoring_version=SCORING_VERSION,
            )
            db.add(risk_score)
            db.flush()
            if result.score >= settings.alert_risk_threshold:
                alert_id = str(uuid.uuid4())
                alert = Alert(
                    id=alert_id,
                    threat_id=threat.id,
                    risk_score_id=risk_score.id,
                    title=f"{result.severity.value.title()} {threat.threat_type.replace('_', ' ')}",
                    description=f"Risk score {result.score}/100 for log {log.id}.",
                    severity=result.severity,
                    status=AlertStatus.NEW,
                )
                db.add(alert)
                db.flush()
                db.add(
                    AlertHistory(
                        alert_id=alert.id,
                        changed_by=None,
                        old_status=None,
                        new_status=AlertStatus.NEW,
                        note="Alert created automatically by threat detection.",
                    )
                )
                db.add_all(recommendations_for(alert.id, result.factors))
                created_alerts += 1
            created_threats.append(threat)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return DetectionRunResponse(
        analyzed=len(logs),
        detections_created=len(created_threats),
        alerts_created=created_alerts,
        threats=created_threats,
    )


@threat_router.get("", response_model=list[ThreatResponse])
def list_threats(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.scalars(select(Threat).order_by(Threat.detected_at.desc()).offset(offset).limit(limit)).all()


@threat_router.get("/{threat_id}", response_model=ThreatResponse)
def get_threat(threat_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    threat = db.get(Threat, threat_id)
    if threat is None:
        raise HTTPException(status_code=404, detail="Threat not found")
    return threat


@risk_router.get("", response_model=list[RiskScoreResponse])
def list_risk_scores(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.scalars(select(RiskScore).order_by(RiskScore.scored_at.desc()).offset(offset).limit(limit)).all()


@risk_router.get("/{risk_score_id}", response_model=RiskScoreResponse)
def get_risk_score(risk_score_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    risk_score = db.get(RiskScore, risk_score_id)
    if risk_score is None:
        raise HTTPException(status_code=404, detail="Risk score not found")
    return risk_score
