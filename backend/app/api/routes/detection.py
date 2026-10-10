from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db import get_db
from app.detection.detection_engine import DetectionEngine, detection_rule_descriptions
from app.models.security import Alert
from app.models.user import UserRole
from app.schemas.detection import (
    DetectionRulesResponse,
    DetectionRunRequest,
    DetectionRunResult,
    DetectionStatusResponse,
)

router = APIRouter(prefix="/detection", tags=["Rule Based Detection"])
analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)


@router.get("/rules", response_model=DetectionRulesResponse)
def list_detection_rules(_user=Depends(analyst_or_admin)):
    return DetectionRulesResponse(rules=detection_rule_descriptions())


@router.get("/status", response_model=DetectionStatusResponse)
def detection_status(db: Session = Depends(get_db), _user=Depends(analyst_or_admin)):
    latest = db.scalar(select(func.max(Alert.last_seen)).where(Alert.detection_rule.is_not(None)))
    total = int(
        db.scalar(select(func.count(Alert.id)).where(Alert.detection_rule.is_not(None))) or 0
    )
    return DetectionStatusResponse(rule_alerts=total, latest_detection=latest)


@router.post("/run", response_model=DetectionRunResult)
def run_detection(
    payload: DetectionRunRequest,
    db: Session = Depends(get_db),
    _user=Depends(analyst_or_admin),
):
    end = payload.end_time.astimezone(UTC) if payload.end_time else datetime.now(UTC)
    start = payload.start_time.astimezone(UTC) if payload.start_time else end - timedelta(hours=1)
    if start > end:
        raise HTTPException(status_code=422, detail="start_time must not be later than end_time")
    if (end - start) > timedelta(hours=24):
        raise HTTPException(
            status_code=422, detail="Detection API runs are limited to a 24 hour window"
        )
    return DetectionEngine(db).run_window(start, end, payload.limit)
