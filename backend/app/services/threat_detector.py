"""Compatibility import for the modular rule detection engine."""

from sqlalchemy.orm import Session

from app.detection.detection_engine import DetectionEngine
from app.models.log import Log
from app.models.security import Alert


def detect_and_create_alerts(db: Session, log: Log) -> list[Alert]:
    """Evaluate one already-persisted log and return alerts for current findings."""
    engine = DetectionEngine(db)
    engine.evaluate_log(log)
    return list(engine.last_alerts)
