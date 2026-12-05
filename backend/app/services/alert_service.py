from __future__ import annotations

import hashlib
import json
import asyncio
import logging
from collections.abc import Mapping, Set
from datetime import UTC, datetime

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from app.detection.base_rule import DetectionFinding
from app.models.log import Log
from app.models.security import (
    Alert,
    AlertHistory,
    AlertStatus,
    RiskScore,
    Severity,
    Threat,
    alert_logs,
)
from app.services.notifications import NotificationService, NotificationChannel
from app.core.websocket import manager as ws_manager

logger = logging.getLogger(__name__)

class AlertPersistenceError(RuntimeError):
    """Rule findings could not be saved as alerts."""

class AlertNotFoundError(LookupError):
    """An alert requested for workflow management does not exist."""

class InvalidAlertStatusTransition(ValueError):
    """The requested alert status transition is not permitted."""

    def __init__(self, current: AlertStatus, requested: AlertStatus | str):
        self.current = current
        self.requested = requested
        requested_value = requested.value if isinstance(requested, AlertStatus) else str(requested)
        super().__init__(f"Cannot transition alert from {current.value} to {requested_value}")

ALERT_STATUS_TRANSITIONS = {
    AlertStatus.NEW: frozenset({AlertStatus.INVESTIGATING, AlertStatus.FALSE_POSITIVE}),
    AlertStatus.OPEN: frozenset({AlertStatus.INVESTIGATING, AlertStatus.FALSE_POSITIVE}),
    AlertStatus.INVESTIGATING: frozenset(
        {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE, AlertStatus.NEW}
    ),
    AlertStatus.RESOLVED: frozenset({AlertStatus.INVESTIGATING}),
    AlertStatus.FALSE_POSITIVE: frozenset({AlertStatus.INVESTIGATING}),
}

_SCORES = {
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 75,
    Severity.CRITICAL: 95,
}

def _correlation_key(finding: DetectionFinding) -> str:
    window_seconds = int(finding.evidence.get("window_minutes", 0) or 5) * 60
    bucket = int(finding.last_seen.timestamp()) // max(window_seconds, 60)
    payload = json.dumps(
        [finding.rule_id, finding.source_ip, finding.identity or "", bucket],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def _utc_naive(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC).replace(tzinfo=None)
    return value.astimezone(UTC).replace(tzinfo=None)

class AlertService:
    """Correlates rule findings to existing alerts and links supporting logs."""

    def __init__(
        self,
        db: Session,
        status_transitions: Mapping[AlertStatus, Set[AlertStatus]] | None = None,
        notification_service: NotificationService | None = None,
    ):
        self.db = db
        self.status_transitions = (
            ALERT_STATUS_TRANSITIONS if status_transitions is None else status_transitions
        )
        self.notification_service = notification_service

    def transition_status(
        self,
        alert_id: str,
        new_status: AlertStatus,
        acting_user_id: str,
        note: str | None = None,
    ) -> Alert:
        """Apply an allowed status transition and stage its audit-history row."""
        alert = self.db.get(Alert, alert_id)
        if alert is None:
            raise AlertNotFoundError("Alert not found")
        if not isinstance(new_status, AlertStatus):
            try:
                new_status = AlertStatus(new_status)
            except (TypeError, ValueError):
                raise InvalidAlertStatusTransition(alert.status, new_status)
        if new_status not in self.status_transitions.get(alert.status, frozenset()):
            raise InvalidAlertStatusTransition(alert.status, new_status)

        old_status = alert.status
        alert.status = new_status
        alert.resolved_at = (
            datetime.now(UTC)
            if new_status in {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE}
            else None
        )
        self.db.add(
            AlertHistory(
                alert_id=alert.id,
                changed_by=acting_user_id,
                old_status=old_status,
                new_status=new_status,
                note=note,
            )
        )
        return alert

    def persist(self, finding: DetectionFinding, trigger: Log) -> Alert:
        key = _correlation_key(finding)
        alert = self.db.scalar(select(Alert).where(Alert.correlation_key == key))
        if alert is None:
            threat = self.db.scalar(select(Threat).where(Threat.log_id == trigger.id))
            if threat is None:
                threat = Threat(
                    log_id=trigger.id,
                    threat_type=finding.rule_id,
                    model_score=1.0,
                    is_anomaly=True,
                    features={"rule": finding.rule_id, "evidence": finding.evidence},
                    detection_version="rule-engine-v1",
                )
                self.db.add(threat)
                self.db.flush()
            else:
                existing_rules = (
                    threat.features.get("rule_findings", [])
                    if isinstance(threat.features, dict)
                    else []
                )
                if finding.rule_id not in existing_rules:
                    threat.features = {
                        **(threat.features or {}),
                        "rule_findings": [*existing_rules, finding.rule_id],
                    }

            risk_score = RiskScore(
                threat_id=threat.id,
                score=_SCORES[finding.severity],
                severity=finding.severity,
                factors={"rule": finding.rule_id, **finding.evidence},
                scoring_version="rule-engine-v1",
            )
            self.db.add(risk_score)
            self.db.flush()
            alert = Alert(
                threat_id=threat.id,
                risk_score_id=risk_score.id,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                status=AlertStatus.NEW,
                detection_rule=finding.rule_id,
                source_ip=finding.source_ip,
                first_seen=_utc_naive(finding.first_seen),
                last_seen=_utc_naive(finding.last_seen),
                occurrence_count=0,
                correlation_key=key,
                evidence=finding.evidence,
            )
            self.db.add(alert)
            self.db.flush()
            self.db.add(
                AlertHistory(
                    alert_id=alert.id,
                    changed_by=None,
                    old_status=None,
                    new_status=AlertStatus.NEW,
                    note=f"Automatically created by rule {finding.rule_id}.",
                )
            )
        else:
            first_seen = _utc_naive(finding.first_seen)
            last_seen = _utc_naive(finding.last_seen)
            old_first = _utc_naive(alert.first_seen) if alert.first_seen else first_seen
            old_last = _utc_naive(alert.last_seen) if alert.last_seen else last_seen
            alert.first_seen = min(first_seen, old_first)
            alert.last_seen = max(last_seen, old_last)
            alert.description = finding.description
            alert.evidence = finding.evidence

        related_ids = set(finding.related_log_ids)
        related_ids.add(trigger.id)
        existing_ids = (
            set(
                self.db.scalars(
                    select(alert_logs.c.log_id).where(
                        alert_logs.c.alert_id == alert.id,
                        alert_logs.c.log_id.in_(related_ids),
                    )
                )
                .all()
            )
            if related_ids
            else set()
        )
        missing_ids = related_ids - existing_ids
        if missing_ids:
            self.db.execute(
                insert(alert_logs),
                [{"alert_id": alert.id, "log_id": log_id} for log_id in missing_ids],
            )
        alert.occurrence_count = int(
            self.db.scalar(
                select(func.count())
                .select_from(alert_logs)
                .where(alert_logs.c.alert_id == alert.id)
            )
            or 0
        )
        alert.updated_at = datetime.now(UTC)
        self.db.flush()

        # --- Real-time & Notification Integration ---
        alert_data = {
            "id": alert.id,
            "title": alert.title,
            "severity": alert.severity.value,
            "description": alert.description,
            "source_ip": alert.source_ip,
            "timestamp": alert.updated_at.isoformat()
        }

        # 1. Real-time Broadcast via WebSockets
        try:
            asyncio.create_task(ws_manager.broadcast({
                "type": "NEW_ALERT",
                "data": alert_data
            }))
        except Exception as e:
            logger.error(f"WebSocket broadcast failed for alert {alert.id}: {e}")

        # 2. External Notifications (Email/Slack)
        if self.notification_service:
            try:
                if alert.severity == Severity.CRITICAL:
                    # In production, delegate to background tasks
                    asyncio.create_task(self.notification_service.notify_critical_alert(
                        alert.id, alert.severity.value, alert.title, alert.description
                    ))
                elif alert.severity == Severity.HIGH:
                    asyncio.create_task(self.notification_service.send_notification(
                        NotificationChannel.SLACK,
                        f"High Severity Alert: {alert.title}",
                        context=alert_data
                    ))
            except Exception as e:
                logger.error(f"Notification failed for alert {alert.id}: {e}")

        return alert
