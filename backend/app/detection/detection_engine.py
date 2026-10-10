from collections.abc import Iterable
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import settings
from app.detection.base_rule import DetectionFinding, DetectionRule, event_time_utc
from app.detection.repository import DetectionRepository
from app.detection.rules import (
    BruteForceRule,
    PortScanRule,
    PrivilegeEscalationRule,
    SuspiciousLoginRule,
)
from app.models.log import Log
from app.services.alert_service import AlertPersistenceError, AlertService


class DetectionRuleError(RuntimeError):
    """A rule failed during execution; the failing rule is named in the message."""


class DetectionEngine:
    def __init__(
        self,
        db: Session,
        rules: Iterable[DetectionRule] | None = None,
        repository: DetectionRepository | None = None,
        alert_service: AlertService | None = None,
    ):
        self.db = db
        self.rules = tuple(
            rules
            or (BruteForceRule(), PortScanRule(), SuspiciousLoginRule(), PrivilegeEscalationRule())
        )
        self.repository = repository or DetectionRepository(db)
        self.alert_service = alert_service or AlertService(db)
        self.last_alerts = []

    def evaluate_log(self, log: Log) -> list[DetectionFinding]:
        """Evaluate one committed log against bounded context and persist findings."""
        if not log.source_ip:
            return []
        timestamp = event_time_utc(log)
        if timestamp is None:
            return []
        self.last_alerts = []
        max_window = max((rule.window_seconds for rule in self.rules), default=0)
        start = timestamp - timedelta(seconds=max_window)
        try:
            logs = self.repository.context(
                log.source_ip,
                start.replace(tzinfo=None),
                timestamp.replace(tzinfo=None),
                settings.detection_context_max_logs,
            )
        except Exception as exc:
            self.db.rollback()
            raise DetectionRuleError("Unable to load bounded log context") from exc
        if log.id and all(item.id != log.id for item in logs):
            logs.append(log)
        findings = []
        for rule in self.rules:
            try:
                finding = rule.evaluate(log, logs)
            except Exception as exc:
                raise DetectionRuleError(f"Detection rule {rule.rule_id} failed") from exc
            if finding is not None:
                findings.append(finding)
        try:
            persisted_alerts = []
            for finding in findings:
                persisted_alerts.append(self.alert_service.persist(finding, log))
            if findings:
                self.db.commit()
            self.last_alerts = persisted_alerts
        except Exception as exc:
            self.db.rollback()
            if isinstance(exc, AlertPersistenceError):
                raise
            raise AlertPersistenceError("Unable to persist detection alert") from exc
        return findings

    def run_window(self, start: datetime, end: datetime, limit: int = 500) -> dict[str, int]:
        """Run deterministic rules on a bounded time range of eligible log candidates."""
        candidates = self.repository.candidates(
            start.replace(tzinfo=None), end.replace(tzinfo=None), limit
        )
        evaluated = 0
        findings = 0
        for log in candidates:
            evaluated += 1
            findings += len(self.evaluate_log(log))
        return {"analyzed": evaluated, "findings": findings}


def detection_rule_descriptions() -> list[dict[str, object]]:
    return [
        {
            "id": BruteForceRule.rule_id,
            "description": (
                "More than the configured failed authentication attempts from one source "
                "(and username when present)."
            ),
            "window_minutes": settings.brute_force_window_minutes,
            "threshold": settings.brute_force_threshold,
        },
        {
            "id": PortScanRule.rule_id,
            "description": (
                "More than the configured unique destination ports in firewall or "
                "explicit network events."
            ),
            "window_minutes": settings.port_scan_window_minutes,
            "threshold": settings.port_scan_threshold,
        },
        {
            "id": SuspiciousLoginRule.rule_id,
            "description": (
                "At least the configured failed authentication attempts followed by success "
                "for the same source and username."
            ),
            "window_minutes": settings.suspicious_login_window_minutes,
            "threshold": settings.suspicious_login_threshold,
        },
        {
            "id": PrivilegeEscalationRule.rule_id,
            "description": (
                "Explicit privileged role assignment marked unauthorized or suspicious "
                "by structured event fields."
            ),
            "window_minutes": 0,
            "threshold": 1,
        },
    ]
