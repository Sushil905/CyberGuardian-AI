from datetime import timedelta

from app.core.config import settings
from app.detection.base_rule import (
    DetectionFinding,
    DetectionRule,
    event_time_utc,
    explicit_auth_outcome,
    relevant_logs,
)
from app.models.log import Log
from app.models.security import Severity


class SuspiciousLoginRule(DetectionRule):
    rule_id = "suspicious_login"
    title = "Suspicious login sequence detected"

    @property
    def window_seconds(self) -> int:
        return settings.suspicious_login_window_minutes * 60

    def evaluate(self, trigger: Log, window_logs: list[Log]) -> DetectionFinding | None:
        timestamp = event_time_utc(trigger)
        if (
            timestamp is None
            or not trigger.source_ip
            or not trigger.username
            or explicit_auth_outcome(trigger) != "success"
        ):
            return None
        start = timestamp - timedelta(seconds=self.window_seconds)
        sequence = [
            row
            for row in relevant_logs(trigger, window_logs, start, timestamp)
            if row.username == trigger.username
            and explicit_auth_outcome(row) in {"failed", "success"}
        ]
        successes = [row for row in sequence if explicit_auth_outcome(row) == "success"]
        if not successes or successes[-1].id != trigger.id:
            return None
        success_position = sequence.index(trigger)
        failures = [
            row for row in sequence[:success_position] if explicit_auth_outcome(row) == "failed"
        ]
        if len(failures) < settings.suspicious_login_threshold:
            return None
        first = event_time_utc(failures[0])
        last = timestamp
        assert first is not None
        related = failures + [trigger]
        return DetectionFinding(
            rule_id=self.rule_id,
            title=self.title,
            description=(
                f"{len(failures)} failed login attempts for {trigger.username} from "
                f"{trigger.source_ip} were followed by a successful login within "
                f"{settings.suspicious_login_window_minutes} minutes."
            ),
            severity=Severity.HIGH,
            source_ip=trigger.source_ip,
            identity=trigger.username,
            first_seen=first,
            last_seen=last,
            occurrence_count=len(related),
            related_log_ids=tuple(row.id for row in related if row.id),
            evidence={
                "window_minutes": settings.suspicious_login_window_minutes,
                "failed_attempts": len(failures),
                "username": trigger.username,
                "successful_event_id": trigger.id,
            },
        )
