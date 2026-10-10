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


class BruteForceRule(DetectionRule):
    rule_id = "brute_force"
    title = "Repeated failed authentication attempts"

    @property
    def window_seconds(self) -> int:
        return settings.brute_force_window_minutes * 60

    def evaluate(self, trigger: Log, window_logs: list[Log]) -> DetectionFinding | None:
        timestamp = event_time_utc(trigger)
        if timestamp is None or not trigger.source_ip or explicit_auth_outcome(trigger) != "failed":
            return None
        start = timestamp - timedelta(seconds=self.window_seconds)
        matches = [
            row
            for row in relevant_logs(trigger, window_logs, start, timestamp)
            if explicit_auth_outcome(row) == "failed"
            and (not trigger.username or row.username == trigger.username)
        ]
        if len(matches) <= settings.brute_force_threshold:
            return None
        first = event_time_utc(matches[0])
        last = event_time_utc(matches[-1])
        assert first is not None and last is not None
        return DetectionFinding(
            rule_id=self.rule_id,
            title=self.title,
            description=(
                f"{len(matches)} failed authentication attempts from {trigger.source_ip}"
                f"{f' for {trigger.username}' if trigger.username else ''} occurred within "
                f"{settings.brute_force_window_minutes} minutes."
            ),
            severity=Severity.HIGH,
            source_ip=trigger.source_ip,
            identity=trigger.username,
            first_seen=first,
            last_seen=last,
            occurrence_count=len(matches),
            related_log_ids=tuple(row.id for row in matches if row.id),
            evidence={
                "window_minutes": settings.brute_force_window_minutes,
                "threshold": settings.brute_force_threshold,
                "matching_events": len(matches),
                "username": trigger.username,
            },
        )
