from app.detection.base_rule import (
    DetectionFinding,
    DetectionRule,
    event_time_utc,
    normalized_event_type,
    structured_values,
)
from app.models.log import Log
from app.models.security import Severity

PRIVILEGE_EVENT_TYPES = {
    "privilege_assigned",
    "privilege_change",
    "role_changed",
    "role_assignment",
    "privileged_access_granted",
    "permission_granted",
}


class PrivilegeEscalationRule(DetectionRule):
    rule_id = "privilege_escalation"
    title = "Suspicious privileged access change"
    window_seconds = 0

    def evaluate(self, trigger: Log, window_logs: list[Log]) -> DetectionFinding | None:
        if not trigger.source_ip or normalized_event_type(trigger) not in PRIVILEGE_EVENT_TYPES:
            return None
        details = structured_values(trigger)
        target_role = (
            str(details.get("new_role", details.get("assigned_role", details.get("role", ""))))
            .strip()
            .casefold()
        )
        authorization = (
            str(
                details.get(
                    "authorization_status",
                    details.get("authorization", details.get("authorized", "")),
                )
            )
            .strip()
            .casefold()
        )
        outcome = (
            str(details.get("outcome", details.get("result", details.get("status", ""))))
            .strip()
            .casefold()
        )
        admin_change = target_role in {"admin", "administrator", "root", "superuser"}
        explicitly_unauthorized = authorization in {
            "false",
            "no",
            "unauthorized",
            "denied",
        } or outcome in {
            "unauthorized",
            "denied",
            "rejected",
        }
        marked_suspicious = details.get("suspicious") is True
        if not admin_change or not (explicitly_unauthorized or marked_suspicious):
            return None
        timestamp = event_time_utc(trigger)
        if timestamp is None:
            return None
        evidence = {
            "event_type": trigger.event_type,
            "target_role": target_role,
            "authorization_status": authorization or outcome,
            "username": trigger.username,
        }
        return DetectionFinding(
            rule_id=self.rule_id,
            title=self.title,
            description=(
                f"Structured event {trigger.event_type!r} assigned privileged role "
                f"{target_role!r} to {trigger.username or 'an unspecified user'}; "
                + (
                    "the event marks the change unauthorized."
                    if explicitly_unauthorized
                    else "the event explicitly marks the change as suspicious."
                )
            ),
            severity=Severity.HIGH if explicitly_unauthorized else Severity.MEDIUM,
            source_ip=trigger.source_ip,
            identity=trigger.username,
            first_seen=timestamp,
            last_seen=timestamp,
            occurrence_count=1,
            related_log_ids=(trigger.id,) if trigger.id else (),
            evidence=evidence,
        )
