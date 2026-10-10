from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime

from app.models.log import Log
from app.models.security import Severity


@dataclass(frozen=True)
class DetectionFinding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    source_ip: str
    identity: str | None
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    related_log_ids: tuple[str, ...]
    evidence: dict[str, object]


class DetectionRule(ABC):
    rule_id: str
    title: str
    window_seconds: int

    @abstractmethod
    def evaluate(self, trigger: Log, window_logs: list[Log]) -> DetectionFinding | None:
        """Return a finding when a triggering event completes this rule."""


def event_time_utc(log: Log) -> datetime | None:
    value = log.event_time or log.ingested_at
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def normalized_event_type(log: Log) -> str:
    return "_".join((log.event_type or "").strip().casefold().replace("-", " ").split())


def structured_values(log: Log) -> dict[str, object]:
    values: dict[str, object] = {}
    if isinstance(log.raw_event, dict):
        values.update({str(key).casefold(): value for key, value in log.raw_event.items()})
    if isinstance(log.event_metadata, dict):
        values.update({str(key).casefold(): value for key, value in log.event_metadata.items()})
    return values


def explicit_auth_outcome(log: Log) -> str | None:
    event_type = normalized_event_type(log)
    failures = {
        "login_failed",
        "failed_login",
        "authentication_failed",
        "auth_failure",
        "login_failure",
        "failed_authentication",
    }
    successes = {
        "login_success",
        "successful_login",
        "authentication_success",
        "auth_success",
        "login_succeeded",
        "successful_authentication",
    }
    implied = "failed" if event_type in failures else "success" if event_type in successes else None
    explicit = structured_values(log)
    supplied = explicit.get("outcome", explicit.get("result", explicit.get("status")))
    if supplied is not None:
        value = str(supplied).strip().casefold().replace("-", "_").replace(" ", "_")
        structured = (
            "failed"
            if value in {"failure", "failed", "fail", "denied", "error"}
            else "success"
            if value in {"success", "successful", "succeeded", "passed", "allowed"}
            else None
        )
        if implied is not None and structured is not None and implied != structured:
            return None
        return structured or implied
    return implied


def relevant_logs(trigger: Log, logs: list[Log], start: datetime, end: datetime) -> list[Log]:
    rows = []
    for log in logs:
        stamp = event_time_utc(log)
        if stamp is not None and log.source_ip == trigger.source_ip and start <= stamp <= end:
            rows.append(log)
    return sorted(rows, key=lambda row: (event_time_utc(row), row.id or ""))
