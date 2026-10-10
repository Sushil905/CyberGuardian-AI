from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.models.log import Log
from app.models.security import (
    Alert,
    AlertHistory,
    AlertStatus,
    RiskScore,
    Severity,
    Threat,
)
from app.repositories.threat_events import ThreatEventRepository

RULE_VERSION = "soc-rules-v1"
FAILED_LOGIN_TYPES = {"login_failed", "failed_login", "login failed", "failed login"}
SUCCESS_LOGIN_TYPES = {"login_success", "successful_login", "login success", "successful login"}


def detect_and_create_alerts(db: Session, log: Log) -> list[Alert]:
    """Evaluate SOC rules for a newly ingested event and persist resulting alerts."""
    if not log.source_ip:
        return []

    event_time = log.created_at or datetime.now(UTC)
    if event_time.tzinfo is None:
        event_time = event_time.replace(tzinfo=UTC)
    repo = ThreatEventRepository(db)
    event_type = (log.event_type or "").strip().casefold()
    rules: list[tuple[str, str, str, Severity]] = []

    if event_type in FAILED_LOGIN_TYPES and repo.failed_logins(
        log.source_ip, event_time - timedelta(minutes=10), event_time
    ) > 5:
        rules.append((
            "brute_force",
            "Brute force activity detected",
            f"Source {log.source_ip} generated more than five failed logins within ten minutes.",
            Severity.CRITICAL,
        ))

    if log.destination_port is not None and repo.accessed_port_count(
        log.source_ip, event_time - timedelta(minutes=5), event_time
    ) > 20:
        rules.append((
            "port_scan",
            "Port scan activity detected",
            f"Source {log.source_ip} accessed more than twenty distinct ports within five minutes.",
            Severity.HIGH,
        ))

    if event_type in SUCCESS_LOGIN_TYPES and repo.failed_login_before_success(
        log.source_ip, event_time - timedelta(minutes=10), event_time
    ):
        rules.append((
            "suspicious_login",
            "Suspicious login sequence detected",
            f"Source {log.source_ip} had multiple failed logins followed by a successful login.",
            Severity.HIGH,
        ))

    if not rules:
        return []

    score_for_severity = {
        Severity.LOW: 20,
        Severity.MEDIUM: 45,
        Severity.HIGH: 75,
        Severity.CRITICAL: 95,
    }
    threat = Threat(
        log_id=log.id,
        threat_type=rules[0][0],
        model_score=1.0,
        is_anomaly=True,
        features={"rules": [rule[0] for rule in rules], "source_ip": log.source_ip},
        detection_version=RULE_VERSION,
    )
    db.add(threat)
    db.flush()
    alerts = []
    for rule_code, title, description, severity in rules:
        risk_score = RiskScore(
            threat_id=threat.id,
            score=score_for_severity[severity],
            severity=severity,
            factors={"rules": [rule_code]},
            scoring_version=RULE_VERSION,
        )
        db.add(risk_score)
        db.flush()
        alert = Alert(
            threat_id=threat.id,
            risk_score_id=risk_score.id,
            title=title,
            description=description,
            severity=severity,
            status=AlertStatus.NEW,
        )
        db.add(alert)
        db.flush()
        db.add(AlertHistory(
            alert_id=alert.id,
            changed_by=None,
            old_status=None,
            new_status=AlertStatus.NEW,
            note=f"Automatically created by {RULE_VERSION} ({rule_code}).",
        ))
        alerts.append(alert)

    return alerts
