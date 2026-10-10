from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.detection.base_rule import event_time_utc
from app.detection.detection_engine import DetectionEngine, DetectionRuleError
from app.detection.rules.brute_force import BruteForceRule
from app.detection.rules.port_scan import PortScanRule
from app.detection.rules.privilege_escalation import PrivilegeEscalationRule
from app.detection.rules.suspicious_login import SuspiciousLoginRule
from app.models.log import EventSeverity, Log, LogCategory
from app.models.security import Alert, AlertHistory, Severity, alert_logs


def make_log(
    index: int,
    *,
    event_type: str = "login_failed",
    category: LogCategory = LogCategory.AUTHENTICATION,
    minutes_ago: int = 0,
    username: str | None = "alice",
    source_ip: str | None = "192.0.2.10",
    destination_port: int | None = None,
    raw_event: dict | None = None,
    metadata: dict | None = None,
) -> Log:
    stamp = datetime.now(UTC) - timedelta(minutes=minutes_ago) + timedelta(seconds=index)
    return Log(
        id=f"log-{index}",
        event_id=f"event-{index}",
        category=category,
        event_type=event_type,
        severity=EventSeverity.LOW,
        source_ip=source_ip,
        destination_port=destination_port,
        username=username,
        event_time=stamp,
        ingested_at=stamp,
        raw_event=raw_event or {},
        event_metadata=metadata,
    )


def test_brute_force_below_threshold_and_above_threshold():
    rule = BruteForceRule()
    logs = [make_log(i) for i in range(5)]
    assert rule.evaluate(logs[-1], logs) is None
    logs = [make_log(i) for i in range(6)]
    finding = rule.evaluate(logs[-1], logs)
    assert finding is not None
    assert finding.rule_id == "brute_force"
    assert finding.severity == Severity.HIGH
    assert finding.occurrence_count == 6
    assert len(finding.related_log_ids) == 6


def test_rule_timestamps_are_normalized_to_utc():
    local_time = datetime(2026, 10, 1, 12, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    log = make_log(40)
    log.event_time = local_time
    assert event_time_utc(log) == datetime(2026, 10, 1, 6, 30, tzinfo=UTC)


def test_brute_force_ignores_events_outside_window_and_unconfirmed_auth_event():
    rule = BruteForceRule()
    logs = [make_log(i, minutes_ago=20) for i in range(6)] + [make_log(6)]
    assert rule.evaluate(logs[-1], logs) is None
    ambiguous = make_log(7, event_type="authentication", raw_event={"message": "bad password"})
    assert rule.evaluate(ambiguous, [ambiguous]) is None
    mismatch = make_log(8, raw_event={"result": "success"})
    assert rule.evaluate(mismatch, [mismatch]) is None


def test_port_scan_threshold_and_duplicate_destination_ports():
    rule = PortScanRule()
    logs = [
        make_log(
            i,
            event_type="firewall_denied",
            category=LogCategory.FIREWALL,
            destination_port=(i % 20) + 1,
        )
        for i in range(21)
    ]
    assert rule.evaluate(logs[-1], logs) is None
    logs.append(
        make_log(
            21,
            event_type="firewall_denied",
            category=LogCategory.FIREWALL,
            destination_port=21,
        )
    )
    finding = rule.evaluate(logs[-1], logs)
    assert finding is not None
    assert finding.evidence["unique_destination_ports"] == 21
    assert len(finding.related_log_ids) == 22
    ordinary = make_log(
        30, event_type="application_request", category=LogCategory.APPLICATION, destination_port=443
    )
    assert rule.evaluate(ordinary, [ordinary]) is None


def test_suspicious_login_requires_ordered_same_identity_and_complete_fields():
    rule = SuspiciousLoginRule()
    failures = [make_log(i) for i in range(3)]
    success = make_log(4, event_type="login_success")
    finding = rule.evaluate(success, failures + [success])
    assert finding is not None
    assert finding.evidence["failed_attempts"] == 3
    assert len(finding.related_log_ids) == 4

    wrong_order = [
        make_log(i, event_type="login_success" if i == 0 else "login_failed") for i in range(4)
    ]
    assert rule.evaluate(wrong_order[0], wrong_order) is None
    no_username = make_log(7, event_type="login_success", username=None)
    assert rule.evaluate(no_username, [*failures, no_username]) is None
    no_ip = make_log(8, event_type="login_success", source_ip=None)
    assert rule.evaluate(no_ip, [*failures, no_ip]) is None
    other_identity = [*failures, make_log(9, event_type="login_success", username="bob")]
    assert rule.evaluate(other_identity[-1], other_identity) is None


def test_privilege_escalation_requires_explicit_structured_evidence():
    rule = PrivilegeEscalationRule()
    confirmed = make_log(
        1,
        event_type="role_changed",
        category=LogCategory.SYSTEM,
        metadata={"new_role": "admin", "authorized": False},
    )
    finding = rule.evaluate(confirmed, [confirmed])
    assert finding is not None and finding.severity == Severity.HIGH
    suspicious = make_log(
        2,
        event_type="privilege_assigned",
        category=LogCategory.SYSTEM,
        metadata={"new_role": "administrator", "suspicious": True},
    )
    assert rule.evaluate(suspicious, [suspicious]).severity == Severity.MEDIUM
    generic_failure = make_log(3, event_type="login_failed", metadata={"authorized": False})
    assert rule.evaluate(generic_failure, [generic_failure]) is None
    no_role = make_log(4, event_type="role_changed", metadata={"authorized": False})
    assert rule.evaluate(no_role, [no_role]) is None


def test_detection_alert_persistence_is_correlated_and_retry_safe(test_session_factory):
    db = test_session_factory()
    logs = [make_log(i) for i in range(6)]
    db.add_all(logs)
    db.commit()

    engine = DetectionEngine(db, rules=[BruteForceRule()])
    findings = engine.evaluate_log(logs[-1])
    assert len(findings) == 1
    alert = db.query(Alert).filter_by(detection_rule="brute_force").one()
    assert alert.severity == Severity.HIGH
    assert alert.occurrence_count == 6
    assert alert.source_ip == logs[-1].source_ip
    assert alert.first_seen is not None and alert.last_seen is not None
    assert db.query(AlertHistory).filter_by(alert_id=alert.id).count() == 1

    engine.evaluate_log(logs[-1])
    assert db.query(Alert).filter_by(detection_rule="brute_force").count() == 1
    assert db.query(Alert).filter_by(id=alert.id).one().occurrence_count == 6
    assert (
        db.scalar(
            select(func.count()).select_from(alert_logs).where(alert_logs.c.alert_id == alert.id)
        )
        == 6
    )
    db.close()


class BrokenContextRepository:
    def context(self, *args, **kwargs):
        raise RuntimeError("database unavailable")


def test_database_context_failure_is_visible_and_rolled_back(test_session_factory):
    db = test_session_factory()
    log = make_log(1)
    with pytest.raises(DetectionRuleError, match="bounded log context"):
        DetectionEngine(db, repository=BrokenContextRepository()).evaluate_log(log)
    assert not db.in_transaction()
    db.close()


def test_detection_api_is_protected_and_bounded(client):
    unauthenticated = client.get("/api/v1/detection/rules")
    assert unauthenticated.status_code == 401
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "rules@example.com",
            "full_name": "Rules Analyst",
            "password": "a-long-test-password",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "rules@example.com", "password": "a-long-test-password"},
    )
    headers = {"Authorization": f"Bearer {login.json()['data']['access_token']}"}
    rules = client.get("/api/v1/detection/rules", headers=headers)
    assert rules.status_code == 200
    assert {item["id"] for item in rules.json()["data"]["rules"]} == {
        "brute_force",
        "port_scan",
        "suspicious_login",
        "privilege_escalation",
    }
    assert client.get("/api/v1/detection/status", headers=headers).status_code == 200
    assert (
        client.post("/api/v1/detection/run", headers=headers, json={"limit": 2}).status_code == 200
    )
    assert (
        client.post(
            "/api/v1/detection/run",
            headers=headers,
            json={"start_time": "2026-10-01T00:00:00", "limit": 2},
        ).status_code
        == 422
    )
