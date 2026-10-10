import pytest
from sqlalchemy import func, select

from app.models.log import Log
from app.models.security import (
    Alert,
    AlertHistory,
    AlertStatus,
    RiskScore,
    Severity,
    Threat,
)
from app.models.user import User, UserRole
from app.services.alert_service import (
    ALERT_STATUS_TRANSITIONS,
    AlertNotFoundError,
    AlertService,
    InvalidAlertStatusTransition,
)


def _create_alert(db, status):
    user = User(
        email="workflow-actor@example.com",
        full_name="Workflow Actor",
        password_hash="not-used-in-tests",
        role=UserRole.SECURITY_ANALYST,
    )
    log = Log(event_type="workflow_test", raw_event={})
    db.add_all([user, log])
    db.flush()

    threat = Threat(
        log_id=log.id,
        threat_type="workflow_test",
        model_score=1.0,
        is_anomaly=True,
        features={},
        detection_version="test",
    )
    db.add(threat)
    db.flush()

    risk_score = RiskScore(
        threat_id=threat.id,
        score=75,
        severity=Severity.HIGH,
        factors={},
        scoring_version="test",
    )
    db.add(risk_score)
    db.flush()

    alert = Alert(
        threat_id=threat.id,
        risk_score_id=risk_score.id,
        title="Workflow test alert",
        severity=Severity.HIGH,
        status=status,
    )
    db.add(alert)
    db.flush()
    return alert, user


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        (current, requested)
        for current, requested_statuses in ALERT_STATUS_TRANSITIONS.items()
        for requested in requested_statuses
    ],
)
def test_every_permitted_status_transition_records_audit_history(
    test_session_factory, current, requested
):
    with test_session_factory() as db:
        alert, actor = _create_alert(db, current)
        alert_id = alert.id
        actor_id = actor.id

        updated = AlertService(db).transition_status(alert_id, requested, actor_id, "Reviewed")
        db.commit()

        history = db.scalar(select(AlertHistory).where(AlertHistory.alert_id == alert_id))
        assert updated.status == requested
        assert history is not None
        assert history.changed_by == actor_id
        assert history.old_status == current
        assert history.new_status == requested
        assert history.created_at is not None
        assert history.note == "Reviewed"
        if requested in {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE}:
            assert updated.resolved_at is not None
        else:
            assert updated.resolved_at is None


@pytest.mark.parametrize(
    ("current", "requested"),
    [
        (current, requested)
        for current in AlertStatus
        for requested in AlertStatus
        if requested not in ALERT_STATUS_TRANSITIONS[current]
    ],
)
def test_every_unsupported_transition_fails_without_changing_status_or_history(
    test_session_factory, current, requested
):
    with test_session_factory() as db:
        alert, actor = _create_alert(db, current)
        alert_id = alert.id
        db.commit()

        with pytest.raises(InvalidAlertStatusTransition):
            AlertService(db).transition_status(alert_id, requested, actor.id)

        db.rollback()
        assert db.get(Alert, alert_id).status == current
        assert (
            db.scalar(
                select(func.count(AlertHistory.id)).where(AlertHistory.alert_id == alert_id)
            )
            == 0
        )


def test_status_transition_reports_missing_alert_without_history(test_session_factory):
    with test_session_factory() as db:
        with pytest.raises(AlertNotFoundError):
            AlertService(db).transition_status(
                "missing-alert", AlertStatus.INVESTIGATING, "missing-actor"
            )
        assert db.scalar(select(func.count(AlertHistory.id))) == 0


def test_status_policy_can_be_configured_per_service_instance(test_session_factory):
    with test_session_factory() as db:
        alert, actor = _create_alert(db, AlertStatus.NEW)
        custom_policy = dict(ALERT_STATUS_TRANSITIONS)
        custom_policy[AlertStatus.NEW] = frozenset({AlertStatus.RESOLVED})

        updated = AlertService(db, status_transitions=custom_policy).transition_status(
            alert.id, AlertStatus.RESOLVED, actor.id
        )
        db.commit()

        assert updated.status == AlertStatus.RESOLVED
