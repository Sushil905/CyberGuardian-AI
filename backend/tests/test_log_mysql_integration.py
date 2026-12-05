"""Opt-in MySQL tests. Set MYSQL_TEST_DATABASE_URL to an isolated migrated test database."""

import os
import re
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, make_url, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.api.dependencies import get_current_user
from app.db import get_db
from app.main import app
from app.models.log import EventSeverity, Log, LogCategory
from app.models.security import AIAnalysisHistory, Alert, AlertStatus, RiskScore, Severity, Threat
from app.models.user import UserRole
from app.schemas.log import LogCreate
from app.services.log_service import DuplicateEventIdError, LogService

MYSQL_TEST_DATABASE_URL = os.getenv("MYSQL_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not MYSQL_TEST_DATABASE_URL,
    reason="MYSQL_TEST_DATABASE_URL is not configured; MySQL integration test not run",
)


def _validated_test_url():
    """Reject non-local or non-dedicated targets before opening a connection."""
    assert MYSQL_TEST_DATABASE_URL is not None
    url = make_url(MYSQL_TEST_DATABASE_URL)
    database_name = url.database or ""
    is_test_database = bool(
        re.fullmatch(r"(?:test_[a-z0-9_]+|[a-z0-9_]+_test)", database_name.lower())
    )
    if url.drivername != "mysql+pymysql":
        pytest.fail("MYSQL_TEST_DATABASE_URL must use mysql+pymysql")
    if url.username != "cg_mysql_test":
        pytest.fail("MYSQL_TEST_DATABASE_URL must use the dedicated cg_mysql_test account")
    if url.host != "127.0.0.1":
        pytest.fail("MYSQL_TEST_DATABASE_URL must target 127.0.0.1")
    if url.port != 3307:
        pytest.fail("MYSQL_TEST_DATABASE_URL must use the local Compose MySQL port 3307")
    if not is_test_database or database_name != "cyberguardian_mysql_test":
        pytest.fail("MYSQL_TEST_DATABASE_URL must target cyberguardian_mysql_test")
    return url


def test_mysql_unique_event_ids_enforce_atomic_bulk_rollback():
    test_url = _validated_test_url()
    engine = create_engine(test_url, pool_pre_ping=True)

    event_id = f"mysql-test-{uuid4()}"
    payload = LogCreate(
        event_id=event_id,
        category="authentication",
        event_type="failed_login",
        severity="high",
    )
    try:
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0007_ai_analysis_history"

        with Session(engine) as session:
            service = LogService(session)
            with pytest.raises(DuplicateEventIdError):
                service.ingest_many([payload, payload], uploaded_by=None)

        with Session(engine) as session:
            assert session.scalar(select(Log.id).where(Log.event_id == event_id)) is None
    finally:
        engine.dispose()


def test_mysql_dashboard_endpoints_are_aggregated_and_read_only():
    """Exercise dashboard SQL against MySQL; all synthetic rows live in a rolled-back txn."""
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    test_url = _validated_test_url()
    engine = create_engine(test_url, pool_pre_ping=True)
    connection = engine.connect()
    outer_transaction = connection.begin()
    test_session = sessionmaker(
        bind=connection,
        autoflush=False,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )
    now = datetime.now(UTC).replace(tzinfo=None)
    synthetic: list[tuple[str, str, str]] = []
    initial_alert_states: dict[str, tuple[str, str]] = {}

    def counts(session):
        return {
            "logs": session.query(func.count(Log.id)).scalar(),
            "threats": session.query(func.count(Threat.id)).scalar(),
            "alerts": session.query(func.count(Alert.id)).scalar(),
            "risks": session.query(func.count(RiskScore.id)).scalar(),
            "analyses": session.query(func.count(AIAnalysisHistory.id)).scalar(),
        }

    try:
        with test_session() as session:
            baseline = counts(session)
            initial_alert_states = {
                alert_id: (status.value, severity.value)
                for alert_id, status, severity in session.query(
                    Alert.id, Alert.status, Alert.severity
                ).all()
            }
            baseline_status_severity = {
                (status.value, severity.value): count
                for status, severity, count in session.query(
                    Alert.status, Alert.severity, func.count(Alert.id)
                ).group_by(Alert.status, Alert.severity).all()
            }
            baseline_severity = {
                severity.value: count
                for severity, count in session.query(
                    Alert.severity, func.count(Alert.id)
                ).group_by(Alert.severity).all()
            }
            baseline_risk_severity = {
                severity.value: count
                for severity, count in session.query(
                    RiskScore.severity, func.count(RiskScore.id)
                ).group_by(RiskScore.severity).all()
            }
            risk_value = AIAnalysisHistory.analysis_result["risk_score"].as_integer()
            baseline_risk_values = [
                value for (value,) in session.query(risk_value).all() if value is not None
            ]
            base_recent_alerts = session.query(Alert.id, Alert.created_at).order_by(
                Alert.created_at.desc(), Alert.id.desc()
            ).limit(10).all()
            base_recent_alert_count = session.query(func.count(Alert.id)).filter(
                Alert.created_at >= now - timedelta(hours=24)
            ).scalar()
            today = now.date()
            day_start = datetime.combine(today, datetime.min.time())
            day_end = day_start + timedelta(days=1)
            baseline_today = {
                "logs": session.query(func.count(Log.id)).filter(
                    func.coalesce(Log.event_time, Log.ingested_at) >= day_start,
                    func.coalesce(Log.event_time, Log.ingested_at) < day_end,
                ).scalar(),
                "threats": session.query(func.count(Threat.id)).filter(
                    Threat.detected_at >= day_start,
                    Threat.detected_at < day_end,
                    Threat.is_anomaly.is_(True),
                ).scalar(),
                "alerts": session.query(func.count(Alert.id)).filter(
                    Alert.created_at >= day_start, Alert.created_at < day_end
                ).scalar(),
            }

            for index, (severity, status, risk_score) in enumerate(
                (
                    (Severity.HIGH, AlertStatus.NEW, 70),
                    (Severity.CRITICAL, AlertStatus.RESOLVED, 90),
                )
            ):
                log_id, threat_id, score_id, alert_id, analysis_id = [
                    str(uuid4()) for _ in range(5)
                ]
                event_id = f"mysql-dashboard-test-{uuid4()}"
                log = Log(
                    id=log_id,
                    event_id=event_id,
                    event_type="dashboard_synthetic_event",
                    category=LogCategory.SYSTEM,
                    severity=EventSeverity.LOW,
                    raw_event={"synthetic_test_fixture": True},
                    event_time=now,
                )
                session.add(log)
                session.flush()
                threat = Threat(
                    id=threat_id,
                    log_id=log_id,
                    detected_at=now,
                    threat_type="dashboard_synthetic_test",
                    model_score=0.9,
                    is_anomaly=True,
                    features={"synthetic_test_fixture": True},
                    detection_version="mysql-dashboard-test",
                )
                session.add(threat)
                session.flush()
                score = RiskScore(
                    id=score_id,
                    threat_id=threat_id,
                    score=risk_score,
                    severity=severity,
                    factors={"synthetic_test_fixture": True},
                    scoring_version="mysql-dashboard-test",
                )
                session.add(score)
                session.flush()
                alert = Alert(
                    id=alert_id,
                    threat_id=threat_id,
                    risk_score_id=score_id,
                    title=f"Synthetic dashboard test alert {index}",
                    severity=severity,
                    status=status,
                    created_at=now - timedelta(seconds=index),
                )
                session.add(alert)
                session.add(
                    AIAnalysisHistory(
                        id=analysis_id,
                        alert_id=alert_id,
                        analysis_result={"risk_score": risk_score},
                        provider="test",
                        model_id="mysql-dashboard-test",
                    )
                )
                synthetic.append((event_id, alert_id, analysis_id, alert.created_at))
            session.commit()

        TestSessionLocal = test_session

        def override_get_db():
            with TestSessionLocal() as session:
                yield session

        def override_current_user():
            return type("TestAnalyst", (), {"role": UserRole.SECURITY_ANALYST})()

        app.dependency_overrides[get_db] = override_get_db
        app.dependency_overrides[get_current_user] = override_current_user
        try:
            with TestClient(app) as client:
                summary_response = client.get("/api/v1/dashboard/summary")
                trends_response = client.get("/api/v1/dashboard/trends?days=7")
                risk_response = client.get("/api/v1/dashboard/risk-distribution")
        finally:
            app.dependency_overrides.pop(get_db, None)
            app.dependency_overrides.pop(get_current_user, None)

        assert summary_response.status_code == 200
        assert trends_response.status_code == 200
        assert risk_response.status_code == 200
        summary_data = summary_response.json()["data"]
        assert summary_data["total_logs"] == baseline["logs"] + 2
        assert summary_data["total_alerts"] == baseline["alerts"] + 2
        assert summary_data["active_alerts"] == (
            sum(count for (status, _), count in baseline_status_severity.items()
                if status not in {AlertStatus.RESOLVED.value, AlertStatus.FALSE_POSITIVE.value})
            + 1
        )
        expected_severity = dict.fromkeys(("low", "medium", "high", "critical"), 0)
        expected_severity.update(baseline_severity)
        expected_severity[Severity.HIGH.value] += 1
        expected_severity[Severity.CRITICAL.value] += 1
        assert summary_data["severity_distribution"] == expected_severity

        reported_recent = [item["id"] for item in summary_data["recent_alerts"]]
        synthetic_recent_ids = {alert_id for _, alert_id, _, _ in synthetic}
        synthetic_recent_order = [
            alert_id for alert_id in reported_recent if alert_id in synthetic_recent_ids
        ]
        assert synthetic_recent_order == [alert_id for _, alert_id, _, _ in synthetic]
        assert len(reported_recent) <= 10
        expected_recent_rows = [
            (alert_id, created_at) for alert_id, created_at in base_recent_alerts
        ] + [(alert_id, created_at) for _, alert_id, _, created_at in synthetic]
        expected_recent_rows.sort(key=lambda item: (item[1], item[0]), reverse=True)
        assert reported_recent == [alert_id for alert_id, _ in expected_recent_rows[:10]]
        assert summary_data["recent_alert_count"] == base_recent_alert_count + 2

        expected_risks = baseline_risk_values + [70, 90]
        analysis_stats = summary_data["ai_analysis_stats"]
        assert analysis_stats["total_analyses"] == baseline["analyses"] + 2
        assert analysis_stats["risk_score_count"] == len(expected_risks)
        assert analysis_stats["average_risk_score"] == pytest.approx(
            sum(expected_risks) / len(expected_risks)
        )
        assert analysis_stats["minimum_risk_score"] == min(expected_risks)
        assert analysis_stats["maximum_risk_score"] == max(expected_risks)

        trend_today = next(
            point for point in trends_response.json()["data"] if point["day"] == today.isoformat()
        )
        assert trend_today == {
            "day": today.isoformat(),
            "logs": baseline_today["logs"] + 2,
            "threats": baseline_today["threats"] + 2,
            "alerts": baseline_today["alerts"] + 2,
        }
        risk_items = {
            item["severity"]: item["count"]
            for item in risk_response.json()["data"]["items"]
        }
        assert risk_items[Severity.HIGH.value] == (
            baseline_risk_severity.get(Severity.HIGH.value, 0) + 1
        )
        assert risk_items[Severity.CRITICAL.value] == (
            baseline_risk_severity.get(Severity.CRITICAL.value, 0) + 1
        )

        with test_session() as session:
            after = counts(session)
            assert after == {
                "logs": baseline["logs"] + 2,
                "threats": baseline["threats"] + 2,
                "alerts": baseline["alerts"] + 2,
                "risks": baseline["risks"] + 2,
                "analyses": baseline["analyses"] + 2,
            }
            after_alert_states = {
                alert_id: (status.value, severity.value)
                for alert_id, status, severity in session.query(
                    Alert.id, Alert.status, Alert.severity
                ).all()
            }
            for alert_id, state in initial_alert_states.items():
                assert after_alert_states[alert_id] == state
            for _, alert_id, _, _ in synthetic:
                assert after_alert_states[alert_id] in {
                    (AlertStatus.NEW.value, Severity.HIGH.value),
                    (AlertStatus.RESOLVED.value, Severity.CRITICAL.value),
                }
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        if outer_transaction.is_active:
            outer_transaction.rollback()
        connection.close()
        engine.dispose()

    # The outer rollback removes only this test's uniquely tagged fixtures.
    with engine.connect() as verify_connection:
        for event_id, alert_id, analysis_id, _ in synthetic:
            assert verify_connection.execute(
                select(Log.id).where(Log.event_id == event_id)
            ).first() is None
            assert verify_connection.execute(
                select(Alert.id).where(Alert.id == alert_id)
            ).first() is None
            assert verify_connection.execute(
                select(AIAnalysisHistory.id).where(AIAnalysisHistory.id == analysis_id)
            ).first() is None
