from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.models.log import EventSeverity, Log, LogCategory
from app.models.security import (
    AIAnalysisHistory,
    Alert,
    AlertStatus,
    Incident,
    IncidentStatus,
    RiskScore,
    Severity,
    Threat,
)


def _data(response):
    return response.json()["data"]


def _token(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "soc@example.com",
            "full_name": "SOC Analyst",
            "password": "soc-test-password-123",
        },
    )
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "soc@example.com", "password": "soc-test-password-123"},
    )
    return _data(response)["access_token"]


def _create_test_incident(client, test_session_factory):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    with test_session_factory() as db:
        log = Log(
            event_type="incident_test",
            category=LogCategory.SYSTEM,
            severity=EventSeverity.LOW,
            raw_event={},
        )
        db.add(log)
        db.flush()
        threat = Threat(
            log_id=log.id,
            threat_type="incident_test",
            model_score=0.1,
            is_anomaly=True,
            features={},
            detection_version="test",
        )
        db.add(threat)
        db.flush()
        risk_score = RiskScore(
            threat_id=threat.id,
            score=10,
            severity=Severity.LOW,
            factors={},
            scoring_version="test",
        )
        db.add(risk_score)
        db.flush()
        alert = Alert(
            threat_id=threat.id,
            risk_score_id=risk_score.id,
            title="Synthetic incident test alert",
            severity=Severity.LOW,
            status=AlertStatus.NEW,
        )
        db.add(alert)
        db.flush()
        incident = Incident(alert_id=alert.id, status=IncidentStatus.OPEN)
        db.add(incident)
        db.commit()
        incident_id = incident.id
    return headers, incident_id


def test_event_ingestion_validates_ip_and_severity(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    invalid_ip = client.post(
        "/api/v1/logs",
        headers=headers,
        json={"event_type": "login_failed", "source_ip": "not-an-ip"},
    )
    assert invalid_ip.status_code == 422
    assert invalid_ip.json()["success"] is False

    invalid_severity = client.post(
        "/api/v1/logs",
        headers=headers,
        json={"event_type": "login_failed", "severity": "urgent"},
    )
    assert invalid_severity.status_code == 422


def test_brute_force_detection_creates_alert_and_incident(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    for _ in range(5):
        response = client.post(
            "/api/v1/logs",
            headers=headers,
            json={"event_type": "login_failed", "source_ip": "192.0.2.41"},
        )
        assert response.status_code == 201

    sixth = client.post(
        "/api/v1/logs",
        headers=headers,
        json={"event_type": "login_failed", "source_ip": "192.0.2.41"},
    )
    assert sixth.status_code == 201
    alerts = client.get("/api/v1/alerts", headers=headers)
    assert alerts.status_code == 200
    alert = _data(alerts)["items"][0]
    assert alert["status"] == "new"
    assert alert["risk_score"]["severity"] == "high"

    incident = client.post("/api/v1/incidents", headers=headers, json={"alert_id": alert["id"]})
    assert incident.status_code == 201
    changed = client.patch(
        f"/api/v1/incidents/{_data(incident)['id']}",
        headers=headers,
        json={"status": "resolved", "response_action": "Disabled the compromised account"},
    )
    assert changed.status_code == 200
    assert _data(changed)["status"] == "resolved"


def test_incident_patch_rejects_explicit_null_status(client, test_session_factory):
    headers, incident_id = _create_test_incident(client, test_session_factory)

    response = client.patch(
        f"/api/v1/incidents/{incident_id}", headers=headers, json={"status": None}
    )

    assert response.status_code == 422
    with test_session_factory() as db:
        assert db.get(Incident, incident_id).status == IncidentStatus.OPEN


def test_incident_patch_rejects_unsupported_status(client, test_session_factory):
    headers, incident_id = _create_test_incident(client, test_session_factory)

    response = client.patch(
        f"/api/v1/incidents/{incident_id}", headers=headers, json={"status": "queued"}
    )

    assert response.status_code == 422
    with test_session_factory() as db:
        assert db.get(Incident, incident_id).status == IncidentStatus.OPEN


def test_incident_patch_omitted_status_preserves_existing_status(client, test_session_factory):
    headers, incident_id = _create_test_incident(client, test_session_factory)

    response = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=headers,
        json={"response_action": "Reviewed the synthetic incident"},
    )

    assert response.status_code == 200
    assert _data(response)["status"] == IncidentStatus.OPEN.value
    assert _data(response)["response_action"] == "Reviewed the synthetic incident"


def test_incident_patch_accepts_valid_status_update(client, test_session_factory):
    headers, incident_id = _create_test_incident(client, test_session_factory)

    response = client.patch(
        f"/api/v1/incidents/{incident_id}", headers=headers, json={"status": "resolved"}
    )

    assert response.status_code == 200
    assert _data(response)["status"] == IncidentStatus.RESOLVED.value


def test_port_scan_rule_triggers_after_twenty_unique_destination_ports(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    for port in range(1, 22):
        response = client.post(
            "/api/v1/logs",
            headers=headers,
            json={
                "event_type": "connection_attempt",
                "source_ip": "198.51.100.81",
                "destination_port": port,
            },
        )
        assert response.status_code == 201
    alerts = _data(client.get("/api/v1/alerts", headers=headers))["items"]
    assert len(alerts) == 1
    assert alerts[0]["title"] == "Port scan activity detected"
    assert alerts[0]["risk_score"]["severity"] == "high"


def test_failed_then_successful_login_triggers_suspicious_login(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    for _ in range(2):
        client.post(
            "/api/v1/logs",
            headers=headers,
            json={"event_type": "login_failed", "source_ip": "203.0.113.9", "username": "alice"},
        )
    client.post(
        "/api/v1/logs",
        headers=headers,
        json={"event_type": "login_failed", "source_ip": "203.0.113.9", "username": "alice"},
    )
    success = client.post(
        "/api/v1/logs",
        headers=headers,
        json={"event_type": "login_success", "source_ip": "203.0.113.9", "username": "alice"},
    )
    assert success.status_code == 201
    alerts = _data(client.get("/api/v1/alerts", headers=headers))["items"]
    assert len(alerts) == 1
    assert alerts[0]["title"] == "Suspicious login sequence detected"


def test_dashboard_includes_soc_incident_statistics(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    response = client.get("/api/v1/dashboard/summary", headers=headers)
    assert response.status_code == 200
    assert _data(response)["total_alerts"] == 0
    assert _data(response)["open_incidents"] == 0
    assert _data(response)["resolved_incidents"] == 0


def _seed_dashboard_data(test_session_factory):
    now = datetime.now(UTC).replace(tzinfo=None)
    with test_session_factory() as db:
        for index, (severity, status, age_hours) in enumerate([
            (Severity.CRITICAL, AlertStatus.NEW, 1),
            (Severity.HIGH, AlertStatus.INVESTIGATING, 2),
            (Severity.LOW, AlertStatus.RESOLVED, 3),
            (Severity.MEDIUM, AlertStatus.FALSE_POSITIVE, 4),
        ]):
            log = Log(
                id=str(uuid4()), event_type="login_failed", category=LogCategory.AUTHENTICATION,
                severity=EventSeverity.HIGH, raw_event={}, event_time=now,
            )
            db.add(log)
            db.flush()
            threat = Threat(
                id=str(uuid4()), log_id=log.id, threat_type=f"test-{index}",
                model_score=0.9, is_anomaly=True, features={}, detection_version="test",
                detected_at=now - timedelta(hours=age_hours),
            )
            risk = RiskScore(
                id=str(uuid4()), threat_id=threat.id, score=80 - index * 10,
                severity=severity, factors={}, scoring_version="test",
            )
            db.add_all([threat, risk])
            db.flush()
            alert = Alert(
                id=str(uuid4()), threat_id=threat.id, risk_score_id=risk.id,
                title=f"Synthetic alert {index}", description="sensitive detail omitted",
                severity=severity, status=status, created_at=now - timedelta(hours=age_hours),
            )
            db.add(alert)
            if index < 2:
                db.add(AIAnalysisHistory(
                    id=str(uuid4()), alert_id=alert.id,
                    analysis_result={"risk_score": 60 + index * 20},
                    provider="ollama", model_id="test-model",
                ))
        db.commit()


def test_dashboard_summary_counts_active_severity_recent_and_ai_stats(client, test_session_factory):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    _seed_dashboard_data(test_session_factory)

    response = client.get("/api/v1/dashboard/summary", headers=headers)
    assert response.status_code == 200
    result = _data(response)
    assert result["total_logs"] == 4
    assert result["total_alerts"] == 4
    # Active includes new/open/investigating, excluding resolved and false_positive.
    assert result["active_alerts"] == 2
    assert result["severity_distribution"] == {"low": 1, "medium": 1, "high": 1, "critical": 1}
    assert result["recent_alert_count"] == 4
    assert [item["title"] for item in result["recent_alerts"]] == [
        "Synthetic alert 0", "Synthetic alert 1", "Synthetic alert 2", "Synthetic alert 3"
    ]
    assert "description" not in result["recent_alerts"][0]
    assert result["ai_analysis_stats"] == {
        "total_analyses": 2, "risk_score_count": 2,
        "average_risk_score": 70.0, "minimum_risk_score": 60, "maximum_risk_score": 80,
    }


def test_dashboard_empty_summary_and_trends(client):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    summary_response = client.get("/api/v1/dashboard/summary", headers=headers)
    assert summary_response.status_code == 200
    summary_data = _data(summary_response)
    assert summary_data["total_logs"] == summary_data["total_alerts"] == 0
    assert summary_data["active_alerts"] == 0
    assert summary_data["severity_distribution"] == {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    assert summary_data["ai_analysis_stats"]["total_analyses"] == 0

    trends_response = client.get("/api/v1/dashboard/trends?days=3", headers=headers)
    assert trends_response.status_code == 200
    assert len(_data(trends_response)) == 3
    assert all(
        point["logs"] == point["alerts"] == point["threats"] == 0
        for point in _data(trends_response)
    )


def test_dashboard_trends_aggregate_logs_and_alerts(client, test_session_factory):
    headers = {"Authorization": f"Bearer {_token(client)}"}
    _seed_dashboard_data(test_session_factory)
    response = client.get("/api/v1/dashboard/trends?days=2", headers=headers)
    assert response.status_code == 200
    points = _data(response)
    today = datetime.now(UTC).date().isoformat()
    today_point = next(point for point in points if point["day"] == today)
    assert today_point == {"day": today, "logs": 4, "threats": 4, "alerts": 4}


def test_dashboard_trend_range_validation_and_authentication(client):
    assert client.get("/api/v1/dashboard/summary").status_code == 401
    headers = {"Authorization": f"Bearer {_token(client)}"}
    assert client.get("/api/v1/dashboard/trends?days=0", headers=headers).status_code == 422
    assert client.get("/api/v1/dashboard/trends?days=91", headers=headers).status_code == 422


def test_openapi_documents_envelopes_and_soc_routes(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert "/api/v1/incidents" in schema["paths"]
    assert "/api/v1/logs" in schema["paths"]
    assert "ApiSuccess" in schema["components"]["schemas"]
