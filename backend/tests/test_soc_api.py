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


def test_openapi_documents_envelopes_and_soc_routes(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert "/api/v1/incidents" in schema["paths"]
    assert "/api/v1/logs" in schema["paths"]
    assert "ApiSuccess" in schema["components"]["schemas"]
