def _data(response):
    return response.json()["data"]


def _authenticated_headers(client):
    client.post(
        "/api/v1/auth/register",
        json={"email": "analyst@example.com", "full_name": "Test Analyst", "password": "a-long-test-password"},
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "a-long-test-password"},
    )
    return {"Authorization": f"Bearer {_data(login)['access_token']}"}


def test_detection_creates_risk_score_alert_and_history(client):
    headers = _authenticated_headers(client)
    events = (
        "timestamp,event,user,ip,location\n"
        "2026-09-30T08:00:00Z,login failed,alice,198.51.100.22,unknown\n"
        "2026-09-30T08:01:00Z,login success,bob,192.0.2.2,office\n"
        "2026-09-30T08:02:00Z,login success,bob,192.0.2.2,office\n"
        "2026-09-30T08:03:00Z,login success,bob,192.0.2.2,office\n"
        "2026-09-30T08:04:00Z,login success,bob,192.0.2.2,office\n"
        "2026-09-30T08:05:00Z,login success,bob,192.0.2.2,office\n"
    )
    upload = client.post(
        "/api/v1/logs/upload",
        headers=headers,
        files={"file": ("events.csv", events, "text/csv")},
    )
    assert upload.status_code == 201

    run = client.post("/api/v1/detections", headers=headers, json={})
    assert run.status_code == 200
    result = _data(run)
    assert result["detections_created"] >= 1
    assert result["alerts_created"] >= 1

    alerts = client.get("/api/v1/alerts", headers=headers)
    assert alerts.status_code == 200
    alert = _data(alerts)["items"][0]
    assert alert["risk_score"]["score"] >= 60
    assert alert["recommendations"] == []  # Collections omit detail-only relations.

    detail = client.get(f"/api/v1/alerts/{alert['id']}", headers=headers)
    assert detail.status_code == 200
    assert _data(detail)["history"][0]["new_status"] == "new"
    assert len(_data(detail)["recommendations"]) >= 1

    changed = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"status": "investigating", "note": "Analyst started review"},
    )
    assert changed.status_code == 200
    assert _data(changed)["status"] == "investigating"
    assert len(_data(changed)["history"]) == 2
