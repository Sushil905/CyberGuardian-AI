from app.models.user import User


def _data(response):
    return response.json()["data"]


def _headers(client, email="alert-analyst@example.com"):
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": "Alert Analyst",
            "password": "alert-management-password",
        },
    )
    assert registration.status_code == 201
    user_id = _data(registration)["id"]
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "alert-management-password"},
    )
    return {"Authorization": f"Bearer {_data(login)['access_token']}"}, user_id


def _create_brute_force_alert(client, headers, source_ip, username):
    for _ in range(6):
        response = client.post(
            "/api/v1/logs",
            headers=headers,
            json={
                "event_type": "login_failed",
                "source_ip": source_ip,
                "username": username,
            },
        )
        assert response.status_code == 201
    alerts = client.get(
        "/api/v1/alerts",
        headers=headers,
        params={"detection_rule": "brute_force", "source_ip": source_ip},
    )
    assert alerts.status_code == 200
    return _data(alerts)["items"][0]


def test_alert_list_filters_paginates_and_requires_authentication(client):
    assert client.get("/api/v1/alerts").status_code == 401
    headers, _ = _headers(client)
    first = _create_brute_force_alert(client, headers, "203.0.113.21", "alice")
    _create_brute_force_alert(client, headers, "203.0.113.22", "bob")

    filters = {
        "status": "new",
        "severity": "high",
        "detection_rule": "brute_force",
    }
    all_items = client.get(
        "/api/v1/alerts",
        headers=headers,
        params={**filters, "limit": 200},
    )
    page = client.get(
        "/api/v1/alerts", headers=headers, params={**filters, "limit": 1, "offset": 1}
    )
    by_ip = client.get(
        "/api/v1/alerts", headers=headers, params={"source_ip": "203.0.113.21"}
    )
    invalid_ip = client.get(
        "/api/v1/alerts", headers=headers, params={"source_ip": "not-an-ip"}
    )

    assert page.status_code == 200
    assert _data(page)["total"] == 2
    assert len(_data(page)["items"]) == 1
    assert _data(page)["items"][0]["id"] == _data(all_items)["items"][1]["id"]
    assert _data(by_ip)["total"] == 1
    assert _data(by_ip)["items"][0]["id"] == first["id"]
    assert invalid_ip.status_code == 422


def test_alert_assignment_status_validation_and_investigation_history(client):
    headers, actor_id = _headers(client)
    alert = _create_brute_force_alert(client, headers, "203.0.113.31", "charlie")

    assignment = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"assigned_to": actor_id, "note": "Assigned for investigation"},
    )
    assigned_filter = client.get(
        "/api/v1/alerts", headers=headers, params={"assigned_to": actor_id}
    )
    unassigned_filter = client.get(
        "/api/v1/alerts", headers=headers, params={"unassigned": "true"}
    )
    conflicting_filters = client.get(
        "/api/v1/alerts",
        headers=headers,
        params={"assigned_to": actor_id, "unassigned": "true"},
    )
    assert assignment.status_code == 200
    assigned = _data(assignment)
    assert assigned["assigned_to"] == actor_id
    assert assigned["history"][-1]["changed_by"] == actor_id
    assert "Assigned for investigation" in assigned["history"][-1]["note"]
    assert f"unassigned to {actor_id}" in assigned["history"][-1]["note"]
    assert _data(assigned_filter)["total"] == 1
    assert _data(unassigned_filter)["total"] == 0
    assert conflicting_filters.status_code == 422

    investigating = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"status": "investigating", "note": "Investigation started"},
    )
    resolved = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"status": "resolved", "note": "Investigation complete"},
    )
    invalid_status = client.patch(
        f"/api/v1/alerts/{alert['id']}", headers=headers, json={"status": "closed"}
    )
    unknown_field = client.patch(
        f"/api/v1/alerts/{alert['id']}", headers=headers, json={"stauts": "resolved"}
    )
    detail = client.get(f"/api/v1/alerts/{alert['id']}", headers=headers)

    assert investigating.status_code == 200
    assert resolved.status_code == 200
    assert _data(resolved)["status"] == "resolved"
    assert _data(resolved)["resolved_at"] is not None
    assert invalid_status.status_code == 422
    assert unknown_field.status_code == 422
    assert detail.status_code == 200
    assert _data(detail)["history"][-1]["old_status"] == "investigating"
    assert _data(detail)["history"][-1]["new_status"] == "resolved"
    assert _data(detail)["history"][-1]["note"] == "Investigation complete"


def test_alert_assignment_requires_an_active_user_and_can_be_cleared(
    client, test_session_factory
):
    headers, _ = _headers(client)
    alert = _create_brute_force_alert(client, headers, "203.0.113.41", "dana")

    missing_assignee = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"assigned_to": "missing-user-id"},
    )
    assigned = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"assigned_to": _headers(client, "second-analyst@example.com")[1]},
    )
    _, inactive_id = _headers(client, "inactive-analyst@example.com")
    with test_session_factory() as db:
        inactive_user = db.get(User, inactive_id)
        inactive_user.is_active = False
        db.commit()
    inactive_assignee = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"assigned_to": inactive_id},
    )
    cleared = client.patch(
        f"/api/v1/alerts/{alert['id']}", headers=headers, json={"assigned_to": None}
    )

    assert missing_assignee.status_code == 422
    assert assigned.status_code == 200
    assert assigned.json()["data"]["assigned_to"] is not None
    assert inactive_assignee.status_code == 422
    assert cleared.status_code == 200
    assert _data(cleared)["assigned_to"] is None
    assignment_id = assigned.json()["data"]["assigned_to"]
    assert f"{assignment_id} to unassigned" in _data(cleared)["history"][-1]["note"]


def test_rejected_transition_missing_alert_and_unauthorized_request_add_no_history(client):
    headers, _ = _headers(client)
    alert = _create_brute_force_alert(client, headers, "203.0.113.51", "erin")

    rejected_transition = client.patch(
        f"/api/v1/alerts/{alert['id']}",
        headers=headers,
        json={"status": "resolved"},
    )
    missing_alert = client.patch(
        "/api/v1/alerts/missing-alert",
        headers=headers,
        json={"status": "investigating"},
    )
    unauthorized = client.patch(
        f"/api/v1/alerts/{alert['id']}", json={"status": "investigating"}
    )
    detail = client.get(f"/api/v1/alerts/{alert['id']}", headers=headers)

    assert rejected_transition.status_code == 409
    assert missing_alert.status_code == 404
    assert unauthorized.status_code == 401
    assert _data(detail)["status"] == "new"
    assert len(_data(detail)["history"]) == 1
