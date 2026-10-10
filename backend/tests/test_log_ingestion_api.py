from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from app.models.log import Log
from app.repositories.log_repository import LogRepository


def _data(response):
    return response.json()["data"]


def _headers(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "log-analyst@example.com",
            "full_name": "Log Analyst",
            "password": "log-test-password-123",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "log-analyst@example.com", "password": "log-test-password-123"},
    )
    return {"Authorization": f"Bearer {_data(login)['access_token']}"}


def _event(**overrides):
    return {
        "category": "authentication",
        "event_type": "failed_login",
        "severity": "high",
        "timestamp": "2026-10-10T14:30:00Z",
        **overrides,
    }


def test_ingest_ipv4_and_return_utc_timestamps(client):
    headers = _headers(client)
    response = client.post(
        "/api/v1/logs",
        headers=headers,
        json=_event(
            source_ip="192.168.1.25",
            destination_ip="192.168.1.10",
            source_port=51824,
            destination_port=443,
            message="Multiple failed login attempts detected",
            raw_log={"username": "test_user", "result": "failure", "attempt": 4},
            metadata={"hostname": "endpoint-01", "source": "authentication_service"},
        ),
    )

    assert response.status_code == 201
    item = _data(response)
    assert item["source_ip"] == "192.168.1.25"
    assert item["source_port"] == 51824
    assert item["raw_log"]["attempt"] == 4
    assert item["metadata"]["hostname"] == "endpoint-01"
    assert item["timestamp"].endswith(("Z", "+00:00"))
    assert item["created_at"].endswith(("Z", "+00:00"))


def test_ingest_ipv6_and_event_without_network_fields(client):
    headers = _headers(client)
    ipv6 = client.post(
        "/api/v1/logs",
        headers=headers,
        json=_event(
            category="firewall",
            event_type="connection_blocked",
            source_ip="2001:0db8::1",
            destination_ip="2001:db8::2",
        ),
    )
    no_ip = client.post(
        "/api/v1/logs",
        headers=headers,
        json=_event(category="system", event_type="service_stopped", timestamp=None),
    )

    assert ipv6.status_code == 201
    assert _data(ipv6)["source_ip"] == "2001:db8::1"
    assert no_ip.status_code == 201
    assert _data(no_ip)["source_ip"] is None


def test_ingestion_rejects_invalid_fields(client):
    headers = _headers(client)
    cases = [
        {"source_ip": "not-an-ip"},
        {"category": "malware"},
        {"severity": "urgent"},
        {"source_port": 0},
        {"destination_port": 65536},
        {"timestamp": "not-a-date"},
        {"timestamp": "2026-10-10T14:30:00"},
        {"event_type": "   "},
        {"metadata": ["not", "an", "object"]},
    ]
    for invalid in cases:
        response = client.post("/api/v1/logs", headers=headers, json=_event(**invalid))
        assert response.status_code == 422, invalid


def test_event_id_is_deduplicated_by_database_constraint(client, test_session_factory):
    headers = _headers(client)
    payload = _event(event_id="sensor-01:event-123")
    first = client.post("/api/v1/logs", headers=headers, json=payload)
    second = client.post("/api/v1/logs", headers=headers, json=payload)

    assert first.status_code == 201
    assert second.status_code == 409
    with test_session_factory() as db:
        assert db.scalar(select(func.count(Log.id)).where(Log.event_id == payload["event_id"])) == 1


def test_retrieve_log_and_validate_ids(client):
    headers = _headers(client)
    created = client.post("/api/v1/logs", headers=headers, json=_event())
    log_id = _data(created)["id"]

    retrieved = client.get(f"/api/v1/logs/{log_id}", headers=headers)
    missing = client.get(f"/api/v1/logs/{UUID(int=0)}", headers=headers)
    invalid_id = client.get("/api/v1/logs/not-a-uuid", headers=headers)

    assert retrieved.status_code == 200
    assert _data(retrieved)["id"] == log_id
    assert missing.status_code == 404
    assert invalid_id.status_code == 422


def test_list_filters_pagination_dates_and_empty_result(client):
    headers = _headers(client)
    events = [
        _event(event_type="failed_login", source_ip="192.0.2.1"),
        _event(
            category="firewall",
            event_type="connection_blocked",
            severity="medium",
            source_ip="2001:db8::1",
            timestamp="2026-10-11T12:00:00+00:00",
        ),
        _event(
            category="system",
            event_type="service_stopped",
            severity="low",
            source_ip="192.0.2.2",
            timestamp="2026-10-12T12:00:00Z",
        ),
    ]
    for event in events:
        assert client.post("/api/v1/logs", headers=headers, json=event).status_code == 201

    page = client.get("/api/v1/logs?page=2&page_size=1&sort_order=asc", headers=headers)
    category = client.get("/api/v1/logs?category=firewall", headers=headers)
    severity = client.get("/api/v1/logs?severity=high", headers=headers)
    event_type = client.get("/api/v1/logs?event_type=connection_blocked", headers=headers)
    source_ip = client.get("/api/v1/logs?source_ip=2001:db8::1", headers=headers)
    dates = client.get(
        "/api/v1/logs?start_date=2026-10-11T00:00:00Z&end_date=2026-10-12T00:00:00Z",
        headers=headers,
    )
    empty = client.get("/api/v1/logs?category=application", headers=headers)
    invalid_range = client.get(
        "/api/v1/logs?start_date=2026-10-13T00:00:00Z&end_date=2026-10-12T00:00:00Z",
        headers=headers,
    )

    assert page.status_code == 200
    assert _data(page)["pagination"] == {
        "page": 2,
        "page_size": 1,
        "total_items": 3,
        "total_pages": 3,
    }
    assert _data(category)["total"] == 1
    assert _data(severity)["total"] == 1
    assert _data(event_type)["items"][0]["event_type"] == "connection_blocked"
    assert _data(source_ip)["total"] == 1
    assert _data(dates)["total"] == 1
    assert _data(empty)["items"] == []
    assert _data(empty)["pagination"]["total_pages"] == 0
    assert invalid_range.status_code == 422


def test_bulk_ingestion_is_atomic_and_rejects_bad_batches(client, test_session_factory):
    headers = _headers(client)
    batch = {"logs": [_event(event_id="bulk-1"), _event(event_id="bulk-2")]}
    success = client.post("/api/v1/logs/bulk", headers=headers, json=batch)
    empty = client.post("/api/v1/logs/bulk", headers=headers, json={"logs": []})
    oversized = client.post(
        "/api/v1/logs/bulk",
        headers=headers,
        json={"logs": [_event() for _ in range(501)]},
    )
    invalid = client.post(
        "/api/v1/logs/bulk",
        headers=headers,
        json={"logs": [_event(event_id="valid-one"), _event(source_ip="invalid")]},
    )
    duplicate = client.post(
        "/api/v1/logs/bulk",
        headers=headers,
        json={"logs": [_event(event_id="same-id"), _event(event_id="same-id")]},
    )

    assert success.status_code == 201
    assert _data(success)["accepted"] == 2
    assert empty.status_code == 422
    assert oversized.status_code == 422
    assert invalid.status_code == 422
    assert duplicate.status_code == 409
    with test_session_factory() as db:
        assert db.scalar(select(func.count(Log.id))) == 2
        assert db.scalar(select(func.count(Log.id)).where(Log.event_id == "same-id")) == 0


def test_bulk_database_failure_rolls_back_and_returns_generic_error(
    client, test_session_factory, monkeypatch
):
    headers = _headers(client)

    def fail_add_many(_repository, _logs):
        raise SQLAlchemyError("sensitive driver detail must not reach the response")

    monkeypatch.setattr(LogRepository, "add_many", fail_add_many)
    response = client.post(
        "/api/v1/logs/bulk",
        headers=headers,
        json={"logs": [_event(event_id="rollback-1"), _event(event_id="rollback-2")]},
    )

    assert response.status_code == 500
    assert "sensitive driver detail" not in response.text
    with test_session_factory() as db:
        assert db.scalar(select(func.count(Log.id))) == 0


def test_log_routes_require_authentication(client):
    assert client.get("/api/v1/logs").status_code == 401
    assert client.post("/api/v1/logs", json=_event()).status_code == 401
    assert client.post("/api/v1/logs/bulk", json={"logs": [_event()]}).status_code == 401


def test_openapi_lists_ingestion_schemas_and_filters(client):
    schema = client.get("/openapi.json").json()
    paths = schema["paths"]

    assert "/api/v1/logs" in paths
    assert "post" in paths["/api/v1/logs"]
    assert "get" in paths["/api/v1/logs"]
    assert "post" in paths["/api/v1/logs/bulk"]
    assert "get" in paths["/api/v1/logs/{log_id}"]
    list_parameters = {item["name"] for item in paths["/api/v1/logs"]["get"]["parameters"]}
    assert {
        "page",
        "page_size",
        "category",
        "severity",
        "event_type",
        "source_ip",
    } <= list_parameters


def test_event_timestamps_have_deterministic_tie_breaking(client):
    headers = _headers(client)
    event = _event(timestamp="2026-10-10T14:30:00Z")
    first = client.post("/api/v1/logs", headers=headers, json=event)
    second = client.post("/api/v1/logs", headers=headers, json=event)
    asc = client.get("/api/v1/logs?sort_order=asc", headers=headers)
    desc = client.get("/api/v1/logs?sort_order=desc", headers=headers)

    assert asc.status_code == desc.status_code == 200
    assert [item["id"] for item in _data(asc)["items"]] == sorted(
        [item["id"] for item in (_data(first), _data(second))]
    )
    assert [item["id"] for item in _data(desc)["items"]] == sorted(
        [item["id"] for item in (_data(first), _data(second))], reverse=True
    )
