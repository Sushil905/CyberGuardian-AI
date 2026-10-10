def _data(response):
    return response.json()["data"]


def _token(client):
    client.post(
        "/api/v1/auth/register",
        json={"email": "analyst@example.com", "full_name": "Test Analyst", "password": "a-long-test-password"},
    )
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "a-long-test-password"},
    )
    return _data(response)["access_token"]


def test_upload_and_filter_csv_logs(client):
    token = _token(client)
    response = client.post(
        "/api/v1/logs/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("events.csv", "timestamp,event,user,ip\n2025-01-01T10:00:00Z,login,alice,192.0.2.1\n", "text/csv")},
    )
    assert response.status_code == 201
    assert _data(response)["accepted"] == 1

    listing = client.get("/api/v1/logs?username=alice", headers={"Authorization": f"Bearer {token}"})
    assert listing.status_code == 200
    assert _data(listing)["total"] == 1
    assert _data(listing)["items"][0]["source_ip"] == "192.0.2.1"
