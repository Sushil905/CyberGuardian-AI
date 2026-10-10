def _data(response):
    return response.json()["data"]


def test_registration_login_and_current_user(client):
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst@example.com",
            "full_name": "Test Analyst",
            "password": "a-long-test-password",
        },
    )
    assert registration.status_code == 201
    user = _data(registration)
    assert user["role"] == "security_analyst"
    assert "password" not in user

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "a-long-test-password"},
    )
    assert login.status_code == 200
    token = _data(login)["access_token"]
    current_user = client.get("/api/v1/auth/profile", headers={"Authorization": f"Bearer {token}"})
    assert current_user.status_code == 200
    assert _data(current_user)["email"] == "analyst@example.com"


def test_refresh_rotates_token_and_reuse_revokes_the_family(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "rotate@example.com",
            "full_name": "Rotate Analyst",
            "password": "a-long-refresh-password",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "rotate@example.com", "password": "a-long-refresh-password"},
    )
    old_refresh = _data(login)["refresh_token"]
    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert rotated.status_code == 200
    new_refresh = _data(rotated)["refresh_token"]
    assert new_refresh != old_refresh

    replay = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert replay.status_code == 401
    revoked_family = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert revoked_family.status_code == 401


def test_logout_revokes_refresh_family(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "logout@example.com",
            "full_name": "Logout Analyst",
            "password": "a-long-logout-password",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "logout@example.com", "password": "a-long-logout-password"},
    )
    refresh = _data(login)["refresh_token"]
    logout = client.post("/api/v1/auth/logout", json={"refresh_token": refresh})
    assert logout.status_code == 200
    assert _data(logout)["revoked"] is True
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": refresh}).status_code == 401


def test_login_rejects_invalid_credentials(client):
    result = client.post(
        "/api/v1/auth/login", json={"email": "missing@example.com", "password": "wrong-password"}
    )
    assert result.status_code == 401


def test_current_user_requires_bearer_token(client):
    result = client.get("/api/v1/auth/me")
    assert result.status_code == 401


def test_security_analyst_cannot_manage_users(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst@example.com",
            "full_name": "Test Analyst",
            "password": "a-long-test-password",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "a-long-test-password"},
    )
    result = client.get(
        "/api/v1/users", headers={"Authorization": f"Bearer {_data(login)['access_token']}"}
    )
    assert result.status_code == 403
