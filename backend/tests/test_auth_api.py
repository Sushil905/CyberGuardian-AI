from app.core.security import hash_password
from app.models.user import User, UserRole


def _data(response):
    return response.json()["data"]


def test_registration_login_and_current_user(client):
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst@example.com",
            "full_name": "Test Analyst",
            "password": "a-long-test-password",
            "role": "admin",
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


def test_admin_can_create_managed_user(client, test_session_factory):
    with test_session_factory() as db:
        db.add(
            User(
                email="admin@example.com",
                full_name="Test Admin",
                password_hash=hash_password("a-long-admin-password"),
                role=UserRole.ADMIN,
            )
        )
        db.commit()

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "a-long-admin-password"},
    )
    headers = {"Authorization": f"Bearer {_data(login)['access_token']}"}
    created = client.post(
        "/api/v1/users",
        json={
            "email": "managed@example.com",
            "full_name": "Managed Analyst",
            "password": "a-long-managed-password",
            "role": "security_analyst",
        },
        headers=headers,
    )
    assert created.status_code == 201
    assert _data(created)["role"] == "security_analyst"


def test_login_uses_bcrypt_password_hash(client, test_session_factory):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "bcrypt@example.com",
            "full_name": "Bcrypt Analyst",
            "password": "a-long-bcrypt-password",
        },
    )
    with test_session_factory() as db:
        user = db.query(User).filter_by(email="bcrypt@example.com").one()
        assert user.password_hash.startswith("$2b$")
        assert user.password_hash != "a-long-bcrypt-password"


def test_disabled_account_access_token_stays_invalid_after_reactivation(
    client, test_session_factory
):
    with test_session_factory() as db:
        admin = User(
            email="admin@example.com",
            full_name="Test Admin",
            password_hash=hash_password("a-long-admin-password"),
            role=UserRole.ADMIN,
        )
        db.add(admin)
        db.commit()

    registered = client.post(
        "/api/v1/auth/register",
        json={
            "email": "status@example.com",
            "full_name": "Status Analyst",
            "password": "a-long-status-password",
        },
    )
    analyst_id = _data(registered)["id"]
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "a-long-admin-password"},
    )
    admin_token = _data(admin_login)["access_token"]
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "status@example.com", "password": "a-long-status-password"},
    )
    analyst_token = _data(analyst_login)["access_token"]
    headers = {"Authorization": f"Bearer {admin_token}"}

    disabled = client.patch(
        f"/api/v1/users/{analyst_id}", json={"is_active": False}, headers=headers
    )
    assert disabled.status_code == 200
    reactivated = client.patch(
        f"/api/v1/users/{analyst_id}", json={"is_active": True}, headers=headers
    )
    assert reactivated.status_code == 200
    assert (
        client.get(
            "/api/v1/auth/profile", headers={"Authorization": f"Bearer {analyst_token}"}
        ).status_code
        == 401
    )
