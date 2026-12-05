import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import get_connection
from app.main import app
from app.security.local_auth import SESSION_COOKIE


@pytest.fixture
def isolated_auth_database(tmp_path, monkeypatch):
    monkeypatch.setattr(
        get_settings(),
        "database_path",
        str(tmp_path / "auth_test.db"),
    )


def test_registration_stores_password_hash_and_authenticates(
    isolated_auth_database,
):
    with TestClient(app) as client:
        response = client.post(
            "/auth/register",
            json={"email": " Test.User@example.com ", "password": "correct horse battery"},
        )

        assert response.status_code == 200
        assert response.json()["reviewer"]["email"] == "test.user@example.com"
        assert client.cookies.get(SESSION_COOKIE)
        assert client.get("/auth/me").status_code == 200

    with get_connection() as connection:
        account = connection.execute(
            "SELECT email, password_hash FROM reviewer_accounts"
        ).fetchone()

    assert account["email"] == "test.user@example.com"
    assert account["password_hash"] != "correct horse battery"
    assert account["password_hash"].startswith("pbkdf2_sha256$")


def test_login_is_case_insensitive_and_rejects_bad_password(
    isolated_auth_database,
):
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "member@example.com", "password": "a sufficiently long password"},
        )
        client.cookies.clear()

        login = client.post(
            "/auth/login",
            json={"email": "MEMBER@EXAMPLE.COM", "password": "a sufficiently long password"},
        )
        assert login.status_code == 200
        assert login.json()["reviewer"]["email"] == "member@example.com"

        client.cookies.clear()
        rejected = client.post(
            "/auth/login",
            json={"email": "member@example.com", "password": "wrong password"},
        )
        assert rejected.status_code == 401
        assert rejected.json()["detail"] == "Invalid email or password."


def test_registration_rejects_duplicate_email_and_short_password(
    isolated_auth_database,
):
    with TestClient(app) as client:
        credentials = {
            "email": "duplicate@example.com",
            "password": "a sufficiently long password",
        }
        assert client.post("/auth/register", json=credentials).status_code == 200
        assert client.post("/auth/register", json=credentials).status_code == 409
        assert client.post(
            "/auth/register",
            json={"email": "other@example.com", "password": "short"},
        ).status_code == 422


def test_logout_requires_csrf_and_clears_session(isolated_auth_database):
    with TestClient(app) as client:
        login = client.post(
            "/auth/register",
            json={"email": "logout@example.com", "password": "a sufficiently long password"},
        )
        csrf_token = login.json()["csrf_token"]

        forbidden = client.post("/auth/logout")
        assert forbidden.status_code == 403

        logout = client.post(
            "/auth/logout",
            headers={"X-Kavach-CSRF": csrf_token},
        )
        assert logout.status_code == 200
        assert client.get("/auth/me").status_code == 401


def test_invalid_email_is_rejected(isolated_auth_database):
    with TestClient(app) as client:
        response = client.post(
            "/auth/register",
            json={"email": "not-an-email", "password": "a sufficiently long password"},
        )

    assert response.status_code == 422
