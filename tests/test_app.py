import re
import pyotp
import pytest
from app import create_app

@pytest.fixture()
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key-that-is-long-enough",
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "RATELIMIT_ENABLED": False,
    })

@pytest.fixture()
def client(app):
    return app.test_client()


def register(client, username="test_user", email="test@example.com", password="StrongPass123!"):
    return client.post("/register", data={
        "username": username, "email": email,
        "password": password, "confirm_password": password,
    }, follow_redirects=True)


def test_registration_and_password_is_hashed(app, client):
    response = register(client)
    assert response.status_code == 200
    with app.extensions["connect_db"]() as db:
        user = db.execute("SELECT * FROM users WHERE username = ?", ("test_user",)).fetchone()
    assert user is not None
    assert user["password_hash"] != "StrongPass123!"
    assert user["password_hash"].startswith("$2")


def test_login_and_dashboard(client):
    register(client)
    response = client.post("/login", data={"identifier": "test_user", "password": "StrongPass123!"}, follow_redirects=True)
    assert response.status_code == 200
    assert b"Your workspace" in response.data or b"YOUR WORKSPACE" in response.data
    assert b"test_user" in response.data


def test_invalid_login_rejected(client):
    register(client)
    response = client.post("/login", data={"identifier": "test_user", "password": "wrong-password"})
    assert response.status_code == 401
    assert b"Invalid username/email or password" in response.data


def test_password_policy_rejects_weak_password(client):
    response = client.post("/register", data={
        "username": "weakuser", "email": "weak@example.com",
        "password": "weak", "confirm_password": "weak",
    })
    assert response.status_code == 400
    assert b"Password must be" in response.data


def test_duplicate_account_rejected(client):
    register(client)
    response = client.post("/register", data={
        "username": "test_user", "email": "other@example.com",
        "password": "StrongPass123!", "confirm_password": "StrongPass123!",
    })
    assert response.status_code == 409


def test_dashboard_requires_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_logout_clears_session(client):
    register(client)
    client.post("/login", data={"identifier": "test_user", "password": "StrongPass123!"})
    response = client.post("/logout")
    assert response.status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_two_factor_flow(app, client):
    register(client)
    client.post("/login", data={"identifier": "test_user", "password": "StrongPass123!"})
    client.post("/security/2fa", data={"action": "start"})
    with app.extensions["connect_db"]() as db:
        row = db.execute("SELECT id, totp_secret FROM users WHERE username = ?", ("test_user",)).fetchone()
    code = pyotp.TOTP(row["totp_secret"]).now()
    client.post("/security/2fa", data={"action": "confirm", "token": code})
    client.post("/logout")
    response = client.post("/login", data={"identifier": "test_user", "password": "StrongPass123!"})
    assert response.status_code == 302
    assert "/verify-2fa" in response.headers["Location"]
    code = pyotp.TOTP(row["totp_secret"]).now()
    response = client.post("/verify-2fa", data={"token": code}, follow_redirects=True)
    assert response.status_code == 200
    assert b"YOUR WORKSPACE" in response.data


def test_security_headers_present(client):
    response = client.get("/login")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" in response.headers
