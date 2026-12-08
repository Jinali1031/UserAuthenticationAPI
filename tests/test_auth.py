from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.security import hash_refresh_token
from app.models import User
from app.models.refresh_token import RefreshToken
from app.services.auth_service import decode_access_token, verify_password
from tests.conftest import TestingSessionLocal


def test_register_user(client):
    response = client.post(
        "/auth/register",
        json={
            "email": "test@example.com",
            "password": "Password@123",
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "test@example.com"
    assert data["is_active"] is True
    assert "id" in data
    assert "created_at" in data
    assert "hashed_password" not in data

    db = TestingSessionLocal()
    try:
        user = db.scalar(select(User).where(User.email == "test@example.com"))
        assert user is not None
        assert user.hashed_password != "Password@123"
        assert verify_password("Password@123", user.hashed_password)
    finally:
        db.close()


def test_register_duplicate_email(client):
    user_data = {
        "email": "test@example.com",
        "password": "Password@123",
    }
    first_response = client.post("/auth/register", json=user_data)
    assert first_response.status_code == 201

    response = client.post("/auth/register", json=user_data)
    assert response.status_code == 409
    assert response.json()["detail"] == "Email already registered"


def test_login_success(client):
    register_response = client.post(
        "/auth/register",
        json={
            "email": "test@example.com",
            "password": "Password@123",
        },
    )
    assert register_response.status_code == 201
    user_id = register_response.json()["id"]

    response = client.post(
        "/auth/login",
        json={
            "email": "test@example.com",
            "password": "Password@123",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["token_type"] == "bearer"
    assert "access_token" in data

    payload = decode_access_token(data["access_token"])
    assert payload["sub"] == str(user_id)
    assert payload["type"] == "access"


def test_login_wrong_password(client):
    client.post(
        "/auth/register",
        json={
            "email": "test@example.com",
            "password": "Password@123",
        },
    )
    response = client.post(
        "/auth/login",
        json={
            "email": "test@example.com",
            "password": "WrongPassword@123",
        },
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


def test_register_invalid_email(client):
    response = client.post(
        "/auth/register",
        json={
            "email": "not-an-email",
            "password": "Password@123",
        },
    )
    assert response.status_code == 422


def test_register_short_password(client):
    response = client.post(
        "/auth/register",
        json={
            "email": "test@example.com",
            "password": "short",
        },
    )
    assert response.status_code == 422


def test_get_profile_success(client):
    registration = client.post(
        "/auth/register",
        json={
            "email": "profile@example.com",
            "password": "Password@123",
        },
    )
    assert registration.status_code == 201

    login = client.post(
        "/auth/login",
        json={
            "email": "profile@example.com",
            "password": "Password@123",
        },
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.json()["email"] == "profile@example.com"
    assert "hashed_password" not in response.json()


def test_get_profile_without_token(client):
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_get_profile_invalid_token(client):
    response = client.get(
        "/auth/me",
        headers={"Authorization": "Bearer invalid.token.value"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Could not validate credentials"


def test_get_profile_inactive_user(client):
    registration = client.post(
        "/auth/register",
        json={
            "email": "inactive@example.com",
            "password": "Password@123",
        },
    )
    assert registration.status_code == 201

    login = client.post(
        "/auth/login",
        json={
            "email": "inactive@example.com",
            "password": "Password@123",
        },
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    db = TestingSessionLocal()
    try:
        user = db.scalar(select(User).where(User.email == "inactive@example.com"))
        assert user is not None
        user.is_active = False
        db.commit()
    finally:
        db.close()

    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "User account is inactive"


def _register_and_login(
    client,
    email: str,
    password: str = "StrongPassword123",
):
    registration = client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert registration.status_code == 201
    return client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )


def test_login_returns_access_and_refresh_tokens(client):
    response = _register_and_login(client, "refresh@example.com")
    assert response.status_code == 200
    data = response.json()
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["token_type"] == "bearer"


def test_refresh_token_success(client):
    login = _register_and_login(client, "refresh2@example.com")
    old_refresh_token = login.json()["refresh_token"]

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": old_refresh_token},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["refresh_token"] != old_refresh_token


def test_refresh_token_cannot_be_reused(client):
    login = _register_and_login(client, "reuse@example.com")
    old_token = login.json()["refresh_token"]

    first_refresh = client.post(
        "/auth/refresh",
        json={"refresh_token": old_token},
    )
    second_refresh = client.post(
        "/auth/refresh",
        json={"refresh_token": old_token},
    )
    assert first_refresh.status_code == 200
    assert second_refresh.status_code == 401


def test_logout_success(client):
    login = _register_and_login(client, "logout@example.com")
    refresh_token = login.json()["refresh_token"]

    response = client.post(
        "/auth/logout",
        json={"refresh_token": refresh_token},
    )
    assert response.status_code == 200
    assert response.json()["message"] == "Successfully logged out"

    reused = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert reused.status_code == 401


def test_refresh_token_invalid(client):
    response = client.post(
        "/auth/refresh",
        json={"refresh_token": "non-existent-invalid-refresh-token"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired refresh token"


def test_refresh_token_expired(client):
    login = _register_and_login(client, "expired@example.com")
    refresh_token = login.json()["refresh_token"]

    db = TestingSessionLocal()
    try:
        db_token = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(refresh_token)
            )
        )
        assert db_token is not None
        db_token.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired refresh token"


def test_refresh_token_inactive_user(client):
    login = _register_and_login(client, "inactive_refresh@example.com")
    refresh_token = login.json()["refresh_token"]

    db = TestingSessionLocal()
    try:
        user = db.scalar(
            select(User).where(User.email == "inactive_refresh@example.com")
        )
        assert user is not None
        user.is_active = False
        db.commit()
    finally:
        db.close()

    response = client.post(
        "/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid or expired refresh token"

    db = TestingSessionLocal()
    try:
        db_token = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(refresh_token)
            )
        )
        assert db_token is not None
        assert db_token.revoked_at is not None

        user_tokens = db.scalars(
            select(RefreshToken).where(RefreshToken.user_id == db_token.user_id)
        ).all()
        assert len(user_tokens) == 1
    finally:
        db.close()
