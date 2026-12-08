from sqlalchemy import select

from app.models import User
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
