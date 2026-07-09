from datetime import UTC, datetime, timedelta

import jwt

from app.config import get_settings


def test_register_login_and_me(client):
    registered = client.post(
        "/api/auth/register",
        json={"email": "User@Example.com", "password": "correct-horse-battery"},
    )
    assert registered.status_code == 201
    assert registered.json()["user"]["email"] == "user@example.com"

    logged_in = client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "correct-horse-battery"},
    )
    assert logged_in.status_code == 200
    me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {logged_in.json()['access_token']}"},
    )
    assert me.status_code == 200


def test_wrong_password_is_rejected(client):
    client.post(
        "/api/auth/register",
        json={"email": "user@example.com", "password": "correct-horse-battery"},
    )
    response = client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "wrong"},
    )
    assert response.status_code == 401


def test_unauthorized_request_is_rejected(client):
    assert client.get("/api/uploads").status_code == 401


def test_expired_token_is_rejected(client):
    token = jwt.encode(
        {
            "sub": "9dbfb6f1-4d89-42d3-b8e6-72d500bc8199",
            "type": "access",
            "exp": datetime.now(UTC) - timedelta(seconds=1),
        },
        get_settings().jwt_secret,
        algorithm="HS256",
    )
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    )
