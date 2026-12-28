from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jose import jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.v1.endpoints import auth as auth_endpoint
from app.core.config import settings
from app.db.session import Base, get_db
from app.models.user import User
from app.utils.security import hash_password


@pytest.fixture
def portal_client(tmp_path):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'auth-portals.sqlite'}", connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    with factory() as db:
        db.add_all([
            User(email="portal-admin@example.com", full_name="Portal Admin", password_hash=hash_password("admin-pass"), role="admin", is_active=True),
            User(email="portal-analyst@example.com", full_name="Portal Analyst", password_hash=hash_password("analyst-pass"), role="analyst", is_active=True),
        ])
        db.commit()

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app = FastAPI()
    app.include_router(auth_endpoint.router, prefix="/api/v1/auth")
    app.dependency_overrides[get_db] = get_test_db
    with TestClient(app) as client:
        yield client, factory
    database_engine.dispose()


@pytest.mark.parametrize(
    ("email", "password", "portal", "expected_role"),
    [
        ("portal-admin@example.com", "admin-pass", "admin", "admin"),
        ("portal-analyst@example.com", "analyst-pass", "analyst", "analyst"),
    ],
)
def test_each_database_role_can_sign_in_to_its_portal_and_use_existing_jwt(email, password, portal, expected_role, portal_client):
    client, _factory = portal_client
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password, "portal": portal})
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    profile = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200
    assert profile.json()["role"] == expected_role


@pytest.mark.parametrize(
    ("email", "password", "portal"),
    [
        ("portal-analyst@example.com", "analyst-pass", "admin"),
        ("portal-admin@example.com", "admin-pass", "analyst"),
    ],
)
def test_credentials_for_the_other_role_are_denied_by_portal_login(email, password, portal, portal_client):
    client, _factory = portal_client
    denied = client.post("/api/v1/auth/login", json={"email": email, "password": password, "portal": portal})
    invalid_password = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong", "portal": portal})
    unknown_account = client.post("/api/v1/auth/login", json={
        "email": "not-registered@example.com", "password": "wrong", "portal": portal,
    })

    assert denied.status_code == 401
    assert denied.json() == invalid_password.json()
    assert denied.json() == unknown_account.json()
    assert denied.json()["detail"] == "Invalid credentials or portal access denied"


def test_existing_token_uses_current_database_role_and_public_registration_stays_analyst(portal_client):
    client, factory = portal_client
    legacy_login = client.post("/api/v1/auth/login", json={
        "email": "portal-admin@example.com", "password": "admin-pass",
    })
    assert legacy_login.status_code == 200, legacy_login.text
    signed_in = client.post("/api/v1/auth/login", json={
        "email": "portal-admin@example.com", "password": "admin-pass", "portal": "admin",
    })
    token = signed_in.json()["access_token"]
    with factory() as db:
        account = db.query(User).filter_by(email="portal-admin@example.com").one()
        account.role = "analyst"
        db.commit()

    profile = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert profile.status_code == 200
    assert profile.json()["role"] == "analyst"

    registered = client.post("/api/v1/auth/register", json={
        "email": "public-registration@example.com", "full_name": "Public Analyst",
        "password": "new-analyst-pass", "role": "admin",
    })
    assert registered.status_code == 200, registered.text
    profile = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {registered.json()['access_token']}"})
    assert profile.status_code == 200
    assert profile.json()["role"] == "analyst"


def test_disabled_account_is_denied_without_issuing_a_token(portal_client):
    client, factory = portal_client
    with factory() as db:
        account = db.query(User).filter_by(email="portal-admin@example.com").one()
        account.is_active = False
        db.commit()

    response = client.post("/api/v1/auth/login", json={
        "email": "portal-admin@example.com", "password": "admin-pass", "portal": "admin",
    })

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid credentials or portal access denied"}
    assert "access_token" not in response.json()


def test_missing_invalid_and_expired_bearer_tokens_keep_authentication_required(portal_client):
    client, _factory = portal_client
    missing = client.get("/api/v1/auth/me")
    invalid = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid-token"})
    expired_token = jwt.encode({
        "sub": "1",
        "role": "admin",
        "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
    }, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    expired = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"})

    # HTTPBearer rejects a missing credential with 403; supplied invalid or
    # expired bearer tokens are rejected by the JWT verifier with 401.
    assert missing.status_code == 403
    assert invalid.status_code == 401
    assert expired.status_code == 401
