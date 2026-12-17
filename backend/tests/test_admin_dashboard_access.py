import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import admin_management, attack_simulator, security_center, terminal
from app.db.session import Base, get_db
from app.models.audit_log import AuditLog
from app.models.user import User
from app.middleware.security import _is_administrator_activity
from app.utils.security import verify_password


@pytest.fixture
def admin_workspace(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'admin-workspace.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=engine)
    db = factory()
    admin = User(id=1, email="control-admin@example.com", full_name="Control Admin", password_hash="not-used", role="admin", is_active=True)
    analyst = User(id=2, email="soc-analyst@example.com", full_name="SOC Analyst", password_hash="not-used", role="analyst", is_active=True)
    db.add_all([admin, analyst])
    db.add_all([
        AuditLog(id=1, user_id=1, request_path="/api/v1/unidirectional/ddos/configuration", request_method="PUT", status_code=200, ip_address="127.0.0.1", role="admin", action="PUT DDoS configuration", event_metadata={"query": {}}, detail="request processed"),
        AuditLog(id=2, user_id=2, request_path="/api/v1/unidirectional/incidents", request_method="GET", status_code=200, ip_address="127.0.0.2", role="analyst", action="GET incidents", event_metadata={"query": {}}, detail="request processed"),
    ])
    db.commit()
    db.close()

    app = FastAPI()
    app.include_router(admin_management.router, prefix="/api/v1/admin")
    app.include_router(security_center.router, prefix="/api/v1/security-center")
    app.include_router(terminal.router, prefix="/api/v1/terminal")
    app.include_router(attack_simulator.router, prefix="/api/v1")
    current = {"user": admin}

    def get_test_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = get_test_db
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    client = TestClient(app)
    try:
        yield client, current, factory
    finally:
        client.close()
        engine.dispose()


def test_admin_user_management_lists_accounts_and_provisions_only_analysts(admin_workspace):
    client, _, factory = admin_workspace
    listed = client.get("/api/v1/admin/users")
    assert listed.status_code == 200
    assert listed.json()["total"] == 2
    assert all("password_hash" not in item and "password" not in item for item in listed.json()["items"])

    created = client.post("/api/v1/admin/users/analysts", json={
        "email": "new.analyst@example.com", "full_name": "New Analyst", "password": "a-secure-test-password",
    })
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "analyst"
    assert created.json()["is_active"] is True
    assert "password_hash" not in created.json()
    db = factory()
    try:
        stored = db.query(User).filter(User.email == "new.analyst@example.com").one()
        assert stored.role == "analyst"
        assert verify_password("a-secure-test-password", stored.password_hash)
    finally:
        db.close()

    duplicate = client.post("/api/v1/admin/users/analysts", json={
        "email": "NEW.ANALYST@example.com", "full_name": "Duplicate", "password": "a-secure-test-password",
    })
    assert duplicate.status_code == 409


def test_analyst_cannot_access_admin_users_audit_logs_or_controls(admin_workspace):
    client, current, _ = admin_workspace
    current["user"].role = "analyst"
    assert client.get("/api/v1/admin/users").status_code == 403
    assert client.post("/api/v1/admin/users/analysts", json={
        "email": "denied@example.com", "full_name": "Denied", "password": "a-secure-test-password",
    }).status_code == 403
    assert client.get("/api/v1/admin/audit-logs").status_code == 403
    assert client.post("/api/v1/security-center/mode", json={"mode": "SAFE"}).status_code == 403
    assert client.post("/api/v1/security-center/lockdown/initiate").status_code == 403
    assert client.post("/api/v1/security-center/lockdown/release").status_code == 403
    assert client.post("/api/v1/terminal/exec", json={"command": "status"}).status_code == 403
    assert client.get("/api/v1/simulate-attack").status_code == 403


def test_admin_audit_log_api_returns_paged_source_records(admin_workspace):
    client, _, _ = admin_workspace
    response = client.get("/api/v1/admin/audit-logs", params={"role": "admin", "q": "ddos", "limit": 1})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert len(body["items"]) == 1
    assert body["items"][0]["request_path"].endswith("/ddos/configuration")


def test_administrator_websocket_activity_classification_does_not_scope_analyst_reads():
    assert _is_administrator_activity("/api/v1/unidirectional/ddos/configuration", "GET")
    assert _is_administrator_activity("/api/v1/unidirectional/ai-ml/models/model-1/promote", "POST")
    assert _is_administrator_activity("/api/v1/realtime/start", "POST")
    assert not _is_administrator_activity("/api/v1/unidirectional/ddos/history", "GET")
    assert not _is_administrator_activity("/api/v1/unidirectional/incidents/dashboard", "GET")
