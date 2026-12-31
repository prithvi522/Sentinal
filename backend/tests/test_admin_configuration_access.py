from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import ddos_detection, traffic_ingestion
from app.core.config import settings
from app.db.migrations import ensure_vulnerability_scan_owner_nullable
from app.db.session import Base, get_db
from app.models.ddos_detection import DdosDetectionConfig
from app.models.protected_network import ProtectedNetworkSetting
from app.models.audit_log import AuditLog
from app.models.user import User
from app.middleware import security as security_middleware
from app.services.unidirectional import ddos_detection as ddos_service
from app.services.unidirectional import ingestion, protected_networks, replay
from app.services.realtime import manager as realtime_manager
from scripts import provision_admin
from app.utils.security import create_access_token, verify_password


def _thresholds():
    return {
        "observation_windows_seconds": [1, 5],
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "destination_category",
        "metrics_publish_interval_packets": 10,
        "volumetric": {
            "enabled": True,
            "minimum_packets": 100,
            "minimum_packets_per_second": 50,
            "severity": "HIGH",
        },
    }


def _complete_nested_thresholds():
    return {
        "observation_windows_seconds": [1, 5, 10, 60],
        "alert_cooldown_seconds": 30,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 250,
        "volumetric": {
            "enabled": True, "minimum_packets": 100,
            "minimum_packets_per_second": 50, "minimum_bytes_per_second": 1000,
            "severity": "HIGH",
        },
        "syn_flood": {
            "enabled": True, "minimum_packets": 50,
            "minimum_syn_packets_per_second": 25, "minimum_syn_ratio": 0.8,
            "severity": "HIGH",
        },
        "udp_flood": {
            "enabled": True, "minimum_packets": 40,
            "minimum_udp_packets_per_second": 20, "minimum_udp_bytes_per_second": 2000,
            "severity": "MEDIUM",
        },
        "destination_fan_in": {
            "enabled": True, "minimum_packets": 40, "minimum_unique_sources": 10,
            "minimum_packets_per_second": 20, "minimum_bytes_per_second": 2000,
            "severity": "HIGH",
        },
        "destination_concentration": {
            "enabled": True, "minimum_packets": 100,
            "minimum_destination_share": 0.7, "severity": "HIGH",
        },
        "flow_surge": {
            "enabled": True, "minimum_packets": 20,
            "minimum_flows_per_second": 4, "severity": "MEDIUM",
        },
        "source_distribution": {
            "enabled": True, "minimum_packets": 50, "minimum_unique_sources": 10,
            "minimum_entropy_bits": 2.5, "maximum_top_source_share": 0.25,
            "severity": "HIGH",
        },
        "udp_reflection_indicator": {
            "enabled": True, "minimum_packets": 20, "service_source_ports": [53, 123],
            "minimum_unique_destinations": 5, "minimum_bytes_per_second": 1000,
            "severity": "HIGH",
        },
        "baseline_burst": {
            "enabled": True, "minimum_packets": 20, "baseline_minimum_samples": 10,
            "minimum_rate_multiplier": 3, "severity": "MEDIUM",
        },
    }


@pytest.fixture
def config_client(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'admin-configuration.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(ddos_service, "SessionLocal", factory)
    monkeypatch.setattr(settings, "protected_network_cidrs", "")
    monkeypatch.setattr(settings, "unidirectional_protected_cidrs", "")
    monkeypatch.setattr(protected_networks, "_database_configuration_loaded", True)
    monkeypatch.setattr(protected_networks, "_database_cidr_override", None)
    protected_networks._parse_cidr_list.cache_clear()
    monkeypatch.setattr(ingestion, "processing_active", lambda: False)
    monkeypatch.setattr(realtime_manager.live_capture, "status", "STOPPED")
    monkeypatch.setattr(replay.pcap_replay, "task", None)

    app = FastAPI()
    app.include_router(traffic_ingestion.router, prefix="/api/v1/unidirectional")
    app.include_router(ddos_detection.router, prefix="/api/v1/unidirectional/ddos")
    current_user = {"value": User(
        id=1,
        email="configuration-admin@example.test",
        full_name="Configuration Admin",
        password_hash="unused",
        role="admin",
        is_active=True,
    )}
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    client = TestClient(app)
    try:
        yield client, factory, current_user
    finally:
        protected_networks._parse_cidr_list.cache_clear()
        client.close()
        database_engine.dispose()


def test_admin_reads_and_saves_protected_cidrs_and_ddos_thresholds(config_client, monkeypatch):
    client, factory, current_user = config_client
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {"active_sources": []})

    cidr_get = client.get("/api/v1/unidirectional/configuration")
    assert cidr_get.status_code == 200
    assert cidr_get.json()["configured"] is False
    assert cidr_get.json()["direction_classification_status"] == "unconfigured"

    cidr_put = client.put("/api/v1/unidirectional/configuration", json={
        "cidrs": ["192.0.2.0/24", "2001:db8::/32"],
    })
    assert cidr_put.status_code == 200
    assert cidr_put.json()["configuration_valid"] is True
    assert cidr_put.json()["network_count"] == 2
    assert cidr_put.json()["ipv4_configured"] is True
    assert cidr_put.json()["ipv6_configured"] is True

    db = factory()
    try:
        saved_networks = db.get(ProtectedNetworkSetting, 1)
        assert saved_networks is not None
        assert saved_networks.cidrs == ["192.0.2.0/24", "2001:db8::/32"]
    finally:
        db.close()

    current_user["value"].role = "analyst"
    analyst_networks = client.get("/api/v1/unidirectional/configuration")
    assert analyst_networks.status_code == 200
    assert "configured_cidrs" not in analyst_networks.json()
    assert analyst_networks.json()["configuration_saved"] is True
    assert "192.0.2.0/24" not in str(analyst_networks.json())
    current_user["value"].role = "admin"

    thresholds_get = client.get("/api/v1/unidirectional/ddos/configuration")
    assert thresholds_get.status_code == 200
    assert thresholds_get.json()["configured"] is False
    assert thresholds_get.json()["state"] == "UNCONFIGURED"
    db = factory()
    try:
        assert db.get(DdosDetectionConfig, 1) is None
    finally:
        db.close()
    thresholds_put = client.put("/api/v1/unidirectional/ddos/configuration", json=_thresholds())
    assert thresholds_put.status_code == 200
    assert thresholds_put.json()["configuration_version"] == 1
    thresholds_get = client.get("/api/v1/unidirectional/ddos/configuration")
    assert thresholds_get.status_code == 200
    assert thresholds_get.json()["state"] == "CONFIGURED"
    assert thresholds_get.json()["configuration"]["observation_windows_seconds"] == [1, 5]
    reloaded, version, errors = ddos_service.DdosDetectionEngine.load_configuration()
    assert reloaded is not None and version == 1 and errors == []

    db = factory()
    try:
        assert db.get(DdosDetectionConfig, 1) is not None
    finally:
        db.close()


def test_complete_nested_ddos_configuration_put_get_and_persistence(config_client, monkeypatch):
    client, factory, _ = config_client
    payload = _complete_nested_thresholds()
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {
        "active_sources": [], "active_worker_count": 0,
    })

    put_response = client.put("/api/v1/unidirectional/ddos/configuration", json=payload)
    assert put_response.status_code == 200, put_response.json()
    assert put_response.json()["configuration_version"] == 1
    assert put_response.json()["configuration"] == payload

    get_response = client.get("/api/v1/unidirectional/ddos/configuration")
    assert get_response.status_code == 200
    assert get_response.json()["state"] == "CONFIGURED"
    assert get_response.json()["configuration"] == payload

    db = factory()
    try:
        stored = db.get(DdosDetectionConfig, 1)
        assert stored is not None
        assert stored.version == 1
        assert stored.payload == payload
    finally:
        db.close()


def test_analyst_can_view_status_and_alerts_but_cannot_read_or_change_admin_configuration(config_client, monkeypatch):
    client, _, current_user = config_client
    current_user["value"].role = "analyst"
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {"status": "UNCONFIGURED"})

    assert client.get("/api/v1/unidirectional/ddos/status").status_code == 200
    assert client.get("/api/v1/unidirectional/ddos/history").status_code == 200
    config = client.get("/api/v1/unidirectional/ddos/configuration")
    assert config.status_code == 200
    assert config.json()["configuration_state"] == "NOT_CONFIGURED"
    assert config.json()["configuration_saved"] is False
    assert client.put("/api/v1/unidirectional/ddos/configuration", json=_thresholds()).status_code == 403
    cidrs = client.get("/api/v1/unidirectional/configuration")
    assert cidrs.status_code == 200
    assert "configured_cidrs" not in cidrs.json()
    assert client.put("/api/v1/unidirectional/configuration", json={"cidrs": ["192.0.2.0/24"]}).status_code == 403


def test_invalid_cidrs_and_thresholds_are_rejected_without_persistence(config_client, monkeypatch):
    client, factory, _ = config_client
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {"active_sources": []})

    invalid_cidr = client.put("/api/v1/unidirectional/configuration", json={"cidrs": ["192.0.2.4/24"]})
    assert invalid_cidr.status_code == 422
    invalid_threshold = _thresholds()
    invalid_threshold["volumetric"]["minimum_packets_per_second"] = 0
    response = client.put("/api/v1/unidirectional/ddos/configuration", json=invalid_threshold)
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "volumetric", "minimum_packets_per_second"]

    missing_field = _thresholds()
    missing_field.pop("metrics_publish_interval_packets")
    response = client.put("/api/v1/unidirectional/ddos/configuration", json=missing_field)
    assert response.status_code == 422
    assert any(item["loc"][-1] == "metrics_publish_interval_packets" for item in response.json()["detail"])

    invalid_windows = _thresholds()
    invalid_windows["observation_windows_seconds"] = [2]
    response = client.put("/api/v1/unidirectional/ddos/configuration", json=invalid_windows)
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "observation_windows_seconds"]

    db = factory()
    try:
        assert db.get(ProtectedNetworkSetting, 1) is None
        assert db.get(DdosDetectionConfig, 1) is None
    finally:
        db.close()


@pytest.mark.parametrize("invalid_interval", [0, -1, 1.5, "5", None, 1_000_001])
def test_metrics_publish_packet_interval_rejects_invalid_http_values(config_client, invalid_interval, monkeypatch):
    client, factory, _ = config_client
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {"active_sources": []})
    payload = _thresholds()
    payload["metrics_publish_interval_packets"] = invalid_interval

    response = client.put("/api/v1/unidirectional/ddos/configuration", json=payload)
    assert response.status_code == 422
    assert any(
        item["loc"][-1] == "metrics_publish_interval_packets"
        for item in response.json()["detail"]
    )
    db = factory()
    try:
        assert db.get(DdosDetectionConfig, 1) is None
    finally:
        db.close()


def test_missing_metrics_publish_packet_interval_is_rejected(config_client, monkeypatch):
    client, factory, _ = config_client
    monkeypatch.setattr(ddos_detection.ddos_detection_engine, "status", lambda: {"active_sources": []})
    payload = _thresholds()
    payload.pop("metrics_publish_interval_packets")

    response = client.put("/api/v1/unidirectional/ddos/configuration", json=payload)
    assert response.status_code == 422
    assert any(
        item["loc"][-1] == "metrics_publish_interval_packets"
        and item["type"] == "missing"
        for item in response.json()["detail"]
    )
    db = factory()
    try:
        assert db.get(DdosDetectionConfig, 1) is None
    finally:
        db.close()


def test_legacy_seconds_configuration_is_retained_but_requires_admin_packet_value(config_client):
    client, factory, _ = config_client
    legacy = _thresholds()
    legacy.pop("metrics_publish_interval_packets")
    legacy["metrics_publishing_interval_seconds"] = 5
    db = factory()
    try:
        db.add(DdosDetectionConfig(id=1, version=3, payload=legacy, updated_by="legacy-admin"))
        db.commit()
    finally:
        db.close()

    response = client.get("/api/v1/unidirectional/ddos/configuration")
    assert response.status_code == 200
    assert response.json()["state"] == "INVALID"
    assert any(
        "administrator configuration required" in item
        and "not converted to packets" in item
        for item in response.json()["errors"]
    )
    db = factory()
    try:
        stored = db.get(DdosDetectionConfig, 1)
        assert stored is not None and stored.version == 3
        assert stored.payload["metrics_publishing_interval_seconds"] == 5
    finally:
        db.close()


def test_admin_get_invalid_persisted_configuration_returns_200_with_invalid_state(config_client):
    client, factory, _ = config_client
    db = factory()
    db.add(DdosDetectionConfig(
        id=1,
        version=4,
        payload={"observation_windows_seconds": [2]},
        updated_by="test-admin",
    ))
    db.commit()
    db.close()

    response = client.get("/api/v1/unidirectional/ddos/configuration")
    assert response.status_code == 200
    assert response.json()["state"] == "INVALID"
    assert response.json()["configured"] is True
    assert response.json()["configuration_valid"] is False
    assert response.json()["errors"]


def test_admin_provisioning_never_overwrites_accounts_and_hashes_new_password(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'role-promotion.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(provision_admin, "SessionLocal", factory)
    db = factory()
    db.add_all([
        User(id=1, email="selected@example.com", full_name="Selected", password_hash="unused", role="analyst", is_active=True),
        User(id=2, email="other@example.test", full_name="Other", password_hash="unused", role="analyst", is_active=True),
    ])
    db.commit()
    db.close()

    with pytest.raises(ValueError, match="Confirmation"):
        provision_admin.provision_admin(
            "new-admin@example.com", "New Admin", "a-secure-test-password",
            confirmation="other@example.test",
        )
    with pytest.raises(ValueError, match="already exists"):
        provision_admin.provision_admin(
            "selected@example.com", "Replacement", "a-secure-test-password",
            confirmation="selected@example.com",
        )
    assert provision_admin.provision_admin(
        "new-admin@example.com", "New Admin", "a-secure-test-password",
        confirmation="new-admin@example.com",
    ) is True

    db = factory()
    try:
        selected = db.get(User, 1)
        assert selected.role == "analyst"
        assert selected.full_name == "Selected"
        assert db.get(User, 2).role == "analyst"
        provisioned = db.query(User).filter(User.email == "new-admin@example.com").one()
        assert provisioned.role == "admin"
        assert provisioned.password_hash != "a-secure-test-password"
        assert verify_password("a-secure-test-password", provisioned.password_hash)
    finally:
        db.close()
        database_engine.dispose()


def test_vulnerability_scan_owner_migration_preserves_rows_and_allows_detaching_user(tmp_path):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'old-vulnerability-schema.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    with database_engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE users (id INTEGER NOT NULL PRIMARY KEY)")
        connection.exec_driver_sql(
            "CREATE TABLE vulnerability_scans ("
            "id INTEGER NOT NULL PRIMARY KEY, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "risk_score FLOAT NOT NULL, severity VARCHAR(50) NOT NULL, findings JSON NOT NULL, "
            "ai_summary TEXT NOT NULL, generated_fixes JSON NOT NULL, created_at DATETIME NOT NULL, "
            "FOREIGN KEY(user_id) REFERENCES users (id))"
        )
        connection.exec_driver_sql("CREATE INDEX ix_vulnerability_scans_id ON vulnerability_scans (id)")
        connection.exec_driver_sql("INSERT INTO users (id) VALUES (1)")
        connection.exec_driver_sql(
            "INSERT INTO vulnerability_scans VALUES (1, 1, 'scan.bin', 12.5, 'low', '{}', 'kept', '{}', '2026-12-14 00:00:00')"
        )

    ensure_vulnerability_scan_owner_nullable(database_engine)

    columns = {item["name"]: item for item in inspect(database_engine).get_columns("vulnerability_scans")}
    assert columns["user_id"]["nullable"] is True
    with database_engine.begin() as connection:
        connection.exec_driver_sql("UPDATE vulnerability_scans SET user_id = NULL WHERE id = 1")
        row = connection.exec_driver_sql("SELECT filename, ai_summary, user_id FROM vulnerability_scans WHERE id = 1").one()
        assert tuple(row) == ("scan.bin", "kept", None)
    database_engine.dispose()


def test_audit_role_comes_from_active_database_user_not_stale_jwt_claim(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'audit-role-mapping.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(security_middleware, "SessionLocal", factory)
    db = factory()
    db.add(User(id=17, email="admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True))
    db.commit()
    db.close()

    app = FastAPI()
    app.add_middleware(security_middleware.SecurityMiddleware)

    @app.get("/api/test")
    def api_test():
        return {"ok": True}

    with TestClient(app) as client:
        response = client.get(
            "/api/test",
            headers={"Authorization": f"Bearer {create_access_token('17', 'analyst')}"},
        )
        assert response.status_code == 200
        response = client.get(
            "/api/test",
            headers={"Authorization": f"Bearer {create_access_token('999', 'admin')}"},
        )
        assert response.status_code == 200

    db = factory()
    try:
        logs = db.query(AuditLog).order_by(AuditLog.id).all()
        assert [(row.user_id, row.role) for row in logs] == [(17, "admin"), (None, "anonymous")]
    finally:
        db.close()
        database_engine.dispose()
