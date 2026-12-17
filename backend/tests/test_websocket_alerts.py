from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.websockets import WebSocketDisconnect

from app.api.deps import get_current_user
from app.api.v1.endpoints import websocket as websocket_endpoint
from app.core.config import settings
from app.db.session import Base
from app.models.ddos_detection import DdosDetectionAlert, DdosDetectionConfig
from app.models.threat_event import ThreatEvent
from app.models.unidirectional import UnidirectionalAlert
from app.models.user import User
from app.services import websocket_tickets
from app.services.unidirectional import ddos_detection as ddos_service
from app.services.unidirectional import protected_networks
from app.schemas.ddos_detection import DdosConfigurationPayload
from app.services.websocket_manager import ws_manager


@pytest.fixture
def alert_socket_client(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'websocket-alerts.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(websocket_tickets, "SessionLocal", factory)
    monkeypatch.setattr(ddos_service, "SessionLocal", factory)
    websocket_tickets.websocket_ticket_store.clear()
    monkeypatch.setattr(protected_networks, "_database_configuration_loaded", True)
    monkeypatch.setattr(protected_networks, "_database_cidr_override", ("10.0.0.0/24",))

    db = factory()
    admin = User(id=1, email="admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    inactive = User(id=3, email="inactive@example.test", full_name="Inactive", password_hash="unused", role="analyst", is_active=False)
    db.add_all([admin, analyst, inactive])
    db.commit()
    db.close()

    app = FastAPI()
    app.include_router(websocket_endpoint.router, prefix="/api/v1/ws")
    current_user = {"value": admin}
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]
    detector = ddos_service.DdosDetectionEngine(queue_capacity=16)
    detector.persist_configuration(DdosConfigurationPayload.model_validate({
        "observation_windows_seconds": [1, 5],
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "source_destination_category",
        "metrics_publish_interval_packets": 100,
        "volumetric": {
            "enabled": True, "minimum_packets": 2,
            "minimum_packets_per_second": 8, "minimum_bytes_per_second": 400,
            "severity": "HIGH",
        },
    }), updated_by="websocket-test-admin")
    detector.set_broadcaster(ws_manager.broadcast_json)

    @app.post("/_test/publish-alert")
    async def publish_test_alert():
        capture_id = "websocket-generated-capture"
        await detector.start_source("PCAP_REPLAY", capture_id)
        for index in range(2):
            await detector.submit_packet({
                "timestamp": 1_700_000_000 + index * 0.05,
                "source_ip": f"198.51.100.{10 + index}",
                "destination_ip": "10.0.0.8",
                "source_port": 41000 + index,
                "destination_port": 443,
                "protocol": "TCP",
                "packet_size_bytes": 60,
                "tcp_flags": "S",
            }, "PCAP_REPLAY", capture_id=capture_id)
        await detector.stop_source("PCAP_REPLAY")
        alerts = detector.history(limit=10, capture_id=capture_id)
        return {"published": len(alerts) == 2, "alert_count": len(alerts)}

    client = TestClient(app)
    try:
        yield client, current_user, factory
    finally:
        websocket_tickets.websocket_ticket_store.clear()
        if detector._worker_task is not None:
            asyncio.run(detector.shutdown())
        client.close()
        database_engine.dispose()


def _origin():
    return settings.frontend_origin


def _ticket(client):
    response = client.post("/api/v1/ws/ticket", headers={"Origin": _origin()})
    assert response.status_code == 200, response.text
    assert response.json()["expires_in_seconds"] == websocket_tickets.WEBSOCKET_TICKET_TTL_SECONDS
    return response.json()["ticket"]


@pytest.mark.parametrize("role", ["admin", "analyst"])
def test_authenticated_roles_complete_handshake_deliver_alert_and_disconnect(alert_socket_client, role):
    client, current_user, _ = alert_socket_client
    if role == "analyst":
        current_user["value"].role = "analyst"
    ticket = _ticket(client)
    baseline_connections = len(ws_manager.active_connections)

    with client.websocket_connect(
        f"/api/v1/ws/alerts?ticket={ticket}",
        headers={"Origin": _origin()},
    ) as socket:
        assert len(ws_manager.active_connections) == baseline_connections + 1
        publish_result = client.post("/_test/publish-alert").json()
        assert publish_result == {"published": True, "alert_count": 2}
        event = socket.receive_json()
        assert event["channel"] == "unidirectional_alert"
        assert event["payload"]["origin"] == "sih26145"
        assert event["payload"]["simulated"] is False
        assert event["payload"]["source_type"] == "PCAP_REPLAY"
        assert event["payload"]["evidence"]["items"]

    assert len(ws_manager.active_connections) == baseline_connections


def test_missing_invalid_and_reused_tickets_are_rejected(alert_socket_client):
    client, _, _ = alert_socket_client
    for query in ("", "?ticket=invalid-ticket"):
        with pytest.raises(WebSocketDisconnect) as disconnected:
            with client.websocket_connect(
                f"/api/v1/ws/alerts{query}", headers={"Origin": _origin()},
            ):
                pass
        assert disconnected.value.code == 1008

    ticket = _ticket(client)
    with client.websocket_connect(
        f"/api/v1/ws/alerts?ticket={ticket}", headers={"Origin": _origin()},
    ):
        pass
    with pytest.raises(WebSocketDisconnect) as reused:
        with client.websocket_connect(
            f"/api/v1/ws/alerts?ticket={ticket}", headers={"Origin": _origin()},
        ):
            pass
    assert reused.value.code == 1008


def test_unidirectional_stream_requires_an_active_ticketed_user(alert_socket_client):
    client, current_user, factory = alert_socket_client
    with pytest.raises(WebSocketDisconnect) as missing:
        with client.websocket_connect("/api/v1/ws/unidirectional", headers={"Origin": _origin()}):
            pass
    assert missing.value.code == 1008

    ticket = _ticket(client)
    with client.websocket_connect(
        f"/api/v1/ws/unidirectional?ticket={ticket}", headers={"Origin": _origin()},
    ) as socket:
        initial = socket.receive_json()
        assert initial["channel"] == "unidirectional_update"

    ticket = _ticket(client)
    db = factory()
    try:
        db.query(User).filter(User.id == 1).update({User.role: "analyst"})
        db.commit()
    finally:
        db.close()
    with pytest.raises(WebSocketDisconnect) as wrong_role:
        with client.websocket_connect(
            f"/api/v1/ws/unidirectional?ticket={ticket}", headers={"Origin": _origin()},
        ):
            pass
    assert wrong_role.value.code == 1008


def test_ticket_endpoint_requires_authentication_and_allowed_origin(alert_socket_client):
    client, _, _ = alert_socket_client
    denied_origin = client.post(
        "/api/v1/ws/ticket", headers={"Origin": "https://untrusted.example"},
    )
    assert denied_origin.status_code == 403

    def unauthenticated_user():
        raise HTTPException(status_code=401, detail="Authentication required")

    client.app.dependency_overrides[get_current_user] = unauthenticated_user
    denied_user = client.post("/api/v1/ws/ticket", headers={"Origin": _origin()})
    assert denied_user.status_code == 401


def test_socket_rejects_disallowed_origin_and_account_deactivated_after_ticket(alert_socket_client):
    client, _, factory = alert_socket_client
    disallowed_origin_ticket = _ticket(client)
    with pytest.raises(WebSocketDisconnect) as disallowed_origin:
        with client.websocket_connect(
            f"/api/v1/ws/alerts?ticket={disallowed_origin_ticket}",
            headers={"Origin": "https://untrusted.example"},
        ):
            pass
    assert disallowed_origin.value.code == 1008

    ticket = _ticket(client)
    db = factory()
    try:
        db.query(User).filter(User.id == 1).update({User.is_active: False})
        db.commit()
    finally:
        db.close()
    with pytest.raises(WebSocketDisconnect) as inactive:
        with client.websocket_connect(
            f"/api/v1/ws/alerts?ticket={ticket}", headers={"Origin": _origin()},
        ):
            pass
    assert inactive.value.code == 1008


def test_expired_ticket_is_single_use_and_not_consumable(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(websocket_tickets, "time", SimpleNamespace(monotonic=lambda: now[0]))
    store = websocket_tickets.WebSocketTicketStore(ttl_seconds=5)
    ticket = store.issue(10)
    assert store.consume(ticket) == 10
    assert store.consume(ticket) is None

    expired = store.issue(10)
    now[0] += 6
    assert store.consume(expired) is None


def test_allowed_origin_policy_rejects_unconfigured_origins(monkeypatch):
    monkeypatch.setattr(settings, "frontend_origin", "https://sentinel.example")
    monkeypatch.setattr(settings, "environment", "production")
    assert websocket_tickets.is_allowed_browser_origin("https://sentinel.example")
    assert not websocket_tickets.is_allowed_browser_origin("https://attacker.example")
    assert not websocket_tickets.is_allowed_browser_origin(None)
