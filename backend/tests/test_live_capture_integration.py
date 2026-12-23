from __future__ import annotations

import asyncio
import queue
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, IPv6, TCP, UDP
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import realtime as realtime_endpoint
from app.api.v1.endpoints import unidirectional as unidirectional_endpoint
from app.db.session import Base, get_db
from app.models.traffic_capture import LiveCaptureInterfaceApproval, LiveCaptureSession, TrafficCapture
from app.models.user import User
from app.services.realtime.manager import LiveCaptureManager
from app.services.realtime import manager as live_capture_manager_module
from app.services.unidirectional.features import StreamingFeatureExtractor


NPF_INTERFACE = r"\Device\NPF_{B9D1DE0B-AA93-4447-A9A3-F1FB42FF73FE}"


def _candidate(identifier: str, approved: bool = False) -> dict:
    return {
        "identifier": identifier,
        "display_name": "Test passive adapter",
        "scapy_name": "Test adapter",
        "connected": True,
        "loopback": False,
        "approved": approved,
        "approval_source": "ADMIN" if approved else None,
        "eligible": True,
    }


def test_npf_identifier_maps_to_scapy_network_name_without_exposing_adapter_addresses(monkeypatch):
    import scapy.all as scapy

    device = SimpleNamespace(
        network_name=NPF_INTERFACE,
        name="Wi-Fi",
        description="Local Wi-Fi Adapter",
        flags="UP+RUNNING+WIRELESS+OK",
    )
    monkeypatch.setattr(scapy, "conf", SimpleNamespace(ifaces={"Wi-Fi": device}))
    monkeypatch.setattr(scapy, "get_if_list", lambda: [NPF_INTERFACE])
    monkeypatch.setattr(
        LiveCaptureManager,
        "capture_provider_status",
        staticmethod(lambda _permission_status="unverified": {"available": True, "provider": "Npcap"}),
    )

    result = LiveCaptureManager.interfaces({NPF_INTERFACE}, set(), include_unapproved=True)
    assert result["interfaces"] == [NPF_INTERFACE]
    assert result["approved_interfaces"] == [NPF_INTERFACE]
    assert result["interface_details"] == [{
        "identifier": NPF_INTERFACE,
        "display_name": "Local Wi-Fi Adapter",
        "scapy_name": "Wi-Fi",
        "connected": True,
        "loopback": False,
        "approved": True,
        "approval_source": "ADMIN",
        "eligible": True,
        "capture_access_status": "ACCESS_NOT_TESTED",
    }]
    assert "mac" not in result["interface_details"][0]
    assert "ip" not in result["interface_details"][0]


def test_capture_rejects_unapproved_interface_without_starting_sniffer(monkeypatch):
    manager = LiveCaptureManager()
    monkeypatch.setattr(
        LiveCaptureManager,
        "capture_provider_status",
        staticmethod(lambda _permission_status="unverified": {"available": True, "provider": "Npcap"}),
    )
    candidate = _candidate(NPF_INTERFACE, approved=False)
    monkeypatch.setattr(
        LiveCaptureManager,
        "interfaces",
        staticmethod(lambda _approved=None, _deployment=None, *, include_unapproved=False: {
            "detected_interfaces": [candidate], "approved_interfaces": [], "interfaces": [],
            "available": True, "configuration_reason": "Administrator approval is required.",
        }),
    )
    constructed = []

    class NeverStartedSniffer:
        def __init__(self, **_kwargs):
            constructed.append(True)

    monkeypatch.setattr("scapy.all.AsyncSniffer", NeverStartedSniffer)
    result = asyncio.run(manager.start(NPF_INTERFACE, set()))
    assert result["ui_state"] == "INTERFACE_UNAPPROVED"
    assert result["capture_active"] is False
    assert constructed == []
    assert manager.active_worker_counts() == {
        "capture_provider_thread": 0,
        "packet_processor_thread": 0,
        "capture_publisher_task": 0,
    }


def test_windows_provider_does_not_confuse_process_elevation_with_interface_access(monkeypatch):
    class VersionFunction:
        restype = None

        def __call__(self):
            return b"Npcap version 1.90, based on libpcap version 1.10.7"

    class PcapLibrary:
        pcap_lib_version = VersionFunction()

    monkeypatch.setattr(live_capture_manager_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr("scapy.all.conf.use_pcap", True)
    monkeypatch.setattr(live_capture_manager_module.ctypes, "WinDLL", lambda _name: PcapLibrary(), raising=False)
    monkeypatch.setattr(live_capture_manager_module, "_npcap_admin_only_setting", lambda: False)

    status = LiveCaptureManager.capture_provider_status()
    assert status["available"] is True
    assert status["permission_status"] == "ACCESS_NOT_TESTED"
    assert status["npcap_admin_only"] is False
    assert "IsUserAnAdmin" not in status


def test_interface_access_preflight_opens_non_promiscuous_socket_and_closes_it(monkeypatch):
    manager = LiveCaptureManager()
    candidate = _candidate(NPF_INTERFACE, approved=True)
    monkeypatch.setattr(LiveCaptureManager, "capture_provider_status", staticmethod(
        lambda _permission_status="ACCESS_NOT_TESTED": {"available": True, "provider": "Npcap"},
    ))
    monkeypatch.setattr(manager, "interfaces", lambda _approved, _deployment, *, include_unapproved=False: {
        "detected_interfaces": [candidate], "approved_interfaces": [NPF_INTERFACE],
    })
    calls = []

    class ReadOnlyListenSocket:
        def close(self):
            calls.append("closed")

    def open_listen_socket(*, iface, promisc):
        calls.append((iface, promisc))
        return ReadOnlyListenSocket()

    monkeypatch.setattr("scapy.all.conf", SimpleNamespace(L2listen=open_listen_socket))
    result = manager.check_interface_capture_access(NPF_INTERFACE, {NPF_INTERFACE}, set())
    assert result["status"] == "CAPTURE_ACCESS_VERIFIED"
    assert calls == [(NPF_INTERFACE, False), "closed"]
    assert manager.permission_status == "CAPTURE_ACCESS_VERIFIED"


def test_interface_access_preflight_reports_denied_without_starting_capture(monkeypatch):
    manager = LiveCaptureManager()
    candidate = _candidate(NPF_INTERFACE, approved=True)
    monkeypatch.setattr(LiveCaptureManager, "capture_provider_status", staticmethod(
        lambda _permission_status="ACCESS_NOT_TESTED": {"available": True, "provider": "Npcap"},
    ))
    monkeypatch.setattr(manager, "interfaces", lambda _approved, _deployment, *, include_unapproved=False: {
        "detected_interfaces": [candidate], "approved_interfaces": [NPF_INTERFACE],
    })
    monkeypatch.setattr("scapy.all.conf", SimpleNamespace(
        L2listen=lambda **_kwargs: (_ for _ in ()).throw(PermissionError("Access is denied")),
    ))
    result = manager.check_interface_capture_access(NPF_INTERFACE, {NPF_INTERFACE}, set())
    assert result["status"] == "CAPTURE_ACCESS_DENIED"
    assert manager.permission_status == "CAPTURE_ACCESS_DENIED"


def test_live_capture_normalizes_ipv4_ipv6_persists_feature_records_and_cancels(monkeypatch):
    manager = LiveCaptureManager()
    monkeypatch.setattr(
        LiveCaptureManager,
        "capture_provider_status",
        staticmethod(lambda permission_status="unverified": {
            "available": True, "provider": "Npcap", "permission_status": permission_status,
        }),
    )
    candidate = _candidate(NPF_INTERFACE, approved=True)
    monkeypatch.setattr(
        LiveCaptureManager,
        "interfaces",
        staticmethod(lambda _approved=None, _deployment=None, *, include_unapproved=False: {
            "detected_interfaces": [candidate], "approved_interfaces": [NPF_INTERFACE],
            "interfaces": [NPF_INTERFACE], "available": True,
            "configuration_reason": None,
        }),
    )
    monkeypatch.setattr(manager, "check_interface_capture_access", lambda _interface, _approved, _deployment=None: {
        "status": "CAPTURE_ACCESS_VERIFIED", "reason": "test socket preflight passed",
    })
    constructed = []

    class FakeSniffer:
        def __init__(self, *, iface, prn, store, promisc):
            assert iface == NPF_INTERFACE
            assert store is False
            assert promisc is False
            self.prn = prn
            self.running = False
            constructed.append(self)

        def start(self):
            self.running = True

        def stop(self):
            self.running = False

    monkeypatch.setattr("scapy.all.AsyncSniffer", FakeSniffer)
    saved_sessions = []
    manager.set_session_sink(saved_sessions.append)
    extractor: StreamingFeatureExtractor | None = None

    def feature_sink(packet):
        nonlocal extractor
        if extractor is None:
            extractor = StreamingFeatureExtractor(capture_id=packet["capture_id"], window_seconds=10)
        record = extractor.consume({**packet, "direction": "UNKNOWN"})
        if record:
            manager.record_feature_record({**record, "source_type": "LIVE_CAPTURE", "source_provenance": "LIVE_CAPTURE"})
        return True

    manager.set_packet_sink(feature_sink)

    async def run():
        # Guard Scapy's active-send helpers without blocking asyncio's internal socketpair.
        def deny_network(*_args, **_kwargs):
            raise AssertionError("live capture integration attempted packet transmission or a network connection")

        import scapy.sendrecv as sendrecv

        for name in ("send", "sendp", "sr", "srp", "sr1", "srp1"):
            monkeypatch.setattr(sendrecv, name, deny_network)
        try:
            started = await manager.start(NPF_INTERFACE, {NPF_INTERFACE})
            assert started["ui_state"] == "WAITING_FOR_TRAFFIC"
            assert started["session_started"] is True
            assert started["metrics"]["packets_received"] == 0
            duplicate = await manager.start(NPF_INTERFACE, {NPF_INTERFACE})
            assert duplicate["request_status"] == "ALREADY_ACTIVE"
            assert duplicate["session_started"] is False
            other = await manager.start("another-interface", {NPF_INTERFACE, "another-interface"})
            assert other["request_status"] == "INTERFACE_IN_USE"
            assert len(constructed) == 1

            ipv4 = Ether(src="00:11:22:33:44:55", dst="00:aa:bb:cc:dd:ee") / IP(src="192.0.2.11", dst="198.51.100.21") / TCP(sport=43100, dport=80, flags="A")
            ipv4.time = 1_700_000_000.125
            ipv6 = Ether(src="00:11:22:33:44:55", dst="00:aa:bb:cc:dd:ee") / IPv6(src="2001:db8::11", dst="2001:db8::21") / UDP(sport=53530, dport=53)
            ipv6.time = 1_700_000_001.25
            constructed[0].prn(ipv4)
            constructed[0].prn(ipv6)

            deadline = asyncio.get_running_loop().time() + 3
            while manager.processed < 2 and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.01)
            assert manager.captured == 2
            assert manager.bytes_captured == len(ipv4) + len(ipv6)
            assert manager.processed == 2
            assert manager.validated == 2
            assert manager.dropped == 0
            assert manager.processing_errors == 0
            assert manager.overview({NPF_INTERFACE})["ui_state"] == "CAPTURING"
            assert manager.last_received_packet_timestamp == "2023-11-14T22:13:21.250000+00:00"
            packets = list(manager.recent_packets)
            assert {(item["source_ip"], item["destination_ip"]) for item in packets} == {
                ("192.0.2.11", "198.51.100.21"), ("2001:db8::11", "2001:db8::21"),
            }
            assert all(item["source_provenance"] == "LIVE_CAPTURE" for item in packets)
            assert {item["source_port"] for item in packets} == {43100, 53530}
            assert manager._feature_records
            assert all(item["source_type"] == "LIVE_CAPTURE" for item in manager._feature_records.values())

            stopped = await manager.stop()
            assert stopped["ui_state"] == "STOPPED"
            assert stopped["session_stopped_at"] is not None
            assert stopped["metrics"]["packets_received"] == 2
            assert manager.active_worker_counts()["packet_processor_thread"] == 0
            assert constructed[0].running is False
            assert saved_sessions[-1]["packets_received"] == 2
            assert len(saved_sessions[-1]["feature_records"]) == 2
        finally:
            if manager._publisher is not None or manager._worker is not None or manager._sniffer is not None:
                await manager.stop()

    asyncio.run(run())


def test_capture_queue_is_bounded_and_counts_only_actual_queue_drops():
    manager = LiveCaptureManager()
    manager._queue = queue.Queue(maxsize=1)
    first = Ether() / IP(src="192.0.2.1", dst="198.51.100.1") / TCP()
    second = Ether() / IP(src="192.0.2.2", dst="198.51.100.2") / TCP()
    manager._capture_callback(first)
    manager._capture_callback(second)
    assert manager._queue.maxsize == 1
    assert manager._queue.qsize() == 1
    assert manager.captured == 2
    assert manager.bytes_captured == len(first) + len(second)
    assert manager.dropped == 1
    assert manager.provider_dropped_packets is None


@pytest.fixture
def live_api(tmp_path, monkeypatch):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'live-capture.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    with factory() as db:
        db.add_all([
            User(id=1, email="live-admin@example.test", full_name="Live Admin", password_hash="unused", role="admin", is_active=True),
            User(id=2, email="live-analyst@example.test", full_name="Live Analyst", password_hash="unused", role="analyst", is_active=True),
        ])
        db.commit()
    current_user = {"value": User(id=1, email="live-admin@example.test", full_name="Live Admin", password_hash="unused", role="admin", is_active=True)}

    def get_test_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app = FastAPI()
    app.include_router(unidirectional_endpoint.router, prefix="/api/v1/unidirectional")
    app.include_router(realtime_endpoint.router, prefix="/api/v1/realtime")
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]
    app.dependency_overrides[get_db] = get_test_db
    manager = unidirectional_endpoint.live_capture
    details = [_candidate("if-test", approved=False)]
    def mock_interfaces(approved=None, deployment=None, *, include_unapproved=False):
        approved_ids = set(approved or set())
        detected = [
            dict(
                item,
                approved=item["identifier"] in approved_ids,
                approval_source="ADMIN" if item["identifier"] in approved_ids else None,
            )
            for item in details
        ]
        visible = detected if include_unapproved else [item for item in detected if item["approved"]]
        approved_names = [item["identifier"] for item in detected if item["approved"]]
        return {
            "available": True,
            "provider": "Mock Npcap",
            "provider_version": None,
            "permission_status": "unverified",
            "interfaces": approved_names,
            "approved_interfaces": approved_names,
            "interface_details": visible,
            "detected_interfaces": visible,
            "detected_interface_count": len(details),
            "allowlist_configured": bool(approved_ids),
            "configuration_reason": None,
            "reason": None,
            "unapproved_interface_count": len(details) - len(approved_names),
        }

    monkeypatch.setattr(manager, "interfaces", mock_interfaces)
    with TestClient(app) as client:
        yield client, current_user, factory, database_engine
    database_engine.dispose()


def test_admin_interface_approval_persists_and_analyst_cannot_manage_or_start(live_api):
    client, current_user, factory, _engine = live_api
    discovered = client.get("/api/v1/unidirectional/live/interfaces")
    assert discovered.status_code == 200
    assert discovered.json()["can_manage"] is True
    assert discovered.json()["interface_details"][0]["identifier"] == "if-test"
    assert discovered.json()["approved_interfaces"] == []

    approved = client.put("/api/v1/unidirectional/live/interfaces/approval", json={"interface_id": "if-test", "approved": True})
    assert approved.status_code == 200, approved.text
    assert approved.json()["approved"] is True
    with factory() as db:
        row = db.get(LiveCaptureInterfaceApproval, "if-test")
        assert row is not None and row.approved_by_user_id == 1

    current_user["value"] = User(id=2, email="live-analyst@example.test", full_name="Live Analyst", password_hash="unused", role="analyst", is_active=True)
    analyst_view = client.get("/api/v1/unidirectional/live/interfaces")
    assert analyst_view.status_code == 200
    assert analyst_view.json()["can_manage"] is False
    assert [item["identifier"] for item in analyst_view.json()["interface_details"]] == ["if-test"]
    assert client.put("/api/v1/unidirectional/live/interfaces/approval", json={"interface_id": "if-test", "approved": False}).status_code == 403
    assert client.post("/api/v1/unidirectional/live/start", json={"interface": "if-test"}).status_code == 403
    assert client.post("/api/v1/realtime/start", json={"interface": "if-test"}).status_code == 403
    assert client.post("/api/v1/unidirectional/live/stop").status_code == 403


def test_capture_preflight_is_admin_only_and_does_not_open_unapproved_interface(live_api):
    client, current_user, _factory, _engine = live_api
    result = client.post("/api/v1/unidirectional/live/preflight", json={"interface": "if-test"})
    assert result.status_code == 200
    assert result.json()["status"] == "INTERFACE_UNAPPROVED"

    current_user["value"] = User(
        id=2, email="live-analyst@example.test", full_name="Live Analyst",
        password_hash="unused", role="analyst", is_active=True,
    )
    denied = client.post("/api/v1/unidirectional/live/preflight", json={"interface": "if-test"})
    assert denied.status_code == 403


def test_live_feature_endpoint_preserves_live_provenance_and_paginates(live_api):
    client, _current_user, factory, _engine = live_api
    session_id = "live-session-feature-provenance"
    records = [
        {"feature_id": f"flow-{index}", "source_type": "LIVE_CAPTURE", "source_provenance": "LIVE_CAPTURE"}
        for index in range(2)
    ]
    with factory() as db:
        db.add(LiveCaptureSession(
            capture_session_id=session_id,
            source_provenance="LIVE_CAPTURE",
            interface_id="if-test",
            interface_name="Test passive adapter",
            status="STOPPED",
            started_at=datetime(2026, 1, 1),
            packets_received=2,
            packets_processed=2,
            feature_records=records,
        ))
        db.commit()

    response = client.get(
        f"/api/v1/unidirectional/live/sessions/{session_id}/features?page=2&page_size=1",
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["source_type"] == "LIVE_CAPTURE"
    assert payload["source_provenance"] == "LIVE_CAPTURE"
    assert payload["observation_classification"] == "LIVE_CAPTURE"
    assert payload["capture_status"] == "STOPPED"
    assert payload["total_items"] == 2
    assert payload["page"] == 2
    assert len(payload["items"]) == 1
    assert payload["items"][0]["source_type"] == "LIVE_CAPTURE"


def test_live_operations_status_is_admin_only_and_reports_unconfigured_modules(live_api, monkeypatch):
    client, current_user, _factory, _engine = live_api
    status = {"state": "UNCONFIGURED", "configuration_state": "UNCONFIGURED",
              "configuration_valid": False, "configuration_errors": ["Administrator configuration is missing."],
              "active_sources": [], "active_worker_count": 0, "sources": {}}
    for service_name in (
        "ddos_detection_engine", "recon_detection_engine", "botnet_detection_engine",
        "dns_detection_engine", "encrypted_traffic_engine", "exfiltration_detection_engine",
    ):
        monkeypatch.setattr(getattr(unidirectional_endpoint, service_name), "status", lambda: status)
    monkeypatch.setattr(unidirectional_endpoint.hybrid_ai_ml_engine, "status", lambda: {
        **status, "readiness": "MODEL_NOT_READY",
    })
    monkeypatch.setattr(unidirectional_endpoint.sih_threat_intelligence, "status", lambda: {
        "state": "NO_INTELLIGENCE_IMPORTED", "configuration_state": "UNCONFIGURED",
        "active_correlation_job_count": 0, "correlation_count": 0,
    })

    response = client.get("/api/v1/unidirectional/live/operations/status")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["backend"] == "RESPONDING"
    assert payload["database"]["state"] == "AVAILABLE"
    assert payload["automatic_startup"] == "DISABLED"
    assert payload["capture"]["active"] is False
    assert payload["components"]["feature_3"]["state"] == "UNCONFIGURED"
    for number in range(3, 9):
        component = payload["components"][f"feature_{number}"]
        assert component["state"] == "UNCONFIGURED"
        assert component["records_received"] is None
        assert component["records_processed"] is None
        assert component["processing_errors"] is None
        assert component["alerts_generated"] is None
    assert payload["components"]["feature_9"]["state"] == "MODEL_NOT_READY"
    assert payload["components"]["feature_10"]["state"] == "NO_INTELLIGENCE_IMPORTED"
    assert payload["components"]["feature_10"]["live_integration"] == "WAITING_FOR_AUTHORIZED_CAPTURE"
    assert payload["components"]["feature_11"]["automatic_live_correlation"] == "MANUAL_RUN_ONLY"
    assert payload["components"]["feature_13"]["assessment"] is None

    current_user["value"] = User(
        id=2, email="live-analyst@example.test", full_name="Live Analyst",
        password_hash="unused", role="analyst", is_active=True,
    )
    denied = client.get("/api/v1/unidirectional/live/operations/status")
    assert denied.status_code == 403


def test_additive_live_capture_tables_preserve_existing_capture_rows(tmp_path):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'pre-existing.sqlite'}", connect_args={"check_same_thread": False})
    User.__table__.create(database_engine)
    TrafficCapture.__table__.create(database_engine)
    factory = sessionmaker(bind=database_engine)
    with factory() as db:
        db.add(User(email="preserved@example.test", full_name="Preserved", password_hash="unused", role="analyst", is_active=True))
        db.add(TrafficCapture(capture_id="existing-pcap", file_name="existing.pcap", status="COMPLETED", packet_count=1))
        db.commit()
    Base.metadata.create_all(database_engine)
    tables = set(inspect(database_engine).get_table_names())
    assert {"live_capture_interface_approvals", "live_capture_sessions"}.issubset(tables)
    with factory() as db:
        assert db.get(TrafficCapture, "existing-pcap") is not None
        assert db.query(User).filter_by(email="preserved@example.test").count() == 1
    database_engine.dispose()
