from __future__ import annotations

import json
import importlib.util
import socket

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import one_way_safety as safety_api
from app.db.session import Base, get_db
from app.models.one_way_safety import SafetyAuditEvent, SafetyHardwareEvidence, SafetyHardwareReview, SafetyVerificationRun
from app.models.user import User
from app.services import one_way_safety as safety_service


PREFIX = "/api/v1/unidirectional/safety"


def test_live_capture_worker_snapshot_counts_manager_workers_without_starting_them():
    class CaptureManagerSnapshot:
        def active_worker_counts(self):
            return {
                "capture_provider_thread": 1,
                "packet_processor_thread": 1,
                "capture_publisher_task": 0,
            }

    snapshot = safety_service._capture_worker_snapshot(CaptureManagerSnapshot())
    assert snapshot == {
        "counts": {
            "capture_provider_thread": 1,
            "packet_processor_thread": 1,
            "capture_publisher_task": 0,
        },
        "active_worker_count": 2,
        "snapshot_complete": True,
    }


def test_live_capture_worker_snapshot_marks_missing_counts_incomplete():
    class IncompleteCaptureManagerSnapshot:
        def active_worker_counts(self):
            return {"capture_provider_thread": 0, "packet_processor_thread": None}

    snapshot = safety_service._capture_worker_snapshot(IncompleteCaptureManagerSnapshot())
    assert snapshot["active_worker_count"] is None
    assert snapshot["snapshot_complete"] is False
    assert snapshot["counts"]["capture_publisher_task"] is None


def test_engine_worker_snapshot_uses_each_service_task_attribute():
    class RunningTask:
        @staticmethod
        def done():
            return False

    class Engine:
        _task = RunningTask()
        _worker_task = RunningTask()

    class Module:
        encrypted_traffic_engine = Engine()
        exfiltration_detection_engine = Engine()

    assert safety_service._engine_worker_status(Module, "encrypted_traffic_engine", "_task") == {
        "state": "ACTIVE", "active_worker_count": 1,
    }
    assert safety_service._engine_worker_status(Module, "encrypted_traffic_engine") == {
        "state": "ACTIVE", "active_worker_count": 1,
    }
    assert safety_service._engine_worker_status(Module, "exfiltration_detection_engine", "_task") == {
        "state": "ACTIVE", "active_worker_count": 1,
    }


@pytest.fixture
def safety_client(tmp_path, monkeypatch):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'feature13.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    with factory() as db:
        db.add_all([
            User(id=1, email="safety-admin@example.test", full_name="Safety Admin", password_hash="unused", role="admin", is_active=True),
            User(id=2, email="safety-reviewer@example.test", full_name="Safety Reviewer", password_hash="unused", role="admin", is_active=True),
            User(id=3, email="safety-analyst@example.test", full_name="Safety Analyst", password_hash="unused", role="analyst", is_active=True),
            User(id=4, email="preserved-user@example.test", full_name="Existing User", password_hash="unused", role="analyst", is_active=True),
        ])
        db.commit()

    def runtime_snapshot(db):
        db.execute(text("SELECT 1"))
        return {
            "captured_at": "2026-12-16T00:00:00Z",
            "database": {"status": "AVAILABLE", "backend": "sqlite"},
            "capture_provider": {
                "provider_name": "unavailable", "provider_version": None, "available": False,
                "permission_status": "unverified", "allowlist_configured": False,
                "approved_interfaces": [], "detected_interface_count": 0,
                "configuration_reason": "No approved passive interface is configured.",
                "capture_status": "STOPPED", "last_received_packet_timestamp": None, "capture_error": None,
            },
            "protected_network_configuration": {
                "state": "UNCONFIGURED", "valid": True, "source": "TEST",
                "network_count": 0, "ipv4_network_count": 0, "ipv6_network_count": 0,
                "errors": [], "cidr_values_redacted": True,
            },
            "external_integrations": {"virustotal": False, "threatfox": False, "abuseipdb": False, "shodan": False, "ollama_base_url": False},
            "management_listeners": {"status": "CONFIGURED", "published_ports": [], "bind_hosts": [],
                                     "source_references": [], "actual_reachability": "NOT_TESTED", "firewall_state": "NOT_INSPECTED"},
            "capture": {"status": "STOPPED", "capture_session_id": None, "active": False,
                        "last_received_packet_timestamp": None, "capture_error": None},
            "ingestion": {"active": False}, "replay": {"active": False, "state": {"status": "STOPPED"}},
            "detection_workers": {key: {"state": "STOPPED", "active_worker_count": 0} for key in (
                "feature3_ddos", "feature4_recon", "feature5_botnet", "feature6_dns",
                "feature7_encrypted", "feature8_exfiltration", "feature9_ai_ml",
            )},
            "flow_pipeline_active_workers": 0, "active_worker_count": 0, "worker_snapshot_complete": True,
        }

    monkeypatch.setattr(safety_service, "_runtime_snapshot", runtime_snapshot)
    current_user = {"value": User(id=1, email="safety-admin@example.test", full_name="Safety Admin",
                                   password_hash="unused", role="admin", is_active=True)}
    app = FastAPI()
    app.include_router(safety_api.router, prefix=PREFIX)
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]

    def get_test_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = get_test_db
    try:
        with TestClient(app) as client:
            yield client, factory, current_user, database_engine
    finally:
        database_engine.dispose()


def test_ast_scanner_is_deterministic_exclusion_aware_and_does_not_execute_source(tmp_path):
    source = tmp_path / "network_capability.py"
    source.write_text(
        "import socket as sk\nimport httpx as hx\nfrom scapy.sendrecv import sendp as packet_tx\n"
        "def capability():\n"
        "    sock = sk.socket()\n"
        "    sock.send(b'x')\n"
        "    sk.create_connection(('example.invalid', 443))\n"
        "    async with hx.AsyncClient() as client:\n"
        "        await client.post('https://example.invalid')\n"
        "    packet_tx(object())\n"
        "# sendp(packet) is only a comment\n"
        "documentation = 'socket.sendto(packet)'\n",
        encoding="utf-8",
    )
    ignored = tmp_path / ".test-cache"
    ignored.mkdir()
    (ignored / "excluded.py").write_text("sendp(packet)\n", encoding="utf-8")

    first = safety_service.scan_source_tree(tmp_path)
    second = safety_service.scan_source_tree(tmp_path)
    assert first == second
    assert first["files_scanned"] == 1
    assert first["parse_errors"] == []
    categories = {item["category"] for item in first["findings"]}
    assert "ACTIVE_CONNECTION_CAPABILITY" in categories
    assert "SOCKET_OUTPUT_CAPABILITY" in categories
    assert "HTTP_CLIENT_CAPABILITY" in categories
    assert "HTTP_REQUEST" in categories
    assert "PACKET_TRANSMISSION_CAPABILITY" in categories
    assert all(item["source_reference"].endswith(tuple(f":{line}" for line in range(1, 12))) for item in first["findings"])
    assert not any(item["api"] == "sendp" for item in first["findings"])


def test_scan_and_explicit_verification_are_read_only_with_network_apis_intercepted(safety_client, monkeypatch):
    _, factory, current_user, _ = safety_client

    def forbidden(*args, **kwargs):
        raise AssertionError("A network operation was attempted during the safety verification test")

    with monkeypatch.context() as guarded:
        guarded.setattr(socket.socket, "connect", forbidden)
        guarded.setattr(socket.socket, "send", forbidden)
        guarded.setattr(socket.socket, "sendall", forbidden)
        guarded.setattr(socket.socket, "sendto", forbidden)
        guarded.setattr(httpx, "AsyncClient", forbidden)
        with factory() as db:
            report = safety_service.build_verification_report(db, "Isolated read-only verification test", current_user["value"])
    assert report["required_disclaimer"].startswith("Software-level verification is not independent proof")
    assert report["software_assessment"] in {"INSUFFICIENT_EVIDENCE", "PARTIALLY_VERIFIED"}
    assert report["hardware_status"] == "NOT_VERIFIED"
    assert report["source_scan"]["parse_errors"] == []
    assert report["source_scan"]["files_scanned"] > 0
    assert next(item for item in report["checks"] if item["check_id"] == "SOURCE.PACKET_TRANSMISSION")["result"] == "PASS"
    assert all(next(item for item in report["checks"] if item["check_id"] == f"DYNAMIC.FEATURE{number}")["result"] == "NOT_TESTED" for number in range(1, 13))
    assert "configured_cidrs" not in json.dumps(report)


def test_actual_local_configuration_report_persists_without_network_access(tmp_path, monkeypatch):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'actual-local-snapshot.sqlite'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    user = User(id=1, email="local-snapshot-admin@example.test", full_name="Local Snapshot Admin",
                password_hash="unused", role="admin", is_active=True)
    with factory() as db:
        db.add(user)
        db.commit()

    def forbidden(*args, **kwargs):
        raise AssertionError("Local verification attempted an outbound network operation")

    try:
        with monkeypatch.context() as guarded:
            guarded.setattr(socket.socket, "connect", forbidden)
            guarded.setattr(socket.socket, "send", forbidden)
            guarded.setattr(socket.socket, "sendall", forbidden)
            guarded.setattr(socket.socket, "sendto", forbidden)
            guarded.setattr(httpx, "AsyncClient", forbidden)
            with factory() as db:
                report_user = db.get(User, 1)
                report = safety_service.build_verification_report(db, "Actual local configuration snapshot", report_user)
                row = SafetyVerificationRun(
                    run_id=report["run_id"], requested_by_id=report_user.id, requested_by=report_user.email,
                    assessment=report["software_assessment"], hardware_status=report["hardware_status"],
                    application_revision=report["application_revision"], report=report,
                    report_digest=safety_service.canonical_digest(report),
                )
                db.add(row)
                db.commit()
        with factory() as db:
            persisted = db.get(SafetyVerificationRun, report["run_id"])
            assert persisted is not None
            assert safety_service.canonical_digest(persisted.report) == persisted.report_digest
            assert persisted.report["runtime_configuration"]["database"]["status"] == "AVAILABLE"
            assert persisted.report["runtime_configuration"]["management_listeners"]["actual_reachability"] == "NOT_TESTED"
            assert persisted.report["hardware_status"] == "NOT_VERIFIED"
            assert all(item["result"] == "NOT_TESTED" for item in persisted.report["checks"] if item["category"] == "CONTROLLED_EXECUTION")
            assert "configured_cidrs" not in json.dumps(persisted.report)
    finally:
        database_engine.dispose()


def test_database_backed_roles_history_report_export_and_finalization(safety_client):
    client, factory, current_user, _ = safety_client
    current_user["value"] = User(id=3, email="safety-analyst@example.test", full_name="Safety Analyst",
                                  password_hash="unused", role="analyst", is_active=True)
    assert client.get(f"{PREFIX}/overview").status_code == 200
    denied_run = client.post(f"{PREFIX}/verify", json={"reason": "Analyst cannot execute"})
    assert denied_run.status_code == 403
    denied_evidence = client.post(f"{PREFIX}/hardware/evidence", json={})
    assert denied_evidence.status_code == 403

    current_user["value"] = User(id=1, email="safety-admin@example.test", full_name="Safety Admin",
                                  password_hash="unused", role="admin", is_active=True)
    response = client.post(f"{PREFIX}/verify", json={"reason": "Persist explicit admin verification"})
    assert response.status_code == 201, response.text
    run_id = response.json()["run_id"]
    listed = client.get(f"{PREFIX}/runs").json()
    assert listed["total"] == 1
    detail = client.get(f"{PREFIX}/runs/{run_id}")
    assert detail.status_code == 200
    assert detail.json()["integrity"]["stored_digest_matches"] is True

    json_export = client.get(f"{PREFIX}/runs/{run_id}/export/json")
    assert json_export.status_code == 200 and json_export.json()["run_id"] == run_id
    csv_export = client.get(f"{PREFIX}/runs/{run_id}/export/csv")
    assert csv_export.status_code == 200 and "SOURCE.STATIC_SCAN" in csv_export.text
    if importlib.util.find_spec("reportlab") is not None:
        pdf_export = client.get(f"{PREFIX}/runs/{run_id}/export/pdf")
        assert pdf_export.status_code == 200 and pdf_export.content.startswith(b"%PDF")

    finalized = client.post(f"{PREFIX}/runs/{run_id}/finalize", json={"reason": "Reviewed report and accepted limitations"})
    assert finalized.status_code == 200, finalized.text
    assert finalized.json()["finalization"]["finalized"] is True
    assert client.post(f"{PREFIX}/runs/{run_id}/finalize", json={"reason": "Try to edit finalized report"}).status_code == 409
    assert client.get(f"{PREFIX}/runs/{run_id}").json()["finalization"]["finalized_digest_matches"] is True

    file_engine = create_engine(str(factory.kw["bind"].url), connect_args={"check_same_thread": False})
    reopened_factory = sessionmaker(autocommit=False, autoflush=False, bind=file_engine)
    with reopened_factory() as db:
        assert db.query(SafetyVerificationRun).filter_by(run_id=run_id).one().finalized_at is not None
    file_engine.dispose()

    with factory() as db:
        assert db.query(SafetyVerificationRun).count() == 1
        assert db.query(SafetyAuditEvent).filter(SafetyAuditEvent.action == "REPORT_FINALIZED").count() == 1
        assert db.query(User).filter(User.email == "preserved-user@example.test").count() == 1

    with factory() as db:
        stored = db.get(SafetyVerificationRun, run_id)
        stored.report = {"tampered": True}
        db.commit()
    tampered = client.get(f"{PREFIX}/runs/{run_id}").json()
    assert tampered["integrity"]["stored_digest_matches"] is False
    assert tampered["finalization"]["finalized_digest_matches"] is False
    assert tampered["software_assessment"] == "SOFTWARE_SAFETY_FAILURE"


def test_hardware_evidence_requires_separate_review_and_cannot_be_rewritten(safety_client):
    client, _, current_user, _ = safety_client
    incomplete = client.post(f"{PREFIX}/hardware/evidence", json={"operator_attestation": True})
    assert incomplete.status_code == 201, incomplete.text
    evidence_id = incomplete.json()["evidence_id"]
    assert incomplete.json()["status"] == "EVIDENCE_SUBMITTED"

    same_admin = client.post(f"{PREFIX}/hardware/evidence/{evidence_id}/review", json={
        "status": "VERIFIED_BY_AUTHORIZED_REVIEW", "reason": "Review hardware evidence"
    })
    assert same_admin.status_code == 422

    complete = client.post(f"{PREFIX}/hardware/evidence", json={
        "manufacturer": "Recorded by operator", "model": "Recorded model", "device_identifier": "device-reference",
        "sender_topology": "sender side documented", "receiver_topology": "receiver side documented",
        "approved_connection_path": "physical path documented", "vendor_documentation_reference": "vendor manual reference",
        "physical_inspection_status": "PASS", "independent_validation_status": "PASS",
        "authorized_verifier": "Independent verifier", "verification_date": "2026-12-15T00:00:00Z",
        "evidence_references": ["inspection-record-reference", "vendor-manual-reference"],
        "operator_attestation": True,
    })
    assert complete.status_code == 201, complete.text
    evidence_id = complete.json()["evidence_id"]
    current_user["value"] = User(id=2, email="safety-reviewer@example.test", full_name="Safety Reviewer",
                                  password_hash="unused", role="admin", is_active=True)
    reviewed = client.post(f"{PREFIX}/hardware/evidence/{evidence_id}/review", json={
        "status": "VERIFIED_BY_AUTHORIZED_REVIEW", "reason": "Reviewed attached references and physical inspection record"
    })
    assert reviewed.status_code == 201, reviewed.text
    assert reviewed.json()["status"] == "VERIFIED_BY_AUTHORIZED_REVIEW"
    assert client.post(f"{PREFIX}/hardware/evidence/{evidence_id}/review", json={
        "status": "FAILED", "reason": "Attempt to alter verified evidence"
    }).status_code == 409
    assert client.get(f"{PREFIX}/hardware").json()["current"]["status"] == "VERIFIED_BY_AUTHORIZED_REVIEW"

    with safety_client[1]() as db:
        assert db.query(SafetyHardwareEvidence).count() == 2
        assert db.query(SafetyHardwareReview).count() == 1


def test_new_tables_are_additive_and_indexed(tmp_path):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'existing-database.sqlite'}", connect_args={"check_same_thread": False})
    User.__table__.create(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    with factory() as db:
        db.add(User(email="existing-account@example.test", full_name="Existing Account", password_hash="unused", role="analyst", is_active=True))
        db.commit()

    # Mirrors the app's additive startup create_all: existing rows remain intact.
    Base.metadata.create_all(database_engine)
    inspector = inspect(database_engine)
    expected = {
        "sih_safety_verification_runs", "sih_safety_hardware_evidence",
        "sih_safety_hardware_reviews", "sih_safety_audit_events",
    }
    assert expected.issubset(set(inspector.get_table_names()))
    assert any(index["name"] == "ix_sih_safety_run_assessment_created" for index in inspector.get_indexes("sih_safety_verification_runs"))
    with factory() as db:
        assert db.query(User).filter_by(email="existing-account@example.test").count() == 1
    database_engine.dispose()


@pytest.mark.parametrize(
    ("checks", "hardware", "expected"),
    [
        ([{"result": "PASS"}], "NOT_VERIFIED", "HARDWARE_VERIFICATION_PENDING"),
        ([{"result": "PASS"}, {"result": "NOT_TESTED"}], "VERIFIED_BY_AUTHORIZED_REVIEW", "PARTIALLY_VERIFIED"),
        ([{"result": "PASS"}, {"result": "INCONCLUSIVE"}], "VERIFIED_BY_AUTHORIZED_REVIEW", "INSUFFICIENT_EVIDENCE"),
        ([{"result": "FAIL"}], "NOT_VERIFIED", "SOFTWARE_SAFETY_FAILURE"),
    ],
)
def test_overall_assessment_never_masks_missing_or_failed_checks(checks, hardware, expected):
    assert safety_service._assessment(checks, hardware) == expected
