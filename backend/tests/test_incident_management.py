from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import incident_management as incident_api
from app.db.session import Base, get_db
from app.models.ai_ml import AiMlAssessment
from app.models.ddos_detection import DdosDetectionAlert
from app.models.incident_management import IncidentAudit, IncidentEvidence, ManagedIncident
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import ThreatIntelIoc, ThreatIntelCorrelation, ThreatIntelProviderLookup
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.incident_management import IncidentCorrelationPolicyPayload
from app.services.incident_management import IncidentService


def _policy(**updates):
    payload = {
        "correlation_window_seconds": 60,
        "max_records_per_run": 800,
        "max_capture_flows_per_run": 1000,
        "correlation_rules": ["SHARED_FLOW_ID", "SHARED_IOC_ID", "EXPLICIT_EVIDENCE_REFERENCE",
                              "SHARED_CAPTURE_IP_WITHIN_WINDOW", "SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW",
                              "SHARED_CAPTURE_TLS_WITHIN_WINDOW"],
    }
    payload.update(updates)
    return payload


def _seed_ddos(db, *, alert_id, capture_id, flow_id, timestamp, source_ip, destination_ip,
               severity="HIGH", source_type="PCAP_REPLAY", payload=None):
    row = DdosDetectionAlert(
        alert_id=alert_id, dedupe_key=f"dedupe-{alert_id}", timestamp=timestamp,
        source_type=source_type, capture_id=capture_id, flow_id=flow_id,
        destination_ip=destination_ip, threat_category="SYN_FLOOD", severity=severity,
        alert_json={"alert_id": alert_id, "source_type": source_type, "capture_id": capture_id,
                    "flow_id": flow_id, "source_ip": source_ip, "destination_ip": destination_ip,
                    "threat_class": "SYN_FLOOD", "severity": severity,
                    "confidence_score": None, "evidence": {"tcp_syn_count": 10}, **(payload or {})},
    )
    db.add(row)
    return row


def _seed_recon(db, *, alert_id, capture_id, flow_id, timestamp, source_ip, destination_ip,
                severity="MEDIUM", payload=None):
    row = ReconDetectionAlert(
        alert_id=alert_id, dedupe_key=f"dedupe-{alert_id}", timestamp=timestamp,
        source_type="PCAP_REPLAY", source_run_id=f"run-{alert_id}", capture_id=capture_id,
        source_ip=source_ip, destination_ip=destination_ip, detection_category="PORT_SCAN",
        observation_window_seconds=10, severity=severity,
        alert_json={"alert_id": alert_id, "capture_id": capture_id, "flow_id": flow_id,
                    "source_ip": source_ip, "destination_ip": destination_ip,
                    "threat_class": "PORT_SCAN", "severity": severity,
                    "confidence_score": None, **(payload or {})},
    )
    db.add(row)
    return row


@pytest.fixture
def incident_env(tmp_path, monkeypatch):
    database_engine = create_engine(f"sqlite:///{tmp_path / 'incident-management.sqlite'}",
                                    connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    app = FastAPI()
    app.include_router(incident_api.router, prefix="/api/v1/unidirectional/incidents")
    users = {
        "admin": User(id=1, email="incident-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True),
        "analyst": User(id=2, email="incident-analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True),
        "inactive": User(id=3, email="inactive-analyst@example.test", full_name="Inactive", password_hash="unused", role="analyst", is_active=False),
    }
    db = factory()
    db.add_all(users.values())
    db.commit()
    db.close()
    current = {"user": users["admin"]}

    def get_test_db():
        test_db = factory()
        try:
            yield test_db
        finally:
            test_db.close()

    app.dependency_overrides[get_db] = get_test_db
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    client = TestClient(app)
    try:
        yield client, factory, current
    finally:
        client.close()
        database_engine.dispose()


def _configure(client, **changes):
    response = client.put("/api/v1/unidirectional/incidents/correlation-policy", json=_policy(**changes))
    assert response.status_code == 200, response.text
    return response.json()


def _run(client, reason="review retained evidence for case correlation"):
    response = client.post("/api/v1/unidirectional/incidents/correlation/run", json={"reason": reason})
    assert response.status_code == 201, response.text
    return response.json()


def test_policy_is_unconfigured_until_admin_saves_and_routes_are_registered(incident_env):
    client, _, _ = incident_env
    assert client.get("/api/v1/unidirectional/incidents/dashboard").json()["state"] == "NO_INCIDENTS_AVAILABLE"
    assert client.get("/api/v1/unidirectional/incidents/correlation-policy").json()["state"] == "UNCONFIGURED"
    assert client.post("/api/v1/unidirectional/incidents/correlation/run", json={"reason": "manual evidence check"}).status_code == 409
    _configure(client)
    assert client.get("/api/v1/unidirectional/incidents/correlation-policy").json()["policy_version"] == 1
    routes = {(route.path, method) for route in client.app.routes for method in getattr(route, "methods", set())}
    expected_routes = {
        ("/api/v1/unidirectional/incidents/dashboard", "GET"),
        ("/api/v1/unidirectional/incidents", "GET"),
        ("/api/v1/unidirectional/incidents/{incident_id}", "GET"),
        ("/api/v1/unidirectional/incidents/{incident_id}/alerts", "GET"),
        ("/api/v1/unidirectional/incidents/{incident_id}/evidence", "GET"),
        ("/api/v1/unidirectional/incidents/{incident_id}/evidence", "POST"),
        ("/api/v1/unidirectional/incidents/{incident_id}/audit", "GET"),
        ("/api/v1/unidirectional/incidents/{incident_id}/assignment", "PATCH"),
        ("/api/v1/unidirectional/incidents/{incident_id}/status", "PATCH"),
        ("/api/v1/unidirectional/incidents/{incident_id}/notes", "POST"),
        ("/api/v1/unidirectional/incidents/correlation-policy", "GET"),
        ("/api/v1/unidirectional/incidents/correlation-policy", "PUT"),
        ("/api/v1/unidirectional/incidents/correlation/run", "POST"),
        ("/api/v1/unidirectional/incidents/correlation/runs", "GET"),
    }
    assert expected_routes <= routes
    from app.api.v1.router import api_router
    registered = {(route.path, method) for route in api_router.routes for method in getattr(route, "methods", set())}
    assert ("/unidirectional/incidents/correlation/run", "POST") in registered


def test_analyst_incident_workspace_is_scoped_to_assigned_cases(incident_env):
    client, factory, current = incident_env
    db = factory()
    try:
        db.add_all([
            ManagedIncident(
                incident_id="assigned-case", correlation_key="assigned-key", title="Assigned case",
                category="SYN_FLOOD", categories=["SYN_FLOOD"], status="NEW", severity="HIGH",
                evidence_summary={}, correlation_explanation={}, assigned_analyst_id=2,
            ),
            ManagedIncident(
                incident_id="other-case", correlation_key="other-key", title="Other analyst case",
                category="PORT_SCAN", categories=["PORT_SCAN"], status="NEW", severity="MEDIUM",
                evidence_summary={}, correlation_explanation={}, assigned_analyst_id=3,
            ),
        ])
        db.commit()
    finally:
        db.close()
    current["user"] = User(id=2, email="incident-analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)

    dashboard = client.get("/api/v1/unidirectional/incidents/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json()["total_incidents"] == 1
    listing = client.get("/api/v1/unidirectional/incidents")
    assert listing.status_code == 200
    assert [item["incident_id"] for item in listing.json()["items"]] == ["assigned-case"]
    assert client.get("/api/v1/unidirectional/incidents/assigned-case").status_code == 200
    assert client.get("/api/v1/unidirectional/incidents/other-case").status_code == 404
    assert client.get("/api/v1/unidirectional/incidents/other-case/evidence").status_code == 404
    assert client.post("/api/v1/unidirectional/incidents/other-case/notes", json={"note": "A note from the wrong assigned account"}).status_code == 404
    note = client.post("/api/v1/unidirectional/incidents/assigned-case/notes", json={"note": "Reviewed the packet evidence and attached references."})
    assert note.status_code == 201, note.text


def test_shared_flow_creates_one_incident_with_feature1_2_evidence_and_source_severity(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_rules=["SHARED_FLOW_ID"])
    event_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db = factory()
    try:
        db.add(TrafficCapture(
            capture_id="capture-shared-flow", file_name="fixture.pcap", status="COMPLETED",
            packet_count=12, byte_count=800, flow_count=1,
            flow_summaries=[{"feature_record": {"flow_id": "flow-shared", "first_observation": event_time.isoformat(),
                                                  "source_ip": "192.0.2.10", "destination_ip": "198.51.100.10",
                                                  "packet_count": 12}}],
            packet_metadata_count=12, packet_metadata_truncated=False,
        ))
        _seed_ddos(db, alert_id="ddos-1", capture_id="capture-shared-flow", flow_id="flow-shared",
                   timestamp=event_time, source_ip="192.0.2.10", destination_ip="198.51.100.10", severity="MEDIUM")
        _seed_recon(db, alert_id="recon-1", capture_id="capture-shared-flow", flow_id="flow-shared",
                    timestamp=event_time + timedelta(seconds=45), source_ip="192.0.2.10",
                    destination_ip="198.51.100.10", severity="HIGH")
        db.commit()
    finally:
        db.close()

    result = _run(client)
    assert result["incidents_created"] == 1
    assert result["records_considered"] == 2
    listed = client.get("/api/v1/unidirectional/incidents").json()
    assert listed["total"] == 1
    incident_id = listed["items"][0]["incident_id"]
    detail = client.get(f"/api/v1/unidirectional/incidents/{incident_id}").json()
    assert detail["status"] == "NEW"
    assert detail["severity"] == "HIGH"
    assert "confidence_score" not in detail
    assert all(row["confidence_score"] is None for row in detail["related_alerts"])
    assert detail["evidence_summary"]["source_modules"] == ["FEATURE1", "FEATURE2", "FEATURE3", "FEATURE4"]
    assert {row["source_module"] for row in detail["related_alerts"]} == {"FEATURE3", "FEATURE4"}
    assert detail["correlation_decisions"][0]["rule_applied"] == "SHARED_FLOW_ID"
    assert detail["evidence_summary"]["capture_ids"] == ["capture-shared-flow"]
    assert detail["evidence_summary"]["flow_ids"] == ["flow-shared"]


def test_same_severity_time_or_capture_alone_does_not_correlate(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_rules=["SHARED_CAPTURE_IP_WITHIN_WINDOW"])
    time = datetime(2026, 2, 1, tzinfo=timezone.utc)
    db = factory()
    try:
        _seed_ddos(db, alert_id="unrelated-1", capture_id="same-capture", flow_id="flow-a", timestamp=time,
                   source_ip="192.0.2.1", destination_ip="198.51.100.1", severity="HIGH")
        _seed_recon(db, alert_id="unrelated-2", capture_id="same-capture", flow_id="flow-b", timestamp=time,
                    source_ip="192.0.2.2", destination_ip="198.51.100.2", severity="HIGH")
        db.commit()
    finally:
        db.close()
    result = _run(client)
    assert result["incidents_created"] == 2
    assert client.get("/api/v1/unidirectional/incidents").json()["total"] == 2


def test_all_observed_flow_references_are_retained_on_incident_evidence(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_rules=["SHARED_FLOW_ID"])
    db = factory()
    try:
        _seed_ddos(db, alert_id="multi-flow-ddos", capture_id=None, flow_id="shared-flow",
                   timestamp=datetime(2026, 2, 2, tzinfo=timezone.utc), source_ip="192.0.2.12",
                   destination_ip="198.51.100.12",
                   payload={"contributing_flow_ids": ["support-flow-a", "support-flow-b"]})
        _seed_recon(db, alert_id="multi-flow-recon", capture_id=None, flow_id="shared-flow",
                    timestamp=datetime(2026, 2, 2, tzinfo=timezone.utc), source_ip="192.0.2.13",
                    destination_ip="198.51.100.13")
        db.commit()
    finally:
        db.close()
    _run(client)
    row = client.get("/api/v1/unidirectional/incidents").json()["items"][0]
    detail = client.get(f"/api/v1/unidirectional/incidents/{row['incident_id']}").json()
    assert detail["evidence_summary"]["flow_ids"] == ["shared-flow", "support-flow-a", "support-flow-b"]
    alert = next(item for item in detail["related_alerts"] if item["source_record_id"] == "multi-flow-ddos")
    assert alert["flow_ids"] == ["shared-flow", "support-flow-a", "support-flow-b"]


def test_shared_ip_temporal_window_and_missing_timestamp_rules(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_window_seconds=60, correlation_rules=["SHARED_CAPTURE_IP_WITHIN_WINDOW"])
    start = datetime(2026, 3, 1, tzinfo=timezone.utc)
    db = factory()
    try:
        _seed_ddos(db, alert_id="ip-close-1", capture_id="capture-ip", flow_id="flow-1", timestamp=start,
                   source_ip="192.0.2.20", destination_ip="198.51.100.20")
        _seed_recon(db, alert_id="ip-close-2", capture_id="capture-ip", flow_id="flow-2", timestamp=start + timedelta(seconds=55),
                    source_ip="192.0.2.20", destination_ip="203.0.113.20")
        db.add(AiMlAssessment(
            assessment_id="assessment-missing-time", model_id="model-fixture", model_version="v1",
            source_type="PCAP_REPLAY", source_run_id="run-fixture", capture_id="capture-ip", flow_id="flow-3",
            threat_class="ANOMALOUS", result_json={"alert_published": True, "threat_class": "ANOMALOUS",
                                                      "flow_id": "flow-3", "source_ip": "192.0.2.20"},
        ))
        db.commit()
    finally:
        db.close()
    result = _run(client)
    assert result["incidents_created"] == 2
    details = client.get("/api/v1/unidirectional/incidents").json()["items"]
    linked = next(item for item in details if item["evidence_summary"]["alert_count"] == 2)
    unlinked = next(item for item in details if item["evidence_summary"]["alert_count"] == 1)
    full_link = client.get(f"/api/v1/unidirectional/incidents/{linked['incident_id']}").json()
    assert any(item["rule_applied"] == "SHARED_CAPTURE_IP_WITHIN_WINDOW" for item in full_link["correlation_decisions"])
    assert unlinked["severity"] == "UNAVAILABLE"


def test_shared_ioc_identifier_correlates_and_duplicate_runs_are_idempotent(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_rules=["SHARED_IOC_ID"])
    db = factory()
    try:
        db.add(ThreatIntelIoc(ioc_id="ioc-shared", ioc_type="IPV4", normalized_value="192.0.2.40"))
        _seed_ddos(db, alert_id="ioc-ddos", capture_id=None, flow_id="flow-ioc-a",
                   timestamp=datetime(2026, 4, 1, tzinfo=timezone.utc), source_ip="192.0.2.40",
                   destination_ip="198.51.100.40", payload={"ioc_id": "ioc-shared"})
        correlation = ThreatIntelCorrelation(
            correlation_id="ioc-correlation", job_id="unused-job", detected_at=datetime(2026, 4, 1),
            observed_at=datetime(2026, 4, 1), ioc_id="ioc-shared", ioc_type="IPV4",
            matched_observed_value="192.0.2.40", capture_id="capture-ioc", flow_id="flow-ioc-b",
            incident_reference=None, source_module="FEATURE1", match_status="MATCH_CONFIRMED",
            intelligence_confidence=None, evidence={"field": "source_ip", "observed_value": "192.0.2.40"}, provenance=[],
        )
        db.add(correlation)
        db.add(ThreatIntelProviderLookup(
            lookup_id="provider-incident-evidence", ioc_id="ioc-shared", provider="virustotal",
            state="AVAILABLE", requested_by="admin@example.test", requested_at=datetime(2026, 4, 1),
            completed_at=datetime(2026, 4, 1), from_cache=False,
            response_summary={"last_analysis_stats": {"malicious": 2}}, response_sha256="a" * 64,
        ))
        db.commit()
    finally:
        db.close()
    first = _run(client)
    second = _run(client)
    assert first["incidents_created"] == 1
    assert second["incidents_created"] == 0
    assert second["incidents_updated"] == 0
    assert client.get("/api/v1/unidirectional/incidents").json()["total"] == 1
    detail = client.get(f"/api/v1/unidirectional/incidents/{client.get('/api/v1/unidirectional/incidents').json()['items'][0]['incident_id']}").json()
    assert {row["source_module"] for row in detail["related_alerts"]} == {"FEATURE3"}
    intel_evidence = next(row for row in detail["related_iocs"] if row["source_module"] == "FEATURE10")
    assert intel_evidence["source_payload"]["provider_enrichment_evidence"][0]["lookup_id"] == "provider-incident-evidence"
    assert detail["severity"] == "HIGH"  # Feature 10 source enrichment does not inflate detector severity.


def test_simulated_source_records_are_excluded_from_operational_incidents(incident_env):
    client, factory, _ = incident_env
    _configure(client)
    db = factory()
    try:
        _seed_ddos(db, alert_id="simulated-only", capture_id="sim-capture", flow_id="sim-flow",
                   timestamp=datetime(2026, 5, 1), source_ip="192.0.2.50", destination_ip="198.51.100.50",
                   source_type="ATTACK_SIMULATOR", payload={"simulated": True, "origin": "attack_simulator"})
        _seed_ddos(db, alert_id="nested-demo-only", capture_id="demo-capture", flow_id="demo-flow",
                   timestamp=datetime(2026, 5, 2), source_ip="192.0.2.51", destination_ip="198.51.100.51",
                   source_type="PCAP_REPLAY", payload={"evidence": {"origin": "attack_simulator"}})
        db.commit()
    finally:
        db.close()
    result = _run(client)
    assert result["records_considered"] == 0
    assert result["incidents_created"] == 0
    assert client.get("/api/v1/unidirectional/incidents/dashboard").json()["state"] == "NO_INCIDENTS_AVAILABLE"


def test_admin_analyst_permissions_workflow_reopen_notes_assignment_and_audit(incident_env):
    client, factory, current = incident_env
    _configure(client, correlation_rules=["SHARED_FLOW_ID"])
    event_time = datetime(2026, 6, 1, tzinfo=timezone.utc)
    db = factory()
    try:
        _seed_ddos(db, alert_id="workflow-alert", capture_id=None, flow_id="workflow-flow", timestamp=event_time,
                   source_ip="192.0.2.60", destination_ip="198.51.100.60", payload={"severity": "HIGH"})
        db.commit()
    finally:
        db.close()
    _run(client)
    incident = client.get("/api/v1/unidirectional/incidents").json()["items"][0]
    incident_id = incident["incident_id"]
    assert client.get(f"/api/v1/unidirectional/incidents/{incident_id}/audit").status_code == 200
    assigned = client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/assignment",
                            json={"analyst_id": 2, "reason": "Assign to the active analyst."})
    assert assigned.status_code == 200 and assigned.json()["assigned_analyst"]["id"] == 2

    current["user"] = current["user"].__class__(id=2, email="incident-analyst@example.test", full_name="Analyst",
                                                   password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/incidents/dashboard").status_code == 200
    assert client.get("/api/v1/unidirectional/incidents/correlation-policy").status_code == 200
    assert client.put("/api/v1/unidirectional/incidents/correlation-policy", json=_policy()).status_code == 403
    assert client.post("/api/v1/unidirectional/incidents/correlation/run", json={"reason": "not allowed"}).status_code == 403
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/assignment",
                        json={"analyst_id": 2, "reason": "assign the case"}).status_code == 403
    assert client.get(f"/api/v1/unidirectional/incidents/{incident_id}/audit").status_code == 403
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/status",
                        json={"status": "CLOSED", "reason": "close this incident now"}).status_code == 409
    assert client.post(f"/api/v1/unidirectional/incidents/{incident_id}/notes",
                       json={"note": "Reviewed source alert evidence; timestamp and flow reference are retained."}).status_code == 201
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/status",
                        json={"status": "INVESTIGATING", "reason": "Review the source evidence."}).status_code == 200
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/status",
                        json={"status": "RESOLVED", "reason": "Investigation completed with no further action."}).status_code == 200
    current["user"] = current["user"].__class__(id=1, email="incident-admin@example.test", full_name="Admin",
                                                   password_hash="unused", role="admin", is_active=True)
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/status",
                        json={"status": "CLOSED", "reason": "Review is complete and the record is closed."}).status_code == 200
    current["user"] = current["user"].__class__(id=2, email="incident-analyst@example.test", full_name="Analyst",
                                                   password_hash="unused", role="analyst", is_active=True)
    assert client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/status",
                        json={"status": "REOPENED", "reason": "New source evidence requires review."}).status_code == 200
    current["user"] = current["user"].__class__(id=1, email="incident-admin@example.test", full_name="Admin",
                                                   password_hash="unused", role="admin", is_active=True)
    assigned = client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/assignment",
                            json={"analyst_id": 2, "reason": "Assign to the active analyst."})
    assert assigned.status_code == 200 and assigned.json()["assigned_analyst"]["id"] == 2
    invalid_assignment = client.patch(f"/api/v1/unidirectional/incidents/{incident_id}/assignment",
                                     json={"analyst_id": 3, "reason": "Assign inactive user."})
    assert invalid_assignment.status_code == 422
    audit = client.get(f"/api/v1/unidirectional/incidents/{incident_id}/audit").json()
    assert audit["total"] >= 6
    assert any(item["action"] == "NOTE_ADDED" for item in audit["items"])
    detail = client.get(f"/api/v1/unidirectional/incidents/{incident_id}").json()
    assert any(item["action"] == "ASSIGNED" for item in detail["assignment_history"])
    assert any(item["action"] == "STATUS_CHANGED" for item in detail["status_history"])
    db = factory()
    try:
        original = db.query(DdosDetectionAlert).filter_by(alert_id="workflow-alert").one()
        assert original.alert_json["evidence"] == {"tcp_syn_count": 10}
        assert db.query(IncidentEvidence).filter_by(incident_id=incident_id).count() == 1
        assert db.query(IncidentAudit).filter_by(incident_id=incident_id).count() >= 6
    finally:
        db.close()


def test_pagination_filtering_and_manual_link_verifies_original_record(incident_env):
    client, factory, _ = incident_env
    _configure(client, correlation_rules=["SHARED_FLOW_ID"])
    db = factory()
    try:
        for index in range(3):
            _seed_ddos(db, alert_id=f"page-{index}", capture_id=None, flow_id=f"flow-page-{index}",
                       timestamp=datetime(2026, 7, 1, tzinfo=timezone.utc) + timedelta(minutes=index),
                       source_ip=f"192.0.2.{70 + index}", destination_ip=f"198.51.100.{70 + index}",
                       severity="HIGH" if index == 0 else "LOW")
        db.add(TrafficCapture(
            capture_id="manual-capture", file_name="manual-link.pcap", status="COMPLETED",
            packet_count=1, byte_count=64, flow_count=1,
            flow_summaries=[{"feature_record": {"flow_id": "manual-flow", "packet_count": 1}}],
            packet_metadata_count=1, packet_metadata_truncated=False,
        ))
        db.commit()
    finally:
        db.close()
    _run(client)
    page = client.get("/api/v1/unidirectional/incidents", params={"limit": 1, "offset": 1}).json()
    assert page["total"] == 3 and len(page["items"]) == 1
    high = client.get("/api/v1/unidirectional/incidents", params={"severity": "HIGH"}).json()
    assert high["total"] == 1
    incident_id = high["items"][0]["incident_id"]
    linked = client.post(f"/api/v1/unidirectional/incidents/{incident_id}/evidence", json={
        "source_module": "FEATURE3", "source_record_id": "page-0", "reason": "Add original DDoS alert to case.",
    })
    assert linked.status_code == 201
    capture_link = client.post(f"/api/v1/unidirectional/incidents/{incident_id}/evidence", json={
        "source_module": "FEATURE1", "source_record_id": "manual-capture", "capture_id": "manual-capture",
        "reason": "Attach the matching capture metadata.",
    })
    flow_link = client.post(f"/api/v1/unidirectional/incidents/{incident_id}/evidence", json={
        "source_module": "FEATURE2", "source_record_id": "manual-flow", "capture_id": "manual-capture",
        "reason": "Attach the matching network flow metadata.",
    })
    assert capture_link.status_code == 201 and flow_link.status_code == 201
    missing = client.post(f"/api/v1/unidirectional/incidents/{incident_id}/evidence", json={
        "source_module": "FEATURE3", "source_record_id": "does-not-exist", "reason": "Try missing source.",
    })
    assert missing.status_code == 404


def test_policy_rejects_unknown_duplicate_and_non_integer_values():
    with pytest.raises(Exception):
        IncidentCorrelationPolicyPayload.model_validate({**_policy(), "correlation_rules": ["SHARED_FLOW_ID", "SHARED_FLOW_ID"]})
    with pytest.raises(Exception):
        IncidentCorrelationPolicyPayload.model_validate({**_policy(), "correlation_window_seconds": "60"})
    with pytest.raises(Exception):
        IncidentCorrelationPolicyPayload.model_validate({**_policy(), "other_threshold": 3})


@pytest.mark.parametrize(("rule", "indicator"), [
    ("SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW", {"domain": "shared.example.test"}),
    ("SHARED_CAPTURE_TLS_WITHIN_WINDOW", {"ja3": "sha256:fixture-fingerprint"}),
])
def test_domain_and_tls_correlation_require_same_capture_and_real_times(incident_env, rule, indicator):
    client, factory, _ = incident_env
    _configure(client, correlation_window_seconds=60, correlation_rules=[rule])
    start = datetime(2026, 8, 1, tzinfo=timezone.utc)
    db = factory()
    try:
        _seed_ddos(db, alert_id=f"{rule}-left", capture_id=f"capture-{rule}", flow_id="left-flow",
                   timestamp=start, source_ip="192.0.2.81", destination_ip="198.51.100.81",
                   payload=indicator)
        _seed_recon(db, alert_id=f"{rule}-right", capture_id=f"capture-{rule}", flow_id="right-flow",
                    timestamp=start + timedelta(seconds=59), source_ip="192.0.2.82",
                    destination_ip="198.51.100.82", payload=indicator)
        db.commit()
    finally:
        db.close()
    result = _run(client)
    assert result["incidents_created"] == 1
    detail = client.get("/api/v1/unidirectional/incidents").json()["items"][0]
    incident = client.get(f"/api/v1/unidirectional/incidents/{detail['incident_id']}").json()
    assert any(item["rule_applied"] == rule for item in incident["correlation_decisions"])


def test_incident_websocket_updates_are_scoped_to_current_active_roles(monkeypatch):
    from app.services import websocket_manager as manager_module
    from app.services.websocket_manager import ConnectionManager

    class FakeSocket:
        def __init__(self):
            self.messages = []
            self.accepted = False

        async def accept(self):
            self.accepted = True

        async def send_json(self, message):
            self.messages.append(message)

    roles = {1: "admin", 2: "analyst", 3: "viewer"}
    monkeypatch.setattr(manager_module, "active_user_roles", lambda user_ids: {
        user_id: roles[user_id] for user_id in user_ids if user_id in roles
    })
    manager = ConnectionManager()
    admin, analyst, viewer, no_identity = FakeSocket(), FakeSocket(), FakeSocket(), FakeSocket()

    async def exercise():
        await manager.connect(admin, user_id=1)
        await manager.connect(analyst, user_id=2)
        await manager.connect(viewer, user_id=3)
        await manager.connect(no_identity)
        event = {"channel": "incident_update", "payload": {"incident_id": "fixture"}}
        await manager.broadcast_json_to_roles(event, {"admin", "analyst"})
        assert admin.messages == [event]
        assert analyst.messages == [event]
        assert viewer.messages == [] and no_identity.messages == []

        roles.pop(2)  # Simulate a deactivated user; role is checked again for each event.
        await manager.broadcast_json_to_roles(event, {"admin", "analyst"})
        assert admin.messages == [event, event]
        assert len(analyst.messages) == 1
        for socket in (admin, analyst, viewer, no_identity):
            manager.disconnect(socket)

    asyncio.run(exercise())


def test_additive_schema_creation_preserves_existing_user_rows(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'additive-incident-schema.sqlite'}")
    try:
        User.__table__.create(engine)
        factory = sessionmaker(bind=engine, expire_on_commit=False)
        with factory() as db:
            db.add(User(id=41, email="preserved@example.test", full_name="Existing User",
                        password_hash="existing-hash", role="analyst", is_active=True))
            db.commit()

        Base.metadata.create_all(engine)
        with factory() as db:
            assert db.get(User, 41).email == "preserved@example.test"
        tables = set(inspect(engine).get_table_names())
        assert {"sih_incidents", "sih_incident_evidence", "sih_incident_audit"} <= tables
    finally:
        engine.dispose()
