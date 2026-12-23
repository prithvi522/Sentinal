from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import copilot as copilot_api
from app.db.session import Base, get_db
from app.models.ai_ml import AiMlAssessment
from app.models.botnet_detection import BotnetDetectionAlert
from app.models.ddos_detection import DdosDetectionAlert
from app.models.dns_detection import DnsDetectionAlert
from app.models.encrypted_traffic import EncryptedTrafficAlert, EncryptedTrafficObservation
from app.models.exfiltration_detection import ExfiltrationDetectionAlert
from app.models.incident_management import IncidentAudit, IncidentEvidence, IncidentNote, ManagedIncident
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import (
    ThreatIntelCorrelation, ThreatIntelFeed, ThreatIntelIoc, ThreatIntelIocProvenance,
)
from app.models.unidirectional import UnidirectionalAlert, UnidirectionalFlow
from app.models.user import User
from app.services.copilot_capabilities import CAPABILITIES, capability_registry, execute_capability


@pytest.fixture
def copilot_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'copilot.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    app = FastAPI()
    app.include_router(copilot_api.router, prefix="/api/v1/copilot")
    user = User(id=1, email="copilot-analyst@example.test", full_name="Analyst", password_hash="test-only", role="analyst", is_active=True)
    app.dependency_overrides[get_current_user] = lambda: user

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    with factory() as db:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db.add_all([
            ThreatIntelFeed(feed_id="feed-test-1", source_name="approved-fixture", source_format="JSON",
                            state="APPROVED", enabled=True, imported_by="fixture@example.test",
                            approved_by="fixture@example.test", approved_at=now, imported_at=now,
                            valid_record_count=3, invalid_record_count=0, unique_ioc_count=3, error_summary=[]),
            AiMlAssessment(assessment_id="assessment-test-1", model_id="model-test-1", model_version="rf-fixture-v1",
                           source_type="PCAP_REPLAY", source_run_id="replay-fixture-1", capture_id="capture-test-1",
                           flow_id="flow-test-1", threat_class="DDOS",
                           result_json={"source_type": "PCAP_REPLAY", "flow_id": "flow-test-1", "score_type": "uncalibrated_raw_vote_fraction", "raw_vote_fraction": 0.75}, created_at=now),
            UnidirectionalFlow(flow_id="flow-test-1", timestamp=now, source_ip="192.0.2.10", destination_ip="198.51.100.10", protocol="TCP", packet_count=2, byte_count=160, duration_seconds=0.25, features={"source_type": "SYNTHETIC_FIXTURE"}),
            UnidirectionalAlert(alert_id="alert-test-1", timestamp=now, flow_id="flow-test-1", threat_class="SYN_FLOOD", severity="HIGH", confidence=0.72, risk_score=72, source_ip="192.0.2.10", destination_ip="198.51.100.10", protocol="TCP", evidence={"source_type": "SYNTHETIC_FIXTURE", "signals": [{"syn_count": 2}]}, detection_method="test-rule", model_name="test-v1"),
            DdosDetectionAlert(alert_id="ddos-test-1", dedupe_key="ddos-test-dedupe", timestamp=now, source_type="SYNTHETIC_FIXTURE", capture_id="capture-test-1", flow_id="flow-test-1", destination_ip="198.51.100.10", threat_category="SYN_FLOOD", severity="HIGH", alert_json={"evidence": {"syn_count": 2}}),
            ReconDetectionAlert(alert_id="recon-test-1", dedupe_key="recon-test-dedupe", timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="recon-run-test", capture_id="capture-test-1", source_ip="192.0.2.10", destination_ip="198.51.100.10", detection_category="PORT_SCAN", observation_window_seconds=60, severity="MEDIUM", alert_json={"evidence": {"port_count": 4}}),
            BotnetDetectionAlert(alert_id="botnet-test-1", dedupe_key="botnet-test-dedupe", timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="botnet-run-test", capture_id="capture-test-1", source_ip="192.0.2.10", destination_ip="198.51.100.10", destination_port=443, protocol="TCP", threat_category="C2_BEACON", observation_window_seconds=60, severity="MEDIUM", alert_json={"evidence": {"interval_count": 4}}),
            DnsDetectionAlert(alert_id="dns-test-1", dedupe_key="dns-test-dedupe", timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="dns-run-test", capture_id="capture-test-1", source_ip="192.0.2.10", resolver_ip="192.0.2.53", threat_class="DGA", observation_window_seconds=60, severity="HIGH", alert_json={"evidence": {"query_count": 5}}),
            EncryptedTrafficObservation(timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="tls-run-test", capture_id="capture-test-1", flow_id="flow-tls-test", source_ip="192.0.2.10", destination_ip="198.51.100.10", destination_port=443, classification="TLS", metadata_json={"ja3": "test-fingerprint", "tls_version": "TLS1.3"}),
            EncryptedTrafficAlert(alert_id="tls-alert-test-1", timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="tls-run-test", capture_id="capture-test-1", flow_id="flow-tls-test", threat_class="TLS_ANOMALY", severity="LOW", alert_json={"evidence": {"fingerprint": "test-fingerprint"}}),
            ExfiltrationDetectionAlert(alert_id="exfil-test-1", timestamp=now, source_type="SYNTHETIC_FIXTURE", source_run_id="exfil-run-test", capture_id="capture-test-1", source_ip="192.0.2.10", destination_ip="198.51.100.10", threat_class="DATA_EXFILTRATION", severity="HIGH", alert_json={"evidence": {"direction": "OUTBOUND", "bytes": 5000001}}),
            ThreatIntelIoc(ioc_id="ioc-test-1", ioc_type="IPV4", normalized_value="198.51.100.10", created_at=now),
            ThreatIntelIocProvenance(provenance_id="ioc-prov-test-1", ioc_id="ioc-test-1", feed_id="feed-test-1", import_id="import-test-1", record_index=0, validity_status="VALID", parsing_status="VALID", original_record={"fixture": True}, imported_at=now, expires_at=now + timedelta(days=1), source_confidence=0.8),
            ThreatIntelIoc(ioc_id="ioc-test-2", ioc_type="DOMAIN", normalized_value="example.test", created_at=now),
            ThreatIntelIocProvenance(provenance_id="ioc-prov-test-2", ioc_id="ioc-test-2", feed_id="feed-test-1", import_id="import-test-1", record_index=1, validity_status="VALID", parsing_status="VALID", original_record={"fixture": True}, imported_at=now, expires_at=now + timedelta(days=1), source_confidence=0.7),
            ThreatIntelIoc(ioc_id="ioc-test-3", ioc_type="SHA256", normalized_value="a" * 64, created_at=now),
            ThreatIntelIocProvenance(provenance_id="ioc-prov-test-3", ioc_id="ioc-test-3", feed_id="feed-test-1", import_id="import-test-1", record_index=2, validity_status="VALID", parsing_status="VALID", original_record={"fixture": True}, imported_at=now, expires_at=now + timedelta(days=1), source_confidence=0.6),
            ThreatIntelCorrelation(correlation_id="correlation-test-1", job_id="job-test-1", detected_at=now, observed_at=now, ioc_id="ioc-test-1", ioc_type="IPV4", matched_observed_value="198.51.100.10", capture_id="capture-test-1", flow_id="flow-test-1", source_module="ddos", match_status="MATCH_CONFIRMED", intelligence_confidence=0.8, evidence={"match": True}, provenance=[{"source": "test-feed"}]),
            ManagedIncident(incident_id="incident-test-1", correlation_key="incident-correlation-test", title="Test incident", category="SYN_FLOOD", categories=["SYN_FLOOD"], status="OPEN", severity="HIGH", evidence_summary={"count": 1}, correlation_explanation={"rule": "test"}, created_at=now, updated_at=now),
            IncidentAudit(audit_id="audit-test-1", incident_id="incident-test-1", action="CREATED", reason="fixture", created_at=now),
            IncidentNote(note_id="note-test-1", incident_id="incident-test-1", note="Fixture note", created_at=now),
            IncidentEvidence(evidence_id="evidence-test-1", incident_id="incident-test-1", source_module="ddos", source_record_id="ddos-test-1", source_record_hash="a" * 64, evidence_type="ALERT", source_type="SYNTHETIC_FIXTURE", capture_id="capture-test-1", flow_id="flow-test-1", observed_at=now, original_severity="HIGH", confidence_score=0.8, source_payload={"fixture": True}, created_at=now),
        ])
        db.commit()
    client = TestClient(app)
    try:
        yield client, factory
    finally:
        client.close()
        engine.dispose()


def test_capability_registry_lists_each_concrete_read_only_action():
    registry = capability_registry()
    assert registry["mode"] == "READ_ONLY_LOCAL_DATA"
    assert registry["external_requests"] is False
    assert len(registry["actions"]) == 20
    assert {item["capability_id"] for item in registry["actions"]} == {item.capability_id for item in CAPABILITIES}
    assert all(item["availability"] == "HANDLER_REGISTERED" for item in registry["actions"])


@pytest.mark.parametrize(("capability_id", "subject", "filters"), [
    ("alert_explanation", "alert-test-1", {}),
    ("flow_investigation", "flow-test-1", {}),
    ("ai_ml_assessment_investigation", "assessment-test-1", {}),
    ("ip_reputation_investigation", "198.51.100.10", {}),
    ("domain_reputation_investigation", "example.test", {}),
    ("hash_ioc_investigation", "a" * 64, {}),
    ("ioc_correlation", "capture-test-1", {}),
    ("ddos_investigation", "ddos-test-1", {}),
    ("reconnaissance_investigation", "recon-test-1", {}),
    ("botnet_beaconing_investigation", "botnet-test-1", {}),
    ("dns_anomaly_investigation", "dns-test-1", {}),
    ("mitre_attack_mapping", "dns-test-1", {}),
    ("tls_fingerprint_investigation", "flow-tls-test", {}),
    ("encrypted_session_risk", "tls-alert-test-1", {}),
    ("exfiltration_investigation", "exfil-test-1", {}),
    ("mitre_attack_mapping", "alert-test-1", {}),
    ("incident_timeline", "incident-test-1", {}),
    ("threat_hunting_query", None, {"severity": "HIGH"}),
    ("incident_evidence_summary", "incident-test-1", {}),
    ("security_report_generation", "alert-test-1", {}),
    ("passive_response_recommendations", "alert-test-1", {}),
])
def test_each_registered_capability_runs_against_stored_evidence(copilot_db, capability_id, subject, filters):
    _, factory = copilot_db
    with factory() as db:
        result = execute_capability(db, capability_id, subject_value=subject, filters=filters)
    assert result["status"] in {"AVAILABLE", "MATCH"}
    assert result["ai_generated"] is False
    assert result["provenance"]["external_request"] is False
    assert result["evidence_count"] > 0
    assert result["evidence"]


def test_capability_api_requires_authenticated_user_and_returns_registry_and_results(copilot_db):
    client, _ = copilot_db
    registry = client.get("/api/v1/copilot/capabilities")
    assert registry.status_code == 200
    assert len(registry.json()["actions"]) == 20
    result = client.post("/api/v1/copilot/capabilities/run", json={
        "capability_id": "flow_investigation", "subject_value": "flow-test-1",
    })
    assert result.status_code == 200
    assert result.json()["evidence"][0]["record_id"] == "flow-test-1"


def test_capability_registry_and_actions_reject_unauthenticated_requests():
    app = FastAPI()
    app.include_router(copilot_api.router, prefix="/api/v1/copilot")
    with TestClient(app) as client:
        assert client.get("/api/v1/copilot/capabilities").status_code in {401, 403}
        assert client.post("/api/v1/copilot/capabilities/run", json={
            "capability_id": "flow_investigation", "subject_value": "flow-test-1",
        }).status_code in {401, 403}


@pytest.mark.parametrize(("payload", "message"), [
    ({"capability_id": "flow_investigation"}, "subject_value"),
    ({"capability_id": "threat_hunting_query", "filters": {"sql": "DROP TABLE"}}, "Unsupported hunt filter"),
    ({"capability_id": "ip_reputation_investigation", "subject_value": "not-an-ip"}, "valid IPv4 or IPv6"),
])
def test_capability_validation_and_no_data_are_explicit(copilot_db, payload, message):
    client, _ = copilot_db
    response = client.post("/api/v1/copilot/capabilities/run", json=payload)
    assert response.status_code == 422
    assert message in response.json()["detail"]

    no_data = client.post("/api/v1/copilot/capabilities/run", json={
        "capability_id": "flow_investigation", "subject_value": "missing-flow",
    })
    assert no_data.status_code == 200
    assert no_data.json()["status"] == "NO_DATA"
    assert no_data.json()["evidence"] == []


def test_mitre_mapping_refuses_cross_table_alert_id_ambiguity(copilot_db):
    _, factory = copilot_db
    with factory.begin() as db:
        db.add(UnidirectionalAlert(
            alert_id="dns-test-1", timestamp=datetime.now(timezone.utc).replace(tzinfo=None),
            flow_id="flow-test-1", threat_class="SYN_FLOOD", severity="HIGH", confidence=0.7,
            risk_score=70, source_ip="192.0.2.10", destination_ip="198.51.100.10", protocol="TCP",
            evidence={}, detection_method="test-rule", model_name="test-v1",
        ))
    with factory() as db:
        result = execute_capability(db, "mitre_attack_mapping", subject_value="dns-test-1")
    assert result["status"] == "AMBIGUOUS"
    assert result["evidence_count"] == 2
