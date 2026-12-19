from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import threats
from app.db.session import Base, get_db
from app.models.ai_ml import AiMlAssessment
from app.models.botnet_detection import BotnetDetectionAlert
from app.models.ddos_detection import DdosDetectionAlert
from app.models.dns_detection import DnsDetectionAlert
from app.models.encrypted_traffic import EncryptedTrafficAlert
from app.models.exfiltration_detection import ExfiltrationDetectionAlert
from app.models.incident_management import IncidentEvidence, ManagedIncident
from app.models.recon_detection import ReconDetectionAlert
from app.models.threat_intelligence_ioc import ThreatIntelCorrelation, ThreatIntelCorrelationJob
from app.models.threat_event import ThreatEvent
from app.models.traffic_capture import TrafficCapture


def _make_client(tmp_path, role="analyst", authenticated=True):
    tmp_path.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{tmp_path / 'threat-map.sqlite'}")
    # The operational map reads each supported persisted detection model, so
    # create the full model metadata in this isolated test database.
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    app = FastAPI()
    app.include_router(threats.router, prefix="/api/v1/threats")

    def override_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    if authenticated:
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role=role)
    client = TestClient(app)
    return client, factory, engine


def _event(factory, *, source_ip="8.8.8.8", metadata=None, severity="high", event_type="SYN_FLOOD", created_at=None):
    with factory() as session:
        session.add(ThreatEvent(
            event_type=event_type,
            source_ip=source_ip,
            severity=severity,
            confidence=0.82,
            description="Observed SIH detection evidence",
            event_metadata=metadata or {"origin": "sih26145", "simulated": False},
            created_at=created_at or datetime.now(timezone.utc).replace(tzinfo=None),
        ))
        session.commit()


def _verified_source_metadata(**overrides):
    return {
        "origin": "sih26145",
        "simulated": False,
        "threat_class": "SYN_FLOOD",
        "flow_id": "flow-verified-1",
        "destination_ip": "1.1.1.1",
        "source_type": "LIVE_CAPTURE",
        "capture_id": "capture-live-1",
        "geolocation_verified": True,
        "geolocation_ip": "8.8.8.8",
        "lat": 37.386,
        "lon": -122.0838,
        "geolocation_source": "approved-local-geo-provider",
        "evidence": {"syn_packets": 100},
        **overrides,
    }


def test_map_api_returns_verified_public_source_location_for_analyst(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    _event(factory, metadata=_verified_source_metadata())
    try:
        response = client.get("/api/v1/threats/map")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "AVAILABLE"
        assert body["geolocation_provider_status"] == "UNCONFIGURED"
        assert body["counts"]["geolocated_events_returned"] == 1
        item = body["items"][0]
        assert item["origin"] == "sih26145"
        assert item["source_provenance"] == "LIVE_CAPTURE"
        assert item["source_ip"] == "8.8.8.8"
        assert item["destination_ip"] == "1.1.1.1"
        assert item["locations"][0]["location_role"] == "SOURCE"
        assert item["locations"][0]["location_ip"] == item["source_ip"]
        assert item["locations"][0]["geolocation_verified"] is True
        assert item["evidence"] == {"syn_packets": 100}
    finally:
        client.close()
        engine.dispose()


def test_map_api_preserves_destination_and_offline_replay_provenance(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    _event(factory, source_ip="9.9.9.9", metadata=_verified_source_metadata(
        source_type="OFFLINE_PCAP_REPLAY",
        capture_id="capture-replay-1",
        geolocation_ip="1.1.1.1",
        source_geolocation={
            "ip_address": "9.9.9.9",
            "geolocation_verified": True,
            "latitude": 37.751,
            "longitude": -97.822,
            "provider": "approved-local-geo-provider",
            "country": "United States",
        },
        destination_geolocation={
            "ip_address": "1.1.1.1",
            "geolocation_verified": True,
            "latitude": 1.3521,
            "longitude": 103.8198,
            "provider": "approved-local-geo-provider",
            "country": "Singapore",
        },
        lat=None,
        lon=None,
        geolocation_source=None,
    ))
    try:
        body = client.get("/api/v1/threats/map").json()
        assert body["status"] == "AVAILABLE"
        item = body["items"][0]
        assert item["source_provenance"] == "OFFLINE_REPLAY"
        assert [location["location_role"] for location in item["locations"]] == ["SOURCE", "DESTINATION"]
        destination_location = next(location for location in item["locations"] if location["location_role"] == "DESTINATION")
        assert destination_location["location_ip"] == item["destination_ip"] == "1.1.1.1"
        assert destination_location["country"] == "Singapore"
    finally:
        client.close()
        engine.dispose()


def test_map_api_excludes_private_reserved_unassociated_and_invalid_coordinates(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    _event(factory, source_ip="203.0.113.10", metadata=_verified_source_metadata(geolocation_ip="203.0.113.10"))
    _event(factory, source_ip="10.1.2.3", metadata=_verified_source_metadata(geolocation_ip="10.1.2.3"))
    _event(factory, metadata=_verified_source_metadata(geolocation_ip="9.9.9.9"))
    _event(factory, metadata=_verified_source_metadata(lat=float("nan")))
    _event(factory, metadata=_verified_source_metadata(geolocation_source=""))
    unverified_metadata = _verified_source_metadata()
    unverified_metadata.pop("geolocation_verified")
    _event(factory, metadata=unverified_metadata)
    try:
        body = client.get("/api/v1/threats/map").json()
        assert body["status"] == "GEOLOCATION_UNAVAILABLE"
        assert len(body["items"]) == 6
        assert all(item["location_status"] == "UNKNOWN" for item in body["items"])
        assert body["counts"]["events_without_verified_location"] == 6
    finally:
        client.close()
        engine.dispose()


def test_map_api_excludes_simulated_rows_and_does_not_fabricate_empty_state(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    _event(factory, metadata=_verified_source_metadata())
    _event(factory, metadata=_verified_source_metadata(simulated=True, flow_id="fixture-1", source_type="SYNTHETIC_FIXTURE"))
    _event(factory, metadata=_verified_source_metadata(simulated=False, flow_id="benchmark-fixture", origin="sih_benchmark", source_type="SYNTHETIC_FIXTURE"))
    try:
        body = client.get("/api/v1/threats/map").json()
        assert body["status"] == "AVAILABLE"
        assert len(body["items"]) == 1
        assert body["counts"]["excluded_synthetic_events"] == 2

        empty = client.get("/api/v1/threats/map", params={"severity": "LOW"}).json()
        assert empty["status"] == "EMPTY"
        assert empty["items"] == []
    finally:
        client.close()
        engine.dispose()


def test_map_api_enforces_admin_analyst_access_and_validates_filters(tmp_path):
    analyst, _, analyst_engine = _make_client(tmp_path / "analyst")
    analyst_engine.dispose()
    try:
        assert analyst.get("/api/v1/threats/map", params={"source_type": "SYNTHETIC_FIXTURE"}).status_code == 422
    finally:
        analyst.close()

    client, _, engine = _make_client(tmp_path / "viewer", role="viewer")
    try:
        assert client.get("/api/v1/threats/map").status_code == 403
    finally:
        client.close()
        engine.dispose()


def test_map_api_requires_authentication(tmp_path):
    client, _, engine = _make_client(tmp_path, authenticated=False)
    try:
        assert client.get("/api/v1/threats/map").status_code == 403
    finally:
        client.close()
        engine.dispose()


def test_map_reads_real_persisted_feature3_to_feature11_sources_and_keeps_unknown_events(tmp_path, monkeypatch):
    from app.services import threat_map

    async def no_geo(ips):
        return {ip: {"status": "UNKNOWN", "reason": "GEOLOCATION_PROVIDER_UNCONFIGURED",
                     "latitude": None, "longitude": None, "geolocation_verified": False}
                for ip in ips}

    monkeypatch.setattr(threat_map.geolocation_service, "lookup_many", no_geo)
    monkeypatch.setattr(threat_map.geolocation_service, "status", lambda: {
        "status": "UNCONFIGURED", "active_provider": None,
        "local_database_status": "UNCONFIGURED", "ipinfo_configured": False,
        "reason": "No geolocation provider configured.",
    })
    client, factory, engine = _make_client(tmp_path)
    observed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    base = {"source_ip": "8.8.8.8", "destination_ip": "1.1.1.1", "evidence": {"packet_count": 2}}
    with factory() as session:
        session.add_all([
            DdosDetectionAlert(alert_id="map-ddos", dedupe_key="dedupe-ddos", timestamp=observed_at,
                source_type="LIVE_SENSOR", capture_id="live-cap", flow_id="flow-ddos", destination_ip="1.1.1.1",
                threat_category="SYN_FLOOD", severity="HIGH", alert_json={**base, "confidence_score": 0.8}),
            ReconDetectionAlert(alert_id="map-recon", dedupe_key="dedupe-recon", timestamp=observed_at,
                source_type="OFFLINE_REPLAY", source_run_id="replay-run", capture_id="replay-cap",
                source_ip="8.8.8.8", destination_ip="1.1.1.1", detection_category="PORT_SCAN",
                observation_window_seconds=10, severity="MEDIUM", alert_json=base),
            BotnetDetectionAlert(alert_id="map-botnet", dedupe_key="dedupe-botnet", timestamp=observed_at,
                source_type="LIVE_SENSOR", source_run_id="botnet-run", capture_id="live-cap",
                source_ip="8.8.8.8", destination_ip="1.1.1.1", destination_port=443, protocol="TCP",
                threat_category="C2_BEACON", observation_window_seconds=60, severity="HIGH", alert_json=base),
            DnsDetectionAlert(alert_id="map-dns", dedupe_key="dedupe-dns", timestamp=observed_at,
                source_type="OFFLINE_REPLAY", source_run_id="dns-run", capture_id="replay-cap",
                source_ip="8.8.8.8", resolver_ip="1.1.1.1", threat_class="DGA", observation_window_seconds=60,
                severity="HIGH", alert_json={**base, "resolver_ip": "1.1.1.1"}),
            EncryptedTrafficAlert(alert_id="map-encrypted", timestamp=observed_at, source_type="LIVE_SENSOR",
                source_run_id="tls-run", capture_id="live-cap", flow_id="flow-tls", threat_class="TLS_ANOMALY",
                severity="MEDIUM", alert_json=base),
            ExfiltrationDetectionAlert(alert_id="map-exfil", timestamp=observed_at, source_type="OFFLINE_REPLAY",
                source_run_id="exfil-run", capture_id="replay-cap", source_ip="8.8.8.8", destination_ip="1.1.1.1",
                threat_class="EXFILTRATION", severity="CRITICAL", alert_json=base),
            AiMlAssessment(assessment_id="map-ai", model_id="model-1", model_version="1", source_type="LIVE_SENSOR",
                source_run_id="ai-run", capture_id="live-cap", flow_id="flow-ai", threat_class="ML_ANOMALY",
                result_json={**base, "alert_published": True, "severity": "MEDIUM", "confidence_score": 0.77}),
            AiMlAssessment(assessment_id="unpublished-ai", model_id="model-1", model_version="1", source_type="LIVE_SENSOR",
                source_run_id="ai-run", capture_id="live-cap", flow_id="flow-ai-2", threat_class="ML_ANOMALY",
                result_json={**base, "alert_published": False}),
            TrafficCapture(capture_id="ioc-cap", file_name="capture.pcap", status="COMPLETED", file_size_bytes=10,
                processed_bytes=10, progress_percent=100, packet_count=1, byte_count=54, protocol_distribution={},
                unique_source_count=1, unique_destination_count=1, flow_count=1, flow_summaries=[], errors=[]),
            ThreatIntelCorrelationJob(job_id="ioc-job", capture_id="ioc-cap", state="COMPLETED", requested_by="admin"),
            ThreatIntelCorrelation(correlation_id="map-ioc", job_id="ioc-job", detected_at=observed_at,
                observed_at=observed_at, ioc_type="IPV4", matched_observed_value="8.8.8.8", capture_id="ioc-cap",
                flow_id="flow-ioc", source_module="FEATURE1", match_status="MATCH_CONFIRMED", evidence=base,
                provenance=[]),
            ThreatIntelCorrelation(correlation_id="unconfirmed-ioc", job_id="ioc-job", detected_at=observed_at,
                observed_at=observed_at, ioc_type="IPV4", matched_observed_value="1.1.1.1", capture_id="ioc-cap",
                flow_id="flow-no-match", source_module="FEATURE1", match_status="NO_MATCH", evidence=base,
                provenance=[]),
            ManagedIncident(incident_id="incident-map", correlation_key="incident-key", title="Correlated incident",
                category="MULTI_ENGINE", categories=["MULTI_ENGINE"], status="OPEN", severity="HIGH",
                first_observed_at=observed_at, last_observed_at=observed_at, evidence_summary={"summary": "evidence"},
                correlation_explanation={}, created_at=observed_at, updated_at=observed_at),
            IncidentEvidence(evidence_id="incident-evidence", incident_id="incident-map", source_module="FEATURE4",
                source_record_id="map-recon", source_record_hash="hash", evidence_type="ALERT", source_type="OFFLINE_REPLAY",
                capture_id="replay-cap", flow_id="flow-recon", observed_at=observed_at, source_payload=base,
                created_at=observed_at),
            IncidentEvidence(evidence_id="incident-evidence-live", incident_id="incident-map", source_module="FEATURE3",
                source_record_id="map-ddos", source_record_hash="hash-live", evidence_type="ALERT", source_type="LIVE_SENSOR",
                capture_id="live-cap", flow_id="flow-ddos", observed_at=observed_at, source_payload=base,
                created_at=observed_at),
        ])
        # The canonical Feature 3 row and this legacy mirror must produce one event.
        session.add(ThreatEvent(event_type="SYN_FLOOD", source_ip="8.8.8.8", severity="HIGH", confidence=0.8,
            description="legacy mirror", event_metadata={"origin": "sih26145", "alert_id": "map-ddos",
            "source_type": "LIVE_SENSOR"}, created_at=observed_at))
        session.commit()

    try:
        response = client.get("/api/v1/threats/map")
        assert response.status_code == 200
        body = response.json()
        by_engine = {item["source_module"]: item for item in body["items"]}
        assert set(by_engine) == {f"FEATURE{index}" for index in range(3, 12)}
        assert by_engine["FEATURE3"]["source_provenance"] == "LIVE_CAPTURE"
        assert by_engine["FEATURE4"]["source_provenance"] == "OFFLINE_REPLAY"
        assert by_engine["FEATURE9"]["confidence"] == 0.77
        assert by_engine["FEATURE10"]["source_provenance"] == "OFFLINE_REPLAY"
        assert by_engine["FEATURE10"]["ioc_ip"] == "8.8.8.8"
        assert by_engine["FEATURE11"]["source_provenance"] == "MIXED"
        assert {item["source_type"] for item in by_engine["FEATURE11"]["evidence_references"]} == {"OFFLINE_REPLAY", "LIVE_SENSOR"}
        assert all(item["location_status"] == "UNKNOWN" for item in body["items"])
        assert body["counts"]["source_counts"]["FEATURE3"] == 1
        assert body["counts"]["source_counts"]["FEATURE9"] == 1
        assert body["counts"]["source_counts"]["FEATURE10"] == 1

        filtered = client.get("/api/v1/threats/map", params={"engine": "FEATURE5", "limit": 10})
        assert filtered.status_code == 200
        assert [item["source_module"] for item in filtered.json()["items"]] == ["FEATURE5"]
    finally:
        client.close()
        engine.dispose()


def test_map_api_filters_historical_event_window_and_source_type(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    _event(factory, metadata=_verified_source_metadata(source_type="OFFLINE_REPLAY", flow_id="replay"))
    _event(factory, metadata=_verified_source_metadata(source_type="LIVE_CAPTURE", flow_id="old"), created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=10))
    try:
        response = client.get("/api/v1/threats/map", params={"source_type": "OFFLINE_REPLAY", "since": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()})
        assert response.status_code == 200
        body = response.json()
        assert len(body["items"]) == 1
        assert body["items"][0]["flow_id"] == "replay"
    finally:
        client.close()
        engine.dispose()


def test_map_api_paginates_with_bounded_page_size_and_stable_offset(tmp_path):
    client, factory, engine = _make_client(tmp_path)
    for index in range(3):
        _event(factory, metadata=_verified_source_metadata(flow_id=f"page-{index}"))
    try:
        first = client.get("/api/v1/threats/map", params={"limit": 2})
        assert first.status_code == 200
        first_body = first.json()
        assert len(first_body["items"]) == 2
        assert first_body["counts"]["has_more"] is True
        assert first_body["counts"]["next_offset"] == 2

        second = client.get("/api/v1/threats/map", params={"limit": 2, "offset": 2})
        assert second.status_code == 200
        assert len(second.json()["items"]) == 1
        assert second.json()["counts"]["has_more"] is False
        assert first_body["items"][0]["id"] != first_body["items"][1]["id"]
    finally:
        client.close()
        engine.dispose()
