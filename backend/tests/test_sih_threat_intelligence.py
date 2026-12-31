from __future__ import annotations

import asyncio
import json
import socket
import struct
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import threat_intelligence_ioc as ti_api
from app.db.session import Base, get_db
from app.db.migrations import ensure_threat_intelligence_reliability_persistence
from app.models.ai_ml import AiMlAssessment
from app.models.threat_intelligence_ioc import (
    ThreatIntelCorrelation, ThreatIntelCorrelationJob, ThreatIntelCorrelationJobEvent,
    ThreatIntelCorrelationJobMetadata, ThreatIntelFeed, ThreatIntelImportHistory,
    ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelProviderLookup, ThreatIntelProviderRateWindow,
)
from app.models.traffic_capture import TrafficCapture
from app.models.user import User
from app.schemas.threat_intelligence_ioc import CsvColumnMapping, ThreatIntelConfigurationPayload
from app.services import sih_threat_intelligence as ti_service_module
from app.services import threat_intel_providers as provider_module
from app.services.sih_threat_intelligence import SihThreatIntelligence
from app.services.threat_intel_ioc_parsing import ThreatIntelImportError, normalize_ioc, parse_import
from app.services.unidirectional import ai_ml_engine
from app.services.unidirectional import botnet_detection, ddos_detection, dns_detection, encrypted_traffic, exfiltration_detection, recon_detection


def _config(**changes):
    payload = {
        "max_upload_bytes": 1_000_000,
        "max_records_per_import": 1000,
        "correlation_batch_size": 10,
        "max_correlations_per_run": 1000,
        "correlation_retention_days": 90,
        "import_history_retention_days": 365,
        "invalid_ioc_retention_days": 30,
        "expired_ioc_retention_days": 30,
    }
    payload.update(changes)
    return payload


def _json_records(*records):
    return json.dumps({"iocs": list(records)}).encode("utf-8")


@pytest.fixture
def ti_db(tmp_path, monkeypatch):
    database_engine = create_engine("sqlite:///" + str(tmp_path / "feature10.sqlite"), connect_args={"check_same_thread": False})
    Base.metadata.create_all(database_engine)
    ensure_threat_intelligence_reliability_persistence(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(ti_service_module, "SessionLocal", factory)
    monkeypatch.setattr(ti_api, "get_db", get_db)
    app = FastAPI()
    app.include_router(ti_api.router, prefix="/api/v1/unidirectional/threat-intelligence")
    current = {"user": User(id=1, email="feature10-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)}
    app.dependency_overrides[get_current_user] = lambda: current["user"]

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    client = TestClient(app)
    try:
        yield client, factory, current
    finally:
        client.close()
        database_engine.dispose()


def _save_config(service):
    return service.save_configuration(ThreatIntelConfigurationPayload.model_validate(_config()), "admin@example.test")


def _import_approve_enable(service, factory, source_name, records):
    result = service.import_upload(_json_records(*records), file_name="offline.json", source_name=source_name,
                                   requested_format="JSON", csv_mapping=None, imported_by="admin@example.test")
    db = factory()
    try:
        service.approve_feed(db, result["feed_id"], "admin@example.test")
        service.set_feed_enabled(db, result["feed_id"], True)
    finally:
        db.close()
    return result


def _completed_capture(factory, capture_id="capture-test", records=None, packet_count=0, packet_metadata_count=0):
    db = factory()
    try:
        db.add(TrafficCapture(
            capture_id=capture_id, file_name="fixture.pcap", status="COMPLETED", file_size_bytes=100,
            packet_count=packet_count, byte_count=100, flow_count=len(records or []),
            flow_summaries=[{"feature_record": record} for record in records or []],
            packet_metadata_count=packet_metadata_count, packet_metadata_truncated=False,
        ))
        db.commit()
    finally:
        db.close()


def test_ioc_normalization_ipv4_ipv6_domain_urls_hashes_and_tls_fingerprints():
    assert normalize_ioc("ipv4", "198.51.100.7")[1] == "198.51.100.7"
    assert normalize_ioc("ipv6", "2001:0DB8::7") == ("IPV6", "2001:db8::7")
    assert normalize_ioc("ipv4_cidr", "198.51.100.9/24") == ("CIDR", "198.51.100.0/24")
    assert normalize_ioc("ipv6_cidr", "2001:db8:abcd::7/48") == ("CIDR", "2001:db8:abcd::/48")
    assert normalize_ioc("domain", "Sub.Example.Test.") == ("DOMAIN", "sub.example.test")
    assert normalize_ioc("url", "HTTPS://Example.Test/path#fragment") == ("URL", "https://example.test/path")
    assert normalize_ioc("MD5", "A" * 32) == ("MD5", "a" * 32)
    assert normalize_ioc("SHA-1", "B" * 40) == ("SHA1", "b" * 40)
    assert normalize_ioc("SHA256", "C" * 64) == ("SHA256", "c" * 64)
    assert normalize_ioc("JA3", "D" * 32) == ("JA3", "d" * 32)
    assert normalize_ioc("JA3S", "E" * 32) == ("JA3S", "e" * 32)
    assert normalize_ioc("JA4", "t13d1516h2_8daaf6152771_02713d6af862")[0] == "JA4"
    with pytest.raises(ValueError, match="not an IPv4"):
        normalize_ioc("IPV4", "2001:db8::1")
    with pytest.raises(ValueError, match="32 hexadecimal"):
        normalize_ioc("JA3", "not-a-fingerprint")


def test_stix_csv_json_and_invalid_confidence_preserve_source_records():
    stix = {
        "type": "bundle", "id": "bundle--unit-test", "spec_version": "2.1",
        "objects": [{"type": "indicator", "id": "indicator--fixture",
                     "pattern": "[ipv4-addr:value = '198.51.100.9']", "confidence": 77,
                     "valid_from": "2026-01-01T00:00:00Z", "valid_until": "2027-01-01T00:00:00Z"}],
    }
    fmt, parsed = parse_import(json.dumps(stix).encode(), file_name="bundle.json", requested_format="STIX", csv_mapping=None, max_records=10)
    assert fmt == "STIX" and len(parsed) == 1
    assert parsed[0].ioc_type == "IPV4" and parsed[0].normalized_value == "198.51.100.9"
    assert parsed[0].confidence == 77 and parsed[0].source_reference == "indicator--fixture"
    fmt, parsed = parse_import(_json_records({"type": "domain", "value": "EXAMPLE.TEST", "confidence": 101}),
                               file_name="iocs.json", requested_format="JSON", csv_mapping=None, max_records=10)
    assert fmt == "JSON" and parsed[0].validity_status == "INVALID"
    assert parsed[0].original_value == "EXAMPLE.TEST" and parsed[0].parsing_error
    mapping = CsvColumnMapping.model_validate({"value": "observable", "ioc_type": "kind", "source_reference": "source_id", "confidence": "trust"})
    fmt, csv_rows = parse_import(b"observable,kind,source_id,trust\n198.51.100.10,IPV4,row-1,65\n",
                                 file_name="feed.csv", requested_format="CSV", csv_mapping=mapping, max_records=10)
    assert fmt == "CSV" and csv_rows[0].source_reference == "row-1" and csv_rows[0].confidence == 65
    with pytest.raises(ThreatIntelImportError, match="column mapping"):
        parse_import(b"value,type\na,b\n", file_name="feed.csv", requested_format="CSV", csv_mapping=None, max_records=10)


def test_import_record_limit_is_enforced_before_any_feed_is_stored(ti_db):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    data = _json_records(
        {"type": "IPV4", "value": "192.0.2.1"},
        {"type": "IPV4", "value": "192.0.2.2"},
    )
    with pytest.raises(ThreatIntelImportError, match="maximum of 1 records"):
        parse_import(data, file_name="bounded.json", requested_format="JSON", csv_mapping=None, max_records=1)
    db = factory()
    try:
        assert db.query(ThreatIntelFeed).count() == 0
        assert db.query(ThreatIntelImportHistory).count() == 0
    finally:
        db.close()


def test_duplicate_iocs_keep_all_feed_and_record_provenance(ti_db):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    first = service.import_upload(_json_records(
        {"type": "ipv4", "value": "198.51.100.21", "confidence": 80, "reference": "first"},
        {"type": "IPV4", "value": "198.51.100.21", "confidence": 60, "reference": "duplicate-row"},
    ), file_name="first.json", source_name="feed-one", requested_format="JSON", csv_mapping=None, imported_by="admin@example.test")
    second = service.import_upload(_json_records({"type": "ip", "value": "198.51.100.21", "reference": "second-feed"}),
                                   file_name="second.json", source_name="feed-two", requested_format="JSON", csv_mapping=None,
                                   imported_by="admin@example.test")
    db = factory()
    try:
        assert db.query(func.count(ThreatIntelIoc.ioc_id)).scalar() == 1
        assert db.query(func.count(ThreatIntelIocProvenance.provenance_id)).scalar() == 3
        assert first["unique_ioc_count"] == second["unique_ioc_count"] == 1
        assert db.query(ThreatIntelFeed).count() == 2
        assert db.query(ThreatIntelImportHistory).count() == 2
    finally:
        db.close()


def test_admin_api_import_review_analyst_read_and_write_denial(ti_db):
    client, _, current = ti_db
    assert client.get("/api/v1/unidirectional/threat-intelligence/configuration").json()["state"] == "UNCONFIGURED"
    current["user"] = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/threat-intelligence/status").status_code == 200
    analyst_config = client.get("/api/v1/unidirectional/threat-intelligence/configuration")
    assert analyst_config.status_code == 200
    assert analyst_config.json()["configuration"] is None
    assert client.put("/api/v1/unidirectional/threat-intelligence/configuration", json=_config()).status_code == 403
    denied = client.post("/api/v1/unidirectional/threat-intelligence/imports", files={"file": ("ioc.json", b"[]", "application/json")}, data={"source_name": "fixture"})
    assert denied.status_code == 403
    current["user"] = User(id=1, email="feature10-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    saved = client.put("/api/v1/unidirectional/threat-intelligence/configuration", json=_config())
    assert saved.status_code == 200 and saved.json()["configuration_version"] == 1
    assert client.get("/api/v1/unidirectional/threat-intelligence/configuration").json()["configuration"]["max_upload_bytes"] == 1_000_000
    validated = client.post("/api/v1/unidirectional/threat-intelligence/imports/validate",
                            files={"file": ("fixture.json", _json_records({"type": "domain", "value": "source.example.test"}), "application/json")},
                            data={"source_format": "JSON"})
    assert validated.status_code == 200 and validated.json()["valid_record_count"] == 1
    imported = client.post("/api/v1/unidirectional/threat-intelligence/imports",
                           files={"file": ("fixture.json", _json_records({"type": "domain", "value": "source.example.test"}), "application/json")},
                           data={"source_name": "Fixture feed", "source_format": "JSON"})
    assert imported.status_code == 201 and imported.json()["state"] == "PENDING_REVIEW"
    assert client.get("/api/v1/unidirectional/threat-intelligence/status").json()["state"] == "INTELLIGENCE_UNAVAILABLE"
    feed_id = imported.json()["feed_id"]
    assert client.post(f"/api/v1/unidirectional/threat-intelligence/feeds/{feed_id}/approve").status_code == 200
    assert client.patch(f"/api/v1/unidirectional/threat-intelligence/feeds/{feed_id}", json={"enabled": True}).status_code == 200
    assert client.get("/api/v1/unidirectional/threat-intelligence/status").json()["state"] == "AVAILABLE"
    current["user"] = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/threat-intelligence/iocs").json()["total"] == 1
    assert client.post(f"/api/v1/unidirectional/threat-intelligence/feeds/{feed_id}/approve").status_code == 403
    assert client.delete(f"/api/v1/unidirectional/threat-intelligence/feeds/{feed_id}").status_code == 403


def test_feature2_correlation_matches_observed_exact_ip_domain_tls_and_keeps_provenance(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "fixture-source", [
        {"type": "IPV4", "value": "198.51.100.14", "confidence": 80, "reference": "ip-source-ref"},
        {"type": "DOMAIN", "value": "example.test", "reference": "domain-source-ref"},
        {"type": "JA3", "value": "a" * 32, "reference": "tls-source-ref"},
        {"type": "IPV4", "value": "198.51.100.1", "reference": "not-a-prefix"},
    ])
    _import_approve_enable(service, factory, "second-source", [
        {"type": "IP", "value": "198.51.100.14", "confidence": 60, "reference": "second-ip-ref"},
    ])
    _completed_capture(factory, records=[{
        "flow_id": "flow-fixture-1", "timestamp": "2026-06-01T00:00:00Z",
        "source_ip": "198.51.100.14", "destination_ip": "198.51.100.19",
        "dns_queries": [{"name": "Sub.Example.Test."}],
        "encrypted_transport_metadata": {"ja3": "A" * 32},
    }])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        result = await service.create_correlation_job(capture_id="capture-test", requested_by="admin@example.test")
        await service._jobs[result["job_id"]]
        return result["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        rows = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == job_id).all()
        matches = [row for row in rows if row.match_status == "MATCH_CONFIRMED"]
        assert {row.ioc_type for row in matches} == {"IPV4", "DOMAIN", "JA3"}
        ip_match = next(row for row in matches if row.ioc_type == "IPV4")
        assert len(ip_match.provenance) == 2
        assert ip_match.intelligence_confidence is None
        assert {item["source_name"] for item in ip_match.provenance} == {"fixture-source", "second-source"}
        domain_match = next(row for row in matches if row.ioc_type == "DOMAIN")
        assert domain_match.matched_observed_value == "sub.example.test"
        assert any(row.match_status == "NO_MATCH" and row.matched_observed_value == "198.51.100.19" for row in rows)
        assert not any(row.match_status == "MATCH_CONFIRMED" and row.matched_observed_value == "198.51.100.19" for row in rows)
        job = SihThreatIntelligence().list_jobs(db, limit=10, offset=0)["items"][0]
        assert job["source_mode"] == "PCAP_REPLAY" and job["result_state"] == "MATCHES_FOUND"
        assert job["records_received"] == job["records_processed"] == 1
    finally:
        db.close()


def test_cidr_correlation_matches_ipv4_and_ipv6_with_actual_observed_addresses(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "cidr-source", [
        {"type": "CIDR", "value": "198.51.100.0/24", "reference": "v4-network"},
        {"type": "CIDR", "value": "2001:db8:abcd::/48", "reference": "v6-network"},
    ])
    _completed_capture(factory, capture_id="capture-cidr", records=[
        {"flow_id": "flow-v4", "timestamp": "2026-06-01T00:00:00Z", "source_ip": "198.51.100.21", "destination_ip": "203.0.113.8"},
        {"flow_id": "flow-v6", "timestamp": "2026-06-01T00:00:01Z", "source_ip": "2001:db8:abcd::21", "destination_ip": "2001:db8:ffff::1"},
    ])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        job = await service.create_correlation_job(capture_id="capture-cidr", requested_by="admin@example.test")
        await service._jobs[job["job_id"]]
        return job["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        matches = db.query(ThreatIntelCorrelation).filter(
            ThreatIntelCorrelation.job_id == job_id,
            ThreatIntelCorrelation.match_status == "MATCH_CONFIRMED",
        ).all()
        assert {row.matched_observed_value for row in matches} == {"198.51.100.21", "2001:db8:abcd::21"}
        assert all(row.ioc_type == "CIDR" and row.evidence["matching_method"] == "CIDR_CONTAINS" for row in matches)
        assert {row.evidence["indicator_value"] for row in matches} == {"198.51.100.0/24", "2001:db8:abcd::/48"}
    finally:
        db.close()


def test_historical_correlation_uses_event_time_for_ioc_expiry(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "historical-source", [{
        "type": "IPV4", "value": "203.0.113.77", "first_seen": "2024-01-01T00:00:00Z",
        "expires_at": "2025-01-01T00:00:00Z", "reference": "historical-ioc",
    }])
    _completed_capture(factory, capture_id="capture-historical", records=[{
        "flow_id": "flow-historical", "timestamp": "2024-06-01T00:00:00Z", "destination_ip": "203.0.113.77",
    }])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run(mode, capture_id):
        job = await service.create_correlation_job(
            capture_id=capture_id, requested_by="admin@example.test", source_mode=mode,
            start_at=datetime(2024, 1, 1) if mode == "HISTORICAL_ANALYSIS" else None,
            end_at=datetime(2024, 12, 31) if mode == "HISTORICAL_ANALYSIS" else None,
        )
        await service._jobs[job["job_id"]]
        return job["job_id"]

    replay_id = asyncio.run(run("PCAP_REPLAY", "capture-historical"))
    historical_id = asyncio.run(run("HISTORICAL_ANALYSIS", "capture-historical"))
    db = factory()
    try:
        replay = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == replay_id,
                                                         ThreatIntelCorrelation.matched_observed_value == "203.0.113.77").one()
        historical = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == historical_id,
                                                              ThreatIntelCorrelation.matched_observed_value == "203.0.113.77").one()
        assert replay.match_status == "IOC_EXPIRED"
        assert historical.match_status == "MATCH_CONFIRMED"
        assert historical.evidence["source_mode"] == "HISTORICAL_ANALYSIS"
        assert historical.evidence["validity_basis"] == "event_time"
    finally:
        db.close()


def test_explicit_provider_lookup_requires_admin_allowlist_and_stores_redacted_audit(ti_db, monkeypatch):
    client, factory, current = ti_db
    monkeypatch.setattr(provider_module.settings, "virustotal_api_key", "mocked-provider-key")
    service = SihThreatIntelligence()
    _save_config(service)
    imported = _import_approve_enable(service, factory, "provider-source", [
        {"type": "IPV4", "value": "8.8.8.8", "reference": "explicit-lookup-test"},
    ])
    db = factory()
    try:
        ioc_id = db.query(ThreatIntelIoc.ioc_id).join(
            ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
        ).filter(ThreatIntelIocProvenance.feed_id == imported["feed_id"]).one()[0]
    finally:
        db.close()
    service.save_configuration(ThreatIntelConfigurationPayload.model_validate(_config(
        external_enrichment_enabled=True, external_provider_allowlist=["virustotal"],
        external_ioc_allowlist=[ioc_id], external_requests_per_minute=2,
    )), "admin@example.test")
    calls = []

    async def fake_request(provider, ioc_type, value, api_key):
        calls.append((provider, ioc_type, value, api_key))
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "undetected": 8}, "reputation": -2}}}

    monkeypatch.setattr(provider_module.threat_intel_providers, "_request", fake_request)
    response = client.post("/api/v1/unidirectional/threat-intelligence/providers/virustotal/lookup", json={"ioc_id": ioc_id})
    assert response.status_code == 200
    assert response.json()["state"] == "AVAILABLE"
    assert response.json()["response"]["last_analysis_stats"] == {"malicious": 2, "undetected": 8}
    assert calls == [("virustotal", "IPV4", "8.8.8.8", "mocked-provider-key")]
    history = client.get("/api/v1/unidirectional/threat-intelligence/providers/lookups").json()["items"]
    assert history[0]["lookup_id"] == response.json()["lookup_id"]
    assert "mocked-provider-key" not in str(history[0])
    current["user"] = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    assert client.get("/api/v1/unidirectional/threat-intelligence/providers/status").status_code == 403
    assert client.post("/api/v1/unidirectional/threat-intelligence/providers/virustotal/lookup", json={"ioc_id": ioc_id}).status_code == 403


def test_provider_lookup_rejects_non_global_ioc_before_request(ti_db, monkeypatch):
    _, factory, _ = ti_db
    monkeypatch.setattr(provider_module.settings, "virustotal_api_key", "mocked-provider-key")
    service = SihThreatIntelligence()
    _save_config(service)
    imported = _import_approve_enable(service, factory, "non-global-provider-source", [
        {"type": "IPV4", "value": "198.51.100.17", "reference": "must-stay-local"},
    ])
    db = factory()
    try:
        ioc_id = db.query(ThreatIntelIoc.ioc_id).join(
            ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
        ).filter(ThreatIntelIocProvenance.feed_id == imported["feed_id"]).one()[0]
    finally:
        db.close()
    config = ThreatIntelConfigurationPayload.model_validate(_config(
        external_enrichment_enabled=True, external_provider_allowlist=["virustotal"],
        external_ioc_allowlist=[ioc_id], external_requests_per_minute=2,
    ))
    calls = []

    async def unexpected_request(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("non-global IOC must be blocked before provider request")

    monkeypatch.setattr(provider_module.threat_intel_providers, "_request", unexpected_request)
    from app.services.threat_intel_providers import ProviderLookupError
    db = factory()
    try:
        with pytest.raises(ProviderLookupError, match="Only explicitly allowlisted public") as error:
            asyncio.run(provider_module.threat_intel_providers.lookup(
                db=db, provider="virustotal", ioc_id=ioc_id, requested_by="admin@example.test", configuration=config,
            ))
    finally:
        db.close()
    assert error.value.code == "INDICATOR_NOT_PUBLIC"
    assert calls == []


def test_provider_retry_claims_another_shared_slot_before_second_attempt(ti_db, monkeypatch):
    client, factory, _ = ti_db
    monkeypatch.setattr(provider_module.settings, "virustotal_api_key", "mocked-provider-key")
    service = SihThreatIntelligence()
    _save_config(service)
    imported = _import_approve_enable(service, factory, "retry-source", [
        {"type": "IPV4", "value": "8.8.4.4", "reference": "explicit-retry-test"},
    ])
    db = factory()
    try:
        ioc_id = db.query(ThreatIntelIoc.ioc_id).join(
            ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
        ).filter(ThreatIntelIocProvenance.feed_id == imported["feed_id"]).one()[0]
    finally:
        db.close()
    client.put("/api/v1/unidirectional/threat-intelligence/configuration", json=_config(
        external_enrichment_enabled=True, external_provider_allowlist=["virustotal"],
        external_ioc_allowlist=[ioc_id], external_requests_per_minute=1,
    ))
    calls = []

    async def one_timed_out_attempt(*_args, **_kwargs):
        calls.append("attempt")
        raise provider_module.ProviderRequestError("connection failed or timed out")

    monkeypatch.setattr(provider_module.threat_intel_providers, "_request", one_timed_out_attempt)
    response = client.post(
        "/api/v1/unidirectional/threat-intelligence/providers/virustotal/lookup", json={"ioc_id": ioc_id},
    )
    assert response.status_code == 429
    assert response.json()["detail"]["code"] == "PROVIDER_RATE_LIMIT"
    assert calls == ["attempt"], "a retry must claim its own shared slot before another provider request"


def test_provider_lookup_fails_closed_when_shared_rate_storage_is_missing(ti_db, monkeypatch):
    client, factory, _ = ti_db
    monkeypatch.setattr(provider_module.settings, "virustotal_api_key", "mocked-provider-key")
    service = SihThreatIntelligence()
    _save_config(service)
    imported = _import_approve_enable(service, factory, "missing-rate-state-source", [
        {"type": "IPV4", "value": "1.1.1.1", "reference": "rate-state-failure"},
    ])
    db = factory()
    try:
        ioc_id = db.query(ThreatIntelIoc.ioc_id).join(
            ThreatIntelIocProvenance, ThreatIntelIocProvenance.ioc_id == ThreatIntelIoc.ioc_id,
        ).filter(ThreatIntelIocProvenance.feed_id == imported["feed_id"]).one()[0]
    finally:
        db.close()
    client.put("/api/v1/unidirectional/threat-intelligence/configuration", json=_config(
        external_enrichment_enabled=True, external_provider_allowlist=["virustotal"],
        external_ioc_allowlist=[ioc_id], external_requests_per_minute=1,
    ))
    calls = []

    async def should_not_request(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("shared rate state failure must stop provider egress")

    monkeypatch.setattr(provider_module.threat_intel_providers, "_request", should_not_request)
    engine = factory.kw["bind"]
    with engine.begin() as connection:
        ThreatIntelProviderRateWindow.__table__.drop(connection)
    response = client.post(
        "/api/v1/unidirectional/threat-intelligence/providers/virustotal/lookup", json={"ioc_id": ioc_id},
    )
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "RATE_STATE_UNAVAILABLE"
    assert calls == []


@pytest.mark.parametrize(("provider", "ioc_type", "value", "expected_url", "expected_method", "expected_params", "expected_body"), [
    ("virustotal", "IPV4", "8.8.8.8", "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", "GET", None, None),
    ("threatfox", "DOMAIN", "example.org", "https://threatfox-api.abuse.ch/api/v1/", "POST", None,
     {"query": "search_ioc", "search_term": "example.org"}),
    ("abuseipdb", "IPV4", "8.8.8.8", "https://api.abuseipdb.com/api/v2/check", "GET",
     {"ipAddress": "8.8.8.8", "maxAgeInDays": 90}, None),
    ("shodan", "IPV6", "2001:4860:4860::8888", "https://api.shodan.io/shodan/host/2001:4860:4860::8888", "GET", None, None),
])
def test_provider_adapters_use_only_fixed_endpoints_and_expected_request_shape(
    monkeypatch, provider, ioc_type, value, expected_url, expected_method, expected_params, expected_body,
):
    calls = []

    async def fake_request(*args, **kwargs):
        calls.append((args, kwargs))
        return {"mock": "response"}

    monkeypatch.setattr(provider_module, "safe_reputation_request", fake_request)
    result = asyncio.run(provider_module.ThreatIntelProviderService()._request(
        provider, ioc_type, value, "server-side-test-key",
    ))

    assert result == {"mock": "response"}
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args == (provider, expected_url)
    assert kwargs.get("method", "GET") == expected_method
    assert kwargs.get("params") == expected_params
    assert kwargs.get("json_body") == expected_body
    assert kwargs.get("api_key") == "server-side-test-key"


def test_feature1_packet_metadata_sidecar_is_correlated_incrementally(ti_db, monkeypatch, tmp_path):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "packet-fixture", [
        {"type": "IPV4", "value": "192.0.2.55", "reference": "packet-ioc"},
    ])
    _completed_capture(factory, capture_id="capture-packet-metadata", packet_metadata_count=1)
    from app.services.unidirectional import ingestion

    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path)
    packets_path, offsets_path = ingestion.capture_paths("capture-packet-metadata")
    packets_path.write_text(json.dumps({
        "packet_number": 1, "timestamp": "2026-06-01T00:00:00Z", "flow_id": "flow-packet-1",
        "source_ip": "192.0.2.55", "destination_ip": "198.51.100.5", "protocol": "TCP",
    }) + "\n", encoding="utf-8")
    offsets_path.write_bytes(struct.pack("<Q", 0))
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        job = await service.create_correlation_job(capture_id="capture-packet-metadata", requested_by="admin@example.test")
        await service._jobs[job["job_id"]]
        return job["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        row = db.query(ThreatIntelCorrelation).filter(
            ThreatIntelCorrelation.job_id == job_id,
            ThreatIntelCorrelation.source_module == "FEATURE1",
            ThreatIntelCorrelation.matched_observed_value == "192.0.2.55",
        ).one()
        assert row.match_status == "MATCH_CONFIRMED"
        assert row.flow_id == "flow-packet-1"
        assert row.evidence["field"] == "source_ip"
    finally:
        db.close()


def test_expired_ioc_is_reported_as_expired_not_confirmed(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    imported = _import_approve_enable(service, factory, "expired-feed", [
        {"type": "IPV4", "value": "203.0.113.8", "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()},
    ])
    _completed_capture(factory, capture_id="capture-expired", records=[{
        "flow_id": "flow-expired", "timestamp": "2026-06-01T00:00:00Z", "destination_ip": "203.0.113.8",
    }])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        result = await service.create_correlation_job(capture_id="capture-expired", requested_by="admin@example.test")
        await service._jobs[result["job_id"]]
        return result["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        row = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == job_id,
                                                       ThreatIntelCorrelation.matched_observed_value == "203.0.113.8").one()
        assert row.match_status == "IOC_EXPIRED"
        assert row.intelligence_confidence is None
    finally:
        db.close()
    assert imported["state"] == "PENDING_REVIEW"


def test_correlation_without_usable_intelligence_reports_unavailable_not_no_match(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _completed_capture(factory, capture_id="capture-no-intelligence", records=[{
        "flow_id": "flow-no-intel", "timestamp": "2026-06-01T00:00:00Z", "destination_ip": "198.51.100.44",
    }])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        result = await service.create_correlation_job(capture_id="capture-no-intelligence", requested_by="admin@example.test")
        await service._jobs[result["job_id"]]
        return result["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        row = db.query(ThreatIntelCorrelation).filter(
            ThreatIntelCorrelation.job_id == job_id,
            ThreatIntelCorrelation.matched_observed_value == "198.51.100.44",
        ).one()
        assert row.match_status == "INTELLIGENCE_UNAVAILABLE"
        assert "No enabled, approved, unexpired" in row.evidence["explanation"]
        assert row.ioc_id is None and row.intelligence_confidence is None
    finally:
        db.close()


def test_correlation_cap_marks_truncation_only_when_more_records_remain(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    service.save_configuration(ThreatIntelConfigurationPayload.model_validate(_config(
        correlation_batch_size=10, max_correlations_per_run=100,
    )), "admin@example.test")
    exact_records = [{
        "flow_id": f"flow-exact-{index}", "source_ip": "192.0.2.1", "destination_ip": "198.51.100.2",
    } for index in range(50)]
    beyond_records = [{
        "flow_id": f"flow-beyond-{index}", "source_ip": "192.0.2.1", "destination_ip": "198.51.100.2",
    } for index in range(51)]
    _completed_capture(factory, capture_id="capture-exact-cap", records=exact_records)
    _completed_capture(factory, capture_id="capture-beyond-cap", records=beyond_records)
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        results = []
        for capture_id in ("capture-exact-cap", "capture-beyond-cap"):
            job = await service.create_correlation_job(capture_id=capture_id, requested_by="admin@example.test")
            await service._jobs[job["job_id"]]
            results.append(job["job_id"])
        return results

    exact_job_id, beyond_job_id = asyncio.run(run())
    db = factory()
    try:
        exact_job = db.get(ThreatIntelCorrelationJob, exact_job_id)
        beyond_job = db.get(ThreatIntelCorrelationJob, beyond_job_id)
        assert exact_job is not None and exact_job.records_truncated is False
        assert beyond_job is not None and beyond_job.records_truncated is True
        assert db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == exact_job_id).count() == 100
        assert db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == beyond_job_id).count() == 100
    finally:
        db.close()


def test_capture_without_supported_observed_metadata_is_insufficient(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "feed", [{"type": "DOMAIN", "value": "example.test"}])
    _completed_capture(factory, capture_id="capture-no-metadata", records=[{"flow_id": "flow-1", "packet_count": 1}])
    db = factory()
    try:
        db.add(AiMlAssessment(assessment_id="assessment-1", model_id="model-1", model_version="v1",
                              source_type="PCAP_REPLAY", source_run_id="run-1", capture_id="capture-no-metadata",
                              flow_id="flow-1", threat_class=None, result_json={"flow_id": "flow-1", "timestamp": "2026-01-01T00:00:00Z"}))
        db.commit()
    finally:
        db.close()
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        result = await service.create_correlation_job(capture_id="capture-no-metadata", requested_by="admin@example.test")
        await service._jobs[result["job_id"]]
        return result["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        row = db.query(ThreatIntelCorrelation).filter(ThreatIntelCorrelation.job_id == job_id,
                                                       ThreatIntelCorrelation.source_module == "FEATURE9").one()
        assert row.match_status == "INSUFFICIENT_DATA"
        assert row.ioc_id is None and row.intelligence_confidence is None
    finally:
        db.close()


def test_parser_and_matcher_make_no_outbound_connection(ti_db, monkeypatch):
    client, _, _ = ti_db
    client.put("/api/v1/unidirectional/threat-intelligence/configuration", json=_config())

    def denied(*args, **kwargs):
        raise AssertionError("Feature 10 attempted an outbound socket connection")

    monkeypatch.setattr(socket.socket, "connect", denied)
    preview = ti_service_module.sih_threat_intelligence.validate_upload(
        _json_records({"type": "IP", "value": "192.0.2.1"}), file_name="offline.json",
        requested_format="JSON", csv_mapping=None,
    )
    assert preview["outbound_requests"] == 0


def test_explicit_correlation_job_cancellation(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _import_approve_enable(service, factory, "feed", [{"type": "DOMAIN", "value": "example.test"}])
    _completed_capture(factory, capture_id="capture-cancel", records=[{"flow_id": "flow-1", "source_ip": "192.0.2.2"}])
    monkeypatch.setattr(SihThreatIntelligence, "_detector_history", staticmethod(lambda capture_id: []))

    async def run():
        job = await service.create_correlation_job(capture_id="capture-cancel", requested_by="admin@example.test")
        return await service.cancel_job(job["job_id"], "test cancellation")

    result = asyncio.run(run())
    assert result["state"] == "CANCELLED" and result["cancelled"] is True


def test_zero_result_job_keeps_source_mode_progress_and_audit_after_service_restart(ti_db, monkeypatch):
    _, factory, _ = ti_db
    service = SihThreatIntelligence()
    _save_config(service)
    _completed_capture(factory, capture_id="capture-empty-results", packet_metadata_count=1)
    monkeypatch.setattr(service, "_iter_capture_observations", lambda capture_id, capture: iter(()))

    async def run():
        created = await service.create_correlation_job(
            capture_id="capture-empty-results", requested_by="admin@example.test", source_mode="PCAP_REPLAY",
        )
        await service._jobs[created["job_id"]]
        return created["job_id"]

    job_id = asyncio.run(run())
    db = factory()
    try:
        assert db.query(ThreatIntelCorrelation).filter_by(job_id=job_id).count() == 0
        listing = SihThreatIntelligence().list_jobs(db, limit=10, offset=0)["items"][0]
        assert listing["job_id"] == job_id
        assert listing["source_mode"] == "PCAP_REPLAY"
        assert listing["capture_reference"] == "capture-empty-results"
        assert listing["configuration_version"] == 1
        assert listing["result_state"] == "NO_DATA"
        assert listing["records_received"] == listing["records_processed"] == 0
        events = SihThreatIntelligence.list_job_events(db, job_id)
        assert [event["event_type"] for event in events] == ["JOB_CREATED", "PROCESSING_STARTED", "JOB_COMPLETED"]
        assert all("secret" not in str(event).lower() for event in events)
    finally:
        db.close()


def test_restart_reconciliation_is_idempotent_and_preserves_live_source(ti_db):
    _, factory, _ = ti_db
    db = factory()
    try:
        stale_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=10)
        db.add(ThreatIntelCorrelationJob(
            job_id="live-interrupted-job", capture_id="capture-live", state="RUNNING",
            requested_by="admin@example.test", started_at=stale_at,
        ))
        db.flush()
        db.add(ThreatIntelCorrelationJobMetadata(
            job_id="live-interrupted-job", source_mode="LIVE_SENSOR", capture_reference="capture-live",
            processing_stage="CORRELATING", result_state="RECOVERING", records_received=2,
            records_processed=1, dropped_records=1, worker_id="stopped-worker",
            worker_heartbeat_at=stale_at, created_at=stale_at, updated_at=stale_at,
        ))
        db.commit()
        assert SihThreatIntelligence.reconcile_interrupted_jobs(db) == 1
        assert SihThreatIntelligence.reconcile_interrupted_jobs(db) == 0
        listing = SihThreatIntelligence().list_jobs(db, limit=10, offset=0)["items"][0]
        assert listing["source_mode"] == "LIVE_SENSOR"
        assert listing["state"] == "INTERRUPTED"
        assert listing["result_state"] == "INTERRUPTED"
        assert listing["records_received"] == 2 and listing["records_processed"] == 1
        events = db.query(ThreatIntelCorrelationJobEvent).filter_by(job_id="live-interrupted-job").all()
        assert len(events) == 1 and events[0].event_type == "JOB_INTERRUPTED"
        assert db.query(ThreatIntelCorrelation).filter_by(job_id="live-interrupted-job").count() == 0
    finally:
        db.close()


def test_correlation_job_events_remain_administrator_only(ti_db):
    client, factory, current = ti_db
    db = factory()
    try:
        db.add(ThreatIntelCorrelationJob(
            job_id="event-access-job", capture_id="capture-event", state="COMPLETED",
            requested_by="admin@example.test",
        ))
        db.flush()
        db.add(ThreatIntelCorrelationJobEvent(
            event_id="event-access-record", job_id="event-access-job", event_type="JOB_COMPLETED",
            state="COMPLETED", processing_stage="COMPLETED", details={"result_state": "NO_DATA"},
        ))
        db.commit()
    finally:
        db.close()
    url = "/api/v1/unidirectional/threat-intelligence/correlations/jobs/event-access-job/events"
    response = client.get(url)
    assert response.status_code == 200
    assert response.json()["items"][0]["event_type"] == "JOB_COMPLETED"
    current["user"] = User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    assert client.get(url).status_code == 403


def test_feature10_routes_are_registered_in_the_existing_api_router():
    from app.api.v1.router import api_router

    routes = {
        (route.path, method)
        for route in api_router.routes
        for method in getattr(route, "methods", set())
    }
    assert ("/unidirectional/threat-intelligence/status", "GET") in routes
    assert ("/unidirectional/threat-intelligence/configuration", "GET") in routes
    assert ("/unidirectional/threat-intelligence/correlations/jobs/{job_id}/events", "GET") in routes
    assert ("/unidirectional/threat-intelligence/configuration", "PUT") in routes
    assert ("/unidirectional/threat-intelligence/correlations/run", "POST") in routes

