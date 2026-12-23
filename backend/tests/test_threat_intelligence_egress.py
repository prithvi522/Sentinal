from __future__ import annotations

import asyncio

from app.core.config import settings
from app.services import threat_intelligence as threat_intelligence_module
from app.services.threat_intelligence import ThreatIntelligence


def _reset_service_cache():
    ThreatIntelligence._ip_cache.clear()
    ThreatIntelligence._indicator_cache.clear()


def test_provider_adapters_keep_scoring_metadata_and_approved_destinations(monkeypatch):
    _reset_service_cache()
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-unit-secret")
    monkeypatch.setattr(settings, "threatfox_api_key", "configured")
    monkeypatch.setattr(settings, "abuseipdb_api_key", "abuse-unit-secret")
    monkeypatch.setattr(settings, "shodan_api_key", "shodan-unit-secret")
    calls = []

    async def fake_request(provider, url, **kwargs):
        calls.append((provider, url, kwargs))
        if provider == "virustotal":
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}
        if provider == "threatfox":
            return {"data": [{"id": "fixture-match"}]}
        if provider == "abuseipdb":
            return {"data": {"abuseConfidenceScore": 72}}
        if provider == "shodan":
            return {"asn": "AS64500", "country_name": "Example"}
        raise AssertionError("unexpected provider")

    monkeypatch.setattr(threat_intelligence_module, "safe_reputation_request", fake_request)
    result = asyncio.run(ThreatIntelligence.enrich_ip("8.8.8.8", allow_external=True))

    assert result["provider"] == "enriched"
    assert result["malicious"] is True
    assert result["threat_reputation_score"] == 72
    assert result["indicators"] == ["threatfox_ioc_match"]
    assert result["asn"] == "AS64500" and result["country"] == "Example"
    assert {provider for provider, _, _ in calls} == {"virustotal", "threatfox", "abuseipdb", "shodan"}
    assert all(url.startswith("https://") for _, url, _ in calls)
    assert next(url for provider, url, _ in calls if provider == "threatfox") == "https://threatfox-api.abuse.ch/api/v1/"
    assert all("unit-secret" not in url for _, url, _ in calls)
    _reset_service_cache()


def test_provider_failures_do_not_log_indicators_urls_or_credentials(monkeypatch, caplog):
    _reset_service_cache()
    secret = "vt-private-unit-secret"
    marker = "198.51.100.244"
    monkeypatch.setattr(settings, "virustotal_api_key", secret)
    monkeypatch.setattr(settings, "threatfox_api_key", None)
    monkeypatch.setattr(settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(settings, "shodan_api_key", None)

    async def failed_request(*_args, **_kwargs):
        raise RuntimeError(f"request to https://provider.invalid/{marker} used {secret}")

    monkeypatch.setattr(threat_intelligence_module, "safe_reputation_request", failed_request)
    result = asyncio.run(ThreatIntelligence.enrich_ip("8.8.4.4", allow_external=True))
    rendered_logs = caplog.text

    assert result["provider"] == "unavailable"
    assert result["sources"]["status"]["providers"]["virustotal"] == "provider request failed"
    assert marker not in rendered_logs and secret not in rendered_logs
    assert "https://provider.invalid" not in rendered_logs
    assert secret not in str(result)
    _reset_service_cache()


def test_domain_indicator_is_canonicalized_before_provider_path_construction(monkeypatch):
    _reset_service_cache()
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-unit-secret")
    monkeypatch.setattr(settings, "threatfox_api_key", None)
    calls = []

    async def fake_request(provider, url, **kwargs):
        calls.append((provider, url))
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "undetected": 9}}}}

    monkeypatch.setattr(threat_intelligence_module, "safe_reputation_request", fake_request)
    result = asyncio.run(ThreatIntelligence.analyze_indicator("BÜCHER.example.", kind="domain", allow_external=True))

    assert calls == [("virustotal", "https://www.virustotal.com/api/v3/domains/xn--bcher-kva.example")]
    assert result["provider"] == "enriched"
    assert result["threat_reputation_score"] == 10
    _reset_service_cache()


def test_legacy_reputation_service_does_not_contact_provider_by_default(monkeypatch):
    _reset_service_cache()
    calls = []

    async def unexpected_request(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("default reputation path must not contact a provider")

    monkeypatch.setattr(threat_intelligence_module, "safe_reputation_request", unexpected_request)
    result = asyncio.run(ThreatIntelligence.enrich_ip("8.8.8.8"))

    assert calls == []
    assert result["provider"] == "unavailable"
    assert "explicit administrator-approved" in result["provider_reason"]
    _reset_service_cache()

