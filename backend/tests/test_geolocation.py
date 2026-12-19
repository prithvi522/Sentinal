from __future__ import annotations

import asyncio

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.services import geolocation
from app.services.geolocation import GeolocationService, is_public_ip
from app.models.threat_map import ThreatMapGeolocationCache


def test_public_ip_gate_accepts_global_ipv4_ipv6_and_rejects_nonpublic():
    assert is_public_ip("8.8.8.8")
    assert is_public_ip("2606:4700:4700::1111")
    for address in (
        "10.0.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1",
        "192.0.2.1", "198.51.100.1", "203.0.113.1", "::1", "fc00::1", "fe80::1", "invalid",
    ):
        assert not is_public_ip(address), address


def test_country_only_result_is_not_plotted():
    result = geolocation._normalize_geolocation(
        "8.8.8.8", {"country": "United States", "country_code": "US"}, "provider",
    )
    assert result["status"] == "UNKNOWN"
    assert result["precision"] == "COUNTRY_ONLY"
    assert result["latitude"] is None
    assert result["longitude"] is None
    assert result["geolocation_verified"] is False


def test_local_city_database_is_preferred_and_provider_is_not_called(monkeypatch, tmp_path):
    db_file = tmp_path / "GeoLite2-City.mmdb"
    db_file.write_bytes(b"test-only marker")

    class Metadata:
        database_type = "GeoLite2-City"

    class Reader:
        def metadata(self):
            return Metadata()

        def get(self, ip):
            return {
                "city": {"names": {"en": "Mountain View"}},
                "subdivisions": [{"names": {"en": "California"}}],
                "country": {"names": {"en": "United States"}, "iso_code": "US"},
                "location": {"latitude": 37.386, "longitude": -122.0838, "accuracy_radius": 20},
            }

        def close(self):
            pass

    monkeypatch.setattr(settings, "geoip_city_database_path", str(db_file))
    monkeypatch.setattr(settings, "ipinfo_api_token", "test-token")
    monkeypatch.setattr(geolocation, "safe_reputation_request", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("remote fallback should not run")))
    service = GeolocationService(reader_factory=lambda _: Reader())
    result = asyncio.run(service.lookup_many(["8.8.8.8"]))["8.8.8.8"]

    assert result["geolocation_verified"] is True
    assert result["geolocation_source"] == "MaxMind GeoLite2 City"
    assert result["precision"] == "CITY"
    assert service.status()["active_provider"] == "MAXMIND_GEOLITE2_CITY"


def test_ipinfo_uses_one_bounded_batch_for_unique_public_ips_and_cache(monkeypatch):
    monkeypatch.setattr(settings, "geoip_city_database_path", None)
    monkeypatch.setattr(settings, "ipinfo_api_token", "server-only-test-token")
    monkeypatch.setattr(settings, "geoip_max_ips_per_response", 100)
    calls = []

    async def fake_request(provider, url, **kwargs):
        calls.append((provider, url, kwargs))
        return {
            ip: {
                "ip": ip,
                "geo": {
                    "city": "Example City", "region": "Example Region", "country": "Example Country",
                    "country_code": "EX", "latitude": 12.5, "longitude": -45.5, "radius": 40,
                },
            }
            for ip in kwargs["json_body"]
        }

    monkeypatch.setattr(geolocation, "safe_reputation_request", fake_request)
    service = GeolocationService()
    first = asyncio.run(service.lookup_many(["8.8.8.8", "8.8.8.8", "2606:4700:4700::1111", "10.0.0.1"]))
    second = asyncio.run(service.lookup_many(["8.8.8.8"]))

    assert set(first) == {"8.8.8.8", "2606:4700:4700::1111"}
    assert first["8.8.8.8"]["geolocation_verified"] is True
    assert first["8.8.8.8"]["geolocation_source"] == "IPinfo Core"
    assert second["8.8.8.8"]["country"] == "Example Country"
    assert len(calls) == 1
    provider, url, kwargs = calls[0]
    assert provider == "ipinfo_batch"
    assert url == "https://api.ipinfo.io/batch"
    assert kwargs["json_body"] == ["8.8.8.8", "2606:4700:4700::1111"]
    assert kwargs["api_key"] == "server-only-test-token"


def test_unconfigured_provider_returns_unknown_without_network(monkeypatch):
    monkeypatch.setattr(settings, "geoip_city_database_path", None)
    monkeypatch.setattr(settings, "ipinfo_api_token", None)
    service = GeolocationService()
    result = asyncio.run(service.lookup_many(["8.8.8.8"]))["8.8.8.8"]
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "GEOLOCATION_PROVIDER_UNCONFIGURED"
    assert service.status()["status"] == "UNCONFIGURED"


def test_verified_precision_and_provider_provenance_persist_in_bounded_cache(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'geo-cache.sqlite'}")
    ThreatMapGeolocationCache.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(settings, "geoip_city_database_path", None)
    monkeypatch.setattr(settings, "ipinfo_api_token", "persist-test-token")

    async def fake_request(provider, url, **kwargs):
        ip = kwargs["json_body"][0]
        return {ip: {"ip": ip, "geo": {"city": "Persisted City", "region": "Region",
            "country": "Country", "country_code": "PC", "latitude": 1.5, "longitude": -2.5,
            "radius": 25}}}

    monkeypatch.setattr(geolocation, "safe_reputation_request", fake_request)
    fetched = asyncio.run(GeolocationService(session_factory=factory).lookup_many(["8.8.8.8"]))["8.8.8.8"]
    monkeypatch.setattr(geolocation, "safe_reputation_request", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("persisted cache should be used")))
    restored = asyncio.run(GeolocationService(session_factory=factory).lookup_many(["8.8.8.8"]))["8.8.8.8"]

    assert restored["geolocation_verified"] is True
    assert restored["precision"] == fetched["precision"] == "CITY"
    assert restored["accuracy_radius_km"] == 25
    assert restored["geolocation_source"] == "IPinfo Core"
    with factory() as session:
        persisted = session.get(ThreatMapGeolocationCache, "8.8.8.8")
        assert persisted is not None
        assert persisted.precision == "CITY"
        assert persisted.geolocation_source == "IPinfo Core"
        assert persisted.expires_at > persisted.updated_at
    engine.dispose()
