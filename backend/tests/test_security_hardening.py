from __future__ import annotations

import asyncio

import pytest

from app.core.config import Settings, validate_jwt_secret
from app.middleware import security as security_middleware
from app.middleware.security import (
    BoundedRateLimiter,
    build_content_security_policy,
    parse_trusted_proxy_networks,
    parse_trusted_hosts,
    parse_csp_extra_connect_sources,
    resolve_client_ip,
    validate_deployment_configuration,
    validate_rate_limit_configuration,
    validate_response_security_configuration,
)


@pytest.mark.parametrize("secret", [None, "", "change-this-in-production", "x" * 32])
def test_production_rejects_missing_placeholder_or_weak_jwt_secret(secret):
    with pytest.raises(RuntimeError, match="Production startup requires a strong JWT_SECRET"):
        validate_jwt_secret(secret, "production")


def test_production_accepts_a_strong_explicit_jwt_secret():
    assert validate_jwt_secret("R4nd0m-v4lu3-for-tests-not-a-real-key-9f3c!", "production") is None


def test_development_settings_keep_the_existing_local_jwt_key_compatibility():
    config = Settings(environment="development", jwt_secret=None, _env_file=None)
    assert config.jwt_secret == "change-this-in-production"
    assert validate_jwt_secret(config.jwt_secret, config.environment) is None


def test_production_startup_rejects_bad_secret_before_database_creation(monkeypatch):
    from app import main

    monkeypatch.setattr(main.settings, "environment", "production")
    monkeypatch.setattr(main.settings, "jwt_secret", "")
    monkeypatch.setattr(
        main.Base.metadata,
        "create_all",
        lambda **_kwargs: pytest.fail("database schema creation ran before JWT validation"),
    )
    with pytest.raises(RuntimeError, match="Production startup requires a strong JWT_SECRET"):
        asyncio.run(main.on_startup())


def test_untrusted_forwarded_headers_cannot_change_rate_limit_identity():
    peer = "203.0.113.10"
    no_proxies = parse_trusted_proxy_networks("")
    first_identity = resolve_client_ip(peer, "198.51.100.10", no_proxies)
    spoofed_identity = resolve_client_ip(peer, "192.0.2.99", no_proxies)
    assert first_identity == spoofed_identity == peer

    limiter = BoundedRateLimiter()
    assert limiter.allow(first_identity, "/api/login", now=1.0, limit=1, window_seconds=60, max_entries=10)
    assert not limiter.allow(spoofed_identity, "/api/login", now=2.0, limit=1, window_seconds=60, max_entries=10)


def test_trusted_proxy_chain_resolves_the_first_untrusted_hop():
    networks = parse_trusted_proxy_networks("10.20.0.0/16,2001:db8:ffff::/48")
    assert resolve_client_ip("10.20.0.2", "198.51.100.24, 10.20.0.1", networks) == "198.51.100.24"
    assert resolve_client_ip("2001:db8:ffff::2", "2001:db8::45", networks) == "2001:db8::45"


@pytest.mark.parametrize("forwarded", ["198.51.100.9, garbage", "x" * 2049, ",".join(["192.0.2.1"] * 33)])
def test_malformed_or_oversized_forwarded_chains_fall_back_to_the_proxy(forwarded):
    networks = parse_trusted_proxy_networks("10.0.0.0/8")
    assert resolve_client_ip("10.0.0.3", forwarded, networks) == "10.0.0.3"


def test_expired_rate_limit_entries_are_removed_without_a_background_task():
    limiter = BoundedRateLimiter()
    assert limiter.allow("198.51.100.1", "/api/a", now=1.0, limit=2, window_seconds=5, max_entries=20)
    assert len(limiter) == 1
    assert limiter.allow("198.51.100.2", "/api/b", now=10.0, limit=2, window_seconds=5, max_entries=20)
    assert len(limiter) == 1


def test_rate_limit_entry_storage_stays_bounded_for_unique_clients_and_paths():
    limiter = BoundedRateLimiter()
    for index in range(500):
        assert limiter.allow(
            f"198.51.{index // 256}.{index % 256}", f"/api/path/{index}",
            now=1.0, limit=2, window_seconds=60, max_entries=17,
        )
        assert len(limiter) <= 17
    assert len(limiter) == 17


def test_rate_limit_configuration_rejects_invalid_proxy_and_bounds():
    config = Settings(environment="test", jwt_secret="test-only", trusted_proxy_ips="invalid", _env_file=None)
    with pytest.raises(RuntimeError, match="TRUSTED_PROXY_IPS"):
        validate_rate_limit_configuration(config)

    config = Settings(environment="test", jwt_secret="test-only", rate_limit_max_entries=0, _env_file=None)
    with pytest.raises(RuntimeError, match="RATE_LIMIT_MAX_ENTRIES"):
        validate_rate_limit_configuration(config)


def test_public_health_response_contains_only_minimal_status(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main

    class ReadOnlyConnection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec_driver_sql(self, _query):
            return None

    monkeypatch.setattr(main.engine, "connect", lambda: ReadOnlyConnection())
    monkeypatch.setattr(main, "is_schema_current", lambda _engine: True)
    monkeypatch.setattr(main.ingestion, "check_storage_health", lambda: {
        "status": "healthy", "metadata_storage": "writable",
        "temporary_upload_storage": "writable", "parser": "available",
    })
    response = TestClient(main.app).get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready", "service": main.settings.app_name, "backend": "responding",
    }


@pytest.mark.parametrize(
    ("database_failure", "parser_status"),
    [(True, "healthy"), (False, "unavailable")],
)
def test_public_health_returns_503_without_internal_failure_details(monkeypatch, database_failure, parser_status):
    from fastapi.testclient import TestClient
    from app import main

    def connect():
        if database_failure:
            raise RuntimeError("sensitive database connection details")

        class ReadOnlyConnection:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def exec_driver_sql(self, _query):
                return None

        return ReadOnlyConnection()

    monkeypatch.setattr(main.engine, "connect", connect)
    monkeypatch.setattr(main, "is_schema_current", lambda _engine: True)
    monkeypatch.setattr(main.ingestion, "check_storage_health", lambda: {
        "status": parser_status, "metadata_storage": "writable",
        "temporary_upload_storage": "writable", "parser": parser_status,
    })
    response = TestClient(main.app).get("/health")
    assert response.status_code == (503 if database_failure else 200)
    assert response.json()["status"] == ("degraded" if database_failure else "ready")
    assert "database" not in response.json()
    assert "capture" not in response.json()
    assert "sensitive database connection details" not in response.text


def test_liveness_is_independent_and_readiness_exposes_only_safe_statuses(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main

    def unavailable_database():
        raise RuntimeError("private connection failure detail")

    monkeypatch.setattr(main.engine, "connect", unavailable_database)
    monkeypatch.setattr(main.ingestion, "check_storage_health", lambda: {
        "metadata_storage": "writable", "temporary_upload_storage": "writable", "parser": "available",
    })
    client = TestClient(main.app)
    assert client.get("/livez").json() == {"status": "alive"}
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["status"] == "degraded"
    assert "database_url" not in response.text.lower()
    assert "password" not in response.text.lower()


def test_content_security_policy_allows_current_frontend_resources_and_scoped_api_origins():
    config = Settings(
        environment="production", jwt_secret="R4nd0m-v4lu3-for-tests-not-a-real-key-9f3c!",
        frontend_origin="https://sentinel.example", csp_extra_connect_src="https://api.example,wss://socket.example",
        _env_file=None,
    )
    policy = build_content_security_policy(config)
    assert "script-src 'self'" in policy
    assert "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com" in policy
    assert "font-src 'self' data: https://fonts.gstatic.com" in policy
    assert "https://cdn.jsdelivr.net" in policy
    assert "wss://sentinel.example" in policy
    assert "https://api.example" in policy
    assert "wss://socket.example" in policy
    assert "frame-ancestors 'none'" in policy
    assert "connect-src 'self' https: wss:" not in policy


def test_csp_extra_origins_reject_credentials_paths_http_and_policy_injection():
    with pytest.raises(RuntimeError, match="CSP_EXTRA_CONNECT_SRC"):
        parse_csp_extra_connect_sources("http://api.example", "production")
    with pytest.raises(RuntimeError, match="CSP_EXTRA_CONNECT_SRC"):
        parse_csp_extra_connect_sources("https://user:pass@api.example", "production")
    with pytest.raises(RuntimeError, match="CSP_EXTRA_CONNECT_SRC"):
        parse_csp_extra_connect_sources("https://api.example/path", "production")
    with pytest.raises(RuntimeError, match="CSP_EXTRA_CONNECT_SRC"):
        parse_csp_extra_connect_sources("https://api.example; script-src *", "production")


def test_production_configuration_requires_postgres_and_explicit_host_allowlist():
    config = Settings(
        environment="production", jwt_secret="not-a-real-test-secret-012345678901234567890",
        database_url="sqlite:///./test.db", frontend_origin="https://sentinel.example",
        trusted_hosts="sentinel.example", _env_file=None,
    )
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        validate_deployment_configuration(config)
    with pytest.raises(RuntimeError, match="TRUSTED_HOSTS"):
        validate_response_security_configuration(Settings(
            environment="production", jwt_secret=config.jwt_secret,
            frontend_origin="https://sentinel.example", _env_file=None,
        ))
    assert parse_trusted_hosts("sentinel.example,*.internal.example") == (
        "sentinel.example", "*.internal.example",
    )
    with pytest.raises(RuntimeError, match="TRUSTED_HOSTS"):
        parse_trusted_hosts("*")


def test_production_http_responses_receive_safe_headers_and_https_only_hsts(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.add_middleware(security_middleware.SecurityMiddleware)

    @app.get("/")
    def page():
        return {"ok": True}

    monkeypatch.setattr(security_middleware.settings, "environment", "production")
    monkeypatch.setattr(security_middleware.settings, "frontend_origin", "https://sentinel.example")
    monkeypatch.setattr(security_middleware.settings, "csp_extra_connect_src", "")
    https_response = TestClient(app, base_url="https://sentinel.example").get("/")
    assert https_response.headers["X-Content-Type-Options"] == "nosniff"
    assert https_response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert https_response.headers["Permissions-Policy"] == "camera=(), geolocation=(), microphone=(self)"
    assert "frame-ancestors 'none'" in https_response.headers["Content-Security-Policy"]
    assert https_response.headers["Strict-Transport-Security"] == "max-age=31536000"

    http_response = TestClient(app, base_url="http://sentinel.example").get("/")
    assert "Strict-Transport-Security" not in http_response.headers


def test_response_security_configuration_is_validated_before_database_creation(monkeypatch):
    from app import main

    monkeypatch.setattr(main.settings, "environment", "production")
    monkeypatch.setattr(main.settings, "jwt_secret", "R4nd0m-v4lu3-for-tests-not-a-real-key-9f3c!")
    monkeypatch.setattr(main.settings, "frontend_origin", "https://sentinel.example")
    monkeypatch.setattr(main.settings, "csp_extra_connect_src", "https://api.example/path")
    monkeypatch.setattr(
        main.Base.metadata,
        "create_all",
        lambda **_kwargs: pytest.fail("database schema creation ran before response-security validation"),
    )
    with pytest.raises(RuntimeError, match="CSP_EXTRA_CONNECT_SRC"):
        asyncio.run(main.on_startup())
