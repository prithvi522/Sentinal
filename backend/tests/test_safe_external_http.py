from __future__ import annotations

import asyncio
import json

import pytest

from app.services.safe_external_http import (
    MAX_RESPONSE_BYTES,
    ProviderRequestError,
    _PinnedHTTPSConnection,
    resolve_public_address,
    safe_reputation_request,
    validate_provider_url,
)


class FakeSocket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)


class FakeResponse:
    def __init__(self, status=200, payload=None, *, content_type="application/json", content_length=None):
        self.status = status
        self.body = payload if isinstance(payload, bytes) else json.dumps(payload if payload is not None else {}).encode("utf-8")
        self.headers = {"Content-Type": content_type}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)

    def getheader(self, name):
        return self.headers.get(name)

    def read(self, size):
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk


class FakeConnection:
    def __init__(self, host, pinned_address, *, timeout, response, calls):
        self.host = host
        self.pinned_address = pinned_address
        self.timeout = timeout
        self.response = response
        self.calls = calls
        self.sock = None

    def connect(self):
        self.sock = FakeSocket()

    def request(self, method, target, *, body, headers):
        self.calls.append({
            "host": self.host,
            "pinned_address": self.pinned_address,
            "method": method,
            "target": target,
            "body": body,
            "headers": headers,
        })

    def getresponse(self):
        return self.response

    def close(self):
        self.sock = None


def _factory_for(response, calls):
    def factory(host, pinned_address, *, timeout):
        return FakeConnection(host, pinned_address, timeout=timeout, response=response, calls=calls)

    return factory


def test_only_fixed_https_provider_destinations_and_paths_are_accepted():
    approved = validate_provider_url("virustotal", "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
    assert approved.hostname == "www.virustotal.com"
    assert approved.path.endswith("/8.8.8.8")

    for provider, url in (
        ("virustotal", "http://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"),
        ("virustotal", "https://attacker.example/api/v3/ip_addresses/8.8.8.8"),
        ("virustotal", "https://user@www.virustotal.com/api/v3/ip_addresses/8.8.8.8"),
        ("virustotal", "https://www.virustotal.com:444/api/v3/ip_addresses/8.8.8.8"),
        ("virustotal", "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8/redirect"),
        ("threatfox", "https://threatfox-api.abuse.ch/other/path"),
        ("ipinfo_batch", "https://api.ipinfo.io/lookup/8.8.8.8"),
        ("ipinfo", "https://attacker.example/lookup/8.8.8.8"),
    ):
        with pytest.raises(ProviderRequestError):
            validate_provider_url(provider, url)


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.4", "169.254.169.254", "192.168.1.1", "::1", "fe80::1", "fc00::1", "ff02::1",
])
def test_dns_resolution_rejects_loopback_private_link_local_metadata_and_non_unicast(address):
    with pytest.raises(ProviderRequestError, match="prohibited"):
        asyncio.run(resolve_public_address("www.virustotal.com", resolver=lambda *_: ["8.8.8.8", address]))


def test_public_dns_result_is_pinned_and_original_host_is_used_for_tls_connection():
    calls = []
    response = FakeResponse(payload={"data": {"attributes": {"malicious": False}}})
    result = asyncio.run(safe_reputation_request(
        "virustotal",
        "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
        api_key="unit-test-secret",
        resolver=lambda host, port: ["8.8.8.8"],
        connection_factory=_factory_for(response, calls),
    ))

    assert result == {"data": {"attributes": {"malicious": False}}}
    assert calls[0]["host"] == "www.virustotal.com"
    assert calls[0]["pinned_address"] == "8.8.8.8"
    assert calls[0]["headers"]["x-apikey"] == "unit-test-secret"
    assert "unit-test-secret" not in calls[0]["target"]


def test_pinned_connection_uses_validated_ip_and_original_tls_server_name(monkeypatch):
    import app.services.safe_external_http as safe_http

    raw_socket = object()
    wrapped_socket = object()
    connect_calls = []
    tls_calls = []

    class FakeContext:
        def wrap_socket(self, sock, *, server_hostname):
            tls_calls.append((sock, server_hostname))
            return wrapped_socket

    monkeypatch.setattr(safe_http.ssl, "create_default_context", FakeContext)

    def fake_create_connection(address, timeout):
        connect_calls.append((address, timeout))
        return raw_socket

    monkeypatch.setattr(safe_http.socket, "create_connection", fake_create_connection)
    connection = _PinnedHTTPSConnection("www.virustotal.com", "8.8.8.8", timeout=1)
    connection.connect()

    assert connect_calls[0][0] == ("8.8.8.8", 443)
    assert tls_calls == [(raw_socket, "www.virustotal.com")]
    assert connection.sock is wrapped_socket


def test_public_ipv6_provider_address_is_accepted():
    address = asyncio.run(resolve_public_address(
        "www.virustotal.com", resolver=lambda *_: ["2001:4860:4860::8888"],
    ))
    assert address == "2001:4860:4860::8888"


def test_unapproved_destination_is_rejected_before_dns_or_connection_or_credential_send():
    calls = []
    connection_calls = []

    async def run():
        with pytest.raises(ProviderRequestError, match="not approved"):
            await safe_reputation_request(
                "virustotal",
                "https://attacker.example/api/v3/ip_addresses/8.8.8.8",
                api_key="unit-test-secret",
                resolver=lambda *_: calls.append("dns") or ["8.8.8.8"],
                connection_factory=lambda *args, **kwargs: connection_calls.append((args, kwargs)),
            )

    asyncio.run(run())
    assert calls == []
    assert connection_calls == []


def test_ipinfo_core_batch_uses_one_pinned_public_provider_request():
    calls = []
    response = FakeResponse(payload={
        "8.8.8.8": {"ip": "8.8.8.8", "geo": {"city": "Example", "latitude": 12.5, "longitude": 25.0}},
        "1.1.1.1": {"ip": "1.1.1.1", "geo": {"country": "Example"}},
    })
    result = asyncio.run(safe_reputation_request(
        "ipinfo_batch",
        "https://api.ipinfo.io/batch",
        method="POST",
        json_body=["8.8.8.8", "1.1.1.1"],
        api_key="ipinfo-unit-secret",
        resolver=lambda *_: ["8.8.8.8"],
        connection_factory=_factory_for(response, calls),
    ))
    assert set(result) == {"8.8.8.8", "1.1.1.1"}
    assert calls[0]["host"] == "api.ipinfo.io"
    assert calls[0]["method"] == "POST"
    assert json.loads(calls[0]["body"]) == ["8.8.8.8", "1.1.1.1"]
    assert calls[0]["target"] == "/batch?token=ipinfo-unit-secret"
    assert "ipinfo-unit-secret" not in calls[0]["body"].decode()


def test_ipinfo_batch_rejects_private_addresses_before_dns():
    calls = []

    async def run():
        with pytest.raises(ProviderRequestError, match="public IP"):
            await safe_reputation_request(
                "ipinfo_batch",
                "https://api.ipinfo.io/batch",
                method="POST",
                json_body=["127.0.0.1"],
                api_key="ipinfo-unit-secret",
                resolver=lambda *_: calls.append("dns") or ["8.8.8.8"],
                connection_factory=lambda *args, **kwargs: calls.append("connect"),
            )

    asyncio.run(run())
    assert calls == []


@pytest.mark.parametrize(("response", "message"), [
    (FakeResponse(status=302, payload={}), "redirects"),
    (FakeResponse(content_type="text/html", payload={}), "content type"),
    (FakeResponse(content_type="application/json", content_length=MAX_RESPONSE_BYTES + 1), "size limit"),
    (FakeResponse(payload=b"x" * (MAX_RESPONSE_BYTES + 1)), "size limit"),
    (FakeResponse(payload=b"not-json"), "invalid JSON"),
    (FakeResponse(payload=["unexpected", "array"]), "JSON shape"),
])
def test_provider_responses_are_bounded_and_validated(response, message):
    calls = []
    with pytest.raises(ProviderRequestError, match=message):
        asyncio.run(safe_reputation_request(
            "virustotal",
            "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
            resolver=lambda *_: ["8.8.8.8"],
            connection_factory=_factory_for(response, calls),
        ))


def test_dns_timeout_is_bounded_and_reported_without_destination_details():
    async def slow_resolver(*_):
        await asyncio.sleep(0.05)
        return ["8.8.8.8"]

    with pytest.raises(ProviderRequestError, match="timed out"):
        asyncio.run(resolve_public_address(
            "www.virustotal.com", resolver=slow_resolver, timeout_seconds=0.001,
        ))

