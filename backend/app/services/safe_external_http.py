"""Bounded, destination-pinned HTTPS requests for optional reputation lookups."""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import inspect
import json
import re
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import SplitResult, urlencode, urlsplit


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REQUEST_BYTES = 64 * 1024
MAX_IPINFO_BATCH_ITEMS = 100
CONNECT_TIMEOUT_SECONDS = 2.0
TOTAL_TIMEOUT_SECONDS = 5.0
DNS_TIMEOUT_SECONDS = 2.0

PROVIDER_HOSTS = {
    "virustotal": "www.virustotal.com",
    "threatfox": "threatfox-api.abuse.ch",
    "abuseipdb": "api.abuseipdb.com",
    "shodan": "api.shodan.io",
    "ipinfo": "api.ipinfo.io",
    "ipinfo_batch": "api.ipinfo.io",
}


class ProviderRequestError(RuntimeError):
    """Safe provider failure reason that never includes URLs or credentials."""


def _provider_path_is_allowed(provider: str, path: str) -> bool:
    if provider == "virustotal":
        return re.fullmatch(r"/api/v3/(?:ip_addresses|domains)/[A-Za-z0-9_.:-]{1,253}", path) is not None or re.fullmatch(
            r"/api/v3/files/(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})", path,
        ) is not None
    if provider == "threatfox":
        return path in {"/api/v1/", "/api/v1"}
    if provider == "abuseipdb":
        return path == "/api/v2/check"
    if provider == "shodan":
        return re.fullmatch(r"/shodan/host/[0-9A-Fa-f:.]{1,64}", path) is not None
    if provider == "ipinfo":
        return re.fullmatch(r"/lookup/[0-9A-Fa-f:.]{1,64}", path) is not None
    if provider == "ipinfo_batch":
        return path == "/batch"
    return False


def validate_provider_url(provider: str, url: str) -> SplitResult:
    """Accept only the provider's canonical HTTPS host, port, and API path."""
    expected_host = PROVIDER_HOSTS.get(provider)
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ProviderRequestError("provider destination is invalid") from exc

    if (
        expected_host is None
        or parsed.scheme.lower() != "https"
        or parsed.hostname is None
        or parsed.hostname.lower().rstrip(".") != expected_host
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not _provider_path_is_allowed(provider, parsed.path)
    ):
        raise ProviderRequestError("provider destination is not approved")
    return parsed


def _normalize_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ProviderRequestError("provider DNS returned an invalid address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _is_safe_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


async def resolve_public_address(
    host: str,
    port: int = 443,
    *,
    resolver: Callable[..., Any] | None = None,
    timeout_seconds: float = DNS_TIMEOUT_SECONDS,
) -> str:
    """Resolve an allow-listed provider host and reject any non-public answer."""
    try:
        if resolver is None:
            loop = asyncio.get_running_loop()
            operation = loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        else:
            operation = resolver(host, port)
        if inspect.isawaitable(operation):
            records = await asyncio.wait_for(operation, timeout=timeout_seconds)
        else:
            records = operation
    except asyncio.TimeoutError as exc:
        raise ProviderRequestError("provider DNS resolution timed out") from exc
    except Exception as exc:
        raise ProviderRequestError("provider DNS resolution failed") from exc

    addresses: set[str] = set()
    for record in records or ():
        if isinstance(record, str):
            candidate = record
        elif isinstance(record, (tuple, list)) and len(record) >= 5:
            candidate = record[4][0]
        elif isinstance(record, (tuple, list)) and record:
            candidate = record[0]
        else:
            continue
        addresses.add(str(candidate))

    if not addresses:
        raise ProviderRequestError("provider DNS returned no addresses")
    normalized = {_normalize_ip(address) for address in addresses}
    if any(not _is_safe_public_ip(address) for address in normalized):
        raise ProviderRequestError("provider DNS resolved to a prohibited address")
    return min(normalized, key=lambda item: (item.version, int(item))).compressed


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to the validated address while retaining TLS hostname verification."""

    def __init__(self, host: str, pinned_address: str, *, timeout: float) -> None:
        super().__init__(host=host, port=443, timeout=timeout, context=ssl.create_default_context())
        self._pinned_address = pinned_address

    def connect(self) -> None:
        raw_socket = socket.create_connection((self._pinned_address, self.port), self.timeout)
        try:
            # The URL host remains the Host header and TLS SNI/certificate name;
            # only the TCP destination is pinned to the address we validated.
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _read_json_response(response: http.client.HTTPResponse, connection: _PinnedHTTPSConnection, deadline: float) -> dict[str, Any]:
    if 300 <= response.status < 400:
        raise ProviderRequestError("provider redirects are not followed")
    if response.status != 200:
        raise ProviderRequestError(f"provider returned HTTP {response.status}")

    content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json" and not re.fullmatch(r"application/[a-z0-9.+-]+\+json", content_type):
        raise ProviderRequestError("provider returned an unsupported content type")

    content_length = response.getheader("Content-Length")
    if content_length:
        try:
            if int(content_length) > MAX_RESPONSE_BYTES:
                raise ProviderRequestError("provider response exceeded the size limit")
        except ValueError as exc:
            raise ProviderRequestError("provider returned an invalid content length") from exc

    body = bytearray()
    while len(body) <= MAX_RESPONSE_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProviderRequestError("provider request timed out")
        if connection.sock is not None:
            connection.sock.settimeout(remaining)
        chunk = response.read(min(65536, MAX_RESPONSE_BYTES + 1 - len(body)))
        if not chunk:
            break
        body.extend(chunk)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ProviderRequestError("provider response exceeded the size limit")

    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProviderRequestError("provider returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise ProviderRequestError("provider returned an unsupported JSON shape")
    return payload


def _request_once(
    *,
    provider: str,
    parsed: SplitResult,
    pinned_address: str,
    method: str,
    params: dict[str, Any] | None,
    json_body: Any,
    api_key: str | None,
    total_timeout_seconds: float,
    connection_factory: Callable[..., _PinnedHTTPSConnection] = _PinnedHTTPSConnection,
) -> dict[str, Any]:
    allowed_params = {
        "virustotal": set(),
        "threatfox": set(),
        "abuseipdb": {"ipAddress", "maxAgeInDays", "verbose"},
        "shodan": {"key"},
        "ipinfo": {"token"},
        "ipinfo_batch": {"token"},
    }[provider]
    query_params = dict(params or {})
    if set(query_params) - allowed_params:
        raise ProviderRequestError("provider request parameters are not approved")
    if provider in {"threatfox", "ipinfo_batch"} and method != "POST":
        raise ProviderRequestError("provider request method is not approved")
    if provider == "ipinfo_batch":
        if not isinstance(json_body, list) or not 1 <= len(json_body) <= MAX_IPINFO_BATCH_ITEMS:
            raise ProviderRequestError("provider batch request is invalid")
        if any(not isinstance(value, str) or not _is_safe_public_ip(_normalize_ip(value)) for value in json_body):
            raise ProviderRequestError("provider batch accepts public IP addresses only")
    elif provider == "threatfox":
        if method != "POST" or not isinstance(json_body, dict) or set(json_body) != {"query", "search_term"}:
            raise ProviderRequestError("provider request method or body is not approved")
        if json_body.get("query") != "search_ioc" or not isinstance(json_body.get("search_term"), str):
            raise ProviderRequestError("provider request body is not approved")
    elif method != "GET" or json_body is not None:
        raise ProviderRequestError("provider request method is not approved")

    if api_key:
        if not isinstance(api_key, str) or len(api_key) > 4096 or "\r" in api_key or "\n" in api_key:
            raise ProviderRequestError("provider credential is invalid")
        if provider == "virustotal":
            credential_header = ("x-apikey", api_key)
        elif provider == "abuseipdb":
            credential_header = ("Key", api_key)
        elif provider == "shodan":
            if "key" in query_params:
                raise ProviderRequestError("provider credential was specified more than once")
            query_params["key"] = api_key
            credential_header = None
        elif provider == "threatfox":
            credential_header = ("Auth-Key", api_key)
        elif provider in {"ipinfo", "ipinfo_batch"}:
            if "token" in query_params:
                raise ProviderRequestError("provider credential was specified more than once")
            query_params["token"] = api_key
            credential_header = None
        else:
            raise ProviderRequestError("provider does not accept API credentials")
    else:
        credential_header = None
        if provider == "threatfox":
            raise ProviderRequestError("provider credential is missing")

    target = parsed.path
    if query_params:
        target += "?" + urlencode(query_params)
    if len(target.encode("ascii", errors="strict")) > MAX_REQUEST_BYTES:
        raise ProviderRequestError("provider request exceeded the size limit")
    body = None
    if json_body is not None:
        body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise ProviderRequestError("provider request exceeded the size limit")

    headers = {"Accept": "application/json", "User-Agent": "SentinelAI-OS"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if credential_header is not None:
        headers[credential_header[0]] = credential_header[1]

    deadline = time.monotonic() + total_timeout_seconds
    connection = connection_factory(
        parsed.hostname,
        pinned_address,
        timeout=min(CONNECT_TIMEOUT_SECONDS, total_timeout_seconds),
    )
    try:
        connection.connect()
        if connection.sock is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderRequestError("provider request timed out")
            connection.sock.settimeout(remaining)
        connection.request(method, target, body=body, headers=headers)
        if connection.sock is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderRequestError("provider request timed out")
            connection.sock.settimeout(remaining)
        response = connection.getresponse()
        return _read_json_response(response, connection, deadline)
    except ProviderRequestError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as exc:
        raise ProviderRequestError("provider connection failed or timed out") from exc
    finally:
        connection.close()


async def safe_reputation_request(
    provider: str,
    url: str,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    api_key: str | None = None,
    resolver: Callable[..., Any] | None = None,
    connection_factory: Callable[..., _PinnedHTTPSConnection] = _PinnedHTTPSConnection,
    total_timeout_seconds: float = TOTAL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    method = method.upper()
    if method not in {"GET", "POST"}:
        raise ProviderRequestError("provider request method is not approved")
    # Validate batch targets before DNS so private or malformed addresses cause
    # no provider request and cannot use this helper as an address oracle.
    if provider == "ipinfo_batch":
        if not isinstance(json_body, list) or not 1 <= len(json_body) <= MAX_IPINFO_BATCH_ITEMS:
            raise ProviderRequestError("provider batch request is invalid")
        if any(not isinstance(value, str) or not _is_safe_public_ip(_normalize_ip(value)) for value in json_body):
            raise ProviderRequestError("provider batch accepts public IP addresses only")
    try:
        async def perform() -> dict[str, Any]:
            parsed = validate_provider_url(provider, url)
            pinned_address = await resolve_public_address(
                parsed.hostname,
                443,
                resolver=resolver,
                timeout_seconds=min(DNS_TIMEOUT_SECONDS, total_timeout_seconds),
            )
            return await asyncio.to_thread(
                _request_once,
                provider=provider,
                parsed=parsed,
                pinned_address=pinned_address,
                method=method,
                params=params,
                json_body=json_body,
                api_key=api_key,
                total_timeout_seconds=total_timeout_seconds,
                connection_factory=connection_factory,
            )

        return await asyncio.wait_for(perform(), timeout=total_timeout_seconds)
    except asyncio.TimeoutError as exc:
        raise ProviderRequestError("provider request timed out") from exc
