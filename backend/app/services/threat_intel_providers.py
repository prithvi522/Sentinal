"""Explicit, administrator-authorized Feature 10 provider lookups.

The module never accepts a provider URL or raw indicator from an API caller.
Each request uses a canonical vendor endpoint, one approved local IOC ID, and
the existing pinned HTTPS helper. Provider response snapshots are minimized.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.threat_intelligence_ioc import (
    ThreatIntelFeed, ThreatIntelIoc, ThreatIntelIocProvenance, ThreatIntelProviderLookup,
    ThreatIntelProviderRateWindow,
)
from app.schemas.threat_intelligence_ioc import ThreatIntelConfigurationPayload
from app.services.safe_external_http import ProviderRequestError, safe_reputation_request
from app.services.threat_intel_ioc_parsing import normalize_ioc


_PROVIDERS = ("threatfox", "virustotal", "abuseipdb", "shodan")
_CREDENTIALS = {
    "threatfox": "threatfox_api_key",
    "virustotal": "virustotal_api_key",
    "abuseipdb": "abuseipdb_api_key",
    "shodan": "shodan_api_key",
}
_CACHE_SECONDS = 300
_CIRCUIT_FAILURE_LIMIT = 3
_CIRCUIT_SECONDS = 60
_LOCAL_SUFFIXES = {"local", "internal", "localhost", "test", "invalid", "example", "home.arpa"}


class ProviderLookupError(RuntimeError):
    def __init__(self, state: str, code: str, message: str):
        super().__init__(message)
        self.state = state
        self.code = code


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _public_indicator(ioc_type: str, value: str) -> bool:
    if ioc_type in {"IPV4", "IPV6"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return bool(address.is_global and not address.is_private and not address.is_loopback
                    and not address.is_link_local and not address.is_multicast
                    and not address.is_reserved and not address.is_unspecified)
    if ioc_type == "DOMAIN":
        try:
            kind, normalized = normalize_ioc("DOMAIN", value)
        except ValueError:
            return False
        labels = normalized.split(".")
        return bool(kind == "DOMAIN" and len(labels) >= 2 and labels[-1] not in _LOCAL_SUFFIXES
                    and not normalized.endswith(".arpa"))
    # File hashes can be explicitly authorized, public IP ranges and full URLs
    # cannot: CIDRs identify networks and URLs can contain sensitive paths.
    return ioc_type in {"MD5", "SHA1", "SHA256"}


def _provider_supports(provider: str, ioc_type: str) -> bool:
    supported = {
        "threatfox": {"IPV4", "IPV6", "DOMAIN", "MD5", "SHA1", "SHA256"},
        "virustotal": {"IPV4", "IPV6", "DOMAIN", "MD5", "SHA1", "SHA256"},
        "abuseipdb": {"IPV4", "IPV6"},
        "shodan": {"IPV4", "IPV6"},
    }
    return ioc_type in supported.get(provider, set())


def _credential(provider: str) -> str | None:
    return getattr(settings, _CREDENTIALS[provider], None)


def _error_state(exc: Exception) -> tuple[str, str]:
    message = str(exc) if isinstance(exc, ProviderRequestError) else ""
    status_match = re.search(r"HTTP (\d{3})", message)
    status = int(status_match.group(1)) if status_match else None
    if status in {401, 403}:
        return "AUTHENTICATION_FAILED", "PROVIDER_AUTHENTICATION_FAILED"
    if status == 429:
        return "RATE_LIMITED", "PROVIDER_RATE_LIMITED"
    if "invalid JSON" in message or "unsupported content type" in message or "unsupported JSON shape" in message:
        return "RESPONSE_INVALID", "PROVIDER_RESPONSE_INVALID"
    if "timed out" in message or "connection failed" in message or isinstance(exc, TimeoutError):
        return "TEMPORARILY_UNAVAILABLE", "PROVIDER_TEMPORARILY_UNAVAILABLE"
    return "ERROR", "PROVIDER_REQUEST_FAILED"


def _sanitize_response(provider: str, payload: dict[str, Any]) -> dict[str, Any]:
    if provider == "virustotal":
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if not isinstance(attributes, dict) or (stats is not None and not isinstance(stats, dict)):
            raise ValueError("VirusTotal response does not match the supported report schema")
        clean_stats = {str(key): value for key, value in (stats or {}).items()
                       if isinstance(key, str) and isinstance(value, int) and not isinstance(value, bool) and value >= 0}
        return {"provider_record_available": True, "last_analysis_stats": clean_stats,
                "reputation": attributes.get("reputation") if isinstance(attributes.get("reputation"), int) else None,
                "last_analysis_date": attributes.get("last_analysis_date") if isinstance(attributes.get("last_analysis_date"), int) else None}
    if provider == "threatfox":
        query_status = payload.get("query_status")
        data = payload.get("data", [])
        if not isinstance(query_status, str) or not isinstance(data, (list, dict, type(None))):
            raise ValueError("ThreatFox response does not match the supported report schema")
        rows = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        selected = []
        for row in rows[:50]:
            if isinstance(row, dict):
                selected.append({key: row[key] for key in (
                    "id", "threat_type", "threat_type_desc", "malware_printable", "first_seen", "last_seen", "confidence_level",
                ) if key in row and isinstance(row[key], (str, int, float, bool, type(None)))})
        return {"query_status": query_status, "match_count": len(rows), "records": selected}
    if provider == "abuseipdb":
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ValueError("AbuseIPDB response does not contain a data object")
        score = data.get("abuseConfidenceScore")
        if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100:
            raise ValueError("AbuseIPDB response score is invalid")
        return {"abuse_confidence_score": score, "is_public": data.get("isPublic") if isinstance(data.get("isPublic"), bool) else None,
                "total_reports": data.get("totalReports") if isinstance(data.get("totalReports"), int) else None,
                "last_reported_at": data.get("lastReportedAt") if isinstance(data.get("lastReportedAt"), str) else None,
                "usage_type": data.get("usageType") if isinstance(data.get("usageType"), str) else None}
    if provider == "shodan":
        if not isinstance(payload, dict) or not any(key in payload for key in ("ip_str", "ports", "last_update", "asn", "country_name")):
            raise ValueError("Shodan response does not match the supported host report schema")
        ports = payload.get("ports")
        if ports is not None and (not isinstance(ports, list) or any(not isinstance(port, int) for port in ports)):
            raise ValueError("Shodan response ports field is invalid")
        return {"asn": payload.get("asn") if isinstance(payload.get("asn"), str) else None,
                "country_name": payload.get("country_name") if isinstance(payload.get("country_name"), str) else None,
                "last_update": payload.get("last_update") if isinstance(payload.get("last_update"), str) else None,
                "ports": sorted(set(ports or []))[:256]}
    raise ValueError("Unsupported provider")


class ThreatIntelProviderService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._circuit_open_until: dict[str, float] = {}

    @staticmethod
    def status(db: Session, configuration: ThreatIntelConfigurationPayload | None,
               *, include_policy: bool = False) -> dict[str, Any]:
        selected = set(configuration.external_provider_allowlist) if configuration else set()
        enabled = bool(configuration and configuration.external_enrichment_enabled)
        latest: dict[str, ThreatIntelProviderLookup] = {}
        rows = db.query(ThreatIntelProviderLookup).order_by(ThreatIntelProviderLookup.requested_at.desc()).limit(100).all()
        for row in rows:
            latest.setdefault(row.provider, row)
        result = {}
        for provider in _PROVIDERS:
            configured = bool(_credential(provider))
            if not enabled or provider not in selected or not configured:
                state = "NOT_CONFIGURED"
            elif provider not in latest:
                state = "ACCESS_NOT_TESTED"
            else:
                state = latest[provider].state
            last = latest.get(provider)
            result[provider] = {"state": state,
                                "last_verified_at": last.completed_at.isoformat() + "Z" if last and last.state == "AVAILABLE" and last.completed_at else None}
            if include_policy:
                result[provider].update({"credential_configured": configured,
                                         "explicitly_allowlisted": bool(enabled and provider in selected),
                                         "last_error_code": last.error_code if last and last.state != "AVAILABLE" else None})
        response = {"providers": result}
        if include_policy:
            response.update({"policy_enabled": enabled,
                             "allowlisted_ioc_count": len(configuration.external_ioc_allowlist) if configuration else 0,
                             "requests_per_minute": configuration.external_requests_per_minute if configuration else 0})
        return response

    @staticmethod
    def _database_utc_now(db: Session) -> datetime:
        value = db.execute(select(func.current_timestamp())).scalar_one()
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
        if not isinstance(value, datetime):
            raise RuntimeError("Database did not return a timestamp for the provider rate window.")
        if value.tzinfo is None:
            # SQLite CURRENT_TIMESTAMP is UTC without an offset. PostgreSQL
            # returns an aware value and is normalized explicitly below.
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    @classmethod
    def _take_rate_slot(cls, db: Session, provider: str, requests_per_minute: int) -> None:
        """Atomically claim one shared provider-account slot in a UTC minute."""
        if requests_per_minute <= 0:
            raise ProviderLookupError("NOT_CONFIGURED", "RATE_LIMIT_NOT_CONFIGURED", "A positive administrator-configured provider rate is required.")
        if db.bind is None or db.bind.dialect.name not in {"sqlite", "postgresql"}:
            raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_STATE_UNSUPPORTED", "Shared provider rate limiting is unavailable for this database backend.")

        # Do not carry the read transaction that preceded the lookup into the
        # limiter update. Each conditional UPDATE is the cross-worker atomic
        # decision; no Python lock participates in the cap.
        try:
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_STATE_UNAVAILABLE", "Shared provider rate state is unavailable; lookup was not sent.") from exc

        deadline = time.monotonic() + 2.0
        attempt = 0
        while True:
            try:
                now = cls._database_utc_now(db)
                cutoff = now - timedelta(seconds=60)
                table = ThreatIntelProviderRateWindow
                current = db.execute(update(table).where(
                    table.provider == provider,
                    table.window_started_at > cutoff,
                    table.request_count < requests_per_minute,
                ).values(request_count=table.request_count + 1, updated_at=now))
                if current.rowcount == 1:
                    db.commit()
                    return
                expired = db.execute(update(table).where(
                    table.provider == provider,
                    table.window_started_at <= cutoff,
                ).values(window_started_at=now, request_count=1, updated_at=now))
                if expired.rowcount == 1:
                    db.commit()
                    return
                bucket = db.get(table, provider)
                db.rollback()
                if bucket is None:
                    raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_STATE_MISSING", "Shared provider rate state is missing; lookup was not sent.")
                raise ProviderLookupError("RATE_LIMITED", "PROVIDER_RATE_LIMIT", "Administrator-configured provider request rate was reached.")
            except ProviderLookupError:
                raise
            except (OperationalError, DBAPIError) as exc:
                db.rollback()
                text = str(exc).lower()
                transient = any(marker in text for marker in ("locked", "busy", "deadlock", "serialization", "could not serialize"))
                attempt += 1
                if transient and attempt < 4 and time.monotonic() < deadline:
                    time.sleep(min(0.025 * (2 ** (attempt - 1)), max(0, deadline - time.monotonic())))
                    continue
                raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_STATE_UNAVAILABLE", "Shared provider rate state is unavailable; lookup was not sent.") from exc
            except SQLAlchemyError as exc:
                db.rollback()
                raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_STATE_UNAVAILABLE", "Shared provider rate state is unavailable; lookup was not sent.") from exc

    def _record_failure(self, provider: str) -> None:
        now = time.monotonic()
        with self._lock:
            failures = self._failures[provider]
            while failures and now - failures[0] > _CIRCUIT_SECONDS:
                failures.popleft()
            failures.append(now)
            if len(failures) >= _CIRCUIT_FAILURE_LIMIT:
                self._circuit_open_until[provider] = now + _CIRCUIT_SECONDS

    async def lookup(self, db: Session, *, provider: str, ioc_id: str, requested_by: str,
                     configuration: ThreatIntelConfigurationPayload) -> dict[str, Any]:
        if provider not in _PROVIDERS:
            raise ProviderLookupError("ERROR", "UNSUPPORTED_PROVIDER", "Provider is not supported.")
        if not configuration.external_enrichment_enabled or provider not in configuration.external_provider_allowlist:
            raise ProviderLookupError("NOT_CONFIGURED", "PROVIDER_NOT_ALLOWLISTED", "Administrator policy does not allow this provider.")
        if ioc_id not in configuration.external_ioc_allowlist:
            raise ProviderLookupError("NOT_CONFIGURED", "IOC_NOT_ALLOWLISTED", "This IOC is not on the administrator external enrichment allowlist.")
        key = _credential(provider)
        if not key:
            raise ProviderLookupError("NOT_CONFIGURED", "PROVIDER_CREDENTIAL_MISSING", "Provider credentials are not configured on the server.")
        ioc = db.get(ThreatIntelIoc, ioc_id)
        if ioc is None:
            raise ProviderLookupError("ERROR", "IOC_NOT_FOUND", "IOC was not found.")
        now = _now()
        active = db.query(ThreatIntelIocProvenance.provenance_id).join(
            ThreatIntelFeed, ThreatIntelFeed.feed_id == ThreatIntelIocProvenance.feed_id,
        ).filter(ThreatIntelIocProvenance.ioc_id == ioc_id,
                 ThreatIntelIocProvenance.validity_status == "VALID",
                 ThreatIntelFeed.state == "APPROVED", ThreatIntelFeed.enabled.is_(True),
                 (ThreatIntelIocProvenance.expires_at.is_(None) | (ThreatIntelIocProvenance.expires_at > now))).first()
        if active is None:
            raise ProviderLookupError("ERROR", "IOC_NOT_ACTIVE", "External enrichment requires an approved, enabled, unexpired IOC.")
        if not _provider_supports(provider, ioc.ioc_type):
            raise ProviderLookupError("ERROR", "IOC_TYPE_UNSUPPORTED", "This provider does not support the IOC type.")
        if not _public_indicator(ioc.ioc_type, ioc.normalized_value):
            raise ProviderLookupError("ERROR", "INDICATOR_NOT_PUBLIC", "Only explicitly allowlisted public IPs, public domains and file hashes can be sent.")

        cached = db.query(ThreatIntelProviderLookup).filter(
            ThreatIntelProviderLookup.ioc_id == ioc_id,
            ThreatIntelProviderLookup.provider == provider,
            ThreatIntelProviderLookup.state == "AVAILABLE",
            ThreatIntelProviderLookup.requested_at >= now - timedelta(seconds=_CACHE_SECONDS),
        ).order_by(ThreatIntelProviderLookup.requested_at.desc()).first()
        if cached:
            row = ThreatIntelProviderLookup(
                lookup_id=uuid.uuid4().hex, ioc_id=ioc_id, provider=provider, state="AVAILABLE",
                requested_by=requested_by, requested_at=now, completed_at=now, from_cache=True,
                response_summary=cached.response_summary, response_sha256=cached.response_sha256,
            )
            db.add(row)
            db.commit()
            return self._public(row)

        now = _now()
        monotonic_now = time.monotonic()
        with self._lock:
            if self._circuit_open_until.get(provider, 0) > monotonic_now:
                exc = ProviderLookupError("TEMPORARILY_UNAVAILABLE", "CIRCUIT_OPEN", "Provider circuit breaker is open after repeated failures.")
            else:
                exc = None
        try:
            if exc:
                raise exc
            self._take_rate_slot(db, provider, configuration.external_requests_per_minute)
        except ProviderLookupError as exc:
            try:
                row = self._audit_failure(db, provider, ioc_id, requested_by, exc.state, exc.code)
            except SQLAlchemyError:
                # Failing to persist the denial must never permit egress.
                raise ProviderLookupError("TEMPORARILY_UNAVAILABLE", "RATE_AUDIT_UNAVAILABLE", "Provider rate or audit storage is unavailable; lookup was not sent.") from None
            raise ProviderLookupError(exc.state, exc.code, f"{exc}. Lookup {row.lookup_id} was audited.") from exc

        try:
            try:
                payload = await self._request(provider, ioc.ioc_type, ioc.normalized_value, key)
            except ProviderRequestError as exc:
                # Read-only lookups are idempotent. Retry once only for a
                # bounded connection/timeout failure, never for 4xx responses.
                if "connection failed or timed out" not in str(exc):
                    raise
                # A retry is a second actual provider request, so it claims a
                # second shared slot before another external call is attempted.
                self._take_rate_slot(db, provider, configuration.external_requests_per_minute)
                payload = await self._request(provider, ioc.ioc_type, ioc.normalized_value, key)
            summary = _sanitize_response(provider, payload)
        except Exception as exc:
            if isinstance(exc, ProviderLookupError):
                state, code = exc.state, exc.code
            elif isinstance(exc, ValueError):
                state, code = "RESPONSE_INVALID", "PROVIDER_RESPONSE_INVALID"
            else:
                state, code = _error_state(exc)
            self._record_failure(provider)
            row = self._audit_failure(db, provider, ioc_id, requested_by, state, code)
            raise ProviderLookupError(state, code, f"Provider lookup failed safely. Lookup {row.lookup_id} was audited.") from None

        with self._lock:
            self._failures[provider].clear()
            self._circuit_open_until.pop(provider, None)
        digest = hashlib.sha256(json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        row = ThreatIntelProviderLookup(
            lookup_id=uuid.uuid4().hex, ioc_id=ioc_id, provider=provider, state="AVAILABLE",
            requested_by=requested_by, requested_at=now, completed_at=_now(), from_cache=False,
            response_summary=summary, response_sha256=digest,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return self._public(row)

    async def _request(self, provider: str, ioc_type: str, value: str, key: str) -> dict[str, Any]:
        if provider == "virustotal":
            path_type = "ip_addresses" if ioc_type in {"IPV4", "IPV6"} else "domains" if ioc_type == "DOMAIN" else "files"
            encoded_value = quote(value, safe=":" if ioc_type == "IPV6" else "")
            url = f"https://www.virustotal.com/api/v3/{path_type}/{encoded_value}"
            return await safe_reputation_request(provider, url, api_key=key)
        if provider == "threatfox":
            return await safe_reputation_request(
                provider, "https://threatfox-api.abuse.ch/api/v1/", method="POST",
                json_body={"query": "search_ioc", "search_term": value}, api_key=key,
            )
        if provider == "abuseipdb":
            return await safe_reputation_request(
                provider, "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": value, "maxAgeInDays": 90}, api_key=key,
            )
        return await safe_reputation_request(provider, f"https://api.shodan.io/shodan/host/{quote(value, safe=':.')}", api_key=key)

    @staticmethod
    def _audit_failure(db: Session, provider: str, ioc_id: str, requested_by: str,
                       state: str, code: str) -> ThreatIntelProviderLookup:
        now = _now()
        row = ThreatIntelProviderLookup(
            lookup_id=uuid.uuid4().hex, ioc_id=ioc_id, provider=provider, state=state,
            requested_by=requested_by, requested_at=now, completed_at=now,
            response_summary=None, response_sha256=None, error_code=code,
        )
        db.add(row)
        db.commit()
        return row

    @staticmethod
    def _public(row: ThreatIntelProviderLookup) -> dict[str, Any]:
        return {"lookup_id": row.lookup_id, "ioc_id": row.ioc_id, "provider": row.provider,
                "state": row.state, "requested_at": row.requested_at.isoformat() + "Z",
                "completed_at": row.completed_at.isoformat() + "Z" if row.completed_at else None,
                "from_cache": row.from_cache, "response": row.response_summary,
                "response_sha256": row.response_sha256, "error_code": row.error_code,
                "interpretation": "Provider output is source metadata, not a SentinelAI detection or calibrated probability."}

    @staticmethod
    def history(db: Session, limit: int = 50) -> list[dict[str, Any]]:
        rows = db.query(ThreatIntelProviderLookup).order_by(
            ThreatIntelProviderLookup.requested_at.desc(), ThreatIntelProviderLookup.lookup_id.desc(),
        ).limit(limit).all()
        return [ThreatIntelProviderService._public(row) for row in rows]


threat_intel_providers = ThreatIntelProviderService()
