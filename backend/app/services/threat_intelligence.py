from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from dataclasses import dataclass

from app.core.config import settings
from app.services.safe_external_http import ProviderRequestError, safe_reputation_request

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntelResult:
    ip: str
    malicious: bool | None
    threat_reputation_score: int | None
    indicators: list[str]
    asn: str | None
    country: str | None
    is_tor: bool | None
    is_proxy: bool | None
    is_vpn: bool | None
    sources: dict

    def as_dict(self) -> dict:
        return {
            "ip": self.ip,
            "malicious": self.malicious,
            "threat_reputation_score": self.threat_reputation_score,
            "indicators": self.indicators,
            "asn": self.asn,
            "country": self.country,
            "is_tor": self.is_tor,
            "is_proxy": self.is_proxy,
            "is_vpn": self.is_vpn,
            "sources": self.sources,
        }


class ThreatIntelligence:
    _ip_cache: dict[str, tuple[float, dict]] = {}
    _indicator_cache: dict[str, tuple[float, dict]] = {}
    _ip_cache_ttl_seconds = 300

    @staticmethod
    def _threatfox_endpoint() -> str | None:
        return "https://threatfox-api.abuse.ch/api/v1/" if settings.threatfox_api_key else None

    @staticmethod
    def _parse_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        try:
            return ipaddress.ip_address(ip)
        except ValueError:
            return None

    @staticmethod
    def _can_use_external_reputation(ip: str) -> bool:
        parsed = ThreatIntelligence._parse_ip(ip)
        return bool(parsed and parsed.is_global)

    @staticmethod
    def _provider_for_sources(sources: dict, upstream_configured: bool) -> str:
        upstream_sources = {
            name: payload
            for name, payload in sources.items()
            if name in {"virustotal", "threatfox", "abuseipdb", "shodan"} and payload is not None
        }
        return "enriched" if upstream_sources else "unavailable"

    @staticmethod
    def _basic_ip_profile(ip: str, user_agent: str | None = None) -> ThreatIntelResult:
        return ThreatIntelResult(
            ip=ip,
            malicious=None,
            threat_reputation_score=None,
            indicators=[],
            asn=None,
            country=None,
            is_tor=None,
            is_proxy=None,
            is_vpn=None,
            sources={},
        )

    @staticmethod
    def _safe_domain_path(indicator: str) -> str:
        """Encode a DNS name as a path segment and reject URL/path syntax."""
        try:
            domain = indicator.rstrip(".").encode("idna").decode("ascii").lower()
        except (AttributeError, UnicodeError) as exc:
            raise ProviderRequestError("domain indicator is invalid") from exc
        if not domain or len(domain) > 253:
            raise ProviderRequestError("domain indicator is invalid")
        labels = domain.split(".")
        if any(
            not label
            or len(label) > 63
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
            for label in labels
        ):
            raise ProviderRequestError("domain indicator is invalid")
        return domain

    @staticmethod
    def _safe_provider_error(exc: Exception) -> str:
        # ProviderRequestError contains only fixed local validation/status text.
        # Other exceptions can contain response bodies, URLs, or request headers.
        return str(exc) if isinstance(exc, ProviderRequestError) else "provider request failed"

    @staticmethod
    def _log_provider_failure(provider: str, exc: Exception) -> None:
        # Never log indicators, URLs, response bodies, exception strings, or keys.
        logger.warning("%s reputation lookup unavailable (%s)", provider, type(exc).__name__)

    @staticmethod
    def _set_provider_status(sources: dict, failures: dict[str, str], configured: bool) -> None:
        if failures:
            sources["status"] = {"providers": failures}
        elif not any(name in sources for name in ("virustotal", "threatfox", "abuseipdb", "shodan")):
            sources["status"] = {
                "reason": "Configured provider status could not be verified; no provider response was received."
                if configured
                else "No threat intelligence provider is configured."
            }

    @staticmethod
    async def enrich_ip(ip: str, user_agent: str | None = None, *, allow_external: bool = False) -> dict:
        cache_key = f"{ip}|{user_agent or ''}|external={allow_external}"
        cached = ThreatIntelligence._ip_cache.get(cache_key)
        now = time.monotonic()
        if cached and now - cached[0] < ThreatIntelligence._ip_cache_ttl_seconds:
            cached[1].setdefault(
                "provider",
                ThreatIntelligence._provider_for_sources(
                    cached[1].get("sources", {}),
                    bool(settings.virustotal_api_key or settings.abuseipdb_api_key or settings.shodan_api_key or ThreatIntelligence._threatfox_endpoint()),
                ),
            )
            return cached[1]

        result = ThreatIntelligence._basic_ip_profile(ip, user_agent=user_agent)
        sources = result.sources
        if not allow_external:
            sources["status"] = {"reason": "External lookups require an explicit administrator-approved Feature 10 IOC request."}
            payload = result.as_dict()
            payload["provider"] = "unavailable"
            payload["provider_reason"] = sources["status"]["reason"]
            return payload
        threatfox_endpoint = ThreatIntelligence._threatfox_endpoint()
        upstream_configured = bool(
            settings.virustotal_api_key or settings.abuseipdb_api_key or settings.shodan_api_key or threatfox_endpoint
        )

        if not ThreatIntelligence._can_use_external_reputation(ip):
            result.sources["status"] = {
                "reason": "External reputation lookup was skipped because the IP is invalid or non-global."
            }
            payload = result.as_dict()
            payload["provider"] = "unavailable"
            payload["provider_reason"] = "No verified reputation result is available for this IP."
            ThreatIntelligence._ip_cache[cache_key] = (now, payload)
            return payload

        failures: dict[str, str] = {}

        async def lookup(provider: str, url: str, **kwargs) -> dict | None:
            try:
                return await safe_reputation_request(provider, url, **kwargs)
            except Exception as exc:
                failures[provider] = ThreatIntelligence._safe_provider_error(exc)
                ThreatIntelligence._log_provider_failure(provider, exc)
                return None

        async def enrich_sources() -> None:
            if settings.virustotal_api_key:
                payload = await lookup(
                    "virustotal",
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    api_key=settings.virustotal_api_key,
                )
                if payload is not None:
                    attributes = payload.get("data", {}).get("attributes", {})
                    if isinstance(attributes, dict):
                        sources["virustotal"] = attributes
                        analysis_stats = attributes.get("last_analysis_stats", {})
                        malicious_count = int(analysis_stats.get("malicious", 0) or 0) if isinstance(analysis_stats, dict) else 0
                        result.threat_reputation_score = min(100, malicious_count * 20)
                        result.malicious = malicious_count > 0

            if threatfox_endpoint:
                payload = await lookup(
                    "threatfox",
                    threatfox_endpoint,
                    method="POST",
                    json_body={"query": "search_ioc", "search_term": ip},
                    api_key=settings.threatfox_api_key,
                )
                if payload is not None:
                    sources["threatfox"] = payload
                    matches = payload.get("data", []) if isinstance(payload.get("data"), list) else payload.get("data") or []
                    if matches:
                        result.threat_reputation_score = max(result.threat_reputation_score or 0, 60)
                        result.malicious = True
                        result.indicators.append("threatfox_ioc_match")

            if settings.abuseipdb_api_key:
                payload = await lookup(
                    "abuseipdb",
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"},
                    api_key=settings.abuseipdb_api_key,
                )
                if payload is not None:
                    data = payload.get("data", {})
                    if isinstance(data, dict):
                        sources["abuseipdb"] = data
                        abuse_score = int(float(data.get("abuseConfidenceScore", 0)))
                        result.threat_reputation_score = max(result.threat_reputation_score or 0, abuse_score)
                        result.malicious = abuse_score >= 50 or result.malicious is True

            if settings.shodan_api_key:
                payload = await lookup(
                    "shodan",
                    f"https://api.shodan.io/shodan/host/{ip}",
                    api_key=settings.shodan_api_key,
                )
                if payload is not None:
                    sources["shodan"] = payload
                    result.asn = payload.get("asn", result.asn)
                    result.country = payload.get("country_name", result.country)
                    # Shodan host data supplies observed ASN/location metadata, not a reputation score.

        try:
            await asyncio.wait_for(enrich_sources(), timeout=5.0)
        except TimeoutError:
            failures.setdefault("request", "provider enrichment timed out")
            logger.warning("Threat intelligence enrichment timed out")

        ThreatIntelligence._set_provider_status(sources, failures, upstream_configured)
        payload = result.as_dict()
        payload["provider"] = ThreatIntelligence._provider_for_sources(sources, upstream_configured)
        if payload["provider"] == "unavailable":
            status = sources.get("status", {})
            provider_failures = status.get("providers", {}) if isinstance(status, dict) else {}
            payload["provider_reason"] = status.get("reason") or next(
                iter(provider_failures.values()),
                "Configured provider status could not be verified; no provider response was received.",
            )
        ThreatIntelligence._ip_cache[cache_key] = (time.monotonic(), payload)
        return payload

    @staticmethod
    async def analyze_indicator(indicator: str, kind: str = "ip", user_agent: str | None = None,
                                *, allow_external: bool = False) -> dict:
        if kind == "ip":
            return await ThreatIntelligence.enrich_ip(indicator, user_agent=user_agent, allow_external=allow_external)

        if not allow_external:
            return {"indicator": indicator, "kind": kind, "malicious": None,
                    "threat_reputation_score": None, "indicators": [], "sources": {"status": {
                        "reason": "External lookups require an explicit administrator-approved Feature 10 IOC request."}},
                    "provider": "unavailable", "provider_reason": "External lookup was not requested."}

        cache_key = f"{kind}|{indicator}|{user_agent or ''}|external={allow_external}"
        cached = ThreatIntelligence._indicator_cache.get(cache_key)
        now = time.monotonic()
        if cached and now - cached[0] < ThreatIntelligence._ip_cache_ttl_seconds:
            return cached[1]

        score: int | None = None
        indicators: list[str] = []
        sources: dict = {}
        failures: dict[str, str] = {}
        threatfox_endpoint = ThreatIntelligence._threatfox_endpoint()
        upstream_configured = bool(settings.virustotal_api_key or threatfox_endpoint)

        async def lookup(provider: str, url: str, **kwargs) -> dict | None:
            try:
                return await safe_reputation_request(provider, url, **kwargs)
            except Exception as exc:
                failures[provider] = ThreatIntelligence._safe_provider_error(exc)
                ThreatIntelligence._log_provider_failure(provider, exc)
                return None

        async def analyze() -> None:
            nonlocal score
            if kind == "domain" and settings.virustotal_api_key:
                try:
                    safe_domain = ThreatIntelligence._safe_domain_path(indicator)
                    url = f"https://www.virustotal.com/api/v3/domains/{safe_domain}"
                except ProviderRequestError as exc:
                    failures["virustotal"] = ThreatIntelligence._safe_provider_error(exc)
                else:
                    payload = await lookup("virustotal", url, api_key=settings.virustotal_api_key)
                    if payload is not None:
                        attributes = payload.get("data", {}).get("attributes", {})
                        if isinstance(attributes, dict):
                            sources["virustotal"] = attributes
                            stats = attributes.get("last_analysis_stats", {})
                            stats = stats if isinstance(stats, dict) else {}
                            malicious_count = int(stats.get("malicious", 0) or 0)
                            suspicious_count = int(stats.get("suspicious", 0) or 0)
                            total = sum(int(value or 0) for value in stats.values())
                            source_score = round(100 * (malicious_count + suspicious_count) / total) if total else None
                            score = max(score or 0, source_score) if source_score is not None else score
                            if malicious_count or suspicious_count:
                                indicators.append("virustotal_domain_detection")

            if threatfox_endpoint:
                payload = await lookup(
                    "threatfox",
                    threatfox_endpoint,
                    method="POST",
                    json_body={"query": "search_ioc", "search_term": indicator},
                    api_key=settings.threatfox_api_key,
                )
                if payload is not None:
                    sources["threatfox"] = payload
                    matches = payload.get("data") if isinstance(payload, dict) else None
                    if matches:
                        score = max(score or 0, 65)
                        indicators.append("threatfox_match")

        try:
            await asyncio.wait_for(analyze(), timeout=5.0)
        except TimeoutError:
            failures.setdefault("request", "provider enrichment timed out")
            logger.warning("Threat intelligence indicator enrichment timed out")

        provider = ThreatIntelligence._provider_for_sources(sources, upstream_configured)
        ThreatIntelligence._set_provider_status(sources, failures, upstream_configured)
        payload = {
            "indicator": indicator,
            "kind": kind,
            "malicious": score >= 50 if score is not None else None,
            "threat_reputation_score": min(100, score) if score is not None else None,
            "indicators": indicators,
            "asn": None,
            "country": None,
            "is_tor": None,
            "is_proxy": None,
            "is_vpn": None,
            "sources": sources,
            "provider": provider,
            "provider_reason": (
                sources.get("status", {}).get("reason")
                or next(iter(sources.get("status", {}).get("providers", {}).values()), None)
            ),
        }
        ThreatIntelligence._indicator_cache[cache_key] = (time.monotonic(), payload)
        return payload
