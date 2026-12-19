"""Bounded public-IP geolocation for the persisted Threat Map.

Local GeoLite2 City is preferred. IPinfo Core is a fallback only when an
administrator configures its server-side token. No IP is sent to a provider
unless it is globally routable and absent from the local result/cache.
"""
from __future__ import annotations

import asyncio
import ipaddress
import math
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from app.core.config import settings
from app.services.safe_external_http import MAX_IPINFO_BATCH_ITEMS, ProviderRequestError, safe_reputation_request


_POSITIVE_TTL_DEFAULT = 7 * 24 * 60 * 60
_NEGATIVE_TTL_DEFAULT = 60 * 60
_CACHE_CAPACITY_DEFAULT = 10000


def is_public_ip(value: Any) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except (TypeError, ValueError):
        return False
    return bool(
        address.is_global and not address.is_private and not address.is_loopback
        and not address.is_link_local and not address.is_multicast
        and not address.is_reserved and not address.is_unspecified
    )


def _bounded_config(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        numeric = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(minimum, min(numeric, maximum))


def _nonempty(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:255]


def _finite_coordinate(value: Any, minimum: float, maximum: float) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and minimum <= number <= maximum else None


def _unknown_location(ip: str, reason: str, provider: str | None = None) -> dict[str, Any]:
    return {
        "location_ip": ip,
        "status": "UNKNOWN",
        "reason": reason,
        "city": None,
        "region": None,
        "country": None,
        "country_code": None,
        "latitude": None,
        "longitude": None,
        "precision": "UNKNOWN",
        "accuracy": "UNKNOWN",
        "accuracy_radius_km": None,
        "geolocation_source": provider,
        "geolocation_verified": False,
    }


def _normalize_geolocation(ip: str, data: dict[str, Any], provider: str) -> dict[str, Any]:
    city = _nonempty(data.get("city"))
    region = _nonempty(data.get("region"))
    country = _nonempty(data.get("country"))
    country_code = _nonempty(data.get("country_code"))
    precision = "CITY" if city else "REGION" if region else "COUNTRY_ONLY" if country else "UNKNOWN"
    latitude = _finite_coordinate(data.get("latitude"), -90, 90)
    longitude = _finite_coordinate(data.get("longitude"), -180, 180)

    # Country-level records and country centroids are deliberately not plotted.
    can_plot = precision in {"CITY", "REGION"} and latitude is not None and longitude is not None
    accuracy_radius = _finite_coordinate(data.get("accuracy_radius_km"), 0, 10000)
    return {
        "location_ip": ip,
        "status": "VERIFIED" if can_plot else "UNKNOWN",
        "reason": None if can_plot else "CITY_OR_REGION_COORDINATES_UNAVAILABLE",
        "city": city,
        "region": region,
        "country": country,
        "country_code": country_code,
        "latitude": latitude if can_plot else None,
        "longitude": longitude if can_plot else None,
        "precision": precision,
        "accuracy": "APPROXIMATE" if can_plot else "UNKNOWN",
        "accuracy_radius_km": accuracy_radius,
        "geolocation_source": provider,
        "geolocation_verified": can_plot,
    }


class GeolocationService:
    """Small process-local cache and bounded lookup adapter."""

    def __init__(
        self,
        *,
        reader_factory: Callable[[str], Any] | None = None,
        session_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._reader_factory = reader_factory
        self._session_factory = session_factory
        self._reader: Any = None
        self._reader_path: str | None = None
        self._reader_mtime_ns: int | None = None
        self._reader_error: str | None = None
        self._reader_lock = threading.RLock()
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._cache_lock = threading.Lock()

    def _open_local_reader(self) -> tuple[Any | None, str | None]:
        configured_path = settings.geoip_city_database_path
        if not configured_path:
            return None, "GeoLite2 City database path is not configured."
        path = Path(configured_path).expanduser()
        try:
            stat = path.stat()
            if not path.is_file():
                return None, "Configured GeoLite2 City database is not a file."
        except OSError:
            return None, "Configured GeoLite2 City database is unavailable."

        resolved_path = str(path.resolve())
        with self._reader_lock:
            if self._reader is not None and self._reader_path == resolved_path and self._reader_mtime_ns == stat.st_mtime_ns:
                return self._reader, None
            self._close_reader_locked()
            try:
                if self._reader_factory is not None:
                    reader = self._reader_factory(resolved_path)
                else:
                    import maxminddb

                    reader = maxminddb.open_database(resolved_path)
                metadata = reader.metadata()
                database_type = getattr(metadata, "database_type", "") or ""
                if "city" not in str(database_type).casefold():
                    reader.close()
                    return None, "Configured MaxMind database is not a City database."
                self._reader = reader
                self._reader_path = resolved_path
                self._reader_mtime_ns = stat.st_mtime_ns
                self._reader_error = None
                return reader, None
            except ImportError:
                self._reader_error = "The maxminddb package is not installed. Install backend requirements to enable local GeoIP."
            except Exception as exc:
                self._reader_error = f"GeoLite2 City database could not be opened ({type(exc).__name__})."
            return None, self._reader_error

    def _close_reader_locked(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
        self._reader = None
        self._reader_path = None
        self._reader_mtime_ns = None

    def status(self) -> dict[str, Any]:
        reader, local_reason = self._open_local_reader()
        local_status = "READY" if reader is not None else ("UNCONFIGURED" if not settings.geoip_city_database_path else "UNAVAILABLE")
        ipinfo_configured = bool(settings.ipinfo_api_token and settings.ipinfo_api_token.strip())
        if reader is not None:
            active_provider = "MAXMIND_GEOLITE2_CITY"
            status = "READY"
            reason = None
        elif ipinfo_configured:
            active_provider = "IPINFO_CORE"
            status = "CONFIGURED"
            reason = "IPinfo Core is configured as a fallback/provider; connectivity is verified only during a lookup."
        else:
            active_provider = None
            status = "UNAVAILABLE" if local_status == "UNAVAILABLE" else "UNCONFIGURED"
            reason = local_reason if local_status == "UNAVAILABLE" else "Configure a GeoLite2 City database path or a server-side IPINFO_API_TOKEN."
        return {
            "status": status,
            "active_provider": active_provider,
            "local_database_status": local_status,
            "local_database_reason": local_reason,
            "ipinfo_configured": ipinfo_configured,
            "ipinfo_tier_required": "IPinfo Core or higher; Lite returns country-level data without coordinates.",
            "local_database_license_note": "GeoLite2 requires a MaxMind account and use under the current GeoLite2 EULA.",
            "reason": reason,
        }

    def _cache_get(self, ip: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._cache_lock:
            entry = self._cache.get(ip)
            if entry is None:
                return None
            expires_at, result = entry
            if expires_at <= now:
                self._cache.pop(ip, None)
                return None
            self._cache.move_to_end(ip)
            return dict(result)

    def _cache_put(self, ip: str, result: dict[str, Any]) -> None:
        ttl = self._cache_ttl(result)
        capacity = _bounded_config(settings.geoip_cache_capacity, _CACHE_CAPACITY_DEFAULT, 100, 100000)
        with self._cache_lock:
            self._cache[ip] = (time.monotonic() + ttl, dict(result))
            self._cache.move_to_end(ip)
            while len(self._cache) > capacity:
                self._cache.popitem(last=False)

    @staticmethod
    def _cache_ttl(result: dict[str, Any]) -> int:
        if result.get("geolocation_verified"):
            return _bounded_config(settings.geoip_cache_ttl_seconds, _POSITIVE_TTL_DEFAULT, 60, 30 * 24 * 60 * 60)
        return _bounded_config(settings.geoip_negative_cache_ttl_seconds, _NEGATIVE_TTL_DEFAULT, 60, 24 * 60 * 60)

    def _read_persisted_cache(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        if self._session_factory is None or not ips:
            return {}
        from app.models.threat_map import ThreatMapGeolocationCache

        db = self._session_factory()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        try:
            rows = db.query(ThreatMapGeolocationCache).filter(
                ThreatMapGeolocationCache.ip_address.in_(ips),
                ThreatMapGeolocationCache.expires_at > now,
            ).all()
            return {
                row.ip_address: {
                    "location_ip": row.ip_address, "status": row.status, "reason": row.reason,
                    "city": row.city, "region": row.region, "country": row.country,
                    "country_code": row.country_code, "latitude": row.latitude, "longitude": row.longitude,
                    "precision": row.precision, "accuracy": row.accuracy,
                    "accuracy_radius_km": row.accuracy_radius_km,
                    "geolocation_source": row.geolocation_source,
                    "geolocation_verified": row.geolocation_verified,
                }
                for row in rows
            }
        except Exception:
            return {}
        finally:
            db.close()

    def _persist_cache(self, results: dict[str, dict[str, Any]]) -> None:
        if self._session_factory is None or not results:
            return
        from app.models.threat_map import ThreatMapGeolocationCache

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db = self._session_factory()
        try:
            for ip, result in results.items():
                # Configuration absence and local response caps should not be
                # persisted: an administrator can configure a provider later.
                if result.get("reason") in {"GEOLOCATION_PROVIDER_UNCONFIGURED", "LOOKUP_BATCH_LIMIT"}:
                    continue
                row = db.get(ThreatMapGeolocationCache, ip)
                if row is None:
                    row = ThreatMapGeolocationCache(ip_address=ip)
                    db.add(row)
                for field in (
                    "status", "reason", "city", "region", "country", "country_code",
                    "latitude", "longitude", "precision", "accuracy", "accuracy_radius_km",
                    "geolocation_source", "geolocation_verified",
                ):
                    setattr(row, field, result.get(field))
                row.updated_at = now
                row.expires_at = now + timedelta(seconds=self._cache_ttl(result))
            db.query(ThreatMapGeolocationCache).filter(
                ThreatMapGeolocationCache.expires_at <= now,
            ).delete(synchronize_session=False)
            capacity = _bounded_config(settings.geoip_cache_capacity, _CACHE_CAPACITY_DEFAULT, 100, 100000)
            row_count = db.query(ThreatMapGeolocationCache).count()
            overflow = row_count - capacity
            if overflow > 0:
                evict_ips = [row.ip_address for row in db.query(ThreatMapGeolocationCache.ip_address)
                             .order_by(ThreatMapGeolocationCache.updated_at.asc(),
                                       ThreatMapGeolocationCache.ip_address.asc())
                             .limit(overflow).all()]
                if evict_ips:
                    db.query(ThreatMapGeolocationCache).filter(
                        ThreatMapGeolocationCache.ip_address.in_(evict_ips),
                    ).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    @staticmethod
    def _from_maxmind(ip: str, record: Any) -> dict[str, Any]:
        if not isinstance(record, dict):
            return _unknown_location(ip, "NO_DATABASE_RECORD", "MaxMind GeoLite2 City")
        city_names = (record.get("city") or {}).get("names") or {}
        subdivisions = record.get("subdivisions") or []
        subdivision_names = subdivisions[0].get("names") if subdivisions and isinstance(subdivisions[0], dict) else {}
        country = record.get("country") or record.get("registered_country") or {}
        location = record.get("location") or {}
        radius = location.get("accuracy_radius")
        radius_km = _finite_coordinate(radius, 0, 10000)
        return _normalize_geolocation(ip, {
            "city": city_names.get("en") if isinstance(city_names, dict) else None,
            "region": subdivision_names.get("en") if isinstance(subdivision_names, dict) else None,
            "country": (country.get("names") or {}).get("en") if isinstance(country, dict) else None,
            "country_code": country.get("iso_code") if isinstance(country, dict) else None,
            "latitude": location.get("latitude"),
            "longitude": location.get("longitude"),
            "accuracy_radius_km": radius_km,
        }, "MaxMind GeoLite2 City")

    async def _lookup_local(self, ips: list[str], reader: Any) -> dict[str, dict[str, Any]]:
        def read_all() -> dict[str, dict[str, Any]]:
            results = {}
            for ip in ips:
                try:
                    results[ip] = self._from_maxmind(ip, reader.get(ip))
                except Exception:
                    results[ip] = _unknown_location(ip, "LOCAL_DATABASE_LOOKUP_FAILED", "MaxMind GeoLite2 City")
            return results

        return await asyncio.to_thread(read_all)

    async def _lookup_ipinfo(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        token = settings.ipinfo_api_token
        if not token or not ips:
            return {}
        bounded = ips[:min(
            MAX_IPINFO_BATCH_ITEMS,
            _bounded_config(settings.geoip_max_ips_per_response, 100, 1, MAX_IPINFO_BATCH_ITEMS),
        )]
        try:
            response = await safe_reputation_request(
                "ipinfo_batch",
                "https://api.ipinfo.io/batch",
                method="POST",
                json_body=bounded,
                api_key=token,
            )
        except Exception as exc:
            failure_reason = "IPINFO_LOOKUP_FAILED" if not isinstance(exc, ProviderRequestError) else "IPINFO_PROVIDER_UNAVAILABLE"
            return {ip: _unknown_location(ip, failure_reason, "IPinfo Core") for ip in bounded}

        results = {}
        for ip in bounded:
            item = response.get(ip)
            if not isinstance(item, dict) or str(item.get("ip") or "") != ip:
                results[ip] = _unknown_location(ip, "IPINFO_RETURNED_NO_MATCHING_RESULT", "IPinfo Core")
                continue
            geo = item.get("geo") if isinstance(item.get("geo"), dict) else {}
            results[ip] = _normalize_geolocation(ip, {
                "city": geo.get("city"),
                "region": geo.get("region"),
                "country": geo.get("country"),
                "country_code": geo.get("country_code"),
                "latitude": geo.get("latitude"),
                "longitude": geo.get("longitude"),
                "accuracy_radius_km": geo.get("radius"),
            }, "IPinfo Core")
        return results

    async def lookup_many(self, values: list[Any]) -> dict[str, dict[str, Any]]:
        unique_ips = list(dict.fromkeys(str(value) for value in values if is_public_ip(value)))
        results: dict[str, dict[str, Any]] = {}
        missing = []
        for ip in unique_ips:
            cached = self._cache_get(ip)
            if cached is None:
                missing.append(ip)
            else:
                results[ip] = cached

        max_ips = _bounded_config(settings.geoip_max_ips_per_response, 100, 1, 1000)
        persisted = await asyncio.to_thread(self._read_persisted_cache, missing[:max_ips]) if missing else {}
        results.update(persisted)
        for ip, result in persisted.items():
            self._cache_put(ip, result)
        missing = [ip for ip in missing if ip not in persisted]
        to_process = missing[:max_ips]
        deferred = missing[max_ips:]
        reader, _ = self._open_local_reader()
        local_results = await self._lookup_local(to_process, reader) if reader is not None and to_process else {}
        results.update(local_results)

        fallback_ips = [ip for ip in to_process if not results.get(ip, {}).get("geolocation_verified")]
        ipinfo_results = await self._lookup_ipinfo(fallback_ips) if settings.ipinfo_api_token else {}
        results.update(ipinfo_results)

        for ip in deferred:
            results[ip] = _unknown_location(ip, "LOOKUP_BATCH_LIMIT")
        for ip in unique_ips:
            if ip not in results:
                results[ip] = _unknown_location(ip, "GEOLOCATION_PROVIDER_UNCONFIGURED")
        new_results = {ip: results[ip] for ip in to_process if ip in results}
        if new_results and self._session_factory is not None:
            await asyncio.to_thread(self._persist_cache, new_results)
        for ip, result in results.items():
            if ip in to_process:
                self._cache_put(ip, result)
        return results


from app.db.session import SessionLocal

geolocation_service = GeolocationService(session_factory=SessionLocal)
