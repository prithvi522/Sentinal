# Threat Map geolocation setup

The Threat Map reads persisted SentinelAI detection and incident records. Geolocation runs on the map request path for unique public endpoint IPs only; it does not run in packet callbacks and it never sends packets to monitored hosts.

## Provider order

1. A configured local MaxMind GeoLite2 City MMDB is queried first.
2. If the local database has no usable city or region result, an explicitly configured IPinfo Core token may be used as fallback.
3. With neither configured, events remain in the map history with `UNKNOWN` locations and the API reports the configuration reason.

Private, loopback, link-local, multicast, reserved, documentation, and invalid addresses are not sent to IPinfo or plotted. Country-only responses are retained as country-only metadata and do not become coordinate markers. Coordinates are approximate city or region observations, not host/device positions.

## Configuration

Configure these on the backend only. Do not put the IPinfo token in frontend variables or expose it through an API response.

```dotenv
GEOIP_CITY_DATABASE_PATH=/secure/data/GeoLite2-City.mmdb
IPINFO_API_TOKEN=server-side-token
```

Either setting is optional. The database is preferred when both are configured. If local GeoIP alone is used, omit the token. If remote fallback is enabled, use an IPinfo Core-or-higher token because the Lite tier does not provide city coordinates. The backend sends at most 100 unique public addresses in one bounded batch; provider quota still applies per IP input.

Install backend requirements after deployment approval so the `maxminddb` reader is present:

```powershell
python -m pip install -r backend/requirements.txt
```

## Database acquisition and updates

Obtain GeoLite2 City from MaxMind using an authorized account and follow the current GeoLite2 license/EULA. Place the downloaded MMDB at a protected local path, set `GEOIP_CITY_DATABASE_PATH`, and restart the backend. Update the database through the operator's approved MaxMind download/update process; SentinelAI does not download it automatically. Check the Threat Map provider status after updating. The reader opens the configured database lazily and detects file replacement by modification time.

SentinelAI stores each resolved public IP's result in the additive `sih_threat_map_geolocation_cache` table, including precision, approximate accuracy radius, provider provenance, verification state and expiry. Cache rows are bounded by the configured cache capacity and expire; positive results use `GEOIP_CACHE_TTL_SECONDS` (default seven days), and negative provider results use `GEOIP_NEGATIVE_CACHE_TTL_SECONDS` (default one hour). Results caused by an unconfigured provider or a per-response limit are not persisted, so adding configuration takes effect without waiting for a negative cache entry to expire. Database writes are best-effort and do not block packet ingestion.

IP geolocation data is approximate and can reveal endpoint addresses to an external provider when IPinfo fallback is enabled. Enable that path only under the organization's privacy, licensing, and egress policies. Local lookup is the preferred option.

## Live updates and recovery

Feature 3–8 alerts, published Feature 9 assessments, confirmed Feature 10 matches, and Feature 11 incident changes invalidate the shared authenticated map view. The page reloads the persisted bounded API page after a notification and polls every 30 seconds as recovery. The API returns at most 100 items per page; the page can load older records incrementally. A WebSocket connection alone is not proof that a detection exists: the marker and event list are populated from persisted records returned by the API.
