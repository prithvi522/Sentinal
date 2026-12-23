# Phase 8: Feature 10 Threat Intelligence and Feature 11 Incident Fusion

**Implementation and verification date:** 2026-12-23

## Delivered behavior

Feature 10 keeps local import and matching as the default. An administrator can import offline indicators, preserve record/feed provenance, approve and enable a feed, and correlate a completed capture. IPv4 and IPv6 CIDRs use address containment; evidence includes the actual observed address and `CIDR_CONTAINS`. Exact indicators retain `EXACT` evidence. Historical jobs compare source first-seen/import and expiry times to observed timestamps. Replay jobs check source validity at correlation time.

The live correlation subscriber is started only by the existing authorized live-capture start action. It accepts only Feature 2 records with the active capture ID and `LIVE_CAPTURE` provenance, uses a bounded queue, performs local matching only, and is stopped by the existing live-capture stop flow. The idle readiness state is `WAITING_FOR_AUTHORIZED_CAPTURE`; this is not an active detection claim. Synthetic/demo markers are excluded from operational correlation.

External lookups are separately gated. An administrator must save an enabled policy with provider and exact IOC-ID allowlists and a positive per-minute limit. The server must have a provider credential, the IOC must come from an approved/enabled/unexpired source, and the indicator must pass the public-data policy. The API accepts only a provider enum and stored IOC ID, never a caller URL or raw indicator. Private/reserved/non-global addresses, URL/CIDR/fingerprint indicators, and local-use domains are blocked before the provider request. Responses are reduced to provider-specific summary fields and a digest. Request audit does not store secrets, request URLs, or raw responses.

Existing dashboard, threat-hunter and Copilot local lookups default to no egress. Copilot still has the existing 20 registered capabilities; it displays only already persisted Feature 10 provider summaries and never requests them. Feature 11 consumes only confirmed Feature 10 matches as IOC evidence. Provider enrichment adds no detector severity or confidence and cannot inflate incident severity.

## Persistence and operating limits

The provider audit/cache is an additive SQLAlchemy table in the existing database. Existing startup `Base.metadata.create_all` registers it; no second database, migration, database reset, or configured database connection was used. Deployment owners need to validate their approved startup schema-creation policy before using provider audit endpoints.

At the end of Phase 8, provider rate limits and circuit breakers were process-local, and source mode/range for correlation jobs were not durable. Phase 8.1 replaces those two limitations with an additive shared limiter and persisted job metadata. See `docs/phase8.1-threat-intelligence-reliability.md` for the current architecture and verification results.

No actual passive interface was started. The Feature 10 live subscriber and status were tested with isolated application fixtures only; those tests do not establish live traffic delivery or end-to-end live capture.

## Verification

All backend tests ran with a process-only `DATABASE_URL` pointing at a new temporary SQLite file. Scapy's `XDG_CONFIG_HOME` also pointed to a new temporary test directory. The project `.env` and configured database were not used for connections.

| Check | Result |
|---|---|
| Feature 10 provider egress and correlation tests | 26 passed, 3 warnings |
| Combined Feature 10/11/Copilot tests before final provider adapter cases | 65 passed, 40 warnings |
| Complete backend regression suite | 496 passed, 235 warnings, 362.51 seconds |
| Frontend tests | 88 passed |
| Frontend production build | Passed; Vite transformed 2,971 modules. Existing stale Browserslist data notice remains. |
| `git diff --check` | Passed after final source and documentation changes. |
| Real provider lookup | Not performed; provider requests in tests were mocked. |
| Genuine live capture | Not performed. |
| Configured database migration or inspection | Not performed. |

The tests cover IPv4/IPv6 CIDR matching, event-time expiry, explicit provider endpoint shapes, admin-only lookup routes, non-global indicator denial before request, redacted audit persistence, Feature 11 provider evidence, no severity increase, and idle capture-gated status. They are software-path tests, not external provider or host-integration evidence.
