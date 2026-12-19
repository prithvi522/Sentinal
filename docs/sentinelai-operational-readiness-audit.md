# SentinelAI OS operational readiness audit

**Audit date:** 2026-12-18
**Repository:** `E:\sentinel`
**Phase:** A — source, route, security and test audit
**Audit boundary:** read-only application review. No application code, database records, `.env` values, capture interfaces, workers, or services were changed or started for this phase.

## Evidence and limits

This report separates source and automated-test evidence from runtime evidence. The backend and frontend test suites ran. No backend or frontend listener was active on ports 8000, 5173, or 5174. The configured database target resolved as non-local in the audit process, so no connection was attempted. Application startup was not invoked: its startup handler creates missing tables, runs additive migrations, loads protected-network settings, refreshes interface approvals, and marks interrupted capture rows failed. No live capture, browser automation, production benchmark, external provider call, or physical hardware inspection was performed.

The existing uncommitted Threat Map work was preserved. Its focused tests had passed earlier; the final complete backend and frontend suites also include its regression coverage. The existing `backend/.test-cache/` was preserved. No files were staged or committed.

## Executive summary

The repository contains all 13 security feature services, APIs, pages, administrator and analyst guards, a separate synthetic Feature Demo Center, bounded streaming components, and tests for the principal feature workflows. Source and automated tests show that many operations require explicit authenticated actions and that unavailable measurements are represented separately from measured zeroes.

This is not evidence that the deployment is operationally ready. Runtime configuration, saved detector policies, capture permission, active model, approved IOC feeds, incident policy, a current safety assessment, and hardware isolation were not independently checked against the non-local project database or host. Feature 10 live-stream correlation is explicitly not connected; Feature 11 correlation is administrator-triggered; Feature 12 has no continuous live benchmark collector; Feature 13 software checks cannot prove physical isolation.

The review found security-sensitive hardening items that need a separate reviewed change phase: the source default JWT signing secret is a known placeholder without a production startup guard; the in-memory rate limiter trusts caller-supplied `X-Forwarded-For` and retains unbounded client/path keys; `/health` is unauthenticated and returns approved interface and capture details; no response security-header middleware was found; and optional legacy reputation integrations transmit queried indicators to external providers and accept a configurable ThreatFox URL. These findings are documented, not silently changed in this audit phase.

## Feature and pipeline inventory

“Implemented/tested” below means source and automated tests exist; it does not imply saved production configuration or observed live traffic.

| Feature | Source and automated coverage | Operational dependencies and current evidence |
|---|---|---|
| 1 — Passive ingestion | PCAP/PCAPNG upload, bounded file-size checks, parser/storage health, capture history/cancellation, approved-interface preflight, explicit administrator start/stop, and live session metadata are present. Feature 1 parser, upload, and live-capture tests are included in the backend suite. | No live interface was opened in this audit. Provider access and current interface approvals require host/database verification. Startup can alter stale capture session status during recovery. |
| 2 — Feature extraction | Streaming feature extractor and retained capture feature API are present. Direction is based on explicit protected CIDRs; unavailable time spans and metadata have availability semantics. Network-feature and protected-network tests are included. | Current protected-network configuration and capture records were not read from the non-local database. Direction is unavailable when configuration or endpoint evidence is insufficient. |
| 3 — DDoS | Configuration/status/history APIs and detector code are present with destination/window/source-aware processing and tests. | Valid saved administrator configuration and actual observations are prerequisites. No current configuration or live alert was verified here. |
| 4 — Reconnaissance | Configuration/status/history APIs, TCP/UDP/host-discovery rules, source-specific processing, and tests are present. | Requires a valid saved configuration and sufficient observed traffic. No current configuration or live run was verified. |
| 5 — Botnet C2 | Configuration, periodicity analysis, replay integration, and tests are present. | Periodicity needs multiple timestamped observations. No current configuration or live run was verified. |
| 6 — DNS/DGA | DNS configuration, packet metadata analysis, replay integration, and tests are present. | Only observed DNS metadata can be analyzed. Encrypted DNS contents are not available to this passive parser. No current configuration or live run was verified. |
| 7 — Encrypted traffic | TLS/QUIC metadata parser, configuration, local fingerprint intelligence, history, and tests are present. | Metadata analysis does not decrypt protected traffic. Fingerprint and parser support depends on observed protocol fields; no current configured state or live run was verified. |
| 8 — Exfiltration | Configuration, flow observations, direction-dependent analysis, and tests are present. | Protected CIDRs and sufficient flow/time evidence are needed for directional claims. No current configuration or live run was verified. |
| 9 — Hybrid AI/ML | Separate configuration, dataset labeling, explicit training/cancellation, model registry, validation, administrator promotion, and inference lifecycle are present. The service reports `MODEL_NOT_READY` without an eligible active model. | Model readiness depends on actual database registry rows, artifact integrity, and saved configuration; these were not checked against the non-local database. Training/inference was not run. |
| 10 — Threat intelligence | Local STIX/JSON/CSV import, validation, administrator review, expiry/enablement handling, and evidence-backed IOC correlation are present. | The feature uses imported local intelligence. Readiness requires an approved enabled feed and valid non-expired IOCs. The live readiness API explicitly reports `HISTORICAL_CAPTURE_BATCH_ONLY`; it is not connected to the live packet dispatcher. Current feed data was not checked. |
| 11 — Incident management | Evidence-backed correlation, policy, incidents, assignment, notes, evidence and audit APIs are present with tests. | Policy save and correlation run are explicit administrator actions. Live readiness reports `MANUAL_RUN_ONLY`; no automatic live incident correlation is enabled. Current policy and incident data were not checked. |
| 12 — Performance | Explicit benchmark configuration and run/cancel/progress/export flows distinguish live capture, PCAP replay and synthetic sources; the service records provenance and resource metrics. Regression tests include unavailable-measurement semantics. | No benchmark was run in this audit. Readiness reports no continuous benchmark collector; live snapshots are not a production capacity benchmark. |
| 13 — One-way safety | Read-only source/configuration checks, append-only verification runs, hardware evidence submission/review, exports, and tests are present. The report explicitly disclaims software proof of hardware isolation. | No current assessment or hardware evidence was read from the non-local database; no physical inspection occurred. Hardware isolation remains `NOT_VERIFIED` absent independent evidence. |

Feature Demo Center work runs through an explicit action in a child process with a temporary SQLite database/workspace, bounded output, timeout, cancellation, and `SYNTHETIC_FIXTURE` provenance. It is separate from live detection metrics. The Attack Simulator remains a separate labeled simulation path.

### Streaming and readiness wiring

- The backend startup handler wires sinks and broadcasters but does not explicitly start capture, replay, training, or detector workers. Operational capture and live detector startup are tied to administrator start actions.
- Live capture uses Scapy/Npcap through a bounded packet queue (capacity 10,000 in the current manager). Feature 2 and detector services maintain configured limits/queues; the live dispatcher checks capture provenance and deduplicates observation IDs.
- `/api/v1/unidirectional/live/operations/status` is administrator-only and starts no workers. It reports Feature 1–13 components, configuration/dependency reasons, worker counts, capture provenance, and an explicit physical-isolation disclaimer. Some components still use legacy state words; not every component exposes a last-verified timestamp or a recommended administrator action. It is a partial operational readiness view, not proof that all subsystems are ready.
- The readiness response explicitly says Feature 10 live matching is not connected, Feature 11 correlation is manual, Feature 12 has no continuous live benchmark collector, and software does not verify physical one-way isolation.
- `/health` is a separate, unauthenticated health route. It includes live capture and approved-interface detail, unlike a minimal public liveness response.

## Authentication, authorization and web security

### Confirmed from source and tests

- API bearer-token authentication resolves the subject against an active database user. Protected API requests use the current database role; stale JWT role claims are not the authorization source.
- Separate administrator and analyst login portals validate the requested portal against the database role. Public registration assigns only the analyst role. Passwords use the existing scrypt hash implementation.
- WebSocket upgrades use short-lived, single-use tickets, validate browser origin, and re-read the current active database role.
- Sensitive configuration, live capture, threat-intelligence administration, model promotion/training, benchmark execution, and safety mutation routes have administrator dependencies. Analysts have explicit scoped incident permissions.
- Frontend bearer tokens are held in `localStorage` and attached as `Authorization` headers. Logout removes the browser token but there is no server-side token revocation store; expiry is currently 24 hours by default.
- The terminal-console endpoint is not an operating-system shell. It exposes a fixed allow-list of read-only status and scan-history commands and is administrator-only.

### Security findings requiring a reviewed change

| Finding | Evidence | Risk / recommended next step |
|---|---|---|
| Known JWT default secret | `backend/app/core/config.py` defines `jwt_secret` as `change-this-in-production`; no startup validation was found. | A production deployment that omits the setting can accept forgeable tokens. Add production-only startup validation and a minimum key-strength requirement; coordinate deployment configuration before enabling it. |
| Rate-limit bypass and memory growth | `SecurityMiddleware` keys an in-process dictionary by `X-Forwarded-For` plus path, trusts that header directly, and never evicts empty path buckets globally. | Clients can spoof the apparent address and create many path keys; limits are not shared across workers/instances. Configure trusted proxy handling and a bounded/shared limiter, with deployment review. |
| Health information disclosure | Unauthenticated `/health` returns capture interface names/IDs, approved interfaces, active session identifiers, provider, and counters. | Restrict the detailed readiness response to authorized users or split minimal liveness from protected readiness without breaking probes. |
| Missing response security headers | No CSP, HSTS, frame, content-type, or permissions-policy middleware/configuration was found in backend/frontend source. | Establish deployment-specific headers and test the built application. CSP must account for the existing map geometry CDN and current frontend assets. |
| Browser token storage | Frontend stores the bearer JWT in `localStorage`; no CSP was found. | Script injection can expose a long-lived token. Evaluate an HTTP-only secure cookie migration or other token-storage hardening while preserving WebSocket/API compatibility. |
| Optional external reputation calls / endpoint | Legacy `ThreatIntelligence` can send public IP/domain indicators to VirusTotal, AbuseIPDB, Shodan and ThreatFox when configured. `THREATFOX_API_KEY` may also contain an arbitrary HTTP(S) URL. | Indicator data can leave the host; the configurable URL has SSRF potential. Keep disabled unless approved; constrain destinations and document data egress before enabling. Feature 10's local import/correlation path does not require those calls. |
| API audit-write pressure | Middleware writes an audit row and broadcasts a status event after each API request; database failures are caught, but this synchronous DB work is on the request path. | Under load this can add latency and amplify database outages. Measure and review durable asynchronous/batched audit design without weakening audit coverage. |
| Automatic schema/recovery startup side effects | Startup invokes `Base.metadata.create_all`, two additive schema migrations, and marks interrupted capture sessions `FAILED`. | Startup is not a read-only health action and can change the database. Add an explicit migration/backup/rollback procedure before changing migration behavior; no migration was run in this audit. |
| Development-origin exposure | Development CORS allows localhost origins on arbitrary ports and two checked-in LAN origins with credentials. Production uses configured origin. | Keep development mode isolated and review deployed `ENVIRONMENT`/origin settings. No `.env` value was disclosed or changed. |

SQLAlchemy parameterized queries are used in the reviewed service paths. PCAP uploads stream to generated paths with configured byte limits and parser metadata limits. The legacy external HTTP integrations have bounded client timeouts. A dependency advisory/CVE scan was not run because this phase used no package-registry/network access; installed-version vulnerability status remains unverified.

## Database and migration posture

There is no Alembic migration tree in the reviewed backend. Schema creation and additive migrations are implemented in application startup code. The existing migration test covers SQLite compatibility and data-preserving behavior for the two migration helpers. No live migration or database write was performed. The configured database was non-local, and the audit intentionally did not connect to it; therefore current saved configurations, accounts, models, feeds, incidents, capture history, and safety evidence are **not verified in this report**.

## Existing working-tree changes preserved

The following changes were already present when this audit continued and were left intact:

- `backend/app/api/v1/endpoints/threats.py`
- `backend/app/services/threat_map.py`
- `backend/tests/test_threat_map.py`
- `frontend/src/pages/ThreatMap.jsx`
- `frontend/src/lib/threatMap.js`
- `frontend/tests/threatMap.test.js`
- `docs/sentinelai-original-feature-health-audit.md`
- pre-existing `backend/.test-cache/`

Those changes restore persisted Threat Map loading without fabricated points. The endpoint only returns verified provider-enriched coordinates explicitly associated with a public event endpoint. Earlier focused tests and an in-process API check passed; the map currently has no configured GeoIP provider and no verified coordinates in the earlier inspected sample. This phase did not repeat that database query.

## Verification performed in this phase

| Check | Result |
|---|---|
| Full backend suite — `XDG_CONFIG_HOME=E:\sentinel\backend\.cache python -m pytest -q` | **328 passed, 0 failed**, 322 warnings, 301.40 seconds. Warnings include Pydantic/FastAPI/dependency deprecations and existing `datetime.utcnow` usage. |
| Frontend suite — `npm.cmd test` | **81 passed, 0 failed**, 1.51 seconds. |
| Production bundle — `npm.cmd run build` | **Passed**, Vite 6.4.2; 2,970 modules transformed. Browserslist `caniuse-lite` data is 7 months old. |
| Listening services | No listeners on ports 8000, 5173, or 5174. |
| Database inspection | Skipped: configured target is non-local. No connection attempted. |
| Live capture, browser session, live network, external provider, physical hardware | Not performed. |

## Phase B controlled hardening

Phase B was implemented in separately authorized, incremental changes. It did not connect to the configured non-local database, create or alter tables, run migrations, edit `.env`, start the application, start capture/workers, make reputation-provider requests, or change browser token storage.

| Stage | Change | Evidence and limits |
|---|---|---|
| 1. Production signing key | Production startup now rejects missing, placeholder, or weak `JWT_SECRET` before database setup. Local development retains the existing fallback for token compatibility. | Focused startup/configuration tests verify rejected keys do not reach database writes. Deployment must supply a new strong secret out-of-band; no secret was generated or installed here. |
| 2. Proxy and request limits | `X-Forwarded-For` is honored only from explicitly configured trusted proxy networks; malformed or excessive chains fall back to the socket peer. Per-process limiter state is bounded and evicted, with validated limits. | Deterministic tests cover spoofing, trusted chains, malformed values, expiry, and capacity. Limits are process-local and are not shared across multiple workers/instances. |
| 3. Public health | Anonymous `/health` now returns only service/status fields and uses HTTP 503 when its database or ingestion/storage prerequisite is unavailable. Detailed capture/readiness state is collected by the authenticated Integrity Monitor endpoints; worker counts are requested only for admins. | Route tests cover ready/degraded responses and confirm internal details are absent. No deployed HTTP server or operational database was contacted. |
| 4. Response headers | Responses receive CSP, frame restrictions, MIME sniffing, referrer, and permissions policies. HSTS is emitted only for production HTTPS requests. Extra CSP connect origins are validated through `CSP_EXTRA_CONNECT_SRC`. | Tests cover policy construction, rejected origin injection, startup validation, headers, and HTTPS-only HSTS. Deployment must set the exact frontend/API origins needed by its topology. |
| 5. Reputation-provider egress | VirusTotal, ThreatFox, AbuseIPDB, and Shodan requests use fixed HTTPS host/path allowlists, public-address-only DNS validation, pinned TCP destinations with hostname TLS verification, no redirects, bounded request/response bodies, timeouts, JSON content checks, and credential allowlists. Provider errors no longer log indicators, URLs, response bodies, or keys. Existing scoring/metadata behavior is retained. | Tests use mocked DNS/connections only; no real provider request was made. A configured ThreatFox URL is accepted by the existing setting only if it resolves to the canonical allowed host/path. Custom endpoints are intentionally rejected. |

### Phase B changed files

- `backend/app/core/config.py`
- `backend/app/main.py`
- `backend/app/middleware/security.py`
- `backend/app/services/threat_intelligence.py`
- `backend/app/services/safe_external_http.py` (new)
- `backend/tests/test_security_hardening.py` (new)
- `backend/tests/test_safe_external_http.py` (new)
- `backend/tests/test_threat_intelligence_egress.py` (new)
- `frontend/src/pages/CommandCenter.jsx`
- `frontend/src/pages/IntegrityMonitor.jsx`
- `frontend/src/lib/integrityHealth.js` (new)
- `frontend/tests/integrityHealth.test.js` (new)
- `docs/sentinelai-operational-readiness-audit.md`

### Phase B verification

The pre-Phase B baseline was **328 backend tests passed**, **81 frontend tests passed**, and a successful production build. Post-change verification completed as follows:

| Check | Result |
|---|---|
| Focused Phase B security, safe HTTP, Feature 10 tests | **59 passed**, 7 warnings. Provider networking used mocked DNS and connections. |
| Full backend suite | **373 passed, 0 failed**, 322 warnings, 299.03 seconds. Warnings are existing framework/dependency and `datetime.utcnow` deprecations. |
| Frontend suite | **84 passed, 0 failed**, 1.16 seconds. |
| Production build | **Passed**, Vite 6.4.2; 2,971 modules transformed. Browserslist `caniuse-lite` data is 7 months old. |
| `git diff --check` | **Passed**. Git printed line-ending normalization warnings for existing mixed-line-ending files; no whitespace errors. |
| Staging and `.env` | No staged files; `.env` was not changed. |

No database issue could be safely verified or repaired without connecting to the configured non-local operational database. No migration was performed. The security changes do not establish that the deployment is production-secure: token storage remains browser local storage; trusted proxy/CSP settings require deployment-specific configuration; request limits are per process; optional AI provider endpoints remain separately configured; dependency advisory scanning, live capture, browser verification, external provider verification, and hardware isolation were not performed.

Live readiness remains unverified until an administrator-approved interface, saved runtime configuration, actual observed packets, an active eligible model/feed/policy as applicable, and hardware evidence are verified in their real deployment contexts. Phase C and later phases were not started.
