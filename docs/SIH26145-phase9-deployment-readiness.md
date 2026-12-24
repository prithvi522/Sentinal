# SentinelAI Phase 9 — PostgreSQL, Docker and Deployment Readiness

**Review date:** 2026-12-23  
**Repository:** `E:\sentinel`  
**Scope:** deployment configuration and code-level readiness only. No configured application database was contacted, no `.env` file was read or changed, and no public deployment or enforcement action was performed.

## Status vocabulary

- **IMPLEMENTED** means code or configuration is present.
- **TESTED** means the named software path passed local tests.
- **INTEGRATION_VERIFIED** means it was exercised against the actual isolated service or deployment.
- **NOT_TESTED** means no suitable test was run.
- **BLOCKED** means a required local dependency was unavailable.

Do not treat SQLite tests as PostgreSQL evidence, Compose parsing as a container build, or source inspection as browser/deployment verification.

## Deployment architecture

```mermaid
flowchart LR
  Browser --> TLS[Host-managed HTTPS reverse proxy]
  TLS -->|loopback only| Nginx[Frontend Nginx :8080]
  Nginx -->|/api/v1 and WebSocket upgrade| API[Single FastAPI process :8000]
  API --> DB[(PostgreSQL 17 / persistent volume)]
  API --> AppData[(Application data volume)]
  API --> Tmp[Bounded tmpfs upload area]
```

`docker-compose.yml` defines frontend, API and PostgreSQL services. PostgreSQL is on an internal network and has no published host port. The frontend is bound to host loopback on port 8080; production HTTPS termination and public ingress are intentionally outside this repository Compose file. The backend and frontend containers run as non-root users, are read-only at runtime, drop Linux capabilities, and have `no-new-privileges` enabled. Backend gets a writable persistent `/app/data` volume and a bounded writable `/tmp` tmpfs. The Nginx configuration serves the Vite build, applies an SPA fallback, proxies `/api/v1/`, and forwards WebSocket upgrades.

The standalone root `Dockerfile` builds the frontend and serves it from the FastAPI image. Compose uses separate frontend and backend images. Runtime image tags currently select Node 24, Python 3.12, Nginx 1.30 and PostgreSQL 17. Verify security updates and rebuild images as part of each deployment; tags are not immutable image digests.

## Production configuration and secrets

Compose requires explicit values for:

| Setting | Purpose |
|---|---|
| `SENTINEL_POSTGRES_DB`, `SENTINEL_POSTGRES_USER` | Database identity, shared with the API connection builder. |
| `SENTINEL_DATABASE_PASSWORD_FILE`, `SENTINEL_JWT_SECRET_FILE` | Host paths to Docker-readable secret files. The values themselves are not stored in Compose or the image. |
| `SENTINEL_FRONTEND_ORIGIN` | Browser-visible HTTPS origin used by CORS and CSP validation. |
| `SENTINEL_TRUSTED_HOSTS` | Explicit host allowlist; the browser-visible hostname must be included. |
| `SENTINEL_NETWORK_SUBNET`, `SENTINEL_FRONTEND_CONTAINER_IP` | Operator-selected, non-overlapping Compose web subnet and fixed Nginx address. |
| `SENTINEL_TRUSTED_PROXY_IPS` | Exact comma-separated proxy addresses/CIDRs for the Nginx peer and any trusted upstream proxy hops. Include only addresses controlled by the deployment operator. |

Provision strong secrets in a protected host secret store, with read access limited to the Docker daemon and authorized operators. Do not put secret contents in shell history, source control, command output or browser configuration. `JWT_SECRET` must be at least 32 characters and pass the existing strength checks. `DATABASE_URL` is assembled at container startup using SQLAlchemy's URL builder so reserved password characters are encoded; it is not printed. Docker Compose interpolation is intentionally strict and fails when required settings are absent.

The production backend validates the JWT secret, HTTPS frontend origin, explicit trusted-host allowlist, PostgreSQL driver/URL and bounded pool/upload settings before database-dependent startup. CORS uses only the configured frontend origin in production. Forwarded headers are not accepted by Uvicorn; the application resolves client IP forwarding only across the configured proxy chain. Configure the Nginx peer and every trusted upstream hop accurately or rate limiting may group clients behind an untrusted proxy. The host TLS terminator must set HSTS for the browser-facing HTTPS connection; Nginx-to-backend traffic is HTTP on the internal Compose network. Health responses omit secrets, internal paths and exception text.

## Explicit migration procedure

Ordinary API startup never creates tables or runs migrations. `/readyz` remains degraded while the migration ledger is missing, behind or out of order. The API skips database-backed recovery while schema is pending and does not start capture or detector workers at startup.

After creating and verifying an isolated target database and a restorable backup, run the one-shot migration service explicitly:

```powershell
docker compose build
docker compose up -d db backend
docker compose --profile migration run --rm migrate
docker compose up -d frontend
docker compose ps
```

The first command sequence is an operator procedure, not run during this review. `migrate` uses the same backend image, secret and database service network; it has no automatic restart. Check schema status with `docker compose --profile migration run --rm migrate migrate status`. For an existing database, inspect its schema and take/verify a backup before the first upgrade. The runner records ordered revisions in `sentinel_schema_migrations`, applies one step at a time, uses a PostgreSQL advisory lock across migration processes, and rejects unknown/out-of-order history rather than repairing it silently.

Core schema creation and historical schema alterations are not generally reversible. Only the explicitly guarded latest Feature 10 and enforcement persistence migrations have downgrade functions; data-bearing enforcement tables refuse deletion by default. Downgrade is not a routine recovery plan. Restore a verified database backup into a separately isolated database after a failed migration, validate it, then obtain an operator decision before changing a deployment.

## PostgreSQL compatibility findings

**Code-level compatibility:** SQLAlchemy models use the generic `JSON` type, which maps to PostgreSQL JSON and SQLite's supported representation. The additive migration code uses dialect-aware PostgreSQL `ON CONFLICT DO NOTHING`, `ADD COLUMN IF NOT EXISTS`, quoted identifiers and a PostgreSQL advisory lock. The schema contains explicit unique/check/foreign-key/index constraints. Feature 10 provider-rate windows are stored in the shared database and seeded idempotently. Enforcement approval uses database conditional updates and checks affected-row counts; unsupported/non-durable stores fail closed.

**Known dialect and concurrency limits:** SQLite behavior does not demonstrate PostgreSQL transaction isolation, deadlock handling, concurrent approval claims or cross-process provider limits. PostgreSQL generic JSON serialization and timestamp behavior were not exercised against a server. Several legacy model timestamps are timezone-naive; newer enforcement/migration fields request timezone-aware SQL types, and the application has compatibility normalization code. PostgreSQL returns timezone-aware values for `TIMESTAMP WITH TIME ZONE`, but this deployment's round-trip and mixed naive/aware paths remain unverified. Existing SQLite-only migration branches remain intentionally dialect-specific. Connection-pool settings are bounded and `pool_pre_ping` is enabled, but exhaustion/reconnect behavior under load is unmeasured.

The migration ledger and migration runner have isolated SQLite tests. No disposable PostgreSQL service was started, so fresh PostgreSQL schema creation, old-schema upgrades, downgrade behavior, concurrency, interrupted transactions, recovery, large JSON records and pool behavior are **NOT INTEGRATION_VERIFIED**.

## Persistent and temporary file storage

- Capture packet sidecars and offsets use `DATA_DIRECTORY/pcap_captures` (`/app/data/pcap_captures` in Compose).
- AI/ML artifacts use the configured data directory.
- Generated reports use `REPORT_DIRECTORY` (`/app/data/generated_reports` in Compose).
- Incomplete upload files use `PCAP_UPLOAD_TEMP_DIR`, which Compose places under bounded `/tmp` tmpfs.
- Upload names are generated UUIDs; uploaded filenames are reduced to a basename and suffix/signature/size are checked before processing. The API removes uploads on validation, parser/worker startup and database creation errors. The worker removes scratch and upload files in its `finally` path. Startup removes only stale `*.upload` files older than 24 hours, and skips files still marked as processing in that process.
- Capture history retention is bounded by the configured capture retention count; persistent sidecar/model artifacts are not removed by temporary-upload cleanup.

**Limit:** an in-process active-upload marker cannot coordinate multiple API processes. The Compose topology intentionally runs exactly one API process. After abrupt process death, its scratch files can remain until age-based cleanup on a later startup. A shared queue/object store and cross-instance cleanup lease are not implemented. Temporary storage is capacity-bounded by tmpfs, but disk-full behavior and per-user temporary-file isolation were not exercised in containers.

## Health, workers and recovery

- `GET /livez`: minimal process liveness, independent of PostgreSQL.
- `GET /readyz`: safe readiness summary for database connectivity, schema revision, persistent storage, temporary upload storage, configuration validation and optional PCAP parser availability. It returns 503 if a core dependency is unavailable or schema is pending. Parser absence is reported but does not make core API readiness fail.
- `GET /health`: backward-compatible summary equivalent to readiness; it does not expose the component detail returned by `/readyz`.
- Health routes are unauthenticated and intentionally contain no host interface identifiers, paths, database URLs or error traces. Authenticated operational APIs remain the source of detailed worker/capture state.

Live capture, replay, Feature 9 jobs, benchmarks and detection dispatch are in-process and begin only on explicit authorized actions. This deployment must remain one API process: WebSocket tickets are process-local, and live capture/replay/job managers are in-process. Multiple replicas or multiple Uvicorn workers can split ticket state, duplicate work or lose an in-memory session; no external queue/ownership layer makes the whole service horizontally scalable. Feature 10 persists job status, heartbeat and shared rate windows, but PostgreSQL cross-worker guarantees still need integration tests. The enforcement helper and watchdog remain **NO-GO** and are not installed, started or connected to container lifecycle.

Shutdown uses the existing FastAPI shutdown handlers and a 30-second Uvicorn graceful timeout. Capture, replay and detector engines are asked to stop. This is orderly shutdown behavior, not proof of recovery from host power loss. Feature 10 marks interrupted jobs for operator-visible reconciliation instead of silently replaying provider requests. Feature 9 remains model-not-ready without a verified approved model; physical one-way isolation remains not verified.

## WebSockets and browser navigation

The frontend requests an authenticated short-lived ticket through `/api/v1/ws/ticket`, then opens ticket-authenticated WebSockets on the same browser origin. Nginx proxies `/api/v1/` with HTTP/1.1 upgrade headers and buffering disabled. This avoids cross-origin WebSocket setup when the external TLS proxy serves the UI and API on one host. Existing browser reconnect behavior is in the frontend socket manager. Backend role checks remain active on each socket route.

Source tests cover ticket creation, role checks, message streams and reconnect behavior, and frontend tests cover route scroll state. No browser was driven against a deployed Compose stack in this review. Before deployment acceptance, manually verify refresh/direct navigation to every module, Back/Forward, role-specific navigation, selected sidebar group and scroll restoration across dashboard/feature transitions, then test logout and WebSocket reconnect after backend restart. Do not label these deployed-browser checks passed until run.

## Build and startup instructions

1. Set the required Compose variables in the operator's secure shell/session and provision the two secret files; never check them into the repository.
2. Select the intended Docker context and verify the daemon is healthy.
3. Build images with `docker compose build`.
4. Start database and API, inspect safe readiness, then run the migration service explicitly.
5. Start the frontend and verify host-managed HTTPS, login role checks, `/livez`, `/readyz`, direct feature routes, WebSockets and browser navigation.
6. Stop with `docker compose down` to stop/remove this project's containers and network. Do not add `-v`; the persistent database and application data volumes must remain. Do not use global prune commands.

For migration testing only, `docker-compose.test.yml` defines a loopback-only PostgreSQL 17 container with a tmpfs data directory and a test-only required password. Start it with a unique Compose project name. It has no persistent test volume. The profile is deliberately not merged into production Compose. No images are automatically pulled or installed by the application.

## Backup and recovery

Coordinate a consistent backup of PostgreSQL and the application-data volume because captures/model artifacts may be referenced by rows in PostgreSQL. Pause writes or stop the API before taking a cross-resource snapshot. Store the DB dump, volume snapshot and SHA-256 checksums outside the live Docker volumes in an approved encrypted backup location. Restrict access and retention.

Before restore, verify checksums and practice restoring both resources into a separately named, isolated Compose project and database. Compare migration status, login/authorization, capture records versus sidecar files, model/artifact references and readiness. Do not restore over production or drop volumes as an unreviewed recovery step. Preserve the pre-restore backup. Re-enable writers only after the operator has accepted the consistency checks.

## Verification performed for this phase

| Capability | Status | Evidence / limitation |
|---|---|---|
| Focused deployment/migration/security/traffic-ingestion tests | TESTED | **40 passed, 8 warnings** in 54.79 seconds, using isolated SQLite and temporary directories. |
| Full backend regression suite | TESTED | **517 passed, 236 warnings** in 503.29 seconds using a unique temporary SQLite database. No configured application database was used. |
| Frontend test suite | TESTED | **91 passed, 0 failed.** |
| Frontend production build | TESTED | Passed; 2,973 modules transformed. Existing Browserslist/caniuse-lite data is reported as 7 months old. |
| Migration ordering, repeat upgrade, data preservation and guarded downgrade | TESTED | Included in focused and full suites, but SQLite only. |
| Explicit migration CLI status, upgrade, guarded downgrade and re-upgrade | TESTED | All steps passed against a unique temporary SQLite file; no configured database was used. |
| Startup does not auto-migrate; pending schema degrades readiness | TESTED | Security/readiness tests and source path confirm explicit migration invocation. |
| Production security validation and safe health output | TESTED | Focused and full backend tests passed with isolated settings/database. |
| Temporary upload cleanup after terminal processing and stale-file cleanup | TESTED | Focused and full traffic-ingestion tests passed with temporary directories. |
| Production and disposable-test Compose YAML interpolation and structure | TESTED | Both `docker compose config --quiet` commands passed using temporary dummy paths/values. No secret contents were printed. |
| Actual HTTP liveness/readiness on a running backend | TESTED | A localhost-only backend using migrated temporary SQLite returned `/livez=alive`, `/readyz=ready`, and `/health=ready`; process and temporary data were stopped/removed after the check. |
| Docker daemon, image build, container startup and persistent-volume behavior | BLOCKED | Local Docker daemon was unavailable. Client/Compose configuration validation is not an image or startup test. |
| Disposable PostgreSQL migration/integration/concurrency tests | BLOCKED | No local PostgreSQL service/container was available. Configured application DB was not contacted. |
| Browser against deployed Nginx/API, authentication and WebSocket | NOT_TESTED | Existing automated unit/frontend tests are not deployment browser verification. |
| Actual capture, passive hardware isolation and enforcement | NOT_TESTED / NO-GO | No live capture or enforcement was activated; hardware isolation remains NOT_VERIFIED. |

`git diff --check` passed. PowerShell initially blocked the `npm.ps1` shim under the host execution policy; running the installed `npm.cmd` commands succeeded without changing that policy. The backend emitted the existing deprecation warnings summarized above; they did not fail the suite.

## Deployment acceptance blockers

Do not call this deployment production-verified until a disposable PostgreSQL 17 instance has passed fresh and existing-schema migrations, transaction/concurrency tests, restart and data-volume recovery, and a Docker Compose build/start on the target host. Then perform authenticated Admin/Analyst API and WebSocket checks and direct-route/scroll checks in a real browser. Review image digests, host HTTPS ingress, backups, resource quotas and provider/system configuration before any public deployment.
