# Phase 8.1: Threat Intelligence Reliability and Persistence

**Implementation date:** 2026-12-23

## Shared external-provider request cap

Feature 10 keeps the existing administrator policy, provider allowlist, exact IOC-ID allowlist, active-source/public-indicator gates, fixed provider endpoints, and server-side credentials. This change only replaces the process-local request counter.

The existing configuration exposes one administrator-entered `external_requests_per_minute` value. A new `sih_threat_intel_provider_rate_windows` row is maintained independently for each supported provider (`threatfox`, `virustotal`, `abuseipdb`, `shodan`). Because the current configuration stores one server credential per provider, each bucket is the provider-account scope. No credential or credential-derived identifier is written to the limiter table. Cache hits make no external request and do not claim a slot. Every network attempt, including the existing bounded retry, claims its own slot.

The claim uses an atomic conditional database update. It increments only when the stored UTC window has not expired and the configured count is below the cap. Expired windows are reset by a second conditional update. There is no process lock in the cap decision. SQLite serializes writes; transient lock conflicts are retried for a bounded interval, then denied. PostgreSQL's row update/row lock serializes claims and rechecks the update predicate after a waiter obtains the row lock. Unsupported dialects, missing buckets, transaction errors and persistence/audit failures fail closed before provider egress. Rate denials are added to the existing redacted provider lookup audit when that storage is available.

The cap remains a single configured per-minute value applied independently to each provider. The schema does not invent provider contract quotas or per-indicator quotas. A provider requiring a lower contractual cap needs the administrator to select a lower shared cap until a separately reviewed per-provider configuration is implemented. A database clock is the shared time source: backward jumps retain a window rather than expiring it; a forward jump can expire it early. Production deployments must keep database time synchronized. The circuit breaker still uses process-local monotonic time because it controls local availability, not the request-count guarantee.

## Durable correlation job identity and recovery

Two additive tables are used:

- `sih_threat_intel_correlation_job_metadata` persists source mode, capture reference, time range, configuration version, timestamps, processing stage, received/processed counts, unavailable/invalid/error/drop counts, result state and completion reason.
- `sih_threat_intel_correlation_job_events` records append-only creation, processing, completion/failure/cancellation/interruption transitions without storing provider credentials or raw provider requests.

The existing core job row remains the lifecycle status and correlation counters source. Job mode is no longer inferred from correlation evidence. The authenticated administrator jobs response includes the persisted metadata; `GET /correlations/jobs/{job_id}/events` returns the bounded lifecycle history. Jobs created before the migration and lacking retained evidence report `LEGACY_UNKNOWN`; their former mode cannot be reconstructed.

Each new job records an opaque API-process worker identifier and a durable UTC heartbeat. Replay workers refresh it when processing batches; a quiet live worker refreshes it at a bounded interval while waiting for traffic. Startup and authenticated job-history reads mark only `QUEUED`/`RUNNING` jobs whose heartbeat (or legacy update/start time) is at least five minutes stale as `INTERRUPTED`. This avoids interrupting a fresh job from a peer API process during a rolling start. The transition is idempotent, records one interruption event, and does not restart work, repeat provider requests, or create replacement correlations. Completed rows and results remain untouched. A worker that cannot persist heartbeats may be classified as interrupted after the lease expires; operators should inspect its error and worker health before retrying. Result state distinguishes `MATCHES_FOUND`, `NO_MATCHES`, `NO_DATA`, `UNAVAILABLE`, `FAILED`, `INTERRUPTED`, and `CANCELLED`; completed job status by itself is not treated as a successful match.

## Migration and compatibility

`ensure_threat_intelligence_reliability_persistence` is an explicit additive migration for SQLite and PostgreSQL. The new tables are excluded from ordinary `Base.metadata.create_all` and are created by the migration function after existing core tables are available. It adds worker lease columns to an earlier Phase 8.1 metadata table without replacing it, checks required columns, indexes, and foreign keys, and seeds only zero-count provider buckets with current UTC timestamps. It does not alter historical job tables or rewrite existing records. Downgrade refuses to remove non-empty job metadata/events unless `allow_data_loss=True`; it always preserves the existing core correlation jobs and results.

Tests run against isolated temporary SQLite files. The application-configured database, `.env`, and PostgreSQL were not accessed or migrated. SQLite tests demonstrate shared worker-instance behavior and atomicity on SQLite only; they do not establish PostgreSQL concurrency. A disposable PostgreSQL concurrency and migration test remains required before claiming that deployment database's guarantee.

## Preserved restrictions and unverified integrations

- No provider request was made; network adapter tests remain mocked.
- No live capture was started.
- No external request is triggered from dashboard, Copilot, hunt, or correlation processing.
- Feature 11 still consumes confirmed persisted IOC correlations. Provider summaries retain their stored provenance and add no severity/confidence.
- Deployment provider quotas, credentials, terms, and account permissions remain unverified.

## Verification

Recorded after implementation:

| Check | Result |
|---|---|
| Focused Feature 10 and reliability tests | 31 passed, 3 warnings |
| Focused Feature 10 and reliability tests | 33 passed, 3 warnings in 30.74s |
| Full backend suite | 511 passed, 235 warnings in 423.70s |
| Frontend tests | 91 passed |
| Frontend production build | Passed (Vite transformed 2,973 modules; existing Browserslist database notice) |
| `git diff --check` | Passed |
| Real provider request / live capture / configured DB migration | Not performed |
