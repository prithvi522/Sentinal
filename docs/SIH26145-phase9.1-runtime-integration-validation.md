# SentinelAI Phase 9.1 — Runtime Integration Validation

**Review date:** 2026-12-24  
**Repository:** `E:\sentinel`  
**Decision:** Isolated container, PostgreSQL, API, WebSocket, migration, and synthetic PCAPNG integration passed after targeted fixes. This is **not** a public deployment or production-readiness verification. Browser navigation and scroll behavior remain unverified.

## Scope and preservation

The validation used the unique Compose project `sentinelai-phase91-validation` and a disposable PostgreSQL database, temporary credentials, and project-scoped storage. The configured application database and repository `.env` were not used or read. No real accounts were created or changed. The pre-existing untracked `backend/.test-cache/` and unrelated worktree changes were preserved. Existing SentinelAI containers were not used for this test and are checked separately before cleanup.

No live interface capture, external threat-intelligence request, packet transmission, privileged helper, firewall operation, public deployment, or physical one-way hardware check was performed.

## Cleanup

After collecting results, the unique Phase 9.1 Compose containers, project volumes, project networks, and locally built project images were removed. The task-created temporary secrets, fixture captures, tokens, scripts, and browser profiles under the unique system-temp directory were removed. The pre-existing `sentinelai-os-frontend-1`, `sentinelai-os-backend-1`, and `sentinelai-os-db-1` containers remained running. No global prune or cleanup command was used.

## Docker preflight and isolated resources

| Check | Result | Evidence |
|---|---|---|
| Docker CLI / Engine | Available | Docker CLI 29.7.2; Desktop Linux context responded. |
| Compose | Available | Docker Compose 5.5.1. |
| Existing-resource isolation | Passed | Unique project prefix `sentinelai-phase91-validation`; app ports were bound to loopback; PostgreSQL had no published host port and remained on the project database network. |
| Compose configuration | `CONFIGURATION_VALIDATED` | Final `docker compose ... config --quiet` passed with the task's temporary env file. |
| Backend/frontend image build | `IMAGE_BUILT` | Both actual images were built from repository Dockerfiles. Backend was rebuilt for the final PostgreSQL fixes. |
| Container startup | `CONTAINER_STARTED` | PostgreSQL, backend, and Nginx frontend started and became healthy. |
| Container identity | Verified | Backend `10001:10001`, frontend `101:101`; both root filesystems read-only. |
| Resource snapshot | Measured, not benchmarked | Backend 0.21% CPU / 210.8 MiB; frontend 0.00% / 4.1 MiB; PostgreSQL 0.01% / 60.1 MiB at one sample. |

Two deployment-only startup failures were found and fixed:

1. The read-only migration container had no writable `/tmp`, while migration/report imports create temporary directories. The migration service now uses explicit temporary data/report/upload paths and a bounded 32 MiB `/tmp` tmpfs.
2. Nginx's default FastCGI temporary path was under read-only `/var/cache/nginx`. Temporary proxy paths now use the already writable `/tmp` mount. The frontend then became healthy.

## PostgreSQL integration and migrations

The explicit migration service applied revisions `0001` through `20261224_0007_unidirectional_flow_id_width` to the disposable PostgreSQL database. A subsequent upgrade reported **Applied 0 migration(s)**; status reported `schema_ready=true`, current and latest revision `20261224_0007_unidirectional_flow_id_width`, and `pending_count=0`.

The database confirmed:

- `unidirectional_flows.duration_seconds` is nullable, preserving unavailable duration for one-packet flows.
- `unidirectional_flows.flow_id` and `unidirectional_alerts.flow_id` are `varchar(128)`; replay-generated IDs reached 73 characters.
- Configuration JSON, capture metadata, job metadata, incident/evidence records, and timezone-aware PostgreSQL timestamps were read through the deployed API/database.
- The additive migrations preserved prior rows in the disposable database; no reset was used.

Actual Feature 1 PCAP replay first failed to persist a flow because PostgreSQL enforced the old non-null duration. After migration 0006, it exposed a second schema limit: the replay flow ID was 73 characters while the column allowed 64. Migration 0007 widened those columns. Both failures were reproduced using the deployed application and then passed after migration.

A PostgreSQL-only enforcement persistence defect was also found during the database-only approval-claim test. `SessionLocal` has `autoflush=False`, so parent preview/approval/operation rows were not flushed before immediate foreign-key-linked audit inserts. The store now flushes those parent rows inside the same transaction. PostgreSQL also returns timezone-aware values for `DateTime(timezone=True)`; preview expiry comparisons now normalize both operands to UTC-naive before comparing. No helper or OS provider was invoked. A regression test exercises preview and approval audit persistence with autoflush disabled and SQLite foreign keys enforced.

### PostgreSQL concurrency and recovery

- Shared Feature 10 provider limiter: 10 concurrent claims across two service objects; exactly 5 granted and 5 rate-limited. No provider HTTP request occurred.
- Durable enforcement approval claim: two simultaneous database claims; exactly one claim succeeded. No enforcement helper, firewall, or OS operation ran.
- Feature 10 duplicate job guard: two concurrent replay-job creation attempts in the supported single API process; one was accepted and one rejected as already active. The job processed only local replay records.
- Restart recovery: a stale Feature 10 heartbeat was reconciled to `INTERRUPTED` with one durable lifecycle event.
- The supported deployment remains one API process. This test does not establish multi-replica safety.

## HTTP health, authentication, and API proxy

Direct HTTP requests to the running backend returned:

- `/livez`: **200**, `alive`.
- `/readyz`: **200**, `ready`; database, schema, parser, persistent storage, temporary upload storage, and configuration checks were present.
- `/health`: **200**, `ready`.

The Nginx proxy health URL `/healthz` returned **200**.

Disposable account and authorization checks through Nginx:

- Administrator `/auth/me`: **200**, database role `admin`.
- Analyst `/auth/me`: **200**, database role `analyst`.
- Invalid disposable login: **401**.
- Administrator DDoS configuration GET: **200**, actual saved configuration returned.
- Analyst DDoS administrator-configuration GET: **403**.
- Feature 1 capture history: **200**.
- Feature 10 status: **200**.
- Feature 11 incident list: **200**.
- Feature 12 benchmark status: **200**.
- Feature 13 safety overview: **200**.
- Unsupported text upload: **415**.

Static SPA requests to `/`, `/admin/login`, `/analyst/login`, `/admin/dashboard`, `/dashboard`, traffic-ingestion, network-features, DDoS, and reconnaissance paths returned **200 HTML** from Nginx. This verifies fallback delivery only, not that a browser rendered the routes or enforced UI redirects.

## Nginx WebSocket and streaming

An administrator ticketed WebSocket handshake through Nginx returned **101 Switching Protocols**. Earlier in this same isolated deployment run, an authenticated socket delivered a `traffic_update` event with the actual stopped capture state. Ticket issuance and acceptance used the configured test Origin and current database role.

No Server-Sent Events endpoint was found in the backend routes; SSE is not claimed as supported. Browser reconnect, Back/Forward, nested scroll restoration, and sidebar state were not verified in a browser.

## Synthetic PCAPNG end-to-end result

The deployed Nginx/API accepted the generated, explicitly synthetic PCAPNG fixtures. These are replay results, not live-sensor detections.

| Fixture | Feature 1 | Feature 2 | Feature 3 | Processing |
|---|---|---|---|---|
| Five packets | `COMPLETED`, 5 packets, 270 bytes, `OFFLINE_REPLAY` | 1 persisted flow | 1 evidence-backed DDoS alert for the configured test rule | 0 processing errors |
| One packet | `COMPLETED`, 1 packet, 54 bytes, `OFFLINE_REPLAY` | 1 flow; duration and rate unavailable as expected | 0 alerts | 0 processing errors |

Feature 2 used the explicit test-only CIDR `192.0.2.0/24`. The five-packet replay's rate used packet capture timestamps; replay processing throughput remained a separate metric. No generated alert was represented as live traffic.

After rebuilding/restarting the backend, the database still returned the earlier completed capture, the saved DDoS configuration, a completed Feature 10 `PCAP_REPLAY` job, and the Feature 11 incident with 13 evidence entries. This verifies persistence for those exercised records.

Successful and rejected uploads left **0 files / 0 bytes** in the backend temporary upload directory. Persistent Feature 1 packet sidecars remained under the isolated app-data volume. Interruption cleanup after killing an in-flight upload was not exercised.

Feature 12 performance-run tables and Feature 9 AI/ML dataset/model tables were empty in this disposable database, so persistence of those record types was not claimed. No generated report files were present.

## Browser, TLS, and one-way boundaries

No browser automation driver was installed. The available Edge headless attempt previously exited with a GPU-runtime failure; the working run used HTTP requests and a raw WebSocket handshake, not browser automation. Therefore the status is **not** `BROWSER_VERIFIED`. Browser Back/Forward, scroll reset/restoration, visible role redirects, and browser console behavior remain open checks.

Nginx is an internal HTTP proxy on a loopback-published port. This does not provide internet-facing TLS. A real host-facing HTTPS terminator, HSTS boundary, trusted proxy chain, and externally observable forwarded-header behavior were not tested.

No genuine Npcap/live-interface input or physical data diode was exercised. Software one-way properties cannot establish physical isolation. Enforcement remains inactive and NO-GO.

## Regression results

| Check | Result |
|---|---|
| Focused enforcement persistence tests | **15 passed**, 1 warning. Includes autoflush-disabled and foreign-key-enabled preview/approval audit regression. |
| Focused migration tests | **5 passed**, 8 warnings. Includes nullable duration and flow-ID width migration checks. |
| Full backend suite | **520 passed**, 240 warnings, 441.85 seconds. The first collection attempt hit a protected `C:\Users\prith\.config` path through Scapy; the successful full run redirected XDG config/cache to the task's temporary folder and left the user profile and repository test cache untouched. |
| Frontend tests | **91 passed**, 0 failed. |
| Frontend production build | Passed; Vite transformed 2,973 modules. Existing stale Browserslist data warning remains. |
| Docker Compose configuration | Passed. |
| PostgreSQL migration, concurrency, API, and PCAPNG integration | Passed for the scoped checks described above. |
| Browser navigation/scroll automation | **Not verified**; no usable browser driver/runtime. |
| `git diff --check` | Passed after the final documentation update. |

## Status boundary and remaining blockers

- `CONFIGURATION_VALIDATED`: achieved.
- `IMAGE_BUILT`: achieved.
- `CONTAINER_STARTED`: achieved.
- `DATABASE_INTEGRATION_TESTED`: achieved for isolated PostgreSQL migrations, schema, persistence, approval/provider/job concurrency, and recovery checks.
- `API_INTEGRATION_TESTED`: achieved for deployed health/auth/role checks, Feature 1/2/3 replay path, Feature 10/11 reads, Feature 12/13 status, and WebSocket upgrade.
- `BROWSER_VERIFIED`: **not achieved**.
- `DEPLOYMENT_VERIFIED`: **not claimed**. This was an isolated local validation, not a production host or public deployment.

Remaining checks before production or judge claims:

1. Run route, role redirect, Back/Forward, nested scroll, and reconnect checks in a supported real browser.
2. Configure and test host-facing HTTPS, HSTS, trusted proxy hops, secret rotation, backups, restore, and monitored storage capacity in the target environment.
3. Exercise failed-parser and interrupted-upload cleanup in the deployed container.
4. Verify Feature 12 and Feature 9 persistence only when actual test records are intentionally created; no values or model records were fabricated here.
5. Verify a genuine approved passive interface only when authorized; no live capture was started in this validation.
6. Keep physical one-way evidence `NOT_VERIFIED` and local enforcement NO-GO until independently assessed.

This result does not claim full SIH26145 compliance or production readiness.
