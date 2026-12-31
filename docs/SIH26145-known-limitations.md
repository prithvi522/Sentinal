# SIH26145 known limitations and external verification

**Updated:** 2026-12-24. These limits are evidence boundaries, not claims of completion. Check the live deployment before a demonstration because database records and host availability can change.

## Live capture and passive hardware

- Source code and fixtures cover passive capture lifecycle and replay, but no live capture session was started for this work. Historical readiness documentation records a Windows host where Scapy/Npcap was unavailable to the application and no approved interface was configured; that finding was not rechecked on 2026-12-22.
- A successful provider status or capture session does not prove that a physical interface is receive-only. Actual approved interface, permission, packet delivery, counters and worker shutdown require authorized host verification.
- Software-level Feature 13 checks cannot prove a physical TAP/data diode, wiring direction, blocked return path, NIC capabilities or absence of host-level routes. Hardware is **NOT_VERIFIED** unless the actual hardware is independently inspected and accepted by an authorized reviewer.
- NetFlow/IPFIX/sFlow-style normalized record ingestion is not evidence of a native collector/exporter listener or protocol interoperability.

## Features 2–8

- Feature 2 DNS/TLS/QUIC/fingerprint values depend on what the capture contains and what the passive parser can observe. Missing fields remain unavailable. No TLS payload decryption occurs.
- Directional/exfiltration results require valid administrator-configured protected CIDRs. Private address space alone does not identify the protected network.
- Features 3–8 require valid saved administrator configuration. No configuration from the operational database was inspected in this work; thresholds, CIDRs, active engines and live results are therefore not asserted.
- Unit and replay tests establish deterministic code behavior for tested fixtures. They do not establish live detector accuracy, production false-positive rate, coverage of all threat variants, or continuous operating state.

## Feature 9 AI/ML

- No current operational dataset, model artifact, promoted model, independent test set, or live inference record was read from the configured database.
- Synthetic demo fixtures are not model-training evidence. A model remains not ready unless the real dataset, capture-level split, training, independent evaluation, artifact validation and administrator promotion succeed.
- Dataset representativeness, class balance, label correctness, drift, precision/recall and confidence calibration require real independently reviewed evidence. A reported heuristic or raw vote score is not a calibrated probability.

## Feature 10 threat intelligence

- Local import, exact/CIDR correlation, explicit replay/historical jobs and a guarded `LIVE_SENSOR` subscriber are implemented. The subscriber requires the authorized active capture ID and `LIVE_CAPTURE` source markers; a genuine live interface was not available for end-to-end validation in this work.
- VirusTotal, ThreatFox, AbuseIPDB and Shodan lookups require saved administrator policy, an exact provider and IOC allowlist, server-side credentials, an approved/enabled/unexpired source, a public eligible indicator, and an explicit administrator click. No real provider request was made. Mocked provider tests do not verify credentials, quotas, account permission or provider availability.
- Provider request limits now use one atomic database bucket per provider account, shared across backend workers. Circuit-breaker state remains process-local. A disposable PostgreSQL test verified 10 concurrent claims across two service objects with exactly 5 granted and 5 rate-limited. The administrator configuration currently supplies a single requests-per-minute cap applied separately to each provider. Actual provider-specific contractual quotas and external provider access were not verified.
- Correlation jobs created after the additive Phase 8.1 migration persist source mode, capture reference, configuration version, processing progress, result state and lifecycle events independently of result rows. Startup marks queued/running jobs `INTERRUPTED` without restarting them or repeating provider requests. Legacy jobs predating the migration remain `LEGACY_UNKNOWN` when no source evidence was retained; their original mode cannot be reconstructed.
- A local IOC equality match is not proof of compromise or an independent reputation verdict. Provider and source confidence is only available when supplied by that source.
- Protected IP/domain indicators must not be transmitted externally without explicit authorization and a data-disclosure review.

## Feature 11 incidents and reporting

- Incident correlation is an explicit configured administrator action and uses stored evidence. It is not an automatic incident pipeline for every alert.
- Existing incident snapshots and digests are application integrity checks, not immutable cryptographic chain-of-custody. Actual database records and user assignments were not inspected.
- The new Copilot `security_report_generation` action returns a structured alert JSON object from a persisted record. It does not create a PDF or persistent report. PDF export is available only through existing module exporters where implemented and when the required library is present.

## Feature 12 performance

- No real PCAP benchmark or hardware measurement was performed in this implementation pass. 15,000 flows/s, 100 Mbps and bounded latency remain proposal targets, not measured results.
- Synthetic benchmark measurements are not live network capacity. A reproducible report needs dataset hash/source authorization, duration, software/hardware settings, CPU/memory, queue depth, latency distribution, dropped records and errors.
- Results must not be compared without matching capture, environment and benchmark configuration.

## Feature 13 and enforcement

- Feature 13 source scanning and tests are evidence about reviewed software paths only; dynamic imports, native dependencies, wrappers, host configuration and hardware can be outside that evidence.
- Enforcement Phase 4.2 is scaffolding and retains a **NO-GO** decision. H-5 named-pipe/service identity remains open until real disposable-Windows integration evidence is independently reviewed.
- No helper/service, named pipe, scheduled task, firewall operation or enforcement path was activated. Detections are not automatically connected to enforcement. Monitoring and enforcement are separate trust boundaries.

## Copilot

- The 20 registered capabilities are deterministic, read-only local-record actions tested with temporary SQLite fixtures. They return evidence and provenance and use `NO_DATA` when records are absent.
- IOC capabilities search only approved, enabled local Feature 10 sources and can display previously stored provider summaries. They never initiate provider requests or calculate an external reputation score.
- MITRE mapping is a small explicit mapping table; unmatched categories return `NO_MAPPING`. It is not a complete ATT&CK technique catalogue.
- Passive recommendations are advisory text from local rules. They cannot execute containment, scan, shell commands, or firewall changes.
- General free-form chat is separate from the 20 actions. Optional AI providers may be unavailable and can transmit user-supplied prompt/context when configured. AI prose is not measured traffic evidence.

## Database and deployment

- The backend supports SQLAlchemy/PostgreSQL code paths, and migrations/tests exist, but this work did not connect to the configured non-local database or run any migration there.
- The Phase 9 migration runner now makes schema changes explicit and ordinary API startup no longer runs `create_all` or migration helpers. A pending/unknown revision leaves readiness degraded and skips database-backed startup recovery.
- Phase 9.1 built and started the actual frontend/backend/PostgreSQL images in a unique local Compose project. PostgreSQL 17 connectivity, migration, health, auth, API, WebSocket, persistence, and synthetic replay were exercised. This evidence applies only to the disposable test stack and does not verify the configured application database or target production host.
- PostgreSQL migration revisions through `20261224_0007_unidirectional_flow_id_width` applied; an idempotent repeat applied zero migrations. Conditional approval claims, shared provider rate limits, stale Feature 10 job recovery, and duplicate-job protection passed the scoped disposable PostgreSQL checks.
- Runtime testing found and fixed two deployment filesystem issues, two PostgreSQL Feature 1/2 schema mismatches, and PostgreSQL enforcement audit insert ordering/timezone comparison. Details and exact evidence are in the Phase 9.1 report.
- The Compose topology uses one API process. WebSocket tickets, live capture/replay and other job managers are process-local; multiple API replicas/workers are not supported. Feature 10 database-coordinated status/rate limits do not make every background task multi-process safe.
- Capture sidecars, AI/ML artifacts and reports use configured persistent application storage in Compose. Uploads use bounded temporary storage, terminal workers remove their temporary files, and startup removes stale UUID upload files after 24 hours. Cleanup of files held by a dead process is age-based and not cross-instance coordinated.
- Backend and frontend containers ran non-root with read-only root filesystems and healthy checks; the DB had no published host port. Nginx was verified only as a loopback HTTP proxy. Host-facing HTTPS/HSTS and production proxy trust remain untested.
- Disposable admin/analyst roles, saved DDoS configuration, completed captures, Feature 10 correlation metadata, and Feature 11 incident/evidence persisted across backend recreation. Feature 12 run history and Feature 9 dataset/model tables were empty, so persistence for those record types was not claimed; no report files were present.
- Static SPA paths returned HTTP 200 and a ticketed WebSocket upgraded to 101. No usable browser driver/runtime was available, so route rendering, role redirects, Back/Forward, nested scroll behavior, and reconnect UI were not browser-verified. No SSE endpoint was found.
- Successful and rejected uploads left the temporary upload directory empty. Cleanup after interruption of an in-flight upload was not exercised.

See [Phase 9 deployment readiness](SIH26145-phase9-deployment-readiness.md) for exact scope, commands and acceptance gates.

### Phase 9.1 runtime integration update — 2026-12-24

- Rebuild validation: backend 522 passed, 244 warnings; frontend 93 passed; Vite 8.4.6 production build passed with 2,930 modules transformed. Pydantic, SQLAlchemy, python-jose, reportlab, Scapy, FastAPI lifespan, and pytest cache warnings remain.
- Synthetic PCAPNG replay through deployed Nginx/API completed: five packets/270 bytes yielded one Feature 2 flow and one configured Feature 3 alert, zero processing errors; one packet/54 bytes yielded a flow with duration/rate unavailable and zero alerts.
- Status remains short of production verification: browser automation, host TLS, genuine passive capture, real threat-intelligence providers, Feature 9 model readiness, representative Feature 12 capacity, physical data diode, and enforcement activation were not verified.

See [Phase 9.1 runtime integration validation](SIH26145-phase9.1-runtime-integration-validation.md) for detailed evidence and limits.

### Phase 9.2 deployed browser update — 2026-12-24

- Installed Edge 159.0.4402.78 was driven against the isolated local Compose deployment. All 13 feature URLs, Feature Demo Center, Threat Map, Command Center, and Copilot rendered their expected headings. Feature Demo Center highlights its parent navigation group rather than a separate leaf item. Unknown routes redirect through `/` to the authenticated role dashboard; there is no dedicated not-found page. `/security-center` is not a registered route; `/command-center` is the Security Operations Overview.
- Admin and Analyst portal logins, wrong-portal denial, role-specific logout, Admin configuration GET (200, `UNCONFIGURED`), and Analyst restricted GET (403) passed. Analyst direct entry to `/admin/users` redirected to `/dashboard` without exposing the Admin page.
- Admin in-app links opened User Management, Capture & Network Management, and Detection Management. The initial-auth role-check race in `ProtectedRoute.jsx` was fixed so the guard remains in its loading state until AuthContext hydration completes. An isolated browser check with a mocked Admin profile then passed direct entry and hard reload for `/admin/users`; other Admin-only pages were not rechecked in the browser. Retest all Admin routes in the target deployment before claiming complete route-refresh coverage.
- Browser Back/Forward restored the main Feature 3/Feature 10 scroll offsets (260/190 px). Feature 10 refresh stayed on the correct page with its heading below the sticky header, but its pre-refresh manual offset was not retained. At a short viewport the sidebar had a separate scroll range; its offset reset after route navigation and Back.
- Nginx health/static/API proxy and authenticated ticketed WebSocket status delivery/reconnect passed. The WebSocket message was a service status payload; no traffic was generated. No SSE endpoint was found. The repository Nginx listener is HTTP-only. A temporary loopback TLS edge was used for browser testing and emitted no HSTS header; host-facing HTTPS/HSTS remains unverified.
- Phase 9.2 originally passed 91/91 frontend tests and transformed 2,973 build modules. Follow-up validation passed 98/98 frontend tests and the build transformed 2,934 modules. The attempted full backend suite stopped during collection: `test_admin_configuration_access.py` could not import `promote_user_to_admin` from `scripts`, and `test_botnet_replay_integration.py` could not import `scripts.benchmark_botnet_detection`. Browser/deployment evidence is local and partial; no live NIC capture, production host, external TLS proxy, physical one-way path, or enforcement operation was tested.

See [Phase 9.2 deployed browser validation](SIH26145-phase9.2-browser-validation.md) for route-level evidence and the exact isolation boundary.

## Immediate verification needed before claiming judge readiness

1. Re-run current backend/frontend tests and production build in the exact deployment environment.
2. Run a PCAP/PCAPNG end-to-end replay with retained capture ID, flow/alert evidence, source mode and actual result snapshots.
3. Inspect valid configuration and run states using authorized database-backed endpoints; never infer settings from UI defaults.
4. If live capture is in scope, verify provider/interface access and a new authorized session with actual packet counters and clean worker shutdown.
5. Complete an independent, capture-group-separated ML evaluation before promoting/reporting a model.
6. Configure and authorize external intelligence only if needed; record provider, request type, timeout/rate behavior, returned provenance and what indicator data leaves the environment.
7. Run and save a real benchmark on the target host; do not use proposal targets as results.
8. Inspect deployment exposure, database migration state and Docker/Compose health on isolated infrastructure.
9. Obtain independent physical one-way hardware evidence. Leave it `NOT_VERIFIED` until completed.
10. Keep optional enforcement NO-GO pending separate Windows integration and activation review.

