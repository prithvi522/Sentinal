# Feature 10: Threat Intelligence and IOC Correlation

## Design and scope

Feature 10 is a local indicator repository and a capture correlation job. Its data flow is:

1. An administrator uploads an offline STIX bundle, JSON IOC array/object, or CSV with an explicit column map.
2. The parser normalizes supported values and retains each source record and source provenance. Invalid records remain reviewable but are not matchable.
3. Every imported feed starts `PENDING_REVIEW` and disabled. An administrator must approve it and then enable it.
4. An administrator explicitly selects a completed Feature 1 capture and starts correlation. The job reads retained Feature 1 packet metadata, Feature 2 flow records, persisted Feature 3–8 histories/observations, and Feature 9 assessments where those records are available.
5. Analysts can read the overview, approved/enabled indicators, and correlation evidence. Administrator-only configuration, import, approval, enablement, deletion, job management, and retention operations remain server-authorized.

Local parsing and correlation make no external feed, TAXII, reputation-provider, DNS, or monitored-host network requests. `MATCH_CONFIRMED` means an observed normalized value equals a retained indicator from an enabled, approved source; it does not prove compromise. Source confidence and severity are shown only when supplied by that source. A separate administrator-only provider lookup can be made only after the external policy, provider allowlist, exact IOC-ID allowlist, server credential, active source and public-indicator checks all pass.

## Supported import data

- STIX 2.0/2.1 bundle JSON with a single supported equality pattern for IPv4, IPv6, domain, URL, or file MD5/SHA-1/SHA-256. Unsupported or compound patterns are retained as invalid records with a reason.
- JSON IOC arrays or objects containing `iocs`/`indicators` and a supported type/value pair.
- CSV only when an administrator supplies the column names for `value` and `ioc_type`; optional columns can map source reference, first/last seen, expiry, source confidence, and source severity.
- Indicators: IPv4, IPv6, IPv4/IPv6 CIDR, domain, HTTP(S) URL, MD5, SHA-1, SHA-256, JA3, JA3S, and JA4. Domains are IDNA-normalized. Domain matches compare the observed name to the exact indicator and its parent suffixes; IPs, URLs, hashes, and TLS fingerprints require exact normalized equality. IP indicators also match an imported CIDR by address containment. The correlation evidence records `EXACT` or `CIDR_CONTAINS` and the actual observed address.

No type is inferred from arbitrary strings. Invalid values and unsupported metadata become `IOC_INVALID`/invalid import records; they are not coerced to a match.

## Configuration and operation

API prefix: `/api/v1/unidirectional/threat-intelligence`.

- `GET /status`: authenticated readiness/counts; it reports no imported intelligence until persisted records exist.
- `GET`/`PUT /configuration`: administrator-only. Upload size, records/import, correlation batch and run caps, and retention windows are required inputs; the backend has no implicit operational settings.
- `POST /imports/validate` and `POST /imports`: administrator-only offline file actions.
- `POST /feeds/{feed_id}/approve`, `PATCH /feeds/{feed_id}`: explicit review and enablement.
- `GET /iocs`, `GET /correlations`, and `GET /correlations/{id}/evidence`: authenticated, paginated read paths. Analysts see only approved/enabled indicator records.
- `POST /correlations/run`: administrator-only explicit action requiring a completed capture.
- `POST /correlations/jobs/{job_id}/cancel` and `POST /retention/prune`: administrator-only explicit actions.
- `GET /correlations/jobs/{job_id}/events`: administrator-only bounded lifecycle/audit history for the persisted job.
- `GET /providers/status`, `GET /providers/lookups`, `POST /providers/{provider}/lookup`: administrator-only policy/status/audit and explicitly clicked lookups. Provider URLs and raw indicators are never accepted from callers.

External enrichment is disabled by default. Enabling it requires an administrator-saved provider allowlist, an allowlist of exact locally stored IOC IDs, and a positive per-minute cap. Only public IPs, public-domain syntax and supported file hashes are eligible; CIDRs, full URLs, fingerprints, private/reserved addresses and local-use domains are blocked before egress. Provider credentials remain server-side. Responses are minimized into a provider-specific summary and digest; raw requests, credentials, and full responses are not stored. Copilot and ordinary dashboard/hunter reputation paths do not trigger a lookup. A shared database fixed-window bucket is maintained independently for each provider account; every actual request attempt, including a retry, claims a slot atomically. Provider requests were not made during implementation; mocked HTTP response tests do not prove external provider account access or availability. The configured policy currently supplies one administrator-set per-minute cap that is applied separately to each provider. The database clock must be synchronized; a forward clock jump can expire a window early, while a backward jump retains the existing window until its UTC expiry. Circuit-breaker state remains process-local and affects availability, not the shared request cap.

Correlation result semantics:

- `MATCH_CONFIRMED`: exact normalized observed value or an imported CIDR matched a source valid under that run's time semantics.
- `IOC_EXPIRED`: exact observed value matched only expired source records.
- `NO_MATCH`: the value was checked while an enabled, approved, unexpired source was available and no IOC matched.
- `INTELLIGENCE_UNAVAILABLE`: no enabled, approved, unexpired IOC source was available, so a negative match cannot be concluded.
- `IOC_INVALID`: an observed value could not be normalized as the field's declared type.
- `INSUFFICIENT_DATA`: the source record had no supported observed IOC fields.

Correlation jobs use configured batches and a configured output cap. Packet metadata is streamed from the existing Feature 1 sidecar. Feature 2 flow summaries and detector history APIs are currently persisted as bounded JSON/history responses; Feature 3–8 records are read with the existing 500/1000 item limits per history source, so older detector history beyond those existing limits is not included in one run. The job's `records_truncated` flag indicates when the configured correlation output cap is reached. Do not interpret a truncated job as a complete capture analysis.

## Live and historical provenance

Completed-capture jobs are explicitly `PCAP_REPLAY` or `HISTORICAL_ANALYSIS`; historical mode requires an explicit time range and validates IOC `first_seen`/import time and expiry against each observation timestamp. Replay checks validity at correlation time. A bounded Feature 10 subscriber is started only by the existing authorized live-capture start action, and accepts only Feature 2 records carrying matching `LIVE_CAPTURE` provenance and the active capture ID. Stop is requested by the authorized live-capture stop flow. The worker matches local data only; it never performs provider lookups. This application path has unit-test coverage but was not verified against a genuine live interface in this work. Synthetic/demo source markers are excluded from operational correlation.

## Persistence and startup

The core Feature 10 tables remain in existing SQLAlchemy metadata. Phase 8.1 adds `sih_threat_intel_provider_rate_windows`, `sih_threat_intel_correlation_job_metadata`, and `sih_threat_intel_correlation_job_events` through the explicit additive migration `ensure_threat_intelligence_reliability_persistence`; those tables are excluded from the ordinary `create_all` call. Existing tables and rows are not reset or rewritten. The migration supports SQLite and PostgreSQL, validates required columns, indexes and foreign keys, and seeds only four zero-count provider buckets. The real configured database was not contacted during implementation. Correlation/live workers are never started by backend startup; startup only marks persisted queued/running jobs interrupted.

## Reproducible local benchmark

Run `python backend/scripts/benchmark_sih_threat_intelligence.py --observations 2000 --indicators 1000 --batch-size 250` from the repository root with the backend environment available. The script creates only a temporary SQLite database and temporary Feature 1 metadata sidecar, uses RFC 3849 documentation IPv6 values, and makes no network requests. It reports elapsed correlation time, processed observed fields per second, generated correlation row count, CPU time, and traced Python peak memory. These synthetic fixture measurements describe the local matcher path only; they are not live network throughput, detector accuracy, or production capacity claims. No benchmark result is recorded here because a run must be performed on the machine and environment being evaluated.

## Limitations and verification claims

- TAXII clients, scheduled feed refresh and outbound feed sync are not implemented. Provider reputation lookups exist only behind the administrator policy and explicit single-IOC action described above.
- Correlation only sees fields retained by the existing capture/detector services. Missing metadata remains unavailable; packet payloads are not inspected.
- Matching is source equality, not reputation assessment or proof of a threat.
- Software-level absence of outbound calls in this code path does not prove physical data diode isolation.
- An empty local repository produces `NO_INTELLIGENCE_IMPORTED`/`INTELLIGENCE_UNAVAILABLE`; this is not evidence that traffic is benign.
