# SIH26145 Feature 10: Threat Intelligence and IOC Correlation

## Design and scope

Feature 10 is a local indicator repository and a capture correlation job. Its data flow is:

1. An administrator uploads an offline STIX bundle, JSON IOC array/object, or CSV with an explicit column map.
2. The parser normalizes supported values and retains each source record and source provenance. Invalid records remain reviewable but are not matchable.
3. Every imported feed starts `PENDING_REVIEW` and disabled. An administrator must approve it and then enable it.
4. An administrator explicitly selects a completed Feature 1 capture and starts correlation. The job reads retained Feature 1 packet metadata, Feature 2 flow records, persisted Feature 3–8 histories/observations, and Feature 9 assessments where those records are available.
5. Analysts can read the overview, approved/enabled indicators, and correlation evidence. Administrator-only configuration, import, approval, enablement, deletion, job management, and retention operations remain server-authorized.

This path makes no feed, TAXII, reputation-provider, DNS, or monitored-host network requests. It does not read packet payloads, score an IOC, or claim that a match proves compromise. `MATCH_CONFIRMED` means an observed normalized value equals a retained indicator from an enabled, approved source. Source confidence and severity are shown only when supplied by that source.

## Supported import data

- STIX 2.0/2.1 bundle JSON with a single supported equality pattern for IPv4, IPv6, domain, URL, or file MD5/SHA-1/SHA-256. Unsupported or compound patterns are retained as invalid records with a reason.
- JSON IOC arrays or objects containing `iocs`/`indicators` and a supported type/value pair.
- CSV only when an administrator supplies the column names for `value` and `ioc_type`; optional columns can map source reference, first/last seen, expiry, source confidence, and source severity.
- Indicators: IPv4, IPv6, domain, HTTP(S) URL, MD5, SHA-1, SHA-256, JA3, JA3S, and JA4. Domains are IDNA-normalized. Domain matches compare the observed name to the exact indicator and its parent suffixes; IPs, URLs, hashes, and TLS fingerprints require exact normalized equality.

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

Correlation result semantics:

- `MATCH_CONFIRMED`: exact normalized observed value matched a non-expired indicator.
- `IOC_EXPIRED`: exact observed value matched only expired source records.
- `NO_MATCH`: the value was checked while an enabled, approved, unexpired source was available and no IOC matched.
- `INTELLIGENCE_UNAVAILABLE`: no enabled, approved, unexpired IOC source was available, so a negative match cannot be concluded.
- `IOC_INVALID`: an observed value could not be normalized as the field's declared type.
- `INSUFFICIENT_DATA`: the source record had no supported observed IOC fields.

Correlation jobs use configured batches and a configured output cap. Packet metadata is streamed from the existing Feature 1 sidecar. Feature 2 flow summaries and detector history APIs are currently persisted as bounded JSON/history responses; Feature 3–8 records are read with the existing 500/1000 item limits per history source, so older detector history beyond those existing limits is not included in one run. The job's `records_truncated` flag indicates when the configured correlation output cap is reached. Do not interpret a truncated job as a complete capture analysis.

## Persistence and startup

The existing backend startup calls `Base.metadata.create_all`. Importing the Feature 10 API router registers seven additive tables: configuration, feeds, import history, normalized IOCs, IOC provenance, correlation jobs, and correlations. Existing tables and records are not reset or rewritten. No external migration or second database is introduced. The worker is created only by the explicit correlation endpoint; backend startup creates no Feature 10 worker.

## Reproducible local benchmark

Run `python backend/scripts/benchmark_sih_threat_intelligence.py --observations 2000 --indicators 1000 --batch-size 250` from the repository root with the backend environment available. The script creates only a temporary SQLite database and temporary Feature 1 metadata sidecar, uses RFC 3849 documentation IPv6 values, and makes no network requests. It reports elapsed correlation time, processed observed fields per second, generated correlation row count, CPU time, and traced Python peak memory. These synthetic fixture measurements describe the local matcher path only; they are not live network throughput, detector accuracy, or production capacity claims. No benchmark result is recorded here because a run must be performed on the machine and environment being evaluated.

## Limitations and verification claims

- TAXII clients, scheduled feed refresh, reputation enrichment, and outbound feeds are intentionally absent.
- Correlation only sees fields retained by the existing capture/detector services. Missing metadata remains unavailable; packet payloads are not inspected.
- Matching is source equality, not reputation assessment or proof of a threat.
- Software-level absence of outbound calls in this code path does not prove physical data diode isolation.
- An empty local repository produces `NO_INTELLIGENCE_IMPORTED`/`INTELLIGENCE_UNAVAILABLE`; this is not evidence that traffic is benign.
