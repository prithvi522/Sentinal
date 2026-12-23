# Feature 11: Incident Management and Investigation

## Architecture

Feature 11 is a separate `/api/v1/unidirectional/incidents` API, its own SQLAlchemy models in `backend/app/models/incident_management.py`, a service that snapshots source evidence, and the `/unidirectional-defense/incident-management` React page. It uses the application's existing database, authentication dependencies, role checks, API client, navigation, and authenticated alert WebSocket. The existing `/incidents/plan` endpoint remains separate.

No incidents or background jobs are created at startup. Correlation runs only after an administrator saves a valid policy and explicitly submits a run with a reason. The configured per-run limits bound source records and capture flow references.

## Source records and provenance

- Features 3–8 are loaded from their existing alert tables. Feature 1 capture rows and Feature 2 flow summaries are attached as contextual evidence only; they do not create incidents by themselves.
- Feature 9 assessment results are eligible only when their stored result says `alert_published: true`.
- Feature 10 records are eligible only for `MATCH_CONFIRMED`; expired or otherwise invalid IOC matches are retained for review but do not become incident candidates.
- Feature 10 provider enrichment is included only as sanitized source context from an already completed administrator-requested lookup. It supplies no incident severity or confidence and cannot increase the detector's severity.
- Records marked as simulated/demo/Attack Simulator data are excluded.
- Feature 11 stores a source snapshot and SHA-256 content digest. A later version of a source record creates another evidence snapshot; original detection rows are not edited or removed. This is an application integrity check, not a cryptographic chain-of-custody claim.
- Missing timestamps, addresses, flow identifiers, confidence, and severities remain unavailable. Feature 11 does not assign an incident confidence score.

## Correlation policy

An administrator must explicitly configure a positive time window, maximum source-record and capture-flow batch sizes, and one or more rules. No operational policy is prepopulated.

Supported evidence rules are:

- `SHARED_FLOW_ID`: exact shared flow identifier.
- `SHARED_IOC_ID`: exact shared IOC identifier.
- `EXPLICIT_EVIDENCE_REFERENCE`: a source record explicitly references another source record.
- `SHARED_CAPTURE_IP_WITHIN_WINDOW`: an observed IP in common, the same capture, and real event timestamps within the configured window.
- `SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW`: a shared domain under the same capture and timestamp requirements.
- `SHARED_CAPTURE_TLS_WITHIN_WINDOW`: a shared TLS fingerprint under the same capture and timestamp requirements.

Capture ID, time proximity, or severity by itself never joins records. Shared addresses, domains, fingerprints, or IOC matches do not establish common ownership, attacker identity, or compromise. Every pairwise decision records the rule, supporting and missing evidence, modules, and correlation time.

## Severity and lifecycle

Incident severity is the highest recognized severity among retained supporting source records (`CRITICAL > HIGH > MEDIUM > LOW`). It is `UNAVAILABLE` when source severity is unavailable. Original source severity and confidence remain on each evidence snapshot; no confidence is inferred for an incident.

Feature 10 correlation job mode, capture reference, configuration version, result state and progress are persisted independently of correlation evidence rows. Incident enrichment continues to use only persisted confirmed IOC matches; job lifecycle recovery never repeats provider requests or creates replacement correlations.

Statuses are `NEW`, `OPEN`, `INVESTIGATING`, `CONTAINMENT_RECOMMENDED`, `RESOLVED`, `CLOSED`, and `REOPENED`. Status changes require a reason, and resolution/closure requires a longer explanation. `CONTAINMENT_RECOMMENDED` is a case label only: this module does not send packets, scan, block traffic, or execute mitigation.

## Permissions and audit

The API uses the current active user and role from the database. Administrators configure correlation, run correlation, assign analysts, and read the full audit endpoint. Analysts can read incident details, add notes, link verified source evidence, and make only the permitted status transitions. Neither role can edit/delete original detection records through this module.

Incident status, assignment, note, evidence, merge, creation, and correlation refresh changes create audit records with actor, previous/new values, reason, and timestamp as applicable. Assignment and status histories are available with incident details; the paginated full audit endpoint is administrator-only. Incident update WebSocket events are sent through the existing manager only to sockets whose current database role is active and allowed.

## API routes

All routes below are under `/api/v1/unidirectional/incidents`:

- `GET /dashboard`
- `GET /` (paged search/filter)
- `GET /{incident_id}` and `GET /{incident_id}/alerts`
- `GET /{incident_id}/audit` (administrator)
- `GET /analysts` (administrator)
- `GET /correlation-policy` and `PUT /correlation-policy` (administrator)
- `GET /correlation/runs` and `POST /correlation/run` (administrator)
- `PATCH /{incident_id}/assignment` (administrator)
- `PATCH /{incident_id}/status`
- `POST /{incident_id}/notes`
- `POST /{incident_id}/evidence`

## Persistence, performance, and limitations

The module adds its tables and indexes to the existing SQLAlchemy metadata. The application's additive `Base.metadata.create_all` startup behavior creates missing tables without dropping existing tables or rows. No database reset is used. Indexes cover incident status/update time, severity/category, observed timestamps, source references, capture/flow/IOC evidence, and audit/note/run timestamps.

Correlation uses explicit, bounded batches and runs synchronously only after an administrator request; it does not run in packet-ingestion callbacks. It is not an asynchronous cancellable worker. Capture flow summaries are currently stored as JSON in the existing capture row, so a single very large capture can still require loading that row's JSON even though batches and the number of referenced flows are capped. Results depend on the source records retained by Features 1–10 and on their actual metadata.

## Manual verification

1. Start the existing backend and frontend using the project's normal development launchers.
2. Sign in as an administrator, open **Incident Management**, and verify that policy is `UNCONFIGURED` until saved.
3. Configure a policy and explicitly run correlation with a reason. Confirm created cases point to stored source records and show the matching evidence rule.
4. Open a case and inspect source snapshots, related alert/flow/capture/IOC sections, status and assignment histories, and notes.
5. Sign in as an analyst. Verify incident reads, notes, evidence linking, and allowed status transitions while policy, assignment, run, and full audit endpoints remain forbidden.
6. Verify that no source alert row changes and that the module performs no response or network action.

Incident correlation is evidence-based; it does not prove attacker identity or compromise.
