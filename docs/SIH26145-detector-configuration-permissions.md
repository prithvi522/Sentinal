# SIH26145 — Detector configuration permissions and administrator setup

## Permission model

Authentication continues to resolve an active `User` and role from the database. The API does not trust a role supplied by the browser or a JWT role claim.

| Capability | Administrator | Analyst |
| --- | --- | --- |
| Read detector settings, versions, validation state, and readiness | Yes | Yes |
| Create, validate, update, enable, or disable supported configurations | Yes | No |
| View detector status, alerts, evidence, and historical results | Yes | Yes, subject to existing incident assignment rules |
| Run privileged configuration, training, correlation, or benchmark actions | Yes | No |

An Analyst configuration write still receives HTTP 403. An absent configuration is instead returned as `NOT_CONFIGURED`, with an explanation that an administrator must save the settings. Invalid, disabled, unavailable, and runtime readiness states remain separately represented.

Protected-network CIDRs are an exception to full configuration visibility: Analysts can see whether direction classification is configured and valid, but cannot see CIDR values or raw validation messages that may contain them. Admin responses retain the existing CIDR editor.

## Admin and Analyst interfaces

- Admin: open **Detection Management** in the Admin portal (`/admin/detection-management`). Features 3–8 show saved state, version, last update, validation errors, runtime readiness, and a link to each existing editor. The existing per-feature forms remain the only save controls.
- Analyst: open **Detector Readiness** in the Analyst portal (`/analyst/detection-management`). This view exposes saved Features 3–8 settings and readiness without editor controls or Admin-only live-operations diagnostics.
- Features 9–12 show read-only saved settings to Analysts on their existing feature pages. Admin-only forms and operations remain role-gated.
- Saving a configuration does not start capture, a worker, correlation, training, or enforcement.

The API response includes the current saved version and update timestamp when the persisted record is available. The persistence models retain the current configuration row and its version; they do not retain prior configuration snapshots. Therefore, a historical sequence of configuration values is not available from these endpoints. Configuration snapshot history remains a limitation and must not be inferred from the current version number.

## Feature 3–8 configuration requirements

Existing Pydantic schemas remain authoritative. No threshold or protected CIDR is guessed or created by this change.

| Feature | Admin settings and validation highlights |
| --- | --- |
| 3 — DDoS | Observation windows must be unique members of 1, 5, 10, and 60 seconds; cooldown is 0–86,400 seconds; deduplication scope is selected explicitly; metrics publish interval is a strict integer from 1 to 1,000,000 packets. At least one detector must be enabled. Enabled rules require their rule-specific threshold(s), positive rate limits where applicable, and a severity. Ratios/shares are bounded to their schema ranges; UDP reflection requires explicit service ports (1–65,535) and volume/destination thresholds. |
| 4 — Reconnaissance | Unique supported observation windows, explicit cooldown, deduplication scope, and metrics packet interval are required. At least one rule must be enabled. Enabled rules require packet count and severity plus a port-, host-, entropy-, or exploration-rate threshold as applicable. Host discovery requires explicitly selected protocols; no protocol list is inferred. |
| 5 — Botnet C2 | Admin supplies enabled state, observation windows, minimum observations and communication events (each at least 3), timing/jitter and periodicity limits, repeated destinations, concentration, cooldown, deduplication scope, packet interval, bounded source/key/observation/alert retention, and severity. Retained observations must cover minimum event counts; configured event-reference products are capped at 250,000. |
| 6 — DNS/DGA | Admin supplies enablement for DGA, tunnelling, and optional query-anomaly rules; unique 1–86,400-second windows; query minimum; entropy, ratio, length, frequency, n-gram, severity, cooldown, deduplication, packet interval, and bounded retention settings. Each enabled child detector requires its corresponding explicit thresholds. |
| 7 — Encrypted traffic | Admin selects TLS/QUIC, fingerprint algorithms, and behavior analysis explicitly and supplies observation windows, counts, retention, cooldown, deduplication, and packet interval. Fingerprint, TLS metadata-anomaly, behavior, and QUIC modes require their own thresholds and severity. Encrypted payloads are not decrypted. |
| 8 — Exfiltration | Admin supplies observation windows, minimum counts, transfer bytes/rates, outbound/inbound ratio, destination concentration, repeat/burst and baseline thresholds, cooldown, deduplication, packet interval, retention bounds, and per-indicator severity. Direction classification requires explicitly configured protected CIDRs. Never use guessed networks; an empty or invalid network setting leaves direction unavailable. |

## Other administrator-controlled modules

- Feature 9 AI/ML: configuration controls inference and explicit model/queue limits. Analysts can inspect saved configuration and model readiness, but cannot alter settings, datasets, training jobs, or model lifecycle.
- Feature 10 Threat Intelligence: Analysts can read configuration and safe status; imports, provider lookups, allowlist changes, feed review, and correlation remain Admin-controlled.
- Feature 11 Incident Management: Analysts can read the saved correlation policy and incidents within their existing assignment scope. Policy edits, correlation runs, assignments, and audit history remain Admin-controlled.
- Feature 12 Performance: Analysts can read benchmark limits, status, and historical results. Saving limits and starting or cancelling benchmarks remain Admin-only.
- Feature 13 Safety: Analysts retain read-only verification and status views. Verification execution, hardware evidence updates, and finalization remain explicit Admin actions.

## Initial administrator provisioning

Public registration continues to create Analysts. To explicitly provision a new Admin, run the CLI from `backend/`:

```powershell
python -m scripts.provision_admin administrator@example.invalid
```

The operator supplies a full name, confirms the exact email, and enters the password twice through non-echoing prompts. The CLI uses the application's salted scrypt password hash, creates a new active Admin account, and refuses to modify an existing account (including an existing Analyst). It has no default credentials, does not issue a token, and was not run for this change. Run it only against the intended application database after verifying the operator's database target.

## Lifecycle and status interpretation

1. Admin opens the existing editor and supplies all required values.
2. The API validates the request against the existing schema and documented bounds.
3. A successful explicit save persists a version and update timestamp.
4. Read APIs return current settings and status to both roles; write endpoints continue to require `admin`.
5. A missing row is `NOT_CONFIGURED`; invalid persisted data is `INVALID_CONFIGURATION`; a valid disabled setting is `DISABLED`; unavailable dependencies are `UNAVAILABLE`. Runtime status may additionally be `READY`, `RUNNING`, `PROCESSING_RECORDS`, or `ERROR`.

Configuration persistence retains the most recent row/version, not a series of prior snapshots. Admins can inspect the current version, timestamp, and updater where returned, but cannot retrieve superseded values. No initial settings, network ranges, live capture, or enforcement action is generated automatically.

## Verification

- Targeted backend detector/auth regression suite using isolated SQLite overrides: **258 passed**. The final Feature 8 readiness edge-case test: **2 passed**.
- Frontend tests: **98 passed**.
- Production build: passed.
- `git diff --check`: passed; Git reported existing line-ending conversion warnings only.
- Full backend collection is blocked: **521 tests collected, 1 collection error** in `tests/test_botnet_replay_integration.py` because `scripts.benchmark_botnet_detection` is missing. The full backend suite was therefore not run; this unrelated missing module was not added or bypassed.
- Remote database: not accessed.
- Account provisioning: not run.

## Remaining risks

- Historical configuration snapshots are not stored; only current settings and version metadata are available.
- Each environment still needs an operator to supply valid detector thresholds and, for Features 3 and 8, approved protected CIDRs.
- A newly provisioned Admin must sign in through the Admin portal. Existing accounts are intentionally never promoted or overwritten by this CLI.
