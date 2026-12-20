# SentinelAI Phase 4.2 — Enforcement Finding Remediation

**Review date:** 2026-12-20
**Scope:** Non-operational changes to the Phase 4 helper and watchdog scaffolding.
**Readiness:** **NO-GO** for service installation, API-to-helper execution, or firewall enforcement.

## Executive assessment

Phase 4.2 adds a durable application-side lease handoff record, an idempotent watchdog lease acknowledgement, a database-backed authorization-proof issuer, strict proof verification, helper-local durable audit/replay stores, and explicit watchdog-store provisioning. The code now refuses to treat a sent request as a lease acknowledgement and refuses to proceed from a missing or unverifiable lease receipt.

These components are not wired into the Phase 3 API or a Windows service. The API operational guard remains in place: an administrator claim is persistence-only and leaves the operation `REQUESTED`; there is no API-to-pipe call. The helper/watchdog have no production key provider, Windows service host, real firewall adapter, or verified OS readback. A watchdog acknowledgement does not prove an independently running watchdog. No approval, lease receipt, or audit event can by itself establish `ACTIVE_VERIFIED`.

### High finding disposition

| Phase 4.1 finding | Phase 4.2 disposition | Evidence / remaining condition |
| --- | --- | --- |
| H-1 — Apply not coupled to independent watchdog lease | **Partially remediated** | Lease outbox, idempotent watchdog receipt, reconciliation state, and proof-gated `SCHEDULED → APPLYING` are implemented. Phase 3/API integration and independent watchdog hosting remain absent. |
| H-2 — Phase 3 approval not integrated with helper authorization | **Partially remediated** | Issuance rechecks current database approval/admin/operation and lease bindings; proof is short-lived and MAC-verified; helper authorization is single-use. API/IPC integration and protected production key lifecycle remain absent. |
| H-3 — Durable audit inconsistent across helper operations | **Partially remediated** | Explicit helper-local durable audit is available; helper apply requires a durable sink, manual helper rollback is rejected, and watchdog rollback requires durable intent/result audit. There is no single connected end-to-end audit service or real adapter path. |
| H-4 — Missing watchdog SQLite silently recreated | **Remediated in code** | Existing watchdog stores require explicit provisioning, stable identity and schema version. Missing/corrupt/incompatible stores fail closed. Host ACL and deployment recovery are unverified. |
| H-5 — Named-pipe/service identity unverified | **Still open; awaiting disposable-Windows verification** | No native pipe, service, service identity, or Windows ACL was created or exercised. Mocks do not close this finding. |

## Architecture and trust boundaries

```mermaid
flowchart LR
    Admin[Authenticated administrator] --> API[Phase 3 API hard guard]
    API -->|claim only| AppDB[(Existing enforcement tables)]
    AppDB --> Requested[REQUESTED; no helper call]
    AppDB -. future explicit coordinator call .-> Outbox[Durable handoff PENDING]
    Outbox -->|idempotent lease request| WatchdogDB[(Explicitly provisioned SQLite)]
    WatchdogDB --> Ack[Read-back acknowledgement]
    Ack --> AppDB2[Persist ACKNOWLEDGED]
    AppDB2 --> Issuer[Proof issuer; checks current DB state]
    Issuer -->|short-lived MAC proof| Helper[Isolated helper dispatcher]
    Helper --> Replay[(Permanent single-use claim + request replay DB)]
    Helper --> Audit[(Helper-local durable audit)]
    Helper -->|verify receipt; persist APPLYING| WatchdogDB
    Helper -. disabled adapter only .-> OS[Windows Firewall]
    WatchdogDB -. not hosted; no real adapter .-> OS
```

The dotted application-to-coordinator edge is a future integration point, not a current API route. Application-database state and watchdog SQLite state do **not** share an atomic transaction. The app outbox is persisted first; the watchdog is asked with the same handoff/idempotency identifiers; the watchdog commits and reads back its record; only then is the receipt stored in the application database. A crash between stores leaves a pending/reconciliation state. Repeating the same request returns the same watchdog acknowledgement; mismatched reuse is rejected.

Monitoring stays separate: packet ingestion, replay, detection and alert paths have no enforcement dispatcher call. The capture interface is not used as a management channel. Static source checks and tests establish software separation only; they do not prove a physical data diode or other hardware isolation.

## Finding 1 — Apply-to-watchdog lease handoff

### Implemented

- `LeaseHandoffBinding` binds handoff and idempotency IDs, approval and operation IDs, the Phase 3 claim request ID, current administrator ID, policy and preview digests, target host and scope, approval expiry, rollback deadline, and the exact operation-owned rule names (`backend/app/services/enforcement/lease_handoff.py:28-81`).
- `LeaseHandoffCoordinator` persists pending state before calling the watchdog, validates the exact receipt, records `ACKNOWLEDGED` only after the watchdog's committed readback, and stores `RECONCILIATION_REQUIRED` on handoff errors. It retries the same durable binding (`lease_handoff.py:104-142`).
- The application model and additive enforcement table list include a durable handoff record and uniqueness/state constraints (`backend/app/models/enforcement.py:165-199`; `backend/app/db/migrations.py:16-20`). The named migration is not run in this phase.
- `SQLAlchemyEnforcementAuditStore.begin_lease_handoff` checks the active database admin, claimed approval, operation, digests, target/scope, exact claim ID and approved expiry before inserting the outbox record (`backend/app/services/enforcement/audit.py:778-870`). Acknowledgement persistence checks the receipt digest and exact handoff (`audit.py:872-925`).
- The watchdog lease insert is transactional and idempotent by operation/handoff/request/binding; it reads the committed receipt back before returning (`backend/app/services/enforcement/rollback_watchdog.py:124-299`). The helper proof path verifies that receipt and atomically moves the watchdog record from `SCHEDULED` to `APPLYING` before adapter dispatch (`authorization_proof.py:142-177`; `phase4_helper.py:622-655`).

### Remaining limitations

The coordinator has no Phase 3 API call site. The current API remains persistence-only, and the `REQUESTED` operation does not become an executable API request. There is no separately hosted watchdog process; `run_forever` is only a callable loop. Crash recovery was exercised with temporary SQLite state and retry, not with killed processes or Windows restarts. A receipt proves persisted watchdog state, not that an independent process is running.

## Finding 2 — Helper-boundary approval proof

### Implemented

The `HelperAuthorizationProof` envelope binds literal `CLAIMED` status, request ID, APPLY purpose, issue/expiry times, full lease binding, watchdog acknowledgement, version and an HMAC (`backend/app/services/enforcement/authorization_proof.py:20-61`). Its lifetime is capped at 30 seconds and cannot exceed approval or lease expiry. Domain-separated canonical JSON and constant-time MAC comparison are used (`authorization_proof.py:64-94`).

`SQLAlchemyEnforcementAuditStore.claim_helper_authorization` checks the active database role, claimed status, operation state, single-use claim ID, current expiry, and the exact live database binding for admin, approval, operation, policy/preview digests, target, scope and intended expiry. It also checks the stored watchdog receipt against its binding and digest. A helper request correlation ID is persisted once; a different request is rejected (`backend/app/services/enforcement/audit.py:974-1057`).

`AuthorizationProofVerifier` checks the MAC, request/operation IDs, policy digest, host target, purpose, time window and receipt against the watchdog store. The helper replay store adds a permanent operation/purpose authorization claim; losing the short-lived request replay row cannot make an APPLY proof reusable (`backend/app/services/enforcement/authorization_proof.py:142-177`; `backend/app/services/enforcement/phase4_helper.py:269-420`).

### Remaining limitations

The proof issuer and verifier are not wired to API-to-pipe transport. `AuthorizationProofKeyProvider` is only a protocol: there is no production key creation, Windows-protected storage, ACL, rotation, revocation, or recovery mechanism. Test keys are injected only. The database role is rechecked at issuance; revocation after issuance is bounded by the short proof expiry, not an online helper query. A crash after the permanent helper authorization claim fails closed and requires reconciliation; it cannot silently retry with a fresh request. This is an availability tradeoff, not proof of live revocation.

## Finding 3 — Durable audit enforcement

### Implemented

`SqliteHelperAuditSink` requires explicit provisioning and schema identity, uses SQLite `synchronous=FULL`, inserts events by unique event ID, rejects ID reuse with changed content, and reads back a committed event (`backend/app/services/enforcement/phase4_helper.py:102-199`). It is durable against ordinary process restart under the stated SQLite assumptions, but is not tamper-proof against a local administrator, storage owner, or compromised host.

The helper rejects APPLY when `audit_sink.durable` is not exactly true. It records request intent before dispatch and records the result after dispatch; if a write fails, the caller cannot receive a success response. Manual helper rollback remains rejected. The watchdog refuses to call its adapter without a durable sink, writes rollback intent before adapter invocation, records verified readback before storing `ROLLED_BACK`, and reports unresolved state on audit or state-store failure (`phase4_helper.py:622-661`; `rollback_watchdog.py:512-632`).

### Remaining limitations

The Phase 3 relational audit, helper SQLite audit and watchdog events are separate stores; no single, transactionally unified audit chain exists. A failure after a future real adapter side effect can leave the watchdog in `APPLYING` or rollback in progress; later reconciliation must use real authenticated readback. No real adapter or service is present, so no privileged operation was executed. Local SQLite plus application-level insert-only behavior is not cryptographic immutability or protection against privileged local modification.

## Finding 4 — Watchdog state integrity

`SqliteWatchdogStore` normal construction now requires an existing database and opens it in read/write mode without create. `provision()` is explicit and exclusive, refuses to overwrite any existing file, writes a random store ID and schema version, and validates expected metadata and operation columns on later opens (`backend/app/services/enforcement/rollback_watchdog.py:124-210`). Missing, corrupt, inconsistent or incompatible state raises an error; it is not interpreted as an empty healthy store. Helper replay and audit stores use the same explicit-provisioning distinction (`backend/app/services/enforcement/phase4_helper.py:102-199,296-382`).

Lease and rollback changes use SQLite transactions and conditional updates; duplicate identical leases are idempotent, conflicting bindings fail, and rollback ownership has a cross-process database claim. Temporary-database tests cover missing files, refusal to overwrite, corrupt files, incompatible schema, duplicate/conflicting leases, transaction rollback, re-open/recovery and claim contention (`backend/tests/test_enforcement_phase42.py:227-278`; `test_enforcement_phase4_helper_watchdog.py:450-563`).

No old watchdog file was present or migrated. Provisioning is not performed on a real helper host. File/directory ACL, backup, power-loss durability, Windows service ownership, clock rollback/jump policy and actual process-kill/reboot recovery remain deployment risks and are not established by these tests.

## Finding 5 — Windows IPC and service identity: open

No named pipe was started or created, no service or scheduled task was installed, no protected key was provisioned, and no elevated command was run. The native pipe implementation and Phase 4.1 conclusions were reviewed; Phase 4.2 tests use temporary SQLite and fake adapters. Those tests do not verify effective Windows pipe ACLs, caller token/SID behavior, service identity, process identity, key protection or IPC availability.

### Disposable-Windows verification plan — requires separate approval

On a disposable Windows VM with a snapshot and out-of-band recovery, after a separate design/activation approval:

1. Review and sign the helper/watchdog artifacts. Document dedicated service identities and the exact privileges for each. Do not run FastAPI as Administrator or SYSTEM.
2. Provision distinct protected IPC and authorization keys using a reviewed Windows-backed store. Record access controls and test denied reads, rotation, revocation, restart, and stale-key rejection. Do not use `.env` or source constants for keys.
3. Inspect effective named-pipe and state-directory ACLs. Confirm that only the approved caller/helper/watchdog principals can access them and that broad user groups are denied.
4. Exercise status-only IPC with an authorized caller, a different-SID caller, a same-SID unauthorized process, a remote client, a malformed and oversized message, a replay, a stalled client, and pipe-name contention. Capture sanitized evidence of the actual service token, SID check and response MAC validation.
5. Restart the helper/watchdog and VM while idle and during a non-destructive test operation. Verify replay persistence and recovery. Do not enable a firewall operation during IPC-only tests.
6. Have a separate reviewer assess raw logs, service configuration, ACL evidence, key lifecycle and failure behavior. Keep H-5 open until that evidence is independently reviewed.

## State transitions

| Store | Transition | Preconditions / failure behavior |
| --- | --- | --- |
| App handoff outbox | absent → `PENDING` | Current active administrator, claimed approval, exact operation and binding; transaction and audit event must commit. |
| App handoff outbox | `PENDING` / `RECONCILIATION_REQUIRED` → `ACKNOWLEDGED` | Exact watchdog receipt, store ID and acknowledgement digest validate and persist. |
| App handoff outbox | `PENDING` → `RECONCILIATION_REQUIRED` | Watchdog unavailable, mismatched receipt or failed handoff. Same binding can be reconciled idempotently. |
| Watchdog lease | absent → `SCHEDULED` | Explicitly provisioned store, bounded finite lease, strict operation-owned rule names; committed and read back. |
| Watchdog lease | `SCHEDULED` → `APPLYING` | Proof and exact acknowledgement verify; conditional update must succeed before helper adapter dispatch. |
| Watchdog lease | `APPLYING` → `ACTIVE` | Present only as internal scaffolding; requires fresh bound adapter readback. No real adapter or API propagation exists. |
| Watchdog lease | due state → `ROLLBACK_IN_PROGRESS` → `ROLLED_BACK` | Durable audit, atomic rollback claim, ownership-bound adapter, fresh readback of absence, audit record and state commit. Any failure remains in progress or `UNVERIFIED`. |

There is no cross-database atomic commit. The recoverable states are deliberately visible rather than mapped to success. The watchdog receipt, `APPLYING` marker and audit events do not independently produce `ACTIVE_VERIFIED` in Phase 3.

## Test evidence

Commands were run from `backend` with `PYTHONPATH=.`. No configured PostgreSQL database or migration was used; new persistence tests use temporary SQLite files. The full backend suite initially failed during Scapy collection because the sandbox could not access `C:\Users\prith\.config`. It was rerun successfully with this process-only setting: `XDG_CONFIG_HOME` pointed to a temporary directory under `%TEMP%`. No repository or `.env` setting was changed.

| Verification | Result |
| --- | --- |
| Focused Phase 4.2 + helper/watchdog tests | **20 passed** |
| Enforcement persistence + architecture + helper/watchdog + Phase 4.2 + auth portal regressions | **45 passed, 17 warnings** |
| Full backend regression suite | **440 passed, 322 warnings** in 340.23 seconds |
| `git diff --check` | Run after report creation; see final task response for result. |

Warnings are existing library/application deprecations (Starlette multipart, Pydantic config, `datetime.utcnow`, Scapy DNS field defaults, FastAPI event hooks, ReportLab AST alias). No Phase 4.2 test warning was reported.

These results are Python behavior against temporary SQLite and fake adapter/proof components. They do not verify Windows IPC, Windows ACLs, service identity, firewall behavior, independent rollback, physical isolation, or operational readiness.

## Preservation and explicit stop

No `.env` file was read or changed. No configured database was contacted and no configured-database migration was run. No service, scheduled task, named pipe, firewall query/change, elevated command, or enforcement operation was performed. No monitoring behavior was changed. No files were staged or committed. The pre-existing untracked `backend/.test-cache/` remains untouched.

**Readiness remains NO-GO.** Stop here. H-5 requires genuine disposable-Windows integration evidence and all future operational work requires a separate review and approval.
