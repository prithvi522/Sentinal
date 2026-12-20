# SentinelAI Phase 4.1 — Windows Helper Security Review

**Review date:** 2026-12-20
**Scope:** Static, read-only review of the Phase 4 helper/watchdog scaffolding and its Phase 1–3 control-plane connections.
**Decision:** **NO-GO for installing or enabling a Windows helper service, firewall adapter, or independent rollback service.** The present API is guarded and does not invoke the helper. Several integration and host-verification prerequisites remain open.

## Executive assessment

The current runtime is fail-closed with respect to Windows Firewall changes: the Phase 3 API returns persistence-only status, preview is unavailable, apply/request only consumes an approval into a durable `REQUESTED` record, and verify/rollback return HTTP 503. The Phase 4 pipe, dispatcher, and watchdog are not started by the application. The default helper and rollback adapters are disabled, the default helper approval verifier denies requests, and no protected IPC key provider is configured. No current API-to-Phase-4 execution path was found.

That makes the present application non-operational for firewall enforcement; it does **not** establish that the Phase 4 scaffolding is ready to become operational. In particular, applying a policy is not coupled to a durable watchdog lease, helper approval verification is an unimplemented injection point, helper audit durability is inconsistent across operations, and the watchdog has no service host or verified Windows state store. The native named-pipe source has not been exercised against Windows. A same-SID process is not distinguished from the intended API process.

No Critical finding was identified in the current guarded runtime because the reviewed API path cannot reach an OS operation. The High findings below are blockers for any operational activation. No code remediation was made in this audit.

## Architecture and trust boundaries

```mermaid
flowchart LR
    A[Administrator browser] -->|JWT; current database role| API[FastAPI Phase 3 API]
    API --> Preview[Preview returns 503 / not configured]
    API --> Store[Existing enforcement persistence]
    Store -->|atomic approval claim| Requested[REQUESTED; helper_invoked=false]
    Requested -. no call site .-> Client[Phase 4 pipe client]

    subgraph NotStarted[Isolated Phase 4 scaffolding; not hosted]
        Pipe[Local named-pipe server]
        Dispatch[Phase4HelperDispatcher]
        Key[Injected protected key provider; none configured]
        Replay[Helper replay SQLite]
        Apply[Disabled/injected operation adapter]
        Watchdog[IndependentRollbackWatchdog; no service host]
        WDB[Watchdog SQLite]
        Pipe --> Dispatch
        Dispatch --> Key
        Dispatch --> Replay
        Dispatch --> Apply
        Watchdog --> WDB
    end

    Apply -. no real adapter .-> OS[Windows Firewall]
    Watchdog -. no real rollback adapter .-> OS
```

### Trust boundaries

| Boundary | Implemented in source | Evidence level |
| --- | --- | --- |
| Browser/API authorization | Existing bearer JWT is decoded, then the active user is loaded from the database; `require_role({"admin"})` checks the database role. | Source reviewed; no configured database or live identity was queried. `backend/app/api/deps.py:14–39`; `backend/app/api/v1/endpoints/local_firewall_enforcement.py:27–31`. |
| Phase 3 approval persistence | Preview, approval, operation, and audit tables use separate model metadata and an explicit additive migration. Approval claim binds current admin, approval, operation, policy/preview digests, target and scope in conditional updates. | Source reviewed; Phase 3 tests use disposable local SQLite. No project database was accessed. `backend/app/models/enforcement.py:21–27,30–52,55–103,106–162`; `backend/app/db/migrations.py:34–97`. |
| API to helper IPC | A fixed local pipe, protected DACL string, remote-client rejection, token-user SID extraction, message bounds, and HMAC protocol exist as callable code. | Native Windows behavior, actual SIDs, service identities, key storage, ACLs, and live connection are unverified. |
| Helper to operating system | A typed adapter protocol exists. The default adapter reports unconfigured and does not inspect or modify Windows Firewall. | No production adapter or Windows readback exists. |
| Independent watchdog | A bounded lease store and polling loop exist over helper-local SQLite. | No separately hosted process/service, SCM configuration, deployment ACL, or reboot test exists. |
| Monitoring to enforcement | No application call site from packet ingestion, replay, detection, or alert handling to the Phase 4 dispatcher/watchdog was found in the inspected source. | Static source-search evidence only; this is not a runtime or physical-isolation proof. |

## Administrator approval to potential OS operation

1. **Preview.** The endpoint `POST /preview` invokes the Phase 3 provider and returns HTTP 503. `WindowsLocalHostEnforcer.preview_for_request` returns `PHASE3_PREVIEW_DISABLED`. The endpoint does not call `audit_store.save_preview`; the only `save_preview` implementations are in the store and unavailable-store class. Therefore the ordinary HTTP path cannot create the persisted preview required by approval. See `backend/app/api/v1/endpoints/local_firewall_enforcement.py:119–132` and `backend/app/services/enforcement/windows_firewall.py:287–304`.
2. **Administrator approval.** `POST /approvals` requires the administrator dependency and asks the persistence store to approve a persisted preview. The store checks the active database role and that the same administrator created the preview, then persists expiry, digests, target and scope. Since the HTTP preview is currently unavailable, this is not a complete usable browser-to-approval path. See `local_firewall_enforcement.py:135–165` and `audit.py:319–385`.
3. **Atomic request claim.** `/request` and legacy `/apply` load approval metadata and call the atomic claim store. It checks current database admin role, approval status/expiry, persisted preview digest and policy digest, target/scope, then conditionally changes approval to `CLAIMED` and operation to `REQUESTED`. It writes `helper_invoked=false` and `firewall_changed=false` in the same transaction. This is the strongest implemented control-plane segment. See `local_firewall_enforcement.py:183–235`, `audit.py:446–500,531–628,629–654`.
4. **Helper request.** No endpoint creates a `WindowsNamedPipeClient` request or calls `Phase4HelperDispatcher`; the API provider is constructed with `UnavailableLocalFirewallHelper`. The atomic claim ends at persistence. See `local_firewall_enforcement.py:54–65,191–235`; `backend/app/services/enforcement/windows_firewall.py:306–315`.
5. **Helper-side approval check.** `APPLY_APPROVED` revalidates policy digest, target and expiry and calls an injectable `ApprovalVerifier`. Its default is `DenyUnconfiguredApprovalVerifier`. There is no implementation that queries the Phase 3 approval/claim records. `HelperApprovalV2` carries approval/admin/preview IDs, policy digest, target and expiry, but no preview digest, claim request ID or scope as protocol fields; a future verifier would need to fetch and bind those from durable records using the approval and operation IDs. Tests inject permissive/single-use fakes, not the real persistence store. See `phase4_helper.py:95–108,311–317,437–452` and `backend/tests/test_enforcement_phase4_helper_watchdog.py:221–320`.
6. **OS operation.** The dispatcher has a typed adapter seam, but the default `DisabledHelperAdapter` performs no OS work. If a future real adapter is injected, `APPLY_APPROVED` calls it directly. The response result is still always `UNAVAILABLE`; no real adapter currently exists. See `phase4_helper.py:271–308,437–457`.
7. **Rollback lease.** The dispatcher has no watchdog dependency and its apply path does not schedule or verify a watchdog lease before calling the adapter. The watchdog can be called separately, but no helper/API integration makes schedule-before-apply atomic. See `phase4_helper.py:326–351,437–452`; `rollback_watchdog.py:219–248`.
8. **Readback and durable state.** Phase 3 verify/rollback endpoints return 503. Startup marks pre-existing interrupted Phase 3 operations `UNVERIFIED` if the separately migrated tables exist; it does not verify host state or run a rollback. The Phase 3 migration is not run at startup. See `local_firewall_enforcement.py:277–288`, `backend/app/main.py:242–254`, `backend/app/db/migrations.py:34–97,124–131`.

## Findings

### Critical

**None identified in the current guarded runtime.** This is not an operational safety certification: the current API cannot reach OS enforcement, and native Windows behavior was not tested.

### High

#### H-1 — Apply is not coupled to a durable, independent rollback lease

`Phase4HelperDispatcher` does not accept or invoke an `IndependentRollbackWatchdog`; its `APPLY_APPROVED` branch proceeds from approval checks to `adapter.apply_approved`. The watchdog's `schedule` method is standalone. A future configured adapter could therefore apply without an already committed rollback record unless an external integration enforces the required ordering. A crash after policy application but before separate scheduling would leave no independent recovery intent. Current default adapter is disabled, and current API never reaches this dispatcher.

**Required remediation:** Make the helper own the sequence and fail closed unless a durable, operation/digest/rule-bound lease is committed and read back before any apply; test crash points between each persisted state and OS call. The watchdog must run independently of FastAPI and be supervised across restart/reboot.

**Evidence:** `phase4_helper.py:326–351,437–452`; `rollback_watchdog.py:219–248,250–271`; Phase 4 documentation's intended ordering at `docs/enforcement-phase4-helper-watchdog.md:103–144`.

#### H-2 — Phase 3 approval and Phase 4 authorization are not integrated

The current API atomically claims a Phase 3 approval into a `REQUESTED` record, but no code transports that claim to the helper. The helper's default verifier denies all requests and the tests use fake verifiers. The protocol data alone does not contain every persisted binding needed to independently prove a single-use claim; the future verifier must look up the durable approval and verify status, operation, admin, preview/policy digests, target/scope, claim request and expiry. Without that concrete binding, a future verifier that merely trusts the helper payload could permit approval reuse or policy/target substitution. Present endpoint behavior is persistence-only, not an exploit path to the OS.

**Required remediation:** Define and implement a concrete helper-side verifier against the existing durable claim, bind all fields including claim identity and preview digest, and make verification atomic/single-use across retries and crashes. Exercise it through the actual API-to-helper path, not only injected fakes.

**Evidence:** `audit.py:446–500,531–628`; `phase4_helper.py:95–108,311–317,437–452`; `local_firewall_enforcement.py:191–235`.

#### H-3 — Durable helper audit is required for apply only; rollback can dispatch with the default non-durable sink

The default `StructuredLoggerAuditSink` declares `durable = False`. `APPLY_APPROVED` checks that flag, but `ROLLBACK` proceeds directly to the adapter and does not check durable audit or a distinct operation authorization/ownership verifier. If a real rollback adapter were injected, it could be called while events exist only in ordinary logs. Further, a failure writing the result event happens after adapter dispatch; the helper then cannot return a verified response and the operation outcome may not be durably recorded. Today the default adapter is disabled and the API rollback endpoint returns 503.

**Required remediation:** Require a concrete durable audit sink for every state-changing helper operation, including rollback; use durable intent/result records and reconcile incomplete operations after crashes. A post-operation audit failure must leave enough durable intent to recover and must never produce a success state.

**Evidence:** `phase4_helper.py:82–88,380–399,401–423,437–457`; `local_firewall_enforcement.py:282–288`.

#### H-4 — Watchdog state can be silently recreated as empty when its SQLite file is missing

`SqliteWatchdogStore.__init__` opens SQLite at the configured path and executes `CREATE TABLE IF NOT EXISTS`. SQLite creates a new database if the path is absent. The new empty store can therefore initialize successfully and report healthy with zero operations, even if the prior state file was deleted, the service path changed, or the file was unavailable at startup. `rollback_one` is safe for a specific missing operation and performs no removal, but an empty recreated store cannot discover which prior operations need rollback. This can leave applied state without recovery while presenting an available empty state.

**Required remediation:** Provision the state store explicitly before service startup; distinguish first initialization from missing-after-initialization; pin and verify the expected state identity/version and restrictive file/directory ACL; report missing prior state as unavailable and require local recovery. Do not silently create an empty operational store.

**Evidence:** `rollback_watchdog.py:83–102,122–139,273–307,357–378`; deployment ACL prerequisite is documented but not implemented at `docs/enforcement-phase4-helper-watchdog.md:137–144`.

#### H-5 — Named-pipe authentication is source-level scaffolding, not a verified service identity boundary

The code constructs a protected DACL for configured caller/helper SIDs, rejects remote clients, impersonates the connected client and reads `TokenUser`. The dispatcher compares only that SID. It does not validate the client process ID, executable identity/signature, service name, or service-specific token claims. A process able to run as the allowed caller SID is accepted as the caller; this could include a compromised or co-hosted process under the API service identity. No real Windows service SIDs, ACL, protected key provider, service binary or native pipe exchange has been provisioned or tested. The SDDL and ctypes calls cannot be treated as verified OS enforcement based on mocked tests.

**Required remediation:** On a disposable Windows host, verify effective pipe ACL and token behavior with dedicated least-privilege service identities; decide and enforce process/service identity requirements; provision a protected key store with documented rotation/revocation; test wrong-SID, same-SID, wrong-key, service restart and pipe-squatting cases. Do not represent MAC authentication as established until this is done.

**Evidence:** `windows_named_pipe.py:68–113,167–237`; `phase4_helper.py:177–185,227–265,326–351`; mocked pipe test `backend/tests/test_enforcement_phase4_helper_watchdog.py:323–378`; Phase 4 status caveat `docs/enforcement-phase4-helper-watchdog.md:11–20,64–85,164–166`.

### Medium

#### M-1 — Replay protection depends on local SQLite state and wall-clock behavior

Replay rows are deleted when their expiry is at or before the current wall clock. Request validation rejects future issue times beyond five seconds and expired requests, but does not impose a maximum age on `issued_at` relative to `now`. If a valid signed request's replay row is purged and the system clock is then moved backwards into that request's validity window, the request can be accepted again. Also, a missing replay database is silently created empty, losing prior request/nonce claims. Repeating an `APPLY_APPROVED` request should additionally be stopped by the eventual durable single-use approval verifier, but that verifier is not connected. An attacker still needs access as the approved caller SID and a valid MAC/key or a compromised caller process; ordinary different-SID access is intended to be blocked by the pipe ACL.

**Required remediation:** Treat missing replay state as unavailable after first provisioning; retain replay markers for a bounded clock-rollback horizon or use a monotonic/secure-time strategy with restart handling; enforce request-age bounds; test wall-clock rollback, service restart and state-file loss.

**Evidence:** `phase4_helper.py:129–135,191–225,371–379`.

#### M-2 — Watchdog rollback arbitration is only process-local and permits repeated claim of `ROLLBACK_IN_PROGRESS`

`IndependentRollbackWatchdog` uses a Python `RLock`, which only serializes calls in one process. `SqliteWatchdogStore.transition` allows `ROLLBACK_IN_PROGRESS` as both an expected and target state. Two watchdog processes can therefore each transition the same expired row to `ROLLBACK_IN_PROGRESS` and invoke `remove_owned_rules` concurrently. The comments require the future adapter to be idempotent, but that adapter does not exist. This is not tested with multiple processes.

**Required remediation:** Add a cross-process atomic claim/lease or a single-instance service lock and test concurrent processes, crash recovery and idempotent adapter behavior against real owned-rule state.

**Evidence:** `rollback_watchdog.py:141–159,273–310,380–387`; adapter contract at `rollback_watchdog.py:62–73`.

#### M-3 — Readback evidence lacks freshness and independent host/operation attestation

`mark_active_after_verified_readback` checks timezone presence, ownership boolean, policy digest and exact effective rule-name tuple. It does not reject stale or future `observed_at` values, bind evidence to a host identity, or authenticate the evidence digest. `RollbackReadback` has no observation timestamp or host identity; a digest is required for a successful transition but is not a signature. The method can transition watchdog state to `ACTIVE` from a caller-supplied typed object. Phase 3 `ACTIVE_VERIFIED` remains unreachable in the current API, so this is a future false-verification risk rather than current API evidence.

**Required remediation:** Have the concrete adapter produce authenticated, host-bound evidence including operation ID, policy digest, exact observed state and bounded freshness; verify it at the receiving boundary. Keep Phase 3 `ACTIVE_VERIFIED` unavailable until durable evidence has been committed and independently read back.

**Evidence:** `rollback_watchdog.py:47–60,253–271,312–347`; `local_firewall_enforcement.py:277–288`.

#### M-4 — Watchdog lease safety uses adjustable wall time

Lease deadlines are compared with `datetime.now(timezone.utc)` (or an injected equivalent). A forward clock change can trigger rollback early; a backward change can postpone it. Timestamp awareness and a maximum lease are checked, but there is no clock-change detection or durable trusted-time policy. On reboot a monotonic clock cannot simply continue, so restart behavior needs an explicit safe rule.

**Required remediation:** Specify and test clock-change and reboot semantics. Fail into an explicit unverified/manual-recovery state when deadline interpretation is not trustworthy; do not claim independent timed rollback from a wall-clock unit test.

**Evidence:** `rollback_watchdog.py:222–248,290–299,350–385`; `phase4_helper.py:351,371–375`.

#### M-5 — Helper result logging can lose the outcome after an operation call

The dispatcher records `REQUEST_ACCEPTED`, invokes the adapter, signs a response, then records `RESULT_*`. If the final audit record fails after the adapter returns, `handle` raises instead of returning the response. In a future state-changing adapter, an OS action could have occurred while the caller sees an error and no durable result event is available. The default logger is non-durable; Phase 3 audit has no wired helper result/evidence record.

**Required remediation:** Persist a durable operation intent before side effects and a durable result/readback or explicit unresolved state after them; reconcile unresolved records after service restart. Verify audit-store failure before and after each potential OS operation.

**Evidence:** `phase4_helper.py:380–399,401–423`; Phase 3 persistence events `audit.py:629–654`; no API/dispatcher integration found.

### Low

#### L-1 — One-request pipe server has no source-level connection/read deadline

`serve_once` uses blocking `ConnectNamedPipe` and blocking message read with no timeout or cancellation boundary. The pipe has one instance and uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a connected allowed-SID client that does not send a complete request can occupy the endpoint; an existing pipe name can also cause first-instance creation to fail. The latter fails closed, but both can reduce helper availability. No pipe is currently created, so this is not an active service exposure.

**Required remediation:** Add bounded connection/read/cancellation behavior and a reviewed service loop/recovery policy before deployment; test stalled clients and pipe-name contention without enabling OS operations.

**Evidence:** `windows_named_pipe.py:68–110,167–205,239–249`.

## IPC security assessment

| Question | Assessment |
| --- | --- |
| Pipe ACL | Source builds a protected DACL with SYSTEM, one configured caller SID and one separate helper SID; no broad users ACE is included. Effective Windows ACL and actual service SIDs were not inspected or tested. |
| Caller verification | `ImpersonateNamedPipeClient` plus `OpenThreadToken`/`TokenUser` obtains the user SID, then dispatcher compares it with the configured SID. This is caller-principal verification, not client process identity verification. |
| Impersonation lifecycle | Token handle is closed and `RevertToSelf` runs in `finally` after SID extraction. The dispatcher runs after the impersonation helper returns. No process token beyond `TokenUser` is checked. |
| Framing and bounds | Message-type pipe; request/response capped at 64 KiB; client/server reject oversized messages. A one-request blocking endpoint has no explicit read timeout. |
| MAC and canonicalization | HMAC-SHA256 over validated Pydantic JSON serialized with sorted keys, compact separators and ASCII escaping. `hmac.compare_digest` verifies both directions; client binds response request and operation IDs. This is source behavior with injected test keys. |
| Key lifecycle | `ProtectedKeyProvider` is only a protocol. No concrete provider, provisioning, ACL, rotation or revocation implementation is present. A minimum 32-byte key length is checked. |
| Replay and duplicate handling | Request UUID and nonce have unique SQLite constraints and are claimed transactionally. Expired rows are deleted; missing store creation and wall-clock rollback are findings M-1. Approval reuse must separately be prevented by a concrete atomic approval verifier, currently absent. |
| Local impersonation/replay conclusion | A different-SID local process should be denied if Windows applies the intended DACL and token SID check. A process running as the allowed service SID is accepted; no PID or executable check separates it from the intended API process. A captured request normally fails its replay row check, but may be accepted after replay-state loss/purge plus clock rollback if the process also meets the caller-SID and MAC requirements. No live exploit attempt was made. |

## Watchdog and recovery assessment

- **SQLite durability:** `synchronous=FULL`, `isolation_level="IMMEDIATE"`, bounded connection timeout, transactional context use and a unique operation ID are present. These are useful local database settings, not proof of Windows file ACL, volume durability, anti-tampering, backup or correct service ownership.
- **Creation and corruption:** Corrupt schema/database access is generally surfaced as `WatchdogStateError`/unavailable rather than triggering a deletion or reset. However, a missing file is created as an empty database, which can hide missing recovery history (H-4). Schema version is set, but existing table shape is not fully checked at initialization.
- **Atomic lease creation:** One SQLite insert is transactional and duplicate operation IDs return false. It is not part of an atomic transaction with Phase 3 approval claim or firewall apply; no apply integration exists (H-1).
- **Crash and restart:** `APPLYING` records are eligible for due rollback, and `ROLLBACK_IN_PROGRESS` is retained for retry. `run_once` and `run_forever` are callable methods only; there is no process entry point, Windows service registration, SCM recovery configuration or reboot proof. Thus the watchdog cannot currently operate independently of FastAPI in deployment.
- **Partial apply/rollback:** State design intends interrupted apply to remain visible and retry. Rollback only reports `ROLLED_BACK` after the adapter returns ownership verification, no remaining owned names, no unexpected names and an evidence digest. There is no real adapter; evidence trust/freshness is still insufficient (M-3).
- **Ownership/idempotency:** Rule names are constrained to an operation-ID namespace. The protocol adapter is expected to remove only those rules. A Python lock is not cross-process arbitration, and current SQL transition allows another process to re-enter `ROLLBACK_IN_PROGRESS` (M-2). The adapter's actual ownership proof is absent.
- **Clock changes:** The finite lease is checked against an adjustable UTC wall clock. Early or delayed rollback is possible under a clock jump unless a reviewed clock policy handles it (M-4).
- **False state claims:** Current Phase 3 endpoint cannot report `ACTIVE_VERIFIED` or `ROLLED_BACK`. Internal watchdog `ACTIVE`/`ROLLED_BACK` transitions rely on adapter-supplied readback objects and do not independently prove the Windows state. These internal states must not be surfaced as verified API status without authenticated fresh OS evidence.

## Approval and audit chain conclusion

| Step | Current evidence | Finding |
| --- | --- | --- |
| Persisted preview | Store can persist and digest-check a preview, but HTTP preview returns 503 and does not call `save_preview`. | Not end-to-end reachable through the current API. |
| Administrator approval | Existing API dependency checks active DB role; store also checks active admin and same preview creator. | Implemented as persistence only; no configured DB was queried. |
| Atomic claim | Conditional DB updates bind current admin, approval status, expiry, operation, digests, target and scope and persist events transactionally. | Implemented and tested with disposable databases; not connected to helper. |
| Helper request | No API-to-pipe client call site; API constructs an unavailable helper. | Not implemented/connected. |
| Helper authorization | Default verifier denies; verifier is an injected protocol and Phase 3 DB binding is absent. | H-2. |
| OS operation | Default adapter disabled; no Windows Firewall read/write adapter. | No operation performed or available. |
| Readback | Typed adapter protocols and states exist; no actual OS evidence. | M-3; no current `ACTIVE_VERIFIED`. |
| Audit persistence | Phase 3 events are stored transactionally. Helper default writes non-durable logs; no helper audit bridge. | H-3 and M-5. |
| Rollback | API returns 503; helper rollback adapter disabled; watchdog not hosted and not integrated before apply. | H-1/H-3; no independent rollback capability demonstrated. |

## SIH monitoring separation

Static search of `backend/app` found no application use of `WindowsNamedPipeServer`, `WindowsNamedPipeClient`, `Phase4HelperDispatcher`, or `IndependentRollbackWatchdog` outside their own definitions and tests. No import/call path from packet ingestion, PCAP replay, Feature 2 extraction, detection engines, or alert handling to these Phase 4 modules was found. The Phase 3 endpoint has explicit administrator dependencies and does not connect alerts to operations. The local enforcement provider and its default API helper do not use the receive-only capture interface.

This is source-level separation evidence only. No runtime trace, native dependency audit, host network test, interface transmission test, or physical inspection was performed. The reviewed docs accurately state that software review cannot prove a physical one-way data diode; see `docs/enforcement-architecture-phase1.md:118–120` and `docs/feature-13-one-way-safety-verification.md:9–11,98`.

## Implemented, mocked, inferred and unverified

| Classification | Items |
| --- | --- |
| **Implemented in source** | Strict typed helper request/response models; fixed operation enum; schema validation; canonical HMAC helper; caller-SID comparison; replay-store interface and SQLite implementation; named-pipe ctypes code; watchdog SQLite store and state transitions; Phase 3 approval persistence and atomic claim; API hard operational guard. |
| **Mocked in tests** | Key provider, native pipe exchange, helper adapters, approval verifier, rollback adapter, clock, apply/readback evidence. Tests prove Python behavior against these substitutes, not actual Windows ACL/token/service/firewall behavior. |
| **Inferred from source** | A distinct local SID should be blocked if the DACL is applied as written; current monitoring components have no direct code-level call path to the Phase 4 dispatcher. Both inferences need runtime confirmation for deployment. |
| **Unverified/not implemented** | Actual helper/watchdog service, service SIDs and privileges, effective pipe ACL, protected key store and lifecycle, process identity, API-to-helper approval verification, real Windows Firewall adapter, independent actual-state readback, watchdog service/reboot recovery, state-file ACL/ownership, multi-process rollback arbitration, and physical one-way isolation. |

## Required verification before operational activation

On a disposable Windows host with console/out-of-band recovery and a separate reviewer:

1. Review and sign helper/watchdog artifacts and verify distinct least-privilege service identities, effective pipe ACLs, effective state-file ACLs, executable provenance, service startup and SCM recovery settings.
2. Provision keys using a protected Windows-backed store; test unauthorized reads, wrong-key failure, rotation, revocation, service restart and stale-key rejection.
3. Test live IPC with different-SID denial, same-SID process behavior, malformed/oversized/stalled clients, pipe-name squatting, client process identity policy and server response MAC binding.
4. Implement an atomic verifier that proves a current database-backed administrator approval was claimed once and binds administrator, approval, preview, policy digest, target, scope, operation, claim request, expiry and helper request. Test replay and retry across API/helper crashes and multiple API instances.
5. Make durable helper audit and operation intent mandatory before all apply/rollback operations; inject audit outages before and after each side effect and reconcile incomplete records after restart.
6. Integrate watchdog scheduling before apply and prove that no OS action can occur unless the finite lease and ownership mapping are committed and readable. Test missing/corrupt/permission-denied stores and prove they report unavailable rather than healthy-empty.
7. Use a narrowly scoped real adapter on a disposable host to test actual readback, rule ownership, stale/future evidence rejection, host identity binding, partial apply, partial rollback, foreign rules, duplicate rollback from separate processes, concurrent claims and idempotent recovery.
8. Stop FastAPI/browser and restart or reboot during apply and rollback; prove the independent service recovers by deadline, does not touch unrelated rules, and reports `ROLLED_BACK` only after fresh authenticated readback of absence.
9. Verify monitoring-to-enforcement separation at runtime and review the management channel separately from passive capture. Do not claim hardware one-way isolation without independent physical/hardware evidence.

## Audit execution and preservation

- Inspected `git status --short` before writing this report. Existing untracked test cache, Phase 4 source/tests and Phase 4 documentation were preserved. Threat Map/geolocation files did not appear in the status output and were not opened or modified.
- No `.env` file was read or changed; no configured database connection, migration, Windows Firewall query/change, pipe creation, service/task operation, elevated command, or enforcement action was run.
- No tests were run for this audit. Existing tests were inspected; Phase 4 transport and adapter tests use fakes/mocks and do not establish live Windows behavior.
- Added only this report. `git diff --check` was run after adding it; because the report is untracked, a separate whitespace scan of this file was also performed.

