# Enforcement architecture — Phase 1 design

## Scope and current status

This document records the Phase 1 design contract. Phase 2 adds local Windows policy validation, preview orchestration, an admin-only API, and a typed helper boundary; it still does not integrate with the existing lockdown controller, security-center endpoints, UI, authentication, or capture path. No helper transport is installed, and apply remains fail-closed. The current existing lockdown page/controller must not be treated as verified host or network isolation. See [the Phase 2 provider guide](local-windows-firewall-phase2.md).

| Provider | Current status after Phase 2 | Reason |
| --- | --- | --- |
| Windows local host | `NOT_CONFIGURED` on Windows; `UNSUPPORTED` elsewhere | Policy validation and preview orchestration exist, but no authenticated helper transport or atomic approval store is configured. |
| Windows remote endpoint | `NOT_CONFIGURED` | No enrolled, mutually authenticated endpoint-agent service exists. |
| Network appliance | `NOT_CONFIGURED` | No supported appliance/vendor/provider has been identified. |

`AVAILABLE` must mean a provider can validate the target and policy, preserve recovery access, execute only its reviewed allow-listed operations, read back actual state, and independently roll back. A provider's existence or a successful request is not proof of enforcement. `ACTIVE_VERIFIED` requires provider readback evidence. `ROLLED_BACK` requires rollback readback evidence.

## Architecture

```mermaid
flowchart LR
  subgraph monitor[Monitoring plane — receive only]
    Tap[TAP / SPAN / data diode] --> F1[Feature 1 capture]
    F1 --> F2[Feature 2 metadata]
    F2 --> Detection[Detection features]
    Detection --> Alerts[Alerts]
  end

  subgraph enforce[Separate enforcement plane — future work]
    Admin[Authenticated administrator approval] --> Coordinator[Future policy coordinator]
    Coordinator --> Local[Windows local helper provider]
    Coordinator --> Agent[Mutually authenticated endpoint agent]
    Coordinator --> Appliance[Explicitly selected appliance provider]
    Local --> Readback[Independent actual-state verification]
    Agent --> Readback
    Appliance --> Readback
    Readback --> Evidence[Immutable action evidence and rollback record]
  end

  Alerts -. no automatic trigger .-> Admin
```

Monitoring code has no enforcement provider reference. Detection events may be displayed to an administrator, but cannot initiate enforcement. Enforcement must use a separate authenticated management channel; the passive capture interface remains receive-only and is never used to transmit mitigation, commands, probes, or acknowledgements.

## Provider contract

`EnforcementProvider` in `backend/app/services/enforcement/contracts.py` defines:

1. `discover_capability()` — report supported target type, operations, independent rollback, readback support, and an explicit unavailable reason.
2. `validate_target(target)` — validate an opaque provider-owned identity; never accept a shell command, arbitrary URL, or caller-supplied command string.
3. `validate_policy(target, policy)` — validate target/policy binding, operation-to-target compatibility, allow-list scope, finite lease, and preserved recovery path.
4. `preview(target, policy)` — produce a short-lived, content-digested impact/recovery preview without changing state.
5. Explicit approval — a server-derived administrator identity approves the exact preview and policy digests; approval is single-use, target-bound, and expires.
6. `request_enforcement(preview, approval)` — later implementation must revalidate approval, policy digest, target, expiry, and idempotency before any action.
7. `verify(action_id)` — read provider state independently and return evidence; a command acknowledgement alone is insufficient.
8. `rollback(action_id, approval)` — use an independent recovery path and record rollback readback.
9. `health_status()` — report provider health and exact reason.
10. `retrieve_evidence(action_id)` — return integrity-protected evidence references.

The remote endpoint and appliance providers in `providers.py` remain inert discovery/validation placeholders. The local Windows provider is implemented in `windows_firewall.py`, but its default helper has no IPC transport and the existing audit schema has no atomic single-use approval claim. Thus the deployed API remains non-operational: it cannot change firewall rules and reports `NOT_CONFIGURED` until those independent prerequisites are reviewed and implemented.

### Policy and state schemas

The typed, immutable Pydantic contracts use `extra="forbid"` and include:

- `EnforcementTarget`: opaque `target_id`, `target_type`, `provider_id`, display label.
- `EnforcementPolicy`: versioned operation, exact target and scope IDs, positive finite lease, and recovery-path ID. Operation/target compatibility is checked against the selected target by the provider; the policy cannot invent target facts by itself.
- `PolicyPreview`: policy digest, expiry, impact summary, preserved recovery path and rollback availability.
- `ExplicitApproval`: database-derived administrator user ID, preview and policy digests, target, confirmation reference, and expiry. The contract is not a replacement for current API authorization.
- `EnforcementAction`: lifecycle timestamps, requester, optional incident association, failure code, provider evidence and rollback evidence.
- `AgentCommandEnvelope` / `AgentResultEnvelope`: protocol shapes only. Signature generation, verification, transport, enrollment, replay cache, and execution are not implemented.

The lifecycle is constrained by `validate_state_transition`:

```text
NOT_CONFIGURED -> AVAILABLE | UNSUPPORTED
AVAILABLE -> PREVIEW_READY | UNSUPPORTED
PREVIEW_READY -> AWAITING_APPROVAL | AVAILABLE | EXPIRED
AWAITING_APPROVAL -> REQUESTED | PREVIEW_READY | EXPIRED
REQUESTED -> APPLYING | FAILED | EXPIRED
APPLYING -> ACTIVE_VERIFIED | FAILED | UNVERIFIED | ROLLBACK_PENDING
ACTIVE_VERIFIED -> ROLLBACK_PENDING
UNVERIFIED -> ROLLBACK_PENDING | FAILED
ROLLBACK_PENDING -> ROLLED_BACK | FAILED | UNVERIFIED
```

`FAILED`, `UNSUPPORTED`, `ROLLED_BACK`, and `EXPIRED` are terminal in this contract; a new attempt creates a new action. A future coordinator may refine recovery transitions through a reviewed schema/version change.

## Local Windows helper design

Future local enforcement must be a separate, signed helper with a narrow IPC contract. It may support only predefined firewall rule operations, with fixed typed parameters and SentinelAI-owned rule identifiers. It must not expose PowerShell, `cmd.exe`, arbitrary executable launch, free-form firewall syntax, packet injection, or general privilege escalation. This phase does not install or execute a helper.

- **Privilege boundary:** keep the web/API process unprivileged. A separately installed, reviewed helper validates caller identity, signed operation enum, target, policy digest, approval, lease, and nonce. Grant only the minimum Windows firewall permissions needed.
- **Rule ownership:** stamp a stable SentinelAI product/provider marker and action ID on each rule. Never delete or rewrite administrator-owned rules; only remove exact rules owned by that action.
- **Recovery access:** previews must enumerate an out-of-band or explicitly protected management path. Reject policies that would block the approved recovery route. Retain local console recovery instructions.
- **Management connectivity:** explicitly preserve required management interfaces and services; do not infer them from the monitored capture NIC. A second authorized administrator must be able to recover the host.
- **Timed rollback:** use an independent helper-side watchdog/lease, not only the web worker. If controller connectivity is lost or lease expires, revert the exact action-owned rules. Persist recovery intent before applying changes.
- **Actual-state verification:** query Windows firewall state after applying and after rollback; compare exact expected rule IDs, scope, enabled state, and expiry. Mark `ACTIVE_VERIFIED` only when the readback matches.
- **Failure handling:** on partial application, timeout, helper restart, or mismatch, report `UNVERIFIED`/`FAILED`, attempt only the previously authorized rollback, preserve evidence, and surface manual recovery steps. Never claim success from process exit status alone.

## Remote endpoint protocol design

Before implementation, define explicit administrator-approved enrollment, unique endpoint identity, key rotation/revocation, and mutual TLS or equivalent mutual authentication. Commands must use a finite expiry, random unique nonce, replay cache, idempotent command ID, exact policy digest, narrowly enumerated operation, and finite lease. Results must be authenticated and bind endpoint ID, command ID, nonce, observed state, timestamp, and evidence digest. Endpoints must own an independent lease watchdog and rollback path even when disconnected from SentinelAI. Expired/replayed commands are rejected. This phase implements schema placeholders only; there is no remote command execution or enrolled endpoint.

## Network appliance provider contract

No vendor API, CLI, or appliance capabilities are assumed. A future provider must be selected only after the actual vendor/model, management plane, supported temporary policy operation, independent readback, lease behavior, and rollback behavior are documented and tested. Until then, the provider stays `NOT_CONFIGURED`; it must not guess an API or call a device.

## Threat model and mitigations

| Threat | Mitigation required before enforcement |
| --- | --- |
| Alert or compromised sensor triggers isolation | No detector-to-provider call path; explicit administrator approval for every action. |
| Forged/overbroad administrator request | Revalidate current database role server-side; bind approval to exact target, policy, and preview digests; single-use expiry. |
| Arbitrary command injection | Enum-only operations, strict typed fields, no shell or free-form command inputs, separate constrained helper. |
| Lockout of management/recovery path | Preview recovery-path validation, protected management connectivity, independent rollback, local console recovery. |
| Replay or stale approval/agent command | Short expiry, nonce/idempotency store, target/policy digest binding, key revocation. |
| False claim of active lockdown | Independent provider readback and evidence required for `ACTIVE_VERIFIED`; distinguish requested/applied/unverified. |
| Partial operation or control-plane loss | Helper/agent-owned timed rollback, explicit `UNVERIFIED` state, manual recovery guidance. |
| Evidence alteration or repudiation | Future append-only action/evidence records, digest chaining/signatures, actor and timestamps. |
| Monitoring channel becomes a mitigation channel | Keep capture NIC receive-only; use separate approved management channel and enforce code-level separation. |

Software separation cannot prove a physical one-way diode. Physical isolation requires hardware evidence and independent validation.

## Recovery and operational rules

1. Before request, persist an approved preview and recovery path (future phase).
2. Establish helper/agent watchdog and independent rollback intent before applying.
3. Apply only a finite lease and pre-approved operation.
4. Read back actual provider state, record evidence, then report verified active.
5. Roll back on expiry, cancellation, control-plane loss, failed verification, or explicit authorized release.
6. Verify rollback by provider readback; otherwise report `UNVERIFIED` and require documented local recovery.
7. Preserve action/evidence history. No database deletion or reset is part of recovery.

## Future file and database plan

### Proposed later implementation files (not changed in Phase 1)

- A reviewed coordinator/service and API module for preview, approval, request, verify, rollback, health, and evidence.
- A separate helper IPC client and signed Windows helper package, after a threat-model review.
- Endpoint enrollment/agent transport and appliance provider modules only after actual targets are selected.
- Administrator UI for previews, approvals, actual state, evidence, and recovery instructions.
- Authorization and provider integration tests plus deployment/recovery runbooks.

Existing lockdown controller, security-center endpoints, UI, authentication, and Threat Map remain untouched in Phase 1.

### Future database changes (not performed)

No migration was made. A later phase likely needs additive tables for versioned policies, provider registrations/capabilities, targets/enrollment, previews, approvals, enforcement actions, idempotency/nonces, leases/watchdogs, and append-only evidence references. Store digests and references rather than secrets; protect private keys in an OS-backed secret store. Migration must be additive, preserve existing users and records, and include rollback/backup procedures. Retention, encryption, and audit access must be decided before production enforcement.

## Phase 1 files

- Added `backend/app/services/enforcement/contracts.py` — immutable schemas, state vocabulary/transitions, and provider protocol.
- Added `backend/app/services/enforcement/providers.py` — provider exports and fail-closed remote/appliance placeholders (local Windows implementation added in Phase 2).
- Added `backend/app/services/enforcement/__init__.py` — package exports.
- Added `backend/tests/test_enforcement_architecture.py` — contract and fail-closed regression tests.
- Added this document.

No configuration, authentication, database, capture, existing lockdown, UI, or Threat Map files are changed.
