# Phase 2 — local Windows Defender Firewall provider

## Implementation status

Phase 2 introduced a policy validator, administrator-only API routes, and a strict protocol contract for a future separate helper. Phase 3 replaces the mock apply/readback test path with a hard non-operational guard: runtime requests never call even read-only helper operations or inspect Windows Firewall.

**No Windows helper service, IPC transport, task scheduler rollback task, or native firewall integration is installed or implemented.** The provider reports `NOT_CONFIGURED`. `/preview`, `/verify`, and `/rollback` return unavailable without helper calls. `/approvals` and `/request` persist administrator approval and single-use request state only; a successful claim becomes `REQUESTED` and can never imply `ACTIVE_VERIFIED`.

The existing lockdown controller, security-center endpoints, and `LockdownMode.jsx` remain unchanged. Their application mode must not be represented as actual Windows Firewall enforcement.

## Admin-only API

Mounted at `/api/v1/enforcement/local-firewall`:

| Method and path | Purpose |
| --- | --- |
| `GET /status` | Reports the phase guard and unavailable capability without contacting a helper. |
| `POST /validate` | Validates policy shape; it does not establish host identity or operational readiness. |
| `POST /preview` | Returns `NOT_CONFIGURED`; actual host inspection is disabled. |
| `POST /approvals` | Persists explicit administrator approval of an already persisted exact preview, with idempotency key and expiry. |
| `POST /request` or `/apply` | Atomically consumes an approval into a `REQUESTED` record. The legacy `/apply` path does not apply rules. |
| `GET /approvals/{approval_id}`, `POST /approvals/{approval_id}/cancel` | Retrieves or cancels a pending approval. |
| `GET /operations/{operation_id}` | Retrieves durable request lifecycle metadata. |
| `POST /verify/{action_id}`, `POST /rollback/{action_id}` | Return unavailable; no helper call or host read occurs. |

All endpoints use the existing `require_role({"admin"})` dependency, which uses the active database user role. No detection, replay, ingestion, capture, or WebSocket module imports or calls this provider. The endpoints are not wired to alerts or automatic actions.

## Policy limits

- Only `TEMPORARY_LOCAL_HOST_ISOLATION` is accepted; this is for the SentinelAI host only.
- Each policy contains 1–8 fixed `BLOCK` rule intents, with 1–16 explicit networks per rule and no network larger than 256 addresses.
- IPv4 and IPv6 are parsed strictly; host bits in a CIDR, malformed ranges, wildcard ranges, overlapping networks, multicast, unspecified, loopback, link-local, and broad ranges are rejected.
- TCP/UDP rules require explicit ports from 1–65535. ICMP rules have no ports and must match address family.
- Direction, firewall profiles, and approved interface aliases are explicit. Wildcard interfaces are rejected. The helper must reject aliases outside its allow-list and every receive-only capture interface.
- Maximum requested lease is five minutes, further limited by helper readiness. There is no default isolation policy or default operational threshold.
- Proposed rule names are deterministic per preview/action UUID and reserved to the `SentinelAI-<operation-id>-<index>` namespace. A name collision fails closed. The helper may remove only names it can prove it created for that action.
- Local subnets are never inferred as protected enclave CIDRs. The helper must supply separately reviewed management, service, and recovery networks; overlapping policy is rejected.

The policy’s `destination_ports` means the remote/destination port for outbound rules and the local port for inbound rules; helper implementation must preserve that direction-specific Windows semantics and show it in preview.

## Helper boundary and rollback design

`local_firewall_helper.py` contains versioned `extra="forbid"` request/response envelopes and typed `STATUS`, `INSPECT`, `PREPARE_ROLLBACK`, `APPLY`, `VERIFY`, and `ROLLBACK` operations. Requests carry finite expiry, operation ID, nonce, digest, and authentication field. These shapes are not transport, cryptography, or an executable helper. No PowerShell, shell, process-spawn, arbitrary path, free-form command, or user-supplied firewall command exists.

Before any future apply can be enabled, a separately reviewed helper must:

1. Run under a dedicated least-privilege service identity and expose only a local named pipe (or equivalent local IPC) with a strict Windows ACL. Authenticate the caller’s service identity; authenticate requests/responses with protected keys, bind them to nonce, expiry, operation ID, policy digest and protocol version, and reject replay. Validate request schemas independently. Do not trust API-provided role claims.
2. Read back firewall platform/profile state, local host identity, interface aliases, current SentinelAI-owned rules, current management peer, and protected management/database/service networks.
3. Require a persisted, expiring, exact-rule preview, explicit server-derived administrator approval, and durable single-use approval/action records.
4. Before apply, register and verify a bounded helper-owned scheduled recovery task (or equivalent independent watchdog), persist the exact operation-to-owned-rule mapping locally, and confirm it can execute even if API/browser exits. Do not alter unrelated scheduled tasks.
5. Apply only enumerated `New-NetFirewallRule`-equivalent typed operations inside the helper. Never invoke a shell from the FastAPI process. Never modify global firewall profiles/defaults or administrator-owned rules.
6. Read back exact owned rules, action, direction, protocol, address families/scopes, ports, profile, interface and lease. Only exact matching readback may yield `ACTIVE_VERIFIED`.
7. At expiry, remove/disable only this operation’s owned rules, read back their absence, persist signed/digested result, and report `ROLLED_BACK` only after verified absence. Duplicate rollback must be idempotent. If not verified, report `UNVERIFIED` and provide local recovery steps.

FastAPI must remain unprivileged. The helper must not accept requests from capture/detection/replay components. The capture interface remains receive-only and is excluded from enforceable aliases. These code-level boundaries cannot prove physical one-way isolation.

## Audit and persistence

Phase 3 adds four tables through the explicit `ensure_local_enforcement_persistence(engine)` migration helper; the helper is not run automatically at app startup. It stores exact preview/policy digests, approval claims, operation lifecycle metadata, and ordered structured events. SQLite and PostgreSQL use a conditional transactional update; other dialects fail closed. SQLite foreign keys are enabled for the migrated engine. The migration and downgrade were exercised only on disposable local SQLite files. Existing `audit_logs`, users, and other records are not rewritten. Audit event ordering and state changes are transactionally consistent, but database administrators can alter the rows; this is not tamper-proof. Startup marks existing incomplete or formerly active operations `UNVERIFIED` only when the Phase 3 tables were separately migrated. Rollback deadlines remain metadata and no watchdog exists.

## Manual Windows integration test (not executed)

Perform only on a disposable Windows test host with console/out-of-band access, a tested backup, a second administrator, and a separately approved maintenance window. Do not use the SentinelAI production host or a monitored enclave host.

1. Review and sign the helper binary/source, service identity, IPC ACL, request authentication, operation allow-list, rule ownership marker, and expiry watchdog. Verify the FastAPI process is not elevated.
2. Install/register/start the helper only through a separately reviewed administrator-controlled installer. Confirm service startup/restart policy and recovery task identity; make no firewall changes.
3. With the helper in status/inspect-only mode, compare host identity, firewall profile states, interface aliases, capture alias, management peer, and protected connectivity list against Windows administrative tools. Verify no transmit/probe path exists.
4. Use a throwaway local test profile/interface and documentation-only test address ranges. Run schema rejection cases for wildcard, overbroad, malformed, overlapping, protected-path, capture-interface, unknown alias, unknown operation, extra fields, expired request, replayed nonce, and wrong policy digest. Verify no rule or task changes.
5. Run preview and compare its full rendered rules against helper-generated typed rule plan and independent Windows readback. Confirm preview alone changes nothing and expires.
6. With the API audit store migration and explicit approval path separately reviewed, apply one short lease on the test interface only. Confirm exact SentinelAI-owned rule appears, non-owned rules and all other profiles remain unchanged, and the API reports `ACTIVE_VERIFIED` only after independent readback.
7. Close browser, stop the API, and restart the helper in separate test runs; confirm the independent lease watchdog removes only the test operation's rules by deadline and reads back their absence.
8. Test API/manual rollback, duplicate rollback, helper crash, scheduler preparation failure, partial apply, audit outage, readback mismatch, and rollback failure. Confirm failures remain `FAILED`/`UNVERIFIED`, preserve evidence, and do not touch unrelated rules.
9. Restore the disposable host snapshot and verify firewall profiles, rules, scheduled tasks, and management reachability against the pre-test inventory.

Do not execute these steps until a separate review approves the helper implementation, audit migration, test host, and installation plan.

## Recovery and limitations

Until the helper exists, there is no local readback or independent rollback. No firewall operation has been attempted by this phase. If a future installed helper fails, use local console/out-of-band Windows administrative access and remove only rules carrying the verified SentinelAI operation ownership identifier; preserve audit/evidence and inspect the recovery task before changes. Do not disable Windows Defender Firewall globally as recovery.

This provider does not isolate remote endpoints or a protected enclave, does not enforce a physical data diode, and does not perform mitigation on the capture path. A helper deployment and durable audit migration require a separate security review and approval.
