# SentinelAI Phase 4: Windows helper and rollback watchdog

## Status and scope

This phase adds development scaffolding for the separate Windows helper, its
versioned protocol, a native named-pipe endpoint, and a durable rollback
watchdog core. Nothing in the web application starts the helper or watchdog.
The Phase 3 provider's hard operational guard remains in place, and the default
helper/firewall adapters fail closed.

| Area | Status | Evidence / boundary |
| --- | --- | --- |
| Fixed v2 protocol operations and strict payload schemas | Implemented and unit tested | `phase4_helper.py`; only `STATUS`, `VALIDATE`, `PREVIEW`, `APPLY_APPROVED`, `VERIFY`, `ROLLBACK` are accepted. |
| Request and response HMAC | Implemented and unit tested with injected key | HMAC-SHA256 over canonical versioned JSON. No key provider or key is provisioned in this repository. |
| Windows named-pipe endpoint | Implemented; OS behavior unverified | Native ctypes endpoint applies an explicit SID DACL, rejects remote clients, impersonates the client, and checks its SID. It was not started on this host. |
| Durable replay detection | Implemented and unit tested on temporary SQLite | Helper-local state only; production state directory ACL and protected key provisioning are not configured. |
| Rollback watchdog state and restart retry | Implemented and unit tested with mock rollback adapter | Local SQLite metadata and idempotent operation IDs; no Windows service is installed or started. |
| Firewall apply/readback/rollback adapter | Not implemented; default is disabled | No Windows Firewall API or command is called by this phase. |
| Phase 3 API-to-helper execution | Disabled | The Phase 3 hard guard remains; an approval claim cannot apply a policy or produce `ACTIVE_VERIFIED`. |
| Windows service registration, recovery policy, and live IPC test | Not performed | Requires separate security review and approval. |

## Architecture

```mermaid
flowchart LR
    subgraph App[Unprivileged SentinelAI API]
        Auth[Existing administrator authorization]
        Audit[Phase 3 durable approval and audit]
        Guard[Phase 3 hard operational guard]
        Client[Future v2 named-pipe client]
    end
    subgraph Local[Separately provisioned Windows identities]
        Pipe[Local named pipe\nSID ACL + remote clients rejected]
        Helper[Least-privileged helper process\nstrict schema + MAC + replay check]
        State[(Helper-owned local SQLite state)]
        Watchdog[Independent watchdog process/service]
        Adapter[Future fixed firewall adapter]
    end
    Auth --> Audit --> Guard
    Guard -. remains disabled .-> Client
    Client -. only after later approval .-> Pipe --> Helper
    Helper --> State
    Watchdog --> State
    Helper -. disabled adapter .-> Adapter
    Watchdog -. ownership-checked rollback .-> Adapter
```

The API process stays unprivileged. A capture or detection component has no
helper interface and no provider call path. Monitoring remains separate from
enforcement. The named-pipe server is a callable endpoint, not a Windows
service registration or startup hook.

## Protocol and authentication

The v2 request envelope has a fixed protocol version, UUID request ID, optional
operation UUID, one enumerated operation, UTC issue and expiry timestamps, UUID
nonce, operation-specific payload, and a 64-character HMAC-SHA256. Requests are
limited to 64 KiB and at most 30 seconds of declared lifetime. The dispatcher
checks the actual caller SID, clock window, MAC, and durable request-ID/nonce
uniqueness before dispatch. Pydantic models forbid unknown fields at every
policy and approval nesting level. Policy data is revalidated inside the
helper boundary using the existing `WindowsLocalFirewallPolicy` schema.

The native endpoint is fixed at `\\.\pipe\SentinelAI.Enforcement.v2`. It uses
`PIPE_REJECT_REMOTE_CLIENTS`, a protected DACL containing SYSTEM plus only the
explicit caller and helper service SIDs, and `ImpersonateNamedPipeClient` with
token-SID comparison. The client validates the HMAC on the response and binds
it back to the request and operation IDs. No generic command or executable
field exists.

The helper emits structured, secret-free request/result audit events with
request and operation IDs, operation, result code, and an authorized-caller
boolean. Payloads, MACs, keys, and caller SIDs are omitted. The default sink is
Python structured logging and is not durable; a durable helper-local audit sink
must be provisioned before any real apply adapter can be enabled. An audit
failure before dispatch fails closed.

The key interface is injected as `ProtectedKeyProvider`; it is intentionally
not implemented using `.env`, source constants, or a project database. Before
deployment, an installer/security owner must provision a rotated key in a
Windows-protected store accessible only to the two approved service identities,
and verify that ordinary users cannot read the ciphertext, ACL, or key material.
Key rotation/revocation must stop both services, replace the key atomically,
invalidate replay state as part of a controlled maintenance procedure, then
restart and test status-only traffic. Missing keys fail closed.

## Fixed operation behavior

| Operation | Payload | Current behavior |
| --- | --- | --- |
| `STATUS` | Empty | Calls only the injected typed adapter; the default reports not configured. |
| `VALIDATE` | Existing local firewall policy | Performs strict schema and policy parsing; the disabled adapter reports target/recovery checks unavailable. |
| `PREVIEW` | Policy and operation ID | Uses only the typed adapter; default returns unavailable. It does not inspect the host firewall. |
| `APPLY_APPROVED` | Policy and server-derived approval | Rechecks policy digest, target, expiry, then requires an independent approval verifier. The default verifier denies; no apply adapter exists. |
| `VERIFY` | Operation ID | Uses only the typed readback adapter; default returns unverified/unavailable. |
| `ROLLBACK` | Operation ID | Uses only the typed rollback adapter; default returns unverified/unavailable. |

The approval verifier must bind the existing Phase 3 single-use claim and exact
preview/policy digest. It is not currently connected to the database. Merely
claiming an approval cannot invoke this helper. No result can set Phase 3 to
`ACTIVE_VERIFIED` without a later real adapter readback and separate review.

## Watchdog lifecycle and recovery

The watchdog store is a helper-local SQLite file, not an application database
migration. Each record contains the operation UUID, policy digest, create time,
finite rollback deadline, exact SentinelAI-owned rule names, lifecycle state,
attempt count, and a non-secret error code. Rule names must match the current
operation UUID namespace. User-supplied paths are never accepted through IPC.

1. A future helper must persist a `SCHEDULED` record before any policy apply.
2. It records `APPLYING` before starting the operation. An interrupted apply
   therefore remains visible and is eligible for rollback at its finite
   deadline.
3. Only successful independent OS readback can transition the watchdog record
   to `ACTIVE`.
4. At/after deadline, the independent watchdog marks `ROLLBACK_IN_PROGRESS`
   durably, asks the typed adapter to remove only resources whose operation
   ownership is verified, and checks readback.
5. If the watchdog crashes during rollback, that state is retained. On restart,
   it retries the same operation ID; the future adapter must make this
   operation idempotent.
6. `ROLLED_BACK` requires ownership verification and readback that no owned
   rule remains. Exceptions or failed/unexpected readback remain
   `ROLLBACK_IN_PROGRESS` or become `UNVERIFIED`; they are never reported as
   successful rollback.
7. Missing metadata returns `STATE_MISSING` and performs no removal. Corrupt
   operation metadata returns `STATE_CORRUPT` and performs no removal. A
   corrupt database prevents recovery and requires local operator recovery;
   it must never be silently recreated or reset.

`health()` reports state-store availability, active and expired operations,
unverified records, and malformed records without changing state. If the state
database itself cannot be read, the health result is unavailable and no
rollback is attempted.

The current code has a one-shot `run_once` and a separately callable polling
loop. Neither is started by SentinelAI. The future deployment must run the
watchdog as a distinct Windows service identity/process, configure Windows
Service Control Manager recovery, and prove reboot/restart behavior on a
disposable host. The state directory must have an explicit restrictive ACL
(SYSTEM, helper, and watchdog identities only), durable storage, and backup/
recovery procedures. Its ACL is a deployment prerequisite and is not applied by
this development code.

## Privilege and threat boundaries

- Do not run FastAPI as Administrator or SYSTEM.
- Use separate dedicated service identities. Grant the helper only the
  privileges required by the eventual narrow firewall adapter. The watchdog
  should have only what it needs to inspect/remove helper-owned resources.
- Do not put `Users`, `Authenticated Users`, or broad groups on the pipe or
  state-file ACL. The implementation requires explicit service SIDs, but actual
  SIDs and ACLs have not been provisioned or inspected.
- The helper must independently check target/interface allow-lists, protected
  management/recovery connectivity, policy bounds, resource ownership, and
  actual OS state. Schema validity alone is not operational policy approval.
- A compromised approved caller service can issue requests until its service
  identity/key is revoked. A compromised helper service can act within its
  eventual privileges. Protect the host, keys, binaries, service accounts, and
  state directory accordingly.
- Local administrators and SYSTEM can bypass local software controls. Software
  checks do not prove physical isolation or a hardware data diode.
- The named-pipe code and mocked protocol tests do not establish that this
  machine's Windows ACL, caller token, service SID, or firewall behavior is
  correct. No packet capture interface is involved.

## Installation prerequisites (future review only)

No helper project installer, service registration, scheduled task, service
account, key provider, or real firewall adapter is included here. Before a
separate installation review, require:

1. A disposable Windows host and an out-of-band console/recovery path.
2. Reviewed and signed helper/watchdog artifacts, pinned versions, and an
   inventory of all privileges.
3. Dedicated service identities and verified pipe/state ACLs.
4. Protected key provisioning, rotation, revocation, and backup procedures.
5. A real approved firewall adapter with fixed typed operations and independent
   ownership/readback, never shell or PowerShell input.
6. Service restart/reboot tests proving deadline recovery while FastAPI,
   browser, and user sessions are absent.
7. Review of the existing Phase 3 schema on a disposable database and explicit
   API-to-helper approval/digest integration. No configured database migration
   is part of this phase.
8. Approval of a manual test plan that protects management and emergency
   recovery connectivity.

## Manual disposable-host validation procedure

This is a future procedure and was **not run**:

1. Snapshot a disposable Windows host with local console and a second admin.
2. Install only reviewed service binaries through an approved installer; verify
   service identities and ACLs before starting status-only mode.
3. Test wrong caller SID, wrong key, replayed ID/nonce, expired request,
   oversized/malformed JSON, invalid policy, and unknown operation. Confirm no
   firewall rule or unrelated service/task changes.
4. Test status and preview with no policy application, then stop FastAPI and
   close the browser. Verify the watchdog service remains independently
   available.
5. On a disposable test interface and tightly scoped test policy, have a
   separate reviewer approve one finite lease. Verify actual firewall readback,
   operation ownership, lease expiry, watchdog rollback after API/service
   restart, and readback of absence.
6. Inject watchdog restart during apply and rollback. Confirm idempotent retry,
   `UNVERIFIED` reporting on mismatch, and no change to unrelated rules.
7. Restore the host snapshot and compare firewall, services, tasks, and network
   reachability with the baseline.

## Recovery and emergency disable

Because this phase does not install a service or change firewall state, no host
recovery action was needed. If a future reviewed deployment becomes unhealthy,
use local/out-of-band Windows administration, stop the helper and watchdog
services, preserve their state and audit evidence, and inspect operation-owned
resources before removal. Never disable Windows Firewall globally or delete
rules based only on a display name. If watchdog metadata is corrupt, stop new
operations and perform a reviewed manual OS readback; do not recreate/reset the
store. Revoke the helper key and service identity if caller compromise is
suspected. Keep the existing API hard guard enabled until service health,
approval binding, rollback, and OS readback have all passed separate review.

