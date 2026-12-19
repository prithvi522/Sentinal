# Phase 3 persistence migration plan

## Existing migration framework

The backend has no Alembic tree or recorded migration history. `backend/app/main.py` calls `Base.metadata.create_all` and then the existing idempotent helpers in `backend/app/db/migrations.py`. Phase 3 uses a named additive migration helper and does not rely on `create_all` for enforcement tables. The enforcement ORM models use a separate metadata registry, so the general `create_all` call cannot create these tables accidentally.

The configured runtime database URL is not read or contacted by this plan. Schema tests use isolated temporary SQLite database files. The supported atomic-claim dialects will be explicitly limited to SQLite and PostgreSQL; any other dialect reports unsupported and refuses to claim approvals.

## Additive schema

Introduce four new tables, without changing `users`, `audit_logs`, or any historical schema:

1. `enforcement_previews`: preview and operation UUIDs, administrator FK, exact policy/preview digests, host identity, scope, timestamps, expiry, and the reviewed preview JSON.
2. `enforcement_approvals`: unique approval ID, idempotency request ID, one-to-one preview and operation references, administrator FK, bound digests/host/scope, expiry, approval status, atomic claim fields, and cancellation/rejection detail.
3. `enforcement_operations`: operation ID, approval/preview references, policy/preview digests, host/scope, lifecycle state, timestamps, requested expiry/rollback deadline, helper correlation ID, verification/rollback evidence references, and failure detail.
4. `enforcement_audit_events`: ordered event ID, unique event UUID, nullable approval/operation/preview references, actor FK, event type, timestamp, caller address, and secret-free JSON metadata.

Use foreign keys to `users.id`, uniqueness constraints for approval ID, request idempotency ID, preview ID, operation ID, and one operation per approval, plus indexes for state/expiry and per-operation/per-approval event retrieval. Check constraints restrict approval and operation states. No credential, password, API key, helper MAC key, or reusable secret is persisted.

## Migration execution

Add `ensure_local_enforcement_persistence(engine)` as an idempotent, named migration helper. It explicitly creates each of the four missing tables in dependency order in a transaction and validates columns and required unique/index/check/foreign-key constraints after creation. SQLite foreign-key enforcement is enabled for the migrated engine. It does not rebuild, rewrite, or delete existing records. It is not called automatically from application startup and has not been run against the configured application database. An operator must separately execute this helper against an approved target after review.

Add `downgrade_local_enforcement_persistence(engine)` for disposable test databases and controlled operator use. It drops only the four Phase 3 tables in reverse dependency order. It is never called automatically and refuses to drop non-empty enforcement tables unless the caller explicitly passes `allow_data_loss=True`. Tests use only temporary database files and pass that argument after assertions.

## Atomic approval claim

Use a single SQLAlchemy conditional `UPDATE` inside a database transaction. The `WHERE` clause binds the pending approval to the caller's current database administrator ID, operation ID, policy digest, preview digest, host identity, scope, and `expires_at > now`, and includes an active-admin database check. `status` changes from `APPROVED` to `CLAIMED` and records claim time/operation ID. Only `rowcount == 1` succeeds. The same transaction creates the operation record and its ordered claim/request audit events; any error rolls back all changes.

SQLite serializes writers and PostgreSQL serializes updates to the approval row; the conditional state predicate is rechecked for a waiting concurrent updater. Tests use a file-backed local SQLite database with independent connections and simultaneous claims. Database/lock errors are failures, never success. SQLite and PostgreSQL are the only supported dialect labels; unsupported dialects fail closed before claim. In-memory locks are not part of the guarantee.

## Operational boundary

Persistence and approval claims are Phase 3 only. The local Windows provider reports unavailable, and preview/verify/rollback endpoints do not call a helper or inspect Windows Firewall. Claiming an approval creates a durable `REQUESTED` operation record and an audit event, but does not call a helper, inspect Windows Firewall, create/delete rules, or produce `ACTIVE_VERIFIED`. Application startup does not migrate. If the additive schema was separately installed, startup marks prior `REQUESTED`/`APPLYING`/`ACTIVE_VERIFIED`/`ROLLBACK_PENDING` operations `UNVERIFIED` with an audit event; it never reapplies a rule or assumes that a previous state still holds. Stored rollback deadlines are metadata only; no watchdog is installed.

The audit table is transactionally consistent with Phase 3 state transitions and append-only through application behavior, but database owners can alter rows. This is not tamper-proof or cryptographically immutable auditing.

## Verification plan

On temporary local SQLite files only: run upgrade twice; inspect indexes, check constraints, and foreign keys including runtime foreign-key enforcement; insert legacy audit/user data and ensure it remains unchanged; exercise approval creation, expiry, digest/target mismatch, admin revalidation, duplicate/idempotent request, successful claim, concurrent claims, transaction rollback, database failure, and simulated restart state recovery; then downgrade and confirm only the four Phase 3 tables were removed. Full application startup, the configured database URL, the Windows helper, and the firewall are not used by migration tests.
