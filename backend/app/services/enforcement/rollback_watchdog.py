"""Durable, independently runnable rollback watchdog core.

The watchdog persists only operation IDs, policy digests, deadlines, and the
exact SentinelAI-owned rule names. It never executes commands. A reviewed
Windows service host and a real readback adapter are deployment prerequisites.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Protocol
from uuid import UUID, NAMESPACE_URL, uuid4, uuid5

from pydantic import Field, ValidationError

from app.services.enforcement.contracts import StrictContract
from app.services.enforcement.lease_handoff import (
    LeaseHandoffBinding,
    WatchdogLeaseAcknowledgement,
    acknowledgement_digest,
)

MAX_WATCHDOG_LEASE_SECONDS = 300
ROLLBACK_CLAIM_SECONDS = 10
MAX_READBACK_AGE_SECONDS = 10
MAX_FUTURE_READBACK_SKEW_SECONDS = 2
_OWNED_RULE_NAME = re.compile(r"^SentinelAI-([0-9a-f]{32})-([0-9]{2})$")


class WatchdogState(str, Enum):
    SCHEDULED = "SCHEDULED"
    APPLYING = "APPLYING"
    ACTIVE = "ACTIVE"
    ROLLBACK_IN_PROGRESS = "ROLLBACK_IN_PROGRESS"
    ROLLED_BACK = "ROLLED_BACK"
    UNVERIFIED = "UNVERIFIED"


class WatchdogOperation(StrictContract):
    operation_id: UUID
    approval_id: UUID
    handoff_id: UUID
    idempotency_request_id: UUID
    claim_request_id: UUID
    requesting_admin_user_id: int = Field(gt=0)
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    preview_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    target_host_identity: str = Field(min_length=1, max_length=128)
    target_scope_id: str = Field(min_length=1, max_length=128)
    approval_expires_at: datetime
    binding_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    state: WatchdogState
    created_at: datetime
    rollback_deadline: datetime
    owned_rule_names: tuple[str, ...] = Field(min_length=1, max_length=32)
    attempt_count: int = Field(ge=0)
    last_error_code: str | None = Field(default=None, max_length=80)
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class ApplyReadback(StrictContract):
    ownership_verified: bool
    operation_id: UUID
    target_host_identity: str = Field(min_length=1, max_length=128)
    binding_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    effective_rule_names: tuple[str, ...]
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    observed_at: datetime
    evidence_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


class RollbackReadback(StrictContract):
    ownership_verified: bool
    operation_id: UUID
    target_host_identity: str = Field(min_length=1, max_length=128)
    binding_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    observed_at: datetime
    remaining_owned_rule_names: tuple[str, ...] = ()
    unowned_or_unexpected_rule_names: tuple[str, ...] = ()
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


def _validate_binding(binding: LeaseHandoffBinding) -> None:
    if any(value.tzinfo is None for value in (binding.requested_at, binding.rollback_deadline, binding.approval_expires_at)):
        raise ValueError("watchdog handoff timestamps must be timezone-aware")
    duration = (binding.rollback_deadline - binding.requested_at).total_seconds()
    if duration <= 0 or duration > MAX_WATCHDOG_LEASE_SECONDS:
        raise ValueError("rollback lease is outside the finite watchdog bound")
    if binding.rollback_deadline > binding.approval_expires_at:
        raise ValueError("watchdog lease cannot outlive its approval")
    prefix = f"SentinelAI-{binding.operation_id.hex}-"
    for name in binding.owned_rule_names:
        if not _OWNED_RULE_NAME.fullmatch(name) or not name.startswith(prefix):
            raise ValueError("watchdog may only track strictly named rules for this operation ID")


class OwnedFirewallRollbackAdapter(Protocol):
    """Only this narrow operation may remove SentinelAI-owned resources."""

    def remove_owned_rules(self, operation_id: UUID, expected_rule_names: tuple[str, ...]) -> RollbackReadback: ...


class DisabledOwnedFirewallRollbackAdapter:
    def remove_owned_rules(self, operation_id: UUID, expected_rule_names: tuple[str, ...]) -> RollbackReadback:
        return RollbackReadback(
            ownership_verified=False,
            operation_id=operation_id,
            target_host_identity="unavailable",
            binding_digest_sha256="0" * 64,
            observed_at=datetime.now(timezone.utc),
            remaining_owned_rule_names=expected_rule_names,
        )


class WatchdogStateError(RuntimeError):
    pass


class SqliteWatchdogStore:
    """Explicitly provisioned helper-local state; normal construction is read/write only."""

    SCHEMA_VERSION = 3

    def __init__(self, path: str):
        self.path = str(Path(path).resolve())
        self._lock = threading.RLock()
        if not Path(self.path).is_file():
            raise WatchdogStateError("watchdog state database is missing; explicit provisioning is required")
        try:
            with self._connect() as connection:
                self._validate_schema(connection)
        except sqlite3.DatabaseError as exc:
            raise WatchdogStateError("watchdog state database is inaccessible or corrupted") from exc

    @classmethod
    def provision(cls, path: str) -> "SqliteWatchdogStore":
        """Create a new store only on explicit request; never overwrite an existing path."""
        resolved = str(Path(path).resolve())
        target = Path(resolved)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("xb"):
                pass
        except FileExistsError as exc:
            raise WatchdogStateError("refusing to provision over an existing watchdog state file") from exc
        store_id = uuid4()
        try:
            with sqlite3.connect(resolved, timeout=5, isolation_level="IMMEDIATE") as connection:
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute(
                    "CREATE TABLE watchdog_store_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                    "store_id TEXT NOT NULL, schema_version INTEGER NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE watchdog_operations ("
                    "operation_id TEXT PRIMARY KEY, approval_id TEXT NOT NULL, handoff_id TEXT NOT NULL UNIQUE, "
                    "idempotency_request_id TEXT NOT NULL UNIQUE, claim_request_id TEXT NOT NULL, admin_user_id INTEGER NOT NULL, "
                    "policy_digest TEXT NOT NULL, preview_digest TEXT NOT NULL, target_host_identity TEXT NOT NULL, "
                    "target_scope_id TEXT NOT NULL, approval_expires_at TEXT NOT NULL, binding_digest TEXT NOT NULL, "
                    "state TEXT NOT NULL, created_at TEXT NOT NULL, rollback_deadline TEXT NOT NULL, owned_rule_names TEXT NOT NULL, "
                    "attempt_count INTEGER NOT NULL, last_error_code TEXT, evidence_digest TEXT, "
                    "acknowledged_at TEXT NOT NULL, acknowledgement_digest TEXT NOT NULL, "
                    "rollback_claim_id TEXT, rollback_claim_until TEXT)"
                )
                connection.execute(
                    "INSERT INTO watchdog_store_meta(singleton, store_id, schema_version) VALUES (1, ?, ?)",
                    (str(store_id), cls.SCHEMA_VERSION),
                )
                connection.execute(f"PRAGMA user_version={cls.SCHEMA_VERSION}")
        except (OSError, sqlite3.DatabaseError) as exc:
            # A partial file is deliberately left for explicit operator review.
            raise WatchdogStateError("explicit watchdog state provisioning did not complete") from exc
        return cls(resolved)

    def _connect(self) -> sqlite3.Connection:
        uri = Path(self.path).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, timeout=5, isolation_level="IMMEDIATE", uri=True)
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @classmethod
    def _validate_schema(cls, connection: sqlite3.Connection) -> UUID:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        meta_columns = {row[1] for row in connection.execute("PRAGMA table_info(watchdog_store_meta)")}
        operation_columns = {row[1] for row in connection.execute("PRAGMA table_info(watchdog_operations)")}
        required_meta = {"singleton", "store_id", "schema_version"}
        required_operation = {
            "operation_id", "approval_id", "handoff_id", "idempotency_request_id", "claim_request_id",
            "admin_user_id", "policy_digest", "preview_digest", "target_host_identity", "target_scope_id",
            "approval_expires_at", "binding_digest", "state", "created_at", "rollback_deadline",
            "owned_rule_names", "attempt_count", "last_error_code", "evidence_digest", "acknowledged_at",
            "acknowledgement_digest", "rollback_claim_id", "rollback_claim_until",
        }
        if version != cls.SCHEMA_VERSION or not required_meta.issubset(meta_columns) or not required_operation.issubset(operation_columns):
            raise WatchdogStateError("watchdog database identity or schema version is incompatible")
        rows = connection.execute(
            "SELECT store_id, schema_version FROM watchdog_store_meta WHERE singleton=1"
        ).fetchall()
        if len(rows) != 1 or rows[0][1] != cls.SCHEMA_VERSION:
            raise WatchdogStateError("watchdog database identity record is missing or inconsistent")
        try:
            return UUID(rows[0][0])
        except (ValueError, TypeError) as exc:
            raise WatchdogStateError("watchdog database identity is malformed") from exc

    @property
    def store_id(self) -> UUID:
        try:
            with self._lock, self._connect() as connection:
                return self._validate_schema(connection)
        except sqlite3.DatabaseError as exc:
            raise WatchdogStateError("watchdog identity could not be read") from exc

    def ensure_lease(self, binding: LeaseHandoffBinding) -> WatchdogLeaseAcknowledgement:
        _validate_binding(binding)
        store_id = self.store_id
        acknowledged_at = datetime.now(timezone.utc)
        if acknowledged_at >= binding.approval_expires_at.astimezone(timezone.utc):
            raise WatchdogStateError("approval expired before watchdog lease acknowledgement")
        ack_digest = acknowledgement_digest(binding, store_id, acknowledged_at)
        with self._lock, self._connect() as connection:
            try:
                existing = connection.execute(
                    "SELECT handoff_id, idempotency_request_id, binding_digest, acknowledged_at, acknowledgement_digest "
                    "FROM watchdog_operations WHERE operation_id=?",
                    (str(binding.operation_id),),
                ).fetchone()
                if existing is not None:
                    if existing[0] != str(binding.handoff_id) or existing[1] != str(binding.idempotency_request_id) or existing[2] != binding.binding_digest_sha256:
                        raise WatchdogStateError("operation already has a conflicting watchdog lease")
                    ack_time = datetime.fromisoformat(existing[3])
                    acknowledgement = WatchdogLeaseAcknowledgement(
                        handoff_id=binding.handoff_id,
                        operation_id=binding.operation_id,
                        idempotency_request_id=binding.idempotency_request_id,
                        binding_digest_sha256=existing[2],
                        watchdog_store_id=store_id,
                        acknowledged_at=ack_time,
                        acknowledgement_digest_sha256=existing[4],
                    )
                    if acknowledgement_digest(binding, store_id, ack_time) != existing[4]:
                        raise WatchdogStateError("persisted watchdog acknowledgement digest is inconsistent")
                    return acknowledgement
                connection.execute(
                    "INSERT INTO watchdog_operations(operation_id, approval_id, handoff_id, idempotency_request_id, "
                    "claim_request_id, admin_user_id, policy_digest, preview_digest, target_host_identity, target_scope_id, "
                    "approval_expires_at, binding_digest, state, created_at, rollback_deadline, owned_rule_names, "
                    "attempt_count, acknowledged_at, acknowledgement_digest) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (str(binding.operation_id), str(binding.approval_id), str(binding.handoff_id),
                     str(binding.idempotency_request_id), str(binding.claim_request_id), binding.requesting_admin_user_id,
                     binding.policy_digest_sha256.lower(), binding.preview_digest_sha256.lower(), binding.target_host_identity,
                     binding.target_scope_id, _timestamp(binding.approval_expires_at), binding.binding_digest_sha256,
                     WatchdogState.SCHEDULED.value, _timestamp(binding.requested_at), _timestamp(binding.rollback_deadline),
                     json.dumps(binding.owned_rule_names, separators=(",", ":")), 0,
                     _timestamp(acknowledged_at), ack_digest),
                )
            except sqlite3.IntegrityError:
                raise WatchdogStateError("watchdog lease idempotency key conflicts with another operation")
        # The receipt is returned only after the SQLite context committed.
        if not self.verify_lease_acknowledgement(binding, ack_digest, store_id):
            raise WatchdogStateError("watchdog lease write did not survive readback")
        return WatchdogLeaseAcknowledgement(
            handoff_id=binding.handoff_id,
            operation_id=binding.operation_id,
            idempotency_request_id=binding.idempotency_request_id,
            binding_digest_sha256=binding.binding_digest_sha256,
            watchdog_store_id=store_id,
            acknowledged_at=acknowledged_at,
            acknowledgement_digest_sha256=ack_digest,
        )

    def verify_lease_acknowledgement(
        self, binding: LeaseHandoffBinding, acknowledgement_digest_sha256: str, watchdog_store_id: UUID,
    ) -> bool:
        try:
            if watchdog_store_id != self.store_id:
                return False
            with self._lock, self._connect() as connection:
                row = connection.execute(
                    "SELECT handoff_id, idempotency_request_id, binding_digest, acknowledgement_digest, state "
                    "FROM watchdog_operations WHERE operation_id=?",
                    (str(binding.operation_id),),
                ).fetchone()
            return bool(row and row[:4] == (
                str(binding.handoff_id), str(binding.idempotency_request_id),
                binding.binding_digest_sha256, acknowledgement_digest_sha256,
            ) and row[4] == WatchdogState.SCHEDULED.value)
        except (sqlite3.DatabaseError, WatchdogStateError):
            return False

    def begin_apply(self, binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement) -> bool:
        """Atomically move the exact acknowledged lease to APPLYING before any adapter call."""
        if (
            acknowledgement.handoff_id != binding.handoff_id
            or acknowledgement.operation_id != binding.operation_id
            or acknowledgement.idempotency_request_id != binding.idempotency_request_id
            or acknowledgement.binding_digest_sha256 != binding.binding_digest_sha256
            or not self.verify_lease_acknowledgement(
                binding, acknowledgement.acknowledgement_digest_sha256, acknowledgement.watchdog_store_id,
            )
        ):
            return False
        with self._lock, self._connect() as connection:
            result = connection.execute(
                "UPDATE watchdog_operations SET state=? WHERE operation_id=? AND handoff_id=? "
                "AND binding_digest=? AND acknowledgement_digest=? AND state=?",
                (WatchdogState.APPLYING.value, str(binding.operation_id), str(binding.handoff_id),
                 binding.binding_digest_sha256, acknowledgement.acknowledgement_digest_sha256,
                 WatchdogState.SCHEDULED.value),
            )
            return result.rowcount == 1

    def get(self, operation_id: UUID) -> WatchdogOperation | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT operation_id, approval_id, handoff_id, idempotency_request_id, claim_request_id, admin_user_id, "
                "policy_digest, preview_digest, target_host_identity, target_scope_id, approval_expires_at, binding_digest, "
                "state, created_at, rollback_deadline, owned_rule_names, attempt_count, last_error_code, evidence_digest "
                "FROM watchdog_operations WHERE operation_id=?",
                (str(operation_id),),
            ).fetchone()
        if row is None:
            return None
        try:
            return WatchdogOperation(
                operation_id=row[0], approval_id=row[1], handoff_id=row[2], idempotency_request_id=row[3],
                claim_request_id=row[4], requesting_admin_user_id=row[5], policy_digest_sha256=row[6],
                preview_digest_sha256=row[7], target_host_identity=row[8], target_scope_id=row[9],
                approval_expires_at=datetime.fromisoformat(row[10]), binding_digest_sha256=row[11], state=row[12],
                created_at=datetime.fromisoformat(row[13]), rollback_deadline=datetime.fromisoformat(row[14]),
                owned_rule_names=tuple(json.loads(row[15])), attempt_count=row[16], last_error_code=row[17],
                evidence_digest_sha256=row[18],
            )
        except (ValidationError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise WatchdogStateError("watchdog operation metadata failed strict validation") from exc

    def transition(
        self,
        operation_id: UUID,
        expected: tuple[WatchdogState, ...],
        target: WatchdogState,
        error: str | None = None,
        evidence_digest_sha256: str | None = None,
    ) -> bool:
        if target == WatchdogState.ROLLBACK_IN_PROGRESS:
            raise WatchdogStateError("rollback ownership requires the atomic cross-process claim operation")
        placeholders = ",".join("?" for _ in expected)
        with self._lock, self._connect() as connection:
            result = connection.execute(
                f"UPDATE watchdog_operations SET state=?, "
                "attempt_count=attempt_count + CASE WHEN ?=? THEN 1 ELSE 0 END, last_error_code=?, "
                "evidence_digest=COALESCE(?, evidence_digest) "
                f"WHERE operation_id=? AND state IN ({placeholders})",
                (target.value, target.value, WatchdogState.ROLLBACK_IN_PROGRESS.value, error,
                 evidence_digest_sha256, str(operation_id), *(state.value for state in expected)),
            )
            return result.rowcount == 1

    def claim_rollback(self, operation_id: UUID, claim_id: UUID, now: datetime) -> bool:
        """Atomically claim due rollback work across processes; expired claims are recoverable."""
        claim_until = now.astimezone(timezone.utc) + timedelta(seconds=ROLLBACK_CLAIM_SECONDS)
        with self._lock, self._connect() as connection:
            result = connection.execute(
                "UPDATE watchdog_operations SET state=?, attempt_count=attempt_count+1, "
                "rollback_claim_id=?, rollback_claim_until=?, last_error_code=NULL "
                "WHERE operation_id=? AND rollback_deadline<=? AND ("
                "state IN (?, ?, ?) OR (state=? AND (rollback_claim_until IS NULL OR rollback_claim_until<=?)))",
                (WatchdogState.ROLLBACK_IN_PROGRESS.value, str(claim_id), _timestamp(claim_until),
                 str(operation_id), _timestamp(now), WatchdogState.SCHEDULED.value, WatchdogState.APPLYING.value,
                 WatchdogState.ACTIVE.value, WatchdogState.ROLLBACK_IN_PROGRESS.value, _timestamp(now)),
            )
            return result.rowcount == 1

    def finish_rollback_claim(
        self, operation_id: UUID, claim_id: UUID, target: WatchdogState,
        error: str | None = None, evidence_digest_sha256: str | None = None,
    ) -> bool:
        if target not in {WatchdogState.ROLLED_BACK, WatchdogState.UNVERIFIED}:
            raise WatchdogStateError("rollback claim can finish only in a verified terminal state")
        with self._lock, self._connect() as connection:
            result = connection.execute(
                "UPDATE watchdog_operations SET state=?, last_error_code=?, "
                "evidence_digest=COALESCE(?, evidence_digest), rollback_claim_id=NULL, rollback_claim_until=NULL "
                "WHERE operation_id=? AND state=? AND rollback_claim_id=?",
                (target.value, error, evidence_digest_sha256, str(operation_id),
                 WatchdogState.ROLLBACK_IN_PROGRESS.value, str(claim_id)),
            )
            return result.rowcount == 1

    def release_rollback_claim(self, operation_id: UUID, claim_id: UUID, error: str) -> bool:
        with self._lock, self._connect() as connection:
            result = connection.execute(
                "UPDATE watchdog_operations SET rollback_claim_id=NULL, rollback_claim_until=NULL, last_error_code=? "
                "WHERE operation_id=? AND state=? AND rollback_claim_id=?",
                (error[:80], str(operation_id), WatchdogState.ROLLBACK_IN_PROGRESS.value, str(claim_id)),
            )
            return result.rowcount == 1

    def due(self, now: datetime) -> tuple[UUID, ...]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT operation_id FROM watchdog_operations WHERE rollback_deadline<=? AND ("
                "state IN (?, ?, ?) OR (state=? AND (rollback_claim_until IS NULL OR rollback_claim_until<=?))) "
                "ORDER BY rollback_deadline, operation_id",
                (_timestamp(now), WatchdogState.SCHEDULED.value, WatchdogState.APPLYING.value,
                 WatchdogState.ACTIVE.value, WatchdogState.ROLLBACK_IN_PROGRESS.value, _timestamp(now)),
            ).fetchall()
        try:
            return tuple(UUID(row[0]) for row in rows)
        except (ValueError, TypeError) as exc:
            raise WatchdogStateError("watchdog contains a malformed operation identifier") from exc

    def health_summary(self, now: datetime) -> tuple[int, int, int, int]:
        with self._lock, self._connect() as connection:
            ids = connection.execute("SELECT operation_id FROM watchdog_operations").fetchall()
        active = expired = unverified = corrupt = 0
        for (raw_id,) in ids:
            try:
                operation_id = UUID(raw_id)
                operation = self.get(operation_id)
                if operation is None:
                    corrupt += 1
                    continue
            except (ValueError, TypeError, WatchdogStateError, sqlite3.DatabaseError):
                corrupt += 1
                continue
            if operation.state in {
                WatchdogState.SCHEDULED,
                WatchdogState.APPLYING,
                WatchdogState.ACTIVE,
                WatchdogState.ROLLBACK_IN_PROGRESS,
            }:
                active += 1
                if operation.rollback_deadline.astimezone(timezone.utc) <= now.astimezone(timezone.utc):
                    expired += 1
            if operation.state == WatchdogState.UNVERIFIED:
                unverified += 1
        return active, expired, unverified, corrupt


class WatchdogResult(StrictContract):
    operation_id: UUID
    state: WatchdogState
    code: str
    message: str
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class WatchdogHealth(StrictContract):
    available: bool
    active_count: int = Field(ge=0)
    expired_count: int = Field(ge=0)
    unverified_count: int = Field(ge=0)
    corrupt_record_count: int = Field(ge=0)
    reason: str | None = Field(default=None, max_length=240)


class IndependentRollbackWatchdog:
    """One-shot watchdog work loop; safe to host in a separate Windows service."""

    def __init__(
        self,
        store: SqliteWatchdogStore,
        adapter: OwnedFirewallRollbackAdapter | None = None,
        audit_sink=None,
        clock: Callable[[], datetime] | None = None,
    ):
        self.store = store
        self.adapter = adapter or DisabledOwnedFirewallRollbackAdapter()
        if audit_sink is None:
            from app.services.enforcement.phase4_helper import StructuredLoggerAuditSink

            audit_sink = StructuredLoggerAuditSink()
        self.audit_sink = audit_sink
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._rollback_lock = threading.RLock()

    def schedule(self, binding: LeaseHandoffBinding) -> WatchdogLeaseAcknowledgement:
        """Persist the full handoff binding and return only a read-back receipt."""
        return self.store.ensure_lease(binding)

    def ensure_lease(self, binding: LeaseHandoffBinding) -> WatchdogLeaseAcknowledgement:
        return self.store.ensure_lease(binding)

    def mark_applying(self, operation_id: UUID) -> bool:
        return self.store.transition(operation_id, (WatchdogState.SCHEDULED,), WatchdogState.APPLYING)

    def mark_active_after_verified_readback(self, operation_id: UUID, readback: ApplyReadback) -> bool:
        now = self.clock()
        if (
            now.tzinfo is None or readback.observed_at.tzinfo is None
            or not readback.ownership_verified
            or readback.operation_id != operation_id
            or readback.observed_at.astimezone(timezone.utc) > now.astimezone(timezone.utc) + timedelta(seconds=MAX_FUTURE_READBACK_SKEW_SECONDS)
            or (now.astimezone(timezone.utc) - readback.observed_at.astimezone(timezone.utc)).total_seconds() > MAX_READBACK_AGE_SECONDS
        ):
            return False
        try:
            operation = self.store.get(operation_id)
        except (WatchdogStateError, sqlite3.DatabaseError):
            return False
        if (
            operation is None
            or operation.policy_digest_sha256.casefold() != readback.policy_digest_sha256.casefold()
            or operation.target_host_identity != readback.target_host_identity
            or operation.binding_digest_sha256.casefold() != readback.binding_digest_sha256.casefold()
            or tuple(sorted(operation.owned_rule_names)) != tuple(sorted(readback.effective_rule_names))
        ):
            return False
        return self.store.transition(
            operation_id,
            (WatchdogState.APPLYING,),
            WatchdogState.ACTIVE,
            evidence_digest_sha256=readback.evidence_digest_sha256,
        )

    def rollback_one(self, operation_id: UUID) -> WatchdogResult:
        with self._rollback_lock:
            return self._rollback_one_serial(operation_id)

    def _rollback_one_serial(self, operation_id: UUID) -> WatchdogResult:
        try:
            operation = self.store.get(operation_id)
        except WatchdogStateError:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_CORRUPT", message="Watchdog operation metadata is corrupt; no firewall operation was attempted.")
        except sqlite3.DatabaseError:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_UNAVAILABLE", message="Watchdog metadata is corrupt or unavailable; no firewall operation was attempted.")
        if operation is None:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_MISSING", message="Watchdog metadata is missing; ownership cannot be proven and no firewall operation was attempted.")
        if operation.state == WatchdogState.ROLLED_BACK:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLED_BACK, code="ALREADY_ROLLED_BACK", message="Rollback was already verified; no second removal was attempted.")
        if operation.state == WatchdogState.UNVERIFIED:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="PRIOR_UNVERIFIED", message=operation.last_error_code or "Operation state is unverified.")
        now = self.clock()
        if now.tzinfo is None:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="CLOCK_INVALID", message="Watchdog clock is not timezone-aware.")
        if now.astimezone(timezone.utc) < operation.rollback_deadline.astimezone(timezone.utc):
            return WatchdogResult(operation_id=operation_id, state=operation.state, code="LEASE_NOT_EXPIRED", message="Rollback deadline has not arrived.")
        if getattr(self.audit_sink, "durable", False) is not True:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="AUDIT_UNAVAILABLE", message="Durable rollback audit is unavailable; no rollback adapter was invoked.")
        claim_id = uuid4()
        try:
            transitioned = self.store.claim_rollback(operation_id, claim_id, now)
            if not transitioned:
                current = self.store.get(operation_id)
                return WatchdogResult(
                    operation_id=operation_id,
                    state=current.state if current else WatchdogState.UNVERIFIED,
                    code="ROLLBACK_ALREADY_CLAIMED",
                    message="Another watchdog process owns the current rollback lease, or the operation is no longer due.",
                )
            operation = self.store.get(operation_id)
        except (WatchdogStateError, sqlite3.DatabaseError):
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_UNAVAILABLE", message="Durable rollback intent could not be updated; no rollback success is reported.")
        if operation is None:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_MISSING", message="Watchdog metadata disappeared before rollback.")
        try:
            self._record_watchdog_event(operation, claim_id, "ROLLBACK_APPLYING", now)
        except Exception:
            try:
                self.store.release_rollback_claim(operation_id, claim_id, "ROLLBACK_AUDIT_UNAVAILABLE")
            except (WatchdogStateError, sqlite3.DatabaseError):
                pass
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLBACK_IN_PROGRESS, code="AUDIT_UNAVAILABLE", message="Durable rollback intent audit failed; no rollback adapter was invoked.")
        try:
            readback = self.adapter.remove_owned_rules(operation_id, operation.owned_rule_names)
        except Exception as exc:
            try:
                self._record_watchdog_event(operation, claim_id, "ROLLBACK_ADAPTER_FAILED", now)
            except Exception:
                pass
            try:
                self.store.release_rollback_claim(operation_id, claim_id, f"ROLLBACK_INTERRUPTED_{type(exc).__name__}")
            except (WatchdogStateError, sqlite3.DatabaseError):
                pass
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLBACK_IN_PROGRESS, code="ROLLBACK_INTERRUPTED", message=f"Rollback will retry after {type(exc).__name__}; no success is reported.")
        expected = set(operation.owned_rule_names)
        if (
            not readback.ownership_verified
            or readback.operation_id != operation_id
            or readback.target_host_identity != operation.target_host_identity
            or readback.binding_digest_sha256.casefold() != operation.binding_digest_sha256.casefold()
            or readback.observed_at.tzinfo is None
            or readback.observed_at.astimezone(timezone.utc) > now.astimezone(timezone.utc) + timedelta(seconds=MAX_FUTURE_READBACK_SKEW_SECONDS)
            or (now.astimezone(timezone.utc) - readback.observed_at.astimezone(timezone.utc)).total_seconds() > MAX_READBACK_AGE_SECONDS
            or readback.unowned_or_unexpected_rule_names
            or set(readback.remaining_owned_rule_names) - expected
            or readback.remaining_owned_rule_names
            or readback.evidence_digest_sha256 is None
        ):
            try:
                self._record_watchdog_event(operation, claim_id, "ROLLBACK_READBACK_FAILED", now)
            except Exception:
                return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLBACK_IN_PROGRESS, code="AUDIT_UNAVAILABLE", message="Rollback readback failure audit could not be stored.")
            try:
                self.store.finish_rollback_claim(
                    operation_id, claim_id,
                    WatchdogState.UNVERIFIED,
                    "ROLLBACK_READBACK_FAILED",
                    readback.evidence_digest_sha256,
                )
            except (WatchdogStateError, sqlite3.DatabaseError):
                pass
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="ROLLBACK_READBACK_FAILED", message="Ownership or absence readback failed; operation remains unverified.")
        try:
            self._record_watchdog_event(operation, claim_id, "ROLLBACK_VERIFIED", now, readback.evidence_digest_sha256)
        except Exception:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLBACK_IN_PROGRESS, code="AUDIT_UNAVAILABLE", message="Rollback readback succeeded but durable audit could not be stored; completion remains unverified.")
        try:
            stored = self.store.finish_rollback_claim(
                operation_id, claim_id,
                WatchdogState.ROLLED_BACK,
                evidence_digest_sha256=readback.evidence_digest_sha256,
            )
        except (WatchdogStateError, sqlite3.DatabaseError):
            stored = False
        if not stored:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="ROLLBACK_STATE_NOT_DURABLE", message="Rollback readback succeeded but durable completion could not be recorded.")
        return WatchdogResult(
            operation_id=operation_id,
            state=WatchdogState.ROLLED_BACK,
            code="ROLLBACK_VERIFIED",
            message="Owned resources are absent according to adapter readback.",
            evidence_digest_sha256=readback.evidence_digest_sha256,
        )

    def _record_watchdog_event(
        self, operation: WatchdogOperation, claim_id: UUID, result_code: str,
        occurred_at: datetime, evidence_digest_sha256: str | None = None,
    ) -> None:
        from app.services.enforcement.phase4_helper import HelperAuditEvent, HelperOperation

        event_id = uuid5(NAMESPACE_URL, f"sentinelai-watchdog:{operation.operation_id}:{result_code}")
        self.audit_sink.record(HelperAuditEvent(
            event_id=event_id,
            event_type="WATCHDOG_ROLLBACK",
            occurred_at=occurred_at.astimezone(timezone.utc),
            request_id=str(operation.idempotency_request_id),
            operation_id=str(operation.operation_id),
            operation=HelperOperation.ROLLBACK,
            result_code=result_code,
            caller_authorized=True,
            approval_id=operation.approval_id,
            policy_digest_sha256=operation.policy_digest_sha256,
            preview_digest_sha256=operation.preview_digest_sha256,
            handoff_id=operation.handoff_id,
            binding_digest_sha256=operation.binding_digest_sha256,
            rollback_claim_id=claim_id,
            evidence_digest_sha256=evidence_digest_sha256,
        ))

    def run_once(self) -> tuple[WatchdogResult, ...]:
        try:
            due_operations = self.store.due(self.clock())
        except (WatchdogStateError, sqlite3.DatabaseError):
            return ()
        return tuple(self.rollback_one(operation_id) for operation_id in due_operations)

    def health(self) -> WatchdogHealth:
        now = self.clock()
        if now.tzinfo is None:
            return WatchdogHealth(
                available=False, active_count=0, expired_count=0, unverified_count=0,
                corrupt_record_count=0, reason="Watchdog clock is not timezone-aware.",
            )
        try:
            active, expired, unverified, corrupt = self.store.health_summary(now)
        except (WatchdogStateError, sqlite3.DatabaseError):
            return WatchdogHealth(
                available=False, active_count=0, expired_count=0, unverified_count=0,
                corrupt_record_count=0, reason="Watchdog state database is unavailable or corrupted.",
            )
        return WatchdogHealth(
            available=corrupt == 0,
            active_count=active,
            expired_count=expired,
            unverified_count=unverified,
            corrupt_record_count=corrupt,
            reason="Watchdog operation metadata needs local review." if corrupt else None,
        )

    def run_forever(self, stop_event: threading.Event, poll_interval_seconds: float = 1.0) -> None:
        """Service entrypoint; not started or registered by this project phase."""
        if poll_interval_seconds <= 0 or poll_interval_seconds > 60:
            raise ValueError("watchdog poll interval is outside the safe bound")
        while not stop_event.is_set():
            self.run_once()
            stop_event.wait(poll_interval_seconds)


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")

