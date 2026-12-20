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
from typing import Callable, Protocol
from uuid import UUID

from pydantic import Field, ValidationError

from app.services.enforcement.contracts import StrictContract

MAX_WATCHDOG_LEASE_SECONDS = 300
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
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    state: WatchdogState
    created_at: datetime
    rollback_deadline: datetime
    owned_rule_names: tuple[str, ...] = Field(min_length=1, max_length=32)
    attempt_count: int = Field(ge=0)
    last_error_code: str | None = Field(default=None, max_length=80)
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class ApplyReadback(StrictContract):
    ownership_verified: bool
    effective_rule_names: tuple[str, ...]
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    observed_at: datetime
    evidence_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


class RollbackReadback(StrictContract):
    ownership_verified: bool
    remaining_owned_rule_names: tuple[str, ...] = ()
    unowned_or_unexpected_rule_names: tuple[str, ...] = ()
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class OwnedFirewallRollbackAdapter(Protocol):
    """Only this narrow operation may remove SentinelAI-owned resources."""

    def remove_owned_rules(self, operation_id: UUID, expected_rule_names: tuple[str, ...]) -> RollbackReadback: ...


class DisabledOwnedFirewallRollbackAdapter:
    def remove_owned_rules(self, operation_id: UUID, expected_rule_names: tuple[str, ...]) -> RollbackReadback:
        return RollbackReadback(
            ownership_verified=False,
            remaining_owned_rule_names=expected_rule_names,
        )


class WatchdogStateError(RuntimeError):
    pass


class SqliteWatchdogStore:
    """Private helper-local durable state, unrelated to the project database."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        try:
            with self._connect() as connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS watchdog_operations ("
                    "operation_id TEXT PRIMARY KEY, policy_digest TEXT NOT NULL, state TEXT NOT NULL, "
                    "created_at TEXT NOT NULL, rollback_deadline TEXT NOT NULL, owned_rule_names TEXT NOT NULL, "
                    "attempt_count INTEGER NOT NULL, last_error_code TEXT, evidence_digest TEXT)"
                )
                connection.execute("PRAGMA user_version=2")
        except sqlite3.DatabaseError as exc:
            raise WatchdogStateError("watchdog state database is missing a valid schema or is corrupted") from exc

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5, isolation_level="IMMEDIATE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def schedule(self, operation: WatchdogOperation) -> bool:
        _validate_operation(operation)
        with self._lock, self._connect() as connection:
            try:
                connection.execute(
                    "INSERT INTO watchdog_operations(operation_id, policy_digest, state, created_at, rollback_deadline, "
                    "owned_rule_names, attempt_count, last_error_code, evidence_digest) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        str(operation.operation_id), operation.policy_digest_sha256.lower(), operation.state.value,
                        _timestamp(operation.created_at), _timestamp(operation.rollback_deadline),
                        json.dumps(operation.owned_rule_names, separators=(",", ":")), operation.attempt_count,
                        operation.last_error_code, operation.evidence_digest_sha256,
                    ),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def get(self, operation_id: UUID) -> WatchdogOperation | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT operation_id, policy_digest, state, created_at, rollback_deadline, owned_rule_names, "
                "attempt_count, last_error_code, evidence_digest FROM watchdog_operations WHERE operation_id=?",
                (str(operation_id),),
            ).fetchone()
        if row is None:
            return None
        try:
            return WatchdogOperation(
                operation_id=row[0], policy_digest_sha256=row[1], state=row[2],
                created_at=datetime.fromisoformat(row[3]), rollback_deadline=datetime.fromisoformat(row[4]),
                owned_rule_names=tuple(json.loads(row[5])), attempt_count=row[6], last_error_code=row[7],
                evidence_digest_sha256=row[8],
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

    def due(self, now: datetime) -> tuple[UUID, ...]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT operation_id FROM watchdog_operations WHERE rollback_deadline<=? "
                "AND state IN (?, ?, ?, ?) ORDER BY rollback_deadline, operation_id",
                (_timestamp(now), WatchdogState.SCHEDULED.value, WatchdogState.APPLYING.value,
                 WatchdogState.ACTIVE.value, WatchdogState.ROLLBACK_IN_PROGRESS.value),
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
        clock: Callable[[], datetime] | None = None,
    ):
        self.store = store
        self.adapter = adapter or DisabledOwnedFirewallRollbackAdapter()
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._rollback_lock = threading.RLock()

    def schedule(self, operation_id: UUID, policy_digest_sha256: str, created_at: datetime, rollback_deadline: datetime, owned_rule_names: tuple[str, ...]) -> bool:
        if created_at.tzinfo is None or rollback_deadline.tzinfo is None:
            raise ValueError("watchdog timestamps must be timezone-aware")
        duration = (rollback_deadline - created_at).total_seconds()
        if duration <= 0 or duration > MAX_WATCHDOG_LEASE_SECONDS:
            raise ValueError("rollback lease must be positive and no longer than the helper maximum")
        operation = WatchdogOperation(
            operation_id=operation_id,
            policy_digest_sha256=policy_digest_sha256,
            state=WatchdogState.SCHEDULED,
            created_at=created_at,
            rollback_deadline=rollback_deadline,
            owned_rule_names=owned_rule_names,
            attempt_count=0,
        )
        return self.store.schedule(operation)

    def mark_applying(self, operation_id: UUID) -> bool:
        return self.store.transition(operation_id, (WatchdogState.SCHEDULED,), WatchdogState.APPLYING)

    def mark_active_after_verified_readback(self, operation_id: UUID, readback: ApplyReadback) -> bool:
        if readback.observed_at.tzinfo is None or not readback.ownership_verified:
            return False
        try:
            operation = self.store.get(operation_id)
        except (WatchdogStateError, sqlite3.DatabaseError):
            return False
        if (
            operation is None
            or operation.policy_digest_sha256.casefold() != readback.policy_digest_sha256.casefold()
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
        try:
            transitioned = self.store.transition(
                operation_id,
                (WatchdogState.SCHEDULED, WatchdogState.APPLYING, WatchdogState.ACTIVE, WatchdogState.ROLLBACK_IN_PROGRESS),
                WatchdogState.ROLLBACK_IN_PROGRESS,
            )
            if not transitioned:
                return self._rollback_one_serial(operation_id)
            operation = self.store.get(operation_id)
        except (WatchdogStateError, sqlite3.DatabaseError):
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_UNAVAILABLE", message="Durable rollback intent could not be updated; no rollback success is reported.")
        if operation is None:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="STATE_MISSING", message="Watchdog metadata disappeared before rollback.")
        try:
            readback = self.adapter.remove_owned_rules(operation_id, operation.owned_rule_names)
        except Exception as exc:
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.ROLLBACK_IN_PROGRESS, code="ROLLBACK_INTERRUPTED", message=f"Rollback will retry after {type(exc).__name__}; no success is reported.")
        expected = set(operation.owned_rule_names)
        if (
            not readback.ownership_verified
            or readback.unowned_or_unexpected_rule_names
            or set(readback.remaining_owned_rule_names) - expected
            or readback.remaining_owned_rule_names
            or readback.evidence_digest_sha256 is None
        ):
            try:
                self.store.transition(
                    operation_id,
                    (WatchdogState.ROLLBACK_IN_PROGRESS,),
                    WatchdogState.UNVERIFIED,
                    "ROLLBACK_READBACK_FAILED",
                    readback.evidence_digest_sha256,
                )
            except (WatchdogStateError, sqlite3.DatabaseError):
                pass
            return WatchdogResult(operation_id=operation_id, state=WatchdogState.UNVERIFIED, code="ROLLBACK_READBACK_FAILED", message="Ownership or absence readback failed; operation remains unverified.")
        try:
            stored = self.store.transition(
                operation_id,
                (WatchdogState.ROLLBACK_IN_PROGRESS,),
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


def _validate_operation(operation: WatchdogOperation) -> None:
    if operation.state != WatchdogState.SCHEDULED:
        raise ValueError("new watchdog metadata must begin in SCHEDULED state")
    if operation.created_at.tzinfo is None or operation.rollback_deadline.tzinfo is None:
        raise ValueError("watchdog timestamps must be timezone-aware")
    duration = (operation.rollback_deadline - operation.created_at).total_seconds()
    if duration <= 0 or duration > MAX_WATCHDOG_LEASE_SECONDS:
        raise ValueError("watchdog lease is outside the finite helper bound")
    prefix = f"SentinelAI-{operation.operation_id.hex}-"
    for name in operation.owned_rule_names:
        match = _OWNED_RULE_NAME.fullmatch(name)
        if not match or not name.startswith(prefix):
            raise ValueError("watchdog may only track strictly named rules for its operation ID")
    if len(set(operation.owned_rule_names)) != len(operation.owned_rule_names):
        raise ValueError("duplicate owned firewall rule names are not allowed")


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")

