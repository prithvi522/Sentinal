"""Recoverable, non-operational handoff contracts for watchdog leases.

The application database and helper-local watchdog SQLite file do not share a
transaction. This module therefore persists a pending application-side handoff,
uses an idempotent watchdog request, and records the acknowledgement only after
the watchdog has committed and read back its lease.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol
from uuid import UUID

from pydantic import Field, model_validator

from app.services.enforcement.contracts import StrictContract


class LeaseHandoffState(str, Enum):
    PENDING = "PENDING"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


class LeaseHandoffBinding(StrictContract):
    handoff_id: UUID
    idempotency_request_id: UUID
    approval_id: UUID
    operation_id: UUID
    claim_request_id: UUID
    requesting_admin_user_id: int = Field(gt=0)
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    preview_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    target_host_identity: str = Field(min_length=1, max_length=128)
    target_scope_id: str = Field(min_length=1, max_length=128)
    requested_at: datetime
    approval_expires_at: datetime
    rollback_deadline: datetime
    owned_rule_names: tuple[str, ...] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def validate_times(self) -> "LeaseHandoffBinding":
        if any(value.tzinfo is None for value in (self.requested_at, self.approval_expires_at, self.rollback_deadline)):
            raise ValueError("lease handoff timestamps must include a timezone")
        requested = self.requested_at.astimezone(timezone.utc)
        if self.rollback_deadline.astimezone(timezone.utc) <= requested:
            raise ValueError("rollback deadline must follow the handoff request")
        if self.approval_expires_at.astimezone(timezone.utc) <= requested:
            raise ValueError("approval must remain valid when the handoff begins")
        if self.rollback_deadline.astimezone(timezone.utc) > self.approval_expires_at.astimezone(timezone.utc):
            raise ValueError("rollback deadline cannot outlive the approval")
        if len(set(self.owned_rule_names)) != len(self.owned_rule_names):
            raise ValueError("lease handoff rule names must be unique")
        prefix = f"SentinelAI-{self.operation_id.hex}-"
        if any(not name.startswith(prefix) for name in self.owned_rule_names):
            raise ValueError("lease handoff rule names must belong to the operation")
        return self

    @property
    def binding_digest_sha256(self) -> str:
        body = self.model_dump(mode="json")
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


class WatchdogLeaseAcknowledgement(StrictContract):
    handoff_id: UUID
    operation_id: UUID
    idempotency_request_id: UUID
    binding_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    watchdog_store_id: UUID
    acknowledged_at: datetime
    acknowledgement_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")

    @model_validator(mode="after")
    def validate_timestamp(self) -> "WatchdogLeaseAcknowledgement":
        if self.acknowledged_at.tzinfo is None:
            raise ValueError("watchdog acknowledgement time must include a timezone")
        return self


class LeaseHandoffSnapshot(StrictContract):
    binding: LeaseHandoffBinding
    state: LeaseHandoffState
    acknowledgement: WatchdogLeaseAcknowledgement | None = None
    last_error_code: str | None = Field(default=None, max_length=80)


class LeaseHandoffLedger(Protocol):
    def begin_lease_handoff(self, binding: LeaseHandoffBinding) -> LeaseHandoffSnapshot: ...
    def acknowledge_lease_handoff(
        self, binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement,
    ) -> LeaseHandoffSnapshot: ...
    def fail_lease_handoff(self, binding: LeaseHandoffBinding, code: str) -> None: ...
    def pending_lease_handoffs(self) -> tuple[LeaseHandoffBinding, ...]: ...


class WatchdogLeaseProvider(Protocol):
    def ensure_lease(self, binding: LeaseHandoffBinding) -> WatchdogLeaseAcknowledgement: ...


class LeaseHandoffCoordinator:
    """Coordinate the two durable stores without claiming a cross-store transaction."""

    def __init__(self, ledger: LeaseHandoffLedger, watchdog: WatchdogLeaseProvider):
        self.ledger = ledger
        self.watchdog = watchdog

    def request(self, binding: LeaseHandoffBinding) -> LeaseHandoffSnapshot:
        pending = self.ledger.begin_lease_handoff(binding)
        if pending.state == LeaseHandoffState.ACKNOWLEDGED:
            if pending.acknowledgement is None:
                raise RuntimeError("acknowledged handoff is missing its durable receipt")
            return pending
        try:
            acknowledgement = self.watchdog.ensure_lease(binding)
            self._validate_acknowledgement(binding, acknowledgement)
        except Exception as exc:
            code = f"WATCHDOG_HANDOFF_{type(exc).__name__.upper()}"
            self.ledger.fail_lease_handoff(binding, code[:80])
            raise LeaseHandoffUnavailable(code) from exc
        return self.ledger.acknowledge_lease_handoff(binding, acknowledgement)

    def reconcile_pending(self) -> tuple[LeaseHandoffSnapshot, ...]:
        results: list[LeaseHandoffSnapshot] = []
        for binding in self.ledger.pending_lease_handoffs():
            results.append(self.request(binding))
        return tuple(results)

    @staticmethod
    def _validate_acknowledgement(
        binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement,
    ) -> None:
        if (
            acknowledgement.handoff_id != binding.handoff_id
            or acknowledgement.operation_id != binding.operation_id
            or acknowledgement.idempotency_request_id != binding.idempotency_request_id
            or acknowledgement.binding_digest_sha256.casefold() != binding.binding_digest_sha256.casefold()
        ):
            raise ValueError("watchdog acknowledgement does not match the exact handoff binding")


class LeaseHandoffUnavailable(RuntimeError):
    """No verified lease acknowledgement was recorded; operation is not eligible."""


def acknowledgement_digest(
    binding: LeaseHandoffBinding, watchdog_store_id: UUID, acknowledged_at: datetime,
) -> str:
    canonical = {
        "handoff_id": str(binding.handoff_id),
        "operation_id": str(binding.operation_id),
        "idempotency_request_id": str(binding.idempotency_request_id),
        "binding_digest_sha256": binding.binding_digest_sha256,
        "watchdog_store_id": str(watchdog_store_id),
        "acknowledged_at": acknowledged_at.astimezone(timezone.utc).isoformat(),
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def serialize_handoff(binding: LeaseHandoffBinding) -> dict[str, Any]:
    return binding.model_dump(mode="json")

