"""Strict, versioned schema and interface for the separate Windows helper.

There is deliberately no transport or privileged helper implementation in the
application process. The default client below is unavailable and fails closed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Protocol
from uuid import UUID

from pydantic import Field, model_validator

from app.services.enforcement.contracts import StrictContract

if TYPE_CHECKING:
    from app.services.enforcement.windows_firewall import WindowsLocalFirewallPolicy


HELPER_PROTOCOL_VERSION = 1


class HelperOperation(str, Enum):
    STATUS = "STATUS"
    INSPECT = "INSPECT"
    PREPARE_ROLLBACK = "PREPARE_ROLLBACK"
    APPLY = "APPLY"
    VERIFY = "VERIFY"
    ROLLBACK = "ROLLBACK"


class HelperResultCode(str, Enum):
    OK = "OK"
    REJECTED = "REJECTED"
    UNAVAILABLE = "UNAVAILABLE"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"


class HelperRequestEnvelope(StrictContract):
    """Only fixed operation codes and typed opaque IDs cross the local IPC."""

    protocol_version: int = Field(ge=1, le=HELPER_PROTOCOL_VERSION)
    request_id: UUID
    operation_id: UUID | None = None
    operation: HelperOperation
    payload_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    issued_at: datetime
    expires_at: datetime
    nonce: UUID
    request_mac: str = Field(min_length=64, max_length=128, pattern=r"^[a-fA-F0-9]+$")

    @model_validator(mode="after")
    def request_has_finite_lifetime(self) -> "HelperRequestEnvelope":
        if self.expires_at <= self.issued_at:
            raise ValueError("helper request expiry must follow issue time")
        if (self.expires_at - self.issued_at).total_seconds() > 30:
            raise ValueError("helper request lifetime cannot exceed 30 seconds")
        if self.operation in {HelperOperation.INSPECT, HelperOperation.PREPARE_ROLLBACK, HelperOperation.APPLY, HelperOperation.VERIFY, HelperOperation.ROLLBACK} and self.operation_id is None:
            raise ValueError("this helper operation requires an operation ID")
        return self


class HelperResponseEnvelope(StrictContract):
    protocol_version: int = Field(ge=1, le=HELPER_PROTOCOL_VERSION)
    request_id: UUID
    operation_id: UUID | None = None
    result: HelperResultCode
    completed_at: datetime
    nonce: UUID
    payload_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    response_mac: str = Field(min_length=64, max_length=128, pattern=r"^[a-fA-F0-9]+$")


class FirewallProfileStatus(StrictContract):
    profile: str = Field(pattern=r"^(DOMAIN|PRIVATE|PUBLIC)$")
    enabled: bool


class LocalHelperStatus(StrictContract):
    authenticated: bool
    protocol_version: int = Field(ge=1, le=HELPER_PROTOCOL_VERSION)
    helper_version: str | None = Field(default=None, max_length=40)
    local_target_id: str | None = Field(default=None, max_length=128)
    defender_firewall_available: bool
    profiles: tuple[FirewallProfileStatus, ...] = ()
    approved_interface_aliases: tuple[str, ...] = ()
    capture_interface_aliases: tuple[str, ...] = ()
    recovery_path_id: str | None = Field(default=None, max_length=128)
    recovery_path_verified: bool = False
    protected_remote_networks: tuple[str, ...] = ()
    rollback_service_ready: bool = False
    max_lease_seconds: int | None = Field(default=None, gt=0, le=300)
    reason: str | None = Field(default=None, max_length=500)


class LocalFirewallSnapshot(StrictContract):
    operation_id: UUID
    observed_at: datetime
    host_target_id: str = Field(min_length=1, max_length=128)
    defender_firewall_available: bool
    profiles: tuple[FirewallProfileStatus, ...]
    approved_interface_aliases: tuple[str, ...]
    capture_interface_aliases: tuple[str, ...]
    recovery_path_id: str | None = Field(default=None, max_length=128)
    recovery_path_verified: bool
    protected_remote_networks: tuple[str, ...] = ()
    current_owned_rule_names: tuple[str, ...] = ()
    state_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


class PreparedRollback(StrictContract):
    operation_id: UUID
    ready: bool
    independent_of_backend: bool
    expires_at: datetime | None = None
    recovery_task_id: str | None = Field(default=None, max_length=160)
    state_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    reason: str | None = Field(default=None, max_length=500)


class HelperApplyResult(StrictContract):
    operation_id: UUID
    result: HelperResultCode
    completed_at: datetime
    created_rule_names: tuple[str, ...] = ()
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    reason: str | None = Field(default=None, max_length=500)


class HelperVerifyResult(StrictContract):
    operation_id: UUID
    verified: bool
    completed_at: datetime
    effective_rule_names: tuple[str, ...] = ()
    verified_policy_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    reason: str | None = Field(default=None, max_length=500)


class HelperRollbackResult(StrictContract):
    operation_id: UUID
    verified: bool
    completed_at: datetime
    remaining_rule_names: tuple[str, ...] = ()
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    reason: str | None = Field(default=None, max_length=500)


class LocalFirewallHelper(Protocol):
    """Authenticated helper boundary; every operation is bounded and typed."""

    def status(self) -> LocalHelperStatus: ...

    def inspect(self, operation_id: UUID) -> LocalFirewallSnapshot: ...

    def prepare_rollback(
        self, operation_id: UUID, lease_seconds: int, policy_digest: str,
    ) -> PreparedRollback: ...

    def apply(self, operation_id: UUID, policy: "WindowsLocalFirewallPolicy", approval: "HelperApproval") -> HelperApplyResult: ...

    def verify(self, operation_id: UUID) -> HelperVerifyResult: ...

    def rollback(self, operation_id: UUID) -> HelperRollbackResult: ...


class HelperApproval(StrictContract):
    approval_id: UUID
    administrator_user_id: int = Field(gt=0)
    preview_id: UUID
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    target_id: str = Field(min_length=1, max_length=128)
    expires_at: datetime


class UnavailableLocalFirewallHelper:
    """Safe default used until a reviewed, separately installed helper exists."""

    unavailable_reason = "No authenticated local Windows firewall helper is configured."

    def status(self) -> LocalHelperStatus:
        return LocalHelperStatus(
            authenticated=False,
            protocol_version=HELPER_PROTOCOL_VERSION,
            defender_firewall_available=False,
            reason=self.unavailable_reason,
        )

    def inspect(self, operation_id: UUID) -> LocalFirewallSnapshot:
        raise RuntimeError(self.unavailable_reason)

    def prepare_rollback(self, operation_id: UUID, lease_seconds: int, policy_digest: str) -> PreparedRollback:
        return PreparedRollback(operation_id=operation_id, ready=False, independent_of_backend=False, reason=self.unavailable_reason)

    def apply(self, operation_id: UUID, policy: WindowsLocalFirewallPolicy, approval: HelperApproval) -> HelperApplyResult:
        return HelperApplyResult(operation_id=operation_id, result=HelperResultCode.UNAVAILABLE, completed_at=datetime.now(timezone.utc), reason=self.unavailable_reason)

    def verify(self, operation_id: UUID) -> HelperVerifyResult:
        return HelperVerifyResult(operation_id=operation_id, verified=False, completed_at=datetime.now(timezone.utc), reason=self.unavailable_reason)

    def rollback(self, operation_id: UUID) -> HelperRollbackResult:
        return HelperRollbackResult(operation_id=operation_id, verified=False, completed_at=datetime.now(timezone.utc), reason=self.unavailable_reason)
