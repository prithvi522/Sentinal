"""Typed contracts for a future enforcement control plane.

This module defines data shapes and lifecycle rules only. It does not execute
commands, access firewalls, make network requests, or persist actions.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictContract(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )


class EnforcementState(str, Enum):
    NOT_CONFIGURED = "NOT_CONFIGURED"
    UNSUPPORTED = "UNSUPPORTED"
    AVAILABLE = "AVAILABLE"
    PREVIEW_READY = "PREVIEW_READY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REQUESTED = "REQUESTED"
    APPLYING = "APPLYING"
    ACTIVE_VERIFIED = "ACTIVE_VERIFIED"
    FAILED = "FAILED"
    UNVERIFIED = "UNVERIFIED"
    ROLLBACK_PENDING = "ROLLBACK_PENDING"
    ROLLED_BACK = "ROLLED_BACK"
    EXPIRED = "EXPIRED"


class CapabilityStatus(str, Enum):
    NOT_CONFIGURED = "NOT_CONFIGURED"
    UNSUPPORTED = "UNSUPPORTED"
    AVAILABLE = "AVAILABLE"
    DEGRADED = "DEGRADED"


class TargetType(str, Enum):
    LOCAL_WINDOWS_HOST = "LOCAL_WINDOWS_HOST"
    REMOTE_WINDOWS_ENDPOINT = "REMOTE_WINDOWS_ENDPOINT"
    NETWORK_APPLIANCE = "NETWORK_APPLIANCE"


class AllowedOperation(str, Enum):
    TEMPORARY_LOCAL_HOST_ISOLATION = "TEMPORARY_LOCAL_HOST_ISOLATION"
    TEMPORARY_ENDPOINT_ISOLATION = "TEMPORARY_ENDPOINT_ISOLATION"
    TEMPORARY_NETWORK_SEGMENT_ISOLATION = "TEMPORARY_NETWORK_SEGMENT_ISOLATION"
    ROLLBACK = "ROLLBACK"


class EvidenceKind(str, Enum):
    LOCAL_FIREWALL_BASELINE_READBACK = "LOCAL_FIREWALL_BASELINE_READBACK"
    LOCAL_FIREWALL_READBACK = "LOCAL_FIREWALL_READBACK"
    REMOTE_AGENT_ATTESTATION = "REMOTE_AGENT_ATTESTATION"
    APPLIANCE_POLICY_READBACK = "APPLIANCE_POLICY_READBACK"
    ROLLBACK_READBACK = "ROLLBACK_READBACK"


class ValidationIssue(StrictContract):
    code: str = Field(min_length=1, max_length=80, pattern=r"^[A-Z0-9_]+$")
    message: str = Field(min_length=1, max_length=500)
    field: str | None = Field(default=None, max_length=120)


class EnforcementTarget(StrictContract):
    """Opaque provider-owned identity; this is never a shell command or URL."""

    target_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    target_type: TargetType
    provider_id: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    display_name: str = Field(min_length=1, max_length=160)


class EnforcementPolicy(StrictContract):
    """A fixed operation on one provider-validated target, with a finite lease."""

    policy_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    policy_version: int = Field(ge=1)
    operation: AllowedOperation
    target_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    scope_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    lease_seconds: int = Field(gt=0)
    recovery_path_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

class ProviderCapabilities(StrictContract):
    provider_id: str = Field(min_length=1, max_length=80)
    target_type: TargetType
    status: CapabilityStatus
    supported_operations: tuple[AllowedOperation, ...] = ()
    max_lease_seconds: int | None = Field(default=None, gt=0)
    independent_rollback: bool = False
    actual_state_readback: bool = False
    reason: str | None = Field(default=None, max_length=500)


class ProviderHealth(StrictContract):
    provider_id: str = Field(min_length=1, max_length=80)
    status: CapabilityStatus
    checked_at: datetime
    reason: str | None = Field(default=None, max_length=500)


class ValidationResult(StrictContract):
    valid: bool
    issues: tuple[ValidationIssue, ...] = ()

    @model_validator(mode="after")
    def valid_has_no_errors(self) -> "ValidationResult":
        if self.valid and self.issues:
            raise ValueError("a valid result cannot contain validation issues")
        return self


class EvidenceReference(StrictContract):
    evidence_id: str = Field(min_length=1, max_length=128)
    kind: EvidenceKind
    provider_id: str = Field(min_length=1, max_length=80)
    digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    recorded_at: datetime


class PolicyPreview(StrictContract):
    preview_id: UUID
    provider_id: str
    target: EnforcementTarget
    policy: EnforcementPolicy
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    generated_at: datetime
    expires_at: datetime
    impact_summary: str = Field(min_length=1, max_length=2000)
    recovery_path_id: str = Field(min_length=1, max_length=128)
    recovery_path_preserved: bool
    rollback_available: bool
    evidence: tuple[EvidenceReference, ...] = ()
    state: EnforcementState = EnforcementState.PREVIEW_READY

    @model_validator(mode="after")
    def ready_preview_has_recovery_and_matching_scope(self) -> "PolicyPreview":
        if self.state not in {EnforcementState.PREVIEW_READY, EnforcementState.EXPIRED}:
            raise ValueError("a policy preview cannot represent an enforcement action state")
        if self.target.target_id != self.policy.target_id:
            raise ValueError("preview target must match policy target")
        if self.target.provider_id != self.provider_id:
            raise ValueError("preview provider must match target provider")
        if self.recovery_path_id != self.policy.recovery_path_id:
            raise ValueError("preview recovery path must match the policy recovery path")
        if self.expires_at <= self.generated_at:
            raise ValueError("preview expiry must follow its creation time")
        if self.state == EnforcementState.PREVIEW_READY:
            if not self.rollback_available or not self.recovery_path_preserved:
                raise ValueError("a ready preview must preserve a recovery path and provide rollback")
        return self


class ExplicitApproval(StrictContract):
    """Approval claims are server-derived; clients must not be trusted to set identity."""

    approval_id: UUID
    administrator_user_id: int = Field(gt=0)
    preview_id: UUID
    preview_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    target_id: str = Field(min_length=1, max_length=128)
    approved_at: datetime
    expires_at: datetime
    confirmation_reference: str = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def approval_has_a_finite_lifetime(self) -> "ExplicitApproval":
        if self.expires_at <= self.approved_at:
            raise ValueError("approval expiry must follow approval time")
        return self


class EnforcementAction(StrictContract):
    """Action record shape only; Phase 1 does not store it in a database."""

    action_id: UUID
    preview_id: UUID | None = None
    approval_id: UUID | None = None
    provider_id: str = Field(min_length=1, max_length=80)
    target: EnforcementTarget
    policy_id: str = Field(min_length=1, max_length=100)
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    state: EnforcementState
    requested_by_user_id: int | None = Field(default=None, gt=0)
    reason: str | None = Field(default=None, max_length=1000)
    linked_incident_id: str | None = Field(default=None, max_length=128)
    created_at: datetime
    requested_at: datetime | None = None
    execution_started_at: datetime | None = None
    verified_at: datetime | None = None
    lease_expires_at: datetime | None = None
    rollback_started_at: datetime | None = None
    rollback_verified_at: datetime | None = None
    verification_evidence: tuple[EvidenceReference, ...] = ()
    rollback_evidence: tuple[EvidenceReference, ...] = ()
    failure_code: str | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def verified_states_require_provider_evidence(self) -> "EnforcementAction":
        if self.target.provider_id != self.provider_id:
            raise ValueError("action provider must match target provider")
        approval_required_states = {
            EnforcementState.REQUESTED,
            EnforcementState.APPLYING,
            EnforcementState.ACTIVE_VERIFIED,
            EnforcementState.ROLLBACK_PENDING,
            EnforcementState.ROLLED_BACK,
        }
        if self.state in approval_required_states and (
            self.preview_id is None
            or self.approval_id is None
            or self.requested_by_user_id is None
            or self.requested_at is None
        ):
            raise ValueError("requested enforcement states require linked preview, approval, administrator, and request time")
        if self.verified_at is not None and self.execution_started_at is not None:
            if self.verified_at < self.execution_started_at:
                raise ValueError("verification cannot precede execution")
        if self.rollback_verified_at is not None and self.rollback_started_at is not None:
            if self.rollback_verified_at < self.rollback_started_at:
                raise ValueError("rollback verification cannot precede rollback")
        if self.lease_expires_at is not None and self.requested_at is None:
            raise ValueError("a lease requires a recorded enforcement request")
        if any(item.provider_id != self.provider_id for item in self.verification_evidence):
            raise ValueError("verification evidence must come from the action provider")
        if any(item.provider_id != self.provider_id for item in self.rollback_evidence):
            raise ValueError("rollback evidence must come from the action provider")
        if self.state == EnforcementState.ACTIVE_VERIFIED:
            valid_kinds = {
                EvidenceKind.LOCAL_FIREWALL_READBACK,
                EvidenceKind.REMOTE_AGENT_ATTESTATION,
                EvidenceKind.APPLIANCE_POLICY_READBACK,
            }
            if self.execution_started_at is None or self.verified_at is None or not any(
                item.kind in valid_kinds for item in self.verification_evidence
            ):
                raise ValueError("ACTIVE_VERIFIED requires execution time and timestamped actual-state evidence")
        if self.state == EnforcementState.ROLLED_BACK:
            if self.rollback_started_at is None or self.rollback_verified_at is None or not any(
                item.kind == EvidenceKind.ROLLBACK_READBACK for item in self.rollback_evidence
            ):
                raise ValueError("ROLLED_BACK requires rollback time and timestamped rollback readback evidence")
        if self.lease_expires_at is not None and self.requested_at is not None:
            if self.lease_expires_at <= self.requested_at:
                raise ValueError("lease expiry must follow the enforcement request")
        return self


class ProviderOperationResult(StrictContract):
    state: EnforcementState
    code: str
    message: str
    preview: PolicyPreview | None = None
    action: EnforcementAction | None = None
    evidence: tuple[EvidenceReference, ...] = ()


class EvidenceBundle(StrictContract):
    provider_id: str
    action_id: UUID
    state: EnforcementState
    references: tuple[EvidenceReference, ...] = ()
    reason: str | None = Field(default=None, max_length=500)


class AgentOperation(str, Enum):
    ISOLATE = "ISOLATE"
    ROLLBACK = "ROLLBACK"


class AgentResultState(str, Enum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    APPLIED = "APPLIED"
    VERIFIED = "VERIFIED"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


class AgentCommandEnvelope(StrictContract):
    """Future agent message schema; no command transport or signature code is provided."""

    command_id: UUID
    endpoint_id: str = Field(min_length=1, max_length=128)
    action_id: UUID | None = None
    operation: AgentOperation
    policy_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    lease_expires_at: datetime | None = None
    issued_at: datetime
    expires_at: datetime
    nonce: UUID
    key_id: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=2048)

    @model_validator(mode="after")
    def command_expires_after_issue(self) -> "AgentCommandEnvelope":
        if self.expires_at <= self.issued_at:
            raise ValueError("command expiry must follow issue time")
        if self.operation == AgentOperation.ISOLATE and self.lease_expires_at is None:
            raise ValueError("isolation commands require a finite lease")
        if self.lease_expires_at is not None and self.lease_expires_at <= self.issued_at:
            raise ValueError("lease expiry must follow command issue time")
        if self.operation == AgentOperation.ROLLBACK and self.action_id is None:
            raise ValueError("rollback commands must reference the action being rolled back")
        return self


class AgentResultEnvelope(StrictContract):
    """Future authenticated result schema; signature verification is not implemented."""

    command_id: UUID
    endpoint_id: str = Field(min_length=1, max_length=128)
    nonce: UUID
    result_state: AgentResultState
    observed_at: datetime
    actual_state_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    signature: str = Field(min_length=1, max_length=2048)


ALLOWED_STATE_TRANSITIONS: dict[EnforcementState, frozenset[EnforcementState]] = {
    EnforcementState.NOT_CONFIGURED: frozenset({EnforcementState.AVAILABLE, EnforcementState.UNSUPPORTED}),
    EnforcementState.UNSUPPORTED: frozenset(),
    EnforcementState.AVAILABLE: frozenset({EnforcementState.PREVIEW_READY, EnforcementState.UNSUPPORTED}),
    EnforcementState.PREVIEW_READY: frozenset({
        EnforcementState.AWAITING_APPROVAL, EnforcementState.AVAILABLE, EnforcementState.EXPIRED,
    }),
    EnforcementState.AWAITING_APPROVAL: frozenset({
        EnforcementState.REQUESTED, EnforcementState.PREVIEW_READY, EnforcementState.EXPIRED,
    }),
    EnforcementState.REQUESTED: frozenset({
        EnforcementState.APPLYING, EnforcementState.FAILED, EnforcementState.EXPIRED,
    }),
    EnforcementState.APPLYING: frozenset({
        EnforcementState.ACTIVE_VERIFIED, EnforcementState.FAILED,
        EnforcementState.UNVERIFIED, EnforcementState.ROLLBACK_PENDING,
    }),
    EnforcementState.ACTIVE_VERIFIED: frozenset({EnforcementState.ROLLBACK_PENDING}),
    EnforcementState.FAILED: frozenset(),
    EnforcementState.UNVERIFIED: frozenset({
        EnforcementState.ROLLBACK_PENDING, EnforcementState.FAILED,
    }),
    EnforcementState.ROLLBACK_PENDING: frozenset({
        EnforcementState.ROLLED_BACK, EnforcementState.FAILED, EnforcementState.UNVERIFIED,
    }),
    EnforcementState.ROLLED_BACK: frozenset(),
    EnforcementState.EXPIRED: frozenset(),
}


def validate_state_transition(current: EnforcementState, requested: EnforcementState) -> None:
    """Raise ValueError for transitions outside the documented lifecycle."""
    if requested not in ALLOWED_STATE_TRANSITIONS[current]:
        raise ValueError(f"invalid enforcement state transition: {current.value} -> {requested.value}")


@runtime_checkable
class EnforcementProvider(Protocol):
    """Provider contract. Approval verification belongs to the server coordinator."""

    provider_id: str
    target_type: TargetType

    def discover_capability(self) -> ProviderCapabilities: ...

    def validate_target(self, target: EnforcementTarget) -> ValidationResult: ...

    def validate_policy(
        self, target: EnforcementTarget, policy: EnforcementPolicy,
    ) -> ValidationResult: ...

    async def preview(
        self, target: EnforcementTarget, policy: EnforcementPolicy,
    ) -> ProviderOperationResult: ...

    async def request_enforcement(
        self, preview: PolicyPreview, approval: ExplicitApproval,
    ) -> ProviderOperationResult: ...

    async def verify(self, action_id: UUID) -> ProviderOperationResult: ...

    async def rollback(
        self, action_id: UUID, approval: ExplicitApproval,
    ) -> ProviderOperationResult: ...

    def health_status(self) -> ProviderHealth: ...

    async def retrieve_evidence(self, action_id: UUID) -> EvidenceBundle: ...
