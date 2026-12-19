"""Fail-closed provider placeholders for the Phase 1 enforcement design.

These implementations intentionally perform no operating-system, network, or
database operations. They exist so callers can discover that enforcement is not
configured without confusing that state with successful enforcement.
"""
from __future__ import annotations

import platform
from datetime import datetime, timezone
from uuid import UUID

from app.services.enforcement.contracts import (
    AllowedOperation,
    CapabilityStatus,
    EnforcementPolicy,
    EnforcementState,
    EnforcementTarget,
    EvidenceBundle,
    ExplicitApproval,
    PolicyPreview,
    ProviderCapabilities,
    ProviderHealth,
    ProviderOperationResult,
    TargetType,
    ValidationIssue,
    ValidationResult,
)


_OPERATION_TARGETS = {
    AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION: TargetType.LOCAL_WINDOWS_HOST,
    AllowedOperation.TEMPORARY_ENDPOINT_ISOLATION: TargetType.REMOTE_WINDOWS_ENDPOINT,
    AllowedOperation.TEMPORARY_NETWORK_SEGMENT_ISOLATION: TargetType.NETWORK_APPLIANCE,
}


class _NonOperationalProvider:
    provider_id: str
    target_type: TargetType
    status: CapabilityStatus
    unavailable_reason: str

    def discover_capability(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            provider_id=self.provider_id,
            target_type=self.target_type,
            status=self.status,
            supported_operations=(),
            independent_rollback=False,
            actual_state_readback=False,
            reason=self.unavailable_reason,
        )

    def validate_target(self, target: EnforcementTarget) -> ValidationResult:
        issues = []
        if target.target_type != self.target_type:
            issues.append(ValidationIssue(
                code="TARGET_TYPE_MISMATCH",
                message="Target type is not supported by this provider.",
                field="target_type",
            ))
        if target.provider_id != self.provider_id:
            issues.append(ValidationIssue(
                code="PROVIDER_ID_MISMATCH",
                message="Target provider ID does not match this provider.",
                field="provider_id",
            ))
        return ValidationResult(valid=not issues, issues=tuple(issues))

    def validate_policy(
        self, target: EnforcementTarget, policy: EnforcementPolicy,
    ) -> ValidationResult:
        issues = list(self.validate_target(target).issues)
        if policy.target_id != target.target_id:
            issues.append(ValidationIssue(
                code="POLICY_TARGET_MISMATCH",
                message="Policy target ID must match the selected target.",
                field="target_id",
            ))
        expected_type = _OPERATION_TARGETS.get(policy.operation)
        if expected_type is not None and target.target_type != expected_type:
            issues.append(ValidationIssue(
                code="OPERATION_TARGET_MISMATCH",
                message="The selected operation is not valid for this target type.",
                field="operation",
            ))
        if policy.operation == AllowedOperation.ROLLBACK:
            issues.append(ValidationIssue(
                code="ROLLBACK_REQUIRES_EXISTING_ACTION",
                message="Rollback must reference a separately authorized existing action.",
                field="operation",
            ))
        return ValidationResult(valid=not issues, issues=tuple(issues))

    async def preview(
        self, target: EnforcementTarget, policy: EnforcementPolicy,
    ) -> ProviderOperationResult:
        return self._unavailable("preview")

    async def request_enforcement(
        self, preview: PolicyPreview, approval: ExplicitApproval,
    ) -> ProviderOperationResult:
        return self._unavailable("enforcement request")

    async def verify(self, action_id: UUID) -> ProviderOperationResult:
        return self._unavailable("state verification")

    async def rollback(
        self, action_id: UUID, approval: ExplicitApproval,
    ) -> ProviderOperationResult:
        return self._unavailable("rollback")

    def health_status(self) -> ProviderHealth:
        return ProviderHealth(
            provider_id=self.provider_id,
            status=self.status,
            checked_at=datetime.now(timezone.utc),
            reason=self.unavailable_reason,
        )

    async def retrieve_evidence(self, action_id: UUID) -> EvidenceBundle:
        return EvidenceBundle(
            provider_id=self.provider_id,
            action_id=action_id,
            state=EnforcementState.NOT_CONFIGURED,
            reason="Evidence retrieval is not configured; no enforcement action was executed.",
        )

    def _unavailable(self, operation: str) -> ProviderOperationResult:
        return ProviderOperationResult(
            state=EnforcementState.NOT_CONFIGURED,
            code="PROVIDER_NOT_CONFIGURED",
            message=f"{operation.capitalize()} is unavailable: {self.unavailable_reason}",
        )


class WindowsLocalHostEnforcer(_NonOperationalProvider):
    """Placeholder for a future constrained Windows helper integration."""

    provider_id = "windows-local-host"
    target_type = TargetType.LOCAL_WINDOWS_HOST

    def __init__(self) -> None:
        if platform.system() != "Windows":
            self.status = CapabilityStatus.UNSUPPORTED
            self.unavailable_reason = "Local Windows enforcement is unsupported on this operating system."
        else:
            self.status = CapabilityStatus.NOT_CONFIGURED
            self.unavailable_reason = (
                "No separately reviewed, signed, least-privilege firewall helper is configured."
            )


class WindowsRemoteEndpointEnforcer(_NonOperationalProvider):
    """Placeholder only; there is no enrollment transport or command execution."""

    provider_id = "windows-remote-endpoint"
    target_type = TargetType.REMOTE_WINDOWS_ENDPOINT
    status = CapabilityStatus.NOT_CONFIGURED
    unavailable_reason = "No enrolled, mutually authenticated endpoint-agent service is configured."


class NetworkApplianceEnforcer(_NonOperationalProvider):
    """Vendor-neutral contract placeholder; no vendor or appliance API is assumed."""

    provider_id = "network-appliance"
    target_type = TargetType.NETWORK_APPLIANCE
    status = CapabilityStatus.NOT_CONFIGURED
    unavailable_reason = "No supported network appliance or reviewed provider is configured."
