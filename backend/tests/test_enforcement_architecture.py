import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.services.enforcement.contracts import (
    AllowedOperation,
    CapabilityStatus,
    EnforcementAction,
    EnforcementPolicy,
    EnforcementState,
    EnforcementTarget,
    EvidenceKind,
    EvidenceReference,
    ExplicitApproval,
    PolicyPreview,
    TargetType,
    validate_state_transition,
)
from app.services.enforcement.providers import (
    NetworkApplianceEnforcer,
    WindowsLocalHostEnforcer,
    WindowsRemoteEndpointEnforcer,
)
from app.services.enforcement.windows_firewall import (
    FirewallDirection,
    FirewallProfile,
    FirewallProtocol,
    FirewallRuleSpec,
    WindowsLocalFirewallPolicy,
)


def _policy(operation=AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION):
    return EnforcementPolicy(
        policy_id="policy-1",
        policy_version=1,
        operation=operation,
        target_id="host-1",
        scope_id="host-firewall-profile",
        lease_seconds=60,
        recovery_path_id="management-vlan",
    )


def _approval():
    now = datetime.now(timezone.utc)
    return ExplicitApproval(
        approval_id=uuid4(),
        administrator_user_id=1,
        preview_id=uuid4(),
        preview_digest_sha256="a" * 64,
        policy_digest_sha256="b" * 64,
        target_id="host-1",
        approved_at=now,
        expires_at=now + timedelta(minutes=1),
        confirmation_reference="explicit-confirmation-1",
    )


def test_lifecycle_state_vocabulary_and_safe_transitions():
    assert {state.value for state in EnforcementState} == {
        "NOT_CONFIGURED", "UNSUPPORTED", "AVAILABLE", "PREVIEW_READY",
        "AWAITING_APPROVAL", "REQUESTED", "APPLYING", "ACTIVE_VERIFIED",
        "FAILED", "UNVERIFIED", "ROLLBACK_PENDING", "ROLLED_BACK", "EXPIRED",
    }
    validate_state_transition(EnforcementState.AWAITING_APPROVAL, EnforcementState.REQUESTED)
    with pytest.raises(ValueError, match="invalid enforcement state transition"):
        validate_state_transition(EnforcementState.NOT_CONFIGURED, EnforcementState.ACTIVE_VERIFIED)


def test_policy_is_strictly_typed_and_target_compatibility_is_provider_checked():
    policy = WindowsLocalFirewallPolicy(
        **_policy().model_dump(),
        rules=(FirewallRuleSpec(
            direction=FirewallDirection.OUTBOUND,
            protocol=FirewallProtocol.TCP,
            remote_networks=("198.51.100.10/32",),
            destination_ports=(80,),
            profiles=(FirewallProfile.PRIVATE,),
            interface_aliases=("Ethernet",),
        ),),
    )
    assert policy.lease_seconds == 60
    with pytest.raises(ValidationError):
        EnforcementPolicy.model_validate({**policy.model_dump(), "unreviewed_shell": "powershell"})

    provider = WindowsLocalHostEnforcer()
    target = EnforcementTarget(
        target_id="host-1",
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id="windows-local-host",
        display_name="Approved local host",
    )
    assert provider.validate_policy(target, policy).valid
    remote_target = target.model_copy(update={"target_type": TargetType.NETWORK_APPLIANCE})
    result = provider.validate_policy(remote_target, policy)
    assert not result.valid
    assert any(issue.code == "TARGET_TYPE_MISMATCH" for issue in result.issues)


def test_providers_fail_closed_and_report_actual_unconfigured_state():
    providers = (
        WindowsLocalHostEnforcer(),
        WindowsRemoteEndpointEnforcer(),
        NetworkApplianceEnforcer(),
    )
    for provider in providers:
        capability = provider.discover_capability()
        health = provider.health_status()
        assert capability.status in {CapabilityStatus.NOT_CONFIGURED, CapabilityStatus.UNSUPPORTED}
        assert health.status == capability.status
        assert capability.supported_operations == ()
        assert not capability.actual_state_readback
        assert capability.reason


def test_provider_action_methods_do_not_claim_or_perform_enforcement():
    provider = WindowsLocalHostEnforcer()
    policy = _policy()
    target = EnforcementTarget(
        target_id="host-1",
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id="windows-local-host",
        display_name="Local host",
    )
    preview = PolicyPreview(
        preview_id=uuid4(),
        provider_id=provider.provider_id,
        target=target,
        policy=policy,
        policy_digest_sha256="f" * 64,
        generated_at=datetime.now(timezone.utc),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
        impact_summary="No operation will be executed by this placeholder.",
        recovery_path_id=policy.recovery_path_id,
        recovery_path_preserved=True,
        rollback_available=True,
    )
    async def exercise_provider():
        return (
            await provider.preview(target, policy),
            await provider.request_enforcement(preview, _approval()),
            await provider.verify(uuid4()),
            await provider.rollback(uuid4(), _approval()),
        )

    results = asyncio.run(exercise_provider())

    for result in results:
        assert result.state in {EnforcementState.NOT_CONFIGURED, EnforcementState.UNSUPPORTED}
        assert result.action is None
        assert result.evidence == ()


def test_verified_and_rolled_back_states_require_actual_evidence():
    now = datetime.now(timezone.utc)
    target = EnforcementTarget(
        target_id="host-1",
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id="windows-local-host",
        display_name="Local host",
    )
    base = dict(
        action_id=uuid4(),
        preview_id=uuid4(),
        approval_id=uuid4(),
        provider_id="windows-local-host",
        target=target,
        policy_id="policy-1",
        policy_digest_sha256="c" * 64,
        state=EnforcementState.ACTIVE_VERIFIED,
        created_at=now,
        requested_by_user_id=1,
        requested_at=now,
        execution_started_at=now,
    )
    with pytest.raises(ValidationError, match="ACTIVE_VERIFIED requires"):
        EnforcementAction(**base, verified_at=now)

    proof = EvidenceReference(
        evidence_id="readback-1",
        kind=EvidenceKind.LOCAL_FIREWALL_READBACK,
        provider_id="windows-local-host",
        digest_sha256="d" * 64,
        recorded_at=now,
    )
    active = EnforcementAction(
        **base,
        verified_at=now,
        verification_evidence=(proof,),
    )
    assert active.state == EnforcementState.ACTIVE_VERIFIED

    rollback_base = {**base, "state": EnforcementState.ROLLED_BACK}
    with pytest.raises(ValidationError, match="ROLLED_BACK requires"):
        EnforcementAction(**rollback_base, rollback_verified_at=now)
    rollback_proof = EvidenceReference(
        evidence_id="rollback-readback-1",
        kind=EvidenceKind.ROLLBACK_READBACK,
        provider_id="windows-local-host",
        digest_sha256="e" * 64,
        recorded_at=now,
    )
    restored = EnforcementAction(
        **rollback_base,
        rollback_started_at=now,
        rollback_verified_at=now,
        rollback_evidence=(rollback_proof,),
    )
    assert restored.state == EnforcementState.ROLLED_BACK


def test_remote_agent_envelope_requires_finite_expiry_and_lease():
    from app.services.enforcement.contracts import AgentCommandEnvelope, AgentOperation

    now = datetime.now(timezone.utc)
    common = dict(
        command_id=uuid4(),
        endpoint_id="endpoint-1",
        operation=AgentOperation.ISOLATE,
        policy_digest_sha256="e" * 64,
        issued_at=now,
        expires_at=now + timedelta(seconds=30),
        nonce=uuid4(),
        key_id="enrollment-key-1",
        signature="opaque-signature-placeholder",
    )
    with pytest.raises(ValidationError, match="finite lease"):
        AgentCommandEnvelope(**common)
    envelope = AgentCommandEnvelope(
        **common,
        lease_expires_at=now + timedelta(minutes=2),
    )
    assert envelope.expires_at > envelope.issued_at
