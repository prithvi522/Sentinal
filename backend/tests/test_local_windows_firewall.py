from __future__ import annotations

import asyncio
import ast
import ipaddress
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.deps import get_current_user
from app.api.v1.endpoints.local_firewall_enforcement import (
    get_local_firewall_provider,
    router,
)
from app.models.user import User
from app.middleware.security import _is_administrator_activity
from app.services.enforcement.audit import SQLAlchemyEnforcementAuditStore
from app.services.enforcement.contracts import (
    AllowedOperation,
    CapabilityStatus,
    EnforcementState,
    EnforcementTarget,
    ExplicitApproval,
    PolicyPreview,
    TargetType,
)
from app.services.enforcement.local_firewall_helper import (
    HELPER_PROTOCOL_VERSION,
    HelperApplyResult,
    HelperRequestEnvelope,
    HelperResultCode,
    HelperRollbackResult,
    HelperVerifyResult,
    LocalFirewallSnapshot,
    LocalHelperStatus,
    PreparedRollback,
    UnavailableLocalFirewallHelper,
)
from app.services.enforcement.windows_firewall import (
    FirewallDirection,
    FirewallProfile,
    FirewallProtocol,
    FirewallRuleSpec,
    WindowsFirewallPreview,
    WindowsLocalFirewallEnforcer,
    WindowsLocalFirewallPolicy,
    canonical_sha256,
)


def _now():
    return datetime.now(timezone.utc)


def _policy(**overrides):
    values = {
        "policy_id": "local-isolation-1",
        "policy_version": 1,
        "operation": AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION,
        "target_id": "local-host-1",
        "scope_id": "local-host-egress",
        "lease_seconds": 90,
        "recovery_path_id": "management-vlan",
        "rules": (
            FirewallRuleSpec(
                direction=FirewallDirection.OUTBOUND,
                protocol=FirewallProtocol.TCP,
                remote_networks=("198.51.100.10/32",),
                destination_ports=(443,),
                profiles=(FirewallProfile.PRIVATE,),
                interface_aliases=("Ethernet",),
            ),
        ),
    }
    values.update(overrides)
    return WindowsLocalFirewallPolicy(**values)


def _target():
    return EnforcementTarget(
        target_id="local-host-1",
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id="windows-local-host",
        display_name="Local SentinelAI host",
    )


class FakeAuditStore:
    durable = True
    atomic_approval_claims = True

    def __init__(self):
        self.previews = {}
        self.actions = {}
        self.events = []
        self.claimed = set()
        self.fail_action_audit = False

    def append_event(self, event, administrator_user_id, client_ip, metadata):
        if self.fail_action_audit and event == "LOCAL_FIREWALL_ACTION":
            raise OSError("audit store unavailable")
        self.events.append((event, administrator_user_id, client_ip, metadata))
        if event == "LOCAL_FIREWALL_ACTION" and isinstance(metadata.get("action"), dict):
            action = metadata["action"]
            self.actions[action["action_id"]] = action

    def save_preview(self, preview_id, administrator_user_id, client_ip, preview):
        self.previews[str(preview_id)] = preview

    def load_preview(self, preview_id):
        return self.previews.get(str(preview_id))

    def claim_approval(self, approval_id, administrator_user_id, client_ip, metadata):
        claim_key = metadata.get("claim_key", str(approval_id))
        if claim_key in self.claimed:
            return False
        self.claimed.add(claim_key)
        self.events.append(("APPROVAL_CLAIMED", administrator_user_id, client_ip, metadata))
        return True

    def load_action(self, action_id):
        return self.actions.get(str(action_id))


class FakeHelper:
    def __init__(self):
        self.authenticated = True
        self.firewall_available = True
        self.rollback_ready = True
        self.recovery_verified = True
        self.profiles_enabled = True
        self.approved_interfaces = ("Ethernet", "Wi-Fi")
        self.capture_interfaces = ("CaptureNIC",)
        self.protected_networks = ("203.0.113.0/24", "10.20.0.0/16")
        self.recovery_path_id = "management-vlan"
        self.apply_result = HelperResultCode.OK
        self.verify_matches = True
        self.rollback_verified = True
        self.rollback_remaining = ()
        self.fail_rollback_prepare = False
        self.inspect_target_id = "local-host-1"
        self.snapshot_digest = "a" * 64
        self.created_rule_names = None
        self.foreign_rules = {"Admin-Custom-Rule"}
        self.rolled_back_operations = set()
        self.calls = []
        self.policy_digest = None
        self.rule_names = ()

    def status(self):
        self.calls.append("status")
        profiles = tuple(
            {"profile": name, "enabled": self.profiles_enabled}
            for name in ("DOMAIN", "PRIVATE", "PUBLIC")
        )
        return LocalHelperStatus(
            authenticated=self.authenticated,
            protocol_version=HELPER_PROTOCOL_VERSION,
            helper_version="test-helper",
            local_target_id="local-host-1",
            defender_firewall_available=self.firewall_available,
            profiles=profiles,
            approved_interface_aliases=self.approved_interfaces,
            capture_interface_aliases=self.capture_interfaces,
            recovery_path_id=self.recovery_path_id,
            recovery_path_verified=self.recovery_verified,
            protected_remote_networks=self.protected_networks,
            rollback_service_ready=self.rollback_ready,
            max_lease_seconds=300 if self.rollback_ready else None,
        )

    def inspect(self, operation_id):
        self.calls.append("inspect")
        profiles = tuple({"profile": name, "enabled": self.profiles_enabled} for name in ("DOMAIN", "PRIVATE", "PUBLIC"))
        return LocalFirewallSnapshot(
            operation_id=operation_id,
            observed_at=_now(),
            host_target_id=self.inspect_target_id,
            defender_firewall_available=self.firewall_available,
            profiles=profiles,
            approved_interface_aliases=self.approved_interfaces,
            capture_interface_aliases=self.capture_interfaces,
            recovery_path_id=self.recovery_path_id,
            recovery_path_verified=self.recovery_verified,
            protected_remote_networks=self.protected_networks,
            current_owned_rule_names=(),
            state_digest_sha256=self.snapshot_digest,
        )

    def prepare_rollback(self, operation_id, lease_seconds, policy_digest):
        self.calls.append("prepare_rollback")
        if self.fail_rollback_prepare:
            return PreparedRollback(operation_id=operation_id, ready=False, independent_of_backend=False, reason="scheduler preparation failed")
        return PreparedRollback(
            operation_id=operation_id,
            ready=True,
            independent_of_backend=True,
            expires_at=_now() + timedelta(seconds=lease_seconds),
            recovery_task_id=f"SentinelAI-Rollback-{operation_id.hex}",
            state_digest_sha256="b" * 64,
        )

    def apply(self, operation_id, policy, approval):
        self.calls.append("apply")
        self.policy_digest = canonical_sha256(policy.model_dump(mode="json"))
        self.rule_names = tuple(f"SentinelAI-{operation_id.hex}-{index:02d}" for index, _ in enumerate(policy.rules, start=1))
        if self.created_rule_names is not None:
            names = self.created_rule_names
        elif self.apply_result == HelperResultCode.OK:
            names = self.rule_names
        elif self.apply_result == HelperResultCode.PARTIAL:
            names = self.rule_names[:1]
        else:
            names = ()
        return HelperApplyResult(
            operation_id=operation_id,
            result=self.apply_result,
            completed_at=_now(),
            created_rule_names=names,
            evidence_digest_sha256="c" * 64 if names else None,
            reason="mocked apply result",
        )

    def verify(self, operation_id):
        self.calls.append("verify")
        rolled_back = operation_id in self.rolled_back_operations
        return HelperVerifyResult(
            operation_id=operation_id,
            verified=self.verify_matches,
            completed_at=_now(),
            effective_rule_names=() if rolled_back else self.rule_names if self.verify_matches else (),
            verified_policy_digest_sha256=self.policy_digest if self.verify_matches else "f" * 64,
            evidence_digest_sha256="d" * 64 if self.verify_matches else None,
            reason="mocked readback mismatch" if not self.verify_matches else None,
        )

    def rollback(self, operation_id):
        self.calls.append("rollback")
        if self.rollback_verified and not self.rollback_remaining:
            self.rolled_back_operations.add(operation_id)
        return HelperRollbackResult(
            operation_id=operation_id,
            verified=self.rollback_verified,
            completed_at=_now(),
            remaining_rule_names=self.rollback_remaining,
            evidence_digest_sha256="e" * 64 if self.rollback_verified and not self.rollback_remaining else None,
            reason="mocked rollback failure" if not self.rollback_verified else None,
        )


def _provider(monkeypatch, helper=None, audit=None):
    monkeypatch.setattr("app.services.enforcement.windows_firewall.platform.system", lambda: "Windows")
    return WindowsLocalFirewallEnforcer(
        helper=helper or FakeHelper(),
        audit_store=audit or FakeAuditStore(),
        client_ip="203.0.113.55",
    )


async def _preview(provider, policy=None, peer="203.0.113.55"):
    return await provider.preview_for_request(_target(), policy or _policy(), peer)


def _store_preview(provider, result):
    preview = result.windows_preview
    assert preview is not None
    provider.audit_store.save_preview(preview.preview_id, 1, "203.0.113.55", preview.model_dump(mode="json"))
    return preview


def _approval(preview, **overrides):
    now = _now()
    values = {
        "approval_id": uuid4(),
        "administrator_user_id": 1,
        "preview_id": preview.preview_id,
        "preview_digest_sha256": canonical_sha256(preview.model_dump(mode="json")),
        "policy_digest_sha256": preview.policy_digest_sha256,
        "target_id": preview.target.target_id,
        "approved_at": now,
        "expires_at": min(preview.expires_at, now + timedelta(seconds=20)),
        "confirmation_reference": "APPLY LOCAL FIREWALL RULES",
    }
    values.update(overrides)
    return ExplicitApproval(**values)


def test_policy_validation_rejects_invalid_broad_ambiguous_and_mistyped_inputs():
    base = _policy().model_dump(mode="python")
    for bad_network in ("not-an-ip", "0.0.0.0/0", "198.51.100.1/24", "198.51.100.0/23", "*"):
        rule = dict(base["rules"][0])
        rule["remote_networks"] = (bad_network,)
        with pytest.raises(ValidationError):
            WindowsLocalFirewallPolicy(**{**base, "rules": (rule,)})

    rule = dict(base["rules"][0])
    rule["destination_ports"] = ("443",)
    with pytest.raises(ValidationError):
        WindowsLocalFirewallPolicy(**{**base, "rules": (rule,)})
    with pytest.raises(ValidationError):
        _policy(lease_seconds=301)


def test_policy_supports_valid_ipv4_ipv6_and_rejects_protocol_mismatch():
    rule = FirewallRuleSpec(
        direction=FirewallDirection.OUTBOUND,
        protocol=FirewallProtocol.TCP,
        remote_networks=("198.51.100.10", "2001:db8::12/128"),
        destination_ports=(443, 8443),
        profiles=(FirewallProfile.PRIVATE,),
        interface_aliases=("Ethernet",),
    )
    assert rule.remote_networks == ("198.51.100.10/32", "2001:db8::12/128")
    with pytest.raises(ValidationError, match="ICMP version"):
        FirewallRuleSpec(
            direction="OUTBOUND", protocol="ICMPV4", remote_networks=("2001:db8::1/128",),
            profiles=("PRIVATE",), interface_aliases=("Ethernet",),
        )


def test_policy_rejects_wildcard_interfaces_empty_ports_and_arbitrary_commands():
    base = _policy().model_dump(mode="python")
    rule = dict(base["rules"][0])
    rule["interface_aliases"] = ("Any",)
    with pytest.raises(ValidationError):
        WindowsLocalFirewallPolicy(**{**base, "rules": (rule,)})
    rule["interface_aliases"] = ("Ethernet",)
    rule["destination_ports"] = ()
    with pytest.raises(ValidationError, match="require one or more"):
        WindowsLocalFirewallPolicy(**{**base, "rules": (rule,)})
    with pytest.raises(ValidationError):
        WindowsLocalFirewallPolicy(**{**base, "execute": "powershell"})


def test_helper_protocol_rejects_unknown_fields_and_expired_or_unbounded_requests():
    now = _now()
    values = {
        "protocol_version": 1,
        "request_id": uuid4(),
        "operation_id": uuid4(),
        "operation": "APPLY",
        "payload_digest_sha256": "a" * 64,
        "issued_at": now,
        "expires_at": now + timedelta(seconds=5),
        "nonce": uuid4(),
        "request_mac": "b" * 64,
    }
    assert HelperRequestEnvelope(**values).operation.value == "APPLY"
    with pytest.raises(ValidationError):
        HelperRequestEnvelope(**{**values, "command": "cmd.exe"})
    with pytest.raises(ValidationError, match="cannot exceed 30 seconds"):
        HelperRequestEnvelope(**{**values, "expires_at": now + timedelta(minutes=1)})


def test_unsupported_platform_and_missing_helper_fail_closed(monkeypatch):
    monkeypatch.setattr("app.services.enforcement.windows_firewall.platform.system", lambda: "Linux")
    provider = WindowsLocalFirewallEnforcer()
    assert provider.discover_capability().status == CapabilityStatus.UNSUPPORTED
    result = asyncio.run(provider.preview(_target(), _policy()))
    assert result.state == EnforcementState.UNSUPPORTED

    monkeypatch.setattr("app.services.enforcement.windows_firewall.platform.system", lambda: "Windows")
    unavailable = WindowsLocalFirewallEnforcer(helper=UnavailableLocalFirewallHelper(), audit_store=FakeAuditStore())
    assert unavailable.discover_capability().status == CapabilityStatus.NOT_CONFIGURED
    result = asyncio.run(unavailable.preview_for_request(_target(), _policy(), "203.0.113.55"))
    assert result.state == EnforcementState.NOT_CONFIGURED
    assert "helper" in result.message.lower()


@pytest.mark.parametrize("failure", ["authentication", "firewall", "rollback", "recovery"])
def test_helper_or_recovery_unavailable_never_becomes_ready(monkeypatch, failure):
    helper = FakeHelper()
    if failure == "authentication":
        helper.authenticated = False
    elif failure == "firewall":
        helper.firewall_available = False
    elif failure == "rollback":
        helper.rollback_ready = False
    else:
        helper.recovery_verified = False
    provider = _provider(monkeypatch, helper=helper)
    result = asyncio.run(_preview(provider))
    assert result.state != EnforcementState.PREVIEW_READY
    assert "apply" not in helper.calls


def test_phase3_capability_remains_unavailable_even_with_atomic_storage(monkeypatch):
    audit = FakeAuditStore()
    provider = _provider(monkeypatch, audit=audit)
    capability = provider.discover_capability()
    assert capability.status == CapabilityStatus.NOT_CONFIGURED
    assert not capability.supported_operations
    assert "phase 3" in capability.reason.lower()
    assert provider.helper.calls == []


def test_phase3_guard_blocks_helper_calls_and_active_states(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview_result = asyncio.run(_preview(provider))
    assert preview_result.state == EnforcementState.NOT_CONFIGURED
    assert preview_result.code == "PHASE3_PREVIEW_DISABLED"
    assert provider.discover_capability().status == CapabilityStatus.NOT_CONFIGURED
    assert not provider._helper_status().authenticated

    now = _now()
    policy = _policy()
    policy_preview = PolicyPreview(
        preview_id=uuid4(), provider_id=provider.provider_id, target=_target(), policy=policy,
        policy_digest_sha256="f" * 64, generated_at=now, expires_at=now + timedelta(minutes=1),
        impact_summary="Non-operational test object", recovery_path_id=policy.recovery_path_id,
        recovery_path_preserved=True, rollback_available=True,
    )
    approval = _approval(policy_preview)
    results = (
        asyncio.run(provider.request_enforcement(policy_preview, approval)),
        asyncio.run(provider.verify(uuid4())),
        asyncio.run(provider.rollback(uuid4(), approval)),
    )
    assert all(result.state == EnforcementState.NOT_CONFIGURED for result in results)
    assert all(result.action is None and not result.evidence for result in results)
    assert helper.calls == []


# Retain prior fake-helper execution scenarios as non-collected reference cases.
# Phase 3 forbids helper calls; active Phase 3 behavior is covered above.
def _phase2_preview_is_read_only_detailed_and_excludes_management_database_and_capture_paths(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    result = asyncio.run(_preview(provider))
    assert result.state == EnforcementState.PREVIEW_READY
    assert result.windows_preview is not None
    item = result.windows_preview.rules[0]
    assert item.action == "BLOCK"
    assert item.remote_networks == ("198.51.100.10/32",)
    assert item.direction == FirewallDirection.OUTBOUND
    assert item.destination_ports == (443,)
    assert item.profiles == (FirewallProfile.PRIVATE,)
    assert item.interface_aliases == ("Ethernet",)
    assert item.rule_name.startswith(f"SentinelAI-{result.windows_preview.preview_id.hex}-")
    assert helper.calls == ["inspect"]

    protected = asyncio.run(_preview(provider, _policy(rules=(FirewallRuleSpec(
        direction="OUTBOUND", protocol="TCP", remote_networks=("10.20.4.5/32",),
        destination_ports=(443,), profiles=("PRIVATE",), interface_aliases=("Ethernet",),
    ),))))
    assert protected.state == EnforcementState.FAILED
    assert protected.code == "PROTECTED_CONNECTIVITY_WOULD_BE_BLOCKED"

    helper.approved_interfaces = ("Ethernet", "CaptureNIC")
    capture = asyncio.run(_preview(provider, _policy(rules=(FirewallRuleSpec(
        direction="OUTBOUND", protocol="TCP", remote_networks=("198.51.100.11/32",),
        destination_ports=(443,), profiles=("PRIVATE",), interface_aliases=("CaptureNIC",),
    ),))))
    assert capture.state == EnforcementState.FAILED
    assert capture.code == "CAPTURE_INTERFACE_PROTECTED"


def _phase2_preview_rejects_management_peer_capture_interface_disabled_profile_and_wrong_target(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    blocked_peer = asyncio.run(_preview(provider, peer="198.51.100.10"))
    assert blocked_peer.code == "RECOVERY_PEER_WOULD_BE_BLOCKED"

    helper.profiles_enabled = False
    disabled = asyncio.run(_preview(provider))
    assert disabled.code == "FIREWALL_PROFILE_DISABLED"
    helper.profiles_enabled = True

    helper.inspect_target_id = "other-host"
    mismatched = asyncio.run(_preview(provider))
    assert mismatched.code == "LOCAL_TARGET_MISMATCH"


def _phase2_apply_requires_unchanged_firewall_baseline_since_preview(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    helper.snapshot_digest = "f" * 64
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.FAILED
    assert result.code == "PREVIEW_STATE_CHANGED"
    assert "apply" not in helper.calls


def _phase2_request_refuses_missing_or_unmatched_approval_without_helper_apply(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    approval = _approval(preview, preview_digest_sha256="f" * 64)
    result = asyncio.run(provider.request_enforcement(preview, approval))
    assert result.state == EnforcementState.FAILED
    assert result.code == "APPROVAL_BINDING_MISMATCH"
    assert "apply" not in helper.calls


def _phase2_apply_is_blocked_when_atomic_approval_claim_is_unavailable(monkeypatch):
    helper = FakeHelper()
    audit = FakeAuditStore()
    audit.atomic_approval_claims = False
    provider = _provider(monkeypatch, helper=helper, audit=audit)
    preview = asyncio.run(_preview(provider)).windows_preview
    assert preview is not None
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.NOT_CONFIGURED
    assert result.code == "REPLAY_SAFE_AUDIT_UNAVAILABLE"
    assert "apply" not in helper.calls


def _phase2_rollback_prepare_failure_refuses_firewall_change(monkeypatch):
    helper = FakeHelper()
    helper.fail_rollback_prepare = True
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.FAILED
    assert result.code == "ROLLBACK_NOT_VERIFIED"
    assert "apply" not in helper.calls


def _phase2_successful_apply_is_only_active_after_exact_readback(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.ACTIVE_VERIFIED
    assert result.action is not None
    assert result.action.verified_at is not None
    assert result.evidence[0].kind.value == "LOCAL_FIREWALL_READBACK"
    assert "prepare_rollback" in helper.calls and helper.calls.index("prepare_rollback") < helper.calls.index("apply")
    assert helper.foreign_rules == {"Admin-Custom-Rule"}


@pytest.mark.parametrize("failure", ["partial_apply", "readback_mismatch", "foreign_rule"])
def _phase2_partial_apply_and_readback_mismatch_attempt_only_owned_rollback(monkeypatch, failure):
    helper = FakeHelper()
    if failure == "partial_apply":
        helper.apply_result = HelperResultCode.PARTIAL
    elif failure == "readback_mismatch":
        helper.verify_matches = False
    else:
        helper.created_rule_names = ("Admin-Custom-Rule",)
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.ROLLED_BACK
    assert helper.calls[-1] == "rollback"
    assert helper.foreign_rules == {"Admin-Custom-Rule"}


def _phase2_rollback_verification_failure_is_unverified_not_success(monkeypatch):
    helper = FakeHelper()
    helper.apply_result = HelperResultCode.PARTIAL
    helper.rollback_verified = False
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert result.state == EnforcementState.UNVERIFIED
    assert result.code == "ROLLBACK_UNVERIFIED"


def _phase2_approval_is_single_use_in_the_audit_contract(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    approval = _approval(preview)
    first = asyncio.run(provider.request_enforcement(preview, approval))
    assert first.state == EnforcementState.ACTIVE_VERIFIED
    second = asyncio.run(provider.request_enforcement(preview, approval))
    assert second.state == EnforcementState.NOT_CONFIGURED
    assert second.code == "APPROVAL_CLAIM_FAILED"


def _phase2_preview_cannot_be_replayed_with_a_new_approval_identifier(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    first = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert first.state == EnforcementState.ACTIVE_VERIFIED
    fresh_approval = _approval(preview)
    assert fresh_approval.approval_id != first.action.approval_id
    replay = asyncio.run(provider.request_enforcement(preview, fresh_approval))
    assert replay.state == EnforcementState.NOT_CONFIGURED
    assert replay.code == "APPROVAL_CLAIM_FAILED"
    assert helper.calls.count("apply") == 1


def _phase2_action_can_be_verified_and_explicitly_rolled_back(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    apply_result = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    assert apply_result.state == EnforcementState.ACTIVE_VERIFIED

    verified = asyncio.run(provider.verify(apply_result.action.action_id))
    assert verified.state == EnforcementState.ACTIVE_VERIFIED
    assert verified.proposed_rule_names == tuple(rule.rule_name for rule in preview.rules)

    rollback_approval = _approval(preview, confirmation_reference="ROLL BACK LOCAL FIREWALL RULES")
    rolled_back = asyncio.run(provider.rollback(apply_result.action.action_id, rollback_approval))
    assert rolled_back.state == EnforcementState.ROLLED_BACK
    assert rolled_back.action.rollback_verified_at is not None
    verify_rollback = asyncio.run(provider.verify(apply_result.action.action_id))
    assert verify_rollback.state == EnforcementState.ROLLED_BACK

    idempotent = asyncio.run(provider.rollback(apply_result.action.action_id, _approval(
        preview,
        confirmation_reference="ROLL BACK LOCAL FIREWALL RULES",
    )))
    assert idempotent.state == EnforcementState.ROLLED_BACK


def _phase2_rollback_failure_remains_unverified(monkeypatch):
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    preview = _store_preview(provider, asyncio.run(_preview(provider)))
    applied = asyncio.run(provider.request_enforcement(preview, _approval(preview)))
    helper.rollback_verified = False
    result = asyncio.run(provider.rollback(
        applied.action.action_id,
        _approval(preview, confirmation_reference="ROLL BACK LOCAL FIREWALL RULES"),
    ))
    assert result.state == EnforcementState.UNVERIFIED
    assert result.code == "ROLLBACK_UNVERIFIED"


def test_capture_and_detection_modules_have_no_enforcement_import_path():
    repository = __import__("pathlib").Path(__file__).resolve().parents[2]
    paths = (
        repository / "backend/app/main.py",
        repository / "backend/app/services/unidirectional/live_detection_dispatch.py",
        repository / "backend/app/services/realtime/manager.py",
        repository / "backend/app/services/unidirectional/engine.py",
    )
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert "app.services.enforcement" not in module
                assert "local_firewall_enforcement" not in module
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
                assert not any("app.services.enforcement" in name for name in names)
                assert not any("local_firewall_enforcement" in name for name in names)


def test_atomic_claim_capability_is_dialect_scoped():
    from app.services.enforcement.audit import SUPPORTED_ATOMIC_DIALECTS
    assert SUPPORTED_ATOMIC_DIALECTS == frozenset({"sqlite", "postgresql"})


def test_admin_only_status_and_preview_routes_and_missing_approval_validation(monkeypatch):
    assert _is_administrator_activity("/api/v1/enforcement/local-firewall/status", "GET")
    helper = FakeHelper()
    provider = _provider(monkeypatch, helper=helper)
    app = FastAPI()
    app.include_router(router, prefix="/api/v1/enforcement/local-firewall")
    current = {"user": User(id=1, email="admin@example.test", full_name="Admin", password_hash="x", role="admin", is_active=True)}
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    app.dependency_overrides[get_local_firewall_provider] = lambda: provider
    client = TestClient(app)

    assert client.get("/api/v1/enforcement/local-firewall/status").status_code == 200
    assert client.post("/api/v1/enforcement/local-firewall/apply", json={"preview_id": str(uuid4())}).status_code == 422
    admin_preview = client.post(
        "/api/v1/enforcement/local-firewall/preview",
        json=_policy().model_dump(mode="json"),
    )
    assert admin_preview.status_code == 503
    assert admin_preview.json()["state"] == EnforcementState.NOT_CONFIGURED.value
    assert helper.calls == []

    current["user"].role = "analyst"
    assert client.get("/api/v1/enforcement/local-firewall/status").status_code == 403
    assert client.post("/api/v1/enforcement/local-firewall/preview", json=_policy().model_dump(mode="json")).status_code == 403
    assert client.post("/api/v1/enforcement/local-firewall/apply", json={
        "approval_id": str(uuid4()),
        "claim_request_id": str(uuid4()),
        "confirmation": "SUBMIT APPROVED LOCAL FIREWALL REQUEST",
    }).status_code == 403
    client.close()


def test_default_api_provider_reports_unavailable_without_touching_host_firewall(monkeypatch):
    monkeypatch.setattr("app.services.enforcement.windows_firewall.platform.system", lambda: "Windows")
    provider = WindowsLocalFirewallEnforcer(helper=UnavailableLocalFirewallHelper(), audit_store=FakeAuditStore())
    status = provider.discover_capability()
    assert status.status == CapabilityStatus.NOT_CONFIGURED
    assert not status.actual_state_readback
    assert not status.independent_rollback
    assert status.reason
