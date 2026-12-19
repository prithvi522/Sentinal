"""Fail-closed local Windows Defender Firewall policy provider.

The policy compiler, validation and orchestration are testable without Windows.
No privileged operation exists in this module itself: the default helper is an
unavailable stub and all firewall changes must cross the separate typed helper
boundary in local_firewall_helper.py.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import platform
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import Field, StrictInt, StrictStr, field_validator, model_validator

from app.services.enforcement.audit import EnforcementAuditStore, UnavailableEnforcementAuditStore
from app.services.enforcement.contracts import (
    AllowedOperation,
    CapabilityStatus,
    EnforcementAction,
    EnforcementPolicy,
    EnforcementState,
    EnforcementTarget,
    EvidenceBundle,
    EvidenceKind,
    EvidenceReference,
    ExplicitApproval,
    PolicyPreview,
    ProviderCapabilities,
    ProviderHealth,
    ProviderOperationResult,
    TargetType,
    ValidationIssue,
    ValidationResult,
)
from app.services.enforcement.local_firewall_helper import (
    HELPER_PROTOCOL_VERSION,
    HelperApproval,
    HelperApplyResult,
    HelperResultCode,
    HelperRollbackResult,
    HelperVerifyResult,
    LocalFirewallHelper,
    LocalFirewallSnapshot,
    LocalHelperStatus,
    PreparedRollback,
    UnavailableLocalFirewallHelper,
)
from app.services.enforcement.contracts import StrictContract


MAX_POLICY_LEASE_SECONDS = 300
PREVIEW_LIFETIME_SECONDS = 120
MAX_NETWORKS_PER_RULE = 16
MAX_ADDRESSES_PER_NETWORK = 256
MAX_RULES_PER_POLICY = 8
_SPECIAL_NETWORK_METHODS = ("is_multicast", "is_unspecified", "is_loopback", "is_link_local")


class FirewallDirection(str, Enum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"


class FirewallProtocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMPV4 = "ICMPV4"
    ICMPV6 = "ICMPV6"


class FirewallProfile(str, Enum):
    DOMAIN = "DOMAIN"
    PRIVATE = "PRIVATE"
    PUBLIC = "PUBLIC"


class FirewallRuleSpec(StrictContract):
    """A fixed BLOCK intent against remote networks on explicitly named interfaces."""

    direction: FirewallDirection
    protocol: FirewallProtocol
    remote_networks: tuple[StrictStr, ...] = Field(min_length=1, max_length=MAX_NETWORKS_PER_RULE)
    destination_ports: tuple[StrictInt, ...] = Field(default=(), max_length=64)
    profiles: tuple[FirewallProfile, ...] = Field(min_length=1, max_length=3)
    interface_aliases: tuple[StrictStr, ...] = Field(min_length=1, max_length=8)

    @field_validator("remote_networks")
    @classmethod
    def networks_are_narrow_and_canonical(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        result: list[str] = []
        parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for value in values:
            if not isinstance(value, str) or not value or value != value.strip() or "*" in value:
                raise ValueError("remote_networks must contain explicit IPv4/IPv6 addresses or CIDRs")
            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid or ambiguous network: {value}") from exc
            if network.prefixlen == 0 or network.num_addresses > MAX_ADDRESSES_PER_NETWORK:
                raise ValueError("network is too broad; maximum scope is 256 addresses")
            if any(bool(getattr(network.network_address, method)) for method in _SPECIAL_NETWORK_METHODS):
                raise ValueError("unspecified, multicast, loopback, and link-local ranges are not allowed")
            canonical = str(network)
            if canonical in result:
                raise ValueError("duplicate remote networks are not allowed")
            for previous in parsed:
                if network.version == previous.version and network.overlaps(previous):
                    raise ValueError("overlapping remote networks are not allowed")
            parsed.append(network)
            result.append(canonical)
        return tuple(result)

    @field_validator("destination_ports")
    @classmethod
    def ports_are_unique_and_valid(cls, values: tuple[int, ...]) -> tuple[int, ...]:
        if any(isinstance(port, bool) or not 1 <= port <= 65535 for port in values):
            raise ValueError("destination ports must be integers from 1 through 65535")
        if len(set(values)) != len(values):
            raise ValueError("duplicate destination ports are not allowed")
        return values

    @field_validator("interface_aliases")
    @classmethod
    def aliases_are_explicit(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for alias in values:
            if not isinstance(alias, str) or not alias or alias != alias.strip():
                raise ValueError("interface aliases must be explicit non-empty names")
            if alias.casefold() in {"any", "all", "*"} or not all(c.isalnum() or c in " _().-{}" for c in alias):
                raise ValueError("wildcard or invalid interface aliases are forbidden")
        if len(set(values)) != len(values):
            raise ValueError("duplicate interface aliases are not allowed")
        return values

    @field_validator("profiles")
    @classmethod
    def profiles_are_unique(cls, values: tuple[FirewallProfile, ...]) -> tuple[FirewallProfile, ...]:
        if len(set(values)) != len(values):
            raise ValueError("duplicate firewall profiles are not allowed")
        return values

    @model_validator(mode="after")
    def protocol_fields_match(self) -> "FirewallRuleSpec":
        is_icmp = self.protocol in {FirewallProtocol.ICMPV4, FirewallProtocol.ICMPV6}
        if is_icmp and self.destination_ports:
            raise ValueError("ICMP rules cannot specify destination ports")
        if not is_icmp and not self.destination_ports:
            raise ValueError("TCP and UDP rules require one or more explicit destination ports")
        required_version = 4 if self.protocol == FirewallProtocol.ICMPV4 else 6 if self.protocol == FirewallProtocol.ICMPV6 else None
        if required_version and any(
            ipaddress.ip_network(network).version != required_version for network in self.remote_networks
        ):
            raise ValueError("ICMP version must match the remote address family")
        return self


class WindowsLocalFirewallPolicy(EnforcementPolicy):
    """Constrained local-host policy; no remote endpoint or enclave operation."""

    operation: AllowedOperation = AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION
    lease_seconds: StrictInt = Field(gt=0, le=MAX_POLICY_LEASE_SECONDS)
    rules: tuple[FirewallRuleSpec, ...] = Field(min_length=1, max_length=MAX_RULES_PER_POLICY)

    @model_validator(mode="after")
    def local_only_operation_and_unique_rules(self) -> "WindowsLocalFirewallPolicy":
        if self.operation != AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION:
            raise ValueError("local firewall provider only supports temporary local-host isolation")
        canonical = [json.dumps(rule.model_dump(mode="json"), sort_keys=True) for rule in self.rules]
        if len(set(canonical)) != len(canonical):
            raise ValueError("duplicate firewall rule intents are not allowed")
        return self


class FirewallRulePreview(StrictContract):
    rule_name: str = Field(pattern=r"^SentinelAI-[0-9a-f]{32}-[0-9]{2}$")
    action: Literal["BLOCK"] = "BLOCK"
    direction: FirewallDirection
    protocol: FirewallProtocol
    remote_networks: tuple[str, ...]
    destination_ports: tuple[int, ...]
    port_interpretation: str
    profiles: tuple[FirewallProfile, ...]
    interface_aliases: tuple[str, ...]
    expected_impact: str = Field(min_length=1, max_length=500)


class WindowsFirewallPreview(PolicyPreview):
    policy: WindowsLocalFirewallPolicy
    rules: tuple[FirewallRulePreview, ...] = Field(min_length=1, max_length=MAX_RULES_PER_POLICY)
    firewall_state_digest_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    helper_protocol_version: int = Field(ge=1, le=HELPER_PROTOCOL_VERSION)
    rollback_mechanism: str = Field(min_length=1, max_length=160)
    protected_management_peer: str
    current_profiles: tuple[str, ...]


class WindowsFirewallOperationResult(ProviderOperationResult):
    windows_preview: WindowsFirewallPreview | None = None
    proposed_rule_names: tuple[str, ...] = ()
    rollback_deadline: datetime | None = None
    helper_reason: str | None = None


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class WindowsLocalHostEnforcer:
    """Provider orchestration; real changes require an external reviewed helper."""

    provider_id = "windows-local-host"
    target_type = TargetType.LOCAL_WINDOWS_HOST

    def __init__(
        self,
        helper: LocalFirewallHelper | None = None,
        audit_store: EnforcementAuditStore | None = None,
        client_ip: str = "127.0.0.1",
    ) -> None:
        self.helper = helper or UnavailableLocalFirewallHelper()
        self.audit_store = audit_store or UnavailableEnforcementAuditStore()
        self.client_ip = client_ip

    def _helper_status(self) -> LocalHelperStatus:
        try:
            status = self.helper.status()
        except Exception as exc:
            return LocalHelperStatus(
                authenticated=False,
                protocol_version=HELPER_PROTOCOL_VERSION,
                defender_firewall_available=False,
                reason=f"Helper status check failed: {type(exc).__name__}",
            )
        if status.protocol_version != HELPER_PROTOCOL_VERSION:
            return status.model_copy(update={"authenticated": False, "reason": "Helper protocol version mismatch."})
        return status

    def discover_capability(self) -> ProviderCapabilities:
        if platform.system() != "Windows":
            return ProviderCapabilities(
                provider_id=self.provider_id,
                target_type=self.target_type,
                status=CapabilityStatus.UNSUPPORTED,
                reason="Local Windows Firewall enforcement is unsupported on this operating system.",
            )
        status = self._helper_status()
        reason = status.reason
        if not status.authenticated:
            reason = reason or "No authenticated local firewall helper is configured."
        elif not status.defender_firewall_available:
            reason = reason or "Windows Defender Firewall is unavailable according to the helper."
        elif not status.rollback_service_ready or not status.max_lease_seconds:
            reason = reason or "Independent rollback is unavailable."
        elif not self.audit_store.durable or not self.audit_store.atomic_approval_claims:
            reason = "Durable audit exists, but atomic single-use approval storage is unavailable; provider is preview-only."
        else:
            reason = None

        ready = (
            status.authenticated
            and status.defender_firewall_available
            and bool(status.local_target_id)
            and bool(status.profiles)
            and bool(status.approved_interface_aliases)
            and bool(status.recovery_path_id)
            and status.recovery_path_verified
            and status.rollback_service_ready
            and status.max_lease_seconds is not None
            and self.audit_store.durable
            and self.audit_store.atomic_approval_claims
        )
        return ProviderCapabilities(
            provider_id=self.provider_id,
            target_type=self.target_type,
            status=CapabilityStatus.AVAILABLE if ready else CapabilityStatus.NOT_CONFIGURED,
            supported_operations=(
                AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION,
                AllowedOperation.ROLLBACK,
            ) if ready else (),
            max_lease_seconds=min(status.max_lease_seconds or MAX_POLICY_LEASE_SECONDS, MAX_POLICY_LEASE_SECONDS) if ready else None,
            independent_rollback=bool(ready and status.rollback_service_ready),
            actual_state_readback=bool(ready and status.defender_firewall_available),
            reason=reason,
        )

    def validate_target(self, target: EnforcementTarget) -> ValidationResult:
        issues: list[ValidationIssue] = []
        if target.target_type != TargetType.LOCAL_WINDOWS_HOST:
            issues.append(ValidationIssue(code="TARGET_TYPE_MISMATCH", message="Only the local Windows host is supported.", field="target_type"))
        if target.provider_id != self.provider_id:
            issues.append(ValidationIssue(code="PROVIDER_ID_MISMATCH", message="Target provider ID does not match the local Windows provider.", field="provider_id"))
        if platform.system() == "Windows":
            status = self._helper_status()
            if status.local_target_id and target.target_id != status.local_target_id:
                issues.append(ValidationIssue(code="TARGET_ID_MISMATCH", message="Target ID does not identify the local host reported by the helper.", field="target_id"))
        else:
            issues.append(ValidationIssue(code="UNSUPPORTED_PLATFORM", message="Local Windows Firewall is not available on this operating system."))
        return ValidationResult(valid=not issues, issues=tuple(issues))

    def validate_policy(self, target: EnforcementTarget, policy: EnforcementPolicy) -> ValidationResult:
        issues = list(self.validate_target(target).issues)
        if not isinstance(policy, WindowsLocalFirewallPolicy):
            issues.append(ValidationIssue(code="POLICY_SCHEMA_MISMATCH", message="A complete local Windows firewall policy is required.", field="policy"))
        else:
            if policy.target_id != target.target_id:
                issues.append(ValidationIssue(code="POLICY_TARGET_MISMATCH", message="Policy target must match the local host target.", field="target_id"))
            if policy.lease_seconds > MAX_POLICY_LEASE_SECONDS:
                issues.append(ValidationIssue(code="LEASE_TOO_LONG", message=f"Maximum local firewall lease is {MAX_POLICY_LEASE_SECONDS} seconds.", field="lease_seconds"))
        return ValidationResult(valid=not issues, issues=tuple(issues))

    async def preview(
        self, target: EnforcementTarget, policy: EnforcementPolicy,
    ) -> WindowsFirewallOperationResult:
        return await self.preview_for_request(target, policy, None)

    async def preview_for_request(
        self,
        target: EnforcementTarget,
        policy: WindowsLocalFirewallPolicy,
        management_peer: str | None,
    ) -> WindowsFirewallOperationResult:
        if platform.system() != "Windows":
            return self._result(EnforcementState.UNSUPPORTED, "UNSUPPORTED_PLATFORM", "Local Windows Firewall is unsupported on this operating system.")
        capability = self.discover_capability()
        status = self._helper_status()
        if not status.authenticated or not status.defender_firewall_available:
            return self._result(EnforcementState.NOT_CONFIGURED, "HELPER_UNAVAILABLE", status.reason or "Authenticated Windows firewall helper is unavailable.", helper_reason=status.reason)
        if not status.local_target_id or status.local_target_id != target.target_id:
            return self._result(EnforcementState.NOT_CONFIGURED, "LOCAL_HOST_ID_UNVERIFIED", "The helper did not authenticate the requested local host identity.")
        if not self.audit_store.durable:
            return self._result(EnforcementState.NOT_CONFIGURED, "AUDIT_UNAVAILABLE", "Durable preview audit storage is unavailable.")
        if not management_peer:
            return self._result(EnforcementState.NOT_CONFIGURED, "MANAGEMENT_PEER_REQUIRED", "The current management peer address is required to protect recovery connectivity.")
        try:
            peer = ipaddress.ip_address(management_peer)
        except ValueError:
            return self._result(EnforcementState.FAILED, "INVALID_MANAGEMENT_PEER", "The current management peer address is not a valid IP address.")
        validation = self.validate_policy(target, policy)
        if not validation.valid:
            return self._result(EnforcementState.FAILED, "INVALID_POLICY", "; ".join(issue.message for issue in validation.issues))

        operation_id = uuid4()
        try:
            snapshot = await asyncio.to_thread(self.helper.inspect, operation_id)
        except Exception as exc:
            return self._result(EnforcementState.UNVERIFIED, "FIREWALL_INSPECTION_FAILED", f"Read-only firewall inspection failed: {type(exc).__name__}.")
        if snapshot.operation_id != operation_id:
            return self._result(EnforcementState.UNVERIFIED, "HELPER_RESPONSE_MISMATCH", "Read-only helper response did not match the request ID.")
        if snapshot.host_target_id != target.target_id:
            return self._result(EnforcementState.FAILED, "LOCAL_TARGET_MISMATCH", "Helper inspection did not identify the requested local host.")
        if not snapshot.defender_firewall_available:
            return self._result(EnforcementState.NOT_CONFIGURED, "FIREWALL_UNAVAILABLE", "Windows Defender Firewall is unavailable.")
        profile_names = {profile.profile for profile in snapshot.profiles if profile.enabled}
        needed_profiles = {profile.value for rule in policy.rules for profile in rule.profiles}
        if not needed_profiles.issubset(profile_names):
            return self._result(EnforcementState.FAILED, "FIREWALL_PROFILE_DISABLED", "One or more requested firewall profiles are disabled; the rule effect cannot be verified.")
        approved_interfaces = set(snapshot.approved_interface_aliases)
        capture_interfaces = set(snapshot.capture_interface_aliases)
        try:
            protected_networks = tuple(ipaddress.ip_network(value, strict=True) for value in snapshot.protected_remote_networks)
        except ValueError:
            return self._result(EnforcementState.UNVERIFIED, "HELPER_PROTECTED_NETWORKS_INVALID", "Helper returned invalid protected management or database networks.")
        for rule in policy.rules:
            requested = set(rule.interface_aliases)
            if not requested.issubset(approved_interfaces):
                return self._result(EnforcementState.FAILED, "INTERFACE_NOT_APPROVED", "A requested firewall interface is not explicitly approved by the helper.")
            if requested & capture_interfaces:
                return self._result(EnforcementState.FAILED, "CAPTURE_INTERFACE_PROTECTED", "Firewall rules may not target the receive-only monitoring capture interface.")
            for raw_network in rule.remote_networks:
                network = ipaddress.ip_network(raw_network, strict=True)
                if peer.version == network.version and peer in network:
                    return self._result(EnforcementState.FAILED, "RECOVERY_PEER_WOULD_BE_BLOCKED", "A proposed rule would block the current administrator management peer.")
                if any(network.version == protected.version and network.overlaps(protected) for protected in protected_networks):
                    return self._result(EnforcementState.FAILED, "PROTECTED_CONNECTIVITY_WOULD_BE_BLOCKED", "A proposed rule overlaps a helper-protected management or service network.")
        if not snapshot.recovery_path_verified or snapshot.recovery_path_id != policy.recovery_path_id:
            return self._result(EnforcementState.UNVERIFIED, "RECOVERY_PATH_UNVERIFIED", "The configured recovery path was not verified by the helper.")
        if not status.rollback_service_ready or not status.max_lease_seconds or policy.lease_seconds > status.max_lease_seconds:
            return self._result(EnforcementState.NOT_CONFIGURED, "INDEPENDENT_ROLLBACK_UNAVAILABLE", "A verified independent rollback mechanism with sufficient lease capacity is unavailable.")

        preview_id = uuid4()
        rule_previews: list[FirewallRulePreview] = []
        for index, rule in enumerate(policy.rules, start=1):
            rule_name = f"SentinelAI-{preview_id.hex}-{index:02d}"
            if rule_name in snapshot.current_owned_rule_names:
                return self._result(EnforcementState.FAILED, "OWNED_RULE_COLLISION", "A SentinelAI rule with the generated operation ID already exists; no rule will be overwritten.")
            port_interpretation = "local destination ports" if rule.direction == FirewallDirection.INBOUND else "remote destination ports"
            impact = (
                f"Block {rule.direction.value.lower()} {rule.protocol.value} traffic for {', '.join(rule.remote_networks)} "
                f"on profiles {', '.join(profile.value for profile in rule.profiles)} and interfaces {', '.join(rule.interface_aliases)}."
            )
            rule_previews.append(FirewallRulePreview(
                rule_name=rule_name,
                direction=rule.direction,
                protocol=rule.protocol,
                remote_networks=rule.remote_networks,
                destination_ports=rule.destination_ports,
                port_interpretation=port_interpretation,
                profiles=rule.profiles,
                interface_aliases=rule.interface_aliases,
                expected_impact=impact,
            ))

        generated_at = datetime.now(timezone.utc)
        policy_digest = canonical_sha256(policy.model_dump(mode="json"))
        readback = EvidenceReference(
            evidence_id=f"snapshot-{operation_id.hex}",
            kind=EvidenceKind.LOCAL_FIREWALL_BASELINE_READBACK,
            provider_id=self.provider_id,
            digest_sha256=snapshot.state_digest_sha256,
            recorded_at=snapshot.observed_at,
        )
        preview = WindowsFirewallPreview(
            preview_id=preview_id,
            provider_id=self.provider_id,
            target=target,
            policy=policy,
            policy_digest_sha256=policy_digest,
            generated_at=generated_at,
            expires_at=generated_at + timedelta(seconds=PREVIEW_LIFETIME_SECONDS),
            impact_summary="; ".join(item.expected_impact for item in rule_previews),
            recovery_path_id=policy.recovery_path_id,
            recovery_path_preserved=True,
            rollback_available=True,
            evidence=(readback,),
            rules=tuple(rule_previews),
            firewall_state_digest_sha256=snapshot.state_digest_sha256,
            helper_protocol_version=HELPER_PROTOCOL_VERSION,
            rollback_mechanism="independent Windows helper lease watchdog",
            protected_management_peer=str(peer),
            current_profiles=tuple(sorted(profile_names)),
        )
        return WindowsFirewallOperationResult(
            state=EnforcementState.PREVIEW_READY,
            code="PREVIEW_READY",
            message="Read-only Windows Firewall inspection succeeded. This preview changes no firewall state.",
            preview=preview,
            windows_preview=preview,
            proposed_rule_names=tuple(rule.rule_name for rule in rule_previews),
            helper_reason=capability.reason,
        )

    async def request_enforcement(
        self, preview: PolicyPreview, approval: ExplicitApproval,
    ) -> WindowsFirewallOperationResult:
        if platform.system() != "Windows":
            return self._result(EnforcementState.UNSUPPORTED, "UNSUPPORTED_PLATFORM", "Local Windows Firewall is unsupported on this operating system.")
        if not self.audit_store.durable or not self.audit_store.atomic_approval_claims:
            return self._result(EnforcementState.NOT_CONFIGURED, "REPLAY_SAFE_AUDIT_UNAVAILABLE", "Durable, atomic, single-use approval storage is unavailable; provider remains preview-only.")
        stored = self.audit_store.load_preview(preview.preview_id)
        if not stored:
            return self._result(EnforcementState.FAILED, "PREVIEW_NOT_PERSISTED", "The preview was not found in durable audit storage.")
        try:
            approved_preview = WindowsFirewallPreview.model_validate(stored)
        except Exception:
            return self._result(EnforcementState.FAILED, "PREVIEW_RECORD_INVALID", "Persisted preview could not be validated.")
        now = datetime.now(timezone.utc)
        if approved_preview.preview_id != preview.preview_id or approved_preview.policy_digest_sha256 != preview.policy_digest_sha256:
            return self._result(EnforcementState.FAILED, "PREVIEW_MISMATCH", "Submitted preview does not match the durable preview record.")
        if now >= approved_preview.expires_at or now >= approval.expires_at:
            return self._result(EnforcementState.EXPIRED, "APPROVAL_EXPIRED", "The preview or administrator approval has expired.")
        if (
            approval.preview_id != approved_preview.preview_id
            or approval.preview_digest_sha256 != canonical_sha256(approved_preview.model_dump(mode="json"))
            or approval.policy_digest_sha256 != approved_preview.policy_digest_sha256
            or approval.target_id != approved_preview.target.target_id
            or approval.expires_at > approved_preview.expires_at
            or approval.approved_at > now
            or not approval.confirmation_reference
        ):
            return self._result(EnforcementState.FAILED, "APPROVAL_BINDING_MISMATCH", "Approval is not bound to this exact preview, policy, target, and expiry.")
        try:
            claimed = self.audit_store.claim_approval(
                approval.approval_id,
                approval.administrator_user_id,
                self.client_ip,
                {
                    "claim_key": f"APPLY:{approval.preview_id}",
                    "preview_id": str(approval.preview_id),
                    "policy_digest_sha256": approval.policy_digest_sha256,
                },
            )
        except Exception:
            claimed = False
        if not claimed:
            return self._result(EnforcementState.NOT_CONFIGURED, "APPROVAL_CLAIM_FAILED", "Approval could not be durably claimed exactly once; no firewall change was attempted.")

        operation_id = approved_preview.preview_id
        policy = approved_preview.policy
        status = self._helper_status()
        if (
            not status.authenticated
            or not status.defender_firewall_available
            or not status.rollback_service_ready
            or status.max_lease_seconds is None
            or policy.lease_seconds > status.max_lease_seconds
            or status.local_target_id != approved_preview.target.target_id
        ):
            return self._result(EnforcementState.NOT_CONFIGURED, "HELPER_NOT_READY", status.reason or "Authenticated firewall helper or independent rollback is unavailable.")
        try:
            current_snapshot = await asyncio.to_thread(self.helper.inspect, operation_id)
        except Exception as exc:
            return self._result(EnforcementState.UNVERIFIED, "PRE_APPLY_INSPECTION_FAILED", f"Current firewall state could not be re-inspected before apply: {type(exc).__name__}.")
        if (
            current_snapshot.operation_id != operation_id
            or current_snapshot.host_target_id != approved_preview.target.target_id
            or current_snapshot.state_digest_sha256 != approved_preview.firewall_state_digest_sha256
            or not current_snapshot.defender_firewall_available
            or not current_snapshot.recovery_path_verified
            or current_snapshot.recovery_path_id != approved_preview.recovery_path_id
        ):
            return self._result(EnforcementState.FAILED, "PREVIEW_STATE_CHANGED", "Firewall, host, or recovery state changed after preview; no firewall change was attempted. Generate a new preview.")
        try:
            rollback = await asyncio.to_thread(
                self.helper.prepare_rollback,
                operation_id,
                policy.lease_seconds,
                approved_preview.policy_digest_sha256,
            )
        except Exception as exc:
            return self._result(EnforcementState.FAILED, "ROLLBACK_PREPARATION_FAILED", f"Independent rollback preparation failed: {type(exc).__name__}.")
        if (
            rollback.operation_id != operation_id
            or not rollback.ready
            or not rollback.independent_of_backend
            or rollback.expires_at is None
            or rollback.expires_at <= now
            or rollback.expires_at > now + timedelta(seconds=policy.lease_seconds + 5)
            or not rollback.recovery_task_id
            or not rollback.state_digest_sha256
        ):
            return self._result(EnforcementState.FAILED, "ROLLBACK_NOT_VERIFIED", rollback.reason or "Independent rollback was not prepared and verified; firewall changes were not attempted.")
        try:
            self.audit_store.append_event(
                "LOCAL_FIREWALL_APPLY_INTENT",
                approval.administrator_user_id,
                self.client_ip,
                {
                    "preview_id": str(approved_preview.preview_id),
                    "approval_id": str(approval.approval_id),
                    "policy_id": policy.policy_id,
                    "policy_digest_sha256": approved_preview.policy_digest_sha256,
                    "operation_id": str(operation_id),
                    "rollback_deadline": rollback.expires_at.isoformat(),
                    "target_id": approved_preview.target.target_id,
                    "scope_id": policy.scope_id,
                },
            )
        except Exception:
            return self._result(EnforcementState.FAILED, "APPLY_INTENT_AUDIT_FAILED", "Durable apply-intent audit failed; firewall changes were not attempted.")

        helper_approval = HelperApproval(
            approval_id=approval.approval_id,
            administrator_user_id=approval.administrator_user_id,
            preview_id=approval.preview_id,
            policy_digest_sha256=approval.policy_digest_sha256,
            target_id=approval.target_id,
            expires_at=approval.expires_at,
        )
        expected_names = tuple(rule.rule_name for rule in approved_preview.rules)
        try:
            applied: HelperApplyResult = await asyncio.to_thread(self.helper.apply, operation_id, policy, helper_approval)
        except Exception as exc:
            return await self._rollback_after_uncertain_apply(
                approved_preview, approval, rollback.expires_at,
                f"Helper apply call failed after request dispatch: {type(exc).__name__}.",
            )
        if applied.operation_id != operation_id:
            return await self._rollback_after_uncertain_apply(approved_preview, approval, rollback.expires_at, "Helper apply result operation ID mismatch.")
        if applied.result != HelperResultCode.OK or tuple(sorted(applied.created_rule_names)) != tuple(sorted(expected_names)):
            return await self._rollback_after_uncertain_apply(approved_preview, approval, rollback.expires_at, applied.reason or "Apply result was partial or did not match the reviewed rule set.")

        try:
            verification: HelperVerifyResult = await asyncio.to_thread(self.helper.verify, operation_id)
        except Exception as exc:
            return await self._rollback_after_uncertain_apply(approved_preview, approval, rollback.expires_at, f"OS readback failed: {type(exc).__name__}.")
        if (
            verification.operation_id != operation_id
            or not verification.verified
            or tuple(sorted(verification.effective_rule_names)) != tuple(sorted(expected_names))
            or verification.verified_policy_digest_sha256 != approved_preview.policy_digest_sha256
            or not verification.evidence_digest_sha256
        ):
            return await self._rollback_after_uncertain_apply(approved_preview, approval, rollback.expires_at, verification.reason or "Windows Firewall readback did not match the exact reviewed rule set.")

        now = datetime.now(timezone.utc)
        evidence = EvidenceReference(
            evidence_id=f"firewall-readback-{operation_id.hex}",
            kind=EvidenceKind.LOCAL_FIREWALL_READBACK,
            provider_id=self.provider_id,
            digest_sha256=verification.evidence_digest_sha256,
            recorded_at=verification.completed_at,
        )
        action = EnforcementAction(
            action_id=operation_id,
            preview_id=approved_preview.preview_id,
            approval_id=approval.approval_id,
            provider_id=self.provider_id,
            target=approved_preview.target,
            policy_id=policy.policy_id,
            policy_digest_sha256=approved_preview.policy_digest_sha256,
            state=EnforcementState.ACTIVE_VERIFIED,
            requested_by_user_id=approval.administrator_user_id,
            reason="Local Windows Firewall rule readback matched the approved preview.",
            created_at=approved_preview.generated_at,
            requested_at=approval.approved_at,
            execution_started_at=applied.completed_at,
            verified_at=verification.completed_at,
            lease_expires_at=rollback.expires_at,
            verification_evidence=(evidence,),
        )
        try:
            self.audit_store.append_event("LOCAL_FIREWALL_ACTION", approval.administrator_user_id, self.client_ip, {"action": action.model_dump(mode="json")})
        except Exception:
            return await self._rollback_after_uncertain_apply(approved_preview, approval, rollback.expires_at, "Final action audit persistence failed after readback.")
        return WindowsFirewallOperationResult(
            state=EnforcementState.ACTIVE_VERIFIED,
            code="ACTIVE_VERIFIED",
            message="Windows Firewall state was read back and exactly matched the approved rule set.",
            preview=approved_preview,
            windows_preview=approved_preview,
            action=action,
            evidence=(evidence,),
            proposed_rule_names=expected_names,
            rollback_deadline=rollback.expires_at,
        )

    async def _rollback_after_uncertain_apply(
        self,
        preview: WindowsFirewallPreview,
        approval: ExplicitApproval,
        rollback_deadline: datetime,
        reason: str,
    ) -> WindowsFirewallOperationResult:
        operation_id = preview.preview_id
        rollback_started = datetime.now(timezone.utc)
        try:
            rollback: HelperRollbackResult = await asyncio.to_thread(self.helper.rollback, operation_id)
        except Exception as exc:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_UNVERIFIED", f"{reason} Rollback call failed: {type(exc).__name__}.", helper_reason="Manual host recovery may be required.")
        if rollback.operation_id != operation_id or not rollback.verified or rollback.remaining_rule_names or not rollback.evidence_digest_sha256:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_UNVERIFIED", f"{reason} Rollback did not verify absence of SentinelAI-owned rules.", helper_reason=rollback.reason)
        proof = EvidenceReference(
            evidence_id=f"firewall-rollback-{operation_id.hex}",
            kind=EvidenceKind.ROLLBACK_READBACK,
            provider_id=self.provider_id,
            digest_sha256=rollback.evidence_digest_sha256,
            recorded_at=rollback.completed_at,
        )
        action = EnforcementAction(
            action_id=operation_id,
            preview_id=preview.preview_id,
            approval_id=approval.approval_id,
            provider_id=self.provider_id,
            target=preview.target,
            policy_id=preview.policy.policy_id,
            policy_digest_sha256=preview.policy_digest_sha256,
            state=EnforcementState.ROLLED_BACK,
            requested_by_user_id=approval.administrator_user_id,
            reason=reason,
            created_at=preview.generated_at,
            requested_at=approval.approved_at,
            execution_started_at=rollback_started,
            lease_expires_at=rollback_deadline,
            rollback_started_at=rollback_started,
            rollback_verified_at=rollback.completed_at,
            rollback_evidence=(proof,),
        )
        try:
            self.audit_store.append_event("LOCAL_FIREWALL_ACTION", approval.administrator_user_id, self.client_ip, {"action": action.model_dump(mode="json")})
        except Exception:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_AUDIT_FAILED", "Rollback readback succeeded but durable result logging failed.", helper_reason=reason)
        return WindowsFirewallOperationResult(
            state=EnforcementState.ROLLED_BACK,
            code="ROLLED_BACK",
            message="Partial or unverifiable apply was rolled back; the helper read back no SentinelAI-owned rules.",
            preview=preview,
            windows_preview=preview,
            action=action,
            evidence=(proof,),
            rollback_deadline=rollback_deadline,
            helper_reason=reason,
        )

    async def verify(self, action_id: UUID) -> WindowsFirewallOperationResult:
        if platform.system() != "Windows":
            return self._result(EnforcementState.UNSUPPORTED, "UNSUPPORTED_PLATFORM", "Local Windows Firewall is unsupported on this operating system.")
        stored = self.audit_store.load_action(action_id)
        if not stored:
            return self._result(EnforcementState.NOT_CONFIGURED, "ACTION_NOT_FOUND", "No durable action record exists for this operation.")
        try:
            action = EnforcementAction.model_validate(stored)
            preview_data = self.audit_store.load_preview(action.preview_id) if action.preview_id else None
            preview = WindowsFirewallPreview.model_validate(preview_data) if preview_data else None
            actual = await asyncio.to_thread(self.helper.verify, action_id)
        except Exception as exc:
            return self._result(EnforcementState.UNVERIFIED, "STATE_READBACK_FAILED", f"Windows Firewall state readback failed: {type(exc).__name__}.")
        expected = tuple(sorted(rule.rule_name for rule in preview.rules)) if preview else ()
        rolled_back_state = action.state == EnforcementState.ROLLED_BACK
        readback_matches = (
            not actual.effective_rule_names
            if rolled_back_state
            else tuple(sorted(actual.effective_rule_names)) == expected
        )
        if (
            not expected
            or not actual.verified
            or actual.operation_id != action_id
            or not readback_matches
            or actual.verified_policy_digest_sha256 != preview.policy_digest_sha256
            or not actual.evidence_digest_sha256
        ):
            return self._result(EnforcementState.UNVERIFIED, "STATE_UNVERIFIED", actual.reason or "Windows Firewall state could not be verified.")
        evidence = EvidenceReference(
            evidence_id=f"firewall-verify-{action_id.hex}",
            kind=EvidenceKind.ROLLBACK_READBACK if rolled_back_state else EvidenceKind.LOCAL_FIREWALL_READBACK,
            provider_id=self.provider_id,
            digest_sha256=actual.evidence_digest_sha256,
            recorded_at=actual.completed_at,
        )
        return WindowsFirewallOperationResult(
            state=EnforcementState.ROLLED_BACK if rolled_back_state else EnforcementState.ACTIVE_VERIFIED if action.state == EnforcementState.ACTIVE_VERIFIED else EnforcementState.UNVERIFIED,
            code="READBACK_AVAILABLE",
            message="Actual Windows Firewall readback matched the persisted full rule plan.",
            action=action,
            evidence=(evidence,),
            proposed_rule_names=actual.effective_rule_names,
        )

    async def rollback(self, action_id: UUID, approval: ExplicitApproval) -> WindowsFirewallOperationResult:
        if platform.system() != "Windows":
            return self._result(EnforcementState.UNSUPPORTED, "UNSUPPORTED_PLATFORM", "Local Windows Firewall is unsupported on this operating system.")
        if not self.audit_store.durable or not self.audit_store.atomic_approval_claims:
            return self._result(EnforcementState.NOT_CONFIGURED, "REPLAY_SAFE_AUDIT_UNAVAILABLE", "Atomic approval storage is unavailable; rollback API cannot accept a new request.")
        stored = self.audit_store.load_action(action_id)
        if not stored:
            return self._result(EnforcementState.NOT_CONFIGURED, "ACTION_NOT_FOUND", "No durable action record exists for this operation.")
        try:
            action = EnforcementAction.model_validate(stored)
        except Exception:
            return self._result(EnforcementState.FAILED, "ACTION_RECORD_INVALID", "Persisted action record could not be validated.")
        raw_preview = self.audit_store.load_preview(action.preview_id) if action.preview_id else None
        try:
            preview = WindowsFirewallPreview.model_validate(raw_preview) if raw_preview else None
        except Exception:
            preview = None
        now = datetime.now(timezone.utc)
        if (
            preview is None
            or approval.preview_id != action.preview_id
            or approval.preview_digest_sha256 != canonical_sha256(preview.model_dump(mode="json"))
            or approval.policy_digest_sha256 != action.policy_digest_sha256
            or approval.target_id != action.target.target_id
            or approval.administrator_user_id <= 0
            or approval.approved_at > now
            or approval.expires_at <= now
        ):
            return self._result(EnforcementState.FAILED, "ROLLBACK_APPROVAL_MISMATCH", "Rollback approval is not bound to the action target.")
        if action.state == EnforcementState.ROLLED_BACK:
            try:
                prior_rollback = await asyncio.to_thread(self.helper.rollback, action_id)
            except Exception as exc:
                return self._result(EnforcementState.UNVERIFIED, "IDEMPOTENT_ROLLBACK_UNVERIFIED", f"Idempotent rollback readback failed: {type(exc).__name__}.")
            if (
                prior_rollback.operation_id == action_id
                and prior_rollback.verified
                and not prior_rollback.remaining_rule_names
                and prior_rollback.evidence_digest_sha256
            ):
                return WindowsFirewallOperationResult(state=EnforcementState.ROLLED_BACK, code="ROLLED_BACK", message="The operation was already rolled back; helper readback confirms no owned rules remain.", action=action)
            return self._result(EnforcementState.UNVERIFIED, "IDEMPOTENT_ROLLBACK_UNVERIFIED", "Previously rolled back rules are present or cannot be verified.")
        if action.state not in {EnforcementState.ACTIVE_VERIFIED, EnforcementState.UNVERIFIED, EnforcementState.ROLLBACK_PENDING}:
            return self._result(EnforcementState.FAILED, "ACTION_NOT_ROLLBACKABLE", "This action is not in a state that permits rollback.")
        try:
            claimed = self.audit_store.claim_approval(
                approval.approval_id,
                approval.administrator_user_id,
                self.client_ip,
                {
                    "claim_key": f"ROLLBACK:{action_id}:{approval.approval_id}",
                    "action_id": str(action_id),
                    "operation": "ROLLBACK",
                    "preview_id": str(approval.preview_id),
                    "target_id": approval.target_id,
                    "preview_digest_sha256": approval.preview_digest_sha256,
                    "confirmation_reference": approval.confirmation_reference,
                },
            )
        except Exception:
            claimed = False
        if not claimed:
            return self._result(EnforcementState.NOT_CONFIGURED, "ROLLBACK_APPROVAL_CLAIM_FAILED", "Rollback approval could not be claimed exactly once.")
        rollback_started = datetime.now(timezone.utc)
        try:
            outcome = await asyncio.to_thread(self.helper.rollback, action_id)
        except Exception as exc:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_FAILED", f"Rollback helper call failed: {type(exc).__name__}.")
        if outcome.operation_id != action_id or not outcome.verified or outcome.remaining_rule_names or not outcome.evidence_digest_sha256:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_UNVERIFIED", outcome.reason or "Owned rule removal was not confirmed by readback.")
        proof = EvidenceReference(
            evidence_id=f"firewall-rollback-{action_id.hex}", kind=EvidenceKind.ROLLBACK_READBACK,
            provider_id=self.provider_id, digest_sha256=outcome.evidence_digest_sha256, recorded_at=outcome.completed_at,
        )
        rolled_back = action.model_copy(update={
            "state": EnforcementState.ROLLED_BACK,
            "rollback_started_at": rollback_started,
            "rollback_verified_at": outcome.completed_at,
            "rollback_evidence": (proof,),
        })
        try:
            self.audit_store.append_event("LOCAL_FIREWALL_ACTION", approval.administrator_user_id, self.client_ip, {"action": rolled_back.model_dump(mode="json")})
        except Exception:
            return self._result(EnforcementState.UNVERIFIED, "ROLLBACK_AUDIT_FAILED", "Rollback readback succeeded but durable result logging failed.")
        return WindowsFirewallOperationResult(state=EnforcementState.ROLLED_BACK, code="ROLLED_BACK", message="SentinelAI-owned rules were removed and rollback readback verified.", action=rolled_back, evidence=(proof,))

    def health_status(self) -> ProviderHealth:
        capability = self.discover_capability()
        return ProviderHealth(
            provider_id=self.provider_id,
            status=capability.status,
            checked_at=datetime.now(timezone.utc),
            reason=capability.reason,
        )

    async def retrieve_evidence(self, action_id: UUID) -> EvidenceBundle:
        stored = self.audit_store.load_action(action_id)
        if not stored:
            return EvidenceBundle(provider_id=self.provider_id, action_id=action_id, state=EnforcementState.NOT_CONFIGURED, reason="No durable evidence record exists for this operation.")
        try:
            action = EnforcementAction.model_validate(stored)
        except Exception:
            return EvidenceBundle(provider_id=self.provider_id, action_id=action_id, state=EnforcementState.FAILED, reason="Stored action evidence is invalid.")
        return EvidenceBundle(
            provider_id=self.provider_id,
            action_id=action_id,
            state=action.state,
            references=action.verification_evidence + action.rollback_evidence,
        )

    @staticmethod
    def _result(
        state: EnforcementState,
        code: str,
        message: str,
        *,
        helper_reason: str | None = None,
    ) -> WindowsFirewallOperationResult:
        return WindowsFirewallOperationResult(state=state, code=code, message=message, helper_reason=helper_reason)


# Explicit name for callers that use the provider capability description.
WindowsLocalFirewallEnforcer = WindowsLocalHostEnforcer
