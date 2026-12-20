"""Signed, short-lived proof of a durable Phase 3 claim and watchdog lease.

Issuance and verification are deliberately not wired into FastAPI or Windows
IPC in this phase. The interfaces make the required trust boundary explicit.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import Field, model_validator

from app.services.enforcement.contracts import StrictContract
from app.services.enforcement.lease_handoff import (
    LeaseHandoffBinding,
    WatchdogLeaseAcknowledgement,
)

AUTHORIZATION_PROOF_VERSION = 1
MAX_AUTHORIZATION_PROOF_SECONDS = 30
_PROOF_DOMAIN = b"SentinelAI.HelperAuthorization.v1\x00"


class AuthorizationPurpose(str, Enum):
    APPLY = "APPLY"


class HelperAuthorizationProof(StrictContract):
    proof_version: int = Field(ge=AUTHORIZATION_PROOF_VERSION, le=AUTHORIZATION_PROOF_VERSION)
    approval_status: Literal["CLAIMED"]
    request_id: UUID
    purpose: AuthorizationPurpose
    issued_at: datetime
    expires_at: datetime
    binding: LeaseHandoffBinding
    watchdog_acknowledgement: WatchdogLeaseAcknowledgement
    proof_mac: str = Field(pattern=r"^[a-fA-F0-9]{64}$")

    @model_validator(mode="after")
    def validate_proof(self) -> "HelperAuthorizationProof":
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("authorization proof timestamps must include a timezone")
        lifetime = (self.expires_at - self.issued_at).total_seconds()
        if lifetime <= 0 or lifetime > MAX_AUTHORIZATION_PROOF_SECONDS:
            raise ValueError("authorization proof lifetime is outside the allowed bound")
        if self.expires_at > self.binding.approval_expires_at or self.expires_at > self.binding.rollback_deadline:
            raise ValueError("authorization proof cannot outlive approval or watchdog lease")
        ack = self.watchdog_acknowledgement
        if (
            ack.handoff_id != self.binding.handoff_id
            or ack.operation_id != self.binding.operation_id
            or ack.idempotency_request_id != self.binding.idempotency_request_id
            or ack.binding_digest_sha256.casefold() != self.binding.binding_digest_sha256.casefold()
        ):
            raise ValueError("authorization proof contains an acknowledgement for a different lease")
        return self


class AuthorizationProofKeyProvider(Protocol):
    """Separately provisioned key seam; no production provider is included."""

    def get_key(self) -> bytes: ...


class AuthorizationProofMac:
    def __init__(self, key_provider: AuthorizationProofKeyProvider):
        self.key_provider = key_provider

    @staticmethod
    def _canonical(values: dict[str, Any]) -> bytes:
        unsigned = {key: value for key, value in values.items() if key != "proof_mac"}
        return _PROOF_DOMAIN + json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("utf-8")

    def sign(self, values: dict[str, Any]) -> str:
        normalized = HelperAuthorizationProof.model_validate({**values, "proof_mac": "0" * 64}).model_dump(mode="json")
        return hmac.new(self._key(), self._canonical(normalized), hashlib.sha256).hexdigest()

    def verify(self, proof: HelperAuthorizationProof) -> bool:
        values = proof.model_dump(mode="json")
        expected = hmac.new(self._key(), self._canonical(values), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, proof.proof_mac)

    def _key(self) -> bytes:
        key = self.key_provider.get_key()
        if not isinstance(key, bytes) or len(key) < 32:
            raise RuntimeError("authorization proof key is unavailable")
        return key


class AuthorizationProofSource(Protocol):
    def claim_helper_authorization(self, approval_id: UUID, request_id: UUID, now: datetime) -> dict[str, Any]: ...


class WatchdogAcknowledgementVerifier(Protocol):
    def verify_lease_acknowledgement(
        self, binding: LeaseHandoffBinding, acknowledgement_digest_sha256: str, watchdog_store_id: UUID,
    ) -> bool: ...

    def begin_apply(self, binding: LeaseHandoffBinding, acknowledgement: WatchdogLeaseAcknowledgement) -> bool: ...


class AuthorizationProofIssuer:
    """Issue proof only after the application store returns a claimed, acked binding."""

    def __init__(self, source: AuthorizationProofSource, key_provider: AuthorizationProofKeyProvider):
        self.source = source
        self.mac = AuthorizationProofMac(key_provider)

    def issue(self, approval_id: UUID, request_id: UUID, now: datetime) -> HelperAuthorizationProof:
        if now.tzinfo is None:
            raise ValueError("authorization proof issuance time must be timezone-aware")
        result = self.source.claim_helper_authorization(approval_id, request_id, now)
        binding = LeaseHandoffBinding.model_validate(result["binding"])
        acknowledgement = WatchdogLeaseAcknowledgement.model_validate(result["acknowledgement"])
        expiry = min(
            now.astimezone(timezone.utc) + timedelta(seconds=MAX_AUTHORIZATION_PROOF_SECONDS),
            binding.approval_expires_at.astimezone(timezone.utc),
            binding.rollback_deadline.astimezone(timezone.utc),
        )
        values = {
            "proof_version": AUTHORIZATION_PROOF_VERSION,
            "approval_status": "CLAIMED",
            "request_id": request_id,
            "purpose": AuthorizationPurpose.APPLY,
            "issued_at": now.astimezone(timezone.utc),
            "expires_at": expiry,
            "binding": binding,
            "watchdog_acknowledgement": acknowledgement,
            "proof_mac": "0" * 64,
        }
        values["proof_mac"] = self.mac.sign(values)
        return HelperAuthorizationProof.model_validate(values)


class AuthorizationProofVerifier:
    """Verify signed claims and the actual local watchdog receipt before dispatch."""

    def __init__(self, key_provider: AuthorizationProofKeyProvider, watchdog: WatchdogAcknowledgementVerifier):
        self.mac = AuthorizationProofMac(key_provider)
        self.watchdog = watchdog

    def verify(
        self, proof: HelperAuthorizationProof, *, request_id: UUID, operation_id: UUID,
        policy_digest_sha256: str, target_host_identity: str, now: datetime,
    ) -> bool:
        try:
            if now.tzinfo is None or not self.mac.verify(proof):
                return False
            current = now.astimezone(timezone.utc)
            if (
                proof.request_id != request_id
                or proof.binding.operation_id != operation_id
                or proof.binding.policy_digest_sha256.casefold() != policy_digest_sha256.casefold()
                or proof.binding.target_host_identity != target_host_identity
                or proof.purpose != AuthorizationPurpose.APPLY
                or proof.issued_at.astimezone(timezone.utc) > current
                or proof.expires_at.astimezone(timezone.utc) <= current
            ):
                return False
            ack = proof.watchdog_acknowledgement
            return self.watchdog.verify_lease_acknowledgement(
                proof.binding, ack.acknowledgement_digest_sha256, ack.watchdog_store_id,
            )
        except Exception:
            return False

    def begin_apply(self, proof: HelperAuthorizationProof) -> bool:
        """Persist APPLYING before dispatcher can invoke any operation adapter."""
        try:
            return self.watchdog.begin_apply(proof.binding, proof.watchdog_acknowledgement)
        except Exception:
            return False

