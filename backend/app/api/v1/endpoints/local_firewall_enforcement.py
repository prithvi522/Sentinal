"""Administrator-only persistence API for the non-operational Phase 3 boundary."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.db.session import SessionLocal
from app.models.user import User
from app.services.enforcement.audit import (
    ApprovalClaim,
    ApprovalPersistenceError,
    ApprovalRejected,
    SQLAlchemyEnforcementAuditStore,
    UnsupportedDatabaseAtomicity,
)
from app.services.enforcement.contracts import EnforcementState, EnforcementTarget, TargetType
from app.services.enforcement.local_firewall_helper import HELPER_PROTOCOL_VERSION, UnavailableLocalFirewallHelper
from app.services.enforcement.windows_firewall import WindowsLocalFirewallEnforcer, WindowsLocalFirewallPolicy

router = APIRouter()
administrator = require_role({"admin"})
PHASE3_GUARD = (
    "Phase 3 persists approvals and requests only. It does not call a Windows helper, "
    "inspect Windows Firewall, apply rules, verify host state, or schedule rollback."
)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    preview_id: UUID
    request_id: UUID
    confirmation: Literal["APPROVE LOCAL FIREWALL REQUEST"]


class ApplyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    approval_id: UUID
    claim_request_id: UUID
    confirmation: Literal["SUBMIT APPROVED LOCAL FIREWALL REQUEST"]


class CancellationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    reason: str


def get_local_firewall_provider(request: Request):
    """Use an isolated request session; no configured helper transport exists."""
    client_ip = request.client.host if request.client else "unknown"
    db: Session = SessionLocal()
    try:
        yield WindowsLocalFirewallEnforcer(
            helper=UnavailableLocalFirewallHelper(),
            audit_store=SQLAlchemyEnforcementAuditStore(db),
            client_ip=client_ip,
        )
    finally:
        db.close()


def _error(status: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"code": code, "detail": detail})


@router.get("/status")
def local_firewall_status(
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    capability = provider.discover_capability()
    return {
        "provider_id": provider.provider_id,
        "target_type": provider.target_type.value,
        "capability": capability.model_dump(mode="json"),
        "helper_protocol_version": HELPER_PROTOCOL_VERSION,
        "helper_status": "NOT_CONFIGURED",
        "helper_authenticated": None,
        "defender_firewall_available": None,
        "profiles": [],
        "approved_interface_aliases": [],
        "capture_interface_aliases": [],
        "recovery_path_verified": None,
        "independent_rollback_ready": False,
        "operational_guard": True,
        "mode": "PERSISTENCE_ONLY",
        "message": PHASE3_GUARD,
    }


@router.post("/validate")
def validate_local_firewall_policy(
    policy: WindowsLocalFirewallPolicy,
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    target = EnforcementTarget(
        target_id=policy.target_id,
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id=provider.provider_id,
        display_name="Local host identity not verified in Phase 3",
    )
    result = provider.validate_policy(target, policy)
    return {
        "valid": result.valid,
        "issues": [issue.model_dump(mode="json") for issue in result.issues],
        "operational": False,
        "target_identity_verified": False,
        "message": PHASE3_GUARD,
    }


@router.post("/preview")
async def preview_local_firewall_policy(
    policy: WindowsLocalFirewallPolicy,
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    target = EnforcementTarget(
        target_id=policy.target_id,
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id=provider.provider_id,
        display_name="Local host identity not verified in Phase 3",
    )
    result = await provider.preview(target, policy)
    return JSONResponse(status_code=503, content=result.model_dump(mode="json"))


@router.post("/approvals")
def create_local_firewall_approval(
    payload: ApprovalRequest,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    client_ip = request.client.host if request.client else "unknown"
    try:
        approval = provider.audit_store.create_approval(
            preview_id=payload.preview_id,
            request_id=payload.request_id,
            approval_id=uuid4(),
            administrator_user_id=user.id,
            client_ip=client_ip,
            confirmation_reference=payload.confirmation,
        )
    except ApprovalRejected as exc:
        return _error(409, "APPROVAL_REJECTED", str(exc))
    except UnsupportedDatabaseAtomicity as exc:
        return _error(503, "ATOMIC_CLAIMS_UNAVAILABLE", str(exc))
    except ApprovalPersistenceError:
        return _error(503, "APPROVAL_PERSISTENCE_FAILED", "Approval could not be durably committed.")
    if approval.get("status") == "EXPIRED":
        return _error(409, "PREVIEW_EXPIRED", "The preview expired; its state and audit event were persisted.")
    return JSONResponse(status_code=201, content={
        "approval": approval,
        "state": EnforcementState.AWAITING_APPROVAL.value,
        "operational": False,
        "message": "Administrator approval is persisted. This does not execute or schedule enforcement.",
    })


@router.get("/approvals/{approval_id}")
def get_local_firewall_approval(
    approval_id: UUID,
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    try:
        approval = provider.audit_store.get_approval(approval_id)
    except ApprovalPersistenceError:
        return _error(503, "APPROVAL_STORAGE_UNAVAILABLE", "Durable approval storage is unavailable.")
    if approval is None:
        return _error(404, "APPROVAL_NOT_FOUND", "No durable approval record exists for this ID.")
    return {"approval": approval, "operational": False, "message": PHASE3_GUARD}


@router.post("/apply")
@router.post("/request")
def request_local_firewall_enforcement(
    payload: ApplyRequest,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    """Atomically consume approval into a durable REQUESTED record only."""
    try:
        approval = provider.audit_store.get_approval(payload.approval_id)
    except ApprovalPersistenceError:
        return _error(503, "APPROVAL_STORAGE_UNAVAILABLE", "Durable approval storage is unavailable.")
    if approval is None:
        return _error(404, "APPROVAL_NOT_FOUND", "No durable approval record exists for this ID.")
    operation_id = UUID(approval["operation_id"])
    client_ip = request.client.host if request.client else "unknown"
    claim = ApprovalClaim(
        approval_id=payload.approval_id,
        requesting_admin_user_id=user.id,
        operation_id=operation_id,
        policy_digest_sha256=approval["policy_digest_sha256"],
        preview_digest_sha256=approval["preview_digest_sha256"],
        target_host_identity=approval["target_host_identity"],
        target_scope_id=approval["target_scope_id"],
        claim_request_id=payload.claim_request_id,
        claimed_at=datetime.now(timezone.utc),
        client_address=client_ip,
    )
    try:
        outcome = provider.audit_store.claim_approval(claim)
    except UnsupportedDatabaseAtomicity as exc:
        return _error(503, "ATOMIC_CLAIMS_UNAVAILABLE", str(exc))
    except ApprovalPersistenceError:
        return _error(503, "CLAIM_PERSISTENCE_FAILED", "Approval claim could not be committed; no enforcement request was accepted.")
    if not outcome.claimed and not outcome.duplicate:
        return _error(409, "APPROVAL_CLAIM_REJECTED", outcome.reason or "Approval could not be claimed.")
    if outcome.operation is None:
        return _error(409, "APPROVAL_CLAIM_REJECTED", outcome.reason or "Approval could not be claimed.")
    status = 200 if outcome.duplicate else 202
    try:
        saved_approval = provider.audit_store.get_approval(payload.approval_id)
    except ApprovalPersistenceError:
        return _error(503, "APPROVAL_STORAGE_UNAVAILABLE", "The request was persisted, but its approval state could not be read back.")
    return JSONResponse(status_code=status, content={
        "approval": saved_approval,
        "operation": outcome.operation,
        "state": outcome.operation["state"],
        "duplicate": outcome.duplicate,
        "claimed": outcome.claimed,
        "operational": False,
        "message": PHASE3_GUARD,
    })


@router.post("/approvals/{approval_id}/cancel")
def cancel_local_firewall_approval(
    approval_id: UUID,
    payload: CancellationRequest,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    client_ip = request.client.host if request.client else "unknown"
    try:
        cancelled = provider.audit_store.cancel_approval(approval_id, user.id, payload.reason, client_ip)
    except ValueError as exc:
        return _error(422, "INVALID_CANCELLATION", str(exc))
    except ApprovalPersistenceError:
        return _error(503, "CANCELLATION_PERSISTENCE_FAILED", "Approval cancellation could not be committed.")
    if not cancelled:
        return _error(409, "APPROVAL_NOT_CANCELLABLE", "Approval is absent, already consumed, or belongs to another administrator.")
    try:
        saved_approval = provider.audit_store.get_approval(approval_id)
    except ApprovalPersistenceError:
        return _error(503, "APPROVAL_STORAGE_UNAVAILABLE", "Cancellation was persisted, but approval state could not be read back.")
    return {"approval": saved_approval, "cancelled": True, "operational": False}


@router.get("/operations/{operation_id}")
def get_local_firewall_operation(
    operation_id: UUID,
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    try:
        operation = provider.audit_store.get_operation(operation_id)
    except ApprovalPersistenceError:
        return _error(503, "OPERATION_STORAGE_UNAVAILABLE", "Durable operation storage is unavailable.")
    if operation is None:
        return _error(404, "OPERATION_NOT_FOUND", "No durable operation record exists for this ID.")
    return {"operation": operation, "operational": False, "message": PHASE3_GUARD}


@router.post("/verify/{action_id}")
def verify_local_firewall_action(action_id: UUID, _: User = Depends(administrator)):
    return _error(503, "PHASE3_VERIFICATION_DISABLED", PHASE3_GUARD)


@router.post("/rollback/{action_id}")
def rollback_local_firewall_action(
    action_id: UUID,
    payload: dict,
    _: User = Depends(administrator),
):
    return _error(503, "PHASE3_ROLLBACK_DISABLED", PHASE3_GUARD)
