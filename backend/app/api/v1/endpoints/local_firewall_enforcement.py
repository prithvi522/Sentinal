"""Administrator-only local Windows firewall readiness and approval API."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.db.session import get_db
from app.models.user import User
from app.services.enforcement.audit import SQLAlchemyEnforcementAuditStore
from app.services.enforcement.contracts import EnforcementState, EnforcementTarget, ExplicitApproval, TargetType
from app.services.enforcement.local_firewall_helper import UnavailableLocalFirewallHelper
from app.services.enforcement.windows_firewall import WindowsLocalFirewallEnforcer, WindowsLocalFirewallPolicy

router = APIRouter()
administrator = require_role({"admin"})


class ApplyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    preview_id: UUID
    confirmation: Literal["APPLY LOCAL FIREWALL RULES"]


class RollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    confirmation: Literal["ROLL BACK LOCAL FIREWALL RULES"]


def get_local_firewall_provider(request: Request, db: Session = Depends(get_db)) -> WindowsLocalFirewallEnforcer:
    client_ip = request.client.host if request.client else "unknown"
    return WindowsLocalFirewallEnforcer(
        helper=UnavailableLocalFirewallHelper(),
        audit_store=SQLAlchemyEnforcementAuditStore(db),
        client_ip=client_ip,
    )


def _response(result, ready_codes: set[str] | None = None) -> JSONResponse:
    code = 200 if result.code in (ready_codes or set()) else 503
    if result.state in {EnforcementState.FAILED, EnforcementState.EXPIRED, EnforcementState.UNVERIFIED}:
        code = 409
    return JSONResponse(status_code=code, content=result.model_dump(mode="json"))


@router.get("/status")
def local_firewall_status(
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    capability = provider.discover_capability()
    helper = provider._helper_status()
    return {
        "provider_id": provider.provider_id,
        "target_type": provider.target_type.value,
        "capability": capability.model_dump(mode="json"),
        "helper_protocol_version": helper.protocol_version,
        "helper_authenticated": helper.authenticated,
        "defender_firewall_available": helper.defender_firewall_available if helper.authenticated else None,
        "profiles": [profile.model_dump(mode="json") for profile in helper.profiles] if helper.authenticated else [],
        "approved_interface_aliases": helper.approved_interface_aliases if helper.authenticated else [],
        "capture_interface_aliases": helper.capture_interface_aliases if helper.authenticated else [],
        "recovery_path_verified": helper.recovery_path_verified if helper.authenticated else False,
        "independent_rollback_ready": helper.rollback_service_ready if helper.authenticated else False,
        "mode": "AVAILABLE" if capability.status.value == "AVAILABLE" else "PREVIEW_ONLY_OR_UNAVAILABLE",
    }


@router.post("/validate")
def validate_local_firewall_policy(
    policy: WindowsLocalFirewallPolicy,
    _: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    helper = provider._helper_status()
    target = EnforcementTarget(
        target_id=helper.local_target_id or policy.target_id,
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id=provider.provider_id,
        display_name="Local SentinelAI host",
    )
    result = provider.validate_policy(target, policy)
    return {
        "valid": result.valid,
        "issues": [issue.model_dump(mode="json") for issue in result.issues],
        "operational": provider.discover_capability().status.value == "AVAILABLE",
        "helper_available": helper.authenticated,
    }


@router.post("/preview")
async def preview_local_firewall_policy(
    policy: WindowsLocalFirewallPolicy,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    helper = provider._helper_status()
    if not helper.local_target_id:
        return JSONResponse(status_code=503, content={
            "state": EnforcementState.NOT_CONFIGURED.value,
            "code": "HELPER_UNAVAILABLE",
            "message": helper.reason or "No helper-reported local host identity is available.",
        })
    target = EnforcementTarget(
        target_id=helper.local_target_id,
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id=provider.provider_id,
        display_name="Local SentinelAI host",
    )
    peer = request.client.host if request.client else None
    result = await provider.preview_for_request(target, policy, peer)
    if result.windows_preview is not None:
        try:
            provider.audit_store.save_preview(
                result.windows_preview.preview_id, user.id, peer or "unknown",
                result.windows_preview.model_dump(mode="json"),
            )
        except Exception:
            return JSONResponse(status_code=503, content={
                "state": EnforcementState.NOT_CONFIGURED.value,
                "code": "PREVIEW_AUDIT_FAILED",
                "message": "The read-only preview could not be durably recorded; it cannot be approved.",
            })
    return _response(result, {"PREVIEW_READY"})


@router.post("/apply")
async def apply_local_firewall_policy(
    payload: ApplyRequest,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    raw_preview = provider.audit_store.load_preview(payload.preview_id)
    if not raw_preview:
        return JSONResponse(status_code=404, content={"detail": "Preview not found or expired."})
    from app.services.enforcement.windows_firewall import WindowsFirewallPreview, canonical_sha256

    try:
        preview = WindowsFirewallPreview.model_validate(raw_preview)
    except Exception:
        return JSONResponse(status_code=409, content={"detail": "Persisted preview is invalid."})
    now = datetime.now(timezone.utc)
    approval = ExplicitApproval(
        approval_id=uuid4(),
        administrator_user_id=user.id,
        preview_id=preview.preview_id,
        preview_digest_sha256=canonical_sha256(preview.model_dump(mode="json")),
        policy_digest_sha256=preview.policy_digest_sha256,
        target_id=preview.target.target_id,
        approved_at=now,
        expires_at=min(preview.expires_at, now + timedelta(seconds=30)),
        confirmation_reference=payload.confirmation,
    )
    peer = request.client.host if request.client else "unknown"
    try:
        provider.audit_store.append_event("LOCAL_FIREWALL_APPROVAL", user.id, peer, {
            "approval_id": str(approval.approval_id),
            "preview_id": str(approval.preview_id),
            "policy_id": preview.policy.policy_id,
            "policy_digest_sha256": preview.policy_digest_sha256,
            "target_id": preview.target.target_id,
        })
    except Exception:
        return JSONResponse(status_code=503, content={"detail": "Approval audit persistence failed; no firewall change was attempted."})
    result = await provider.request_enforcement(preview, approval)
    return _response(result, {"ACTIVE_VERIFIED", "ROLLED_BACK"})


@router.post("/verify/{action_id}")
async def verify_local_firewall_action(
    action_id: UUID,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    result = await provider.verify(action_id)
    if result.evidence:
        try:
            request_ip = request.client.host if request.client else "unknown"
            provider.audit_store.append_event(
                "LOCAL_FIREWALL_VERIFICATION",
                user.id,
                request_ip,
                {
                    "action_id": str(action_id),
                    "state": result.state.value,
                    "evidence": [item.model_dump(mode="json") for item in result.evidence],
                },
            )
        except Exception:
            return JSONResponse(status_code=503, content={
                "state": EnforcementState.UNVERIFIED.value,
                "code": "VERIFICATION_AUDIT_FAILED",
                "message": "Readback evidence could not be persisted; verification is not reported as complete.",
            })
    return _response(result, {"READBACK_AVAILABLE"})


@router.post("/rollback/{action_id}")
async def rollback_local_firewall_action(
    action_id: UUID,
    payload: RollbackRequest,
    request: Request,
    user: User = Depends(administrator),
    provider: WindowsLocalFirewallEnforcer = Depends(get_local_firewall_provider),
):
    raw_action = provider.audit_store.load_action(action_id)
    if not raw_action:
        return JSONResponse(status_code=404, content={"detail": "Enforcement action not found."})
    from app.services.enforcement.contracts import EnforcementAction
    from app.services.enforcement.windows_firewall import WindowsFirewallPreview, canonical_sha256

    try:
        action = EnforcementAction.model_validate(raw_action)
        raw_preview = provider.audit_store.load_preview(action.preview_id) if action.preview_id else None
        preview = WindowsFirewallPreview.model_validate(raw_preview) if raw_preview else None
    except Exception:
        action = None
        preview = None
    if preview is None or action is None:
        return JSONResponse(status_code=409, content={"detail": "A valid durable preview is required for rollback authorization."})
    now = datetime.now(timezone.utc)
    approval = ExplicitApproval(
        approval_id=uuid4(),
        administrator_user_id=user.id,
        preview_id=preview.preview_id,
        preview_digest_sha256=canonical_sha256(preview.model_dump(mode="json")),
        policy_digest_sha256=preview.policy_digest_sha256,
        target_id=action.target.target_id,
        approved_at=now,
        expires_at=now + timedelta(seconds=30),
        confirmation_reference=payload.confirmation,
    )
    result = await provider.rollback(action_id, approval)
    return _response(result, {"ROLLED_BACK"})
