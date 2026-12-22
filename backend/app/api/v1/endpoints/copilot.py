from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.security import CopilotCapabilityRunRequest, CopilotChatRequest
from app.services.copilot_capabilities import capability_registry, execute_capability
from app.services.copilot_chat import SecurityCopilot


router = APIRouter()


@router.post("/chat")
async def copilot_chat(payload: CopilotChatRequest, _: User = Depends(get_current_user)):
    history = [item.model_dump() for item in payload.history] if payload.history else None
    return await SecurityCopilot.respond(payload.message, payload.context, history, payload.provider)


@router.get("/capabilities")
def list_capabilities(_: User = Depends(get_current_user)):
    return capability_registry()


@router.post("/capabilities/run")
def run_capability(
    payload: CopilotCapabilityRunRequest,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return execute_capability(
            db, payload.capability_id, subject_value=payload.subject_value, filters=payload.filters,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
