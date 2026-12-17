"""Administrator-controlled, isolated demonstrations for SIH26145 Features 1–13."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from app.api.deps import get_current_user, require_role
from app.models.user import User
from app.services.feature_demo_center import (
    DemoJobConflict,
    DemoJobNotFound,
    feature_demo_coordinator,
)


router = APIRouter()
require_admin = require_role({"admin"})


class StartDemoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feature_number: StrictInt | None = Field(default=None, ge=1, le=13)


@router.get("/state")
async def demo_state(_: User = Depends(get_current_user)):
    return feature_demo_coordinator.state()


@router.post("/runs", status_code=status.HTTP_202_ACCEPTED)
async def start_demo(payload: StartDemoRequest, user: User = Depends(require_admin)):
    try:
        return await feature_demo_coordinator.start(
            feature_number=payload.feature_number, requested_by=user.email,
        )
    except DemoJobConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/runs/{job_id}")
async def get_demo_run(job_id: str, _: User = Depends(get_current_user)):
    try:
        return await feature_demo_coordinator.get_job(job_id)
    except DemoJobNotFound as exc:
        raise HTTPException(status_code=404, detail="Demonstration run not found") from exc


@router.post("/runs/{job_id}/cancel")
async def cancel_demo_run(job_id: str, _: User = Depends(require_admin)):
    try:
        return await feature_demo_coordinator.cancel(job_id)
    except DemoJobNotFound as exc:
        raise HTTPException(status_code=404, detail="Demonstration run not found") from exc


@router.delete("/results")
async def clear_demo_results(_: User = Depends(require_admin)):
    try:
        return await feature_demo_coordinator.clear()
    except DemoJobConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
