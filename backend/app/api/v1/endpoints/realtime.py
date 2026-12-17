from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.user import User
from app.services.realtime.manager import live_capture
from app.services.realtime.interface_approvals import interface_approval_sets
from app.services.websocket_tickets import accept_ticketed_websocket

router = APIRouter()
require_live_capture_admin = require_role({"admin"})

class CaptureRequest(BaseModel):
    interface: str

@router.get("/interfaces")
def interfaces(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    approvals = interface_approval_sets(db)
    live_capture.set_approved_interface_ids(approvals["approved"], approvals["deployment"])
    result = live_capture.interfaces(approvals["approved"], approvals["deployment"], include_unapproved=user.role == "admin")
    result["can_manage"] = user.role == "admin"
    return result

@router.get("/overview")
def overview(_: User = Depends(get_current_user), db: Session = Depends(get_db)):
    approvals = interface_approval_sets(db)
    live_capture.set_approved_interface_ids(approvals["approved"], approvals["deployment"])
    return live_capture.overview(approvals["approved"])

@router.post("/start")
async def start(payload: CaptureRequest, user: User = Depends(require_live_capture_admin), db: Session = Depends(get_db)):
    # Keep the legacy route, but use Feature 1's single authenticated pipeline.
    from app.api.v1.endpoints.unidirectional import LiveFeedRequest, live_start
    return await live_start(LiveFeedRequest(interface=payload.interface), user, db)

@router.post("/pause")
async def pause(user: User = Depends(require_live_capture_admin)):
    from app.api.v1.endpoints.unidirectional import live_stop
    return await live_stop(user)

@router.post("/stop")
async def stop(user: User = Depends(require_live_capture_admin)):
    from app.api.v1.endpoints.unidirectional import live_stop
    return await live_stop(user)

@router.websocket("/ws")
async def websocket(websocket: WebSocket):
    user_id = await accept_ticketed_websocket(websocket, {"admin", "analyst"})
    if user_id is None:
        return
    await live_capture.ws.connect(websocket, user_id=user_id)
    try:
        await websocket.send_json({"type": "traffic_update", "payload": live_capture.overview()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        live_capture.ws.disconnect(websocket)
