from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect

from app.api.deps import get_current_user
from app.models.user import User
from app.services.websocket_manager import ws_manager
from app.services.unidirectional.engine import traffic_engine
from app.services.websocket_tickets import (
    WEBSOCKET_TICKET_TTL_SECONDS,
    accept_ticketed_websocket,
    is_allowed_browser_origin,
    websocket_ticket_store,
)


router = APIRouter()


@router.post("/ticket")
def create_alert_websocket_ticket(
    request: Request,
    user: User = Depends(get_current_user),
):
    if not is_allowed_browser_origin(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="WebSocket ticket origin is not allowed")
    ticket = websocket_ticket_store.issue(user.id)
    return {"ticket": ticket, "expires_in_seconds": WEBSOCKET_TICKET_TTL_SECONDS}


@router.websocket("/alerts")
async def alerts_socket(websocket: WebSocket):
    user_id = await accept_ticketed_websocket(websocket, {"admin", "analyst"})
    if user_id is None:
        return

    await ws_manager.connect(websocket, user_id=user_id)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(websocket)


@router.websocket("/unidirectional")
async def unidirectional_socket(websocket: WebSocket):
    # This stream includes explicit demo state and is used only by the admin capture workspace.
    user_id = await accept_ticketed_websocket(websocket, {"admin"})
    if user_id is None:
        return
    await traffic_engine.ws.connect(websocket, user_id=user_id)
    try:
        await websocket.send_json({"channel": "unidirectional_update", "payload": traffic_engine.overview()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        traffic_engine.ws.disconnect(websocket)
