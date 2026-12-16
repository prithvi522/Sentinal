import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect

from app.api.deps import get_current_user
from app.models.user import User
from app.services.websocket_manager import ws_manager
from app.services.unidirectional.engine import traffic_engine
from app.services.websocket_tickets import (
    WEBSOCKET_TICKET_TTL_SECONDS,
    active_user_roles,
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
    if not is_allowed_browser_origin(websocket.headers.get("origin")):
        await websocket.close(code=1008, reason="Origin is not allowed")
        return
    user_id = websocket_ticket_store.consume(websocket.query_params.get("ticket"))
    roles = await asyncio.to_thread(active_user_roles, [user_id] if user_id is not None else [])
    if user_id is None or user_id not in roles:
        await websocket.close(code=1008, reason="Authentication ticket is invalid or expired")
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
    await traffic_engine.ws.connect(websocket)
    try:
        await websocket.send_json({"channel": "unidirectional_update", "payload": traffic_engine.overview()})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        traffic_engine.ws.disconnect(websocket)
