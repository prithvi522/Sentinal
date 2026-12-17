"""Short-lived, single-use authentication tickets for browser WebSocket upgrades."""
from __future__ import annotations

import asyncio
import secrets
import threading
import time
from urllib.parse import urlsplit

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.user import User


WEBSOCKET_TICKET_TTL_SECONDS = 30


class WebSocketTicketStore:
    def __init__(self, ttl_seconds: int = WEBSOCKET_TICKET_TTL_SECONDS) -> None:
        self._ttl_seconds = ttl_seconds
        self._tickets: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def issue(self, user_id: int) -> str:
        now = time.monotonic()
        ticket = secrets.token_urlsafe(32)
        with self._lock:
            self._tickets = {
                key: value for key, value in self._tickets.items()
                if value[1] > now
            }
            self._tickets[ticket] = (int(user_id), now + self._ttl_seconds)
        return ticket

    def consume(self, ticket: str | None) -> int | None:
        if not ticket:
            return None
        with self._lock:
            stored = self._tickets.pop(ticket, None)
        if stored is None or stored[1] <= time.monotonic():
            return None
        return stored[0]

    def clear(self) -> None:
        with self._lock:
            self._tickets.clear()


websocket_ticket_store = WebSocketTicketStore()


def is_allowed_browser_origin(origin: str | None) -> bool:
    if not origin:
        return False
    normalized = origin.rstrip("/")
    if normalized == settings.frontend_origin.rstrip("/"):
        return True
    if settings.environment != "development":
        return False
    try:
        parsed = urlsplit(normalized)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or parsed.path or parsed.query or parsed.fragment:
        return False
    if parsed.hostname in {"localhost", "127.0.0.1"}:
        return port is None or 1 <= port <= 65535
    # These are the existing development origins already permitted by main.py.
    return normalized in {"http://192.168.31.40:5173", "http://192.168.31.40:5174"}


def active_user_exists(user_id: int) -> bool:
    db = SessionLocal()
    try:
        return db.query(User.id).filter(User.id == user_id, User.is_active.is_(True)).first() is not None
    finally:
        db.close()


def active_user_roles(user_ids: list[int]) -> dict[int, str]:
    """Resolve currently active roles from the database for scoped broadcasts."""
    if not user_ids:
        return {}
    db = SessionLocal()
    try:
        return {int(user_id): str(role) for user_id, role in db.query(User.id, User.role).filter(
            User.id.in_(set(user_ids)), User.is_active.is_(True),
        ).all()}
    finally:
        db.close()


async def accept_ticketed_websocket(websocket, allowed_roles: set[str]) -> int | None:
    """Accept a browser socket only after single-use ticket and active DB-role checks."""
    if not is_allowed_browser_origin(websocket.headers.get("origin")):
        await websocket.close(code=1008, reason="Origin is not allowed")
        return None
    user_id = websocket_ticket_store.consume(websocket.query_params.get("ticket"))
    roles = await asyncio.to_thread(active_user_roles, [user_id] if user_id is not None else [])
    if user_id is None or roles.get(user_id) not in allowed_roles:
        await websocket.close(code=1008, reason="Authentication ticket is invalid or expired")
        return None
    return user_id
