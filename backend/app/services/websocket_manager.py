import asyncio

from fastapi import WebSocket

from app.services.websocket_tickets import active_user_roles


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self._user_ids: dict[WebSocket, int] = {}

    async def connect(self, websocket: WebSocket, user_id: int | None = None) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        if user_id is not None:
            self._user_ids[websocket] = int(user_id)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        self._user_ids.pop(websocket, None)

    async def broadcast_json(self, message: dict) -> None:
        connections = [(connection, self._user_ids.get(connection)) for connection in list(self.active_connections)]
        user_ids = [user_id for _, user_id in connections if user_id is not None]
        roles = await asyncio.to_thread(active_user_roles, user_ids)
        disconnected = []
        for connection, user_id in connections:
            if user_id is None or user_id not in roles:
                continue
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn)

    async def broadcast_json_to_roles(self, message: dict, allowed_roles: set[str]) -> None:
        """Broadcast a scoped event only to connections whose active DB role is allowed."""
        connections = [(connection, self._user_ids.get(connection)) for connection in list(self.active_connections)]
        user_ids = [user_id for _, user_id in connections if user_id is not None]
        roles = await asyncio.to_thread(active_user_roles, user_ids)
        disconnected = []
        for connection, user_id in connections:
            if user_id is None or roles.get(user_id) not in allowed_roles:
                continue
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        for connection in disconnected:
            self.disconnect(connection)


ws_manager = ConnectionManager()
