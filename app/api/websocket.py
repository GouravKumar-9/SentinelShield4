"""
SentinelShield3
WebSocket Real-Time Alert Streaming

Provides authenticated WebSocket connections for live alert,
event, and system metric streaming.

Author: Gourav Kumar
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from jose import JWTError, jwt

from app.config.settings import settings
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)

ws_router = APIRouter(prefix="/ws", tags=["WebSocket"])


# ---------------------------------------------------------------------------
# Connection Manager
# ---------------------------------------------------------------------------

class ConnectionManager:
    """
    Manages active WebSocket connections grouped by room.

    Rooms:
        alerts   — real-time alert broadcasts
        events   — raw security events
        system   — CPU/memory/disk metrics
    """

    def __init__(self) -> None:
        # room → list of WebSocket connections
        self._rooms: dict[str, list[WebSocket]] = {
            "alerts": [],
            "events": [],
            "system": [],
        }

    async def connect(self, room: str, ws: WebSocket) -> None:
        await ws.accept()
        self._rooms.setdefault(room, []).append(ws)
        logger.debug("WebSocket connected to room '%s'. Total: %d", room, len(self._rooms[room]))

    def disconnect(self, room: str, ws: WebSocket) -> None:
        connections = self._rooms.get(room, [])
        if ws in connections:
            connections.remove(ws)
        logger.debug("WebSocket disconnected from room '%s'. Total: %d", room, len(connections))

    async def broadcast(self, room: str, data: Any) -> None:
        """Send a JSON message to all connections in a room."""
        message = json.dumps(data, default=str)
        dead: list[WebSocket] = []

        for ws in list(self._rooms.get(room, [])):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)

        for ws in dead:
            self.disconnect(room, ws)

    def room_size(self, room: str) -> int:
        return len(self._rooms.get(room, []))


manager = ConnectionManager()


# ---------------------------------------------------------------------------
# Token verification
# ---------------------------------------------------------------------------

def _verify_ws_token(token: str) -> bool:
    """Return True if the token is a valid access token."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        return payload.get("type") == "access"
    except JWTError:
        return False


# ---------------------------------------------------------------------------
# Event Bus → WebSocket bridge
# ---------------------------------------------------------------------------

def _bridge_alert(data: Any) -> None:
    """Called by event_bus when an alert is published."""
    asyncio.create_task(_async_broadcast("alerts", data))


def _bridge_event(data: Any) -> None:
    asyncio.create_task(_async_broadcast("events", data))


def _bridge_system(data: Any) -> None:
    asyncio.create_task(_async_broadcast("system", data))


async def _async_broadcast(room: str, data: Any) -> None:
    await manager.broadcast(room, data)


def register_event_bridge() -> None:
    """Subscribe the WebSocket manager to the event bus channels."""
    event_bus.subscribe("alert_created", _bridge_alert)
    event_bus.subscribe("packet_detected", _bridge_event)
    event_bus.subscribe("system_metrics", _bridge_system)
    logger.info("WebSocket event bridge registered.")


# ---------------------------------------------------------------------------
# WebSocket endpoints
# ---------------------------------------------------------------------------

@ws_router.websocket("/alerts")
async def ws_alerts(websocket: WebSocket) -> None:
    """
    Stream real-time security alerts.

    Query params:
        token: JWT access token
    """
    token = websocket.query_params.get("token", "")
    if not _verify_ws_token(token):
        await websocket.close(code=4001)
        return

    await manager.connect("alerts", websocket)
    try:
        # Send connection confirmation
        await websocket.send_json({"type": "connected", "room": "alerts"})

        # Keep connection alive
        while True:
            data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
            # Echo back ping messages
            if data == "ping":
                await websocket.send_text("pong")

    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    finally:
        manager.disconnect("alerts", websocket)


@ws_router.websocket("/events")
async def ws_events(websocket: WebSocket) -> None:
    """Stream raw security events."""
    token = websocket.query_params.get("token", "")
    if not _verify_ws_token(token):
        await websocket.close(code=4001)
        return

    await manager.connect("events", websocket)
    try:
        await websocket.send_json({"type": "connected", "room": "events"})
        while True:
            data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
            if data == "ping":
                await websocket.send_text("pong")
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    finally:
        manager.disconnect("events", websocket)


@ws_router.websocket("/system")
async def ws_system(websocket: WebSocket) -> None:
    """Stream system metrics."""
    token = websocket.query_params.get("token", "")
    if not _verify_ws_token(token):
        await websocket.close(code=4001)
        return

    await manager.connect("system", websocket)
    try:
        await websocket.send_json({"type": "connected", "room": "system"})
        while True:
            data = await asyncio.wait_for(websocket.receive_text(), timeout=60)
            if data == "ping":
                await websocket.send_text("pong")
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass
    finally:
        manager.disconnect("system", websocket)
