import logging
from fastapi import WebSocket
from typing import Dict, List

logger = logging.getLogger(__name__)

class ConnectionManager:
    """
    Manages active WebSocket connections for real-time SOC updates.
    Allows broadcasting alerts to all connected security analysts.
    """
    def __init__(self):
        # Maps user_id to their active websocket connection
        self.active_connections: Dict[str, WebSocket] = {}

    async def connect(self, user_id: str, websocket: WebSocket):
        await websocket.accept()
        self.active_connections[user_id] = websocket
        logger.info(f"User {user_id} connected to SOC WebSocket. Total active: {len(self.active_connections)}")

    def disconnect(self, user_id: str):
        if user_id in self.active_connections:
            del self.active_connections[user_id]
            logger.info(f"User {user_id} disconnected. Total active: {len(self.active_connections)}")

    async def send_personal_message(self, message: dict, user_id: str):
        """Send a message to a specific analyst."""
        websocket = self.active_connections.get(user_id)
        if websocket:
            await websocket.send_json(message)

    async def broadcast(self, message: dict):
        """Broadcast a security alert to all connected analysts."""
        if not self.active_connections:
            return

        logger.info(f"Broadcasting alert to {len(self.active_connections)} analysts")
        for user_id, connection in self.active_connections.items():
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.error(f"Failed to send broadcast to {user_id}: {e}")

# Global instance for the app
manager = ConnectionManager()
