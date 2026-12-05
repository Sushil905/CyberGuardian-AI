import logging
import asyncio
from enum import Enum
from typing import Any, Dict

logger = logging.getLogger(__name__)

class NotificationChannel(Enum):
    EMAIL = "email"
    SLACK = "slack"
    WEBHOOK = "webhook"
    IN_APP = "in_app"

class NotificationService:
    """
    Handles sending alerts through various channels.
    In a production environment, this would integrate with SendGrid, Slack API, etc.
    """
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.slack_webhook_url = self.config.get("SLACK_WEBHOOK_URL")
        self.admin_email = self.config.get("ADMIN_EMAIL")

    async def send_notification(self, channel: NotificationChannel, message: str, context: Dict[str, Any] = None):
        """Dispatch notification to the specified channel."""
        logger.info(f"Sending notification via {channel.value}: {message}")

        if channel == NotificationChannel.SLACK:
            await self._send_slack(message, context)
        elif channel == NotificationChannel.EMAIL:
            await self._send_email(message, context)
        elif channel == NotificationChannel.WEBHOOK:
            await self._send_webhook(message, context)
        elif channel == NotificationChannel.IN_APP:
            await self._send_in_app(message, context)

    async def _send_slack(self, message: str, context: Dict[str, Any] = None):
        if not self.slack_webhook_url:
            logger.warning("Slack webhook URL not configured. Skipping.")
            return
        # Mock implementation of slack request
        logger.info(f"[MOCK SLACK] Sending to {self.slack_webhook_url}: {message}")
        await asyncio.sleep(0.1)

    async def _send_email(self, message: str, context: Dict[str, Any] = None):
        if not self.admin_email:
            logger.warning("Admin email not configured. Skipping.")
            return
        # Mock implementation of email sending
        logger.info(f"[MOCK EMAIL] Sending to {self.admin_email}: {message}")
        await asyncio.sleep(0.1)

    async def _send_webhook(self, message: str, context: Dict[str, Any] = None):
        webhook_url = self.config.get("ALERT_WEBHOOK_URL")
        if not webhook_url:
            logger.warning("Webhook URL not configured. Skipping.")
            return
        logger.info(f"[MOCK WEBHOOK] POSTing to {webhook_url}: {message}")
        await asyncio.sleep(0.1)

    async def _send_in_app(self, message: str, context: Dict[str, Any] = None):
        # In-app notifications are usually handled by DB writes or WebSockets
        logger.info(f"[MOCK IN-APP] Notification stored: {message}")
        await asyncio.sleep(0.1)

    async def notify_critical_alert(self, alert_id: str, severity: str, title: str, description: str):
        """Special handler for critical alerts to ensure multi-channel delivery."""
        msg = f"🚨 CRITICAL SECURITY ALERT: {title}\nID: {alert_id}\nSeverity: {severity}\nDesc: {description}"

        tasks = [
            self.send_notification(NotificationChannel.SLACK, msg),
            self.send_notification(NotificationChannel.EMAIL, msg),
            self.send_notification(NotificationChannel.IN_APP, msg)
        ]
        await asyncio.gather(*tasks, return_exceptions=True)
