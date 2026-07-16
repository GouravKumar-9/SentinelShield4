"""
SentinelShield3
Notification Module

Handles sending alerts to external services like Slack.
"""

from __future__ import annotations

import json
import requests

from app.config.settings import settings
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class Notifier:
    """
    Listens to alert events and forwards them to Slack or other channels.
    """

    def __init__(self):
        pass

    def start(self):
        """
        Subscribe to alert_created events on the event bus.
        """
        logger.info("Notifier Started")
        event_bus.subscribe("alert_created", self._on_alert_created)

    def _on_alert_created(self, event_data: dict | str):
        """
        Callback when a new alert is generated.
        """
        try:
            if isinstance(event_data, str):
                alert = json.loads(event_data)
            else:
                alert = event_data

            severity = alert.get("severity", "medium").lower()

            # Only notify on high or critical
            if severity in ["high", "critical"]:
                self.notify_slack(alert)

        except Exception as e:
            logger.error("Error processing alert for notification: %s", e)

    def notify_slack(self, alert: dict):
        """
        Send formatted alert to Slack webhook if configured.
        """
        if not settings.SLACK_ENABLED or not settings.SLACK_WEBHOOK_URL:
            return

        rule_name = alert.get("rule_name", "Unknown Alert")
        description = alert.get("description", "No description")
        severity = alert.get("severity", "unknown").upper()
        source_ip = alert.get("source_ip", "N/A")
        
        # Color coding
        color = "#ff0000" if severity == "CRITICAL" else "#ff9900"
        
        payload = {
            "attachments": [
                {
                    "fallback": f"[{severity}] {rule_name}",
                    "color": color,
                    "title": f"🚨 SentinelShield3 Alert: {rule_name}",
                    "text": description,
                    "fields": [
                        {
                            "title": "Severity",
                            "value": severity,
                            "short": True
                        },
                        {
                            "title": "Source IP",
                            "value": source_ip,
                            "short": True
                        }
                    ],
                    "footer": "SentinelShield3 Intelligence Engine"
                }
            ]
        }
        
        try:
            response = requests.post(
                settings.SLACK_WEBHOOK_URL,
                json=payload,
                timeout=5
            )
            if response.status_code != 200:
                logger.error("Slack notification failed: HTTP %s", response.status_code)
            else:
                logger.info("Slack notification sent successfully.")
        except Exception as e:
            logger.error("Error sending Slack notification: %s", e)


notifier = Notifier()
