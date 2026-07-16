"""
SentinelShield3
Notifier — Email & Slack Alerts

Sends alert notifications via SMTP email and Slack webhooks.

Author: Gourav Kumar
"""

from __future__ import annotations

import smtplib
import threading
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import requests

from app.config.settings import settings
from app.core.logger import get_logger

logger = get_logger(__name__)


class Notifier:
    """
    Sends security alert notifications via Email and/or Slack.

    Both channels respect their respective ``*_ENABLED`` settings.
    Notifications are dispatched in a daemon thread to avoid blocking
    the calling code.
    """

    # ------------------------------------------------------------------
    # Public dispatch
    # ------------------------------------------------------------------

    def notify(
        self,
        title: str,
        description: str,
        severity: str = "medium",
        alert_id: int | None = None,
    ) -> None:
        """
        Dispatch a notification to all enabled channels.

        Runs in a background daemon thread so the caller is not blocked.
        """
        thread = threading.Thread(
            target=self._dispatch,
            args=(title, description, severity, alert_id),
            daemon=True,
        )
        thread.start()

    def notify_from_alert(self, alert_data: dict[str, Any]) -> None:
        """Convenience wrapper for raw alert dicts."""
        self.notify(
            title=alert_data.get("rule_name", "Security Alert"),
            description=alert_data.get("description", ""),
            severity=alert_data.get("severity", "medium"),
            alert_id=alert_data.get("id"),
        )

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _dispatch(
        self,
        title: str,
        description: str,
        severity: str,
        alert_id: int | None,
    ) -> None:
        if settings.SMTP_ENABLED:
            self._send_email(title, description, severity, alert_id)
        if settings.SLACK_ENABLED:
            self._send_slack(title, description, severity, alert_id)

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------

    def _send_email(
        self,
        title: str,
        description: str,
        severity: str,
        alert_id: int | None,
    ) -> None:
        recipients = settings.alert_email_recipients
        if not recipients:
            logger.warning("SMTP enabled but ALERT_EMAIL_TO is empty.")
            return

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[{severity.upper()}] SentinelShield Alert: {title}"
            msg["From"] = settings.SMTP_FROM
            msg["To"] = ", ".join(recipients)

            body_text = (
                f"SentinelShield3 Security Alert\n"
                f"{'=' * 40}\n"
                f"Severity : {severity.upper()}\n"
                f"Title    : {title}\n"
                f"Alert ID : {alert_id or 'N/A'}\n\n"
                f"{description}\n"
            )
            body_html = f"""
            <html><body>
            <h2 style="color:#e53e3e;">⚠️ SentinelShield Alert</h2>
            <table>
                <tr><td><b>Severity:</b></td><td>{severity.upper()}</td></tr>
                <tr><td><b>Title:</b></td><td>{title}</td></tr>
                <tr><td><b>Alert ID:</b></td><td>{alert_id or 'N/A'}</td></tr>
            </table>
            <p>{description}</p>
            </body></html>
            """

            msg.attach(MIMEText(body_text, "plain"))
            msg.attach(MIMEText(body_html, "html"))

            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT) as server:
                if settings.SMTP_USE_TLS:
                    server.starttls()
                server.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                server.sendmail(settings.SMTP_FROM, recipients, msg.as_string())

            logger.info("Alert email sent for: %s", title)

        except Exception as exc:
            logger.error("Failed to send alert email: %s", exc)

    # ------------------------------------------------------------------
    # Slack
    # ------------------------------------------------------------------

    SEVERITY_COLOURS = {
        "critical": "#FF0000",
        "high":     "#FF6600",
        "medium":   "#FFCC00",
        "low":      "#00CC00",
    }

    def _send_slack(
        self,
        title: str,
        description: str,
        severity: str,
        alert_id: int | None,
    ) -> None:
        colour = self.SEVERITY_COLOURS.get(severity.lower(), "#808080")

        payload = {
            "channel": settings.SLACK_CHANNEL,
            "attachments": [
                {
                    "color": colour,
                    "title": f"🚨 {title}",
                    "text": description,
                    "fields": [
                        {"title": "Severity", "value": severity.upper(), "short": True},
                        {"title": "Alert ID", "value": str(alert_id or "N/A"), "short": True},
                    ],
                    "footer": "SentinelShield3",
                }
            ],
        }

        try:
            resp = requests.post(
                settings.SLACK_WEBHOOK_URL,
                json=payload,
                timeout=5,
            )
            resp.raise_for_status()
            logger.info("Slack notification sent for: %s", title)
        except Exception as exc:
            logger.error("Failed to send Slack notification: %s", exc)


# Module-level singleton
notifier = Notifier()
