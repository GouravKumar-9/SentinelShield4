"""
SentinelShield3
Active Defense Module

Simulates active response capabilities (e.g., updating a local firewall)
when high severity threats are detected.
"""

from __future__ import annotations

from app.core.event_bus import event_bus
from app.core.logger import get_logger
from app.database.database import db_session
from app.database.models import AuditLog

logger = get_logger("active_defense")


class ActiveDefense:
    def __init__(self):
        self._setup_subscriptions()
        logger.info("ActiveDefense module initialized.")

    def _setup_subscriptions(self) -> None:
        event_bus.subscribe("alert_created", self._on_alert_created)

    def _on_alert_created(self, payload: dict) -> None:
        """
        Triggered whenever a new alert is generated.
        If it is critical, we block the source IP.
        """
        alert_data = payload.get("alert")
        if not alert_data:
            return

        severity = alert_data.get("severity")
        source_ip = alert_data.get("source_ip")
        
        if severity == "critical" and source_ip:
            self._block_ip(source_ip, reason=f"Critical alert triggered: {alert_data.get('rule_name')}")
            
    def _block_ip(self, ip_address: str, reason: str) -> None:
        """
        Mocks a firewall block action and logs it to the AuditLog.
        """
        logger.warning(f"[ACTIVE DEFENSE] 🛡️ BLOCKING IP {ip_address} | Reason: {reason}")
        
        # Simulate firewall API call or iptables update
        # import subprocess
        # subprocess.run(["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"])
        
        # Log to AuditLog
        with db_session() as db:
            audit = AuditLog(
                username="system",
                action="FIREWALL_BLOCK",
                resource="IP",
                resource_id=ip_address,
                ip_address=ip_address,
                details=f"Auto-mitigation triggered. Reason: {reason}",
                result="success"
            )
            db.add(audit)
            db.commit()


# Global instance
active_defense_module = ActiveDefense()
