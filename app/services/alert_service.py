"""
SentinelShield3
Alert Service

Handles alert creation, deduplication, severity normalization,
and auto-enrichment.

Author: Gourav Kumar
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.logger import get_logger
from app.database.models import Alert
from app.intelligence.enrichment import enrichment_service
from app.intelligence.mitre import mitre

logger = get_logger(__name__)

# Deduplication window — suppress identical alerts within this period
_DEDUP_WINDOW_MINUTES = 5


def _alert_fingerprint(alert_data: dict) -> str:
    """SHA-1 fingerprint for deduplication."""
    key = json.dumps(
        {
            "rule_id": alert_data.get("rule_id", ""),
            "source_ip": alert_data.get("source_ip", ""),
            "severity": alert_data.get("severity", ""),
        },
        sort_keys=True,
    )
    return hashlib.sha1(key.encode()).hexdigest()


class AlertService:
    """
    Business-logic layer for alert management.
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    def create_alert(
        self,
        alert_data: dict[str, Any],
        enrich: bool = True,
    ) -> Alert:
        """
        Create a new alert with optional threat-intelligence enrichment.

        Deduplicates identical alerts within a 5-minute window.
        """

        # MITRE enrichment (local, fast)
        alert_data = mitre.enrich_alert(alert_data)

        # Deduplication check
        if self._is_duplicate(alert_data):
            logger.debug(
                "Suppressed duplicate alert: %s",
                alert_data.get("rule_name", ""),
            )
            # Return the existing alert
            return self._find_existing(alert_data)  # type: ignore[return-value]

        # Build ORM object
        alert = Alert(
            rule_id=alert_data.get("rule_id"),
            rule_name=alert_data.get("rule_name", "Unknown"),
            category=alert_data.get("category"),
            severity=alert_data.get("severity", "medium"),
            source_ip=alert_data.get("source_ip"),
            destination_ip=alert_data.get("destination_ip"),
            source_port=alert_data.get("source_port"),
            destination_port=alert_data.get("destination_port"),
            source_host=alert_data.get("source_host"),
            description=alert_data.get("description", ""),
            mitre_technique_id=alert_data.get("mitre_technique_id"),
            mitre_technique_name=alert_data.get("mitre_technique_name"),
            mitre_tactic=alert_data.get("mitre_tactic"),
            raw_event=json.dumps(alert_data.get("raw_event", {}), default=str),
            status="open",
        )
        self.db.add(alert)
        self.db.flush()

        # Background enrichment (fast path — skips if source_ip is empty)
        if enrich and alert.source_ip:
            try:
                intel = enrichment_service.enrich_ip(alert.source_ip)
                verdict = intel.get("verdict", "unknown")
                if verdict in {"malicious", "suspicious"}:
                    alert.description += (
                        f" [Intel: IP verdict={verdict}, "
                        f"score={intel.get('score', 0)}]"
                    )
                    if verdict == "malicious" and alert.severity == "medium":
                        alert.severity = "high"
                    self.db.add(alert)
            except Exception as exc:
                logger.debug("Enrichment failed for alert %s: %s", alert.id, exc)

        logger.info(
            "Created alert #%d — '%s' [%s]",
            alert.id,
            alert.rule_name,
            alert.severity,
        )
        return alert

    def _is_duplicate(self, alert_data: dict) -> bool:
        fp = _alert_fingerprint(alert_data)
        cutoff = datetime.now(UTC) - timedelta(minutes=_DEDUP_WINDOW_MINUTES)

        existing = (
            self.db.query(Alert)
            .filter(
                Alert.rule_id == alert_data.get("rule_id"),
                Alert.source_ip == alert_data.get("source_ip"),
                Alert.created_at >= cutoff,
            )
            .first()
        )
        return existing is not None

    def _find_existing(self, alert_data: dict) -> Alert | None:
        cutoff = datetime.now(UTC) - timedelta(minutes=_DEDUP_WINDOW_MINUTES)
        return (
            self.db.query(Alert)
            .filter(
                Alert.rule_id == alert_data.get("rule_id"),
                Alert.source_ip == alert_data.get("source_ip"),
                Alert.created_at >= cutoff,
            )
            .order_by(Alert.created_at.desc())
            .first()
        )

    def bulk_create(self, alerts: list[dict], enrich: bool = True) -> list[Alert]:
        """Create multiple alerts from a list of alert dicts."""
        created = []
        for alert_data in alerts:
            try:
                created.append(self.create_alert(alert_data, enrich=enrich))
            except Exception as exc:
                logger.error("Failed to create alert: %s — %s", alert_data, exc)
        return created
