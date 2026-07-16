"""
SentinelShield3
Brute-Force Detector

Detects SSH, RDP, HTTP, and generic login brute-force attacks
by tracking failed authentication events per source IP within a
configurable sliding window.

Author: Gourav Kumar
"""

from __future__ import annotations

import time
from collections import defaultdict
from threading import Lock
from typing import Any

from app.config.settings import settings
from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


class BruteForceDetector(BaseDetector):
    """
    Detects brute-force login attempts.

    Algorithm:
        Maintain a per-IP list of failure timestamps.  On each event, purge
        entries older than the window and count the remainder.  When the
        count exceeds the threshold, emit an alert.
    """

    # Services whose failure events we track
    TRACKED_SERVICES = frozenset(
        {"ssh", "rdp", "ftp", "http", "smtp", "pop3", "imap"}
    )

    def __init__(
        self,
        threshold: int | None = None,
        window_seconds: int | None = None,
    ) -> None:
        super().__init__("Brute Force Detector")

        self.threshold = threshold or settings.BRUTE_FORCE_THRESHOLD
        self.window = window_seconds or settings.BRUTE_FORCE_WINDOW_SECONDS

        # {ip: [timestamp, ...]}
        self._failures: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()

        logger.info(
            "BruteForceDetector initialized — threshold=%d/window=%ds",
            self.threshold,
            self.window,
        )

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Analyse an authentication event and return alerts if a brute-force
        pattern is detected.

        Expected event fields:
            event_type  : "auth_failure" | "login_failed" | "auth_success"
            source_ip   : str
            service     : str  (optional, e.g. "ssh", "rdp")
            username    : str  (optional)
        """

        alerts: list[dict] = []

        event_type = str(event.get("event_type", "")).lower()

        # Only track failure events
        if event_type not in {
            "auth_failure",
            "login_failed",
            "authentication_failure",
            "failed_login",
        }:
            return alerts

        source_ip = event.get("source_ip") or event.get("src_ip", "")
        if not source_ip:
            return alerts

        service = str(event.get("service", "generic")).lower()
        username = event.get("username", "unknown")
        now = time.monotonic()

        with self._lock:
            timestamps = self._failures[source_ip]

            # Sliding window: remove expired entries
            cutoff = now - self.window
            timestamps[:] = [t for t in timestamps if t > cutoff]

            # Record this failure
            timestamps.append(now)

            count = len(timestamps)

        if count >= self.threshold:
            alert = self._build_alert(
                source_ip=source_ip,
                service=service,
                username=username,
                count=count,
            )
            alerts.append(alert)
            logger.warning(
                "Brute-force detected from %s (%s) — %d attempts in %ds",
                source_ip,
                service,
                count,
                self.window,
            )

        return alerts

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_alert(
        self,
        source_ip: str,
        service: str,
        username: str,
        count: int,
    ) -> dict:
        severity = "high" if count < self.threshold * 3 else "critical"

        return {
            "rule_id": "SS-BRUTE-001",
            "rule_name": "Brute-Force Login Attempt Detected",
            "category": "credential-access",
            "severity": severity,
            "source_ip": source_ip,
            "description": (
                f"Detected {count} failed login attempt(s) against service "
                f"'{service}' from {source_ip} within {self.window}s "
                f"(target username: {username})."
            ),
            "mitre_technique_id": "T1110",
            "mitre_technique_name": "Brute Force",
            "mitre_tactic": "credential-access",
        }

    def reset(self, ip: str | None = None) -> None:
        """
        Clear tracking state.

        Args:
            ip: If given, reset only that IP; otherwise reset all.
        """
        with self._lock:
            if ip:
                self._failures.pop(ip, None)
            else:
                self._failures.clear()

    def get_stats(self) -> dict:
        """Return current tracking statistics."""
        with self._lock:
            return {
                "tracked_ips": len(self._failures),
                "threshold": self.threshold,
                "window_seconds": self.window,
            }
