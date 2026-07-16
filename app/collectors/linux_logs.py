"""
SentinelShield3
Linux Log Collector

Collects Linux authentication and system logs.

Author: Gourav Kumar
"""

from __future__ import annotations

import platform
from datetime import UTC, datetime
from pathlib import Path

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class LinuxLogCollector(BaseCollector):
    """
    Linux Authentication and System Log Collector.
    """

    DEFAULT_LOGS = [
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/syslog",
        "/var/log/messages",
    ]

    def __init__(self) -> None:
        super().__init__("Linux Log Collector")

    def start(self) -> None:

        if platform.system() != "Linux":
            logger.warning("Linux Log Collector only works on Linux.")
            return

        self.running = True

        logger.info("Starting Linux Log Collector...")

        for log_path in self.DEFAULT_LOGS:

            path = Path(log_path)

            if not path.exists():
                continue

            logger.info("Reading %s", log_path)

            try:

                with path.open("r", encoding="utf-8", errors="ignore") as logfile:

                    for line in logfile:

                        event = {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "log_file": log_path,
                            "message": line.strip(),
                        }

                        event_bus.publish(
                            "linux_log",
                            event,
                        )

            except Exception as error:

                logger.exception(error)

        logger.info("Linux Log Collection Completed.")

    def stop(self) -> None:

        self.running = False

        logger.info("Linux Log Collector Stopped")