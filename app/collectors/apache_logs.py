"""
SentinelShield3
Apache Log Collector

Parses Apache access and error logs.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class ApacheLogCollector(BaseCollector):
    """
    Apache Access/Error Log Collector.
    """

    DEFAULT_LOGS = [
        "/var/log/apache2/access.log",
        "/var/log/apache2/error.log",
        "/var/log/httpd/access_log",
        "/var/log/httpd/error_log",
    ]

    def __init__(self) -> None:
        super().__init__("Apache Log Collector")

    def start(self) -> None:

        self.running = True

        logger.info("Reading Apache Logs...")

        for log_file in self.DEFAULT_LOGS:

            path = Path(log_file)

            if not path.exists():
                continue

            try:

                with path.open(
                    "r",
                    encoding="utf-8",
                    errors="ignore",
                ) as logfile:

                    for line in logfile:

                        event = {
                            "timestamp": datetime.now(UTC).isoformat(),
                            "log_type": "apache",
                            "file": log_file,
                            "message": line.strip(),
                        }

                        event_bus.publish(
                            "apache_log",
                            event,
                        )

            except Exception as error:

                logger.exception(error)

    def stop(self) -> None:

        self.running = False

        logger.info("Apache Log Collector Stopped")