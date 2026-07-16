"""
SentinelShield3
Nginx Log Collector

Parses Nginx access and error logs.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class NginxLogCollector(BaseCollector):
    """
    Nginx Access/Error Log Collector.
    """

    DEFAULT_LOGS = [
        "/var/log/nginx/access.log",
        "/var/log/nginx/error.log",
    ]

    def __init__(self) -> None:
        super().__init__("Nginx Log Collector")

    def start(self) -> None:

        self.running = True

        logger.info("Reading Nginx Logs...")

        for log_file in self.DEFAULT_LOGS:

            path = Path(log_file)

            if not path.exists():
                logger.debug("Log file not found: %s", log_file)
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
                            "log_type": "nginx",
                            "file": log_file,
                            "message": line.strip(),
                        }

                        event_bus.publish(
                            "nginx_log",
                            event,
                        )

            except Exception as error:

                logger.exception(error)

        logger.info("Finished reading Nginx logs.")

    def stop(self) -> None:

        self.running = False

        logger.info("Nginx Log Collector Stopped")