"""
SentinelShield3
Process Monitor

Collects information about running processes and publishes
events to the Event Bus.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime

import psutil

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class ProcessMonitor(BaseCollector):
    """
    Monitor running system processes.
    """

    def __init__(self) -> None:
        super().__init__("Process Monitor")

    def start(self) -> None:
        """
        Collect running process information.
        """

        self.running = True

        logger.info("Process Monitor Started")

        for process in psutil.process_iter(
            [
                "pid",
                "name",
                "username",
                "exe",
                "cpu_percent",
                "memory_percent",
                "cmdline",
                "status",
                "create_time",
            ]
        ):
            try:

                info = process.info

                event = {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "username": info.get("username"),
                    "executable": info.get("exe"),
                    "cpu_percent": info.get("cpu_percent"),
                    "memory_percent": round(
                        info.get("memory_percent", 0),
                        2,
                    ),
                    "command_line": " ".join(
                        info.get("cmdline", [])
                    ),
                    "status": info.get("status"),
                    "created": info.get("create_time"),
                }

                event_bus.publish(
                    "process_detected",
                    event,
                )

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
            ):
                continue

            except Exception as error:
                logger.exception(error)

        logger.info("Process Scan Completed")

    def stop(self) -> None:
        """
        Stop monitoring.
        """

        self.running = False

        logger.info("Process Monitor Stopped")