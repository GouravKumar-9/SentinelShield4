"""
SentinelShield3
Windows Event Log Collector

Collects Windows Event Logs and publishes events.

Author: Gourav Kumar
"""

from __future__ import annotations

import platform
from datetime import UTC, datetime

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)

try:
    import win32evtlog
except ImportError:
    win32evtlog = None


class WindowsEventCollector(BaseCollector):
    """
    Windows Event Log Collector.
    """

    def __init__(self, log_name: str = "Security") -> None:
        super().__init__("Windows Event Collector")
        self.log_name = log_name

    def start(self) -> None:

        if platform.system() != "Windows":
            logger.warning("Windows Event Collector only works on Windows.")
            return

        if win32evtlog is None:
            logger.error("pywin32 is not installed.")
            return

        self.running = True

        logger.info("Reading %s Event Log...", self.log_name)

        try:
            handle = win32evtlog.OpenEventLog(None, self.log_name)

            flags = (
                win32evtlog.EVENTLOG_BACKWARDS_READ
                | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            )

            events = win32evtlog.ReadEventLog(handle, flags, 0)

            if events:
                for event in events:

                    data = {
                        "timestamp": datetime.now(UTC).isoformat(),
                        "event_id": event.EventID & 0xFFFF,
                        "source": event.SourceName,
                        "category": event.EventCategory,
                        "record_number": event.RecordNumber,
                        "computer": event.ComputerName,
                        "generated_time": str(event.TimeGenerated),
                    }

                    event_bus.publish(
                        "windows_event",
                        data,
                    )

            win32evtlog.CloseEventLog(handle)

            logger.info("Finished reading Windows Event Log.")

        except Exception as error:
            logger.exception(error)

    def stop(self) -> None:

        self.running = False

        logger.info("Windows Event Collector Stopped")