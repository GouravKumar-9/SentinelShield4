"""
SentinelShield3
File Integrity Monitor

Monitors file system changes using Watchdog.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger
from app.core.security import calculate_file_hash

logger = get_logger(__name__)


class FileEventHandler(FileSystemEventHandler):
    """
    Handles filesystem events.
    """

    def on_created(self, event):

        if event.is_directory:
            return

        self._publish("created", event.src_path)

    def on_modified(self, event):

        if event.is_directory:
            return

        self._publish("modified", event.src_path)

    def on_deleted(self, event):

        if event.is_directory:
            return

        self._publish("deleted", event.src_path)

    def on_moved(self, event):

        if event.is_directory:
            return

        data = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event": "moved",
            "source": event.src_path,
            "destination": event.dest_path,
        }

        event_bus.publish("file_changed", data)

        logger.info(data)

    def _publish(self, action: str, path: str):

        file_hash = None

        try:

            if action != "deleted" and Path(path).exists():
                file_hash = calculate_file_hash(path)

        except Exception:
            file_hash = None

        data = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event": action,
            "path": path,
            "sha256": file_hash,
        }

        event_bus.publish("file_changed", data)

        logger.info(data)


class FileMonitor(BaseCollector):
    """
    File Integrity Monitoring.
    """

    def __init__(self, watch_path: str):

        super().__init__("File Monitor")

        self.watch_path = watch_path

        self.observer = Observer()

    def start(self):

        if self.running:
            return

        handler = FileEventHandler()

        self.observer.schedule(
            handler,
            self.watch_path,
            recursive=True,
        )

        self.observer.start()

        self.running = True

        logger.info(
            "Monitoring directory: %s",
            self.watch_path,
        )

    def stop(self):

        if not self.running:
            return

        self.observer.stop()

        self.observer.join()

        self.running = False

        logger.info("File Monitor Stopped")