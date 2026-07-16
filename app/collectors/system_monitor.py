"""
SentinelShield3
System Monitor Collector

Collects CPU, memory, disk, and network metrics at configurable
intervals and publishes ``system_metrics`` events to the Event Bus.

Author: Gourav Kumar
"""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime
from typing import Any

import psutil

from app.collectors.base_collector import BaseCollector
from app.config.settings import settings
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)

# Alert thresholds
CPU_ALERT_THRESHOLD = 90.0    # percent
MEM_ALERT_THRESHOLD = 90.0    # percent
DISK_ALERT_THRESHOLD = 95.0   # percent


class SystemMonitor(BaseCollector):
    """
    Periodically collects system health metrics and publishes them
    as events on the event bus.  Also publishes ``system_alert``
    when resource usage exceeds defined thresholds.
    """

    def __init__(
        self,
        interval: int | None = None,
    ) -> None:
        super().__init__("System Monitor")
        self.interval = interval or settings.COLLECTOR_INTERVAL_SECONDS
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    # ------------------------------------------------------------------
    # BaseCollector interface
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self.running:
            logger.warning("SystemMonitor is already running.")
            return

        self.running = True
        self._stop_event.clear()

        self._thread = threading.Thread(
            target=self._collect_loop,
            name="SystemMonitor",
            daemon=True,
        )
        self._thread.start()
        logger.info("System Monitor started (interval=%ds).", self.interval)

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info("System Monitor stopped.")

    # ------------------------------------------------------------------
    # Collection loop
    # ------------------------------------------------------------------

    def _collect_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._collect_and_publish()
            except Exception as exc:
                logger.exception("SystemMonitor collection error: %s", exc)

            self._stop_event.wait(self.interval)

    def _collect_and_publish(self) -> None:
        metrics = self._gather_metrics()

        event_bus.publish("system_metrics", metrics)
        logger.debug("Published system_metrics: cpu=%.1f%%", metrics["cpu_percent"])

        # Threshold alerts
        if metrics["cpu_percent"] >= CPU_ALERT_THRESHOLD:
            self._publish_alert(
                "High CPU Usage",
                f"CPU usage is {metrics['cpu_percent']:.1f}%.",
                "medium",
            )

        if metrics["virtual_memory"]["percent"] >= MEM_ALERT_THRESHOLD:
            self._publish_alert(
                "High Memory Usage",
                f"Memory usage is {metrics['virtual_memory']['percent']:.1f}%.",
                "medium",
            )

        for disk in metrics.get("disks", []):
            if disk.get("percent", 0) >= DISK_ALERT_THRESHOLD:
                self._publish_alert(
                    "High Disk Usage",
                    f"Disk '{disk['mountpoint']}' is {disk['percent']:.1f}% full.",
                    "high",
                )

    # ------------------------------------------------------------------
    # Metric gathering
    # ------------------------------------------------------------------

    def _gather_metrics(self) -> dict[str, Any]:
        vmem = psutil.virtual_memory()
        swap = psutil.swap_memory()

        disk_info = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disk_info.append(
                    {
                        "device": part.device,
                        "mountpoint": part.mountpoint,
                        "fstype": part.fstype,
                        "total": usage.total,
                        "used": usage.used,
                        "free": usage.free,
                        "percent": usage.percent,
                    }
                )
            except PermissionError:
                continue

        net_io = psutil.net_io_counters()

        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "cpu_percent": psutil.cpu_percent(interval=0.1),
            "cpu_count": psutil.cpu_count(logical=True),
            "load_average": list(psutil.getloadavg()) if hasattr(psutil, "getloadavg") else [],
            "virtual_memory": {
                "total": vmem.total,
                "available": vmem.available,
                "used": vmem.used,
                "percent": vmem.percent,
            },
            "swap_memory": {
                "total": swap.total,
                "used": swap.used,
                "free": swap.free,
                "percent": swap.percent,
            },
            "disks": disk_info,
            "network_io": {
                "bytes_sent": net_io.bytes_sent,
                "bytes_recv": net_io.bytes_recv,
                "packets_sent": net_io.packets_sent,
                "packets_recv": net_io.packets_recv,
                "errin": net_io.errin,
                "errout": net_io.errout,
            },
            "process_count": len(psutil.pids()),
        }

    def _publish_alert(self, title: str, detail: str, severity: str) -> None:
        event_bus.publish(
            "system_alert",
            {
                "title": title,
                "description": detail,
                "severity": severity,
                "source": "System Monitor",
                "timestamp": datetime.now(UTC).isoformat(),
            },
        )
