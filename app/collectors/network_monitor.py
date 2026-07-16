"""
Network Monitor

Monitors active TCP and UDP connections.
"""

from __future__ import annotations

import psutil

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class NetworkMonitor(BaseCollector):

    def __init__(self) -> None:
        super().__init__("Network Monitor")

    def start(self) -> None:

        self.running = True

        logger.info("Network Monitor Started")

        connections = psutil.net_connections(kind="inet")

        for conn in connections:

            try:

                event = {
                    "local_address": (
                        f"{conn.laddr.ip}:{conn.laddr.port}"
                        if conn.laddr else None
                    ),
                    "remote_address": (
                        f"{conn.raddr.ip}:{conn.raddr.port}"
                        if conn.raddr else None
                    ),
                    "status": conn.status,
                    "pid": conn.pid,
                }

                event_bus.publish(
                    "network_connection",
                    event,
                )

            except Exception as error:
                logger.exception(error)

    def stop(self) -> None:

        self.running = False

        logger.info("Network Monitor Stopped")