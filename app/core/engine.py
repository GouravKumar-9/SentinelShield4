"""
SentinelShield3
Core Engine

Central engine responsible for initializing and managing
all SentinelShield3 components.

Author: Gourav Kumar
"""

from __future__ import annotations

import signal
import sys
from typing import Any

from app.config.settings import settings
from app.core.event_bus import event_bus
from app.core.logger import get_logger
from app.core.plugin_manager import plugin_manager
from app.core.scheduler import scheduler
from app.core.notifier import notifier

logger = get_logger(__name__)


class SentinelEngine:
    """
    Main application engine.

    Responsibilities:
    - Initialize application
    - Load configuration
    - Start scheduler
    - Load plugins
    - Manage lifecycle
    """

    def __init__(self) -> None:
        self.running = False

    # --------------------------------------------------
    # Initialization
    # --------------------------------------------------

    def initialize(self) -> None:
        """
        Initialize SentinelShield3.
        """

        logger.info("=" * 60)
        logger.info("Initializing SentinelShield3")
        logger.info("Application : %s", settings.APP_NAME)
        logger.info("Version     : %s", settings.APP_VERSION)
        logger.info("=" * 60)

    # --------------------------------------------------
    # Plugin Loading
    # --------------------------------------------------

    def load_plugins(self) -> None:
        """
        Load detection engine and internal plugins.
        """
        logger.info("Loading detection modules...")

        from app.detection.detection_engine import DetectionEngine
        from app.detection.brute_force_detector import BruteForceDetector
        from app.detection.network_detector import NetworkDetector
        from app.detection.web_detector import WebDetector
        from app.detection.process_detector import ProcessDetector
        from app.detection.file_detector import FileDetector
        from app.detection.ml_anomaly_detector import MLAnomalyDetector
        from app.detection.malware_detector import MalwareDetector
        from app.detection.yara_detector import YaraDetector
        from app.detection.sigma_detector import SigmaDetector

        self.detection_engine = DetectionEngine()
        
        self.detection_engine.register_detector(BruteForceDetector())
        self.detection_engine.register_detector(NetworkDetector())
        self.detection_engine.register_detector(WebDetector())
        self.detection_engine.register_detector(ProcessDetector())
        self.detection_engine.register_detector(FileDetector())
        self.detection_engine.register_detector(MLAnomalyDetector()) # Swapped to ML
        self.detection_engine.register_detector(MalwareDetector())
        self.detection_engine.register_detector(YaraDetector())
        self.detection_engine.register_detector(SigmaDetector()) # Added Sigma

        self.detection_engine.start()

        logger.info("Loaded 9 detectors successfully.")

    # --------------------------------------------------
    # Event Registration
    # --------------------------------------------------

    def register_events(self) -> None:
        """
        Register global events.
        """
        logger.info("Registering event handlers...")

        event_bus.subscribe(
            "application_shutdown",
            self.shutdown,
        )

        import app.core.notifier
        import app.core.active_defense

    # --------------------------------------------------
    # Scheduler
    # --------------------------------------------------

    def start_scheduler(self) -> None:
        """
        Start background scheduler.
        """

        logger.info("Starting scheduler...")

        scheduler.start()

    # --------------------------------------------------
    # Engine Start
    # --------------------------------------------------

    def start(self) -> None:
        """
        Start SentinelShield3.
        """

        if self.running:
            logger.warning("Engine already running.")
            return

        self.initialize()

        self.load_plugins()

        self.register_events()

        self.start_scheduler()

        self.running = True

        logger.info("SentinelShield3 Started Successfully.")

    # --------------------------------------------------
    # Engine Stop
    # --------------------------------------------------

    def shutdown(self, _: Any = None) -> None:
        """
        Shutdown application gracefully.
        """

        if not self.running:
            return

        logger.info("Stopping Scheduler...")

        scheduler.stop()

        logger.info("SentinelShield3 Shutdown Complete.")

        self.running = False

    # --------------------------------------------------
    # Signal Handling
    # --------------------------------------------------

    def install_signal_handlers(self) -> None:
        """
        Handle Ctrl+C and SIGTERM.
        """

        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum: int, frame: Any) -> None:
        """
        Internal signal handler.
        """

        logger.warning(
            "Received signal %s. Shutting down...",
            signum,
        )

        self.shutdown()

        sys.exit(0)


engine = SentinelEngine()