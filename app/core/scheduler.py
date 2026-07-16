"""
SentinelShield3
Task Scheduler

Schedules and manages recurring background tasks.

Author: Gourav Kumar
"""

from __future__ import annotations

import threading
import time
from typing import Callable

import schedule

from app.core.logger import get_logger

logger = get_logger(__name__)


class TaskScheduler:
    """
    A scheduler for running recurring background tasks.
    """

    def __init__(self) -> None:
        self._running = False
        self._thread: threading.Thread | None = None

    def add_job(
        self,
        interval: int,
        unit: str,
        job: Callable,
        *args,
        **kwargs,
    ) -> None:
        """
        Register a scheduled task.

        Example:
            scheduler.add_job(10, "seconds", my_function)
        """

        match unit.lower():
            case "seconds":
                schedule.every(interval).seconds.do(job, *args, **kwargs)

            case "minutes":
                schedule.every(interval).minutes.do(job, *args, **kwargs)

            case "hours":
                schedule.every(interval).hours.do(job, *args, **kwargs)

            case "days":
                schedule.every(interval).days.do(job, *args, **kwargs)

            case _:
                raise ValueError(f"Unsupported interval unit: {unit}")

        logger.info(
            "Scheduled task '%s' every %s %s",
            job.__name__,
            interval,
            unit,
        )

    def _run(self) -> None:
        """
        Scheduler loop.
        """

        logger.info("Task Scheduler started.")

        while self._running:
            schedule.run_pending()
            time.sleep(1)

        logger.info("Task Scheduler stopped.")

    def start(self) -> None:
        """
        Start scheduler thread.
        """

        if self._running:
            logger.warning("Scheduler already running.")
            return

        self._running = True

        self._thread = threading.Thread(
            target=self._run,
            daemon=True,
            name="TaskScheduler",
        )

        self._thread.start()

    def stop(self) -> None:
        """
        Stop scheduler.
        """

        self._running = False

        schedule.clear()

        if self._thread:
            self._thread.join(timeout=2)

    @property
    def is_running(self) -> bool:
        """
        Returns scheduler status.
        """

        return self._running


scheduler = TaskScheduler()