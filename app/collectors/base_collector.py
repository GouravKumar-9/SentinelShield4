"""
Base Collector

All collectors inherit from this class.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.core.logger import get_logger

logger = get_logger(__name__)


class BaseCollector(ABC):
    """
    Base class for all collectors.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self.running = False

    @abstractmethod
    def start(self) -> None:
        """
        Start collector.
        """
        raise NotImplementedError

    @abstractmethod
    def stop(self) -> None:
        """
        Stop collector.
        """
        raise NotImplementedError

    def status(self) -> str:
        """
        Current collector status.
        """
        return "Running" if self.running else "Stopped"