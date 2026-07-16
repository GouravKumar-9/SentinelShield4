"""
Base Detector

Every detector inherits from this class.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.core.logger import get_logger

logger = get_logger(__name__)


class BaseDetector(ABC):
    """
    Abstract base detector.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def detect(self, event: dict) -> list[dict]:
        """
        Analyze an event and return alerts.
        """
        raise NotImplementedError