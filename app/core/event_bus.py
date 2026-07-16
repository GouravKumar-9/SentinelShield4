"""
SentinelShield3
Event Bus Module

Provides a thread-safe publish/subscribe event system.
"""

from __future__ import annotations

from collections import defaultdict
from threading import Lock
from typing import Any, Callable


class EventBus:
    """
    Thread-safe Publish/Subscribe Event Bus.
    """

    def __init__(self) -> None:
        self._subscribers: dict[str, list[Callable[..., None]]] = defaultdict(list)
        self._lock = Lock()

    def subscribe(
        self,
        event_name: str,
        callback: Callable[..., None]
    ) -> None:
        """
        Register a callback for an event.
        """

        with self._lock:
            if callback not in self._subscribers[event_name]:
                self._subscribers[event_name].append(callback)

    def unsubscribe(
        self,
        event_name: str,
        callback: Callable[..., None]
    ) -> None:
        """
        Remove a callback.
        """

        with self._lock:
            if callback in self._subscribers[event_name]:
                self._subscribers[event_name].remove(callback)

    def publish(
        self,
        event_name: str,
        data: Any = None
    ) -> None:
        """
        Publish an event.
        """

        callbacks = list(self._subscribers[event_name])

        for callback in callbacks:
            callback(data)

    def clear(self) -> None:
        """
        Remove every subscriber.
        """

        with self._lock:
            self._subscribers.clear()


event_bus = EventBus()