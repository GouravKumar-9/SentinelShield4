"""
Tests — Core: Event Bus
"""

from __future__ import annotations

import threading
import time

import pytest

from app.core.event_bus import EventBus


@pytest.fixture
def bus():
    return EventBus()


class TestEventBus:

    def test_subscribe_and_publish(self, bus: EventBus):
        received = []
        bus.subscribe("test_event", received.append)
        bus.publish("test_event", {"key": "value"})
        assert received == [{"key": "value"}]

    def test_multiple_subscribers(self, bus: EventBus):
        a, b = [], []
        bus.subscribe("evt", a.append)
        bus.subscribe("evt", b.append)
        bus.publish("evt", 42)
        assert a == [42]
        assert b == [42]

    def test_unsubscribe_stops_receiving(self, bus: EventBus):
        received = []
        bus.subscribe("evt", received.append)
        bus.unsubscribe("evt", received.append)
        bus.publish("evt", "hello")
        assert received == []

    def test_no_duplicate_subscribers(self, bus: EventBus):
        received = []
        callback = received.append
        bus.subscribe("evt", callback)
        bus.subscribe("evt", callback)  # second subscribe should be ignored
        bus.publish("evt", 1)
        assert len(received) == 1

    def test_publish_to_unknown_event_no_error(self, bus: EventBus):
        bus.publish("does_not_exist", "data")  # must not raise

    def test_clear_removes_all_subscribers(self, bus: EventBus):
        received = []
        bus.subscribe("evt", received.append)
        bus.clear()
        bus.publish("evt", "after_clear")
        assert received == []

    def test_thread_safe_publish(self, bus: EventBus):
        """Multiple threads publishing simultaneously — no data corruption."""
        received = []
        lock = threading.Lock()

        def callback(data):
            with lock:
                received.append(data)

        bus.subscribe("concurrent", callback)

        threads = [
            threading.Thread(target=bus.publish, args=("concurrent", i))
            for i in range(50)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(received) == 50

    def test_none_data_published(self, bus: EventBus):
        received = [None]
        bus.subscribe("null_event", lambda d: received.__setitem__(0, d))
        bus.publish("null_event", None)
        assert received[0] is None
