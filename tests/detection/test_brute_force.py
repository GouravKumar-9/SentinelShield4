"""
Tests — Detection: Brute Force Detector
"""

from __future__ import annotations

import pytest

from app.detection.brute_force_detector import BruteForceDetector


@pytest.fixture
def detector():
    return BruteForceDetector(threshold=5, window_seconds=60)


def _failure_event(ip: str = "192.168.1.100", service: str = "ssh") -> dict:
    return {
        "event_type": "auth_failure",
        "source_ip": ip,
        "service": service,
        "username": "root",
    }


def _success_event(ip: str = "192.168.1.100") -> dict:
    return {
        "event_type": "auth_success",
        "source_ip": ip,
    }


class TestBruteForceDetector:

    def test_no_alert_below_threshold(self, detector: BruteForceDetector):
        """Less than threshold failures → no alert."""
        for _ in range(4):
            alerts = detector.detect(_failure_event())
        assert alerts == []

    def test_alert_at_threshold(self, detector: BruteForceDetector):
        """Exactly threshold failures → alert."""
        detector.reset()
        alerts = []
        for _ in range(5):
            alerts = detector.detect(_failure_event())
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["rule_id"] == "SS-BRUTE-001"
        assert alert["severity"] in {"high", "critical"}
        assert "192.168.1.100" in alert["description"]

    def test_success_events_not_tracked(self, detector: BruteForceDetector):
        """Success events should not increment failure counter."""
        detector.reset()
        for _ in range(10):
            alerts = detector.detect(_success_event())
        assert alerts == []

    def test_different_ips_tracked_separately(self, detector: BruteForceDetector):
        """Each IP has its own counter."""
        detector.reset()
        for _ in range(5):
            detector.detect(_failure_event(ip="10.0.0.1"))

        alerts_other = []
        for _ in range(4):
            alerts_other = detector.detect(_failure_event(ip="10.0.0.2"))
        # 10.0.0.2 has only 4 failures — no alert
        assert alerts_other == []

    def test_reset_clears_state(self, detector: BruteForceDetector):
        """reset() clears all failure counters."""
        for _ in range(5):
            detector.detect(_failure_event())
        detector.reset()
        alerts = []
        for _ in range(4):
            alerts = detector.detect(_failure_event())
        assert alerts == []

    def test_severity_escalates_at_3x_threshold(self, detector: BruteForceDetector):
        """Very high failure count → critical severity."""
        detector.reset()
        alerts = []
        for _ in range(16):  # 5*3 + 1
            alerts = detector.detect(_failure_event())
        assert alerts[-1]["severity"] == "critical"

    def test_mitre_mapping_present(self, detector: BruteForceDetector):
        """Alert must include MITRE ATT&CK fields."""
        detector.reset()
        for _ in range(5):
            alerts = detector.detect(_failure_event())
        assert alerts[0]["mitre_technique_id"] == "T1110"

    def test_event_missing_source_ip_ignored(self, detector: BruteForceDetector):
        """Events with no source_ip must be silently ignored."""
        result = detector.detect({"event_type": "auth_failure"})
        assert result == []

    def test_get_stats(self, detector: BruteForceDetector):
        stats = detector.get_stats()
        assert "threshold" in stats
        assert stats["threshold"] == 5
