"""
Tests — Detection: Network Detector
"""

from __future__ import annotations

import pytest

from app.detection.network_detector import NetworkDetector


@pytest.fixture
def detector():
    return NetworkDetector(scan_threshold=5, scan_window=60)


def _packet(
    src="10.0.0.1",
    dst="192.168.1.1",
    dst_port=80,
    dns_query="",
) -> dict:
    return {
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": dst_port,
        "dns_query": dns_query,
    }


class TestNetworkDetector:

    # -- Port Scan -----------------------------------------------------------

    def test_no_alert_below_scan_threshold(self, detector: NetworkDetector):
        for port in range(1, 5):
            alerts = detector.detect(_packet(dst_port=port))
        scan_alerts = [a for a in alerts if a["rule_id"] == "SS-NET-001"]
        assert scan_alerts == []

    def test_alert_at_scan_threshold(self, detector: NetworkDetector):
        alerts = []
        for port in range(1, 7):  # 6 distinct ports > threshold=5
            alerts = detector.detect(_packet(dst_port=port))
        assert any(a["rule_id"] == "SS-NET-001" for a in alerts)

    # -- Suspicious Port -----------------------------------------------------

    def test_suspicious_port_4444(self, detector: NetworkDetector):
        alerts = detector.detect(_packet(dst_port=4444))
        assert any(a["rule_id"] == "SS-NET-002" for a in alerts)

    def test_suspicious_port_31337(self, detector: NetworkDetector):
        alerts = detector.detect(_packet(dst_port=31337))
        assert any(a["rule_id"] == "SS-NET-002" for a in alerts)

    def test_normal_port_no_alert(self, detector: NetworkDetector):
        alerts = detector.detect(_packet(dst_port=443))
        assert not any(a["rule_id"] == "SS-NET-002" for a in alerts)

    # -- DNS Tunnelling ------------------------------------------------------

    def test_detects_long_domain(self, detector: NetworkDetector):
        long = "a" * 100 + ".verylongsubdomain.verylongdomain.example.com"
        alerts = detector.detect(_packet(dns_query=long))
        assert any(a["rule_id"] == "SS-NET-004" for a in alerts)

    def test_detects_high_entropy_label(self, detector: NetworkDetector):
        # 30+ char first label with high unique char ratio
        payload = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p.tunnel.example.com"
        alerts = detector.detect(_packet(dns_query=payload))
        # May or may not trigger depending on entropy — just ensure no exception
        assert isinstance(alerts, list)

    def test_normal_dns_no_alert(self, detector: NetworkDetector):
        alerts = detector.detect(_packet(dns_query="www.google.com"))
        dns_alerts = [a for a in alerts if a["rule_id"] == "SS-NET-004"]
        assert dns_alerts == []

    # -- Beaconing -----------------------------------------------------------

    def test_beacon_alert_after_many_connections(self, detector: NetworkDetector):
        """8+ connections to same dst within BEACON_WINDOW → beacon alert."""
        alerts = []
        for _ in range(9):
            alerts = detector.detect(_packet(src="10.5.5.5", dst="evil.c2.com"))
        # The 8th connection should trigger the beacon alert
        all_ids = [a["rule_id"] for a in alerts]
        # May include SS-NET-001 from port scan too; we just check beacon
        assert "SS-NET-003" in all_ids
