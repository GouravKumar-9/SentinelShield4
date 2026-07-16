"""
Tests — Detection: Web Detector
"""

from __future__ import annotations

import pytest

from app.detection.web_detector import WebDetector


@pytest.fixture
def detector():
    return WebDetector()


def _event(url: str = "/", method: str = "GET", ua: str = "", body: str = "") -> dict:
    return {
        "url": url,
        "method": method,
        "user_agent": ua,
        "body": body,
        "source_ip": "10.0.0.1",
    }


class TestWebDetector:

    # -- SQL Injection -------------------------------------------------------

    def test_detects_union_select(self, detector: WebDetector):
        e = _event(url="/search?q=1' UNION SELECT 1,2,3--")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-001" for a in alerts)

    def test_detects_sleep_injection(self, detector: WebDetector):
        e = _event(url="/login", body="username=admin' OR sleep(5)--&password=x")
        alerts = detector.detect(e)
        rule_ids = [a["rule_id"] for a in alerts]
        assert "SS-WEB-001" in rule_ids

    def test_no_sqli_on_clean_input(self, detector: WebDetector):
        e = _event(url="/users?name=Alice")
        alerts = [a for a in detector.detect(e) if a["rule_id"] == "SS-WEB-001"]
        assert len(alerts) == 0

    # -- XSS -----------------------------------------------------------------

    def test_detects_script_tag(self, detector: WebDetector):
        e = _event(url="/?q=<script>alert(1)</script>")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-002" for a in alerts)

    def test_detects_javascript_protocol(self, detector: WebDetector):
        e = _event(url="/?redirect=javascript:alert(document.cookie)")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-002" for a in alerts)

    # -- Path Traversal ------------------------------------------------------

    def test_detects_path_traversal(self, detector: WebDetector):
        e = _event(url="/files/../../etc/passwd")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-003" for a in alerts)

    def test_detects_url_encoded_traversal(self, detector: WebDetector):
        e = _event(url="/files/%2E%2E%2F%2E%2E%2Fetc%2Fshadow")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-003" for a in alerts)

    # -- Command Injection ---------------------------------------------------

    def test_detects_pipe_shell(self, detector: WebDetector):
        e = _event(body="file=report.pdf; ls -la | bash")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-004" for a in alerts)

    # -- Malicious UA --------------------------------------------------------

    def test_detects_sqlmap_ua(self, detector: WebDetector):
        e = _event(ua="sqlmap/1.7.12#stable (https://sqlmap.org)")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-005" for a in alerts)

    def test_detects_nikto_ua(self, detector: WebDetector):
        e = _event(ua="Mozilla/5.00 (Nikto/2.1.5) (Evasions:None) (Test:None)")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-005" for a in alerts)

    # -- HTTP Method ---------------------------------------------------------

    def test_detects_trace_method(self, detector: WebDetector):
        e = _event(method="TRACE")
        alerts = detector.detect(e)
        assert any(a["rule_id"] == "SS-WEB-006" for a in alerts)

    def test_allows_normal_methods(self, detector: WebDetector):
        for method in ("GET", "POST", "PUT", "DELETE", "PATCH"):
            e = _event(method=method)
            alerts = [a for a in detector.detect(e) if a["rule_id"] == "SS-WEB-006"]
            assert len(alerts) == 0, f"Unexpected alert for method {method}"

    # -- Clean request -------------------------------------------------------

    def test_no_alerts_on_clean_request(self, detector: WebDetector):
        e = _event(url="/api/v1/users?page=1", ua="Mozilla/5.0")
        alerts = detector.detect(e)
        assert len(alerts) == 0
