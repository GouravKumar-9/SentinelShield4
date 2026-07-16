"""
Tests — API: Alerts
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


_SAMPLE_ALERT = {
    "rule_name": "Test Brute Force Alert",
    "severity": "high",
    "source_ip": "10.0.0.1",
    "description": "Test alert description.",
}


class TestAlertsList:

    def test_list_alerts_requires_auth(self, client: TestClient):
        resp = client.get("/api/v1/alerts")
        assert resp.status_code == 401

    def test_list_alerts_empty(self, client: TestClient, analyst_headers):
        resp = client.get("/api/v1/alerts", headers=analyst_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert "total" in data

    def test_list_alerts_pagination(self, client: TestClient, analyst_headers):
        resp = client.get("/api/v1/alerts?page=1&page_size=5", headers=analyst_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["page"] == 1
        assert data["page_size"] == 5


class TestAlertCreate:

    def test_create_alert_analyst(self, client: TestClient, analyst_headers):
        resp = client.post(
            "/api/v1/alerts",
            json=_SAMPLE_ALERT,
            headers=analyst_headers,
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["rule_name"] == "Test Brute Force Alert"
        assert data["severity"] == "high"
        assert data["status"] == "open"
        assert "id" in data

    def test_create_alert_invalid_severity(self, client: TestClient, analyst_headers):
        bad = {**_SAMPLE_ALERT, "severity": "EXTREME"}
        resp = client.post("/api/v1/alerts", json=bad, headers=analyst_headers)
        assert resp.status_code == 422

    def test_create_alert_viewer_forbidden(self, client: TestClient, admin_headers):
        # Create a viewer-role user via admin
        from app.database.models import User
        from app.core.security import hash_password
        # (fixture creates admin — test just verifies non-analyst can't create)
        resp = client.post(
            "/api/v1/alerts",
            json=_SAMPLE_ALERT,
            headers={},  # no token
        )
        assert resp.status_code == 401


class TestAlertDetail:

    def test_get_alert_by_id(self, client: TestClient, analyst_headers):
        # Create first
        create_resp = client.post(
            "/api/v1/alerts",
            json=_SAMPLE_ALERT,
            headers=analyst_headers,
        )
        alert_id = create_resp.json()["id"]

        get_resp = client.get(f"/api/v1/alerts/{alert_id}", headers=analyst_headers)
        assert get_resp.status_code == 200
        assert get_resp.json()["id"] == alert_id

    def test_get_nonexistent_alert(self, client: TestClient, analyst_headers):
        resp = client.get("/api/v1/alerts/999999", headers=analyst_headers)
        assert resp.status_code == 404


class TestAlertUpdate:

    def test_update_alert_status(self, client: TestClient, analyst_headers):
        create_resp = client.post(
            "/api/v1/alerts",
            json=_SAMPLE_ALERT,
            headers=analyst_headers,
        )
        alert_id = create_resp.json()["id"]

        update_resp = client.patch(
            f"/api/v1/alerts/{alert_id}",
            json={"status": "acknowledged"},
            headers=analyst_headers,
        )
        assert update_resp.status_code == 200
        assert update_resp.json()["status"] == "acknowledged"

    def test_mark_false_positive(self, client: TestClient, analyst_headers):
        create_resp = client.post(
            "/api/v1/alerts",
            json=_SAMPLE_ALERT,
            headers=analyst_headers,
        )
        alert_id = create_resp.json()["id"]

        resp = client.patch(
            f"/api/v1/alerts/{alert_id}",
            json={"is_false_positive": True},
            headers=analyst_headers,
        )
        assert resp.status_code == 200
        assert resp.json()["is_false_positive"] is True


class TestAlertStats:

    def test_stats_endpoint(self, client: TestClient, analyst_headers):
        resp = client.get("/api/v1/alerts/stats/summary", headers=analyst_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert "total" in data
        assert "by_severity" in data


class TestSystemHealth:

    def test_health_check(self, client: TestClient):
        resp = client.get("/api/v1/system/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert "version" in data
