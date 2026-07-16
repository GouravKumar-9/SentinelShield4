"""
Tests — API: Authentication
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


class TestAuthLogin:

    def test_login_success(self, client: TestClient, admin_user):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "test_admin", "password": "adminpassword123"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    def test_login_wrong_password(self, client: TestClient, admin_user):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "test_admin", "password": "wrongpassword"},
        )
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client: TestClient):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "ghost_user", "password": "password"},
        )
        assert resp.status_code == 401

    def test_login_empty_credentials(self, client: TestClient):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "", "password": ""},
        )
        assert resp.status_code == 422  # Pydantic validation


class TestAuthMe:

    def test_get_current_user(self, client: TestClient, admin_headers):
        resp = client.get("/api/v1/users/me", headers=admin_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["username"] == "test_admin"
        assert data["role"] == "admin"

    def test_get_current_user_no_token(self, client: TestClient):
        resp = client.get("/api/v1/users/me")
        assert resp.status_code == 401

    def test_get_current_user_invalid_token(self, client: TestClient):
        resp = client.get(
            "/api/v1/users/me",
            headers={"Authorization": "Bearer invalid.token.here"},
        )
        assert resp.status_code == 401


class TestTokenRefresh:

    def test_refresh_returns_new_access_token(self, client: TestClient, admin_user):
        # Get initial tokens
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "test_admin", "password": "adminpassword123"},
        )
        refresh_token = login_resp.json()["refresh_token"]

        # Refresh
        resp = client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": refresh_token},
        )
        assert resp.status_code == 200
        assert "access_token" in resp.json()
