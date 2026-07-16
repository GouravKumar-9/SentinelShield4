"""
SentinelShield3
pytest Configuration & Shared Fixtures

Author: Gourav Kumar
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

# Use in-memory SQLite for tests
os.environ.setdefault("SECRET_KEY", "test-secret-key-must-be-at-least-32-chars!!")
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("VIRUSTOTAL_API_KEY", "")
os.environ.setdefault("ABUSEIPDB_API_KEY", "")

from app import app
from app.api.auth import create_access_token
from app.config.settings import settings
from app.core.security import hash_password
from app.database.database import Base, get_db
from app.database.models import User


from sqlalchemy.pool import StaticPool

# ---------------------------------------------------------------------------
# Database fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def test_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    yield engine

@pytest.fixture
def db(test_engine) -> Session:
    Base.metadata.create_all(bind=test_engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


# ---------------------------------------------------------------------------
# Test users
# ---------------------------------------------------------------------------

@pytest.fixture
def admin_user(db: Session) -> User:
    user = User(
        username="test_admin",
        password_hash=hash_password("adminpassword123"),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture
def analyst_user(db: Session) -> User:
    user = User(
        username="test_analyst",
        password_hash=hash_password("analystpassword123"),
        role="analyst",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


# ---------------------------------------------------------------------------
# API client fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def client(db: Session) -> TestClient:
    """Test client with overridden DB session."""

    def override_get_db():
        try:
            yield db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def admin_headers(admin_user: User) -> dict[str, str]:
    token = create_access_token(admin_user)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_headers(analyst_user: User) -> dict[str, str]:
    token = create_access_token(analyst_user)
    return {"Authorization": f"Bearer {token}"}
