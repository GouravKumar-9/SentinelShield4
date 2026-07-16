"""
SentinelShield3
Database Seed Script

Creates the default admin user on first run.
Run: python3 seed.py

Author: Gourav Kumar
"""

from __future__ import annotations

from app.core.security import hash_password
from app.database.database import create_tables, db_session
from app.database.models import User
from app.core.logger import setup_logging, get_logger

setup_logging(level="INFO", log_format="text")
logger = get_logger("seed")


def seed() -> None:
    create_tables()

    with db_session() as db:
        # Check if admin already exists
        existing = db.query(User).filter(User.username == "admin").first()
        if existing:
            logger.info("Admin user already exists — skipping seed.")
            return

        admin = User(
            username="admin",
            email="admin@sentinelshield.local",
            password_hash=hash_password("Admin@1234!"),
            role="admin",
            is_active=True,
        )
        db.add(admin)

        analyst = User(
            username="analyst",
            email="analyst@sentinelshield.local",
            password_hash=hash_password("Analyst@1234!"),
            role="analyst",
            is_active=True,
        )
        db.add(analyst)

    logger.info("✓ Seeded default users:")
    logger.info("  Admin   → username: admin    / password: Admin@1234!")
    logger.info("  Analyst → username: analyst  / password: Analyst@1234!")
    logger.info("  ⚠ CHANGE THESE PASSWORDS IMMEDIATELY in production!")


if __name__ == "__main__":
    seed()
