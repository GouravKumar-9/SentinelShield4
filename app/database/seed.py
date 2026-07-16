"""
Database Initialization
"""

from app.core.logger import get_logger
from app.database.database import Base
from app.database.database import engine

logger = get_logger(__name__)


def initialize_database() -> None:
    """
    Create all database tables.
    """

    Base.metadata.create_all(bind=engine)

    logger.info("Database initialized successfully.")