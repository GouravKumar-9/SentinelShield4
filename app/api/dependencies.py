"""
SentinelShield3
API Dependencies

Common FastAPI dependency injectors reused across routers.

Author: Gourav Kumar
"""

from __future__ import annotations

from typing import Generator

from fastapi import Depends, Query
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_analyst, require_admin  # noqa: F401 — re-export
from app.database.database import get_db  # noqa: F401 — re-export
from app.database.models import User


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

class PaginationParams:
    """
    Standard pagination query params: ?page=1&page_size=20
    """

    def __init__(
        self,
        page: int = Query(default=1, ge=1, description="Page number (1-indexed)"),
        page_size: int = Query(default=20, ge=1, le=200, description="Items per page"),
    ) -> None:
        self.page = page
        self.page_size = page_size

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        return self.page_size
