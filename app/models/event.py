"""
SentinelShield3
Event Pydantic Schemas

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


class EventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    source: str
    source_ip: Optional[str] = None
    details: str
    created_at: datetime


class EventListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[EventResponse]
