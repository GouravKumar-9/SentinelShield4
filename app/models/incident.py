"""
SentinelShield3
Incident Pydantic Schemas

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


class IncidentBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: Optional[str] = None
    severity: str = Field(..., pattern=r"^(critical|high|medium|low)$")
    assigned_to: Optional[str] = None


class IncidentCreate(IncidentBase):
    pass


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = Field(None, pattern=r"^(critical|high|medium|low)$")
    status: Optional[str] = Field(
        None,
        pattern=r"^(open|investigating|contained|resolved|closed)$",
    )
    assigned_to: Optional[str] = None
    resolved: Optional[bool] = None


class IncidentResponse(IncidentBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: str
    resolved: bool
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class IncidentListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[IncidentResponse]
