"""
SentinelShield3
Alert Pydantic Schemas

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------

class AlertBase(BaseModel):
    rule_id: Optional[str] = None
    rule_name: str = Field(..., min_length=1, max_length=200)
    category: Optional[str] = None
    severity: str = Field(..., pattern=r"^(critical|high|medium|low)$")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = Field(None, ge=0, le=65535)
    destination_port: Optional[int] = Field(None, ge=0, le=65535)
    source_host: Optional[str] = None
    description: str = ""
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    mitre_tactic: Optional[str] = None
    raw_event: Optional[str] = None


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------

class AlertCreate(AlertBase):
    pass


# ---------------------------------------------------------------------------
# Update
# ---------------------------------------------------------------------------

class AlertUpdate(BaseModel):
    status: Optional[str] = Field(None, pattern=r"^(open|acknowledged|closed)$")
    is_false_positive: Optional[bool] = None
    incident_id: Optional[int] = None


# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------

class AlertResponse(AlertBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: str
    is_false_positive: bool
    incident_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

class AlertListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[AlertResponse]
