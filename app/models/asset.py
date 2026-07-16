"""
SentinelShield3
Asset Pydantic Schemas

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, ConfigDict


class AssetBase(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    ip_address: str = Field(..., min_length=7, max_length=50)
    operating_system: Optional[str] = None
    mac_address: Optional[str] = None
    asset_type: Optional[str] = Field(
        None,
        pattern=r"^(server|workstation|network-device|iot|unknown)$",
    )
    tags: Optional[str] = None
    risk_score: int = Field(0, ge=0, le=100)
    is_critical: bool = False


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseModel):
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    operating_system: Optional[str] = None
    mac_address: Optional[str] = None
    asset_type: Optional[str] = None
    tags: Optional[str] = None
    risk_score: Optional[int] = Field(None, ge=0, le=100)
    is_critical: Optional[bool] = None


class AssetResponse(AssetBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    last_seen_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class AssetListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[AssetResponse]
