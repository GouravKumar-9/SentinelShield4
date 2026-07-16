"""
SentinelShield3
User Pydantic Schemas

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr, Field, ConfigDict


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    email: Optional[EmailStr] = None
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field("analyst", pattern=r"^(admin|analyst|viewer)$")


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[str] = Field(None, pattern=r"^(admin|analyst|viewer)$")
    is_active: Optional[bool] = None


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: Optional[str] = None
    role: str
    is_active: bool
    mfa_enabled: bool = False
    last_login_at: Optional[datetime] = None
    created_at: datetime


class UserListResponse(BaseModel):
    total: int
    items: list[UserResponse]


# ---------------------------------------------------------------------------
# Auth tokens
# ---------------------------------------------------------------------------

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class RefreshRequest(BaseModel):
    refresh_token: str

class MFARequest(BaseModel):
    mfa_token: str
    otp: str = Field(..., min_length=6, max_length=6)

class MFASetupResponse(BaseModel):
    secret: str
    uri: str

class MFAEnableRequest(BaseModel):
    otp: str = Field(..., min_length=6, max_length=6)
