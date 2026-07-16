"""
SentinelShield3
API Authentication

JWT-based authentication with brute-force lockout and RBAC.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from sqlalchemy.orm import Session
import pyotp

from app.config.settings import settings
from app.core.logger import get_logger
from app.core.security import verify_password
from app.database.database import get_db
from app.database.models import AuditLog, User
from app.models.user import (
    LoginRequest, RefreshRequest, TokenResponse, 
    MFARequest, MFASetupResponse, MFAEnableRequest
)

logger = get_logger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")

ALGORITHM = settings.JWT_ALGORITHM
SECRET = settings.SECRET_KEY


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

def _create_token(
    data: dict[str, Any],
    expires_delta: timedelta,
) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(UTC) + expires_delta
    payload["iat"] = datetime.now(UTC)
    return jwt.encode(payload, SECRET, algorithm=ALGORITHM)


def create_access_token(user: User) -> str:
    return _create_token(
        {"sub": str(user.id), "username": user.username, "role": user.role, "type": "access"},
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    )


def create_refresh_token(user: User) -> str:
    return _create_token(
        {"sub": str(user.id), "type": "refresh"},
        timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )


def decode_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, SECRET, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


# ---------------------------------------------------------------------------
# User lookup helpers
# ---------------------------------------------------------------------------

def _get_user_by_username(db: Session, username: str) -> User | None:
    return db.query(User).filter(User.username == username).first()


def _get_user_by_id(db: Session, user_id: int) -> User | None:
    return db.query(User).filter(User.id == user_id).first()


def _is_locked_out(user: User) -> bool:
    if user.locked_until and user.locked_until > datetime.now(UTC):
        return True
    return False


def _record_failure(db: Session, user: User) -> None:
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= settings.LOGIN_MAX_ATTEMPTS:
        user.locked_until = datetime.now(UTC) + timedelta(
            minutes=settings.LOGIN_LOCKOUT_MINUTES
        )
        logger.warning(
            "Account '%s' locked for %d minutes after %d failed attempts.",
            user.username,
            settings.LOGIN_LOCKOUT_MINUTES,
            user.failed_login_attempts,
        )
    db.add(user)


def _record_success(db: Session, user: User) -> None:
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(UTC)
    db.add(user)


def _audit(
    db: Session,
    action: str,
    user: User | None = None,
    result: str = "success",
    ip: str = "",
) -> None:
    log = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else None,
        action=action,
        ip_address=ip,
        result=result,
    )
    db.add(log)


# ---------------------------------------------------------------------------
# Current user dependency
# ---------------------------------------------------------------------------

def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    payload = decode_token(token)

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type.",
        )

    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")

    user = _get_user_by_id(db, int(user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )

    return user


def require_role(*roles: str):
    """
    Return a FastAPI dependency that requires the current user to have
    one of the specified roles.
    """
    def _dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This action requires one of the following roles: {roles}",
            )
        return current_user

    return _dependency


require_admin = require_role("admin")
require_analyst = require_role("admin", "analyst")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login with username and password",
)
def login(
    request: Request,
    credentials: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """
    Authenticate a user and return JWT access + refresh tokens.

    - 5 failed attempts triggers a 15-minute lockout.
    - All login attempts are recorded in the audit log.
    """
    client_ip = request.client.host if request.client else ""
    user = _get_user_by_username(db, credentials.username)

    if user is None:
        _audit(db, "login_failed", result="failure", ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    if _is_locked_out(user):
        _audit(db, "login_locked", user=user, result="failure", ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Account is temporarily locked. "
                f"Try again after {settings.LOGIN_LOCKOUT_MINUTES} minutes."
            ),
        )

    if not verify_password(credentials.password, user.password_hash):
        _record_failure(db, user)
        _audit(db, "login_failed", user=user, result="failure", ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    if user.mfa_enabled:
        mfa_token = _create_token(
            {"sub": str(user.id), "type": "mfa_pending"},
            timedelta(minutes=5)
        )
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={"mfa_required": True, "mfa_token": mfa_token}
        )

    _record_success(db, user)
    _audit(db, "login_success", user=user, ip=client_ip)

    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )

@router.post(
    "/login/mfa",
    response_model=TokenResponse,
    summary="Complete login with MFA OTP",
)
def login_mfa(
    request: Request,
    body: MFARequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    payload = decode_token(body.mfa_token)
    
    if payload.get("type") != "mfa_pending":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type.",
        )
        
    user = _get_user_by_id(db, int(payload["sub"]))
    if user is None or not user.is_active or not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA request.",
        )
        
    totp = pyotp.TOTP(user.mfa_secret)
    if not totp.verify(body.otp):
        _record_failure(db, user)
        _audit(db, "mfa_failed", user=user, result="failure", ip=request.client.host if request.client else "")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid OTP.",
        )
        
    _record_success(db, user)
    _audit(db, "login_success", user=user, ip=request.client.host if request.client else "")

    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )

@router.post("/mfa/setup", response_model=MFASetupResponse, summary="Generate MFA Secret")
def setup_mfa(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled.")
        
    secret = pyotp.random_base32()
    current_user.mfa_secret = secret
    db.add(current_user)
    db.commit()
    
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=current_user.username,
        issuer_name="SentinelShield3"
    )
    return MFASetupResponse(secret=secret, uri=uri)

@router.post("/mfa/enable", summary="Enable MFA")
def enable_mfa(body: MFAEnableRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled.")
        
    if not current_user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup not initiated.")
        
    totp = pyotp.TOTP(current_user.mfa_secret)
    if not totp.verify(body.otp):
        raise HTTPException(status_code=400, detail="Invalid OTP.")
        
    current_user.mfa_enabled = True
    db.add(current_user)
    db.commit()
    return {"message": "MFA enabled successfully."}


@router.post(
    "/token",
    response_model=TokenResponse,
    summary="OAuth2-compatible token endpoint",
    include_in_schema=False,
)
def token_compat(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> TokenResponse:
    """OAuth2 password flow — delegates to login()."""
    return login(
        request=request,
        credentials=LoginRequest(username=form_data.username, password=form_data.password),
        db=db,
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Refresh access token",
)
def refresh_token(
    body: RefreshRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    payload = decode_token(body.refresh_token)

    if payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type.",
        )

    user = _get_user_by_id(db, int(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )

    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/logout", summary="Logout (client-side token invalidation)")
def logout(current_user: User = Depends(get_current_user)) -> dict:
    """
    Signals logout — clients should discard tokens.
    True server-side revocation requires a token blocklist (Redis).
    """
    logger.info("User '%s' logged out.", current_user.username)
    return {"message": "Logged out successfully."}
