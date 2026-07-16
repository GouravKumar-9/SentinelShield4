"""
SentinelShield3
API Routes

Registers all FastAPI routers under /api/v1.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_analyst, require_admin
from app.api.dependencies import PaginationParams
from app.config.settings import settings
from app.core.logger import get_logger
from app.database.database import get_db, ping
from app.database.models import Alert, Asset, Event, Incident, IOCEntry, User
from app.intelligence.enrichment import enrichment_service
from app.intelligence.ioc_database import ioc_database
from app.models.alert import AlertCreate, AlertListResponse, AlertResponse, AlertUpdate
from app.models.asset import AssetCreate, AssetListResponse, AssetResponse, AssetUpdate
from app.models.event import EventListResponse, EventResponse
from app.models.incident import IncidentCreate, IncidentListResponse, IncidentResponse, IncidentUpdate
from app.models.user import UserCreate, UserListResponse, UserResponse, UserUpdate

logger = get_logger(__name__)

api_router = APIRouter(prefix="/api/v1")


# ===========================================================================
# System
# ===========================================================================

system_router = APIRouter(prefix="/system", tags=["System"])


@system_router.get("/health", summary="Health check")
def health() -> dict:
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "timestamp": datetime.now(UTC).isoformat(),
        "database": "ok" if ping() else "unavailable",
    }


@system_router.get("/version", summary="Version info")
def version() -> dict:
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
    }


# ===========================================================================
# Alerts
# ===========================================================================

alerts_router = APIRouter(prefix="/alerts", tags=["Alerts"])


@alerts_router.get("", response_model=AlertListResponse, summary="List alerts")
def list_alerts(
    severity: str | None = Query(None),
    status: str | None = Query(None),
    source_ip: str | None = Query(None),
    pagination: PaginationParams = Depends(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AlertListResponse:
    q = db.query(Alert)
    if severity:
        q = q.filter(Alert.severity == severity.lower())
    if status:
        q = q.filter(Alert.status == status.lower())
    if source_ip:
        q = q.filter(Alert.source_ip == source_ip)

    total = q.count()
    items = (
        q.order_by(desc(Alert.created_at))
        .offset(pagination.offset)
        .limit(pagination.limit)
        .all()
    )

    return AlertListResponse(
        total=total,
        page=pagination.page,
        page_size=pagination.page_size,
        items=[AlertResponse.model_validate(a) for a in items],
    )


@alerts_router.post("", response_model=AlertResponse, status_code=201, summary="Create alert")
def create_alert(
    payload: AlertCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AlertResponse:
    alert = Alert(**payload.model_dump())
    db.add(alert)
    db.flush()
    db.refresh(alert)
    
    resp = AlertResponse.model_validate(alert)
    
    # Publish to event bus for real-time WebSockets
    from app.core.event_bus import event_bus
    event_bus.publish("alert_created", resp.model_dump(mode="json"))
    
    return resp


@alerts_router.get("/{alert_id}", response_model=AlertResponse, summary="Get alert")
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AlertResponse:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return AlertResponse.model_validate(alert)


@alerts_router.patch("/{alert_id}", response_model=AlertResponse, summary="Update alert")
def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AlertResponse:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(alert, field, value)

    db.add(alert)
    db.flush()
    db.refresh(alert)
    return AlertResponse.model_validate(alert)


@alerts_router.delete("/{alert_id}", status_code=204, summary="Delete alert")
def delete_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> None:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    db.delete(alert)


@alerts_router.get("/{alert_id}/enrich", summary="Enrich alert with threat intelligence")
def enrich_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    event = {
        "source_ip": alert.source_ip,
        "file_hash": None,
    }
    return enrichment_service.enrich_event(event)


@alerts_router.get("/stats/summary", summary="Alert statistics")
def alert_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    total = db.query(Alert).count()
    by_severity = {
        row[0]: row[1]
        for row in db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    }
    by_status = {
        row[0]: row[1]
        for row in db.query(Alert.status, func.count(Alert.id))
        .group_by(Alert.status)
        .all()
    }
    return {
        "total": total,
        "by_severity": by_severity,
        "by_status": by_status,
    }


# ===========================================================================
# Incidents
# ===========================================================================

incidents_router = APIRouter(prefix="/incidents", tags=["Incidents"])


@incidents_router.get("", response_model=IncidentListResponse)
def list_incidents(
    severity: str | None = Query(None),
    resolved: bool | None = Query(None),
    pagination: PaginationParams = Depends(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentListResponse:
    q = db.query(Incident)
    if severity:
        q = q.filter(Incident.severity == severity)
    if resolved is not None:
        q = q.filter(Incident.resolved == resolved)

    total = q.count()
    items = (
        q.order_by(desc(Incident.created_at))
        .offset(pagination.offset)
        .limit(pagination.limit)
        .all()
    )
    return IncidentListResponse(
        total=total, page=pagination.page, page_size=pagination.page_size,
        items=[IncidentResponse.model_validate(i) for i in items],
    )


@incidents_router.post("", response_model=IncidentResponse, status_code=201)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> IncidentResponse:
    incident = Incident(**payload.model_dump())
    db.add(incident)
    db.flush()
    db.refresh(incident)
    return IncidentResponse.model_validate(incident)


@incidents_router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentResponse:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return IncidentResponse.model_validate(incident)


@incidents_router.patch("/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> IncidentResponse:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(incident, field, value)

    if payload.resolved:
        incident.resolved_at = datetime.now(UTC)
        incident.status = "resolved"

    db.add(incident)
    db.flush()
    db.refresh(incident)
    return IncidentResponse.model_validate(incident)

from app.core.ai_summarizer import ai_summarizer

@incidents_router.get("/{incident_id}/summary", summary="Generate AI summary for incident")
def get_incident_summary(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
        
    alerts = db.query(Alert).filter(Alert.incident_id == incident_id).all()
    summary = ai_summarizer.generate_summary(incident, alerts)
    
    return {"summary": summary}


# ===========================================================================
# Events
# ===========================================================================

events_router = APIRouter(prefix="/events", tags=["Events"])


@events_router.get("", response_model=EventListResponse)
def list_events(
    event_type: str | None = Query(None),
    pagination: PaginationParams = Depends(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EventListResponse:
    q = db.query(Event)
    if event_type:
        q = q.filter(Event.event_type == event_type)

    total = q.count()
    items = (
        q.order_by(desc(Event.created_at))
        .offset(pagination.offset)
        .limit(pagination.limit)
        .all()
    )
    return EventListResponse(
        total=total, page=pagination.page, page_size=pagination.page_size,
        items=[EventResponse.model_validate(e) for e in items],
    )

@events_router.get("/stats/summary")
def get_event_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Return summary of events grouped by category."""
    counts = db.query(Event.event_type, func.count(Event.id)).group_by(Event.event_type).all()
    by_category = {c[0]: c[1] for c in counts if c[0]}
    
    total = sum(by_category.values())
    
    return {
        "total": total,
        "by_category": by_category
    }


# ===========================================================================
# Assets
# ===========================================================================

assets_router = APIRouter(prefix="/assets", tags=["Assets"])


@assets_router.get("", response_model=AssetListResponse)
def list_assets(
    pagination: PaginationParams = Depends(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetListResponse:
    total = db.query(Asset).count()
    items = (
        db.query(Asset)
        .offset(pagination.offset)
        .limit(pagination.limit)
        .all()
    )
    return AssetListResponse(
        total=total, page=pagination.page, page_size=pagination.page_size,
        items=[AssetResponse.model_validate(a) for a in items],
    )


@assets_router.post("", response_model=AssetResponse, status_code=201)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetResponse:
    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.flush()
    db.refresh(asset)
    return AssetResponse.model_validate(asset)


@assets_router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: int,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetResponse:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")

    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(asset, field, value)

    db.add(asset)
    db.flush()
    db.refresh(asset)
    return AssetResponse.model_validate(asset)


@assets_router.delete("/{asset_id}", status_code=204)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> None:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    db.delete(asset)


# ===========================================================================
# Intelligence / IOC
# ===========================================================================

intel_router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence"])


@intel_router.get("/ioc/stats", summary="IOC database statistics")
def ioc_stats(current_user: User = Depends(get_current_user)) -> dict:
    return ioc_database.stats()


@intel_router.get("/enrich/ip/{ip}", summary="Enrich IP address")
def enrich_ip(
    ip: str,
    current_user: User = Depends(get_current_user),
) -> dict:
    return enrichment_service.enrich_ip(ip)


@intel_router.get("/enrich/hash/{file_hash}", summary="Enrich file hash")
def enrich_hash(
    file_hash: str,
    current_user: User = Depends(get_current_user),
) -> dict:
    return enrichment_service.enrich_hash(file_hash)


# ===========================================================================
# Users (admin only)
# ===========================================================================

users_router = APIRouter(prefix="/users", tags=["Users"])


@users_router.get("", response_model=UserListResponse)
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserListResponse:
    users = db.query(User).all()
    return UserListResponse(
        total=len(users),
        items=[UserResponse.model_validate(u) for u in users],
    )


@users_router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@users_router.post("", response_model=UserResponse, status_code=201)
def create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> UserResponse:
    from app.database.database import User as DBUser
    from passlib.context import CryptContext

    # Check for duplicate username
    existing = db.query(DBUser).filter(DBUser.username == payload.username).first()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists.")

    pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
    new_user = DBUser(
        username=payload.username,
        email=payload.email,
        password_hash=pwd_ctx.hash(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    db.flush()
    db.refresh(new_user)
    return UserResponse.model_validate(new_user)


@users_router.delete("/{user_id}", status_code=204)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> None:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account.")
    db.delete(user)
    db.flush()


@users_router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    payload: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> UserResponse:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(user, field, value)

    db.add(user)
    db.flush()
    db.refresh(user)
    return UserResponse.model_validate(user)


# ===========================================================================
# Register all sub-routers
# ===========================================================================

api_router.include_router(system_router)
api_router.include_router(alerts_router)
api_router.include_router(incidents_router)
api_router.include_router(events_router)
api_router.include_router(assets_router)
api_router.include_router(intel_router)
api_router.include_router(users_router)

from app.api.reports import router as reports_router
api_router.include_router(reports_router, prefix="/reports", tags=["Reports"])
