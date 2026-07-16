"""
SentinelShield3
FastAPI Application Factory

Creates and configures the FastAPI application with all routers,
middleware, and startup/shutdown lifecycle hooks.

Author: Gourav Kumar
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.api.auth import router as auth_router
from app.api.routes import api_router
from app.api.websocket import register_event_bridge, ws_router
from app.api.ingestion import router as ingestion_router
from app.config.settings import settings
from app.core.engine import engine as sentinel_engine
from app.core.logger import get_logger, setup_logging
from app.database.database import create_tables
import os
from fastapi.staticfiles import StaticFiles
from app.dashboard.views import router as dashboard_router

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Runs on startup, yields, then runs on shutdown.
    """
    # Setup logging
    setup_logging(
        level=settings.LOG_LEVEL,
        log_format=settings.LOG_FORMAT,
        log_file=settings.LOG_FILE,
    )

    logger.info("Starting %s v%s", settings.APP_NAME, settings.APP_VERSION)

    # Create database tables
    create_tables()
    logger.info("Database tables verified.")

    # Start the core sentinel engine
    sentinel_engine.start()

    # Register WebSocket event bridge
    register_event_bridge()

    logger.info("SentinelShield3 is ready.")

    yield  # <-- application runs here

    # Shutdown
    logger.info("Shutting down SentinelShield3...")
    sentinel_engine.shutdown()
    logger.info("Shutdown complete.")


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    """
    Create and configure the FastAPI application.
    """
    app = FastAPI(
        title="SentinelShield3",
        description=(
            "Advanced Intrusion Detection, Endpoint Detection & Response, "
            "Threat Intelligence and Web Protection Platform"
        ),
        version=settings.APP_VERSION,
        docs_url="/docs" if settings.DEBUG else None,
        redoc_url="/redoc" if settings.DEBUG else None,
        lifespan=lifespan,
    )

    # --- Middleware ---

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Trusted host (security)
    if not settings.DEBUG:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])

    # --- Routers ---
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(ingestion_router, prefix="/api/v1")
    app.include_router(api_router)
    app.include_router(ws_router)
    app.include_router(dashboard_router)
    
    # --- Static Files ---
    static_dir = os.path.join(os.path.dirname(__file__), "dashboard", "static")
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    return app


app = create_app()
