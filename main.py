"""
SentinelShield3 — Application Entry Point

Run with:
    uvicorn main:app --host 0.0.0.0 --port 8000 --reload

Author: Gourav Kumar
"""

from app import app  # noqa: F401 — imported so Uvicorn can find it

# Direct execution (dev convenience)
if __name__ == "__main__":
    import uvicorn
    from app.config.settings import settings

    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.RELOAD,
        workers=settings.WORKERS,
        log_level=settings.LOG_LEVEL.lower(),
    )