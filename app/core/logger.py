"""
SentinelShield3
Structured Logger

Provides a thread-safe, structured logging setup with support for
both human-readable (coloured) and machine-readable (JSON) output.

Author: Gourav Kumar
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# JSON Formatter
# ---------------------------------------------------------------------------

class JsonFormatter(logging.Formatter):
    """
    Emit log records as JSON lines — ideal for log-aggregation pipelines
    (Elasticsearch, Splunk, Loki, etc.).
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        # Attach any extra fields provided via LogRecord
        for key, value in record.__dict__.items():
            if key.startswith("extra_"):
                payload[key[6:]] = value

        return json.dumps(payload, default=str)


# ---------------------------------------------------------------------------
# Coloured Text Formatter (development)
# ---------------------------------------------------------------------------

LEVEL_COLOURS = {
    "DEBUG":    "\033[36m",   # Cyan
    "INFO":     "\033[32m",   # Green
    "WARNING":  "\033[33m",   # Yellow
    "ERROR":    "\033[31m",   # Red
    "CRITICAL": "\033[35m",   # Magenta
}
RESET = "\033[0m"


class ColouredFormatter(logging.Formatter):
    """
    Human-friendly coloured log output for local development.
    """

    FMT = "%(asctime)s  {colour}%(levelname)-8s{reset}  %(name)-35s  %(message)s"

    def format(self, record: logging.LogRecord) -> str:
        colour = LEVEL_COLOURS.get(record.levelname, "")
        formatter = logging.Formatter(
            self.FMT.format(colour=colour, reset=RESET),
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        return formatter.format(record)


# ---------------------------------------------------------------------------
# Logger Factory
# ---------------------------------------------------------------------------

_configured = False


def _configure_root_logger(
    level: str = "INFO",
    log_format: str = "text",
    log_file: str | None = "logs/sentinel.log",
) -> None:
    """
    Configure the root logger exactly once.

    Args:
        level:      Log level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_format: "text" for coloured output, "json" for structured output.
        log_file:   Path to the log file. Set to None or "" to disable.
    """
    global _configured

    if _configured:
        return

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Remove any default handlers
    root.handlers.clear()

    # --- Console Handler ---
    console_handler = logging.StreamHandler(sys.stdout)
    if log_format.lower() == "json":
        console_handler.setFormatter(JsonFormatter())
    else:
        console_handler.setFormatter(ColouredFormatter())
    root.addHandler(console_handler)

    # --- File Handler ---
    if log_file:
        file_path = Path(log_file)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            file_path,
            maxBytes=10 * 1024 * 1024,   # 10 MB
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(JsonFormatter())
        root.addHandler(file_handler)

    # Silence noisy third-party loggers
    for noisy in ("uvicorn.access", "sqlalchemy.engine", "scapy.runtime"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _configured = True


# Import here (after class definition) to avoid circular imports at module top
import logging.handlers  # noqa: E402


def setup_logging(
    level: str = "INFO",
    log_format: str = "text",
    log_file: str = "logs/sentinel.log",
) -> None:
    """
    Public entry-point called once at application startup.
    """
    _configure_root_logger(level=level, log_format=log_format, log_file=log_file)


def get_logger(name: str) -> logging.Logger:
    """
    Return a named logger.

    Usage::

        from app.core.logger import get_logger

        logger = get_logger(__name__)
        logger.info("Something happened")
    """
    return logging.getLogger(name)