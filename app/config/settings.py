"""
SentinelShield3
Application Settings

Centralised Pydantic-based configuration loaded from environment
variables and/or a .env file.

Author: Gourav Kumar
"""

from __future__ import annotations

from functools import lru_cache

from dotenv import load_dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

load_dotenv()


class Settings(BaseSettings):
    """
    Application-wide configuration.

    All values can be overridden via environment variables or a .env file.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # ------------------------------------------------------------------
    # Application
    # ------------------------------------------------------------------

    APP_NAME: str = "SentinelShield3"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = "production"

    # ------------------------------------------------------------------
    # Server
    # ------------------------------------------------------------------

    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 1
    RELOAD: bool = False

    # ------------------------------------------------------------------
    # Security / JWT
    # ------------------------------------------------------------------

    SECRET_KEY: str = Field(
        ...,
        description="HMAC-SHA256 signing key — must be at least 32 characters",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # ------------------------------------------------------------------
    # Rate Limiting
    # ------------------------------------------------------------------

    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 100        # max requests per window
    RATE_LIMIT_WINDOW_SECONDS: int = 60   # window length

    # ------------------------------------------------------------------
    # Brute-force Protection
    # ------------------------------------------------------------------

    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15

    # ------------------------------------------------------------------
    # Database
    # ------------------------------------------------------------------

    DATABASE_URL: str = "sqlite:///storage/database/sentinel.db"
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10
    DB_POOL_TIMEOUT: int = 30
    DB_ECHO: bool = False

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "text"          # "text" | "json"
    LOG_FILE: str = "logs/sentinel.log"

    # ------------------------------------------------------------------
    # Threat Intelligence APIs
    # ------------------------------------------------------------------

    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    SHODAN_API_KEY: str = ""
    OTX_API_KEY: str = ""             # AlienVault OTX

    # ------------------------------------------------------------------
    # Log Ingestion
    # ------------------------------------------------------------------

    INGESTION_API_KEY: str = ""       # Key required to push logs to /api/v1/ingest/logs

    # ------------------------------------------------------------------
    # Notifications — Email (SMTP)
    # ------------------------------------------------------------------

    SMTP_ENABLED: bool = False
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "sentinel@example.com"
    SMTP_USE_TLS: bool = True
    ALERT_EMAIL_TO: str = ""          # Comma-separated recipients

    # ------------------------------------------------------------------
    # Notifications — Slack
    # ------------------------------------------------------------------

    SLACK_ENABLED: bool = False
    SLACK_WEBHOOK_URL: str = ""
    SLACK_CHANNEL: str = "#security-alerts"

    # ------------------------------------------------------------------
    # Detection Thresholds
    # ------------------------------------------------------------------

    BRUTE_FORCE_THRESHOLD: int = 10   # failed logins per window
    BRUTE_FORCE_WINDOW_SECONDS: int = 60
    PORT_SCAN_THRESHOLD: int = 20     # distinct ports per window
    PORT_SCAN_WINDOW_SECONDS: int = 30
    ANOMALY_ZSCORE_THRESHOLD: float = 3.0

    # ------------------------------------------------------------------
    # Collectors
    # ------------------------------------------------------------------

    COLLECTOR_INTERVAL_SECONDS: int = 30
    NETWORK_INTERFACE: str | None = None   # None = auto-detect
    PACKET_CAPTURE_ENABLED: bool = False   # requires root/admin
    FILE_MONITOR_PATHS: str = "/etc,/usr/bin,/usr/sbin"

    # ------------------------------------------------------------------
    # Reports
    # ------------------------------------------------------------------

    REPORTS_DIR: str = "reports"

    # ------------------------------------------------------------------
    # Quarantine
    # ------------------------------------------------------------------

    QUARANTINE_DIR: str = "storage/quarantine"

    # ------------------------------------------------------------------
    # YARA / Sigma
    # ------------------------------------------------------------------

    YARA_RULES_DIR: str = "yara_rules"
    SIGMA_RULES_DIR: str = "sigma_rules"

    # ------------------------------------------------------------------
    # CORS
    # ------------------------------------------------------------------

    CORS_ORIGINS: str = "http://localhost:3000,http://localhost:8000"
    CORS_ALLOW_CREDENTIALS: bool = True

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 characters for security."
            )
        return v

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = v.upper()
        if upper not in allowed:
            raise ValueError(f"LOG_LEVEL must be one of {allowed}")
        return upper

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    @property
    def cors_origins_list(self) -> list[str]:
        """Return CORS_ORIGINS as a list."""
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def alert_email_recipients(self) -> list[str]:
        """Return ALERT_EMAIL_TO as a list."""
        return [r.strip() for r in self.ALERT_EMAIL_TO.split(",") if r.strip()]

    @property
    def file_monitor_paths_list(self) -> list[str]:
        """Return FILE_MONITOR_PATHS as a list."""
        return [p.strip() for p in self.FILE_MONITOR_PATHS.split(",") if p.strip()]

    @property
    def is_development(self) -> bool:
        return self.ENVIRONMENT.lower() in {"development", "dev"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return a cached Settings instance.

    Using lru_cache ensures that Settings is instantiated only once
    during the process lifetime.
    """
    return Settings()


# Module-level singleton for easy import
settings: Settings = get_settings()