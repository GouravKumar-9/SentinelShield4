"""
SentinelShield3
AbuseIPDB Intelligence Client

Queries the AbuseIPDB v2 API for IP address abuse confidence scores.

Author: Gourav Kumar
"""

from __future__ import annotations

from typing import Any

import requests
from cachetools import TTLCache

from app.config.settings import settings
from app.core.exceptions import AbuseIPDBError
from app.core.logger import get_logger

logger = get_logger(__name__)

_CACHE: TTLCache = TTLCache(maxsize=1000, ttl=3600)

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBClient:
    """
    AbuseIPDB API v2 client.

    Returns abuse confidence score, ISP, country, and usage type.
    """

    def __init__(self) -> None:
        self._enabled = bool(settings.ABUSEIPDB_API_KEY)
        if not self._enabled:
            logger.warning("AbuseIPDB API key not configured — lookups disabled.")

    def check_ip(self, ip: str, max_age_days: int = 30) -> dict[str, Any]:
        """
        Query AbuseIPDB for an IP's abuse history.

        Returns:
            dict with keys: found, ip, abuse_confidence_score, isp, country,
                            usage_type, is_tor, total_reports, last_reported_at
        """
        if not self._enabled:
            return {}

        if ip in _CACHE:
            return _CACHE[ip]

        try:
            resp = requests.get(
                f"{ABUSEIPDB_BASE}/check",
                headers={
                    "Key": settings.ABUSEIPDB_API_KEY,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": ip,
                    "maxAgeInDays": max_age_days,
                    "verbose": False,
                },
                timeout=10,
            )

            if resp.status_code == 429:
                raise AbuseIPDBError("AbuseIPDB rate limit exceeded.")

            if resp.status_code == 401:
                raise AbuseIPDBError("Invalid AbuseIPDB API key.")

            resp.raise_for_status()
            data = resp.json().get("data", {})

            result: dict[str, Any] = {
                "found": True,
                "ip": data.get("ipAddress", ip),
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "isp": data.get("isp", ""),
                "country": data.get("countryCode", ""),
                "usage_type": data.get("usageType", ""),
                "is_tor": data.get("isTor", False),
                "total_reports": data.get("totalReports", 0),
                "last_reported_at": data.get("lastReportedAt", ""),
            }

            _CACHE[ip] = result
            return result

        except AbuseIPDBError:
            raise
        except Exception as exc:
            logger.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
            return {}

    def is_malicious(self, ip: str, threshold: int = 25) -> bool:
        """
        Return True if the IP has an abuse confidence score >= threshold.
        """
        result = self.check_ip(ip)
        score = result.get("abuse_confidence_score", 0)
        return score >= threshold


# Module-level singleton
abuseipdb = AbuseIPDBClient()
