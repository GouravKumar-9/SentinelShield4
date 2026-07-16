"""
SentinelShield3
VirusTotal Intelligence Client

Queries the VirusTotal API v3 for hash reputation, URL analysis,
and IP-address reports.

Author: Gourav Kumar
"""

from __future__ import annotations

import hashlib
from typing import Any

import requests
from cachetools import TTLCache

from app.config.settings import settings
from app.core.exceptions import VirusTotalError
from app.core.logger import get_logger

logger = get_logger(__name__)

# Cache VT results for 1 hour
_CACHE: TTLCache = TTLCache(maxsize=500, ttl=3600)

VT_BASE = "https://www.virustotal.com/api/v3"


def _headers() -> dict[str, str]:
    return {"x-apikey": settings.VIRUSTOTAL_API_KEY, "Accept": "application/json"}


def _cache_key(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()


class VirusTotalClient:
    """
    VirusTotal API v3 client.

    Methods:
        lookup_hash(hash_value)   — SHA-256 / MD5 / SHA-1 file hash
        lookup_ip(ip)             — IP address reputation
        lookup_url(url)           — URL reputation
    """

    def __init__(self) -> None:
        self._enabled = bool(settings.VIRUSTOTAL_API_KEY)
        if not self._enabled:
            logger.warning("VirusTotal API key not configured — VT lookups disabled.")

    # ------------------------------------------------------------------
    # Hash Lookup
    # ------------------------------------------------------------------

    def lookup_hash(self, hash_value: str) -> dict[str, Any]:
        """
        Retrieve a file's VirusTotal report by hash.

        Returns a normalised dict with ``malicious``, ``suspicious``,
        ``harmless``, ``undetected`` and ``threat_names`` fields.
        """
        if not self._enabled:
            return {}

        key = _cache_key("hash", hash_value)
        if key in _CACHE:
            return _CACHE[key]

        try:
            resp = requests.get(
                f"{VT_BASE}/files/{hash_value}",
                headers=_headers(),
                timeout=10,
            )

            if resp.status_code == 404:
                result: dict[str, Any] = {"found": False}
                _CACHE[key] = result
                return result

            if resp.status_code == 401:
                raise VirusTotalError("Invalid VirusTotal API key.")

            resp.raise_for_status()
            data = resp.json()
            result = self._parse_file(data)
            _CACHE[key] = result
            return result

        except VirusTotalError:
            raise
        except Exception as exc:
            logger.warning("VirusTotal hash lookup failed: %s", exc)
            return {}

    # ------------------------------------------------------------------
    # IP Lookup
    # ------------------------------------------------------------------

    def lookup_ip(self, ip: str) -> dict[str, Any]:
        if not self._enabled:
            return {}

        key = _cache_key("ip", ip)
        if key in _CACHE:
            return _CACHE[key]

        try:
            resp = requests.get(
                f"{VT_BASE}/ip_addresses/{ip}",
                headers=_headers(),
                timeout=10,
            )

            if resp.status_code in {404, 400}:
                return {"found": False}

            resp.raise_for_status()
            data = resp.json()
            result = self._parse_network(data, ip)
            _CACHE[key] = result
            return result

        except Exception as exc:
            logger.warning("VirusTotal IP lookup failed for %s: %s", ip, exc)
            return {}

    # ------------------------------------------------------------------
    # URL Lookup
    # ------------------------------------------------------------------

    def lookup_url(self, url: str) -> dict[str, Any]:
        if not self._enabled:
            return {}

        import base64
        # VT v3 requires base64url-encoded URL (without padding)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        key = _cache_key("url", url)
        if key in _CACHE:
            return _CACHE[key]

        try:
            resp = requests.get(
                f"{VT_BASE}/urls/{url_id}",
                headers=_headers(),
                timeout=10,
            )

            if resp.status_code in {404, 400}:
                return {"found": False}

            resp.raise_for_status()
            data = resp.json()
            result = self._parse_network(data, url)
            _CACHE[key] = result
            return result

        except Exception as exc:
            logger.warning("VirusTotal URL lookup failed: %s", exc)
            return {}

    # ------------------------------------------------------------------
    # Response parsers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_file(data: dict) -> dict[str, Any]:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        names = list(attrs.get("popular_threat_classification", {})
                     .get("popular_threat_name", []))

        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "threat_names": [n.get("value") for n in names],
            "type_description": attrs.get("type_description", ""),
            "reputation": attrs.get("reputation", 0),
        }

    @staticmethod
    def _parse_network(data: dict, target: str) -> dict[str, Any]:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "found": True,
            "target": target,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "reputation": attrs.get("reputation", 0),
            "country": attrs.get("country", ""),
            "as_owner": attrs.get("as_owner", ""),
        }


# Module-level singleton
virustotal = VirusTotalClient()
