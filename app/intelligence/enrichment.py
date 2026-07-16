"""
SentinelShield3
Threat Intelligence Enrichment Orchestrator

Fans-out to multiple intelligence sources (AbuseIPDB, VirusTotal, IOC DB)
and aggregates results into a single enriched context dict.

Author: Gourav Kumar
"""

from __future__ import annotations

import asyncio
import concurrent.futures
from typing import Any

from app.core.logger import get_logger
from app.intelligence.abuseipdb import abuseipdb
from app.intelligence.ioc_database import ioc_database
from app.intelligence.virustotal import virustotal

logger = get_logger(__name__)


class EnrichmentService:
    """
    Enriches a security event with threat intelligence from multiple sources.

    All external lookups are run concurrently in a thread pool to minimize
    latency.
    """

    def __init__(self, max_workers: int = 4) -> None:
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="enrich",
        )

    def enrich_ip(self, ip: str) -> dict[str, Any]:
        """
        Enrich a single IP address.

        Returns::

            {
                "ip": "1.2.3.4",
                "ioc_match": {...} | None,
                "abuseipdb": {...},
                "virustotal": {...},
                "verdict": "malicious" | "suspicious" | "clean" | "unknown",
                "score": 0-100,
            }
        """
        futures = {
            "ioc": self._executor.submit(ioc_database.check_ip, ip),
            "abuse": self._executor.submit(abuseipdb.check_ip, ip),
            "vt": self._executor.submit(virustotal.lookup_ip, ip),
        }

        results = {}
        for key, future in futures.items():
            try:
                results[key] = future.result(timeout=15)
            except Exception as exc:
                logger.debug("Enrichment source '%s' failed for %s: %s", key, ip, exc)
                results[key] = {}

        ioc_match = results.get("ioc")
        abuse_data = results.get("abuse", {})
        vt_data = results.get("vt", {})

        score = self._compute_score(
            ioc_match=ioc_match,
            abuse_score=abuse_data.get("abuse_confidence_score", 0),
            vt_malicious=vt_data.get("malicious", 0),
        )

        verdict = self._verdict(score)

        return {
            "ip": ip,
            "ioc_match": ioc_match,
            "abuseipdb": abuse_data,
            "virustotal": vt_data,
            "verdict": verdict,
            "score": score,
        }

    def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        """
        Enrich a file hash (MD5/SHA1/SHA256).
        """
        futures = {
            "ioc": self._executor.submit(ioc_database.check_hash, file_hash),
            "vt": self._executor.submit(virustotal.lookup_hash, file_hash),
        }

        results = {}
        for key, future in futures.items():
            try:
                results[key] = future.result(timeout=15)
            except Exception as exc:
                logger.debug("Hash enrichment source '%s' failed: %s", key, exc)
                results[key] = {}

        ioc_match = results.get("ioc")
        vt_data = results.get("vt", {})

        score = self._compute_score(
            ioc_match=ioc_match,
            abuse_score=0,
            vt_malicious=vt_data.get("malicious", 0),
        )

        return {
            "hash": file_hash,
            "ioc_match": ioc_match,
            "virustotal": vt_data,
            "verdict": self._verdict(score),
            "score": score,
        }

    def enrich_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """
        Enrich a detection event with intelligence for all observable fields.
        """
        enrichment: dict[str, Any] = {}

        src_ip = event.get("source_ip") or event.get("src_ip")
        file_hash = event.get("file_hash")

        if src_ip:
            enrichment["source_ip_intel"] = self.enrich_ip(src_ip)

        if file_hash:
            enrichment["file_hash_intel"] = self.enrich_hash(file_hash)

        return enrichment

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_score(
        ioc_match: dict | None,
        abuse_score: int,
        vt_malicious: int,
    ) -> int:
        """Combine sources into a 0-100 threat score."""
        score = 0

        if ioc_match:
            score += min(ioc_match.get("confidence", 80), 50)

        # AbuseIPDB: 50% of its score added as up to 30 pts
        score += int(abuse_score * 0.30)

        # VT: each malicious engine adds 4 pts (capped at 40)
        score += min(vt_malicious * 4, 40)

        return min(score, 100)

    @staticmethod
    def _verdict(score: int) -> str:
        if score >= 70:
            return "malicious"
        if score >= 35:
            return "suspicious"
        if score > 0:
            return "low-risk"
        return "unknown"


# Module-level singleton
enrichment_service = EnrichmentService()
