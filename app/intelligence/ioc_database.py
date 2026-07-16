"""
SentinelShield3
IOC Database

Local Indicator of Compromise (IOC) store backed by the application
SQLite/PostgreSQL database.  Provides fast lookups for IPs, domains,
URLs, and file hashes against threat-intel data.

Author: Gourav Kumar
"""

from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.logger import get_logger
from app.database.database import db_session
from app.database.models import IOCEntry

logger = get_logger(__name__)


class IOCDatabase:
    """
    CRUD interface for the local IOC database.

    Provides:
        - check(type, value)  — is this indicator known-bad?
        - add(type, value, ...) — register a new IOC
        - import_csv / import_json — bulk ingest threat feeds
    """

    VALID_TYPES = frozenset(
        {"ip", "domain", "url", "hash_md5", "hash_sha1", "hash_sha256", "email"}
    )

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def check(self, ioc_type: str, value: str) -> dict | None:
        """
        Return the matching IOCEntry dict if found and active, else None.
        """
        ioc_type = ioc_type.lower().strip()
        value = value.lower().strip()

        with db_session() as db:
            entry = (
                db.query(IOCEntry)
                .filter(
                    IOCEntry.ioc_type == ioc_type,
                    IOCEntry.value == value,
                    IOCEntry.is_active.is_(True),
                )
                .first()
            )

            if entry is None:
                return None

            # Check expiry
            if entry.expires_at and entry.expires_at < datetime.now(UTC):
                return None

            return {
                "id": entry.id,
                "ioc_type": entry.ioc_type,
                "value": entry.value,
                "description": entry.description,
                "source": entry.source,
                "confidence": entry.confidence,
                "tags": entry.tags,
            }

    def check_ip(self, ip: str) -> dict | None:
        return self.check("ip", ip)

    def check_domain(self, domain: str) -> dict | None:
        return self.check("domain", domain)

    def check_hash(self, file_hash: str) -> dict | None:
        """Check a file hash against all hash types."""
        norm = file_hash.lower().strip()
        length = len(norm)

        type_map = {32: "hash_md5", 40: "hash_sha1", 64: "hash_sha256"}
        ioc_type = type_map.get(length)

        if ioc_type is None:
            return None
        return self.check(ioc_type, norm)

    # ------------------------------------------------------------------
    # Add
    # ------------------------------------------------------------------

    def add(
        self,
        ioc_type: str,
        value: str,
        description: str = "",
        source: str = "manual",
        confidence: int = 80,
        tags: str = "",
    ) -> IOCEntry:
        """
        Add a new IOC entry.  Does not raise if it already exists —
        instead updates the existing record.
        """
        ioc_type = ioc_type.lower()

        if ioc_type not in self.VALID_TYPES:
            raise ValueError(f"Invalid IOC type '{ioc_type}'. Valid: {self.VALID_TYPES}")

        with db_session() as db:
            existing = (
                db.query(IOCEntry)
                .filter(
                    IOCEntry.ioc_type == ioc_type,
                    IOCEntry.value == value.lower(),
                )
                .first()
            )

            if existing:
                existing.confidence = confidence
                existing.description = description or existing.description
                existing.source = source
                existing.is_active = True
                db.add(existing)
                return existing

            entry = IOCEntry(
                ioc_type=ioc_type,
                value=value.lower(),
                description=description,
                source=source,
                confidence=confidence,
                tags=tags,
                is_active=True,
            )
            db.add(entry)
            return entry

    # ------------------------------------------------------------------
    # Bulk import
    # ------------------------------------------------------------------

    def import_csv(
        self,
        file_path: str | Path,
        ioc_type_col: str = "type",
        value_col: str = "value",
        source: str = "csv_import",
    ) -> int:
        """
        Import IOCs from a CSV file.

        Expected columns: type, value, (optional) description, confidence

        Returns the number of records imported.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"IOC CSV file not found: {path}")

        count = 0
        with path.open(encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ioc_type = row.get(ioc_type_col, "").strip().lower()
                value = row.get(value_col, "").strip()
                if not ioc_type or not value:
                    continue
                try:
                    self.add(
                        ioc_type=ioc_type,
                        value=value,
                        description=row.get("description", ""),
                        source=source,
                        confidence=int(row.get("confidence", 80)),
                    )
                    count += 1
                except Exception as exc:
                    logger.debug("Skipping row — %s: %s", exc, row)

        logger.info("Imported %d IOCs from %s", count, path)
        return count

    def import_json(
        self,
        file_path: str | Path,
        source: str = "json_import",
    ) -> int:
        """
        Import IOCs from a JSON file.

        Expected format: list of objects with 'type', 'value' keys.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"IOC JSON file not found: {path}")

        records: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
        count = 0

        for record in records:
            ioc_type = str(record.get("type", "")).lower()
            value = str(record.get("value", ""))
            if not ioc_type or not value:
                continue
            try:
                self.add(
                    ioc_type=ioc_type,
                    value=value,
                    description=record.get("description", ""),
                    source=record.get("source", source),
                    confidence=int(record.get("confidence", 80)),
                    tags=record.get("tags", ""),
                )
                count += 1
            except Exception as exc:
                logger.debug("Skipping record — %s: %s", exc, record)

        logger.info("Imported %d IOCs from %s", count, path)
        return count

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def stats(self) -> dict:
        with db_session() as db:
            total = db.query(IOCEntry).filter(IOCEntry.is_active.is_(True)).count()
            by_type: dict[str, int] = {}

            for ioc_type in self.VALID_TYPES:
                count = (
                    db.query(IOCEntry)
                    .filter(
                        IOCEntry.ioc_type == ioc_type,
                        IOCEntry.is_active.is_(True),
                    )
                    .count()
                )
                if count:
                    by_type[ioc_type] = count

            return {"total": total, "by_type": by_type}


# Module-level singleton
ioc_database = IOCDatabase()
