"""
SentinelShield3
Quarantine Module

Moves suspicious files to an isolated quarantine directory with
SHA-256 hash verification and restore capability.

Author: Gourav Kumar
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from app.config.settings import settings
from app.core.logger import get_logger

logger = get_logger(__name__)

_QUARANTINE_DIR = Path(settings.QUARANTINE_DIR)
_MANIFEST_FILE = _QUARANTINE_DIR / "manifest.json"


def _load_manifest() -> dict:
    if _MANIFEST_FILE.exists():
        try:
            return json.loads(_MANIFEST_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_manifest(manifest: dict) -> None:
    _QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    _MANIFEST_FILE.write_text(
        json.dumps(manifest, indent=2, default=str),
        encoding="utf-8",
    )


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()


class Quarantine:
    """
    File quarantine manager.

    Operations:
        quarantine(path)  — move file to quarantine
        restore(entry_id) — move file back to original location
        list()            — list quarantined files
        delete(entry_id)  — permanently remove from quarantine
    """

    def quarantine(self, file_path: str | Path) -> dict:
        """
        Move a file to the quarantine directory.

        Returns a dict entry recorded in the manifest.
        Raises FileNotFoundError if the file does not exist.
        Raises PermissionError if the file cannot be moved.
        """
        src = Path(file_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"File not found: {src}")

        _QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

        original_hash = _sha256(src)
        timestamp = datetime.now(UTC).isoformat()
        entry_id = f"{timestamp[:19].replace(':', '-')}_{src.name}"
        dest = _QUARANTINE_DIR / entry_id

        shutil.move(str(src), str(dest))

        entry = {
            "id": entry_id,
            "original_path": str(src),
            "quarantine_path": str(dest),
            "original_hash": original_hash,
            "quarantined_at": timestamp,
            "restored": False,
        }

        manifest = _load_manifest()
        manifest[entry_id] = entry
        _save_manifest(manifest)

        logger.warning("Quarantined file: %s → %s", src, dest)
        return entry

    def restore(self, entry_id: str) -> dict:
        """
        Restore a quarantined file to its original location.

        Verifies SHA-256 hash before restoring.
        """
        manifest = _load_manifest()
        entry = manifest.get(entry_id)

        if not entry:
            raise KeyError(f"Quarantine entry not found: {entry_id}")

        if entry.get("restored"):
            raise ValueError(f"Entry {entry_id} has already been restored.")

        src = Path(entry["quarantine_path"])
        if not src.exists():
            raise FileNotFoundError(f"Quarantined file missing: {src}")

        current_hash = _sha256(src)
        if current_hash != entry["original_hash"]:
            raise ValueError(
                f"Hash mismatch for {entry_id}: "
                f"expected {entry['original_hash']}, got {current_hash}"
            )

        dest = Path(entry["original_path"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dest))

        entry["restored"] = True
        entry["restored_at"] = datetime.now(UTC).isoformat()
        manifest[entry_id] = entry
        _save_manifest(manifest)

        logger.info("Restored quarantined file: %s", dest)
        return entry

    def list_quarantined(self) -> list[dict]:
        """Return all quarantine manifest entries."""
        manifest = _load_manifest()
        return sorted(manifest.values(), key=lambda e: e["quarantined_at"], reverse=True)

    def delete(self, entry_id: str) -> None:
        """Permanently delete a quarantined file."""
        manifest = _load_manifest()
        entry = manifest.get(entry_id)

        if not entry:
            raise KeyError(f"Quarantine entry not found: {entry_id}")

        path = Path(entry["quarantine_path"])
        if path.exists():
            path.unlink()

        del manifest[entry_id]
        _save_manifest(manifest)
        logger.info("Permanently deleted quarantined file: %s", entry_id)


# Module-level singleton
quarantine = Quarantine()
