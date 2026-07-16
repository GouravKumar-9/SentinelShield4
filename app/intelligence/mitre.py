"""
SentinelShield3
MITRE ATT&CK Mapper

Maps detection alert rule IDs and technique IDs to MITRE ATT&CK
tactics, techniques, and sub-techniques using the local mapping YAML.

Author: Gourav Kumar
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.logger import get_logger

logger = get_logger(__name__)

_MAPPING_FILE = Path(__file__).parent.parent / "config" / "mitre_mapping.yaml"


@lru_cache(maxsize=1)
def _load_mapping() -> dict[str, Any]:
    """Load and cache the MITRE mapping YAML."""
    if not _MAPPING_FILE.exists():
        logger.warning("MITRE mapping file not found: %s", _MAPPING_FILE)
        return {}
    try:
        with _MAPPING_FILE.open(encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as exc:
        logger.error("Failed to load MITRE mapping: %s", exc)
        return {}


class MITREMapper:
    """
    Look up MITRE ATT&CK information for a technique ID or rule name.
    """

    def lookup_technique(self, technique_id: str) -> dict[str, Any]:
        """
        Return ATT&CK metadata for a technique ID (e.g. "T1110").

        Returns dict with: id, name, tactic, description, url
        Returns {} if not found.
        """
        mapping = _load_mapping()
        techniques = mapping.get("techniques", {})
        result = techniques.get(technique_id.upper())
        if result:
            return {"id": technique_id.upper(), **result}
        return {}

    def enrich_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        """
        Add MITRE ATT&CK context to an alert dict (in-place + returned).

        If ``mitre_technique_id`` is present in the alert, attempts to
        populate ``mitre_technique_name``, ``mitre_tactic``, and
        ``mitre_url`` if they are missing.
        """
        technique_id = alert.get("mitre_technique_id")
        if not technique_id:
            return alert

        info = self.lookup_technique(technique_id)
        if not info:
            return alert

        alert.setdefault("mitre_technique_name", info.get("name", ""))
        alert.setdefault("mitre_tactic", info.get("tactic", ""))
        alert["mitre_url"] = (
            f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
        )

        return alert

    def get_all_tactics(self) -> list[str]:
        mapping = _load_mapping()
        tactics = set()
        for tech in mapping.get("techniques", {}).values():
            tactic = tech.get("tactic")
            if tactic:
                tactics.add(tactic)
        return sorted(tactics)


# Module-level singleton
mitre = MITREMapper()
