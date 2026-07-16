"""
SentinelShield3
YARA Detector

Loads and compiles YARA rules from the configured directory and
scans file content or process memory dumps for YARA matches.

Author: Gourav Kumar
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.config.settings import settings
from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


class YaraDetector(BaseDetector):
    """
    YARA-based malware / threat detector.

    Requires the ``yara-python`` package to be installed.
    Falls back gracefully if YARA is not available.
    """

    def __init__(self) -> None:
        super().__init__("YARA Detector")
        self._rules = None
        self._available = self._load_rules()

    # ------------------------------------------------------------------
    # Rule loading
    # ------------------------------------------------------------------

    def _load_rules(self) -> bool:
        """
        Attempt to compile all YARA rules.

        Returns:
            True if rules compiled successfully, False otherwise.
        """
        try:
            import yara  # type: ignore[import]
        except ImportError:
            logger.warning("yara-python not installed — YARA detection disabled.")
            return False

        rules_dir = Path(settings.YARA_RULES_DIR)

        if not rules_dir.exists():
            logger.warning("YARA rules directory not found: %s", rules_dir)
            return False

        rule_files = {
            f.stem: str(f)
            for f in rules_dir.glob("*.yar")
        }
        rule_files.update(
            {
                f.stem: str(f)
                for f in rules_dir.glob("*.yara")
            }
        )

        if not rule_files:
            logger.warning("No YARA rules found in %s", rules_dir)
            return False

        try:
            self._rules = yara.compile(filepaths=rule_files)
            logger.info(
                "Compiled %d YARA rule file(s) from %s",
                len(rule_files),
                rules_dir,
            )
            return True
        except Exception as exc:
            logger.error("Failed to compile YARA rules: %s", exc)
            return False

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Scan file content or bytes against compiled YARA rules.

        Expected fields:
            file_path    : str
            file_content : bytes | str   (optional)
            source_ip    : str           (optional)
        """
        if not self._available or self._rules is None:
            return []

        file_path = str(event.get("file_path", ""))
        content = event.get("file_content")
        src_ip = str(event.get("source_ip", ""))

        alerts: list[dict] = []

        try:
            if content is not None:
                data = content if isinstance(content, bytes) else content.encode("latin-1")
                matches = self._rules.match(data=data)
            elif file_path:
                matches = self._rules.match(filepath=file_path)
            else:
                return []

            for match in matches:
                alerts.append(
                    self._build_alert(
                        rule_name=match.rule,
                        tags=list(match.tags),
                        meta=match.meta,
                        file_path=file_path,
                        src_ip=src_ip,
                    )
                )

        except Exception as exc:
            logger.debug("YARA scan error on '%s': %s", file_path, exc)

        return alerts

    # ------------------------------------------------------------------
    # Alert builder
    # ------------------------------------------------------------------

    def _build_alert(
        self,
        rule_name: str,
        tags: list[str],
        meta: dict,
        file_path: str,
        src_ip: str,
    ) -> dict:
        description = meta.get("description", f"YARA rule '{rule_name}' matched.")
        severity = meta.get("severity", "high").lower()

        return {
            "rule_id": f"YARA-{rule_name.upper()[:20]}",
            "rule_name": f"YARA Match: {rule_name}",
            "category": "malware",
            "severity": severity,
            "source_ip": src_ip,
            "description": (
                f"{description} — file: '{file_path}', tags: {tags}."
            ),
            "mitre_technique_id": "T1204",
            "mitre_technique_name": "User Execution",
            "mitre_tactic": "execution",
        }

    def reload_rules(self) -> None:
        """Reload and recompile YARA rules at runtime."""
        self._available = self._load_rules()
        logger.info("YARA rules reloaded.")
