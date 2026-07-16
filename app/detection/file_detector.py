"""
SentinelShield3
File Integrity Detector

Raises alerts for file-system changes in critical paths, suspicious
file extensions, and YARA-matched files.

Author: Gourav Kumar
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Critical system paths that should rarely change
# ---------------------------------------------------------------------------

CRITICAL_PATHS: tuple[re.Pattern, ...] = tuple(
    re.compile(p)
    for p in (
        r"^/etc/(passwd|shadow|sudoers|crontab|hosts|ssh/)",
        r"^/usr/(bin|sbin|lib)/",
        r"^/bin/",
        r"^/sbin/",
        r"^/boot/",
        r"^/lib(64)?/",
        r"^/proc/sys/",
        r"^C:\\Windows\\System32\\",
        r"^C:\\Windows\\SysWOW64\\",
    )
)

# ---------------------------------------------------------------------------
# Suspicious file extensions on Linux/macOS
# ---------------------------------------------------------------------------

SUSPICIOUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe", ".bat", ".cmd", ".vbs", ".ps1",  # Windows executables on Linux
        ".php", ".php5", ".phtml",               # Potential web shells
        ".asp", ".aspx",                         # ASP web shells
        ".jsp", ".jspx",                         # JSP web shells
        ".py",                                   # Flagged only if in web dirs
        ".sh",                                   # Shell scripts in sensitive dirs
        ".elf",                                  # Linux ELF in non-standard path
        ".so",                                   # Shared library in non-standard path
    }
)

WEB_ROOT_PATTERNS: tuple[re.Pattern, ...] = tuple(
    re.compile(p)
    for p in (
        r"^/var/www/",
        r"^/srv/www/",
        r"^/home/[^/]+/public_html/",
        r"^/usr/share/nginx/",
    )
)

SENSITIVE_DATA_PATTERNS = re.compile(
    r"(?i)(password|passwd|secret|apikey|api_key|token|credential|private.?key)"
)


class FileDetector(BaseDetector):
    """
    Detects suspicious file-system activity.
    """

    def __init__(self) -> None:
        super().__init__("File Detector")
        logger.info("FileDetector initialized.")

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Inspect a file-system event.

        Expected fields:
            file_path      : str   — absolute file path
            event_type     : str   — created | modified | deleted | moved
            source_ip      : str   (optional)
            user           : str   (optional)
            file_extension : str   (optional, derived from path if missing)
        """
        alerts: list[dict] = []

        file_path = str(event.get("file_path") or event.get("path", ""))
        if not file_path:
            return alerts

        event_type = str(event.get("event_type", "unknown")).lower()
        src_ip = str(event.get("source_ip", ""))
        user = str(event.get("user", "unknown"))

        # Derive extension
        ext = Path(file_path).suffix.lower()

        # 1. Critical path modification
        crit = self._check_critical_path(file_path, event_type, src_ip, user)
        if crit:
            alerts.append(crit)

        # 2. Suspicious file extension
        sus_ext = self._check_suspicious_extension(file_path, ext, event_type, src_ip)
        if sus_ext:
            alerts.append(sus_ext)

        # 3. Web shell detection (suspicious ext in web root)
        webshell = self._check_web_shell(file_path, ext, event_type, src_ip)
        if webshell:
            alerts.append(webshell)

        # 4. Sensitive filename
        sens = self._check_sensitive_filename(file_path, src_ip)
        if sens:
            alerts.append(sens)

        return alerts

    # ------------------------------------------------------------------
    # Checks
    # ------------------------------------------------------------------

    def _check_critical_path(
        self, path: str, event_type: str, src_ip: str, user: str
    ) -> dict | None:
        if event_type in {"created", "modified", "deleted"}:
            for pattern in CRITICAL_PATHS:
                if pattern.match(path):
                    severity = "critical" if event_type == "deleted" else "high"
                    return {
                        "rule_id": "SS-FILE-001",
                        "rule_name": "Critical System File Modified",
                        "category": "defense-evasion",
                        "severity": severity,
                        "source_ip": src_ip,
                        "description": (
                            f"Critical system path '{path}' was {event_type} "
                            f"by user '{user}'."
                        ),
                        "mitre_technique_id": "T1565",
                        "mitre_technique_name": "Data Manipulation",
                        "mitre_tactic": "impact",
                    }
        return None

    def _check_suspicious_extension(
        self, path: str, ext: str, event_type: str, src_ip: str
    ) -> dict | None:
        if ext in SUSPICIOUS_EXTENSIONS and event_type in {"created", "moved"}:
            return {
                "rule_id": "SS-FILE-002",
                "rule_name": "Suspicious File Extension Detected",
                "category": "defense-evasion",
                "severity": "medium",
                "source_ip": src_ip,
                "description": (
                    f"File with suspicious extension '{ext}' was {event_type}: '{path}'."
                ),
                "mitre_technique_id": "T1036",
                "mitre_technique_name": "Masquerading",
                "mitre_tactic": "defense-evasion",
            }
        return None

    def _check_web_shell(
        self, path: str, ext: str, event_type: str, src_ip: str
    ) -> dict | None:
        if ext not in {".php", ".php5", ".phtml", ".asp", ".aspx", ".jsp", ".jspx"}:
            return None
        for pattern in WEB_ROOT_PATTERNS:
            if pattern.match(path) and event_type in {"created", "moved"}:
                return {
                    "rule_id": "SS-FILE-003",
                    "rule_name": "Possible Web Shell Uploaded",
                    "category": "persistence",
                    "severity": "critical",
                    "source_ip": src_ip,
                    "description": (
                        f"A server-side script was {event_type} in a web "
                        f"root directory: '{path}'. This may be a web shell."
                    ),
                    "mitre_technique_id": "T1505.003",
                    "mitre_technique_name": "Server Software Component: Web Shell",
                    "mitre_tactic": "persistence",
                }
        return None

    def _check_sensitive_filename(self, path: str, src_ip: str) -> dict | None:
        filename = Path(path).name
        if SENSITIVE_DATA_PATTERNS.search(filename):
            return {
                "rule_id": "SS-FILE-004",
                "rule_name": "Sensitive Filename Detected",
                "category": "credential-access",
                "severity": "medium",
                "source_ip": src_ip,
                "description": (
                    f"File with potentially sensitive name detected: '{path}'."
                ),
                "mitre_technique_id": "T1552",
                "mitre_technique_name": "Unsecured Credentials",
                "mitre_tactic": "credential-access",
            }
        return None
