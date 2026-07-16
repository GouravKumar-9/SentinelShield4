"""
SentinelShield3
Web Attack Detector

Detects common web application attacks from HTTP log events:
  - SQL Injection
  - Cross-Site Scripting (XSS)
  - Path traversal
  - Command injection
  - HTTP method anomalies
  - Malicious user-agents

Author: Gourav Kumar
"""

from __future__ import annotations

import re
from typing import Any

from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_SQLI_PATTERNS = re.compile(
    r"(?i)("
    r"union\s+(all\s+)?select"
    r"|select\s+.*\s+from"
    r"|insert\s+into"
    r"|drop\s+table"
    r"|update\s+.*\s+set"
    r"|delete\s+from"
    r"|or\s+1\s*=\s*1"
    r"|'\s*or\s*'\s*\w+\s*'\s*=\s*'\s*\w+"
    r"|benchmark\s*\("
    r"|sleep\s*\("
    r"|waitfor\s+delay"
    r"|xp_cmdshell"
    r"|exec\s*\("
    r"|char\s*\(\d"
    r"|0x[0-9a-fA-F]{4,}"
    r")"
)

_XSS_PATTERNS = re.compile(
    r"(?i)("
    r"<\s*script"
    r"|javascript\s*:"
    r"|on\w+\s*="
    r"|<\s*img[^>]+src\s*=\s*[\"']?javascript"
    r"|<\s*iframe"
    r"|<\s*object"
    r"|<\s*embed"
    r"|alert\s*\("
    r"|document\.cookie"
    r"|eval\s*\("
    r"|fromCharCode"
    r")"
)

_PATH_TRAVERSAL_PATTERNS = re.compile(
    r"(?i)("
    r"\.\./|\.\.%2[fF]|%2[eE]%2[eE]"
    r"|\.\.\\|%2[eE]%5[cC]"
    r"|/etc/(passwd|shadow|hosts|sudoers)"
    r"|/proc/self"
    r"|/windows/system32"
    r")"
)

_CMD_INJECTION_PATTERNS = re.compile(
    r"(?i)("
    r";\s*(ls|cat|id|whoami|uname|ifconfig|ipconfig|net\s)"
    r"|\|\s*(sh|bash|cmd|powershell)"
    r"|`[^`]+`"
    r"|\$\([^)]+\)"
    r"|&\s*(dir|type|net\s)"
    r")"
)

_MALICIOUS_UA_PATTERNS = re.compile(
    r"(?i)("
    r"sqlmap|nikto|nmap|masscan|zgrab"
    r"|metasploit|burpsuite|dirbuster|gobuster"
    r"|nuclei|hydra|medusa|wfuzz|ffuf"
    r"|python-requests/0\."   # old automated scanner UA
    r"|curl/[0-6]\."          # very old curl — often scanners
    r")"
)

# Methods that should virtually never appear in normal web traffic
UNUSUAL_HTTP_METHODS = frozenset({"TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH"})


class WebDetector(BaseDetector):
    """
    HTTP request-level attack detector.
    """

    def __init__(self) -> None:
        super().__init__("Web Detector")
        logger.info("WebDetector initialized.")

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Inspect an HTTP log event for attack signatures.

        Expected fields (all optional, detector degrades gracefully):
            url          : full request URL / path
            query_string : query string portion
            body         : request body (POST/PUT)
            user_agent   : HTTP User-Agent header
            method       : HTTP method (GET, POST, ...)
            source_ip    : client IP
            status_code  : HTTP response status
        """
        alerts: list[dict] = []

        url = str(event.get("url") or event.get("path", ""))
        query = str(event.get("query_string", ""))
        body = str(event.get("body", ""))
        ua = str(event.get("user_agent", ""))
        method = str(event.get("method", "GET")).upper()
        src_ip = str(event.get("source_ip") or event.get("src_ip", ""))

        # Combine inspectable strings
        inspectable = f"{url} {query} {body}"

        alerts += self._check_sqli(inspectable, src_ip, url)
        alerts += self._check_xss(inspectable, src_ip, url)
        alerts += self._check_path_traversal(inspectable, src_ip, url)
        alerts += self._check_cmd_injection(inspectable, src_ip, url)
        alerts += self._check_user_agent(ua, src_ip)
        alerts += self._check_http_method(method, src_ip, url)

        return alerts

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def _check_sqli(self, payload: str, src_ip: str, url: str) -> list[dict]:
        if _SQLI_PATTERNS.search(payload):
            return [
                {
                    "rule_id": "SS-WEB-001",
                    "rule_name": "SQL Injection Attempt",
                    "category": "web-attack",
                    "severity": "critical",
                    "source_ip": src_ip,
                    "description": (
                        f"SQL injection pattern detected from {src_ip} targeting '{url}'."
                    ),
                    "mitre_technique_id": "T1190",
                    "mitre_technique_name": "Exploit Public-Facing Application",
                    "mitre_tactic": "initial-access",
                }
            ]
        return []

    def _check_xss(self, payload: str, src_ip: str, url: str) -> list[dict]:
        if _XSS_PATTERNS.search(payload):
            return [
                {
                    "rule_id": "SS-WEB-002",
                    "rule_name": "Cross-Site Scripting (XSS) Attempt",
                    "category": "web-attack",
                    "severity": "high",
                    "source_ip": src_ip,
                    "description": (
                        f"XSS payload detected from {src_ip} targeting '{url}'."
                    ),
                    "mitre_technique_id": "T1059.007",
                    "mitre_technique_name": "Command and Scripting: JavaScript",
                    "mitre_tactic": "execution",
                }
            ]
        return []

    def _check_path_traversal(self, payload: str, src_ip: str, url: str) -> list[dict]:
        if _PATH_TRAVERSAL_PATTERNS.search(payload):
            return [
                {
                    "rule_id": "SS-WEB-003",
                    "rule_name": "Path Traversal Attempt",
                    "category": "web-attack",
                    "severity": "high",
                    "source_ip": src_ip,
                    "description": (
                        f"Directory traversal pattern detected from {src_ip}: '{url}'."
                    ),
                    "mitre_technique_id": "T1083",
                    "mitre_technique_name": "File and Directory Discovery",
                    "mitre_tactic": "discovery",
                }
            ]
        return []

    def _check_cmd_injection(self, payload: str, src_ip: str, url: str) -> list[dict]:
        if _CMD_INJECTION_PATTERNS.search(payload):
            return [
                {
                    "rule_id": "SS-WEB-004",
                    "rule_name": "Command Injection Attempt",
                    "category": "web-attack",
                    "severity": "critical",
                    "source_ip": src_ip,
                    "description": (
                        f"OS command injection pattern from {src_ip} targeting '{url}'."
                    ),
                    "mitre_technique_id": "T1059",
                    "mitre_technique_name": "Command and Scripting Interpreter",
                    "mitre_tactic": "execution",
                }
            ]
        return []

    def _check_user_agent(self, ua: str, src_ip: str) -> list[dict]:
        if not ua:
            return []
        if _MALICIOUS_UA_PATTERNS.search(ua):
            return [
                {
                    "rule_id": "SS-WEB-005",
                    "rule_name": "Malicious Scanner / Tool User-Agent",
                    "category": "reconnaissance",
                    "severity": "medium",
                    "source_ip": src_ip,
                    "description": (
                        f"Known attack tool user-agent from {src_ip}: '{ua[:100]}'."
                    ),
                    "mitre_technique_id": "T1595",
                    "mitre_technique_name": "Active Scanning",
                    "mitre_tactic": "reconnaissance",
                }
            ]
        return []

    def _check_http_method(self, method: str, src_ip: str, url: str) -> list[dict]:
        if method in UNUSUAL_HTTP_METHODS:
            return [
                {
                    "rule_id": "SS-WEB-006",
                    "rule_name": "Unusual HTTP Method",
                    "category": "web-attack",
                    "severity": "low",
                    "source_ip": src_ip,
                    "description": (
                        f"Unusual HTTP method '{method}' from {src_ip} to '{url}'."
                    ),
                    "mitre_technique_id": "T1190",
                    "mitre_technique_name": "Exploit Public-Facing Application",
                    "mitre_tactic": "initial-access",
                }
            ]
        return []
