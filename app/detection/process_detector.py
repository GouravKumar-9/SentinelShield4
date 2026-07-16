"""
SentinelShield3
Process Detector

Detects suspicious process behaviour: execution of known-bad binaries,
shell spawning from unexpected parents, and privilege escalation signals.

Author: Gourav Kumar
"""

from __future__ import annotations

from typing import Any

from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Known suspicious process names / commands
# ---------------------------------------------------------------------------

SUSPICIOUS_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        # Network scanning
        "nmap", "masscan", "zmap", "unicornscan",
        # Password cracking
        "hashcat", "john", "hydra", "medusa",
        # Exploitation
        "msfconsole", "msfvenom", "meterpreter",
        # Reverse shells
        "nc", "ncat", "netcat", "socat",
        # Exfiltration
        "wget", "curl",  # flagged only in certain parent contexts
        # Tunnelling
        "chisel", "iodine", "dnscat", "ngrok",
        # Credential dumping
        "mimikatz", "lazagne", "procdump",
        # Persistence
        "crontab",  # flagged only in suspicious parents
    }
)

# Process names that should NEVER spawn a shell
SHELL_RESTRICTED_PARENTS: frozenset[str] = frozenset(
    {
        "apache2", "httpd", "nginx", "php-fpm", "php",
        "python", "ruby", "node", "java", "tomcat",
        "mysqld", "postgres", "redis-server", "mongod",
    }
)

SHELL_NAMES: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "powershell", "cmd"}
)

# Linux SUID / privilege escalation binaries
PRIVESC_BINARIES: frozenset[str] = frozenset(
    {
        "sudo", "su", "pkexec", "doas",
        "newgrp", "chsh", "gpasswd",
        # Commonly abused GTFOBins
        "find", "perl", "python", "python3", "ruby", "awk",
        "nmap", "vim", "less", "more", "man",
    }
)


class ProcessDetector(BaseDetector):
    """
    Detects suspicious process behaviour.
    """

    def __init__(self) -> None:
        super().__init__("Process Detector")
        logger.info("ProcessDetector initialized.")

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Analyse a process event and return triggered alerts.

        Expected fields:
            process_name   : str  — executable name
            process_path   : str  — full path (optional)
            command_line   : str  — full command line (optional)
            parent_process : str  — parent executable name (optional)
            pid            : int  (optional)
            ppid           : int  (optional)
            user           : str  (optional)
            source_ip      : str  (optional, for network-context events)
        """
        alerts: list[dict] = []

        proc_name = str(
            event.get("process_name") or event.get("name", "")
        ).lower().strip()

        parent = str(
            event.get("parent_process") or event.get("parent", "")
        ).lower().strip()

        user = str(event.get("user", "unknown"))
        cmd = str(event.get("command_line", ""))
        src_ip = str(event.get("source_ip", ""))

        if not proc_name:
            return alerts

        # 1. Suspicious process name
        if proc_name in SUSPICIOUS_PROCESS_NAMES:
            alerts.append(
                self._suspicious_process_alert(proc_name, user, cmd, src_ip)
            )

        # 2. Shell spawned by web/app server
        if proc_name in SHELL_NAMES and parent in SHELL_RESTRICTED_PARENTS:
            alerts.append(
                self._shell_spawn_alert(proc_name, parent, user, src_ip)
            )

        # 3. Privilege escalation binary with suspicious arguments
        if proc_name in PRIVESC_BINARIES:
            privesc = self._check_privesc(proc_name, cmd, user)
            if privesc:
                alerts.append(privesc)

        return alerts

    # ------------------------------------------------------------------
    # Alert builders
    # ------------------------------------------------------------------

    def _suspicious_process_alert(
        self, name: str, user: str, cmd: str, src_ip: str
    ) -> dict:
        return {
            "rule_id": "SS-PROC-001",
            "rule_name": "Suspicious Process Execution",
            "category": "execution",
            "severity": "high",
            "source_ip": src_ip,
            "description": (
                f"Suspicious process '{name}' executed by user '{user}'. "
                f"Command: {cmd[:200]}"
            ),
            "mitre_technique_id": "T1059",
            "mitre_technique_name": "Command and Scripting Interpreter",
            "mitre_tactic": "execution",
        }

    def _shell_spawn_alert(
        self, shell: str, parent: str, user: str, src_ip: str
    ) -> dict:
        return {
            "rule_id": "SS-PROC-002",
            "rule_name": "Shell Spawned from Web/App Process",
            "category": "initial-access",
            "severity": "critical",
            "source_ip": src_ip,
            "description": (
                f"Shell '{shell}' was spawned by '{parent}' (user: {user}). "
                "This may indicate a web shell or RCE exploit."
            ),
            "mitre_technique_id": "T1505.003",
            "mitre_technique_name": "Server Software Component: Web Shell",
            "mitre_tactic": "persistence",
        }

    def _check_privesc(
        self, name: str, cmd: str, user: str
    ) -> dict | None:
        """
        Return an alert if the command arguments indicate privilege escalation.
        """
        cmd_lower = cmd.lower()

        # sudo -s / sudo bash / sudo su
        if name == "sudo" and any(s in cmd_lower for s in ["-s", "bash", "sh", "su"]):
            return {
                "rule_id": "SS-PROC-003",
                "rule_name": "Privilege Escalation Attempt via sudo",
                "category": "privilege-escalation",
                "severity": "high",
                "description": (
                    f"User '{user}' ran sudo with shell-escalation flags: '{cmd[:200]}'."
                ),
                "mitre_technique_id": "T1548.003",
                "mitre_technique_name": "Abuse Elevation Control Mechanism: sudo",
                "mitre_tactic": "privilege-escalation",
            }

        # pkexec CVE-2021-4034 pattern
        if name == "pkexec" and "--" not in cmd:
            return {
                "rule_id": "SS-PROC-004",
                "rule_name": "Possible pkexec Privilege Escalation (CVE-2021-4034)",
                "category": "privilege-escalation",
                "severity": "critical",
                "description": (
                    f"User '{user}' executed pkexec with suspicious arguments: '{cmd[:200]}'."
                ),
                "mitre_technique_id": "T1548",
                "mitre_technique_name": "Abuse Elevation Control Mechanism",
                "mitre_tactic": "privilege-escalation",
            }

        return None
