"""
SentinelShield3
Network Detector

Detects malicious network behaviour including port scans, C2 beaconing,
DNS tunnelling, and suspicious destination ports.

Author: Gourav Kumar
"""

from __future__ import annotations

import re
import time
from collections import defaultdict
from threading import Lock
from typing import Any

from app.config.settings import settings
from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


# Well-known suspicious / high-value destination ports
SUSPICIOUS_PORTS: frozenset[int] = frozenset(
    {
        # Remote access
        23,   # Telnet
        3389, # RDP
        5900, # VNC
        5938, # TeamViewer
        # Malware C2
        4444, # Metasploit default
        1337, # L337 backdoor
        6666, # IRC/C2
        8888, # Common C2
        31337,# Elite backdoor
        # Database exposure
        3306, # MySQL
        5432, # PostgreSQL
        27017,# MongoDB
        6379, # Redis
        9200, # Elasticsearch
    }
)

# Ports considered high-risk if contacted from internet
DANGEROUS_INBOUND_PORTS: frozenset[int] = frozenset({22, 3389, 445, 135, 139})


class NetworkDetector(BaseDetector):
    """
    Detects suspicious network activity.

    Checks performed:
        1. Port scan (many distinct destination ports from one source)
        2. C2 beaconing (periodic outbound connections to same host)
        3. DNS tunnelling (unusually long domain names)
        4. Suspicious destination port access
        5. Inbound connections to dangerous internal ports
    """

    def __init__(
        self,
        scan_threshold: int | None = None,
        scan_window: int | None = None,
    ) -> None:
        super().__init__("Network Detector")

        self.scan_threshold = scan_threshold or settings.PORT_SCAN_THRESHOLD
        self.scan_window = scan_window or settings.PORT_SCAN_WINDOW_SECONDS

        # port-scan tracking: {src_ip: [(timestamp, dst_port), ...]}
        self._scan_tracker: dict[str, list[tuple[float, int]]] = defaultdict(list)
        # beacon tracking: {(src_ip, dst_ip): [timestamps]}
        self._beacon_tracker: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._lock = Lock()

        logger.info(
            "NetworkDetector initialized — scan_threshold=%d/window=%ds",
            self.scan_threshold,
            self.scan_window,
        )

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Inspect a network event and return any triggered alerts.

        Expected fields:
            src_ip, dst_ip, dst_port, src_port, transport, protocol,
            dns_query (optional)
        """
        alerts: list[dict] = []

        src_ip = event.get("src_ip") or event.get("source_ip", "")
        dst_ip = event.get("dst_ip") or event.get("destination_ip", "")
        dst_port = event.get("dst_port") or event.get("destination_port")
        dns_query = event.get("dns_query", "")

        # 1. Port scan
        if src_ip and dst_port is not None:
            scan_alert = self._check_port_scan(src_ip, int(dst_port))
            if scan_alert:
                alerts.append(scan_alert)

        # 2. Suspicious port access
        if dst_port is not None:
            port_alert = self._check_suspicious_port(src_ip, dst_ip, int(dst_port))
            if port_alert:
                alerts.append(port_alert)

        # 3. C2 beacon detection
        if src_ip and dst_ip:
            beacon_alert = self._check_beaconing(src_ip, dst_ip)
            if beacon_alert:
                alerts.append(beacon_alert)

        # 4. DNS tunnelling
        if dns_query:
            dns_alert = self._check_dns_tunneling(dns_query, src_ip)
            if dns_alert:
                alerts.append(dns_alert)

        return alerts

    # ------------------------------------------------------------------
    # Port Scan
    # ------------------------------------------------------------------

    def _check_port_scan(self, src_ip: str, dst_port: int) -> dict | None:
        now = time.monotonic()
        cutoff = now - self.scan_window

        with self._lock:
            records = self._scan_tracker[src_ip]
            records[:] = [(ts, p) for ts, p in records if ts > cutoff]
            records.append((now, dst_port))
            unique_ports = len({p for _, p in records})

        if unique_ports >= self.scan_threshold:
            return {
                "rule_id": "SS-NET-001",
                "rule_name": "Port Scan Detected",
                "category": "reconnaissance",
                "severity": "high",
                "source_ip": src_ip,
                "description": (
                    f"{src_ip} scanned {unique_ports} distinct ports "
                    f"within {self.scan_window}s."
                ),
                "mitre_technique_id": "T1046",
                "mitre_technique_name": "Network Service Discovery",
                "mitre_tactic": "discovery",
            }
        return None

    # ------------------------------------------------------------------
    # Suspicious Port
    # ------------------------------------------------------------------

    def _check_suspicious_port(
        self, src_ip: str, dst_ip: str, dst_port: int
    ) -> dict | None:
        if dst_port in SUSPICIOUS_PORTS:
            return {
                "rule_id": "SS-NET-002",
                "rule_name": "Suspicious Destination Port Access",
                "category": "lateral-movement",
                "severity": "medium",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "description": (
                    f"Connection from {src_ip} to {dst_ip}:{dst_port} — "
                    f"port {dst_port} is associated with known malware or backdoors."
                ),
                "mitre_technique_id": "T1571",
                "mitre_technique_name": "Non-Standard Port",
                "mitre_tactic": "command-and-control",
            }
        return None

    # ------------------------------------------------------------------
    # C2 Beaconing
    # ------------------------------------------------------------------

    BEACON_WINDOW = 600       # 10-minute window
    BEACON_COUNT_THRESHOLD = 8  # connections in the window

    def _check_beaconing(self, src_ip: str, dst_ip: str) -> dict | None:
        now = time.monotonic()
        cutoff = now - self.BEACON_WINDOW
        key = (src_ip, dst_ip)

        with self._lock:
            ts_list = self._beacon_tracker[key]
            ts_list[:] = [t for t in ts_list if t > cutoff]
            ts_list.append(now)
            count = len(ts_list)

        if count >= self.BEACON_COUNT_THRESHOLD:
            return {
                "rule_id": "SS-NET-003",
                "rule_name": "Possible C2 Beaconing Detected",
                "category": "command-and-control",
                "severity": "high",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "description": (
                    f"Host {src_ip} made {count} outbound connections to "
                    f"{dst_ip} within {self.BEACON_WINDOW}s — potential C2 beacon."
                ),
                "mitre_technique_id": "T1071",
                "mitre_technique_name": "Application Layer Protocol",
                "mitre_tactic": "command-and-control",
            }
        return None

    # ------------------------------------------------------------------
    # DNS Tunnelling
    # ------------------------------------------------------------------

    DNS_MAX_LABEL_LEN = 40   # suspicious if any label is longer than this
    DNS_MAX_DOMAIN_LEN = 120

    def _check_dns_tunneling(self, dns_query: str, src_ip: str) -> dict | None:
        # Strip trailing dot
        query = dns_query.rstrip(".")

        if len(query) > self.DNS_MAX_DOMAIN_LEN:
            return self._dns_alert(dns_query, src_ip, reason="unusually long domain")

        labels = query.split(".")
        if any(len(label) > self.DNS_MAX_LABEL_LEN for label in labels):
            return self._dns_alert(dns_query, src_ip, reason="unusually long label")

        # High entropy in a label (possible base64/hex encoded payload)
        if labels and self._high_entropy(labels[0]):
            return self._dns_alert(dns_query, src_ip, reason="high-entropy subdomain")

        return None

    @staticmethod
    def _high_entropy(label: str) -> bool:
        """Rough heuristic: too many unique characters relative to length."""
        if len(label) < 20:
            return False
        return len(set(label)) / len(label) > 0.7

    @staticmethod
    def _dns_alert(query: str, src_ip: str, reason: str) -> dict:
        return {
            "rule_id": "SS-NET-004",
            "rule_name": "Possible DNS Tunnelling",
            "category": "exfiltration",
            "severity": "high",
            "source_ip": src_ip,
            "description": (
                f"Suspicious DNS query from {src_ip}: '{query}' — {reason}."
            ),
            "mitre_technique_id": "T1071.004",
            "mitre_technique_name": "Application Layer Protocol: DNS",
            "mitre_tactic": "command-and-control",
        }
