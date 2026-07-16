"""
SentinelShield3
Packet Capture Collector

Captures live network packets using Scapy and publishes
packet events to the Event Bus.

Author: Gourav Kumar
"""

from __future__ import annotations

from datetime import UTC, datetime

from scapy.all import IP, TCP, UDP, ICMP, sniff

from app.collectors.base_collector import BaseCollector
from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class PacketCapture(BaseCollector):
    """
    Live packet capture using Scapy.
    """

    def __init__(self, interface: str | None = None) -> None:
        super().__init__("Packet Capture")
        self.interface = interface

    def _process_packet(self, packet) -> None:
        """
        Process every captured packet.
        """

        if not packet.haslayer(IP):
            return

        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "src_ip": packet[IP].src,
            "dst_ip": packet[IP].dst,
            "protocol": packet.lastlayer().name,
            "packet_size": len(packet),
        }

        if packet.haslayer(TCP):

            event.update(
                {
                    "transport": "TCP",
                    "src_port": packet[TCP].sport,
                    "dst_port": packet[TCP].dport,
                    "flags": str(packet[TCP].flags),
                }
            )

        elif packet.haslayer(UDP):

            event.update(
                {
                    "transport": "UDP",
                    "src_port": packet[UDP].sport,
                    "dst_port": packet[UDP].dport,
                }
            )

        elif packet.haslayer(ICMP):

            event.update(
                {
                    "transport": "ICMP",
                    "icmp_type": packet[ICMP].type,
                    "icmp_code": packet[ICMP].code,
                }
            )

        event_bus.publish(
            "packet_detected",
            event,
        )

        logger.debug(event)

    def start(self) -> None:
        """
        Start live packet capture.
        """

        self.running = True

        logger.info("Packet Capture Started")

        sniff(
            iface=self.interface,
            prn=self._process_packet,
            store=False,
        )

    def stop(self) -> None:
        """
        Stop packet capture.
        """

        self.running = False

        logger.info("Packet Capture Stopped")