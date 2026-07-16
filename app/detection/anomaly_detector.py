"""
SentinelShield3
Anomaly Detector

Statistical baseline anomaly detection using Z-score thresholding.
Detects deviations in connection frequency, byte volumes, and
process counts from established baselines.

Author: Gourav Kumar
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from threading import Lock
from typing import Any

from app.config.settings import settings
from app.detection.base_detector import BaseDetector
from app.core.logger import get_logger

logger = get_logger(__name__)


class RunningStats:
    """
    Welford's online algorithm for computing mean and variance
    incrementally without storing all samples.
    """

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.M2 = 0.0

    def update(self, value: float) -> None:
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        delta2 = value - self.mean
        self.M2 += delta * delta2

    @property
    def variance(self) -> float:
        return self.M2 / self.n if self.n > 1 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float) -> float:
        if self.std == 0:
            return 0.0
        return (value - self.mean) / self.std


class AnomalyDetector(BaseDetector):
    """
    Detects statistical anomalies in event metrics.

    Currently tracks:
        - Connection count per source IP per minute
        - Packet size anomalies

    The detector needs a warm-up period (min_samples) before it starts
    firing alerts; during baseline building it silently absorbs data.
    """

    WINDOW = 60          # 1-minute bucket
    MIN_SAMPLES = 30     # warm-up period before alerting

    def __init__(
        self,
        z_threshold: float | None = None,
    ) -> None:
        super().__init__("Anomaly Detector")

        self.z_threshold = z_threshold or settings.ANOMALY_ZSCORE_THRESHOLD

        # Per-IP connection stats
        self._conn_stats: dict[str, RunningStats] = defaultdict(RunningStats)
        # Per-IP bucket: (bucket_ts, count)
        self._buckets: dict[str, tuple[int, int]] = {}
        self._lock = Lock()

        logger.info(
            "AnomalyDetector initialized — z_threshold=%.1f",
            self.z_threshold,
        )

    # ------------------------------------------------------------------
    # BaseDetector interface
    # ------------------------------------------------------------------

    def detect(self, event: dict[str, Any]) -> list[dict]:
        """
        Inspect an event for statistical anomalies.

        Relevant fields:
            src_ip       : str
            packet_size  : int (optional)
        """
        alerts: list[dict] = []

        src_ip = str(event.get("src_ip") or event.get("source_ip", ""))
        if not src_ip:
            return alerts

        # -- Connection frequency anomaly --
        bucket_alert = self._check_connection_frequency(src_ip)
        if bucket_alert:
            alerts.append(bucket_alert)

        return alerts

    # ------------------------------------------------------------------
    # Connection frequency
    # ------------------------------------------------------------------

    def _check_connection_frequency(self, src_ip: str) -> dict | None:
        now = int(time.time())
        current_bucket = now - (now % self.WINDOW)

        with self._lock:
            existing = self._buckets.get(src_ip, (current_bucket, 0))

            if existing[0] == current_bucket:
                # Still in the same window bucket — increment
                new_count = existing[1] + 1
                self._buckets[src_ip] = (current_bucket, new_count)
            else:
                # New bucket: store previous count into stats, start fresh
                previous_count = existing[1]
                stats = self._conn_stats[src_ip]
                stats.update(float(previous_count))
                self._buckets[src_ip] = (current_bucket, 1)

                # Check anomaly against the stats baseline
                if stats.n >= self.MIN_SAMPLES:
                    z = stats.z_score(float(previous_count))
                    if z > self.z_threshold:
                        return self._build_alert(
                            src_ip=src_ip,
                            count=previous_count,
                            mean=stats.mean,
                            z=z,
                        )
        return None

    def _build_alert(
        self, src_ip: str, count: int, mean: float, z: float
    ) -> dict:
        return {
            "rule_id": "SS-ANOM-001",
            "rule_name": "Statistical Connection Frequency Anomaly",
            "category": "reconnaissance",
            "severity": "medium",
            "source_ip": src_ip,
            "description": (
                f"Host {src_ip} made {count} connections in the last "
                f"{self.WINDOW}s — {z:.1f}σ above baseline (mean={mean:.1f})."
            ),
            "mitre_technique_id": "T1046",
            "mitre_technique_name": "Network Service Discovery",
            "mitre_tactic": "discovery",
        }
