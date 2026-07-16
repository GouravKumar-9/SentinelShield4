"""
SentinelShield3
Sigma Detector

Parses and applies lightweight Sigma rules to incoming events.
"""

from __future__ import annotations

import os
import yaml
from pathlib import Path

from app.core.logger import get_logger
from app.detection.base_detector import BaseDetector

logger = get_logger("sigma_detector")

class SigmaDetector(BaseDetector):
    name = "sigma_detector"
    description = "Parses and applies lightweight Sigma YAML rules."

    def __init__(self):
        super().__init__(name="sigma_detector")
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        rules_dir = Path("sigma_rules")
        if not rules_dir.exists():
            return
            
        for rule_file in rules_dir.glob("*.yml"):
            try:
                with open(rule_file, "r") as f:
                    rule = yaml.safe_load(f)
                    if rule and "detection" in rule:
                        self.rules.append(rule)
            except Exception as e:
                logger.error(f"Failed to load Sigma rule {rule_file}: {e}")
                
        logger.info(f"Loaded {len(self.rules)} Sigma rules.")

    def detect(self, event: dict) -> list[dict]:
        """
        Check event against all loaded Sigma rules.
        """
        message = event.get("message", "")
        if not message:
            return []

        # Extremely simplified Sigma matching for prototype:
        # We just check if the selection criteria exist in the raw event message.
        for rule in self.rules:
            try:
                selection = rule.get("detection", {}).get("selection", {})
                match = True
                
                # If selection is a dict, check if all values appear in the message
                if isinstance(selection, dict):
                    for k, v in selection.items():
                        if str(v).lower() not in message.lower():
                            match = False
                            break
                            
                if match and selection:
                    level = rule.get("level", "medium").lower()
                    severity_map = {
                        "low": "low",
                        "medium": "medium",
                        "high": "high",
                        "critical": "critical"
                    }
                    return [{
                        "rule_name": f"Sigma: {rule.get('title', 'Unknown Rule')}",
                        "severity": severity_map.get(level, "medium"),
                        "description": rule.get("description", "Sigma rule match"),
                        "source_ip": event.get("src_ip"),
                        "tags": ["sigma", rule.get("logsource", {}).get("product", "unknown")]
                    }]
            except Exception as e:
                logger.error(f"Error applying Sigma rule: {e}")
                
        return []
