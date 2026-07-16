"""
SentinelShield3
Rule Manager

Manages all loaded detection rules.

Author: Gourav Kumar
"""

from __future__ import annotations

from app.core.logger import get_logger
from app.detection.rule_loader import RuleLoader

logger = get_logger(__name__)


class RuleManager:
    """
    Manages detection rules.
    """

    def __init__(self) -> None:

        self.loader = RuleLoader()

        self.rules: list[dict] = []

    # -----------------------------------------------------
    # Load Rules
    # -----------------------------------------------------

    def load(self) -> None:

        self.rules = self.loader.load_rules()

        logger.info(
            "Rule Manager loaded %d rules.",
            len(self.rules),
        )

    # -----------------------------------------------------
    # Reload Rules
    # -----------------------------------------------------

    def reload(self) -> None:

        logger.info("Reloading rules...")

        self.load()

    # -----------------------------------------------------
    # Get All Rules
    # -----------------------------------------------------

    def get_all(self) -> list[dict]:

        return self.rules

    # -----------------------------------------------------
    # Find Rule by ID
    # -----------------------------------------------------

    def get_rule_by_id(
        self,
        rule_id: str,
    ) -> dict | None:

        for rule in self.rules:

            if rule.get("id") == rule_id:
                return rule

        return None

    # -----------------------------------------------------
    # Find by Severity
    # -----------------------------------------------------

    def get_rules_by_severity(
        self,
        severity: str,
    ) -> list[dict]:

        return [

            rule

            for rule in self.rules

            if rule.get(
                "severity",
                "",
            ).lower()
            == severity.lower()

        ]

    # -----------------------------------------------------
    # Find by Title
    # -----------------------------------------------------

    def search(
        self,
        keyword: str,
    ) -> list[dict]:

        keyword = keyword.lower()

        return [

            rule

            for rule in self.rules

            if keyword
            in rule.get(
                "title",
                "",
            ).lower()

        ]

    # -----------------------------------------------------
    # Statistics
    # -----------------------------------------------------

    def statistics(self) -> dict:

        stats = {
            "total": len(self.rules),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for rule in self.rules:

            severity = rule.get(
                "severity",
                "",
            ).lower()

            if severity in stats:
                stats[severity] += 1

        return stats


rule_manager = RuleManager()