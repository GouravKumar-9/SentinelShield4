"""
SentinelShield3
Rule Loader

Loads detection rules from YAML files.

Author: Gourav Kumar
"""

from __future__ import annotations

from pathlib import Path
import yaml

from app.core.logger import get_logger

logger = get_logger(__name__)


class RuleLoader:
    """
    Loads detection rules from YAML files.
    """

    def __init__(self, rules_directory: str = "sigma_rules") -> None:
        self.rules_directory = Path(rules_directory)
        self.rules: list[dict] = []

    def load_rules(self) -> list[dict]:
        """
        Load every YAML rule from the rules directory.
        """

        self.rules.clear()

        if not self.rules_directory.exists():

            logger.warning(
                "Rule directory does not exist: %s",
                self.rules_directory,
            )

            return self.rules

        for rule_file in self.rules_directory.glob("*.yml"):

            self._load_file(rule_file)

        for rule_file in self.rules_directory.glob("*.yaml"):

            self._load_file(rule_file)

        logger.info(
            "Loaded %d detection rules.",
            len(self.rules),
        )

        return self.rules

    def _load_file(self, rule_file: Path) -> None:

        try:

            with rule_file.open(
                "r",
                encoding="utf-8",
            ) as file:

                rule = yaml.safe_load(file)

                if rule:

                    self.rules.append(rule)

                    logger.info(
                        "Loaded rule: %s",
                        rule_file.name,
                    )

        except Exception as error:

            logger.exception(
                "Failed loading %s",
                rule_file,
            )

            logger.exception(error)

    def get_rules(self) -> list[dict]:
        """
        Return loaded rules.
        """
        return self.rules