"""
SentinelShield3
Plugin Manager

Handles dynamic loading and registration of plugins.

Author: Gourav Kumar
"""

from __future__ import annotations

import importlib
from pathlib import Path
from types import ModuleType
from typing import Any

from app.core.logger import get_logger

logger = get_logger(__name__)


class PluginManager:
    """
    Loads and manages SentinelShield3 plugins.
    """

    def __init__(self) -> None:
        self._plugins: dict[str, ModuleType] = {}

    def load_plugin(self, module_path: str) -> bool:
        """
        Dynamically load a Python module.

        Example:
            app.plugins.custom_detector
        """

        try:
            module = importlib.import_module(module_path)

            self._plugins[module_path] = module

            logger.info("Plugin loaded: %s", module_path)

            return True

        except Exception as error:
            logger.exception(
                "Failed to load plugin '%s': %s",
                module_path,
                error,
            )

            return False

    def unload_plugin(self, module_path: str) -> bool:
        """
        Remove plugin from memory.
        """

        if module_path in self._plugins:

            del self._plugins[module_path]

            logger.info("Plugin unloaded: %s", module_path)

            return True

        logger.warning("Plugin not found: %s", module_path)

        return False

    def get_plugin(self, module_path: str) -> ModuleType | None:
        """
        Return plugin object.
        """

        return self._plugins.get(module_path)

    def get_plugins(self) -> list[str]:
        """
        Return loaded plugin names.
        """

        return sorted(self._plugins.keys())

    def plugin_count(self) -> int:
        """
        Number of loaded plugins.
        """

        return len(self._plugins)

    def discover_plugins(self, directory: str) -> list[str]:
        """
        Discover Python plugins in a directory.
        """

        discovered: list[str] = []

        path = Path(directory)

        if not path.exists():
            logger.warning("Plugin directory not found: %s", directory)
            return discovered

        for file in path.glob("*.py"):

            if file.name.startswith("__"):
                continue

            discovered.append(file.stem)

        logger.info("Discovered %d plugins.", len(discovered))

        return sorted(discovered)


plugin_manager = PluginManager()