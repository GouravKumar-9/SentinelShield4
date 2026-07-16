from pathlib import Path

import yaml


BASE_DIR = Path(__file__).resolve().parents[2]


CONFIG_DIR = BASE_DIR / "app" / "config"


def load_yaml(filename: str) -> dict:

    path = CONFIG_DIR / filename

    with open(path, "r", encoding="utf-8") as file:

        return yaml.safe_load(file)