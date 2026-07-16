import logging.config

from app.config.loader import load_yaml


def setup_logging():

    config = load_yaml("logging.yaml")

    logging.config.dictConfig(config)