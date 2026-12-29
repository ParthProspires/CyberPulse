"""Structured logging helper with console and rotating file output."""

from __future__ import annotations

import logging
import os
from logging.handlers import RotatingFileHandler

from config.settings import LOGS_DIR


def get_logger(name: str, level: str | None = None) -> logging.Logger:
    """Return a configured logger writing to console and data/logs/cyberpulse.log."""
    logger = logging.getLogger(name)
    resolved_level = (level or os.getenv("LOG_LEVEL", "INFO")).upper()
    logger.setLevel(getattr(logging, resolved_level, logging.INFO))

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            LOGS_DIR / "cyberpulse.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # Keep console logging operational even if log directory is unwritable.
        pass

    logger.propagate = False
    return logger
