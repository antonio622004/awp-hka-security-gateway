"""Log-Stufe des Gateways (HKA-163): loguru schrieb ohne Einstellung DEBUG, also eine Zeile je Anfrage."""

from __future__ import annotations

import os
import sys

from loguru import logger

LEVELS = ("TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL")
DEFAULT_LEVEL = "INFO"


def configure_logging(value: str | None = None, sink=None) -> str:
    """loguru auf die Stufe aus ``GW_LOG_LEVEL`` stellen (Standard INFO) und die Stufe zurückgeben.

    Ersetzt den Standard-Handler von loguru (stderr, DEBUG). Ein unbekannter Wert gilt als INFO und wird gemeldet,
    damit ein Tippfehler den Start nicht verhindert.

    :param value: Stufe; ``None`` liest ``GW_LOG_LEVEL``
    :param sink: Ziel statt ``stderr``, für Tests
    :return: Die eingestellte Stufe
    :rtype: str
    """
    raw = value if value is not None else os.environ.get("GW_LOG_LEVEL", "")
    level = raw.strip().upper() or DEFAULT_LEVEL
    unknown = level not in LEVELS
    if unknown:
        level = DEFAULT_LEVEL
    logger.remove()
    logger.add(sink if sink is not None else sys.stderr, level=level)
    if unknown:
        logger.warning("GW_LOG_LEVEL={!r} unbekannt, es gilt {}", raw, DEFAULT_LEVEL)
    return level
