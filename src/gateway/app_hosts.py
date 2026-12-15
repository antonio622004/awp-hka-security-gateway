"""Eigene Adresse je App (P16): ``<slug>.<app-domain>``, z. B. ``kurse.apps.localhost``.

Schritt 1: nur die Zuordnung „Host → Slug“. Das Routing nutzt sie noch nicht; ohne ``GW_APP_DOMAIN`` bleibt alles
wie bisher (Apps unter ``/apps/<slug>/``).
"""
import re
from typing import Final

# Gleiche Regel wie für Slugs in der Registry (registry_client.py, schemas/manifest.schema.json des Portals)
SLUG: Final = re.compile(r"[a-z][a-z0-9-]{2,30}")
# App-Domain: Hostname aus Labels (a-z, 0-9, -), ohne Schema, Port, Pfad und Punkt am Anfang oder Ende
APP_DOMAIN: Final = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PORT: Final = re.compile(r":[0-9]{1,5}")


def valid_app_domain(value: str) -> bool:
    """Ob ``value`` als App-Domain taugt (z. B. ``apps.localhost``); höchstens 253 Zeichen."""
    return len(value) <= 253 and APP_DOMAIN.fullmatch(value) is not None


def slug_from_host(host: str | None, app_domain: str) -> str | None:
    """Slug aus dem ``Host``-Header, wenn er genau ``<slug>.<app-domain>`` ist, sonst ``None``.

    Groß- und Kleinschreibung spielen keine Rolle, ein Port wird abgeschnitten. Nur **ein** Label vor der App-Domain
    zählt (``a.b.apps.localhost`` ist keine App), und es muss ein gültiger Slug sein. Ohne App-Domain (Schalter aus)
    immer ``None``.

    :param host: Wert des ``Host``-Headers, z. B. ``Kurse.Apps.Localhost:18080``
    :param app_domain: ``GW_APP_DOMAIN`` (Kleinbuchstaben, ohne Port), leer = aus
    :return: Slug oder ``None``
    """
    if not app_domain or not host:
        return None
    name = host.strip().lower()
    port = _PORT.search(name)
    if port is not None and port.end() == len(name):
        name = name[:port.start()]
    suffix = "." + app_domain
    if not name.endswith(suffix):
        return None
    label = name[:-len(suffix)]
    return label if SLUG.fullmatch(label) else None
