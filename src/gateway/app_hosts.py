"""Eigene Adresse je App (P16): ``<slug>.<app-domain>``, z. B. ``kurse.apps.localhost``.

Schritt 1: nur die Zuordnung „Host → Slug“. Das Routing nutzt sie noch nicht; ohne ``GW_APP_DOMAIN`` bleibt alles
wie bisher (Apps unter ``/apps/<slug>/``).
"""
import re
from typing import Final

# Slug einer App, wie ``slug`` in schemas/manifest.schema.json des Portals: 3–31 Zeichen aus a-z, 0-9 und „-“,
# beginnt mit einem Buchstaben, endet nicht auf „-“ und hat an Stelle 3–4 kein „--“ (``xn--`` ist für internationale
# Domainnamen reserviert). Ohne Lookahead geschrieben, damit dasselbe Muster auch in Bash und JavaScript gilt.
SLUG: Final = re.compile(r"[a-z][a-z0-9-]([a-z0-9]|[a-z0-9][a-z0-9-]{0,27}[a-z0-9]|-[a-z0-9]([a-z0-9-]{0,26}[a-z0-9])?)")
# Wie RESERVED_SLUGS im Portal (src/portal/registry/models.py): keine App darf so heißen.
RESERVED_SLUGS: Final = frozenset({
    "_portal", "admin", "api", "auth", "static", "apps", "portal", "adapters", "gateway",
    "traefik", "redis", "registry", "health", "healthz", "login", "logout", "oidc", "www", "assets", "mail",
})
# App-Domain: Hostname aus Labels (a-z, 0-9, -), ohne Schema, Port, Pfad und Punkt am Anfang oder Ende
APP_DOMAIN: Final = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PORT: Final = re.compile(r":[0-9]{1,5}")


def valid_slug(slug: object) -> bool:
    """Ob ``slug`` als Name einer App taugt: Slug-Regel erfüllt und nicht reserviert.

    :param slug: zu prüfender Wert
    :return: ``True``, wenn er als App-Slug und damit als Label einer Adresse gültig ist
    """
    return isinstance(slug, str) and SLUG.fullmatch(slug) is not None and slug not in RESERVED_SLUGS


def valid_app_domain(value: str) -> bool:
    """Ob ``value`` als App-Domain taugt (z. B. ``apps.localhost``); höchstens 253 Zeichen."""
    return len(value) <= 253 and APP_DOMAIN.fullmatch(value) is not None


def slug_from_host(host: str | None, app_domain: str) -> str | None:
    """Slug aus dem ``Host``-Header, wenn er genau ``<slug>.<app-domain>`` ist, sonst ``None``.

    Groß- und Kleinschreibung spielen keine Rolle, ein Port wird abgeschnitten. Nur **ein** Label vor der App-Domain
    zählt (``a.b.apps.localhost`` ist keine App), und es muss ein gültiger, nicht reservierter Slug sein
    (``valid_slug``). Ohne App-Domain (Schalter aus) immer ``None``.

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
    return label if valid_slug(label) else None
