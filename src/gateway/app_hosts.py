"""Eigene Adresse je App (P16): ``<slug>.<app-domain>``, z. B. ``kurse.apps.localhost``.

Mit ``GW_APP_DOMAIN`` gehen alle Anfragen an Hosts unter der App-Domain an die App des Hosts (``AppHostRouting``),
ohne Pfad-Präfix. Ohne ``GW_APP_DOMAIN`` bleibt alles wie bisher (Apps nur unter ``/apps/<slug>/``).
"""
import re
from typing import Final

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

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
#: Interne Route für Anfragen an App-Hosts; ``AppHostRouting`` setzt dazu Slug und Pfad im Scope.
APP_HOST_ROUTE: Final = "/_gateway/app-host"
SCOPE_SLUG: Final = "gateway.app_host.slug"
SCOPE_PATH: Final = "gateway.app_host.path"
#: CSS und Schriften der Fehlerseiten des Gateways: auch auf App-Hosts vom Gateway, nie von der App
KIT_PREFIX: Final = "/_gateway/kit/"
#: Design-Kit des Portals: auf App-Hosts vom Portal, nur GET/HEAD, ohne Cookies, Assertion und Set-Cookie
PORTAL_STATIC_PREFIX: Final = "/_portal/static/"
_PORTAL_STATIC: Final = re.compile(r"/_portal/static/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*")


def portal_static_path(path: str) -> bool:
    """Ob ``path`` eine Datei des Design-Kits ist: nur einfache Namen, kein ``..``, kein ``//``, nichts Kodiertes."""
    return len(path) <= 256 and _PORTAL_STATIC.fullmatch(path) is not None and "/../" not in path + "/"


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
    name = _host_name(host)
    suffix = "." + app_domain
    if not name.endswith(suffix):
        return None
    label = name[:-len(suffix)]
    return label if valid_slug(label) else None


def under_app_domain(host: str | None, app_domain: str) -> bool:
    """Ob ``host`` ein Name **unter** der App-Domain ist (dann ist es nie das Portal).

    Die App-Domain selbst zählt nicht: Das Portal darf so heißen (lokal ``localhost`` mit Apps unter
    ``kurse.localhost``).
    """
    if not app_domain or not host:
        return False
    return _host_name(host).endswith("." + app_domain)


def _host_name(host: str) -> str:
    """Hostname klein und ohne Port."""
    name = host.strip().lower()
    port = _PORT.search(name)
    if port is not None and port.end() == len(name):
        name = name[:port.start()]
    return name


class AppHostRouting:
    """ASGI: Anfragen an Hosts unter der App-Domain auf die interne Route ``APP_HOST_ROUTE`` lenken.

    Der ursprüngliche Pfad und der Slug (``None`` bei ungültigem oder reserviertem Namen) stehen danach im Scope unter
    ``SCOPE_PATH`` und ``SCOPE_SLUG``; von außen lassen sich diese Schlüssel nicht setzen. Andere Hosts (Portal) bleiben
    unverändert. Läuft innerhalb von ``TrustedHostMiddleware``, sieht also nur erlaubte Hosts.
    """

    def __init__(self, app: ASGIApp, app_domain: str) -> None:
        self.app = app
        self.app_domain = app_domain

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            host = Headers(scope=scope).get("host")
            if under_app_domain(host, self.app_domain) and not scope["path"].startswith(KIT_PREFIX):
                original_path = scope["path"]
                scope = dict(scope, path=APP_HOST_ROUTE, raw_path=APP_HOST_ROUTE.encode("ascii"))
                scope[SCOPE_SLUG] = slug_from_host(host, self.app_domain)
                scope[SCOPE_PATH] = original_path
        await self.app(scope, receive, send)
