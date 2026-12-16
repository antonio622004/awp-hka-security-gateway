"""AssertionService: Identitäts-Token für Apps ausstellen (02 §7)."""

from __future__ import annotations

import time
import uuid
from typing import Callable, Final, Protocol

import logging

from .assertion_keys import TOKEN_VERSION, SigningKeys
from .config import AssertionConfig
from .sessions import Session as SessionDTO
from .zug import braucht_zug

class AppDTO(Protocol):
    """Only assertion inputs; registry storage remains in the portal."""
    slug: str
    adapters: tuple[str, ...]


logger = logging.getLogger(__name__)
PORTAL_AUDIENCE: Final = "portal"
ADAPTERS_AUDIENCE: Final = "adapters"
# Konten verknüpfen (bwSync Login Flow) darf nur das Portal über das Gateway, nie eine App.
LINK_SCOPES: Final = frozenset({"bwsync:link"})


class AssertionService:
    """Service-Klasse, die aus Session und App ein signiertes Token macht."""

    def __init__(self, keys: SigningKeys, cfg: AssertionConfig, role_vocabulary: tuple[str, ...],
                 zug_huelle: Callable[[str, str], str] | None = None) -> None:
        """Konstruktor.

        :param keys: Schlüssel zum Signieren
        :param cfg: Einstellungen des Tokens
        :param role_vocabulary: Rollen, die ins Token dürfen
        """
        self.zug_huelle: Final = zug_huelle      # Fix A: (zug, slug) → neue Hülle je Assertion
        self.keys: Final = keys
        self.cfg: Final = cfg
        self.role_vocabulary: Final = frozenset(role_vocabulary)

    def mint(self, session: SessionDTO, app: AppDTO) -> str:
        """Token für eine Person und eine App.

        ``aud`` enthält den Slug und ``portal`` (für ``/nav``), bei Apps mit Adaptern auch ``adapters``.
        ``email`` fehlt, weil die Session keine E-Mail-Adresse speichert. ``zug`` (verschlüsselt, nur für den
        Zugangsdienst) bekommen nur Apps mit einem Recht ``zugang:<system>`` im Manifest, je Assertion in einer neuen
        Hülle (eigene ``jti``, 10 s, Slug der App).

        :param session: Angemeldete Session
        :param app: App, die aufgerufen wird
        :return: Kompaktes JWT, gültig ``ttl_seconds``
        :rtype: str
        """
        logger.debug("slug=%s", app.slug)
        now: Final = int(time.time())
        audience: Final = [app.slug, PORTAL_AUDIENCE]
        scopes: Final = [scope for scope in app.adapters if scope not in LINK_SCOPES]
        if scopes:
            audience.append(ADAPTERS_AUDIENCE)
        gespeichert = getattr(session, "zug", None) if braucht_zug(scopes) and self.zug_huelle else None
        zug: Final = self.zug_huelle(gespeichert, app.slug) if gespeichert else None
        return self.keys.sign(
            {
                **({"zug": zug} if zug else {}),
                "iss": self.cfg.issuer,
                "sub": session.sub,
                "name": session.name,
                "roles": sorted(session.roles & self.role_vocabulary),
                "aud": audience,
                "azp": app.slug,
                "scp": scopes,
                "iat": now,
                "exp": now + self.cfg.ttl_seconds,
                "jti": str(uuid.uuid4()),
                "v": TOKEN_VERSION,
            }
        )

    def mint_link(self, session: SessionDTO, scope: str) -> str:
        """Token für das Gateway selbst, um im Namen des Portals ein Konto zu verknüpfen (nur ``bwsync:link``).

        ``azp`` ist ``portal``: kein App-Slug kann so heißen, und der Adapter verlangt genau diesen Wert.
        Das Token verlässt das Gateway nur in Richtung Adapter, nie zum Browser.

        :param session: Angemeldete Session
        :param scope: Einer der ``LINK_SCOPES``
        :return: Kompaktes JWT, gültig ``ttl_seconds``
        :rtype: str
        """
        if scope not in LINK_SCOPES:
            raise ValueError("Unknown link scope")
        now: Final = int(time.time())
        return self.keys.sign(
            {
                "iss": self.cfg.issuer,
                "sub": session.sub,
                "aud": [ADAPTERS_AUDIENCE, PORTAL_AUDIENCE],
                "azp": PORTAL_AUDIENCE,
                "scp": [scope],
                "iat": now,
                "exp": now + self.cfg.ttl_seconds,
                "jti": str(uuid.uuid4()),
                "v": TOKEN_VERSION,
            }
        )
