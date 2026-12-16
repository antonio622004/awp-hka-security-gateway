"""Rollen ohne neue Anmeldung aktuell halten (HKA-132).

Beim Lesen einer Session prüft das Gateway, wann die Rollen zuletzt beim IdP gelesen wurden. Sind sie älter als
``GW_ROLES_REFRESH_SECONDS`` (Standard 30 s), holt es mit dem Refresh-Token ein neues ID-Token und berechnet die
Rollen mit demselben ``RoleMapper`` wie beim Login. Jede Assertion trägt deshalb Rollen, die höchstens
``MAX_ROLE_AGE_SECONDS`` alt sind.

* IdP lehnt ab (``invalid_grant``, Person gesperrt, Sitzung beim IdP beendet): Session endet, neue Anmeldung. Wie beim
  Abmelden enden dabei auch alle App-IDs der Session (P16, Rückruf ``on_end``).
* IdP nicht erreichbar: ``OidcError``, die App antwortet mit 503. Alte Rollen werden nicht weiter benutzt.
* Parallele Requests: Eine Sperre in Redis sorgt dafür, dass meist nur einer den IdP fragt. Die anderen nehmen die
  gespeicherten Rollen, solange diese jünger als ``MAX_ROLE_AGE_SECONDS`` sind, sonst fragen sie selbst. Das ist
  sicher, weil ``revokeRefreshToken`` im Realm aus ist: dasselbe Refresh-Token gilt auch mehrmals.
"""

from __future__ import annotations

import time
from dataclasses import replace
from typing import Callable, Final

from loguru import logger

from .oidc import OidcClient, OidcGrantRejected
from .redis_sessions import RedisSessionStore
from .roles import RoleMapper
from .sessions import Session
from .zug import ZugangEnde, ZugBauer

# Obergrenze aus HKA-132 (AK1, AK2): Älter dürfen die Rollen in einer Assertion nie sein.
MAX_ROLE_AGE_SECONDS: Final = 60
# Länger als ein Aufruf des Token-Endpoints mit Retry (2 x 5 s) samt Discovery und JWKS.
LOCK_SECONDS: Final = 15


class RefreshingSessionStore:
    """Session-Store, der beim Lesen die Rollen bei Bedarf beim IdP neu liest; sonst wie ``RedisSessionStore``."""

    def __init__(self, store: RedisSessionStore, oidc: OidcClient, role_mapper: RoleMapper, *,
                 refresh_seconds: int, clock: Callable[[], float] = time.time, zug: ZugBauer | None = None,
                 zugang_ende: ZugangEnde | None = None, on_end: Callable[[str], None] | None = None) -> None:
        """Konstruktor.

        :param store: Session-Store in Redis
        :param oidc: OIDC-Client für den Refresh
        :param role_mapper: Dieselbe Zuordnung wie beim Login
        :param refresh_seconds: Ab diesem Alter werden die Rollen neu gelesen (1 bis ``MAX_ROLE_AGE_SECONDS``)
        :param clock: Uhr, für Tests austauschbar
        :param zug: Baut aus dem Access-Token den ``zug`` für den Zugangsdienst; ``None``: kein ``zug``
        :param zugang_ende: Meldet Aktivität und Sitzungsende an den Zugangsdienst; ``None``: keine Meldung
        :param on_end: Wird mit der Session-ID aufgerufen, wann immer dieser Store eine Session löscht (P16: alle
            App-IDs der Session löschen)
        """
        self._store = store
        self._oidc = oidc
        self._mapper = role_mapper
        self._refresh = refresh_seconds
        self._clock = clock
        self._zug = zug
        self._ende = zugang_ende
        self._on_end = on_end

    def create(self, sub: str, name: str, roles: frozenset[str], id_token: str | None = None,
               refresh_token: str | None = None, access_token: str | None = None) -> Session:
        """Wie :meth:`RedisSessionStore.create`; aus ``access_token`` wird nur der verschlüsselte ``zug`` gespeichert."""
        zug = self._zug.bauen(access_token, sub=sub) if self._zug else None
        return self._store.create(sub, name, roles, id_token, refresh_token, zug=zug)

    def delete(self, sid: str) -> None:
        """Wie :meth:`RedisSessionStore.delete`, danach ``on_end`` (Abmelden, neue Anmeldung, Ende beim Auffrischen).

        :param sid: Session-ID
        """
        self._store.delete(sid)
        if self._on_end is not None:
            self._on_end(sid)

    def ende_melden(self, session: Session) -> None:
        """Sitzungsende an den Zugangsdienst melden (Abmelden, ``invalid_grant``); ohne Einstellung nichts."""
        if self._ende is not None:
            self._ende.melden(session.sub, session.id_token)

    def ping(self) -> bool:
        """Wie :meth:`RedisSessionStore.ping`."""
        return self._store.ping()

    def get_stored(self, sid: str | None) -> Session | None:
        """Session lesen, ohne den IdP zu fragen. Nur für das Abmelden: Es soll auch gehen, wenn der IdP ausfällt.

        :param sid: Session-ID
        :return: Die Session oder ``None``
        :rtype: Session | None
        """
        return self._store.get(sid)

    def get(self, sid: str | None) -> Session | None:
        """Session lesen; sind die Rollen zu alt, vorher beim IdP neu lesen.

        :param sid: Session-ID, ``None`` oder leer ergibt ``None``
        :return: Die Session mit aktuellen Rollen oder ``None`` (keine Session oder vom IdP beendet)
        :rtype: Session | None
        :raises OidcError: Falls der IdP nicht erreichbar ist (wird zu 503)
        :raises redis.exceptions.RedisError: Falls Redis nicht antwortet
        """
        session = self._store.get(sid)
        if session is None:
            return None
        now = int(self._clock())
        age = now - session.roles_at
        if age < self._refresh:
            return session
        if not session.refresh_token:
            # Session von vor HKA-132: Rollen lassen sich nicht neu lesen, also einmal neu anmelden.
            logger.info("session_ended reason=no refresh token")
            self.delete(session.sid)
            return None
        locked = self._store.try_lock_refresh(session.sid, LOCK_SECONDS)
        if not locked and age < MAX_ROLE_AGE_SECONDS:
            return session  # ein paralleler Request liest gerade neu; diese Rollen sind noch jung genug
        try:
            return self._refresh_roles(session, now)
        finally:
            if locked:
                self._store.unlock_refresh(session.sid)

    def _refresh_roles(self, session: Session, now: int) -> Session | None:
        """Rollen beim IdP neu lesen und speichern.

        :param session: Gelesene Session mit Refresh-Token
        :param now: Aktuelle Zeit
        :return: Session mit neuen Rollen oder ``None``, falls der IdP sie beendet hat oder sie inzwischen gelöscht ist
        :rtype: Session | None
        """
        try:
            tokens = self._oidc.refresh(session.refresh_token, sub=session.sub)
        except OidcGrantRejected as exc:
            logger.info("session_ended reason={}", exc)
            self.delete(session.sid)
            self.ende_melden(session)
            return None
        roles = self._mapper.map_roles(session.sub, tokens.claims)
        zug = self._zug.bauen(tokens.access_token, sub=session.sub) if self._zug else None
        if not self._store.update_roles(session.sid, read_at=session.roles_at, roles=roles, roles_at=now,
                                        id_token=tokens.id_token, refresh_token=tokens.refresh_token, zug=zug):
            return None  # während des Refresh abgemeldet oder abgelaufen
        if self._ende is not None:
            self._ende.aktiv(session.sub, tokens.id_token)
        if roles != session.roles:
            logger.info("roles_changed added={} removed={}", sorted(roles - session.roles),
                        sorted(session.roles - roles))
        return replace(session, roles=roles, roles_at=now, id_token=tokens.id_token,
                       refresh_token=tokens.refresh_token, zug=zug)
