"""Portal Redis stores extracted from portal/auth/redis_sessions.py (b7823bb).

Preserves hashes, user index, idle TTL, throttled touch and absolute lifetime.
Gateway-only adaptations: versioned key prefix, injected clock, stdlib logging,
and absolute expires_at on the Session model. No memory fallback.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any, TYPE_CHECKING, Callable
import logging

from redis.exceptions import WatchError

if TYPE_CHECKING:
    from redis import Redis

from .sessions import Session

logger = logging.getLogger(__name__)
PREFIX = "hka-gateway:v2:"


def _user_key(sub: str) -> str:
    """Redis-Schlüssel des Sets der Sessions eines Benutzers.

    :param sub: Subject des IdP
    :return: ``usr:{sha256(sub)}:sessions``
    :rtype: str
    """
    return f"{PREFIX}usr:{hashlib.sha256(sub.encode()).hexdigest()}:sessions"


class RedisSessionStore:
    """Session-Store in Redis.

    Die Inaktivitätsgrenze wird über ``EXPIRE`` erzwungen, die absolute Lebensdauer beim Lesen.
    ``last_seen`` wird höchstens alle ``touch_min_interval_seconds`` geschrieben.
    """
    def __init__(self, client: Redis, *, idle_seconds: int, absolute_seconds: int,
                 touch_min_interval_seconds: int, clock: Callable[[], float] = time.time) -> None:
        """Konstruktor mit Redis-Client und Zeitgrenzen.

        :param client: Redis-Client mit ``decode_responses=True``
        :param idle_seconds: Inaktivitätsgrenze
        :param absolute_seconds: Maximale Lebensdauer
        :param touch_min_interval_seconds: Mindestabstand zwischen zwei Aktualisierungen von ``last_seen``
        """
        self._redis = client
        self._idle = idle_seconds
        self._absolute = absolute_seconds
        self._touch_min = touch_min_interval_seconds
        self._clock = clock

    def create(self, sub: str, name: str, roles: frozenset[str], id_token: str | None = None,
               refresh_token: str | None = None, zug: str | None = None) -> Session:
        """Eine Session anlegen und im Set des Benutzers vermerken.

        :param sub: Subject des IdP
        :param name: Anzeigename
        :param roles: Rollen
        :param id_token: ID-Token des IdP für die Abmeldung beim IdP
        :param refresh_token: Refresh-Token des IdP zum Neulesen der Rollen (HKA-132)
        :return: Die neue Session
        :rtype: Session
        """
        now = int(self._clock())
        session = Session(
            sid=secrets.token_urlsafe(32),
            sub=sub,
            name=name,
            roles=roles,
            csrf=secrets.token_urlsafe(16),
            id_token=id_token,
            expires_at=now + self._absolute,
            refresh_token=refresh_token,
            roles_at=now,
            zug=zug,
        )
        key = f"{PREFIX}sess:{session.sid}"
        user_key = _user_key(sub)
        with self._redis.pipeline() as pipe:
            pipe.hset(key, mapping={
                "sub": sub, "name": name, "roles": json.dumps(sorted(roles)),
                "csrf": session.csrf, "created": now, "last_seen": now, "roles_at": now,
                **({"id_token": id_token} if id_token else {}),
                **({"refresh_token": refresh_token} if refresh_token else {}),
                **({"zug": zug} if zug else {}),
            })
            pipe.expire(key, self._idle)
            pipe.sadd(user_key, session.sid)
            pipe.expire(user_key, self._absolute)
            pipe.execute()
        return session

    def get(self, sid: str | None) -> Session | None:
        """Eine Session lesen.

        Abgelaufene Sessions (absolute Lebensdauer) werden gelöscht. Sonst wird bei Bedarf ``last_seen``
        und die Inaktivitätsgrenze aktualisiert.

        :param sid: Session-ID, ``None`` oder leer ergibt ``None``
        :return: Die Session oder ``None``
        :rtype: Session | None
        :raises redis.exceptions.RedisError: Falls Redis nicht antwortet
        """
        if not sid:
            return None
        key = f"{PREFIX}sess:{sid}"
        data: dict[str, Any] = self._redis.hgetall(key)
        if not data:
            return None
        now = int(self._clock())
        if now - int(data["created"]) > self._absolute:
            self.delete(sid)
            return None
        if now - int(data["last_seen"]) >= self._touch_min:
            with self._redis.pipeline() as pipe:
                pipe.hset(key, "last_seen", now)
                pipe.expire(key, self._idle)
                pipe.execute()
        return Session(
            sid=sid,
            sub=data["sub"],
            name=data["name"],
            roles=frozenset(json.loads(data["roles"])),
            csrf=data["csrf"],
            id_token=data.get("id_token"),
            expires_at=int(data["created"]) + self._absolute,
            refresh_token=data.get("refresh_token"),
            roles_at=int(data.get("roles_at", 0)),  # Sessions von vor HKA-132: 0, also sofort neu lesen
            zug=data.get("zug"),
        )

    def update_roles(self, sid: str, *, read_at: int, roles: frozenset[str], roles_at: int, id_token: str,
                     refresh_token: str, zug: str | None = None) -> bool:
        """Neu gelesene Rollen und die neuen Token in eine bestehende Session schreiben (HKA-132).

        Geschrieben wird nur, wenn die Session noch existiert und ``roles_at`` noch ``read_at`` ist. Hat ein paralleler
        Request die Rollen schon neu gelesen, bleibt sein Ergebnis stehen (beide sind frisch). Eine inzwischen gelöschte
        Session (Abmelden, Ablauf) wird nie als Rest-Hash wieder angelegt. WATCH/MULTI statt Lua, damit es auch mit
        fakeredis ohne Lua läuft.

        :param sid: Session-ID
        :param read_at: ``roles_at``, das der Aufrufer gelesen hat, bevor er den IdP gefragt hat
        :param roles: Neue Rollen
        :param roles_at: Zeitpunkt des Neulesens
        :param id_token: Neues ID-Token (für ``id_token_hint``)
        :param refresh_token: Neues Refresh-Token
        :param zug: Neuer ``zug`` (verschlüsselt) oder ``None``: dann wird der alte gelöscht
        :return: ``True``, falls die Session noch existiert, ``False``, falls sie inzwischen gelöscht ist
        :rtype: bool
        """
        key = f"{PREFIX}sess:{sid}"
        with self._redis.pipeline() as pipe:
            for _attempt in range(5):
                try:
                    pipe.watch(key)
                    created, current = pipe.hmget(key, "created", "roles_at")
                    if created is None:
                        return False
                    if int(current or 0) != read_at:
                        return True
                    pipe.multi()
                    pipe.hset(key, mapping={"roles": json.dumps(sorted(roles)), "roles_at": roles_at,
                                            "id_token": id_token, "refresh_token": refresh_token,
                                            **({"zug": zug} if zug else {})})
                    if not zug:
                        pipe.hdel(key, "zug")
                    pipe.execute()
                    return True
                except WatchError:
                    continue  # paralleler Touch oder Refresh: noch einmal prüfen
        # Dauernd parallel geändert: nicht schreiben. roles_at bleibt alt, der nächste Request liest neu.
        logger.warning("role_refresh_not_stored reason=concurrent updates")
        return True

    def try_lock_refresh(self, sid: str, ttl_seconds: int) -> bool:
        """Sperre, damit bei vielen parallelen Requests nur einer den IdP fragt (HKA-132).

        :param sid: Session-ID
        :param ttl_seconds: Spätestens dann verfällt die Sperre, auch wenn der Inhaber abbricht
        :return: ``True``, falls dieser Aufrufer die Sperre hat
        :rtype: bool
        """
        return bool(self._redis.set(f"{PREFIX}refresh:{sid}", "1", nx=True, ex=ttl_seconds))

    def unlock_refresh(self, sid: str) -> None:
        """Sperre aus :meth:`try_lock_refresh` freigeben.

        :param sid: Session-ID
        """
        self._redis.delete(f"{PREFIX}refresh:{sid}")

    def delete(self, sid: str) -> None:
        """Eine Session und ihren Eintrag im Set des Benutzers löschen.

        :param sid: Session-ID
        """
        key = f"{PREFIX}sess:{sid}"
        sub = self._redis.hget(key, "sub")
        with self._redis.pipeline() as pipe:
            if sub:
                pipe.srem(_user_key(sub), sid)
            pipe.delete(key)
            pipe.execute()

    def ping(self) -> bool:
        """Ob Redis antwortet.

        :return: ``True``, falls erreichbar; bei Fehler ``False`` (wird protokolliert)
        :rtype: bool
        """
        from redis.exceptions import RedisError

        try:
            return bool(self._redis.ping())
        except RedisError:
            logger.error("redis_unavailable op=ping")
            return False


class RedisLoginStore:
    """Login-Transaktionen ``oidc:{lid}``: beim Login geschrieben, im Callback genau einmal verbraucht."""

    def __init__(self, client: Redis, *, ttl_seconds: int) -> None:
        """Konstruktor mit Redis-Client und Lebensdauer.

        :param client: Redis-Client mit ``decode_responses=True``
        :param ttl_seconds: Lebensdauer einer Transaktion
        """
        self._redis = client
        self._ttl = ttl_seconds

    def put(self, lid: str, record: dict[str, str]) -> None:
        """Eine Transaktion speichern.

        :param lid: Transaktions-ID (steht im Login-Cookie)
        :param record: State, Nonce, PKCE-Verifier und Zielpfad
        """
        self._redis.set(f"{PREFIX}oidc:{lid}", json.dumps(record), ex=self._ttl)

    def pop(self, lid: str) -> dict[str, str] | None:
        """Eine Transaktion lesen und im selben Schritt löschen (``GETDEL``).

        :param lid: Transaktions-ID
        :return: Die Transaktion oder ``None``, falls unbekannt, abgelaufen oder schon verbraucht
        :rtype: dict[str, str] | None
        """
        raw = self._redis.getdel(f"{PREFIX}oidc:{lid}")
        return json.loads(raw) if raw else None
