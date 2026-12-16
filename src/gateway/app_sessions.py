"""Sitzung je App-Host (P16 Schritt 4): Einmal-Code vom Portal-Host, danach eigene App-ID im Cookie des App-Hosts.

Ablauf: Der App-Host hat kein eigenes Cookie → zum Portal-Host (``/_gateway/app-login``). Hat die Person dort eine
Sitzung, gibt es einen Einmal-Code (30 s, nur einmal, an Slug, Host, Rücksprungpfad und ``state`` gebunden) und es
geht zurück zum App-Host (``/_gateway/app-session``). Der löst den Code ein und setzt ein eigenes host-only Cookie mit
einer eigenen ID, die in Redis auf die Sitzung zeigt. Die Sitzungs-ID des Portals sieht der App-Host nie.

``state`` steht vorher in einem kurzlebigen Cookie des App-Hosts. So kann niemand einer anderen Person seinen eigenen
Code unterschieben (Login-CSRF): Ohne das passende Cookie im selben Browser gilt der Code nicht.
"""
import hmac
import json
import secrets
from typing import Final

from redis import Redis

from .redis_sessions import PREFIX

CODE_SECONDS: Final = 30
STATE_SECONDS: Final = 120
#: Pfade, die das Gateway auf einem App-Host selbst beantwortet (die App sieht sie nie)
REDEEM_PATH: Final = "/_gateway/app-session"
HANDOVER_ROUTE: Final = "/_gateway/app-login"
MAX_PATH_LENGTH: Final = 512


def new_id() -> str:
    """Zufällige ID im Format der Sitzungs-IDs (43 Zeichen URL-sicheres Base64)."""
    return secrets.token_urlsafe(32)


def app_path(value: str | None) -> str | None:
    """Rücksprungziel auf dem App-Host prüfen (kein offener Redirect).

    Erlaubt ist nur ein Pfad auf demselben Host, auch mit Query: beginnt mit genau einem ``/``, kein Backslash, keine
    Steuerzeichen (Browser entfernen Tab und Zeilenumbruch, aus ``/\\t/evil`` würde ``//evil``), höchstens 512 Zeichen,
    nicht unter ``/_gateway/``.

    :param value: gewünschter Pfad, z. B. ``/kapitel/1?seite=2``
    :return: der Pfad oder ``None``
    """
    if (not value or not value.startswith("/") or value.startswith("//") or "\\" in value
            or len(value) > MAX_PATH_LENGTH or value.startswith("/_gateway/")
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)):
        return None
    return value


class AppSessionStore:
    """Einmal-Codes und App-IDs in Redis.

    Schlüssel: ``appcode:<code>`` (30 s), ``app:<id>`` (Laufzeit der Sitzung) und ``appids:<sid>`` (alle App-IDs
    einer Sitzung, zum Abmelden).
    """

    def __init__(self, redis: Redis, *, app_seconds: int) -> None:
        self._redis = redis
        self._app_seconds = app_seconds

    def issue_code(self, sid: str, slug: str, host: str, next_path: str, state: str,
                   language: str | None = None) -> str:
        """Einmal-Code für die Sitzung ``sid`` auf dem App-Host ``host`` ausstellen.

        :param language: Sprache der Person auf dem Portal-Host (``de``/``en``); der App-Host übernimmt sie beim
            Einlösen, weil er das Sprach-Cookie des Portal-Hosts nicht sieht
        """
        code = new_id()
        record = {"sid": sid, "slug": slug, "host": host, "next": next_path, "state": state, "language": language}
        self._redis.set(f"{PREFIX}appcode:{code}", json.dumps(record), ex=CODE_SECONDS)
        return code

    def redeem(self, code: str, slug: str, host: str, state: str | None) -> tuple[str, str, str | None] | None:
        """Code einlösen: gilt nur einmal (auch wenn er nicht passt) und nur für denselben Slug, Host und ``state``.

        :return: Sitzungs-ID, Rücksprungpfad und Sprache (``None``, wenn keine mitkam), sonst ``None``
        """
        raw = self._redis.getdel(f"{PREFIX}appcode:{code}")
        if raw is None:
            return None
        record = json.loads(raw)
        if (record.get("slug") != slug or record.get("host") != host or not state
                or not hmac.compare_digest(str(record.get("state", "")), state)):
            return None
        return record["sid"], record["next"], record.get("language")

    def create(self, sid: str, slug: str, host: str) -> str:
        """Neue App-ID für die Sitzung ``sid`` auf diesem App-Host."""
        aid = new_id()
        with self._redis.pipeline() as pipe:
            pipe.set(f"{PREFIX}app:{aid}", json.dumps({"sid": sid, "slug": slug, "host": host}),
                     ex=self._app_seconds)
            pipe.sadd(f"{PREFIX}appids:{sid}", aid)
            pipe.expire(f"{PREFIX}appids:{sid}", self._app_seconds)
            pipe.execute()
        return aid

    def resolve(self, aid: str, slug: str, host: str) -> str | None:
        """Sitzungs-ID zu einer App-ID, nur auf dem App-Host, für den sie ausgestellt wurde."""
        raw = self._redis.get(f"{PREFIX}app:{aid}")
        if raw is None:
            return None
        record = json.loads(raw)
        if record.get("slug") != slug or record.get("host") != host:
            return None
        return record.get("sid")

    def end_all(self, sid: str) -> None:
        """Alle App-IDs einer Sitzung beenden (Abmelden beim Portal)."""
        key = f"{PREFIX}appids:{sid}"
        ids = self._redis.smembers(key)
        with self._redis.pipeline() as pipe:
            for aid in ids:
                pipe.delete(f"{PREFIX}app:{aid}")
            pipe.delete(key)
            pipe.execute()
