"""``zug``: das Access-Token für den Zugangsdienst, verschlüsselt nur für ihn (Branch zugang-lokal, Schritt 6).

Bei jeder Anmeldung und jeder Rollen-Auffrischung (HKA-132) liefert Keycloak ein Access-Token mit ``aud=zugang``
(Client-Scope ``zugang``, 60 s gültig). Das Gateway prüft nur die Form (Aussteller, ``aud``, ``sub``, Laufzeit; die
Signatur prüft der Zugangsdienst) und verschlüsselt es sofort als JWE (RSA-OAEP-256, A256GCM) mit dem öffentlichen
Schlüssel des Zugangsdienstes. In Redis und in Assertions steht nur dieser Chiffretext, nie das Access-Token.
Apps können ``zug`` nicht lesen, nur über den Adapter an den Zugangsdienst weitergeben. Der Zugangsdienst nimmt
jeden ``zug`` nur einmal an (``jti``).
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

import httpx
import jwt
from loguru import logger
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEADER: Final = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "JWT"}
# Fix A: je Assertion eine neue Hülle um den gespeicherten zug, eigene jti, an die App gebunden, 10 s gültig
HUELLE_HEADER: Final = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "zug+json"}
HUELLE_SEKUNDEN: Final = 10
AUDIENCE: Final = "zugang"
MAX_LAUFZEIT_SECONDS: Final = 60
# Rechte im Manifest (``adapters``), die einen zug brauchen: der eigene Zugangs-Scope sowie Exchange und ILIAS,
# die der Adapter über den Zugangsdienst anmeldet.
SCOPE_PREFIXES: Final = ("zugang:", "exchange:", "ilias:")
_OAEP: Final = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def braucht_zug(scopes: tuple[str, ...] | list[str]) -> bool:
    """Ob eine App mit diesen Rechten einen ``zug`` bekommt: ``zugang:*`` sowie ``exchange:*`` und ``ilias:*``
    (Exchange und ILIAS meldet der Adapter je Person über den Zugangsdienst an)."""
    return any(scope.startswith(SCOPE_PREFIXES) for scope in scopes)


class ZugBauer:
    """Verschlüsselt Access-Tokens mit ``aud=zugang`` für den Zugangsdienst."""

    def __init__(self, oeffentlich: rsa.RSAPublicKey, *, issuer: str) -> None:
        if not isinstance(oeffentlich, rsa.RSAPublicKey) or oeffentlich.key_size < 2048:
            raise ValueError("zug needs an RSA public key of at least 2048 bits")
        self._key = oeffentlich
        self._issuer = issuer.rstrip("/")

    @classmethod
    def aus_datei(cls, pfad: Path, *, issuer: str) -> ZugBauer:
        """Öffentlichen Schlüssel des Zugangsdienstes (PEM) lesen."""
        return cls(serialization.load_pem_public_key(pfad.read_bytes()), issuer=issuer)

    def _jwe(self, klartext: bytes, kopf_daten: dict) -> str:
        kopf = _b64e(json.dumps(kopf_daten, separators=(",", ":")).encode())
        cek, iv = os.urandom(32), os.urandom(12)
        sealed = AESGCM(cek).encrypt(iv, klartext, kopf.encode("ascii"))
        return ".".join((kopf, _b64e(self._key.encrypt(cek, _OAEP)), _b64e(iv), _b64e(sealed[:-16]),
                         _b64e(sealed[-16:])))

    def huelle(self, zug: str, app: str, *, jetzt: float | None = None) -> str:
        """Neue Hülle für eine Assertion: ``{"zug", "app", "jti", "iat", "exp"}``, nur für den Zugangsdienst lesbar.

        Jede Assertion bekommt eine eigene Hülle (Zufalls-``jti``), darum gehen zwei Seitenaufrufe direkt
        nacheinander beide; der Dienst nimmt jede Hülle nur einmal und nur von der App ``app``.
        """
        iat = int(time.time() if jetzt is None else jetzt)
        inhalt = {"zug": zug, "app": app, "jti": _b64e(os.urandom(18)), "iat": iat, "exp": iat + HUELLE_SEKUNDEN}
        return self._jwe(json.dumps(inhalt, separators=(",", ":")).encode("ascii"), HUELLE_HEADER)

    def bauen(self, access_token: str | None, *, sub: str) -> str | None:
        """``zug`` aus dem Access-Token oder ``None``, wenn es fehlt oder nicht für den Zugangsdienst ist.

        :param access_token: Access-Token direkt vom Token-Endpoint (mit Client-Secret, nicht über den Browser)
        :param sub: Subject der Session; das Token muss dasselbe haben
        :return: Kompaktes JWE oder ``None``
        :rtype: str | None
        """
        if not access_token:
            return None
        try:
            claims = jwt.decode(access_token, options={"verify_signature": False})
        except jwt.PyJWTError:
            return None
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        iat, exp = claims.get("iat"), claims.get("exp")
        if (AUDIENCE not in auds or claims.get("sub") != sub or str(claims.get("iss", "")).rstrip("/") != self._issuer
                or not isinstance(iat, int) or not isinstance(exp, int) or not 0 < exp - iat <= MAX_LAUFZEIT_SECONDS):
            return None
        return self._jwe(access_token.encode("ascii"), HEADER)


_SID: Final = re.compile(r"[A-Za-z0-9._-]{1,128}")
ENDE_TIMEOUT: Final = httpx.Timeout(2.0, connect=1.0)


class ZugangEnde:
    """Hält den Zugangsdienst über die Sitzung auf dem Laufenden (Netz ``hka-tresor``, ``sub`` und ``sid``).

    * ``POST /loeschen`` beim Abmelden im Gateway und wenn der IdP die Auffrischung ablehnt (``invalid_grant``).
    * ``POST /aktiv`` bei jeder erfolgreichen Rollen-Auffrischung (alle ``GW_ROLES_REFRESH_SECONDS``, solange die
      Person etwas tut): Der Dienst beginnt seinen Leerlauf neu und löscht wie das Gateway nach dem Leerlauf.

    ``sid`` ist die Sitzung bei Keycloak aus dem gespeicherten ID-Token. Scheitert eine Meldung, geht alles weiter
    (``aktiv`` im Hintergrund); der Dienst löscht spätestens nach Leerlauf oder Obergrenze. Logs nennen nie Person
    oder Sitzung.
    """

    def __init__(self, url: str, http: httpx.Client | None = None) -> None:
        teile = urlsplit(url)
        if (teile.scheme not in ("http", "https") or not teile.hostname or teile.path not in ("", "/")
                or teile.query or teile.fragment):
            raise ValueError("GW_ZUGANG_TRESOR_URL must be an http(s) origin, e.g. http://zugang:8080")
        self._url = url.rstrip("/")
        self._http = http or httpx.Client(timeout=ENDE_TIMEOUT, follow_redirects=False, trust_env=False)
        self._hintergrund = ThreadPoolExecutor(max_workers=2, thread_name_prefix="zugang-aktiv")

    @staticmethod
    def sid(id_token: str | None) -> str | None:
        """``sid`` aus dem ID-Token (schon beim Login und Refresh geprüft) oder ``None``."""
        if not id_token:
            return None
        try:
            sid = jwt.decode(id_token, options={"verify_signature": False}).get("sid")
        except jwt.PyJWTError:
            return None
        return sid if isinstance(sid, str) and _SID.fullmatch(sid) else None

    def melden(self, sub: str, id_token: str | None) -> bool:
        """``loeschen`` senden. ``True`` bei 204; nie eine Ausnahme."""
        return self._senden("loeschen", sub, id_token)

    def aktiv(self, sub: str, id_token: str | None) -> None:
        """``aktiv`` im Hintergrund senden; die Anfrage der Person wartet nicht darauf."""
        if self.sid(id_token) is not None and sub:
            self._hintergrund.submit(self._senden, "aktiv", sub, id_token)

    def warten(self) -> None:
        """Für Tests: bis alle ``aktiv``-Meldungen gesendet sind."""
        self._hintergrund.submit(lambda: None).result(timeout=10)

    def _senden(self, pfad: str, sub: str, id_token: str | None) -> bool:
        sid = self.sid(id_token)
        if sid is None or not sub:
            return False
        try:
            antwort = self._http.post(f"{self._url}/{pfad}", json={"sub": sub, "sid": sid})
        except httpx.HTTPError as exc:
            logger.warning("zugang_{} failed error={}", pfad, type(exc).__name__)
            return False
        if antwort.status_code != 204:
            logger.warning("zugang_{} status={}", pfad, antwort.status_code)
            return False
        return True
