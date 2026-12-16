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
from pathlib import Path
from typing import Final

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEADER: Final = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "JWT"}
AUDIENCE: Final = "zugang"
MAX_LAUFZEIT_SECONDS: Final = 60
# Rechte im Manifest (``adapters``), die einen zug brauchen
SCOPE_PREFIX: Final = "zugang:"
_OAEP: Final = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def braucht_zug(scopes: tuple[str, ...] | list[str]) -> bool:
    """Ob eine App mit diesen Rechten einen ``zug`` bekommt (``zugang:exchange``, ``zugang:ilias``)."""
    return any(scope.startswith(SCOPE_PREFIX) for scope in scopes)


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
        kopf = _b64e(json.dumps(HEADER, separators=(",", ":")).encode())
        cek, iv = os.urandom(32), os.urandom(12)
        sealed = AESGCM(cek).encrypt(iv, access_token.encode("ascii"), kopf.encode("ascii"))
        return ".".join((kopf, _b64e(self._key.encrypt(cek, _OAEP)), _b64e(iv), _b64e(sealed[:-16]),
                         _b64e(sealed[-16:])))
