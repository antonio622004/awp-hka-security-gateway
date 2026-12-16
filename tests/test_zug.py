"""Schritt 6 (Branch zugang-lokal): Das Gateway legt ``zug`` in die Assertion, nur für Apps mit ``zugang:<system>``.

``zug`` ist das Access-Token (aud=zugang) aus Anmeldung oder Rollen-Auffrischung, verschlüsselt mit dem öffentlichen
Schlüssel des Zugangsdienstes. Apps können es nicht lesen, das Portal bekommt es nie, Redis sieht nur den Chiffretext.
"""
import base64
import json
import time
import uuid

import httpx
import jwt
import fakeredis
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from test_role_refresh import ISSUER, FakeIdp, claims_of, login, session_key, settings

from gateway.app import create_app
from gateway.assertion_keys import SigningKeys
from gateway.assertion_service import AssertionService
from gateway.config import AssertionConfig
from gateway.oidc import OidcClient
from gateway.registry_client import RegistryClient
from gateway.sessions import Session
from gateway.zug import ZugBauer, braucht_zug
from fastapi.testclient import TestClient

ZUGANG_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
FREMD_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RECHTE = {"post": ["zugang:exchange"], "noten": ["bwsync:read"]}
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def oeffnen(zug, key):
    """Wie zugang/ausweis.py im Adapter: compact JWE RSA-OAEP-256 + A256GCM."""
    kopf, cek, iv, text, tag = zug.split(".")
    assert {k: v for k, v in json.loads(_b64d(kopf)).items() if k != "cty"} == {"alg": "RSA-OAEP-256", "enc": "A256GCM"}
    schluessel = key.decrypt(_b64d(cek), _OAEP)
    return AESGCM(schluessel).decrypt(_b64d(iv), _b64d(text) + _b64d(tag), kopf.encode()).decode()


def huelle_oeffnen(zug, key=ZUGANG_KEY):
    """Hülle (Fix A) öffnen: Inhalt ``{"zug", "app", "jti", "iat", "exp"}``."""
    assert json.loads(_b64d(zug.split(".")[0]))["cty"] == "zug+json"
    return json.loads(oeffnen(zug, key))


def access_token(sub="subject-1", *, aud=("zugang",), iss=ISSUER, laufzeit=60):
    jetzt = int(time.time())
    claims = {"iss": iss, "aud": list(aud), "sub": sub, "sid": "kc-sitzung", "jti": str(uuid.uuid4()),
              "iat": jetzt, "exp": jetzt + laufzeit, "azp": "gateway"}
    return jwt.encode(claims, FREMD_KEY, algorithm="RS256")


class ZugIdp(FakeIdp):
    """Wie FakeIdp, aber mit echtem Access-Token (aud=zugang, 60 s) bei Code- und Refresh-Grant."""

    def __init__(self):
        super().__init__()
        self.aud = ("zugang",)
        self.access_tokens = []

    def __call__(self, request):
        response = super().__call__(request)
        if not request.url.path.endswith("/token") or response.status_code != 200:
            return response
        body = response.json()
        body["access_token"] = access_token(aud=self.aud)
        self.access_tokens.append(body["access_token"])
        return httpx.Response(200, json=body)


@pytest.fixture
def stack(tmp_path):
    pub = tmp_path / "zug-pub.pem"
    pub.write_bytes(ZUGANG_KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))
    cfg = settings(tmp_path, zug_pubkey=pub)
    idp, now, forwarded = ZugIdp(), [time.time()], {}

    def registry_response(request):
        slug = request.url.path.split("/")[3]
        return httpx.Response(200, json={"slug": slug, "allowed": True, "adapters": RECHTE[slug]})

    def upstream(request):
        forwarded.setdefault(request.url.host.split(".")[0], []).append(request.headers["x-portal-assertion"])
        return httpx.Response(200, json={})

    redis = fakeredis.FakeRedis(decode_responses=True)
    oidc = OidcClient(cfg.oidc, httpx.Client(transport=httpx.MockTransport(idp)))
    registry = RegistryClient(cfg.registry_url, cfg.registry_token_file,
                              transport=httpx.MockTransport(registry_response))
    app = create_app(cfg, redis_client=redis, oidc_client=oidc, registry_client=registry,
                     app_transport=httpx.MockTransport(upstream),
                     portal_transport=httpx.MockTransport(lambda r: httpx.Response(200)), clock=lambda: now[0])
    with TestClient(app, base_url=cfg.public_url, follow_redirects=False) as client:
        yield client, cfg, redis, idp, now, forwarded
    oidc.close()
    registry.close()


def test_app_mit_zugang_recht_bekommt_zug_nur_der_zugangsdienst_kann_ihn_oeffnen(stack):
    client, cfg, redis, idp, now, forwarded = stack
    login(client, idp)
    assert client.get("/apps/post/").status_code == 200
    assertion = forwarded["post"][-1]
    zug = claims_of(httpx.Request("GET", "/", headers={"x-portal-assertion": assertion}))["zug"]
    huelle = huelle_oeffnen(zug)                                       # nur der Zugangsdienst
    assert huelle["app"] == "post" and oeffnen(huelle["zug"], ZUGANG_KEY) == idp.access_tokens[-1]
    with pytest.raises(ValueError):
        oeffnen(zug, FREMD_KEY)                                        # jeder andere Schlüssel scheitert
    assert idp.access_tokens[-1] not in assertion                      # die App sieht das Token nie im Klartext
    assert "zugang" not in json.dumps(jwt.decode(assertion, options={"verify_signature": False})["aud"])


def test_app_ohne_zugang_recht_bekommt_keinen_zug(stack):
    client, cfg, redis, idp, now, forwarded = stack
    login(client, idp)
    assert client.get("/apps/noten/").status_code == 200
    claims = jwt.decode(forwarded["noten"][-1], options={"verify_signature": False})
    assert "zug" not in claims and claims["scp"] == ["bwsync:read"]


def test_redis_hat_nur_den_verschluesselten_zug_refresh_erneuert_ihn(stack):
    client, cfg, redis, idp, now, forwarded = stack
    login(client, idp)
    gespeichert = redis.hgetall(session_key(client, cfg))
    assert not any(token in value for token in idp.access_tokens for value in gespeichert.values())
    erster = gespeichert["zug"]
    assert oeffnen(erster, ZUGANG_KEY) == idp.access_tokens[0]
    now[0] += 30                                                       # Rollen-Auffrischung
    assert client.get("/apps/post/").status_code == 200 and idp.refreshes == 1
    zweiter = redis.hget(session_key(client, cfg), "zug")
    assert zweiter != erster and oeffnen(zweiter, ZUGANG_KEY) == idp.access_tokens[-1]
    assert huelle_oeffnen(jwt.decode(forwarded["post"][-1], options={"verify_signature": False})["zug"])["zug"] \
        == zweiter
    assert idp.access_tokens[-1] not in repr(client.app.state.sessions.get(client.cookies[cfg.cookie_name]))


def test_ohne_aud_zugang_kein_zug_und_der_alte_wird_geloescht(stack):
    client, cfg, redis, idp, now, forwarded = stack
    login(client, idp)
    assert redis.hget(session_key(client, cfg), "zug")
    idp.aud = ("account",)                                             # Scope zugang fehlt
    now[0] += 30
    assert client.get("/apps/post/").status_code == 200
    assert redis.hget(session_key(client, cfg), "zug") is None
    assert "zug" not in jwt.decode(forwarded["post"][-1], options={"verify_signature": False})


def test_portal_und_konto_verknuepfen_bekommen_nie_einen_zug(tmp_path):
    key = tmp_path / "k.pem"
    key.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cfg = AssertionConfig("http://gw/", 60, key)
    service = AssertionService(SigningKeys.load(cfg, dev=False), cfg, (), lambda zug, slug: f"{slug}:{zug}")
    session = Session("sid", "subject-1", "Test", frozenset(), "csrf", zug="geheimer.zug.x.y.z")
    app = type("App", (), {"slug": "post", "adapters": ("zugang:exchange",)})()
    claims = jwt.decode(service.mint(session, app), options={"verify_signature": False})
    assert claims["zug"] == "post:geheimer.zug.x.y.z"
    for token in (service.mint_link(session, "bwsync:link"),
                  service.mint(session, type("App", (), {"slug": "noten", "adapters": ()})())):
        assert "zug" not in jwt.decode(token, options={"verify_signature": False})
    from gateway.assertions import Assertions
    portal = Assertions(key, "http://gw/", "hka-portal-ui")
    assert "zug" not in jwt.decode(portal.mint(session), options={"verify_signature": False})
    assert "zug" not in jwt.decode(portal.mint(session, purpose="micro-app", app_slug="post"),
                                   options={"verify_signature": False})


@pytest.mark.parametrize("token", [
    None, "kein-jwt", access_token(aud=("account",)), access_token(sub="andere-person"),
    access_token(iss="http://fremd/realms/x"), access_token(laufzeit=300),
])
def test_zug_nur_aus_passendem_access_token(token):
    assert ZugBauer(ZUGANG_KEY.public_key(), issuer=ISSUER).bauen(token, sub="subject-1") is None


def test_zug_braucht_starken_schluessel_und_recht_zugang():
    with pytest.raises(ValueError):
        ZugBauer(rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key(), issuer=ISSUER)
    assert braucht_zug(("zugang:exchange",)) and braucht_zug(["bwsync:read", "zugang:ilias"])
    assert not braucht_zug(("bwsync:read",)) and not braucht_zug(())
    zug = ZugBauer(ZUGANG_KEY.public_key(), issuer=ISSUER + "/").bauen(access_token(), sub="subject-1")
    assert zug and zug.count(".") == 4 and "subject-1" not in zug


def test_zug_auch_fuer_exchange_und_ilias():
    # Exchange und ILIAS meldet der Adapter je Person über den Zugangsdienst an → eigener zug nötig.
    assert braucht_zug(("exchange:read",)) and braucht_zug(["bwsync:read", "ilias:read"])
    assert not braucht_zug(("raumzeit:read", "bwsync:write"))


# ── Fix A: neue Hülle je Assertion ──────────────────────────────────────────

def test_zwei_seitenaufrufe_direkt_nacheinander_je_eine_eigene_huelle(stack):
    client, cfg, redis, idp, now, forwarded = stack
    login(client, idp)
    assert client.get("/apps/post/").status_code == 200 and client.get("/apps/post/").status_code == 200
    erste, zweite = (huelle_oeffnen(jwt.decode(a, options={"verify_signature": False})["zug"])
                     for a in forwarded["post"][-2:])
    assert erste["jti"] != zweite["jti"] and erste["zug"] == zweite["zug"] == redis.hget(session_key(client, cfg), "zug")
    assert erste["app"] == zweite["app"] == "post" and erste["exp"] - erste["iat"] == 10
    assert len(erste["jti"]) >= 16


def test_huelle_ist_an_die_app_gebunden_und_nur_fuer_den_dienst():
    bauer = ZugBauer(ZUGANG_KEY.public_key(), issuer=ISSUER)
    huelle = bauer.huelle("innen.zug.x.y.z", "noten", jetzt=1000)
    assert huelle_oeffnen(huelle) == {"zug": "innen.zug.x.y.z", "app": "noten", "jti": huelle_oeffnen(huelle)["jti"],
                                      "iat": 1000, "exp": 1010}
    with pytest.raises(ValueError):
        oeffnen(huelle, FREMD_KEY)


def test_ohne_zug_schluessel_kein_zug_in_der_assertion(tmp_path):
    key = tmp_path / "k.pem"
    key.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cfg = AssertionConfig("http://gw/", 60, key)
    service = AssertionService(SigningKeys.load(cfg, dev=False), cfg, ())
    session = Session("sid", "subject-1", "Test", frozenset(), "csrf", zug="geheimer.zug.x.y.z")
    app = type("App", (), {"slug": "post", "adapters": ("zugang:exchange",)})()
    assert "zug" not in jwt.decode(service.mint(session, app), options={"verify_signature": False})
