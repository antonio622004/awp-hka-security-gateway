"""Sitzungsende (Branch zugang-lokal): Das Gateway meldet ``loeschen`` (sub, sid) an den Zugangsdienst.

Beim Abmelden im Gateway und wenn Keycloak die Auffrischung mit ``invalid_grant`` ablehnt. ``sid`` ist die Sitzung bei
Keycloak aus dem ID-Token. Fehler beim Melden halten das Abmelden nicht auf.
"""
import json
import time

import fakeredis
import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from test_role_refresh import FakeIdp, login, session_key, settings

from gateway import app as app_modul
from gateway.app import create_app
from gateway.oidc import OidcClient
from gateway.registry_client import RegistryClient
from gateway.zug import ZugangEnde

BASIS = "http://zugang:8080"
URL = BASIS + "/loeschen"
AKTIV = BASIS + "/aktiv"


class Zugang:
    """Ersatz für den Zugangsdienst: merkt sich jede Meldung; ``antwort`` ist Status oder Ausnahme."""

    def __init__(self):
        self.meldungen = []
        self.antwort = 204

    def __call__(self, request):
        self.meldungen.append((request.method, str(request.url), json.loads(request.content)))
        if isinstance(self.antwort, Exception):
            raise self.antwort
        return httpx.Response(self.antwort)


@pytest.fixture
def stack(tmp_path, monkeypatch):
    zugang = Zugang()
    monkeypatch.setattr(app_modul, "ZugangEnde",
                        lambda url: ZugangEnde(url, httpx.Client(transport=httpx.MockTransport(zugang))))

    def build(**overrides):
        cfg = settings(tmp_path, **overrides)
        idp, now = FakeIdp(), [time.time()]
        idp.claims["sid"] = "kc-sitzung-1"
        redis = fakeredis.FakeRedis(decode_responses=True)
        oidc = OidcClient(cfg.oidc, httpx.Client(transport=httpx.MockTransport(idp)))
        registry = RegistryClient(cfg.registry_url, cfg.registry_token_file, transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"slug": "noten", "allowed": True, "adapters": []})))
        app = create_app(cfg, redis_client=redis, oidc_client=oidc, registry_client=registry,
                         app_transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
                         portal_transport=httpx.MockTransport(lambda r: httpx.Response(200)), clock=lambda: now[0])
        client = TestClient(app, base_url=cfg.public_url, follow_redirects=False)
        client.__enter__()
        return client, cfg, redis, idp, now

    yield build, zugang


def abmelden(client, cfg):
    return client.post("/logout", headers={"origin": cfg.public_url, "sec-fetch-site": "same-origin"})


def test_abmelden_meldet_sub_und_keycloak_sid(stack):
    build, zugang = stack
    client, cfg, redis, idp, _ = build(zugang_tresor_url=BASIS)
    login(client, idp)
    schluessel = session_key(client, cfg)
    assert abmelden(client, cfg).status_code in (200, 303)
    assert zugang.meldungen == [("POST", URL, {"sub": "subject-1", "sid": "kc-sitzung-1"})]
    assert not redis.exists(schluessel)


def test_invalid_grant_meldet_und_beendet_die_sitzung(stack):
    build, zugang = stack
    client, cfg, _, idp, now = build(zugang_tresor_url=BASIS)
    login(client, idp)
    idp.mode = "invalid_grant"
    now[0] += 31
    assert client.get("/apps/noten/").status_code in (302, 303)        # neue Anmeldung nötig
    assert zugang.meldungen == [("POST", URL, {"sub": "subject-1", "sid": "kc-sitzung-1"})]


def warten_auf(zugang, anzahl):
    ende = time.monotonic() + 5
    while len(zugang.meldungen) < anzahl and time.monotonic() < ende:
        time.sleep(0.01)
    return zugang.meldungen


def test_auffrischung_meldet_aktiv_im_hintergrund(stack):
    build, zugang = stack
    client, cfg, _, idp, now = build(zugang_tresor_url=BASIS)
    login(client, idp)
    assert client.get("/apps/noten/").status_code == 200               # Rollen frisch: keine Meldung
    now[0] += 31
    assert client.get("/apps/noten/").status_code == 200               # Auffrischung → aktiv
    assert warten_auf(zugang, 1) == [("POST", AKTIV, {"sub": "subject-1", "sid": "kc-sitzung-1"})]
    now[0] += 31
    zugang.antwort = httpx.ConnectError("weg")                          # Dienst weg: Seite trotzdem da
    assert client.get("/apps/noten/").status_code == 200
    assert len(warten_auf(zugang, 2)) == 2


def test_ohne_einstellung_keine_meldung(stack):
    build, zugang = stack
    client, cfg, _, idp, _ = build()
    login(client, idp)
    assert abmelden(client, cfg).status_code in (200, 303)
    assert zugang.meldungen == []


@pytest.mark.parametrize("antwort", [500, 403, httpx.ConnectError("weg"), httpx.ReadTimeout("langsam")])
def test_fehler_beim_melden_halten_das_abmelden_nicht_auf(stack, antwort):
    build, zugang = stack
    zugang.antwort = antwort
    client, cfg, _, idp, _ = build(zugang_tresor_url=BASIS)
    login(client, idp)
    assert abmelden(client, cfg).status_code in (200, 303)
    assert len(zugang.meldungen) == 1
    assert client.get("/apps/noten/").status_code in (302, 303)        # Sitzung im Gateway trotzdem weg


def test_ohne_sid_im_id_token_keine_meldung(stack):
    build, zugang = stack
    client, cfg, _, idp, _ = build(zugang_tresor_url=BASIS)
    del idp.claims["sid"]
    login(client, idp)
    abmelden(client, cfg)
    assert zugang.meldungen == []


@pytest.mark.parametrize("url", ["ftp://zugang", "http:///", "http://zugang:8080?x=1", "zugang:8080",
                                 "http://zugang:8080/loeschen"])
def test_url_streng(url):
    with pytest.raises(ValueError):
        ZugangEnde(url)


@pytest.mark.parametrize("sid", ["", "a b", "x" * 129, 5, None])
def test_sid_streng(sid):
    token = jwt.encode({"sid": sid} if sid is not None else {}, "k" * 32, algorithm="HS256")
    assert ZugangEnde.sid(token) is None
    assert ZugangEnde.sid("kein-token") is None
