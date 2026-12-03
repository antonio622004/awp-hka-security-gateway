"""HKA-132: Rollenänderung wirkt ohne neue Anmeldung.

Ersatz-IdP mit Code- und Refresh-Grant (wie Keycloak mit revokeRefreshToken aus: ein Refresh-Token gilt mehrmals),
fakeredis, feste Uhr, Ersatz-Registry, die wie das Portal nach den Rollen in der Assertion entscheidet. Keine Container.
"""
import json
import threading
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import fakeredis
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from gateway.app import create_app
from gateway.config import AppsConfig, ConfigError, OidcConfig, Settings
from gateway.oidc import OidcClient
from gateway.redis_sessions import PREFIX, RedisSessionStore
from gateway.registry_client import RegistryClient
from gateway.role_refresh import RefreshingSessionStore
from gateway.roles import RoleMapper, RoleSource

ROOT = Path(__file__).resolve().parents[1]
MAINTAINER = "urn:hka:portal:maintainer"
ISSUER = "http://localhost:18180/realms/test"


class FakeIdp:
    """Token-Endpoint mit Code- und Refresh-Grant; Claims, Fehlerart und Verzögerung sind je Test einstellbar."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims = {"affiliation": "student"}
        self.mode = "ok"                # ok | invalid_grant | down | other_sub | no_refresh_token
        self.nonce = ""
        self.issued = []                # alle ausgegebenen Refresh-Tokens
        self.refreshes = 0
        self.lock = threading.Lock()
        self.during_refresh = None      # Rückruf, während der IdP "rechnet" (für Wettläufe)

    def __call__(self, request):
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": ISSUER + "/auth",
                                            "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/certs",
                                            "end_session_endpoint": ISSUER + "/logout"})
        if request.url.path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [{**json.loads(RSAAlgorithm.to_jwk(self.key.public_key())),
                                                       "kid": "idp"}]})
        form = parse_qs(request.content.decode())
        claims = {"iss": ISSUER, "aud": "gateway", "sub": "subject-1", "name": "Testperson",
                  "iat": int(time.time()), "exp": int(time.time()) + 60, **self.claims}
        if form["grant_type"] == ["authorization_code"]:
            claims["nonce"] = self.nonce
        else:
            assert form["grant_type"] == ["refresh_token"]
            with self.lock:
                self.refreshes += 1
                assert form["refresh_token"][0] in self.issued  # alte Tokens bleiben gültig (revoke aus)
            if self.during_refresh:
                self.during_refresh()
            if self.mode == "down":
                return httpx.Response(503)
            if self.mode == "invalid_grant":
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "Session not active"})
            if self.mode == "other_sub":
                claims["sub"] = "subject-2"
        with self.lock:
            refresh_token = f"rt-{len(self.issued)}"
            self.issued.append(refresh_token)
        token = jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "idp"})
        body = {"id_token": token, "access_token": "at", "refresh_token": refresh_token}
        if self.mode == "no_refresh_token":
            del body["refresh_token"]
        return httpx.Response(200, json=body)


def settings(tmp_path, **overrides):
    key_file = tmp_path / "gateway.pem"
    if not key_file.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    roles_file = tmp_path / "roles.yml"
    roles_file.write_text("sources:\n"
                          "  - claim: affiliation\n    map: {student: student}\n"
                          f"  - claim: eduPersonEntitlement\n    map: {{'{MAINTAINER}': maintainer}}\n")
    secret = tmp_path / "service-token"
    secret.write_text("s" * 43)
    cfg = Settings("http://localhost:18080",
                   OidcConfig(ISSUER, "gateway", "test-only", "http://localhost:18080/oidc/callback",
                              "http://localhost:18080/"),
                   key_file, cookie_secure=False, cookie_name="test_sid", login_cookie="test_login", demo_enabled=True,
                   session_seconds=28800, idle_seconds=1800, roles_file=roles_file,
                   role_vocabulary=("student", "maintainer"), apps=AppsConfig("http://{slug}.apps.test:8080"),
                   registry_url="http://portal:8000", registry_token_file=secret, portal_upstream="http://portal:8000")
    return replace(cfg, **overrides)


@pytest.fixture
def stack(tmp_path):
    """Gateway mit Ersatz-IdP, Ersatz-Registry und Ersatz-Portal: die App "noten" braucht die Rolle maintainer."""
    def build(**overrides):
        cfg = settings(tmp_path, **overrides)
        idp, now, forwarded = FakeIdp(), [time.time()], []

        def registry_response(request):
            claims = claims_of(request)
            if "maintainer" not in claims["roles"]:
                return httpx.Response(403, json={"slug": "noten", "allowed": False, "reason": "forbidden"})
            return httpx.Response(200, json={"slug": "noten", "allowed": True, "adapters": []})

        def upstream(request):
            forwarded.append(claims_of(request))
            return httpx.Response(200, json={"app": "noten"})

        def portal(request):
            assert request.url.path == "/_portal/error/403"
            return httpx.Response(403, html="<h1>Kein Zugriff</h1>")

        redis = fakeredis.FakeRedis(decode_responses=True)
        oidc = OidcClient(cfg.oidc, httpx.Client(transport=httpx.MockTransport(idp)))
        registry = RegistryClient(cfg.registry_url, cfg.registry_token_file,
                                  transport=httpx.MockTransport(registry_response))
        app = create_app(cfg, redis_client=redis, oidc_client=oidc, registry_client=registry,
                         app_transport=httpx.MockTransport(upstream), portal_transport=httpx.MockTransport(portal),
                         clock=lambda: now[0])
        client = TestClient(app, base_url=cfg.public_url, follow_redirects=False)
        client.__enter__()
        opened.append((client, oidc, registry))
        return client, cfg, redis, idp, now, forwarded

    opened = []
    yield build
    for client, oidc, registry in opened:
        client.__exit__(None, None, None)
        oidc.close()
        registry.close()


def claims_of(request):
    """Claims der Assertion. Die Tests stellen die Uhr des Gateways vor, deshalb ohne Prüfung von iat/exp; Signatur und
    Zeiten prüft test_app.py."""
    return jwt.decode(request.headers["x-portal-assertion"], options={"verify_signature": False})


def login(client, idp):
    response = client.get("/login")
    query = parse_qs(urlsplit(response.headers["location"]).query)
    idp.nonce = query["nonce"][0]
    assert client.get("/oidc/callback", params={"state": query["state"][0], "code": "code"}).status_code == 302


def session_key(client, cfg):
    return PREFIX + "sess:" + client.cookies[cfg.cookie_name]


# ── AK1, AK2 ─────────────────────────────────────────────────────────────────

def test_ak1_neue_rolle_wirkt_nach_hoechstens_30_s_ohne_neue_anmeldung(stack):
    client, cfg, redis, idp, now, forwarded = stack()
    login(client, idp)
    sid = client.cookies[cfg.cookie_name]
    assert client.get("/apps/noten/").status_code == 403
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]   # Rolle wird beim IdP gegeben
    now[0] += 29
    assert client.get("/apps/noten/").status_code == 403  # noch innerhalb von GW_ROLES_REFRESH_SECONDS
    assert idp.refreshes == 0
    now[0] += 1
    assert client.get("/apps/noten/").status_code == 200
    assert idp.refreshes == 1 and len(idp.issued) == 2  # ein Refresh, kein zweiter Login
    assert client.cookies[cfg.cookie_name] == sid
    assert forwarded[-1]["roles"] == ["maintainer", "student"]
    assert client.get("/me").json()["roles"] == ["maintainer", "student"]


def test_ak2_entzogene_rolle_ergibt_kein_zugriff_nach_hoechstens_30_s(stack):
    client, cfg, redis, idp, now, forwarded = stack()
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    assert client.get("/apps/noten/").status_code == 200
    del idp.claims["eduPersonEntitlement"]               # Rolle wird beim IdP entzogen
    now[0] += 30
    page = client.get("/apps/noten/", headers={"Sec-Fetch-Mode": "navigate", "Accept": "text/html"})
    assert page.status_code == 403 and "Kein Zugriff" in page.text   # Browser: Seite des Portals
    api = client.get("/apps/noten/api", headers={"Sec-Fetch-Mode": "cors", "Accept": "application/json"})
    assert api.status_code == 403 and api.json()["title"] == "App access denied"   # API: JSON
    assert len(forwarded) == 1                           # die App sieht keinen der beiden Requests
    assert json.loads(redis.hget(session_key(client, cfg), "roles")) == ["student"]


@pytest.mark.parametrize("refresh_seconds", [1, 30, 60])
def test_rollen_in_assertions_nie_aelter_als_60_s(stack, refresh_seconds):
    """Grenze aus den AK: Auch mit dem größten erlaubten Wert wirkt eine Änderung nach spätestens 60 s."""
    client, cfg, _redis, idp, now, forwarded = stack(roles_refresh_seconds=refresh_seconds)
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    del idp.claims["eduPersonEntitlement"]
    now[0] += refresh_seconds - 1
    if refresh_seconds > 1:
        assert client.get("/apps/noten/").status_code == 200
    now[0] += 1
    assert client.get("/apps/noten/").status_code == 403


# ── Fehlerfälle ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mode", ["invalid_grant", "other_sub"])
def test_idp_lehnt_refresh_ab_session_endet(stack, mode):
    client, cfg, redis, idp, now, _forwarded = stack()
    login(client, idp)
    key = session_key(client, cfg)
    idp.mode = mode
    now[0] += 30
    response = client.get("/apps/noten/")
    assert response.status_code == 302 and response.headers["location"].startswith("/login")
    assert not redis.exists(key)


def test_idp_nicht_erreichbar_ergibt_503_und_abmelden_geht_trotzdem(stack):
    client, cfg, redis, idp, now, forwarded = stack()
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    key = session_key(client, cfg)
    idp.mode = "down"
    now[0] += 30
    response = client.get("/apps/noten/")
    assert response.status_code == 503 and response.json()["title"] == "Identity provider unavailable"
    assert forwarded == []                               # keine alten Rollen weiter benutzt
    assert client.get("/me").status_code == 503
    assert redis.exists(key)                             # Session bleibt, der nächste Versuch kann gelingen
    csrf = redis.hget(key, "csrf")
    assert client.get("/logout").status_code == 200      # Bestätigungsseite ohne IdP
    assert client.post("/logout", data={"csrf": csrf}).status_code == 303
    assert not redis.exists(key)
    idp.mode = "ok"


def test_session_von_vor_hka132_ohne_refresh_token_meldet_neu_an(stack):
    client, cfg, redis, idp, now, _forwarded = stack()
    login(client, idp)
    key = session_key(client, cfg)
    redis.hdel(key, "refresh_token", "roles_at")         # so sehen Sessions vor dem Deploy aus
    response = client.get("/apps/noten/")
    assert response.status_code == 302 and response.headers["location"].startswith("/login")
    assert not redis.exists(key) and idp.refreshes == 0


def test_login_ohne_refresh_token_schlaegt_fehl(stack):
    client, _cfg, redis, idp, _now, _forwarded = stack()
    idp.mode = "no_refresh_token"
    response = client.get("/login")
    query = parse_qs(urlsplit(response.headers["location"]).query)
    idp.nonce = query["nonce"][0]
    assert client.get("/oidc/callback", params={"state": query["state"][0], "code": "code"}).status_code == 400
    assert not redis.keys(PREFIX + "sess:*")


def test_refresh_token_nie_in_antworten_oder_assertions(stack):
    client, cfg, redis, idp, now, forwarded = stack()
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    bodies = [client.get("/demo").text]                 # /demo prüft mit der echten Uhr, also vor dem Vorstellen
    now[0] += 30
    bodies += [client.get(path).text for path in ("/me", "/apps/noten/", "/logout")]
    tokens = idp.issued
    assert len(tokens) == 2 and redis.hget(session_key(client, cfg), "refresh_token") == tokens[-1]
    assert not any(token in body for token in tokens for body in bodies)
    assert not any(token in json.dumps(claims) for token in tokens for claims in forwarded)
    session = client.app.state.sessions.get(client.cookies[cfg.cookie_name])
    assert tokens[-1] not in repr(session)


# ── Parallele Requests ───────────────────────────────────────────────────────

@pytest.fixture
def store():
    """RefreshingSessionStore direkt, damit echte Threads gleichzeitig lesen."""
    redis = fakeredis.FakeRedis(decode_responses=True)
    idp, now = FakeIdp(), [time.time()]
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    oidc = OidcClient(OidcConfig(ISSUER, "gateway", "test-only", "http://localhost:18080/oidc/callback",
                                 "http://localhost:18080/"), httpx.Client(transport=httpx.MockTransport(idp)))
    mapper = RoleMapper((RoleSource("affiliation", {"student": "student"}),
                         RoleSource("eduPersonEntitlement", {MAINTAINER: "maintainer"})))
    inner = RedisSessionStore(redis, idle_seconds=1800, absolute_seconds=28800, touch_min_interval_seconds=60,
                              clock=lambda: now[0])
    sessions = RefreshingSessionStore(inner, oidc, mapper, refresh_seconds=30, clock=lambda: now[0])
    idp.issued.append("rt-login")
    session = sessions.create("subject-1", "Testperson", frozenset({"student", "maintainer"}), "id", "rt-login")
    yield sessions, redis, idp, now, session.sid
    oidc.close()


def in_parallel(count, target):
    start, results, errors = threading.Barrier(count), [None] * count, []

    def run(i):
        start.wait()
        try:
            results[i] = target()
        except Exception as exc:  # noqa: BLE001 - jeder Fehler soll im Test sichtbar werden
            errors.append(exc)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert errors == []
    return results


def complete(redis, sid):
    data = redis.hgetall(PREFIX + "sess:" + sid)
    return {"sub", "name", "roles", "csrf", "created", "last_seen", "roles_at", "refresh_token"} <= data.keys()


def test_parallel_fragt_meist_nur_ein_request_den_idp(store):
    sessions, redis, idp, now, sid = store
    del idp.claims["eduPersonEntitlement"]
    idp.during_refresh = lambda: time.sleep(0.2)         # die anderen kommen, während einer den IdP fragt
    now[0] += 30
    results = in_parallel(8, lambda: sessions.get(sid))
    assert all(result is not None for result in results)
    assert idp.refreshes == 1
    # Wer nicht gewartet hat, nimmt die gespeicherten Rollen; sie sind 30 s alt, also unter 60 s
    assert {frozenset(r.roles) for r in results} <= {frozenset({"student"}), frozenset({"student", "maintainer"})}
    assert complete(redis, sid) and json.loads(redis.hget(PREFIX + "sess:" + sid, "roles")) == ["student"]
    assert not redis.exists(PREFIX + "refresh:" + sid)   # Sperre wieder frei
    assert sessions.get(sid).roles == {"student"}


def test_parallele_refreshes_mit_demselben_refresh_token_sind_sicher(store):
    """Rollen 60 s alt und Sperre belegt: Jeder fragt selbst, alle mit demselben Refresh-Token (revoke aus)."""
    sessions, redis, idp, now, sid = store
    del idp.claims["eduPersonEntitlement"]
    redis.set(PREFIX + "refresh:" + sid, "1", ex=15)     # ein anderer Request hängt beim IdP
    idp.during_refresh = lambda: time.sleep(0.05)
    now[0] += 60
    results = in_parallel(8, lambda: sessions.get(sid))
    assert idp.refreshes == 8
    assert all(result is not None and result.roles == {"student"} for result in results)
    assert complete(redis, sid)
    stored = redis.hgetall(PREFIX + "sess:" + sid)
    assert stored["refresh_token"] in idp.issued and int(stored["roles_at"]) == int(now[0])


def test_abmelden_waehrend_des_refresh_legt_keine_rest_session_an(store):
    sessions, redis, idp, now, sid = store
    idp.during_refresh = lambda: sessions.delete(sid)    # Abmelden in einem anderen Tab
    now[0] += 30
    assert sessions.get(sid) is None
    assert not redis.exists(PREFIX + "sess:" + sid)


def test_paralleler_refresh_wird_nicht_ueberschrieben(store):
    """Hat ein anderer Request die Rollen inzwischen neu gelesen, bleibt dessen Stand stehen."""
    sessions, redis, idp, now, sid = store
    key = PREFIX + "sess:" + sid
    now[0] += 30
    idp.during_refresh = lambda: redis.hset(key, mapping={"roles": '["student"]', "roles_at": int(now[0]) + 1,
                                                          "refresh_token": "rt-other"})
    assert sessions.get(sid) is not None
    assert redis.hget(key, "refresh_token") == "rt-other" and redis.hget(key, "roles") == '["student"]'


# ── Einstellungen ────────────────────────────────────────────────────────────

def test_refresh_intervall_standard_30_und_hoechstens_60(tmp_path, monkeypatch):
    assert settings(tmp_path).roles_refresh_seconds == 30
    for value in (0, 61):
        with pytest.raises(ConfigError):
            settings(tmp_path, roles_refresh_seconds=value)
    secret = tmp_path / "client-secret"
    secret.write_text("test-only")
    monkeypatch.setenv("GW_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("GW_OIDC_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setenv("GW_SIGNING_KEY_FILE", str(tmp_path / "gateway.pem"))
    monkeypatch.setenv("GW_PUBLIC_URL", "http://localhost:18080")
    monkeypatch.setenv("GW_COOKIE_SECURE", "false")
    monkeypatch.setenv("GW_ROLES_REFRESH_SECONDS", "45")
    assert Settings.from_env().roles_refresh_seconds == 45


def test_realm_laesst_refresh_tokens_mehrfach_gelten():
    """Parallele Refreshes brauchen revokeRefreshToken aus und Refresh-Tokens für den Client portal."""
    realm = json.loads((ROOT / "keycloak/hka-realm.json").read_text(encoding="utf-8"))
    assert realm.get("revokeRefreshToken", False) is False
    portal = next(c for c in realm["clients"] if c["clientId"] == "portal")
    assert portal.get("attributes", {}).get("use.refresh.tokens", "true") == "true"
    assert portal.get("standardFlowEnabled", True) is True
