"""P16 Schritt 3: Mit ``GW_APP_DOMAIN`` geht eine Anfrage an ``<slug>.<app-domain>`` an die App, ohne Pfad-Präfix.

Seit Schritt 4 gilt auf dem App-Host nur dessen eigenes Cookie (App-ID); ohne gültige App-ID geht es zur Übergabe beim
Portal-Host (Ablauf in ``test_app_handover.py``). Ohne Schalter bleibt alles wie bisher. Der alte Pfad
``/apps/<slug>/`` auf dem Portal-Host läuft parallel weiter.
"""
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import fakeredis
from fastapi.testclient import TestClient
import httpx
import pytest

from gateway.app import PAGE_CSP, create_app
from gateway.config import AppsConfig, ConfigError, OidcConfig, Settings
from gateway.registry_client import RegistryClient

PORTAL = "http://localhost:18080"
KURSE = "http://kurse.apps.localhost:18080"


@pytest.fixture
def cfg(tmp_path):
    key_file = tmp_path / "gateway.pem"
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file.write_bytes(signing.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    token = tmp_path / "service-token"
    token.write_text("registry-test-only-" + "x" * 32)
    return Settings(PORTAL,
                    OidcConfig("http://localhost:18180/realms/test", "gateway", "test-only",
                               PORTAL + "/oidc/callback", PORTAL + "/"),
                    key_file, cookie_secure=False, cookie_name="test_sid", login_cookie="test_login",
                    apps=AppsConfig("http://app-{slug}:8080"), portal_upstream="http://portal:8000",
                    registry_url="http://portal:8000", registry_token_file=token, app_domain="apps.localhost")


class Calls:
    def __init__(self):
        self.registry: list[httpx.Request] = []
        self.apps: list[httpx.Request] = []
        self.portal: list[httpx.Request] = []


@pytest.fixture
def gateway(cfg):
    """Baut das Gateway; ``kurse`` ist registriert und für ``student`` erlaubt, jede andere App unbekannt."""
    built = []

    def build(settings=cfg):
        calls = Calls()

        def registry(request):
            calls.registry.append(request)
            if request.url.path == "/internal/apps/kurse/authorize":
                return httpx.Response(200, json={"slug": "kurse", "allowed": True, "adapters": []})
            slug = request.url.path.split("/")[3]
            return httpx.Response(404, json={"slug": slug, "allowed": False, "reason": "not_found"})

        def upstream(request):
            calls.apps.append(request)
            return httpx.Response(200, json={"ok": True}, headers={"Set-Cookie": "app=secret; Path=/",
                                                                     "Content-Security-Policy": "img-src 'self'"})

        def portal(request):
            calls.portal.append(request)
            return httpx.Response(200, text="portal")

        client = RegistryClient(settings.registry_url, settings.registry_token_file,
                                transport=httpx.MockTransport(registry))
        app = create_app(settings, redis_client=fakeredis.FakeRedis(decode_responses=True), oidc_client=object(),
                         registry_client=client, app_transport=httpx.MockTransport(upstream),
                         portal_transport=httpx.MockTransport(portal), clock=lambda: 1_800_000_000)
        built.append(client)
        return app, calls

    yield build
    for client in built:
        client.close()


def session_cookie(app, cfg):
    session = app.state.sessions.create("subject-1", "Name", frozenset({"student"}))
    return {"Cookie": f"{cfg.cookie_name}={session.sid}"}


def app_cookie(app, cfg, slug="kurse", host="kurse.apps.localhost:18080"):
    """Cookie eines App-Hosts mit eigener App-ID (wie nach der Übergabe in Schritt 4)."""
    session = app.state.sessions.create("subject-1", "Name", frozenset({"student"}))
    return {"Cookie": f"{cfg.app_cookie}={app.state.app_sessions.create(session.sid, slug, host)}"}


def assert_handover(response, next_path):
    """Weiterleitung zur Übergabe beim Portal-Host (Schritt 4)."""
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == PORTAL + "/_gateway/app-login"
    query = parse_qs(location.query)
    assert query["app"] == ["kurse"] and query["next"] == [next_path] and len(query["state"][0]) == 43


def test_app_host_forwards_without_path_prefix(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url=KURSE, follow_redirects=False) as browser:
        response = browser.get("/kapitel/1?seite=2", headers=app_cookie(app, cfg))
    assert response.status_code == 200 and response.json() == {"ok": True}
    assert [str(r.url) for r in calls.apps] == ["http://app-kurse:8080/kapitel/1?seite=2"]
    assert [r.url.path for r in calls.registry] == ["/internal/apps/kurse/authorize"]
    assert calls.portal == []
    forwarded = calls.apps[0]
    assert "cookie" not in forwarded.headers
    assert forwarded.headers["x-forwarded-host"] == "kurse.apps.localhost:18080"
    claims = app.state.assertions.keys.verify(forwarded.headers["x-portal-assertion"], "kurse")
    assert claims["sub"] == "subject-1" and claims["azp"] == "kurse"
    assert "set-cookie" not in response.headers
    assert response.headers.get_list("content-security-policy") == [PAGE_CSP, "img-src 'self'"]


def test_app_host_root_path(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url=KURSE, follow_redirects=False) as browser:
        assert browser.get("/", headers=app_cookie(app, cfg)).status_code == 200
    assert str(calls.apps[0].url) == "http://app-kurse:8080/"


def test_app_host_without_session_goes_to_portal_login(gateway):
    app, calls = gateway()
    with TestClient(app, base_url=KURSE, follow_redirects=False) as browser:
        response = browser.get("/kapitel/1?seite=2")
    assert_handover(response, "/kapitel/1?seite=2")
    assert calls.registry == calls.apps == calls.portal == []


def test_app_host_with_unknown_session_goes_to_portal_login(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url=KURSE, follow_redirects=False) as browser:
        response = browser.get("/", headers={"Cookie": f"{cfg.app_cookie}={'x' * 43}"})
    assert_handover(response, "/")
    assert calls.apps == []


def test_unregistered_slug_is_404(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url="http://noten.apps.localhost:18080", follow_redirects=False) as browser:
        response = browser.get("/", headers=app_cookie(app, cfg, "noten", "noten.apps.localhost:18080"))
    assert response.status_code == 404
    assert [r.url.path for r in calls.registry] == ["/internal/apps/noten/authorize"]
    assert calls.apps == calls.portal == []


@pytest.mark.parametrize("host", ["www.apps.localhost", "portal.apps.localhost", "a.b.apps.localhost",
                                  "kurse-.apps.localhost", "ab.apps.localhost"])
def test_invalid_or_reserved_app_host_is_404_and_never_the_portal(gateway, cfg, host):
    app, calls = gateway()
    with TestClient(app, base_url=f"http://{host}:18080", follow_redirects=False) as browser:
        for path in ("/", "/login", "/_portal/admin", "/apps/kurse/"):
            assert browser.get(path, headers=session_cookie(app, cfg)).status_code == 404, path
    assert calls.registry == calls.apps == calls.portal == []


def test_app_host_rejects_cross_site_writes(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url=KURSE, follow_redirects=False) as browser:
        headers = app_cookie(app, cfg)
        assert browser.post("/speichern", headers={**headers, "Sec-Fetch-Site": "same-site"}).status_code == 403
        assert browser.post("/speichern", headers={**headers, "Origin": "http://noten.apps.localhost:18080"}
                            ).status_code == 403
        assert browser.post("/speichern", headers={**headers, "Sec-Fetch-Site": "same-origin", "Origin": KURSE}).status_code == 200
    assert [r.url.path for r in calls.apps] == ["/speichern"]


def test_old_path_on_portal_host_still_works(gateway, cfg):
    app, calls = gateway()
    with TestClient(app, base_url=PORTAL, follow_redirects=False) as browser:
        headers = session_cookie(app, cfg)
        assert browser.get("/apps/kurse/kapitel", headers=headers).status_code == 200
        assert browser.get("/", headers=headers).status_code == 200
        # Die interne Route ist auf dem Portal-Host keine App
        assert browser.get("/_gateway/app-host", headers=headers).status_code == 404
    assert [str(r.url) for r in calls.apps] == ["http://app-kurse:8080/apps/kurse/kapitel"]
    assert [r.url.path for r in calls.portal] == ["/"]


def test_switch_off_keeps_everything_as_today(gateway, cfg):
    app, calls = gateway(replace(cfg, app_domain=""))
    with TestClient(app, base_url=PORTAL, follow_redirects=False) as browser:
        headers = session_cookie(app, cfg)
        # fremder Host wie bisher
        assert browser.get("/", headers={**headers, "Host": "kurse.apps.localhost:18080"}).status_code == 400
        assert browser.get("/apps/kurse/", headers=headers).status_code == 200
        # ohne Schalter gibt es die interne Route nicht: der Pfad geht wie jeder andere ans Portal
        assert browser.get("/_gateway/app-host", headers=headers).status_code == 200
    assert [str(r.url) for r in calls.apps] == ["http://app-kurse:8080/apps/kurse/"]
    assert [r.url.path for r in calls.portal] == ["/_gateway/app-host"]


def https_settings(cfg, public, app_domain):
    oidc = replace(cfg.oidc, redirect_uri=public + "/oidc/callback", post_logout_redirect_uri=public + "/")
    return replace(cfg, public_url=public, oidc=oidc, cookie_secure=True, app_domain=app_domain)


@pytest.mark.parametrize("public", ["https://portal.apps.example.org", "https://x.y.apps.example.org"])
def test_portal_must_not_lie_under_the_app_domain(cfg, public):
    with pytest.raises(ConfigError, match="GW_APP_DOMAIN"):
        https_settings(cfg, public, "apps.example.org")


@pytest.mark.parametrize("public", ["https://example.org", "https://portal.example.org", "https://myapps.example.org",
                                    "https://apps.example.org"])
def test_portal_beside_the_app_domain_is_fine(cfg, public):
    assert https_settings(cfg, public, "apps.example.org").app_domain == "apps.example.org"


def test_portal_on_the_app_domain_itself_keeps_working(gateway, cfg):
    """Lokal wie im P16-Plan: Portal auf ``localhost``, Apps unter ``<slug>.localhost``."""
    app, calls = gateway(replace(cfg, app_domain="localhost"))
    with TestClient(app, base_url=PORTAL, follow_redirects=False) as browser:
        assert browser.get("/", headers=session_cookie(app, cfg)).status_code == 200
        headers = app_cookie(app, cfg, "kurse", "kurse.localhost:18080")
        assert browser.get("/seite", headers={**headers, "Host": "kurse.localhost:18080"}).status_code == 200
    assert [r.url.path for r in calls.portal] == ["/"]
    assert [str(r.url) for r in calls.apps] == ["http://app-kurse:8080/seite"]
