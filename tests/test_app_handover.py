"""P16 Schritt 4: Übergabe der Sitzung vom Portal-Host an einen App-Host mit Einmal-Code und eigener App-ID.

Wie im Browser über HTTPS mit echten ``__Host-``-Cookies: Der Cookie-Speicher des Test-Clients schickt jedes Cookie
nur an den Host, der es gesetzt hat.
"""
from dataclasses import replace
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import fakeredis
from fastapi.testclient import TestClient
import httpx
import pytest

from gateway.app import create_app
from gateway.app_sessions import app_path
from gateway.config import AppsConfig, OidcConfig, Settings
from gateway.redis_sessions import PREFIX
from gateway.registry_client import RegistryClient

PORTAL = "https://portal.example.org"
KURSE = "https://kurse.apps.example.org"
NOTEN = "https://noten.apps.example.org"


class NoIdpLogout:
    def end_session_url(self, _id_token):
        return None


@pytest.fixture
def stack(tmp_path):
    key_file = tmp_path / "gateway.pem"
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file.write_bytes(signing.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    token = tmp_path / "service-token"
    token.write_text("registry-test-only-" + "x" * 32)
    cfg = Settings(PORTAL, OidcConfig("https://idp.example.org/realms/test", "gateway", "test-only",
                                      PORTAL + "/oidc/callback", PORTAL + "/"),
                   key_file, apps=AppsConfig("http://app-{slug}:8080"), portal_upstream="http://portal:8000",
                   registry_url="http://portal:8000", registry_token_file=token, app_domain="apps.example.org")
    forwarded = []

    def registry(request):
        slug = request.url.path.split("/")[3]
        return httpx.Response(200, json={"slug": slug, "allowed": True, "adapters": []})

    def upstream(request):
        forwarded.append(request)
        return httpx.Response(200, json={"ok": True})

    client = RegistryClient(cfg.registry_url, cfg.registry_token_file, transport=httpx.MockTransport(registry))
    redis = fakeredis.FakeRedis(decode_responses=True)
    app = create_app(cfg, redis_client=redis, oidc_client=NoIdpLogout(), registry_client=client,
                     app_transport=httpx.MockTransport(upstream),
                     portal_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="portal")),
                     clock=lambda: 1_800_000_000)
    try:
        with TestClient(app, base_url=PORTAL, follow_redirects=False) as browser:
            yield browser, app, cfg, redis, forwarded
    finally:
        client.close()


def logged_in(stack):
    """Sitzung beim Portal, Cookie nur für den Portal-Host."""
    browser, app, cfg, _redis, _forwarded = stack
    session = app.state.sessions.create("subject-1", "Name", frozenset({"student"}))
    browser.cookies.set(cfg.cookie_name, session.sid, domain="portal.example.org")
    return session


def handover(browser, url):
    """App-Host ohne App-Cookie → Portal-Host → zurück mit Code. Liefert die Adresse zum Einlösen."""
    to_portal = browser.get(url)
    assert to_portal.status_code == 302 and to_portal.headers["location"].startswith(PORTAL + "/_gateway/app-login?")
    back = browser.get(to_portal.headers["location"])
    assert back.status_code == 302
    return back.headers["location"]


def code_of(redeem_url):
    return parse_qs(urlsplit(redeem_url).query)["code"][0]


def set_cookie_headers(response, name):
    return [v for v in response.headers.get_list("set-cookie") if v.startswith(name + "=")]


def test_full_handover_sets_own_host_only_cookie_and_returns_to_the_path(stack):
    browser, app, cfg, redis, forwarded = stack
    session = logged_in(stack)
    redeem_url = handover(browser, KURSE + "/kapitel/1?seite=2")
    assert redeem_url.startswith(KURSE + "/_gateway/app-session?code=")
    redeemed = browser.get(redeem_url)
    assert redeemed.status_code == 302 and redeemed.headers["location"] == "/kapitel/1?seite=2"
    cookie = set_cookie_headers(redeemed, cfg.app_cookie)
    assert cfg.app_cookie == "__Host-hka_gateway_app" and len(cookie) == 1
    attributes = [part.strip().lower() for part in cookie[0].split(";")[1:]]
    assert "secure" in attributes and "httponly" in attributes and "samesite=lax" in attributes
    assert "path=/" in attributes and not any(a.startswith("domain") for a in attributes)
    aid = cookie[0].split(";")[0].split("=", 1)[1]
    assert aid != session.sid and len(aid) == 43
    assert app.state.app_sessions.resolve(aid, "kurse", "kurse.apps.example.org") == session.sid
    # Danach geht die App direkt, ohne neue Übergabe; die App sieht weder Cookie noch Code noch Sitzungs-ID
    page = browser.get(KURSE + "/kapitel/1?seite=2")
    assert page.status_code == 200 and page.json() == {"ok": True}
    assert [str(r.url) for r in forwarded] == ["http://app-kurse:8080/kapitel/1?seite=2"]
    assert "cookie" not in forwarded[0].headers
    assert session.sid not in str(forwarded[0].headers) and aid not in str(forwarded[0].headers)
    # Das App-Cookie gilt nur auf dem App-Host
    assert {(c.name, c.domain) for c in browser.cookies.jar if c.name == cfg.app_cookie} == {
        (cfg.app_cookie, "kurse.apps.example.org")}
    assert redis.get(f"{PREFIX}appcode:{code_of(redeem_url)}") is None


def test_code_works_only_once(stack):
    browser, *_ = stack
    logged_in(stack)
    redeem_url = handover(browser, KURSE + "/")
    assert browser.get(redeem_url).status_code == 302
    browser.cookies.delete("__Host-hka_gateway_app")
    assert browser.get(redeem_url).status_code == 400


def test_code_lives_30_seconds_and_expired_code_is_rejected(stack):
    browser, _app, _cfg, redis, _forwarded = stack
    logged_in(stack)
    redeem_url = handover(browser, KURSE + "/")
    key = f"{PREFIX}appcode:{code_of(redeem_url)}"
    assert 0 < redis.ttl(key) <= 30
    redis.pexpire(key, 1)
    time.sleep(0.02)
    assert browser.get(redeem_url).status_code == 400


def test_code_for_another_host_is_rejected_and_used_up(stack):
    browser, *_ = stack
    logged_in(stack)
    redeem_url = handover(browser, KURSE + "/")
    code = code_of(redeem_url)
    # gleicher Slug, anderer Host (Port)
    assert browser.get(f"https://kurse.apps.example.org:8443/_gateway/app-session?code={code}").status_code == 400
    assert browser.get(redeem_url).status_code == 400  # der Fehlversuch hat ihn verbraucht


def test_code_for_another_slug_is_rejected(stack):
    browser, *_ = stack
    logged_in(stack)
    code = code_of(handover(browser, KURSE + "/"))
    browser.get(NOTEN + "/")  # state-Cookie auch auf dem anderen App-Host
    assert browser.get(f"{NOTEN}/_gateway/app-session?code={code}").status_code == 400


def test_code_without_the_state_cookie_of_this_browser_is_rejected(stack):
    """Login-CSRF: Ein Code, den jemand anders geholt hat, gilt nicht in fremden Browsern."""
    browser, app, cfg, _redis, _forwarded = stack
    logged_in(stack)
    redeem_url = handover(browser, KURSE + "/")
    with TestClient(app, base_url=KURSE, follow_redirects=False) as victim:
        assert victim.get(redeem_url).status_code == 400
    browser.cookies.set(cfg.app_state_cookie, "y" * 43, domain="kurse.apps.example.org")
    assert browser.get(redeem_url).status_code == 400


@pytest.mark.parametrize("bad", ["", "abc", "x" * 42, "x" * 44, "x" * 42 + "!"])
def test_malformed_code_is_rejected(stack, bad):
    browser, *_ = stack
    logged_in(stack)
    handover(browser, KURSE + "/")
    assert browser.get(f"{KURSE}/_gateway/app-session?{urlencode({'code': bad})}").status_code == 400


@pytest.mark.parametrize("target", ["//evil.example/", "https://evil.example/", "/\\evil.example", "\\evil",
                                    "/\t/evil.example", "/x\r\nLocation: https://evil.example", "evil",
                                    "/_gateway/app-session?code=x", "/" + "a" * 512])
def test_open_redirect_is_rejected(stack, target):
    browser, *_ = stack
    logged_in(stack)
    query = urlencode({"app": "kurse", "next": target, "state": "s" * 43})
    response = browser.get(f"/_gateway/app-login?{query}")
    assert response.status_code == 400
    assert app_path(target) is None


@pytest.mark.parametrize("params", [{"app": "www", "next": "/", "state": "s" * 43},
                                    {"app": "kurse-", "next": "/", "state": "s" * 43},
                                    {"app": "kurse", "next": "/", "state": "kurz"},
                                    {"next": "/", "state": "s" * 43}])
def test_handover_needs_valid_app_and_state(stack, params):
    browser, *_ = stack
    logged_in(stack)
    assert browser.get(f"/_gateway/app-login?{urlencode(params)}").status_code == 400


def test_handover_without_portal_session_goes_to_login_first(stack):
    browser, *_ = stack
    to_portal = browser.get(KURSE + "/kapitel/1?seite=2")
    response = browser.get(to_portal.headers["location"])
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert location.path == "/login" and parse_qs(location.query)["next"] == ["/apps/kurse/kapitel/1?seite=2"]


def test_portal_cookie_alone_is_never_accepted_on_an_app_host(stack):
    browser, _app, cfg, _redis, forwarded = stack
    session = logged_in(stack)
    response = browser.get(KURSE + "/", headers={"Cookie": f"{cfg.cookie_name}={session.sid}"})
    assert response.status_code == 302 and response.headers["location"].startswith(PORTAL + "/_gateway/app-login?")
    assert forwarded == []


def test_app_id_of_one_app_does_not_work_on_another(stack):
    browser, app, cfg, _redis, forwarded = stack
    session = logged_in(stack)
    aid = app.state.app_sessions.create(session.sid, "kurse", "kurse.apps.example.org")
    response = browser.get(NOTEN + "/", headers={"Cookie": f"{cfg.app_cookie}={aid}"})
    assert response.status_code == 302 and forwarded == []


def test_logout_at_the_portal_ends_all_app_ids(stack):
    browser, app, cfg, redis, forwarded = stack
    session = logged_in(stack)
    for url in (KURSE, NOTEN):
        browser.get(handover(browser, url + "/"))
    ids = redis.smembers(f"{PREFIX}appids:{session.sid}")
    assert len(ids) == 2
    assert browser.get(KURSE + "/").status_code == 200
    logout = browser.post("/logout", data={"csrf": session.csrf},
                          headers={"Origin": PORTAL, "Sec-Fetch-Site": "same-origin"})
    assert logout.status_code == 303
    assert not any(redis.exists(f"{PREFIX}app:{aid}") for aid in ids)
    assert not redis.exists(f"{PREFIX}appids:{session.sid}")
    for url in (KURSE, NOTEN):
        response = browser.get(url + "/")
        assert response.status_code == 302 and response.headers["location"].startswith(PORTAL + "/_gateway/app-login")
    assert len(forwarded) == 1


def test_app_id_stops_working_when_the_portal_session_ends_otherwise(stack):
    browser, app, _cfg, _redis, forwarded = stack
    session = logged_in(stack)
    browser.get(handover(browser, KURSE + "/"))
    app.state.sessions.delete(session.sid)  # z. B. abgelaufen
    assert browser.get(KURSE + "/").status_code == 302
    assert forwarded == []


def test_gateway_paths_on_app_hosts_never_reach_the_app(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    logged_in(stack)
    browser.get(handover(browser, KURSE + "/"))
    assert browser.get(KURSE + "/_gateway/irgendwas").status_code == 404
    assert browser.post(KURSE + "/_gateway/app-session?code=" + "x" * 43,
                        headers={"Sec-Fetch-Site": "same-origin"}).status_code == 404
    css = browser.get(KURSE + "/_gateway/kit/kit.css")  # CSS der Fehlerseiten kommt vom Gateway, nicht von der App
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]
    assert forwarded == []


def test_handover_route_does_not_exist_without_switch(stack):
    _browser, app, cfg, _redis, _forwarded = stack
    off = create_app(replace(cfg, app_domain=""), redis_client=fakeredis.FakeRedis(decode_responses=True),
                     oidc_client=NoIdpLogout(), registry_client=app.state.registry,
                     portal_transport=httpx.MockTransport(lambda r: httpx.Response(200, text=r.url.path)))
    with TestClient(off, base_url=PORTAL, follow_redirects=False) as browser:
        session = off.state.sessions.create("subject-1", "Name", frozenset({"student"}))
        browser.cookies.set(cfg.cookie_name, session.sid, domain="portal.example.org")
        response = browser.get("/_gateway/app-login?app=kurse&next=/&state=" + "s" * 43)
    assert response.status_code == 200 and response.text == "/_gateway/app-login"  # wie bisher ans Portal
