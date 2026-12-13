"""Abmelden im Browser: Seite mit Weiterleitung zum IdP statt 303, damit form-action 'self' sie nicht abbricht."""
import html
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from gateway import error_pages
from gateway.oidc import OidcClient
from test_app import env, login  # noqa: F401  (Fixture und Anmeldung des Gateway-Tests)

HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}


@pytest.fixture
def gw(env):  # noqa: F811
    return env


def logout_in_browser(gw, **headers):
    client, _app, cfg, _redis, _state, _now = gw
    login(gw)
    return client.post("/logout", headers={**HTML, "Origin": cfg.public_url, **SAME_ORIGIN, **headers})


def idp_logout_url(page):
    refresh = re.search(r'<meta http-equiv="refresh" content="0; url=([^"]+)">', page)[1]
    link = re.search(r'<a class="cta" href="([^"]+)">', page)[1]
    assert refresh == link
    return html.unescape(refresh)


def test_browser_gets_a_page_that_forwards_to_the_idp(gw):
    client, app, cfg, _redis, _state, _now = gw
    response = logout_in_browser(gw)
    sid = response.cookies.get(cfg.cookie_name)
    assert response.status_code == 200 and "location" not in response.headers
    assert response.headers["content-type"].startswith("text/html")
    url = idp_logout_url(response.text)
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == cfg.oidc.issuer + "/logout"  # end_session_endpoint
    query = parse_qs(parts.query)
    assert query["client_id"] == [cfg.oidc.client_id]
    assert query["post_logout_redirect_uri"] == [cfg.oidc.post_logout_redirect_uri]
    assert query["id_token_hint"][0].count(".") == 2
    # Lokale Sitzung ist trotzdem schon beendet, Cookie gelöscht
    assert sid in (None, "") and "Max-Age=0" in response.headers["set-cookie"]
    assert client.get("/me").status_code == 401


def test_page_keeps_the_browser_rules(gw):
    response = logout_in_browser(gw)
    csp = response.headers["content-security-policy"]
    assert csp == error_pages.CONTENT_SECURITY_POLICY  # keine Ausnahme für den IdP nötig
    assert "form-action" not in csp or "form-action 'self'" in csp
    assert response.headers["referrer-policy"] == "no-referrer"  # id_token_hint geht nicht als Referer mit
    assert response.headers["cache-control"] == "no-store"
    assert "<script" not in response.text  # Weiterleitung ohne Skript


def test_page_looks_like_the_error_pages_in_both_languages(gw):
    client = gw[0]
    page = logout_in_browser(gw).text
    assert '<html lang="de">' in page and 'href="/_gateway/kit/kit.css"' in page
    assert 'class="error-page"' in page and len(re.findall(r"<h1>", page)) == 1
    assert "Sie werden abgemeldet" in page and "Abmeldung abschließen" in page
    client.get("/sprache/en")
    page = logout_in_browser(gw).text
    assert '<html lang="en">' in page and "You are being logged out" in page and "Finish logging out" in page


def test_also_works_from_the_confirmation_page_with_token(gw):
    client, _app, cfg, _redis, _state, _now = gw
    login(gw)
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/logout").text)[1]
    response = client.post("/logout", data={"csrf": csrf}, headers={**HTML, "Origin": cfg.public_url})
    assert response.status_code == 200
    assert urlsplit(idp_logout_url(response.text)).path.endswith("/logout")


def test_api_callers_keep_the_303(gw):
    client, _app, cfg, _redis, _state, _now = gw
    login(gw)
    response = client.post("/logout", headers={"Accept": "application/json", "Origin": cfg.public_url, **SAME_ORIGIN})
    assert response.status_code == 303 and urlsplit(response.headers["location"]).path.endswith("/logout")


def test_without_idp_logout_address_the_browser_goes_home(gw, monkeypatch):
    monkeypatch.setattr(OidcClient, "end_session_url", lambda _self, _token: None)
    response = logout_in_browser(gw)
    assert response.status_code == 303 and response.headers["location"] == "/"


def test_url_is_escaped():
    page = error_pages.render_logout("de", 'https://idp.example/logout?a=1&b="><script>x</script>')
    assert "<script>" not in page and "&amp;b=&quot;&gt;&lt;script&gt;" in page
