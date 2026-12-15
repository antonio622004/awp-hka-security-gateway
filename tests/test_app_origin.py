"""P16 Schritt 5: Herkunftsprüfung je App-Host und Abmelden.

Schreibende Anfragen (POST, PUT, PATCH, DELETE) an einen App-Host gehen nur an die App, wenn ``Origin`` (oder ohne
ihn ``Referer``) genau dieser App-Host ist. Andere Apps derselben App-Domain sind für ``SameSite=Lax`` dieselbe Site,
ihr Browser schickt das App-Cookie also mit; deshalb entscheidet die Herkunft. Abmelden beim Portal macht alle
App-Cookies ungültig. Wie in test_app_handover.py über HTTPS mit echten ``__Host-``-Cookies.
"""
import pytest

from gateway.proxy import origin_of
import test_app_handover
from test_app_handover import KURSE, NOTEN, PORTAL, handover, logged_in

stack = test_app_handover.stack  # Fixture aus Schritt 4 (HTTPS, Portal- und App-Hosts)

WRITES = ("POST", "PUT", "PATCH", "DELETE")


def with_app_cookie(stack, url=KURSE):
    """Sitzung beim Portal und gültiges App-Cookie für den App-Host ``url``."""
    browser = stack[0]
    session = logged_in(stack)
    redeemed = browser.get(handover(browser, url + "/"))
    assert redeemed.status_code == 302
    return session


@pytest.mark.parametrize("method", WRITES)
def test_write_from_the_own_app_host_reaches_the_app(stack, method):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    response = browser.request(method, KURSE + "/speichern", content=b"x",
                               headers={"Origin": KURSE, "Sec-Fetch-Site": "same-origin"})
    assert response.status_code == 200
    assert [(r.method, str(r.url)) for r in forwarded] == [(method, "http://app-kurse:8080/speichern")]


def test_referer_of_the_own_app_host_is_enough_without_origin(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    response = browser.post(KURSE + "/speichern", headers={"Referer": KURSE + "/formular?x=1"})
    assert response.status_code == 200 and len(forwarded) == 1


@pytest.mark.parametrize("method", WRITES)
@pytest.mark.parametrize("headers", [
    {"Origin": NOTEN, "Sec-Fetch-Site": "same-site"},                 # andere App derselben App-Domain
    {"Origin": NOTEN},
    {"Referer": NOTEN + "/seite"},
    {"Origin": PORTAL, "Sec-Fetch-Site": "same-site"},                # vom Portal
    {"Referer": PORTAL + "/"},
], ids=["app-b-origin-site", "app-b-origin", "app-b-referer", "portal-origin", "portal-referer"])
def test_write_from_another_app_or_the_portal_is_403(stack, method, headers):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    response = browser.request(method, KURSE + "/speichern", content=b"x", headers=headers)
    assert response.status_code == 403
    assert forwarded == []


@pytest.mark.parametrize("headers", [
    {},
    {"Sec-Fetch-Site": "same-origin"},
    {"Origin": "null"},
    {"Origin": "", "Referer": KURSE + "/"},
], ids=["nichts", "nur-sec-fetch-site", "origin-null", "origin-leer"])
def test_write_without_usable_origin_or_referer_is_403(stack, headers):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    assert browser.post(KURSE + "/speichern", headers=headers).status_code == 403
    assert forwarded == []


@pytest.mark.parametrize("origin", [
    "https://kurse.apps.example.org.evil.example",   # Name nur als Anfang
    "https://evil.example/https://kurse.apps.example.org",
    "http://kurse.apps.example.org",                 # anderes Schema
    "https://kurse.apps.example.org:8443",           # anderer Port
    "https://x@kurse.apps.example.org",              # Benutzerteil
    "https://apps.example.org",                      # Eltern-Domain
])
def test_similar_looking_origins_are_403(stack, origin):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    assert browser.post(KURSE + "/speichern", headers={"Origin": origin}).status_code == 403
    assert forwarded == []


def test_origin_matching_own_host_but_cross_site_signal_is_403(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    for site in ("same-site", "cross-site", "none"):
        response = browser.post(KURSE + "/speichern", headers={"Origin": KURSE, "Sec-Fetch-Site": site})
        assert response.status_code == 403, site
    assert forwarded == []


def test_reads_need_no_origin(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    with_app_cookie(stack)
    assert browser.get(KURSE + "/liste").status_code == 200
    assert browser.options(KURSE + "/liste").status_code == 200
    assert len(forwarded) == 2


def test_write_with_foreign_origin_is_403_even_without_session(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    response = browser.post(KURSE + "/speichern", headers={"Origin": NOTEN})
    assert response.status_code == 403 and forwarded == []


def test_write_from_own_host_without_session_goes_to_handover(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    response = browser.post(KURSE + "/speichern", headers={"Origin": KURSE})
    assert response.status_code == 302 and response.headers["location"].startswith(PORTAL + "/_gateway/app-login?")
    assert forwarded == []


def test_after_logout_the_app_cookie_no_longer_writes(stack):
    browser, _app, _cfg, _redis, forwarded = stack
    session = with_app_cookie(stack)
    assert browser.post(KURSE + "/speichern", headers={"Origin": KURSE}).status_code == 200
    logout = browser.post(PORTAL + "/logout", data={"csrf": session.csrf},
                          headers={"Origin": PORTAL, "Sec-Fetch-Site": "same-origin"})
    assert logout.status_code == 303
    # Das Cookie liegt noch im Browser, gilt aber nicht mehr: zur Übergabe, nie an die App
    response = browser.post(KURSE + "/speichern", headers={"Origin": KURSE})
    assert response.status_code == 302 and response.headers["location"].startswith(PORTAL + "/_gateway/app-login?")
    assert browser.get(KURSE + "/liste").status_code == 302
    assert len(forwarded) == 1


def test_old_path_on_the_portal_host_keeps_its_check(stack):
    """``/apps/<slug>/`` auf dem Portal-Host bleibt beim bisherigen Vergleich mit dem eigenen Host."""
    browser, _app, _cfg, _redis, forwarded = stack
    logged_in(stack)
    assert browser.post(PORTAL + "/apps/kurse/speichern", headers={"Origin": PORTAL}).status_code == 200
    assert browser.post(PORTAL + "/apps/kurse/speichern", headers={"Origin": NOTEN}).status_code == 403
    assert len(forwarded) == 1


def test_origin_of_normalizes_and_rejects_odd_values():
    assert origin_of("https://Kurse.Apps.Example.org:443/pfad?x=1") == "https://kurse.apps.example.org"
    assert origin_of("http://kurse.apps.localhost:18080/") == "http://kurse.apps.localhost:18080"
    for value in ("ftp://kurse.apps.example.org", "https://kurse.apps.example.org:99999", "null", "/relativ",
                  "https://u:p@kurse.apps.example.org"):
        assert origin_of(value) is None, value
