"""Fehlerseiten des Gateways im HKA-Design (HKA-142): Browser bekommen HTML, API-Aufrufe weiter JSON."""
import re

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from gateway import error_pages
from test_app import env, login  # noqa: F401  (Fixture und Anmeldung des Gateway-Tests)



@pytest.fixture
def gw(env):  # noqa: F811
    return env


HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


def trigger_401(gw):
    return gw[0].get("/demo", headers=HTML)


def trigger_403(gw):
    login(gw)
    return gw[0].post("/logout", headers={**HTML, "Origin": "https://fremd.example"})


def trigger_404(gw):
    return gw[0].get("/connect/unbekannt", headers=HTML)


def trigger_503(gw, monkeypatch=None):
    def fail(*args, **kwargs):
        raise RedisConnectionError("down")
    gw[3].ping = fail
    return gw[0].get("/readyz", headers=HTML)


TRIGGERS = {401: trigger_401, 403: trigger_403, 404: trigger_404, 503: trigger_503}


def trigger(gw, status):
    return TRIGGERS[status](gw)


@pytest.mark.parametrize("status", sorted(TRIGGERS))
def test_browser_gets_a_page_with_the_same_status(gw, status):
    response = trigger(gw, status)
    assert response.status_code == status
    assert response.headers["content-type"].startswith("text/html")
    page = response.text
    assert '<html lang="de">' in page
    assert len(re.findall(r"<h1>", page)) == 1 and '<main id="main"' in page and "<title>" in page
    assert 'href="/"' in page and 'class="skip"' in page
    assert 'href="/_gateway/kit/kit.css"' in page
    assert f"Fehler {status}" in page
    assert response.headers["x-request-id"] in page
    assert response.headers["content-language"] == "de"
    assert "style-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"


def test_only_the_login_error_offers_a_login_link(gw):
    assert 'href="/login"' in trigger(gw, 401).text
    assert 'href="/login"' not in trigger(gw, 404).text


@pytest.mark.parametrize("status", sorted(TRIGGERS))
def test_english_from_cookie_and_from_accept_language(gw, status):
    client = gw[0]
    response = client.get("/sprache/en")
    assert response.status_code == 303
    page = trigger(gw, status)
    assert page.status_code == status and '<html lang="en">' in page.text
    assert f"Error {status}" in page.text and "Fehler" not in page.text
    assert page.headers["content-language"] == "en"
    client.cookies.clear()
    by_header = client.get("/connect/unbekannt", headers={**HTML, "Accept-Language": "en-GB,en;q=0.8"})
    assert '<html lang="en">' in by_header.text


def test_json_stays_json_for_api_callers(gw):
    client = gw[0]
    for accept in ("application/json", "*/*", None):
        response = client.get("/connect/unbekannt", headers={"Accept": accept} if accept else {})
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/problem+json")
        body = response.json()
        assert body["status"] == 404 and body["type"] == "urn:hka:gateway:404" and body["request_id"]
        assert "default-src 'none'; form-action 'self'" in response.headers["content-security-policy"]


def test_other_statuses_stay_json_for_browsers(gw):
    response = gw[0].post("/demo", headers=HTML)  # 405
    assert response.status_code == 405
    assert response.headers["content-type"].startswith("application/problem+json")


def test_page_shows_no_technical_detail(gw, monkeypatch):
    client, app, *_ = gw
    secret = "geheim-token-4711 interner-host.example stacktrace"

    def fail(*args, **kwargs):
        raise RedisConnectionError(secret)
    monkeypatch.setattr(gw[3], "ping", fail)
    response = client.get("/readyz", headers=HTML)
    assert response.status_code == 503
    for forbidden in ("geheim-token", "interner-host", "stacktrace", "Traceback", "RedisConnectionError",
                      "localhost", "Session storage"):
        assert forbidden not in response.text
        assert all(forbidden not in value for value in response.headers.values())


def test_request_id_and_texts_are_escaped():
    page = error_pages.render(404, "de", '"><script>x</script>')
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_falls_back_to_json_when_rendering_fails(gw, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(error_pages, "render", broken)
    response = gw[0].get("/connect/unbekannt", headers=HTML)
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "kaputt" not in response.text


def test_kit_files_are_public_and_limited_to_known_names(gw):
    client = gw[0]
    css = client.get("/_gateway/kit/kit.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert ".error-page" in css.text
    font = client.get("/_gateway/kit/fonts/ibm-plex-sans-latin-400-normal.woff2")
    assert font.status_code == 200 and font.headers["content-type"] == "font/woff2"
    for name in ("VERSION", "SHA256", "fonts/OFL.txt", "..%2Fpyproject.toml", "nope.css", "fonts"):
        assert client.get(f"/_gateway/kit/{name}").status_code == 404
    for name in error_pages.KIT_FILES:
        assert (error_pages.KIT_DIR / name).is_file()


def test_every_error_text_exists_in_both_languages():
    for lang in ("de", "en"):
        for status in error_pages.ERROR_STATUSES:
            title, body = error_pages.TEXTS[lang][status]
            assert title and body
            assert "{" not in title + body
