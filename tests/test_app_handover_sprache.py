"""P16: Die Sprache vom Portal-Host gilt nach der Übergabe auch auf dem App-Host (de/en).

Der App-Host sieht das Sprach-Cookie des Portal-Hosts nicht. Die gewählte Sprache wandert darum im Einmal-Code mit;
beim Einlösen setzt der App-Host sein eigenes Sprach-Cookie, und die App bekommt sie als ``Accept-Language``.
"""
import pytest
from test_app_handover import KURSE, PORTAL, handover, logged_in, set_cookie_headers, stack  # noqa: F401


def waehlen(browser, sprache):
    response = browser.get(f"{PORTAL}/sprache/{sprache}?next=/")
    assert response.status_code == 303


@pytest.mark.parametrize("sprache", ["de", "en"])
def test_gewaehlte_sprache_gilt_auf_dem_app_host(stack, sprache):  # noqa: F811
    browser, _app, cfg, _redis, forwarded = stack
    logged_in(stack)
    waehlen(browser, sprache)
    redeemed = browser.get(handover(browser, KURSE + "/"), headers={"Accept-Language": "fr"})
    cookie = set_cookie_headers(redeemed, cfg.lang_cookie)
    assert len(cookie) == 1 and cookie[0].split(";")[0] == f"{cfg.lang_cookie}={sprache}"
    assert {c.domain for c in browser.cookies.jar if c.name == cfg.lang_cookie} == {
        "portal.example.org", "kurse.apps.example.org"}
    # Auch wenn der Browser etwas anderes schickt: Die App bekommt die gewählte Sprache
    other = "de" if sprache == "en" else "en"
    assert browser.get(KURSE + "/", headers={"Accept-Language": other}).status_code == 200
    assert forwarded[-1].headers["accept-language"] == sprache


def test_ohne_wahl_kein_sprach_cookie_und_accept_language_zaehlt(stack):  # noqa: F811
    browser, _app, cfg, _redis, forwarded = stack
    logged_in(stack)
    redeemed = browser.get(handover(browser, KURSE + "/"))
    assert set_cookie_headers(redeemed, cfg.lang_cookie) == []
    browser.get(KURSE + "/", headers={"Accept-Language": "en-GB,en;q=0.9"})
    assert forwarded[-1].headers["accept-language"] == "en"


def test_falscher_wert_im_cookie_wird_nicht_weitergegeben(stack):  # noqa: F811
    browser, _app, cfg, _redis, _forwarded = stack
    logged_in(stack)
    browser.cookies.set(cfg.lang_cookie, "xx", domain="portal.example.org")
    redeemed = browser.get(handover(browser, KURSE + "/"))
    assert set_cookie_headers(redeemed, cfg.lang_cookie) == []


def test_sprache_steht_im_code_nicht_in_der_adresse(stack):  # noqa: F811
    browser, _app, _cfg, _redis, _forwarded = stack
    logged_in(stack)
    waehlen(browser, "en")
    redeem_url = handover(browser, KURSE + "/")
    assert "lang" not in redeem_url and "language" not in redeem_url
