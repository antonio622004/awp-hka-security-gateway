"""P16 Schritt 1: Host → Slug (``slug_from_host``) und der Schalter ``GW_APP_DOMAIN``.

Die Funktion wird im Routing noch nicht benutzt. Ohne Schalter bleibt alles wie bisher.
"""
import pytest

from gateway.app_hosts import slug_from_host, valid_app_domain
from gateway.config import ConfigError, OidcConfig, Settings

DOMAIN = "apps.localhost"


def settings(tmp_path, **overrides):
    return Settings("http://localhost:18080",
                    OidcConfig("http://localhost:18180/realms/test", "gateway", "test-only",
                               "http://localhost:18080/oidc/callback", "http://localhost:18080/"),
                    tmp_path / "gateway.pem", cookie_secure=False, cookie_name="test_sid", login_cookie="test_login",
                    **overrides)


def test_slug_from_plain_host():
    assert slug_from_host("kurse.apps.localhost", DOMAIN) == "kurse"


@pytest.mark.parametrize("host", ["kurse.apps.localhost:18080", "kurse.apps.localhost:443"])
def test_port_is_ignored(host):
    assert slug_from_host(host, DOMAIN) == "kurse"


@pytest.mark.parametrize("host", ["Kurse.Apps.Localhost", "KURSE.APPS.LOCALHOST:18080"])
def test_case_does_not_matter(host):
    assert slug_from_host(host, DOMAIN) == "kurse"


@pytest.mark.parametrize("host", [
    "kurse.apps.example.org",       # fremde Domain
    "kurse.localhost",              # nur Teil der App-Domain
    "kurse.evilapps.localhost",     # endet nur zufällig auf den Text der Domain
    "apps.localhost",               # die Domain selbst
    "localhost:18080",              # das Portal
    "kurse.apps.localhost.evil.org",
])
def test_foreign_or_partial_domain_is_no_app(host):
    assert slug_from_host(host, DOMAIN) is None


@pytest.mark.parametrize("host", ["a.b.apps.localhost", "x.kurse.apps.localhost", ".kurse.apps.localhost"])
def test_more_than_one_label_is_no_app(host):
    assert slug_from_host(host, DOMAIN) is None


@pytest.mark.parametrize("host", [
    "ab.apps.localhost",            # zu kurz
    "1kurse.apps.localhost",        # beginnt mit Ziffer
    "-kurse.apps.localhost",
    "ku_rse.apps.localhost",        # Unterstrich
    "kür.apps.localhost",           # kein ASCII
    "a" * 32 + ".apps.localhost",   # zu lang für einen Slug
    "kurse.apps.localhost:",        # Doppelpunkt ohne Port
    "kurse.apps.localhost:abc",
])
def test_invalid_slug_is_no_app(host):
    assert slug_from_host(host, DOMAIN) is None


@pytest.mark.parametrize("host", ["kurse.apps.localhost", "kurse.apps.localhost:18080", "", None])
def test_empty_switch_never_yields_an_app(host):
    assert slug_from_host(host, "") is None


def test_missing_host_is_no_app():
    assert slug_from_host(None, DOMAIN) is None
    assert slug_from_host("", DOMAIN) is None


def test_switch_defaults_to_off(tmp_path, monkeypatch):
    assert settings(tmp_path).app_domain == ""
    monkeypatch.delenv("GW_APP_DOMAIN", raising=False)
    monkeypatch.setenv("GW_OIDC_ISSUER", "http://localhost:18180/realms/test")
    monkeypatch.setenv("GW_PUBLIC_URL", "http://localhost:18080")
    monkeypatch.setenv("GW_COOKIE_SECURE", "false")
    secret = tmp_path / "oidc"
    secret.write_text("test-only")
    monkeypatch.setenv("GW_OIDC_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setenv("GW_SIGNING_KEY_FILE", str(tmp_path / "gateway.pem"))
    assert Settings.from_env().app_domain == ""
    monkeypatch.setenv("GW_APP_DOMAIN", "apps.localhost")
    assert Settings.from_env().app_domain == "apps.localhost"


@pytest.mark.parametrize("value", ["apps.localhost", "apps.h-ka.de", "localhost"])
def test_valid_app_domain_is_accepted(tmp_path, value):
    assert valid_app_domain(value)
    assert settings(tmp_path, app_domain=value).app_domain == value


@pytest.mark.parametrize("value", [
    "https://apps.localhost", "apps.localhost:18080", "apps.localhost/", ".apps.localhost", "apps.localhost.",
    "Apps.Localhost", "apps..localhost", "apps_x.localhost", "-apps.localhost", "*.apps.localhost",
])
def test_invalid_app_domain_is_rejected(tmp_path, value):
    assert not valid_app_domain(value)
    with pytest.raises(ConfigError, match="GW_APP_DOMAIN"):
        settings(tmp_path, app_domain=value)
