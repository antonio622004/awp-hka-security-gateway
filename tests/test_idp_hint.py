"""Direkt zu Shibboleth statt zur Anmeldemaske (HKA-128): ``GW_IDP_HINT`` und Notfall-Login ``/login?lokal``.

Mit Hinweis hängt das Gateway ``kc_idp_hint`` an die Anmeldung bei Keycloak. ``/login?lokal`` lässt ihn weg, damit
Notfall-Admins und Testpersonen die Maske sehen. Ohne Hinweis bleibt die Anmeldung wie bisher.
"""
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import fakeredis
from fastapi.testclient import TestClient
import httpx
import pytest

from gateway.app import create_app
from gateway.config import ConfigError, OidcConfig, Settings
from gateway.oidc import OidcClient

ISSUER = "http://localhost:18180/realms/test"


@pytest.fixture
def settings(tmp_path):
    key_file = tmp_path / "gateway.pem"
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file.write_bytes(signing.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    return Settings("http://localhost:18080",
                    OidcConfig(ISSUER, "gateway", "test-only", "http://localhost:18080/oidc/callback",
                               "http://localhost:18080/"),
                    key_file, cookie_secure=False, cookie_name="test_sid", login_cookie="test_login")


def discovery(_request):
    return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": ISSUER + "/auth",
                                     "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/certs"})


def login_query(cfg, path="/login", params=None):
    """``/login`` aufrufen und die Query der Weiterleitung zu Keycloak liefern."""
    oidc = OidcClient(cfg.oidc, httpx.Client(transport=httpx.MockTransport(discovery)))
    app = create_app(cfg, redis_client=fakeredis.FakeRedis(decode_responses=True), oidc_client=oidc)
    try:
        with TestClient(app, base_url=cfg.public_url, follow_redirects=False) as client:
            response = client.get(path, params=params or {})
        assert response.status_code == 302
        location = urlsplit(response.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == ISSUER + "/auth"
        return parse_qs(location.query)
    finally:
        oidc.close()


def with_hint(cfg, hint):
    return replace(cfg, oidc=replace(cfg.oidc, idp_hint=hint))


def test_without_hint_login_is_unchanged(settings):
    query = login_query(settings)
    assert "kc_idp_hint" not in query
    assert query["code_challenge_method"] == ["S256"]


def test_hint_sends_login_directly_to_identity_provider(settings):
    query = login_query(with_hint(settings, "hka-shibboleth"))
    assert query["kc_idp_hint"] == ["hka-shibboleth"]


@pytest.mark.parametrize("params", [{"lokal": ""}, {"lokal": "1"}, {"lokal": "", "next": "/apps/noten/"}])
def test_login_lokal_shows_the_login_form(settings, params):
    query = login_query(with_hint(settings, "hka-shibboleth"), params=params)
    assert "kc_idp_hint" not in query
    assert query["code_challenge_method"] == ["S256"]


def test_login_lokal_without_hint_is_harmless(settings):
    assert "kc_idp_hint" not in login_query(settings, params={"lokal": ""})


@pytest.mark.parametrize("hint", ["HKA-Shibboleth", "hka shibboleth", "hka&x=1", "-hka", "a" * 65, ""])
def test_invalid_hint_stops_the_start(settings, hint):
    with pytest.raises(ConfigError, match="GW_IDP_HINT"):
        with_hint(settings, hint)


def test_hint_comes_from_the_environment(settings, tmp_path, monkeypatch):
    secret = tmp_path / "oidc-secret"
    secret.write_text("test-only")
    monkeypatch.setenv("GW_PUBLIC_URL", "http://localhost:18080")
    monkeypatch.setenv("GW_COOKIE_SECURE", "false")
    monkeypatch.setenv("GW_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("GW_OIDC_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setenv("GW_SIGNING_KEY_FILE", str(settings.signing_key))
    monkeypatch.setenv("GW_IDP_HINT", "hka-shibboleth")
    assert Settings.from_env().oidc.idp_hint == "hka-shibboleth"
    monkeypatch.setenv("GW_IDP_HINT", "")   # leer wie in gateway/compose.yml ohne Wert: Anmeldemaske
    assert Settings.from_env().oidc.idp_hint is None
    monkeypatch.delenv("GW_IDP_HINT")
    assert Settings.from_env().oidc.idp_hint is None
