"""CSP bei App-Antworten: Die Regeln des Gateways gelten immer, eigene der App kommen nur dazu. Portal wie bisher."""
from dataclasses import replace

import httpx
from fastapi.testclient import TestClient
import pytest

from gateway.app import PAGE_CSP, create_app
from gateway.config import AppsConfig
from gateway.registry_client import RegistryClient
from test_app import env, login  # noqa: F401  (Fixture und Anmeldung des Gateway-Tests)


@pytest.fixture
def gw(env, tmp_path):  # noqa: F811
    """Gateway mit einer App ``noten`` und dem Portal; beide antworten mit den Kopfzeilen aus ``sent``."""
    client, _app, cfg, redis, _state, now = env
    login(env)
    sid = client.cookies[cfg.cookie_name]
    secret = tmp_path / "service-token"
    secret.write_text("s" * 43)
    cfg = replace(cfg, apps=AppsConfig("http://{slug}.apps.test:8080"), portal_upstream="http://portal:8000",
                  registry_url="http://portal:8000", registry_token_file=secret, demo_enabled=False)
    sent = {"app": [], "portal": []}

    def registry_response(_request):
        return httpx.Response(200, json={"slug": "noten", "allowed": True, "adapters": []})

    def app_upstream(_request):
        return httpx.Response(200, html="<h1>Noten</h1>", headers=sent["app"])

    def portal(_request):
        return httpx.Response(200, html="<h1>Start</h1>", headers=sent["portal"])

    registry = RegistryClient("http://portal:8000", secret, transport=httpx.MockTransport(registry_response))
    app = create_app(cfg, redis_client=redis, oidc_client=object(), registry_client=registry,
                     app_transport=httpx.MockTransport(app_upstream), portal_transport=httpx.MockTransport(portal),
                     clock=lambda: now[0])
    try:
        with TestClient(app, base_url=cfg.public_url, follow_redirects=False) as browser:
            browser.cookies.set(cfg.cookie_name, sid)
            yield browser, sent
    finally:
        registry.close()


def csp(response):
    return response.headers.get_list("content-security-policy")


def test_app_policy_is_added_and_never_replaces_the_gateway_policy(gw):
    client, sent = gw
    sent["app"] = [("Content-Security-Policy", "default-src *")]
    response = client.get("/apps/noten/")
    assert response.status_code == 200
    assert csp(response) == [PAGE_CSP, "default-src *"]  # Gateway unverändert zuerst, App zusätzlich


def test_several_app_policies_all_stay(gw):
    client, sent = gw
    sent["app"] = [("Content-Security-Policy", "default-src *"), ("Content-Security-Policy", "img-src 'self'")]
    assert csp(client.get("/apps/noten/")) == [PAGE_CSP, "default-src *", "img-src 'self'"]


def test_app_without_own_policy_gets_the_gateway_policy(gw):
    client, _sent = gw
    assert csp(client.get("/apps/noten/")) == [PAGE_CSP]


def test_app_cannot_remove_the_policy_with_an_empty_header(gw):
    client, sent = gw
    sent["app"] = [("Content-Security-Policy", "")]
    assert csp(client.get("/apps/noten/"))[0] == PAGE_CSP


def test_portal_pages_stay_as_they_are(gw):
    client, sent = gw
    assert csp(client.get("/")) == [PAGE_CSP]
    sent["portal"] = [("Content-Security-Policy", "default-src 'self'; script-src 'nonce-abc'")]
    assert csp(client.get("/")) == ["default-src 'self'; script-src 'nonce-abc'"]  # eigene CSP des Portals (Docs)
