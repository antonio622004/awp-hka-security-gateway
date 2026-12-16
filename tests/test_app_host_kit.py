"""P16: Design-Kit des Portals auch auf App-Hosts (``/_portal/static/…``).

Apps binden das Kit wie bisher über ``/_portal/static/…`` ein. Auf ``<slug>.<app-domain>`` holt das Gateway diese
Dateien beim Portal: nur GET und HEAD, ohne Sitzung, ohne Cookies und Assertion, und ohne ``Set-Cookie`` in der Antwort.
"""
import pytest
from fastapi.testclient import TestClient
from test_app_host_routing import KURSE, cfg, gateway  # noqa: F401  (Fixtures)

from gateway.app_hosts import portal_static_path


def client_for(app):
    return TestClient(app, base_url=KURSE, follow_redirects=False)


def test_kit_kommt_vom_portal_ohne_cookies_assertion_und_set_cookie(gateway):  # noqa: F811
    app, calls = gateway()
    with client_for(app) as client:
        client.cookies.set("test_sid", "portal-sitzung")
        client.cookies.set("__Host-hka_app_id", "app-id")
        response = client.get("/_portal/static/kit-1a2b.css?v=3", headers={"Authorization": "Bearer x",
                                                                          "X-Portal-Assertion": "gefaelscht"})
    assert response.status_code == 200 and response.text == "portal"
    assert "set-cookie" not in response.headers
    gesendet = calls.portal[-1]
    assert gesendet.url.path == "/_portal/static/kit-1a2b.css" and gesendet.url.query == b"v=3"
    for name in ("cookie", "authorization", "x-portal-assertion"):
        assert name not in gesendet.headers
    assert calls.apps == [] and calls.registry == []                    # keine App, keine Entscheidung, keine Sitzung


def test_head_geht_auch(gateway):  # noqa: F811
    app, calls = gateway()
    with client_for(app) as client:
        assert client.head("/_portal/static/fonts/a.woff2").status_code == 200
    assert calls.portal[-1].method == "HEAD"


@pytest.mark.parametrize("methode", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_nur_get_und_head(gateway, methode):  # noqa: F811
    app, calls = gateway()
    with client_for(app) as client:
        response = client.request(methode, "/_portal/static/kit.css", headers={"Origin": KURSE})
    assert response.status_code == 405 and calls.portal == []


@pytest.mark.parametrize("pfad", ["/_portal/static/../admin", "/_portal/static//x.css", "/_portal/static/",
                                  "/_portal/static/%2e%2e/admin", "/_portal/static/.hidden", "/_portal/staticx/a.css",
                                  "/_portal/static/a/../../b"])
def test_nur_einfache_dateinamen(pfad):
    assert not portal_static_path(pfad)


@pytest.mark.parametrize("pfad", ["/_portal/static/kit.css", "/_portal/static/fonts/a-b_c.woff2",
                                  "/_portal/static/kit-manifest.json"])
def test_kit_pfade(pfad):
    assert portal_static_path(pfad)


def test_ohne_gueltigen_pfad_kein_portal_aufruf(gateway):  # noqa: F811
    app, calls = gateway()
    with client_for(app) as client:
        assert client.get("/_portal/static/.hidden").status_code == 404
    assert calls.portal == []


def test_andere_portal_pfade_auf_dem_app_host_gehen_an_die_app(gateway):  # noqa: F811
    app, calls = gateway()
    with client_for(app) as client:
        response = client.get("/_portal/nav")                             # nicht das Kit: wie jeder App-Pfad
    assert response.status_code == 302 and calls.portal == []           # ohne App-ID zur Übergabe
