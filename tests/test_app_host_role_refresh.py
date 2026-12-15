"""P16 Nachtrag: Auffrischen der Rollen (HKA-132) auch auf App-Hosts.

- Rolle beim IdP gegeben oder entzogen: Nach dem Auffrischen bekommt der App-Host die neue Rolle bzw. 403; die
  App-ID bleibt gültig, denn die Sitzung läuft weiter.
- Endet die Sitzung beim Auffrischen (``invalid_grant``, anderes ``sub``), enden wie beim Abmelden alle App-IDs.

Ersatz-IdP, Ersatz-Registry (App "noten" braucht die Rolle maintainer) und Uhr aus test_role_refresh.py.
"""
from fastapi.testclient import TestClient
import pytest

import test_role_refresh
from gateway.redis_sessions import PREFIX
from test_role_refresh import MAINTAINER, login

stack = test_role_refresh.stack  # Fixture aus HKA-132

APP_DOMAIN = "apps.localhost"
NOTEN_HOST = "noten.apps.localhost:18080"
KURSE_HOST = "kurse.apps.localhost:18080"
PAGE = {"Sec-Fetch-Mode": "navigate", "Accept": "text/html"}
API = {"Sec-Fetch-Mode": "cors", "Accept": "application/json"}


def app_host_client(client, cfg, host=NOTEN_HOST):
    """Browser auf dem App-Host mit eigener App-ID (wie nach der Übergabe), Sitzung aus ``login``."""
    sid = client.cookies[cfg.cookie_name]
    slug = host.split(".", 1)[0]
    aid = client.app.state.app_sessions.create(sid, slug, host)
    browser = TestClient(client.app, base_url=f"http://{host}", follow_redirects=False)
    browser.cookies.set(cfg.app_cookie, aid, domain=host.split(":")[0])
    return browser, aid


def test_withdrawn_role_gives_403_on_the_app_host_after_refresh(stack):
    client, cfg, _redis, idp, now, forwarded = stack(app_domain=APP_DOMAIN)
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    browser, aid = app_host_client(client, cfg)
    assert browser.get("/", headers=PAGE).status_code == 200
    assert forwarded[-1]["roles"] == ["maintainer", "student"]
    del idp.claims["eduPersonEntitlement"]               # Rolle wird beim IdP entzogen
    now[0] += 29
    assert browser.get("/", headers=PAGE).status_code == 200   # noch innerhalb von GW_ROLES_REFRESH_SECONDS
    assert idp.refreshes == 0
    now[0] += 1
    page = browser.get("/", headers=PAGE)
    assert page.status_code == 403 and "Kein Zugriff" in page.text   # Browser: Seite des Portals
    api = browser.get("/api", headers=API)
    assert api.status_code == 403 and api.json()["title"] == "App access denied"
    write = browser.post("/speichern", headers={"Origin": f"http://{NOTEN_HOST}"})
    assert write.status_code == 403
    assert idp.refreshes == 1 and len(forwarded) == 2   # die App sieht keinen Request nach dem Entzug
    # Die Sitzung läuft weiter, nur ohne die Rolle: die App-ID gilt noch
    assert client.app.state.app_sessions.resolve(aid, "noten", NOTEN_HOST) == client.cookies[cfg.cookie_name]


def test_granted_role_reaches_the_app_host_after_refresh(stack):
    client, cfg, _redis, idp, now, forwarded = stack(app_domain=APP_DOMAIN)
    login(client, idp)
    browser, _aid = app_host_client(client, cfg)
    assert browser.get("/api", headers=API).status_code == 403
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]   # Rolle wird beim IdP gegeben
    now[0] += 30
    assert browser.get("/api", headers=API).status_code == 200
    assert browser.post("/speichern", headers={"Origin": f"http://{NOTEN_HOST}"}).status_code == 200
    assert idp.refreshes == 1 and len(idp.issued) == 2   # ein Refresh, keine neue Anmeldung
    assert [claims["roles"] for claims in forwarded] == [["maintainer", "student"]] * 2


@pytest.mark.parametrize("mode", ["invalid_grant", "other_sub"])
@pytest.mark.parametrize("where", ["app-host", "portal-host"])
def test_session_ended_by_refresh_ends_all_app_ids(stack, mode, where):
    client, cfg, redis, idp, now, forwarded = stack(app_domain=APP_DOMAIN)
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    sid = client.cookies[cfg.cookie_name]
    noten, noten_aid = app_host_client(client, cfg, NOTEN_HOST)
    _kurse, kurse_aid = app_host_client(client, cfg, KURSE_HOST)
    assert redis.smembers(f"{PREFIX}appids:{sid}") == {noten_aid, kurse_aid}
    idp.mode = mode
    now[0] += 30
    if where == "app-host":
        response = noten.get("/", headers=PAGE)
        assert response.status_code == 302
        assert response.headers["location"].startswith(cfg.public_url + "/_gateway/app-login?")
    else:
        response = client.get("/apps/noten/")
        assert response.status_code == 302 and response.headers["location"].startswith("/login")
    assert not redis.exists(f"{PREFIX}sess:{sid}")
    assert not any(redis.exists(f"{PREFIX}app:{aid}") for aid in (noten_aid, kurse_aid))
    assert not redis.exists(f"{PREFIX}appids:{sid}")
    # Auch nach einer neuen Anmeldung bleiben die alten App-IDs ungültig
    idp.mode = "ok"
    login(client, idp)
    assert client.app.state.app_sessions.resolve(noten_aid, "noten", NOTEN_HOST) is None
    assert noten.get("/", headers=PAGE).status_code == 302
    assert forwarded == []


def test_session_without_refresh_token_also_ends_its_app_ids(stack):
    client, cfg, redis, idp, now, forwarded = stack(app_domain=APP_DOMAIN)
    login(client, idp)
    sid = client.cookies[cfg.cookie_name]
    noten, aid = app_host_client(client, cfg)
    redis.hdel(f"{PREFIX}sess:{sid}", "refresh_token")   # Sitzung von vor HKA-132
    now[0] += 30
    assert noten.get("/", headers=PAGE).status_code == 302
    assert not redis.exists(f"{PREFIX}app:{aid}") and not redis.exists(f"{PREFIX}appids:{sid}")
    assert forwarded == []


def test_new_login_that_replaces_the_old_session_ends_its_app_ids(stack):
    """Neue Anmeldung im selben Browser löscht die alte Sitzung (Rotation) und damit auch deren App-IDs."""
    client, cfg, redis, idp, _now, forwarded = stack(app_domain=APP_DOMAIN)
    idp.claims["eduPersonEntitlement"] = [MAINTAINER]
    login(client, idp)
    old_sid = client.cookies[cfg.cookie_name]
    noten, old_aid = app_host_client(client, cfg)
    assert noten.get("/", headers=PAGE).status_code == 200
    login(client, idp)                                    # Cookie der alten Sitzung wird mitgeschickt
    new_sid = client.cookies[cfg.cookie_name]
    assert new_sid != old_sid and not redis.exists(f"{PREFIX}sess:{old_sid}")
    assert not redis.exists(f"{PREFIX}app:{old_aid}") and not redis.exists(f"{PREFIX}appids:{old_sid}")
    assert noten.get("/", headers=PAGE).status_code == 302   # zur Übergabe, nicht mit der alten ID an die App
    assert len(forwarded) == 1
    # Mit der neuen Sitzung geht der App-Host nach neuer Übergabe wieder
    renewed, _aid = app_host_client(client, cfg)
    assert renewed.get("/", headers=PAGE).status_code == 200


def test_logout_still_ends_app_ids_through_the_session_store(stack):
    client, cfg, redis, idp, _now, _forwarded = stack(app_domain=APP_DOMAIN)
    login(client, idp)
    sid = client.cookies[cfg.cookie_name]
    _noten, aid = app_host_client(client, cfg)
    csrf = client.app.state.sessions.get_stored(sid).csrf
    logout = client.post("/logout", data={"csrf": csrf},
                         headers={"Origin": cfg.public_url, "Sec-Fetch-Site": "same-origin"})
    assert logout.status_code in (200, 303)
    assert not redis.exists(f"{PREFIX}app:{aid}") and not redis.exists(f"{PREFIX}appids:{sid}")
