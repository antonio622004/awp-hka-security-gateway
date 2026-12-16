#!/usr/bin/env python3
"""Durchlauf von vorne bis hinten (Branch zugang-lokal, Schritt 3): Anmeldung mit Häkchen → Gateway → Portal-Entscheidung
→ App → Adapter → Zugangsdienst → simulierte Mails und Kalender.

* Keycloak: echter lokaler Keycloak, Realm ``zugang-test`` (nie ``hka``), Client ``zugang-gateway`` mit Scope
  ``zugang`` (``openbao/testrealm.py gateway``), Anmeldeformular mit Häkchen wie im Browser.
* Gateway: der echte Code (``create_app``) im Prozess, mit fakeredis; Code-Tausch und Auffrischung gegen Keycloak.
* Portal: Entscheidung der Registry wie das Portal (App ``post`` mit Recht ``zugang:exchange``, App ``ohne`` ohne).
* App: das Portal-SDK (``zugang.holen``) mit der Assertion, die das Gateway der App gibt.
* Adapter: Image ``hka/adapter:zugang-lokal`` als Container in ``zugang-intern`` (nur dort nimmt der Zugangsdienst an).
* Zugangsdienst, OpenBao, Simulation der Fachsysteme: die laufenden Container (``haekchen_einrichten.sh``).

Fälle: A mit Häkchen bekommt Mails und Kalender; derselbe zug zweimal → 401; nach der Auffrischung neuer zug; App ohne
Recht → 403; B ohne Häkchen → nicht verbunden; Sitzungsende (Schritt 4): Abmelden im Gateway, Abmelden bei Keycloak
(Event-Listener) und invalid_grant → danach keine Daten, auch nicht mit einem noch unbenutzten zug; Lockvogel (zug von A
mit sub von B) → 403, danach A gesperrt.
Mit ``DURCHLAUF_P16=1`` (nur im Branch mit P16) läuft alles mit eingeschaltetem P16-Schalter (``GW_APP_DOMAIN``): Die
App liegt dann unter ``<slug>.apps.localhost``, jede Sitzung kommt per Übergabe (Einmal-Code, eigene App-ID) dorthin.
Zusätzlich: App-ID endet mit der Sitzung (Abmelden, invalid_grant), Sprache aus dem Portal gilt in der App, Design-Kit
auf dem App-Host ohne Cookies und Assertion.
Aufruf (im Gateway-Ordner): ``uv run --offline python openbao/pruefen_durchlauf.py``. Zeigt keine Passwörter,
Tokens oder Daten aus dem Fachsystem.
"""
from __future__ import annotations

import asyncio
import datetime
import http.cookiejar
import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import fakeredis
import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[1]
SDK = Path(os.environ.get("HKA_SDK_PYTHON", WORKSPACE / "awp-hka-intranet-portal-zugang-lokal/sdk/python"))
sys.path.insert(0, str(SDK))

from gateway.app import create_app  # noqa: E402
from gateway.config import AppsConfig, OidcConfig, Settings  # noqa: E402
from gateway.registry_client import RegistryClient  # noqa: E402
from platform_sdk.adapters.transport import HttpTransport  # noqa: E402
from platform_sdk.adapters.zugang import ZugangClient, errors  # noqa: E402
from platform_sdk.context import current_assertion  # noqa: E402
from platform_sdk.errors import AdapterError  # noqa: E402


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
haekchen = load("pruefen_haekchen")
zugang_pruefung = load("pruefen_zugang")

ISSUER = "http://localhost:8180/realms/zugang-test"
ADAPTER_IMAGE = os.environ.get("ADAPTER_IMAGE", "hka/adapter:zugang-lokal")
ADAPTER = "zugang-durchlauf-adapter"
RECHTE = {"post": ["zugang:exchange"], "ohne": ["bwsync:read"]}
P16 = os.environ.get("DURCHLAUF_P16") == "1"
APP_DOMAIN = "apps.localhost"
ERGEBNISSE: list[bool] = []


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


class Gateway:
    """Das echte Gateway im Prozess; die App ``post``/``ohne`` merkt sich nur die Assertion, die sie bekommt."""

    def __init__(self, ordner: Path) -> None:
        key = ordner / "gateway.pem"
        key.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (ordner / "service-token").write_text("d" * 43)
        self.offset = 0.0
        self.assertions: dict[str, list[str]] = {}
        self.sprachen: list[str] = []
        self.portal_anfragen: list[httpx.Request] = []
        settings = Settings(
            testrealm.GATEWAY_URL,
            OidcConfig(ISSUER, testrealm.GATEWAY_CLIENT, admin.read_secret(testrealm.GATEWAY_SECRET),
                       testrealm.GATEWAY_URL + "/oidc/callback", testrealm.GATEWAY_URL + "/",
                       scopes=("openid",)),
            key, cookie_secure=False, cookie_name="dl_sid", login_cookie="dl_login", session_seconds=3600,
            idle_seconds=1800, apps=AppsConfig("http://{slug}.apps.test:8080"), registry_url="http://portal.test",
            registry_token_file=ordner / "service-token", portal_upstream="http://portal.test",
            zug_pubkey=zugang_pruefung.ZUG_OEFFENTLICH, zugang_tresor_url=tresor_url(),
            **({"app_domain": APP_DOMAIN} if P16 else {}))

        def portal(request: httpx.Request) -> httpx.Response:
            slug = request.url.path.split("/")[3]
            return httpx.Response(200, json={"slug": slug, "allowed": True, "adapters": RECHTE[slug]})

        def app(request: httpx.Request) -> httpx.Response:
            self.assertions.setdefault(request.url.host.split(".")[0], []).append(
                request.headers["x-portal-assertion"])
            self.sprachen.append(request.headers.get("accept-language", ""))
            return httpx.Response(200, json={})

        def portal_seite(request: httpx.Request) -> httpx.Response:
            self.portal_anfragen.append(request)
            return httpx.Response(200, headers={"Set-Cookie": "p=1; Path=/"})

        self.redis = fakeredis.FakeRedis(decode_responses=True)
        self.registry = RegistryClient(settings.registry_url, settings.registry_token_file,
                                       transport=httpx.MockTransport(portal))
        self.app = create_app(settings, redis_client=self.redis,
                              registry_client=self.registry, app_transport=httpx.MockTransport(app),
                              portal_transport=httpx.MockTransport(portal_seite),
                              clock=lambda: time.time() + self.offset)
        self.issuer = settings.public_url + "/"

    def browser(self) -> TestClient:
        client = TestClient(self.app, base_url=testrealm.GATEWAY_URL, follow_redirects=False)
        client.__enter__()
        return client

    def id_token(self, client: TestClient) -> str:
        return self.redis.hget("hka-gateway:v2:sess:" + client.cookies["dl_sid"], "id_token")

    def abmelden(self, client: TestClient) -> int:
        """Abmelden im Gateway wie der Dialog im Seitenrahmen; der Weg weiter zu Keycloak wird nicht gegangen."""
        return client.post("/logout", headers={"origin": testrealm.GATEWAY_URL, "sec-fetch-site": "same-origin"},
                           ).status_code

    def jwks(self, client: TestClient) -> bytes:
        return client.get("/.well-known/jwks.json").content


def tresor_url() -> str:
    """Zugangsdienst im Netz hka-tresor; der Host erreicht ihn über die Brücke dieses Netzes (nur lokal)."""
    adresse = subprocess.run(["docker", "inspect", "zugang", "--format",
                              '{{(index .NetworkSettings.Networks "hka-tresor").IPAddress}}'],
                             capture_output=True, text=True, check=True).stdout.strip()
    return f"http://{adresse}:8080"


def loeschungen(seit: str) -> int:
    """Wie oft der Zugangsdienst seit ``seit`` „loeschen 204“ geloggt hat (eine Zeile je Meldung, ohne Inhalt)."""
    logs = subprocess.run(["docker", "logs", "--since", seit, "zugang"], capture_output=True, text=True, check=False)
    return (logs.stdout + logs.stderr).count("zugang: loeschen 204")


def warten_auf(seit: str, anzahl: int, sekunden: float = 5.0) -> int:
    ende = time.monotonic() + sekunden
    while (n := loeschungen(seit)) < anzahl and time.monotonic() < ende:
        time.sleep(0.2)
    return n


def keycloak_abmelden(id_token: str) -> int:
    """Abmelden direkt bei Keycloak (end_session mit id_token_hint), am Gateway vorbei."""
    query = urllib.parse.urlencode({"id_token_hint": id_token, "client_id": testrealm.GATEWAY_CLIENT})
    try:
        with urllib.request.urlopen(f"{ISSUER}/protocol/openid-connect/logout?{query}", timeout=10) as antwort:
            return antwort.status
    except urllib.error.HTTPError as fehler:
        return fehler.code


def anmelden(client: TestClient, user: str, password: str, *, haekchen_an: bool) -> bool:
    """Wie ein Browser: /login am Gateway → Formular bei Keycloak (mit oder ohne Häkchen) → /oidc/callback."""
    weiter = client.get("/login").headers["location"]
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
        http.cookiejar.CookieJar(haekchen.LocalhostSicher())), haekchen.KeineWeiterleitung)
    seite = opener.open(weiter, timeout=10).read().decode()
    action = haekchen.html.unescape(re.search(r'id="kc-form-login" action="([^"]+)"', seite).group(1))
    felder = {"username": user, "password": password, "credentialId": "", **({"zugang": "on"} if haekchen_an else {})}
    try:
        opener.open(action, urllib.parse.urlencode(felder).encode(), timeout=10)
        return False
    except urllib.error.HTTPError as umleitung:
        if umleitung.code not in (302, 303):
            raise
        ziel = urllib.parse.urlsplit(umleitung.headers["Location"])
    return client.get(f"{ziel.path}?{ziel.query}").status_code == 302 and "dl_sid" in client.cookies


def app_url(slug: str) -> str:
    """Adresse der App: ``/apps/<slug>/`` oder mit P16 ``http://<slug>.apps.localhost:<port>/``."""
    if not P16:
        return f"/apps/{slug}/"
    teile = urllib.parse.urlsplit(testrealm.GATEWAY_URL)
    return f"{teile.scheme}://{slug}.{APP_DOMAIN}:{teile.port}/"


def app_aufruf(client: TestClient, slug: str) -> tuple[int, str]:
    """App-Seite aufrufen; mit P16 dabei der Übergabe folgen (App-Host → Portal-Host → Code einlösen → App).

    :return: Status der letzten Antwort und deren ``Location`` (leer ohne Weiterleitung). Endet der Weg bei der
        Anmeldung (keine Sitzung mehr), ist es die Weiterleitung zu Keycloak.
    """
    antwort = client.get(app_url(slug))
    for _ in range(4):
        ziel = antwort.headers.get("location", "")
        if not P16 or antwort.status_code not in (302, 303) or ziel.startswith(ISSUER):
            break
        if "/_gateway/app-login?" not in ziel and "/_gateway/app-session?" not in ziel and not ziel.startswith("/"):
            break
        if ziel.startswith("/") and not ziel.startswith("/login"):
            ziel = urllib.parse.urljoin(str(antwort.url), ziel)
        antwort = client.get(ziel)
    return antwort.status_code, antwort.headers.get("location", "")


def assertion(gateway: Gateway, client: TestClient, slug: str) -> str:
    status, _ = app_aufruf(client, slug)
    assert status == 200, status
    return gateway.assertions[slug][-1]


def zur_anmeldung(client: TestClient, slug: str) -> bool:
    """Ob die App ohne Sitzung zur Anmeldung führt (mit P16: die App-ID gilt nicht mehr)."""
    status, ziel = app_aufruf(client, slug)
    return status in (302, 303) and (ziel.startswith(ISSUER) or ziel.startswith("/login")
                                     or "/login?" in ziel)


def holen(adapter_url: str, token: str, arten: list[str]):
    """Die App: Portal-SDK mit der Assertion der Anfrage. Ergebnis: Antwort oder AdapterError."""
    async def lauf():
        transport = HttpTransport(adapter_url)
        merken = current_assertion.set(token)
        try:
            return await ZugangClient(transport).holen(arten)
        except AdapterError as err:
            return err
        finally:
            current_assertion.reset(merken)
            await transport.aclose()
    return asyncio.run(lauf())


def typ(ergebnis) -> str:
    return f"{ergebnis.status} {ergebnis.type}" if isinstance(ergebnis, AdapterError) else "200"


class Jwks(http.server.BaseHTTPRequestHandler):
    inhalt = b""

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.inhalt)

    def log_message(self, *args):
        pass


def adapter_starten(ordner: Path, jwks_port: int, issuer: str) -> str:
    schluessel = ordner / "bwsync.key"
    schluessel.write_bytes(__import__("base64").urlsafe_b64encode(os.urandom(32)))
    schluessel.chmod(0o644)
    subprocess.run(["docker", "rm", "-f", ADAPTER], capture_output=True, check=False)
    subprocess.run([
        "docker", "run", "-d", "--name", ADAPTER, "--network", "bridge", "-p", "127.0.0.1::8080",
        "--add-host", "host.docker.internal:host-gateway", "--read-only", "--tmpfs", "/tmp",
        "--tmpfs", "/data:uid=10001,gid=10001,mode=0700", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "-v", f"{schluessel}:/run/secrets/key:ro",
        "-e", f"BWSYNC_ASSERTION_ISSUER={issuer}", "-e", f"BWSYNC_JWKS_URL=http://host.docker.internal:{jwks_port}/jwks",
        "-e", "BWSYNC_WEBDAV_URL=https://bwsync.example.test/remote.php/dav/files/",
        "-e", "RAUMZEIT_BASE_URL=https://raumzeit.example.test/", "-e", "EXCHANGE_MODE=mock",
        "-e", "BWSYNC_CREDENTIALS_KEY_FILE=/run/secrets/key", "-e", "BWSYNC_DATABASE_PATH=/data/c.sqlite",
        "-e", "ZUGANG_URL=http://zugang:8080", ADAPTER_IMAGE], capture_output=True, check=True)
    subprocess.run(["docker", "network", "connect", "zugang-intern", ADAPTER], capture_output=True, check=True)
    port = subprocess.run(["docker", "port", ADAPTER, "8080/tcp"], capture_output=True, text=True,
                          check=True).stdout.split(":")[-1].strip()
    url = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                return url
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    raise SystemExit("Adapter startet nicht: " + subprocess.run(["docker", "logs", ADAPTER], capture_output=True,
                                                                text=True).stderr[-300:])


def direkt(sub: str, zug: str, app: str = "post") -> int:
    """Ein (gedachter) kaputter Adapter schickt einen zug direkt an den Zugangsdienst (sub und app frei gewählt)."""
    skript = ("import json,sys,urllib.request,urllib.error\nd=json.load(sys.stdin)\n"
              "r=urllib.request.Request('http://zugang:8080/daten',json.dumps(d).encode(),"
              "{'Content-Type':'application/json'})\ntry:\n print(urllib.request.urlopen(r,timeout=10).status)\n"
              "except urllib.error.HTTPError as e:\n print(e.code)")
    lauf = subprocess.run(["docker", "exec", "-i", ADAPTER, "python3", "-c", skript], capture_output=True, text=True,
                          input=json.dumps({"sub": sub, "zug": zug, "arten": ["mails"], "app": app}),
                          check=False)
    return int(lauf.stdout.strip() or 0)


def main() -> int:
    """Der Durchlauf prüft auch „ohne Häkchen → nicht verbunden“, darum im Modus haekchen; danach zurück."""
    vorher = testrealm.modus_lesen()
    testrealm.modus_setzen("zugang-test", "haekchen")
    try:
        return durchlauf()
    finally:
        testrealm.modus_setzen("zugang-test", vorher)
        subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                       capture_output=True, check=False)


def durchlauf() -> int:
    admin.unseal()
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b = personen["zugang-a"], personen["zugang-b"]
    # Simulation der Fachsysteme: Konten wie in pruefen_zugang.py (Passwörter nur über stdin von docker exec)
    zugang_pruefung.fach("/steuerung", {"konten": {"zugang-a": a["password"], "zugang-b": b["password"]},
                                        "ablehnen": []})
    with tempfile.TemporaryDirectory() as tmp:
        ordner = Path(tmp)
        gateway = Gateway(ordner)
        browser_a, browser_b = gateway.browser(), gateway.browser()
        browsers = [browser_a, browser_b]
        Jwks.inhalt = gateway.jwks(browser_a)
        server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Jwks)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = adapter_starten(ordner, server.server_address[1], gateway.issuer)

            check("A meldet sich mit Häkchen am Gateway an (Realm zugang-test)",
                  anmelden(browser_a, "zugang-a", a["password"], haekchen_an=True))
            if P16:
                browser_a.get("/sprache/en?next=/")                 # Wahl auf dem Portal-Host
            erste = assertion(gateway, browser_a, "post")
            if P16:
                check("P16: App läuft unter post.apps.localhost (Übergabe mit App-ID)",
                      any(c.name == "hka_gateway_app" and c.domain.startswith("post.") for c in browser_a.cookies.jar))
                check("P16: Sprache aus dem Portal gilt in der App (en)", gateway.sprachen[-1] == "en",
                      gateway.sprachen[-1])
                kit = browser_a.get(app_url("post") + "_portal/static/kit.css")
                gesendet = gateway.portal_anfragen[-1] if gateway.portal_anfragen else None
                check("P16: Design-Kit auf dem App-Host vom Portal, ohne Cookies, Assertion und Set-Cookie",
                      kit.status_code == 200 and "set-cookie" not in kit.headers and gesendet is not None
                      and "cookie" not in gesendet.headers and "x-portal-assertion" not in gesendet.headers)
            claims = jwt.decode(erste, options={"verify_signature": False})
            check("App mit Recht zugang:exchange bekommt zug (verschlüsselt, 5 Teile)",
                  str(claims.get("zug", "")).count(".") == 4 and claims["scp"] == ["zugang:exchange"])
            ergebnis = holen(url, erste, ["mails", "kalender"])
            check("App → Adapter → Zugangsdienst: Mails und Kalender aus der Simulation",
                  isinstance(ergebnis, dict) and len(ergebnis["daten"].get("mails", [])) > 0
                  and "kalender" in ergebnis["daten"] and ergebnis["fehler"] == {}, typ(ergebnis))

            # Fix A: jede Assertion trägt eine neue Hülle (eigene jti, 10 s, an die App gebunden)
            zweite = assertion(gateway, browser_a, "post")       # zweiter Seitenaufruf direkt danach
            zug_zwei = jwt.decode(zweite, options={"verify_signature": False})["zug"]
            check("zweite Assertion: neue Hülle", zug_zwei != claims["zug"])
            ergebnis = holen(url, zweite, ["mails"])
            check("zwei Seitenaufrufe direkt nacheinander → beide ok", isinstance(ergebnis, dict), typ(ergebnis))
            sub_a = claims["sub"]
            check("derselbe zug zweimal → 401", direkt(sub_a, zug_zwei) == 401)
            check("dieselbe Assertion zweimal → 401 (Adapter)", typ(holen(url, erste, ["mails"])).startswith("401"))
            fremd = jwt.decode(assertion(gateway, browser_a, "post"), options={"verify_signature": False})["zug"]
            check("zug von App post bei App noten → 403", direkt(sub_a, fremd, app="noten") == 403)
            alt = assertion(gateway, browser_a, "post")
            time.sleep(11)
            ergebnis = holen(url, alt, ["mails"])
            check("zug nach 10 s → 401 zugang-token-invalid",
                  isinstance(ergebnis, AdapterError) and (ergebnis.status, ergebnis.type) == (401, errors.TOKEN_INVALID),
                  typ(ergebnis))

            gateway.offset += 31                                   # Rollen-Auffrischung bei Keycloak → neues Token
            dritte = assertion(gateway, browser_a, "post")
            check("nach der Auffrischung wieder Daten", isinstance(holen(url, dritte, ["mails", "kalender"]), dict))

            ohne = assertion(gateway, browser_a, "ohne")
            check("App ohne Recht zugang bekommt keinen zug", "zug" not in jwt.decode(ohne, options={"verify_signature": False}))
            ergebnis = holen(url, ohne, ["mails"])
            check("App ohne Recht zugang → 403 scope-not-granted", typ(ergebnis) == "403 scope-not-granted", typ(ergebnis))

            check("B meldet sich ohne Häkchen an", anmelden(browser_b, "zugang-b", b["password"], haekchen_an=False))
            ergebnis = holen(url, assertion(gateway, browser_b, "post"), ["mails"])
            check("B ohne Häkchen → 404 zugang-not-connected",
                  typ(ergebnis) == f"404 {errors.NOT_CONNECTED}", typ(ergebnis))

            # --- Sitzungsende (Schritt 4) ---------------------------------------------------------------------------
            seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            gateway.offset += 31
            unbenutzt = assertion(gateway, browser_a, "post")      # neuer zug, noch nicht beim Zugangsdienst
            check("Abmelden im Gateway", gateway.abmelden(browser_a) in (200, 303))
            check("Gateway meldet loeschen an den Zugangsdienst", warten_auf(seit, 1) == 1)
            ergebnis = holen(url, unbenutzt, ["mails"])
            check("nach Abmelden im Gateway keine Daten (unbenutzter zug) → 404",
                  typ(ergebnis) == f"404 {errors.NOT_CONNECTED}", typ(ergebnis))
            if P16:
                check("P16: nach Abmelden gilt die App-ID nicht mehr (zur Anmeldung)", zur_anmeldung(browser_a, "post"))

            browser_b2 = gateway.browser()
            browsers.append(browser_b2)
            check("B meldet sich mit Häkchen an", anmelden(browser_b2, "zugang-b", b["password"], haekchen_an=True))
            check("B bekommt Daten", isinstance(holen(url, assertion(gateway, browser_b2, "post"), ["mails"]), dict))
            gateway.offset += 31
            unbenutzt = assertion(gateway, browser_b2, "post")
            check("Abmelden direkt bei Keycloak", keycloak_abmelden(gateway.id_token(browser_b2)) == 200)
            check("Keycloak (Event-Listener) meldet loeschen", warten_auf(seit, 2) == 2)
            ergebnis = holen(url, unbenutzt, ["mails"])
            check("nach Abmelden bei Keycloak keine Daten → 404",
                  typ(ergebnis) == f"404 {errors.NOT_CONNECTED}", typ(ergebnis))

            browser_a2 = gateway.browser()
            browsers.append(browser_a2)
            check("A meldet sich wieder mit Häkchen an", anmelden(browser_a2, "zugang-a", a["password"], haekchen_an=True))
            gateway.offset += 31
            unbenutzt = assertion(gateway, browser_a2, "post")
            kc_sid = jwt.decode(gateway.id_token(browser_a2), options={"verify_signature": False})["sid"]
            testrealm.kcadm("delete", f"sessions/{kc_sid}", "-r", "zugang-test")   # Admin beendet die Sitzung
            time.sleep(1)
            check("Admin-Ende allein meldet nichts (kein LOGOUT-Ereignis)", loeschungen(seit) == 2)
            gateway.offset += 31
            check("Auffrischung → invalid_grant → neue Anmeldung nötig", zur_anmeldung(browser_a2, "post"))
            check("Gateway meldet loeschen bei invalid_grant", warten_auf(seit, 3) == 3)
            ergebnis = holen(url, unbenutzt, ["mails"])
            check("nach invalid_grant keine Daten → 404", typ(ergebnis) == f"404 {errors.NOT_CONNECTED}", typ(ergebnis))

            # --- Lockvogel ------------------------------------------------------------------------------------------
            browser_a = gateway.browser()
            browsers.append(browser_a)
            check("A meldet sich für den Lockvogel neu an", anmelden(browser_a, "zugang-a", a["password"], haekchen_an=True))
            zug_a = jwt.decode(assertion(gateway, browser_a, "post"), options={"verify_signature": False})["zug"]
            sub_b = jwt.decode(assertion(gateway, browser_b, "post"), options={"verify_signature": False})["sub"]
            check("Lockvogel: zug von A mit sub von B → 403", direkt(sub_b, zug_a) == 403)
            gateway.offset += 31
            ergebnis = holen(url, assertion(gateway, browser_a, "post"), ["mails"])
            check("danach ist A gesperrt → 423 zugang-locked", typ(ergebnis) == f"423 {errors.LOCKED}", typ(ergebnis))
        finally:
            server.shutdown()
            for client in browsers:
                client.__exit__(None, None, None)
            gateway.registry.close()
            subprocess.run(["docker", "rm", "-f", ADAPTER], capture_output=True, check=False)
    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
