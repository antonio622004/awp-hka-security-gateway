#!/usr/bin/env python3
"""Prüft das Häkchen (Schritt 3b). Aufruf: ``python3 openbao/pruefen_haekchen.py``.

Voraussetzung: ``openbao/haekchen_einrichten.sh``. Meldet sich wie ein Browser an (Formular, Cookies, PKCE) beim
Client ``zugang-browser`` im Realm ``zugang-test``. Zeigt keine Passwörter, Tokens oder Chiffretexte.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import html
import http.cookiejar
import importlib.util
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
jwt = load("pruefen_jwt")

REALM_URL = "http://localhost:8180/realms/zugang-test/protocol/openid-connect"
STUB = "zugang-stub"

fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info else ''}")
    if not ok:
        fehler.append(name)


class KeineWeiterleitung(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LocalhostSicher(http.cookiejar.DefaultCookiePolicy):
    """Keycloak setzt Cookies mit Secure. Browser senden sie an http://localhost trotzdem (sicherer Kontext),
    http.cookiejar nicht. Nur für localhost wie ein Browser."""

    def return_ok_secure(self, cookie, request):
        return urllib.parse.urlparse(request.get_full_url()).hostname == "localhost" or super().return_ok_secure(
            cookie, request)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def browser_login(user: str, password: str, haekchen: bool) -> dict:
    """Anmeldung über das Formular. Ergebnis: Seite vorher, bei Erfolg die Claims des ID-Tokens, sonst die Seite."""
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(LocalhostSicher())),
                                         KeineWeiterleitung)
    verifier = secrets.token_urlsafe(48)
    query = urllib.parse.urlencode({
        "client_id": "zugang-browser", "response_type": "code", "redirect_uri": testrealm.REDIRECT,
        "scope": "openid", "state": secrets.token_urlsafe(8), "ui_locales": "de",
        "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
    seite = opener.open(f"{REALM_URL}/auth?{query}", timeout=10).read().decode()
    action = html.unescape(re.search(r'id="kc-form-login" action="([^"]+)"', seite).group(1))
    felder = {"username": user, "password": password, "credentialId": ""}
    if haekchen:
        felder["zugang"] = "on"
    try:
        antwort = opener.open(action, urllib.parse.urlencode(felder).encode(), timeout=10)
        return {"seite": seite, "nachher": antwort.read().decode(), "claims": None}
    except urllib.error.HTTPError as weiter:
        if weiter.code not in (302, 303):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(weiter.headers["Location"]).query)["code"][0]
    daten = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "client_id": "zugang-browser",
                                    "redirect_uri": testrealm.REDIRECT, "code_verifier": verifier}).encode()
    with urllib.request.urlopen(f"{REALM_URL}/token", daten, timeout=10) as response:
        tokens = json.load(response)
    return {"seite": seite, "nachher": None, "claims": claims(tokens["id_token"])}


def stub_eintraege() -> list[dict]:
    result = subprocess.run(["docker", "exec", STUB, "python3", "-c",
                             "import os,sys; p='/daten/stub.jsonl'; "
                             "sys.stdout.write(open(p).read() if os.path.exists(p) else '')"],
                            capture_output=True, text=True, check=True)
    return [json.loads(zeile) for zeile in result.stdout.splitlines() if zeile.strip()]


def schluessel_da(name: str) -> bool:
    with admin.admin_token() as token:
        return admin.bao("read", "-field=type", f"transit/keys/{name}", token=token).returncode == 0


def logs(container: str, seit: str) -> str:
    result = subprocess.run(["docker", "logs", "--since", seit, container], capture_output=True, text=True,
                            check=False)
    return result.stdout + result.stderr


def main() -> int:
    admin.unseal()
    seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b, c = personen["zugang-a"], personen["zugang-b"], personen["zugang-c"]
    falsch = "falsch-" + secrets.token_urlsafe(12)
    vorher = len(stub_eintraege())

    # 1. Häkchen aus: Anmeldung klappt, nichts an OpenBao (Schlüssel von C entsteht nicht) und nichts an den Stub
    r = browser_login("zugang-c", c["password"], haekchen=False)
    feld = re.search(r'<input id="zugang"[^>]*>', r["seite"])
    check("Anmeldeseite zeigt das Häkchen, standardmäßig aus", bool(feld) and "checked" not in feld.group(0))
    check("Häkchen aus: Anmeldung klappt", r["claims"] is not None)
    check("Häkchen aus: nichts an den Stub", len(stub_eintraege()) == vorher)
    check("Häkchen aus: keine Anfrage an OpenBao (Schlüssel von C fehlt)", not schluessel_da(c["bao_key"]))

    # 2. Falsches Passwort mit Häkchen: Anmeldung scheitert, nichts gesendet, Häkchen danach wieder aus
    r = browser_login("zugang-c", falsch, haekchen=True)
    check("falsches Passwort: Anmeldung scheitert", r["claims"] is None)
    feld = re.search(r'<input id="zugang"[^>]*>', r["nachher"] or "")
    check("falsches Passwort: Häkchen auf der neuen Seite wieder aus", bool(feld) and "checked" not in feld.group(0))
    check("falsches Passwort + Häkchen: nichts an den Stub", len(stub_eintraege()) == vorher)
    check("falsches Passwort + Häkchen: keine Anfrage an OpenBao", not schluessel_da(c["bao_key"]))

    # 3. Richtig mit Häkchen: Stub bekommt nur sub, sid, ciphertext
    r = browser_login("zugang-a", a["password"], haekchen=True)
    eintraege = stub_eintraege()
    check("richtig + Häkchen: Anmeldung klappt, genau eine Übergabe",
          r["claims"] is not None and len(eintraege) == vorher + 1)
    eintrag = eintraege[-1] if eintraege else {}
    check("Stub bekommt nur sub, sid, ciphertext", sorted(eintrag) == ["ciphertext", "sid", "sub"], str(sorted(eintrag)))
    check("ciphertext ist Transit-Chiffretext", str(eintrag.get("ciphertext", "")).startswith("vault:v1:"))
    check("sub = Person A, sid = sid der Sitzung",
          eintrag.get("sub") == a["id"] and r["claims"] and eintrag.get("sid") == r["claims"].get("sid"))

    # 4. A's eigenes Token öffnet den Chiffretext, B's nicht
    ct = eintrag.get("ciphertext", "")
    logins = jwt.bao_calls(jwt.login(jwt.keycloak_token("zugang-a", a["password"])),
                           jwt.login(jwt.keycloak_token("zugang-b", b["password"])))
    t_a, t_b = (x["body"].get("auth", {}).get("client_token") for x in logins)
    out = jwt.bao_calls(jwt.decrypt(t_a, a["bao_key"], ct), jwt.decrypt(t_b, a["bao_key"], ct))
    check("A's Token öffnet: Ergebnis ist A's Passwort", out[0]["status"] == 200 and jwt.plaintext(out[0]) == a["password"])
    check("B's Token öffnet A's Chiffretext nicht", out[1]["status"] == 403, str(out[1]["status"]))

    # Gegenprobe zu 1 und 2: mit Häkchen entsteht der Schlüssel von C; danach wieder löschen (wiederholbar)
    r = browser_login("zugang-c", c["password"], haekchen=True)
    check("Gegenprobe: C mit Häkchen legt den Schlüssel an", r["claims"] is not None and schluessel_da(c["bao_key"]))
    with admin.admin_token() as token:
        admin.bao("write", f"transit/keys/{c['bao_key']}/config", "deletion_allowed=true", token=token)
        admin.bao("delete", f"transit/keys/{c['bao_key']}", token=token)

    # 5. Kein Passwort (auch nicht als Base64) in den Logs von Keycloak, Stub und OpenBao oder in der Stub-Datei
    verboten = []
    for wert in (a["password"], c["password"], falsch):
        verboten += [wert, base64.b64encode(wert.encode()).decode()]
    for name, text in (("Keycloak-Log", logs(testrealm.KEYCLOAK, seit)), ("Stub-Log", logs(STUB, seit)),
                       ("OpenBao-Log", logs(admin.CONTAINER, seit)),
                       ("Stub-Datei", json.dumps(stub_eintraege()))):
        check(f"kein Test-Passwort im {name}", not any(wert in text for wert in verboten))

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
