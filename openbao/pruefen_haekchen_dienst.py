#!/usr/bin/env python3
"""Prüft das Häkchen gegen den **echten** Zugangsdienst (``ZIEL=dienst openbao/haekchen_einrichten.sh``).

Wie ``pruefen_haekchen.py`` (Stub), aber der Dienst hat keine Datei zum Nachsehen. Gezählt wird darum über seine
Logzeile ``zugang: abliefern 204`` (eine je Übergabe, ohne Inhalt), und was angekommen ist, zeigt ein Abruf über
„daten“ mit dem Ausweis derselben Sitzung (``zug`` baut das Skript selbst, Schritt 6 fehlt noch).
Aufruf: ``python3 openbao/pruefen_haekchen_dienst.py``. Zeigt keine Passwörter, Tokens oder Chiffretexte.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import html
import http.cookiejar
import importlib.util
import json
import re
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
haekchen_modul = load("pruefen_haekchen")
zugang = load("pruefen_zugang")

DIENST = zugang.DIENST
fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info and not ok else ''}")
    if not ok:
        fehler.append(name)


def anmelden(user: str, password: str, *, haekchen: bool) -> dict:
    """Formular-Anmeldung (PKCE) mit oder ohne Häkchen; Ergebnis: Access- und Refresh-Token der Sitzung."""
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(haekchen_modul.LocalhostSicher())),
        haekchen_modul.KeineWeiterleitung)
    verifier = secrets.token_urlsafe(48)
    query = urllib.parse.urlencode({
        "client_id": "zugang-browser", "response_type": "code", "redirect_uri": testrealm.REDIRECT,
        "scope": "openid", "state": secrets.token_urlsafe(8), "ui_locales": "de",
        "code_challenge": haekchen_modul.b64url(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256"})
    seite = opener.open(f"{haekchen_modul.REALM_URL}/auth?{query}", timeout=10).read().decode()
    action = html.unescape(re.search(r'id="kc-form-login" action="([^"]+)"', seite).group(1))
    felder = {"username": user, "password": password, "credentialId": ""}
    if haekchen:
        felder["zugang"] = "on"
    try:
        opener.open(action, urllib.parse.urlencode(felder).encode(), timeout=10)
        raise RuntimeError("Anmeldung ohne Weiterleitung")
    except urllib.error.HTTPError as weiter:
        if weiter.code not in (302, 303):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(weiter.headers["Location"]).query)["code"][0]
    return zugang._token({"grant_type": "authorization_code", "code": code, "client_id": "zugang-browser",
                          "redirect_uri": testrealm.REDIRECT, "code_verifier": verifier})


def uebergaben(seit: str) -> int:
    log = haekchen_modul.logs(DIENST, seit)
    return len(re.findall(r"^zugang: abliefern 204$", log, flags=re.MULTILINE))


def main() -> int:
    """Prüft den Modus haekchen; der Test-Realm steht standardmäßig auf automatisch und wird danach zurückgestellt."""
    vorher = testrealm.modus_lesen()
    testrealm.modus_setzen("zugang-test", "haekchen")
    try:
        return pruefen()
    finally:
        testrealm.modus_setzen("zugang-test", vorher)
        subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                       capture_output=True, check=False)


def pruefen() -> int:
    admin.unseal()
    seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b, c = personen["zugang-a"], personen["zugang-b"], personen["zugang-c"]
    falsch = "falsch-" + secrets.token_urlsafe(12)
    zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"], "zugang-c": c["password"]}, "ablehnen": [],
                               "zaehler_leeren": True})

    # 1. Häkchen aus: Anmeldung klappt, nichts an OpenBao und nichts an den Dienst; „daten“ sagt „nicht verbunden“
    r = haekchen_modul.browser_login("zugang-c", c["password"], haekchen=False)
    feld = re.search(r'<input id="zugang"[^>]*>', r["seite"])
    check("Anmeldeseite zeigt das Häkchen, standardmäßig aus", bool(feld) and "checked" not in feld.group(0))
    check("Häkchen aus: Anmeldung klappt", r["claims"] is not None)
    check("Häkchen aus: keine Übergabe an den Dienst", uebergaben(seit) == 0)
    check("Häkchen aus: keine Anfrage an OpenBao (Schlüssel von C fehlt)", not haekchen_modul.schluessel_da(c["bao_key"]))

    # 2. Falsches Passwort mit Häkchen: Anmeldung scheitert, nichts gesendet
    r = haekchen_modul.browser_login("zugang-c", falsch, haekchen=True)
    check("falsches Passwort: Anmeldung scheitert", r["claims"] is None)
    check("falsches Passwort + Häkchen: keine Übergabe", uebergaben(seit) == 0)
    check("falsches Passwort + Häkchen: keine Anfrage an OpenBao", not haekchen_modul.schluessel_da(c["bao_key"]))

    # 3. Richtig mit Häkchen: genau eine Übergabe; sie passt zu sub und sid der Sitzung (Abruf geht)
    sa = anmelden("zugang-a", a["password"], haekchen=True)
    check("richtig + Häkchen: genau eine Übergabe", uebergaben(seit) == 1, str(uebergaben(seit)))
    status, body = zugang.daten(a["id"], zugang.zug(sa["access"]), ["mails"])
    check("Übergabe passt zu sub und sid: A bekommt seine Mails", status == 200 and "mails" in body.get("daten", {}),
          str(status))
    check("dafür genau eine Anmeldung beim Fachsystem", zugang.anmeldungen("exchange", "zugang-a") == 1)

    # 4. Andere Sitzung derselben Person (ohne Häkchen) und andere Person: nicht verbunden
    s2 = anmelden("zugang-a", a["password"], haekchen=False)
    status, body = zugang.daten(a["id"], zugang.zug(s2["access"]), ["mails"])
    check("A in einer zweiten Sitzung ohne Häkchen: nicht verbunden (404)",
          status == 404 and body == {"type": "zugang-nicht-verbunden"}, f"{status} {body}")
    sb = anmelden("zugang-b", b["password"], haekchen=False)
    status, body = zugang.daten(b["id"], zugang.zug(sb["access"]), ["mails"])
    check("B ohne Häkchen: nicht verbunden (404)", status == 404, str(status))

    # Gegenprobe zu 1 und 2: mit Häkchen entsteht der Schlüssel von C; danach wieder löschen (wiederholbar)
    anmelden("zugang-c", c["password"], haekchen=True)
    check("Gegenprobe: C mit Häkchen legt den Schlüssel an und liefert ab",
          haekchen_modul.schluessel_da(c["bao_key"]) and uebergaben(seit) == 2, str(uebergaben(seit)))
    with admin.admin_token() as token:
        admin.bao("write", f"transit/keys/{c['bao_key']}/config", "deletion_allowed=true", token=token)
        admin.bao("delete", f"transit/keys/{c['bao_key']}", token=token)

    # 5. Kein Passwort (auch nicht als Base64) in den Logs von Keycloak, Dienst, Simulation und OpenBao
    verboten = []
    for wert in (a["password"], c["password"], falsch):
        verboten += [wert, base64.b64encode(wert.encode()).decode()]
    for name, container in (("Keycloak", testrealm.KEYCLOAK), ("Zugangsdienst", DIENST),
                            ("Simulation", zugang.FACH), ("OpenBao", admin.CONTAINER)):
        check(f"kein Test-Passwort im Log: {name}", not any(w in haekchen_modul.logs(container, seit) for w in verboten))

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
