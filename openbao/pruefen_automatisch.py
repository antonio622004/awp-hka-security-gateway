#!/usr/bin/env python3
"""Prüft den Modus ``automatisch`` (nur lokale Demo) gegen den echten Zugangsdienst.

Im Modus automatisch liefert Keycloak bei JEDER erfolgreichen Anmeldung ab, ohne Häkchen; die Anmeldeseite zeigt
stattdessen einen Hinweis unter dem Anmeldeknopf. Geprüft: Hinweis (de/en) und kein Häkchen; falsches Passwort →
nichts; Anmeldung → Eintrag da; Abmelden bei Keycloak → weg; Leerlauf → weg (Dienst kurz mit 4 s Leerlauf neu
erzeugt, danach wieder mit dem Standard); kein Passwort in den Logs. Der Modus haekchen bleibt mit
``pruefen_haekchen_dienst.py`` geprüft (schaltet selbst um und zurück).
Aufruf: ``python3 openbao/pruefen_automatisch.py``. Zeigt keine Passwörter, Tokens oder Chiffretexte.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import html
import http.cookiejar
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LEERLAUF_PRUEFUNG = 4


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
haekchen = load("pruefen_haekchen")
zugang = load("pruefen_zugang")
fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info and not ok else ''}")
    if not ok:
        fehler.append(name)


def seite(sprache: str) -> str:
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
        http.cookiejar.CookieJar(haekchen.LocalhostSicher())), haekchen.KeineWeiterleitung)
    query = urllib.parse.urlencode({
        "client_id": "zugang-browser", "response_type": "code", "redirect_uri": testrealm.REDIRECT, "scope": "openid",
        "state": "s", "ui_locales": sprache, "code_challenge": "x" * 43, "code_challenge_method": "S256"})
    return opener.open(f"{haekchen.REALM_URL}/auth?{query}", timeout=10).read().decode()


def zaehle(seit: str, was: str) -> int:
    return len(re.findall(rf"^zugang: {was} 204$", haekchen.logs(zugang.DIENST, seit), flags=re.MULTILINE))


def keycloak_abmelden(sitzung: dict) -> int:
    daten = urllib.parse.urlencode({"client_id": "zugang-browser", "refresh_token": sitzung["refresh"]}).encode()
    try:
        with urllib.request.urlopen(f"{haekchen.REALM_URL}/logout", daten, timeout=10) as antwort:
            return antwort.status
    except urllib.error.HTTPError as fehler_:
        return fehler_.code


def warten(seit: str, was: str, anzahl: int) -> int:
    ende = time.monotonic() + 5
    while (n := zaehle(seit, was)) < anzahl and time.monotonic() < ende:
        time.sleep(0.2)
    return n


def dienst_neu(leerlauf: int | None) -> None:
    env = {**os.environ, "NUR_DIENST": "1"}
    if leerlauf is not None:
        env["ZUGANG_LEERLAUF_SEKUNDEN"] = str(leerlauf)
    lauf = subprocess.run([str(HERE / "haekchen_einrichten.sh")], env=env, capture_output=True, text=True, check=False)
    if lauf.returncode != 0:
        raise SystemExit("Zugangsdienst ließ sich nicht neu erzeugen: " + lauf.stderr[-300:])


def main() -> int:
    admin.unseal()
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, c = personen["zugang-a"], personen["zugang-c"]
    falsch = "falsch-" + secrets.token_urlsafe(12)
    zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"]}, "ablehnen": [], "zaehler_leeren": True})
    vorher = testrealm.modus_lesen()
    testrealm.modus_setzen("zugang-test", "automatisch")
    seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        # 1. Hinweis statt Häkchen, de und en
        de, en = seite("de"), seite("en")
        check("kein Häkchen im Formular", '<input id="zugang"' not in de and '<input id="zugang"' not in en)
        hinweis = re.search(r'id="kc-login".*?<p class="field__hint" id="zugang-automatisch">([^<]+)</p>', de, re.S)
        check("Hinweis unter dem Anmeldeknopf (de)", bool(hinweis) and html.unescape(hinweis.group(1)).strip() ==
              "Ihr Passwort wird für diese Sitzung verschlüsselt für Exchange und ILIAS im Portal verwendet.")
        check("Hinweis auf Englisch (en)", 'id="zugang-automatisch"' in en and "Exchange and ILIAS" in en)

        # 2. Falsches Passwort: nichts an OpenBao, nichts an den Dienst
        r = haekchen.browser_login("zugang-c", falsch, haekchen=False)
        check("falsches Passwort: Anmeldung scheitert", r["claims"] is None)
        check("falsches Passwort: keine Übergabe", zaehle(seit, "abliefern") == 0)
        check("falsches Passwort: keine Anfrage an OpenBao (Schlüssel von C fehlt)",
              not haekchen.schluessel_da(c["bao_key"]))

        # 3. Anmeldung ohne Häkchen-Feld: Eintrag da
        sa = haekchen_frei("zugang-a", a["password"])
        check("Anmeldung ohne Häkchen: genau eine Übergabe", warten(seit, "abliefern", 1) == 1)
        status, body = zugang.daten(a["id"], zugang.zug(sa["access"]), ["mails"])
        check("Eintrag da: A bekommt seine Mails", status == 200 and "mails" in body.get("daten", {}), str(status))

        # 4. Abmelden bei Keycloak → weg (auch ein noch unbenutzter Ausweis bekommt nichts)
        unbenutzt = zugang.erneuern(sa)
        check("Abmelden bei Keycloak", keycloak_abmelden(sa) in (200, 204))
        check("Keycloak meldet loeschen", warten(seit, "loeschen", 1) >= 1)
        status, body = zugang.daten(a["id"], zugang.zug(unbenutzt["access"]), ["mails"])
        check("nach Abmelden: nicht verbunden (404)", status == 404, f"{status} {body}")

        # 5. Leerlauf → weg (Dienst kurz mit 4 s Leerlauf)
        dienst_neu(LEERLAUF_PRUEFUNG)
        # compose erzeugt auch die Simulation neu: Konten wieder setzen
        zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"]}, "ablehnen": [], "zaehler_leeren": True})
        seit2 = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        sa = haekchen_frei("zugang-a", a["password"])
        check("Leerlauf: neue Anmeldung liefert ab", warten(seit2, "abliefern", 1) == 1)
        status, _ = zugang.daten(a["id"], zugang.zug(zugang.erneuern(sa)["access"]), ["mails"])
        check("Leerlauf: direkt danach Daten", status == 200, str(status))
        time.sleep(LEERLAUF_PRUEFUNG + 1)
        status, body = zugang.daten(a["id"], zugang.zug(zugang.erneuern(sa)["access"]), ["mails"])
        check(f"nach {LEERLAUF_PRUEFUNG} s ohne Aktivität: nicht verbunden (404)", status == 404, f"{status} {body}")
    finally:
        dienst_neu(None)
        testrealm.modus_setzen("zugang-test", vorher if vorher in testrealm.MODI else "automatisch")
        subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                       capture_output=True, check=False)

    # 6. Kein Passwort (auch nicht als Base64) in den Logs von Keycloak, Dienst, Simulation und OpenBao
    verboten = []
    for wert in (a["password"], falsch):
        verboten += [wert, base64.b64encode(wert.encode()).decode()]
    for name, container in (("Keycloak", testrealm.KEYCLOAK), ("Zugangsdienst", zugang.DIENST),
                            ("Simulation", zugang.FACH), ("OpenBao", admin.CONTAINER)):
        check(f"kein Test-Passwort im Log: {name}", not any(w in haekchen.logs(container, seit) for w in verboten))

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


def haekchen_frei(user: str, password: str) -> dict:
    """Formular-Anmeldung ohne Feld ``zugang`` (wie im Modus automatisch); Access- und Refresh-Token der Sitzung."""
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
        http.cookiejar.CookieJar(haekchen.LocalhostSicher())), haekchen.KeineWeiterleitung)
    verifier = secrets.token_urlsafe(48)
    query = urllib.parse.urlencode({
        "client_id": "zugang-browser", "response_type": "code", "redirect_uri": testrealm.REDIRECT, "scope": "openid",
        "state": secrets.token_urlsafe(8), "ui_locales": "de",
        "code_challenge": haekchen.b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
    formular = opener.open(f"{haekchen.REALM_URL}/auth?{query}", timeout=10).read().decode()
    action = html.unescape(re.search(r'id="kc-form-login" action="([^"]+)"', formular).group(1))
    try:
        opener.open(action, urllib.parse.urlencode({"username": user, "password": password,
                                                    "credentialId": ""}).encode(), timeout=10)
        raise RuntimeError("Anmeldung ohne Weiterleitung")
    except urllib.error.HTTPError as weiter:
        if weiter.code not in (302, 303):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(weiter.headers["Location"]).query)["code"][0]
    return zugang._token({"grant_type": "authorization_code", "code": code, "client_id": "zugang-browser",
                          "redirect_uri": testrealm.REDIRECT, "code_verifier": verifier})


if __name__ == "__main__":
    sys.exit(main())
