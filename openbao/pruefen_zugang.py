"""Zugangsdienst prüfen (Schritt 5, Branch zugang-lokal): Häkchen → abliefern → daten, mit simulierten Fachsystemen.

Voraussetzung: ``ZIEL=dienst openbao/haekchen_einrichten.sh`` (Standard). Testpersonen aus ``testrealm.py``; die
Passwörter liest das Skript aus der Secret-Datei und zeigt sie nie. ``zug`` baut das Skript selbst (JWE mit dem
öffentlichen Schlüssel des Dienstes), weil der Gateway-Teil (Schritt 6) noch fehlt. Probe-Container laufen mit
``dhi.io/python:3.14`` in den Netzen ``zugang-intern`` bzw. ``hka-tresor``. Dauer gut 2 Minuten (ein Token muss
ablaufen). Aufruf: ``python3 openbao/pruefen_zugang.py``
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
haekchen = load("pruefen_haekchen")

DIENST = "zugang"
APP = "post"                       # Slug der App, an die das Gateway die Hülle bindet
FACH = "zugang-fach-sim"
IMAGE = "dhi.io/python:3.14"
ZUG_OEFFENTLICH = Path(os.environ.get("HKA_ZUGANG_SECRETS", Path.home() / ".config/hka-zugang")) / "zug-oeffentlich.pem"
ERGEBNISSE: list[bool] = []

PROBE = r"""
import http.client, json, sys
ergebnis = []
for host, port, pfad, koerper in json.load(sys.stdin):
    try:
        verbindung = http.client.HTTPConnection(host, port, timeout=5)
        verbindung.request("POST", pfad, body=koerper.encode(), headers={"Content-Type": "application/json"})
        antwort = verbindung.getresponse()
        text = antwort.read().decode()
        ergebnis.append([antwort.status, json.loads(text) if text else None])
    except Exception as fehler:
        ergebnis.append([type(fehler).__name__, None])
print(json.dumps(ergebnis))
"""

STEUERUNG = r"""
import json, sys, urllib.request
pfad, daten = sys.argv[1], sys.stdin.read()
anfrage = urllib.request.Request("http://127.0.0.1:8080" + pfad, data=daten.encode() if daten else None,
                                 headers={"Content-Type": "application/json"})
print(urllib.request.urlopen(anfrage, timeout=5).read().decode())
"""


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwe(klartext: bytes, kopf_daten: dict) -> str:
    oeffentlich = serialization.load_pem_public_key(ZUG_OEFFENTLICH.read_bytes())
    kopf = b64e(json.dumps(kopf_daten, separators=(",", ":")).encode())
    cek, iv = os.urandom(32), os.urandom(12)
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    sealed = AESGCM(cek).encrypt(iv, klartext, kopf.encode())
    return ".".join((kopf, b64e(oeffentlich.encrypt(cek, oaep)), b64e(iv), b64e(sealed[:-16]), b64e(sealed[-16:])))


def innen(token: str) -> str:
    """Gespeicherter zug wie im Gateway: JWE (RSA-OAEP-256 + A256GCM) um das Access-Token."""
    return _jwe(token.encode(), {"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "JWT"})


def huelle(innen_: str, app: str = APP, *, jetzt: float | None = None) -> str:
    """Hülle wie das Gateway sie je Assertion baut (Fix A): eigene jti, 10 s, an die App gebunden."""
    iat = int(time.time() if jetzt is None else jetzt)
    inhalt = {"zug": innen_, "app": app, "jti": b64e(os.urandom(18)), "iat": iat, "exp": iat + 10}
    return _jwe(json.dumps(inhalt, separators=(",", ":")).encode(),
                {"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "zug+json"})


def zug(token: str, app: str = APP) -> str:
    """Was die App in der Assertion bekommt: neue Hülle um den zug aus ``token``."""
    return huelle(innen(token), app)


def anmelden(user: str, password: str) -> dict:
    """Anmeldung im Formular MIT Häkchen; Ergebnis: Access- und Refresh-Token derselben Sitzung."""
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(haekchen.LocalhostSicher())),
        haekchen.KeineWeiterleitung)
    verifier = secrets.token_urlsafe(48)
    query = urllib.parse.urlencode({
        "client_id": "zugang-browser", "response_type": "code", "redirect_uri": testrealm.REDIRECT,
        "scope": "openid", "state": secrets.token_urlsafe(8), "ui_locales": "de",
        "code_challenge": haekchen.b64url(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256"})
    seite = opener.open(f"{haekchen.REALM_URL}/auth?{query}", timeout=10).read().decode()
    action = html.unescape(re.search(r'id="kc-form-login" action="([^"]+)"', seite).group(1))
    felder = {"username": user, "password": password, "credentialId": "", "zugang": "on"}
    try:
        opener.open(action, urllib.parse.urlencode(felder).encode(), timeout=10)
        raise RuntimeError("Anmeldung ohne Weiterleitung")
    except urllib.error.HTTPError as weiter:
        if weiter.code not in (302, 303):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(weiter.headers["Location"]).query)["code"][0]
    return _token({"grant_type": "authorization_code", "code": code, "client_id": "zugang-browser",
                   "redirect_uri": testrealm.REDIRECT, "code_verifier": verifier})


def erneuern(sitzung: dict) -> dict:
    """Neues Access-Token derselben Sitzung (neue jti, gleiche sid)."""
    return _token({"grant_type": "refresh_token", "refresh_token": sitzung["refresh"], "client_id": "zugang-browser"})


def _token(felder: dict) -> dict:
    with urllib.request.urlopen(f"{haekchen.REALM_URL}/token", urllib.parse.urlencode(felder).encode(),
                                timeout=10) as response:
        tokens = json.load(response)
    return {"access": tokens["access_token"], "refresh": tokens["refresh_token"],
            "claims": haekchen.claims(tokens["access_token"])}


def probe(netz: str, anfragen: list) -> list:
    """Anfragen ``[host, port, pfad, körper]`` aus einem Wegwerf-Container im Netz ``netz``."""
    result = subprocess.run(["docker", "run", "--rm", "-i", "--network", netz, "--read-only", "--cap-drop", "ALL",
                             "--security-opt", "no-new-privileges", "--entrypoint", "python3", IMAGE, "-c", PROBE],
                            input=json.dumps(anfragen), capture_output=True, text=True, timeout=120)
    return json.loads(result.stdout) if result.returncode == 0 else [["Probe-Fehler", None]] * len(anfragen)


def daten(sub: str, z: str, arten: list[str], app: str = APP) -> list:
    return probe("zugang-intern", [[DIENST, 8080, "/daten",
                                    json.dumps({"sub": sub, "zug": z, "arten": arten, "app": app})]])[0]


def fach(pfad: str, daten_: dict | None = None) -> dict | None:
    result = subprocess.run(["docker", "exec", "-i", FACH, "python3", "-c", STEUERUNG, pfad],
                            input=json.dumps(daten_) if daten_ is not None else "", capture_output=True, text=True,
                            timeout=30, check=True)
    return json.loads(result.stdout) if result.stdout.strip() else None


def anmeldungen(system: str, benutzer: str) -> int:
    return fach("/zaehler")["anmeldungen"].get(system, {}).get(benutzer, 0)


def inspect(container: str) -> dict:
    return json.loads(subprocess.run(["docker", "inspect", container], capture_output=True, text=True,
                                     check=True).stdout)[0]


def warten_bereit(seit: str) -> None:
    for _ in range(60):
        log = subprocess.run(["docker", "logs", "--since", seit, DIENST], capture_output=True, text=True).stderr
        if "zugang: bereit" in log:
            return
        time.sleep(0.5)


def main() -> int:
    admin.unseal()
    seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b = personen["zugang-a"], personen["zugang-b"]
    fach("/steuerung", {"konten": {"zugang-a": a["password"], "zugang-b": b["password"]}, "ablehnen": [],
                        "zaehler_leeren": True})
    tokens_gesehen: list[str] = []

    # 1. Container und Image
    info = inspect(DIENST)
    hc, cfg = info["HostConfig"], info["Config"]
    check("läuft nicht als root", cfg["User"] not in ("", "0", "root") and not cfg["User"].startswith("0:"), cfg["User"])
    check("read_only, cap_drop ALL, no-new-privileges",
          hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"] and "no-new-privileges:true" in (hc["SecurityOpt"] or []))
    check("Speicher-, CPU-, PID-Grenze, kein Swap", hc["Memory"] > 0 and hc["MemorySwap"] == hc["Memory"]
          and hc["NanoCpus"] > 0 and (hc["PidsLimit"] or 0) > 0)
    check("keine Core-Dumps", any(u["Name"] == "core" and u["Hard"] == 0 for u in hc["Ulimits"] or []))
    check("kein Port nach außen", not hc["PortBindings"] and not any(info["NetworkSettings"]["Ports"].values()))
    check("kein Volume (Speicher nur im Arbeitsspeicher)", not any(m["Type"] == "volume" for m in info["Mounts"]))
    netze = set(info["NetworkSettings"]["Networks"])
    check("Netze nur hka-tresor, zugang-intern, zugang-sim", netze == {"hka-tresor", "zugang-intern", "zugang-sim"},
          ", ".join(sorted(netze)))
    shell = subprocess.run(["docker", "exec", DIENST, "sh", "-c", "true"], capture_output=True)
    pip = subprocess.run(["docker", "exec", DIENST, "pip", "--version"], capture_output=True)
    modul = subprocess.run(["docker", "exec", DIENST, "python3", "-c",
                            "import importlib.util as u; print(u.find_spec('pip'))"], capture_output=True, text=True)
    check("im Image keine Shell (docker exec sh scheitert)", shell.returncode != 0)
    check("im Image kein pip (Programm und Modul)", pip.returncode != 0 and modul.stdout.strip() == "None")

    # 2. Häkchen → abliefern → daten: Mails + Kalender mit EINER Anmeldung
    sa = anmelden("zugang-a", a["password"])
    tokens_gesehen.append(sa["access"])
    z_a = zug(sa["access"])
    status, body = daten(a["id"], z_a, ["mails", "kalender"])
    check("A bekommt Mails und Kalender", status == 200 and len(body["daten"].get("mails", [])) == 2
          and len(body["daten"].get("kalender", [])) == 1 and body["fehler"] == {}, f"{status} {body}")
    check("dafür genau eine Anmeldung (Exchange), keine bei ILIAS",
          anmeldungen("exchange", "zugang-a") == 1 and anmeldungen("ilias", "zugang-a") == 0)

    # 3. gleicher zug zweimal → 401; veränderter zug → abgelehnt
    status, body = daten(a["id"], z_a, ["mails"])
    check("gleicher zug zweimal → 401", status == 401 and body == {"type": "zug-benutzt"}, f"{status} {body}")
    teile = erneuern(sa)
    tokens_gesehen.append(teile["access"])
    stuecke = zug(teile["access"]).split(".")
    stuecke[3] = stuecke[3][:10] + ("A" if stuecke[3][10] != "A" else "B") + stuecke[3][11:]
    status, body = daten(a["id"], ".".join(stuecke), ["mails"])
    check("veränderter zug → 401", status == 401 and body == {"type": "zug-ungueltig"}, f"{status} {body}")
    check("ohne zweite Anmeldung", anmeldungen("exchange", "zugang-a") == 1)

    # 3b. Fix A: zwei Hüllen um dasselbe Token (zwei Seitenaufrufe) → beide ok; Hülle einer anderen App → 403
    gespeichert = innen(erneuern(sa)["access"])
    eins, zwei = daten(a["id"], huelle(gespeichert), ["mails"]), daten(a["id"], huelle(gespeichert), ["mails"])
    check("zwei Seitenaufrufe direkt nacheinander → beide 200", eins[0] == 200 and zwei[0] == 200, f"{eins[0]} {zwei[0]}")
    status, body = daten(a["id"], huelle(gespeichert, "post"), ["mails"], app="noten")
    check("zug von App post bei App noten → 403", status == 403 and body == {"type": "zug-app-fremd"}, f"{status} {body}")
    status, body = daten(a["id"], huelle(gespeichert, jetzt=time.time() - 11), ["mails"])
    check("Hülle älter als 10 s → 401", status == 401 and body == {"type": "zug-ungueltig"}, f"{status} {body}")

    # 4. Lockvogel: A's zug fragt B an → 403; B selbst geht
    sa = erneuern(sa)
    status, body = daten(b["id"], zug(sa["access"]), ["mails"])
    check("Lockvogel: A's zug für B → 403", status == 403 and body == {"type": "zugang-fremd"}, f"{status} {body}")
    check("Lockvogel: keine Anmeldung für A oder B",
          anmeldungen("exchange", "zugang-a") == 1 and anmeldungen("exchange", "zugang-b") == 0)
    sb = anmelden("zugang-b", b["password"])
    tokens_gesehen.append(sb["access"])
    status, body = daten(b["id"], zug(sb["access"]), ["mails"])
    check("B selbst bekommt seine Mails", status == 200 and len(body["daten"].get("mails", [])) == 2, f"{status}")

    # 5. Netze: abliefern nur aus hka-tresor, daten nur aus zugang-intern
    ip = {n: v["IPAddress"] for n, v in inspect(DIENST)["NetworkSettings"]["Networks"].items()}
    kaputt = "{}x"
    aus_intern = probe("zugang-intern", [[DIENST, 8080, "/abliefern", kaputt],
                                         [ip["hka-tresor"], 8080, "/abliefern", kaputt],
                                         [ip["zugang-intern"], 8080, "/daten", kaputt]])
    aus_tresor = probe("hka-tresor", [[DIENST, 8080, "/daten", kaputt],
                                      [ip["zugang-intern"], 8080, "/daten", kaputt],
                                      [ip["hka-tresor"], 8080, "/abliefern", kaputt],
                                      [ip["hka-tresor"], 8080, "/abliefern", "x" * 5000]])
    check("aus zugang-intern: kein Eingang „abliefern“ (Name → nur „daten“, 404)", aus_intern[0][0] == 404,
          str(aus_intern[0][0]))
    check("aus zugang-intern: Adresse in hka-tresor nicht erreichbar", not isinstance(aus_intern[1][0], int),
          str(aus_intern[1][0]))
    check("Gegenprobe: „daten“ aus zugang-intern erreichbar (400)", aus_intern[2][0] == 400, str(aus_intern[2][0]))
    check("aus hka-tresor: kein Eingang „daten“ (Name → nur „abliefern“, 404)", aus_tresor[0][0] == 404,
          str(aus_tresor[0][0]))
    check("aus hka-tresor: Adresse in zugang-intern nicht erreichbar", not isinstance(aus_tresor[1][0], int),
          str(aus_tresor[1][0]))
    check("Gegenprobe: „abliefern“ aus hka-tresor erreichbar (400), über 4 KB → 413",
          aus_tresor[2][0] == 400 and aus_tresor[3][0] == 413, f"{aus_tresor[2][0]} {aus_tresor[3][0]}")

    # 6. Simulierte Ablehnung → Daten gelöscht, gesperrt, keine zweite Anmeldung
    fach("/steuerung", {"ablehnen": ["zugang-a"]})
    s2 = anmelden("zugang-a", a["password"])
    vorher = anmeldungen("exchange", "zugang-a")
    status, body = daten(a["id"], zug(s2["access"]), ["mails", "kalender"])
    check("Ablehnung → 423 zugang-abgelehnt", status == 423 and body == {"type": "zugang-abgelehnt"}, f"{status} {body}")
    check("genau ein Versuch beim Fachsystem", anmeldungen("exchange", "zugang-a") == vorher + 1)
    s2 = erneuern(s2)
    status, body = daten(a["id"], zug(s2["access"]), ["mails"])
    check("danach gesperrt, keine zweite Anmeldung", status == 423 and body == {"type": "zugang-gesperrt"}
          and anmeldungen("exchange", "zugang-a") == vorher + 1, f"{status} {body}")
    fach("/steuerung", {"ablehnen": []})
    s3 = anmelden("zugang-a", a["password"])                 # neues Häkchen hebt die Sperre auf
    status, _ = daten(a["id"], zug(erneuern(s2)["access"]), ["mails"])
    check("Daten der alten Sitzung gelöscht (404)", status == 404, str(status))
    status, _ = daten(a["id"], zug(s3["access"]), ["mails"])
    check("neues Häkchen: wieder verbunden", status == 200, str(status))

    # 7. Neustart → Speicher leer
    neu_seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    subprocess.run(["docker", "restart", DIENST], capture_output=True, check=True)
    warten_bereit(neu_seit)
    status, body = daten(b["id"], zug(erneuern(sb)["access"]), ["mails"])
    check("nach Neustart Speicher leer (404 nicht verbunden)", status == 404 and body == {"type":
          "zugang-nicht-verbunden"}, f"{status} {body}")

    # 8. Abgelaufener zug → 401 (Hülle 10 s, kein Spielraum; das Token darin prüfen die Tests im Adapter)
    alt = zug(erneuern(s3)["access"])
    time.sleep(11)
    status, body = daten(a["id"], alt, ["mails"])
    check("zug nach 10 s → 401", status == 401 and body == {"type": "zug-ungueltig"}, f"{status} {body}")

    # 9. Logs: kein Test-Passwort, kein Token, kein Chiffretext; Alarme stehen drin
    logs = {name: subprocess.run(["docker", "logs", "--since", seit, c], capture_output=True, text=True).stdout
            + subprocess.run(["docker", "logs", "--since", seit, c], capture_output=True, text=True).stderr
            for name, c in (("Zugangsdienst", DIENST), ("Simulation", FACH), ("Keycloak", testrealm.KEYCLOAK),
                            ("OpenBao", admin.CONTAINER))}
    verboten = [a["password"], b["password"], base64.b64encode(a["password"].encode()).decode(),
                base64.b64encode(b["password"].encode()).decode(), *tokens_gesehen]
    for name, text in logs.items():
        check(f"kein Test-Passwort und kein Token im Log: {name}", not any(w in text for w in verboten))
    check("kein Chiffretext im Log des Zugangsdienstes", "vault:v1:" not in logs["Zugangsdienst"])
    alarme = [n for n in ("lockvogel", "ablehnung-fachsystem", "neustart") if f"ALARM {n}" in logs["Zugangsdienst"]]
    check("Alarme lockvogel, ablehnung-fachsystem, neustart im Log", len(alarme) == 3, ", ".join(alarme))

    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
