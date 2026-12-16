#!/usr/bin/env python3
"""Prüft die JWT-Anmeldung an OpenBao: Öffnen nur für die eigene Person. Aufruf: ``python3 openbao/pruefen_jwt.py``.

Voraussetzung: ``bao_admin.py init``, ``testrealm.py``, ``bao_admin.py jwt``. Dauert gut eine Minute (wartet, bis
Tokens abgelaufen sind). Zeigt keine Tokens und Passwörter. Testschlüssel der Personen bleiben (wie im Betrieb).

Keycloak-Tokens holt das Skript vom lokalen Keycloak (127.0.0.1:8180, Passwort-Grant der Testpersonen). Die
Aufrufe an OpenBao laufen in einem Wegwerf-Container im Netz ``hka-tresor`` (OpenBao hat keinen Port nach außen).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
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

KEYCLOAK = "http://127.0.0.1:8180/realms"
PYTHON_IMAGE = "dhi.io/python:3.14"
PLAINTEXT = {"zugang-a": "geheim-a", "zugang-b": "geheim-b"}

# Im Container: führt eine Liste von Aufrufen aus (Daten über stdin) und gibt Status und Antwort zurück.
PROBE = r'''
import json, sys, urllib.request, urllib.error
out = []
for c in json.load(sys.stdin):
    headers = {"Content-Type": "application/json"}
    if c.get("token"):
        headers["X-Vault-Token"] = c["token"]
    data = json.dumps(c["body"]).encode() if c.get("body") is not None else None
    req = urllib.request.Request("http://openbao:8200/v1/" + c["path"], data=data, method=c["method"], headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out.append({"status": r.status, "body": json.loads(r.read() or b"{}")})
    except urllib.error.HTTPError as e:
        out.append({"status": e.code, "body": {}})
print(json.dumps(out))
'''

fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info else ''}")
    if not ok:
        fehler.append(name)


def bao_calls(*calls: dict) -> list[dict]:
    """Aufrufe an OpenBao aus dem Netz hka-tresor; Tokens nur über stdin."""
    command = ["docker", "run", "--rm", "-i", "--network", "hka-tresor", "--read-only", "--cap-drop", "ALL",
               "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "python3", PYTHON_IMAGE, "-c", PROBE]
    result = subprocess.run(command, input=json.dumps(list(calls)), capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(f"Container-Aufruf fehlgeschlagen: {admin.fehlerzeile(result.stderr)}")
    return json.loads(result.stdout)


def call(method: str, path: str, token: str | None = None, body: dict | None = None) -> dict:
    return {"method": method, "path": path, "token": token, "body": body}


def keycloak_token(user: str, password: str, client: str = "zugang-test", realm: str = "zugang-test") -> str:
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": client, "username": user,
                                   "password": password, "scope": "openid"}).encode()
    with urllib.request.urlopen(f"{KEYCLOAK}/{realm}/protocol/openid-connect/token", data, timeout=10) as response:
        return json.load(response)["access_token"]


def tamper(jwt: str, bao_key: str) -> str:
    """Payload ändern (fremder bao_key), Signatur behalten."""
    header, payload, signature = jwt.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["bao_key"] = bao_key
    new = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{header}.{new}.{signature}"


def login(jwt: str) -> dict:
    return call("POST", "auth/jwt/login", body={"role": "zugang", "jwt": jwt})


def decrypt(token: str | None, key: str, ciphertext: str) -> dict:
    return call("POST", f"transit/decrypt/{key}", token=token, body={"ciphertext": ciphertext})


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def plaintext(response: dict) -> str:
    value = response["body"].get("data", {}).get("plaintext", "")
    return base64.b64decode(value).decode(errors="replace") if value else ""


def main() -> int:
    """Verschlüsselt wird mit einem Wegwerf-Token mit der Policy von Keycloak (Weg 3: Keycloak selbst hat kein langes
    Token mehr, sondern meldet sich je Übergabe per JWT an; das prüft ``pruefen_weg3.py``)."""
    admin.unseal()
    kc_token, accessor = admin.testtoken_erzeugen()
    try:
        return pruefen(kc_token)
    finally:
        admin.testtoken_widerrufen(accessor)


def pruefen(kc_token: str) -> int:
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b = personen["zugang-a"], personen["zugang-b"]

    jwt_a = keycloak_token("zugang-a", a["password"])
    jwt_a_kurz = keycloak_token("zugang-a", a["password"], client="zugang-kurz")
    jwt_a_ohne_aud = keycloak_token("zugang-a", a["password"], client="zugang-ohne-aud")
    jwt_a_fremd = keycloak_token("zugang-a", a["password"], realm="zugang-fremd")
    jwt_b = keycloak_token("zugang-b", b["password"])

    # Daten von A und B verschlüsseln (wie Keycloak beim Login: nur encrypt)
    enc = bao_calls(*(call("POST", f"transit/encrypt/{p['bao_key']}", kc_token, {"plaintext": b64(PLAINTEXT[n])})
                      for n, p in (("zugang-a", a), ("zugang-b", b))))
    check("A und B verschlüsselt (Keycloak-Token)", [r["status"] for r in enc] == [200, 200])
    ct_a, ct_b = (r["body"]["data"]["ciphertext"] for r in enc)

    # Anmeldungen: gültig, Lockvogel, abgelehnte Tokens
    logins = bao_calls(login(jwt_a), login(jwt_a), login(jwt_a), login(jwt_b), login(jwt_a_kurz),
                       login(jwt_a_ohne_aud), login(jwt_a_fremd), login(tamper(jwt_a, b["bao_key"])))
    t_a1, t_a2, t_a3, t_b = (r["body"].get("auth", {}).get("client_token") for r in logins[:4])
    check("A meldet sich mit eigenem Token an", logins[0]["status"] == 200 and bool(t_a1))
    check("Gegenprobe: Token mit 10 s Laufzeit geht vor Ablauf", logins[4]["status"] == 200)
    for name, response in (("falsche aud", logins[5]), ("falscher Issuer (gleicher Schlüssel)", logins[6]),
                           ("verändertes Token (bao_key von B)", logins[7])):
        check(f"{name} abgelehnt", response["status"] in (400, 403) and "auth" not in response["body"],
              str(response["status"]))

    r = bao_calls(decrypt(t_a1, a["bao_key"], ct_a), decrypt(t_a2, b["bao_key"], ct_b),
                  decrypt(t_b, b["bao_key"], ct_b), decrypt(kc_token, a["bao_key"], ct_a),
                  call("POST", "auth/token/renew-self", t_a3, {}), decrypt(t_a1, a["bao_key"], ct_a))
    check("A entschlüsselt eigene Daten", r[0]["status"] == 200 and plaintext(r[0]) == PLAINTEXT["zugang-a"])
    check("Lockvogel: A's Token öffnet B's Daten nicht", r[1]["status"] == 403, str(r[1]["status"]))
    check("Gegenprobe: B öffnet B's Daten", r[2]["status"] == 200 and plaintext(r[2]) == PLAINTEXT["zugang-b"])
    check("Keycloak-Token kann nicht entschlüsseln", r[3]["status"] == 403, str(r[3]["status"]))
    check("OpenBao-Token nicht verlängerbar (renew-self)", r[4]["status"] == 403, str(r[4]["status"]))
    check("OpenBao-Token nur einmal nutzbar", r[5]["status"] == 403, str(r[5]["status"]))

    # Eigenschaften des ausgestellten Tokens (Admin-Sicht)
    t_a4_login = bao_calls(login(jwt_a))[0]["body"]["auth"]
    t_a4, accessor, start = t_a4_login["client_token"], t_a4_login["accessor"], time.monotonic()
    with admin.admin_token() as token:
        data = admin.bao_json("token", "lookup", "-accessor", "-format=json", accessor, token=token)["data"]
    check("OpenBao-Token: nur zugang-decrypt, ≤ 60 s, 1 Nutzung",
          data["policies"] == ["zugang-decrypt"] and data["explicit_max_ttl"] == 60 and 0 < data["ttl"] <= 60
          and data["num_uses"] == 1, f"{data['policies']} ttl={data['ttl']} max={data['explicit_max_ttl']} "
                                      f"uses={data['num_uses']}")

    # Keycloak lässt keinen bao_key mit Platzhaltern zu (sonst hieße transit/decrypt/p-* „alle Schlüssel“)
    user = json.loads(testrealm.kcadm("get", f"users/{a['id']}", "-r", "zugang-test").stdout)
    user["attributes"]["bao_key"] = ["p-*"]
    bad = testrealm.kcadm("update", f"users/{a['id']}", "-r", "zugang-test", "-f", "-", stdin=json.dumps(user),
                          check=False)
    testrealm.subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                             capture_output=True, check=False)
    check("Keycloak lehnt bao_key 'p-*' ab", bad.returncode != 0)

    # Ablauf: OpenBao-Token nach 60 s tot, Keycloak-Token mit 10 s Laufzeit danach abgelehnt
    time.sleep(max(0.0, 62 - (time.monotonic() - start)))
    r = bao_calls(decrypt(t_a4, a["bao_key"], ct_a), login(jwt_a_kurz))
    check("OpenBao-Token nach 60 s tot (unbenutzt)", r[0]["status"] == 403, str(r[0]["status"]))
    check("abgelaufenes Keycloak-Token abgelehnt", r[1]["status"] in (400, 403) and "auth" not in r[1]["body"],
          str(r[1]["status"]))

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
