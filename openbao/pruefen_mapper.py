#!/usr/bin/env python3
"""Prüft den Mapper ``hka-bao-key`` aus ``keycloak/erweiterung``. Aufruf: ``python3 openbao/pruefen_mapper.py``.

Voraussetzung: ``bauen.sh``, ``einspielen.sh``, ``testrealm.py``. Zeigt keine Tokens und Passwörter.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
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

fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info else ''}")
    if not ok:
        fehler.append(name)


def tokens(user: str, password: str, client: str = "zugang-test", realm: str = "zugang-test") -> dict:
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": client, "username": user,
                                   "password": password, "scope": "openid"}).encode()
    with urllib.request.urlopen(f"{KEYCLOAK}/{realm}/protocol/openid-connect/token", data, timeout=10) as response:
        return json.load(response)


def claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def expected(sub: str) -> str:
    return "p-" + hashlib.sha256(sub.encode()).hexdigest()[:32]


def set_attribute(user_id: str, value: str) -> None:
    user = json.loads(testrealm.kcadm("get", f"users/{user_id}", "-r", "zugang-test").stdout)
    user.setdefault("attributes", {})["bao_key"] = [value]
    testrealm.kcadm("update", f"users/{user_id}", "-r", "zugang-test", "-f", "-", stdin=json.dumps(user))


def main() -> int:
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a, b = personen["zugang-a"], personen["zugang-b"]

    response = tokens("zugang-a", a["password"])
    access, id_token = claims(response["access_token"]), claims(response["id_token"])
    check("bao_key im Access-Token = p- + sha256(sub)[:32]",
          access.get("bao_key") == expected(access["sub"]) == a["bao_key"])
    check("bao_key nicht im ID-Token", "bao_key" not in id_token)
    access_b = claims(tokens("zugang-b", b["password"])["access_token"])
    check("B bekommt seinen eigenen bao_key", access_b.get("bao_key") == expected(access_b["sub"]) != a["bao_key"])
    ohne = claims(tokens("zugang-a", a["password"], client="zugang-ohne-aud")["access_token"])
    check("ohne aud=zugang kein bao_key (gleicher Mapper am Client)", "bao_key" not in ohne,
          f"aud={ohne.get('aud')}")

    # Gegenprobe Attribut: A bekommt B's Schlüssel als Attribut, das Token bleibt gleich
    try:
        set_attribute(a["id"], b["bao_key"])
        after = claims(tokens("zugang-a", a["password"])["access_token"])
        check("Attribut bao_key ändert nichts am Token", after.get("bao_key") == a["bao_key"])
    finally:
        set_attribute(a["id"], a["bao_key"])

    # Mapper nur in den Test-Realms; Realm hka nur gelesen
    for realm, should in (("zugang-test", True), ("zugang-fremd", True), ("hka", False)):
        clients = json.loads(testrealm.kcadm("get", "clients", "-r", realm, "--fields",
                                             "clientId,protocolMappers(protocolMapper,config)").stdout)
        used = [c["clientId"] for c in clients
                if any(m.get("protocolMapper") == "hka-bao-key" for m in c.get("protocolMappers") or [])]
        attribute = [c["clientId"] for c in clients
                     if any(m.get("config", {}).get("user.attribute") == "bao_key"
                            for m in c.get("protocolMappers") or [])]
        check(f"Realm {realm}: Mapper {'benutzt' if should else 'nicht benutzt'}, kein Attribut-Mapper",
              bool(used) == should and not attribute, ",".join(used) or "-")
    subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                   capture_output=True, check=False)

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
