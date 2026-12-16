#!/usr/bin/env python3
"""Prüft Weg 3: Keycloak meldet sich je Übergabe mit eigenem kurzem JWT bei OpenBao an (Rolle ``keycloak``).

1. Rolle ``keycloak``: feste ``aud`` und ``sub``, nur Policy ``keycloak-encrypt`` (``transit/encrypt/p-*``), Token
   einmal nutzbar, höchstens 60 s.
2. Kein langes Token mehr: keine Token-Datei im Keycloak-Container und auf dem Host.
3. Anmeldung (Modus automatisch) → Keycloak meldet sich per JWT an (Audit: ``auth/jwt/login`` mit Policy
   ``keycloak-encrypt``), verschlüsselt, liefert ab; die Person bekommt ihre Mails. Keine Warnung im Keycloak-Log.
4. Ein Token einer Person (aud ``zugang``) kommt an der Rolle ``keycloak`` nicht vorbei.
Aufruf: ``python3 openbao/pruefen_weg3.py``. Zeigt keine Passwörter, Tokens oder Chiffretexte.
"""
from __future__ import annotations

import datetime
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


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
jwt_pruefung = load("pruefen_jwt")
audit = load("pruefen_audit")
automatisch = load("pruefen_automatisch")
fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info and not ok else ''}")
    if not ok:
        fehler.append(name)


def jwt_anmeldungen(zeilen: list[str]) -> list[list[str]]:
    """Policies der Antworten auf ``auth/jwt/login`` im Audit-Log (Policies stehen im Klartext, alles andere HMAC)."""
    ergebnis = []
    for zeile in zeilen:
        try:
            eintrag = json.loads(zeile)
        except ValueError:
            continue
        if eintrag.get("type") == "response" and eintrag.get("request", {}).get("path") == "auth/jwt/login":
            ergebnis.append(eintrag.get("auth", {}).get("policies") or [])
    return ergebnis


def main() -> int:
    admin.unseal()
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a = personen["zugang-a"]

    # 1. Rolle keycloak
    with admin.admin_token() as token:
        rolle = admin.bao_json("read", "-format=json", "auth/jwt/role/keycloak", token=token)["data"]
    check("Rolle keycloak: aud openbao-keycloak, sub hka-zugang-keycloak",
          rolle.get("bound_audiences") == ["openbao-keycloak"] and rolle.get("bound_subject") == "hka-zugang-keycloak")
    check("Rolle keycloak: nur Policy keycloak-encrypt, ohne default",
          rolle.get("token_policies") == ["keycloak-encrypt"] and rolle.get("token_no_default_policy") is True)
    check("Rolle keycloak: Token einmal nutzbar, höchstens 60 s",
          rolle.get("token_num_uses") == 1 and rolle.get("token_explicit_max_ttl") == 60)

    # 2. Kein langes Token mehr
    datei = subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "test", "-e", "/opt/keycloak/data/zugang"],
                           capture_output=True, check=False)
    check("keine Token-Datei im Keycloak-Container", datei.returncode != 0)
    check("keine Token-Datei auf dem Host", not admin.KEYCLOAK_TOKEN.exists() and not admin.KEYCLOAK_ACCESSOR.exists())

    # 3. Anmeldung → JWT-Anmeldung von Keycloak bei OpenBao → abliefern → Daten
    zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"]}, "ablehnen": [], "zaehler_leeren": True})
    vorher_modus = testrealm.modus_lesen()
    testrealm.modus_setzen("zugang-test", "automatisch")
    seit = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    vorher = len(audit.audit_zeilen())
    try:
        sa = automatisch.haekchen_frei("zugang-a", a["password"])
    finally:
        testrealm.modus_setzen("zugang-test", vorher_modus)
        subprocess.run(["docker", "exec", testrealm.KEYCLOAK, "rm", "-f", testrealm.KCADM_CONFIG],
                       capture_output=True, check=False)
    check("Anmeldung: genau eine Übergabe", automatisch.warten(seit, "abliefern", 1) == 1)
    time.sleep(1)
    anmeldungen = jwt_anmeldungen(audit.audit_zeilen()[vorher:])
    check("Keycloak meldete sich per JWT an (Policy keycloak-encrypt)", ["keycloak-encrypt"] in anmeldungen,
          f"{len(anmeldungen)} Anmeldungen")
    status, body = zugang.daten(a["id"], zugang.zug(sa["access"]), ["mails"])
    check("A bekommt seine Mails", status == 200 and "mails" in body.get("daten", {}), str(status))
    log = haekchen.logs(testrealm.KEYCLOAK, seit)
    check("keine Zugang-Warnung im Keycloak-Log", not re.search(r"Zugang: ", log))

    # 4. Rollen sind getrennt
    person = jwt_pruefung.keycloak_token("zugang-a", a["password"])
    r = jwt_pruefung.bao_calls(jwt_pruefung.call("POST", "auth/jwt/login", body={"role": "keycloak", "jwt": person}))
    check("Token einer Person an Rolle keycloak → abgelehnt", r[0]["status"] in (400, 403)
          and "auth" not in r[0]["body"], str(r[0]["status"]))

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
