"""OpenBao-Audit prüfen (Branch zugang-lokal): an, nur HMAC-Werte, nicht über die API änderbar.

1. Audit-Gerät ``datei/`` ist an (``sys/audit``), Typ ``file``, ``log_raw`` aus. Fehlt es → rot.
2. Ein weiteres Audit-Gerät über die API (auch mit Admin-Token, z. B. mit ``log_raw=true``) lehnt OpenBao ab.
3. Ein ganzer Ablauf (Häkchen → abliefern → daten) steht im Audit-Log (``transit/encrypt``, ``auth/jwt/login``,
   ``transit/decrypt``), aber ohne Test-Passwort (auch nicht Base64), ohne Chiffretext, ohne Keycloak-Token oder
   ``zug``; jedes ``client_token`` und jeder Datenwert ist ``hmac-sha256:…``.

Voraussetzung: ``ZIEL=dienst openbao/haekchen_einrichten.sh``. Liest das Audit-Log mit ``docker exec`` (es enthält nur
Hashes) und zeigt nichts davon an. Aufruf: ``python3 openbao/pruefen_audit.py``.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
AUDIT_LOG = "/openbao/logs/audit.log"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")
testrealm = load("testrealm")
zugang = load("pruefen_zugang")
ERGEBNISSE: list[bool] = []


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def audit_zeilen() -> list[str]:
    result = subprocess.run(["docker", "exec", admin.CONTAINER, "cat", AUDIT_LOG], capture_output=True, text=True)
    return result.stdout.splitlines() if result.returncode == 0 else []


def werte(objekt, schluessel: str = "") -> list[tuple[str, object]]:
    """Alle Blatt-Werte (Pfad, Wert) eines JSON-Objekts."""
    if isinstance(objekt, dict):
        return [w for k, v in objekt.items() for w in werte(v, f"{schluessel}.{k}" if schluessel else k)]
    if isinstance(objekt, list):
        return [w for v in objekt for w in werte(v, schluessel)]
    return [(schluessel, objekt)]


def main() -> int:
    admin.unseal()
    with admin.admin_token() as token:
        geraete = admin.bao_json("audit", "list", "-format=json", token=token)
        api = admin.bao("audit", "enable", "-path=roh", "file", "file_path=/openbao/logs/roh.log", "log_raw=true",
                        token=token)
    datei = geraete.get("datei/", {})
    check("Audit-Gerät datei/ ist an (Typ file)", datei.get("type") == "file", ", ".join(geraete))
    check("log_raw ist aus", datei.get("options", {}).get("log_raw") == "false", str(datei.get("options")))
    check("nur dieses eine Audit-Gerät", set(geraete) == {"datei/"}, ", ".join(geraete))
    check("weiteres Audit-Gerät über die API (log_raw=true) abgelehnt", api.returncode != 0)

    vorher = len(audit_zeilen())
    personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
    a = personen["zugang-a"]
    zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"]}, "ablehnen": [], "zaehler_leeren": True})
    sitzung = zugang.anmelden("zugang-a", a["password"])
    z = zugang.zug(sitzung["access"])
    status, _ = zugang.daten(a["id"], z, ["mails"])
    check("Ablauf Häkchen → abliefern → daten geht", status == 200, str(status))

    neu = audit_zeilen()[vorher:]
    eintraege = [json.loads(zeile) for zeile in neu if zeile.strip()]
    pfade = {e.get("request", {}).get("path", "") for e in eintraege}
    check("Audit-Log hat neue Einträge", len(eintraege) > 0, str(len(eintraege)))
    for name, praefix in (("Verschlüsseln (Keycloak)", f"transit/encrypt/{a['bao_key']}"),
                          ("JWT-Anmeldung (Zugangsdienst)", "auth/jwt/login"),
                          ("Entschlüsseln (Zugangsdienst)", f"transit/decrypt/{a['bao_key']}")):
        check(f"im Audit-Log: {name}", praefix in pfade)

    text = "\n".join(neu)
    verboten = [a["password"], base64.b64encode(a["password"].encode()).decode(), sitzung["access"],
                sitzung["refresh"], z]
    check("kein Test-Passwort (auch nicht Base64), kein Token, kein zug im Audit-Log",
          not any(w in text for w in verboten))
    check("kein Chiffretext im Audit-Log", "vault:v1:" not in text)
    offen = sorted({pfad for e in eintraege for pfad, wert in werte(e)
                    if (pfad.endswith("client_token") or pfad in ("auth.accessor", "response.auth.accessor")
                        or pfad.startswith(("request.data.", "response.data.")))
                    and isinstance(wert, str) and wert and not wert.startswith("hmac-sha256:")})
    check("Tokens und Datenwerte nur als hmac-sha256", not offen, ", ".join(offen))

    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
