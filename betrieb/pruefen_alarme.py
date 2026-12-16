#!/usr/bin/env python3
"""Alarm-Wache prüfen. Teil A mit Attrappen (ohne Docker), Teil B lokal mit dem echten Zugangsdienst und OpenBao.

A. Je Auslöser genau ein Alarm; Drosselung (20 gleiche in 1 min → eine Meldung, später „19 weitere“); Datei 0600;
   keine Inhalte aus Logzeilen; Syslog-Ziel (UDP-Empfänger als Attrappe); VM-Teil mit Attrappen: SSH, sudo,
   verworfenes Paket, neuer Container, docker exec, Image-Pull, fremdes Image, ptrace.
B. (``--echt``, braucht ``ZIEL=dienst openbao/haekchen_einrichten.sh``) Wache starten, dann auslösen: Lockvogel-Abruf,
   Neustart des Dienstes, Entschlüsseln mit Admin-Token (ohne Keycloak-Login). Erwartet je eine Meldung, dazu
   ``mehr-entschluesselungen`` (ein Entschlüsseln ohne Abruf). Nichts davon läuft auf der VM.

Aufruf: ``python3 betrieb/pruefen_alarme.py`` (nur A) bzw. ``python3 betrieb/pruefen_alarme.py --echt`` (A und B).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(pfad: Path):
    spec = importlib.util.spec_from_file_location(pfad.stem, pfad)
    modul = importlib.util.module_from_spec(spec)
    sys.modules[pfad.stem] = modul                                  # dataclasses braucht den Eintrag
    spec.loader.exec_module(modul)
    return modul


wache = load(HERE / "alarm_wache.py")
ERGEBNISSE: list[bool] = []


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def namen(alarme) -> list[str]:
    return [a.name for a in alarme]


def ereignis(typ: str, aktion: str, name: str = "zugang") -> dict:
    return {"Type": typ, "Action": aktion, "Actor": {"Attributes": {"name": name}}}


def audit_zeile(schluessel: str, rolle: str | None = "zugang", policies=("zugang-decrypt",)) -> dict:
    auth = {"policies": list(policies), "metadata": {"role": rolle} if rolle else {}}
    return {"type": "response", "auth": auth, "request": {"path": f"transit/decrypt/{schluessel}"}}


def teil_a() -> None:
    # Docker-Ereignisse
    check("OpenBao unhealthy → openbao",
          namen(wache.docker_ereignis(ereignis("container", "health_status: unhealthy", "hka-openbao"), vm=False))
          == ["openbao"])
    check("Start des Dienstes → neustart",
          namen(wache.docker_ereignis(ereignis("container", "start"), vm=False)) == ["neustart"])
    check("lokal: neuer Container, exec, pull → nichts",
          not any(wache.docker_ereignis(ereignis(t, a, "x"), vm=False)
                  for t, a in (("container", "create"), ("container", "exec_start: sh -c geheim"), ("image", "pull"))))
    exec_alarm = wache.docker_ereignis(ereignis("container", "exec_start: sh -c 'echo geheim'"), vm=True)
    check("VM: docker exec → docker-exec, ohne Befehl", namen(exec_alarm) == ["docker-exec"]
          and "geheim" not in exec_alarm[0].zeile())
    check("VM: neuer Container → neuer-container",
          namen(wache.docker_ereignis(ereignis("container", "create", "fremd"), vm=True)) == ["neuer-container"])
    check("VM: Image geholt → image-pull",
          namen(wache.docker_ereignis(ereignis("image", "pull", "x"), vm=True)) == ["image-pull"])

    # Zeilen der Dienste
    zeile = "ALARM lockvogel dienst=zugang person=1a2b3c4d passwort=geheim token=eyJ"
    alarme = wache.dienst_zeile("zugang", zeile)
    check("Dienst-Zeile ALARM lockvogel → lockvogel", namen(alarme) == ["lockvogel"])
    check("aus der Dienst-Zeile nur dienst und person", alarme[0].zeile() == "ALARM lockvogel dienst=zugang person=1a2b3c4d")
    check("andere Zeilen → nichts", not wache.dienst_zeile("zugang", "zugang: daten 200"))

    # Audit-Log
    audit = wache.Audit(viele_personen=3)
    check("Entschlüsseln nach JWT-Anmeldung (Rolle zugang) → kein Alarm", not audit.zeile(audit_zeile("p-a"), 1000))
    check("Entschlüsseln mit Root-Token → entschluesseln-ohne-login",
          namen(audit.zeile(audit_zeile("p-b", rolle=None, policies=("root",)), 1000)) == ["entschluesseln-ohne-login"])
    check("fremde Rolle → entschluesseln-ohne-login",
          namen(audit.zeile(audit_zeile("p-c", rolle="andere"), 1000)) == ["entschluesseln-ohne-login"])
    check("4 verschiedene Schlüssel bei Grenze 3 → viele-personen",
          "viele-personen" in namen(audit.zeile(audit_zeile("p-d"), 1001)))
    abgleich = wache.Audit()
    abgleich.zeile(audit_zeile("p-a"), 2000)
    abgleich.abruf(2001)
    check("1 Entschlüsseln, 1 Abruf → kein Alarm", not abgleich.abgleich(2000 + wache.VERZUG + 1))
    abgleich.zeile(audit_zeile("p-a"), 2010)
    check("Abruf-Zeile darf bis 30 s nach dem Entschlüsseln kommen", not abgleich.abgleich(2015))
    check("2 Entschlüsseln, 1 Abruf → mehr-entschluesselungen",
          namen(abgleich.abgleich(2010 + wache.VERZUG + 1)) == ["mehr-entschluesselungen"])
    check("Antworten mit Fehler zählen nicht", not wache.Audit().zeile({**audit_zeile("p-a", None), "error": "x"}, 1))

    # Journal (VM)
    check("SSH-Anmeldung → ssh-anmeldung", namen(wache.journal_eintrag(
        {"SYSLOG_IDENTIFIER": "sshd-session", "MESSAGE": "Accepted publickey for nutzer from 192.0.2.1"}))
        == ["ssh-anmeldung"])
    sudo = wache.journal_eintrag({"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "nutzer : TTY=pts/0 ; COMMAND=/bin/cat x"})
    check("sudo → sudo, ohne Benutzer und Befehl", namen(sudo) == ["sudo"] and "nutzer" not in sudo[0].zeile())
    check("verworfenes Paket → ausgang-verworfen", namen(wache.journal_eintrag(
        {"SYSLOG_IDENTIFIER": "kernel", "MESSAGE": "HKA-AUSGANG hka-local_bwsync-egress IN=br-x SRC=172.18.0.2"}))
        == ["ausgang-verworfen"])
    check("fehlgeschlagene SSH-Anmeldung allein → nichts", not wache.journal_eintrag(
        {"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for x"}))

    # Images und ptrace (VM)
    erlaubt = {"hka/adapter@sha256:" + "a" * 64, "sha256:" + "b" * 64}
    laufend = {"adapter": {"sha256:" + "c" * 64, "hka/adapter@sha256:" + "a" * 64}, "zugang": {"sha256:" + "b" * 64},
               "fremd": {"sha256:" + "d" * 64, "evil/x@sha256:" + "e" * 64}}
    check("Image mit Digest außerhalb der Erlaubt-Liste → image-fremd (nur dieser Container)",
          [a.zeile() for a in wache.images_pruefen(laufend, erlaubt)] == ["ALARM image-fremd dienst=fremd"])
    check("ptrace_scope 3 → kein Alarm; 0, 1, 2, unlesbar → ptrace-erlaubt",
          not wache.ptrace_pruefen("3\n") and all(namen(wache.ptrace_pruefen(w)) == ["ptrace-erlaubt"]
                                                  for w in ("0\n", "1\n", "2\n", None)))

    # Melder: Drosselung, Datei 0600, Syslog-Ziel
    with tempfile.TemporaryDirectory() as ordner:
        uhr = [5000.0]
        datei = Path(ordner) / "status" / "alarme.log"
        empfaenger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        empfaenger.bind(("127.0.0.1", 0))
        empfaenger.settimeout(2)
        ziel = wache.ziel_ausgabe(f"syslog+udp://127.0.0.1:{empfaenger.getsockname()[1]}")
        melder = wache.Melder([wache.datei_ausgabe(datei), ziel], uhr=lambda: uhr[0])
        for _ in range(20):
            melder.melden(wache.Alarm("lockvogel", "zugang", "person=1a2b3c4d"))
            uhr[0] += 3
            melder.tick()
        zeilen = datei.read_text().splitlines()
        check("20 gleiche Alarme in 1 min → eine Meldung", len(zeilen) == 1, str(len(zeilen)))
        uhr[0] += wache.SPERRE_SEKUNDEN
        melder.tick()
        zeilen = datei.read_text().splitlines()
        check("danach eine Zusammenfassung „19 weitere“", len(zeilen) == 2 and "19 weitere" in zeilen[1], zeilen[-1])
        check("Meldedatei 0600", stat.S_IMODE(datei.stat().st_mode) == 0o600, oct(datei.stat().st_mode))
        try:
            empfangen = empfaenger.recv(4096).decode()
        except TimeoutError:
            empfangen = ""
        check("Syslog-Ziel (Attrappe) bekommt die Meldung", "ALARM lockvogel dienst=zugang" in empfangen, empfangen)
        empfaenger.close()
    try:
        wache.ziel_ausgabe("mailto:betrieb@example.test")
        check("Mail-Ziel ist offen (abgelehnt)", False)
    except ValueError:
        check("Mail-Ziel ist offen (abgelehnt)", True)


def teil_b() -> None:
    openbao = HERE.parent / "openbao"
    admin = load(openbao / "bao_admin.py")
    testrealm = load(openbao / "testrealm.py")
    zugang = load(openbao / "pruefen_zugang.py")
    admin.unseal()
    with tempfile.TemporaryDirectory() as ordner:
        datei = Path(ordner) / "alarme.log"
        prozess = subprocess.Popen([sys.executable, str(HERE / "alarm_wache.py"), "--datei", str(datei)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "DISPLAY": ""})
        try:
            time.sleep(4)
            personen = json.loads(admin.read_secret(testrealm.PERSONEN_DATEI))
            a, b = personen["zugang-a"], personen["zugang-b"]
            zugang.fach("/steuerung", {"konten": {"zugang-a": a["password"]}, "ablehnen": [], "zaehler_leeren": True})
            sitzung = zugang.anmelden("zugang-a", a["password"])
            status, _ = zugang.daten(b["id"], zugang.zug(sitzung["access"]), ["mails"])     # Lockvogel
            check("Auslöser Lockvogel: 403", status == 403, str(status))
            subprocess.run(["docker", "restart", zugang.DIENST], capture_output=True, check=True)
            schluessel = "p-" + "0" * 31 + "f"                       # Testschlüssel, nie eine echte Person
            wert = base64.b64encode(secrets.token_bytes(8)).decode()
            with admin.admin_token() as token:
                ct = admin.bao_json("write", "-format=json", f"transit/encrypt/{schluessel}", f"plaintext={wert}",
                                    token=token)["data"]["ciphertext"]
                admin.bao_json("write", "-format=json", f"transit/decrypt/{schluessel}", f"ciphertext={ct}",
                               token=token)
                admin.bao("write", f"transit/keys/{schluessel}/config", "deletion_allowed=true", token=token)
                admin.bao("delete", f"transit/keys/{schluessel}", token=token)
            ende = time.time() + wache.VERZUG + 20
            erwartet = {"lockvogel", "neustart", "entschluesseln-ohne-login", "mehr-entschluesselungen",
                        "alarm-ziel-offen"}
            gefunden: set[str] = set()
            while time.time() < ende and not erwartet <= gefunden:
                time.sleep(2)
                text = datei.read_text() if datei.exists() else ""
                gefunden = {zeile.split()[2] for zeile in text.splitlines() if len(zeile.split()) > 2}
            for name in sorted(erwartet):
                check(f"echt: Meldung {name}", name in gefunden)
            text = datei.read_text() if datei.exists() else ""
            check("echt: keine Passwörter, Tokens oder Chiffretexte in den Meldungen",
                  not any(w in text for w in (a["password"], sitzung["access"], ct, wert)))
            check("echt: Meldedatei 0600", datei.exists() and stat.S_IMODE(datei.stat().st_mode) == 0o600)
        finally:
            prozess.terminate()
            prozess.wait(10)


def main() -> int:
    teil_a()
    if "--echt" in sys.argv:
        teil_b()
    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
