#!/usr/bin/env python3
"""Ziel-Filter und VM-Skript prüfen, ohne root und ohne die VM (Attrappen bzw. Testordner).

* ``ausgang_regeln.py``: Liste lesen (Platzhalter, falsche Ports und Hosts abgelehnt), Reihenfolge der Regeln
  (bestehende Verbindungen, eigenes Netz, erlaubte Ziele, Log, Verwerfen), andere Netze unberührt, Anwenden ohne root
  abgelehnt; Erzeugen gegen ein echtes lokales Netz (nur lesen).
* ``vm_haerten.sh`` mit ``ZIEL_WURZEL``: schreibt sysctl (ptrace_scope 3), systemd-Dienste, Timer, ``alarm.env``
  (0600, ``ALARM_ZIEL`` leer = OFFEN); ohne root und ohne ``ZIEL_WURZEL`` bricht es ab.
* ``alarm_wache.py --erlaubt-ausgeben``: Vorlage der Erlaubt-Liste aus den laufenden Images (nur lesen).

Aufruf: ``python3 betrieb/pruefen_betrieb.py``.
"""
from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ausgang_regeln", HERE / "ausgang_regeln.py")
ausgang = importlib.util.module_from_spec(spec)
sys.modules["ausgang_regeln"] = ausgang
spec.loader.exec_module(ausgang)
ERGEBNISSE: list[bool] = []


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def abgelehnt(text: str) -> bool:
    try:
        ausgang.lesen(text)
    except ausgang.Ungueltig:
        return True
    return False


def teil_ausgang() -> None:
    ziele = ausgang.lesen("# Kommentar\nnetz-a  ziel.example.test 443\nnetz-a 192.0.2.7 8443  # Rest\n\nnetz-b x.test 443\n")
    check("Liste lesen (Kommentare, Leerzeilen, IP und Name)", [(z.netz, z.host, z.port) for z in ziele]
          == [("netz-a", "ziel.example.test", 443), ("netz-a", "192.0.2.7", 8443), ("netz-b", "x.test", 443)])
    for name, text in (("Platzhalter", "zugang-raus <EWS_HOST> 443"), ("Port 0", "n h.test 0"),
                       ("Port zu groß", "n h.test 70000"), ("Host mit Pfad", "n h.test/x 443"),
                       ("zu wenig Felder", "n h.test"), ("Netz mit Leerzeichen-Trick", "n;rm h.test 443")):
        check(f"abgelehnt: {name}", abgelehnt(text))

    netze = {"netz-a": "172.30.0.0/16", "netz-b": "172.31.0.0/16"}
    ips = {"ziel.example.test": ["198.51.100.1", "198.51.100.2"], "192.0.2.7": ["192.0.2.7"], "x.test": ["203.0.113.9"]}
    befehle = ausgang.regeln(ziele, subnetz=netze.__getitem__, aufloeser=ips.__getitem__)
    text = [" ".join(b) for b in befehle]
    check("erst Kette leeren, dann bestehende Verbindungen", text[0] == f"-F {ausgang.KETTE}"
          and "RELATED,ESTABLISHED" in text[1])
    a = [t for t in text if "-s 172.30.0.0/16" in t]
    check("netz-a: eigenes Netz, 3 erlaubte Ziele, Log, Verwerfen – in dieser Reihenfolge",
          "-d 172.30.0.0/16 -j RETURN" in a[0] and sum("--dport" in t for t in a[1:4]) == 3
          and "-j LOG" in a[4] and a[5].endswith("-j DROP") and len(a) == 6, "\n".join(a))
    check("Ports und Adressen stimmen", "-d 192.0.2.7/32 -p tcp --dport 8443 -j RETURN" in " | ".join(a)
          and "-d 198.51.100.2/32 -p tcp --dport 443 -j RETURN" in " | ".join(a))
    check("am Ende RETURN: andere Netze unberührt", text[-1] == f"-A {ausgang.KETTE} -j RETURN"
          and not any("DROP" in t and "172.30" not in t and "172.31" not in t for t in text))
    if os.geteuid() != 0:
        try:
            ausgang.anwenden(befehle)
            check("Anwenden ohne root abgelehnt", False)
        except PermissionError:
            check("Anwenden ohne root abgelehnt", True)
    with tempfile.NamedTemporaryFile("w", suffix=".conf") as datei:
        datei.write("zugang-intern 192.0.2.10 443\n")
        datei.flush()
        lauf = subprocess.run([sys.executable, str(HERE / "ausgang_regeln.py"), datei.name], capture_output=True,
                              text=True)
        check("Erzeugen gegen ein echtes lokales Netz (zugang-intern, nur lesen)", lauf.returncode == 0
              and "-d 192.0.2.10/32 -p tcp --dport 443 -j RETURN" in lauf.stdout and "-j DROP" in lauf.stdout,
              lauf.stderr.strip())


def teil_vm() -> None:
    skript = HERE / "vm_haerten.sh"
    ohne = subprocess.run(["bash", str(skript)], capture_output=True, text=True, env={**os.environ, "ZIEL_WURZEL": ""})
    check("vm_haerten.sh ohne root und ohne ZIEL_WURZEL bricht ab", os.geteuid() == 0 or ohne.returncode != 0)
    with tempfile.TemporaryDirectory() as wurzel:
        lauf = subprocess.run(["bash", str(skript)], capture_output=True, text=True,
                              env={**os.environ, "ZIEL_WURZEL": wurzel})
        check("vm_haerten.sh im Testordner", lauf.returncode == 0, lauf.stderr.strip())
        w = Path(wurzel)
        sysctl = (w / "etc/sysctl.d/90-hka-ptrace.conf").read_text() if lauf.returncode == 0 else ""
        check("ptrace verboten (kernel.yama.ptrace_scope = 3)", "kernel.yama.ptrace_scope = 3" in sysctl)
        dienst = w / "etc/systemd/system/hka-alarm-wache.service"
        text = dienst.read_text() if dienst.exists() else ""
        check("Dienst hka-alarm-wache: --vm, Erlaubt-Liste, eigener Benutzer, EnvironmentFile",
              "--vm --erlaubt /etc/hka/erlaubte-images.txt" in text and "User=hka-wache" in text
              and "EnvironmentFile=/etc/hka/alarm.env" in text)
        check("Ziel-Filter als Dienst und Timer", (w / "etc/systemd/system/hka-ausgang.service").exists()
              and "OnUnitActiveSec=15min" in (w / "etc/systemd/system/hka-ausgang.timer").read_text())
        env = w / "etc/hka/alarm.env"
        check("alarm.env 0600, ALARM_ZIEL leer (OFFEN)", env.exists() and stat.S_IMODE(env.stat().st_mode) == 0o600
              and "ALARM_ZIEL=\n" in env.read_text())
        check("Skripte kopiert", (w / "opt/hka/betrieb/alarm_wache.py").exists()
              and (w / "opt/hka/betrieb/ausgang_regeln.py").exists())
        if subprocess.run(["which", "systemd-analyze"], capture_output=True).returncode == 0:
            pruefung = subprocess.run(["systemd-analyze", "verify", "--man=no", str(w / "etc/systemd/system/hka-ausgang.timer")],
                                      capture_output=True, text=True)
            check("Timer-Datei gültig (systemd-analyze)", "Unknown" not in pruefung.stderr
                  and "rror" not in pruefung.stderr, pruefung.stderr.strip()[:200])


def teil_erlaubt() -> None:
    lauf = subprocess.run([sys.executable, str(HERE / "alarm_wache.py"), "--erlaubt-ausgeben"], capture_output=True,
                          text=True, timeout=60)
    zeilen = [z for z in lauf.stdout.splitlines() if z and not z.startswith("#")]
    check("Vorlage der Erlaubt-Liste aus laufenden Images", lauf.returncode == 0 and zeilen
          and all("sha256:" in z for z in zeilen), lauf.stderr.strip()[:200])


def main() -> int:
    teil_ausgang()
    teil_vm()
    teil_erlaubt()
    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
