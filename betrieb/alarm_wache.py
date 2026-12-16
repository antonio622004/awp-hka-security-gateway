#!/usr/bin/env python3
"""Alarm-Wache (Bauplan §7a): sammelt Alarme, meldet je Name höchstens einmal in 15 min, danach „N weitere“.

Nur Standardbibliothek, läuft außerhalb der Container als Benutzer mit Docker-Recht, nur lesend. Quellen:

* **lokal und VM**
  - ``docker events`` (Container): ``unhealthy`` (OpenBao: ``openbao``, sonst ``ungesund``), Start eines
    überwachten Containers → ``neustart``.
  - ``docker logs -f`` der Dienste: jede Zeile ``ALARM <name> …`` (Zugangsdienst, später Adapter); dazu zählt die
    Wache, wie oft der Zugangsdienst entschlüsseln wollte (Zeile ``zugang: entschluesseln``, ohne Inhalt).
  - OpenBao-Audit-Log (nur HMAC-Werte): Entschlüsseln ohne JWT-Anmeldung der Rolle ``zugang``
    → ``entschluesseln-ohne-login``; mehr Entschlüsselungen als Wünsche des Zugangsdienstes in 10 min
    → ``mehr-entschluesselungen``; mehr als ``--viele-personen`` verschiedene Schlüssel in 10 min
    → ``viele-personen``. Gezählt wird außerhalb des Zugangsdienstes: Ein übernommener Dienst kann das Audit-Log nicht
    fälschen. Grenze: Seine eigenen Logzeilen könnte er fälschen (mehr Wünsche vortäuschen).
* **nur VM** (``--vm``)
  - ``docker events``: neuer Container (``neuer-container``), ``docker exec`` (``docker-exec``), Image geholt
    (``image-pull``).
  - ``journalctl -f``: SSH-Anmeldung (``ssh-anmeldung``), ``sudo`` (``sudo``), verworfenes Paket des Ziel-Filters
    (``ausgang-verworfen``, ``ausgang_regeln.py``).
  - alle 60 s: laufendes Image mit Digest außerhalb der Erlaubt-Liste (``image-fremd``), ``ptrace`` erlaubt
    (``ptrace-erlaubt``, ``kernel.yama.ptrace_scope`` < 3).

Meldungen: Zeile in ``~/.local/state/hka-alarme.log`` (0600), Desktop-Hinweis (``notify-send``, falls da) und an
``ALARM_ZIEL`` außerhalb der VM. **OFFEN:** das Ziel (``<ALARM_ZIEL>``, z. B. ``syslog+udp://<host>:514`` oder Mail über
das Relay der Hochschule) mit der IT klären. Heute geht nur ``syslog+udp://host:port``; ohne Ziel meldet die Wache das
einmal beim Start.

Meldungen enthalten nur Name, Dienst und feste Angaben (Container-Name, gekürzter Hash); nie Passwort, Token,
Chiffretext, Befehlszeilen, Benutzernamen oder Adressen. Aufruf:

    python3 betrieb/alarm_wache.py [--vm] [--erlaubt /etc/hka/erlaubte-images.txt]
    python3 betrieb/alarm_wache.py --erlaubt-ausgeben       # Vorlage für die Erlaubt-Liste
"""
from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SPERRE_SEKUNDEN = 900
FENSTER = 600
VERZUG = 30                                      # Audit-Zeile und Logzeile des Dienstes kommen nicht gleichzeitig an
OPENBAO = "hka-openbao"
DIENSTE = ("zugang",)                            # Container mit Zeilen „ALARM …“
UEBERWACHT = ("zugang", OPENBAO, "hka-local-keycloak-1", "hka-local-adapter-1", "zugang-fach-sim")
AUDIT_LOG = "/openbao/logs/audit.log"
_NAME = re.compile(r"[a-z0-9-]{1,40}")
_FELD = re.compile(r"(dienst|person)=([a-z0-9-]{1,20})")


@dataclass(frozen=True)
class Alarm:
    name: str
    dienst: str
    angabe: str = ""

    def zeile(self) -> str:
        return f"ALARM {self.name} dienst={self.dienst}" + (f" {self.angabe}" if self.angabe else "")


# ── Auswerten (ohne Seiteneffekte, testbar mit Attrappen) ────────────────────────────────────────────────────────────

def _container(name: object) -> str:
    """Container-Namen nur in harmloser Form weitergeben."""
    return name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name) else "?"


def docker_ereignis(ereignis: dict, *, vm: bool, ueberwacht: Iterable[str] = UEBERWACHT) -> list[Alarm]:
    typ, aktion = ereignis.get("Type"), str(ereignis.get("Action", ""))
    name = _container((ereignis.get("Actor") or {}).get("Attributes", {}).get("name"))
    if typ == "container":
        if aktion == "health_status: unhealthy":
            return [Alarm("openbao" if name == OPENBAO else "ungesund", name)]
        if aktion == "start" and name in ueberwacht:
            return [Alarm("neustart", name)]
        if vm and aktion == "create":
            return [Alarm("neuer-container", name)]
        if vm and aktion.startswith("exec_start"):             # Befehl steht hinter dem Doppelpunkt: nie weitergeben
            return [Alarm("docker-exec", name)]
    if typ == "image" and vm and aktion == "pull":
        return [Alarm("image-pull", "docker")]
    return []


def dienst_zeile(container: str, zeile: str) -> list[Alarm]:
    """Zeile ``ALARM <name> dienst=… person=…`` eines Dienstes; alles andere aus der Zeile fällt weg."""
    teile = zeile.strip().split()
    if len(teile) < 2 or teile[0] != "ALARM" or not _NAME.fullmatch(teile[1]):
        return []
    felder = dict(_FELD.findall(" ".join(teile[2:])))
    angabe = f"person={felder['person']}" if "person" in felder else ""
    return [Alarm(teile[1], felder.get("dienst", _container(container)), angabe)]


def journal_eintrag(eintrag: dict) -> list[Alarm]:
    kennung, text = str(eintrag.get("SYSLOG_IDENTIFIER", "")), str(eintrag.get("MESSAGE", ""))
    if kennung in ("sshd", "sshd-session") and text.startswith("Accepted "):
        return [Alarm("ssh-anmeldung", "vm")]
    if kennung == "sudo" and "COMMAND=" in text:
        return [Alarm("sudo", "vm")]
    if kennung == "kernel" and "HKA-AUSGANG " in text:
        netz = re.search(r"HKA-AUSGANG (\S+) ", text)
        return [Alarm("ausgang-verworfen", _container(netz.group(1)) if netz else "?")]
    return []


def images_pruefen(laufend: dict[str, set[str]], erlaubt: set[str]) -> list[Alarm]:
    """``laufend``: Container → Digests seines Images (RepoDigests ``name@sha256:…`` und Image-ID ``sha256:…``)."""
    return [Alarm("image-fremd", _container(name)) for name, digests in sorted(laufend.items())
            if not digests & erlaubt]


def ptrace_pruefen(wert: str | None) -> list[Alarm]:
    return [] if (wert or "").strip() == "3" else [Alarm("ptrace-erlaubt", "vm")]


@dataclass
class Audit:
    """Wertet das OpenBao-Audit-Log aus und gleicht Entschlüsselungen mit den Abrufen beim Zugangsdienst ab."""

    viele_personen: int = 50
    entschluesselt: deque = field(default_factory=deque)       # (zeit, schlüssel)
    abrufe: deque = field(default_factory=deque)               # zeit
    _gemeldet_bis: float = 0.0

    def zeile(self, eintrag: dict, jetzt: float) -> list[Alarm]:
        if eintrag.get("type") != "response" or eintrag.get("error"):
            return []
        pfad = str((eintrag.get("request") or {}).get("path", ""))
        if not pfad.startswith("transit/decrypt/"):
            return []
        auth = eintrag.get("auth") or {}
        alarme = []
        if (auth.get("metadata") or {}).get("role") != "zugang" or auth.get("policies") != ["zugang-decrypt"]:
            alarme.append(Alarm("entschluesseln-ohne-login", "openbao"))
        self.entschluesselt.append((jetzt, pfad.removeprefix("transit/decrypt/")))
        self._kuerzen(jetzt)
        if len({schluessel for _, schluessel in self.entschluesselt}) > self.viele_personen:
            alarme.append(Alarm("viele-personen", "openbao"))
        return alarme

    def abruf(self, jetzt: float) -> None:
        self.abrufe.append(jetzt)
        self._kuerzen(jetzt)

    def abgleich(self, jetzt: float) -> list[Alarm]:
        """Entschlüsselungen (älter als ``VERZUG``) in 10 min gegen Abrufe in 10 min + ``VERZUG``."""
        self._kuerzen(jetzt)
        alt = sum(1 for zeit, _ in self.entschluesselt if zeit <= jetzt - VERZUG)
        if alt > len(self.abrufe) and jetzt >= self._gemeldet_bis:
            self._gemeldet_bis = jetzt + FENSTER
            return [Alarm("mehr-entschluesselungen", "openbao")]
        return []

    def _kuerzen(self, jetzt: float) -> None:
        while self.entschluesselt and self.entschluesselt[0][0] < jetzt - FENSTER - VERZUG:
            self.entschluesselt.popleft()
        while self.abrufe and self.abrufe[0] < jetzt - FENSTER - VERZUG:
            self.abrufe.popleft()


# ── Melden ───────────────────────────────────────────────────────────────────────────────────────────────────────────

class Melder:
    """Je Alarmname höchstens eine Meldung in ``SPERRE_SEKUNDEN``; danach eine Zusammenfassung „N weitere“."""

    def __init__(self, ausgaben: list[Callable[[str], None]], uhr: Callable[[], float] = time.time) -> None:
        self._ausgaben, self._uhr = ausgaben, uhr
        self._bis: dict[str, float] = {}
        self._weitere: dict[str, int] = {}

    def melden(self, alarm: Alarm) -> None:
        jetzt = self._uhr()
        if jetzt < self._bis.get(alarm.name, 0):
            self._weitere[alarm.name] = self._weitere.get(alarm.name, 0) + 1
            return
        self._bis[alarm.name] = jetzt + SPERRE_SEKUNDEN
        self._senden(alarm.zeile())

    def tick(self) -> None:
        jetzt = self._uhr()
        for name, anzahl in list(self._weitere.items()):
            if jetzt >= self._bis.get(name, 0):
                del self._weitere[name]
                self._bis[name] = jetzt + SPERRE_SEKUNDEN
                self._senden(f"ALARM {name} {anzahl} weitere in {SPERRE_SEKUNDEN // 60} min")

    def _senden(self, text: str) -> None:
        zeile = f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {text}"
        for ausgabe in self._ausgaben:
            try:
                ausgabe(zeile)
            except Exception as fehler:  # noqa: BLE001 (eine ausgefallene Ausgabe darf die anderen nicht stoppen)
                print(f"alarm_wache: Ausgabe gescheitert ({type(fehler).__name__})", file=sys.stderr)


def datei_ausgabe(pfad: Path) -> Callable[[str], None]:
    pfad.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    def schreiben(zeile: str) -> None:
        deskriptor = os.open(pfad, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(deskriptor, "a", encoding="utf-8") as datei:
            datei.write(zeile + "\n")
    return schreiben


def desktop_ausgabe() -> Callable[[str], None] | None:
    programm = shutil.which("notify-send")
    if not programm or not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        return None
    return lambda zeile: subprocess.run([programm, "HKA-Alarm", zeile.split(" ", 1)[1]], check=False, timeout=5)


def ziel_ausgabe(ziel: str) -> Callable[[str], None]:
    """``syslog+udp://host:port`` (RFC 3164 über UDP). Andere Ziele (Mail) sind OFFEN."""
    teile = urlsplit(ziel)
    if teile.scheme != "syslog+udp" or not teile.hostname:
        raise ValueError("ALARM_ZIEL: nur syslog+udp://host:port (Mail ist offen)")
    handler = logging.handlers.SysLogHandler(address=(teile.hostname, teile.port or 514),
                                             facility=logging.handlers.SysLogHandler.LOG_AUTH)
    handler.ident = "hka-alarm: "
    logger = logging.Logger("hka-alarm")
    logger.addHandler(handler)
    return lambda zeile: logger.warning(zeile)


# ── Quellen (Unterprozesse, Zeilen in eine Warteschlange) ────────────────────────────────────────────────────────────

def _quelle(befehl: list[str], art: str, schlange: queue.Queue) -> None:
    while True:
        prozess = subprocess.Popen(befehl, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for zeile in prozess.stdout:
            schlange.put((art, zeile))
        prozess.wait()
        schlange.put(("ende", art))
        time.sleep(5)                                          # z. B. Container neu gestartet: wieder anhängen


def laufende_images() -> dict[str, set[str]]:
    ids = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, check=True).stdout.split()
    ergebnis = {}
    for container in ids:
        info = json.loads(subprocess.run(["docker", "inspect", container], capture_output=True, text=True,
                                         check=True).stdout)[0]
        image = json.loads(subprocess.run(["docker", "image", "inspect", info["Image"]], capture_output=True,
                                          text=True, check=True).stdout)[0]
        ergebnis[info["Name"].lstrip("/")] = {info["Image"], *image.get("RepoDigests", [])}
    return ergebnis


def erlaubt_lesen(pfad: Path) -> set[str]:
    return {zeile.split("#", 1)[0].strip() for zeile in pfad.read_text(encoding="utf-8").splitlines()} - {""}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vm", action="store_true", help="auch VM-Quellen (Docker-Ereignisse, Journal, Images)")
    parser.add_argument("--erlaubt", type=Path, help="Erlaubt-Liste der Image-Digests (nur mit --vm)")
    parser.add_argument("--datei", type=Path, default=Path.home() / ".local/state/hka-alarme.log")
    parser.add_argument("--viele-personen", type=int, default=50)
    parser.add_argument("--erlaubt-ausgeben", action="store_true",
                        help="Digests der laufenden Images ausgeben (Vorlage für die Erlaubt-Liste) und enden")
    args = parser.parse_args(argv)
    if args.erlaubt_ausgeben:
        for name, digests in sorted(laufende_images().items()):
            print(f"# {_container(name)}")
            print("\n".join(sorted(digests)))
        return 0

    ausgaben = [datei_ausgabe(args.datei)]
    if desktop := desktop_ausgabe():
        ausgaben.append(desktop)
    ziel = os.environ.get("ALARM_ZIEL", "")
    if ziel:
        ausgaben.append(ziel_ausgabe(ziel))
    melder = Melder(ausgaben)
    if not ziel:
        melder.melden(Alarm("alarm-ziel-offen", "wache"))
    audit = Audit(viele_personen=args.viele_personen)
    erlaubt = erlaubt_lesen(args.erlaubt) if args.erlaubt else set()

    schlange: queue.Queue = queue.Queue()
    quellen = [(["docker", "events", "--format", "{{json .}}", "--filter", "type=container", "--filter", "type=image"],
                "docker"),
               (["docker", "exec", OPENBAO, "tail", "-n", "0", "-F", AUDIT_LOG], "audit")]
    quellen += [(["docker", "logs", "-f", "--since", "0s", dienst], f"log:{dienst}") for dienst in DIENSTE]
    if args.vm:
        quellen.append((["journalctl", "-f", "-n", "0", "-o", "json"], "journal"))
    for befehl, art in quellen:
        threading.Thread(target=_quelle, args=(befehl, art, schlange), daemon=True).start()
    print(f"alarm_wache: läuft ({'VM' if args.vm else 'lokal'}), Meldungen in {args.datei}", file=sys.stderr)

    naechste_pruefung = 0.0
    while True:
        try:
            art, zeile = schlange.get(timeout=5)
        except queue.Empty:
            art, zeile = "", ""
        jetzt = time.time()
        alarme: list[Alarm] = []
        try:
            if art == "docker":
                alarme = docker_ereignis(json.loads(zeile), vm=args.vm)
            elif art == "audit":
                alarme = audit.zeile(json.loads(zeile), jetzt)
            elif art.startswith("log:"):
                if zeile.strip() == "zugang: entschluesseln":
                    audit.abruf(jetzt)
                alarme = dienst_zeile(art[4:], zeile)
            elif art == "journal":
                alarme = journal_eintrag(json.loads(zeile))
        except (ValueError, AttributeError):
            pass                                               # unlesbare Zeile: nie den Inhalt ausgeben
        alarme += audit.abgleich(jetzt)
        if args.vm and jetzt >= naechste_pruefung:
            naechste_pruefung = jetzt + 60
            try:
                alarme += images_pruefen(laufende_images(), erlaubt)
            except (subprocess.CalledProcessError, ValueError):
                alarme.append(Alarm("image-pruefung", "wache"))
            try:
                alarme += ptrace_pruefen(Path("/proc/sys/kernel/yama/ptrace_scope").read_text())
            except OSError:
                alarme += ptrace_pruefen(None)
        for alarm in alarme:
            melder.melden(alarm)
        melder.tick()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
