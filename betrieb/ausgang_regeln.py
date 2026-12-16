#!/usr/bin/env python3
"""Ziel-Filter nach außen für Docker-Netze (Branch zugang-lokal): nur erlaubte Ziele, alles andere verworfen.

Docker filtert nicht nach Ziel. Dieses Skript erzeugt Regeln für die Kette ``DOCKER-USER`` (die Docker nie
überschreibt) über eine eigene Kette ``HKA-AUSGANG``:

1. Antworten auf bestehende Verbindungen: durch.
2. Verkehr innerhalb desselben Netzes (z. B. Adapter ↔ Simulation): durch.
3. Je Netz und erlaubtem Ziel (IP aus dem Hostnamen, TCP-Port): durch.
4. Alles andere aus diesen Netzen: Logzeile ``HKA-AUSGANG`` (für die Alarm-Wache, gedrosselt) und verwerfen.

Netze ohne Eintrag bleiben unberührt. Namen werden beim Erzeugen aufgelöst; ändern sich die Adressen, das Skript neu
laufen lassen (auf der VM per systemd-Timer, siehe README). Nur IPv4 (die Docker-Netze haben kein IPv6).

Liste: ``ausgang.conf`` (eine Zeile je Ziel: ``<docker-netz> <host> <port>``, ``#`` = Kommentar). Aufruf:

    python3 betrieb/ausgang_regeln.py ausgang.conf             # nur zeigen (ohne root)
    sudo python3 betrieb/ausgang_regeln.py ausgang.conf --anwenden

Lokal ohne root nur das Erzeugen; Anwenden braucht root auf dem Rechner bzw. der VM.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass

KETTE = "HKA-AUSGANG"
_NETZ = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_HOST = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*")


class Ungueltig(ValueError):
    pass


@dataclass(frozen=True)
class Ziel:
    netz: str
    host: str
    port: int


def lesen(text: str) -> list[Ziel]:
    ziele = []
    for nummer, zeile in enumerate(text.splitlines(), 1):
        zeile = zeile.split("#", 1)[0].strip()
        if not zeile:
            continue
        teile = zeile.split()
        if len(teile) != 3 or not _NETZ.fullmatch(teile[0]) or not teile[2].isdigit():
            raise Ungueltig(f"Zeile {nummer}: erwartet <netz> <host> <port>")
        port = int(teile[2])
        if not 1 <= port <= 65535:
            raise Ungueltig(f"Zeile {nummer}: Port {port} ungültig")
        host = teile[1]
        if host.startswith("<"):
            raise Ungueltig(f"Zeile {nummer}: Platzhalter {host} erst ersetzen")
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            if not _HOST.fullmatch(host):
                raise Ungueltig(f"Zeile {nummer}: Host ungültig") from None
        ziele.append(Ziel(teile[0], host, port))
    return ziele


def aufloesen(host: str) -> list[str]:
    try:
        ipaddress.IPv4Address(host)
        return [host]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def netz_subnetz(netz: str) -> str:
    roh = subprocess.run(["docker", "network", "inspect", netz, "-f", "{{json .IPAM.Config}}"], capture_output=True,
                         text=True, check=True).stdout
    for eintrag in json.loads(roh) or []:
        try:
            return str(ipaddress.IPv4Network(eintrag.get("Subnet", "")))
        except ValueError:
            continue
    raise Ungueltig(f"Netz {netz}: kein IPv4-Subnetz")


def regeln(ziele: list[Ziel], *, subnetz: Callable[[str], str] = netz_subnetz,
           aufloeser: Callable[[str], list[str]] = aufloesen) -> list[list[str]]:
    """iptables-Argumente in Reihenfolge; die erste Regel leert die eigene Kette (wiederholbar)."""
    netze: dict[str, str] = {}
    for ziel in ziele:
        netze.setdefault(ziel.netz, subnetz(ziel.netz))
    befehle = [["-F", KETTE],
               ["-A", KETTE, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"]]
    for netz, sub in netze.items():
        befehle.append(["-A", KETTE, "-s", sub, "-d", sub, "-j", "RETURN"])
        for ziel in (z for z in ziele if z.netz == netz):
            for ip in aufloeser(ziel.host):
                befehle.append(["-A", KETTE, "-s", sub, "-d", f"{ip}/32", "-p", "tcp", "--dport", str(ziel.port),
                                "-j", "RETURN"])
        befehle.append(["-A", KETTE, "-s", sub, "-m", "limit", "--limit", "6/min", "-j", "LOG", "--log-prefix",
                        f"{KETTE} {netz} "])
        befehle.append(["-A", KETTE, "-s", sub, "-j", "DROP"])
    befehle.append(["-A", KETTE, "-j", "RETURN"])
    return befehle


def anwenden(befehle: list[list[str]]) -> None:
    if os.geteuid() != 0:
        raise PermissionError("Anwenden braucht root")
    def ipt(*args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["iptables", *args], capture_output=True, text=True, check=check)
    if ipt("-n", "-L", KETTE, check=False).returncode != 0:
        ipt("-N", KETTE)
    for argumente in befehle:
        ipt(*argumente)
    if ipt("-C", "DOCKER-USER", "-j", KETTE, check=False).returncode != 0:
        ipt("-I", "DOCKER-USER", "1", "-j", KETTE)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or (len(argv) == 3 and argv[2] != "--anwenden"):
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("Aufruf: ausgang_regeln.py <ausgang.conf> [--anwenden]", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as datei:
            befehle = regeln(lesen(datei.read()))
    except (OSError, Ungueltig, subprocess.CalledProcessError, socket.gaierror) as fehler:
        print(f"FEHLER: {fehler}", file=sys.stderr)
        return 1
    if len(argv) == 3:
        try:
            anwenden(befehle)
        except PermissionError as fehler:
            print(f"FEHLER: {fehler}", file=sys.stderr)
            return 1
        print(f"{len(befehle)} Regeln in {KETTE} gesetzt")
    else:
        print(f"iptables -N {KETTE}   # falls noch nicht da")
        print("\n".join("iptables " + " ".join(b) for b in befehle))
        print(f"iptables -I DOCKER-USER 1 -j {KETTE}   # falls noch nicht da")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
