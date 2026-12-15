"""Test-Stub für den Zugangsdienst (Branch zugang-lokal). Schritt 5 ersetzt ihn durch den echten Dienst.

Nimmt „abliefern“ an (``POST /zugang`` mit JSON) und schreibt jede Übergabe als Zeile nach ``/daten/stub.jsonl``,
damit die Prüfung sehen kann, was angekommen ist (es darf nur sub, sid und ciphertext sein). Das Log auf stderr nennt
nur Methode, Pfad und Status. Läuft in ``dhi.io/python:3.14``, in den internen Netzen ``hka-tresor`` und
``zugang-intern``.

„Abliefern“ nur aus ``hka-tresor`` (dort liefert Keycloak ab), zwei Sperren:

1. Der Stub lauscht nur auf seiner Adresse in ``hka-tresor`` (``TRESOR_NETZ``, z. B. ``172.20.0.0/16``). Aus
   ``zugang-intern`` (später der Adapter) wird die Verbindung abgewiesen.
2. Eigene und fremde Adresse der Verbindung müssen in ``TRESOR_NETZ`` liegen, sonst 403.

Größe: höchstens ``GRENZE`` Bytes, ``Content-Length`` ist Pflicht (sonst 411, zu groß 413).
"""
import ipaddress
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATEI = "/daten/stub.jsonl"
GRENZE = 4096  # sub, sid und Chiffretext eines Passworts brauchen weit weniger
PORT = 8080


def eigene_adressen() -> list[str]:
    """IPv4-Adressen des Containers aus ``/proc/net/fib_trie`` (Einträge ``/32 host LOCAL``)."""
    adressen, letzte = [], ""
    with open("/proc/net/fib_trie", encoding="ascii") as datei:
        for zeile in datei:
            teil = zeile.strip()
            if teil.startswith(("|--", "+--")):
                letzte = teil.split()[-1]
            elif teil == "/32 host LOCAL" and letzte and letzte not in adressen:
                adressen.append(letzte)
    return adressen


def tresor_adresse(netz: ipaddress.IPv4Network) -> str:
    """Eigene Adresse in ``netz``; kurz warten, falls das Netz beim Start noch nicht da ist."""
    for _ in range(50):
        for adresse in eigene_adressen():
            if ipaddress.ip_address(adresse) in netz:
                return adresse
        time.sleep(0.1)
    raise SystemExit("stub: keine Adresse in TRESOR_NETZ")


class Empfang(BaseHTTPRequestHandler):
    netz: ipaddress.IPv4Network

    def do_POST(self):  # noqa: N802 (Name von http.server vorgegeben)
        eigene = ipaddress.ip_address(self.connection.getsockname()[0])
        fremde = ipaddress.ip_address(self.client_address[0])
        if eigene not in self.netz or fremde not in self.netz:
            self.send_error(403)
            return
        if self.path not in ("/zugang", "/abliefern"):  # /abliefern: Adresse des echten Dienstes (Schritt 5)
            self.send_error(404)
            return
        angabe = self.headers.get("Content-Length")
        if angabe is None or not angabe.isascii() or not angabe.isdigit():
            self.send_error(411)
            return
        laenge = int(angabe)
        if laenge <= 0 or laenge > GRENZE:
            self.send_error(413)
            return
        try:
            daten = json.loads(self.rfile.read(laenge))
        except ValueError:
            self.send_error(400)
            return
        with open(DATEI, "a", encoding="utf-8") as datei:
            datei.write(json.dumps(daten, sort_keys=True) + "\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, format, *args):  # noqa: A002 (Name von http.server vorgegeben)
        sys.stderr.write(f"stub: {self.command} {self.path} {args[1] if len(args) > 1 else ''}\n")


if __name__ == "__main__":
    wert = os.environ.get("TRESOR_NETZ", "")
    try:
        Empfang.netz = ipaddress.IPv4Network(wert)
    except ValueError:
        raise SystemExit("stub: TRESOR_NETZ fehlt oder ist kein IPv4-Netz") from None
    ThreadingHTTPServer((tresor_adresse(Empfang.netz), PORT), Empfang).serve_forever()
