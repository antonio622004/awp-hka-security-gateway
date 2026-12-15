"""Test-Stub für den Zugangsdienst (Branch zugang-lokal). Schritt 5 ersetzt ihn durch den echten Dienst.

Nimmt ``POST /zugang`` mit JSON an und schreibt jede Übergabe als Zeile nach ``/daten/stub.jsonl``, damit die
Prüfung sehen kann, was angekommen ist (es darf nur sub, sid und ciphertext sein). Das Log auf stderr nennt nur
Methode, Pfad und Status. Läuft in ``dhi.io/python:3.14`` im internen Netz ``zugang-intern``.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATEI = "/daten/stub.jsonl"
GRENZE = 65536


class Empfang(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (Name von http.server vorgegeben)
        if self.path != "/zugang":
            self.send_error(404)
            return
        laenge = int(self.headers.get("Content-Length") or 0)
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
        sys.stderr.write(f"stub: {self.command} {self.path}\n")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Empfang).serve_forever()
