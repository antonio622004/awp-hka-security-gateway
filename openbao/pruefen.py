#!/usr/bin/env python3
"""Prüft das lokale OpenBao (Branch zugang-lokal). Aufruf: ``python3 openbao/pruefen.py``.

Voraussetzung: OpenBao läuft und ist eingerichtet (``bao_admin.py init``). Das Skript startet OpenBao einmal neu,
entsiegelt es wieder und löscht am Ende seinen Testschlüssel. Es zeigt keine Secrets.

Die HTTP-Prüfungen mit dem Keycloak-Token laufen in einem Wegwerf-Container im Netz ``hka-tresor``
(OpenBao hat keinen Port nach außen). Bild: ``dhi.io/python:3.14`` (lokal vorhanden), ohne Shell.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bao_admin", HERE / "bao_admin.py")
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)

PYTHON_IMAGE = "dhi.io/python:3.14"
NETWORK = "hka-tresor"
TEST_NAME = "p-" + hashlib.sha256(b"openbao-pruefung").hexdigest()[:32]
PLAINTEXT = "pruefung"

# Läuft im Container; Token aus /run/kc (read-only gemountet), Ausgabe nur Statuscodes und der Testchiffretext.
PROBE = r'''
import base64, json, socket, sys, urllib.request, urllib.error
token = open("/run/kc").read().strip()
name = sys.argv[1]
def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://openbao:8200/v1/" + path, data=data, method=method,
                                 headers={"X-Vault-Token": token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
pt = base64.b64encode(sys.argv[2].encode()).decode()
s, body = call("POST", "transit/encrypt/" + name, {"plaintext": pt})
ct = body.get("data", {}).get("ciphertext", "")
r = {"encrypt": s}
r["decrypt"] = call("POST", "transit/decrypt/" + name, {"ciphertext": ct})[0]
r["schluessel lesen"] = call("GET", "transit/keys/" + name)[0]
r["schluessel loeschen"] = call("DELETE", "transit/keys/" + name)[0]
r["loeschen erlauben"] = call("POST", "transit/keys/" + name + "/config", {"deletion_allowed": True})[0]
r["schluessel rotieren"] = call("POST", "transit/keys/" + name + "/rotate", {})[0]
r["exportieren"] = call("GET", "transit/export/encryption-key/" + name)[0]
r["backup"] = call("GET", "transit/backup/" + name)[0]
r["schluessel auflisten"] = call("LIST", "transit/keys")[0]
r["rewrap"] = call("POST", "transit/rewrap/" + name, {"ciphertext": ct})[0]
r["anderer name"] = call("POST", "transit/encrypt/x-anderer", {"plaintext": pt})[0]
r["policy lesen"] = call("GET", "sys/policies/acl/keycloak-encrypt")[0]
r["token erzeugen"] = call("POST", "auth/token/create", {})[0]
r["kv anlegen"] = call("POST", "sys/mounts/kv", {"type": "kv"})[0]
try:
    socket.create_connection(("openbao", 8210), timeout=3).close(); r["admin-port aus netz"] = "offen"
except OSError:
    r["admin-port aus netz"] = "zu"
print(json.dumps({"r": r, "ct": ct}))
'''

# Läuft in einem Container außerhalb von hka-tresor: Name und IP von OpenBao dürfen nicht erreichbar sein.
OUTSIDE = r'''
import socket, sys
out = []
for host in ("openbao", sys.argv[1]):
    try:
        socket.create_connection((host, 8200), timeout=3).close(); out.append(host + "=offen")
    except OSError:
        out.append("zu")
print(" ".join(out))
'''

fehler: list[str] = []


def check(name: str, ok: bool, info: str = "") -> None:
    print(f"{'OK  ' if ok else 'FEHL'} {name}{': ' + info if info else ''}")
    if not ok:
        fehler.append(name)


def run(*command: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(command, input=stdin, capture_output=True, text=True, check=False)


def python_in(network: str, code: str, *args: str, token: str | None = None) -> str:
    command = ["docker", "run", "--rm", "-i", "--network", network, "--read-only", "--cap-drop", "ALL",
               "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "python3"]
    with tempfile.TemporaryDirectory() as ordner:            # Token nur als Datei (0600), nie als Argument
        if token:
            datei = Path(ordner) / "kc"
            datei.touch(mode=0o600)
            datei.write_text(token)
            command += ["-v", f"{datei}:/run/kc:ro"]
        result = run(*command, PYTHON_IMAGE, "-", *args, stdin=code)
    if result.returncode != 0:
        raise SystemExit(f"Container-Prüfung fehlgeschlagen: {admin.fehlerzeile(result.stderr)}")
    return result.stdout.strip()


def wait_running() -> None:
    for _ in range(30):
        try:
            admin.seal_status()
            return
        except admin.Fehler:
            time.sleep(1)
    raise SystemExit("OpenBao antwortet nicht")


def main() -> int:
    admin.unseal()

    # 1. Rechte der Policy keycloak-encrypt (Wegwerf-Token; Keycloak selbst meldet sich per JWT an, Weg 3)
    kc_token, accessor = admin.testtoken_erzeugen()
    try:
        probe = json.loads(python_in(NETWORK, PROBE, TEST_NAME, PLAINTEXT, token=kc_token))
    finally:
        admin.testtoken_widerrufen(accessor)
        del kc_token
    r, ciphertext = probe["r"], probe["ct"]
    check("Verschlüsseln mit Keycloak-Token (p-<hash>)", r.pop("encrypt") == 200 and ciphertext.startswith("vault:v1:"))
    with admin.admin_token() as token:
        typ = admin.bao("read", "-field=type", f"transit/keys/{TEST_NAME}", token=token).stdout.strip()
    check("Schlüssel beim ersten Verschlüsseln angelegt", typ == "aes256-gcm96", typ)
    admin_port = r.pop("admin-port aus netz")
    for name, status in r.items():
        check(f"{name} mit Keycloak-Token verboten", status == 403, str(status))
    check("Admin-Port 8210 aus dem Netz hka-tresor zu", admin_port == "zu", admin_port)

    # 2. Erreichbarkeit von außen
    inspect = json.loads(run("docker", "inspect", admin.CONTAINER).stdout)[0]
    bindings = inspect["HostConfig"]["PortBindings"] or {}
    published = {k: v for k, v in (inspect["NetworkSettings"]["Ports"] or {}).items() if v}
    check("kein Port auf dem Rechner veröffentlicht", not bindings and not published, str(published or ""))
    networks = list(inspect["NetworkSettings"]["Networks"])
    check("nur im Netz hka-tresor", networks == [NETWORK], ",".join(networks))
    internal = json.loads(run("docker", "network", "inspect", NETWORK).stdout)[0]["Internal"]
    check("hka-tresor ist internal (kein Weg nach draußen)", internal is True)
    for port in (8200, 8210):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
            check(f"localhost:{port} vom Rechner zu", False, "offen")
        except OSError:
            check(f"localhost:{port} vom Rechner zu", True)
    ip = inspect["NetworkSettings"]["Networks"][NETWORK]["IPAddress"]
    outside = python_in("bridge", OUTSIDE, ip)
    check("aus anderem Docker-Netz nicht erreichbar (Name und IP)", outside == "zu zu", outside)

    # 3. Neustart: versiegelt, nach Unseal Daten noch da
    run("docker", "restart", admin.CONTAINER)
    wait_running()
    check("nach Neustart versiegelt", admin.seal_status()["sealed"] is True)
    admin.unseal()
    check("nach Unseal entsiegelt", admin.seal_status()["sealed"] is False)
    with admin.admin_token() as token:
        plain = admin.bao("write", "-field=plaintext", f"transit/decrypt/{TEST_NAME}", f"ciphertext={ciphertext}",
                          token=token).stdout.strip()
        check("Daten nach Neustart noch da (Entschlüsseln als Admin)",
              base64.b64decode(plain or "").decode(errors="replace") == PLAINTEXT)

        # 4. Weg 3: kein langes Token mehr (kein Root-, kein 12-h-Keycloak-Token); höchstens kurze aus JWT-Anmeldungen
        own = json.loads(admin.bao("token", "lookup", "-format=json", token=token).stdout)["data"]["accessor"]
        accessors = json.loads(admin.bao("list", "-format=json", "auth/token/accessors", token=token).stdout)
        lang = []
        for accessor in (a for a in accessors if a != own):
            data = json.loads(admin.bao("token", "lookup", "-accessor", "-format=json", accessor,
                                        token=token).stdout)["data"]
            if data["explicit_max_ttl"] == 0 or data["explicit_max_ttl"] > 60 or "root" in data["policies"]:
                lang.append(accessor)
        check("kein Root- und kein langes Token (nur ≤ 60 s aus JWT-Anmeldungen)", lang == [], f"{len(lang)} lange")
        check("Datei des alten Keycloak-Tokens gelöscht", not admin.KEYCLOAK_TOKEN.exists()
              and not admin.KEYCLOAK_ACCESSOR.exists())

        # Aufräumen: Testschlüssel löschen
        admin.bao("write", f"transit/keys/{TEST_NAME}/config", "deletion_allowed=true", token=token)
        admin.bao("delete", f"transit/keys/{TEST_NAME}", token=token)

    print(f"\n{'ALLES OK' if not fehler else f'{len(fehler)} FEHLER'}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
