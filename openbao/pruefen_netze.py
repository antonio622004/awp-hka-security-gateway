"""Netze des Häkchens prüfen (Branch zugang-lokal): wer erreicht „abliefern“, Keycloak und OpenBao.

Erwartung:

* Keycloak ist in ``hka-tresor``, **nicht** in ``zugang-intern``; der Stub ist in beiden.
* Ein Container nur in ``zugang-intern`` (später der Adapter) erreicht weder Keycloak noch OpenBao noch „abliefern“,
  weder über Namen noch über die Adressen in ``hka-tresor``.
* Gegenprobe: Ein Container in ``hka-tresor`` erreicht „abliefern“; zu groß → 413.

Die Probe-Container laufen mit ``dhi.io/python:3.14`` (ohne Shell), nur lesend, ohne Rechte. Es wird nichts beim
Stub gespeichert (die Gegenprobe schickt kein gültiges JSON). Aufruf: ``python3 openbao/pruefen_netze.py``.
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import testrealm  # noqa: E402

STUB = "zugang-stub"
OPENBAO = "hka-openbao"
IMAGE = "dhi.io/python:3.14"
ERGEBNISSE: list[bool] = []

# Läuft im Probe-Container: je Ziel (Host, Port, Methode, Körper, Kopfzeilen) den HTTP-Status oder die Fehlerart.
PROBE = r"""
import http.client, json, sys
ergebnis = []
for host, port, methode, koerper, kopf in json.loads(sys.argv[1]):
    try:
        verbindung = http.client.HTTPConnection(host, port, timeout=2)
        verbindung.request(methode, "/zugang" if methode == "POST" else "/", body=koerper, headers=kopf)
        ergebnis.append(verbindung.getresponse().status)
    except Exception as fehler:
        ergebnis.append(type(fehler).__name__)
print(json.dumps(ergebnis))
"""


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'ok  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def netze(container: str) -> dict[str, str]:
    """Netzname → IPv4-Adresse des Containers."""
    roh = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container],
                         capture_output=True, text=True, check=True).stdout
    return {name: wert["IPAddress"] for name, wert in json.loads(roh).items()}


def probe(netz: str, ziele: list) -> list:
    result = subprocess.run(["docker", "run", "--rm", "--network", netz, "--read-only", "--cap-drop", "ALL",
                             "--security-opt", "no-new-privileges", "--entrypoint", "python3", IMAGE, "-c", PROBE,
                             json.dumps(ziele)], capture_output=True, text=True, timeout=120)
    return json.loads(result.stdout) if result.returncode == 0 else [f"Probe-Fehler {result.returncode}"] * len(ziele)


def erreicht(antwort) -> bool:
    """Eine HTTP-Antwort, egal welche, heißt: erreicht."""
    return isinstance(antwort, int)


def main() -> int:
    kc, stub, bao = netze(testrealm.KEYCLOAK), netze(STUB), netze(OPENBAO)
    check("Keycloak in hka-tresor", "hka-tresor" in kc)
    check("Keycloak nicht in zugang-intern", "zugang-intern" not in kc, ", ".join(kc))
    check("Stub in hka-tresor und zugang-intern", {"hka-tresor", "zugang-intern"} <= set(stub), ", ".join(stub))
    check("OpenBao nicht in zugang-intern", "zugang-intern" not in bao, ", ".join(bao))

    leer = ["GET", None, {}]
    abliefern = ["POST", "{}x", {"Content-Type": "application/json"}]  # kein gültiges JSON: nichts gespeichert
    ziele = {
        "Keycloak (Name)": [testrealm.KEYCLOAK, 8080, *leer],
        "Keycloak (Adresse in hka-tresor)": [kc["hka-tresor"], 8080, *leer],
        "OpenBao (Name)": ["openbao", 8200, *leer],
        "OpenBao (Adresse in hka-tresor)": [bao["hka-tresor"], 8200, *leer],
        "abliefern (Name)": [STUB, 8080, *abliefern],
        "abliefern (Adresse in zugang-intern)": [stub["zugang-intern"], 8080, *abliefern],
        "abliefern (Adresse in hka-tresor)": [stub["hka-tresor"], 8080, *abliefern],
    }
    for name, antwort in zip(ziele, probe("zugang-intern", list(ziele.values())), strict=True):
        check(f"aus zugang-intern nicht erreichbar: {name}", not erreicht(antwort), str(antwort))

    gross = ["POST", "x" * 5000, {"Content-Type": "application/json"}]
    gegen = probe("hka-tresor", [[STUB, 8080, *abliefern], [STUB, 8080, *gross]])
    check("Gegenprobe aus hka-tresor: abliefern erreichbar (ungültiges JSON → 400)", gegen[0] == 400, str(gegen[0]))
    check("Gegenprobe aus hka-tresor: über 4 KB → 413", gegen[1] == 413, str(gegen[1]))

    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
