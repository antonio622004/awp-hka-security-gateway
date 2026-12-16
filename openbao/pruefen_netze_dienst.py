"""Netze des **echten** Zugangsdienstes prüfen (``ZIEL=dienst openbao/haekchen_einrichten.sh``).

Wie ``pruefen_netze.py`` (Stub), dazu die Netze ``zugang-sim`` und das normale Docker-Netz ``bridge``:

* Keycloak nur in ``hka-tresor`` (nicht ``zugang-intern``, nicht ``zugang-sim``); OpenBao nur in ``hka-tresor``;
  der Dienst in ``hka-tresor``, ``zugang-intern``, ``zugang-sim``; die Simulation nur in ``zugang-sim``.
* Aus ``zugang-intern`` (später der Adapter): nur „daten“. Kein Keycloak, kein OpenBao, kein „abliefern“ (unter dem
  Namen antwortet nur der Eingang „daten“: ``/abliefern`` → 404), keine Simulation.
* Aus ``hka-tresor``: nur „abliefern“ (``/daten`` → 404), keine Adresse in ``zugang-intern``, keine Simulation.
* Aus ``zugang-sim`` (ein übernommenes Fachsystem): kein Eingang des Dienstes, kein OpenBao, kein Keycloak.
* Aus ``bridge``: nichts davon.

Probe-Container mit ``dhi.io/python:3.14`` (ohne Shell), nur lesend, ohne Rechte. Es wird nichts gespeichert (die
Proben schicken kein gültiges JSON). Aufruf: ``python3 openbao/pruefen_netze_dienst.py``.
"""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import testrealm  # noqa: E402

DIENST = "zugang"
FACH = "zugang-fach-sim"
OPENBAO = "hka-openbao"
IMAGE = "dhi.io/python:3.14"
ERGEBNISSE: list[bool] = []

# Läuft im Probe-Container: je Ziel (Host, Port, Methode, Pfad, Körper) den HTTP-Status oder die Fehlerart.
PROBE = r"""
import http.client, json, sys
ergebnis = []
for host, port, methode, pfad, koerper in json.loads(sys.argv[1]):
    try:
        verbindung = http.client.HTTPConnection(host, port, timeout=2)
        verbindung.request(methode, pfad, body=koerper, headers={"Content-Type": "application/json"})
        ergebnis.append(verbindung.getresponse().status)
    except Exception as fehler:
        ergebnis.append(type(fehler).__name__)
print(json.dumps(ergebnis))
"""


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'ok  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def netze(container: str) -> dict[str, str]:
    roh = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container],
                         capture_output=True, text=True, check=True).stdout
    return {name: wert["IPAddress"] for name, wert in json.loads(roh).items()}


def probe(netz: str, ziele: list) -> list:
    result = subprocess.run(["docker", "run", "--rm", "--network", netz, "--read-only", "--cap-drop", "ALL",
                             "--security-opt", "no-new-privileges", "--entrypoint", "python3", IMAGE, "-c", PROBE,
                             json.dumps(ziele)], capture_output=True, text=True, timeout=180)
    return json.loads(result.stdout) if result.returncode == 0 else [f"Probe-Fehler {result.returncode}"] * len(ziele)


def erreicht(antwort) -> bool:
    return isinstance(antwort, int)


def main() -> int:
    kc, dienst, bao, fach = netze(testrealm.KEYCLOAK), netze(DIENST), netze(OPENBAO), netze(FACH)
    check("Keycloak in hka-tresor, nicht in zugang-intern oder zugang-sim",
          "hka-tresor" in kc and not {"zugang-intern", "zugang-sim"} & set(kc), ", ".join(kc))
    check("Dienst genau in hka-tresor, zugang-intern, zugang-sim",
          set(dienst) == {"hka-tresor", "zugang-intern", "zugang-sim"}, ", ".join(dienst))
    check("OpenBao nur in hka-tresor", set(bao) == {"hka-tresor"}, ", ".join(bao))
    check("Simulation nur in zugang-sim", set(fach) == {"zugang-sim"}, ", ".join(fach))

    kaputt = "{}x"                                            # kein gültiges JSON: nichts gespeichert
    keycloak = {"Keycloak (Name)": [testrealm.KEYCLOAK, 8080, "GET", "/", None],
                "Keycloak (Adresse)": [kc["hka-tresor"], 8080, "GET", "/", None]}
    openbao = {"OpenBao (Name)": ["openbao", 8200, "GET", "/", None],
               "OpenBao (Adresse)": [bao["hka-tresor"], 8200, "GET", "/", None]}
    simulation = {"Simulation (Name)": [FACH, 8080, "GET", "/", None],
                  "Simulation (Adresse)": [fach["zugang-sim"], 8080, "GET", "/", None]}
    eingaenge = {f"Dienst {pfad} (Adresse in {netz})": [dienst[netz], 8080, "POST", pfad, kaputt]
                 for netz in ("hka-tresor", "zugang-intern", "zugang-sim") for pfad in ("/abliefern", "/daten")}

    # aus zugang-intern
    ziele = {**keycloak, **openbao, **simulation,
             "Dienst /abliefern (Adresse in hka-tresor)": eingaenge["Dienst /abliefern (Adresse in hka-tresor)"],
             "Dienst (Adresse in zugang-sim)": eingaenge["Dienst /daten (Adresse in zugang-sim)"]}
    for name, antwort in zip(ziele, probe("zugang-intern", list(ziele.values())), strict=True):
        check(f"aus zugang-intern nicht erreichbar: {name}", not erreicht(antwort), str(antwort))
    name_ab, name_daten = probe("zugang-intern", [[DIENST, 8080, "POST", "/abliefern", kaputt],
                                                  [DIENST, 8080, "POST", "/daten", kaputt]])
    check("aus zugang-intern: unter dem Namen kein „abliefern“ (404)", name_ab == 404, str(name_ab))
    check("Gegenprobe aus zugang-intern: „daten“ erreichbar (400)", name_daten == 400, str(name_daten))

    # aus hka-tresor
    ziele = {**simulation,
             "Dienst /daten (Adresse in zugang-intern)": eingaenge["Dienst /daten (Adresse in zugang-intern)"],
             "Dienst (Adresse in zugang-sim)": eingaenge["Dienst /abliefern (Adresse in zugang-sim)"]}
    for name, antwort in zip(ziele, probe("hka-tresor", list(ziele.values())), strict=True):
        check(f"aus hka-tresor nicht erreichbar: {name}", not erreicht(antwort), str(antwort))
    name_daten, name_ab, gross = probe("hka-tresor", [[DIENST, 8080, "POST", "/daten", kaputt],
                                                      [DIENST, 8080, "POST", "/abliefern", kaputt],
                                                      [DIENST, 8080, "POST", "/abliefern", "x" * 5000]])
    check("aus hka-tresor: unter dem Namen kein „daten“ (404)", name_daten == 404, str(name_daten))
    check("Gegenprobe aus hka-tresor: „abliefern“ erreichbar (400), über 4 KB → 413",
          name_ab == 400 and gross == 413, f"{name_ab} {gross}")

    # aus zugang-sim (übernommenes Fachsystem) und aus bridge
    ziele = {**keycloak, **openbao, **eingaenge, "Dienst (Name)": [DIENST, 8080, "POST", "/daten", kaputt]}
    for name, antwort in zip(ziele, probe("zugang-sim", list(ziele.values())), strict=True):
        check(f"aus zugang-sim nicht erreichbar: {name}", not erreicht(antwort), str(antwort))
    ziele = {**keycloak, **openbao, **simulation, **eingaenge}
    for name, antwort in zip(ziele, probe("bridge", list(ziele.values())), strict=True):
        check(f"aus bridge nicht erreichbar: {name}", not erreicht(antwort), str(antwort))

    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
