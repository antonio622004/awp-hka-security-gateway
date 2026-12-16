"""Inhalt der Images prüfen (Branch zugang-lokal): wenig Code, wenige Bibliotheken, keine Shell wo möglich.

* **Zugangsdienst** (``hka/zugang:local``) und **Adapter** (``hka/adapter:ohne-shell``, Branch haertung-lokal; Tag mit
  ``ADAPTER_IMAGE`` änderbar): keine Shell, kein pip/ensurepip, in ``/usr/bin`` nur ``python*``, nicht root, nur die
  erwarteten Python-Pakete; ``docker run … sh`` scheitert.
* **OpenBao** und **Keycloak**: nur Bestandsliste (Shell, Programme, Größe). Beide sind fremde Images mit Shell
  (OpenBao: busybox und apk; Keycloak: UBI mit bash). Offen, siehe ``_analyse/entwuerfe/pruefung-16-12.md``.

Alle Proben laufen ohne Netz (``--network none``) und nur lesend. Aufruf: ``python3 openbao/pruefen_images.py``.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ZUGANG = "hka/zugang:local"
ADAPTER = os.environ.get("ADAPTER_IMAGE", "hka/adapter:ohne-shell")
ERWARTET = {
    ZUGANG: {"_cffi_backend", "cryptography", "jwt"},
    ADAPTER: {"_cffi_backend", "annotated_doc", "annotated_types", "anyio", "certifi", "click", "cryptography",
              "defusedxml", "dotenv", "fastapi", "h11", "httpcore", "httpx", "idna", "jwt", "opentelemetry",
              "pydantic", "pydantic_core", "pydantic_settings", "starlette", "typing_extensions",
              "typing_inspection", "uvicorn"},
}
LIB = {ZUGANG: "/opt/zugang/lib", ADAPTER: "/opt/adapter/lib"}
ERGEBNISSE: list[bool] = []

INHALT = r"""
import importlib.util, json, os, shutil, sys
lib = sys.argv[1]
pakete = sorted({n.split(".")[0] for n in os.listdir(lib) if not n.endswith(".dist-info") and not n.startswith((".", "__"))})
print(json.dumps({"pakete": pakete, "bin": sorted(os.listdir("/usr/bin")),
                  "shell": [p for p in ("sh", "bash", "dash", "ash", "busybox") if shutil.which(p) or os.path.exists("/bin/" + p)],
                  "pip": [m for m in ("pip", "ensurepip", "venv") if importlib.util.find_spec(m)],
                  "werkzeuge": [p for p in ("pip", "pip3", "apt", "apt-get", "dpkg", "apk", "openssl", "curl", "wget") if shutil.which(p)],
                  "uid": os.getuid()}))
"""


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def groesse(image: str) -> str:
    roh = subprocess.run(["docker", "image", "inspect", image, "-f", "{{.Size}}"], capture_output=True, text=True)
    return f"{int(roh.stdout) / 1e6:.0f} MB" if roh.returncode == 0 else "?"


def python_image(image: str) -> None:
    lauf = subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only", "--entrypoint", "python3",
                           image, "-c", INHALT, LIB[image]], capture_output=True, text=True, timeout=120)
    if lauf.returncode != 0:
        check(f"{image}: Inhalt lesbar", False, lauf.stderr.strip()[-200:])
        return
    inhalt = json.loads(lauf.stdout)
    print(f"     {image} ({groesse(image)}): Pakete {', '.join(inhalt['pakete'])}; /usr/bin: {', '.join(inhalt['bin'])}")
    check(f"{image}: keine Shell", not inhalt["shell"], ", ".join(inhalt["shell"]))
    check(f"{image}: kein pip, ensurepip, venv", not inhalt["pip"], ", ".join(inhalt["pip"]))
    check(f"{image}: keine Paketmanager oder Netzwerkzeuge", not inhalt["werkzeuge"], ", ".join(inhalt["werkzeuge"]))
    check(f"{image}: in /usr/bin nur python", set(inhalt["bin"]) <= {"python", "python3", "python3.14"},
          ", ".join(inhalt["bin"]))
    check(f"{image}: nicht root", inhalt["uid"] != 0, str(inhalt["uid"]))
    unerwartet = set(inhalt["pakete"]) - ERWARTET[image]
    check(f"{image}: nur erwartete Pakete", not unerwartet, ", ".join(sorted(unerwartet)))
    shell = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", "true"],
                           capture_output=True, text=True, timeout=60)
    check(f"{image}: docker run … sh scheitert", shell.returncode != 0)


def bestand(image: str, shell: str) -> None:
    lauf = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", shell, image, "-c",
                           "ls /bin /usr/bin /sbin /usr/sbin 2>/dev/null | sort -u | wc -l"],
                          capture_output=True, text=True, timeout=60)
    print(f"     {image} ({groesse(image)}): Shell {shell}, {lauf.stdout.strip() or '?'} Programme (nur Bestand)")


def main() -> int:
    for image in (ZUGANG, ADAPTER):
        python_image(image)
    bao = subprocess.run(["docker", "inspect", "hka-openbao", "-f", "{{.Config.Image}}"], capture_output=True,
                         text=True).stdout.strip() or "openbao/openbao:2.7.3"
    keycloak = subprocess.run(["docker", "inspect", "hka-local-keycloak-1", "-f", "{{.Config.Image}}"],
                              capture_output=True, text=True).stdout.strip() or "hka/keycloak:local"
    bestand(bao, "sh")
    bestand(keycloak, "bash")
    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
