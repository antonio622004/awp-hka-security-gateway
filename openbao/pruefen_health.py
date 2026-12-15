"""Healthcheck von OpenBao prüfen (Branch zugang-lokal): versiegelt = ungesund, entsiegelt = gesund.

Ablauf: Container neu starten (danach ist OpenBao versiegelt) → Docker meldet „unhealthy“ → Unseal mit
``bao_admin.py`` → Docker meldet „healthy“. Dazu: Die Healthcheck-Zeile in ``compose.yml`` setzt kein ``sealedcode``.
Der Unseal-Schlüssel wird nur von ``bao_admin.py`` gelesen, nie angezeigt. Aufruf: ``python3 openbao/pruefen_health.py``
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ERGEBNISSE: list[bool] = []


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = load("bao_admin")


def check(name: str, ok: bool, info: str = "") -> None:
    ERGEBNISSE.append(ok)
    print(f"{'OK  ' if ok else 'FEHL'} {name}" + (f" ({info})" if info and not ok else ""))


def health() -> str:
    return subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", admin.CONTAINER],
                          capture_output=True, text=True, check=True).stdout.strip()


def warten_auf(ziel: str, sekunden: float = 60) -> str:
    ende = time.monotonic() + sekunden
    while (stand := health()) != ziel and time.monotonic() < ende:
        time.sleep(1)
    return stand


def main() -> int:
    test = (HERE / "compose.yml").read_text(encoding="utf-8")
    check("Healthcheck ohne sealedcode (versiegelt → 503 → ungesund)", "sealedcode" not in test)
    check("vorher entsiegelt und gesund", not admin.seal_status()["sealed"] and warten_auf("healthy") == "healthy")

    subprocess.run(["docker", "restart", admin.CONTAINER], capture_output=True, check=True)
    stand = warten_auf("unhealthy")
    check("nach Neustart versiegelt", admin.seal_status()["sealed"] is True)
    check("versiegelt → Docker meldet unhealthy", stand == "unhealthy", stand)

    admin.unseal()
    stand = warten_auf("healthy")
    check("nach Unseal entsiegelt", admin.seal_status()["sealed"] is False)
    check("entsiegelt → Docker meldet healthy", stand == "healthy", stand)

    print(f"{sum(ERGEBNISSE)}/{len(ERGEBNISSE)} Prüfungen bestanden")
    return 0 if all(ERGEBNISSE) else 1


if __name__ == "__main__":
    sys.exit(main())
