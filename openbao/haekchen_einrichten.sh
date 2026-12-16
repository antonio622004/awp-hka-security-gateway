#!/usr/bin/env bash
# Häkchen lokal einrichten: Netze, JAR, Test-Realms, JWT-Rollen in OpenBao, dann das Ziel für „abliefern“.
# Branch zugang-lokal, nie pushen. Ändert nur den lokalen Keycloak-Container (Netze, JAR) und die
# Test-Realms; der Realm hka bleibt unberührt.
#
# Ziel (ZIEL=…):
# - dienst (Standard, Schritt 5): der echte Zugangsdienst aus dem Adapter-Repo (Branch zugang-lokal,
#   Ordner zugang/, ADAPTER=… zeigt auf den Worktree) plus Simulation der Fachsysteme. Prüfen:
#   python3 openbao/pruefen_zugang.py
# - stub: der Test-Stub aus Schritt 3b (für pruefen_haekchen.py und pruefen_netze.py, die den Stub lesen).
#
# Netze:
# - hka-tresor (internal): Keycloak verschlüsselt dort bei OpenBao und liefert dort ab (http://zugang:8080/abliefern)
# - zugang-intern (internal): nur Zugangsdienst (bzw. Stub) <-> Adapter. Keycloak ist dort NICHT (wird entfernt).
# - zugang-sim (internal): nur Zugangsdienst <-> Simulation der Fachsysteme
# Schlüssel für zug: ~/.config/hka-zugang/zug-privat.pem (0600) und zug-oeffentlich.pem; entstehen einmal, Inhalt
# wird nie angezeigt. Weg 3: Keycloak meldet sich je Übergabe mit eigenem kurzem JWT bei OpenBao an (Rolle keycloak,
# bao_admin.py jwt); kein langes Token, keine Datei im Container.
set -euo pipefail
cd "$(dirname "$0")/.."
ZIEL="${ZIEL:-dienst}"
KEYCLOAK="${KEYCLOAK:-hka-local-keycloak-1}"
ADAPTER="${ADAPTER:-$(cd .. && pwd)/awp-hka-adapter-zugang-lokal}"
BAO_SECRETS="${HKA_OPENBAO_SECRETS:-$HOME/.config/hka-openbao}"
ZUG_SECRETS="${HKA_ZUGANG_SECRETS:-$HOME/.config/hka-zugang}"
case "$ZIEL" in dienst|stub) ;; *) echo "ZIEL muss dienst oder stub sein" >&2; exit 1 ;; esac
[ "$(id -u)" != 0 ] || { echo "nicht als root ausführen" >&2; exit 1; }

for netz in zugang-intern zugang-sim; do
  docker network inspect "$netz" >/dev/null 2>&1 || docker network create --internal "$netz" >/dev/null
done
im_netz() { docker inspect -f '{{json .NetworkSettings.Networks}}' "$1" | grep -q "\"$2\""; }
im_netz "$KEYCLOAK" hka-tresor || docker network connect hka-tresor "$KEYCLOAK"
if im_netz "$KEYCLOAK" zugang-intern; then docker network disconnect zugang-intern "$KEYCLOAK"; fi
ipv4_netz() { docker network inspect "$1" -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' \
  | grep -E '^[0-9.]+/[0-9]+$' | head -1; }
TRESOR_NETZ="$(ipv4_netz hka-tresor)"; INTERN_NETZ="$(ipv4_netz zugang-intern)"
[ -n "$TRESOR_NETZ" ] && [ -n "$INTERN_NETZ" ] || { echo "IPv4-Netze nicht gefunden" >&2; exit 1; }

# NUR_DIENST=1: nur den Zugangsdienst neu erzeugen (z. B. mit kurzem ZUGANG_LEERLAUF_SEKUNDEN für eine Prüfung);
# Keycloak, Realm und OpenBao bleiben, wie sie sind.
if [ "${NUR_DIENST:-0}" != 1 ]; then
  # Weg 3: kein Token mehr im Container (Keycloak meldet sich per eigenem JWT an); alte Datei entfernen
  docker exec "$KEYCLOAK" rm -rf /opt/keycloak/data/zugang
  keycloak/erweiterung/bauen.sh >/dev/null
  keycloak/erweiterung/einspielen.sh "$KEYCLOAK"
  python3 openbao/testrealm.py          # erzeugt auch den Realm-Schlüssel neu (jwt-pubkey.pem)
  python3 openbao/bao_admin.py jwt
fi

ZUGANG_ENV=(ZUGANG_UID="$(id -u)" ZUGANG_GID="$(id -g)" ZUGANG_TRESOR_NETZ="$TRESOR_NETZ"
            ZUGANG_INTERN_NETZ="$INTERN_NETZ" ZUGANG_ZUG_PRIVAT="$ZUG_SECRETS/zug-privat.pem"
            ZUGANG_KEYCLOAK_PUBKEY="$BAO_SECRETS/jwt-pubkey.pem" ZUGANG_WHEELS="$(cd .. && pwd)/_analyse/wheels"
            # Vorsichtiger Start (2 Anmeldungen je Minute nach dem Start): Die Prüfskripte brauchen gleich viele
            # Anmeldungen, darum lokal nur 1 s. Mit ZUGANG_VORSICHT_SEKUNDEN=600 wie im Betrieb prüfen.
            ZUGANG_VORSICHT_SEKUNDEN="${ZUGANG_VORSICHT_SEKUNDEN:-1}"
            ZUGANG_LEERLAUF_SEKUNDEN="${ZUGANG_LEERLAUF_SEKUNDEN:-1860}")
dienst_compose() { env "${ZUGANG_ENV[@]}" docker compose -f "$ADAPTER/zugang/compose.yml" --profile sim "$@"; }
docker rm -f zugang-stub >/dev/null 2>&1 || true

if [ "$ZIEL" = stub ]; then
  if [ -f "$ADAPTER/zugang/compose.yml" ]; then dienst_compose down >/dev/null 2>&1 || true; fi
  docker run -d --name zugang-stub --network hka-tresor --network-alias zugang -e TRESOR_NETZ="$TRESOR_NETZ" \
    --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /daten:uid=65532,mode=0700 \
    -v "$(pwd)/openbao/zugang_stub.py:/app/zugang_stub.py:ro" --entrypoint python3 \
    dhi.io/python:3.14 /app/zugang_stub.py >/dev/null
  docker network connect zugang-intern zugang-stub
  echo "Häkchen mit Stub eingerichtet. Prüfen: python3 openbao/pruefen_haekchen.py; python3 openbao/pruefen_netze.py"
  exit 0
fi

[ -f "$ADAPTER/zugang/compose.yml" ] || { echo "Zugangsdienst fehlt: ADAPTER=<Worktree zugang-lokal>" >&2; exit 1; }
if [ ! -s "$ZUG_SECRETS/zug-privat.pem" ]; then
  install -d -m 0700 "$ZUG_SECRETS"
  (umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$ZUG_SECRETS/zug-privat.pem" 2>/dev/null)
  (umask 077; openssl pkey -in "$ZUG_SECRETS/zug-privat.pem" -pubout -out "$ZUG_SECRETS/zug-oeffentlich.pem")
fi
# Neu erzeugen, damit der Dienst den neuen Realm-Schlüssel liest (Speicher ist danach leer)
if ! ausgabe="$(dienst_compose up -d --build --force-recreate --remove-orphans 2>&1)"; then
  echo "$ausgabe" | tail -20 >&2; exit 1
fi
for _ in $(seq 60); do                 # bis beide Eingänge lauschen (sonst scheitern Proben gleich danach)
  docker logs zugang 2>&1 | grep -q '^zugang: bereit' && break
  sleep 0.5
done
docker logs zugang 2>&1 | grep -q '^zugang: bereit' || { echo "Zugangsdienst meldet nicht bereit" >&2; exit 1; }
echo "Häkchen mit Zugangsdienst eingerichtet. Prüfen: python3 openbao/pruefen_zugang.py," \
  "pruefen_haekchen_dienst.py, pruefen_netze_dienst.py"
