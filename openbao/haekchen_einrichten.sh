#!/usr/bin/env bash
# Häkchen (Schritt 3b) lokal einrichten: Netze, Test-Stub, Keycloak-Token für Keycloak, JAR, Test-Realms.
# Branch zugang-lokal, nie pushen. Ändert nur den lokalen Keycloak-Container (Netze, eine Datei, JAR) und die
# Test-Realms; der Realm hka bleibt unberührt.
#
# - zugang-intern (internal): Keycloak <-> Stub (später Zugangsdienst)
# - hka-tresor: Keycloak kommt dazu, um mit dem Keycloak-Token zu verschlüsseln
# - Token-Datei: /opt/keycloak/data/zugang/bao-token im Keycloak-Container (Benutzer keycloak, 0400). Der Inhalt
#   wird nur kopiert, nie angezeigt. Läuft das Token ab (12 h): bao_admin.py keycloak-token, dann dieses Skript.
set -euo pipefail
cd "$(dirname "$0")/.."
KEYCLOAK="${KEYCLOAK:-hka-local-keycloak-1}"
TOKEN="${HKA_OPENBAO_SECRETS:-$HOME/.config/hka-openbao}/keycloak-token"
[ -s "$TOKEN" ] || { echo "Keycloak-Token fehlt: python3 openbao/bao_admin.py init/keycloak-token" >&2; exit 1; }

docker network inspect zugang-intern >/dev/null 2>&1 || docker network create --internal zugang-intern >/dev/null
for netz in hka-tresor zugang-intern; do
  if ! docker inspect -f '{{json .NetworkSettings.Networks}}' "$KEYCLOAK" | grep -q "\"$netz\""; then
    docker network connect "$netz" "$KEYCLOAK"
  fi
done

docker rm -f zugang-stub >/dev/null 2>&1 || true
docker run -d --name zugang-stub --network zugang-intern --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /daten:uid=65532,mode=0700 \
  -v "$(pwd)/openbao/zugang_stub.py:/app/zugang_stub.py:ro" --entrypoint python3 \
  dhi.io/python:3.14 /app/zugang_stub.py >/dev/null

docker exec "$KEYCLOAK" sh -c 'mkdir -p /opt/keycloak/data/zugang && chmod 700 /opt/keycloak/data/zugang'
docker cp -a "$TOKEN" "$KEYCLOAK:/opt/keycloak/data/zugang/bao-token"   # -a: Besitzer 1000 = keycloak, 0600
docker exec "$KEYCLOAK" chmod 400 /opt/keycloak/data/zugang/bao-token

keycloak/erweiterung/bauen.sh >/dev/null
keycloak/erweiterung/einspielen.sh "$KEYCLOAK"
python3 openbao/testrealm.py
python3 openbao/bao_admin.py jwt
echo "Häkchen eingerichtet. Prüfen: python3 openbao/pruefen_haekchen.py"
