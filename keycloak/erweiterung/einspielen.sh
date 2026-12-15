#!/usr/bin/env bash
# Spielt build/hka-zugang.jar in den lokalen Keycloak ein (ein Neustart). Der Mapper steht dann allen Realms zur
# Verfügung, benutzt wird er nur dort, wo ein Client ihn hat (heute nur die Test-Realms aus openbao/testrealm.py).
# Gilt nur bis zum Neu-Erstellen des Containers.
set -euo pipefail
container="${1:-hka-local-keycloak-1}"
jar="$(cd "$(dirname "$0")" && pwd)/build/hka-zugang.jar"
[ -s "$jar" ] || { echo "erst bauen: keycloak/erweiterung/bauen.sh" >&2; exit 1; }
docker cp "$jar" "$container:/opt/keycloak/providers/hka-zugang.jar"
docker restart "$container" >/dev/null
for _ in $(seq 1 90); do
  if curl -fsS -o /dev/null http://127.0.0.1:8180/realms/zugang-test/.well-known/openid-configuration 2>/dev/null \
     || curl -fsS -o /dev/null http://127.0.0.1:8180/realms/master/.well-known/openid-configuration 2>/dev/null; then
    echo "eingespielt und bereit: $container"; exit 0
  fi
  sleep 2
done
echo "Keycloak nicht bereit" >&2; exit 1
