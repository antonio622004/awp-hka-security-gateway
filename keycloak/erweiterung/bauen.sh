#!/usr/bin/env bash
# Baut keycloak/erweiterung/build/hka-zugang.jar ohne Internet und ohne Maven (Branch zugang-lokal, nie pushen).
# javac aus eclipse-temurin gegen die JARs aus dem Keycloak-Image; der Bau-Container hat kein Netz.
set -euo pipefail

KEYCLOAK_IMAGE="quay.io/keycloak/keycloak:26.4@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007"
JDK_IMAGE="eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d"
JAR_DATE="2026-01-01T00:00:00Z"   # feste Zeit in der JAR: gleicher Quelltext gibt gleiche Prüfsumme

here="$(cd "$(dirname "$0")" && pwd)"
out="$here/build"
work="$(mktemp -d)"
cid=""
cleanup() { rm -rf "$work"; if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null; fi; }
trap cleanup EXIT

cid="$(docker create "$KEYCLOAK_IMAGE")"
docker cp "$cid:/opt/keycloak/lib/lib/main" "$work/lib" >/dev/null
docker cp "$cid:/opt/keycloak/lib/lib/boot" "$work/boot" >/dev/null   # u. a. jboss-logging
rm -rf "$out"
mkdir -p "$out"

docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --user "$(id -u):$(id -g)" \
  -v "$work/lib:/kc:ro" -v "$work/boot:/kcboot:ro" -v "$here/src:/src:ro" -v "$out:/out" "$JDK_IMAGE" bash -c '
    set -euo pipefail
    mkdir /tmp/classes
    javac --release 21 -Xlint:all -encoding UTF-8 -d /tmp/classes -cp "/kc/*:/kcboot/*" $(find /src/main/java -name "*.java")
    cp -r /src/main/resources/. /tmp/classes/
    jar --create --file /out/hka-zugang.jar --date='"$JAR_DATE"' -C /tmp/classes .
  '
(cd "$out" && sha256sum hka-zugang.jar)
