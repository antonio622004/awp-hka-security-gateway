#!/bin/bash
# Startet Keycloak mit dem Secret des Clients "portal" aus der eingehängten Datei (dieselbe wie beim Gateway).
# Der Realm enthält nur den Platzhalter ${KC_PORTAL_CLIENT_SECRET}; Keycloak ersetzt ihn beim Import (--import-realm).
# Die Variable gilt nur für diesen Prozess, sie steht nicht in der Compose-Umgebung.
# Fehlt die Datei oder passt ihr Inhalt nicht (mindestens 32 Zeichen aus A-Z a-z 0-9 _ -), startet Keycloak nicht:
# sonst bliebe der Platzhalter-Text selbst als Secret stehen. Der Inhalt wird nie ausgegeben.
# PORTAL_CLIENT_SECRET_FILE und KC_SH nur für Tests.
set -euo pipefail

file="${PORTAL_CLIENT_SECRET_FILE:-/run/keycloak/portal-client-secret}"
if [[ ! -r $file ]]; then
    echo "Secret des Clients portal fehlt oder ist nicht lesbar: $file" >&2
    exit 1
fi
value="$(<"$file")"
if [[ ! $value =~ ^[A-Za-z0-9_-]{32,}$ ]]; then
    echo "Secret des Clients portal ungeeignet (mindestens 32 Zeichen aus A-Z a-z 0-9 _ -): $file" >&2
    exit 1
fi
export KC_PORTAL_CLIENT_SECRET="$value"
unset value
exec "${KC_SH:-/opt/keycloak/bin/kc.sh}" "$@"
