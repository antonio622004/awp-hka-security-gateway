#!/usr/bin/env bash
# Shibboleth lokal ausprobieren (HKA-128): Test-IdP starten und Keycloak/Gateway darauf umstellen, oder zurück.
#
# Aufruf (im Gateway-Repository, lokaler Stack läuft mit make server-up):
#   tools/shib-test.sh an    # Test-IdP starten, Keycloak und Gateway mit Shibboleth neu erstellen
#   tools/shib-test.sh aus   # Keycloak und Gateway wieder mit den Werten aus server/.env, Test-IdP entfernen
#
# Der Test-IdP (zweites Keycloak, Profil shib-test in server/compose.yml) erzeugt sein Signatur-Zertifikat erst beim
# Start. Das Skript liest es aus seinen SAML-Metadaten und gibt alle SHIB_*-Werte und GW_IDP_HINT nur über die Umgebung
# dieses Aufrufs an Compose (sie haben Vorrang vor server/.env). server/.env wird nicht verändert.
# Keycloak und Gateway werden dabei neu gebaut (Realm und Code liegen im Image). Keycloak hat kein Datenbank-Volume:
# Sitzungen und Verknüpfungen von vorher sind danach weg.
#
# Testpersonen beim Test-IdP: alexandru, neumann, lehrbeauftragte (wie im Realm hka, Passwort wie lokal) und
# unbekannt (gibt es im Realm hka nicht, wird abgelehnt). Notfall-Login ohne Shibboleth: http://localhost:18080/login?lokal
# Ablauf und Prüfungen: docs/shibboleth.md
#
# Sperre: Mit AD_ENABLED=true (Umgebung oder server/.env) bricht "an" ab. Sonst würde Keycloak Testpersonen wie
# "unbekannt" im echten AD suchen. Für den Test AD_ENABLED=false setzen oder das Test-AD (ldap-test/) eintragen.
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE=(docker compose -f server/compose.yml)
IDP=http://localhost:8181/realms/shib-test
KEYCLOAK=http://localhost:8180/realms/hka

warten() {  # $1 = URL, $2 = Name
  for _ in $(seq 1 60); do
    curl -sf -o /dev/null "$1" && return 0
    sleep 2
  done
  echo "FEHLER: $2 antwortet nicht ($1)" >&2
  exit 1
}

ad_an() {  # AD_ENABLED wie Compose: Umgebung vor server/.env; aus der .env nur diese eine Zeile lesen
  local wert="${AD_ENABLED:-}"
  if [ -z "$wert" ] && [ -f server/.env ]; then
    wert=$(grep -E '^[[:space:]]*AD_ENABLED[[:space:]]*=' server/.env | tail -1 | cut -d= -f2- | tr -d "\"' [:space:]" || true)
  fi
  [ "$wert" = true ]
}

case "${1:-}" in
  an)
    if ad_an; then
      echo "FEHLER: AD_ENABLED=true (echtes AD). Testpersonen wie 'unbekannt' würden dort gesucht." >&2
      echo "        Für den Test AD_ENABLED=false setzen (oder das Test-AD aus ldap-test/ eintragen), dann erneut." >&2
      exit 1
    fi
    echo "==> Test-IdP starten"
    "${COMPOSE[@]}" --profile shib-test up -d test-idp
    warten "$IDP/protocol/saml/descriptor" "Test-IdP"
    zertifikat=$(curl -sf "$IDP/protocol/saml/descriptor" | grep -o '<ds:X509Certificate>[^<]*' | head -1 | cut -d'>' -f2)
    [ -n "$zertifikat" ] || { echo "FEHLER: kein Signatur-Zertifikat in den Metadaten des Test-IdP" >&2; exit 1; }
    echo "==> Keycloak und Gateway mit Shibboleth (Test-IdP) neu erstellen"
    SHIB_ENABLED=true \
    SHIB_SP_ENTITY_ID="$KEYCLOAK" \
    SHIB_ENTITY_ID="$IDP" \
    SHIB_SSO_URL="$IDP/protocol/saml" \
    SHIB_SLO_URL="$IDP/protocol/saml" \
    SHIB_SIGNING_CERT="$zertifikat" \
    SHIB_USERNAME_ATTRIBUTE=uid \
    GW_IDP_HINT=hka-shibboleth \
      "${COMPOSE[@]}" up -d --build --force-recreate keycloak gateway
    warten "$KEYCLOAK/.well-known/openid-configuration" "Keycloak"
    echo "Fertig: http://localhost:18080 meldet über den Test-IdP an (Testpersonen siehe Kopf dieses Skripts)."
    ;;
  aus)
    echo "==> Keycloak und Gateway mit den Werten aus server/.env neu erstellen"
    "${COMPOSE[@]}" up -d --build --force-recreate keycloak gateway
    echo "==> Test-IdP entfernen"
    "${COMPOSE[@]}" --profile shib-test rm -sf test-idp
    warten "$KEYCLOAK/.well-known/openid-configuration" "Keycloak"
    echo "Fertig: Anmeldung wieder wie vorher."
    ;;
  *)
    echo "Aufruf: tools/shib-test.sh an|aus" >&2
    exit 2
    ;;
esac
