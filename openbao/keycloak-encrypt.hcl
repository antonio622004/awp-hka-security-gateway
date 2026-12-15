# Keycloak darf nur verschlüsseln, und nur mit Schlüsseln p-<hash der sub>.
# "create" ist nötig, damit der Schlüssel beim ersten Verschlüsseln entsteht. Kein decrypt, keys, export, sys.
path "transit/encrypt/p-*" {
  capabilities = ["create", "update"]
}
