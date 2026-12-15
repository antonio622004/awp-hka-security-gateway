# Wer sich per JWT (Rolle "zugang") anmeldet, darf nur mit dem eigenen Schlüssel entschlüsseln: Der Alias-Name ist
# der Claim bao_key aus dem Token. MOUNT_ACCESSOR ersetzt bao_admin.py durch den Accessor von auth/jwt.
path "transit/decrypt/{{identity.entity.aliases.MOUNT_ACCESSOR.name}}" {
  capabilities = ["update"]
}
