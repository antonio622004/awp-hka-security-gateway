# OpenBao (lokal, Zugangsdienst)

Lokaler Prototyp auf dem Branch `zugang-lokal`, wird nicht gepusht. OpenBao verschlüsselt mit Transit je Person
(Schlüssel `p-<hash>`). Keycloak darf nur verschlüsseln.

- Server-Modus ohne dev, Speicher `raft` im Volume `hka-openbao-data`.
- Nur im Netz `hka-tresor` (`internal`), kein Port auf dem Rechner. Hinweis: Der Rechner selbst erreicht die
  Container-IP (normal bei Docker unter Linux); andere Rechner und Container in anderen Netzen nicht.
- Secrets liegen nur in `~/.config/hka-openbao/` (Ordner 0700, Dateien 0600), nie im Repo:
  `unseal-key`, `keycloak-token`, `keycloak-token.accessor`.
- Es gibt kein dauerhaftes Root-Token. Das Root-Token der Einrichtung wird sofort widerrufen. Admin-Befehle holen
  sich mit dem Unseal-Key ein kurzes Root-Token (`generate-root`) und widerrufen es danach. Das geht nur über einen
  zweiten Listener auf `127.0.0.1:8210` im Container; im Netz bleibt `generate-root` gesperrt.

## Start und Einrichtung

```bash
docker compose -f openbao/compose.yml up -d
python3 openbao/bao_admin.py init      # einmalig: Unseal-Key, Transit, Policy, Keycloak-Token
python3 openbao/bao_admin.py status
```

`einrichten` macht Transit, Policies und Keycloak-Token erneut (mehrfach aufrufbar) und widerruft
liegengebliebene Root-Tokens.

## Unseal

Nach jedem Start oder Neustart ist OpenBao versiegelt:

```bash
python3 openbao/bao_admin.py unseal
```

## Keycloak-Token

Policy `keycloak-encrypt` (`keycloak-encrypt.hcl`): nur `transit/encrypt/p-*` mit `create` und `update`. Laufzeit
12 h, danach neu holen (das alte wird widerrufen):

```bash
python3 openbao/bao_admin.py keycloak-token
```

## Notfall

| Lage | Befehl | Wirkung | Zurück |
|---|---|---|---|
| Keycloak-Token könnte bekannt sein | `bao_admin.py sperren` | Token widerrufen, Keycloak verschlüsselt nichts mehr | `bao_admin.py keycloak-token` |
| Alles anhalten | `bao_admin.py versiegeln` | OpenBao versiegelt, niemand ver- oder entschlüsselt | `bao_admin.py unseal` |

Beides geht sofort und ist umkehrbar. Schlüssel werden nicht gelöscht (`deletion_allowed` bleibt aus).

## Prüfen

```bash
python3 openbao/pruefen.py
```

Prüft die Rechte des Keycloak-Tokens (verschlüsseln geht, entschlüsseln, lesen, löschen, exportieren usw. → 403), die
Erreichbarkeit, Neustart (versiegelt, nach Unseal Daten da) und dass kein Root-Token übrig ist. Das Skript startet
OpenBao einmal neu und löscht am Ende seinen Testschlüssel.
