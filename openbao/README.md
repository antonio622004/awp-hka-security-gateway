# OpenBao (lokal, Zugangsdienst)

OpenBao verschlüsselt mit Transit je Person
(Schlüssel `p-<hash>`). Keycloak darf nur verschlüsseln.

- Server-Modus ohne dev, Speicher `raft` im Volume `hka-openbao-data`.
- Nur im Netz `hka-tresor` (`internal`), kein Port auf dem Rechner. Hinweis: Der Rechner selbst erreicht die
  Container-IP (normal bei Docker unter Linux); andere Rechner und Container in anderen Netzen nicht.
- Secrets liegen nur in `~/.config/hka-openbao/` (Ordner 0700, Dateien 0600), nie im Repo:
  `unseal-key` (seit Weg 3 kein Keycloak-Token mehr).
- Es gibt kein dauerhaftes Root-Token. Das Root-Token der Einrichtung wird sofort widerrufen. Admin-Befehle holen
  sich mit dem Unseal-Key ein kurzes Root-Token (`generate-root`) und widerrufen es danach. Das geht nur über einen
  zweiten Listener auf `127.0.0.1:8210` im Container; im Netz bleibt `generate-root` gesperrt.

## Start und Einrichtung

```bash
make server-up
python3 openbao/bao_admin.py unseal
python3 openbao/bao_admin.py status
```

Der normale Stack verwendet die bestehenden Volumes `hka-openbao-data` und `hka-openbao-audit` sowie
die internen Netze `hka-tresor`, `zugang-intern` und `zugang-sim`. Ein vorhandenes Volume nicht neu initialisieren.
In `server/.env` müssen `ZUGANG_UID`, `ZUGANG_GID`, die IPv4-Netze `ZUGANG_TRESOR_NETZ` und
`ZUGANG_INTERN_NETZ` sowie die Dateipfade `ZUGANG_ZUG_PRIVAT` und `ZUGANG_KEYCLOAK_PUBKEY` gesetzt sein.

`einrichten` macht Transit, Policies und Keycloak-Token erneut (mehrfach aufrufbar) und widerruft
liegengebliebene Root-Tokens.

## Unseal

Nach jedem Start oder Neustart ist OpenBao versiegelt:

```bash
python3 openbao/bao_admin.py unseal
```

Solange OpenBao versiegelt ist, meldet Docker den Container als `unhealthy` (Healthcheck ohne `sealedcode`, also
503). So fällt ein vergessenes Unseal oder ein Notfall-Versiegeln auf (Alarm `openbao` im Bauplan).

## Keycloak-Token

Policy `keycloak-encrypt` (`keycloak-encrypt.hcl`): nur `transit/encrypt/p-*` mit `create` und `update`.

Weg 3: Keycloak hat kein langes Token. Je Übergabe signiert es ein eigenes JWT mit dem Realm-Schlüssel
(`aud=openbao-keycloak`, `sub=hka-zugang-keycloak`, 30 s) und meldet sich an der JWT-Rolle `keycloak` an. Das Token
daraus hat nur `keycloak-encrypt`, gilt 60 s und genau einen Aufruf. `bao_admin.py jwt` richtet beide Rollen ein und
widerruft ein altes 12-h-Token, falls es noch eins gibt. Prüfen: `python3 openbao/pruefen_weg3.py`.

## JWT-Anmeldung (Öffnen nur für die eigene Person)

Wer ein Keycloak-Token mit `aud=zugang` und Claim `bao_key` vorlegt, bekommt über die Rolle `zugang` ein
OpenBao-Token, das nur `transit/decrypt/<bao_key>` darf (Policy `zugang-decrypt.hcl`, Platzhalter über den
Alias-Namen). Das Token lebt höchstens 60 s, ist nicht verlängerbar (ohne default-Policy) und nur einmal nutzbar.
Geprüft werden Signatur, Issuer, `aud`, `exp` (5 s Toleranz) und die Form `p-*` des `bao_key`.

Schlüssel: fester öffentlicher Schlüssel statt JWKS. Grund: Keycloak muss dafür nicht ins Netz `hka-tresor`, und
OpenBao baut keine Verbindung nach außen auf. Nachteil: Dreht Keycloak den Schlüssel, `bao_admin.py jwt` neu
ausführen.

`bao_key` setzt der Mapper `hka-bao-key` aus `keycloak/erweiterung/` (berechnet aus sub, nicht aus einem
Attribut). Vorerst nur in eigenen Test-Realms ohne AD:

```bash
keycloak/erweiterung/bauen.sh && keycloak/erweiterung/einspielen.sh
python3 openbao/testrealm.py           # Realms zugang-test und zugang-fremd, Personen zugang-a/-b
python3 openbao/bao_admin.py jwt       # Issuer, Schlüssel, Rolle zugang, Policy zugang-decrypt
python3 openbao/pruefen_jwt.py         # gut 1 Minute
python3 openbao/pruefen_mapper.py      # bao_key = Hash von sub, nur bei aud=zugang, Attribut wirkt nicht
```

Passwörter der Testpersonen nur in `~/.config/hka-openbao/testpersonen.json` (0600). Der Realm `hka` bleibt unberührt.

## Audit

Jede Anfrage steht als JSON-Zeile in `/openbao/logs/audit.log` (Volume `hka-openbao-audit`, 0600, nur OpenBao). Werte
(Passwort, Chiffretext, Tokens, Ausweis) stehen nur als `hmac-sha256:…` darin (`log_raw` aus), die Pfade im Klartext
(z. B. `transit/decrypt/p-…`). Eingestellt in `config.hcl`; über die API lässt OpenBao kein weiteres Audit-Gerät zu.
Grenze: Das Log wächst; Rotieren (z. B. `logrotate` mit `SIGHUP`) ist für die VM offen.

## Notfall

| Lage | Befehl | Wirkung | Zurück |
|---|---|---|---|
| Keycloak soll nichts mehr verschlüsseln | `bao_admin.py sperren` | Rolle `keycloak` gelöscht, Keycloak verschlüsselt nichts mehr | `bao_admin.py jwt` |
| Öffnen stoppen | `bao_admin.py jwt-sperren` | Rolle `zugang` gelöscht, niemand bekommt ein Token zum Entschlüsseln | `bao_admin.py jwt` |
| Alles anhalten | `bao_admin.py versiegeln` | OpenBao versiegelt, niemand ver- oder entschlüsselt | `bao_admin.py unseal` |

Alles geht sofort und ist umkehrbar. Schlüssel werden nicht gelöscht (`deletion_allowed` bleibt aus).

## Prüfen

```bash
python3 openbao/pruefen.py
```

Prüft die Rechte der Policy `keycloak-encrypt` mit einem Wegwerf-Token (5 min, danach widerrufen; verschlüsseln geht, entschlüsseln, lesen, löschen, exportieren usw. → 403), die
Erreichbarkeit, Neustart (versiegelt, nach Unseal Daten da) und dass kein Root-Token übrig ist. Das Skript startet
OpenBao einmal neu und löscht am Ende seinen Testschlüssel.

```bash
python3 openbao/pruefen_health.py    # Neustart → versiegelt → unhealthy; Unseal → healthy (gut 30 s)
python3 openbao/pruefen_audit.py     # Audit an, nur HMAC, nicht über die API änderbar
python3 openbao/pruefen_automatisch.py  # Modus automatisch (nur Demo): Hinweis, Abmelden, Leerlauf
python3 openbao/testrealm.py gateway  # einmal: Scope zugang und Client zugang-gateway im Test-Realm
python3 openbao/pruefen_weg3.py     # Weg 3: Rolle keycloak, kein langes Token, Anmeldung → JWT-Login → abliefern
uv run --offline python openbao/pruefen_durchlauf.py  # Anmeldung mit Häkchen bis zu den Mails (Image hka/adapter:zugang-lokal)
```

`pruefen_haekchen.py` und `pruefen_netze.py` gehören zur Stub-Zeit (Container `zugang-stub`) und laufen nicht mehr;
ihre Nachfolger sind `pruefen_haekchen_dienst.py` und `pruefen_netze_dienst.py`.

**zug je Anfrage (Fix A):** Das Gateway speichert das Keycloak-Token nur als inneres JWE und packt es bei **jeder**
App-Anfrage in eine neue Hülle (JWE, `cty=zug+json`) mit zufälliger `jti`, 10 s Laufzeit und dem Slug der App. Der
Zugangsdienst nimmt jede Hülle nur einmal und nur für diese App an (`pruefen_zugang.py`, Durchlauf).
