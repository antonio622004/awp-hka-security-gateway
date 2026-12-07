# Shibboleth vorbereiten (HKA-128)

Keycloak kann das Shibboleth der Hochschule als Identity Provider (SAML) nutzen. Das ist **vorbereitet und aus**
(`SHIB_ENABLED=false`): Ohne Werte in der `.env` läuft die Anmeldung wie bisher. Der echte Anschluss braucht Werte
von der IT (Liste unten) und eine dauerhafte Datenbank für Keycloak (HKA-126).

## Ablauf

1. `/login` im Gateway leitet zu Keycloak, mit `GW_IDP_HINT=hka-shibboleth` direkt weiter zu Shibboleth.
2. Keycloak schickt den Browser mit einer SAML-Anfrage zum IdP. Dort meldet sich die Person an.
3. Der IdP schickt die signierte Antwort über den Browser zurück an Keycloak (POST-Binding). Keycloak prüft die
   Signatur mit `SHIB_SIGNING_CERT`.
4. Den Benutzernamen liest Keycloak aus dem Attribut `SHIB_USERNAME_ATTRIBUTE` (Standard `uid`). Er muss dem
   `sAMAccountName` im AD entsprechen.
5. Erste Anmeldung: Keycloak sucht ein **vorhandenes** Konto mit diesem Namen (AD über die LDAP-Anbindung oder lokal)
   und verknüpft es automatisch. Gibt es keins, wird die Anmeldung abgelehnt. Neue Konten legt Keycloak nie an.
6. `sub`, Name und Attribute (`hka_konto`, `title`) kommen aus dem verknüpften Konto, also genau wie bei der Anmeldung
   über das AD. Rollen vergibt das Gateway wie bisher (`roles.yml`).

Keycloak und der IdP sprechen nie direkt miteinander, alles läuft über den Browser.

## Einschalten

Werte nur in `server/.env` bzw. `vm/.env`, nie im Repository:

| Variable | Bedeutung |
|---|---|
| `SHIB_ENABLED` | `true` schaltet den Provider `hka-shibboleth` ein (Standard `false`) |
| `SHIB_SP_ENTITY_ID` | Entity-ID unseres SP (Keycloak), z. B. die Adresse des Realms `…/realms/hka` |
| `SHIB_ENTITY_ID` | Entity-ID des IdP |
| `SHIB_SSO_URL` | Single-Sign-On-Adresse des IdP (POST-Binding) |
| `SHIB_SLO_URL` | Single-Logout-Adresse des IdP |
| `SHIB_SIGNING_CERT` | Signatur-Zertifikat des IdP, einzeilig ohne `BEGIN`/`END`-Zeilen |
| `SHIB_USERNAME_ATTRIBUTE` | Attribut mit dem Benutzernamen (Standard `uid`) |
| `GW_IDP_HINT` | `hka-shibboleth`: Gateway leitet direkt zu Shibboleth (nur zusammen mit `SHIB_ENABLED=true`; ist der Provider aus, ignoriert Keycloak den Hinweis und zeigt die Maske) |

Danach Keycloak und Gateway neu erstellen (`docker compose … up -d --force-recreate keycloak gateway`).

## Notfall-Login

Mit `GW_IDP_HINT` sieht niemand mehr die Anmeldemaske von Keycloak. Notfall-Admins und lokale Testpersonen melden
sich über **`/login?lokal`** an: Das Gateway lässt dann den Hinweis weg, Keycloak zeigt die Maske. Der
Brute-Force-Schutz des Realms gilt dort wie bisher. Den Provider zeigt die Maske nicht an (`hideOnLogin`).

## Abmelden

Das Gateway meldet bei Keycloak ab (wie bisher). Keycloak schickt die Abmeldung per SAML an `SHIB_SLO_URL` weiter,
danach ist die Person auch beim IdP abgemeldet.

## Wenn der IdP nicht erreichbar ist

Keycloak leitet den Browser bei SAML direkt zum IdP weiter und kann einen Ausfall nicht erkennen. Der Browser zeigt
dann seinen eigenen Verbindungsfehler. Eine Sitzung entsteht weder in Keycloak noch im Gateway. Notfall-Admins kommen
weiter über `/login?lokal` hinein.

## Bewusst offen

- **Schlüssel unseres SP:** Keycloak läuft ohne Datenbank-Volume (`start-dev`). Die Realm-Schlüssel und damit unsere
  SP-Metadaten ändern sich bei jedem Neuerstellen des Containers. Bei der IT erst eintragen, wenn Keycloak eine
  dauerhafte Datenbank hat (HKA-126).
- **Attribute aus dem IdP, neue Personen:** Es gibt keine Mapper für Attribute des IdP. Personen ohne Konto im AD
  werden abgelehnt. Beides kommt mit der festen Nutzerkennung (HKA-145).
- **Plattform-Rechte** (`eduPersonEntitlement`) übernimmt Keycloak nie vom IdP.
- **Zertifikatswechsel beim IdP:** `SHIB_SIGNING_CERT` in der `.env` ersetzen und Keycloak neu erstellen.
- **Verknüpfungen** liegen in der Datenbank von Keycloak. Ohne Datenbank-Volume gehen sie beim Neuerstellen verloren
  und werden bei der nächsten Anmeldung automatisch neu angelegt; `sub` bleibt gleich.

## Liste für die IT

Was wir brauchen:

- Metadaten des IdP (URL oder Datei): Entity-ID, SSO- und SLO-Adresse, Signatur-Zertifikat.
- Freigabe dieser Attribute für unseren SP:
  - Benutzername wie `sAMAccountName` im AD (z. B. `uid`); Name des Attributs für `SHIB_USERNAME_ATTRIBUTE`,
  - `eduPersonUniqueId`: feste Kennung, die nie neu vergeben wird (damit die Verknüpfung später nicht am
    Benutzernamen hängt, HKA-145),
  - `eduPersonAffiliation` (für später, HKA-145),
  - `givenName`, `sn`.
- NameID-Format `persistent`.
- Signierte Antworten (Assertions).
- Anbindung lokal oder über die DFN-AAI.

Was die IT von uns bekommt:

- Unsere SP-Metadaten: `<Keycloak-Adresse>/realms/hka/broker/hka-shibboleth/endpoint/descriptor` (erst mit dauerhafter
  Datenbank, siehe oben).
- Rücksprung- und Logout-Adresse: `<Keycloak-Adresse>/realms/hka/broker/hka-shibboleth/endpoint`.

## Lokal ausprobieren (Test-IdP)

Ein zweites Keycloak spielt das Shibboleth der Hochschule (Dienst `test-idp`, Profil `shib-test` in
`server/compose.yml`, Realm `server/test-idp/realm.json`, Adresse `http://localhost:8181`). Es läuft nur lokal und
kommt nie auf die VM oder ins Betriebspaket.

```bash
make server-up              # falls der lokale Stack noch nicht läuft
tools/shib-test.sh an       # Test-IdP starten, Keycloak und Gateway mit Shibboleth neu bauen und erstellen
tools/shib-test.sh aus      # zurück zu den Werten aus server/.env, Test-IdP entfernen
```

`server/.env` bleibt dabei unverändert. Steht dort `AD_ENABLED=true` (echtes AD), bricht `an` ab: Sonst würde
Keycloak Testpersonen wie `unbekannt` im echten AD suchen. Für den Test `AD_ENABLED=false` setzen oder das Test-AD aus
`ldap-test/` eintragen. Testpersonen beim Test-IdP (Passwort wie lokal, also gleich dem Namen):

| Person | Im Realm `hka` | Erwartung |
|---|---|---|
| `alexandru` | Student | verknüpft, Rolle `student` |
| `neumann` | Professor | verknüpft, Rollen `employee`, `professor` |
| `lehrbeauftragte` | Lehrbeauftragte | verknüpft, Rollen `employee`, `lecturer` |
| `unbekannt` | gibt es nicht | abgelehnt: „… ist nicht vorhanden“ |

## Testanleitung (Prüfprotokoll)

Voraussetzung: `tools/shib-test.sh an` ist gelaufen. Jede Zeile mit Datum, Ergebnis und Name festhalten.

| Nr. | Schritt | Erwartet |
|---|---|---|
| 1 | `http://localhost:18080` im privaten Fenster öffnen | Anmeldeseite des Test-IdP (Port 8181), nicht die Maske von Keycloak |
| 2 | Als `neumann` anmelden, dann `http://localhost:18080/me` | `sub` wie bei der lokalen Anmeldung von `neumann`, Rollen `employee`, `professor` |
| 3 | Abmelden, dann erneut `http://localhost:18080` | Test-IdP fragt wieder nach dem Passwort |
| 4 | Als `unbekannt` anmelden | Keycloak: „… ist nicht vorhanden“, keine Sitzung |
| 5 | `http://localhost:18080/login?lokal` | Anmeldemaske von Keycloak, lokale Anmeldung (z. B. `admin`) klappt |
| 6 | `docker compose -f server/compose.yml --profile shib-test stop test-idp`, dann `http://localhost:18080` | Verbindungsfehler im Browser, keine Sitzung |
| 7 | `tools/shib-test.sh aus`, dann `http://localhost:18080` | Anmeldemaske von Keycloak wie vorher |
