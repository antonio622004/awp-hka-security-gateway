# Keycloak-Erweiterung Zugang (lokal, Branch zugang-lokal)

Erster Teil: Mapper `hka-bao-key`. Er setzt im Access-Token den Claim `bao_key = p-` + die ersten 32 Hex-Zeichen
von sha256(sub). Der Wert wird berechnet, nicht aus einem Attribut gelesen. Er steht nur im Access-Token und nur,
wenn `aud` den Wert `zugang` enthält (Priorität 100, also nach dem Audience-Mapper). ID-Token, Userinfo und
Introspection bekommen ihn nicht.

Zweiter Teil (Schritt 3b): Authenticator `hka-zugang-form` (aus `UsernamePasswordForm`) und Theme `hka-zugang`
(Eltern-Theme `hka`) mit dem Häkchen „Mein Passwort für diese Sitzung auch für Exchange und ILIAS im Portal
verwenden.“, standardmäßig aus.
- Das Häkchen erscheint nur, wenn dieser Authenticator das Formular baut.
- Nur wenn die Anmeldung geklappt hat und das Häkchen gesetzt ist: Passwort sofort mit Transit (`p-<hash>`)
  verschlüsseln, dann nur `sub`, `sid` und den Chiffretext an den Empfänger schicken.
- Vorerst meldet sich der Authenticator mit dem Keycloak-Token aus Schritt 1 an (Datei im Container). Empfänger ist
  ein Test-Stub (`openbao/zugang_stub.py`). Später kommen das eigene JWT (Weg 3) und der Zugangsdienst (Schritt 5).
- Das Passwort wird nie geloggt und nicht in Sitzungsnotizen abgelegt. Nach dem Verschlüsseln hält der Code keinen
  Verweis mehr. Java-Strings lassen sich aber nicht überschreiben; die Formularwerte der Anfrage hält Keycloak selbst.
- Fehler (OpenBao weg, Token abgelaufen) brechen die Anmeldung nicht ab; die Person ist dann ohne Zugang angemeldet.
- Einstellungen: `spi-authenticator-hka-zugang-form-bao-url`, `-empfaenger-url`, `-token-datei` (lokale Standards).

Modus (Einstellung `modus` am Schritt `hka-zugang-form` im Ablauf, ohne Neustart umschaltbar):
- `haekchen` (Standard ohne Einstellung): wie oben, nur mit Häkchen.
- `automatisch`: **nur für die lokale Demo.** Kein Häkchen. Jede erfolgreiche Anmeldung liefert ab, bei falschem
  Passwort nichts. Unter dem Anmeldeknopf steht: „Ihr Passwort wird für diese Sitzung verschlüsselt für Exchange und
  ILIAS im Portal verwendet.“ (de/en). **Betrieb nur mit Einwilligung (Kunde + IT-Sicherheit).**
- Die Test-Realms stehen auf `automatisch` (`openbao/testrealm.py`, umschalten: `python3 openbao/testrealm.py modus
  haekchen`). `pruefen_haekchen_dienst.py` und `pruefen_durchlauf.py` schalten selbst auf `haekchen` und zurück.
- Laufzeit wie die Sitzung: weg beim Abmelden (Keycloak, Gateway), nach Leerlauf (Gateway meldet `aktiv` bei jeder
  Auffrischung; Dienst `ZUGANG_LEERLAUF_SEKUNDEN` = 1800 + 60), bei `invalid_grant` und spätestens nach der maximalen
  Keycloak-Sitzung (`ssoSessionMaxLifespan` = `ZUGANG_ABLAUF_SEKUNDEN` = 36000).
- Prüfen: `python3 openbao/pruefen_automatisch.py`.

Dritter Teil (Sitzungsende): Event-Listener `hka-zugang-ende`. Beim Ereignis `LOGOUT` schickt er `sub` und `sid`
an den Zugangsdienst (`POST /loeschen`, nur in `hka-tresor`), im Hintergrund; das Abmelden wartet nicht darauf.
- Nur im Test-Realm eingetragen (`eventsListeners`, `openbao/testrealm.py`), nie in `hka`.
- Sitzungen, die ein Admin beendet oder die ablaufen, lösen kein `LOGOUT` aus. Dafür meldet das Gateway das Ende
  selbst, wenn Keycloak die Auffrischung mit `invalid_grant` ablehnt (`GW_ZUGANG_TRESOR_URL`), und beim Abmelden.
- Logs nennen nie Person oder Sitzung. Einstellung: `spi-events-listener-hka-zugang-ende-loeschen-url`.

Einrichten und prüfen: `openbao/haekchen_einrichten.sh`, dann `python3 openbao/pruefen_haekchen.py` und
`python3 openbao/pruefen_netze.py`.

Netze: Keycloak ist nur in `hka-tresor` (verschlüsseln bei OpenBao, „abliefern“ beim Stub), nicht in
`zugang-intern`. Der Stub ist in beiden; „abliefern“ nimmt er nur über `hka-tresor` an (lauscht nur dort, prüft
zusätzlich die Absender-Adresse) und höchstens 4 KB. `zugang-intern` ist später nur Adapter ↔ Zugangsdienst.

## Bauen (ohne Internet, ohne Maven)

```bash
keycloak/erweiterung/bauen.sh        # -> keycloak/erweiterung/build/hka-zugang.jar (+ sha256)
```

`javac --release 21` aus `eclipse-temurin:21-jdk` gegen die JARs aus `quay.io/keycloak/keycloak:26.4` (beide mit
festem Digest im Skript). Der Bau-Container läuft mit `--network none`. Die JAR hat eine feste Zeit, gleicher
Quelltext gibt die gleiche Prüfsumme.

## Einspielen (lokal)

```bash
keycloak/erweiterung/einspielen.sh   # kopiert die JAR nach /opt/keycloak/providers, startet Keycloak neu
```

Der Mapper steht dann in allen Realms zur Auswahl. Benutzt wird er nur in den Test-Realms aus
`openbao/testrealm.py`; der Realm `hka` bleibt unberührt. Wird der Container neu erstellt, ist die JAR weg.

Prüfen: `python3 openbao/pruefen_mapper.py` und `python3 openbao/pruefen_jwt.py`.
