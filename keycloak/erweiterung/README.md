# Keycloak-Erweiterung Zugang (lokal, Branch zugang-lokal)

Erster Teil: Mapper `hka-bao-key`. Er setzt im Access-Token den Claim `bao_key = p-` + die ersten 32 Hex-Zeichen
von sha256(sub). Der Wert wird berechnet, nicht aus einem Attribut gelesen. Er steht nur im Access-Token und nur,
wenn `aud` den Wert `zugang` enthält (Priorität 100, also nach dem Audience-Mapper). ID-Token, Userinfo und
Introspection bekommen ihn nicht.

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
