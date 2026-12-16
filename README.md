# HKA Security-Gateway

Einziger Eingang zum HKA-Portal: Anmeldung bei Keycloak (OIDC mit PKCE), Sessions in Redis, frische signierte
Assertions für das Portal und die Apps, Weiterleitung zu Portal (`/`) und Apps (`/apps/<slug>/`).
Das Portal und die Apps haben keine eigene Anmeldung; sie prüfen nur die Assertion des Gateways.

Dieses Repo enthält außerdem die Compose-Bausteine für den Gesamtstart: `gateway/`, `redis/`, `keycloak/`,
`server/` (lokal) und `vm/` (Test-VM). Portal-Backend und bwSync-Adapter kommen per `include` aus ihren Repos.

## Erster Start

Voraussetzungen: Linux, WSL2 oder DevContainer; Docker mit Compose v2; [uv](https://docs.astral.sh/uv/); git.

1. Die Repos **nebeneinander** in einen Ordner klonen (die Compose-Dateien verweisen mit `../` aufeinander):

   ```text
   awp/
   ├── awp-hka-security-gateway/   dieses Repo (Gateway, Redis, Keycloak, server/, vm/)
   ├── awp-hka-intranet-portal/    Portal-Backend und Portal-SDK
   ├── awp-hka-adapter/            bwSync-Adapter
   └── app-syncshare-test/         eine App (oder eine eigene aus dem Golden Master)
   ```

2. Einmalig vorbereiten (überschreibt nichts, gibt keine Secrets aus):

   ```sh
   cd awp-hka-security-gateway
   make server-init
   ```

   Legt Secrets in `server/.secrets/` an (Signierschlüssel, Registry-Token, Adapter-Schlüssel und zufälliges
   Client-Secret), schreibt `server/.env` aus `server/.env.example` und die Datenordner des Portals
   (`awp-hka-intranet-portal/.local/portal/`). Den Adapter-Schlüssel nie neu erzeugen, wenn schon
   bwSync-Zugänge gespeichert sind.

   Für den Zugangsdienst setzt dieser Start die eingerichteten [OpenBao-Netze und Schlüssel](openbao/README.md)
   sowie die lokalen Wheels in `../_analyse/wheels` voraus. `make server-init` allein erzeugt diese nicht.

3. Stack mit OpenBao und Zugangsdienst bauen und starten:

   ```sh
   make server-up      # docker compose -f server/compose.yml up -d --build
   python3 openbao/bao_admin.py unseal
   ```

   Keycloak braucht beim ersten Start 20–40 Sekunden. Dann **http://localhost:18080** öffnen und mit einer
   Testperson aus `keycloak/hka-realm.json` anmelden (nur lokal; Studierende z. B. `alexandru`, `antonio`,
   Verwaltung `admin`, Dokumentation bearbeiten `entwickler`). Keycloak-Konsole: http://localhost:8180 (Benutzer `admin`, Passwort in `server/.env`).

   Der normale Realm `hka` übergibt keine persönlichen Passwörter. Ohne eingerichtetes Fachkonto
   melden Posteingang und Kurse ein fehlendes Konto. Sie zeigen keine Testdaten als Ersatz.

4. Eine App in das Netz `hka-portal-apps` bringen und im Portal registrieren:

   ```sh
   cd ../app-syncshare-test
   make deploy-local   # baut das Image, startet app-syncshare-test, registriert das Manifest
   ```

   Danach steht die App nach einigen Sekunden im Menü: http://localhost:18080/apps/syncshare-test/

5. Optional bwSync: eigenen bwSync&Share-Zugang (Anmeldename und App-Passwort) für die eigene Person hinterlegen:

   ```sh
   docker compose -f server/compose.yml exec adapter python -m app.manage_credentials
   ```

Anhalten: `make server-down` (Volumes und Secrets bleiben). Nach Änderungen in einem der Repos wieder
`make server-up` (baut neu).

## Aufbau

```text
Browser ──► :18080 gateway ──┬─ sessions ──► gateway-redis
   │                         ├─ identity ──► keycloak
   │                         ├─ portal ────► backend (Portal)
   │                         └─ hka-portal-apps ─► app-<slug> ──► adapter ──► bwSync&Share (Internet)
   └──► :8180 keycloak (Anmeldeseite)                ▲ Prober des Portals
```

| Dienst | Herkunft | Aufgabe | Netze | Hostport |
|---|---|---|---|---|
| `gateway` | `gateway/compose.yml` | Anmeldung, Sessions, Assertions, Weiterleitung | default, sessions, identity, portal, hka-portal-apps | `127.0.0.1:18080` |
| `gateway-redis` | `redis/compose.yml` | Sessions (ohne Persistenz) | sessions | – |
| `keycloak` | `keycloak/compose.yml` | IdP, Realm `hka`, Login-Theme | identity, keycloak-port | `127.0.0.1:8180` |
| `backend` | Portal `extras/compose/backend/compose.yml` | Portal: Menü, Registry, Status, Verwaltung | portal, hka-portal-apps | – |
| `adapter` | Adapter `compose.yml` | bwSync&Share per WebDAV | hka-portal-apps, bwsync-egress | – |
| `app-<slug>` | `make deploy-local` der App | die Apps | hka-portal-apps | – |

| Netz | Intern | Wer |
|---|---|---|
| `sessions` | ja | Gateway, Redis |
| `identity` | ja | Gateway, Keycloak |
| `portal` | ja | Gateway, Portal |
| `hka-portal-apps` (fester Name) | ja | Gateway, Portal (Prober), Adapter, Apps |
| `bwsync-egress` | nein | nur Adapter (HTTPS zu bwSync) |
| `default`, `keycloak-port` | nein | nur für die Hostports (an internen Netzen veröffentlicht Docker keine Ports) |

Hostports nur auf Loopback; auf der VM steht nginx mit HTTPS davor (`/` → 18080, `/auth/` → 8180), siehe
[docs/vm.md](docs/vm.md). Persistent: Volume `hka-adapter-data` (verschlüsselte bwSync-Zugänge) und die
Portal-Ordner `manifests`, `status`, `registry`. Secrets sind Dateien außerhalb von Git (`server/.secrets/`,
auf der VM `/srv/portal/gateway/secrets/`).

Werte, die sich zwischen lokal und VM unterscheiden, stehen in `server/.env` bzw. `vm/.env`; alles andere
hat lokale Standardwerte in den Compose-Dateien. Compose liest die `.env` im Ordner der Datei, die man mit
`-f` angibt, für alle eingebundenen Dateien.

## Make-Ziele

| Ziel | Was passiert |
|---|---|
| `make setup` / `make test` | Python-Umgebung (uv) / Tests |
| `make server-init` | lokale Secrets, `server/.env`, Portal-Ordner (einmalig, überschreibt nichts) |
| `make server-up` / `make server-down` | lokalen Stack bauen und starten / anhalten |
| `make vm-images` | Images mit VM-Werten bauen und als ein `tar.gz` speichern (siehe [docs/vm.md](docs/vm.md)) |
| `make vm-check` | `vm/compose.yml` mit `vm/.env.example` prüfen (`docker compose config`) |
| `make keycloak-theme-update THEME_DIST=…` | Kit-Kopie für das Keycloak-Login-Theme aus dem Portal übernehmen |

## Identitätsfluss

1. `/login` erzeugt State, Nonce, PKCE-Verifier und einen browsergebundenen Login-Cookie; Redis speichert die
   Transaktion mit TTL. Anonyme Aufrufe von `/` und `/apps/…` starten die Anmeldung selbst.
2. Keycloak führt den Authorization Code Flow mit S256-PKCE aus. Kein Password Grant.
3. `/oidc/callback` konsumiert die Transaktion einmalig (`GETDEL`), prüft State, ID-Token-Signatur, Issuer,
   Audience, Ablauf und Nonce, rotiert eine bestehende Session und springt geprüft nach `next` zurück.
4. Redis erhält `sub`, Name, die über `GW_ROLES_FILE` gemappten Rollen, CSRF-Token, das ID-Token nur für
   den IdP-Logout und das Refresh-Token nur zum Neulesen der Rollen. Das Access-Token wird nicht gespeichert.
5. Rollen ohne neue Anmeldung (HKA-132): Sind die Rollen älter als `GW_ROLES_REFRESH_SECONDS` (30 s), holt das
   Gateway mit dem Refresh-Token ein neues ID-Token und berechnet die Rollen neu. Lehnt Keycloak ab (gesperrt,
   Sitzung beendet), endet die Session; ist Keycloak nicht erreichbar, antwortet das Gateway mit **503** statt
   alte Rollen zu nutzen. Bei parallelen Anfragen fragt meist nur eine (Sperre in Redis); das ist auch ohne Sperre
   sicher, solange `revokeRefreshToken` im Realm aus ist. Abmelden fragt Keycloak nicht. Sessions von vor
   HKA-132 haben kein Refresh-Token und enden beim nächsten Aufruf (einmal neu anmelden).
6. Jede Anfrage an Portal oder App bekommt eine frische Assertion (60 s), nie aus einem Cache.
7. Abmelden: `POST /logout` löscht Session und Cookie und leitet zum Logout bei Keycloak weiter. Portal und
   Seitenrahmen der Apps schicken es direkt aus einem Dialog; Schutz über CSRF-Wert bzw. Origin und
   `Sec-Fetch-Site` (Details: [docs/gateway-portal.md](docs/gateway-portal.md#abmelden)).
   `GET /logout` zeigt als Fallback eine Bestätigungsseite.
7. Shibboleth der Hochschule (HKA-128, vorbereitet, Standard aus): Keycloak leitet per SAML weiter und verknüpft nur
   mit vorhandenen Konten. Mit `GW_IDP_HINT` geht `/login` direkt dorthin, `/login?lokal` zeigt die Anmeldemaske
   (Notfall-Login). Details: [docs/shibboleth.md](docs/shibboleth.md).

Ungültige oder abgelaufene Sitzung: **401** bzw. neue Anmeldung; Redis-Fehler: **503**, ohne Fallback.
App ohne passende Rolle: **403**. Lädt der Browser eine Seite (`Sec-Fetch-Mode: navigate`, ältere Browser:
GET mit `Accept: text/html`), kommt die Portal-Seite „Kein Zugriff“ wie bei der Statusseite; API-Aufrufe
(`fetch`, `curl`) bekommen JSON (`application/problem+json`).
Ausgestellte Assertions sind bis zu ihrem Ablauf gültig. Noch nicht umgesetzt: Backchannel Logout,
globale Sperren, Login-Rate-Limits und getrennte Origins für Apps (siehe Browser-Isolation in
[docs/gateway-portal.md](docs/gateway-portal.md#netz-und-betrieb)).

## Konfiguration

Standardwerte aus `gateway/compose.yml` (lokal); die VM überschreibt sie in `vm/.env`.

| Variable | Bedeutung | Standard |
|---|---|---|
| `GW_PUBLIC_URL` | öffentliche Origin (VM: HTTPS) | `http://localhost:18080` |
| `GW_ASSERTION_ISSUER` | `iss` der Assertions | `GW_PUBLIC_URL` + `/` |
| `GW_COOKIE_SECURE` | Secure-Cookies (VM: `true`) | `false` |
| `GW_OIDC_ISSUER` | Issuer, wie der Browser Keycloak sieht | `http://localhost:8180/realms/hka` |
| `GW_OIDC_DISCOVERY_URL` | Discovery intern | `http://keycloak:8080/realms/hka/.well-known/…` |
| `GW_OIDC_CLIENT_ID` | Client im Realm | `portal` |
| `GW_IDP_HINT` | Alias des IdP in Keycloak (`hka-shibboleth`): Anmeldung direkt dorthin, `/login?lokal` ohne | leer (Maske) |
| `GW_APP_DOMAIN` | P16 (im Aufbau): jede App zusätzlich unter `<slug>.<app-domain>` ohne Pfad-Präfix, z. B. `kurse.apps.localhost`. Der App-Host hat ein eigenes Cookie (`__Host-hka_gateway_app`, eigene ID); ohne es holt er per Einmal-Code die Sitzung vom Portal-Host (`/_gateway/app-login`, `/_gateway/app-session`). Abmelden beendet alle App-IDs. Schreibende Anfragen (POST, PUT, PATCH, DELETE) an einen App-Host nur mit `Origin` (sonst `Referer`) genau dieses Hosts, sonst 403. Das Design-Kit `/_portal/static/…` kommt auch auf dem App-Host vom Portal: nur GET und HEAD, ohne Cookies und Assertion, ohne `Set-Cookie`. Die im Portal gewählte Sprache (de/en) wandert im Einmal-Code mit; der App-Host setzt dann sein eigenes Sprach-Cookie. Das Portal darf nicht unter dieser Domain liegen | leer (Apps nur unter `/apps/<slug>/`) |
| `GW_SESSION_SECONDS` / `GW_SESSION_IDLE_SECONDS` | höchstens / Leerlauf | 8 h / 30 min |
| `GW_ASSERTION_SECONDS` | Laufzeit einer Assertion | 60 s |
| `GW_ROLES_REFRESH_SECONDS` | Rollen höchstens so alt, dann neu bei Keycloak lesen (1–60; nicht in Compose) | 30 s |
| `GW_DEMO_ENABLED` | Testendpunkt `/demo` | `false` |
| `GW_MAX_INFLIGHT` / `GW_QUEUE_SECONDS` | gleichzeitige Anfragen / längste Wartezeit auf einen Platz (höchstens 4 s). Wer keinen Platz bekommt, erhält die 503-Seite mit `Retry-After: 2`; `/healthz` zählt nicht mit | 256 / 2 s |
| `GW_LOG_LEVEL` | Log-Stufe (loguru): `INFO`, `DEBUG` schreibt eine Zeile je Anfrage | `INFO` |
| `GW_ROLES_FILE`, `GW_ROLE_VOCABULARY` | Zuordnung IdP-Claims → Rollen (`roles.yml` aus dem Portal), erlaubte Rollen | fest |
| `GW_PORTAL_UPSTREAM`, `GW_REGISTRY_URL`, `GW_APP_UPSTREAM` | Portal und Apps intern | `http://backend:8000`, `http://app-{slug}:8080` |
| `*_SOURCE` in `.env` | Pfade der Secret-Dateien und von `roles.yml` auf dem Host | – |

**Last (HKA-163, lokal gemessen, ein Prozess, Nutzer sehen `/` und `/me`):** Bis 1000 gleichzeitige Personen p95 unter
100 ms ohne Fehler (800: 20 ms, 1000: 39 ms). Die Grenze liegt bei etwa 250 Anfragen je Sekunde und einem Prozess; darüber
beantwortet das Gateway die Überzahl nach höchstens 2 s mit der 503-Seite statt sie in eine Schlange zu stellen (bis 1500
Personen höchstens 3,6 s). Offene Dateien: das Limit des Containers steht auf 65536 (`ulimits.nofile` in
`gateway/compose.yml`); mit dem Standard von 1024 brach das Gateway bei etwa 1000 Personen mit `Too many open files` ein.
Mehrere Worker sind nicht eingerichtet: Zustand je Prozess (u. a. der Entwicklungsschlüssel von `assertion_keys.py`)
müsste dafür zuerst geprüft werden.

Produktions-Cookies heißen `__Host-hka_gateway_sid` / `__Host-hka_gateway_login` / `__Host-hka_gateway_lang`
(Secure, HttpOnly, SameSite=Lax, Path=/). Signierschlüssel werden nie spontan erzeugt; ohne lesbaren Schlüssel startet der
Dienst nicht. Zugriffslogs enthalten nur Request-ID, Methode, Pfad und Status.

## Sprache (Deutsch und Englisch, HKA-101)

Das Gateway entfernt Cookies auf dem Weg zu Portal und Apps. Darum speichert es die Sprachwahl selbst:

- `GET /sprache/<de|en>?next=<Pfad>` setzt das Cookie `hka_gateway_lang` (ein Jahr) und leitet mit 303 zum Pfad zurück
  (`redirects.sanitize_return`: nur Pfade auf diesem Server, sonst `/`). Ein anderer Code ergibt 404. Der Umschalter im Portal
  ruft diese Adresse (Portal-Konfiguration `language_switch: true`).
- Die Sprache einer Anfrage ist das Cookie, sonst die erste unterstützte Sprache aus `Accept-Language` (`en-GB` zählt als `en`),
  sonst Deutsch (`language.pick_language`).
- Portal und Apps bekommen sie als `Accept-Language: de` oder `en`; die mitgeschickte Kopfzeile wird ersetzt. Das SDK der Apps
  und das Portal lesen nur diese Kopfzeile. Das Menü des SDK (`GET /nav` mit Bearer-Token) bleibt unverändert, das SDK schickt die
  Sprache selbst mit.
- Beim Login schickt das Gateway `ui_locales=<de|en>` an Keycloak. Realm (`supportedLocales`) und Theme `hka`
  (`locales=de,en`, `messages_en.properties`) haben beide Sprachen.
- Die Bestätigungsseite von `GET /logout` gibt es in beiden Sprachen.

## Fehlerseiten (HKA-142)

Bei 401, 403, 404 und 503 liefert das Gateway an Browser eine Seite im HKA-Design (`error_pages.py`), sonst weiter
`application/problem+json`:

- HTML nur, wenn der `Accept`-Header `text/html` enthält (wie im SDK). `application/json` und `*/*` bekommen JSON.
  Alle anderen Statuscodes bleiben JSON.
- Die Seite zeigt nur Status, einen festen Text in der Sprache der Anfrage (siehe oben) und die Fehlernummer
  (`X-Request-Id`). Die Ausnahme selbst, Hostnamen und Tokens erscheinen nie. Sie braucht weder Redis noch eine Sitzung.
  Schlägt das Erzeugen fehl, kommt das JSON.
- Stylesheet und Schriften liefert das Gateway unter `/_gateway/kit/` aus (feste Dateiliste, ohne Anmeldung). Es sind
  die Dateien aus `keycloak/theme-kit/` (Aktualisierung: `make keycloak-theme-update`); das Image enthält sie unter
  `/app/kit` (`GW_KIT_DIR`). Nur diese Antworten erlauben `style-src 'self'; font-src 'self'`; die übrigen behalten
  `default-src 'none'`. Der Pfad `/_gateway/` gehört dem Gateway und wird nicht ans Portal weitergegeben.

## Assertionvertrag

`/.well-known/jwks.json` liefert die öffentlichen RSA-Schlüssel (aktuell sowie optional nächster/vorheriger)
mit `kid`, `use=sig`, `alg=RS256` und `Cache-Control: public, max-age=300`.

* Portal-UI: `aud=hka-portal-ui`, `token_use=portal-ui`, dazu `csrf` der Session.
* Apps: `aud=[slug, "portal"]`, bei Adapterrechten zusätzlich `"adapters"`, `azp=slug`, `scp` aus dem Manifest
  (vom Portal entschieden). Rollen gefiltert mit `GW_ROLE_VOCABULARY`. `portal` erlaubt nur die SDK-Navigation.
* Gemeinsam: `iss`, `sub`, `name`, `roles`, `iat`, `exp`, `jti`, `v: 1`.

Den Vertrag mit dem Portal (Entscheidungs-API, CSRF, Abmelden, Netze) beschreibt
[docs/gateway-portal.md](docs/gateway-portal.md).

## Sessions in Redis

* `hka-gateway:v2:sess:<sid>`: Hash mit sub, name, roles, roles_at, csrf, created, last_seen, refresh_token,
  optional id_token; EXPIRE
  für Inaktivität. Aktivität verlängert höchstens einmal pro `GW_SESSION_TOUCH_SECONDS`, nie über die
  absolute Laufzeit hinaus.
* `hka-gateway:v2:usr:<sha256(sub)>:sessions`: Set mit Session-IDs.
* `hka-gateway:v2:oidc:<lid>`: Einmaltransaktion der Anmeldung (GETDEL).
* `hka-gateway:v2:refresh:<sid>`: Sperre beim Neulesen der Rollen (15 s).

Redis läuft ohne Persistenz: Nach einem Neustart müssen sich alle neu anmelden. Bekannt und nicht umgesetzt:
atomarer Touch nur bestehender Sessions, Begrenzung der Redis-TTL auf die Restlaufzeit, Bereinigung des
Benutzerindex, administrativer Widerruf.

## Tests

```sh
make setup
make test
```

Die Tests prüfen auch die Compose-Struktur mit `docker compose config` (ohne Dienste zu starten) und den
Vertrag mit dem Portal; dafür müssen Docker und die Nachbar-Repos vorhanden sein, sonst werden diese Tests
übersprungen. `tools/smoke.py` ist ein Browser-Formular-Test gegen ein laufendes Gateway mit
`GW_DEMO_ENABLED=true` (`GW_TEST_USERNAME`, `GW_TEST_PASSWORD_FILE`).

## Weitere Dokumente

* [docs/gateway-portal.md](docs/gateway-portal.md): Vertrag Gateway ↔ Portal, CSRF, Abmelden, Netze, häufige Fehler
* [docs/vm.md](docs/vm.md): Test-VM Schritt für Schritt
* [docs/shibboleth.md](docs/shibboleth.md): Shibboleth vorbereiten (HKA-128), lokaler Test-IdP, Liste für die IT
* Historisch (Migration November 2026): [analysis.md](docs/analysis.md), [migration-parity.md](docs/migration-parity.md),
  [internal-registry.md](docs/internal-registry.md), [proxy-decision-b.md](docs/proxy-decision-b.md)
