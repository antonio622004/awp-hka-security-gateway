# Betrieb: Alarme, Ziel-Filter, VM-Härtung (Branch zugang-lokal, nie pushen)

Einfach gehalten, nur Python-Standardbibliothek, lokal lauffähig und später auf die VM übertragbar. Grundlage:
Bauplan Zugangsdienst §7a (`_analyse/entwuerfe/zugang-bauplan.md`).

## Alarm-Wache (`alarm_wache.py`)

| Alarm | Auslöser | Quelle |
|---|---|---|
| `viele-401-403`, `ablehnung-fachsystem`, `lockvogel`, `viele-abrufe`, `viele-personen`, `openbao`, `stopp`, `neustart` | Zeile `ALARM …` des Zugangsdienstes (dort gezählt; Lockvogel, Ablehnung und viele Abrufe sperren nur diese Person) | `docker logs -f zugang` |
| `entschluesseln-ohne-login` | Entschlüsseln mit einem Token, das nicht aus der JWT-Anmeldung der Rolle `zugang` stammt (z. B. Root) | OpenBao-Audit |
| `mehr-entschluesselungen` | mehr Entschlüsselungen bei OpenBao als Zeilen `zugang: entschluesseln` des Dienstes (10 min, 30 s Verzug) | Audit + Dienst-Log |
| `viele-personen` | mehr verschiedene Schlüssel entschlüsselt als `--viele-personen` (10 min) | OpenBao-Audit |
| `openbao` | OpenBao `unhealthy` (versiegelt) | `docker events` |
| `neustart` | Start von Zugangsdienst, OpenBao, Keycloak, Adapter, Simulation | `docker events` |
| nur `--vm`: `neuer-container`, `docker-exec`, `image-pull` | neuer Container, `docker exec`, Image geholt | `docker events` |
| nur `--vm`: `ssh-anmeldung`, `sudo`, `ausgang-verworfen` | SSH-Anmeldung, sudo-Befehl, vom Ziel-Filter verworfenes Paket | `journalctl -f` |
| nur `--vm`: `image-fremd`, `ptrace-erlaubt` | laufendes Image nicht in der Erlaubt-Liste; `ptrace_scope` ≠ 3 (alle 60 s) | `docker inspect`, `/proc` |

Gesperrt wird automatisch nur **je Person** (im Zugangsdienst). Eine Sperre für alle gibt es nur von Hand
(`openbao/bao_admin.py jwt-sperren` oder `versiegeln`): Sonst könnte eine App durch viele Abrufe Mail für alle
abschalten.

Meldungen: je Name höchstens eine in 15 min, danach „N weitere“. Ziele: Datei `~/.local/state/hka-alarme.log` (0600),
Desktop (`notify-send`), und **`ALARM_ZIEL` außerhalb der VM – OFFEN** (`<ALARM_ZIEL>`, z. B.
`syslog+udp://<host>:514` an einen Syslog-Sammler der IT oder Mail über das Relay der Hochschule; heute geht nur
Syslog über UDP, Mail fehlt). Ohne Ziel meldet die Wache beim Start `alarm-ziel-offen`. Meldungen enthalten nie
Passwort, Token, Chiffretext, Befehlszeilen, Benutzernamen oder Adressen.

Lokal: `python3 betrieb/alarm_wache.py` (in einem eigenen Terminal).

## Ziel-Filter nach außen (`ausgang_regeln.py`)

Docker filtert nicht nach Ziel. Das Skript erzeugt Regeln für `DOCKER-USER` (eigene Kette `HKA-AUSGANG`): bestehende
Verbindungen und Verkehr im eigenen Netz durch, erlaubte Ziele durch, alles andere aus dem Netz loggen und verwerfen.
Liste nach `ausgang.conf.beispiel`: Adapter nur bwSync&Share und Raumzeit; Zugangsdienst (`zugang-raus`, heute ohne
Ausgang) nur EWS und ILIAS (`<EWS_HOST>`, `<ILIAS_HOST>`).

Lokal nur erzeugen (`python3 betrieb/ausgang_regeln.py <liste>`); anwenden braucht root (`--anwenden`), lokal nicht
gemacht. Grenzen: Adressen ändern sich (Timer alle 15 min), nur IPv4, DNS läuft über den Docker-Dienst des Rechners.

## VM (`vm_haerten.sh`) – nur Skript und Anleitung, nicht ausgeführt

1. Mit der IT klären: `ALARM_ZIEL` (OFFEN), Erlaubnis für `DOCKER-USER`-Regeln, Benutzer `hka-wache` in den Gruppen
   `docker` (gleichwertig mit root) und `systemd-journal`.
2. Ordner `betrieb/` auf die VM kopieren, `sudo bash betrieb/vm_haerten.sh`. Es setzt `kernel.yama.ptrace_scope = 3`
   (ptrace verboten, zurück nur mit Neustart), legt `/etc/hka/` an und startet `hka-alarm-wache` sowie den Timer
   `hka-ausgang`.
3. `/etc/hka/ausgang.conf` füllen (Platzhalter ersetzen), `/etc/hka/alarm.env` mit `ALARM_ZIEL`.
4. Erlaubt-Liste: `python3 /opt/hka/betrieb/alarm_wache.py --erlaubt-ausgeben` → prüfen →
   `/etc/hka/erlaubte-images.txt`; nach jedem Update der Images neu.
5. Prüfen: `journalctl -u hka-alarm-wache`, `iptables -S HKA-AUSGANG`, `sysctl kernel.yama.ptrace_scope`.

## Prüfen (lokal, ohne VM)

```bash
python3 betrieb/pruefen_alarme.py          # Attrappen (28 Prüfungen)
python3 betrieb/pruefen_alarme.py --echt   # dazu echter Dienst + OpenBao (braucht openbao/haekchen_einrichten.sh)
python3 betrieb/pruefen_betrieb.py         # Ziel-Filter (erzeugen, ohne root), VM-Skript im Testordner
```
