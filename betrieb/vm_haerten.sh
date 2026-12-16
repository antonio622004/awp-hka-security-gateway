#!/usr/bin/env bash
# VM härten und Alarm-Wache einrichten (Branch zugang-lokal). NICHT lokal ausführen; auf der VM nur mit root und
# nach Absprache. Zum Testen mit ZIEL_WURZEL=<leerer Ordner>: schreibt alle Dateien dorthin und ruft weder sysctl
# noch systemctl auf (betrieb/pruefen_vm.py).
#
# 1. ptrace verbieten: kernel.yama.ptrace_scope = 3 (kein Prozess darf einen anderen untersuchen, auch root nicht;
#    zurück nur mit Neustart der VM). Container: cap_drop ALL nimmt CAP_SYS_PTRACE ohnehin.
# 2. Alarm-Wache als systemd-Dienst hka-alarm-wache (Benutzer hka-wache, Gruppen docker und systemd-journal).
#    Achtung: Die Gruppe docker ist gleichwertig mit root. Die Wache liest nur, aber wer ihr Konto übernimmt, hat root.
# 3. Ziel-Filter nach außen: hka-ausgang.service (einmal, root) + Timer alle 15 min (Adressen können sich ändern).
# 4. Erlaubt-Liste der Images: /etc/hka/erlaubte-images.txt (aus „alarm_wache.py --erlaubt-ausgeben“, prüfen!).
#
# OFFEN: ALARM_ZIEL (Stelle außerhalb der VM, z. B. syslog+udp://<host>:514) mit der IT klären; bis dahin steht
# <ALARM_ZIEL> in /etc/hka/alarm.env und die Wache meldet „alarm-ziel-offen“.
set -euo pipefail
WURZEL="${ZIEL_WURZEL:-}"
QUELLE="$(cd "$(dirname "$0")" && pwd)"
if [ -z "$WURZEL" ] && [ "$(id -u)" != 0 ]; then echo "nur als root (oder ZIEL_WURZEL zum Testen)" >&2; exit 1; fi

install -d -m 0755 "$WURZEL/etc/sysctl.d" "$WURZEL/etc/systemd/system" "$WURZEL/etc/hka" "$WURZEL/opt/hka/betrieb"
install -m 0644 "$QUELLE/alarm_wache.py" "$QUELLE/ausgang_regeln.py" "$WURZEL/opt/hka/betrieb/"

cat > "$WURZEL/etc/sysctl.d/90-hka-ptrace.conf" <<'EOF'
# ptrace verbieten (HKA, betrieb/vm_haerten.sh); zurück nur mit Neustart
kernel.yama.ptrace_scope = 3
EOF

[ -e "$WURZEL/etc/hka/alarm.env" ] || install -m 0600 /dev/stdin "$WURZEL/etc/hka/alarm.env" <<'EOF'
# OFFEN: Ziel außerhalb der VM, z. B. ALARM_ZIEL=syslog+udp://<host>:514
ALARM_ZIEL=
EOF
[ -e "$WURZEL/etc/hka/ausgang.conf" ] || install -m 0644 "$QUELLE/ausgang.conf.beispiel" "$WURZEL/etc/hka/ausgang.conf"
[ -e "$WURZEL/etc/hka/erlaubte-images.txt" ] || install -m 0644 /dev/stdin "$WURZEL/etc/hka/erlaubte-images.txt" <<'EOF'
# Erlaubte Images (RepoDigest name@sha256:… oder Image-ID sha256:…), eine Zeile je Image.
# Erzeugen: python3 /opt/hka/betrieb/alarm_wache.py --erlaubt-ausgeben  (Ausgabe prüfen, dann hier eintragen)
EOF

cat > "$WURZEL/etc/systemd/system/hka-alarm-wache.service" <<'EOF'
[Unit]
Description=HKA Alarm-Wache (Docker-Ereignisse, Dienst-Logs, OpenBao-Audit, Journal, Images, ptrace)
After=docker.service
Requires=docker.service

[Service]
User=hka-wache
SupplementaryGroups=docker systemd-journal
EnvironmentFile=/etc/hka/alarm.env
ExecStart=/usr/bin/python3 /opt/hka/betrieb/alarm_wache.py --vm --erlaubt /etc/hka/erlaubte-images.txt --datei /var/lib/hka-wache/alarme.log
StateDirectory=hka-wache
StateDirectoryMode=0700
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

cat > "$WURZEL/etc/systemd/system/hka-ausgang.service" <<'EOF'
[Unit]
Description=HKA Ziel-Filter nach außen (DOCKER-USER)
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/hka/betrieb/ausgang_regeln.py /etc/hka/ausgang.conf --anwenden
EOF

cat > "$WURZEL/etc/systemd/system/hka-ausgang.timer" <<'EOF'
[Unit]
Description=HKA Ziel-Filter regelmäßig erneuern (Adressen können sich ändern)

[Timer]
OnBootSec=1min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
EOF

if [ -n "$WURZEL" ]; then
  echo "Testmodus: Dateien in $WURZEL, nichts aktiviert"
  exit 0
fi
id hka-wache >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hka-wache
sysctl --load /etc/sysctl.d/90-hka-ptrace.conf
systemctl daemon-reload
systemctl enable --now hka-ausgang.timer hka-alarm-wache.service
echo "eingerichtet; ALARM_ZIEL in /etc/hka/alarm.env ist OFFEN, Erlaubt-Liste füllen"
