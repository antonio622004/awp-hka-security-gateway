# OpenBao-Server (lokal). Kein TLS: nur im internen Netz hka-tresor erreichbar, kein Port auf dem Rechner.
ui            = false
disable_mlock = true        # Container ohne IPC_LOCK; Swap ist in compose.yml aus
log_level     = "warn"
api_addr      = "http://openbao:8200"
cluster_addr  = "http://openbao:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "bao1"
}

# Netz-Listener für Keycloak und Zugangsdienst. generate-root ohne Anmeldung bleibt hier gesperrt.
listener "tcp" {
  address                                  = "0.0.0.0:8200"
  cluster_address                          = "0.0.0.0:8201"
  tls_disable                              = true
  disable_unauthed_generate_root_endpoints = true
  disable_unauthed_rekey_endpoints         = true
}

# Nur im Container (127.0.0.1) für bao_admin.py: kurzlebiges Admin-Token per generate-root. Abschließen geht nur mit
# dem Unseal-Key; von außen und aus dem Netz hka-tresor nicht erreichbar.
listener "tcp" {
  address                                  = "127.0.0.1:8210"
  tls_disable                              = true
  disable_unauthed_generate_root_endpoints = false
  disable_unauthed_rekey_endpoints         = true
}

# Audit (Bauplan §7): jede Anfrage als JSON-Zeile, Werte nur als HMAC (log_raw aus), also kein Klartext, kein
# Chiffretext, kein Token. Nur hier in der Datei einstellbar: OpenBao lehnt neue Audit-Geräte über die API ab (400),
# auch mit Root-Token. Volume hka-openbao-audit (compose.yml), nur OpenBao liest und schreibt (0600).
audit "file" "datei" {
  options {
    file_path = "/openbao/logs/audit.log"
    log_raw   = "false"
    mode      = "0600"
  }
}
