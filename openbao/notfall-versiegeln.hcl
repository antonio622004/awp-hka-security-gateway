# Nur für den Notfall-Befehl "versiegeln": ein Einmal-Token (60 s, 1 Nutzung) darf OpenBao versiegeln, sonst nichts.
path "sys/seal" {
  capabilities = ["update", "sudo"]
}
