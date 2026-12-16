#!/usr/bin/env python3
"""OpenBao einrichten, entsiegeln und im Notfall sperren (lokaler Prototyp, Branch zugang-lokal, nie pushen).

Aufruf: ``python3 openbao/bao_admin.py <befehl>``; Befehle unten in ``BEFEHLE``. Nur Standardbibliothek.

Regeln:
* Secrets liegen nur in ``~/.config/hka-openbao/`` (Ordner 0700, Dateien 0600), nie im Repo, nie in der Ausgabe.
* Secrets gehen nur über stdin in den Container, nie als Argument (sonst stünden sie in der Prozessliste).
* Ein Root-Token gibt es nur kurz: bei der Einrichtung und für Admin-Befehle (``generate-root`` mit dem Unseal-Key);
  danach wird es sofort widerrufen und nie gespeichert.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import string
import subprocess
import sys
from typing import Iterator

CONTAINER = "hka-openbao"
ADMIN_PORT = 8210  # Listener nur auf 127.0.0.1 im Container (config.hcl), für sys/init, unseal, generate-root
HERE = Path(__file__).resolve().parent
SECRETS = Path(os.environ.get("HKA_OPENBAO_SECRETS") or Path.home() / ".config" / "hka-openbao")
UNSEAL_KEY = SECRETS / "unseal-key"
# Früher (bis Weg 3): langes Keycloak-Token als Datei. Wird bei "einrichten"/"jwt" widerrufen und gelöscht.
KEYCLOAK_TOKEN = SECRETS / "keycloak-token"
KEYCLOAK_ACCESSOR = SECRETS / "keycloak-token.accessor"
KEYCLOAK_POLICY = "keycloak-encrypt"
SEAL_POLICY = "notfall-versiegeln"
JWT_PUBKEY = SECRETS / "jwt-pubkey.pem"  # öffentlicher Schlüssel des Keycloak-Realms (kein Secret)
JWT_ISSUER = os.environ.get("HKA_ZUGANG_ISSUER", "http://localhost:8180/realms/zugang-test")
DECRYPT_POLICY = "zugang-decrypt"
JWT_ROLE = {
    "role_type": "jwt",
    "user_claim": "bao_key",                 # wird Alias-Name, also der Schlüsselname in der Policy
    "bound_audiences": ["zugang"],
    "bound_claims_type": "glob",
    "bound_claims": {"bao_key": "p-*"},      # Form genau p-<32 hex> prüft zusätzlich Keycloak
    "expiration_leeway": 5,
    "not_before_leeway": 5,
    "clock_skew_leeway": 5,
    "token_policies": [DECRYPT_POLICY],
    "token_no_default_policy": True,         # ohne default: kein renew-self, kein lookup-self
    "token_type": "service",
    "token_ttl": 60,
    "token_max_ttl": 60,
    "token_explicit_max_ttl": 60,
    "token_num_uses": 1,
}


# Weg 3: Keycloak meldet sich je Übergabe mit eigenem kurzem JWT an (keycloak/erweiterung, BaoAusweis.java).
# Feste aud und sub, die kein Token einer Person hat; das Token darf einmal transit/encrypt/p-* (keycloak-encrypt).
KEYCLOAK_ROLE = {
    "role_type": "jwt",
    "user_claim": "sub",
    "bound_subject": "hka-zugang-keycloak",
    "bound_audiences": ["openbao-keycloak"],
    "expiration_leeway": 5,
    "not_before_leeway": 5,
    "clock_skew_leeway": 5,
    "token_policies": [KEYCLOAK_POLICY],
    "token_no_default_policy": True,
    "token_type": "service",
    "token_ttl": 60,
    "token_max_ttl": 60,
    "token_explicit_max_ttl": 60,
    "token_num_uses": 1,
}


class Fehler(Exception):
    """Fehler mit festem Text, ohne Secrets."""


# ── Aufrufe in den Container ────────────────────────────────────────────────────────────────────────────────────────

def bao(*args: str, token: str | None = None, stdin: str = "") -> subprocess.CompletedProcess:
    """``bao`` im Container. Ein Token kommt als erste Zeile über stdin und wird dort zu ``BAO_TOKEN``."""
    command = ["docker", "exec", "-i", "-e", "BAO_ADDR=http://127.0.0.1:8200", CONTAINER]
    if token is not None:
        command += ["sh", "-c", 'IFS= read -r BAO_TOKEN; export BAO_TOKEN; exec bao "$@"', "bao", *args]
        stdin = token + "\n" + stdin
    else:
        command += ["bao", *args]
    return subprocess.run(command, input=stdin, capture_output=True, text=True, check=False)


def bao_json(*args: str, token: str | None = None, stdin: str = "") -> dict:
    """Wie ``bao``, Ausgabe als JSON; bei Fehler ``Fehler`` mit der ersten Fehlerzeile (ohne Werte)."""
    result = bao(*args, token=token, stdin=stdin)
    if result.returncode != 0:
        raise Fehler(f"bao {args[0]} {args[1] if len(args) > 1 and not args[1].startswith('-') else ''}: "
                     f"{fehlerzeile(result.stderr)}")
    return json.loads(result.stdout) if "-format=json" in args else {}


def api(path: str, body: dict | None = None) -> dict:
    """Nicht angemeldete ``sys/``-Endpunkte per ``wget`` im Container; der Body (z. B. mit Unseal-Key) über stdin."""
    command = ["docker", "exec", "-i", CONTAINER, "wget", "-q", "-T", "10", "-O", "-"]
    if body is not None:
        command += ["--header", "Content-Type: application/json", "--post-file", "/dev/stdin"]
    command.append(f"http://127.0.0.1:{ADMIN_PORT}/v1/{path}")
    result = subprocess.run(command, input=json.dumps(body) if body is not None else "", capture_output=True,
                            text=True, check=False)
    if result.returncode != 0:
        raise Fehler(f"OpenBao {path}: keine gültige Antwort")
    return json.loads(result.stdout)


def fehlerzeile(stderr: str) -> str:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    code = next((line for line in lines if line.startswith("Code:")), None)
    return code or (lines[0][:120] if lines else "unbekannter Fehler")


# ── Secret-Dateien ──────────────────────────────────────────────────────────────────────────────────────────────────

def write_secret(path: Path, value: str) -> None:
    SECRETS.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(SECRETS, 0o700)
    temporary = path.with_name(path.name + ".neu")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(value)
    os.replace(temporary, path)


def read_secret(path: Path) -> str:
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        raise Fehler(f"Datei fehlt: {path}") from None
    if mode & 0o077:
        raise Fehler(f"Datei ist für andere lesbar, erst chmod 600: {path}")
    value = path.read_text().strip()
    if not value:
        raise Fehler(f"Datei ist leer: {path}")
    return value


# ── Bausteine ───────────────────────────────────────────────────────────────────────────────────────────────────────

def seal_status() -> dict:
    return api("sys/seal-status")


def unseal() -> None:
    if not seal_status()["sealed"]:
        return
    if api("sys/unseal", {"key": read_secret(UNSEAL_KEY)})["sealed"]:
        raise Fehler("Unseal hat nicht gereicht")


def decode_token(encoded: str, otp: str) -> str:
    """``encoded_token`` von generate-root mit dem OTP entschlüsseln (Base64, dann XOR)."""
    raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
    if len(raw) != len(otp):
        raise Fehler("generate-root: Länge passt nicht zum OTP")
    return bytes(a ^ b for a, b in zip(raw, otp.encode(), strict=True)).decode()


@contextmanager
def admin_token() -> Iterator[str]:
    """Kurzlebiges Root-Token aus dem Unseal-Key (generate-root); wird danach immer widerrufen."""
    unseal()
    attempt = api("sys/generate-root/attempt")
    if attempt.get("started"):
        raise Fehler("Ein generate-root läuft schon; erst abbrechen: bao operator generate-root -cancel")
    alphabet = string.ascii_letters + string.digits
    otp = "".join(secrets.choice(alphabet) for _ in range(int(attempt["otp_length"])))
    nonce = api("sys/generate-root/attempt", {"otp": otp})["nonce"]
    done = api("sys/generate-root/update", {"nonce": nonce, "key": read_secret(UNSEAL_KEY)})
    if not done.get("complete") or not done.get("encoded_token"):
        raise Fehler("generate-root nicht abgeschlossen")
    token = decode_token(done["encoded_token"], otp)
    try:
        yield token
    finally:
        result = bao("token", "revoke", "-self", token=token)
        if result.returncode != 0:
            print("WARNUNG: Admin-Token nicht widerrufen:", fehlerzeile(result.stderr), file=sys.stderr)


def setup(token: str) -> None:
    """Transit an, Policy für Keycloak, Token für Keycloak. Mehrfach aufrufbar."""
    mounts = bao_json("secrets", "list", "-format=json", token=token)
    if "transit/" not in mounts:
        bao_json("secrets", "enable", "transit", token=token)
    bao_json("policy", "write", KEYCLOAK_POLICY, "-", token=token,
             stdin=(HERE / "keycloak-encrypt.hcl").read_text())
    bao_json("policy", "write", SEAL_POLICY, "-", token=token, stdin=(HERE / "notfall-versiegeln.hcl").read_text())
    revoke_stray_root_tokens(token)
    altes_keycloak_token_widerrufen(token)


def revoke_stray_root_tokens(token: str) -> None:
    """Übrig gebliebene Root-Tokens (z. B. nach Abbruch) widerrufen, außer dem eigenen."""
    own = bao_json("token", "lookup", "-format=json", token=token)["data"]["accessor"]
    for accessor in bao_json("list", "-format=json", "auth/token/accessors", token=token):
        if accessor == own:
            continue
        data = bao_json("token", "lookup", "-accessor", "-format=json", accessor, token=token)["data"]
        if "root" in data.get("policies", []):
            bao_json("token", "revoke", "-accessor", accessor, token=token)


def altes_keycloak_token_widerrufen(token: str) -> bool:
    """Weg 3: das lange Keycloak-Token (12 h) widerrufen und seine Dateien löschen. ``True``, wenn es eins gab."""
    if not KEYCLOAK_ACCESSOR.exists():
        KEYCLOAK_TOKEN.unlink(missing_ok=True)
        return False
    # Der Accessor ist kein Secret (er öffnet nichts), darf also Argument sein.
    bao("token", "revoke", "-accessor", read_secret(KEYCLOAK_ACCESSOR), token=token)
    KEYCLOAK_TOKEN.unlink(missing_ok=True)
    KEYCLOAK_ACCESSOR.unlink(missing_ok=True)
    return True


def testtoken_erzeugen() -> tuple[str, str]:
    """Nur für Prüfungen: Wegwerf-Token mit der Policy von Keycloak (5 min). Ergebnis: (Token, Accessor)."""
    with admin_token() as token:
        auth = bao_json("token", "create", "-orphan", "-no-default-policy", f"-policy={KEYCLOAK_POLICY}", "-ttl=5m",
                        "-explicit-max-ttl=5m", "-display-name=pruefung", "-format=json", token=token)["auth"]
    return auth["client_token"], auth["accessor"]


def testtoken_widerrufen(accessor: str) -> None:
    with admin_token() as token:
        bao("token", "revoke", "-accessor", accessor, token=token)


# ── Befehle ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def cmd_init() -> str:
    """Einmalig: initialisieren (1 Unseal-Key), entsiegeln, einrichten, Root-Token widerrufen."""
    if seal_status()["initialized"]:
        raise Fehler("OpenBao ist schon eingerichtet")
    if UNSEAL_KEY.exists():
        raise Fehler(f"{UNSEAL_KEY} gibt es schon; nichts überschrieben")
    result = api("sys/init", {"secret_shares": 1, "secret_threshold": 1})
    write_secret(UNSEAL_KEY, result["keys_base64"][0])
    root = result["root_token"]
    del result
    try:
        unseal()
        setup(root)
    finally:
        revoked = bao("token", "revoke", "-self", token=root)
        del root
    if revoked.returncode != 0:
        raise Fehler("Root-Token nicht widerrufen: " + fehlerzeile(revoked.stderr))
    return f"eingerichtet; Unseal-Key in {SECRETS} (0600); Root-Token widerrufen; danach: jwt"


def cmd_einrichten() -> str:
    """Transit und Policies (erneut) einrichten, altes Keycloak-Token widerrufen; mehrfach aufrufbar."""
    with admin_token() as token:
        setup(token)
    return "eingerichtet; Keycloak meldet sich per JWT an (Rolle keycloak, Befehl jwt)"


def cmd_jwt() -> str:
    """JWT-Anmeldung: fester öffentlicher Schlüssel des Realms, Issuer, Rolle zugang, Policy nur eigener Schlüssel."""
    pubkey = JWT_PUBKEY.read_text() if JWT_PUBKEY.exists() else ""
    if "BEGIN PUBLIC KEY" not in pubkey:
        raise Fehler(f"Öffentlicher Schlüssel fehlt: {JWT_PUBKEY} (erst testrealm.py)")
    with admin_token() as token:
        auths = bao_json("auth", "list", "-format=json", token=token)
        if "jwt/" not in auths:
            bao_json("auth", "enable", "jwt", token=token)
            auths = bao_json("auth", "list", "-format=json", token=token)
        accessor = auths["jwt/"]["accessor"]
        bao_json("write", "auth/jwt/config", "-", token=token,
                 stdin=json.dumps({"jwt_validation_pubkeys": [pubkey], "bound_issuer": JWT_ISSUER}))
        policy = (HERE / "zugang-decrypt.hcl").read_text().replace("MOUNT_ACCESSOR", accessor)
        bao_json("policy", "write", DECRYPT_POLICY, "-", token=token, stdin=policy)
        bao_json("write", "auth/jwt/role/zugang", "-", token=token, stdin=json.dumps(JWT_ROLE))
        bao_json("policy", "write", KEYCLOAK_POLICY, "-", token=token,
                 stdin=(HERE / "keycloak-encrypt.hcl").read_text())
        bao_json("write", "auth/jwt/role/keycloak", "-", token=token, stdin=json.dumps(KEYCLOAK_ROLE))
        widerrufen = altes_keycloak_token_widerrufen(token)
    return (f"JWT-Anmeldung eingerichtet: Issuer {JWT_ISSUER}, Rollen zugang ({DECRYPT_POLICY}) und keycloak "
            f"({KEYCLOAK_POLICY})" + ("; altes Keycloak-Token widerrufen" if widerrufen else ""))


def cmd_jwt_sperren() -> str:
    """Notfall: Rolle zugang löschen; niemand bekommt mehr ein Token zum Entschlüsseln. Zurück mit: jwt"""
    with admin_token() as token:
        bao_json("delete", "auth/jwt/role/zugang", token=token)
    return "Rolle zugang gelöscht; zurück mit: jwt"


def cmd_unseal() -> str:
    unseal()
    return "entsiegelt"


def cmd_status() -> str:
    status = seal_status()
    return f"initialisiert={status['initialized']} versiegelt={status['sealed']} version={status.get('version')}"


def cmd_sperren() -> str:
    """Notfall: Rolle keycloak löschen (Keycloak kann nichts mehr verschlüsseln). Zurück mit: jwt"""
    with admin_token() as token:
        result = bao("delete", "auth/jwt/role/keycloak", token=token)
        altes_keycloak_token_widerrufen(token)
    if result.returncode != 0:
        raise Fehler("Sperren fehlgeschlagen: " + fehlerzeile(result.stderr))
    return "Rolle keycloak gelöscht; Keycloak verschlüsselt nichts mehr; zurück mit: jwt"


def cmd_versiegeln() -> str:
    """Notfall: OpenBao versiegeln; nichts geht mehr, bis jemand mit dem Unseal-Key entsiegelt."""
    # Nach dem Versiegeln lässt sich kein Token mehr widerrufen. Darum versiegelt ein Einmal-Token (60 s, 1 Nutzung,
    # nur sys/seal); das Admin-Token ist da schon widerrufen.
    with admin_token() as token:
        seal_token = bao_json("token", "create", "-orphan", "-no-default-policy", f"-policy={SEAL_POLICY}",
                              "-ttl=60s", "-explicit-max-ttl=60s", "-use-limit=1", "-format=json",
                              token=token)["auth"]["client_token"]
    result = bao("operator", "seal", token=seal_token)
    del seal_token
    if result.returncode != 0:
        raise Fehler("Versiegeln fehlgeschlagen: " + fehlerzeile(result.stderr))
    return "versiegelt; entsiegeln mit: unseal"


BEFEHLE = {
    "init": cmd_init,
    "einrichten": cmd_einrichten,
    "jwt": cmd_jwt,
    "jwt-sperren": cmd_jwt_sperren,
    "unseal": cmd_unseal,
    "status": cmd_status,
    "sperren": cmd_sperren,
    "versiegeln": cmd_versiegeln,
}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in BEFEHLE:
        print("Aufruf: bao_admin.py " + "|".join(BEFEHLE), file=sys.stderr)
        return 2
    try:
        print(BEFEHLE[argv[1]]())
    except Fehler as error:
        print("FEHLER:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
