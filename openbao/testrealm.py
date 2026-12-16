#!/usr/bin/env python3
"""Test-Realms für die JWT-Anmeldung an OpenBao im lokalen Keycloak (Branch zugang-lokal, nie pushen).

Aufruf: ``python3 openbao/testrealm.py`` (legt die Realms neu an; vorhandene Test-Realms werden ersetzt).

* ``zugang-test``: Testpersonen ``zugang-a`` und ``zugang-b``, Clients ``zugang-test`` (aud ``zugang``),
  ``zugang-kurz`` (dasselbe, Token 10 s) und ``zugang-ohne-aud`` (kein aud ``zugang``). Den Claim ``bao_key`` setzt
  der Mapper ``hka-bao-key`` aus ``keycloak/erweiterung`` (berechnet aus sub, erst ``bauen.sh`` und
  ``einspielen.sh``). Das Attribut ``bao_key`` (nur Admins, Form ``^p-[0-9a-f]{32}$``) gibt es nur noch für die
  Gegenprobe, dass es am Token nichts ändert.
* Häkchen (Schritt 3b): Person ``zugang-c``, Client ``zugang-browser`` (Anmeldung im Browser), Theme
  ``hka-zugang`` und Ablauf ``hka-zugang-browser`` mit dem Authenticator ``hka-zugang-form``, nur in ``zugang-test``.
* ``zugang-fremd``: gleicher Schlüssel, gleicher Client, Person A mit gleichem ``bao_key`` (eigene ID, weil
  Keycloak-IDs über alle Realms eindeutig sind), nur anderer Issuer.
* Kein AD: Der Realm ``hka`` (mit AD) wird nicht angefasst.

Beide Realms signieren mit demselben RSA-Schlüssel, der hier entsteht. OpenBao bekommt den öffentlichen Teil als
festen Schlüssel (``jwt-pubkey.pem``). Passwörter der Testpersonen nur in ``testpersonen.json`` (0600).
Die Keycloak-Admin-Anmeldung läuft im Container über dessen Umgebung (``KC_CLI_PASSWORD``), ohne den Wert zu zeigen.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.parse
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bao_admin", HERE / "bao_admin.py")
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)

KEYCLOAK = "hka-local-keycloak-1"
KCADM_CONFIG = "/tmp/kcadm-zugang.config"
REALMS = ("zugang-test", "zugang-fremd")
BROWSER_FLOW = "hka-zugang-browser"
REDIRECT = "http://localhost:9/callback"  # nie aufgerufen: die Prüfung liest nur den Code aus der Weiterleitung
PERSONEN_DATEI = admin.SECRETS / "testpersonen.json"
# Schritt 6 (Durchlauf): Gateway als vertraulicher Client mit Client-Scope "zugang" (aud=zugang, bao_key, Benutzername)
GATEWAY_CLIENT = "zugang-gateway"
GATEWAY_URL = "http://localhost:18099"  # nie aufgerufen: der Durchlauf liest den Code aus der Weiterleitung
GATEWAY_SECRET = admin.SECRETS / "zugang-gateway-secret"


def kcadm(*args: str, stdin: str = "", check: bool = True) -> subprocess.CompletedProcess:
    """kcadm.sh im Keycloak-Container; JSON-Bodies (auch mit Passwörtern) nur über stdin."""
    script = ('export KC_CLI_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD"; K=/opt/keycloak/bin/kcadm.sh; '
              f'[ -s {KCADM_CONFIG} ] || $K config credentials --config {KCADM_CONFIG} --server http://localhost:8080 '
              '--realm master --user "$KC_BOOTSTRAP_ADMIN_USERNAME" >/dev/null || exit 9; '
              f'exec $K "$@" --config {KCADM_CONFIG}')
    result = subprocess.run(["docker", "exec", "-i", KEYCLOAK, "bash", "-c", script, "kcadm", *args],
                            input=stdin, capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        raise SystemExit(f"kcadm {' '.join(args[:2])}: {result.stderr.strip().splitlines()[-1:]}")
    return result


def mappers(audience: bool) -> list[dict]:
    # Eigener Mapper aus keycloak/erweiterung: berechnet p-<sha256(sub)[:32]>, nur bei aud=zugang.
    result = [{"name": "bao_key", "protocol": "openid-connect", "protocolMapper": "hka-bao-key", "config": {}}]
    if audience:
        result.append({
            "name": "aud zugang", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": "zugang", "access.token.claim": "true",
                       "id.token.claim": "false"},
        })
    return result


def client(client_id: str, audience: bool = True, lifespan: int | None = None) -> dict:
    return {
        "clientId": client_id, "protocol": "openid-connect", "publicClient": True, "enabled": True,
        "directAccessGrantsEnabled": True, "standardFlowEnabled": False, "implicitFlowEnabled": False,
        "fullScopeAllowed": False, "defaultClientScopes": ["basic"], "optionalClientScopes": [],
        "attributes": {"access.token.lifespan": str(lifespan)} if lifespan else {},
        "protocolMappers": mappers(audience),
    }


def benutzername_mapper() -> dict:
    return {"name": "benutzername", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-property-mapper",
            "config": {"user.attribute": "username", "claim.name": "preferred_username", "jsonType.label": "String",
                       "access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "false"}}


def zugang_scope() -> dict:
    """Client-Scope "zugang": Access-Token mit aud=zugang, bao_key und Benutzername (für den Zugangsdienst)."""
    return {"name": "zugang", "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
            "protocolMappers": mappers(audience=True) + [benutzername_mapper()]}


def gateway_client(secret: str) -> dict:
    """Vertraulicher Client wie "portal" im Realm hka, aber mit Scope "zugang"; nur im Test-Realm."""
    return {
        "clientId": GATEWAY_CLIENT, "protocol": "openid-connect", "publicClient": False, "enabled": True,
        "clientAuthenticatorType": "client-secret", "secret": secret,
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
        "serviceAccountsEnabled": False, "redirectUris": [GATEWAY_URL + "/oidc/callback"], "webOrigins": [],
        "fullScopeAllowed": False, "defaultClientScopes": ["basic", "zugang"], "optionalClientScopes": [],
        "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": GATEWAY_URL + "/"},
    }


def gateway_einrichten(realm_name: str = "zugang-test") -> None:
    """Scope "zugang" und Client "zugang-gateway" anlegen (Client mit neuem Secret, Datei 0600, nie angezeigt)."""
    scopes = json.loads(kcadm("get", "client-scopes", "-r", realm_name, "--fields", "id,name").stdout)
    if not any(s["name"] == "zugang" for s in scopes):
        kcadm("create", "client-scopes", "-r", realm_name, "-f", "-", stdin=json.dumps(zugang_scope()))
    for vorhanden in json.loads(kcadm("get", "clients", "-r", realm_name, "-q", f"clientId={GATEWAY_CLIENT}",
                                      "--fields", "id").stdout):
        kcadm("delete", f"clients/{vorhanden['id']}", "-r", realm_name)
    secret = secrets.token_urlsafe(32)
    kcadm("create", "clients", "-r", realm_name, "-f", "-", stdin=json.dumps(gateway_client(secret)))
    admin.write_secret(GATEWAY_SECRET, secret)
    # Sitzungsende: Abmelden bei Keycloak meldet sub+sid an den Zugangsdienst (keycloak/erweiterung, hka-zugang-ende)
    kcadm("update", f"realms/{realm_name}", "-f", "-",
          stdin=json.dumps({"eventsListeners": ["jboss-logging", "hka-zugang-ende"]}))


def browser_client() -> dict:
    """Client für die Anmeldung im Browser (Formular mit Häkchen), nur in zugang-test."""
    return {
        "clientId": "zugang-browser", "protocol": "openid-connect", "publicClient": True, "enabled": True,
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
        "redirectUris": [REDIRECT], "webOrigins": [], "fullScopeAllowed": False,
        "defaultClientScopes": ["basic"], "optionalClientScopes": [],
        "attributes": {"pkce.code.challenge.method": "S256"},
        # Schritt 5: Das Access-Token derselben Sitzung (gleiche sid) dient als Ausweis für den Zugangsdienst
        # (aud=zugang, bao_key) und nennt den Benutzernamen für die Anmeldung beim (simulierten) Fachsystem.
        "protocolMappers": mappers(audience=True) + [{
            "name": "benutzername", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-property-mapper",
            "config": {"user.attribute": "username", "claim.name": "preferred_username", "jsonType.label": "String",
                       "access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "false"},
        }],
    }


def zugang_flow(realm_name: str) -> None:
    """Browser-Ablauf mit hka-zugang-form statt auth-username-password-form (Häkchen); nur dieser Realm."""
    kcadm("create", "authentication/flows/browser/copy", "-r", realm_name, "-s", f"newName={BROWSER_FLOW}")

    def executions() -> list[dict]:
        return json.loads(kcadm("get", f"authentication/flows/{BROWSER_FLOW}/executions", "-r", realm_name).stdout)

    alt = next(e for e in executions() if e.get("providerId") == "auth-username-password-form")
    forms = next(e for e in executions()
                 if e.get("authenticationFlow") and e.get("displayName", "").endswith(" forms"))
    kcadm("delete", f"authentication/executions/{alt['id']}", "-r", realm_name)
    kcadm("create", f"authentication/flows/{urllib.parse.quote(forms['displayName'])}/executions/execution",
          "-r", realm_name, "-s", "provider=hka-zugang-form")
    neu = next(e for e in executions() if e.get("providerId") == "hka-zugang-form")
    kcadm("update", f"authentication/flows/{BROWSER_FLOW}/executions", "-r", realm_name, "-f", "-",
          stdin=json.dumps({**neu, "requirement": "REQUIRED"}))
    for _ in range(5):  # an die Stelle des alten Formulars (vor Conditional OTP)
        neu = next(e for e in executions() if e.get("providerId") == "hka-zugang-form")
        if neu["index"] == 0:
            break
        kcadm("create", f"authentication/executions/{neu['id']}/raise-priority", "-r", realm_name)
    kcadm("update", f"realms/{realm_name}", "-s", f"browserFlow={BROWSER_FLOW}", "-s", "loginTheme=hka-zugang")
    modus_setzen(realm_name, "automatisch")


MODI = ("automatisch", "haekchen")


def modus_setzen(realm_name: str, modus: str) -> None:
    """Modus von hka-zugang-form (Authenticator-Config ``modus``): Test-Realms standardmäßig ``automatisch``.

    ``automatisch`` (nur lokale Demo): jede erfolgreiche Anmeldung liefert ab, Hinweis statt Häkchen. ``haekchen``:
    nur mit Häkchen. Kein Neustart nötig.
    """
    if modus not in MODI:
        raise SystemExit(f"Modus muss {' oder '.join(MODI)} sein")
    executions = json.loads(kcadm("get", f"authentication/flows/{BROWSER_FLOW}/executions", "-r", realm_name).stdout)
    form = next(e for e in executions if e.get("providerId") == "hka-zugang-form")
    inhalt = {"alias": "hka-zugang-modus", "config": {"modus": modus}}
    if form.get("authenticationConfig"):
        kcadm("update", f"authentication/config/{form['authenticationConfig']}", "-r", realm_name, "-f", "-",
              stdin=json.dumps({**inhalt, "id": form["authenticationConfig"]}))
    else:
        kcadm("create", f"authentication/executions/{form['id']}/config", "-r", realm_name, "-f", "-",
              stdin=json.dumps(inhalt))


def modus_lesen(realm_name: str = "zugang-test") -> str:
    executions = json.loads(kcadm("get", f"authentication/flows/{BROWSER_FLOW}/executions", "-r", realm_name).stdout)
    form = next(e for e in executions if e.get("providerId") == "hka-zugang-form")
    if not form.get("authenticationConfig"):
        return "haekchen"
    config = json.loads(kcadm("get", f"authentication/config/{form['authenticationConfig']}", "-r", realm_name).stdout)
    return config.get("config", {}).get("modus", "haekchen")


def realm(name: str, private_pem: str, clients: list[dict], users: list[dict]) -> dict:
    return {
        "realm": name, "enabled": True, "accessTokenLifespan": 60, "sslRequired": "none",
        # Sitzung wie im Gateway (Leerlauf 1800 s); Obergrenze = ZUGANG_ABLAUF_SEKUNDEN des Zugangsdienstes
        "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000,
        "internationalizationEnabled": True, "supportedLocales": ["de", "en"], "defaultLocale": "de",  # wie hka
        "registrationAllowed": False, "clients": clients,
        "users": [{"id": u["id"], "username": u["username"], "enabled": True, "emailVerified": True,
                   "firstName": u["username"], "lastName": "Test", "email": f"{u['username']}@zugang.test",
                   "credentials": [{"type": "password", "value": u["password"], "temporary": False}]}
                  for u in users],
        "components": {"org.keycloak.keys.KeyProvider": [{
            "name": "zugang-rsa", "providerId": "rsa",
            "config": {"privateKey": [private_pem], "priority": ["500"], "algorithm": ["RS256"],
                       "active": ["true"], "enabled": ["true"]},
        }]},
    }


def declare_bao_key(realm_name: str) -> None:
    """bao_key im User-Profile anlegen: nur Admins sehen und ändern es (die Person selbst nicht)."""
    profile = json.loads(kcadm("get", "users/profile", "-r", realm_name).stdout)
    profile["attributes"] = [a for a in profile["attributes"] if a["name"] != "bao_key"]
    profile["attributes"].append({"name": "bao_key", "displayName": "bao_key", "multivalued": False,
                                  "permissions": {"view": ["admin"], "edit": ["admin"]},
                                  "validations": {"pattern": {"pattern": "^p-[0-9a-f]{32}$",
                                                              "error-message": "bao_key ungültig"}}})
    kcadm("update", "users/profile", "-r", realm_name, "-f", "-", stdin=json.dumps(profile))


def set_bao_key(realm_name: str, user: dict) -> None:
    current = json.loads(kcadm("get", f"users/{user['id']}", "-r", realm_name).stdout)
    current.setdefault("attributes", {})["bao_key"] = [user["bao_key"]]
    kcadm("update", f"users/{user['id']}", "-r", realm_name, "-f", "-", stdin=json.dumps(current))


def main() -> int:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    users = []
    for username in ("zugang-a", "zugang-b", "zugang-c"):
        user_id = str(uuid.uuid4())
        users.append({"username": username, "id": user_id, "password": secrets.token_urlsafe(24),
                      "bao_key": "p-" + hashlib.sha256(user_id.encode()).hexdigest()[:32]})
    person_a = users[0]

    try:
        for name in REALMS:
            if kcadm("get", f"realms/{name}", "--fields", "realm", check=False).returncode == 0:
                kcadm("delete", f"realms/{name}")
        kcadm("create", "realms", "-f", "-", stdin=json.dumps(realm(
            "zugang-test", private_pem,
            [client("zugang-test"), client("zugang-kurz", lifespan=10), client("zugang-ohne-aud", audience=False),
             browser_client()],
            users)))
        zugang_flow("zugang-test")
        gateway_einrichten("zugang-test")
        # Fremder Issuer: Person A mit gleichem bao_key, gleicher Client und Schlüssel.
        fremd_a = {**person_a, "id": str(uuid.uuid4())}
        kcadm("create", "realms", "-f", "-", stdin=json.dumps(realm(
            "zugang-fremd", private_pem, [client("zugang-test")], [fremd_a])))
        for name, members in (("zugang-test", users), ("zugang-fremd", [fremd_a])):
            declare_bao_key(name)
            for user in members:
                set_bao_key(name, user)
    finally:
        subprocess.run(["docker", "exec", KEYCLOAK, "rm", "-f", KCADM_CONFIG], capture_output=True, check=False)

    admin.write_secret(PERSONEN_DATEI, json.dumps({u["username"]: u for u in users}, indent=1))
    admin.write_secret(admin.JWT_PUBKEY, public_pem)
    print(f"Realms {', '.join(REALMS)} angelegt; Testpersonen in {PERSONEN_DATEI} (0600); "
          f"öffentlicher Schlüssel in {admin.JWT_PUBKEY}")
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["modus"] and len(sys.argv) == 3:   # Modus umschalten (automatisch | haekchen)
        try:
            modus_setzen("zugang-test", sys.argv[2])
        finally:
            subprocess.run(["docker", "exec", KEYCLOAK, "rm", "-f", KCADM_CONFIG], capture_output=True, check=False)
        print(f"Modus in zugang-test: {sys.argv[2]}")
        sys.exit(0)
    if sys.argv[1:] == ["gateway"]:   # nur Scope und Gateway-Client im bestehenden Realm (Personen bleiben)
        try:
            gateway_einrichten()
        finally:
            subprocess.run(["docker", "exec", KEYCLOAK, "rm", "-f", KCADM_CONFIG], capture_output=True, check=False)
        print(f"Client {GATEWAY_CLIENT} mit Scope zugang und Listener hka-zugang-ende eingerichtet; "
              f"Secret in {GATEWAY_SECRET} (0600)")
        sys.exit(0)
    sys.exit(main())
