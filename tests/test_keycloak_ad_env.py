"""Keycloak-Umgebung für das HKA-AD (HKA-LDAP): Werte aus der .env, Bind-Passwort nur als Datei, Root-CA als Ordner.

Ohne AD-Werte muss Keycloak wie bisher starten (leere Platzhalter in keycloak/ohne-ad/). Echte AD-Werte stehen nie im
Repository; die Zertifikatsprüfung wird nirgends abgeschaltet.
"""
import re
import unittest
from pathlib import Path

from compose_config import ROOT, config, require_stack

KEYCLOAK = ROOT / 'keycloak'
AD_KEYS = ('AD_URL', 'AD_BASE_DN', 'AD_BIND_DN', 'AD_BIND_PASSWORD_SOURCE', 'AD_TRUSTSTORE_SOURCE')

# Nur Testwerte (Test-Domäne), keine echten Werte der HKA
TEST_AD = {
    'AD_ENABLED': 'true',
    'AD_URL': 'ldaps://dc1.ad.test:636',
    'AD_BASE_DN': 'DC=ad,DC=test',
    'AD_BIND_DN': 'CN=svc-test,OU=Service,DC=ad,DC=test',
    'AD_BIND_PASSWORD_SOURCE': '/test/secrets/ad-bind-password',
    'AD_TRUSTSTORE_SOURCE': '/test/truststore',
}


def keycloak_service(env: dict[str, str] | None = None) -> tuple[dict, dict]:
    document = config(ROOT / 'server/compose.yml', env)
    return document['services']['keycloak'], document


def truststore_mount(service: dict) -> dict:
    return next(v for v in service.get('volumes', []) if v['target'] == '/run/keycloak/truststore')


def active_lines(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text().splitlines():
        if line and not line.lstrip().startswith('#'):
            key, _, value = line.partition('=')
            values[key] = value
    return values


class KeycloakAdEnvironmentTests(unittest.TestCase):
    def test_without_ad_values_keycloak_runs_as_before(self):
        require_stack(self)
        service, document = keycloak_service()
        env = service['environment']
        self.assertEqual(env['AD_ENABLED'], 'false')
        for key in ('AD_URL', 'AD_BASE_DN', 'AD_BIND_DN'):
            self.assertEqual(env[key], '', key)
        self.assertEqual(env['KC_VAULT'], 'file')
        self.assertEqual(env['KC_VAULT_DIR'], '/run/secrets')
        self.assertEqual(env['KC_TRUSTSTORE_PATHS'], '/run/keycloak/truststore')
        self.assertEqual([(s['source'], s['target']) for s in service['secrets']],
                         [('ad_bind_password', 'hka_adbindpassword')])
        self.assertEqual(Path(document['secrets']['ad_bind_password']['file']),
                         KEYCLOAK / 'ohne-ad/bind-password')
        mount = truststore_mount(service)
        self.assertEqual(Path(mount['source']), KEYCLOAK / 'ohne-ad/truststore')
        self.assertTrue(mount['read_only'])

    def test_placeholders_are_empty(self):
        why = 'Platzhalter: hier nie echte Passwörter oder Zertifikate ablegen (Werte gehören in die .env/Dateien außerhalb)'
        password = KEYCLOAK / 'ohne-ad/bind-password'
        self.assertEqual(password.stat().st_size, 0, why)
        truststore = KEYCLOAK / 'ohne-ad/truststore'
        entries = sorted(p.relative_to(truststore).as_posix() for p in truststore.rglob('*'))
        self.assertEqual(entries, ['.gitkeep'], why)  # auch keine Unterordner
        self.assertEqual((truststore / '.gitkeep').stat().st_size, 0, why)

    def test_ad_values_come_from_env_and_files(self):
        require_stack(self)
        service, document = keycloak_service(TEST_AD)
        env = service['environment']
        for key in ('AD_ENABLED', 'AD_URL', 'AD_BASE_DN', 'AD_BIND_DN'):
            self.assertEqual(env[key], TEST_AD[key], key)
        self.assertEqual(document['secrets']['ad_bind_password']['file'], TEST_AD['AD_BIND_PASSWORD_SOURCE'])
        mount = truststore_mount(service)
        self.assertEqual(mount['source'], TEST_AD['AD_TRUSTSTORE_SOURCE'])
        self.assertTrue(mount['read_only'])
        self.assertFalse(mount.get('bind', {}).get('create_host_path', False))  # Compose lässt false weg

    def test_password_only_as_file_and_certificate_check_stays_on(self):
        require_stack(self)
        service, _ = keycloak_service(TEST_AD)
        env = service['environment']
        self.assertEqual([k for k in env if 'PASSWORD' in k or 'CREDENTIAL' in k], ['KC_BOOTSTRAP_ADMIN_PASSWORD'])
        self.assertNotIn(TEST_AD['AD_BIND_PASSWORD_SOURCE'], env.values())
        for key, value in env.items():
            self.assertNotIn('HOSTNAME_VERIFIER', key)
            self.assertNotRegex(f'{key}={value}', r'(?i)-D\S*(trust|ssl|tls)|disable.*(tls|ssl|cert)')
        self.assertIsNone(service.get('command'))
        self.assertIsNone(service.get('entrypoint'))

    def test_templates_hold_no_ad_values(self):
        for path in (ROOT / 'vm/.env.example', ROOT / 'server/.env.example', KEYCLOAK / 'compose.yml'):
            text = path.read_text()
            self.assertNotRegex(text, r'(?i)ldaps?://', path)
            self.assertNotRegex(text, r'(?i)\bDC=', path)
        for path in (ROOT / 'vm/.env.example', ROOT / 'server/.env.example'):
            active = active_lines(path)
            self.assertFalse([k for k in AD_KEYS if k in active], path)
            self.assertIn(active.get('AD_ENABLED', 'false'), ('false',), path)
        self.assertTrue(re.search(r'^# AD_BIND_PASSWORD_SOURCE=/srv/portal/gateway/secrets/',
                                  (ROOT / 'vm/.env.example').read_text(), re.M))

    def test_vm_stack_resolves_with_template(self):
        require_stack(self)
        document = config(ROOT / 'vm/compose.yml', env_file=ROOT / 'vm/.env.example')
        env = document['services']['keycloak']['environment']
        self.assertEqual(env['AD_ENABLED'], 'false')
        self.assertEqual(Path(document['secrets']['ad_bind_password']['file']), KEYCLOAK / 'ohne-ad/bind-password')


if __name__ == '__main__':
    unittest.main()
