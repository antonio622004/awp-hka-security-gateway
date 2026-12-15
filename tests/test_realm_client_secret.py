"""Client-Secret aus Secret-Datei: Im Realm steht kein fester Wert, Keycloak und Gateway lesen dieselbe Datei.

- Realm: jedes Client-Secret ist ein Platzhalter ${NAME} (ohne Vorgabewert), den Keycloak beim Import ersetzt.
- keycloak/start.sh setzt den Platzhalter aus der eingehängten Datei und bricht ab, wenn sie fehlt oder ungeeignet ist.
- Die Datei hängt read-only in Keycloak, dieselbe wie das Docker-Secret des Gateways.
- tools/server_init.py erzeugt das Secret zufällig und liest den Realm dafür nicht.
"""
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from compose_config import ROOT, TEST_ENV, config, require_stack

KEYCLOAK = ROOT / 'keycloak'
REALM_FILE = KEYCLOAK / 'hka-realm.json'
START = KEYCLOAK / 'start.sh'
MOUNT_TARGET = '/run/keycloak/portal-client-secret'
PLACEHOLDER = re.compile(r'\$\{[A-Z][A-Z0-9_]*\}')  # ohne ":vorgabe", ohne vault.
GOOD_SECRET = re.compile(r'[A-Za-z0-9_-]{32,}')


def load_server_init():
    spec = importlib.util.spec_from_file_location('server_init_under_test', ROOT / 'tools/server_init.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def secret_mount(service: dict) -> dict:
    return next(v for v in service.get('volumes', []) if v['target'] == MOUNT_TARGET)


class RealmClientSecretTests(unittest.TestCase):
    def test_realm_has_no_fixed_client_secret(self):
        realm = json.loads(REALM_FILE.read_text(encoding='utf-8'))
        clients = [c for c in realm['clients'] if 'secret' in c]
        self.assertTrue(clients)
        # assertTrue statt assertRegex/assertEqual: ein Fehlschlag soll den Wert nicht ausgeben
        for client in clients:
            self.assertTrue(PLACEHOLDER.fullmatch(client['secret']), f"{client['clientId']}: kein Platzhalter")
        portal = next(c for c in realm['clients'] if c['clientId'] == 'portal')
        self.assertTrue(portal['secret'] == '${KC_PORTAL_CLIENT_SECRET}', 'portal: falscher Platzhalter')

    def test_server_init_creates_a_random_secret_without_the_realm(self):
        server_init = load_server_init()
        server_init.REALM = ROOT / 'gibt-es-nicht.json'
        make = server_init.SECRET_FILES['oidc-client-secret']
        first, second = make(), make()
        self.assertNotEqual(first, second)
        for value in (first, second):
            self.assertIsInstance(value, bytes)
            self.assertRegex(value.decode(), f'^{GOOD_SECRET.pattern}$')


class KeycloakReadsSecretFileTests(unittest.TestCase):
    def test_keycloak_mounts_the_gateway_file_read_only(self):
        require_stack(self)
        document = config(ROOT / 'server/compose.yml')
        mount = secret_mount(document['services']['keycloak'])
        self.assertEqual(mount['source'], TEST_ENV['GW_OIDC_CLIENT_SECRET_SOURCE'])
        self.assertEqual(document['secrets']['oidc_secret']['file'], TEST_ENV['GW_OIDC_CLIENT_SECRET_SOURCE'])
        self.assertTrue(mount['read_only'])
        self.assertFalse(mount.get('bind', {}).get('create_host_path', False))
        self.assertNotIn('KC_PORTAL_CLIENT_SECRET', document['services']['keycloak']['environment'])

    def test_vm_stack_mounts_the_same_file(self):
        require_stack(self)
        document = config(ROOT / 'vm/compose.yml', env_file=ROOT / 'vm/.env.example')
        mount = secret_mount(document['services']['keycloak'])
        self.assertEqual(mount['source'], document['secrets']['oidc_secret']['file'])
        self.assertTrue(mount['read_only'])

    def test_image_starts_keycloak_through_the_script(self):
        dockerfile = (KEYCLOAK / 'Dockerfile').read_text()
        self.assertIn('COPY --chmod=0755 start.sh /opt/keycloak/start.sh', dockerfile)
        self.assertIn('ENTRYPOINT ["/opt/keycloak/start.sh"]', dockerfile)
        self.assertIn('CMD ["start-dev", "--import-realm"]', dockerfile)
        self.assertTrue(os.access(START, os.X_OK))


class StartScriptTests(unittest.TestCase):
    """start.sh mit einem Ersatz für kc.sh: der Ersatz meldet nur, ob der Wert ankam, nie den Wert selbst."""

    def run_start(self, content: str | None) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / 'portal-client-secret'
            if content is not None:
                secret.write_text(content)
            fake_kc = Path(directory) / 'kc.sh'
            fake_kc.write_text('#!/bin/bash\n'
                               '[[ $KC_PORTAL_CLIENT_SECRET == "$(<"$SECRET_FILE")" ]] && echo "gleich $*" || echo ungleich\n')
            fake_kc.chmod(0o755)
            env = {'PATH': os.environ['PATH'], 'PORTAL_CLIENT_SECRET_FILE': str(secret), 'KC_SH': str(fake_kc),
                   'SECRET_FILE': str(secret)}
            return subprocess.run(['bash', str(START), 'start-dev', '--import-realm'], env=env,
                                  capture_output=True, text=True, timeout=10)

    def test_good_secret_reaches_keycloak(self):
        result = self.run_start('A' * 20 + '_-' + 'b9' * 10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'gleich start-dev --import-realm')

    def test_missing_empty_short_or_odd_secret_stops_the_start(self):
        for content in (None, '', 'x' * 17, 'x' * 40 + '"', 'x' * 40 + ' y'):
            with self.subTest(content=None if content is None else f'{len(content)} Zeichen'):
                result = self.run_start(content)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertIn('portal', result.stderr)
                if content:
                    self.assertNotIn(content, result.stderr)


if __name__ == '__main__':
    unittest.main()
