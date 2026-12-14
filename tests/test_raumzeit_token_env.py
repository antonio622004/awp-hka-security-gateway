"""Raumzeit-Token als Datei (RAUMZEIT_TOKEN_SOURCE): auf der VM aktiv unter /srv/portal/gateway/secrets/ wie die anderen
Secrets, lokal (server/) nur auskommentiert, damit der Platzhalter des Adapters gilt; RAUMZEIT_TOKEN bleibt in
vm/.env.example nur als Übergang für ältere Adapter-Images (Testwert der Simulation)."""
import re
import tempfile
import unittest
from pathlib import Path

from compose_config import ADAPTER, config, require_stack

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = (ROOT / 'vm/.env.example', ROOT / 'server/.env.example')


def active_keys(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if line and not line.startswith('#'):
            key, _, value = line.partition('=')
            values[key] = value
    return values


class RaumzeitTokenTemplates(unittest.TestCase):
    def test_server_source_only_commented(self):
        # Lokal bleibt die Zeile aus: Compose bindet dann den leeren Platzhalter des Adapters ein.
        path = ROOT / 'server/.env.example'
        self.assertNotIn('RAUMZEIT_TOKEN_SOURCE', active_keys(path))
        self.assertRegex(path.read_text(encoding='utf-8'), re.compile(r'^# RAUMZEIT_TOKEN_SOURCE=\S+', re.M))

    def test_vm_source_active_under_gateway_secrets(self):
        values = active_keys(ROOT / 'vm/.env.example')
        self.assertEqual(values['RAUMZEIT_TOKEN_SOURCE'], '/srv/portal/gateway/secrets/raumzeit-token')
        self.assertEqual(values['RAUMZEIT_TOKEN'], 'sim-dev-raumzeit-token')  # Übergang für ältere Images

    def test_permissions_like_other_secrets_and_transition(self):
        for path in TEMPLATES:
            text = path.read_text(encoding='utf-8')
            self.assertIn('0444', text, path)
            self.assertIn('UID 10001', text, path)
            self.assertIn('Übergang', text, path)
            self.assertNotRegex(text, r'(?i)rechte 0?600[^0-9]*token', path)

    def test_server_template_holds_no_token_value(self):
        self.assertNotIn('RAUMZEIT_TOKEN', active_keys(ROOT / 'server/.env.example'))

    def test_vm_doc_explains_file(self):
        text = (ROOT / 'docs/vm.md').read_text(encoding='utf-8')
        self.assertIn('RAUMZEIT_TOKEN_SOURCE=/srv/portal/gateway/secrets/raumzeit-token', text)
        self.assertIn('read -rsp', text)  # Token wird beim Anlegen nicht angezeigt

    def test_vm_stack_resolves_with_source_set(self):
        """Mit gesetzter Quelle löst vm/compose.yml weiter auf (Platzhalter-Pfad, Datei muss für config nicht da sein).
        Kennt der Adapter daneben die Datei schon, wird sie als Secret eingebunden."""
        require_stack(self)
        values = active_keys(ROOT / 'vm/.env.example')
        values['RAUMZEIT_TOKEN_SOURCE'] = '/test/secrets/raumzeit-token'
        with tempfile.TemporaryDirectory() as directory:
            env_file = Path(directory) / 'test.env'
            env_file.write_text(''.join(f'{k}={v}\n' for k, v in values.items()), encoding='utf-8')
            document = config(ROOT / 'vm/compose.yml', env_file=env_file)
        adapter = document['services']['adapter']
        if 'raumzeit_token' in (ADAPTER / 'compose.yml').read_text(encoding='utf-8'):
            self.assertEqual(document['secrets']['raumzeit_token']['file'], '/test/secrets/raumzeit-token')
            self.assertEqual(adapter['environment']['RAUMZEIT_TOKEN_FILE'], '/run/secrets/raumzeit_token')
        else:
            self.assertNotIn('RAUMZEIT_TOKEN_FILE', adapter['environment'])


if __name__ == '__main__':
    unittest.main()
