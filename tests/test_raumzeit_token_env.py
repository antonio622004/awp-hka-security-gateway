"""Raumzeit-Token als Datei (RAUMZEIT_TOKEN_SOURCE): Vorlagen nennen die Zeile nur auskommentiert, mit Rechten wie die
anderen Secrets; RAUMZEIT_TOKEN bleibt in vm/.env.example nur als Übergang (Testwert der Simulation)."""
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
    def test_source_only_commented(self):
        # Aktiv gesetzt bräche "up", solange die Datei fehlt; ältere Adapter-Images kennen die Datei nicht.
        for path in TEMPLATES:
            self.assertNotIn('RAUMZEIT_TOKEN_SOURCE', active_keys(path), path)
            self.assertRegex(path.read_text(encoding='utf-8'), re.compile(r'^# RAUMZEIT_TOKEN_SOURCE=\S+', re.M))

    def test_vm_path_under_gateway_secrets(self):
        text = (ROOT / 'vm/.env.example').read_text(encoding='utf-8')
        self.assertIn('# RAUMZEIT_TOKEN_SOURCE=/srv/portal/gateway/secrets/raumzeit-token', text)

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
