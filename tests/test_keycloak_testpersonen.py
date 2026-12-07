"""Lokale Testpersonen im Realm "hka" (HKA-LDAP): sehen aus wie AD-Konten (hka_konto, title).

eduPersonAffiliation gibt es in Keycloak nicht mehr; eduPersonEntitlement bleibt für Entwickler und Notfall-Admin.
Die IDs sind die sub der Testpersonen: nie ändern, sonst passen Grants und Besitzer im lokalen Portal nicht mehr.
"""
import json
import unittest
import uuid

from compose_config import ROOT, WORKSPACE
from gateway.roles import load_role_mapper

REALM_TEXT = (ROOT / 'keycloak/hka-realm.json').read_text()
REALM = json.loads(REALM_TEXT)
ROLES_FILE = WORKSPACE / 'awp-hka-intranet-portal/dev/roles.yml'
ADMIN, MAINTAINER = 'urn:hka:portal:admin', 'urn:hka:portal:maintainer'

# Kontoname -> (ID, Attribute, erwartete Rollen über dev/roles.yml)
PERSONS = {
    'alexandru': ('88e291bd-6127-4104-bc02-784515fa2e6b',
                  {'hka_konto': ['studenten'], 'title': ['Student']}, {'student'}),
    'antonio': ('06ed9568-332b-4a16-995e-01c7dc0eb18b',
                {'hka_konto': ['studenten'], 'title': ['Student']}, {'student'}),
    'david': ('c4318a18-bcda-40e4-b20e-d9a851d82a0f',
              {'hka_konto': ['studenten'], 'title': ['Student']}, {'student'}),
    'neumann': ('209c4300-eba9-44c7-9e69-461c5398e816',
                {'hka_konto': ['mitarbeiter'], 'title': ['Professor']}, {'employee', 'professor'}),
    'max': ('3ef18e59-01ab-41cd-a259-6f9ca30dbd3b',
            {'hka_konto': ['mitarbeiter'], 'title': ['Mitarbeiter VT']}, {'employee'}),
    'entwickler': ('ef933876-f4a1-4ac1-8a78-b34af076fffe',
                   {'hka_konto': ['mitarbeiter'], 'title': ['akad. Mitarbeiterin'],
                    'eduPersonEntitlement': [MAINTAINER]}, {'employee', 'maintainer'}),
    'admin': ('915d807b-42f5-4ee7-be8f-0e3e3b6e9280',
              {'hka_konto': ['mitarbeiter'], 'eduPersonEntitlement': [ADMIN]}, {'employee', 'platform-admin'}),
    'lehrbeauftragte': ('90ba9e1f-1d3c-423b-966a-ecbf385ad782',
                        {'hka_konto': ['mitarbeiter'], 'title': ['Lehrbeauftragte']}, {'employee', 'lecturer'}),
    'gast': ('1dbbac05-b6f3-469b-9c01-07a8c9bc0aa4', {}, set()),
    'test-hean': ('299a6bd5-f8c9-4ce6-aeed-62318fdc0923',
                  {'hka_konto': ['mitarbeiter'], 'title': ['Professor']}, {'employee', 'professor'}),
    'test-stja': ('ea389102-349b-45ef-9663-d4ae7313a811',
                  {'hka_konto': ['mitarbeiter'], 'title': ['Professor']}, {'employee', 'professor'}),
}


def users() -> dict[str, dict]:
    return {u['username']: u for u in REALM['users']}


class TestPersonTests(unittest.TestCase):
    def test_fixed_ids(self):
        found = {name: u['id'] for name, u in users().items()}
        self.assertEqual(found, {name: pid for name, (pid, _, _) in PERSONS.items()},
                         'IDs nie ändern, sonst passen Grants und Besitzer nicht mehr')
        for pid in found.values():
            self.assertEqual(str(uuid.UUID(pid)), pid)

    def test_attributes_like_ad_accounts(self):
        for name, user in users().items():
            with self.subTest(name=name):
                self.assertEqual(user.get('attributes', {}), PERSONS[name][1])
                self.assertIn(user['attributes'].get('hka_konto', ['studenten'])[0], ('studenten', 'mitarbeiter'))

    def test_no_affiliation_left(self):
        self.assertNotIn('eduPersonAffiliation', REALM_TEXT)

    def test_entitlement_only_for_developer_and_emergency_admin(self):
        holders = {name for name, u in users().items() if 'eduPersonEntitlement' in u.get('attributes', {})}
        self.assertEqual(holders, {'entwickler', 'admin'})
        client = next(c for c in REALM['clients'] if c['clientId'] == 'portal')
        self.assertIn('eduPersonEntitlement', {m['name'] for m in client['protocolMappers']})

    def test_roles_via_portal_roles_file(self):
        if not ROLES_FILE.exists():
            self.skipTest(f'Portal roles.yml unavailable: {ROLES_FILE}')
        mapper = load_role_mapper(ROLES_FILE, None)
        for name, user in users().items():
            with self.subTest(name=name):
                claims = {key: (value[0] if key in ('hka_konto', 'title') else value)
                          for key, value in user.get('attributes', {}).items()}
                self.assertEqual(set(mapper.map_roles(user['id'], claims)), PERSONS[name][2])


if __name__ == '__main__':
    unittest.main()
