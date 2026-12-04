"""Realm "hka": zwei Anbindungen an das HKA-AD (HKA-LDAP), je eine für OU=HS Studenten und OU=HS Mitarbeiter.

Import aus, nur lesen, ohne AD_ENABLED=true ausgeschaltet. Im Realm stehen nur Platzhalter (${AD_…}) und der
Tresor-Verweis fürs Bind-Passwort, nie echte Werte. Die Komponenten-IDs sind fest: Keycloak bildet daraus die sub
der AD-Konten (f:<Komponenten-ID>:<sAMAccountName>).
"""
import json
import re
import unittest
import uuid

from compose_config import ROOT

REALM_FILE = ROOT / 'keycloak/hka-realm.json'
PROVIDERS = 'org.keycloak.storage.UserStorageProvider'
MAPPERS = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'

# Komponenten-ID -> (Name, Ordner). Nie ändern: sonst ändert sich die sub aller AD-Konten (Grants, Besitz gehen verloren).
EXPECTED = {
    'b8d6dbcd-a4e2-4fb7-8a00-5f1412c76dfb': ('HKA-AD Studenten', 'OU=HS Studenten'),
    '6d4a8ff5-43ca-40ec-966b-2dc4045e5167': ('HKA-AD Mitarbeiter', 'OU=HS Mitarbeiter'),
}

COMMON = {
    'enabled': '${AD_ENABLED:false}',
    'vendor': 'ad',
    'editMode': 'READ_ONLY',
    'importEnabled': 'false',
    'syncRegistrations': 'false',
    'fullSyncPeriod': '-1',
    'changedSyncPeriod': '-1',
    'connectionUrl': '${AD_URL:}',
    'bindDn': '${AD_BIND_DN:}',
    'bindCredential': '${vault.adbindpassword}',
    'authType': 'simple',
    'startTls': 'false',
    'useTruststoreSpi': 'always',
    'usernameLDAPAttribute': 'sAMAccountName',
    'rdnLDAPAttribute': 'cn',
    'uuidLDAPAttribute': 'objectGUID',
    'userObjectClasses': 'person, organizationalPerson, user',
    'searchScope': '2',
    'pagination': 'true',
    'connectionPooling': 'false',
    'trustEmail': 'false',
    'allowKerberosAuthentication': 'false',
    'useKerberosForPasswordAuthentication': 'false',
    'validatePasswordPolicy': 'false',
}


def realm_text() -> str:
    return REALM_FILE.read_text()


def providers() -> list[dict]:
    return json.loads(realm_text())['components'][PROVIDERS]


class KeycloakLdapProviderTests(unittest.TestCase):
    def test_two_providers_with_fixed_ids(self):
        found = {p['id']: p['name'] for p in providers()}
        self.assertEqual(found, {cid: name for cid, (name, _) in EXPECTED.items()},
                         'Komponenten-IDs nie ändern: sonst ändert sich die sub aller AD-Konten')
        for cid in found:
            self.assertEqual(str(uuid.UUID(cid)), cid)  # Keycloak erwartet UUIDs (sonst Warnung bei Migration)
        self.assertEqual({p['providerId'] for p in providers()}, {'ldap'})

    def test_settings_read_only_without_import(self):
        for provider in providers():
            config = {k: v[0] for k, v in provider['config'].items()}
            for key, value in COMMON.items():
                self.assertEqual(config.get(key), value, f'{provider["name"]}: {key}')
            ou = EXPECTED[provider['id']][1]
            self.assertEqual(config['usersDn'], f'{ou},OU=HS Users,${{AD_BASE_DN:}}', provider['name'])

    def test_only_placeholders_no_real_values(self):
        text = realm_text()
        self.assertNotRegex(text, r'(?i)ldaps?://')
        self.assertNotRegex(text, r'(?i)\bDC=')
        for provider in providers():
            for key, values in provider['config'].items():
                for value in values:
                    if key in ('connectionUrl', 'bindDn', 'enabled', 'usersDn'):
                        self.assertRegex(value, r'\$\{AD_[A-Z_]+:[a-z]*\}', key)
            self.assertEqual(provider['config']['bindCredential'], ['${vault.adbindpassword}'])

    def test_mappers_and_no_email(self):
        for provider in providers():
            mappers = provider['subComponents'][MAPPERS]
            found = {m['name']: (m['providerId'], m['config'].get('ldap.attribute', [None])[0],
                                 m['config']['user.model.attribute'][0], m['config'].get('read.only', [None])[0])
                     for m in mappers}
            self.assertEqual(found, {
                'username': ('user-attribute-ldap-mapper', 'sAMAccountName', 'username', 'true'),
                'first name': ('user-attribute-ldap-mapper', 'givenName', 'firstName', 'true'),
                'last name': ('user-attribute-ldap-mapper', 'sn', 'lastName', 'true'),
                'title': ('user-attribute-ldap-mapper', 'title', 'title', 'true'),
                'hka_konto': ('hardcoded-attribute-mapper', None, 'hka_konto', None),
            }, provider['name'])
            self.assertNotRegex(json.dumps(mappers), r'(?i)"(mail|email)"')

    def test_hka_konto_fixed_value_per_folder(self):
        expected = {'b8d6dbcd-a4e2-4fb7-8a00-5f1412c76dfb': 'studenten',
                    '6d4a8ff5-43ca-40ec-966b-2dc4045e5167': 'mitarbeiter'}
        found = {}
        for provider in providers():
            mapper = next(m for m in provider['subComponents'][MAPPERS] if m['name'] == 'hka_konto')
            found[provider['id']] = mapper['config']['attribute.value']
        self.assertEqual(found, {cid: [value] for cid, value in expected.items()})

    def test_user_profile_declares_attributes_admin_only(self):
        realm = json.loads(realm_text())
        config = realm['components']['org.keycloak.userprofile.UserProfileProvider'][0]['config']
        attributes = {a['name']: a for a in json.loads(config['kc.user.profile.config'][0])['attributes']}
        for name in ('hka_konto', 'title'):
            self.assertEqual(attributes[name]['permissions'], {'view': ['admin'], 'edit': ['admin']}, name)
            self.assertFalse(attributes[name].get('multivalued', False), name)

    def test_client_mappers_only_in_id_token(self):
        realm = json.loads(realm_text())
        client = next(c for c in realm['clients'] if c['clientId'] == 'portal')
        mappers = {m['name']: m for m in client['protocolMappers']}
        for name in ('hka_konto', 'title'):
            mapper = mappers[name]
            self.assertEqual(mapper['protocolMapper'], 'oidc-usermodel-attribute-mapper', name)
            self.assertEqual(mapper['config'], {
                'user.attribute': name, 'claim.name': name, 'jsonType.label': 'String', 'multivalued': 'false',
                'id.token.claim': 'true', 'access.token.claim': 'false', 'userinfo.token.claim': 'false',
            }, name)
        self.assertNotRegex(json.dumps(client['protocolMappers']), r'(?i)"(mail|email)"')

    def test_certificate_check_stays_on(self):
        for provider in providers():
            self.assertEqual(provider['config']['useTruststoreSpi'], ['always'])
            self.assertEqual(provider['config']['startTls'], ['false'])
        self.assertIsNone(re.search(r'(?i)"useTruststoreSpi":\s*\[\s*"(never|ldapsOnly)"', realm_text()))


if __name__ == '__main__':
    unittest.main()
