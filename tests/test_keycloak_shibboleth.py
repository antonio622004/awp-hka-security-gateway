"""Shibboleth als Identity Provider im Realm "hka" (HKA-128): vorbereitet, Standard aus, Werte nur aus der .env.

- Provider hka-shibboleth (SAML), ohne SHIB_ENABLED aus; Adressen und Zertifikat sind Platzhalter, Signatur wird geprüft.
- Erste Anmeldung: nur mit einem vorhandenen Konto verknüpfen (AD oder lokal), nie neu anlegen.
- Keine Mapper für Attribute des IdP (kommen mit HKA-145), schon gar nicht für Plattform-Rechte (eduPersonEntitlement).
- Der Test-IdP läuft nur lokal mit Profil shib-test, nie auf der VM.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from compose_config import ROOT, config, require_stack

REALM = json.loads((ROOT / 'keycloak/hka-realm.json').read_text())
TEST_IDP_REALM = json.loads((ROOT / 'server/test-idp/realm.json').read_text())
SHIB_KEYS = ('SHIB_SP_ENTITY_ID', 'SHIB_ENTITY_ID', 'SHIB_SSO_URL', 'SHIB_SLO_URL', 'SHIB_SIGNING_CERT')
LOCAL = re.compile(r'^http://localhost:(8180|8181)/')


def provider() -> dict:
    providers = [p for p in REALM.get('identityProviders', []) if p['alias'] == 'hka-shibboleth']
    assert len(providers) == 1, 'genau ein Provider hka-shibboleth'
    return providers[0]


class ShibbolethRealmTests(unittest.TestCase):
    def test_provider_is_saml_and_off_without_value(self):
        idp = provider()
        self.assertEqual(idp['providerId'], 'saml')
        self.assertEqual(idp['enabled'], '${SHIB_ENABLED:false}')
        self.assertTrue(idp['hideOnLogin'], 'die Anmeldemaske zeigt den Provider nicht (Notfall-Login)')
        self.assertFalse(idp['trustEmail'])
        self.assertFalse(idp['storeToken'])
        self.assertFalse(idp['linkOnly'])

    def test_addresses_and_certificate_only_from_env(self):
        cfg = provider()['config']
        self.assertEqual(cfg['entityId'], '${SHIB_SP_ENTITY_ID:}')
        self.assertEqual(cfg['idpEntityId'], '${SHIB_ENTITY_ID:}')
        self.assertEqual(cfg['singleSignOnServiceUrl'], '${SHIB_SSO_URL:}')
        self.assertEqual(cfg['singleLogoutServiceUrl'], '${SHIB_SLO_URL:}')
        self.assertEqual(cfg['signingCertificate'], '${SHIB_SIGNING_CERT:}')
        self.assertEqual(cfg['principalType'], 'ATTRIBUTE')
        self.assertEqual(cfg['principalAttribute'], '${SHIB_USERNAME_ATTRIBUTE:uid}')
        text = json.dumps(provider())
        self.assertNotRegex(text, r'https?://', 'keine festen Adressen im Realm')
        self.assertNotIn('MII', text, 'kein festes Zertifikat im Realm')

    def test_signature_is_always_checked(self):
        cfg = provider()['config']
        self.assertEqual(cfg['validateSignature'], 'true')
        self.assertEqual(cfg['wantAssertionsSigned'], 'true')
        for binding in ('postBindingAuthnRequest', 'postBindingResponse', 'postBindingLogout'):
            self.assertEqual(cfg[binding], 'true', binding)
        self.assertEqual(cfg['syncMode'], 'IMPORT', 'nie bei jeder Anmeldung schreiben (AD-Konten sind schreibgeschützt)')

    def test_first_login_only_links_existing_accounts(self):
        alias = provider()['firstBrokerLoginFlowAlias']
        flows = [f for f in REALM.get('authenticationFlows', []) if f['alias'] == alias]
        self.assertEqual(len(flows), 1, f'Flow {alias} fehlt')
        flow = flows[0]
        self.assertTrue(flow['topLevel'])
        self.assertFalse(flow['builtIn'])
        steps = sorted(flow['authenticationExecutions'], key=lambda e: e['priority'])
        self.assertEqual([(s['authenticator'], s['requirement']) for s in steps],
                         [('idp-detect-existing-broker-user', 'REQUIRED'), ('idp-auto-link', 'REQUIRED')])
        self.assertFalse(any(s.get('userSetupAllowed') for s in steps))

    def test_no_attribute_mappers_from_the_identity_provider(self):
        self.assertEqual(REALM.get('identityProviderMappers', []), [],
                         'Mapper für Attribute des IdP erst mit HKA-145; Plattform-Rechte nie vom IdP')
        self.assertNotIn('eduPersonEntitlement', json.dumps(REALM.get('identityProviders', [])))


class ShibbolethComposeTests(unittest.TestCase):
    def test_keycloak_gets_shib_values_with_safe_defaults(self):
        require_stack(self)
        services = config(ROOT / 'server/compose.yml')['services']
        env = services['keycloak']['environment']
        self.assertEqual(env['SHIB_ENABLED'], 'false')
        self.assertEqual(env['SHIB_USERNAME_ATTRIBUTE'], 'uid')
        for key in SHIB_KEYS:
            self.assertEqual(env[key], '', key)
        self.assertEqual(services['gateway']['environment']['GW_IDP_HINT'], '')

    def test_values_from_env_reach_keycloak_and_gateway(self):
        require_stack(self)
        values = {'SHIB_ENABLED': 'true', 'SHIB_SP_ENTITY_ID': 'http://localhost:8180/realms/hka',
                  'SHIB_ENTITY_ID': 'https://idp.test/idp', 'SHIB_SSO_URL': 'https://idp.test/sso',
                  'SHIB_SLO_URL': 'https://idp.test/slo', 'SHIB_SIGNING_CERT': 'TESTZERTIFIKAT',
                  'SHIB_USERNAME_ATTRIBUTE': 'urn:oid:0.9.2342.19200300.100.1.1', 'GW_IDP_HINT': 'hka-shibboleth'}
        services = config(ROOT / 'server/compose.yml', values)['services']
        env = services['keycloak']['environment']
        for key, value in values.items():
            if key != 'GW_IDP_HINT':
                self.assertEqual(env[key], value, key)
        self.assertEqual(services['gateway']['environment']['GW_IDP_HINT'], 'hka-shibboleth')

    def test_test_idp_only_with_profile(self):
        require_stack(self)
        self.assertNotIn('test-idp', config(ROOT / 'server/compose.yml')['services'])
        services = config(ROOT / 'server/compose.yml', {'COMPOSE_PROFILES': 'shib-test'})['services']
        idp = services['test-idp']
        self.assertEqual(idp['image'], 'quay.io/keycloak/keycloak:26.4')
        self.assertEqual([(p['host_ip'], p['published']) for p in idp['ports']], [('127.0.0.1', '8181')])
        self.assertEqual(set(idp['networks']), {'test-idp'}, 'kein Netz mit Gateway oder Keycloak')
        self.assertEqual(idp['cap_drop'], ['ALL'])

    def test_vm_has_no_test_idp_and_shibboleth_off(self):
        require_stack(self)
        services = config(ROOT / 'vm/compose.yml', {'COMPOSE_PROFILES': 'shib-test'})['services']
        self.assertNotIn('test-idp', services, 'Test-IdP nie auf der VM, auch nicht mit Profil')
        self.assertEqual(services['keycloak']['environment']['SHIB_ENABLED'], 'false')
        lines = [line for line in (ROOT / 'vm/.env.example').read_text().splitlines()
                 if line and not line.startswith('#')]
        self.assertIn('SHIB_ENABLED=false', lines)
        self.assertFalse([line for line in lines if line.startswith(('SHIB_', 'GW_IDP_HINT')) and
                          line != 'SHIB_ENABLED=false'], 'auf der VM nur SHIB_ENABLED=false aktiv')


class TestIdpRealmTests(unittest.TestCase):
    def test_only_local_addresses(self):
        text = json.dumps(TEST_IDP_REALM)
        for url in re.findall(r'https?://[^"\s*]+', text):
            self.assertRegex(url, LOCAL, url)

    def test_client_matches_the_provider(self):
        client, = TEST_IDP_REALM['clients']
        self.assertEqual(client['protocol'], 'saml')
        attrs = client['attributes']
        self.assertEqual(attrs['saml.assertion.signature'], 'true')
        self.assertEqual(attrs['saml_name_id_format'], 'persistent')
        mapped = {m['config']['attribute.name'] for m in client['protocolMappers']}
        self.assertIn('uid', mapped, 'Standard von SHIB_USERNAME_ATTRIBUTE')
        self.assertNotIn('eduPersonEntitlement', mapped)

    def test_persons_exist_locally_except_unbekannt(self):
        local = {u['username'] for u in REALM['users']}
        persons = {u['username'] for u in TEST_IDP_REALM['users']}
        self.assertIn('unbekannt', persons)
        self.assertNotIn('unbekannt', local)
        self.assertLessEqual(persons - {'unbekannt'}, local, 'Testpersonen zum Verknüpfen gibt es im Realm hka')


class ShibTestScriptTests(unittest.TestCase):
    """tools/shib-test.sh an bricht bei AD_ENABLED=true ab, bevor es Docker aufruft (docker und curl sind Attrappen)."""

    def run_an(self, ad_enabled):
        with tempfile.TemporaryDirectory() as tmp:
            for tool in ('docker', 'curl'):
                fake = Path(tmp) / tool
                fake.write_text(f'#!/bin/sh\necho "{tool} aufgerufen" >&2\nexit 99\n')
                fake.chmod(0o755)
            env = {**os.environ, 'PATH': f'{tmp}:{os.environ["PATH"]}', 'AD_ENABLED': ad_enabled}
            return subprocess.run([ROOT / 'tools/shib-test.sh', 'an'], env=env, capture_output=True, text=True,
                                  timeout=30)

    def test_stops_with_real_ad(self):
        result = self.run_an('true')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('AD_ENABLED=true', result.stderr)
        self.assertNotIn('docker aufgerufen', result.stderr)

    def test_goes_on_without_ad(self):
        result = self.run_an('false')
        self.assertEqual(result.returncode, 99, result.stderr)
        self.assertIn('docker aufgerufen', result.stderr)


if __name__ == '__main__':
    unittest.main()
