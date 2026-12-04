"""Rollen für AD-Konten (HKA-LDAP): ``dev/roles.yml`` aus dem Portal mit dem Loader des Gateways.

Keycloak liefert im ID-Token ``hka_konto`` (Ordner im AD: studenten | mitarbeiter) und ``title`` (AD-Feld). Die
Grundrolle kommt aus dem Ordner, ``professor`` und ``lecturer`` zusätzlich aus der Titelliste. Plattform-Rechte kommen
nie aus dem AD. Übersprungen, wenn das Portal-Repository nicht daneben liegt (wie test_parity.py).
"""
import unittest

from compose_config import WORKSPACE
from gateway.roles import load_role_mapper
from test_parity import gateway_compose_env

ROLES_FILE = WORKSPACE / 'awp-hka-intranet-portal/dev/roles.yml'

# Alle title-Werte aus dem HKA-AD (Mitarbeiter-Ordner, Stand 01.12.2026) -> Rollen zusätzlich zu employee
STAFF_TITLES = {
    'Professor': {'professor'}, 'Professorin': {'professor'}, 'Professor(in)': {'professor'},
    'Lehrbeauftragter': {'lecturer'}, 'Lehrbeauftragte': {'lecturer'}, 'Lehrbeauftragte(r)': {'lecturer'},
    'akad. Mitarbeiter': set(), 'akad. Mitarbeiterin': set(), 'akad. Mitarbeiter(in)': set(),
    'Mitarbeiter VT': set(), 'Mitarbeiterin VT': set(), 'Mitarbeiter(in) VT': set(),
    'stud. Hilfskraft': set(), 'Doktorand': set(), 'Doktorandin': set(), 'Doktorand(in)': set(),
    'Gastwissenschaftler': set(), '-': set(),
}
PLATFORM_ROLES = {'platform-admin', 'maintainer'}


class AdRoleMappingTests(unittest.TestCase):
    def setUp(self):
        if not ROLES_FILE.exists():
            self.skipTest(f'Portal roles.yml unavailable: {ROLES_FILE}')
        self.mapper = load_role_mapper(ROLES_FILE, None)

    def roles(self, **claims) -> set[str]:
        return set(self.mapper.map_roles('f:test:konto', claims))

    def test_all_staff_titles_from_ad(self):
        for title, extra in STAFF_TITLES.items():
            with self.subTest(title=title):
                self.assertEqual(self.roles(hka_konto='mitarbeiter', title=title), {'employee'} | extra)

    def test_students_and_edge_cases(self):
        cases = [
            ({'hka_konto': 'studenten', 'title': 'Student'}, {'student'}),
            ({'hka_konto': 'studenten'}, {'student'}),
            ({'hka_konto': 'mitarbeiter'}, {'employee'}),
            ({'hka_konto': 'mitarbeiter', 'title': 'Student'}, {'employee'}),
            ({'hka_konto': 'mitarbeiter', 'title': 'professor'}, {'employee'}),  # nur exakte Schreibweise zählt
            ({}, set()),
        ]
        for claims, expected in cases:
            with self.subTest(claims=claims):
                self.assertEqual(self.roles(**claims), expected)

    def test_local_accounts_still_work(self):
        self.assertEqual(self.roles(eduPersonAffiliation=['faculty']), {'professor'})
        self.assertEqual(self.roles(eduPersonAffiliation=['employee'], eduPersonEntitlement=['urn:hka:portal:admin']),
                         {'employee', 'platform-admin'})

    def test_platform_rights_never_from_ad(self):
        for konto in ('studenten', 'mitarbeiter'):
            for title in [*STAFF_TITLES, 'Student', None]:
                claims = {'hka_konto': konto} | ({'title': title} if title else {})
                with self.subTest(claims=claims):
                    self.assertFalse(self.roles(**claims) & PLATFORM_ROLES)

    def test_ad_roles_reach_apps(self):
        vocabulary = set(gateway_compose_env()['GW_ROLE_VOCABULARY'].split(','))
        possible = set()
        for konto in ('studenten', 'mitarbeiter'):
            for title in [*STAFF_TITLES, 'Student', None]:
                possible |= self.roles(hka_konto=konto, **({'title': title} if title else {}))
        self.assertEqual(possible, {'student', 'employee', 'professor', 'lecturer'})
        self.assertLessEqual(possible, vocabulary, 'sonst filtert die App-Assertion die Rolle heraus')


if __name__ == '__main__':
    unittest.main()
