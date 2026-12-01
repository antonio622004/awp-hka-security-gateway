"""Brute-Force-Schutz im Realm "hka" (HKA-LDAP): Keycloak sperrt, bevor das AD echte Konten sperrt.

Keycloak: nach 5 Fehlversuchen 15 Minuten, nach 10 Fehlversuchen 30 Minuten, höchstens 30 Minuten, keine Dauersperre;
während einer Sperre fragt Keycloak das AD nicht. Damit erreichen höchstens 5 Fehlversuche je Sperrzeit das AD.
Geprüft wird gegen eine Spanne von AD-Sperrregeln (Sperre ab 6 bis 50 Fehlversuchen, Beobachtungsfenster 1 bis
10 Minuten), nicht gegen eine bestimmte Regel. Zwischen längstem Fenster und Keycloak-Sperre bleiben 5 Minuten Luft
(Uhrzeit-Unterschiede, Verzögerungen).
Meldungen: falsches Passwort und unbekanntes Konto gleich; gesperrt nur "vorübergehend gesperrt", ohne Dauer und Restzahl.
"""
import json
import unittest

from compose_config import ROOT

REALM = json.loads((ROOT / 'keycloak/hka-realm.json').read_text())
MESSAGES = ROOT / 'keycloak/theme/hka/login/messages'

# Spanne der AD-Sperrregeln, gegen die Keycloak schützen muss: (Fehlversuche bis zur Sperre, Fenster in Sekunden)
AD_THRESHOLDS = (6, 7, 8, 10, 20, 50)
AD_WINDOWS = (60, 300, 600)
BUFFER = 300               # Sekunden Luft zwischen längstem AD-Fenster und Keycloak-Sperre
INTERVALS = (0.5, 1.1, 7.0, 61.0, 120.0, 150.0, 200.0, 300.0, 599.0, 600.0, 601.0, 900.0)

EXPECTED = {
    'bruteForceProtected': True,
    'permanentLockout': False,
    'failureFactor': 5,
    'bruteForceStrategy': 'MULTIPLE',
    'waitIncrementSeconds': 900,
    'maxFailureWaitSeconds': 1800,
    'maxDeltaTimeSeconds': 43200,
    'quickLoginCheckMilliSeconds': 1000,
    'minimumQuickLoginWaitSeconds': 60,
}


def properties(name: str) -> dict[str, str]:
    lines = (MESSAGES / name).read_text(encoding='utf-8').splitlines()
    return dict(line.split('=', 1) for line in lines if '=' in line and not line.startswith('#'))


def simulate_attack(realm: dict, interval: float, ad_threshold: int, ad_window: int, hours: int = 24) -> tuple[int, int]:
    """Modell der Keycloak-Regel (Strategie MULTIPLE) gegen das Zählen eines AD.

    Ein Angreifer versucht es alle ``interval`` Sekunden mit falschem Passwort. Nur Versuche außerhalb einer
    Keycloak-Sperre erreichen das AD. Das AD setzt seinen Zähler zurück, wenn seit dem letzten Fehlversuch mehr als
    ``ad_window`` Sekunden vergangen sind, und sperrt bei ``ad_threshold`` Fehlversuchen.
    Ergebnis: höchster AD-Zähler und Zahl der AD-Sperren. Ein Modell, nicht Keycloak selbst; den Nachweis mit echtem
    Warten liefert ein manueller Live-Test.
    """
    factor, step = realm['failureFactor'], realm['waitIncrementSeconds']
    max_wait, reset = realm['maxFailureWaitSeconds'], realm['maxDeltaTimeSeconds']
    quick_ms, quick_wait = realm['quickLoginCheckMilliSeconds'], realm['minimumQuickLoginWaitSeconds']
    kc_failures, kc_last, locked_until = 0, None, 0.0
    ad_count, ad_last, ad_max, ad_locks = 0, None, 0, 0
    now, end = 0.0, hours * 3600
    while now < end:
        if now >= locked_until:
            # Fehlversuch erreicht das AD
            if ad_last is not None and now - ad_last > ad_window:
                ad_count = 0
            ad_count, ad_last = ad_count + 1, now
            ad_max = max(ad_max, ad_count)
            if ad_count >= ad_threshold:
                ad_locks, ad_count = ad_locks + 1, 0
            # Keycloak zählt
            if kc_last is not None and now - kc_last > reset:
                kc_failures = 0
            quick = kc_last is not None and (now - kc_last) * 1000 < quick_ms
            kc_failures, kc_last = kc_failures + 1, now
            if quick:
                locked_until = max(locked_until, now + quick_wait)
            if kc_failures % factor == 0:
                locked_until = max(locked_until, now + min(step * (kc_failures // factor), max_wait))
        now += interval
    return ad_max, ad_locks


class BruteForceTests(unittest.TestCase):
    def test_realm_values(self):
        self.assertEqual({key: REALM.get(key) for key in EXPECTED}, EXPECTED)

    def test_keycloak_locks_long_before_the_ad(self):
        self.assertLess(REALM['failureFactor'], min(AD_THRESHOLDS))
        self.assertGreaterEqual(REALM['waitIncrementSeconds'] - max(AD_WINDOWS), BUFFER, 'Luft zum AD-Fenster')
        for threshold in AD_THRESHOLDS:
            for window in AD_WINDOWS:
                for interval in INTERVALS:
                    with self.subTest(threshold=threshold, window=window, interval=interval):
                        ad_max, ad_locks = simulate_attack(REALM, interval, threshold, window)
                        self.assertEqual(ad_locks, 0)
                        self.assertLessEqual(ad_max, REALM['failureFactor'])

    def test_same_message_for_wrong_password_and_unknown_account(self):
        for name in ('messages_de.properties', 'messages_en.properties'):
            texts = properties(name)
            with self.subTest(name=name):
                self.assertEqual(texts['invalidPasswordMessage'], texts['invalidUserMessage'])

    def test_lock_message_without_duration_or_remaining_attempts(self):
        for name, word in (('messages_de.properties', 'gesperrt'), ('messages_en.properties', 'locked')):
            texts = properties(name)
            with self.subTest(name=name):
                lock = texts['accountTemporarilyDisabledMessage']
                self.assertIn(word, lock)
                self.assertEqual(texts['accountPermanentlyDisabledMessage'], lock)  # keine Dauersperre verraten
                self.assertNotEqual(lock, texts['invalidUserMessage'])
                self.assertNotRegex(lock, r'(?i)\d|minute|stunde|sekunde|hour|second|\bversuche\b|fehlversuch|attempt|verbleib|übrig|remaining')

    def test_events_stay_in_the_log(self):
        self.assertIn(REALM.get('eventsListeners', ['jboss-logging']), (['jboss-logging'],))
        compose = (ROOT / 'keycloak/compose.yml').read_text()
        self.assertNotRegex(compose, r'(?i)KC_LOG_LEVEL|KC_SPI_EVENTS|debug|trace')


if __name__ == '__main__':
    unittest.main()
