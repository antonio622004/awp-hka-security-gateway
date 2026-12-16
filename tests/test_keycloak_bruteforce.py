"""Brute-Force-Schutz im Realm "hka": Keycloak sperrt ein Konto nach wenigen Fehlversuchen für eine Weile.

Keycloak: nach 5 Fehlversuchen 15 Minuten, nach 10 Fehlversuchen 30 Minuten, höchstens 30 Minuten, keine Dauersperre.
Während einer Sperre fragt Keycloak das Verzeichnis (LDAP) nicht. Geprüft wird an einem Modell: Innerhalb jeder
Sperrzeit erreichen höchstens ``failureFactor`` Fehlversuche das Verzeichnis, egal wie schnell ein Angreifer es
versucht.
Meldungen: falsches Passwort und unbekanntes Konto gleich; gesperrt nur "vorübergehend gesperrt", ohne Dauer und Restzahl.
"""
import json
import unittest

from compose_config import ROOT

REALM = json.loads((ROOT / 'keycloak/hka-realm.json').read_text())
MESSAGES = ROOT / 'keycloak/theme/hka/login/messages'

# Abstände in Sekunden zwischen den Versuchen eines Angreifers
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


def simulate_attack(realm: dict, interval: float, hours: int = 24) -> list[float]:
    """Modell der Keycloak-Regel (Strategie MULTIPLE): Zeitpunkte der Fehlversuche, die das Verzeichnis erreichen.

    Ein Angreifer versucht es alle ``interval`` Sekunden mit falschem Passwort. Nur Versuche außerhalb einer
    Keycloak-Sperre erreichen das Verzeichnis. Ein Modell, nicht Keycloak selbst; den Nachweis mit echtem Warten liefert
    ein manueller Live-Test.
    """
    factor, step = realm['failureFactor'], realm['waitIncrementSeconds']
    max_wait, reset = realm['maxFailureWaitSeconds'], realm['maxDeltaTimeSeconds']
    quick_ms, quick_wait = realm['quickLoginCheckMilliSeconds'], realm['minimumQuickLoginWaitSeconds']
    kc_failures, kc_last, locked_until = 0, None, 0.0
    reached: list[float] = []
    now, end = 0.0, hours * 3600
    while now < end:
        if now >= locked_until:
            reached.append(now)
            if kc_last is not None and now - kc_last > reset:
                kc_failures = 0
            quick = kc_last is not None and (now - kc_last) * 1000 < quick_ms
            kc_failures, kc_last = kc_failures + 1, now
            if quick:
                locked_until = max(locked_until, now + quick_wait)
            if kc_failures % factor == 0:
                locked_until = max(locked_until, now + min(step * (kc_failures // factor), max_wait))
        now += interval
    return reached


def most_in_window(times: list[float], window: float) -> int:
    """Höchste Zahl von Zeitpunkten in einem Fenster der Länge ``window`` (halb offen)."""
    most, start = 0, 0
    for end, time in enumerate(times):
        while time - times[start] >= window:
            start += 1
        most = max(most, end - start + 1)
    return most


class BruteForceTests(unittest.TestCase):
    def test_realm_values(self):
        self.assertEqual({key: REALM.get(key) for key in EXPECTED}, EXPECTED)

    def test_few_failures_reach_the_directory(self):
        window = REALM['waitIncrementSeconds']
        for interval in INTERVALS:
            with self.subTest(interval=interval):
                reached = simulate_attack(REALM, interval)
                self.assertLessEqual(most_in_window(reached, window), REALM['failureFactor'])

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
