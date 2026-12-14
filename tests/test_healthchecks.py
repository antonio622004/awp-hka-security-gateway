"""Healthchecks von Keycloak und Portal-Backend und das Warten des Gateways darauf (HKA-161)."""
import http.server
import shutil
import subprocess
import threading
import unittest

import yaml

from compose_config import ROOT, config, require_stack

VM = ROOT / 'vm'


def keycloak_check() -> list[str]:
    compose = yaml.safe_load((ROOT / 'keycloak/compose.yml').read_text())
    return compose['services']['keycloak']['healthcheck']['test']


class KeycloakCheckTests(unittest.TestCase):
    """Nur die Datei keycloak/compose.yml: kein Docker, keine Nachbar-Repositories nötig."""

    def test_check_asks_the_management_port_for_ready_without_curl(self):
        test = keycloak_check()
        self.assertEqual(test[:3], ['CMD', 'bash', '-c'])  # das Image hat kein curl
        self.assertIn('/dev/tcp/127.0.0.1/9000', test[3])
        self.assertIn('GET /health/ready', test[3])
        compose = yaml.safe_load((ROOT / 'keycloak/compose.yml').read_text())['services']['keycloak']
        self.assertEqual(compose['environment']['KC_HEALTH_ENABLED'], 'true')
        self.assertEqual(compose['healthcheck']['interval'], '3s')

    def test_slow_first_start_is_covered_by_start_period_not_by_retries(self):
        check = yaml.safe_load((ROOT / 'keycloak/compose.yml').read_text())['services']['keycloak']['healthcheck']
        start_period = check['start_period']
        self.assertRegex(start_period, r'^\d+s$')
        # Erster Start mit Realm-Import auf der VM 30–60 s (docs/vm.md): so lange zählen Fehlschläge nicht
        self.assertGreaterEqual(int(start_period[:-1]), 120)
        # Danach wird ein ausgefallenes Keycloak schnell "unhealthy" (höchstens 10 × 3 s), nicht erst nach 2 Minuten
        self.assertLessEqual(check['retries'], 10)

    def test_check_publishes_no_port_and_needs_no_secret(self):
        compose = yaml.safe_load((ROOT / 'keycloak/compose.yml').read_text())['services']['keycloak']
        self.assertEqual(compose['ports'], ['127.0.0.1:8180:8080'])  # kein Hostport für 9000 (AK4)
        text = ' '.join(keycloak_check())
        for secret in ('ad_bind_password', 'KC_BOOTSTRAP_ADMIN_PASSWORD', 'Authorization'):
            self.assertNotIn(secret, text)

    def test_check_exits_0_only_for_a_200_answer(self):
        """Das Skript aus der Datei gegen einen Testserver: 200 = 0, 503 oder nichts = Fehlschlag."""
        if not shutil.which('bash'):
            self.skipTest('bash unavailable')

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'  # wie Keycloak: "HTTP/1.1 200 OK"
            status = 200

            def do_GET(self):
                self.send_response(self.status if self.path == '/health/ready' else 404)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()

            def log_message(self, *args):
                pass

        script = keycloak_check()[3].replace('$$', '$')  # Compose schreibt $$ für ein einzelnes $

        def run(port: int) -> int:
            body = script.replace('/dev/tcp/127.0.0.1/9000', f'/dev/tcp/127.0.0.1/{port}')
            return subprocess.run(['bash', '-c', body], capture_output=True, timeout=20, check=False).returncode

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            Handler.status = 200
            self.assertEqual(run(port), 0)
            Handler.status = 503  # Keycloak noch nicht bereit: Verbindung steht, Antwort nicht 200
            self.assertNotEqual(run(port), 0)
        finally:
            server.shutdown()
            server.server_close()
        self.assertNotEqual(run(port), 0)  # nichts lauscht: Container gerade gestartet

    def test_check_does_not_hang_when_the_port_accepts_but_never_answers(self):
        if not shutil.which('bash'):
            self.skipTest('bash unavailable')
        import socket
        silent = socket.socket()
        silent.bind(('127.0.0.1', 0))
        silent.listen(1)  # nimmt die Verbindung an (Backlog), antwortet nie
        try:
            body = keycloak_check()[3].replace('$$', '$').replace('/dev/tcp/127.0.0.1/9000',
                                                                 f'/dev/tcp/127.0.0.1/{silent.getsockname()[1]}')
            result = subprocess.run(['bash', '-c', body], capture_output=True, timeout=10, check=False)
        finally:
            silent.close()
        self.assertNotEqual(result.returncode, 0)


class StackTests(unittest.TestCase):
    """Lokaler Stack und VM-Stack (docker compose config). Braucht das Portal mit seinem Healthcheck (HKA-161)."""

    def setUp(self):
        require_stack(self)
        self.stacks = {'server': config(ROOT / 'server/compose.yml'),
                       'vm': config(VM / 'compose.yml', env_file=VM / '.env.example')}

    def test_gateway_waits_until_redis_keycloak_and_portal_are_healthy(self):
        for name, document in self.stacks.items():
            services = document['services']
            for service in ('gateway-redis', 'keycloak', 'backend'):
                self.assertIn('test', services[service]['healthcheck'], f'{name}: {service} ohne Healthcheck')
            waits = {dep: spec['condition'] for dep, spec in services['gateway']['depends_on'].items()}
            self.assertEqual(waits, {'gateway-redis': 'service_healthy', 'keycloak': 'service_healthy',
                                     'backend': 'service_healthy'}, name)

    def test_portal_check_calls_readyz_and_publishes_no_port(self):
        for name, document in self.stacks.items():
            backend = document['services']['backend']
            self.assertIn('/readyz', ' '.join(backend['healthcheck']['test']), name)
            self.assertNotIn('ports', backend, name)  # AK4
            self.assertEqual([p['published'] for p in document['services']['keycloak']['ports']], ['8180'], name)


if __name__ == '__main__':
    unittest.main()
