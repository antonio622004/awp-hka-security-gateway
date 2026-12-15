"""VM-Stack (vm/compose.yml mit vm/.env.example), ohne Dienste zu starten: Werte der VM und ihr Zusammenspiel."""
import re
import unittest

import yaml

from compose_config import PORTAL, ROOT, config, members, require_stack

VM = ROOT / 'vm'

CORE_SERVICES = {'gateway', 'gateway-redis', 'keycloak', 'backend', 'adapter'}
# Compose-Profil "sim" im Adapter (HKA-116, HKA-117): vm/.env.example schaltet es für die Test-VM ein.
SIM_SERVICES = {'bwsync-sim', 'raumzeit-sim'}
PORT_SERVICES = {'gateway', 'keycloak'}
SIM_PORT_SERVICES = {'bwsync-sim'}  # Anmeldeseite der Simulation für den Browser, nur auf 127.0.0.1

# Der Portal-Tag ist auf der VM überall derselbe feste Wert, nie ein beweglicher.
PORTAL_IMAGE_LINE = re.compile(r'^PORTAL_IMAGE=hka/portal:(\S+)', re.M)
MOVING_TAGS = {'', 'latest', 'local'}


def env_example() -> dict[str, str]:
    values = {}
    for line in (VM / '.env.example').read_text().splitlines():
        if line and not line.startswith('#'):
            key, _, value = line.partition('=')
            values[key] = value
    return values


def sim_active(values: dict[str, str]) -> bool:
    return 'sim' in values.get('COMPOSE_PROFILES', '').split(',')


def image_tag(text: str) -> str:
    """Tag aus der Zeile PORTAL_IMAGE=hka/portal:<tag> einer Vorlage, leer wenn die Zeile oder der Tag fehlt."""
    match = PORTAL_IMAGE_LINE.search(text)
    return match.group(1) if match else ''


def tag_problems(tags: dict[str, str]) -> list[str]:
    """Befunde zum Portal-Tag: überall derselbe feste Wert, nie latest oder local, nie leer. Leer = in Ordnung."""
    problems = [f'{where}: Tag "{tag}" ist nicht fest (fehlt, latest oder local)'
                for where, tag in tags.items() if tag.lower() in MOVING_TAGS]
    if len(set(tags.values())) > 1:
        problems.append('verschiedene Portal-Tags: ' + ', '.join(f'{where} = {tag}' for where, tag in tags.items()))
    return problems


class PortalTagTests(unittest.TestCase):
    """Die Regel für den Portal-Tag, ohne Docker und ohne Nachbar-Repositories (läuft auch in der CI)."""

    @staticmethod
    def everywhere(*tags: str) -> dict[str, str]:
        return {f'Ort {number}': tag for number, tag in enumerate(tags, 1)}

    def test_new_fixed_version_everywhere_is_fine(self):
        for tag in ('0.4.0-gateway', '0.5.0-gateway', 'test-20261130-1430', 'prod-20261130-1512-2'):
            self.assertEqual(tag_problems(self.everywhere(tag, tag, tag, tag)), [], tag)

    def test_moving_or_missing_tag_fails(self):
        for tag in ('latest', 'LATEST', 'local', ''):
            self.assertTrue(tag_problems(self.everywhere(tag, tag)), repr(tag))
        mixed = tag_problems({'vm/.env.example': '0.4.0-gateway', 'deploy.env.example': 'latest'})
        self.assertTrue(any('deploy.env.example' in problem for problem in mixed), mixed)

    def test_two_different_versions_fail(self):
        problems = tag_problems({'vm/.env.example': '0.4.0-gateway', 'deploy.env.example': '0.3.0-gateway'})
        self.assertEqual(len(problems), 1)
        self.assertIn('deploy.env.example = 0.3.0-gateway', problems[0])

    def test_image_tag_reads_the_template_line(self):
        line = 'PORTAL_IMAGE=hka/portal:0.4.0-gateway   # = PORTAL_IMAGE_TAG in awp-hka-security-gateway/vm/.env\n'
        self.assertEqual(image_tag('MANIFESTS_DIR=/srv/m\n' + line), '0.4.0-gateway')
        self.assertEqual(image_tag('PORTAL_IMAGE=hka/portal:latest\n'), 'latest')
        self.assertEqual(image_tag('MANIFESTS_DIR=/srv/m\n'), '')
        self.assertEqual(image_tag('PORTAL_IMAGE=hka/portal\n'), '')


class VmComposeTests(unittest.TestCase):
    def setUp(self):
        require_stack(self)
        self.document = config(VM / 'compose.yml', env_file=VM / '.env.example')
        self.services = self.document['services']

    def test_same_services_as_local_stack_with_vm_values(self):
        self.assertEqual(self.document['name'], 'hka-vm')
        expected = CORE_SERVICES | SIM_SERVICES if sim_active(env_example()) else CORE_SERVICES
        self.assertEqual(set(self.services), expected)
        gateway = self.services['gateway']['environment']
        public = 'https://iwi-hean-05.hs-karlsruhe.de'
        self.assertEqual(gateway['GW_PUBLIC_URL'], public)
        self.assertEqual(gateway['GW_ASSERTION_ISSUER'], public + '/')
        self.assertEqual(gateway['GW_COOKIE_SECURE'], 'true')
        self.assertEqual(gateway['GW_DEMO_ENABLED'], 'false')
        self.assertEqual(gateway['GW_OIDC_ISSUER'], public + '/auth/realms/hka')
        self.assertEqual(gateway['GW_OIDC_DISCOVERY_URL'],
                         'http://keycloak:8080/auth/realms/hka/.well-known/openid-configuration')
        keycloak = self.services['keycloak']['environment']
        self.assertEqual(keycloak['KC_HTTP_RELATIVE_PATH'], '/auth')
        self.assertEqual(keycloak['KC_HOSTNAME'], public + '/auth')
        self.assertEqual(keycloak['KC_PROXY_HEADERS'], 'xforwarded')
        self.assertEqual(self.services['adapter']['environment']['BWSYNC_ASSERTION_ISSUER'], public + '/')
        self.assertEqual(gateway['GW_ADAPTER_URL'], 'http://adapter:8080')  # Konten verknüpfen, Netz apps
        self.assertEqual(self.services['backend']['environment']['PORTAL_CONFIG'], '/opt/app/dev/gateway.vm.yml')
        self.assertEqual(self.services['backend']['build']['dockerfile'], 'Dockerfile')

    def test_secrets_data_and_images_on_the_vm(self):
        secrets = {name: s['file'] for name, s in self.document['secrets'].items()}
        ad_password = secrets.pop('ad_bind_password')  # AD in der Vorlage aus: leerer Platzhalter aus dem Repository
        self.assertTrue(ad_password.endswith('/keycloak/ohne-ad/bind-password'), ad_password)
        self.assertTrue(all(path.startswith('/srv/portal/gateway/secrets/') for path in secrets.values()), secrets)
        mounts = {v['target']: v['source'] for v in self.services['backend']['volumes']}
        self.assertEqual(mounts, {'/var/lib/portal/manifests': '/srv/portal/manifests',
                                  '/var/lib/portal/status': '/srv/portal/status',
                                  '/var/lib/portal/registry': '/srv/portal/registry',
                                  '/var/lib/portal/backup': '/srv/portal/backup'})  # Datensicherung (HKA-85)
        roles = next(v for v in self.services['gateway']['volumes'] if v['target'] == '/run/config/roles.yml')
        self.assertEqual(roles['source'], '/srv/portal/gateway/roles.yml')
        for name, service in self.services.items():
            self.assertNotRegex(service['image'], r':local$', name)  # auf der VM nur geladene, getaggte Images

    def test_ports_only_on_loopback_and_networks_segmented(self):
        for name, service in self.services.items():
            for port in service.get('ports', []):
                self.assertEqual(port['host_ip'], '127.0.0.1', name)
        with_ports = PORT_SERVICES | SIM_PORT_SERVICES if sim_active(env_example()) else PORT_SERVICES
        self.assertEqual({n for n, s in self.services.items() if s.get('ports')}, with_ports)
        self.assertEqual(members(self.document, 'identity'), {'gateway', 'keycloak'})
        self.assertEqual(members(self.document, 'portal'), {'gateway', 'backend'})
        self.assertEqual(self.document['networks']['apps']['name'], 'hka-portal-apps')

    def test_gateway_gets_a_file_limit_above_the_docker_default(self):
        """HKA-163: Mit 1024 offenen Dateien brach das Gateway bei etwa 1000 Personen ein."""
        nofile = self.services['gateway']['ulimits']['nofile']
        self.assertGreaterEqual(nofile['soft'], 16384)
        self.assertGreaterEqual(nofile['hard'], nofile['soft'])
        environment = self.services['gateway']['environment']
        self.assertEqual(environment['GW_LOG_LEVEL'], 'INFO')
        self.assertEqual((environment['GW_MAX_INFLIGHT'], environment['GW_QUEUE_SECONDS']), ('256', '2'))

    def test_vm_values_fit_portal_config_and_portal_deploy(self):
        values = env_example()
        portal = yaml.safe_load((PORTAL / 'dev/gateway.vm.yml').read_text())
        self.assertEqual(portal['gateway']['public_url'], values['GW_PUBLIC_URL'])
        self.assertEqual(portal['gateway']['issuer'], values['GW_PUBLIC_URL'] + '/')
        self.assertTrue(portal['cookie_secure'])
        deploy = (PORTAL / 'extras/compose/vm/deploy/deploy.env.example').read_text()
        backup = (PORTAL / 'extras/compose/vm/backup/backup.env.example').read_text()
        tags = {'vm/.env.example (PORTAL_IMAGE_TAG)': values['PORTAL_IMAGE_TAG'],
                'Image von backend in vm/compose.yml': self.services['backend']['image'].rpartition(':')[2],
                'Portal: deploy.env.example': image_tag(deploy),
                'Portal: backup.env.example': image_tag(backup)}
        self.assertEqual(tag_problems(tags), [])
        nginx = (PORTAL / 'extras/compose/vm/nginx-portal.conf').read_text()
        self.assertIn('proxy_pass http://127.0.0.1:18080;', nginx)
        self.assertIn('proxy_pass        http://127.0.0.1:8180;', nginx)
        self.assertIn('location /auth/ {', nginx)


if __name__ == '__main__':
    unittest.main()
