"""Anmeldung bei ausgefallenem Keycloak (HKA-160): 503-Seite statt Weiterleitung auf eine tote Adresse."""
import socket
import threading
import time

import fakeredis
import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.config import OidcConfig, Settings
from gateway.oidc import PROBE_CACHE_SECONDS, OidcClient, OidcError

HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
ISSUER = "http://localhost:18180/realms/test"


class Idp:
    """Keycloak-Attrappe über MockTransport: läuft, verweigert die Verbindung oder antwortet mit einem Fehlerstatus."""

    def __init__(self) -> None:
        self.mode = "up"          # up | refused | timeout | 500 | 404
        self.requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.url.path)
        if self.mode == "refused":
            raise httpx.ConnectError("[Errno 111] Connection refused", request=request)
        if self.mode == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if self.mode in ("500", "404"):
            return httpx.Response(int(self.mode))
        return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": ISSUER + "/auth",
                                         "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/certs"})


def settings(tmp_path, oidc: OidcConfig) -> Settings:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "gateway.pem"
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    roles_file = tmp_path / "roles.yml"
    roles_file.write_text("sources:\n  - claim: affiliation\n    map: {student: student}\ndefault_roles: []\n")
    return Settings("http://localhost:18080", oidc, key_file, cookie_secure=False, cookie_name="test_sid",
                    login_cookie="test_login", demo_enabled=True, roles_file=roles_file, role_vocabulary=("student",))


@pytest.fixture
def stack(tmp_path):
    idp, now = Idp(), [1000.0]
    cfg = settings(tmp_path, OidcConfig(ISSUER, "gateway", "test-only", "http://localhost:18080/oidc/callback",
                                        "http://localhost:18080/"))
    oidc = OidcClient(cfg.oidc, httpx.Client(transport=httpx.MockTransport(idp)), clock=lambda: now[0])
    app = create_app(cfg, redis_client=fakeredis.FakeRedis(decode_responses=True), oidc_client=oidc)
    with TestClient(app, base_url=cfg.public_url, follow_redirects=False) as client:
        yield client, idp, now, cfg
    oidc.close()


def assert_error_page_503(response, *secrets):
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("text/html")
    assert "location" not in response.headers and "test_login" not in response.headers.get("set-cookie", "")
    page = response.text
    assert "Fehler 503" in page and response.headers["x-request-id"] in page
    for secret in ("localhost", "18180", "realms", "idp", "Connection refused", "ConnectError", "Traceback", *secrets):
        assert secret not in page, secret  # AK4: nur die Fehlernummer, keine technischen Angaben


def test_idp_running_redirects_to_it_with_login_cookie(stack):
    client, _idp, _now, cfg = stack
    response = client.get("/login", headers=HTML)
    assert response.status_code == 302
    assert response.headers["location"].startswith(ISSUER + "/auth?")
    assert cfg.login_cookie in response.headers["set-cookie"]


@pytest.mark.parametrize("mode", ["refused", "timeout", "500", "404"])
def test_idp_down_gives_503_error_page_even_while_discovery_is_cached(stack, mode):
    """AK1: erst läuft Keycloak (Discovery gemerkt, 10 Minuten), dann fällt es aus: nach der Prüfzeit 503 statt 302."""
    client, idp, now, _cfg = stack
    assert client.get("/login", headers=HTML).status_code == 302  # Discovery liegt jetzt im Cache
    idp.mode = mode
    now[0] += PROBE_CACHE_SECONDS + 1                              # das gemerkte „läuft“ ist abgelaufen
    response = client.get("/login", headers=HTML)
    assert_error_page_503(response)
    assert response.headers["cache-control"] == "no-store"


def test_idp_down_without_html_accept_gives_problem_json(stack):
    client, idp, _now, _cfg = stack
    idp.mode = "refused"
    response = client.get("/login")
    assert response.status_code == 503 and response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["title"] == "Identity provider unavailable"  # nicht 400 „Login failed“
    assert "localhost" not in response.text and "Connection refused" not in response.text


def test_home_and_app_paths_without_session_also_give_the_503_page(stack):
    """Wer nicht angemeldet ist, wird von „/“ und jedem App-Pfad in die Anmeldung geleitet: auch dort die Seite."""
    client, idp, _now, _cfg = stack
    idp.mode = "refused"
    for path in ("/", "/apps/noten/", "/irgendwas"):
        response = client.get(path, headers=HTML)
        assert response.status_code in (503,), (path, response.status_code)
        assert "location" not in response.headers, path


def test_result_is_remembered_for_a_few_seconds_so_not_every_login_costs_a_request(stack):
    client, idp, now, _cfg = stack
    for _ in range(10):
        assert client.get("/login").status_code == 302
    assert idp.requests.count("/realms/test/.well-known/openid-configuration") == 2  # eine Prüfung, eine Discovery
    now[0] += PROBE_CACHE_SECONDS - 1
    assert client.get("/login").status_code == 302 and len(idp.requests) == 2          # noch gemerkt
    now[0] += 2
    assert client.get("/login").status_code == 302 and len(idp.requests) == 3          # abgelaufen: neue Prüfung


def test_failure_is_remembered_too_and_login_works_again_after_it_expires(stack):
    """Bei Ausfall nicht jede Anmeldung eine Anfrage (und eine Sekunde Wartezeit); nach Ablauf geht es wieder los."""
    client, idp, now, _cfg = stack
    idp.mode = "refused"
    for _ in range(10):
        assert client.get("/login").status_code == 503
    assert len(idp.requests) == 1
    idp.mode = "up"
    assert client.get("/login").status_code == 503 and len(idp.requests) == 1  # noch gemerkt: höchstens 5 s Verzug
    now[0] += PROBE_CACHE_SECONDS + 1
    assert client.get("/login").status_code == 302


def test_first_login_with_idp_error_status_gives_503_not_400(stack):
    """Vorher meldete das Gateway bei fehlgeschlagener Discovery 400 „Login failed“: die Person kann nichts dafür."""
    client, idp, _now, _cfg = stack
    idp.mode = "500"
    assert client.get("/login", headers=HTML).status_code == 503


class Silent:
    """TCP-Server, der Verbindungen annimmt und nie antwortet (hängendes Keycloak)."""

    def __init__(self) -> None:
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(64)
        self.port = self.socket.getsockname()[1]
        self.accepted = 0
        self._open: list[socket.socket] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            self.accepted += 1
            self._open.append(connection)  # offen lassen, nichts lesen, nichts senden

    def close(self) -> None:
        self.socket.close()
        for connection in self._open:
            connection.close()


def real_stack(tmp_path, port: int):
    issuer = f"http://127.0.0.1:{port}/realms/test"
    cfg = settings(tmp_path, OidcConfig(issuer, "gateway", "test-only", "http://localhost:18080/oidc/callback",
                                        "http://localhost:18080/"))
    oidc = OidcClient(cfg.oidc)  # echter Client, echter Netzwerkzugriff, 5 s Standard-Timeout
    app = create_app(cfg, redis_client=fakeredis.FakeRedis(decode_responses=True), oidc_client=oidc)
    return oidc, TestClient(app, base_url=cfg.public_url, follow_redirects=False)


def test_idp_that_never_answers_gives_503_within_one_second(tmp_path):
    """AK3: Verbindung steht, Keycloak antwortet nicht: spätestens nach der Prüfzeit 503, kein Hängen."""
    silent = Silent()
    oidc, client = real_stack(tmp_path, silent.port)
    try:
        started = time.monotonic()
        response = client.get("/login", headers=HTML)
        elapsed = time.monotonic() - started
        assert_error_page_503(response, str(silent.port))
        assert elapsed < 1.5, elapsed   # Prüfzeit höchstens 1 s, dazu Seite und Testclient
        started = time.monotonic()
        assert client.get("/login", headers=HTML).status_code == 503
        assert time.monotonic() - started < 0.5  # das Ergebnis ist gemerkt: kein zweites Warten
    finally:
        client.close()
        oidc.close()
        silent.close()


def test_idp_port_closed_gives_503_at_once(tmp_path):
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()  # nichts lauscht mehr: Verbindung abgelehnt, wie bei gestopptem Container
    oidc, client = real_stack(tmp_path, port)
    try:
        started = time.monotonic()
        response = client.get("/login", headers=HTML)
        assert_error_page_503(response, str(port))
        assert time.monotonic() - started < 1.0
    finally:
        client.close()
        oidc.close()


def test_many_logins_at_once_with_a_hanging_idp_share_one_probe(tmp_path):
    """Viele gleichzeitige Anmeldungen warten auf dieselbe Prüfung statt je eine Sekunde einen Thread zu belegen."""
    silent = Silent()
    cfg = settings(tmp_path, OidcConfig(f"http://127.0.0.1:{silent.port}/realms/test", "gateway", "x",
                                        "http://localhost:18080/oidc/callback", "http://localhost:18080/"))
    oidc = OidcClient(cfg.oidc)
    results: list[str] = []

    def attempt() -> None:
        try:
            oidc.authorization_url(state="s", nonce="n", verifier="v")
            results.append("url")
        except OidcError:
            results.append("503")

    try:
        threads = [threading.Thread(target=attempt) for _ in range(20)]
        started = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        elapsed = time.monotonic() - started
        assert results == ["503"] * 20
        assert elapsed < 2.0, elapsed       # nicht 20 Sekunden
        assert silent.accepted == 1         # eine einzige Prüfung
    finally:
        oidc.close()
        silent.close()
