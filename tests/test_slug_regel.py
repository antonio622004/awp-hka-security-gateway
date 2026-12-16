"""P16 Schritt 2: Ein Slug muss als Label einer Adresse taugen (``<slug>.<app-domain>``).

Regel wie bisher ``[a-z][a-z0-9-]{2,30}``, zusätzlich kein „-“ am Ende, kein „--“ an Stelle 3–4 und nicht reserviert.
Geprüft wird an jeder Stelle im Gateway, an der ein Slug ankommt: Host, Registry-Abfrage, Assertion für eine App.
"""
import itertools
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import pytest

from gateway.app_hosts import RESERVED_SLUGS, SLUG, slug_from_host, valid_slug
from gateway.assertions import Assertions
from gateway.exceptions import NotFoundError
from gateway.registry_client import RegistryClient
from gateway.sessions import Session

OLD = re.compile(r"[a-z][a-z0-9-]{2,30}")
USER = Session("sid", "subject-1", "Name", frozenset({"student"}), "csrf")


def reference(slug: str) -> bool:
    """Die Regel in Worten, als Vergleich für das Muster ohne Lookahead."""
    return (OLD.fullmatch(slug) is not None and not slug.endswith("-") and slug[2:4] != "--"
            and slug not in RESERVED_SLUGS)


def test_pattern_matches_the_rule_for_all_short_strings():
    for length in range(8):
        for chars in itertools.product("a1-", repeat=length):
            slug = "".join(chars)
            assert valid_slug(slug) is reference(slug), slug


@pytest.mark.parametrize("length", [30, 31, 32])
def test_length_limits_stay(length):
    for slug in ("a" * length, "a-" + "b" * (length - 2), "ab" + "-" * (length - 3) + "c"):
        assert valid_slug(slug) is reference(slug), slug
    assert valid_slug("a" * length) is (length <= 31)


@pytest.mark.parametrize("slug", ["kurse", "raeume", "raumbuchung-probe", "syncshare-test", "a-b", "ab-c", "abc--d",
                                  "a1b", "x-y-z"])
def test_valid_slugs(slug):
    assert valid_slug(slug)


@pytest.mark.parametrize("slug", ["kurse-", "abc-", "ab--cd", "xn--abc", "a1--b", "ab--"])
def test_dash_at_end_or_double_dash_at_3_4_is_invalid(slug):
    assert SLUG.fullmatch(slug) is None
    assert not valid_slug(slug)


@pytest.mark.parametrize("slug", ["portal", "www", "auth", "login", "logout", "admin", "api", "static", "assets",
                                  "mail", "apps"])
def test_reserved_names_are_invalid(slug):
    assert SLUG.fullmatch(slug) is not None  # Form passt, nur der Name ist gesperrt
    assert slug in RESERVED_SLUGS
    assert not valid_slug(slug)


@pytest.mark.parametrize("value", [None, 7, b"kurse", ["kurse"]])
def test_non_strings_are_invalid(value):
    assert not valid_slug(value)


@pytest.mark.parametrize("host", ["www.apps.localhost", "mail.apps.localhost:18080", "Portal.Apps.Localhost",
                                  "kurse-.apps.localhost", "xn--abc.apps.localhost"])
def test_host_with_reserved_or_invalid_slug_is_no_app(host):
    assert slug_from_host(host, "apps.localhost") is None


@pytest.mark.parametrize("slug", ["kurse-", "ab--cd", "mail", "www"])
def test_registry_is_not_asked_for_invalid_slug(tmp_path, slug):
    secret = tmp_path / "token"
    secret.write_text("t" * 43)
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"slug": slug, "allowed": True, "adapters": []})

    client = RegistryClient("http://portal:8000", secret, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(NotFoundError):
            client.authorize(slug, "signed-context")
    finally:
        client.close()
    assert calls == []


@pytest.fixture
def assertions(tmp_path):
    path = tmp_path / "key.pem"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return Assertions(path, "https://gateway.test/", "hka-portal-ui", role_vocabulary=("student",))


@pytest.mark.parametrize("slug", ["kurse-", "ab--cd", "mail", "www", "assets"])
def test_no_app_assertion_for_invalid_slug(assertions, slug):
    with pytest.raises(ValueError):
        assertions.mint(USER, purpose="micro-app", app_slug=slug)


def test_app_assertion_for_valid_slug(assertions):
    token = assertions.mint(USER, purpose="micro-app", app_slug="ab-c")
    assert assertions.keys.verify(token, "ab-c")["azp"] == "ab-c"
