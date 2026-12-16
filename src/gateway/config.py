"""Explicit environment/file configuration. Secrets are never configuration defaults."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from .app_hosts import under_app_domain, valid_app_domain


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class OidcConfig:
    # Contract retained from portal.core.config.OidcConfig.
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    post_logout_redirect_uri: str
    discovery_url: str | None = None
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    id_token_algs: tuple[str, ...] = ("RS256", "ES256")
    clock_leeway_seconds: int = 60
    # Alias eines Identity Providers in Keycloak (GW_IDP_HINT, HKA-128): Die Anmeldung geht direkt dorthin
    # (kc_idp_hint) statt zur Anmeldemaske. /login?lokal lässt den Hinweis weg (Notfall-Admins, Testpersonen).
    idp_hint: str | None = None


# Aliase in Keycloak: Kleinbuchstaben, Ziffern und Bindestrich (z. B. hka-shibboleth)
IDP_ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


@dataclass(frozen=True)
class AppsConfig:
    """Weiterleitung an die App-Container (Abschnitt ``apps``).

    :ivar upstream: Adresse eines App-Containers mit ``{slug}`` als Platzhalter, z. B. ``http://app-{slug}:8080``
    :ivar connect_timeout_seconds: Zeitlimit für den Verbindungsaufbau
    :ivar read_timeout_seconds: Zeitlimit für die Antwort der App
    :ivar max_body_bytes: Größte erlaubte Anfrage an eine App
    """
    upstream: str
    connect_timeout_seconds: float = 2.0
    read_timeout_seconds: float = 30.0
    max_body_bytes: int = 10 * 1024 * 1024

    def upstream_for(self, slug: str) -> str:
        """Adresse des Containers einer App.

        :param slug: Slug der App
        :return: Basisadresse ohne abschließenden Slash
        :rtype: str
        """
        return self.upstream.replace("{slug}", slug).rstrip("/")


@dataclass(frozen=True)
class AssertionConfig:
    """Portal assertion configuration, without portal runtime dependencies."""
    issuer: str
    ttl_seconds: int = 60
    signing_key_current: Path | None = None
    signing_key_next: Path | None = None
    signing_key_previous: Path | None = None


@dataclass(frozen=True)
class Settings:
    public_url: str
    oidc: OidcConfig
    signing_key: Path
    redis_url: str = "redis://redis:6379/0"
    session_seconds: int = 300
    idle_seconds: int = 300
    touch_min_interval_seconds: int = 60
    assertion_seconds: int = 60
    login_seconds: int = 600
    roles_refresh_seconds: int = 30
    cookie_secure: bool = True
    cookie_name: str = "__Host-hka_gateway_sid"
    login_cookie: str = "__Host-hka_gateway_login"
    lang_cookie: str | None = None  # Standard: __Host-hka_gateway_lang, ohne Secure hka_gateway_lang
    # P16: Cookie je App-Host (eigene App-ID) und kurzlebiges state-Cookie der Übergabe; Standard wie lang_cookie
    app_cookie: str | None = None
    app_state_cookie: str | None = None
    portal_audience: str = "hka-portal-ui"
    demo_enabled: bool = False
    roles_file: Path | None = None
    grants_file: Path | None = None
    role_vocabulary: tuple[str, ...] = ()
    assertion_issuer: str | None = None
    signing_key_next: Path | None = None
    signing_key_previous: Path | None = None
    registry_url: str | None = None
    registry_token_file: Path | None = None
    apps: AppsConfig | None = None
    portal_upstream: str | None = None
    internal_hosts: tuple[str, ...] = ()
    max_inflight: int = 256
    queue_seconds: float = 2.0
    adapter_url: str | None = None
    zug_pubkey: Path | None = None  # öffentlicher Schlüssel des Zugangsdienstes (Branch zugang-lokal)
    zugang_tresor_url: str | None = None  # Zugangsdienst in hka-tresor (aktiv, loeschen), z. B. http://zugang:8080
    # P16: eigene Adresse je App unter dieser Domain (z. B. apps.localhost); leer = Apps nur unter /apps/<slug>/
    app_domain: str = ""

    def __post_init__(self):
        if self.lang_cookie is None:
            object.__setattr__(self, "lang_cookie", "__Host-hka_gateway_lang" if self.cookie_secure else "hka_gateway_lang")
        if self.app_cookie is None:
            object.__setattr__(self, "app_cookie", "__Host-hka_gateway_app" if self.cookie_secure else "hka_gateway_app")
        if self.app_state_cookie is None:
            object.__setattr__(self, "app_state_cookie",
                               "__Host-hka_gateway_app_state" if self.cookie_secure else "hka_gateway_app_state")
        if bool(self.registry_url) != bool(self.registry_token_file):
            raise ConfigError("Registry URL and service token file must be configured together")
        if self.portal_upstream and (self.registry_url != self.portal_upstream or not self.registry_token_file):
            raise ConfigError("Portal forwarding requires the same trusted authorization origin and service token")
        if self.registry_url:
            parts = urlsplit(self.registry_url)
            if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password
                    or parts.query or parts.fragment or parts.path not in ("", "/")):
                raise ConfigError("Registry URL must be an HTTP(S) origin without credentials")
        if self.adapter_url:
            parts = urlsplit(self.adapter_url)
            if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password
                    or parts.query or parts.fragment or parts.path not in ("", "/")):
                raise ConfigError("Adapter URL must be an HTTP(S) origin without credentials")
        for value in (self.public_url, self.oidc.issuer):
            parts = urlsplit(value)
            if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
                raise ConfigError("A valid HTTP(S) URL without credentials is required")
            if parts.query or parts.fragment:
                raise ConfigError("Base URLs cannot contain query/fragment")
            if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
                raise ConfigError("HTTP public URLs are permitted only on loopback")
        if urlsplit(self.public_url).path not in ("", "/"):
            raise ConfigError("Gateway public URL must be an origin without a path")
        if not self.cookie_secure and urlsplit(self.public_url).hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ConfigError("Insecure cookies are only permitted on loopback")
        if not self.cookie_secure and any(
            name.startswith("__Host-") for name in (self.cookie_name, self.login_cookie, self.lang_cookie,
                                                   self.app_cookie, self.app_state_cookie)
        ):
            raise ConfigError("__Host- cookies require Secure")
        if not 1 <= self.session_seconds <= 86400 or not 1 <= self.assertion_seconds <= 300:
            raise ConfigError("Invalid session/assertion lifetime")
        if not 1 <= self.max_inflight <= 100000 or not 0 <= self.queue_seconds <= 4:
            raise ConfigError("Invalid overload limits (queue time at most 4 s, so waiting requests end within 5 s)")
        if not 1 <= self.idle_seconds <= 86400:
            raise ConfigError("Invalid session idle timeout")
        if not 0 <= self.touch_min_interval_seconds < self.idle_seconds:
            raise ConfigError("Session touch interval must be shorter than idle timeout")
        if not 1 <= self.roles_refresh_seconds <= 60:  # HKA-132: Rollen nie älter als 60 s
            raise ConfigError("Invalid role refresh interval")
        if not 1 <= self.login_seconds <= 600:
            raise ConfigError("Invalid login transaction lifetime")
        if not self.portal_audience or self.portal_audience in ("portal", "adapters"):
            raise ConfigError("Portal UI needs a dedicated audience")
        if self.oidc.redirect_uri != self.public_url.rstrip("/") + "/oidc/callback":
            raise ConfigError("OIDC callback must belong to the configured gateway")
        if self.oidc.post_logout_redirect_uri != self.public_url.rstrip("/") + "/":
            raise ConfigError("Logout return must belong to the configured gateway")
        if self.oidc.idp_hint is not None and not IDP_ALIAS.fullmatch(self.oidc.idp_hint):
            raise ConfigError("GW_IDP_HINT must be the alias of an identity provider (a-z, 0-9, -)")
        if self.app_domain and not valid_app_domain(self.app_domain):
            raise ConfigError("GW_APP_DOMAIN must be a lower-case host name without scheme, port or path")
        if under_app_domain(urlsplit(self.public_url).hostname, self.app_domain):
            raise ConfigError("GW_PUBLIC_URL must not lie under GW_APP_DOMAIN (apps need their own origins)")

    @classmethod
    def from_env(cls):
        def secret(name):
            path = os.environ.get(name)
            if not path:
                raise ConfigError(f"{name} is required")
            value = Path(path).read_text().strip()
            if not value:
                raise ConfigError(f"{name} is empty")
            return value

        def boolean(name, default):
            value = os.environ.get(name, default).lower()
            if value not in ("true", "false"):
                raise ConfigError(f"{name} must be true/false")
            return value == "true"

        def optional_path(name):
            value = os.environ.get(name)
            return Path(value) if value else None

        public = os.environ.get("GW_PUBLIC_URL", "https://gateway.invalid").rstrip("/")
        secure = boolean("GW_COOKIE_SECURE", "true")
        return cls(
            public_url=public,
            oidc=OidcConfig(
                issuer=os.environ["GW_OIDC_ISSUER"].rstrip("/"),
                discovery_url=os.environ.get("GW_OIDC_DISCOVERY_URL"),
                client_id=os.environ.get("GW_OIDC_CLIENT_ID", "portal"),
                client_secret=secret("GW_OIDC_CLIENT_SECRET_FILE"),
                redirect_uri=public + "/oidc/callback",
                post_logout_redirect_uri=public + "/",
                id_token_algs=tuple(os.environ.get("GW_OIDC_ID_TOKEN_ALGS", "RS256,ES256").split(",")),
                clock_leeway_seconds=int(os.environ.get("GW_OIDC_CLOCK_LEEWAY_SECONDS", "60")),
                idp_hint=os.environ.get("GW_IDP_HINT") or None,
            ),
            signing_key=Path(os.environ["GW_SIGNING_KEY_FILE"]),
            redis_url=os.environ.get("GW_REDIS_URL", "redis://redis:6379/0"),
            session_seconds=int(os.environ.get("GW_SESSION_SECONDS", "300")),
            idle_seconds=int(os.environ.get("GW_SESSION_IDLE_SECONDS", "300")),
            touch_min_interval_seconds=int(os.environ.get("GW_SESSION_TOUCH_SECONDS", "60")),
            login_seconds=int(os.environ.get("GW_LOGIN_SECONDS", "600")),
            assertion_seconds=int(os.environ.get("GW_ASSERTION_SECONDS", "60")),
            roles_refresh_seconds=int(os.environ.get("GW_ROLES_REFRESH_SECONDS", "30")),
            cookie_secure=secure,
            cookie_name="__Host-hka_gateway_sid" if secure else "hka_gateway_sid",
            login_cookie="__Host-hka_gateway_login" if secure else "hka_gateway_login",
            lang_cookie="__Host-hka_gateway_lang" if secure else "hka_gateway_lang",
            portal_audience=os.environ.get("GW_PORTAL_AUDIENCE", "hka-portal-ui"),
            demo_enabled=boolean("GW_DEMO_ENABLED", "false"),
            roles_file=optional_path("GW_ROLES_FILE"),
            grants_file=optional_path("GW_GRANTS_FILE"),
            role_vocabulary=tuple(r.strip() for r in os.environ.get("GW_ROLE_VOCABULARY", "").split(",") if r.strip()),
            assertion_issuer=os.environ.get("GW_ASSERTION_ISSUER"),
            signing_key_next=optional_path("GW_SIGNING_KEY_NEXT_FILE"),
            signing_key_previous=optional_path("GW_SIGNING_KEY_PREVIOUS_FILE"),
            apps=AppsConfig(os.environ["GW_APP_UPSTREAM"]) if os.environ.get("GW_APP_UPSTREAM") else None,
            portal_upstream=os.environ.get("GW_PORTAL_UPSTREAM"),
            internal_hosts=tuple(h.strip() for h in os.environ.get("GW_INTERNAL_HOSTS", "").split(",") if h.strip()),
            max_inflight=int(os.environ.get("GW_MAX_INFLIGHT", "256")),
            queue_seconds=float(os.environ.get("GW_QUEUE_SECONDS", "2")),
            registry_url=os.environ.get("GW_REGISTRY_URL"),
            adapter_url=os.environ.get("GW_ADAPTER_URL"),
            app_domain=os.environ.get("GW_APP_DOMAIN", "").strip(),
            registry_token_file=optional_path("GW_REGISTRY_SERVICE_TOKEN_FILE"),
            zug_pubkey=optional_path("GW_ZUG_PUBKEY_FILE"),
            zugang_tresor_url=os.environ.get("GW_ZUGANG_TRESOR_URL") or None,
        )
