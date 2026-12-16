"""Standalone phase-1 gateway. Sync handlers deliberately run in FastAPI's threadpool.

The extracted OIDC client and redis-py store are synchronous; none runs directly
in the event loop. Access logs omit query strings, credentials and assertions.
"""

from contextlib import asynccontextmanager
import html
import json
import logging
import re
import secrets
import time
from urllib.parse import quote, urlencode, urlsplit

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from redis import BlockingConnectionPool, Redis
from redis.exceptions import RedisError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool

from .assertions import Assertions, verify_portal_context
from .config import Settings
from .oidc import OidcClient, OidcError
from .redis_sessions import RedisLoginStore, RedisSessionStore
from .sessions import Session
from .role_refresh import RefreshingSessionStore
from .zug import ZugangEnde, ZugBauer
from .roles import RoleMapper, load_role_mapper
from .login_service import LoginService
from .exceptions import LoginFailedError, LoginRequiredError, NotFoundError, ForbiddenError, UnavailableError
from .registry_client import RegistryClient, RegistryUnavailableError
from .redirects import login_url, sanitize_return
from .language import COOKIE_MAX_AGE, LANGUAGES, pick_language
from . import error_pages
from .overload import Overload
from .proxy import AppProxy, is_from_origin, is_page_request, is_same_origin
from .config import AppsConfig
from .assertion_keys import InvalidAssertion
from .adapter_link import ROUTES as LINK_ROUTES, AdapterLink, AdapterUnavailable
from .app_hosts import (APP_HOST_ROUTE, PORTAL_STATIC_PREFIX, SCOPE_PATH, SCOPE_SLUG, AppHostRouting,
                        portal_static_path, valid_slug)
from .app_sessions import (HANDOVER_ROUTE, REDEEM_PATH, STATE_SECONDS, AppSessionStore, app_path, new_id)

log = logging.getLogger("gateway.access")

# CSP des Gateways für Portal- und App-Seiten
PAGE_CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

# Abmelde-Bestätigung ohne CSRF-Token im SDK-Dialog: Überschrift und Knopf je Sprache (HKA-101)
LOGOUT_TEXTS = {"de": ("Abmelden", "Sitzung beenden"), "en": ("Log out", "End session")}


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def valid_id(value: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is not None


def create_app(settings: Settings, *, redis_client=None, oidc_client=None, clock=time.time, role_mapper=None, registry_client=None, app_transport=None, portal_transport=None, adapter_transport=None):
    # Höchstens 64 Verbindungen zu Redis; wer keine bekommt, wartet bis zu 2 s und endet dann mit 503 (HKA-163).
    redis = redis_client if redis_client is not None else Redis(connection_pool=BlockingConnectionPool.from_url(
        settings.redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2,
        max_connections=64, timeout=2,
    ))
    overload = Overload(settings.max_inflight, settings.queue_seconds)  # unten als app.state.overload
    oidc = oidc_client if oidc_client is not None else OidcClient(settings.oidc)
    login_store = RedisLoginStore(redis, ttl_seconds=settings.login_seconds)
    role_mapper = role_mapper if role_mapper is not None else (
        load_role_mapper(settings.roles_file, settings.grants_file) if settings.roles_file else RoleMapper(())
    )
    zug_bauer = ZugBauer.aus_datei(settings.zug_pubkey, issuer=settings.oidc.issuer) if settings.zug_pubkey else None
    app_sessions = AppSessionStore(redis, app_seconds=settings.session_seconds)  # P16: Sitzung je App-Host
    # Rollen höchstens GW_ROLES_REFRESH_SECONDS alt, ohne neue Anmeldung (HKA-132). Wird eine Session gelöscht
    # (Abmelden, neue Anmeldung, invalid_grant beim Auffrischen), enden auch alle ihre App-IDs (P16).
    sessions = RefreshingSessionStore(
        RedisSessionStore(redis, idle_seconds=settings.idle_seconds, absolute_seconds=settings.session_seconds,
                          touch_min_interval_seconds=settings.touch_min_interval_seconds, clock=clock),
        oidc, role_mapper, refresh_seconds=settings.roles_refresh_seconds, clock=clock,
        zug=zug_bauer,
        zugang_ende=ZugangEnde(settings.zugang_tresor_url) if settings.zugang_tresor_url else None,
        on_end=app_sessions.end_all,
    )
    login_service = LoginService(oidc, login_store, role_mapper, sessions, settings.oidc.idp_hint)
    issuer = settings.assertion_issuer or settings.public_url + "/"
    assertions = Assertions(settings.signing_key, issuer, settings.portal_audience,
                            settings.assertion_seconds, clock, role_vocabulary=settings.role_vocabulary,
                            next_key=settings.signing_key_next, previous_key=settings.signing_key_previous,
                            zug_huelle=zug_bauer.huelle if zug_bauer else None)

    registry = registry_client
    if registry is None and settings.registry_url:
        registry = RegistryClient(settings.registry_url, settings.registry_token_file)
    portal_proxy = AppProxy(AppsConfig(settings.portal_upstream), portal_transport) if settings.portal_upstream else None

    proxy = AppProxy(settings.apps, app_transport) if settings.apps is not None else None
    adapter_link = AdapterLink(settings.adapter_url, adapter_transport) if settings.adapter_url else None

    @asynccontextmanager
    async def lifespan(_app):
        yield
        if proxy is not None:
            await proxy.aclose()
        if portal_proxy is not None:
            await portal_proxy.aclose()
        if adapter_link is not None:
            await adapter_link.aclose()
        if registry is not None and registry_client is None:
            registry.close()
        if oidc_client is None:
            oidc.close()
        if redis_client is None:
            redis.close()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.sessions = sessions
    app.state.login_store = login_store
    app.state.app_sessions = app_sessions
    app.state.assertions = assertions
    app.state.registry = registry
    app.state.portal_proxy = portal_proxy
    app.state.proxy = proxy
    app.state.overload = overload
    app.state.adapter_link = adapter_link
    app_hosts = [f"*.{settings.app_domain}"] if settings.app_domain else []
    if settings.app_domain:
        # P16: eigene Adresse je App. Innerhalb von TrustedHostMiddleware (zuerst hinzugefügt = weiter innen).
        app.add_middleware(AppHostRouting, app_domain=settings.app_domain)
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=[urlsplit(settings.public_url).hostname, *settings.internal_hosts, *app_hosts])

    @app.middleware("http")
    async def headers_and_log(request, call_next):
        request.state.request_id = secrets.token_hex(16)
        async with app.state.overload.slot(request.url.path) as admitted:
            if admitted:
                response = await call_next(request)
            else:
                log.warning(json.dumps({"event": "overload", "request_id": request.state.request_id,
                                        "path": request.url.path, "rejected": app.state.overload.rejected}))
                response = problem(request, 503, "Gateway overloaded")
                response.headers["Retry-After"] = "2"
        response.headers["X-Request-Id"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        # no-referrer makes browsers send Origin: null for this form's POST.
        response.headers["Referrer-Policy"] = (
            "same-origin" if request.method == "GET" and request.url.path == "/logout" else "no-referrer"
        )
        response.headers.setdefault("Cache-Control", "no-store")
        if getattr(request.state, "app_forwarded", False):
            # Apps: Die CSP des Gateways gilt immer. Eigene CSP-Kopfzeilen der App bleiben zusätzlich erhalten; der
            # Browser wendet alle an, eine App kann die Regeln also nur verschärfen, nie ersetzen.
            response.headers["Referrer-Policy"] = "same-origin"
            own = response.headers.getlist("Content-Security-Policy")
            if own:
                del response.headers["Content-Security-Policy"]
            response.headers["Content-Security-Policy"] = PAGE_CSP
            for value in own:
                response.headers.append("Content-Security-Policy", value)
        elif getattr(request.state, "portal_forwarded", False):
            response.headers["Referrer-Policy"] = "same-origin"
            response.headers.setdefault("Content-Security-Policy", PAGE_CSP)
        elif "Content-Security-Policy" not in response.headers:  # Fehlerseiten setzen ihre eigene (HKA-142)
            response.headers["Content-Security-Policy"] = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
        log.info(json.dumps({"event": "request", "request_id": request.state.request_id,
                             "method": request.method, "path": request.url.path, "status": response.status_code}))
        return response

    def problem(request, status, title):
        # Browser (Accept: text/html) bekommen bei 401, 403, 404 und 503 eine Seite im HKA-Design (HKA-142).
        # Ausnahme (HKA-132): 403 auf der App-Route bleibt für fetch() und API-Aufrufe JSON, auch mit text/html.
        app_api_403 = status == 403 and getattr(request.state, "app_api_call", False)
        if (status in error_pages.ERROR_STATUSES and "text/html" in request.headers.get("accept", "")
                and not app_api_403):
            try:
                page = error_pages.render(status, language_of(request), getattr(request.state, "request_id", None))
            except Exception:  # die JSON-Antwort ist besser als ein zweiter Fehler
                page = None
            if page is not None:
                return HTMLResponse(page, status_code=status, headers={
                    "Cache-Control": "no-store", "Content-Language": language_of(request),
                    "Content-Security-Policy": error_pages.CONTENT_SECURITY_POLICY})
        return JSONResponse({"type": f"urn:hka:gateway:{status}", "title": title, "status": status,
                             "request_id": getattr(request.state, "request_id", None)},
                            status_code=status, media_type="application/problem+json",
                            headers={"Cache-Control": "no-store"})

    def service_error(status, title):
        async def handler(request, _exc):
            return problem(request, status, title)
        return handler

    for error, status, title in ((NotFoundError, 404, "App not found"),
                                 (ForbiddenError, 403, "App access denied"),
                                 (UnavailableError, 503, "App unavailable")):
        app.add_exception_handler(error, service_error(status, title))

    @app.exception_handler(RegistryUnavailableError)
    async def registry_error(request, _exc):
        return problem(request, 503, "Registry unavailable")

    @app.exception_handler(RedisError)
    async def redis_error(request, _exc):
        return problem(request, 503, "Session storage unavailable")

    @app.exception_handler(LoginFailedError)
    async def login_error(request, _exc):
        return problem(request, 400, "Login failed")

    @app.exception_handler(LoginRequiredError)
    async def login_required(request, _exc):
        return RedirectResponse(login_url(request.url.path), status_code=302)

    @app.exception_handler(OidcError)
    async def oidc_error(request, _exc):
        return problem(request, 503, "Identity provider unavailable")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        response = problem(request, exc.status_code, str(exc.detail))
        response.headers.update(exc.headers or {})
        if request.url.path == "/oidc/callback":
            response.delete_cookie(settings.login_cookie, path="/", secure=settings.cookie_secure,
                                   httponly=True, samesite="lax")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, _exc):
        return problem(request, 422, "Invalid request")

    @app.exception_handler(Exception)
    async def unexpected_error(request, _exc):
        # No exception repr/trace: remote responses can contain credentials.
        return problem(request, 500, "Internal gateway error")

    def session_of(request) -> Session:
        sid = request.cookies.get(settings.cookie_name)
        # Preserve gateway SID validation around the unmodified portal store contract.
        if sid is not None and not valid_id(sid):
            raise HTTPException(401, "Login required")
        value = sessions.get(sid)
        if value is None:
            raise HTTPException(401, "Login required")
        return value

    def language_of(request) -> str:
        """Sprache der Anfrage: gültiges Cookie, sonst Accept-Language, sonst Deutsch."""
        return pick_language(request.cookies.get(settings.lang_cookie), request.headers.get("accept-language"))

    def set_cookie(response, name, value, *, max_age=None):
        response.set_cookie(name, value, max_age=max_age, path="/", httponly=True,
                            secure=settings.cookie_secure, samesite="lax")

    @app.get("/apps/{slug}")
    def app_trailing_slash(slug: str):
        return RedirectResponse(f"/apps/{slug}/", status_code=308)

    @app.api_route("/apps/{slug}/{path:path}",
                   methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                   include_in_schema=False)
    async def forward_to_app(request: Request, slug: str, path: str):
        return await serve_app(request, slug, path, request.cookies.get(settings.cookie_name))

    def app_host(slug: str) -> str:
        """Host eines App-Hosts wie im ``Host``-Header: ``<slug>.<app-domain>`` mit dem Port des Portals."""
        port = urlsplit(settings.public_url).port
        return f"{slug}.{settings.app_domain}" + (f":{port}" if port else "")

    def app_origin(slug: str) -> str:
        """Herkunft (``Origin``) eines App-Hosts: Schema des Portals und :func:`app_host`."""
        return f"{urlsplit(settings.public_url).scheme}://{app_host(slug)}"

    if settings.app_domain:
        @app.api_route(APP_HOST_ROUTE, methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                       include_in_schema=False)
        async def forward_app_host(request: Request):
            """P16: Anfrage an ``<slug>.<app-domain>`` an die App, Pfad ohne ``/apps/<slug>``.

            Es gilt nur das eigene Cookie des App-Hosts (App-ID), nie das Cookie des Portals. Ohne gültige App-ID geht
            es zur Übergabe beim Portal-Host. ``/_gateway/…`` beantwortet das Gateway selbst. Ungültige oder
            reservierte Namen ergeben 404.
            """
            slug, path = request.scope.get(SCOPE_SLUG), request.scope.get(SCOPE_PATH)
            if slug is None or path is None:  # auch: /_gateway/app-host direkt auf dem Portal-Host
                raise NotFoundError(slug or "")
            host = request.headers.get("host", "").strip().lower()
            if path == REDEEM_PATH and request.method == "GET":
                return await run_in_threadpool(redeem_app_code, request, slug, host)
            if path.startswith("/_gateway/"):
                raise NotFoundError(slug)
            if path.startswith(PORTAL_STATIC_PREFIX):
                return await portal_static(request, slug, path)
            # Herkunft je Host: schreiben nur von genau diesem App-Host (nicht vom Portal, nicht von anderen Apps)
            if request.method not in SAFE_METHODS and not is_from_origin(request, app_origin(slug)):
                log.info(json.dumps({"event": "app_origin_rejected", "request_id": request.state.request_id,
                                     "slug": slug}))
                raise ForbiddenError(slug)
            aid = request.cookies.get(settings.app_cookie)
            sid = await run_in_threadpool(app_sessions.resolve, aid, slug, host) if aid and valid_id(aid) else None
            try:
                return await serve_app(request, slug, path[1:], sid, upstream_path=path)
            except LoginRequiredError:
                target = path + (f"?{request.url.query}" if request.url.query else "")
                return start_handover(slug, target)

        async def portal_static(request: Request, slug: str, path: str):
            """Design-Kit des Portals auf dem App-Host (P16): Apps binden ``/_portal/static/…`` ein wie bisher.

            Nur GET und HEAD, ohne Sitzung: Das Gateway gibt weder Cookies noch eine Assertion weiter, und die Antwort
            setzt kein Cookie (``AppProxy`` lässt ``Set-Cookie`` weg). Das Portal liefert dort nur statische Dateien.
            """
            if request.method not in ("GET", "HEAD"):
                raise HTTPException(405, "Method not allowed", headers={"Allow": "GET, HEAD"})
            if portal_proxy is None or not portal_static_path(path):
                raise NotFoundError(slug)
            request.state.portal_forwarded = True
            return await portal_proxy.forward(request, "portal", None, path=path)

        def start_handover(slug: str, target: str):
            """Zum Portal-Host; ``state`` kommt in ein kurzlebiges Cookie dieses App-Hosts."""
            state = new_id()
            query = urlencode({"app": slug, "next": app_path(target) or "/", "state": state}, quote_via=quote)
            response = RedirectResponse(f"{settings.public_url}{HANDOVER_ROUTE}?{query}", status_code=302)
            set_cookie(response, settings.app_state_cookie, state, max_age=STATE_SECONDS)
            return response

        def redeem_app_code(request: Request, slug: str, host: str):
            """Einmal-Code einlösen, eigene App-ID im Cookie setzen und auf den Pfad der App zurück."""
            code = request.query_params.get("code", "")
            found = app_sessions.redeem(code, slug, host, request.cookies.get(settings.app_state_cookie)) \
                if valid_id(code) else None
            session = sessions.get(found[0]) if found is not None else None
            if found is None or session is None:
                log.info(json.dumps({"event": "app_code_rejected", "request_id": request.state.request_id,
                                     "slug": slug}))
                raise HTTPException(400, "Invalid or expired app login")
            response = RedirectResponse(found[1], status_code=302)
            set_cookie(response, settings.app_cookie, app_sessions.create(session.sid, slug, host))
            if found[2] in LANGUAGES:  # Sprache vom Portal-Host übernehmen (eigenes Cookie je Host)
                set_cookie(response, settings.lang_cookie, found[2], max_age=COOKIE_MAX_AGE)
            response.delete_cookie(settings.app_state_cookie, path="/", secure=settings.cookie_secure,
                                   httponly=True, samesite="lax")
            return response

        @app.get(HANDOVER_ROUTE, include_in_schema=False)
        def app_login(request: Request, app: str = "", next: str = "/", state: str = ""):
            """Portal-Host: Einmal-Code für den App-Host ausstellen (P16). Ohne Sitzung erst zur Anmeldung."""
            target = app_path(next)
            if not valid_slug(app) or target is None or not valid_id(state):
                raise HTTPException(400, "Invalid app login request")
            sid = request.cookies.get(settings.cookie_name)
            session = sessions.get(sid) if sid and valid_id(sid) else None
            if session is None:
                # Nach der Anmeldung vorerst auf den alten Pfad der App; der leitet bei Bedarf wieder hierher.
                return RedirectResponse(login_url(f"/apps/{app}{target}"), status_code=302)
            host = app_host(app)
            # Nur eine ausdrückliche Wahl (Cookie) mitgeben; ohne sie gilt auf beiden Hosts dasselbe Accept-Language
            chosen = request.cookies.get(settings.lang_cookie)
            code = app_sessions.issue_code(session.sid, app, host, target, state,
                                           chosen if chosen in LANGUAGES else None)
            scheme = urlsplit(settings.public_url).scheme
            return RedirectResponse(f"{scheme}://{host}{REDEEM_PATH}?code={code}", status_code=302)

    async def serve_app(request: Request, slug: str, path: str, sid: str | None, *,
                        upstream_path: str | None = None):
        """App aufrufen: Sitzung, Entscheidung des Portals, Herkunft prüfen, weiterleiten.

        :param path: Pfad innerhalb der App ohne führenden Slash (``status`` = Statusseite)
        :param sid: Sitzungs-ID (Portal-Cookie auf ``/apps/…``, über die App-ID auf einem App-Host)
        :param upstream_path: Pfad bei der App; Standard: Pfad der Anfrage (``/apps/<slug>/…``)
        """
        if registry is None or proxy is None:
            raise HTTPException(503, "App routing is not configured")

        # Statusseite der App (HKA-71): Tag, Bauzeit, Commit sind für den Betrieb (HKA-85). Das Portal entscheidet mit
        # dem Zweck "status" (nur platform-admin, unabhängig von den Rollen der App); alle anderen sehen die 403-Seite
        # des Portals statt einer JSON-Antwort.
        status_page = path.rstrip("/") == "status"
        # App-Seite ohne Rolle (HKA-132): Lädt der Browser eine Seite, kommt die 403-Seite des Portals ("Kein
        # Zugriff"); API-Aufrufe bekommen weiter JSON 403.
        request.state.app_api_call = not is_page_request(request)
        page_request = portal_proxy is not None and not request.state.app_api_call
        denied = []

        def authorize():
            # Synchronous Redis + registry HTTP calls must stay off the event loop.
            session = sessions.get(sid) if sid and valid_id(sid) else None
            if session is None:
                raise LoginRequiredError
            if not status_page:
                try:
                    return session, registry.authorize(slug, assertions.mint(session))
                except ForbiddenError:
                    if not page_request:
                        raise
                    denied.append("app_access_denied")
                    return session, None
            try:
                return session, registry.authorize(slug, assertions.mint(session), purpose="status")
            except ForbiddenError:
                denied.append("app_status_denied")
                return session, None

        session, descriptor = await run_in_threadpool(authorize)
        if denied:
            log.info(json.dumps({"event": denied[0], "request_id": request.state.request_id, "slug": slug}))
            return await portal_error_page(request, session, 403)
        if request.method not in SAFE_METHODS and not is_same_origin(request):
            raise ForbiddenError(slug)
        assertion = await run_in_threadpool(assertions.mint_app, session, descriptor)
        request.state.app_forwarded = True
        return await proxy.forward(request, slug, assertion, language=language_of(request), path=upstream_path)

    # Konten verknüpfen (bwSync&Share, z. B. aus SyncShare): GET Status, POST start/poll, DELETE trennen.
    # JSON-API für fetch() einer Seite auf GW_PUBLIC_URL: ohne Session 401 statt Weiterleitung zum Login.
    # Die Link-Assertion (scp bwsync:link, azp portal) stellt nur diese Route aus; Apps bekommen den Scope nie.
    async def connect_bwsync(request: Request, sub_path: str):
        if adapter_link is None:
            raise HTTPException(503, "Account linking is not configured")
        sid = request.cookies.get(settings.cookie_name)
        session = await run_in_threadpool(sessions.get, sid) if sid and valid_id(sid) else None
        if session is None:
            raise HTTPException(401, "Login required")
        if request.method != "GET":
            # Wie bei Portal-Formularen: nur von der eigenen Seite (fetch sendet Origin immer).
            if (request.headers.get("origin") != settings.public_url or
                    request.headers.get("sec-fetch-site") in ("cross-site", "same-site")):
                raise HTTPException(403, "Foreign origin")
        assertion = await run_in_threadpool(assertions.mint_link, session)
        try:
            status, body = await adapter_link.call(request.method, sub_path, assertion, request.state.request_id)
        except AdapterUnavailable:
            raise HTTPException(503, "Account linking unavailable") from None
        return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})

    @app.api_route("/connect/bwsync", methods=["GET", "DELETE"], include_in_schema=False)
    async def connect_bwsync_root(request: Request):
        return await connect_bwsync(request, "")

    @app.post("/connect/bwsync/{step}", include_in_schema=False)
    async def connect_bwsync_step(request: Request, step: str):
        if ("POST", "/" + step) not in LINK_ROUTES:
            raise HTTPException(404, "Not found")
        return await connect_bwsync(request, "/" + step)

    @app.api_route("/connect/{rest:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                   include_in_schema=False)
    def connect_unknown(rest: str):
        # /connect gehört dem Gateway; Unbekanntes nicht ans Portal weiterreichen.
        raise HTTPException(404, "Not found")

    @app.get("/_gateway/kit/{name:path}", include_in_schema=False)
    def kit_file(name: str):
        """Stylesheet und Schriften der Fehlerseiten (HKA-142): nur die bekannten Dateien, ohne Anmeldung."""
        media_type = error_pages.KIT_FILES.get(name)
        path = error_pages.KIT_DIR / name
        if media_type is None or not path.is_file():
            raise HTTPException(404, "Not found")
        return FileResponse(path, media_type=media_type, headers={"Cache-Control": "public, max-age=3600"})

    @app.get("/healthz")
    async def health():  # async: läuft nicht im Thread-Pool, den eine Überlast füllt
        return {"status": "ok"}

    @app.get("/readyz")
    def ready():
        if not sessions.ping():
            raise HTTPException(503, "Session storage unavailable")
        return {"status": "ok", "checks": {"redis": "ok", "signing_key": "loaded"}}

    @app.get("/")
    async def home(request: Request):
        if portal_proxy is not None:
            return await forward_portal(request)
        sid = request.cookies.get(settings.cookie_name)
        session = await run_in_threadpool(sessions.get, sid) if sid and valid_id(sid) else None
        if session is None:
            # Use the same OIDC transaction and cookie handling as explicit login.
            return await run_in_threadpool(login, request, next="/")
        if settings.demo_enabled:
            return RedirectResponse("/demo", status_code=302)
        # Forwarding is opt-in. Without an upstream or demo, fail closed rather
        # than guessing a portal address or starting another login flow.
        raise HTTPException(503, "Portal integration is not configured")

    @app.get("/sprache/{code}")
    def set_language(code: str, next: str | None = None):
        """Sprache merken und zur vorherigen Seite zurückkehren (Umschalter DE | EN im Portal, HKA-101)."""
        if code not in LANGUAGES:
            raise HTTPException(404, "Not found")
        response = RedirectResponse(sanitize_return(next), status_code=303)
        set_cookie(response, settings.lang_cookie, code, max_age=COOKIE_MAX_AGE)
        return response

    @app.get("/login")
    def login(request: Request, next: str | None = None):
        # /login?lokal: ohne GW_IDP_HINT, also zur Anmeldemaske von Keycloak (Notfall-Admins, Testpersonen; HKA-128)
        lokal = "lokal" in request.query_params
        started = login_service.start(next, language_of(request), lokal=lokal)
        response = RedirectResponse(started.url, status_code=302)
        set_cookie(response, settings.login_cookie, started.lid, max_age=settings.login_seconds)
        return response

    @app.get("/oidc/callback")
    def callback(request: Request, state: str | None = None, code: str | None = None, error: str | None = None):
        finished = login_service.finish(
            lid=request.cookies.get(settings.login_cookie), code=code, state=state,
            idp_error=error, old_sid=request.cookies.get(settings.cookie_name),
        )
        response = RedirectResponse(finished.next, status_code=302)
        set_cookie(response, settings.cookie_name, finished.session.sid)
        response.delete_cookie(settings.login_cookie, path="/", secure=settings.cookie_secure,
                               httponly=True, samesite="lax")
        return response

    @app.get("/me")
    def me(request: Request):
        session = session_of(request)
        return {"sub": session.sub, "name": session.name, "roles": sorted(session.roles),
                "expires_at": session.expires_at}

    @app.get("/.well-known/jwks.json")
    def jwks():
        return JSONResponse(assertions.jwks(), headers={"Cache-Control": "public, max-age=300"})

    if settings.demo_enabled:
        @app.get("/demo")
        def demo(request: Request):
            session = session_of(request)
            # Incoming browser identity headers are intentionally never consulted.
            token = assertions.mint(session)
            claims = verify_portal_context(token, assertions.jwks(), issuer, settings.portal_audience)
            return {"signature_verified": True, "user": {k: claims[k] for k in ("sub", "name", "roles")},
                    "assertion": {k: claims[k] for k in ("iss", "aud", "iat", "exp", "v", "token_use")}}

    @app.get("/logout")
    def logout_confirmation(request: Request):
        sid = request.cookies.get(settings.cookie_name)
        # Abmelden ohne Refresh: soll auch gehen, wenn der IdP ausfällt (HKA-132)
        session = sessions.get_stored(sid) if sid and valid_id(sid) else None
        if session is None:
            return RedirectResponse("/", status_code=302)
        csrf = html.escape(session.csrf, quote=True)
        lang = language_of(request)
        title, button = LOGOUT_TEXTS[lang]
        return HTMLResponse(f'<!doctype html><html lang="{lang}"><meta charset="utf-8"><title>{title}</title>'
                            f'<h1>{title}</h1><form method="post" action="/logout">'
                            f'<input type="hidden" name="csrf" value="{csrf}">'
                            f'<button type="submit">{button}</button></form>')

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        sid = request.cookies.get(settings.cookie_name)
        session = sessions.get_stored(sid) if sid and valid_id(sid) else None
        if session is None:
            # Alter Tab oder schon abgemeldet (HKA-118): kein Fehler, sondern zur Startseite, die zur Anmeldung führt.
            response = RedirectResponse("/", status_code=303)
            if sid is not None:
                response.delete_cookie(settings.cookie_name, path="/", secure=settings.cookie_secure,
                                       httponly=True, samesite="lax")
            return response
        origin = request.headers.get("origin")
        if origin is not None and origin != settings.public_url:
            raise HTTPException(403, "Foreign origin")
        if request.headers.get("sec-fetch-site") in ("cross-site", "same-site"):
            raise HTTPException(403, "Foreign origin")
        if not csrf:
            # Abmelden-Dialog im Seitenrahmen der Apps (SDK): ohne Token, dafür beide Browsersignale der eigenen
            # Herkunft. Fehlt eines (alter Browser, curl), kommt die Bestätigungsseite mit Token statt eines Fehlers.
            if origin != settings.public_url or request.headers.get("sec-fetch-site") != "same-origin":
                return RedirectResponse("/logout", status_code=303)
        elif not session.csrf_matches(csrf):
            raise HTTPException(400, "Invalid CSRF token")
        sessions.delete(session.sid)  # P16: beendet über on_end auch alle App-IDs dieser Sitzung
        sessions.ende_melden(session)
        # End the local session even if IdP discovery fails during logout.
        url = oidc.end_session_url(session.id_token)
        page = None
        if url and "text/html" in request.headers.get("accept", ""):
            # Browser: Seite mit Weiterleitung zum IdP statt 303. Ein 303 aus dem Formular prüft der Browser gegen
            # form-action 'self' und bricht ihn ab, wenn der IdP auf einer anderen Herkunft liegt; die Sitzung beim
            # IdP bliebe dann bestehen und die nächste Anmeldung liefe ohne Passwort durch.
            try:
                page = error_pages.render_logout(language_of(request), url)
            except Exception:  # dann wenigstens der 303 wie bisher
                page = None
        if page is not None:
            response = HTMLResponse(page, headers={
                "Cache-Control": "no-store", "Content-Language": language_of(request),
                "Content-Security-Policy": error_pages.CONTENT_SECURITY_POLICY})
        else:
            response = RedirectResponse(url or "/", status_code=303)
        response.delete_cookie(settings.cookie_name, path="/", secure=settings.cookie_secure,
                               httponly=True, samesite="lax")
        return response


    async def portal_error_page(request: Request, session, status: int):
        """Fehlerseite des Portals (im Seitenrahmen, mit Anmeldung) statt einer JSON-Antwort zeigen.

        :param request: Anfrage der Person; Pfad, Methode und Body werden nicht weitergegeben
        :param session: Session der Person
        :param status: HTTP-Status, 400–599
        :return: Antwort des Portals mit diesem Status
        """
        if portal_proxy is None:
            return problem(request, status, "Forbidden")
        path = f"/_portal/error/{status}"
        scope = dict(request.scope, method="GET", path=path, raw_path=path.encode("ascii"), query_string=b"")

        async def no_body():
            return {"type": "http.request", "body": b"", "more_body": False}

        token = await run_in_threadpool(assertions.mint, session)
        request.state.portal_forwarded = True
        return await portal_proxy.forward(Request(scope, no_body), "portal", token)

    async def forward_portal(request: Request):
        path = request.url.path
        if path == "/demo" and not settings.demo_enabled:
            raise HTTPException(404, "Not found")
        if path in ("/me", "/healthz", "/readyz", "/.well-known/jwks.json", "/demo"):
            raise HTTPException(405, "Method not allowed", headers={"Allow": "GET"})
        if path in ("/login", "/logout", "/oidc/callback"):
            raise HTTPException(405, "Method not allowed")
        if path == "/internal" or path.startswith("/internal/"):
            raise HTTPException(404, "Not found")
        if portal_proxy is None:
            raise HTTPException(503, "Portal integration is not configured")
        # SDK navigation is a server-to-server app-token contract, never a UI login.
        if path == "/nav" and request.headers.get("authorization", "").startswith("Bearer "):
            token = request.headers["authorization"][7:]
            try:
                claims = assertions.keys.verify(token, "portal")
                if claims.get("token_use") is not None or not claims.get("azp"):
                    raise InvalidAssertion("Wrong purpose")
            except InvalidAssertion:
                raise HTTPException(401, "Invalid navigation assertion") from None
            request.state.portal_forwarded = True
            return await portal_proxy.forward(request, "portal", token, navigation_token=token)
        sid = request.cookies.get(settings.cookie_name)
        session = await run_in_threadpool(sessions.get, sid) if sid and valid_id(sid) else None
        if session is None:
            if request.method not in ("GET", "HEAD"):
                raise HTTPException(401, "Login required")
            return await run_in_threadpool(login, request, next=path)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if (request.headers.get("origin") != settings.public_url or
                    request.headers.get("sec-fetch-site") in ("cross-site", "same-site")):
                raise HTTPException(403, "Foreign origin")
        token = await run_in_threadpool(assertions.mint, session)
        request.state.portal_forwarded = True
        return await portal_proxy.forward(request, "portal", token, language=language_of(request))

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    async def portal_route(request: Request, path: str):
        return await forward_portal(request)

    return app
