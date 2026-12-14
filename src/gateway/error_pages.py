"""Fehlerseiten des Gateways im HKA-Design (HKA-142).

Browser bekommen bei 401, 403, 404 und 503 eine HTML-Seite statt ``application/problem+json``. Die Seite braucht
weder Redis noch eine Sitzung noch das Portal, sonst fiele sie genau dann aus, wenn sie gebraucht wird. Sie zeigt nur
Status, einen festen Text und die Fehlernummer (``request_id``), nie die Ausnahme oder interne Angaben.

Die Texte folgen den Fehlerseiten des Portals (``messages.de.yml``, ``messages.en.yml``, Schlüssel ``error.*``),
ohne den Verweis auf eine Kontaktadresse, die das Gateway nicht kennt. Stylesheet und Schriften liefert das Gateway
selbst unter ``/_gateway/kit/`` aus der Kit-Kopie von ``keycloak/theme-kit/``.
"""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import Final

KIT_URL_PREFIX: Final = "/_gateway/kit/"
KIT_DIR: Final = Path(os.environ.get("GW_KIT_DIR") or Path(__file__).resolve().parents[2] / "keycloak" / "theme-kit")

# Nur diese Dateien liefert die Kit-Route aus (kein Verzeichnis-Durchlauf).
KIT_FILES: Final = {
    "kit.css": "text/css; charset=utf-8",
    "fonts/ibm-plex-sans-latin-400-normal.woff2": "font/woff2",
    "fonts/ibm-plex-sans-latin-400-italic.woff2": "font/woff2",
    "fonts/ibm-plex-sans-latin-600-normal.woff2": "font/woff2",
    "fonts/ibm-plex-sans-latin-700-normal.woff2": "font/woff2",
    "fonts/ibm-plex-sans-condensed-latin-700-normal.woff2": "font/woff2",
    "fonts/ibm-plex-mono-latin-700-normal.woff2": "font/woff2",
}

# Lässt Stylesheet und Schriften vom Gateway selbst zu, sonst nichts (die übrigen Antworten behalten ihre strengere CSP).
CONTENT_SECURITY_POLICY: Final = "default-src 'none'; style-src 'self'; font-src 'self'; frame-ancestors 'none'"

ERROR_STATUSES: Final = frozenset({401, 403, 404, 503})

TEXTS: Final = {
    "de": {
        "skip": "Zum Inhalt springen",
        "brand": "Hochschule Karlsruhe",
        "sub": "Portal",
        "status": "Fehler {status}",
        "home": "zur Startseite",
        "login": "Anmelden",
        "request_id": "Fehlernummer",
        "logout": ("Abmelden", "Sie werden abgemeldet",
                   "Sie werden jetzt auch bei der Anmeldung der Hochschule abgemeldet. "
                   "Falls die Seite nicht von selbst weitergeht, nutzen Sie den Link.",
                   "Abmeldung abschließen"),
        401: ("Bitte melden Sie sich an",
              "Für diese Seite müssen Sie angemeldet sein. Melden Sie sich an und versuchen Sie es noch einmal."),
        403: ("Dafür fehlt Ihnen die Berechtigung",
              "Diese Anwendung ist für Ihre Rolle nicht freigegeben. Wenn Sie glauben, dass das ein Fehler ist, "
              "wenden Sie sich an Ihre Ansprechperson im Portal-Team."),
        404: ("Seite nicht gefunden",
              "Diese Adresse gibt es nicht (mehr). Nutzen Sie das Menü, um zu Ihrer Anwendung zu kommen."),
        503: ("Anwendung vorübergehend nicht verfügbar",
              "Diese Anwendung antwortet im Moment nicht. Bitte versuchen Sie es in ein paar Minuten noch einmal. "
              "Wenn es länger dauert, wenden Sie sich an Ihre Ansprechperson im Portal-Team."),
    },
    "en": {
        "skip": "Skip to content",
        "brand": "Hochschule Karlsruhe",
        "sub": "Portal",
        "status": "Error {status}",
        "home": "back to home",
        "login": "Log in",
        "request_id": "Error number",
        "logout": ("Log out", "You are being logged out",
                   "You are now also being logged out of the university login. "
                   "If the page does not continue by itself, use the link.",
                   "Finish logging out"),
        401: ("Please log in", "You must be logged in to see this page. Log in and try again."),
        403: ("You do not have permission for this",
              "This app is not available for your role. If you think this is a mistake, contact your contact "
              "person in the portal team."),
        404: ("Page not found",
              "This address does not exist (any more). Use the menu to get to your app."),
        503: ("App temporarily unavailable",
              "This app is not answering at the moment. Please try again in a few minutes. If it takes longer, "
              "contact your contact person in the portal team."),
    },
}


def render(status: int, lang: str, request_id: str | None) -> str:
    """HTML einer Fehlerseite.

    :param status: 401, 403, 404 oder 503
    :param lang: ``de`` oder ``en``
    :param request_id: Fehlernummer der Anfrage oder ``None``
    :return: vollständiges HTML-Dokument
    :raises KeyError: bei einem anderen Status oder einer anderen Sprache
    """
    tx = TEXTS[lang]
    title, body = tx[status]
    e = html.escape
    login = f'\n    <p><a class="cta" href="/login">{e(tx["login"])}</a></p>' if status == 401 else ""
    number = (f'\n    <p class="error-page__code">{e(tx["request_id"])}: <code>{e(request_id)}</code></p>'
              if request_id else "")
    return _page(lang, title, f'{e(tx["status"].format(status=status))}', f'    <h1>{e(title)}</h1>\n    <p>{e(body)}</p>{login}\n'
                 f'    <p><a class="cta" href="/">{e(tx["home"])}</a></p>{number}\n')


def render_logout(lang: str, url: str) -> str:
    """HTML der Seite nach dem Abmelden, die zum IdP weiterleitet.

    Die Weiterleitung läuft per ``<meta http-equiv="refresh">`` statt per 303 auf das Formular: Ein Formular darf nach
    ``form-action 'self'`` nur zur eigenen Herkunft weiterleiten, der IdP liegt lokal auf einer anderen. Ein Link
    bleibt für den Fall, dass der Browser die Weiterleitung nicht ausführt.

    :param lang: ``de`` oder ``en``
    :param url: Abmelde-Adresse beim IdP (``end_session_endpoint`` mit Query)
    :return: vollständiges HTML-Dokument
    :raises KeyError: bei einer anderen Sprache
    """
    tx = TEXTS[lang]
    label, title, body, link = tx["logout"]
    e = html.escape
    return _page(lang, title, e(label), f'    <h1>{e(title)}</h1>\n    <p>{e(body)}</p>\n'
                 f'    <p><a class="cta" href="{e(url, quote=True)}">{e(link)}</a></p>\n',
                 head=f'<meta http-equiv="refresh" content="0; url={e(url, quote=True)}">\n')


def _page(lang: str, title: str, status_line: str, content: str, head: str = "") -> str:
    """Seitenrahmen im HKA-Design; ``title`` wird hier maskiert, ``status_line`` und ``content`` sind fertiges HTML."""
    tx = TEXTS[lang]
    e = html.escape
    return (
        f'<!doctype html>\n<html lang="{lang}">\n<head>\n<meta charset="utf-8">\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">\n{head}'
        f'<title>{e(title)}</title>\n<link rel="stylesheet" href="{KIT_URL_PREFIX}kit.css">\n</head>\n<body>\n'
        f'<a class="skip" href="#main">{e(tx["skip"])}</a>\n'
        f'<header class="site-header"><span class="brand"><span class="brand__name">{e(tx["brand"])}</span>'
        f'<span class="brand__sub">{e(tx["sub"])}</span></span></header>\n'
        f'<div class="shell shell--plain">\n<main id="main" tabindex="-1" class="main">\n'
        f'  <div class="error-page">\n    <p class="error-page__status">{status_line}</p>\n'
        f'{content}  </div>\n</main>\n</div>\n</body>\n</html>\n'
    )
