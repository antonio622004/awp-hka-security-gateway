import logging

from .app import create_app
from .config import Settings
from .log_level import configure_logging

logging.basicConfig(level=logging.INFO, format="%(message)s")
configure_logging()  # loguru: GW_LOG_LEVEL, Standard INFO (ohne Einstellung schriebe es eine DEBUG-Zeile je Anfrage)
# Never log OIDC callback query strings or token endpoint requests.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
app = create_app(Settings.from_env())
