"""Überlastschutz (HKA-163): begrenzt gleichzeitige Anfragen, damit Wartende schnell eine 503-Seite bekommen."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncIterator, Final

# Diese Pfade brauchen immer einen Platz: Docker prüft damit die Gesundheit, und ein volles Gateway soll nicht als
# "unhealthy" gelten und neu gestartet werden, solange es noch arbeitet.
EXEMPT_PATHS: Final = frozenset({"/healthz"})


class Overload:
    """Zählt Anfragen in Bearbeitung und weist ab, wenn nach ``queue_seconds`` kein Platz frei wird.

    :ivar max_inflight: Anfragen, die gleichzeitig bearbeitet werden
    :ivar queue_seconds: Höchste Wartezeit auf einen Platz
    :ivar rejected: Zahl der abgewiesenen Anfragen seit dem Start (für Tests und Messung)
    """

    def __init__(self, max_inflight: int, queue_seconds: float) -> None:
        self.max_inflight: Final = max_inflight
        self.queue_seconds: Final = queue_seconds
        self.rejected = 0
        self._slots: asyncio.Semaphore | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def _semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._slots is None or self._loop is not loop:  # Tests starten je Aufruf eine neue Ereignisschleife
            self._slots, self._loop = asyncio.Semaphore(self.max_inflight), loop
        return self._slots

    @asynccontextmanager
    async def slot(self, path: str) -> AsyncIterator[bool]:
        """Einen Platz belegen.

        :param path: Pfad der Anfrage; ``EXEMPT_PATHS`` brauchen keinen Platz
        :return: ``True``, wenn die Anfrage bearbeitet werden darf, ``False`` bei Überlast (dann wurde nichts belegt)
        """
        if path in EXEMPT_PATHS:
            yield True
            return
        slots = self._semaphore()
        try:
            await asyncio.wait_for(slots.acquire(), self.queue_seconds)
        except asyncio.TimeoutError:
            self.rejected += 1
            yield False
            return
        try:
            yield True
        finally:
            slots.release()
