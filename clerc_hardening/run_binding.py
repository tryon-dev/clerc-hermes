"""Binds every MCP request to the Clerc run that caused it (``X-Clerc-Run``).

The Clerc server sends ``X-Clerc-Run: <token>`` on each ``POST /v1/chat/completions`` and refuses MCP writes whose
header is not the token of its active run. The token travels:

1. ``api_server`` reads and validates it (``parse``: 1 to 128 characters of ``[A-Za-z0-9_-]``, anything else is dropped);
2. the turn executes under ``bound(token)`` (a ContextVar of the agent's worker thread; in the canonical session-authority
   path the token rides the persisted admission, so the drain that executes the turn can bind it);
3. the MCP tool handler reads it on the agent's thread and ``rebind``s it inside the coroutine it sends to the MCP loop
   (a coroutine started with ``run_coroutine_threadsafe`` does not inherit the agent's context);
4. the MCP SDK posts each message in a copy of the sending task's context, so the httpx *request* hook below reads the
   token of the call that is being sent. The header is per request, not per connection: the connection is shared by every
   run, the header never is. A request to another origin (a redirect) never carries it.

Outside a run nothing is bound and no header is sent.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urlsplit

from clerc_hardening.policy import is_hardened

RUN_HEADER = "X-Clerc-Run"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,128}")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_run: ContextVar[str | None] = ContextVar("clerc_run", default=None)


def parse(raw: object) -> str | None:
    """The token when *raw* is a valid ``X-Clerc-Run`` value, else ``None`` (an invalid header is dropped)."""
    return raw if isinstance(raw, str) and _TOKEN.fullmatch(raw) else None


def current() -> str | None:
    return _run.get()


def rebind(token: str | None) -> None:
    """Set the token in the current context (a coroutine task of the MCP loop; its context dies with the task)."""
    _run.set(token)


def push(token: str | None):
    """``rebind`` that returns the handle ``pop`` needs, for a scope that is not a ``with`` block."""
    return _run.set(token)


def pop(handle) -> None:
    _run.reset(handle)


@contextmanager
def bound(token: str | None) -> Iterator[None]:
    reset = _run.set(token)
    try:
        yield
    finally:
        _run.reset(reset)


def _origin(scheme: str, host: str, port: int | None) -> tuple[str, str, int | None]:
    return scheme.lower(), host.lower(), port or _DEFAULT_PORTS.get(scheme.lower())


def request_hooks(server_url: str) -> dict:
    """httpx ``event_hooks`` entries that stamp ``X-Clerc-Run`` on requests to *server_url*'s origin; ``{}`` outside hardened mode."""
    if not is_hardened():
        return {}
    parts = urlsplit(server_url)
    expected = _origin(parts.scheme, parts.hostname or "", parts.port)

    async def stamp(request) -> None:
        token = _run.get()
        url = request.url
        if token is not None and _origin(url.scheme, url.host, url.port) == expected:
            request.headers[RUN_HEADER] = token

    return {"request": [stamp]}
