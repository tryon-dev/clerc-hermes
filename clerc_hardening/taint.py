"""Which sessions have read untrusted mail content.

A session is tainted from its first call to a tool of the ``clerc`` MCP server: mail bodies enter the
context there. The mark is per process and never cleared: a prompt-injected session must not wash it out.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Iterable

_MAX_SESSIONS = 10_000
_tainted: OrderedDict[str, None] = OrderedDict()
_lock = threading.Lock()


def session_ids(kwargs: dict) -> list[str]:
    return [str(v) for k in ("session_id", "task_id", "conversation_id") if (v := kwargs.get(k))]


def mark(ids: Iterable[str]) -> None:
    with _lock:
        for sid in ids:
            _tainted[sid] = None
        while len(_tainted) > _MAX_SESSIONS:
            _tainted.popitem(last=False)


def is_tainted(ids: Iterable[str]) -> bool:
    """True when any id is tainted; with no id at all the call cannot be attributed, so any taint counts."""
    ids = list(ids)
    with _lock:
        return bool(_tainted) if not ids else any(i in _tainted for i in ids)
