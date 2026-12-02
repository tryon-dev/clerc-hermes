"""Which sessions have read untrusted mail content.

In hardened mode every session is tainted from the start: each Clerc session touches mail (the prompt
carries subjects and names, the persistent history carries earlier mails), and a mark that depended on a first
MCP call would be lost on restart. Outside hardened mode a session is tainted from its first call to a tool of
the ``clerc`` MCP server, and the mark is never cleared.
"""

from __future__ import annotations

import threading

from clerc_hardening.policy import is_hardened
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
    if is_hardened():
        return True
    ids = list(ids)
    with _lock:
        return bool(_tainted) if not ids else any(i in _tainted for i in ids)
