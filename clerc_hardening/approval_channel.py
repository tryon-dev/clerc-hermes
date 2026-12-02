"""Whether an API turn has anyone who can answer an approval prompt.

The generic turn runner registers an approval notifier for every turn, so a registered notifier does not mean an
owner can answer: on the API surface its text prompt goes to an adapter that cannot ``send()``, and the gate
would wait out its full timeout. Only a streamed completion or ``/v1/runs`` projects the prompt to the client
(``session_api_turn.observe_api_controls``); that observer is marked with the admission it serves.
"""

from __future__ import annotations


def stream_attached(authority, session_id) -> bool:
    """True while a control observer is attached to the admission running on *session_id*. Fails closed."""
    try:
        events = authority.sessions[session_id].event_stream
        with events.lock:
            admission = (events.execution or {}).get("admission_id")
            return admission is not None and any(
                getattr(o, "controls_admission", None) == admission for o in list(events.observers))
    except Exception:
        return False
