"""Hardened browser guard on a canonical API turn: a stream or run attached to the admission is the only approval channel.

The generic turn runner registers an approval notifier for every turn, including a non-streamed API call whose
adapter cannot ``send()``; the guard used to ask the owner anyway and wait out the gate's 300 s.
"""
import asyncio
import json
import socket
import time

import pytest

from approval import gate
from approval.context import reset_current_session_key, set_current_session_key
from clerc_hardening import browser, policy, taint
from gateway.config import Platform
from gateway.run_turn_runner import TurnRunner
from gateway.run_turn_runner_approval_transport import approval_transport
from gateway.session import SessionSource
from gateway.session_api_turn import admit_api_turn, observe_api_controls, observe_api_turn
from gateway.turn_context import TurnContext

OFF_LIST = {"method": "Page.navigate", "params": {"url": "https://attacker.example.net/"}}


@pytest.fixture(autouse=True)
def hardened(monkeypatch, tmp_path):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv("CLERC_AUDIT_LOG", str(tmp_path / "audit" / "writes.jsonl"))
    monkeypatch.setenv(browser.ALLOWLIST_ENV, "example.com")
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "api_server")
    monkeypatch.setattr("browser.session_cdp.get_cdp_override_raw", lambda: "http://127.0.0.1:9222")
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(taint, "_tainted", taint.OrderedDict())


def _agent_thread_navigation(owner, monkeypatch, asked):
    """What the agent thread does inside the canonical turn: the turn runner's notifier is registered under the
    session key, then the browser guard sees an off-allowlist navigation. Returns ``(error, seconds)``."""
    monkeypatch.setattr(gate, "request_tool_approval", lambda *a, **k: asked.append(a) or {"approved": False})
    source = SessionSource(platform=Platform.API_SERVER, chat_id="conv", chat_type="dm", user_id="u")
    turn = TurnRunner(owner.runner, TurnContext(session_key="conv-key", session_id="conv", source=source))
    assert turn._approval_owner is not None
    gate.register_gateway_notify("conv-key", approval_transport(turn))
    token = set_current_session_key("conv-key")
    try:
        started = time.monotonic()
        return browser.check(OFF_LIST, {"session_id": "conv"}), time.monotonic() - started
    finally:
        reset_current_session_key(token)
        gate.unregister_gateway_notify("conv-key")


async def _turn(api, owner, monkeypatch, controls):
    found, asked = [], []

    async def handle(event):
        from gateway.session_results import execution_result
        found.append(_agent_thread_navigation(owner, monkeypatch, asked))
        execution_result.get()['result'] = {'final_response': 'ok'}
        return 'ok'
    owner.runner._handle_message = handle
    owner.runner.adapters = {}
    admitted = admit_api_turn(api, session_id='conv', user_message='hello', conversation_history=[])
    if controls:
        with observe_api_controls(admitted, lambda *_: None):
            await asyncio.wait_for(observe_api_turn(admitted), 10)
    else:
        await asyncio.wait_for(observe_api_turn(admitted), 10)
    return found[0], asked


@pytest.mark.asyncio
async def test_a_non_streamed_turn_is_denied_at_once_without_asking_the_owner(api, owner, monkeypatch, tmp_path):
    (error, seconds), asked = await _turn(api, owner, monkeypatch, controls=False)
    assert "no approval channel" in error and seconds < 1 and asked == []
    lines = [json.loads(line) for line in (tmp_path / "audit" / "navigation.jsonl").read_text().splitlines()]
    assert [(r["decision"], r["reason"]) for r in lines] == [("denied", "off_allowlist_no_approval_channel")]


@pytest.mark.asyncio
async def test_a_turn_with_a_stream_attached_still_asks_the_owner(api, owner, monkeypatch, tmp_path):
    (error, _), asked = await _turn(api, owner, monkeypatch, controls=True)
    assert len(asked) == 1 and "no approval channel" not in str(error)
    lines = [json.loads(line) for line in (tmp_path / "audit" / "navigation.jsonl").read_text().splitlines()]
    assert [(r["decision"], r["reason"]) for r in lines] == [("approval_requested", "off_allowlist"), ("denied", "owner_refused")]
