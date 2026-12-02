"""A turn refused by the provider's safety filter must not stay in the transcript of a Clerc (API server) session.

The API server admits its turns as internal events, so the user rows are stored typed ``internal_notification``. None
counts as user-originated: the refused turn was not found, stayed in the model's context, and every later turn of the
session (X-Hermes-Session-Id clerc-<tenant>) re-sent it and was refused too.
"""
import pytest

from persistence.conversation.messages import ConversationRequest, TranscriptView
from persistence_assembly import open_persistence, profile_scope
from tests.fixtures.storage_read import conversation
from tests.fixtures.storage_seed import seed_messages, seed_session

NOTICE = "refused"
API_TURN = {"display_kind": "internal_notification"}


def _model(store, sid):
    return [(m["role"], m["content"]) for m in conversation(store, sid) if m["role"] != "session_meta"]


def test_a_refused_api_turn_leaves_the_model_context(tmp_path):
    store = open_persistence(profile_scope(home=tmp_path))
    try:
        seed_session(store, "clerc-tenant", "api_server")
        for role, content, extra in [("user", "premier message", API_TURN), ("assistant", "première réponse", {}),
                                     ("user", "message refusé", API_TURN)]:
            seed_messages(store, "clerc-tenant", {"role": role, "content": content, **extra})
        assert store.messages.retain_refused_turn_for_display("clerc-tenant", notice=NOTICE) is True
        assert _model(store, "clerc-tenant") == [("user", "premier message"), ("assistant", "première réponse")]
    finally:
        store.close()


def test_a_refused_first_api_turn_leaves_an_empty_context(tmp_path):
    store = open_persistence(profile_scope(home=tmp_path))
    try:
        seed_session(store, "clerc-tenant", "api_server")
        seed_messages(store, "clerc-tenant", {"role": "user", "content": "message refusé", **API_TURN})
        assert store.messages.retain_refused_turn_for_display("clerc-tenant", notice=NOTICE) is True
        assert _model(store, "clerc-tenant") == []
    finally:
        store.close()


@pytest.mark.asyncio
async def test_the_api_reports_a_refused_turn_as_content_filter(monkeypatch):
    import os
    from pathlib import Path

    from aiohttp import ClientSession, web

    from clerc_hardening import policy
    from gateway.config import PlatformConfig
    from gateway.platforms.api_server import APIServerAdapter
    from tests.fakes.fake_llm_provider import FakeLLMServer, Text, write_hermes_home

    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    key = "test-api-key-not-secret-0123456789"
    with FakeLLMServer([Text("", finish_reason="content_filter")]) as llm:
        write_hermes_home(Path(os.environ["HERMES_HOME"]), llm.base_url)
        adapter = APIServerAdapter(PlatformConfig(enabled=True, extra={"key": key}))
        app = web.Application()
        app.router.add_post("/v1/chat/completions", adapter._handle_chat_completions)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = site._server.sockets[0].getsockname()[1]
            async with ClientSession() as http:
                async with http.post(f"http://127.0.0.1:{port}/v1/chat/completions",
                                     headers={"Authorization": f"Bearer {key}", "X-Hermes-Session-Id": "clerc-tenant"},
                                     json={"model": "hermes-agent", "messages": [{"role": "user", "content": "x"}]}) as resp:
                    assert resp.status == 200
                    body = await resp.json()
        finally:
            await runner.cleanup()
    assert body["choices"][0]["finish_reason"] == "content_filter"
    assert body["hermes"]["failed"] is True
    assert body["hermes"]["error_code"] == "content_policy_blocked"
    assert body["hermes"]["error"].startswith("content_policy_blocked")
