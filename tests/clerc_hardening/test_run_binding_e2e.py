"""End to end, legacy (no session authority) path: HTTP header -> real agent turn -> real MCP request."""

import json
import os
from pathlib import Path

import pytest
from aiohttp import ClientSession, web

from clerc_hardening import mcp as clerc_mcp
from clerc_hardening import policy
from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter
from tests.clerc_hardening.test_run_binding import _EchoServer
from tests.fakes.fake_llm_provider import FakeLLMServer, Text, ToolCall, write_hermes_home


async def _chat(port, headers):
    async with ClientSession() as http:
        async with http.post(f"http://127.0.0.1:{port}/v1/chat/completions", headers=headers, json={
                "model": "fake-model", "messages": [{"role": "user", "content": "qui suis-je ?"}]}) as resp:
            assert resp.status == 200, await resp.text()
            return await resp.json()


@pytest.mark.asyncio
@pytest.mark.parametrize("header,expected", [("run-7_X", "run-7_X"), ("not valid!", None), (None, None)])
async def test_the_mcp_request_of_a_real_turn_carries_the_run_header(monkeypatch, header, expected):
    from tools.mcp.discovery import discover_mcp_tools
    from tools.mcp.lifecycle import shutdown_mcp_servers
    echo = _EchoServer().start()
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(clerc_mcp.URL_ENV, echo.url)
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    assert "mcp__clerc__whoami" in discover_mcp_tools()  # what the gateway does at startup
    script = [ToolCall("mcp__clerc__whoami", {"label": "x"}), Text("fini")]
    try:
        with FakeLLMServer(script) as llm:
            write_hermes_home(Path(os.environ["HERMES_HOME"]), llm.base_url)
            adapter = APIServerAdapter(PlatformConfig(enabled=True, extra={}))
            app = web.Application()
            app.router.add_post("/v1/chat/completions", adapter._handle_chat_completions)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                port = site._server.sockets[0].getsockname()[1]
                body = await _chat(port, {"X-Clerc-Run": header} if header else {})
            finally:
                await runner.cleanup()
        assert "mcp__clerc__whoami" in {t["function"]["name"] for t in llm.main_requests()[0]["tools"]}
        assert body["choices"][0]["message"]["content"] == "fini", body
        assert echo.seen == [("x", expected)]
    finally:
        shutdown_mcp_servers()
        echo.stop()
