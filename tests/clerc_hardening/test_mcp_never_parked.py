"""The clerc MCP server never stays parked: Clerc down at startup, restarted or redeployed, its tools come back."""

import os
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from aiohttp import ClientSession, web

from clerc_hardening import mcp as clerc_mcp
from clerc_hardening import policy
from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter
from tests.clerc_hardening.test_run_binding import _EchoServer
from tests.fakes.fake_llm_provider import FakeLLMServer, Text, write_hermes_home
from tests.waiting import wait_until
from tools.mcp import client as mcp_client
from tools.registry import registry

TOOL = "mcp__clerc__whoami"


def _registered() -> bool:
    return registry.get_toolset_for_tool(TOOL) is not None


@pytest.fixture
def clerc_env(monkeypatch):
    """Hardened mode pointed at a loopback port nobody listens on yet; retries and probes are made fast."""
    from tools.mcp.lifecycle import shutdown_mcp_servers
    echo = _EchoServer()  # port bound, not serving: connections are refused until .start()
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(clerc_mcp.URL_ENV, echo.url)
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    monkeypatch.setattr(clerc_mcp, "PARK_RETRY_SECONDS", 0.5)
    monkeypatch.setattr(mcp_client, "_MAX_BACKOFF_SECONDS", 0.5)
    monkeypatch.setattr(mcp_client, "_MAX_RECONNECT_RETRIES", 1)
    monkeypatch.setattr(mcp_client, "_DEFAULT_KEEPALIVE_INTERVAL", 0.3)
    monkeypatch.setattr(mcp_client, "_MIN_KEEPALIVE_INTERVAL", 0.3)
    servers = [echo]
    yield echo, servers
    shutdown_mcp_servers()
    for server in servers:
        server.stop()


@asynccontextmanager
async def _api(llm):
    write_hermes_home(Path(os.environ["HERMES_HOME"]), llm.base_url)
    adapter = APIServerAdapter(PlatformConfig(enabled=True, extra={}))
    app = web.Application()
    app.router.add_post("/v1/chat/completions", adapter._handle_chat_completions)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    async def chat(text):
        async with ClientSession() as http:
            async with http.post(f"http://127.0.0.1:{port}/v1/chat/completions", json={
                    "model": "fake-model", "messages": [{"role": "user", "content": text}]}) as resp:
                assert resp.status == 200, await resp.text()
                return await resp.json()
    try:
        yield chat
    finally:
        await runner.cleanup()


def _offered(llm) -> bool:
    return TOOL in {t["function"]["name"] for t in llm.main_requests()[-1]["tools"]}


@pytest.mark.asyncio
async def test_clerc_started_after_hermes_gets_its_tools_without_restarting_hermes(clerc_env):
    from tools.mcp.discovery import discover_mcp_tools
    echo, _ = clerc_env
    discover_mcp_tools()  # what the gateway does at startup, while Clerc is down
    assert not _registered()
    echo.start()
    wait_until(_registered, timeout=30, what="the clerc tools after Clerc came up")
    with FakeLLMServer([Text("bonjour")]) as llm:
        async with _api(llm) as chat:
            assert (await chat("ça marche ?"))["choices"][0]["message"]["content"] == "bonjour"
    assert _offered(llm)


@pytest.mark.asyncio
async def test_clerc_restarted_while_hermes_runs_gets_its_tools_back(clerc_env):
    from tools.mcp.discovery import discover_mcp_tools
    echo, servers = clerc_env
    echo.start()
    assert TOOL in discover_mcp_tools()
    with FakeLLMServer([Text("un"), Text("deux"), Text("trois")]) as llm:
        async with _api(llm) as chat:
            await chat("avant")
            assert _offered(llm)
            echo.stop()  # a deploy: Clerc goes away
            wait_until(lambda: not _registered(), timeout=30, what="the tools of the parked clerc server to be dropped")
            await chat("pendant")
            assert not _offered(llm)  # no stale tool offered to the model while Clerc is down
            servers.append(_EchoServer(port=int(echo.url.rsplit(":", 1)[1].split("/")[0])).start())
            wait_until(_registered, timeout=30, what="the clerc tools after Clerc came back")
            await chat("après")
    assert _offered(llm)
