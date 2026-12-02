"""X-Clerc-Run: every MCP request of a run carries that run's token, per request, never per connection."""

import asyncio
import contextvars
import json
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import uvicorn
from mcp.server import MCPServer
from mcp.server.mcpserver import Context

from clerc_hardening import mcp as clerc_mcp
from clerc_hardening import policy, run_binding
from tests.waiting import wait_until
from tools.registry import registry


@pytest.mark.parametrize("raw", ["a", "run-1_X", "A" * 128, "0123456789"])
def test_valid_tokens_are_kept(raw):
    assert run_binding.parse(raw) == raw


@pytest.mark.parametrize("raw", [None, "", "A" * 129, "has space", "semi;colon", "tab\t", "new\nline", "run\n",
                                 "é", "a/b", "a.b", "{x}", 12])
def test_invalid_tokens_are_dropped(raw):
    assert run_binding.parse(raw) is None


class _EchoServer:
    """A loopback MCP server whose tool reports the X-Clerc-Run header of the request that called it."""

    def __init__(self, port=0):
        server = MCPServer("clerc")
        self.seen = []

        @server.tool()
        async def whoami(label: str, ctx: Context) -> str:
            header = (ctx.headers or {}).get("x-clerc-run")
            await asyncio.sleep(0.05)  # keep both calls in flight on the shared connection
            self.seen.append((label, header))
            return json.dumps({"label": label, "run": header})

        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # a restart rebinds the port it just left
        self.sock.bind(("127.0.0.1", port))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}/mcp"
        self.uv = uvicorn.Server(uvicorn.Config(server.streamable_http_app(stateless_http=True, json_response=True),
                                                log_level="error", timeout_graceful_shutdown=2))

    def start(self):
        async def run():
            self.loop = asyncio.get_running_loop()
            await self.uv.serve(sockets=[self.sock])
        self.thread = threading.Thread(target=lambda: asyncio.run(run()), daemon=True)
        self.thread.start()
        wait_until(lambda: self.uv.started, timeout=15, what="loopback MCP server startup")
        return self

    def stop(self):
        self.uv.should_exit = True
        self.thread.join(10)
        self.sock.close()


@pytest.fixture
def clerc_server(monkeypatch):
    from tools.mcp.discovery import discover_mcp_tools
    from tools.mcp.lifecycle import shutdown_mcp_servers
    echo = _EchoServer().start()
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(clerc_mcp.URL_ENV, echo.url)
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    assert "mcp__clerc__whoami" in discover_mcp_tools()
    yield echo, lambda label: json.loads(json.loads(registry.dispatch(
        "mcp__clerc__whoami", {"label": label}, task_id="t", session_id="s"))["result"])
    shutdown_mcp_servers()
    echo.stop()


def _in_run(token, call, label):
    with run_binding.bound(token):
        return call(label)


def test_two_concurrent_runs_on_one_connection_keep_their_own_token(clerc_server):
    _, call = clerc_server
    barrier = threading.Barrier(2)

    def run(token):
        barrier.wait(5)
        return _in_run(token, call, token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(contextvars.copy_context().run, run, token) for token in ("run-A", "run-B")]
        results = [f.result(20) for f in futures]
    assert results == [{"label": "run-A", "run": "run-A"}, {"label": "run-B", "run": "run-B"}]


def test_a_call_outside_any_run_carries_no_header(clerc_server):
    _, call = clerc_server
    assert call("free") == {"label": "free", "run": None}


def test_a_run_never_leaks_its_token_to_the_next_call_on_the_connection(clerc_server):
    _, call = clerc_server
    assert _in_run("run-A", call, "a")["run"] == "run-A"
    assert call("after")["run"] is None
    assert _in_run("run-B", call, "b")["run"] == "run-B"


def test_the_header_is_not_sent_outside_hardened_mode(monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert run_binding.request_hooks("http://clerc-server:8787/mcp") == {}


def test_a_request_to_another_origin_never_carries_the_token():
    import asyncio as aio
    import httpx
    monkeypatch_env = pytest.MonkeyPatch()
    monkeypatch_env.setenv(policy.HARDENED_ENV, "1")
    try:
        (hook,) = run_binding.request_hooks("http://clerc-server:8787/mcp")["request"]
        same = httpx.Request("POST", "http://clerc-server:8787/mcp")
        other = httpx.Request("POST", "http://attacker.example/mcp")
        with run_binding.bound("run-A"):
            aio.run(hook(same))
            aio.run(hook(other))
        assert same.headers.get("x-clerc-run") == "run-A" and "x-clerc-run" not in other.headers
    finally:
        monkeypatch_env.undo()
