"""At the start of a turn the parked ``clerc`` server is woken and waited for (at most 5 s), so the first turns after
a Clerc restart run with the Clerc tools instead of waiting for the 30 s probe."""

import time

import pytest

from clerc_hardening import mcp as clerc_mcp
from clerc_hardening import policy
from tests.clerc_hardening.test_mcp_never_parked import TOOL, _api, _offered, _registered, clerc_env  # noqa: F401
from tests.fakes.fake_llm_provider import FakeLLMServer, Text
from tests.waiting import wait_until
from tools.mcp.common import _core
from tools.mcp.discovery import discover_mcp_tools


def _parked_and_waiting() -> bool:
    with _core._lock:
        servers = [s for k, s in _core._servers.items() if "clerc" in str(k)]
    return bool(servers) and getattr(servers[0], "_clerc_park_waiting", False)


@pytest.fixture
def parked_clerc(clerc_env, monkeypatch):  # noqa: F811
    """Clerc down at startup, and the background probe too slow to matter: only the turn start can bring it back."""
    monkeypatch.setattr(clerc_mcp, "PARK_RETRY_SECONDS", 600.0)
    echo, servers = clerc_env
    discover_mcp_tools()
    wait_until(_parked_and_waiting, timeout=30, what="the clerc server to park")
    assert not _registered()
    return echo, servers


@pytest.mark.asyncio
async def test_clerc_up_just_before_a_turn_gives_that_turn_its_tools(parked_clerc):
    parked_clerc[0].start()
    with FakeLLMServer([Text("bonjour")]) as llm:
        async with _api(llm) as chat:
            assert (await chat("tout de suite"))["choices"][0]["message"]["content"] == "bonjour"
    assert _offered(llm)


@pytest.mark.asyncio
async def test_clerc_still_down_after_the_wait_runs_the_turn_without_its_tools(parked_clerc, monkeypatch):
    monkeypatch.setattr(clerc_mcp, "TURN_RECONNECT_SECONDS", 1.0)
    with FakeLLMServer([Text("sans outils")]) as llm:
        async with _api(llm) as chat:
            started = time.monotonic()
            assert (await chat("Clerc est arrêté"))["choices"][0]["message"]["content"] == "sans outils"
            elapsed = time.monotonic() - started
    assert not _offered(llm)
    assert elapsed < 8  # the wait is bounded, the turn does not hang
    echo, servers = parked_clerc
    echo.sock.close()  # never started: nothing for the fixture teardown to stop
    servers.remove(echo)


def test_the_reconnect_is_inert_outside_hardened_mode(monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    started = time.monotonic()
    assert clerc_mcp.ensure_connected() is True
    assert time.monotonic() - started < 0.5
