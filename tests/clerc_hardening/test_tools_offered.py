"""The Clerc MCP tools reach the model directly, whatever config.yaml says about MCP servers and Tool Search."""

from clerc_hardening import policy
from tests.clerc_hardening.test_run_binding import clerc_server  # noqa: F401  (loopback Clerc MCP server fixture)
from tools.schemas import get_tool_definitions
from tools.toolsets import _get_platform_tools, enabled_mcp_server_names


def test_the_clerc_server_is_enabled_even_with_an_empty_mcp_servers_config(monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert enabled_mcp_server_names({"mcp_servers": {}}) == set()
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    assert enabled_mcp_server_names({"mcp_servers": {}}) == {"clerc"}
    assert "clerc" in _get_platform_tools({"mcp_servers": {}}, "api_server")


def test_hardened_mode_never_hides_the_clerc_tools_behind_the_tool_search_bridge(clerc_server):
    toolsets = sorted(_get_platform_tools({"mcp_servers": {}}, "api_server"))
    names = {d["function"]["name"] for d in get_tool_definitions(enabled_toolsets=toolsets, quiet_mode=True)}
    assert "mcp__clerc__whoami" in names
    assert not {"tool_search", "tool_describe", "tool_call"} & names
