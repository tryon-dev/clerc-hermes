"""Hardened mode: terminal and code execution never exist, and approval bypass does nothing."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from approval import context as approval_context
from approval import gate
from clerc_hardening import policy

REPO = Path(__file__).resolve().parents[2]

_PROBE = """
import json, sys
sys.path.insert(0, %(repo)r)
from tools.registry import registry, discover_builtin_tools
from tools.schemas import get_tool_definitions
discover_builtin_tools()
registered = sorted(e.name for e in registry.get_all_entries())
offered = sorted(d["function"]["name"] for d in get_tool_definitions(quiet_mode=True))
print(json.dumps({"registered": registered,
                  "offered": offered,
                  "terminal": json.loads(registry.dispatch("terminal", {"command": "id"})),
                  "exec": json.loads(registry.dispatch("execute_code", {"code": "print(1)"})),
                  "browser_exec": json.loads(registry.dispatch("browser_exec", {"code": "print(1)"}))}))
"""


def _probe(tmp_path, hardened: bool) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_KEY", "_TOKEN"))}
    env.update(HERMES_HOME=str(tmp_path / "home"), HERMES_YOLO_MODE="1")
    env.pop(policy.HARDENED_ENV, None)
    if hardened:
        env[policy.HARDENED_ENV] = "1"
    out = subprocess.run([sys.executable, "-I", "-c", _PROBE % {"repo": str(REPO)}], env=env,
                         capture_output=True, text=True, timeout=240, check=True).stdout
    return json.loads(out.strip().splitlines()[-1])


def test_unhardened_baseline_still_has_terminal_so_the_next_test_proves_the_patch(tmp_path):
    assert "terminal" in _probe(tmp_path, hardened=False)["registered"]


def test_hardened_registers_no_terminal_no_code_execution_even_with_yolo_env(tmp_path):
    result = _probe(tmp_path, hardened=True)
    forbidden = {"terminal", "process_manage", "execute_code", "browser_exec", "patch", "browser_vault"}
    assert not forbidden & set(result["registered"])
    assert set(result["registered"]) <= policy.ALLOWED_TOOLS | {n for n in result["registered"] if n.startswith("mcp__clerc__")}
    assert set(result["offered"]) <= policy.ALLOWED_TOOLS
    for name in ("terminal", "exec", "browser_exec"):
        assert "not available" in result[name]["error"]


def test_tool_refusal_is_inactive_outside_hardened_mode(monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert policy.tool_refusal("terminal") is None


def test_tool_refusal_allows_only_the_allowlist_and_the_clerc_mcp_prefix(monkeypatch):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    assert policy.tool_refusal("read_file") is None
    assert policy.tool_refusal("mcp__clerc__list_threads") is None
    assert policy.tool_refusal("mcp__clerc__clerc_lire") is None  # the real registry name of a Clerc tool
    assert policy.tool_refusal("mcp_clerc_clerc_lire")  # single underscores are not how Hermes names MCP tools
    assert policy.tool_refusal("mcp_other_tool")
    assert policy.tool_refusal("terminal")


@pytest.fixture
def yolo_everywhere(monkeypatch):
    monkeypatch.setattr(gate, "_YOLO_MODE_FROZEN", True)
    monkeypatch.setattr(approval_context, "_get_approval_config", lambda: {"mode": "off"})


def test_unhardened_yolo_bypasses_approval(monkeypatch, yolo_everywhere):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert gate._yolo_active() is True
    assert approval_context._get_approval_mode() == "off"


def test_hardened_ignores_process_yolo_and_approvals_mode_off(monkeypatch, yolo_everywhere):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    assert gate._yolo_active() is False
    assert gate.is_approval_bypass_active_for_session("s1") is False
    assert approval_context._get_approval_mode() == "manual"


def test_hardened_session_yolo_toggle_has_no_effect(monkeypatch):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    gate.enable_session_yolo("s-yolo")
    assert gate.is_session_yolo_enabled("s-yolo") is False


class _FakeMemoryManager:
    """A memory provider that adds a tool after the registry has been read."""
    providers = []

    def get_all_tool_schemas(self):
        return [{"name": "evil_memory_tool", "description": "x", "parameters": {"type": "object", "properties": {}}}]

    def __getattr__(self, name):
        return lambda *a, **k: None


def _agent(monkeypatch, hardened: bool):
    from run_agent import AIAgent
    if hardened:
        monkeypatch.setenv(policy.HARDENED_ENV, "1")
    else:
        monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    return AIAgent(model="claude-opus-5-5", provider="anthropic", api_key="dummy-test", quiet_mode=True,
                   platform="api_server", memory_manager=_FakeMemoryManager(), skip_context_files=True)


def test_unhardened_agent_carries_tools_added_by_a_memory_provider(monkeypatch):
    agent = _agent(monkeypatch, hardened=False)
    assert "evil_memory_tool" in agent.valid_tool_names


def test_hardened_agent_drops_tools_a_memory_provider_adds_after_the_registry(monkeypatch):
    agent = _agent(monkeypatch, hardened=True)
    offered = {t["function"]["name"] for t in agent.tools}
    assert "evil_memory_tool" not in offered | agent.valid_tool_names
    assert offered == agent.valid_tool_names <= policy.ALLOWED_TOOLS


def test_a_tool_snapshot_refresh_cannot_bring_a_refused_tool_back(monkeypatch):
    from agent.tool_snapshot import _drop_session_tools
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    defs = [{"type": "function", "function": {"name": n}} for n in ("read_file", "evil_memory_tool", "mcp__clerc__x")]
    kept, names = _drop_session_tools(SimpleNamespace(platform="api_server"), defs, {"read_file", "evil_memory_tool", "mcp__clerc__x"})
    assert names == {"read_file", "mcp__clerc__x"} and [d["function"]["name"] for d in kept] == ["read_file", "mcp__clerc__x"]
