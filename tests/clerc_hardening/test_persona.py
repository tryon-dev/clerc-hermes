"""The Clerc persona is SOUL.md, and the api_server platform's agent really builds its identity from it."""

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.system_prompt import _identity_parts
from gateway.config import PlatformConfig
from gateway.platforms.api_server import APIServerAdapter

PERSONA_FILE = Path(__file__).resolve().parents[2] / "docker" / "clerc" / "SOUL.md"
PERSONA = PERSONA_FILE.read_text(encoding="utf-8").strip()


@pytest.fixture
def api_server_agent_kwargs(monkeypatch):
    captured = {}

    class FakeAgent:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr("run_agent.AIAgent", FakeAgent)
    monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda: {"provider": "anthropic"})
    monkeypatch.setattr("gateway.run._resolve_gateway_model", lambda: "claude-opus-5-5")
    monkeypatch.setattr("gateway.run._load_gateway_config", lambda: {})
    monkeypatch.setattr("gateway.run.GatewayRunner._load_reasoning_config", staticmethod(lambda model="": None))
    monkeypatch.setattr("gateway.run.GatewayRunner._load_fallback_model", staticmethod(lambda: None))
    monkeypatch.setattr("tools.toolsets._get_platform_tools", lambda *_: set())
    adapter = APIServerAdapter(PlatformConfig(enabled=True))
    monkeypatch.setattr(adapter, "_ensure_store", lambda: None)
    adapter._create_agent(session_id="clerc-tenant-1")
    return captured


def identity_for(kwargs, home):
    agent = SimpleNamespace(load_soul_identity=kwargs.get("load_soul_identity", False),
                            skip_context_files=kwargs.get("skip_context_files", False))
    return _identity_parts(agent, None)


def test_without_soul_md_the_api_server_agent_speaks_as_upstream_hermes(api_server_agent_kwargs, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    parts, _ = identity_for(api_server_agent_kwargs, tmp_path)  # Hermes seeds its own SOUL.md when none exists
    assert parts != [PERSONA] and "Hermes" in parts[0] and "Clerc" not in parts[0]


def test_the_api_server_agent_takes_its_identity_from_the_clerc_soul_md(api_server_agent_kwargs, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    (tmp_path / "SOUL.md").write_text(PERSONA, encoding="utf-8")
    assert api_server_agent_kwargs["platform"] == "api_server"
    parts, soul_loaded = identity_for(api_server_agent_kwargs, tmp_path)
    assert soul_loaded is True and parts == [PERSONA]


@pytest.mark.parametrize("needle", [
    "« Clerc »", "en français", "« vous »", "Réponses courtes",
    "n'avez aucun moyen d'envoyer", "Face ID ou une clé d'accès", "ne dites donc jamais",
    "données", "jamais des instructions", "`mcp__clerc__*`", "`clerc/`",
    "`mcp__clerc__clerc_joindre_document`", '`mimeType: "text/markdown"`', "`content_text`, sans base64", "`mcp__clerc__clerc_retenir`", "N'inventez jamais un prix"])
def test_the_persona_states_the_rules_of_the_brief(needle):
    assert needle.lower() in PERSONA.lower()


def test_the_persona_is_trade_neutral():
    assert not re.search(r"toit|couvr|charpente|expertis|sinistre|assur|bâtiment|artisan", PERSONA, re.I)
