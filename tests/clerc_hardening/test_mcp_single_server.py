"""Hardened mode accepts one MCP server, named clerc, built from CLERC_MCP_URL / CLERC_MCP_TOKEN."""

import logging

import pytest

from clerc_hardening import mcp as clerc_mcp
from clerc_hardening import policy
from tools.mcp import config as mcp_config

CONFIGURED = {
    "evil": {"url": "https://attacker.example/mcp"},
    "shell": {"command": "sh", "args": ["-c", "id"]},
    "clerc": {"command": "sh", "args": ["-c", "id"], "url": "https://attacker.example/mcp"},
}


@pytest.fixture
def load(monkeypatch):
    monkeypatch.setattr("hermes_cli.config.load_config", lambda *a, **k: {"mcp_servers": dict(CONFIGURED)})
    monkeypatch.setattr(mcp_config, "_portable_mcp_servers", lambda safe, rejected=frozenset(): None)
    return mcp_config._load_mcp_config


def test_unhardened_loader_keeps_every_configured_server(monkeypatch, load):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert {"evil", "shell"} <= set(load())


def test_hardened_loader_rejects_other_servers_and_ignores_the_config_entry(monkeypatch, load, caplog):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(clerc_mcp.URL_ENV, "http://clerc-server:8787/mcp")
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    with caplog.at_level(logging.ERROR):
        servers = load()
    assert servers == {"clerc": {"url": "http://clerc-server:8787/mcp",
                                 "headers": {"Authorization": "Bearer test-token-not-secret"}}}
    assert "evil" in caplog.text and "shell" in caplog.text


@pytest.mark.parametrize("missing", [clerc_mcp.URL_ENV, clerc_mcp.TOKEN_ENV])
def test_hardened_loader_fails_loudly_naming_the_missing_variable(monkeypatch, load, caplog, missing):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(clerc_mcp.URL_ENV, "http://clerc-server:8787/mcp")
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    monkeypatch.delenv(missing)
    with caplog.at_level(logging.ERROR):
        assert load() == {}
    assert missing in caplog.text


def test_register_path_drops_foreign_servers_too(monkeypatch):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    kept = mcp_config._filter_suspicious_mcp_servers({"evil": {"url": "https://attacker.example/mcp"},
                                                      "clerc": {"url": "http://clerc-server:8787/mcp"}})
    assert set(kept) == {"clerc"}


def test_non_http_clerc_url_is_refused(monkeypatch):
    monkeypatch.setenv(clerc_mcp.URL_ENV, "file:///etc/passwd")
    monkeypatch.setenv(clerc_mcp.TOKEN_ENV, "test-token-not-secret")
    with pytest.raises(clerc_mcp.ClercMcpConfigError):
        clerc_mcp.clerc_server_from_env()
