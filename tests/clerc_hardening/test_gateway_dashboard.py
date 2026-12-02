"""Hardened gateway: the API server is the only platform and needs a key; the dashboard never starts."""

import pytest

from clerc_hardening import gateway as clerc_gateway
from clerc_hardening import policy
from gateway.config import Platform, load_gateway_config

KEY = "k" * 32


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456:telegram-test-token-not-real")
    monkeypatch.setenv("WEBHOOK_ENABLED", "true")
    return tmp_path


def enabled(config):
    return {p.value for p, c in config.platforms.items() if c.enabled}


def test_unhardened_gateway_keeps_other_platforms(monkeypatch, home):
    monkeypatch.delenv(policy.HARDENED_ENV)
    monkeypatch.setenv("API_SERVER_KEY", KEY)
    assert {"api_server", "webhook"} <= enabled(load_gateway_config())


def test_hardened_gateway_keeps_only_the_api_server(monkeypatch, home):
    monkeypatch.setenv("API_SERVER_KEY", KEY)
    monkeypatch.setenv("API_SERVER_HOST", "0.0.0.0")
    config = load_gateway_config()
    assert enabled(config) == {"api_server"}
    assert config.platforms[Platform.API_SERVER].extra["key"] == KEY


def test_hardened_gateway_refuses_to_load_without_an_api_key_and_names_it(monkeypatch, home):
    monkeypatch.delenv("API_SERVER_KEY", raising=False)
    with pytest.raises(clerc_gateway.ClercGatewayError, match="API_SERVER_KEY"):
        load_gateway_config()


def test_hardened_gateway_refuses_a_short_api_key(monkeypatch, home):
    monkeypatch.setenv("API_SERVER_KEY", "short")
    with pytest.raises(clerc_gateway.ClercGatewayError, match="API_SERVER_KEY"):
        load_gateway_config()


def test_the_dashboard_server_refuses_to_start_in_hardened_mode(monkeypatch):
    from hermes_cli.web_server import start_server
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    with pytest.raises(SystemExit, match="dashboard is disabled"):
        start_server(host="127.0.0.1", port=1, open_browser=False)
