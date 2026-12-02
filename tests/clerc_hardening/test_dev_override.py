"""The local dev override publishes the API on host loopback only; the production file stays closed."""

from pathlib import Path

import hermes_yaml

REPO = Path(__file__).resolve().parents[2]
SERVICE = hermes_yaml.safe_load((REPO / "docker-compose.clerc.yml").read_text())["services"]["hermes"]
DEV = hermes_yaml.safe_load((REPO / "docker-compose.clerc.dev.yml").read_text())["services"]["hermes"]


def test_the_production_file_never_publishes_nor_reaches_the_host():
    text = (REPO / "docker-compose.clerc.yml").read_text()
    assert "ports" not in SERVICE and "host.docker.internal" not in text and "extra_hosts" not in SERVICE


def test_the_dev_override_publishes_the_api_on_host_loopback_only():
    assert DEV["ports"] == ["127.0.0.1:8642:8642"]
    assert DEV["environment"]["CLERC_MCP_URL"] == "http://host.docker.internal:8787/mcp"
    assert DEV["extra_hosts"] == ["host.docker.internal:host-gateway"]
    assert set(DEV) == {"ports", "environment", "extra_hosts"}
