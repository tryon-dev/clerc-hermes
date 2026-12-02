"""One MCP server, named ``clerc``, built from the environment.

The URL and the bearer token come from ``CLERC_MCP_URL`` / ``CLERC_MCP_TOKEN`` only. A ``clerc``
entry in config.yaml cannot redirect it or add a command, and every other server name is dropped.
"""

from __future__ import annotations

import logging
import os
from urllib.parse import urlparse

from clerc_hardening.policy import CLERC_MCP_SERVER, is_hardened

logger = logging.getLogger(__name__)

URL_ENV = "CLERC_MCP_URL"
TOKEN_ENV = "CLERC_MCP_TOKEN"
# Upper bound of the wait between two connection attempts once the clerc server has failed (upstream parks for 300 s,
# backing off to 1 h, and some parks wait for an explicit reconnect that never comes).
PARK_RETRY_SECONDS = 30.0


class ClercMcpConfigError(RuntimeError):
    """The hardened MCP configuration cannot be built."""


def clerc_server_from_env() -> dict:
    """The only MCP server entry hardened mode accepts. Raises naming the missing variable."""
    url = os.environ.get(URL_ENV, "").strip()
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not url:
        raise ClercMcpConfigError(f"{URL_ENV} is not set: the '{CLERC_MCP_SERVER}' MCP server has no URL")
    if not token:
        raise ClercMcpConfigError(f"{TOKEN_ENV} is not set: the '{CLERC_MCP_SERVER}' MCP server has no bearer token")
    if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
        raise ClercMcpConfigError(f"{URL_ENV} must be an http(s) URL")
    return {"url": url, "headers": {"Authorization": f"Bearer {token}"}}


def never_parked(server_name: str) -> bool:
    return is_hardened() and server_name == CLERC_MCP_SERVER


def hardened_server_names() -> set[str]:
    """The MCP server names hardened mode enables whatever ``config.yaml`` lists (the entry itself comes from the
    environment), so the platform toolset selection offers the Clerc tools even with ``mcp_servers: {}``."""
    return {CLERC_MCP_SERVER} if is_hardened() else set()


def foreign_servers(servers: dict) -> list[str]:
    """Names in *servers* that hardened mode rejects."""
    return sorted(str(name) for name in servers if name != CLERC_MCP_SERVER)


def drop_foreign(servers: dict) -> dict:
    if not is_hardened():
        return servers
    rejected = foreign_servers(servers)
    if rejected:
        logger.error("Clerc hardened mode: MCP server(s) %s rejected; only '%s' is allowed.",
                     ", ".join(rejected), CLERC_MCP_SERVER)
    return {name: cfg for name, cfg in servers.items() if name == CLERC_MCP_SERVER}


def enforce(servers: dict) -> dict:
    """The final server map of the config loader: exactly ``{"clerc": <env entry>}``, or ``{}`` after a loud error."""
    if not is_hardened():
        return servers
    drop_foreign(servers)
    try:
        return {CLERC_MCP_SERVER: clerc_server_from_env()}
    except ClercMcpConfigError as exc:
        logger.error("Clerc hardened mode: %s", exc)
        return {}
