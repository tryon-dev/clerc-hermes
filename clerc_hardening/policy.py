"""The hardened flag and the tool allowlist.

The flag is read at call time from the environment OR from a marker file baked into the image, so
neither ``config.yaml`` nor a CLI flag can switch it off. Hardened mode is a deny-by-default
allowlist, not a denylist: a tool upstream adds later stays off until it is named here.
"""

from __future__ import annotations

import os
from pathlib import Path

HARDENED_ENV = "CLERC_HARDENED"
_MARKER = Path(__file__).with_name("HARDENED")
_TRUTHY = {"1", "true", "yes", "on"}

# No terminal, execute_code, process, patch (edits in place), browser_exec (runs model-written Python),
# browser_vault, web, memory, skills, cron, delegation, connectors, kanban, vision, media.
ALLOWED_TOOLS = frozenset({
    "read_file", "write_file", "search_files",
    "browser_cdp", "browser_dialog",
})
CLERC_MCP_SERVER = "clerc"
CLERC_MCP_TOOL_PREFIX = f"mcp_{CLERC_MCP_SERVER}_"


def is_hardened() -> bool:
    return _MARKER.exists() or os.environ.get(HARDENED_ENV, "").strip().lower() in _TRUTHY


def tool_refusal(tool_name: str) -> str | None:
    """Why *tool_name* may not exist in hardened mode, else ``None``."""
    if not is_hardened():
        return None
    if tool_name in ALLOWED_TOOLS or tool_name.startswith(CLERC_MCP_TOOL_PREFIX):
        return None
    return (f"Tool '{tool_name}' is not available: Clerc hardened mode only allows "
            f"{', '.join(sorted(ALLOWED_TOOLS))} and the '{CLERC_MCP_SERVER}' MCP server tools.")
