"""The hardened flag and the tool allowlist.

The flag is read at call time from the environment OR from a marker file baked into the image, so
neither ``config.yaml`` nor a CLI flag can switch it off. Hardened mode is a deny-by-default
allowlist, not a denylist: a tool upstream adds later stays off until it is named here.
"""

from __future__ import annotations

import json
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


def pre_dispatch(name: str, args: dict, kwargs: dict) -> tuple[dict, str | None]:
    """Hardened-mode checks run by ``ToolRegistry.dispatch`` before any handler.

    Returns ``(args, None)`` to let the handler run (args possibly rewritten), or ``(args, result)`` with the
    finished tool result. Always ``(args, None)`` outside hardened mode.
    """
    if not is_hardened():
        return args, None
    from clerc_hardening import browser, files, taint
    if name.startswith(CLERC_MCP_TOOL_PREFIX):
        taint.mark(taint.session_ids(kwargs))
    if name == "browser_cdp" and (refusal := browser.check(args, kwargs)):
        return args, json.dumps({"error": refusal}, ensure_ascii=False)
    try:
        if name == "write_file":
            return args, json.dumps(files.write_file(args, kwargs), ensure_ascii=False)
        if name in ("read_file", "search_files"):
            return files.confine_read(name, args), None
    except files.Refused as exc:
        return args, json.dumps({"error": str(exc)}, ensure_ascii=False)
    return args, None


def tool_refusal(tool_name: str) -> str | None:
    """Why *tool_name* may not exist in hardened mode, else ``None``."""
    if not is_hardened():
        return None
    if tool_name in ALLOWED_TOOLS or tool_name.startswith(CLERC_MCP_TOOL_PREFIX):
        return None
    return (f"Tool '{tool_name}' is not available: Clerc hardened mode only allows "
            f"{', '.join(sorted(ALLOWED_TOOLS))} and the '{CLERC_MCP_SERVER}' MCP server tools.")
