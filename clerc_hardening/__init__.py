"""Clerc hardened mode: the policy the fork enforces on top of upstream Hermes.

Everything here is inert unless ``policy.is_hardened()`` is true (env ``CLERC_HARDENED=1`` or the
``HARDENED`` marker file baked next to this package by ``Dockerfile.clerc``).

- ``policy``: the hardened flag, the tool allowlist and the single pre-dispatch hook.
- ``mcp``: only one MCP server, named ``clerc``.
- ``files``: workspace-confined, versioned, audited file tools.
- ``browser``: raw CDP guard and the mail-taint rule.
- ``gateway``: API server only, key required, dashboard refused.

The module imports the standard library only: it is imported by ``tools.registry`` at module top.
"""
