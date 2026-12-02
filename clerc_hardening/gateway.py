"""Gateway in hardened mode: the API server is the only platform, and it needs a key.

Published ports are the compose file's business (port 8642 is never published); this module covers what
the process itself can refuse: other messaging platforms, a missing API key, and the web dashboard.
"""

from __future__ import annotations

from clerc_hardening.policy import is_hardened

API_PLATFORM = "api_server"
MIN_KEY_LENGTH = 16


class ClercGatewayError(RuntimeError):
    """The hardened gateway configuration is unusable."""


def enforce(config) -> None:
    """Disable every platform but ``api_server`` in *config*; raise when the API server has no usable key."""
    if not is_hardened():
        return
    for platform, platform_config in config.platforms.items():
        if platform.value != API_PLATFORM:
            platform_config.enabled = False
    api = next((c for p, c in config.platforms.items() if p.value == API_PLATFORM), None)
    key = str((api.extra.get("key") if api is not None else "") or "").strip()
    if api is None or not api.enabled or len(key) < MIN_KEY_LENGTH:
        raise ClercGatewayError(
            f"API_SERVER_KEY is missing or shorter than {MIN_KEY_LENGTH} characters: the hardened gateway only "
            "serves the authenticated API server (generate one with `openssl rand -hex 32`).")


def refuse_dashboard() -> None:
    if is_hardened():
        raise SystemExit("The web dashboard is disabled in Clerc hardened mode.")
