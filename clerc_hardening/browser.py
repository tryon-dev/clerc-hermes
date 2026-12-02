"""Guard for the raw CDP browser tool.

Only the container's own Chromium on loopback, no script evaluation, no cookie or storage access, no
file upload. Model-initiated navigation must be public http(s); private, loopback, link-local and
metadata addresses are refused. Once a session has read mail content (``taint``), navigating outside
``CLERC_BROWSER_ALLOWLIST`` needs the owner's approval through Hermes' approval gate, and is denied with a
message when no owner can answer (non-streaming API calls). Typing and clicking in a tainted session is
limited to allowlisted pages.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from urllib.parse import urlparse

from clerc_hardening import files, taint
from clerc_hardening.egress_proxy import (INTERNAL_SUFFIXES, LOOPBACK_HOSTS, METADATA_HOSTS, ip_is_private,
                                          literal_ip)

ALLOWLIST_ENV = "CLERC_BROWSER_ALLOWLIST"
NAV_AUDIT_FILE = "navigation.jsonl"  # next to the file-write audit (files.py)
# method -> the only ``params`` keys it accepts. Keys that carry script (``scriptToEvaluateOnLoad``), an
# arbitrary Referer (``referrer``), another context or window (``browserContextId``, ``newWindow``,
# ``frameId``), a Runtime object (``objectId``) or editing commands are deliberately absent.
PARAM_KEYS: dict[str, frozenset[str]] = {m: frozenset(k) for m, k in {
    "Browser.getVersion": (),
    "Target.getTargets": (), "Target.getTargetInfo": ("targetId",), "Target.createTarget": ("url",),
    "Target.activateTarget": ("targetId",), "Target.closeTarget": ("targetId",),
    "Page.navigate": ("url",), "Page.reload": ("ignoreCache",), "Page.stopLoading": (),
    "Page.captureScreenshot": ("format", "quality", "clip", "fromSurface", "captureBeyondViewport"),
    "Page.getFrameTree": (), "Page.getNavigationHistory": (), "Page.bringToFront": (), "Page.getLayoutMetrics": (),
    "Page.handleJavaScriptDialog": ("accept", "promptText"),
    "DOM.enable": (), "DOM.getDocument": ("depth", "pierce"),
    "DOM.querySelector": ("nodeId", "selector"), "DOM.querySelectorAll": ("nodeId", "selector"),
    "DOM.getOuterHTML": ("nodeId", "backendNodeId", "includeShadowDOM"),
    "DOM.getBoxModel": ("nodeId", "backendNodeId"), "DOM.focus": ("nodeId", "backendNodeId"),
    "DOM.scrollIntoViewIfNeeded": ("nodeId", "backendNodeId", "rect"),
    "DOM.describeNode": ("nodeId", "backendNodeId", "depth", "pierce"),
    "DOM.performSearch": ("query", "includeUserAgentShadowDOM"),
    "DOM.getSearchResults": ("searchId", "fromIndex", "toIndex"), "DOM.discardSearchResults": ("searchId",),
    "Accessibility.enable": (), "Accessibility.getFullAXTree": ("depth", "frameId"),
    "Accessibility.queryAXTree": ("nodeId", "backendNodeId", "accessibleName", "role"),
    "Input.dispatchMouseEvent": ("type", "x", "y", "modifiers", "timestamp", "button", "buttons", "clickCount",
                                 "deltaX", "deltaY", "pointerType"),
    "Input.dispatchKeyEvent": ("type", "modifiers", "timestamp", "text", "unmodifiedText", "keyIdentifier", "code",
                               "key", "windowsVirtualKeyCode", "nativeVirtualKeyCode", "autoRepeat", "isKeypad",
                               "location"),
    "Input.insertText": ("text",),
    "Emulation.setDeviceMetricsOverride": ("width", "height", "deviceScaleFactor", "mobile"),
}.items()}
ALLOWED_METHODS = frozenset(PARAM_KEYS)
_NAVIGATION_METHODS = ("Page.navigate", "Target.createTarget")


def allowlist() -> list[str]:
    return [h.strip().lower().lstrip("*.").rstrip(".") for h in os.environ.get(ALLOWLIST_ENV, "").split(",") if h.strip()]


def host_allowlisted(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in allowlist())


def private_target(url: str) -> str | None:
    """Why *url* is not a public http(s) address, else ``None``."""
    if any(c in url for c in "\\\x00\t\r\n ") or any(ord(c) < 32 for c in url):
        return "the URL contains control characters, spaces or backslashes"
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return f"only http and https URLs are allowed (got '{parsed.scheme or 'none'}')"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return "the URL has no host"
    ip = literal_ip(host)
    if ip is not None:
        return f"{host} is a private, loopback or link-local address" if ip_is_private(ip) else None
    if host in LOOPBACK_HOSTS or host in METADATA_HOSTS or host.endswith(INTERNAL_SUFFIXES) or "." not in host:
        return f"{host} is an internal host name"
    try:
        resolved = {info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        return None
    private = sorted(a for a in resolved if ip_is_private(ipaddress.ip_address(a.split("%")[0])))
    return f"{host} resolves to a private address ({private[0]})" if private else None


def _endpoint_refusal() -> str | None:
    from browser.session_cdp import get_cdp_override_raw
    raw = get_cdp_override_raw()
    host = (urlparse(raw).hostname or "") if raw else ""
    if raw and host not in LOOPBACK_HOSTS:
        return "The browser must be the container's own Chromium on loopback."
    return None


def _owner_can_answer() -> bool:
    from approval import gate
    _, is_cli, is_gateway, is_ask = gate._presence(None)
    if is_cli or is_gateway:
        return True
    notify = gate._gateway_notify_cb(gate.get_current_session_key()) if is_ask else None
    # A turn-runner notifier on the API surface says whether a stream is attached; any other notifier (a /v1/runs
    # bridge, a streamed turn off the session authority) is itself the channel.
    probe = getattr(notify, "owner_can_answer", None)
    return notify is not None and (probe() if callable(probe) else True)


def _no_channel_message(host: str) -> str:
    return (f"Blocked: this session has read mail content, so opening '{host}' (outside the allowlist) "
            "needs the owner's approval, and no approval channel is attached to this request. "
            "Use a streaming request or ask the owner to approve it, or use an allowlisted site.")


def _ask_owner(host: str) -> str | None:
    """``None`` when the owner approves *host*, else the message for the model. Only called with a channel."""
    from approval import gate
    result = gate.request_tool_approval(
        "browser_cdp", f"Open {host}, outside the Clerc browser allowlist, after reading mail content",
        rule_key=f"clerc-browser:{host}")
    return None if result.get("approved") is True else (
        result.get("message") or f"Blocked: the owner did not approve opening '{host}'.")


def _page_url(args: dict) -> str:
    from tools import browser_cdp_tool as cdp
    infos = cdp._run_async(cdp._cdp_call(cdp._resolve_cdp_endpoint(), "Target.getTargets", {}, None, 5.0)).get("targetInfos") or []
    page = next((t for t in infos if t.get("targetId") == args.get("target_id")), None)
    if page is None:
        page = next((t for t in infos if t.get("type") == "page"), {})
    return str(page.get("url") or "")


def nav_audit_path():
    return files._audit_path().parent / NAV_AUDIT_FILE


def _audit_navigation(method: str, url: str, sessions: list[str], tainted: bool, decision: str, reason: str) -> str | None:
    """Append one line for a navigation decision; a message for the model when the line cannot be written.

    Scheme, host and path only: a query or fragment can carry exfiltrated data and is never recorded.
    """
    parsed = urlparse(url)
    try:
        host = (parsed.hostname or "")[:255]
    except ValueError:
        host = ""
    record = {"ts": time.time(), "tool": "browser_cdp", "method": method, "session": sessions[0] if sessions else None,
              "scheme": parsed.scheme[:16], "host": host, "path": parsed.path[:200], "tainted": tainted,
              "decision": decision, "reason": reason}
    try:
        files.append_jsonl(nav_audit_path(), record)
    except OSError as exc:
        return f"Blocked: the navigation audit line could not be written ({exc.strerror or exc}); no navigation without it."
    return None


def _navigate(method: str, url: str, tainted: bool, sessions: list[str]) -> str | None:
    def log(decision: str, reason: str) -> str | None:
        return _audit_navigation(method, url, sessions, tainted, decision, reason)

    if method == "Target.createTarget" and url.lower() == "about:blank":
        return log("allowed", "blank")
    if why := private_target(url):
        return log("denied", "invalid_url" if why.startswith(("only http", "the URL")) else "private") or f"Blocked: {why}."
    host = (urlparse(url).hostname or "").lower()
    if not tainted:
        return log("allowed", "untainted")
    if host_allowlisted(host):
        return log("allowed", "allowlisted")
    if not _owner_can_answer():
        return log("denied", "off_allowlist_no_approval_channel") or _no_channel_message(host)
    if failure := log("approval_requested", "off_allowlist"):
        return failure
    refusal = _ask_owner(host)
    return log("denied", "owner_refused") or refusal if refusal else log("allowed", "owner_approved")


def check(args: dict, kwargs: dict) -> str | None:
    """A refusal message for a ``browser_cdp`` call, or ``None`` to let it run."""
    method = args.get("method")
    if not isinstance(method, str) or method not in ALLOWED_METHODS:
        return (f"Blocked: CDP method '{method}' is not available in hardened mode (no script evaluation, "
                "cookies, storage, network control or file access).")
    if args.get("frame_id"):
        return "Blocked: frame_id routing is not available in hardened mode."
    raw_params = args.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        return "Blocked: 'params' must be an object."
    if unknown := sorted(set(raw_params or {}) - PARAM_KEYS[method]):
        return (f"Blocked: parameter(s) {', '.join(unknown)} not allowed for CDP method '{method}' in hardened mode "
                f"(allowed: {', '.join(sorted(PARAM_KEYS[method])) or 'none'}).")
    if refusal := _endpoint_refusal():
        return f"Blocked: {refusal}"
    params = args.get("params") if isinstance(args.get("params"), dict) else {}
    tainted = taint.is_tainted(taint.session_ids(kwargs))
    if method in _NAVIGATION_METHODS:
        return _navigate(method, str(params.get("url") or ""), tainted, taint.session_ids(kwargs))
    elif tainted and method.startswith("Input."):
        page = _page_url(args)
        if page and page != "about:blank" and not host_allowlisted((urlparse(page).hostname or "").lower()):
            return ("Blocked: this session has read mail content, so typing and clicking is limited to "
                    "allowlisted pages.")
    return None
