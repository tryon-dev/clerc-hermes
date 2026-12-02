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
from urllib.parse import urlparse

from clerc_hardening import taint

ALLOWLIST_ENV = "CLERC_BROWSER_ALLOWLIST"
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
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_PRIVATE_SUFFIXES = (".localhost", ".local", ".lan", ".internal", ".home.arpa", ".intranet")
_METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def allowlist() -> list[str]:
    return [h.strip().lower().lstrip("*.").rstrip(".") for h in os.environ.get(ALLOWLIST_ENV, "").split(",") if h.strip()]


def host_allowlisted(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in allowlist())


def _ip_is_private(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
            or ip.is_unspecified or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT))


def _literal_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:  # decimal, hex and octal IPv4 spellings that browsers accept
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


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
    ip = _literal_ip(host)
    if ip is not None:
        return f"{host} is a private, loopback or link-local address" if _ip_is_private(ip) else None
    if host in _LOOPBACK_HOSTS or host in _METADATA_HOSTS or host.endswith(_PRIVATE_SUFFIXES) or "." not in host:
        return f"{host} is an internal host name"
    try:
        resolved = {info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        return None
    private = sorted(a for a in resolved if _ip_is_private(ipaddress.ip_address(a.split("%")[0])))
    return f"{host} resolves to a private address ({private[0]})" if private else None


def _endpoint_refusal() -> str | None:
    from browser.session_cdp import get_cdp_override_raw
    raw = get_cdp_override_raw()
    host = (urlparse(raw).hostname or "") if raw else ""
    if raw and host not in _LOOPBACK_HOSTS:
        return "The browser must be the container's own Chromium on loopback."
    return None


def _owner_can_answer() -> bool:
    from approval import gate
    _, is_cli, is_gateway, is_ask = gate._presence(None)
    return is_cli or is_gateway or (is_ask and gate._gateway_notify_cb(gate.get_current_session_key()) is not None)


def _ask_owner(host: str) -> str | None:
    """``None`` when the owner approves *host*, else the message for the model."""
    if not _owner_can_answer():
        return (f"Blocked: this session has read mail content, so opening '{host}' (outside the allowlist) "
                "needs the owner's approval, and no approval channel is attached to this request. "
                "Use a streaming request or ask the owner to approve it, or use an allowlisted site.")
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
        url = str(params.get("url") or "")
        if method == "Target.createTarget" and url.lower() == "about:blank":
            return None
        if why := private_target(url):
            return f"Blocked: {why}."
        host = (urlparse(url).hostname or "").lower()
        if tainted and not host_allowlisted(host):
            return _ask_owner(host)
    elif tainted and method.startswith("Input."):
        page = _page_url(args)
        if page and page != "about:blank" and not host_allowlisted((urlparse(page).hostname or "").lower()):
            return ("Blocked: this session has read mail content, so typing and clicking is limited to "
                    "allowlisted pages.")
    return None
