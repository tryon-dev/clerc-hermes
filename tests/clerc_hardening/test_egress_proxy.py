"""HRM-05: every request Chromium makes goes through a proxy that refuses private destinations, redirects included."""

import http.client
import ipaddress
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from clerc_hardening import egress_proxy as proxy

PUBLIC = "93.184.216.34"


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.100.100.200",
    "0.0.0.0", "224.0.0.1", "240.0.0.1", "::1", "::", "fe80::1", "fd00:ec2::254", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::", "::7f00:1"])
def test_private_addresses_are_classified_private(address):
    assert proxy.ip_is_private(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", [PUBLIC, "8.8.8.8", "100.63.255.255", "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_addresses_pass(address):
    assert not proxy.ip_is_private(ipaddress.ip_address(address))


@pytest.mark.parametrize("host", [
    "2130706433", "0x7f.1", "0177.0.0.1", "127.1", "0x7f000001", "localhost", "localhost.", "LOCALHOST.", "app.localhost",
    "metadata.google.internal", "db.internal", "[::1]", "::ffff:7f00:1", "169.254.169.254", "a b", "evil.example\x00",
    "host@127.0.0.1", ""])
def test_private_and_malformed_hosts_are_refused_before_any_connection(host):
    with pytest.raises(proxy.Refused):
        proxy.vet(host.strip("[]"), 80, resolve=lambda *a, **k: pytest.fail("resolved a refused host"))


def test_one_private_answer_among_public_ones_refuses_the_name():
    answers = [(2, 1, 6, "", (PUBLIC, 0)), (2, 1, 6, "", ("10.0.0.5", 0))]
    with pytest.raises(proxy.Refused, match="10.0.0.5"):
        proxy.vet("rebind.example", 80, resolve=lambda *a, **k: answers)


class Origin(BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):
        Origin.hits.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.secret_port}/secret")
            self.send_header("Content-Length", "0")
        else:
            body = b"secret" if self.path == "/secret" else b"hello"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def world():
    """A loopback origin standing behind the public name ``public.example`` (the connector ignores the IP it is
    given and dials the origin, so the test needs no network), plus a second loopback server that must never
    be reached. Redirects point the browser at it, as a malicious public page would."""
    Origin.hits = []
    origin, secret = ThreadingHTTPServer(("127.0.0.1", 0), Origin), ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    origin.secret_port = secret.server_port
    dialed, resolved = [], []

    def resolve(host, port, **kw):
        resolved.append(host)
        return [(2, 1, 6, "", ("10.0.0.9" if host == "rebind.example" else PUBLIC, 0))]

    def connect(address, timeout):
        dialed.append(address[0])
        return socket.create_connection(("127.0.0.1", origin.server_port), timeout)

    server = proxy.ProxyServer(0, resolve=resolve, connect=connect)
    for s in (origin, secret, server):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield server.server_address[1], secret, dialed, resolved
    for s in (origin, secret, server):
        s.shutdown()
        s.server_close()


def through_proxy(port, url):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", url)
    response = conn.getresponse()
    return response.status, response.read(), response


def test_a_public_page_is_served_and_the_connection_goes_to_the_vetted_ip(world):
    port, _, dialed, resolved = world
    status, body, response = through_proxy(port, "http://public.example/page")
    assert (status, body) == (200, b"hello")
    assert response.getheader("Connection") == "close"
    assert dialed == [PUBLIC] and resolved == ["public.example"]  # resolved once, connected to the IP


def test_a_redirect_from_a_public_page_to_a_private_address_is_refused(world):
    port, secret, dialed, _ = world
    status, _, response = through_proxy(port, "http://public.example/redirect")
    assert status == 302
    target = response.getheader("Location")  # what Chromium does next: ask the proxy for the redirect target
    status, body, _ = through_proxy(port, target)
    assert status == 403 and body != b"secret"
    assert Origin.hits == ["/redirect"] and dialed == [PUBLIC]  # the loopback server was never contacted


def test_dns_rebinding_to_a_private_answer_is_refused(world):
    port, _, dialed, _ = world
    assert through_proxy(port, "http://rebind.example/")[0] == 403
    assert dialed == []


@pytest.mark.parametrize("authority", ["127.0.0.1:{secret}", "localhost.:{secret}", "[::1]:{secret}", "2130706433:{secret}",
                                      "169.254.169.254:80", "rebind.example:443"])
def test_connect_to_a_private_destination_is_refused(world, authority):
    port, secret, dialed, _ = world
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(f"CONNECT {authority.format(secret=secret.server_port)} HTTP/1.1\r\n\r\n".encode())
        answer = sock.recv(4096)
    assert answer.startswith(b"HTTP/1.1 403") and dialed == []


def test_connect_to_a_public_name_tunnels_bytes(world):
    port, _, dialed, _ = world
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"CONNECT public.example:80 HTTP/1.1\r\n\r\n")
        assert sock.recv(4096).startswith(b"HTTP/1.1 200")
        sock.sendall(b"GET /page HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n")
        assert b"hello" in sock.recv(4096)
    assert dialed == [PUBLIC]


def test_every_refusal_leaves_one_line_without_the_query_string(tmp_path):
    log = tmp_path / "refusals.jsonl"
    server = proxy.ProxyServer(0, resolve=lambda *a, **k: [(2, 1, 6, "", ("10.0.0.9", 0))], audit=str(log))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        assert through_proxy(port, "http://rebind.example/a/b?d=SECRET#f")[0] == 403
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n")
            assert sock.recv(4096).startswith(b"HTTP/1.1 403")
    finally:
        server.shutdown()
        server.server_close()
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(r["scheme"], r["host"], r["path"], r["decision"], r["reason"]) for r in lines] == [
        ("http", "rebind.example", "/a/b", "denied", "private"), ("connect", "169.254.169.254", "", "denied", "private")]
    assert "SECRET" not in log.read_text()


def test_origin_form_requests_and_other_schemes_are_refused(world):
    port, _, dialed, _ = world
    assert through_proxy(port, "/just-a-path")[0] == 400
    assert through_proxy(port, "ftp://public.example/")[0] == 400
    assert dialed == []
