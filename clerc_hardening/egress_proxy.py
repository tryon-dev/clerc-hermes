"""Stateless filtering forward proxy for every request the container's Chromium makes (HRM-05).

Chromium is started with ``--proxy-server`` pointing here, so the first URL of a navigation, each redirect hop,
sub-resources and DNS-rebinding retries all pass through the same gate: the destination is resolved HERE and
refused (403) when ANY resolved address is private, loopback, link-local, CGNAT, unique-local, multicast,
unspecified, reserved or cloud metadata. The connection then goes to the vetted IP, never to the name again, so
nothing can change between the check and the connect. No session state: the allowlist and the mail-taint rule
stay in the CDP guard (``browser.py``); this only enforces "no private destination, ever".

Standard library only, listens on loopback only, runs as its own unprivileged s6 service.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import selectors
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import urlsplit

LISTEN_HOST = "127.0.0.1"
DEFAULT_PORT = 3128
MAX_CONNECTIONS = 128
MAX_HEAD = 65536
HEAD_TIMEOUT, CONNECT_TIMEOUT, IDLE_TIMEOUT = 30.0, 10.0, 120.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
INTERNAL_SUFFIXES = (".localhost", ".local", ".lan", ".internal", ".home.arpa", ".intranet")
METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "instance-data"})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPATIBLE = ipaddress.ip_network("::/96")
_HOST = re.compile(r"[A-Za-z0-9._-]{1,253}|[0-9A-Fa-f:.]{2,45}")
_HOP_HEADERS = frozenset({"connection", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade"})


class Refused(Exception):
    """The destination is not a public address (answered 403)."""

    def __init__(self, why: str, reason: str = "private"):
        super().__init__(why)
        self.reason = reason


class Unreachable(Exception):
    """The destination cannot be resolved or connected to (answered 502)."""


def ip_is_private(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour or (
            ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF) if ip in _NAT64 else None)
        if embedded is not None:
            return ip_is_private(embedded)
        if ip in _V4_COMPATIBLE:
            return True
    return (not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT))


def literal_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:  # decimal, hex and octal IPv4 spellings that browsers accept
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def vet(host: str, port: int, resolve=socket.getaddrinfo) -> list:
    """The addresses to connect to, or ``Refused``. Every resolved address must be public."""
    host = host.lower().rstrip(".")
    if not _HOST.fullmatch(host) or not 0 < port < 65536:
        raise Refused("malformed destination", "malformed")
    if host in LOOPBACK_HOSTS or host in METADATA_HOSTS or host.endswith(INTERNAL_SUFFIXES):
        raise Refused(f"{host} is an internal host name")
    ip = literal_ip(host)
    if ip is not None:
        addrs = [ip]
    else:
        try:
            addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in resolve(host, port, type=socket.SOCK_STREAM)]
        except OSError as exc:
            raise Unreachable(f"cannot resolve {host}") from exc
    if not addrs:
        raise Unreachable(f"cannot resolve {host}")
    if private := [a for a in addrs if ip_is_private(a)]:
        raise Refused(f"{host} is or resolves to a private address ({private[0]})")
    return addrs


def _read_head(sock: socket.socket) -> tuple[str, bytes] | None:
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_HEAD or not (chunk := sock.recv(8192)):
            return None
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def _hop_free(lines: list[str]) -> list[str]:
    return [ln for ln in lines if ln.split(":", 1)[0].strip().lower() not in _HOP_HEADERS]


def _relay(a: socket.socket, b: socket.socket) -> None:
    peers = {a: b, b: a}
    with selectors.DefaultSelector() as sel:
        for sock in peers:
            sel.register(sock, selectors.EVENT_READ)
        while peers:
            events = sel.select(IDLE_TIMEOUT)
            if not events:
                return
            for key, _ in events:
                src = key.fileobj
                if src not in peers:
                    continue
                if data := src.recv(65536):
                    peers[src].sendall(data)
                else:
                    sel.unregister(src)
                    peers.pop(src).shutdown(socket.SHUT_WR)


class Handler(socketserver.BaseRequestHandler):
    server: "ProxyServer"

    def handle(self) -> None:
        if not self.server.slots.acquire(blocking=False):
            return self._reply(503, "too many connections")
        client, upstream = self.request, None
        try:
            client.settimeout(HEAD_TIMEOUT)
            parsed = _read_head(client)
            if parsed is None:
                return
            head, rest = parsed
            request_line, *headers = head.split("\r\n")
            method, target, _ = request_line.split(" ", 2)
            if method.upper() == "CONNECT":
                host, _, port = target.rpartition(":")
                upstream = self._open("connect", host.strip("[]"), int(port))
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                url = urlsplit(target)
                if url.scheme != "http" or not url.hostname:
                    return self._reply(400, "absolute http:// URL or CONNECT expected")
                upstream = self._open("http", url.hostname, url.port or 80, url.path[:200])
                path = (url.path or "/") + ("?" + url.query if url.query else "")
                lines = [f"{method} {path} HTTP/1.1", *_hop_free(headers), "Connection: close"]
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + rest)
                reply = _read_head(upstream)
                if reply is None:
                    return self._reply(502, "empty answer from the destination")
                status, *fields = reply[0].split("\r\n")
                # Connection: close tells Chromium not to reuse this proxy connection for another host.
                client.sendall(("\r\n".join([status, *_hop_free(fields), "Connection: close"]) + "\r\n\r\n").encode("latin-1") + reply[1])
            client.settimeout(IDLE_TIMEOUT)
            upstream.settimeout(IDLE_TIMEOUT)
            _relay(client, upstream)
        except Refused as exc:
            self._reply(403, str(exc))
        except Unreachable as exc:
            self._reply(502, str(exc))
        except (ValueError, UnicodeError):
            self._reply(400, "malformed request")
        except OSError:
            pass
        finally:
            self.server.slots.release()
            if upstream is not None:
                upstream.close()

    def _open(self, scheme: str, host: str, port: int, path: str = "") -> socket.socket:
        try:
            addrs = vet(host, port, self.server.resolve)
        except Refused as exc:
            print(f"refused {host}:{port}: {exc}", file=sys.stderr, flush=True)
            self.server.audit_refusal({"scheme": scheme, "host": host[:255], "port": port, "path": path, "reason": exc.reason})
            raise
        for addr in addrs:
            try:
                return self.server.connect((str(addr), port), CONNECT_TIMEOUT)
            except OSError:
                continue
        raise Unreachable(f"cannot connect to {host}")

    def _reply(self, status: int, why: str) -> None:
        body = why.encode("latin-1", "replace")
        text = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway", 503: "Service Unavailable"}[status]
        try:
            self.request.sendall(f"HTTP/1.1 {status} {text}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                                 "Connection: close\r\n\r\n".encode() + body)
        except OSError:
            pass


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int = DEFAULT_PORT, resolve=socket.getaddrinfo, connect=socket.create_connection,
                 audit: str | None = None):
        # resolve and connect are injectable so tests can stand a "public" name in front of a loopback server.
        self.resolve, self.connect, self.audit = resolve, connect, audit
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((LISTEN_HOST, port), Handler)

    def audit_refusal(self, record: dict) -> None:
        """One jsonl line per refusal: scheme, host, port and path only, never a query string. The refusal stands
        even when the line cannot be written."""
        if not self.audit:
            return
        line = json.dumps({"ts": time.time(), "tool": "egress_proxy", "decision": "denied", **record}, sort_keys=True)
        try:
            fd = os.open(self.audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
            try:
                os.write(fd, (line + "\n").encode())
            finally:
                os.close(fd)
        except OSError as exc:
            print(f"audit write failed: {exc}", file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--audit", help="jsonl file receiving one line per refusal")
    args = parser.parse_args(argv)
    ProxyServer(args.port, audit=args.audit).serve_forever()


if __name__ == "__main__":
    main()
