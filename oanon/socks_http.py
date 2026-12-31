# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/socks_http.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# HTTPS over SOCKS5h, stdlib only. Tor resolves hostnames; each call can use its own
# SOCKS username so IsolateSOCKSAuth gives it a separate circuit.

from __future__ import annotations

import http.client
import json
import secrets
import socket
import ssl
import struct
from urllib.parse import urlsplit


class SocksError(OSError):
    pass


_SOCKS_ERRORS = {
    1: "general SOCKS server failure", 2: "connection not allowed by ruleset",
    3: "network unreachable", 4: "host unreachable", 5: "connection refused",
    6: "TTL expired", 7: "command not supported", 8: "address type not supported",
}


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SocksError("SOCKS proxy closed the connection")
        buf += chunk
    return buf


def socks5_connect(proxy, host, port, timeout=30, isolation=None):
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        user = (isolation or secrets.token_hex(8)).encode()[:255]
        pw = b"oanon"
        sock.sendall(b"\x05\x01\x02")                       # user/pass auth
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method != 2:
            raise SocksError("SOCKS5 proxy refused username/password auth")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
        if _recv_exact(sock, 2)[1] != 0:
            raise SocksError("SOCKS5 authentication failed")
        hb = host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port))
        ver, rep, _, atyp = _recv_exact(sock, 4)
        if rep != 0:
            raise SocksError(_SOCKS_ERRORS.get(rep, f"SOCKS error {rep}"))
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)
        elif atyp == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        return sock
    except BaseException:
        sock.close()
        raise


class _SocksHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, proxy, isolation, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._proxy, self._isolation = proxy, isolation

    def connect(self):
        raw = socks5_connect(self._proxy, self.host, self.port, self.timeout, self._isolation)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _SocksHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, proxy, isolation, timeout):
        super().__init__(host, port, timeout=timeout)
        self._proxy, self._isolation = proxy, isolation

    def connect(self):
        self.sock = socks5_connect(self._proxy, self.host, self.port, self.timeout, self._isolation)


def get(url, proxy=None, timeout=30, isolation=None, limit=2_000_000):
    # GET url; through SOCKS5h if proxy = (host, port). Returns (status, bytes).
    u = urlsplit(url)
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if proxy:
        cls = _SocksHTTPS if https else _SocksHTTP
        conn = cls(u.hostname, port, proxy, isolation, timeout)
    elif https:
        conn = http.client.HTTPSConnection(u.hostname, port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
            "Accept": "application/json, */*",
            "Connection": "close",
        })
        resp = conn.getresponse()
        return resp.status, resp.read(limit)
    finally:
        conn.close()


def get_json(url, proxy=None, timeout=30, isolation=None):
    status, body = get(url, proxy, timeout, isolation)
    if status != 200:
        raise OSError(f"HTTP {status} from {urlsplit(url).hostname}")
    return json.loads(body.decode("utf-8", "replace"))
