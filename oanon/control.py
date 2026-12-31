# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/control.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Tor control-protocol client. Parses every reply (250 / 5xx), handles multi-line
# and data replies, and runs async 650 events (BW, STATUS_CLIENT, CIRC) from a reader thread.

from __future__ import annotations

import queue
import socket
import threading


class ControlError(Exception):
    pass


def quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class ControlClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 9151, timeout: float = 10.0):
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None
        self._rfile = None
        self._replies: "queue.Queue" = queue.Queue()
        self._cmd_lock = threading.Lock()
        self._reader = None
        self._closed = threading.Event()
        self.on_event = None          # callable(event_type: str, lines: list[str])
        self.on_close = None          # callable()

    # ── connection ───────────────────────────────────────────
    def connect(self) -> "ControlClient":
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._sock.settimeout(None)
        self._rfile = self._sock.makefile("rb")
        self._closed.clear()
        self._reader = threading.Thread(target=self._read_loop, name="tor-control", daemon=True)
        self._reader.start()
        return self

    @property
    def alive(self) -> bool:
        return self._sock is not None and not self._closed.is_set()

    def close(self) -> None:
        if self._sock is None:
            return
        try:
            self._sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._closed.set()

    # ── reader thread ────────────────────────────────────────
    def _readline(self):
        raw = self._rfile.readline()
        if not raw:
            raise EOFError
        return raw.decode("utf-8", "replace").rstrip("\r\n")

    def _read_reply(self, first: str) -> list:
        # Read one complete reply starting at first; return [(code, text)].
        lines, line = [], first
        while True:
            if len(line) < 4:
                raise ControlError(f"malformed control line: {line!r}")
            code, sep, text = line[:3], line[3], line[4:]
            if sep == "+":                       # data block until "."
                data = [text]
                while True:
                    d = self._readline()
                    if d == ".":
                        break
                    data.append(d[1:] if d.startswith("..") else d)
                lines.append((code, "\n".join(data)))
            else:
                lines.append((code, text))
            if sep == " ":
                return lines
            line = self._readline()

    def _read_loop(self):
        try:
            while True:
                reply = self._read_reply(self._readline())
                if reply[0][0] == "650":
                    cb = self.on_event
                    if cb:
                        texts = [t for _, t in reply]
                        etype = texts[0].split(" ", 1)[0]
                        try:
                            cb(etype, texts)
                        except Exception:
                            pass
                else:
                    self._replies.put(reply)
        except (EOFError, OSError, ValueError, ControlError):
            pass
        finally:
            self._closed.set()
            self._replies.put(None)
            cb = self.on_close
            if cb:
                try:
                    cb()
                except Exception:
                    pass

    # ── commands ─────────────────────────────────────────────
    def command(self, cmd: str, timeout: float = None) -> list:
        if "\n" in cmd or "\r" in cmd:
            raise ControlError("newline in control command")
        with self._cmd_lock:
            if not self.alive:
                raise ControlError("control connection is closed")
            self._sock.sendall(cmd.encode("utf-8") + b"\r\n")
            try:
                reply = self._replies.get(timeout=timeout or self.timeout)
            except queue.Empty:
                raise ControlError(f"timeout waiting for reply to {cmd.split(' ', 1)[0]}")
        if reply is None:
            raise ControlError("control connection closed")
        code = reply[-1][0]
        if not code.startswith("2"):
            raise ControlError(f"{code} {reply[-1][1]}")
        return reply

    def authenticate(self, cookie_file: str = None, password: str = None) -> None:
        if password is not None:
            self.command(f"AUTHENTICATE {quote(password)}")
        elif cookie_file:
            with open(cookie_file, "rb") as fh:
                cookie = fh.read(64)
            if len(cookie) != 32:
                raise ControlError("control cookie has wrong length")
            self.command(f"AUTHENTICATE {cookie.hex()}")
        else:
            self.command("AUTHENTICATE")

    def getinfo(self, *keys: str) -> dict:
        reply = self.command("GETINFO " + " ".join(keys))
        out = {}
        for _, text in reply:
            if "=" in text:
                k, v = text.split("=", 1)
                out[k] = v.lstrip("\n") if "\n" in v else v
        return out

    def signal(self, name: str) -> None:
        self.command(f"SIGNAL {name}")

    def set_events(self, events) -> None:
        self.command("SETEVENTS " + " ".join(events))

    def getconf(self, *keys: str) -> dict:
        # {key: [values]} — empty list when the option is unset.
        out = {k: [] for k in keys}
        for _, text in self.command("GETCONF " + " ".join(keys)):
            k, sep, v = text.partition("=")
            if k in out and sep:
                out[k].append(v)
        return out

    def setconf(self, **kv) -> None:
        parts = []
        for k, v in kv.items():
            parts.append(k if v in (None, "") else f"{k}={quote(str(v))}")
        self.command("SETCONF " + " ".join(parts))

    def resetconf(self, *keys: str) -> None:
        self.command("RESETCONF " + " ".join(keys))

    def take_ownership(self) -> None:
        self.command("TAKEOWNERSHIP")
        self.resetconf("__OwningControllerProcess")


def parse_kv(text: str) -> dict:
    # Parse `KEY=VAL KEY="quoted val"` fragments (bootstrap-phase, events).
    out, i, n = {}, 0, len(text)
    while i < n:
        while i < n and text[i] == " ":
            i += 1
        j = i
        while j < n and text[j] not in "= ":
            j += 1
        if j >= n or text[j] != "=":
            i = j + 1
            continue
        key, j = text[i:j], j + 1
        if j < n and text[j] == '"':
            j += 1
            buf = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(text[j])
                j += 1
            out[key] = "".join(buf)
            i = j + 1
        else:
            k = j
            while k < n and text[k] != " ":
                k += 1
            out[key] = text[j:k]
            i = k
    return out
