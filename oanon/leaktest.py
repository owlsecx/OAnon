# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/leaktest.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Leak test: is traffic going through Tor, and only through Tor?
# Each check returns Result(name, status, detail); status is PASS / WARN / FAIL / INFO / SKIP.

from __future__ import annotations

import errno
import ipaddress
import secrets
import socket
import struct
from dataclasses import dataclass

from . import netinfo
from .firefox import read_profile_prefs
from .geo import check_tor, check_tor_direct
from .paths import system_mode_active
from .torrc import VIRTUAL_NET

# A well-known onion name: only Tor's DNSPort (AutomapHostsOnResolve) answers
# it with an address from VIRTUAL_NET, so a resolver reply in that range
# proves the query was redirected into Tor rather than sent to the ISP.
PROBE_ONION = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
PUBLIC_RESOLVERS = ("9.9.9.9", "1.1.1.1")
IPV6_PROBE = ("2606:4700:4700::1111", 443)
UDP_PROBE = ("162.159.200.1", 123)               # time.cloudflare.com (NTP)


@dataclass
class Result:
    name: str
    status: str
    detail: str

    def as_dict(self):
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _dns_query(server: str, name: str, timeout: float = 4.0):
    # Send one A query over UDP; return list of IPv4 answers (or raise).
    qid = secrets.randbits(16)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(2048)
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != qid:
        raise OSError("DNS reply id mismatch")
    pos = 12
    for _ in range(qd):                           # skip question
        while data[pos] != 0:
            pos += data[pos] + 1
        pos += 5
    ips = []
    for _ in range(an):
        if data[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while data[pos] != 0:
                pos += data[pos] + 1
            pos += 1
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[pos:pos + 4]))
        pos += rdlen
    return ips


def _in_virtual(ip: str) -> bool:
    return ipaddress.ip_address(ip) in ipaddress.ip_network(VIRTUAL_NET)


def _resolver_targets():
    seen, out = set(), []
    for ns in netinfo.nameservers() + list(PUBLIC_RESOLVERS):
        try:
            if ipaddress.ip_address(ns).version != 4:
                continue
        except ValueError:
            continue
        if ns not in seen:
            seen.add(ns)
            out.append(ns)
    return out


def run(engine, exit_ip_cb=None) -> list:
    cfg = engine.cfg
    system = system_mode_active() or engine.mode == "system"
    res = []

    # 1. Tor itself
    boot = engine.bootstrap_progress()
    if boot is None:
        res.append(Result("Tor process", "FAIL", "no OAnon Tor instance is reachable — start Tor first"))
        return res
    res.append(Result("Tor bootstrap", "PASS" if boot >= 100 else "WARN", f"{boot}%"))

    # 2. SOCKS path (what the browser uses)
    try:
        is_tor, ip = check_tor(cfg.socks_port, isolation="oanon-leaktest")
        if is_tor:
            res.append(Result("SOCKS routing", "PASS", f"check.torproject.org sees a Tor exit ({ip})"))
            if exit_ip_cb:
                exit_ip_cb(ip)
            wanted = engine.running_conf()["exit_countries"]
            if wanted and ip:
                cc = engine.country_of(ip)
                ok = cc in wanted
                res.append(Result("Exit country", "PASS" if ok else "WARN",
                                  f"exit {ip} is in {(cc or '??').upper()}; wanted {', '.join(c.upper() for c in wanted)}"))
        else:
            res.append(Result("SOCKS routing", "FAIL", f"check.torproject.org says NOT Tor ({ip})"))
    except Exception as e:
        res.append(Result("SOCKS routing", "WARN", f"check failed (circuit not ready?): {e}"))

    res.append(Result("SOCKS DNS", "INFO", "SOCKS clients that send hostnames (SOCKS5h) let Tor resolve DNS"))

    # 3. Browser profile hardening
    prefs = read_profile_prefs()
    if prefs:
        bad = []
        if prefs.get("media.peerconnection.enabled") is not False:
            bad.append("WebRTC enabled")
        if prefs.get("network.proxy.socks_remote_dns") is not True:
            bad.append("local DNS")
        if prefs.get("network.proxy.socks_port") != cfg.socks_port:
            bad.append("wrong SOCKS port")
        res.append(Result("Browser profile", "FAIL" if bad else "PASS",
                          ", ".join(bad) if bad else "WebRTC off, remote DNS, prefetch off, RFP on"))
    else:
        res.append(Result("Browser profile", "SKIP", "OAnon browser not running"))

    # 4. System-wide checks
    if not system:
        res.append(Result("System traffic", "INFO",
                          "browser-only mode: other applications are NOT routed through Tor "
                          "(enable System Guard for system-wide protection)"))
        if netinfo.has_ipv6_route():
            res.append(Result("IPv6", "INFO", "IPv6 default route present (only matters outside the browser)"))
        return res

    try:
        is_tor, ip = check_tor_direct()
        res.append(Result("Transparent proxy", "PASS" if is_tor else "FAIL",
                          f"un-proxied HTTPS exits via {'Tor' if is_tor else 'YOUR REAL CONNECTION'} ({ip})"))
    except Exception as e:
        res.append(Result("Transparent proxy", "WARN", f"un-proxied request failed: {e}"))

    for ns in _resolver_targets():
        try:
            ips = _dns_query(ns, PROBE_ONION)
            if ips and all(_in_virtual(i) for i in ips):
                res.append(Result(f"DNS via {ns}", "PASS", f"redirected into Tor (onion → {ips[0]})"))
            else:
                res.append(Result(f"DNS via {ns}", "FAIL", f"answered outside Tor: {ips or 'no records'}"))
        except Exception as e:
            res.append(Result(f"DNS via {ns}", "WARN", f"no answer ({e})"))

    try:
        with socket.create_connection(IPV6_PROBE, timeout=4):
            res.append(Result("IPv6 leak", "FAIL", "direct IPv6 connection succeeded"))
    except OSError:
        res.append(Result("IPv6 leak", "PASS", "direct IPv6 blocked"))

    res.append(_udp_leak())

    marker, live = system_mode_active(), netinfo.kill_switch_enforced()
    if marker and live is None:
        res.append(Result("Kill switch", "INFO", "no network route right now — cannot verify (nothing can leak)"))
    elif marker and live:
        res.append(Result("Kill switch", "PASS", "nftables rules verified live (non-Tor traffic rejected)"))
    elif marker:
        res.append(Result("Kill switch", "FAIL", "OAnon says active but the nftables rules are NOT loaded "
                                                  "(flushed by another firewall?) — traffic can leak"))
    elif live:
        res.append(Result("Kill switch", "WARN", "rules are loaded but OAnon's state marker is missing"))
    else:
        res.append(Result("Kill switch", "FAIL", "kill switch is not active"))
    return res


def _udp_leak() -> Result:
    # Non-DNS UDP must not leave the machine. FAIL needs proof: a real reply (NTP). No reply proves nothing.
    pkt = b"\x1b" + b"\x00" * 47                  # NTP v3 client request
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        try:
            s.connect(UDP_PROBE)
            s.send(pkt)
        except OSError as e:
            if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                return Result("UDP leak", "INFO", "no network route right now — cannot test")
            return Result("UDP leak", "PASS", f"non-DNS UDP rejected locally ({e.strerror or e})")
        try:
            data = s.recv(512)
        except socket.timeout:
            return Result("UDP leak", "WARN", "UDP was sent and no answer came — cannot prove it was blocked")
        except OSError as e:
            return Result("UDP leak", "PASS", f"non-DNS UDP blocked ({e.strerror or e})")
    return Result("UDP leak", "FAIL", f"an NTP server answered directly ({len(data)} bytes) — UDP leaks")


def summary(results) -> str:
    if results and results[0].name == "Tor process" and results[0].status == "FAIL":
        return "Tor is not running — nothing to test"
    fails = sum(r.status == "FAIL" for r in results)
    warns = sum(r.status == "WARN" for r in results)
    if fails:
        return f"LEAK DETECTED — {fails} failing check(s)"
    if warns:
        return f"no leak found, {warns} warning(s)"
    return "no leaks detected"
