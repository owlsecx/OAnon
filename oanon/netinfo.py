# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/netinfo.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Read-only network facts: interfaces, MAC addresses, hostname, resolvers.

from __future__ import annotations

import errno
import os
import re
import secrets
import socket
import string
import subprocess
from pathlib import Path

_SYS_NET = Path("/sys/class/net")
_VIRTUAL_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "vnet", "tun", "tap", "wg", "tailscale")


def interfaces(physical_only: bool = True) -> list:
    try:
        names = sorted(os.listdir(_SYS_NET))
    except OSError:
        return []
    out = []
    for n in names:
        if physical_only and (n.startswith(_VIRTUAL_PREFIXES) or not (_SYS_NET / n / "device").exists()):
            continue
        out.append(n)
    return out


def default_iface():
    # Interface of the IPv4 default route (prefers it as the MAC target).
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 2 and f[1] == "00000000":
                return f[0]
    except OSError:
        pass
    phys = interfaces()
    return phys[0] if phys else None


def current_mac(iface: str):
    try:
        return (_SYS_NET / iface / "address").read_text().strip()
    except OSError:
        return None


def permanent_mac(iface: str):
    for cmd in (["/usr/sbin/ethtool", "-P", iface], ["ethtool", "-P", iface]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", out, re.I)
            if m and m.group(1) != "00:00:00:00:00:00":
                return m.group(1).lower()
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def iface_state(iface: str) -> str:
    try:
        return (_SYS_NET / iface / "operstate").read_text().strip()
    except OSError:
        return "unknown"


def hostname() -> str:
    return socket.gethostname()


def random_hostname() -> str:
    # Generic Windows-style name (DESKTOP-XXXXXXX) that blends into LANs.
    alphabet = string.ascii_uppercase + string.digits
    return "DESKTOP-" + "".join(secrets.choice(alphabet) for _ in range(7))


def nameservers() -> list:
    out = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                out.append(parts[1])
    except OSError:
        pass
    return out


def has_ipv6_route() -> bool:
    try:
        for line in Path("/proc/net/ipv6_route").read_text().splitlines():
            f = line.split()
            if f and f[0] == "0" * 32 and f[1] == "00" and f[-1] != "lo":
                return True
    except OSError:
        pass
    return False


# ── kill-switch probe (no root needed) ───────────────────────
KILLSWITCH_PROBE = ("192.0.2.1", 9)     # TEST-NET-1: never routed on the Internet


def kill_switch_enforced():
    # True if the nft kill switch is loaded now, False if not, None if it can't be told (no route, nothing can leak).
    # The ruleset rejects non-Tor, non-DNS UDP in OUTPUT, so send() fails with EPERM; without it the datagram goes out.
    # With no route the kernel answers ENETUNREACH before the firewall is consulted.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(KILLSWITCH_PROBE)
            s.send(b"\x00")
        except OSError as e:
            if e.errno == errno.EPERM:
                return True
            if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                return None
            return False
    return False


# Public, value-free markers (one empty file per spoofed interface) on tmpfs:
# a MAC change never survives a reboot, so neither does its marker. The real
# original values stay root-only in /var/lib/oanon (0700).
IDENTITY_MARK_DIR = Path("/run/oanon-identity")


def _hosts_marked_name():
    try:
        for line in Path("/etc/hosts").read_text().splitlines():
            if line.rstrip().endswith("# oanon"):
                parts = line.split()
                if len(parts) > 1:
                    return parts[1]
    except OSError:
        pass
    return None


def leftover_identity() -> list:
    # Identity OAnon randomised that is still in effect: hostname equals the name OAnon wrote to /etc/hosts,
    # MACs only on marked interfaces whose MAC still differs from the hardware one.
    out = []
    marked, cur = _hosts_marked_name(), hostname()
    if marked and marked == cur:
        out.append(f"hostname is randomised by OAnon ('{cur}')")
    try:
        marks = sorted(IDENTITY_MARK_DIR.glob("mac_*"))
    except OSError:
        marks = []
    for f in marks:
        iface = f.name[4:]
        now, hw = current_mac(iface), permanent_mac(iface)
        if now and hw and now != hw:
            out.append(f"MAC of {iface} is randomised by OAnon ({now}, hardware {hw})")
    return out
