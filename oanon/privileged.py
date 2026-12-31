# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/privileged.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Root-side operations: system-wide Tor + nftables kill switch, MAC / hostname randomisation, installs.
# Nothing here runs a user-writable script as root: each action is a script built in memory from
# validated values and run via pkexec /bin/sh -c (or sudo / direct as root), one prompt per action.

from __future__ import annotations

import os
import pwd
import re
import secrets
import shlex
import shutil
import subprocess
import sys

from .paths import SYSTEM_ACTIVE_MARKER, SYSTEM_RUN_DIR, SYSTEM_STATE_DIR
from .torrc import VIRTUAL_NET

NFT_TABLE = "oanon"
TOR_USER_CANDIDATES = ("debian-tor", "_tor", "tor", "toranon")
LAN_NETS = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }"
SYSTEM_TORRC = SYSTEM_RUN_DIR / "torrc"
SYSTEM_TOR_DIR = SYSTEM_RUN_DIR / "tor"
SYSTEM_PID_FILE = SYSTEM_TOR_DIR / "tor.pid"

_IFACE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,15}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class PrivError(RuntimeError):
    pass


# ── binaries ─────────────────────────────────────────────────
def find_bin(name: str):
    return shutil.which(name) or shutil.which(name, path="/usr/sbin:/sbin:/usr/bin:/bin:/usr/local/sbin")


def tor_user():
    for name in TOR_USER_CANDIDATES:
        try:
            pw = pwd.getpwnam(name)
            return name, pw.pw_uid
        except KeyError:
            continue
    return None, None


def system_mode_requirements() -> list:
    # Human-readable list of what is missing for system-wide mode.
    missing = []
    if not find_bin("tor"):
        missing.append("tor (apt install tor)")
    if not find_bin("nft"):
        missing.append("nft (apt install nftables)")
    if not find_bin("ip"):
        missing.append("ip (apt install iproute2)")
    if tor_user()[0] is None:
        missing.append("a dedicated tor system user (installed with the 'tor' package)")
    return missing


# ── runner ───────────────────────────────────────────────────
def privilege_method() -> str:
    if os.geteuid() == 0:
        return "root"
    gui = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    tty = sys.stdin is not None and sys.stdin.isatty()
    if find_bin("pkexec") and (gui or tty):
        return "pkexec"
    if find_bin("sudo") and tty:
        return "sudo"
    return "none"


def run_privileged(script: str, timeout: int = 900):
    # Run script as root. Returns (rc, combined output).
    method = privilege_method()
    if method == "root":
        argv = ["/bin/sh", "-c", script]
    elif method == "pkexec":
        argv = [find_bin("pkexec"), "/bin/sh", "-c", script]
    elif method == "sudo":
        argv = [find_bin("sudo"), "/bin/sh", "-c", script]
    else:
        raise PrivError("root access needed but neither pkexec (with a desktop session) "
                        "nor sudo (in a terminal) is available")
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PrivError("privileged operation timed out")
    out = (p.stdout or "").strip()
    if method == "pkexec" and p.returncode in (126, 127) and "OANON_BEGIN" not in out:
        raise PrivError("authentication was cancelled or not authorised")
    out = out.replace("OANON_BEGIN", "").strip()
    return p.returncode, out


def _heredoc(path, content: str) -> str:
    tag = "OANON_EOF_" + secrets.token_hex(6)
    if any(line.strip() == tag for line in content.splitlines()):
        raise PrivError("heredoc collision")
    return f"cat > {shlex.quote(str(path))} <<'{tag}'\n{content.rstrip()}\n{tag}\n"


def _prelude() -> str:
    return ("set -u\numask 022\necho OANON_BEGIN\n"
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"
            f"RUN={shlex.quote(str(SYSTEM_RUN_DIR))}\nSTATE={shlex.quote(str(SYSTEM_STATE_DIR))}\n")


# The pid file lives in the tor user's own directory, so root must not trust
# it blindly: only signal a live process named "tor" running as that user.
_KILL_TOR_FN = """
kill_tor() {
  # Find OAnon's tor without trusting any file: a process named "tor", run by
  # the tor user, started with OAnon's own torrc. The distribution's tor
  # service (-f /etc/tor/torrc) is never touched.
  TUID=$(id -u "$TU" 2>/dev/null) || return 0
  for d in /proc/[0-9]*; do
    P=${d#/proc/}
    [ "$(cat $d/comm 2>/dev/null)" = tor ] || continue
    [ "$(stat -c %u $d 2>/dev/null)" = "$TUID" ] || continue
    tr '\\0' ' ' < $d/cmdline 2>/dev/null | grep -q -- "-f $RUN/torrc" || continue
    kill -TERM "$P" 2>/dev/null || continue
    i=0; while kill -0 "$P" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    kill -0 "$P" 2>/dev/null && kill -KILL "$P" 2>/dev/null
    echo "system-wide tor: stopped (pid $P)"
  done
}
"""


# ── nftables ruleset ─────────────────────────────────────────
def build_ruleset(cfg, tor_uid: int) -> str:
    # Transparent proxy + kill switch, one atomic nft -f.
    # Only Tor's uid reaches the network. IPv4 DNS goes to DNSPort, other IPv4 TCP to TransPort, .onion maps into VIRTUAL_NET.
    # Everything else (UDP, ICMP, IPv6, forwarded container / VM traffic) is rejected. DHCPv4 stays open for lease renewal.
    uid = int(tor_uid)
    nat = [
        "    type nat hook output priority -100; policy accept;",
        f"    meta skuid {uid} return",
        f"    meta nfproto ipv4 udp dport 53 redirect to :{cfg.dns_port}",
        f"    ip daddr {VIRTUAL_NET} meta l4proto tcp redirect to :{cfg.trans_port}",
        "    ip daddr 127.0.0.0/8 return",
    ]
    filt = [
        "    type filter hook output priority 0; policy drop;",
        '    oifname "lo" accept',
        # NAT-redirected packets still carry their original oif at this hook,
        # so accept by (new) loopback destination; 127/8 never leaves the host.
        "    ip daddr 127.0.0.0/8 accept",
        f"    meta skuid {uid} accept",
        "    udp sport 68 udp dport 67 accept",
    ]
    if cfg.allow_lan:
        nat.append(f"    ip daddr {LAN_NETS} return")
        filt.append(f"    ip daddr {LAN_NETS} accept")
    nat.append(f"    meta nfproto ipv4 meta l4proto tcp redirect to :{cfg.trans_port}")
    filt.append("    counter reject with icmpx type admin-prohibited")

    out = [f"table inet {NFT_TABLE} {{}}", f"delete table inet {NFT_TABLE}",
           f"table inet {NFT_TABLE} {{",
           "  chain nat_out {", *nat, "  }",
           "  chain filter_out {", *filt, "  }"]
    if cfg.block_forward:
        out += ["  chain filter_fwd {",
                "    type filter hook forward priority 0; policy drop;",
                "  }"]
    out.append("}")
    return "\n".join(out) + "\n"


# ── identity helpers ─────────────────────────────────────────
def random_mac() -> str:
    # Random locally-administered unicast MAC (what modern OSes randomise to).
    b = bytearray(secrets.token_bytes(6))
    b[0] = (b[0] & 0b11111100) | 0b00000010
    return ":".join(f"{x:02x}" for x in b)


def _check_iface(iface: str) -> str:
    if not iface or not _IFACE_RE.match(iface) or not os.path.isdir(f"/sys/class/net/{iface}"):
        raise PrivError(f"no such network interface: {iface!r}")
    return iface


def _check_hostname(name: str) -> str:
    if not _HOST_RE.match(name or ""):
        raise PrivError(f"invalid hostname: {name!r}")
    return name


def _mac_block(iface: str, mac: str) -> str:
    iface = _check_iface(iface)
    if not _MAC_RE.match(mac):
        raise PrivError(f"invalid MAC: {mac!r}")
    q = shlex.quote(iface)
    return f"""
mkdir -p "$STATE"; chmod 700 "$STATE"
mkdir -p /run/oanon-identity; chmod 755 /run/oanon-identity; : > /run/oanon-identity/mac_{iface}
DID_MAC=1
[ -s "$STATE/mac_{iface}" ] || cat /sys/class/net/{q}/address > "$STATE/mac_{iface}"
ip link set dev {q} down
if ip link set dev {q} address {mac}; then echo "MAC {iface} -> {mac}"; else echo "MAC change failed on {iface}"; fi
ip link set dev {q} up
"""


def _mac_restore_block(iface=None) -> str:
    glob = f'"$STATE"/mac_{iface}' if iface else '"$STATE"/mac_*'
    return f"""
for f in {glob}; do
  [ -f "$f" ] || continue
  IF=${{f##*/mac_}}; M=$(cat "$f")
  case "$IF" in ''|*[!A-Za-z0-9_.@-]*) continue;; esac
  case "$M" in [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) ;; *) continue;; esac
  [ -d "/sys/class/net/$IF" ] || {{ rm -f "$f"; continue; }}
  ip link set dev "$IF" down; ip link set dev "$IF" address "$M"; ip link set dev "$IF" up
  echo "MAC $IF restored -> $M"; rm -f "$f" "/run/oanon-identity/mac_$IF"
done
"""


def _hostname_block(new: str) -> str:
    new = _check_hostname(new)
    return f"""
mkdir -p "$STATE"; chmod 700 "$STATE"
DID_HOST=1
[ -s "$STATE/orig_hostname" ] || {{ cat /etc/hostname 2>/dev/null || hostname; }} | head -n1 > "$STATE/orig_hostname"
hostnamectl hostname {new} 2>/dev/null || hostnamectl set-hostname {new} 2>/dev/null || {{ echo {new} > /etc/hostname; hostname {new}; }}
grep -v '# oanon$' /etc/hosts > "$STATE/hosts.tmp"; cat "$STATE/hosts.tmp" > /etc/hosts; rm -f "$STATE/hosts.tmp"
echo "127.0.1.1 {new} # oanon" >> /etc/hosts
echo "hostname -> {new}"
"""


def _hostname_restore_block() -> str:
    return """
if [ -s "$STATE/orig_hostname" ]; then
  O=$(head -n1 "$STATE/orig_hostname")
  case "$O" in ''|*[!A-Za-z0-9.-]*) echo "stored hostname invalid, not restoring";;
  *) hostnamectl hostname "$O" 2>/dev/null || hostnamectl set-hostname "$O" 2>/dev/null || { echo "$O" > /etc/hostname; hostname "$O"; }
     grep -v '# oanon$' /etc/hosts > "$STATE/hosts.tmp"; cat "$STATE/hosts.tmp" > /etc/hosts; rm -f "$STATE/hosts.tmp"
     echo "hostname restored -> $O"; rm -f "$STATE/orig_hostname";;
  esac
fi
"""


# ── public operations ────────────────────────────────────────
def enable_system_mode(cfg, torrc_text: str, *, owner_uid: int, mac_iface: str = "",
                       new_hostname: str = ""):
    tor = find_bin("tor")
    nft = find_bin("nft")
    user, uid = tor_user()
    missing = system_mode_requirements()
    if missing:
        raise PrivError("missing: " + "; ".join(missing))
    rules = build_ruleset(cfg, uid)
    s = _prelude()
    s += f"TOR={shlex.quote(tor)}\nNFT={shlex.quote(nft)}\nTU={shlex.quote(user)}\n"
    # A failed enable must leave the machine exactly as it was: no rules, no
    # marker, and the MAC / hostname this run changed put back.
    s += "DID_MAC=0\nDID_HOST=0\n" + _KILL_TOR_FN
    s += "restore_mac() {\n" + _mac_restore_block(_check_iface(mac_iface) if mac_iface else None) + "}\n"
    s += "restore_host() {\n" + _hostname_restore_block() + "}\n"
    s += """
fail() {
  "$NFT" delete table inet oanon 2>/dev/null; rm -f "$RUN/active"
  [ "$DID_MAC" = 1 ] && restore_mac
  [ "$DID_HOST" = 1 ] && restore_host
  echo "ERROR: $*"; exit 3
}
# Never re-run over an active instance: that would stop the running Tor and
# drop protection if anything below failed.
if [ -e "$RUN/active" ]; then echo "ERROR: system-wide mode is already active — disable it first"; exit 4; fi
install -d -m 0755 "$RUN" || fail "cannot create $RUN"
kill_tor
install -d -m 0700 -o "$TU" -g "$TU" "$RUN/tor" || fail "cannot create tor data dir"
"""
    s += _heredoc(SYSTEM_TORRC, torrc_text)
    s += 'chmod 0644 "$RUN/torrc"\n'
    s += '"$TOR" --verify-config -f "$RUN/torrc" >/dev/null 2>&1 || { "$TOR" --verify-config -f "$RUN/torrc" 2>&1 | tail -5; fail "torrc rejected"; }\n'
    if mac_iface:
        s += _mac_block(mac_iface, random_mac())
    if new_hostname:
        s += _hostname_block(new_hostname)
    s += _heredoc(SYSTEM_RUN_DIR / "rules.nft", rules)
    s += '"$NFT" -f "$RUN/rules.nft" || fail "nftables rules rejected"\necho "kill switch: ON"\n'
    s += '"$TOR" -f "$RUN/torrc" --RunAsDaemon 1 >/dev/null 2>&1 || fail "tor failed to start"\n'
    s += f'echo {int(owner_uid)} > "$RUN/owner"\ndate +%s > {shlex.quote(str(SYSTEM_ACTIVE_MARKER))}\n'
    s += 'echo "system-wide tor: started"\n'
    rc, out = run_privileged(s)
    if rc != 0:
        raise PrivError(out or f"enable failed (rc={rc})")
    return out


def disable_system_mode(restore_identity: bool = True):
    nft = find_bin("nft") or "nft"
    tu = tor_user()[0] or "debian-tor"
    s = _prelude() + f"NFT={shlex.quote(nft)}\nTU={shlex.quote(tu)}\n" + _KILL_TOR_FN
    s += """
"$NFT" delete table inet oanon 2>/dev/null && echo "kill switch: OFF (network restored)"
kill_tor
"""
    if restore_identity:
        s += _mac_restore_block() + _hostname_restore_block()
    s += 'rm -rf "$RUN"\nexit 0\n'
    rc, out = run_privileged(s)
    if rc != 0:
        raise PrivError(out or f"disable failed (rc={rc})")
    return out


def spoof_mac(iface: str, mac: str = ""):
    mac = (mac or random_mac()).lower()
    rc, out = run_privileged(_prelude() + _mac_block(iface, mac))
    if rc != 0:
        raise PrivError(out or "MAC change failed")
    return out


def restore_mac(iface: str = ""):
    block = _mac_restore_block(_check_iface(iface) if iface else None)
    rc, out = run_privileged(_prelude() + block + 'echo "done"\n')
    if rc != 0:
        raise PrivError(out or "MAC restore failed")
    return out


def spoof_hostname(new: str = ""):
    from .netinfo import random_hostname
    rc, out = run_privileged(_prelude() + _hostname_block(new or random_hostname()))
    if rc != 0:
        raise PrivError(out or "hostname change failed")
    return out


def restore_hostname():
    rc, out = run_privileged(_prelude() + _hostname_restore_block() + 'echo "done"\n')
    if rc != 0:
        raise PrivError(out or "hostname restore failed")
    return out


INSTALL_PACKAGES = ("tor", "obfs4proxy", "snowflake-client", "nftables", "firefox-esr")


def missing_packages() -> list:
    checks = {"tor": "tor", "obfs4proxy": "obfs4proxy", "snowflake-client": "snowflake-client",
              "nftables": "nft", "firefox-esr": None}
    out = []
    for pkg, binary in checks.items():
        if pkg == "firefox-esr":
            if not (find_bin("firefox-esr") or find_bin("firefox")):
                out.append(pkg)
        elif not find_bin(binary):
            out.append(pkg)
    return out


def install_packages(packages) -> str:
    pk = [p for p in packages if p in INSTALL_PACKAGES]
    if not pk:
        return "nothing to install"
    s = _prelude() + "export DEBIAN_FRONTEND=noninteractive\napt-get update -qq || echo 'apt-get update failed'\n"
    for p in pk:
        s += f'apt-get install -y -qq {p} >/dev/null 2>&1 && echo "installed {p}" || echo "FAILED {p}"\n'
    rc, out = run_privileged(s, timeout=1800)
    return out
