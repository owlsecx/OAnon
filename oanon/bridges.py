# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/bridges.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Bridges: parse / validate lines, built-in lists, transport binaries.
# Built-ins are Tor Browser's public defaults. The Moat fetch goes over the clearnet,
# so it only runs on request.

from __future__ import annotations

import json
import re
import shutil
import time
import urllib.request

from . import paths

MOAT_BUILTIN_URL = "https://bridges.torproject.org/moat/circumvention/builtin"

# Snapshot of the Moat built-in list (fetched 2026-12-11).
BUILTIN_SNAPSHOT = {
    'obfs4': [
        'obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0',
        'obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0',
        'obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0',
        'obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1',
        'obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0',
        'obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1',
        'obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0',
    ],
    'snowflake': [
        'snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn',
        'snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn',
    ],
    'meek': [
        'meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN',
    ],
}

# transport name in a Bridge line -> candidate client binaries (first found wins)
TRANSPORT_CLIENTS = {
    "obfs4":     ("lyrebird", "obfs4proxy"),
    "meek_lite": ("lyrebird", "obfs4proxy"),
    "webtunnel": ("lyrebird", "webtunnel-client"),
    "snowflake": ("snowflake-client",),
}

# Debian packages that provide the transports
TRANSPORT_PACKAGES = ("obfs4proxy", "snowflake-client")

_TRANSPORT_RE = r"[a-z][a-z0-9_]{0,31}"
_ADDR_RE = r"(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]+\]):\d{1,5}"
_LINE_RE = re.compile(
    rf"^(?:(?P<transport>{_TRANSPORT_RE})\s+)?(?P<addr>{_ADDR_RE})"
    r"(?:\s+(?P<fp>[0-9A-Fa-f]{40}))?"
    r"(?P<args>(?:\s+[A-Za-z0-9_.-]+=[!-~]+)*)\s*$"
)


def parse_bridge_line(line: str) -> str:
    # Validate and normalise one bridge line, ValueError if invalid.
    # It goes into a torrc, so strict: printable ASCII, no newlines, [transport] ip:port [fingerprint] [k=v ...].
    s = str(line).strip()
    if s.lower().startswith("bridge "):
        s = s[7:].strip()
    if not s or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in s):
        raise ValueError(f"invalid characters in bridge line: {line!r}")
    s = re.sub(r"\s+", " ", s)
    m = _LINE_RE.match(s)
    if not m:
        raise ValueError(f"not a valid bridge line: {s[:80]!r}")
    port = int(m.group("addr").rsplit(":", 1)[1])
    if not 1 <= port <= 65535:
        raise ValueError(f"bad port in bridge line: {s[:80]!r}")
    return s


def transport_of(line: str) -> str:
    m = _LINE_RE.match(parse_bridge_line(line))
    return (m.group("transport") or "vanilla") if m else "vanilla"


def find_transport_client(transport: str):
    for name in TRANSPORT_CLIENTS.get(transport, ()):
        path = shutil.which(name) or shutil.which(name, path="/usr/bin:/usr/sbin:/usr/local/bin")
        if path:
            return path
    return None


def transport_status() -> dict:
    return {t: find_transport_client(t) for t in TRANSPORT_CLIENTS}


# ── built-in lists ───────────────────────────────────────────
def _load_cache():
    try:
        data = json.loads(paths.bridges_cache_file().read_text(encoding="utf-8"))
        return data.get("fetched"), data.get("bridges", {})
    except (OSError, ValueError, AttributeError):
        return None, {}


def builtin_bridges(kind: str) -> list:
    # Built-in bridges for kind (obfs4 | snowflake | meek), cache first.
    _, cached = _load_cache()
    lines = cached.get(kind) or BUILTIN_SNAPSHOT.get(kind, [])
    out = []
    for l in lines:
        try:
            out.append(parse_bridge_line(l))
        except ValueError:
            continue
    return out


def cache_info() -> str:
    fetched, cached = _load_cache()
    if not fetched:
        return "built-in snapshot (2026-12-11)"
    counts = ", ".join(f"{k} {len(v)}" for k, v in sorted(cached.items()))
    return f"fetched {fetched} ({counts})"


def fetch_builtin(timeout: int = 25) -> dict:
    # Fetch the current built-in bridge list from the Moat API (clearnet).
    req = urllib.request.Request(
        MOAT_BUILTIN_URL, data=b"", method="POST",
        headers={"Content-Type": "application/vnd.api+json", "User-Agent": "Mozilla/5.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read(1_000_000).decode("utf-8"))
    result = {}
    for kind, key in (("obfs4", "obfs4"), ("snowflake", "snowflake"), ("meek", "meek")):
        good = []
        for l in raw.get(key, []) or []:
            try:
                good.append(parse_bridge_line(l))
            except ValueError:
                continue
        if good:
            result[kind] = good
    if not result:
        raise ValueError("Moat API returned no usable bridges")
    payload = {"fetched": time.strftime("%Y-%m-%d %H:%M"), "bridges": result}
    paths.write_private(paths.bridges_cache_file(), json.dumps(payload, indent=2) + "\n")
    return result


def bridges_for(cfg) -> list:
    # Bridge lines for the configured mode (empty list = direct connection).
    mode = cfg.bridge_mode
    if mode == "none":
        return []
    if mode == "custom":
        return [parse_bridge_line(l) for l in cfg.custom_bridges]
    return builtin_bridges(mode)
