# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/geo.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Exit-IP lookup, only through Tor and only over HTTPS.
# Country comes from Tor's own GeoIP via the control port; city / ISP from HTTPS APIs on an isolated circuit.

from __future__ import annotations

from .socks_http import get_json

CHECK_TOR_URL = "https://check.torproject.org/api/ip"


def check_tor(socks_port: int, timeout: int = 25, proxy_host: str = "127.0.0.1", isolation=None):
    # Return (is_tor, ip) as seen by check.torproject.org through SOCKS.
    d = get_json(CHECK_TOR_URL, proxy=(proxy_host, socks_port), timeout=timeout, isolation=isolation)
    return bool(d.get("IsTor")), d.get("IP")


def check_tor_direct(timeout: int = 15):
    # Same check WITHOUT a proxy (system-wide mode: must still say IsTor).
    d = get_json(CHECK_TOR_URL, proxy=None, timeout=timeout)
    return bool(d.get("IsTor")), d.get("IP")


def geo_details(ip: str, socks_port: int, timeout: int = 20, isolation=None):
    # (country, city, isp) for ip, looked up through Tor. Nones on failure.
    proxy = ("127.0.0.1", socks_port)
    try:
        d = get_json(f"https://ipwho.is/{ip}", proxy=proxy, timeout=timeout, isolation=isolation)
        if d.get("success"):
            conn = d.get("connection") or {}
            return d.get("country"), d.get("city"), conn.get("isp") or conn.get("org")
    except Exception:
        pass
    try:
        d = get_json(f"https://ipinfo.io/{ip}/json", proxy=proxy, timeout=timeout, isolation=isolation)
        if d.get("ip"):
            org = d.get("org") or ""
            isp = org.split(" ", 1)[1] if org.startswith("AS") and " " in org else (org or None)
            return None, d.get("city"), isp
    except Exception:
        pass
    try:
        d = get_json(f"https://freeipapi.com/api/json/{ip}", proxy=proxy, timeout=timeout, isolation=isolation)
        return d.get("countryName"), d.get("cityName"), None
    except Exception:
        pass
    return None, None, None
