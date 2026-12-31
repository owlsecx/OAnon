# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/countries.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Country codes for exit / exclude selection (Tor GeoIP, ISO-3166).

from __future__ import annotations

import re

# Countries that host a meaningful number of Tor relays, plus common
# high-risk jurisdictions people want to exclude. Any valid 2-letter code
# is accepted by Tor; this list only drives the pickers.
COUNTRIES = {
    "ar": "Argentina", "at": "Austria", "au": "Australia", "be": "Belgium",
    "bg": "Bulgaria", "br": "Brazil", "by": "Belarus", "ca": "Canada",
    "ch": "Switzerland", "cl": "Chile", "cn": "China", "cy": "Cyprus",
    "cz": "Czechia", "de": "Germany", "dk": "Denmark", "ee": "Estonia",
    "es": "Spain", "fi": "Finland", "fr": "France", "gb": "United Kingdom",
    "gr": "Greece", "hk": "Hong Kong", "hr": "Croatia", "hu": "Hungary",
    "id": "Indonesia", "ie": "Ireland", "il": "Israel", "in": "India",
    "ir": "Iran", "is": "Iceland", "it": "Italy", "jp": "Japan",
    "kp": "North Korea", "kr": "South Korea", "kz": "Kazakhstan",
    "lt": "Lithuania", "lu": "Luxembourg", "lv": "Latvia", "md": "Moldova",
    "mx": "Mexico", "my": "Malaysia", "nl": "Netherlands", "no": "Norway",
    "nz": "New Zealand", "pa": "Panama", "pl": "Poland", "pt": "Portugal",
    "ro": "Romania", "rs": "Serbia", "ru": "Russia", "sa": "Saudi Arabia",
    "se": "Sweden", "sg": "Singapore", "si": "Slovenia", "sk": "Slovakia",
    "sy": "Syria", "th": "Thailand", "tr": "Turkey", "tw": "Taiwan",
    "ua": "Ukraine", "us": "United States", "vn": "Vietnam",
    "za": "South Africa",
}

_CC_RE = re.compile(r"^[a-z]{2}$")


def normalize_codes(codes) -> list:
    # Sorted, de-duplicated, lower-case 2-letter codes, else ValueError (values end up in the torrc).
    out = set()
    if isinstance(codes, str):
        codes = re.split(r"[\s,;]+", codes)
    for raw in codes or ():
        cc = str(raw).strip().strip("{}").lower()
        if not cc:
            continue
        if not _CC_RE.match(cc):
            raise ValueError(f"invalid country code: {raw!r}")
        out.add(cc)
    return sorted(out)


def label(cc: str) -> str:
    cc = (cc or "").lower()
    name = COUNTRIES.get(cc)
    return f"{cc.upper()} — {name}" if name else cc.upper()


def torrc_set(codes) -> str:
    return ",".join("{%s}" % c for c in normalize_codes(codes))
