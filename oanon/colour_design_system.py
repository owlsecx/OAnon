# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/colour_design_system.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# ANSI colours for the CLI.

from __future__ import annotations

import os
import sys

# ─── ANSI Color Palette (CLI) ────────────────────────────────


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    GRAY    = "\033[90m"


_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()


def no_color() -> bool:
    return _NO_COLOR


def set_no_color(value: bool) -> None:
    global _NO_COLOR
    _NO_COLOR = bool(value)


def color(text, *clrs: str) -> str:
    if _NO_COLOR or not clrs:
        return str(text)
    return "".join(clrs) + str(text) + C.RESET


def clr(text, *clrs: str) -> str:
    return color(text, *clrs)
