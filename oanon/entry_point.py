# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/entry_point.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Console entry point.

from __future__ import annotations

import sys


def main() -> int:
    argv = sys.argv[1:]
    # Hidden sub-command used by PyInstaller builds to run the browser
    # watchdog (there is no separate python interpreter to `-c` into).
    if argv[:1] == ["__oanon_browser_watchdog__"]:
        from .firefox import run_watchdog
        return run_watchdog(argv[1:])
    from .cli import main as _run
    return _run(argv)


if __name__ == "__main__":
    sys.exit(main())
