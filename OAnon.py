#!/usr/bin/env python3
# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : OAnon.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Launcher for running from a checkout and for PyInstaller:
#   pyinstaller --onefile --name OAnon OAnon.py

import sys

from oanon.entry_point import main

if __name__ == "__main__":
    sys.exit(main())
