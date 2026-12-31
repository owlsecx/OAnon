# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/gui/theme.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# OWL OS theme + ttk styling.

from __future__ import annotations

from tkinter import ttk

PRIMARY = "#00FF00"
ACCENT  = "#FF3333"
WARN    = "#FFA500"
INFO    = "#33CCFF"
BG      = "#000000"
CARD    = "#0D0D0D"
CARD2   = "#151515"
TEXT    = "#E0E0E0"
MUTED   = "#777777"
STATUS  = "#111111"
BORDER  = "#1F1F1F"
FONT    = "Consolas"

STATUS_COLOURS = {"PASS": PRIMARY, "FAIL": ACCENT, "WARN": WARN, "INFO": INFO, "SKIP": MUTED}


def apply(root) -> ttk.Style:
    st = ttk.Style(root)
    try:
        st.theme_use("clam")
    except Exception:
        pass
    st.configure(".", background=BG, foreground=TEXT, fieldbackground=CARD,
                 bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD, font=(FONT, 9))
    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(8, 4, 8, 0))
    st.configure("TNotebook.Tab", background=CARD, foreground=MUTED, padding=(14, 6),
                 font=(FONT, 9, "bold"), borderwidth=0)
    st.map("TNotebook.Tab", background=[("selected", "#062b06")], foreground=[("selected", PRIMARY)])
    st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                 rowheight=22, borderwidth=0, font=(FONT, 9))
    st.configure("Treeview.Heading", background=CARD2, foreground=PRIMARY,
                 font=(FONT, 9, "bold"), relief="flat", borderwidth=0)
    st.map("Treeview", background=[("selected", "#0f3d0f")], foreground=[("selected", PRIMARY)])
    st.map("Treeview.Heading", background=[("active", "#1c1c1c")])
    st.configure("Owl.Horizontal.TProgressbar", troughcolor=CARD2, background=PRIMARY,
                 bordercolor=CARD, lightcolor=PRIMARY, darkcolor=PRIMARY, thickness=8)
    st.configure("TCombobox", fieldbackground=CARD2, background=CARD2, foreground=TEXT,
                 arrowcolor=PRIMARY, selectbackground=CARD2, selectforeground=PRIMARY)
    st.map("TCombobox", fieldbackground=[("readonly", CARD2)], foreground=[("readonly", TEXT)])
    st.configure("Vertical.TScrollbar", background=CARD2, troughcolor=BG, arrowcolor=PRIMARY,
                 bordercolor=BG, lightcolor=CARD2, darkcolor=CARD2, gripcount=0)
    st.map("Vertical.TScrollbar", background=[("active", "#0f3d0f")])
    st.configure("TPanedwindow", background=BG)
    root.option_add("*TCombobox*Listbox.background", CARD2)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", "#0f3d0f")
    return st
