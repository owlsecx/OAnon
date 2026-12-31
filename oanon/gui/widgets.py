# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/gui/widgets.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Small themed widget helpers.

from __future__ import annotations

import tkinter as tk

from .theme import BG, BORDER, CARD, CARD2, FONT, MUTED, PRIMARY, TEXT, WARN


def button(parent, text, command, fg=PRIMARY, bg="#1A1A1A", **kw):
    b = tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                  activebackground="#262626", activeforeground=fg,
                  disabledforeground="#3a3a3a", font=(FONT, 10, "bold"),
                  relief=tk.FLAT, bd=0, highlightthickness=0, cursor="hand2",
                  padx=8, pady=6, **kw)
    b._owl_colours = (bg, fg)
    return b


def set_enabled(btn, enabled: bool) -> None:
    # tk.Button keeps its bg when disabled; dim it so state is obvious.
    bg, fg = getattr(btn, "_owl_colours", (btn.cget("bg"), btn.cget("fg")))
    if enabled:
        btn.config(state=tk.NORMAL, bg=bg, fg=fg, cursor="hand2")
    else:
        btn.config(state=tk.DISABLED, bg="#141414", cursor="arrow")


def card(parent, title=None, **grid):
    outer = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
    if title:
        tk.Label(outer, text=title, fg=PRIMARY, bg=CARD, font=(FONT, 9, "bold"),
                 anchor="w").pack(fill="x", padx=10, pady=(6, 2))
    return outer


def label(parent, text="", fg=TEXT, bg=CARD, size=9, bold=False, **kw):
    return tk.Label(parent, text=text, fg=fg, bg=bg, font=(FONT, size, "bold" if bold else "normal"), **kw)


def check(parent, text, var, bg=CARD, **kw):
    return tk.Checkbutton(parent, text=text, variable=var, bg=bg, fg=TEXT, selectcolor=CARD2,
                          activebackground=bg, activeforeground=PRIMARY, highlightthickness=0,
                          font=(FONT, 9), anchor="w", **kw)


def radio(parent, text, var, value, bg=CARD, **kw):
    return tk.Radiobutton(parent, text=text, variable=var, value=value, bg=bg, fg=TEXT,
                          selectcolor=CARD2, activebackground=bg, activeforeground=PRIMARY,
                          highlightthickness=0, font=(FONT, 9), **kw)


def entry(parent, var, width=10, **kw):
    return tk.Entry(parent, textvariable=var, width=width, bg=CARD2, fg=TEXT,
                    insertbackground=PRIMARY, relief=tk.FLAT, highlightthickness=1,
                    highlightbackground=BORDER, highlightcolor=PRIMARY, font=(FONT, 9), **kw)


def text(parent, height=4, **kw):
    return tk.Text(parent, height=height, bg=CARD2, fg=TEXT, insertbackground=PRIMARY,
                   relief=tk.FLAT, highlightthickness=1, highlightbackground=BORDER,
                   highlightcolor=PRIMARY, font=(FONT, 8), wrap="none", **kw)


def listbox(parent, height=8, **kw):
    return tk.Listbox(parent, height=height, bg=CARD2, fg=TEXT, selectbackground="#0f3d0f",
                      selectforeground=PRIMARY, relief=tk.FLAT, highlightthickness=1,
                      highlightbackground=BORDER, highlightcolor=PRIMARY, font=(FONT, 9),
                      selectmode=tk.MULTIPLE, exportselection=False, activestyle="none", **kw)


class InfoRows:
    # label: value rows (info panel).

    def __init__(self, parent, rows, width=12):
        self.vals = {}
        for key, title in rows:
            f = tk.Frame(parent, bg=CARD)
            f.pack(fill="x", padx=10, pady=1)
            tk.Label(f, text=title, fg=MUTED, bg=CARD, font=(FONT, 9), width=width,
                     anchor="w").pack(side="left")
            v = tk.Label(f, text="N/A", fg=TEXT, bg=CARD, font=(FONT, 9), anchor="w")
            v.pack(side="left", fill="x", expand=True)
            self.vals[key] = v

    def set(self, key, value, fg=TEXT):
        self.vals[key].config(text=value if value not in (None, "") else "N/A", fg=fg)


class ScrollFrame(tk.Frame):
    # Vertically scrollable container; put children in `.body`.

    def __init__(self, parent, **kw):
        super().__init__(parent, bg=BG, **kw)
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, bd=0)
        self.sb = tk.Scrollbar(self, orient="vertical", command=self.canvas.yview, bg=CARD2,
                               troughcolor=BG, activebackground="#0f3d0f", highlightthickness=0,
                               bd=0, relief=tk.FLAT, elementborderwidth=0, width=12)
        self.body = tk.Frame(self.canvas, bg=BG)
        self._win = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.sb.set)
        self.sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body.bind("<Configure>", self._layout)
        self.canvas.bind("<Configure>", self._layout)

    def _layout(self, _e=None):
        self.canvas.itemconfigure(self._win, width=self.canvas.winfo_width())
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        fits = self.body.winfo_reqheight() <= self.canvas.winfo_height()
        if fits and self.sb.winfo_ismapped():
            self.sb.pack_forget()
            self.canvas.yview_moveto(0)
        elif not fits and not self.sb.winfo_ismapped():
            self.sb.pack(side="right", fill="y", before=self.canvas)
        for seq in ("<Button-4>", "<Button-5>", "<MouseWheel>"):
            self.body.bind_all(seq, self._wheel, add="+")

    def _wheel(self, e):
        w = e.widget
        while w is not None:
            if w is self:
                break
            w = getattr(w, "master", None)
        else:
            return
        if isinstance(e.widget, (tk.Text, tk.Listbox)):
            return
        step = -1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 1
        self.canvas.yview_scroll(step * 2, "units")


class Sparkline(tk.Canvas):
    # Two-series bandwidth graph (↓ download green, ↑ upload orange).

    def __init__(self, parent, height=90, **kw):
        super().__init__(parent, height=height, bg=CARD2, highlightthickness=0, bd=0, **kw)

    def draw(self, samples):
        self.delete("all")
        w, h = max(self.winfo_width(), 10), max(self.winfo_height(), 10)
        for i in range(1, 4):
            y = h * i / 4
            self.create_line(0, y, w, y, fill="#1d1d1d")
        if len(samples) < 2:
            self.create_text(w / 2, h / 2, text="no traffic data yet", fill=MUTED, font=(FONT, 8))
            return
        peak = max(max(r, wr) for r, wr in samples) or 1
        n = len(samples)
        step = w / max(n - 1, 1)
        for idx, colour in ((1, WARN), (0, PRIMARY)):
            pts = []
            for i, s in enumerate(samples):
                pts += [i * step, h - 4 - (h - 10) * s[idx] / peak]
            self.create_line(*pts, fill=colour, width=1.6, smooth=True)
        self.create_text(w - 4, 4, anchor="ne", text=f"peak {human_rate(peak)}", fill=MUTED, font=(FONT, 7))


def human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def human_rate(n: float) -> str:
    return human(n) + "/s"
