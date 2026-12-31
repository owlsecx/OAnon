# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/gui/app.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Tkinter GUI. Blocking engine calls run in worker threads, which never touch Tk;
# they post to self._q and the Tk thread drains it every 100 ms.

from __future__ import annotations

import queue
import signal
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, ttk

from .. import bridges as bridges_mod
from .. import netinfo, privileged
from ..config import Config
from ..countries import COUNTRIES, label as cc_label
from ..engine import Engine, EngineError
from ..identity_constants import DEVELOPER, EDITION, TOOL_NAME, VERSION, WEBSITE
from ..leaktest import summary as leak_summary
from ..paths import system_mode_active
from . import theme
from .theme import ACCENT, BG, CARD, FONT, INFO, MUTED, PRIMARY, STATUS, TEXT, WARN
from .widgets import (InfoRows, ScrollFrame, Sparkline, button, card, check, entry, human,
                      human_rate, label, listbox, radio, set_enabled, text)

COUNTRY_ORDER = sorted(COUNTRIES, key=lambda c: COUNTRIES[c])


class OAnonApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.tk.call("tk", "scaling", 1.0)
        self.title(f"{TOOL_NAME} {EDITION}")
        self.configure(bg=BG)
        self.geometry("880x800")
        self.minsize(760, 620)
        self.protocol("WM_DELETE_WINDOW", self.safe_exit)
        theme.apply(self)

        self._q: "queue.Queue" = queue.Queue()
        self._busy = set()
        self._rconf = {"bridges": "none", "bridge_count": 0, "exit_countries": []}
        self._last_status_poll = 0.0
        self.engine = Engine(Config.load(), log=lambda m: self._q.put(("log", m)),
                             on_change=lambda: self._q.put(("change", None)))
        self.cfg = self.engine.cfg

        self._build()
        self.log(f"{TOOL_NAME} {EDITION} v{VERSION} — system ready.")
        self._check_dependencies()
        self._guard = self.engine.guard_state()
        self._last_guard_poll = time.monotonic()
        for note in self.engine.startup_checks():
            self.log(note)
        self._refresh()
        self.after(100, self._pump)
        self.after(1000, self._tick)
        self.bg("attach", self._startup)

    # ── threading helpers ────────────────────────────────────
    def bg(self, name, fn, *args, done=None):
        if name in self._busy:
            self.log(f"'{name}' is already in progress…")
            return
        self._busy.add(name)
        self._refresh_buttons()

        def run():
            result, err = None, None
            try:
                result = fn(*args)
            except (EngineError, privileged.PrivError, ValueError, OSError) as e:
                err = e
            except Exception as e:                      # never kill the worker silently
                err = e
            self._q.put(("done", (name, result, err, done)))
        threading.Thread(target=run, name=f"oanon-{name}", daemon=True).start()

    def ui(self, fn, *args):
        self._q.put(("call", (fn, args)))

    def _pump(self):
        try:
            self._pump_once()
        finally:
            self.after(100, self._pump)

    def _pump_once(self):
        while True:
            try:
                kind, payload = self._q.get_nowait()
            except queue.Empty:
                return
            try:
                self._handle(kind, payload)
            except Exception as e:              # keep the UI alive whatever happens
                try:
                    self._write_log(f"✘ internal UI error: {e!r}")
                except Exception:
                    pass

    def _handle(self, kind, payload):
        if kind == "log":
            self._write_log(payload)
        elif kind == "change":
            self._refresh()
        elif kind == "call":
            fn, args = payload
            fn(*args)
        elif kind == "done":
            name, result, err, done = payload
            self._busy.discard(name)
            if err is not None:
                self._write_log(f"✘ {err}")
                if isinstance(err, privileged.PrivError) or name in ("system-on", "system-off"):
                    messagebox.showerror(TOOL_NAME, str(err)[:1500], parent=self)
            elif done:
                done(result)
            self._refresh()

    def _tick(self):
        try:
            self._tick_once()
        except Exception as e:
            self._write_log(f"✘ internal UI error: {e!r}")
        self.after(1000, self._tick)

    def _tick_once(self):
        self.engine.tick()
        self._draw_bw()
        now = time.monotonic()
        interval = 3 if (system_mode_active() or self._guard != "off") else 30
        if now - self._last_guard_poll > interval:   # live kill-switch probe (one local syscall)
            self._last_guard_poll = now
            g = self.engine.guard_state()
            if g != self._guard:
                if g == "broken":
                    self.log("✘ Kill switch rules disappeared (another firewall flushed them?) — "
                             "traffic may leak. Disable and re-enable System Guard.")
                self._guard = g
                self._refresh()
        if self.engine.connected and now - self._last_status_poll > 5 and "rconf" not in self._busy:
            self._last_status_poll = now
            self.bg("rconf", self.engine.running_conf, done=self._set_rconf)
        if self.nb.index("current") == 1 and self.var_circ_auto.get() and self.engine.connected \
                and now - getattr(self, "_last_circ", 0) > 5 and "circuits" not in self._busy:
            self._last_circ = now
            self.refresh_circuits(quiet=True)

    def _set_rconf(self, rc):
        self._rconf = rc
        self._refresh()

    def _startup(self):
        if self.engine.attach():
            self.engine.health_check()
            return self.engine.running_conf()
        return None

    # ── layout ───────────────────────────────────────────────
    def _build(self):
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", pady=(10, 2))
        tk.Label(header, text="OAnon", fg=PRIMARY, bg=BG, font=(FONT, 20, "bold")).pack()
        tk.Label(header, text=f"Privacy & Owl Control Center · v{VERSION} {EDITION}",
                 fg=MUTED, bg=BG, font=(FONT, 9)).pack()

        paned = ttk.Panedwindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=10, pady=(4, 4))
        self.nb = ttk.Notebook(paned)
        paned.add(self.nb, weight=5)

        self._tab_dashboard()
        self._tab_circuits()
        self._tab_routing()
        self._tab_system()
        self._tab_leak()

        logf = tk.Frame(paned, bg=BG)
        paned.add(logf, weight=2)
        bar = tk.Frame(logf, bg=BG)
        bar.pack(fill="x")
        label(bar, "LOG", fg=MUTED, bg=BG, size=8, bold=True).pack(side="left", padx=2)
        tk.Button(bar, text="save", command=self.save_log, bg=BG, fg=MUTED, relief=tk.FLAT, bd=0,
                  activebackground=BG, activeforeground=PRIMARY, font=(FONT, 8), cursor="hand2").pack(side="right")
        tk.Button(bar, text="clear", command=lambda: self.log_area.delete("1.0", tk.END), bg=BG, fg=MUTED,
                  relief=tk.FLAT, bd=0, activebackground=BG, activeforeground=PRIMARY,
                  font=(FONT, 8), cursor="hand2").pack(side="right", padx=6)
        self.log_area = scrolledtext.ScrolledText(logf, bg=BG, fg=TEXT, insertbackground=PRIMARY,
                                                  font=(FONT, 9), borderwidth=0, height=8,
                                                  highlightthickness=1, highlightbackground="#1a1a1a")
        self.log_area.pack(fill="both", expand=True)
        self.log_area.vbar.config(bg="#151515", troughcolor=BG, activebackground="#0f3d0f",
                                  highlightthickness=0, bd=0, relief=tk.FLAT, elementborderwidth=0)
        for tag, colour in (("ok", PRIMARY), ("err", ACCENT), ("warn", WARN), ("tor", MUTED), ("ts", "#4a4a4a")):
            self.log_area.tag_configure(tag, foreground=colour)

        self.status = tk.Label(self, bg=STATUS, fg=MUTED, font=(FONT, 8), anchor="w")
        self.status.pack(fill="x", side="bottom")

    # Dashboard ────────────────────────────────────────────────
    def _tab_dashboard(self):
        tab = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab, text=" DASHBOARD ")
        tab.columnconfigure(0, weight=1)

        top = card(tab)
        top.grid(row=0, column=0, sticky="ew", padx=4, pady=(8, 4))
        self.lbl_big = label(top, "✘  NOT USING Owl", fg=ACCENT, size=14, bold=True)
        self.lbl_big.pack(anchor="w", padx=10, pady=(8, 0))
        self.lbl_boot = label(top, "Tor stopped", fg=MUTED, size=8)
        self.lbl_boot.pack(anchor="w", padx=10)
        self.progress = ttk.Progressbar(top, style="Owl.Horizontal.TProgressbar", maximum=100)
        self.progress.pack(fill="x", padx=10, pady=(2, 6))
        self.info = InfoRows(top, [("owl", "Owl"), ("mode", "Mode"), ("ip", "Exit IP"),
                                   ("country", "Country"), ("city", "City"), ("isp", "ISP"),
                                   ("route", "Routing"), ("guard", "Kill switch")])
        tk.Frame(top, bg=CARD, height=6).pack()

        btns = tk.Frame(tab, bg=CARD)
        btns.grid(row=1, column=0, sticky="ew", padx=4, pady=4)
        for c in range(3):
            btns.columnconfigure(c, weight=1, uniform="b")
        self.b_install = button(btns, "⬇  INSTALL", self.install_deps, fg=WARN, bg="#1A1000")
        self.b_start = button(btns, "▶  START TOR", self.start_tor, fg=PRIMARY, bg="#003300")
        self.b_stop = button(btns, "■  STOP TOR", self.stop_tor, fg=ACCENT, bg="#1A0000")
        self.b_install.grid(row=0, column=0, sticky="ew", padx=(10, 4), pady=(8, 4))
        self.b_start.grid(row=0, column=1, sticky="ew", padx=4, pady=(8, 4))
        self.b_stop.grid(row=0, column=2, sticky="ew", padx=(4, 10), pady=(8, 4))
        self.b_browser = button(btns, "START BROWSER", self.start_browser, fg=BG, bg=PRIMARY)
        self.b_browser.grid(row=1, column=0, columnspan=3, sticky="ew", padx=10, pady=4)
        self.b_browser_stop = button(btns, "STOP BROWSER", self.stop_browser, fg=BG, bg=ACCENT)
        self.b_browser_stop.grid(row=2, column=0, columnspan=3, sticky="ew", padx=10, pady=4)
        self.b_health = button(btns, "Owl HEALTH CHECK", self.health_check)
        self.b_nym = button(btns, "NEW IDENTITY", self.new_identity, fg=WARN)
        self.b_leak = button(btns, "LEAK TEST", self.run_leaktest, fg=INFO)
        self.b_health.grid(row=3, column=0, sticky="ew", padx=(10, 4), pady=(4, 10))
        self.b_nym.grid(row=3, column=1, sticky="ew", padx=4, pady=(4, 10))
        self.b_leak.grid(row=3, column=2, sticky="ew", padx=(4, 10), pady=(4, 10))

        bw = card(tab, "BANDWIDTH")
        bw.grid(row=2, column=0, sticky="nsew", padx=4, pady=4)
        tab.rowconfigure(2, weight=1)
        self.spark = Sparkline(bw, height=80)
        self.spark.pack(fill="both", expand=True, padx=10, pady=(2, 2))
        self.lbl_bw = label(bw, "", fg=MUTED, size=8)
        self.lbl_bw.pack(anchor="w", padx=10, pady=(0, 6))

    # Circuits ─────────────────────────────────────────────────
    def _tab_circuits(self):
        tab = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab, text=" CIRCUITS ")
        bar = tk.Frame(tab, bg=BG)
        bar.pack(fill="x", pady=(8, 4))
        button(bar, "⟳ REFRESH", lambda: self.refresh_circuits()).pack(side="left", padx=4)
        button(bar, "✕ CLOSE CIRCUIT", self.close_circuit, fg=ACCENT).pack(side="left", padx=4)
        self.var_circ_auto = tk.BooleanVar(value=True)
        check(bar, "auto-refresh (5s)", self.var_circ_auto, bg=BG).pack(side="left", padx=10)
        self.lbl_circ = label(bar, "", fg=MUTED, bg=BG, size=8)
        self.lbl_circ.pack(side="right", padx=6)
        cols = ("id", "purpose", "guard", "middle", "exit", "created")
        self.tree_circ = ttk.Treeview(tab, columns=cols, show="headings", selectmode="browse")
        for c, w in zip(cols, (50, 120, 170, 170, 170, 140)):
            self.tree_circ.heading(c, text=c.upper())
            self.tree_circ.column(c, width=w, anchor="w", stretch=c in ("guard", "middle", "exit"))
        self.tree_circ.pack(fill="both", expand=True, padx=4, pady=4)
        label(tab, "Guard → Middle → Exit, with each relay's country (Tor GeoIP). "
                   "Onion-service circuits have no exit.", fg=MUTED, bg=BG, size=8).pack(anchor="w", padx=6, pady=(0, 6))

    # Routing ──────────────────────────────────────────────────
    def _tab_routing(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text=" ROUTING ")
        body = sf.body
        cfg = self.cfg

        # bridges
        b = card(body, "BRIDGES — get around censorship / hide Tor use from your ISP")
        b.pack(fill="x", padx=4, pady=(8, 4))
        row = tk.Frame(b, bg=CARD)
        row.pack(fill="x", padx=10)
        self.var_bridge = tk.StringVar(value=cfg.bridge_mode)
        for m, t in (("none", "Direct"), ("obfs4", "obfs4"), ("snowflake", "Snowflake"),
                     ("meek", "meek (Azure)"), ("custom", "Custom")):
            radio(row, t, self.var_bridge, m, command=self._bridge_mode_changed).pack(side="left", padx=(0, 10))
        self.lbl_transports = label(b, "", fg=MUTED, size=8)
        self.lbl_transports.pack(anchor="w", padx=10, pady=(2, 0))
        label(b, "Custom bridge lines (one per line — from bridges.torproject.org or email):",
              fg=MUTED, size=8).pack(anchor="w", padx=10, pady=(6, 0))
        self.txt_bridges = text(b, height=4)
        self.txt_bridges.pack(fill="x", padx=10, pady=2)
        self.txt_bridges.insert("1.0", "\n".join(cfg.custom_bridges))
        r2 = tk.Frame(b, bg=CARD)
        r2.pack(fill="x", padx=10, pady=(2, 8))
        button(r2, "⇩ FETCH LATEST BUILT-IN BRIDGES", self.fetch_bridges, fg=INFO).pack(side="left")
        self.lbl_bridge_src = label(r2, "", fg=MUTED, size=8)
        self.lbl_bridge_src.pack(side="left", padx=10)

        # exit / exclude
        n = card(body, "EXIT & EXCLUDED COUNTRIES")
        n.pack(fill="x", padx=4, pady=4)
        cols = tk.Frame(n, bg=CARD)
        cols.pack(fill="x", padx=10)
        cols.columnconfigure(0, weight=1)
        cols.columnconfigure(1, weight=1)
        label(cols, "Exit through (none selected = any):", fg=MUTED, size=8).grid(row=0, column=0, sticky="w")
        label(cols, "Never use relays in:", fg=MUTED, size=8).grid(row=0, column=1, sticky="w", padx=(10, 0))
        self.lb_exit = listbox(cols, height=8)
        self.lb_excl = listbox(cols, height=8)
        for lb in (self.lb_exit, self.lb_excl):
            for cc in COUNTRY_ORDER:
                lb.insert(tk.END, cc_label(cc))
        self.lb_exit.grid(row=1, column=0, sticky="ew")
        self.lb_excl.grid(row=1, column=1, sticky="ew", padx=(10, 0))
        self._select_codes(self.lb_exit, cfg.exit_countries)
        self._select_codes(self.lb_excl, cfg.exclude_countries)
        opts = tk.Frame(n, bg=CARD)
        opts.pack(fill="x", padx=10, pady=(4, 8))
        self.var_strict = tk.BooleanVar(value=cfg.strict_nodes)
        self.var_isolate = tk.BooleanVar(value=cfg.isolate_destinations)
        check(opts, "StrictNodes — never fall back to excluded relays", self.var_strict).pack(anchor="w")
        label(opts, "With bridges, excluded countries apply to the exit only (Tor would refuse the bridges).",
              fg=MUTED, size=8).pack(anchor="w")
        check(opts, "Stream isolation — separate circuit per destination site", self.var_isolate).pack(anchor="w")
        button(opts, "clear selections", self._clear_countries, fg=MUTED, bg=CARD).pack(anchor="w", pady=(4, 0))

        # identity & browser
        ib = card(body, "IDENTITY & BROWSER")
        ib.pack(fill="x", padx=4, pady=4)
        r = tk.Frame(ib, bg=CARD)
        r.pack(fill="x", padx=10, pady=2)
        label(r, "Auto new identity every", fg=TEXT).pack(side="left")
        self.var_auto = tk.StringVar(value=str(cfg.auto_identity_min))
        entry(r, self.var_auto, width=5).pack(side="left", padx=6)
        label(r, "minutes (0 = off)", fg=MUTED).pack(side="left")
        r = tk.Frame(ib, bg=CARD)
        r.pack(fill="x", padx=10, pady=2)
        label(r, "Browser security:", fg=TEXT).pack(side="left")
        self.var_sec = tk.StringVar(value=cfg.browser_security)
        for lvl, t in (("standard", "Standard"), ("safer", "Safer (no JIT/WebGL/WASM)"),
                       ("safest", "Safest (no JavaScript)")):
            radio(r, t, self.var_sec, lvl).pack(side="left", padx=(8, 0))
        r = tk.Frame(ib, bg=CARD)
        r.pack(fill="x", padx=10, pady=(2, 8))
        label(r, "Home page:", fg=TEXT).pack(side="left")
        self.var_home = tk.StringVar(value=cfg.browser_homepage)
        entry(r, self.var_home, width=48).pack(side="left", padx=6, fill="x", expand=True)

        # ports
        pf = card(body, "PORTS (change if Tor Browser already uses 9150/9151)")
        pf.pack(fill="x", padx=4, pady=4)
        r = tk.Frame(pf, bg=CARD)
        r.pack(fill="x", padx=10, pady=(2, 8))
        self.var_ports = {}
        for key, t in (("socks_port", "SOCKS"), ("control_port", "Control"),
                       ("trans_port", "TransPort"), ("dns_port", "DNSPort")):
            label(r, t, fg=MUTED).pack(side="left")
            v = tk.StringVar(value=str(getattr(cfg, key)))
            entry(r, v, width=6).pack(side="left", padx=(4, 12))
            self.var_ports[key] = v

        act = tk.Frame(body, bg=BG)
        act.pack(fill="x", padx=4, pady=(6, 12))
        button(act, "✔ SAVE & APPLY", self.save_routing, fg=BG, bg=PRIMARY).pack(side="left")
        button(act, "restore defaults", self.reset_routing, fg=MUTED).pack(side="left", padx=8)
        self.lbl_routing = label(act, "", fg=MUTED, bg=BG, size=8)
        self.lbl_routing.pack(side="left", padx=8)
        self._bridge_mode_changed()

    # System guard ─────────────────────────────────────────────
    def _tab_system(self):
        sf = ScrollFrame(self.nb)
        self.nb.add(sf, text=" SYSTEM GUARD ")
        body = sf.body
        cfg = self.cfg

        g = card(body)
        g.pack(fill="x", padx=4, pady=(8, 4))
        self.lbl_guard = label(g, "KILL SWITCH: OFF", fg=MUTED, size=14, bold=True)
        self.lbl_guard.pack(anchor="w", padx=10, pady=(8, 2))
        label(g, "System-wide mode routes EVERY application through Tor (transparent proxy + DNS)\n"
                 "and blocks everything else with nftables: UDP, ICMP, IPv6, and Docker/VM traffic.\n"
                 "If Tor stops, the network stops — nothing leaks. Needs administrator rights (pkexec).",
              fg=MUTED, size=8, justify="left").pack(anchor="w", padx=10)
        o = tk.Frame(g, bg=CARD)
        o.pack(fill="x", padx=10, pady=6)
        self.var_lan = tk.BooleanVar(value=cfg.allow_lan)
        self.var_fwd = tk.BooleanVar(value=cfg.block_forward)
        self.var_sys_mac = tk.BooleanVar(value=cfg.spoof_mac_on_system)
        self.var_sys_host = tk.BooleanVar(value=cfg.spoof_hostname_on_system)
        check(o, "Allow direct LAN access (printers, NAS, SSH in your network)", self.var_lan).pack(anchor="w")
        check(o, "Block forwarded traffic (Docker containers / VMs cannot bypass Tor)", self.var_fwd).pack(anchor="w")
        check(o, "Randomise MAC address when enabling", self.var_sys_mac).pack(anchor="w")
        check(o, "Randomise hostname when enabling (restored on disable)", self.var_sys_host).pack(anchor="w")
        r = tk.Frame(g, bg=CARD)
        r.pack(fill="x", padx=10, pady=(4, 10))
        r.columnconfigure(0, weight=1)
        r.columnconfigure(1, weight=1)
        self.b_sys_on = button(r, "⛨  ENABLE SYSTEM-WIDE TOR + KILL SWITCH", self.system_on, fg=BG, bg=PRIMARY)
        self.b_sys_off = button(r, "⟲  DISABLE & RESTORE NETWORK", self.system_off, fg=BG, bg=ACCENT)
        self.b_sys_on.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self.b_sys_off.grid(row=0, column=1, sticky="ew", padx=(4, 0))
        self.lbl_req = label(g, "", fg=WARN, size=8, justify="left")
        self.lbl_req.pack(anchor="w", padx=10, pady=(0, 6))
        self.lbl_leftover = label(body, "", fg=WARN, bg=BG, size=9, bold=True, justify="left")
        self.lbl_leftover.pack(anchor="w", padx=8, pady=(2, 2))

        m = card(body, "MAC ADDRESS")
        m.pack(fill="x", padx=4, pady=4)
        r = tk.Frame(m, bg=CARD)
        r.pack(fill="x", padx=10, pady=4)
        label(r, "Interface:", fg=TEXT).pack(side="left")
        ifaces = netinfo.interfaces() or netinfo.interfaces(physical_only=False)
        self.var_iface = tk.StringVar(value=cfg.mac_iface or netinfo.default_iface() or (ifaces[0] if ifaces else ""))
        cb = ttk.Combobox(r, textvariable=self.var_iface, values=ifaces, state="readonly", width=16)
        cb.pack(side="left", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda e: self._refresh_identity())
        self.lbl_mac = label(r, "", fg=MUTED, size=8)
        self.lbl_mac.pack(side="left", padx=8)
        r = tk.Frame(m, bg=CARD)
        r.pack(fill="x", padx=10, pady=(2, 10))
        button(r, "⚄ RANDOM MAC", self.mac_random, fg=WARN).pack(side="left")
        button(r, "⟲ RESTORE MAC", self.mac_restore).pack(side="left", padx=8)

        h = card(body, "HOSTNAME")
        h.pack(fill="x", padx=4, pady=4)
        self.lbl_host = label(h, "", fg=TEXT)
        self.lbl_host.pack(anchor="w", padx=10, pady=2)
        r = tk.Frame(h, bg=CARD)
        r.pack(fill="x", padx=10, pady=(2, 10))
        button(r, "⚄ RANDOM HOSTNAME", self.host_random, fg=WARN).pack(side="left")
        button(r, "⟲ RESTORE HOSTNAME", self.host_restore).pack(side="left", padx=8)
        label(body, "MAC/hostname changes briefly drop the connection; your DHCP server and the local\n"
                    "network then see a new device name and hardware address.",
              fg=MUTED, bg=BG, size=8, justify="left").pack(anchor="w", padx=8, pady=(2, 10))
        self._refresh_identity()

    # Leak test ────────────────────────────────────────────────
    def _tab_leak(self):
        tab = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab, text=" LEAK TEST ")
        bar = tk.Frame(tab, bg=BG)
        bar.pack(fill="x", pady=(8, 4))
        button(bar, "▶ RUN LEAK TEST", self.run_leaktest, fg=BG, bg=INFO).pack(side="left", padx=4)
        self.lbl_leak = label(bar, "not run yet", fg=MUTED, bg=BG, size=10, bold=True)
        self.lbl_leak.pack(side="left", padx=12)
        cols = ("status", "check", "detail")
        self.tree_leak = ttk.Treeview(tab, columns=cols, show="headings")
        for c, w in zip(cols, (70, 170, 560)):
            self.tree_leak.heading(c, text=c.upper())
            self.tree_leak.column(c, width=w, anchor="w", stretch=(c == "detail"))
        for st, colour in theme.STATUS_COLOURS.items():
            self.tree_leak.tag_configure(st, foreground=colour)
        self.tree_leak.pack(fill="both", expand=True, padx=4, pady=4)
        label(tab, "Checks Tor routing via SOCKS, the browser profile (WebRTC, remote DNS) and — in\n"
                   "system-wide mode — un-proxied HTTPS, DNS to every resolver, IPv6 and UDP.",
              fg=MUTED, bg=BG, size=8, justify="left").pack(anchor="w", padx=6, pady=(0, 6))

    # ── refresh ──────────────────────────────────────────────
    def _refresh(self):
        e = self.engine
        ex = e.exit
        gstate = getattr(self, "_guard", "off")
        guard = gstate == "on"
        if ex.get("is_tor"):
            big, colour = "✔  USING Owl (Tor)", PRIMARY
        elif e.connected and e.bootstrap < 100:
            big, colour = f"⏳  Connecting to Tor… {e.bootstrap}%", WARN
        elif e.connected:
            big, colour = "●  Tor running — run a HEALTH CHECK", WARN
        else:
            big, colour = "✘  NOT USING Owl", ACCENT
        self.lbl_big.config(text=big, fg=colour)
        self.progress["value"] = e.bootstrap if e.connected else 0
        self.lbl_boot.config(text=(f"Bootstrap {e.bootstrap}% — {e.bootstrap_summary}" if e.connected
                                   else "Tor stopped"))
        mode = {"off": ("off", ACCENT), "user": ("Browser mode (SOCKS 127.0.0.1:%d)" % self.cfg.socks_port, PRIMARY),
                "system": ("SYSTEM-WIDE (all traffic)", PRIMARY)}[e.mode]
        self.info.set("owl", "✔ USING Owl (Tor)" if ex.get("is_tor") else
                      ("⚠ Tor running, not verified" if e.connected else "✘ NOT USING Owl"),
                      PRIMARY if ex.get("is_tor") else (WARN if e.connected else ACCENT))
        self.info.set("mode", mode[0], mode[1])
        self.info.set("ip", ex.get("ip"))
        country = ex.get("country") or ((ex.get("cc") or "").upper() or None)
        self.info.set("country", country)
        self.info.set("city", ex.get("city"))
        self.info.set("isp", ex.get("isp"))
        rc = self._rconf
        route = f"bridges: {rc['bridges']}" + (f" ({rc['bridge_count']})" if rc.get("bridge_count") else "")
        route += " · exit: " + (", ".join(c.upper() for c in rc["exit_countries"]) or "any")
        self.info.set("route", route if e.connected else None)
        gtext, gcol = {"on": ("ACTIVE — rules verified, only Tor can reach the network", PRIMARY),
                       "broken": ("BROKEN — marked active but rules NOT loaded!", ACCENT),
                       "rules-only": ("rules loaded, OAnon state missing", WARN),
                       "off": ("off", MUTED)}[gstate]
        self.info.set("guard", gtext, gcol)
        self.lbl_guard.config(text={"on": "KILL SWITCH: ACTIVE", "broken": "KILL SWITCH: BROKEN",
                                    "rules-only": "KILL SWITCH: UNKNOWN STATE", "off": "KILL SWITCH: OFF"}[gstate],
                              fg=gcol)
        missing = privileged.system_mode_requirements()
        self.lbl_req.config(text=("missing: " + "; ".join(missing)) if missing else "")
        self._refresh_identity_warning()
        self._refresh_buttons()
        tor = "TOR ON" if ex.get("is_tor") else ("TOR STARTING" if e.connected else "TOR OFF")
        browser = "RUNNING" if e.browser.running else "STOPPED"
        self.status.config(text=f"  IP: {ex.get('ip') or 'N/A'}  |  Browser: {browser}  |  {tor}  |  "
                                f"Guard: {'ON' if guard else 'OFF'}  |  {DEVELOPER}  |  {WEBSITE}")

    def _refresh_buttons(self):
        e = self.engine
        sysmode = e.mode == "system" or system_mode_active() or getattr(self, "_guard", "off") != "off"
        busy = self._busy

        st = set_enabled
        st(self.b_start, not e.connected and not sysmode and "start" not in busy)
        st(self.b_stop, e.mode == "user" and "stop" not in busy)
        st(self.b_browser, e.connected and not e.browser.running)
        st(self.b_browser_stop, e.browser.running)
        st(self.b_nym, e.connected)
        st(self.b_health, e.connected and "health" not in busy)
        st(self.b_leak, "leak" not in busy)
        st(self.b_sys_on, not sysmode and "system-on" not in busy)
        st(self.b_sys_off, sysmode and "system-off" not in busy)
        st(self.b_install, "install" not in busy)

    def _refresh_identity_warning(self):
        if not hasattr(self, "lbl_leftover"):
            return
        items = [] if getattr(self, "_guard", "off") == "on" else netinfo.leftover_identity()
        self.lbl_leftover.config(text=("ℹ  " + "\nℹ  ".join(items) + "\n    → RESTORE below puts the original back")
                                 if items else "")

    def _refresh_identity(self):
        iface = self.var_iface.get()
        if iface:
            cur, perm = netinfo.current_mac(iface), netinfo.permanent_mac(iface)
            spoof = " (randomised)" if cur and perm and cur != perm else ""
            self.lbl_mac.config(text=f"current {cur or '?'}  ·  hardware {perm or '?'}{spoof}",
                                fg=WARN if spoof else MUTED)
        self.lbl_host.config(text=f"Current hostname: {netinfo.hostname()}")

    def _draw_bw(self):
        samples = list(self.engine.bw)[-120:]
        self.spark.draw(samples)
        r, w = samples[-1] if samples else (0, 0)
        tr, tw = self.engine.bw_total
        self.lbl_bw.config(text=f"↓ {human_rate(r):>12}   ↑ {human_rate(w):>12}      "
                                f"session total  ↓ {human(tr)}  ↑ {human(tw)}")

    # ── log ──────────────────────────────────────────────────
    def log(self, msg):
        self._q.put(("log", msg))

    def _write_log(self, msg):
        tag = None
        if msg.startswith(("✔", "Bootstrapped 100")):
            tag = "ok"
        elif msg.startswith(("✘", "ERROR")) or "LEAK" in msg or "[err]" in msg:
            tag = "err"
        elif msg.startswith(("⚠", "⏳")) or "[warn]" in msg:
            tag = "warn"
        elif msg.startswith("tor ["):
            tag = "tor"
        self.log_area.insert(tk.END, f"[{datetime.now():%H:%M:%S}] ", "ts")
        self.log_area.insert(tk.END, f"{msg}\n", tag or ())
        if int(self.log_area.index("end-1c").split(".")[0]) > 3000:
            self.log_area.delete("1.0", "500.0")
        self.log_area.see(tk.END)

    def save_log(self):
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".log",
                                            initialfile=f"oanon-{datetime.now():%Y%m%d-%H%M%S}.log")
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.log_area.get("1.0", tk.END))
            self.log(f"Log saved to {path}")

    # ── actions: dashboard ───────────────────────────────────
    def _check_dependencies(self):
        missing = privileged.missing_packages()
        if "tor" in missing:
            self.log("⚠  'tor' is not installed — click  ⬇ INSTALL.")
        else:
            self.log("✔  'tor' binary found.")
        other = [p for p in missing if p != "tor"]
        if other:
            self.log("Optional, not installed: " + ", ".join(other) + "  (⬇ INSTALL adds them)")

    def install_deps(self):
        missing = privileged.missing_packages()
        if not missing:
            self.log("✔  All dependencies are installed.")
            return
        if not messagebox.askyesno(TOOL_NAME, "Install with apt (administrator password required):\n\n  "
                                   + "\n  ".join(missing), parent=self):
            return
        self.log("Installing: " + ", ".join(missing) + " …")

        def done(out):
            for line in (out or "").splitlines():
                self.log(f"  {line}")
            self._check_dependencies()
            self._bridge_mode_changed()
        self.bg("install", privileged.install_packages, missing, done=done)

    def start_tor(self):
        self.bg("start", self._start_and_check)

    def _start_and_check(self):
        self.engine.start()
        if self.engine.connected and self.engine.bootstrap >= 100:
            self.engine.health_check()
        self.ui(self._set_rconf, self.engine.running_conf())

    def stop_tor(self):
        self.bg("stop", self.engine.stop)

    def start_browser(self):
        self.bg("browser", self.engine.start_browser)

    def stop_browser(self):
        self.bg("browser-stop", self.engine.stop_browser)

    def health_check(self):
        self.log("Running health check…")
        self.bg("health", self.engine.health_check, done=lambda r: self.log("Health check completed."))

    def new_identity(self):
        def run():
            ok, msg = self.engine.new_identity()
            self.log(("✔  " if ok else "⚠  ") + msg)
            if ok:
                time.sleep(2)
                self.engine.health_check()
        self.bg("newnym", run)

    def run_leaktest(self):
        self.nb.select(4)
        self.lbl_leak.config(text="running…", fg=WARN)
        self.tree_leak.delete(*self.tree_leak.get_children())

        def done(results):
            for r in results:
                self.tree_leak.insert("", tk.END, values=(r.status, r.name, r.detail), tags=(r.status,))
            s = leak_summary(results)
            bad, meh = "LEAK" in s, ("warning" in s or "not running" in s)
            self.lbl_leak.config(text=s, fg=ACCENT if bad else (WARN if meh else PRIMARY))
            self.log(("✘ " if bad else ("⚠ " if meh else "✔ ")) + f"Leak test: {s}")
        self.bg("leak", self.engine.leak_test, done=done)

    # ── actions: circuits ────────────────────────────────────
    def refresh_circuits(self, quiet=False):
        def done(circs):
            sel = self.tree_circ.selection()
            self.tree_circ.delete(*self.tree_circ.get_children())

            def hop(h):
                if not h:
                    return "—"
                cc = "BRIDGE" if h["cc"] == "bridge" else (h["cc"] or "??").upper()
                return f"{h['nick']} [{cc}]"
            for c in circs:
                hops = c["hops"]
                guard = hop(hops[0]) if hops else "—"
                middle = " / ".join(hop(h) for h in hops[1:-1]) if len(hops) > 2 else "—"
                exit_ = hop(hops[-1]) if len(hops) > 1 else "—"
                self.tree_circ.insert("", tk.END, iid=c["id"], values=(c["id"], c["purpose"], guard, middle,
                                                                        exit_, c["created"]))
            if sel and self.tree_circ.exists(sel[0]):
                self.tree_circ.selection_set(sel[0])
            self.lbl_circ.config(text=f"{len(circs)} circuits · {datetime.now():%H:%M:%S}")
        if not self.engine.connected:
            if not quiet:
                self.log("Tor is not running.")
            return
        self.bg("circuits", self.engine.circuits, done=done)

    def close_circuit(self):
        sel = self.tree_circ.selection()
        if not sel:
            self.log("Select a circuit first.")
            return
        cid = sel[0]
        self.bg("close-circuit", self.engine.close_circuit, cid,
                done=lambda r: (self.log(f"Circuit {cid} closed."), self.refresh_circuits()))

    # ── actions: routing ─────────────────────────────────────
    def _select_codes(self, lb, codes):
        lb.selection_clear(0, tk.END)
        for cc in codes:
            if cc in COUNTRY_ORDER:
                lb.selection_set(COUNTRY_ORDER.index(cc))

    def _clear_countries(self):
        self.lb_exit.selection_clear(0, tk.END)
        self.lb_excl.selection_clear(0, tk.END)

    def _bridge_mode_changed(self):
        mode = self.var_bridge.get()
        self.txt_bridges.config(state=tk.NORMAL if mode == "custom" else tk.DISABLED,
                                fg=TEXT if mode == "custom" else MUTED)
        ts = bridges_mod.transport_status()
        parts = [f"{t}: {'✔' if p else '✘'}" for t, p in ts.items()]
        need = {"obfs4": "obfs4", "snowflake": "snowflake", "meek": "meek_lite"}.get(mode)
        warn = need and not ts.get(need)
        self.lbl_transports.config(
            text="transports  " + "   ".join(parts) + ("   ← install with ⬇ INSTALL" if warn else ""),
            fg=WARN if warn else MUTED)
        self.lbl_bridge_src.config(text=f"built-in list: {bridges_mod.cache_info()}")

    def fetch_bridges(self):
        if not messagebox.askyesno(TOOL_NAME, "Fetch the current built-in bridge list from\n"
                                   "bridges.torproject.org?\n\nThis request goes over your normal "
                                   "connection (Tor may be blocked), like Tor Browser does.", parent=self):
            return

        def done(res):
            self.log("✔  Bridges updated: " + ", ".join(f"{k} {len(v)}" for k, v in res.items()))
            self._bridge_mode_changed()
        self.bg("fetch-bridges", bridges_mod.fetch_builtin, done=done)

    def _collect_config(self) -> Config:
        c = Config(**self.cfg.to_dict())
        c.bridge_mode = self.var_bridge.get()
        c.custom_bridges = [l for l in self.txt_bridges.get("1.0", tk.END).splitlines() if l.strip()]
        c.exit_countries = [COUNTRY_ORDER[i] for i in self.lb_exit.curselection()]
        c.exclude_countries = [COUNTRY_ORDER[i] for i in self.lb_excl.curselection()]
        c.strict_nodes = self.var_strict.get()
        c.isolate_destinations = self.var_isolate.get()
        c.auto_identity_min = int(self.var_auto.get() or 0)
        c.browser_security = self.var_sec.get()
        c.browser_homepage = self.var_home.get().strip()
        for k, v in self.var_ports.items():
            setattr(c, k, int(v.get()))
        c.allow_lan = self.var_lan.get()
        c.block_forward = self.var_fwd.get()
        c.spoof_mac_on_system = self.var_sys_mac.get()
        c.spoof_hostname_on_system = self.var_sys_host.get()
        c.mac_iface = self.var_iface.get()
        return c.validate()

    def save_routing(self):
        try:
            new = self._collect_config()
        except (ValueError, TypeError) as e:
            messagebox.showerror(TOOL_NAME, f"Invalid setting:\n{e}", parent=self)
            return
        old = self.cfg
        restart_keys = ("bridge_mode", "custom_bridges", "isolate_destinations", "socks_port",
                        "control_port", "trans_port", "dns_port")
        needs_restart = self.engine.connected and any(getattr(old, k) != getattr(new, k) for k in restart_keys)
        live_keys = ("exit_countries", "exclude_countries", "strict_nodes")
        live = self.engine.connected and any(getattr(old, k) != getattr(new, k) for k in live_keys)
        new.save()
        for f in new.to_dict():
            setattr(self.cfg, f, getattr(new, f))
        self.log("✔  Settings saved.")
        self.lbl_routing.config(text=f"saved {datetime.now():%H:%M:%S}", fg=PRIMARY)
        if live:
            def done(msg):
                self.log(f"Exit policy {msg}.")
                self.bg("rconf", self.engine.running_conf, done=self._set_rconf)
            self.bg("apply", self.engine.apply_routing_live, done=done)
        if needs_restart:
            what = "system-wide mode (disable + enable)" if self.engine.mode == "system" else "Tor (STOP + START)"
            self.log(f"⚠  Bridge / port / isolation changes take effect after restarting {what}.")

    def reset_routing(self):
        d = Config()
        self.var_bridge.set(d.bridge_mode)
        self.txt_bridges.config(state=tk.NORMAL)
        self.txt_bridges.delete("1.0", tk.END)
        self._clear_countries()
        self.var_strict.set(d.strict_nodes)
        self.var_isolate.set(d.isolate_destinations)
        self.var_auto.set(str(d.auto_identity_min))
        self.var_sec.set(d.browser_security)
        self.var_home.set(d.browser_homepage)
        for k, v in self.var_ports.items():
            v.set(str(getattr(d, k)))
        self._bridge_mode_changed()
        self.lbl_routing.config(text="defaults loaded — press SAVE & APPLY", fg=WARN)

    # ── actions: system guard ────────────────────────────────
    def _save_guard_opts(self) -> bool:
        try:
            new = Config(**self.cfg.to_dict())
            new.allow_lan = self.var_lan.get()
            new.block_forward = self.var_fwd.get()
            new.spoof_mac_on_system = self.var_sys_mac.get()
            new.spoof_hostname_on_system = self.var_sys_host.get()
            new.mac_iface = self.var_iface.get()
            new.validate()
        except (ValueError, TypeError) as e:
            messagebox.showerror(TOOL_NAME, f"Invalid setting:\n{e}", parent=self)
            return False
        new.save()
        for f in new.to_dict():
            setattr(self.cfg, f, getattr(new, f))
        return True

    def system_on(self):
        missing = privileged.system_mode_requirements()
        if missing:
            messagebox.showerror(TOOL_NAME, "System-wide mode needs:\n  " + "\n  ".join(missing), parent=self)
            return
        if not self._save_guard_opts():
            return
        extra = []
        if self.cfg.spoof_mac_on_system:
            extra.append(f"• randomise the MAC of {self.cfg.mac_iface or 'the default interface'} (brief disconnect)")
        if self.cfg.spoof_hostname_on_system:
            extra.append("• randomise the hostname")
        if self.cfg.block_forward:
            extra.append("• block Docker / VM traffic")
        if not messagebox.askyesno(
                TOOL_NAME,
                "Enable system-wide Tor with kill switch?\n\n"
                "• every TCP connection and DNS query from this computer goes through Tor\n"
                "• UDP, ICMP and IPv6 are blocked (VoIP, games, ping stop working)\n"
                + ("• your LAN stays reachable directly\n" if self.cfg.allow_lan else "• your LAN is blocked too\n")
                + "\n".join(extra) + "\n\nIt stays active after OAnon closes, until you disable it.",
                parent=self):
            return
        self.bg("system-on", self._system_on_run)

    def _system_on_run(self):
        self.engine.enable_system()
        if self.engine.bootstrap >= 100:
            self.engine.health_check()
        self.ui(self._refresh_identity)
        self.ui(self._set_rconf, self.engine.running_conf())

    def system_off(self):
        if not messagebox.askyesno(TOOL_NAME, "Disable system-wide Tor and restore normal networking?\n\n"
                                   "Randomised MAC / hostname are restored as well.", parent=self):
            return

        def run():
            self.engine.disable_system(restore_identity=True)
            self.ui(self._refresh_identity)
        self.bg("system-off", run)

    def _identity_op(self, name, fn, *args):
        def done(out):
            for line in (out or "").splitlines():
                self.log(f"  {line}")
            self._refresh_identity()
            self._refresh_identity_warning()
        self.bg(name, fn, *args, done=done)

    def mac_random(self):
        iface = self.var_iface.get()
        if not iface:
            return
        if self.engine.mode == "system" and not messagebox.askyesno(
                TOOL_NAME, "The connection will drop briefly while the MAC changes. Continue?", parent=self):
            return
        self.log(f"Randomising MAC on {iface}…")
        self._identity_op("mac", privileged.spoof_mac, iface)

    def mac_restore(self):
        self.log(f"Restoring MAC on {self.var_iface.get()}…")
        self._identity_op("mac", privileged.restore_mac, self.var_iface.get())

    def host_random(self):
        self.log("Randomising hostname…")
        self._identity_op("hostname", privileged.spoof_hostname)

    def host_restore(self):
        self.log("Restoring hostname…")
        self._identity_op("hostname", privileged.restore_hostname)

    # ── exit ─────────────────────────────────────────────────
    def safe_exit(self):
        msg = f"Are you sure you want to exit {TOOL_NAME}?"
        if self.engine.mode == "system" or system_mode_active():
            msg += "\n\nSystem-wide Tor + kill switch STAY ACTIVE after exit.\n" \
                   "Run OAnon again (or: OAnon system off) to restore the network."
        elif self.engine.mode == "user" and self.engine.owned:
            msg += "\n\nThe browser and OAnon Tor will be stopped."
        elif self.engine.mode == "user":
            msg += "\n\nTor was started by another OAnon process and keeps running."
        if messagebox.askyesno("Exit", msg, parent=self):
            self.engine.shutdown()
            self.destroy()


def run() -> int:
    try:
        app = OAnonApp()
    except tk.TclError as e:
        raise SystemExit(f"OAnon: cannot open the window, a desktop session is required ({e}). "
                         "The command line works without one: OAnon --help")
    pressed = []
    signal.signal(signal.SIGINT, lambda *_: pressed.append(1))

    def look():
        if not pressed:
            app.after(250, look)
            return
        app.report_callback_exception = lambda *_: None     # an open dialog ends with the window
        app.engine.shutdown()
        app.destroy()

    look()
    app.mainloop()
    return 0
