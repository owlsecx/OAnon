# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/cli.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Command-line interface: every GUI action is scriptable.

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time

from . import bridges as bridges_mod
from . import netinfo, privileged
from .colour_design_system import C, clr, set_no_color
from .config import BRIDGE_MODES, Config
from .countries import COUNTRIES, normalize_codes
from .engine import Engine, EngineError
from .identity_constants import DEVELOPER, EDITION, TOOL_NAME, VERSION, WEBSITE
from .leaktest import summary as leak_summary
from .paths import system_mode_active

STATUS_COLOURS = {"PASS": C.GREEN, "FAIL": C.RED, "WARN": C.ORANGE, "INFO": C.CYAN, "SKIP": C.GRAY}


def _ts():
    return time.strftime("%H:%M:%S")


def _log(msg):
    print(f"{clr(f'[{_ts()}]', C.GRAY)} {msg}", flush=True)


def _ok(msg):
    print(clr("✔ ", C.GREEN) + msg, flush=True)


def _err(msg):
    print(clr("✘ ", C.RED) + str(msg), file=sys.stderr, flush=True)


def _human(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def _engine(quiet=True):
    return Engine(Config.load(), log=(lambda m: None) if quiet else _log)


def _need_running(e):
    if not e.attach():
        raise EngineError("OAnon Tor is not running (start it with:  OAnon start)")


# ── commands ─────────────────────────────────────────────────
def cmd_start(a):
    cfg = Config.load()
    if a.bridges:
        cfg.bridge_mode = a.bridges
    if a.exit is not None:
        cfg.exit_countries = normalize_codes(a.exit)
    cfg.validate()
    e = Engine(cfg, log=_log)
    if e.attach():
        _ok(f"OAnon Tor is already running ({e.mode} mode) — SOCKS 127.0.0.1:{cfg.socks_port}")
        e.shutdown()                       # detach only; we do not own it
        return 0

    def progress(pct, summ):
        pass

    stop = {"flag": False}

    def _sig(*_):
        stop["flag"] = True
    try:
        e.start(wait=not a.no_wait, progress=progress)
    except KeyboardInterrupt:
        print()
        e.shutdown()
        _err("interrupted during startup — Tor stopped")
        return 130
    if not e.connected:
        e.shutdown()
        return 1
    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    if a.check:
        e.health_check()
    if a.browser:
        e.start_browser()
    _ok(f"SOCKS5 proxy ready on 127.0.0.1:{cfg.socks_port}  (Ctrl+C to stop)")
    while not stop["flag"] and e.connected:
        e.tick()
        time.sleep(0.5)
    print()
    e.shutdown()
    return 0


def cmd_stop(a):
    e = _engine(quiet=False)
    if system_mode_active():
        raise EngineError("system-wide mode is active — use:  OAnon system off")
    e.stop()
    return 0


def cmd_status(a):
    e = _engine()
    e.attach()
    st = e.status()
    st["traffic"] = e.traffic_totals()
    if a.json:
        print(json.dumps(st, indent=2))
        return 0
    mode = {"off": clr("OFF", C.RED), "user": clr("browser mode", C.GREEN),
            "system": clr("SYSTEM-WIDE + kill switch", C.GREEN + C.BOLD)}[st["mode"]]
    print(f"{'Tor':<12} {mode}")
    if st["connected"]:
        print(f"{'Bootstrap':<12} {st['bootstrap']}%  {st['bootstrap_summary']}")
        print(f"{'SOCKS':<12} {st['socks']}")
        print(f"{'Bridges':<12} {st['bridges']}" + (f" ({st['bridge_count']})" if st['bridge_count'] else ""))
        print(f"{'Exit pref':<12} {', '.join(c.upper() for c in st['exit_countries']) or 'any'}")
        if st["traffic"]:
            print(f"{'Traffic':<12} ↓ {_human(st['traffic'][0])}  ↑ {_human(st['traffic'][1])}")
    gs = st["guard_state"]
    label_ = {"on": clr("ACTIVE (rules verified)", C.GREEN), "off": clr("off", C.GRAY),
              "broken": clr("BROKEN — marked active but rules NOT loaded, traffic may leak", C.RED + C.BOLD),
              "rules-only": clr("rules loaded but OAnon state missing", C.ORANGE)}[gs]
    print(f"{'Kill switch':<12} {label_}")
    for note in e.startup_checks():
        print(clr(note, C.ORANGE))
    return 0


def cmd_check(a):
    e = _engine(quiet=a.json)
    _need_running(e)
    ex = e.health_check()
    if a.json:
        print(json.dumps(ex, indent=2))
    else:
        tag = clr("✔ USING Owl (Tor)", C.GREEN) if ex["is_tor"] else clr("✘ NOT USING Tor", C.RED)
        print(tag)
        for k in ("ip", "country", "city", "isp"):
            print(f"  {k.upper():<8} {ex.get(k) or 'N/A'}")
    return 0 if ex["is_tor"] else 2


def cmd_leaktest(a):
    e = _engine()
    e.attach()
    res = e.leak_test()
    if a.json:
        print(json.dumps([r.as_dict() for r in res], indent=2))
    else:
        for r in res:
            print(f"  {clr(f'{r.status:<5}', STATUS_COLOURS.get(r.status, ''))} {r.name:<20} {r.detail}")
        s = leak_summary(res)
        print("\n" + clr(s, C.RED if "LEAK" in s else (C.YELLOW if "not running" in s else C.GREEN)))
    if res and res[0].name == "Tor process" and res[0].status == "FAIL":
        return 1
    return 3 if any(r.status == "FAIL" for r in res) else 0


def cmd_newnym(a):
    e = _engine()
    _need_running(e)
    ok, msg = e.new_identity()
    (_ok if ok else _err)(msg)
    return 0 if ok else 1


def cmd_circuits(a):
    e = _engine()
    _need_running(e)
    circs = e.circuits()
    if a.json:
        print(json.dumps(circs, indent=2))
        return 0
    if not circs:
        print("no built circuits yet")
    for c in circs:
        path = clr(" → ", C.GRAY).join(
            f"{h['nick']}{clr('[' + ('BRIDGE' if h['cc'] == 'bridge' else (h['cc'] or '??').upper()) + ']', C.CYAN)}" for h in c["hops"])
        print(f"  #{c['id']:<5} {c['purpose']:<14} {path}")
    return 0


def cmd_system(a):
    e = _engine(quiet=False)
    if a.action == "status":
        gs = e.guard_state()
        print("System-wide Tor + kill switch: " + {
            "on": clr("ACTIVE (rules verified)", C.GREEN), "off": clr("off", C.GRAY),
            "broken": clr("BROKEN — marked active but rules NOT loaded", C.RED),
            "rules-only": clr("rules loaded, state missing", C.ORANGE)}[gs])
        for note in e.startup_checks():
            print(clr(note, C.ORANGE))
        missing = privileged.system_mode_requirements()
        if missing:
            print("missing: " + "; ".join(missing))
        return 0
    if a.action == "on":
        cfg = e.cfg
        if a.allow_lan:
            cfg.allow_lan = True
        if a.mac:
            cfg.spoof_mac_on_system = True
        if a.hostname:
            cfg.spoof_hostname_on_system = True
        e.attach()
        e.enable_system()
        _ok("system-wide Tor active — every connection now goes through Tor or nowhere")
        return 0
    e.disable_system(restore_identity=not a.keep_identity)
    _ok("network restored")
    return 0


def cmd_mac(a):
    iface = a.iface or Config.load().mac_iface or netinfo.default_iface()
    if not iface:
        raise EngineError("no network interface found")
    if a.action == "show":
        for i in ([iface] if a.iface else netinfo.interfaces()):
            perm = netinfo.permanent_mac(i)
            cur = netinfo.current_mac(i)
            flag = clr(" (spoofed)", C.ORANGE) if perm and cur and perm != cur else ""
            print(f"  {i:<14} current {cur}  permanent {perm or '?'}{flag}  [{netinfo.iface_state(i)}]")
        return 0
    if a.action == "random":
        print(privileged.spoof_mac(iface, a.set or ""))
    else:
        print(privileged.restore_mac(iface if a.iface else ""))
    return 0


def cmd_hostname(a):
    if a.action == "show":
        print(netinfo.hostname())
        return 0
    if a.action == "random":
        print(privileged.spoof_hostname(a.set or ""))
    else:
        print(privileged.restore_hostname())
    return 0


def cmd_bridges(a):
    if a.action == "fetch":
        res = bridges_mod.fetch_builtin()
        _ok("fetched: " + ", ".join(f"{k} {len(v)}" for k, v in res.items()))
        return 0
    if a.action == "status":
        print(f"source: {bridges_mod.cache_info()}")
        for t, path in bridges_mod.transport_status().items():
            print(f"  {t:<10} {clr(path, C.GREEN) if path else clr('not installed', C.RED)}")
        return 0
    kind = a.kind or Config.load().bridge_mode
    lines = bridges_mod.bridges_for(Config(bridge_mode=kind, custom_bridges=Config.load().custom_bridges)) \
        if kind != "none" else []
    for l in lines:
        print(l)
    return 0


def cmd_countries(a):
    for cc, name in sorted(COUNTRIES.items(), key=lambda kv: kv[1]):
        print(f"  {cc}  {name}")
    return 0


def cmd_config(a):
    cfg = Config.load()
    if a.action == "show":
        print(json.dumps(cfg.to_dict(), indent=2))
    elif a.action == "set":
        cfg.set_key(a.key, a.value)
        cfg.save()
        _ok(f"{a.key} = {getattr(cfg, a.key)!r}")
    elif a.action == "reset":
        Config().save()
        _ok("settings reset to defaults")
    return 0


def cmd_install(a):
    missing = privileged.missing_packages()
    if not missing:
        _ok("all dependencies are installed")
        return 0
    print("installing: " + " ".join(missing))
    print(privileged.install_packages(missing))
    return 0


def cmd_gui(a):
    from .gui.app import run
    return run()


# ── parser ───────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="OAnon",
        description=f"{TOOL_NAME} {EDITION} v{VERSION} — Tor privacy & anonymity control center",
        epilog=f"{DEVELOPER} · {WEBSITE}   (no command = open the GUI)",
    )
    p.add_argument("--version", action="version", version=f"OAnon {VERSION} {EDITION}")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    s = sub.add_parser("gui", help="open the control center (default)")
    s.set_defaults(fn=cmd_gui)

    s = sub.add_parser("start", help="run a private Tor instance in the foreground (Ctrl+C stops)")
    s.add_argument("--bridges", choices=BRIDGE_MODES, help="override bridge mode for this run")
    s.add_argument("--exit", metavar="CC[,CC]", help="exit countries for this run, e.g. de,nl,ch")
    s.add_argument("--browser", action="store_true", help="also open the hardened browser")
    s.add_argument("--check", action="store_true", help="run a health check once bootstrapped")
    s.add_argument("--no-wait", action="store_true", help="do not wait for bootstrap")
    s.set_defaults(fn=cmd_start)

    s = sub.add_parser("stop", help="stop the running OAnon Tor (browser mode)")
    s.set_defaults(fn=cmd_stop)

    for name, fn, hlp in (("status", cmd_status, "show what is running"),
                          ("check", cmd_check, "health check: Tor routing + exit IP/geo"),
                          ("leaktest", cmd_leaktest, "DNS / IPv6 / UDP / WebRTC / routing leak test"),
                          ("circuits", cmd_circuits, "list built circuits with relay countries")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--json", action="store_true")
        s.set_defaults(fn=fn)

    s = sub.add_parser("newnym", help="new identity (fresh circuits)")
    s.set_defaults(fn=cmd_newnym)

    s = sub.add_parser("system", help="system-wide Tor + nftables kill switch (root via pkexec)")
    s.add_argument("action", choices=("on", "off", "status"))
    s.add_argument("--allow-lan", action="store_true", help="keep LAN reachable directly")
    s.add_argument("--mac", action="store_true", help="randomise the MAC address on enable")
    s.add_argument("--hostname", action="store_true", help="randomise the hostname on enable")
    s.add_argument("--keep-identity", action="store_true", help="off: do not restore MAC/hostname")
    s.set_defaults(fn=cmd_system)

    s = sub.add_parser("mac", help="show / randomise / restore the MAC address")
    s.add_argument("action", choices=("show", "random", "restore"))
    s.add_argument("--iface", help="interface (default: the default-route interface)")
    s.add_argument("--set", metavar="MAC", help="random: use this MAC instead of a random one")
    s.set_defaults(fn=cmd_mac)

    s = sub.add_parser("hostname", help="show / randomise / restore the hostname")
    s.add_argument("action", choices=("show", "random", "restore"))
    s.add_argument("--set", metavar="NAME", help="random: use this name")
    s.set_defaults(fn=cmd_hostname)

    s = sub.add_parser("bridges", help="list / fetch built-in bridges, transport status")
    s.add_argument("action", choices=("list", "fetch", "status"))
    s.add_argument("--kind", choices=BRIDGE_MODES)
    s.set_defaults(fn=cmd_bridges)

    s = sub.add_parser("countries", help="country codes for --exit / settings")
    s.set_defaults(fn=cmd_countries)

    s = sub.add_parser("config", help="show / set / reset settings")
    s.add_argument("action", choices=("show", "set", "reset"))
    s.add_argument("key", nargs="?")
    s.add_argument("value", nargs="?")
    s.set_defaults(fn=cmd_config)

    s = sub.add_parser("install", help="install tor, transports, nftables, firefox-esr (apt)")
    s.set_defaults(fn=cmd_install)
    return p


def main(argv=None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    if a.no_color:
        set_no_color(True)
    if not a.cmd:
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            return cmd_gui(a)
        p.print_help()
        return 0
    if a.cmd == "config" and a.action == "set" and (a.key is None or a.value is None):
        p.error("config set needs KEY VALUE")
    try:
        return a.fn(a) or 0
    except (EngineError, privileged.PrivError, ValueError, KeyError, OSError) as e:
        _err(e)
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130
