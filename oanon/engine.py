# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/engine.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Engine: owns Tor, the control connection, the browser and system-wide mode.
# GUI and CLI sit on top. Public methods can block; callbacks come from any thread.

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from collections import deque

from . import bridges as bridges_mod
from . import firefox, geo, leaktest, paths, privileged
from .config import Config
from .control import ControlClient, ControlError, parse_kv
from .torrc import TorrcError, build_torrc

NEWNYM_INTERVAL = 10          # Tor rate-limits NEWNYM to one per 10 s
LOOPBACK = "127.0.0.1"


class EngineError(RuntimeError):
    pass


def port_open(port: int, host: str = LOOPBACK, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tor_binary():
    return privileged.find_bin("tor")


def hash_control_password(password: str) -> str:
    # Tor HashedControlPassword (RFC 2440 salted S2K, SHA-1), computed here so it never shows on a command line.
    salt, c = os.urandom(8), 0x60
    count = (16 + (c & 15)) << ((c >> 4) + 6)
    tmp = salt + password.encode()
    h = hashlib.sha1()
    while count:
        chunk = tmp if count > len(tmp) else tmp[:count]
        h.update(chunk)
        count -= len(chunk)
    return "16:" + (salt + bytes([c])).hex().upper() + h.hexdigest().upper()


def _utc_to_local(stamp: str) -> str:
    # Tor reports TIME_CREATED in UTC (2026-12-11T10:29:07.123456).
    from datetime import datetime, timezone
    try:
        dt = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return stamp[:19].replace("T", " ")


class Engine:
    def __init__(self, cfg: Config = None, log=None, on_change=None):
        self.cfg = cfg or Config.load()
        self._log_cb = log or (lambda m: None)
        self._change_cb = on_change or (lambda: None)
        self._lock = threading.RLock()
        self.ctrl = None
        self.mode = "off"                     # off | user | system
        self.owned = False                    # True only if THIS process launched Tor
        self.tor_proc = None
        self.browser = firefox.Browser()
        self.bootstrap = 0
        self.bootstrap_summary = ""
        self.bw = deque(maxlen=180)           # (read, written) bytes per second
        self.bw_total = [0, 0]
        self.exit = {"is_tor": False, "ip": None, "cc": None, "country": None, "city": None, "isp": None}
        self.last_check = None
        self._last_newnym = 0.0
        self._last_auto = time.monotonic()
        self._relay_cache = {}
        self._seen_msgs = {}                  # msg -> [last_logged, suppressed]
        self._stop_evt = threading.Event()
        self._auto_thread = threading.Thread(target=self._auto_loop, name="oanon-auto", daemon=True)
        self._auto_thread.start()

    def startup_checks(self) -> list:
        # Problems left by a crash / reboot / killed process. Logged by the UIs.
        notes = []
        try:
            msg = firefox.cleanup_orphans()
            if msg:
                notes.append(msg)
        except OSError:
            pass
        guard = self.guard_state()
        if guard == "broken":
            notes.append("⚠  System-wide mode is marked active but the nftables kill switch is NOT "
                         "loaded — traffic may leak. Disable and re-enable System Guard.")
        if guard != "on":            # while System Guard is on, randomisation is expected
            from .netinfo import leftover_identity
            for item in leftover_identity():
                cmd = "OAnon hostname restore" if item.startswith("hostname") else "OAnon mac restore"
                notes.append(f"ℹ  {item} — RESTORE in System Guard puts the original back "
                             f"(or: {cmd}).")
        return notes

    def guard_state(self) -> str:
        # 'on' (marker + rules verified) | 'broken' (marker, no rules) | 'rules-only' | 'off'.
        from .netinfo import kill_switch_enforced
        marker, live = paths.system_mode_active(), kill_switch_enforced()
        if marker and live is not False:     # verified, or offline (nothing can leak)
            return "on"
        if marker:
            return "broken"
        return "rules-only" if live else "off"

    # ── plumbing ─────────────────────────────────────────────
    def log(self, msg: str) -> None:
        try:
            self._log_cb(msg)
        except Exception:
            pass

    def changed(self) -> None:
        try:
            self._change_cb()
        except Exception:
            pass

    @property
    def connected(self) -> bool:
        return self.ctrl is not None and self.ctrl.alive

    def _save_control_info(self, info: dict) -> None:
        paths.write_private(paths.control_info_path(), json.dumps(info))

    def _load_control_info(self):
        try:
            return json.loads(paths.control_info_path().read_text())
        except (OSError, ValueError):
            return None

    def _forget_control_info(self) -> None:
        try:
            paths.control_info_path().unlink()
        except OSError:
            pass

    def _connect(self, info: dict, attempts: int = 1) -> ControlClient:
        last = None
        for _ in range(max(1, attempts)):
            try:
                c = ControlClient(LOOPBACK, int(info["port"]))
                c.connect()
                if info.get("password") is not None:
                    c.authenticate(password=info["password"])
                else:
                    c.authenticate(cookie_file=info.get("cookie"))
                return c
            except (OSError, ControlError) as e:
                last = e
                time.sleep(1)
        raise EngineError(f"cannot authenticate to Tor control port {info.get('port')}: {last}")

    def _adopt(self, c: ControlClient, mode: str) -> None:
        old, self.ctrl = self.ctrl, c
        if old is not None and old is not c:
            old.on_close = None
            old.close()
        c.on_event = self._on_event
        c.on_close = lambda cc=c: self._on_ctrl_close(cc)
        self.mode = mode
        try:
            c.set_events(["BW", "STATUS_CLIENT", "NOTICE", "WARN", "ERR"])
        except ControlError as e:
            self.log(f"SETEVENTS failed: {e}")
        self._refresh_bootstrap()
        self.changed()

    def _on_ctrl_close(self, c) -> None:
        if c is not self.ctrl:
            return
        self.ctrl = None
        self.bootstrap = 0
        self.exit.update(is_tor=False)
        if self.mode == "user":
            self.log("Tor control connection closed — Tor has stopped.")
            self.mode = "off"
            self.owned = False
        elif self.mode == "system":
            self.log("Lost the control connection to system-wide Tor (kill switch stays active).")
        self.changed()

    def _on_event(self, etype: str, lines: list) -> None:
        text = lines[0]
        if etype == "BW":
            parts = text.split()
            try:
                r, w = int(parts[1]), int(parts[2])
            except (IndexError, ValueError):
                return
            self.bw.append((r, w))
            self.bw_total[0] += r
            self.bw_total[1] += w
        elif etype == "STATUS_CLIENT":
            if " BOOTSTRAP " in text:
                kv = parse_kv(text)
                try:
                    pct = int(kv.get("PROGRESS", "0"))
                except ValueError:
                    pct = 0
                if pct != self.bootstrap:
                    self.bootstrap = pct
                    self.bootstrap_summary = kv.get("SUMMARY", "")
                    self.log(f"Bootstrapped {pct}%: {self.bootstrap_summary}")
                    self.changed()
            elif "CIRCUIT_ESTABLISHED" in text:
                self.log("Tor: circuit established.")
            elif "CIRCUIT_NOT_ESTABLISHED" in text:
                self.log(f"Tor: circuit NOT established — {parse_kv(text).get('REASON', '?')}")
        elif etype in ("NOTICE", "WARN", "ERR"):
            msg = text.split(" ", 1)[1] if " " in text else text
            if msg.startswith("Bootstrapped"):
                return
            now = time.monotonic()
            seen = self._seen_msgs.get(msg)
            if seen and now - seen[0] < 60:       # Tor repeats some warnings every second
                seen[1] += 1
                return
            extra = f"  (repeated {seen[1]}× in the last minute)" if seen and seen[1] else ""
            if len(self._seen_msgs) > 500:
                self._seen_msgs.clear()
            self._seen_msgs[msg] = [now, 0]
            self.log(f"tor [{etype.lower()}] {msg}{extra}")
            if "it is in ExcludeNodes" in msg and "bridge" in msg:
                self.log("⚠  A bridge is located in a country you excluded. Remove that country "
                         "or choose another bridge type.")

    # ── state ────────────────────────────────────────────────
    def _refresh_bootstrap(self):
        try:
            phase = self.ctrl.getinfo("status/bootstrap-phase")["status/bootstrap-phase"]
            kv = parse_kv(phase)
            self.bootstrap = int(kv.get("PROGRESS", "0"))
            self.bootstrap_summary = kv.get("SUMMARY", "")
        except (ControlError, KeyError, ValueError, AttributeError):
            pass
        return self.bootstrap

    def bootstrap_progress(self):
        if not self.connected:
            return None
        return self._refresh_bootstrap()

    def attach(self) -> bool:
        # Re-attach to an instance started earlier (GUI restart / CLI).
        if self.connected:
            return True
        info = self._load_control_info()
        if not info:
            return False
        if info.get("mode") == "system" and not paths.system_mode_active():
            self._forget_control_info()
            return False
        if not port_open(int(info.get("port", 0))):
            if info.get("mode") == "user":
                self._forget_control_info()
            return False
        try:
            c = self._connect(info)
        except EngineError:
            return False
        self._adopt(c, info.get("mode", "user"))
        self.log(f"Attached to running OAnon Tor ({self.mode} mode).")
        return True

    def running_conf(self) -> dict:
        # What the running Tor actually uses (may differ from saved settings).
        out = {"bridges": self.cfg.bridge_mode, "bridge_count": 0,
               "exit_countries": list(self.cfg.exit_countries)}
        if not self.connected:
            return out
        try:
            g = self.ctrl.getconf("UseBridges", "Bridge", "ExitNodes")
            br = g.get("Bridge", [])
            if g.get("UseBridges") == ["1"] and br:
                kinds = sorted({b.split()[0] if not b[0].isdigit() and not b.startswith("[") else "vanilla" for b in br})
                out["bridges"] = "/".join(kinds)
                out["bridge_count"] = len(br)
            else:
                out["bridges"] = "none"
            ex = ",".join(g.get("ExitNodes", []))
            out["exit_countries"] = sorted({p.strip("{} ").lower() for p in ex.split(",") if p.strip()})
        except ControlError:
            pass
        return out

    def status(self) -> dict:
        rc = self.running_conf()
        return {
            "mode": self.mode,
            "connected": self.connected,
            "bootstrap": self.bootstrap,
            "bootstrap_summary": self.bootstrap_summary,
            "system_guard": paths.system_mode_active(),
            "guard_state": self.guard_state(),
            "browser": self.browser.running,
            "exit": dict(self.exit),
            "socks": f"{LOOPBACK}:{self.cfg.socks_port}",
            "bridges": rc["bridges"],
            "bridge_count": rc["bridge_count"],
            "exit_countries": rc["exit_countries"],
            "bw_total": list(self.bw_total),
            "last_check": self.last_check,
        }

    # ── user-mode Tor ────────────────────────────────────────
    def start(self, wait: bool = True, progress=None) -> None:
        with self._lock:
            if self.connected or self.attach():
                self.log(f"OAnon Tor is already running ({self.mode} mode).")
                return
            tor = tor_binary()
            if not tor:
                raise EngineError("'tor' is not installed — use INSTALL (apt install tor)")
            for name in ("socks_port", "control_port"):
                port = getattr(self.cfg, name)
                if port_open(port):
                    raise EngineError(f"port {port} is already in use by another program "
                                      "(Tor Browser?) — close it or change ports in Routing")
            try:
                br = bridges_mod.bridges_for(self.cfg)
                cookie = str(paths.cookie_path())
                text = build_torrc(self.cfg, br, data_dir=str(paths.tor_data_dir()),
                                   log="stdout", cookie_file=cookie, owner_pid=os.getpid())
            except (TorrcError, ValueError) as e:
                raise EngineError(str(e))
            paths.write_private(paths.torrc_path(), text)
            if br:
                self.log(f"Using {len(br)} {self.cfg.bridge_mode} bridge(s).")
                if self.cfg.exclude_countries:
                    self.log("⚠  With bridges, excluded countries apply to the EXIT only (Tor would "
                             "otherwise refuse bridges it places in those countries and never connect).")
            if self.cfg.exit_countries:
                self.log("Exit countries: " + ", ".join(c.upper() for c in self.cfg.exit_countries))
            self.log(f"Starting OAnon Tor (SOCKS {self.cfg.socks_port}, control {self.cfg.control_port}, no sudo)...")
            logpath = paths.tor_log_path()
            with open(logpath, "wb") as lf:
                os.chmod(logpath, 0o600)
                self.tor_proc = subprocess.Popen([tor, "-f", str(paths.torrc_path())],
                                                 stdin=subprocess.DEVNULL, stdout=lf,
                                                 stderr=subprocess.STDOUT, start_new_session=True)
            info = {"mode": "user", "port": self.cfg.control_port, "cookie": cookie,
                    "pid": self.tor_proc.pid}
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if self.tor_proc.poll() is not None:
                    tail = self._log_tail()
                    self.tor_proc = None
                    raise EngineError("tor exited during startup" + (f":\n{tail}" if tail else ""))
                if port_open(self.cfg.control_port) and os.path.exists(cookie):
                    break
                time.sleep(0.3)
            try:
                c = self._connect(info, attempts=5)
            except EngineError:
                proc, self.tor_proc = self.tor_proc, None
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise
            try:
                c.take_ownership()          # tor exits if OAnon dies (no orphans)
            except ControlError as e:
                self.log(f"TAKEOWNERSHIP failed: {e}")
            self._save_control_info(info)
            self.bw.clear()
            self.bw_total = [0, 0]
            self._adopt(c, "user")
            self.owned = True
            self.log("Tor process launched.")
        if wait:
            self.wait_bootstrap(progress=progress)

    def _log_tail(self, n: int = 8) -> str:
        try:
            lines = paths.tor_log_path().read_text(errors="replace").strip().splitlines()
            return "\n".join(lines[-n:])
        except OSError:
            return ""

    def wait_bootstrap(self, timeout: float = None, progress=None) -> bool:
        if timeout is None:
            timeout = 300 if self.cfg.bridge_mode != "none" else 150
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            if not self.connected:
                return False
            pct = self._refresh_bootstrap()
            if progress:
                progress(pct, self.bootstrap_summary)
            if pct >= 100:
                self.log(f"✔  Tor circuit ready after {time.monotonic() - start:.0f}s.")
                self.changed()
                return True
            time.sleep(1)
        self.log("Tor is still bootstrapping — the circuit is slow (check bridges / network).")
        return False

    def stop(self) -> None:
        with self._lock:
            if self.mode == "system":
                raise EngineError("system-wide mode is active — disable it in System Guard")
            c = self.ctrl
            if c is None and not self.attach():
                self.log("No OAnon Tor process to stop (system tor is left untouched).")
                return
            c = self.ctrl
            c.on_close = None
            try:
                c.signal("SHUTDOWN")
            except ControlError:
                pass
            proc, self.tor_proc = self.tor_proc, None
            if proc is not None:
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
            if self.ctrl is not None:
                self.ctrl.on_close = None
                self.ctrl.close()
                self.ctrl = None
            self.mode = "off"
            self.owned = False
            self.bootstrap = 0
            self.exit = {k: None for k in self.exit}
            self.exit["is_tor"] = False
            self._forget_control_info()
            self.log("OAnon Tor stopped.")
            self.changed()

    # ── identity ─────────────────────────────────────────────
    def new_identity(self):
        if not self.connected:
            return False, "Tor is not running."
        # Tor ignores NEWNYM within 10 s of the last one from ANY controller,
        # so the timestamp is shared between OAnon processes.
        stamp = paths.runtime_dir() / "last_newnym"
        try:
            shared = float(stamp.read_text())
        except (OSError, ValueError):
            shared = 0.0
        wait = NEWNYM_INTERVAL - (time.time() - shared)
        if wait > 0:
            return False, f"Tor allows one new identity every {NEWNYM_INTERVAL}s — wait {wait:.0f}s."
        wait = NEWNYM_INTERVAL - (time.monotonic() - self._last_newnym)
        if wait > 0:
            return False, f"Tor allows one new identity every {NEWNYM_INTERVAL}s — wait {wait:.0f}s."
        try:
            self.ctrl.signal("NEWNYM")
        except ControlError as e:
            return False, f"NEWNYM failed: {e}"
        self._last_newnym = self._last_auto = time.monotonic()
        try:
            paths.write_private(stamp, str(time.time()))
        except OSError:
            pass
        self._relay_cache.clear()
        return True, "New identity granted (new circuits for new connections)."

    def _auto_loop(self):
        while not self._stop_evt.wait(5):
            mins = self.cfg.auto_identity_min
            if mins <= 0 or not self.connected or self.bootstrap < 100:
                self._last_auto = time.monotonic()
                continue
            if time.monotonic() - self._last_auto >= mins * 60:
                ok, msg = self.new_identity()
                self.log(f"[auto] {msg}")
                if ok:
                    threading.Thread(target=self._safe_health, daemon=True).start()

    def _safe_health(self):
        try:
            self.health_check()
        except Exception as e:
            self.log(f"Health check error: {e}")

    # ── health / geo ─────────────────────────────────────────
    def country_of(self, ip: str):
        if not self.connected:
            return None
        try:
            ipaddress.ip_address(ip)
            v = self.ctrl.getinfo(f"ip-to-country/{ip}").get(f"ip-to-country/{ip}")
            return None if v in (None, "??", "") else v.lower()
        except (ControlError, ValueError):
            return None

    def health_check(self) -> dict:
        if not self.connected and not self.attach():
            self.exit = {"is_tor": False, "ip": None, "cc": None, "country": None, "city": None, "isp": None}
            self.changed()
            self.log("✘  OAnon Tor is not running.")
            return dict(self.exit)
        if self._refresh_bootstrap() < 100:
            self.log("Tor is up but the circuit is not ready yet — wait and check again.")
        iso = "oanon-health"
        is_tor, ip = False, None
        for attempt in range(1, 4):
            try:
                is_tor, ip = geo.check_tor(self.cfg.socks_port, isolation=iso)
                break
            except Exception as e:
                self.log(f"Tor check attempt {attempt}/3 failed: {e}")
                time.sleep(3)
        country = city = isp = cc = None
        if ip:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                ip = None
        if ip:
            cc = self.country_of(ip)
            country, city, isp = geo.geo_details(ip, self.cfg.socks_port, isolation=iso)
            if not country and cc:
                from .countries import COUNTRIES
                country = COUNTRIES.get(cc, cc.upper())
        self.exit = {"is_tor": is_tor, "ip": ip, "cc": cc, "country": country, "city": city, "isp": isp}
        self.last_check = time.strftime("%H:%M:%S")
        if is_tor:
            where = ", ".join(x for x in (city, country or (cc or "").upper()) if x)
            self.log(f"✔  Routed through Tor — exit {ip}" + (f" ({where})" if where else ""))
        elif ip:
            self.log(f"⚠  check.torproject.org says this is NOT a Tor exit ({ip})!")
        else:
            self.log("Tor check timed out — circuit may still be building.")
        self.changed()
        return dict(self.exit)

    def leak_test(self) -> list:
        if not self.connected:
            self.attach()
        return leaktest.run(self)

    # ── circuits ─────────────────────────────────────────────
    def _relay(self, fp: str):
        if fp in self._relay_cache:
            return self._relay_cache[fp]
        nick, ip, cc, bridge = None, None, None, False
        try:
            ns = self.ctrl.getinfo(f"ns/id/{fp}").get(f"ns/id/{fp}", "")
            for line in ns.splitlines():
                if line.startswith("r "):
                    f = line.split()
                    nick, ip = f[1], f[6]
                    break
        except ControlError:
            bridge = True                     # bridges are not in the consensus
        if ip:
            cc = self.country_of(ip)
        rec = (nick, ip, "bridge" if bridge else cc)
        self._relay_cache[fp] = rec
        return rec

    def circuits(self) -> list:
        if not self.connected:
            return []
        raw = self.ctrl.getinfo("circuit-status").get("circuit-status", "")
        out = []
        for line in raw.splitlines():
            f = line.split()
            if len(f) < 3 or f[1] != "BUILT":
                continue
            kv = parse_kv(" ".join(f[3:]))
            if "ONEHOP_TUNNEL" in kv.get("BUILD_FLAGS", ""):
                continue                      # directory fetches, not user traffic
            hops = []
            for hop in f[2].split(","):
                fp, _, nick = hop.lstrip("$").partition("~")
                rnick, ip, cc = self._relay(fp)
                hops.append({"fp": fp, "nick": nick or rnick or fp[:8], "ip": ip, "cc": cc})
            out.append({"id": f[0], "purpose": kv.get("PURPOSE", ""), "flags": kv.get("BUILD_FLAGS", ""),
                        "created": _utc_to_local(kv.get("TIME_CREATED", "")), "hops": hops})
        return out

    def close_circuit(self, cid: str) -> None:
        if not cid.isdigit():
            raise EngineError("bad circuit id")
        self.ctrl.command(f"CLOSECIRCUIT {cid}")

    def traffic_totals(self):
        if not self.connected:
            return None
        try:
            d = self.ctrl.getinfo("traffic/read", "traffic/written")
            return int(d["traffic/read"]), int(d["traffic/written"])
        except (ControlError, KeyError, ValueError):
            return None

    # ── routing (live) ───────────────────────────────────────
    def apply_routing_live(self) -> str:
        # Push exit/exclude settings into the running Tor without restart.
        if not self.connected:
            return "saved (applies on next start)"
        from .countries import torrc_set
        bridged = bool(self.running_conf()["bridge_count"])
        kv = {
            "ExitNodes": torrc_set(self.cfg.exit_countries),
            "ExcludeNodes": "" if bridged else torrc_set(self.cfg.exclude_countries),
            "ExcludeExitNodes": torrc_set(self.cfg.exclude_countries),
            "StrictNodes": "1" if self.cfg.strict_nodes and not bridged else "0",
        }
        if bridged and self.cfg.exclude_countries:
            self.log("⚠  Bridges in use: excluded countries are applied to the exit only.")
        self.ctrl.setconf(**kv)
        self._last_newnym = 0
        try:
            (paths.runtime_dir() / "last_newnym").unlink()
        except OSError:
            pass
        self.new_identity()
        return "applied live (new circuits use the new exit policy)"

    # ── system-wide mode ─────────────────────────────────────
    def enable_system(self, progress=None) -> None:
        if paths.system_mode_active():
            raise EngineError("system-wide mode is already active — disable it first")
        missing = privileged.system_mode_requirements()
        if missing:
            raise EngineError("missing: " + "; ".join(missing))
        if self.mode == "user":
            self.log("Stopping browser-mode Tor before switching to system-wide mode...")
            self.stop()
        if port_open(self.cfg.socks_port) or port_open(self.cfg.control_port):
            if not paths.system_mode_active():
                raise EngineError(f"ports {self.cfg.socks_port}/{self.cfg.control_port} are busy")
        user, _ = privileged.tor_user()
        password = secrets.token_hex(24)
        try:
            br = bridges_mod.bridges_for(self.cfg)
            text = build_torrc(self.cfg, br, data_dir=str(privileged.SYSTEM_TOR_DIR), log="syslog",
                               hashed_password=hash_control_password(password), system=True,
                               run_as=user, pid_file=str(privileged.SYSTEM_PID_FILE))
        except (TorrcError, ValueError) as e:
            raise EngineError(str(e))
        iface = ""
        if self.cfg.spoof_mac_on_system:
            from .netinfo import default_iface
            iface = self.cfg.mac_iface or default_iface() or ""
        host = ""
        if self.cfg.spoof_hostname_on_system:
            from .netinfo import random_hostname
            host = random_hostname()
        self.log("Enabling system-wide Tor + kill switch (authentication required)...")
        out = privileged.enable_system_mode(self.cfg, text, owner_uid=os.getuid(),
                                            mac_iface=iface, new_hostname=host)
        for line in out.splitlines():
            self.log(f"  {line}")
        info = {"mode": "system", "port": self.cfg.control_port, "password": password}
        self._save_control_info(info)
        c = self._connect(info, attempts=30)
        self.bw.clear()
        self.bw_total = [0, 0]
        self._adopt(c, "system")
        self.log("✔  Kill switch active: only Tor can reach the network.")
        self.wait_bootstrap(progress=progress)

    def disable_system(self, restore_identity: bool = True) -> None:
        if self.ctrl is not None:
            self.ctrl.on_close = None
            self.ctrl.close()
            self.ctrl = None
        self.log("Disabling system-wide mode (authentication required)...")
        out = privileged.disable_system_mode(restore_identity=restore_identity)
        for line in out.splitlines():
            self.log(f"  {line}")
        self._forget_control_info()
        self.mode = "off"
        self.bootstrap = 0
        self.exit = {"is_tor": False, "ip": None, "cc": None, "country": None, "city": None, "isp": None}
        self.log("Network restored to normal (direct) routing.")
        self.changed()

    # ── browser ──────────────────────────────────────────────
    def start_browser(self) -> None:
        if self.browser.running:
            raise EngineError("Browser already running.")
        if not self.connected and not self.attach():
            raise EngineError("⚠  Tor is not running — start Tor first!")
        pid = self.browser.start(self.cfg.socks_port, self.cfg.browser_security, self.cfg.browser_homepage)
        self.log(f"Browser started (pid {pid}, security level: {self.cfg.browser_security}, "
                 "fresh profile on tmpfs).")
        self.changed()

    def stop_browser(self) -> None:
        if not self.browser.running:
            return
        self.browser.stop()
        self.log("Browser stopped — profile wiped.")
        self.changed()

    def tick(self) -> None:
        # Periodic housekeeping (GUI: every second).
        if self.browser.reap():
            self.log("Browser was closed — profile wiped.")
            self.changed()
        if self.tor_proc is not None and self.tor_proc.poll() is not None:
            self.tor_proc = None

    def shutdown(self) -> None:
        self._stop_evt.set()
        self.stop_browser()
        if self.mode == "user" and self.owned:
            try:
                self.stop()
            except Exception:
                pass
        elif self.ctrl is not None:          # attached to someone else's Tor: just detach
            self.ctrl.on_close = None
            self.ctrl.close()
