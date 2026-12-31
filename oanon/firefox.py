# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/firefox.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Hardened throw-away Firefox profile routed through Tor.
# Fresh profile on tmpfs for every launch, wiped when the browser stops.

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time

from . import paths

FIREFOX_NAMES = ("firefox-esr", "firefox", "firefox-bin", "librewolf")


def firefox_binary():
    for name in FIREFOX_NAMES:
        p = shutil.which(name)
        if p:
            return p
    return None


def _base_prefs(socks_port: int) -> dict:
    return {
        # ── proxy: everything through Tor, DNS remote, no direct fallback ──
        "network.proxy.type": 1,
        "network.proxy.socks": "127.0.0.1",
        "network.proxy.socks_port": socks_port,
        "network.proxy.socks_version": 5,
        "network.proxy.socks_remote_dns": True,
        "network.proxy.no_proxies_on": "",
        "network.proxy.allow_hijacking_localhost": True,
        "network.proxy.failover_direct": False,
        "network.proxy.allow_bypass": False,
        "network.trr.mode": 5,
        "network.dns.disableIPv6": True,
        "network.http.http3.enable": False,
        "network.gio.supported-protocols": "",
        # ── WebRTC / media: the classic real-IP leak ──
        "media.peerconnection.enabled": False,
        "media.peerconnection.ice.default_address_only": True,
        "media.peerconnection.ice.no_host": True,
        "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
        "media.navigator.enabled": False,
        "media.eme.enabled": False,
        "media.gmp-provider.enabled": False,
        "media.gmp-widevinecdm.enabled": False,
        # ── no pre-connections that bypass user intent ──
        "network.dns.disablePrefetch": True,
        "network.dns.disablePrefetchFromHTTPS": True,
        "network.prefetch-next": False,
        "network.predictor.enabled": False,
        "network.predictor.enable-prefetch": False,
        "network.http.speculative-parallel-limit": 0,
        "browser.urlbar.speculativeConnect.enabled": False,
        "browser.places.speculativeConnect.enabled": False,
        "network.captive-portal-service.enabled": False,
        "network.connectivity-service.enabled": False,
        "browser.send_pings": False,
        "beacon.enabled": False,
        # ── fingerprinting / isolation ──
        "privacy.resistFingerprinting": True,
        "privacy.resistFingerprinting.letterboxing": True,
        "privacy.firstparty.isolate": True,
        "privacy.trackingprotection.enabled": True,
        "privacy.trackingprotection.socialtracking.enabled": True,
        "browser.contentblocking.category": "strict",
        "network.cookie.cookieBehavior": 1,
        "network.http.referer.XOriginPolicy": 2,
        "network.http.referer.XOriginTrimmingPolicy": 2,
        "dom.battery.enabled": False,
        "geo.enabled": False,
        "geo.provider.network.url": "",
        "permissions.default.geo": 2,
        "permissions.default.camera": 2,
        "permissions.default.microphone": 2,
        "permissions.default.desktop-notification": 2,
        "network.IDN_show_punycode": True,
        "dom.security.https_only_mode": True,
        "pdfjs.enableScripting": False,
        # ── nothing written to disk, nothing remembered ──
        "browser.privatebrowsing.autostart": True,
        "browser.cache.disk.enable": False,
        "browser.cache.offline.enable": False,
        "places.history.enabled": False,
        "signon.rememberSignons": False,
        "browser.formfill.enable": False,
        "privacy.sanitize.sanitizeOnShutdown": True,
        "privacy.clearOnShutdown.cache": True,
        "privacy.clearOnShutdown.cookies": True,
        "privacy.clearOnShutdown.downloads": True,
        "privacy.clearOnShutdown.formdata": True,
        "privacy.clearOnShutdown.history": True,
        "privacy.clearOnShutdown.sessions": True,
        # ── no phoning home ──
        "toolkit.telemetry.enabled": False,
        "toolkit.telemetry.unified": False,
        "toolkit.telemetry.archive.enabled": False,
        "datareporting.healthreport.uploadEnabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "datareporting.policy.firstRunURL": "",
        "app.shield.optoutstudies.enabled": False,
        "app.normandy.enabled": False,
        "app.update.auto": False,
        "extensions.update.enabled": False,
        "extensions.pocket.enabled": False,
        "browser.discovery.enabled": False,
        "browser.ping-centre.telemetry": False,
        "browser.newtabpage.activity-stream.feeds.telemetry": False,
        "browser.newtabpage.activity-stream.telemetry": False,
        "browser.newtabpage.activity-stream.feeds.topsites": False,
        "browser.newtabpage.activity-stream.showSponsored": False,
        "browser.newtabpage.activity-stream.showSponsoredTopSites": False,
        "browser.safebrowsing.malware.enabled": False,
        "browser.safebrowsing.phishing.enabled": False,
        "browser.safebrowsing.downloads.remote.enabled": False,
        "browser.search.suggest.enabled": False,
        "browser.urlbar.suggest.searches": False,
        "browser.shell.checkDefaultBrowser": False,
        "browser.startup.homepage_override.mstone": "ignore",
        "browser.aboutwelcome.enabled": False,
        "trailhead.firstrun.didSeeAboutWelcome": True,
    }


_LEVEL_PREFS = {
    "standard": {},
    "safer": {
        "webgl.disabled": True,
        "javascript.options.wasm": False,
        "javascript.options.ion": False,
        "javascript.options.baselinejit": False,
        "javascript.options.native_regexp": False,
        "media.autoplay.default": 5,
        "gfx.font_rendering.opentype_svg.enabled": False,
        "mathml.disabled": True,
    },
}
_LEVEL_PREFS["safest"] = dict(_LEVEL_PREFS["safer"], **{"javascript.enabled": False})


def build_prefs(socks_port: int, level: str = "safer") -> dict:
    prefs = _base_prefs(socks_port)
    prefs.update(_LEVEL_PREFS.get(level, _LEVEL_PREFS["safer"]))
    return prefs


def render_user_js(prefs: dict) -> str:
    lines = ["// Generated by OAnon — hardened Tor profile (wiped when the browser stops)"]
    for k, v in prefs.items():
        lines.append(f"user_pref({json.dumps(k)}, {json.dumps(v)});")
    return "\n".join(lines) + "\n"


def write_profile(socks_port: int, level: str):
    prof = paths.browser_profile_dir()
    paths.wipe_dir(prof)
    prof.mkdir(mode=0o700)
    (prof / "user.js").write_text(render_user_js(build_prefs(socks_port, level)), encoding="utf-8")
    os.chmod(prof / "user.js", 0o600)
    return prof


def read_profile_prefs() -> dict:
    # Parse the live profile's user.js (used by the leak test).
    out = {}
    try:
        text = (paths.browser_profile_dir() / "user.js").read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        if line.startswith("user_pref("):
            try:
                k, v = json.loads("[" + line[len("user_pref("):line.rindex(")")] + "]")
                out[k] = v
            except (ValueError, IndexError):
                continue
    return out


# Runs as a tiny detached process next to Firefox. If OAnon dies without
# stopping the browser (kill -9, crash), it closes Firefox and wipes the
# profile. If Firefox exits normally while OAnon lives, OAnon cleans up itself.
_WATCHDOG = r"""
import os, sys, time, signal, shutil
owner, ff, prof = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def alive(p):
    try:
        os.kill(p, 0); return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
while alive(ff):
    if not alive(owner):
        try: os.killpg(ff, signal.SIGTERM)
        except OSError: pass
        for _ in range(60):
            if not alive(ff): break
            time.sleep(0.1)
        else:
            try: os.killpg(ff, signal.SIGKILL)
            except OSError: pass
        shutil.rmtree(prof, ignore_errors=True)
        break
    time.sleep(1)
"""


WATCHDOG_ARG = "__oanon_browser_watchdog__"


def watchdog_argv(owner: int, ff: int, prof: str) -> list:
    # Command that runs the watchdog. In a PyInstaller build sys.executable is the OAnon binary,
    # so it gets the hidden sub-command.
    if getattr(sys, "frozen", False):
        return [sys.executable, WATCHDOG_ARG, str(owner), str(ff), str(prof)]
    return [sys.executable, "-I", "-c", _WATCHDOG, str(owner), str(ff), str(prof)]


def run_watchdog(args) -> int:
    # Entry for the hidden sub-command (frozen builds).
    old = sys.argv
    sys.argv = ["oanon-watchdog"] + [str(a) for a in args[:3]]
    try:
        exec(_WATCHDOG, {"__name__": "__oanon_watchdog__"})
    finally:
        sys.argv = old
    return 0


def _pid_file():
    return paths.runtime_dir() / "browser.pid"


def _cmdline(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def cleanup_orphans() -> str:
    # Close a hardened browser whose OAnon owner is gone and wipe its profile.
    # Returns a message if it cleaned something, else ''.
    prof = paths.browser_profile_dir()
    msg = ""
    try:
        ff, owner = (int(x) for x in _pid_file().read_text().split()[:2])
    except (OSError, ValueError):
        ff = owner = 0
    if ff and _alive(owner):
        return ""                                  # its OAnon owner (maybe us) is alive
    if ff and _alive(ff) and str(prof) in _cmdline(ff):
        try:
            os.killpg(ff, 15)
        except OSError:
            pass
        for _ in range(60):
            if not _alive(ff):
                break
            time.sleep(0.1)
        msg = "closed a hardened browser left running by a previous OAnon session"
    if prof.exists() and not (ff and _alive(ff)):
        paths.wipe_dir(prof)
        msg = msg or "wiped a browser profile left behind by a previous OAnon session"
    try:
        _pid_file().unlink()
    except OSError:
        pass
    return msg


class Browser:
    def __init__(self):
        self.proc = None

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, socks_port: int, level: str, url: str):
        if self.running:
            raise RuntimeError("browser already running")
        ff = firefox_binary()
        if not ff:
            raise RuntimeError("firefox-esr / firefox not found (apt install firefox-esr)")
        prof = write_profile(socks_port, level)
        env = dict(os.environ)
        for k in list(env):
            if k.startswith(("MOZ_", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy")):
                env.pop(k, None)
        env["MOZ_DISABLE_AUTO_SAFE_MODE"] = "1"
        self.proc = subprocess.Popen(
            [ff, "--no-remote", "--new-instance", "--profile", str(prof), url],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            paths.write_private(_pid_file(), f"{self.proc.pid} {os.getpid()}\n")
            subprocess.Popen(watchdog_argv(os.getpid(), self.proc.pid, str(prof)),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        except OSError:
            pass
        return self.proc.pid

    def reap(self) -> bool:
        # Called periodically: if the user closed the window, wipe the profile.
        if self.proc is not None and self.proc.poll() is not None:
            self.proc = None
            paths.wipe_dir(paths.browser_profile_dir())
            try:
                _pid_file().unlink()
            except OSError:
                pass
            return True
        return False

    def stop(self, timeout: float = 6.0):
        p, self.proc = self.proc, None
        if p is not None and p.poll() is None:
            try:
                os.killpg(p.pid, 15)
            except OSError:
                p.terminate()
            try:
                p.wait(timeout=timeout)
            except Exception:
                try:
                    os.killpg(p.pid, 9)
                except OSError:
                    pass
        paths.wipe_dir(paths.browser_profile_dir())
        try:
            _pid_file().unlink()
        except OSError:
            pass
