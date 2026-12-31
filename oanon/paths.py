# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/paths.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Private runtime and config paths.
# Volatile state lives in a 0700 dir on tmpfs ($XDG_RUNTIME_DIR, else /dev/shm), checked to be a real dir owned by us.
# Settings live in ~/.config/oanon (0700).

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

APP = "oanon"

# Root-owned state for the privileged system-wide mode.
SYSTEM_RUN_DIR = Path("/run/oanon")
SYSTEM_STATE_DIR = Path("/var/lib/oanon")
SYSTEM_ACTIVE_MARKER = SYSTEM_RUN_DIR / "active"


def _secure_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"unsafe path (not a real directory): {path}")
    if st.st_uid != os.getuid():
        raise RuntimeError(f"unsafe path (owned by uid {st.st_uid}): {path}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(path, 0o700)
    return path


def runtime_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR")
    if base and os.path.isdir(base) and os.access(base, os.W_OK):
        return _secure_dir(Path(base) / APP)
    if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return _secure_dir(Path(f"/dev/shm/{APP}-{os.getuid()}"))
    return _secure_dir(Path(tempfile.gettempdir()) / f"{APP}-{os.getuid()}")


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return _secure_dir(Path(base) / APP)


def tor_data_dir() -> Path:
    return _secure_dir(runtime_dir() / "tor")


def torrc_path() -> Path:
    return runtime_dir() / "torrc"


def tor_log_path() -> Path:
    return runtime_dir() / "tor.log"


def cookie_path() -> Path:
    return tor_data_dir() / "control_auth_cookie"


def control_info_path() -> Path:
    return runtime_dir() / "control.json"


def browser_profile_dir() -> Path:
    return runtime_dir() / "browser-profile"


def config_file() -> Path:
    return config_dir() / "config.json"


def bridges_cache_file() -> Path:
    return config_dir() / "bridges.json"


def write_private(path: Path, data: str) -> None:
    # Atomically write data to path with mode 0600.
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def wipe_dir(path: Path) -> None:
    # Remove a runtime directory tree (no-op if missing).
    shutil.rmtree(str(path), ignore_errors=True)


def system_mode_active() -> bool:
    return SYSTEM_ACTIVE_MARKER.exists()
