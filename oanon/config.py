# ============================================================
# PROJECT   : OWL OS PROJECT
# TOOL      : OAnon Control Center PRO
# FILE      : oanon/config.py
# CATEGORY  : Privacy / Anonymity
# DEVELOPER : khaled.s.haddad
# WEBSITE   : https://owlsec.org
# YEAR      : 2026
# VERSION   : v2.0.0 PRO
# LICENSE   : GPL-3.0
# ============================================================

# Persistent settings (~/.config/oanon/config.json, mode 0600).

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields

from . import paths
from .countries import normalize_codes

BRIDGE_MODES = ("none", "obfs4", "snowflake", "meek", "custom")
SECURITY_LEVELS = ("standard", "safer", "safest")


@dataclass
class Config:
    # Dedicated ports so we never fight the system tor service.
    socks_port: int = 9150
    control_port: int = 9151
    trans_port: int = 9140          # system-wide mode only
    dns_port: int = 9153            # system-wide mode only

    bridge_mode: str = "none"
    custom_bridges: list = field(default_factory=list)

    exit_countries: list = field(default_factory=list)
    exclude_countries: list = field(default_factory=list)
    strict_nodes: bool = False
    isolate_destinations: bool = True

    auto_identity_min: int = 0      # 0 = off

    browser_security: str = "safer"
    browser_homepage: str = "https://check.torproject.org/"

    # System-wide (kill switch) mode
    allow_lan: bool = False
    block_forward: bool = True      # containers / VMs cannot bypass Tor
    mac_iface: str = ""
    spoof_mac_on_system: bool = False
    spoof_hostname_on_system: bool = False

    # ── validation ───────────────────────────────────────────
    def validate(self) -> "Config":
        for name in ("socks_port", "control_port", "trans_port", "dns_port"):
            v = int(getattr(self, name))
            if not 1024 <= v <= 65535:
                raise ValueError(f"{name} must be 1024-65535 (got {v})")
            setattr(self, name, v)
        ports = [self.socks_port, self.control_port, self.trans_port, self.dns_port]
        if len(set(ports)) != len(ports):
            raise ValueError("socks/control/trans/dns ports must all differ")
        if self.bridge_mode not in BRIDGE_MODES:
            raise ValueError(f"bridge_mode must be one of {BRIDGE_MODES}")
        if self.browser_security not in SECURITY_LEVELS:
            raise ValueError(f"browser_security must be one of {SECURITY_LEVELS}")
        self.exit_countries = normalize_codes(self.exit_countries)
        self.exclude_countries = normalize_codes(self.exclude_countries)
        clash = set(self.exit_countries) & set(self.exclude_countries)
        if clash:
            raise ValueError(f"country both allowed and excluded: {', '.join(sorted(clash))}")
        self.auto_identity_min = max(0, int(self.auto_identity_min))
        from .bridges import parse_bridge_line  # local: avoid import cycle
        self.custom_bridges = [parse_bridge_line(l) for l in self.custom_bridges if str(l).strip()]
        hp = str(self.browser_homepage).strip()
        if not (hp.startswith("https://") or hp in ("about:blank", "about:home")) or any(c.isspace() for c in hp):
            raise ValueError("browser_homepage must be an https:// URL (or about:blank)")
        self.browser_homepage = hp
        if self.mac_iface and not _iface_ok(self.mac_iface):
            raise ValueError(f"invalid interface name: {self.mac_iface!r}")
        for name in ("strict_nodes", "isolate_destinations", "allow_lan", "block_forward",
                     "spoof_mac_on_system", "spoof_hostname_on_system"):
            setattr(self, name, bool(getattr(self, name)))
        return self

    def to_dict(self) -> dict:
        return asdict(self)

    # ── persistence ──────────────────────────────────────────
    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        try:
            data = json.loads(paths.config_file().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cfg
        known = {f.name for f in fields(cls)}
        for k, v in data.items():
            if k in known:
                setattr(cfg, k, v)
        try:
            return cfg.validate()
        except (ValueError, TypeError):
            return cls()   # corrupt / hand-edited badly: fall back to defaults

    def save(self) -> None:
        self.validate()
        paths.write_private(paths.config_file(), json.dumps(self.to_dict(), indent=2) + "\n")

    def set_key(self, key: str, raw: str) -> None:
        # CLI helper: set a field from a string, coercing to its type.
        known = {f.name: f for f in fields(self)}
        if key not in known:
            raise KeyError(f"unknown setting: {key}")
        cur = getattr(self, key)
        if isinstance(cur, bool):
            val = raw.strip().lower() in ("1", "true", "yes", "on")
        elif isinstance(cur, int):
            val = int(raw)
        elif isinstance(cur, list):
            sep = "\n" if key == "custom_bridges" else ","
            val = [p.strip() for p in raw.split(sep) if p.strip()]
        else:
            val = raw
        setattr(self, key, val)
        self.validate()


def _iface_ok(name: str) -> bool:
    import re
    return bool(re.match(r"^[A-Za-z0-9_.@-]{1,15}$", name))
