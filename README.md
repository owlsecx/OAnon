<h1 align="center">🦉 OAnon</h1>

<p align="center"><b>Privacy & Anonymity Control Center — v2.0 PRO</b><br/>
private Tor · bridges · exit countries · hardened browser · system-wide kill switch · MAC/hostname randomisation · circuit monitor · leak test</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Release-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Release 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAnon/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OAnon is a privacy tool for protecting
> your own traffic. Tor hides *where* you connect from, not *who you are*:
> logging into accounts, files you open, and what you type can still identify
> you. System Guard changes system-wide firewall rules, the MAC address and the
> hostname — use it only on machines you administer, and respect the laws and
> network policies that apply to you.

## 📌 Overview

> 🔓 **OAnon is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.
> Python standard library only (Tkinter for the GUI).

OAnon runs its **own private Tor instance** (ports 9150/9151, no sudo) and gives
you one place to control it: bridges for censored networks, exit-country choice,
a **hardened throw-away Firefox profile**, live circuits and bandwidth, new
identities, and a **leak test**. One click switches to **system-wide mode**:
every application is routed through Tor by an nftables transparent proxy, and a
**kill switch** blocks everything else — if Tor stops, the network stops.
MAC address and hostname can be randomised and are restored afterwards.

## ✨ Features

- **Private Tor instance** — dedicated ports, never touches the system `tor` service; Tor exits automatically if OAnon dies (`TAKEOWNERSHIP`)
- **Bridges** — obfs4, Snowflake, meek or your own lines; built-in list refreshable from the Tor Project's Moat API
- **Exit / exclude countries** — `ExitNodes` / `ExcludeNodes` / `StrictNodes`, applied **live** without restarting Tor
- **Hardened browser** — fresh Firefox profile on tmpfs per launch, wiped on close (a watchdog also closes it if OAnon is killed): WebRTC off (real-IP leak), remote DNS, no prefetch/speculative connections, no telemetry, resistFingerprinting + first-party isolation, HTTPS-only, three security levels (Standard / Safer / Safest)
- **System Guard** — system-wide transparent Tor (TransPort + DNSPort) with an nftables kill switch: UDP, ICMP, IPv6 and forwarded Docker/VM traffic blocked; optional LAN access; persists until you disable it
- **MAC & hostname randomisation** — locally-administered random MAC, generic `DESKTOP-XXXXXXX` hostname; originals stored and restored
- **Circuits** — guard → middle → exit with relay countries, close any circuit
- **Bandwidth** — live graph and session totals from Tor's BW events
- **New identity** — correct `SIGNAL NEWNYM` handling with Tor's 10 s rate limit, optional automatic rotation every N minutes
- **Health check** — Tor verification via check.torproject.org, exit country from Tor's own GeoIP, city/ISP via HTTPS through Tor only
- **Leak test** — SOCKS routing, exit-country match, browser profile (WebRTC/DNS), and in system-wide mode: un-proxied HTTPS, DNS to every resolver (onion-automap probe), IPv6, UDP
- **CLI** — every action is scriptable, with `--json` output

## 🔐 Security model (what changed from v1.5)

| v1.5 | v2.0 |
|---|---|
| Tor data, control cookie and browser profile in world-shared `/tmp` | private 0700 dir on tmpfs (`$XDG_RUNTIME_DIR/oanon`), ownership verified, profile wiped on close |
| only the SOCKS proxy set in Firefox — WebRTC could reveal the real IP | ~100 hardening prefs, WebRTC disabled, remote DNS enforced |
| geo lookup over plain HTTP (an exit could forge it) | country from Tor's GeoIP; external lookups HTTPS-only through Tor |
| NEWNYM sent blind, reply never checked | full control-protocol client; every reply verified |
| browser-only protection | optional system-wide Tor + kill switch |
| UI updated from worker threads | thread-safe queue → Tk main loop |

Root actions are shell scripts **generated in memory** from validated values and
run with `pkexec /bin/sh -c …` (one password prompt per action) — no
user-writable script is ever executed as root. The system-wide Tor runs as the
`debian-tor` user; its control password is random per session and only its
salted hash is written to disk.

## ⚙️ Requirements

| | Needed for |
|---|---|
| Linux (Debian / Owl OS / Ubuntu family) | everything — the prebuilt binary needs no Python |
| Python 3.8+ | only when running from source |
| `python3-tk` | the GUI (the CLI works without it) |
| `tor` | everything — also creates the `debian-tor` user System Guard runs Tor as |
| `obfs4proxy` (or `lyrebird`), `snowflake-client` | obfs4 / meek and Snowflake bridges |
| `firefox-esr` (or `firefox`) | the hardened browser |
| `nftables`, `iproute2`, `polkit` (`pkexec`) with a desktop auth agent — or `sudo` in a terminal | System Guard, MAC / hostname randomisation |

`OAnon install` (or **⬇ INSTALL**) installs the missing Debian packages with `apt`.

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAnon` from the
[v2.0.0 release](https://github.com/owlsecx/OAnon/releases/tag/v2.0.0):

```bash
chmod +x OAnon
./OAnon --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAnon.git
cd OAnon
python3 -m oanon --help     # run in place
pip install .               # or install the `OAnon` command
OAnon install               # apt: tor, obfs4proxy, snowflake-client, nftables, firefox-esr
```

Build a single binary (optional): `pyinstaller --onefile --name OAnon OAnon.py`

## 🚀 Usage

```bash
OAnon                                   # open the control center (GUI)
OAnon start                             # private Tor in the foreground (Ctrl+C stops)
OAnon start --bridges obfs4 --exit de,ch --browser
OAnon status | check | circuits | leaktest   [--json]
OAnon newnym                            # new identity
OAnon system on --mac --hostname        # system-wide Tor + kill switch (pkexec)
OAnon system off                        # restore network, MAC and hostname
OAnon mac show | random | restore [--iface wlan0]
OAnon hostname show | random | restore
OAnon bridges status | list | fetch
OAnon config show | set exit_countries de,ch | reset
```

Exit codes: `check` → 2 when not routed through Tor; `leaktest` → 3 on a failing check.

> ⚠️ System-wide mode stays active after OAnon closes (by design — it is a kill
> switch). Disable it from the GUI or with `OAnon system off`. A reboot also
> clears it (a randomised **hostname** survives a reboot: OAnon reports it at
> start-up and **RESTORE HOSTNAME** / `OAnon hostname restore` puts it back).

> ℹ️ **Allow LAN access** (`--allow-lan`) lets traffic to private networks
> (10/8, 172.16/12, 192.168/16, 169.254/16) go **directly, not through Tor** —
> printers, NAS, SSH and your router see your real machine, and anything on
> the LAN can see that traffic. Leave it off unless you need local devices.
> Names of local devices cannot be resolved while System Guard is on (all DNS
> goes to Tor); use their IP addresses.

## 🗂️ Project layout

A Python package (`oanon/`): `paths` (private runtime dirs), `config`,
`countries`, `bridges`, `torrc`, `control` (Tor control protocol),
`socks_http` (stdlib SOCKS5h HTTPS client), `engine` (orchestrator),
`firefox` (hardened profile), `geo`, `leaktest`, `netinfo`, `privileged`
(nftables / MAC / hostname / install), `cli`, `entry_point`, and the Tkinter
GUI in `oanon/gui/` (`theme`, `widgets`, `app`).

---

## 🔍 Transparency

OAnon is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the
Python standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAnon/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
