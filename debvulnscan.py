#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
debvulnscan - find outdated Debian/Ubuntu packages that have exploitable vulnerabilities.

Author : EvaGeorg  (https://github.com/EvaGeorg)
Project: https://github.com/EvaGeorg/debvulnscan
License: MIT

    python3 debvulnscan.py

No sudo, no options, nothing to install, Python 3.6+ standard library only.

It works three ways, and picks the right one by itself:
  1. Offline database found next to the script  -> scans with no network at all
  2. Internet available                         -> asks OSV.dev, CISA KEV and EPSS directly
  3. Neither                                    -> saves the package list to a file you can
                                                   scan on another machine, and tells you how

Offline (LinPEAS-style) use on a machine without internet:
    # on any machine WITH internet:
    python3 debvulnscan.py --build-db                # or e.g. --build-db Debian:12 Ubuntu:22.04
    # copy debvulnscan.py + debvulnscan.db to the target, then on the target:
    python3 debvulnscan.py

Only scan systems you own or are authorised to assess.
"""
import argparse
import concurrent.futures as cf
import csv
import functools
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Dict, Iterable, List, Optional, Tuple

__version__ = "1.4.1"
AUTHOR = "EvaGeorg"
REPO = "https://github.com/EvaGeorg/debvulnscan"

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_BULK = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={}"
EPSS_BULK = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EXPLOIT_REF_HOSTS = ("exploit-db.com", "packetstormsecurity.com", "packetstorm.news")
# Public index of exploit / proof-of-concept repositories on GitHub, one JSON file per CVE.
POC_TREE = "https://api.github.com/repos/nomi-sec/PoC-in-GitHub/git/trees/master?recursive=1"
POC_RAW = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{}/{}.json"
POC_README = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md"
POC_FALLBACK_MAX = 3000

# Famous bugs, so the report can call them by the name people know them by.
NICKNAMES = {
    "CVE-2026-41651": "Pack2TheRoot (PackageKit local root)",
    "CVE-2021-4034": "PwnKit (polkit pkexec local root)",
    "CVE-2021-3156": "Baron Samedit (sudo local root)",
    "CVE-2025-32463": "chwoot (sudo --chroot local root)",
    "CVE-2023-4911": "Looney Tunables (glibc local root)",
    "CVE-2022-0847": "Dirty Pipe (kernel local root)",
    "CVE-2016-5195": "Dirty COW (kernel local root)",
    "CVE-2023-2640": "GameOver(lay) (Ubuntu OverlayFS local root)",
    "CVE-2023-32629": "GameOver(lay) (Ubuntu OverlayFS local root)",
    "CVE-2021-33909": "Sequoia (kernel filesystem local root)",
    "CVE-2024-6387": "regreSSHion (OpenSSH remote code execution)",
    "CVE-2024-3094": "XZ Utils backdoor",
    "CVE-2014-6271": "Shellshock (bash)",
    "CVE-2014-0160": "Heartbleed (OpenSSL)",
}
USER_AGENT = "debvulnscan/" + __version__ + " (+" + REPO + ")"
DB_FILE = "debvulnscan.db"
DB_FORMAT = 1
COLLECT_MAGIC = "# debvulnscan package list"
DEFAULT_DB_RELEASES = ["Debian", "Ubuntu"]
NET_CHECK_SECONDS = 6
REQUEST_TIMEOUT = 25

BANNER = r"""
     _      _                _
  __| | ___| |____   ___   _| |_ __  ___  ___ __ _ _ __
 / _` |/ _ \ '_ \ \ / / | | | | '_ \/ __|/ __/ _` | '_ \
| (_| |  __/ |_) \ V /| |_| | | | | \__ \ (_| (_| | | | |
 \__,_|\___|_.__/ \_/  \__,_|_|_| |_|___/\___\__,_|_| |_|
"""


# =========================================================================== terminal UI
class UI:
    """Everything shown while the scan runs goes to stderr, so the report on stdout
    stays clean when redirected. Falls back to plain ASCII on non-UTF-8 terminals."""

    def __init__(self, quiet=False, color="auto"):
        self.quiet = quiet
        self.tty = sys.stderr.isatty()
        enc = (getattr(sys.stderr, "encoding", "") or "").lower()
        self.utf = "utf" in enc
        if color == "always":
            use = True
        elif color == "never":
            use = False
        else:
            use = self.tty and os.environ.get("NO_COLOR") is None and os.environ.get("TERM") != "dumb"

        def c(code):
            return (lambda s: "\033[" + code + "m" + str(s) + "\033[0m") if use else (lambda s: str(s))
        self.bold, self.dim, self.red, self.yellow, self.green, self.cyan, self.magenta = (
            c("1"), c("2"), c("1;31"), c("1;33"), c("32"), c("36"), c("35"))
        u = self.utf
        self.s_ok = "✓" if u else "[+]"
        self.s_warn = "!" if u else "[!]"
        self.s_arrow = "→" if u else "->"
        self.s_bullet = "•" if u else "-"
        self.s_full, self.s_empty = ("█", "░") if u else ("#", "-")
        self.s_rule = "═" if u else "="
        self.frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if u else "|/-\\"
        self.t0 = time.time()
        self._step = 0
        self.total_steps = 5
        self._last_pct = -1
        self._lock = threading.Lock()
        self._spin_stop = None  # type: Optional[threading.Event]

    def _w(self, s):
        if self.quiet:
            return
        try:
            sys.stderr.write(s)
        except UnicodeEncodeError:
            sys.stderr.write(s.encode("ascii", "replace").decode("ascii"))
        sys.stderr.flush()

    def _clear(self):
        if self.tty:
            self._w("\r\033[K")

    def banner(self, subtitle=""):
        self._w(self.magenta(BANNER.rstrip("\n")) + "\n")
        self._w("   " + self.bold("v" + __version__) + "  " + self.dim("by") + " " + self.bold(AUTHOR)
                + "  " + self.cyan(REPO) + "\n")
        self._w("   " + self.dim(subtitle or "Outdated Debian/Ubuntu packages with exploitable vulnerabilities")
                + "\n")
        self._w("   " + self.dim("Only scan systems you own or are authorised to assess.") + "\n")

    def legend(self):
        self._w("\n   LEGEND:  " + self.red("URGENT") + " = exploited in real attacks (CISA KEV)   "
                + self.yellow("HIGH") + " = public exploit code or EPSS >= 50%   "
                + self.cyan("ELEVATED") + " = likely to be exploited\n")

    def step(self, msg):
        self.stop_spinner()
        self._step += 1
        self._last_pct = -1
        tag = "[{}/{}]".format(self._step, self.total_steps)
        self._w("\n" + self.bold(self.cyan(tag)) + " " + self.bold(msg) + "\n")

    def info(self, msg):
        with self._lock:
            self._clear()
            self._w("      " + msg + "\n")

    def ok(self, msg):
        self.stop_spinner()
        with self._lock:
            self._clear()
            self._w("      " + self.green(self.s_ok) + " " + msg + "\n")

    def warn(self, msg):
        """Warnings are always shown, even with --quiet."""
        self.stop_spinner()
        q, self.quiet = self.quiet, False
        with self._lock:
            self._clear()
            self._w("      " + self.yellow(self.s_warn) + " " + msg + "\n")
        self.quiet = q

    def progress(self, done, total, label, unit=""):
        if total <= 0:
            return
        pct = int(done * 100 / total)
        fmt = (lambda n: "{:,.1f} MB".format(n / 1e6)) if unit == "bytes" else (lambda n: "{:,}".format(n))
        with self._lock:
            if self.tty:
                width = 28
                fill = int(width * done / total)
                bar = self.s_full * fill + self.s_empty * (width - fill)
                self._w("\r\033[K      {} {:3d}%  {} ({}/{})".format(bar, pct, label, fmt(done), fmt(total)))
                if done >= total:
                    self._w("\r\033[K")
            elif done and (pct // 25 != self._last_pct // 25 or done >= total):  # logs: every 25%
                self._w("      ... {}: {}/{} ({}%)\n".format(label, fmt(done), fmt(total), pct))
            self._last_pct = pct

    def spinner(self, label):
        """Animated 'still working' indicator for single slow operations."""
        self.stop_spinner()
        if not self.tty or self.quiet:
            self.info(label + " ...")
            return
        ev = threading.Event()
        self._spin_stop = ev
        t0 = time.time()

        def run():
            i = 0
            while not ev.wait(0.1):
                with self._lock:
                    self._w("\r\033[K      {} {} ({:.0f}s)".format(self.frames[i % len(self.frames)], label,
                                                                time.time() - t0))
                i += 1
        threading.Thread(target=run, daemon=True).start()

    def stop_spinner(self):
        if self._spin_stop:
            self._spin_stop.set()
            self._spin_stop = None
            time.sleep(0.12)
            with self._lock:
                self._clear()

    def elapsed(self):
        s = time.time() - self.t0
        return "{:.0f}s".format(s) if s < 90 else "{:.1f} min".format(s / 60)


# =========================================================================== dpkg version compare
def _parse_ver(v):
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, "0"
    return epoch, up, rev


def _order(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_cmp(a, b):
    """Debian version comparison (same algorithm as dpkg --compare-versions). <0, 0, >0."""
    ea, ua, ra = _parse_ver(a)
    eb, ub, rb = _parse_ver(b)
    if ea != eb:
        return ea - eb
    r = _cmp_part(ua, ub)
    return r if r else _cmp_part(ra, rb)


# =========================================================================== data model
class Package(object):
    def __init__(self, name, version, arch="", source="", source_version=""):
        self.name = name                    # binary package
        self.version = version
        self.arch = arch
        self.source = source                # source package (what advisories are filed under)
        self.source_version = source_version
        self.held = False                   # apt-mark hold: apt upgrade will skip it

    @property
    def query_name(self):
        return self.source or self.name

    @property
    def query_version(self):
        return self.source_version or self.version


class Finding(object):
    def __init__(self, package, source, installed, fixed, advisory, cves, summary="",
                 exploit_refs=None, severity=""):
        self.package = package
        self.source = source
        self.installed = installed
        self.fixed = fixed            # type: Optional[str]
        self.advisory = advisory
        self.cves = cves              # type: List[str]
        self.summary = summary
        self.exploit_refs = exploit_refs or []
        self.severity = severity
        self.in_kev = False
        self.kev_ransomware = False
        self.kev_date_added = ""
        self.epss = None              # type: Optional[float]
        self.epss_percentile = None   # type: Optional[float]
        self.held = False             # package is on hold (apt-mark hold)
        self.poc = False              # public exploit/PoC repository on GitHub
        self.poc_count = 0
        self.poc_url = ""

    @property
    def outdated(self):
        return bool(self.fixed)

    @property
    def risk_score(self):
        s = (self.epss or 0.0) * 10
        if self.in_kev:
            s += 100
        if self.kev_ransomware:
            s += 20
        if self.exploit_refs or self.poc:
            s += 15 + min(self.poc_count, 20) * 0.5
        return round(s, 3)

    def as_dict(self):
        d = dict(self.__dict__)
        d.update(outdated=self.outdated, risk_score=self.risk_score)
        return d


# =========================================================================== inventory
DPKG_QUERY_FMT = "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n"


def run_cmd(args, timeout=120):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                       timeout=timeout)
    if p.returncode != 0:
        raise subprocess.CalledProcessError(p.returncode, args, p.stdout, p.stderr)
    return p.stdout


def dpkg_query_text():
    return run_cmd(["dpkg-query", "-W", "-f", DPKG_QUERY_FMT])


def _installed(status):
    """dpkg status abbreviation: 1st char = wanted (i install, h hold, r remove, p purge),
    2nd char = actual state. 'i' there means the package is installed - including held ones."""
    return len(status) >= 2 and status[1] == "i"


def parse_dpkg_query(text):
    """This tool's own format: status, package, version, arch, source, source version.
    Tab-separated as dpkg-query writes it, or space-separated after a copy/paste."""
    pkgs = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t") if "\t" in line else line.split()
        parts = [x.strip() for x in parts]
        if len(parts) < 6 or not _installed(parts[0]):
            continue
        status, name, ver, arch, src, srcver = parts[:6]
        p = Package(name.split(":", 1)[0], ver, arch, src or name, srcver or ver)
        p.held = status.startswith("h")
        pkgs.append(p)
    return pkgs


def _looks_like_own_format(text):
    """6 columns where column 5 is a package name and column 6 a version (no description)."""
    rows = [l.split() for l in text.splitlines() if l[:2] in ("ii", "hi") or l[:1] in ("i", "h")]
    rows = [r for r in rows if len(r) >= 3 and _installed(r[0])][:200]
    if not rows:
        return False
    good = sum(1 for r in rows if len(r) == 6 and re.match(r"^[a-z0-9][a-z0-9+.-]+$", r[4])
               and r[5][:1].isdigit())
    return good >= 0.9 * len(rows)


def parse_dpkg_l(text):
    """Parse `dpkg -l` output, or dpkg-query / debvulnscan package-list output (tabs or spaces)."""
    if "||/ Name" not in text and "Desired=" not in text and _looks_like_own_format(text):
        return parse_dpkg_query(text)
    pkgs = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 3 or not _installed(cols[0]) or cols[0].startswith("|"):
            continue
        name = cols[1].split(":", 1)[0]  # strip :amd64
        arch = cols[3] if len(cols) > 3 else ""
        p = Package(name, cols[2], arch)
        p.held = cols[0].startswith("h")
        pkgs.append(p)
    return pkgs


def header_value(text, key):
    m = re.search(r"^# " + re.escape(key) + r": *(.*)$", text[:2000], re.M)
    return m.group(1).strip() if m else None


def fill_sources_from_apt(pkgs):
    """`dpkg -l` doesn't include the source package; try apt-cache to map binary->source."""
    missing = [p for p in pkgs if not p.source]
    if not missing:
        return 0
    try:
        out = subprocess.run(["apt-cache", "show", "--no-all-versions"] + [p.name for p in missing],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                             timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return 0
    mapping = {}
    for block in out.split("\n\n"):
        f = dict(re.findall(r"^([A-Za-z-]+): (.*)$", block, re.M))
        if "Package" in f and "Source" in f:
            m = re.match(r"(\S+)(?: \((\S+)\))?", f["Source"])
            if m:
                mapping[f["Package"]] = (m.group(1), m.group(2) or "")
    n = 0
    for p in missing:
        if p.name in mapping:
            p.source, sv = mapping[p.name]
            p.source_version = sv or p.version
            n += 1
    return n


def read_os_release(path="/etc/os-release"):
    try:
        with open(path) as fh:
            return dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', fh.read(), re.M))
    except OSError:
        return {}


def detect_ecosystem(kv=None):
    kv = read_os_release() if kv is None else kv
    ident, ver = kv.get("ID", ""), kv.get("VERSION_ID", "")
    if ident == "debian" and ver:
        return "Debian:" + ver.split(".")[0]
    if ident == "debian" and not ver:            # testing/sid have no VERSION_ID
        try:
            with open("/etc/debian_version") as fh:
                v = fh.read().strip()
            if v[:1].isdigit():
                return "Debian:" + v.split(".")[0]
        except OSError:
            pass
    if ident == "ubuntu" and ver:
        return "Ubuntu:" + ver + (":LTS" if "LTS" in kv.get("VERSION", "") else "")
    if "ubuntu" in kv.get("ID_LIKE", "") and kv.get("UBUNTU_CODENAME"):
        codes = {"noble": "24.04:LTS", "jammy": "22.04:LTS", "focal": "20.04:LTS", "bionic": "18.04:LTS",
                 "xenial": "16.04:LTS", "oracular": "24.10", "plucky": "25.04", "questing": "25.10"}
        if kv["UBUNTU_CODENAME"] in codes:
            return "Ubuntu:" + codes[kv["UBUNTU_CODENAME"]]
    if "debian" in kv.get("ID_LIKE", "") and kv.get("DEBIAN_VERSION_FULL"):
        return "Debian:" + kv["DEBIAN_VERSION_FULL"].split(".")[0]
    return None


def writable_dirs(extra=None):
    """Places we may write to as an unprivileged user, in preference order."""
    cands = list(extra or []) + [os.getcwd(), os.path.expanduser("~"), tempfile.gettempdir(), "/dev/shm"]
    seen = []
    for d in cands:
        if d and d not in seen and os.path.isdir(d) and os.access(d, os.W_OK | os.X_OK):
            seen.append(d)
    return seen


def save_package_list(text, eco, kv):
    host = socket.gethostname() or "host"
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
    head = "\n".join([
        COLLECT_MAGIC + " v1  (" + REPO + ")",
        "# host: " + host,
        "# os: " + kv.get("PRETTY_NAME", "unknown"),
        "# ecosystem: " + (eco or "unknown"),
        "# date: " + time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "",
    ])
    for d in writable_dirs():
        path = os.path.join(d, "debvulnscan-packages-" + safe + ".txt")
        try:
            with open(path, "w") as fh:
                fh.write(head + text)
            return path
        except OSError:
            continue
    return None


# =========================================================================== network
class NetError(Exception):
    """Network problem, with a message meant for humans."""


def pick_cache_dir(preferred):
    cands = [preferred] if preferred else []
    cands += [os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "debvulnscan"),
              os.path.join(tempfile.gettempdir(), "debvulnscan-" + str(os.getuid()))]
    for d in cands:
        try:
            if not os.path.isdir(d):
                os.makedirs(d, mode=0o700)
            probe = os.path.join(d, ".w")
            with open(probe, "w"):
                pass
            os.remove(probe)
            return d
        except OSError:
            continue
    return None


def _ssl_hint(e):
    cert_err = getattr(ssl, "SSLCertVerificationError", ssl.SSLError)
    return isinstance(e, cert_err) or "CERTIFICATE_VERIFY_FAILED" in str(e)


def internet_check(timeout=NET_CHECK_SECONDS):
    """Return (ok, reason). Runs in a thread with a hard deadline so a hanging DNS
    lookup or firewall that silently drops packets can't freeze the tool."""
    box = {}

    def probe():
        try:
            req = urllib.request.Request(OSV_VULN.format("CVE-2021-44228"), headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout - 1) as r:
                r.read(1)
            box["ok"] = True
        except urllib.error.HTTPError:
            box["ok"] = True                      # server answered, so we're online
        except Exception as e:                     # noqa: BLE001
            r = getattr(e, "reason", e)
            if _ssl_hint(r):
                box["why"] = "TLS certificate check failed (an intercepting proxy?)"
            elif isinstance(r, socket.gaierror):
                box["why"] = "DNS lookup failed"
            else:
                box["why"] = str(r)
    t = threading.Thread(target=probe, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return False, "no answer within {}s".format(timeout)
    return box.get("ok", False), box.get("why", "")


class Http(object):
    def __init__(self, cache_dir, ttl, offline=False):
        self.cache_dir, self.ttl, self.offline = cache_dir, ttl, offline
        self.cache_hits = 0

    def _cpath(self, key):
        return os.path.join(self.cache_dir, hashlib.sha256(key.encode()).hexdigest() + ".json.gz")

    def _cache_get(self, key):
        if not self.cache_dir:
            return None
        p = self._cpath(key)
        try:
            if os.path.exists(p) and (self.offline or time.time() - os.path.getmtime(p) < self.ttl):
                with gzip.open(p, "rt") as fh:
                    data = json.load(fh)
                self.cache_hits += 1
                return data
        except (OSError, ValueError, EOFError):
            pass
        return None

    def _cache_put(self, key, data):
        if not self.cache_dir:
            return
        try:
            tmp = self._cpath(key) + ".{}.{}".format(os.getpid(), threading.get_ident())
            with gzip.open(tmp, "wt") as fh:
                json.dump(data, fh)
            os.replace(tmp, self._cpath(key))
        except OSError:
            pass

    def get_text(self, url):
        """Large text file (cached like everything else)."""
        hit = self._cache_get(url)
        if hit is not None:
            return hit
        if self.offline:
            raise NetError("not in the cache and we're offline: " + url)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        host = urllib.parse.urlparse(url).hostname
        last = ""
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    text = r.read().decode("utf-8", "replace")
                self._cache_put(url, text)
                return text
            except urllib.error.HTTPError as e:
                last = "{} answered HTTP {}".format(host, e.code)
                if e.code not in (429, 500, 502, 503, 504):
                    break
            except (urllib.error.URLError, socket.timeout, OSError) as e:
                last = "can't download from {} ({})".format(host, getattr(e, "reason", e))
            time.sleep(2 ** attempt)
        raise NetError(last)

    def get_json(self, url, cache=True):
        if cache:
            hit = self._cache_get(url)
            if hit is not None:
                return hit
        if self.offline:
            raise NetError("not in the cache and we're offline: " + url)
        data = self._request(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}))
        if cache and data is not None:
            self._cache_put(url, data)
        return data

    def post_json(self, url, body):
        key = url + json.dumps(body, sort_keys=True)
        hit = self._cache_get(key)
        if hit is not None:
            return hit
        if self.offline:
            raise NetError("this OSV query isn't cached and we're offline")
        req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        data = self._request(req)
        if data is not None:
            self._cache_put(key, data)
        return data

    def _request(self, req, tries=3):
        host = urllib.parse.urlparse(req.full_url).hostname
        last = ""
        for attempt in range(tries):
            try:
                with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
                    return json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                last = "{} answered HTTP {}".format(host, e.code)
                if e.code not in (429, 500, 502, 503, 504):
                    break
            except urllib.error.URLError as e:
                if _ssl_hint(e.reason):
                    raise NetError("TLS certificate check failed for {}. Behind an intercepting proxy? "
                                   "Point SSL_CERT_FILE at its CA bundle.".format(host))
                last = "can't connect to {} ({})".format(host, e.reason)
            except (socket.timeout, OSError) as e:
                last = "{} timed out ({})".format(host, e)
            except ValueError:
                last = "{} sent a response that isn't valid JSON".format(host)
            if attempt < tries - 1:
                time.sleep(2 ** attempt)
        raise NetError(last + ". Check the internet connection (or set HTTPS_PROXY) and try again.")


def download(url, dest, ui, label):
    """Stream a (possibly large) file to disk with a progress bar."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as r, open(dest, "wb") as out:
            total = int(r.headers.get("Content-Length") or 0)
            done = 0
            if not total:
                ui.spinner("Downloading " + label)
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                if total:
                    ui.progress(done, total, label, unit="bytes")
            ui.stop_spinner()
            return done
    except urllib.error.HTTPError as e:
        raise NetError("{} answered HTTP {} for {}".format(urllib.parse.urlparse(url).hostname, e.code, url))
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        raise NetError("couldn't download {} ({})".format(url, getattr(e, "reason", e)))


# =========================================================================== advisory helpers
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def cves_of(vuln):
    found = set(CVE_RE.findall(vuln.get("id", "")))
    for a in vuln.get("aliases", []) + vuln.get("upstream", []) + vuln.get("related", []):
        found.update(CVE_RE.findall(a))
    return sorted(found)


def severity_of(vuln):
    for aff in vuln.get("affected", []):
        for k in ("ecosystem_specific", "database_specific"):
            d = aff.get(k) or {}
            for f in ("urgency", "severity", "priority"):
                if d.get(f):
                    return str(d[f])
    return ""


def exploit_refs(vuln):
    return sorted({r["url"] for r in vuln.get("references", [])
                   if any(h in r.get("url", "") for h in EXPLOIT_REF_HOSTS)})


_KERNEL_PREFIX = re.compile(r"^\s*In the Linux kernel, the following vulnerability has been resolved:\s*", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z(\"'`])")
_IMPACT = re.compile(r"attacker|execut|escalat|crash|denial of service|\broot\b|privilege|arbitrary|leak|"
                     r"disclos|bypass|overflow|use-after-free|out-of-bounds|corrupt|inject|traversal|"
                     r"take over|takeover|hijack|forge|spoof|impersonat|man-in-the-middle|on-path|exhaust", re.I)
_BOILERPLATE = re.compile(r"^[\w .+/()-]{1,60}? (is|are) (a|an|the) ", re.I)
_LABELS = re.compile(r"^(Issue summary|Impact summary|Description|Summary):\s*", re.I)


def short_explanation(text, max_chars=380):
    """A short but complete explanation: skip product-description boilerplate, keep whole
    sentences until one says what an attacker gets, never cut a word in half."""
    if not text:
        return ""
    m = _KERNEL_PREFIX.match(text)
    if m:                                   # kernel CVEs: the commit subject is the useful part
        rest = text[m.end():].strip()
        subject, _, body = rest.partition("\n")
        subject = " ".join(subject.split()).rstrip(".")
        out = "Linux kernel bug in " + subject + "."
        for sent in _SENT_SPLIT.split(" ".join(body.split())) if body.strip() else []:
            if len(out) + len(sent) + 1 > max_chars:
                break
            out += " " + sent
            if _IMPACT.search(sent) or out.count(". ") >= 3:
                break
        return _cut(out, max_chars)
    t = " ".join(text.replace("`", "").split())
    sents = [_LABELS.sub("", x) for x in _SENT_SPLIT.split(t) if x]
    if len(sents) > 1 and _BOILERPLATE.match(sents[0]) and not _IMPACT.search(sents[0]):
        sents = sents[1:]                   # "Vim is an open source text editor." says nothing about the bug
    out = []
    for sent in sents:
        if out and len(" ".join(out + [sent])) > max_chars:
            break
        out.append(sent)
        if _IMPACT.search(sent) or len(out) >= 3:
            break
    return _cut(" ".join(out), max_chars)


def _cut(t, n):
    if len(t) <= n:
        return t
    cut = t[:n].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + "..."


def summary_of(vuln):
    details = vuln.get("details") or ""
    summ = vuln.get("summary") or ""
    # USN summaries are just "<package> vulnerabilities"; the details say what actually happens
    text = details if len(details) > len(summ) else summ
    return short_explanation(text)


def eco_matches(eco, wanted):
    """'Ubuntu:22.04' matches 'Ubuntu:22.04:LTS'; 'Debian' matches every Debian release."""
    return eco == wanted or eco.startswith(wanted + ":")


def compact_events(rng):
    out = []
    for ev in rng.get("events", []):
        for k, t in (("introduced", "i"), ("fixed", "f"), ("last_affected", "l")):
            if k in ev:
                out.append([t, ev[k]])
    return out


def _ev_key(a, b):
    va, vb = a[1], b[1]
    if va == vb:
        return 0
    if va == "0":
        return -1
    if vb == "0":
        return 1
    return dpkg_cmp(va, vb)


def range_affects(events, version):
    """OSV ECOSYSTEM range evaluation with Debian version ordering."""
    affected = False
    for t, v in sorted(events, key=functools.cmp_to_key(_ev_key)):
        if t == "i":
            if v == "0" or dpkg_cmp(version, v) >= 0:
                affected = True
        elif t == "f":
            if dpkg_cmp(version, v) >= 0:
                affected = False
        elif t == "l":
            if dpkg_cmp(version, v) > 0:
                affected = False
    return affected


def lowest_fix_above(ranges, installed):
    best = None
    for events in ranges:
        for t, v in events:
            if t == "f" and dpkg_cmp(v, installed) > 0 and (best is None or dpkg_cmp(v, best) < 0):
                best = v
    return best


def osv_ranges_for(vuln, pkg_name, ecosystem):
    out = []
    for aff in vuln.get("affected", []):
        p = aff.get("package", {})
        eco = p.get("ecosystem", "")
        if p.get("name") == pkg_name and (eco_matches(eco, ecosystem) or eco_matches(ecosystem, eco)):
            out +=[compact_events(r) for r in aff.get("ranges", [])]
    return out


def query_set(pkgs):
    """Many binary packages share one source package; look each source up once."""
    uniq = {}
    qpkgs = []
    for p in pkgs:
        k = (p.query_name, p.query_version)
        if k not in uniq:
            uniq[k] = len(qpkgs)
            qpkgs.append(p)
    return qpkgs, uniq


# =========================================================================== data source: OSV API (online)
def osv_affected_ids(http, pkgs, ecosystem, ui):
    result = {}  # type: Dict[int, List[str]]
    B = 500
    for start in range(0, len(pkgs), B):
        chunk = pkgs[start:start + B]
        queries = [{"package": {"name": p.query_name, "ecosystem": ecosystem}, "version": p.query_version}
                   for p in chunk]
        pending = list(range(len(chunk)))
        tokens = {}
        while pending:
            body = {"queries": [dict(queries[i], **({"page_token": tokens[i]} if i in tokens else {}))
                                for i in pending]}
            resp = http.post_json(OSV_BATCH, body) or {}
            nxt = []
            for i, r in zip(pending, resp.get("results", [])):
                ids = [v["id"] for v in r.get("vulns", []) or []]
                if ids:
                    result.setdefault(start + i, []).extend(ids)
                if r.get("next_page_token"):
                    tokens[i] = r["next_page_token"]
                    nxt.append(i)
            pending = nxt
        ui.progress(min(start + B, len(pkgs)), len(pkgs), "packages checked")
    return result


def osv_details(http, ids, workers, ui):
    ids = sorted(set(ids))
    out = {}
    failed = 0
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(http.get_json, OSV_VULN.format(i)): i for i in ids}
        for n, f in enumerate(cf.as_completed(futs), 1):
            try:
                d = f.result()
                if d:
                    out[futs[f]] = d
            except NetError:
                failed += 1
            ui.progress(n, len(ids), "advisories downloaded")
    if failed:
        ui.warn("{} advisories couldn't be downloaded; results may be incomplete".format(failed))
    return out


def osv_full_by_package(http, qpkgs, idxs, ecosystem, total, workers, ui):
    """One /v1/query per affected package returns complete advisories (paginated),
    instead of one request per advisory: ~100 requests instead of thousands."""
    out = {}
    lock = threading.Lock()
    got = [0]
    failed = []

    def fetch(i):
        p = qpkgs[i]
        body = {"package": {"name": p.query_name, "ecosystem": ecosystem}, "version": p.query_version}
        token = None
        for _ in range(200):                      # page limit, just in case
            r = http.post_json(OSV_QUERY, dict(body, page_token=token) if token else body) or {}
            vs = r.get("vulns", []) or []
            with lock:
                for v in vs:
                    if v.get("id") and v["id"] not in out:
                        out[v["id"]] = v
                        got[0] += 1
                n = got[0]
            ui.progress(min(n, total), total, "advisories received")
            token = r.get("next_page_token")
            if not token:
                return

    with cf.ThreadPoolExecutor(max_workers=min(workers, 8)) as ex:
        futs = {ex.submit(fetch, i): i for i in idxs}
        for f in cf.as_completed(futs):
            try:
                f.result()
            except Exception:  # noqa: BLE001 - anything odd: fall back to per-advisory download
                failed.append(qpkgs[futs[f]].query_name)
    ui.progress(total, total, "advisories received")
    return out, failed


def find_vulns_online(pkgs, ecosystem, http, ui, workers=16):
    qpkgs, uniq = query_set(pkgs)
    ui.info("Your {:,} installed packages come from {:,} source packages; checking each one."
            .format(len(pkgs), len(qpkgs)))
    hits = osv_affected_ids(http, qpkgs, ecosystem, ui)
    all_ids = sorted({i for ids in hits.values() for i in ids})
    ui.ok("{:,} source packages have at least one known vulnerability ({:,} advisories)"
          .format(len(hits), len(all_ids)))
    if not all_ids:
        return []
    ui.info("Downloading the advisories ({} requests, one per affected package)...".format(len(hits)))
    details, failed = osv_full_by_package(http, qpkgs, sorted(hits), ecosystem, len(all_ids), workers, ui)
    missing = [i for i in all_ids if i not in details]
    if missing:
        why_ = " ({} packages failed: {})".format(len(failed), ", ".join(failed[:5])) if failed else ""
        ui.info("Fetching {:,} remaining advisories one by one{}...".format(len(missing), why_))
        details.update(osv_details(http, missing, workers, ui))
    findings = []
    for p in pkgs:
        for vid in hits.get(uniq[(p.query_name, p.query_version)], []):
            v = details.get(vid)
            if not v or v.get("withdrawn"):
                continue
            fixed = lowest_fix_above(osv_ranges_for(v, p.query_name, ecosystem), p.query_version)
            findings.append(Finding(p.name, p.query_name, p.version, fixed, vid, cves_of(v), summary_of(v),
                                    exploit_refs(v), severity_of(v)))
    return findings


def _epss_bulk(http, cves, ui):
    """One ~2-3 MB download with every EPSS score, instead of one request per 100 CVEs."""
    path = os.path.join(http.cache_dir, "epss-current.csv.gz") if http.cache_dir else None
    if not path or not os.path.exists(path) or time.time() - os.path.getmtime(path) > http.ttl:
        path = path or os.path.join(tempfile.gettempdir(), "debvulnscan-epss-{}.csv.gz".format(os.getpid()))
        download(EPSS_BULK, path + ".part", ui, "EPSS scores")
        os.replace(path + ".part", path)
    want, out = set(cves), {}
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if row and row[0] in want:
                try:
                    out[row[0]] = [float(row[1]), float(row[2])]
                except (IndexError, ValueError):
                    pass
    return out


def intel_for_cves(cves, http, ui, use_epss=True):
    """CISA KEV (one file) + EPSS for a list of CVE ids. Returns (kev, epss)."""
    kev, epss = {}, {}
    ui.spinner("Downloading CISA's list of vulnerabilities exploited in real attacks")
    try:
        data = http.get_json(KEV_URL) or {}
        for v in data.get("vulnerabilities", []):
            kev[v["cveID"]] = [v.get("dateAdded", ""),
                               v.get("knownRansomwareCampaignUse", "").lower() == "known"]
        ui.ok("CISA list loaded ({:,} CVEs are exploited in real attacks)".format(len(kev)))
    except NetError as e:
        ui.warn("Couldn't get the CISA list, so 'exploited in real attacks' can't be checked: " + str(e))
    if not (use_epss and cves):
        return kev, epss
    if len(cves) > 300:
        try:
            epss = _epss_bulk(http, cves, ui)
            ui.ok("EPSS exploit-likelihood scores loaded for {:,} CVEs".format(len(epss)))
            return kev, epss
        except (NetError, OSError) as e:
            ui.warn("Bulk EPSS download failed ({}); asking the EPSS API instead".format(e))
    failed = 0
    for s in range(0, len(cves), 100):
        try:
            d = http.get_json(EPSS_URL.format(",".join(cves[s:s + 100]))) or {}
            for row in d.get("data", []):
                epss[row["cve"]] = [float(row["epss"]), float(row["percentile"])]
        except NetError:
            failed += 1
        ui.progress(min(s + 100, len(cves)), len(cves), "CVEs scored")
    if failed:
        ui.warn("{} EPSS requests failed; some CVEs have no score".format(failed))
    ui.ok("EPSS exploit-likelihood scores loaded for {:,} CVEs".format(len(epss)))
    return kev, epss


def parse_poc_readme(text):
    """nomi-sec/PoC-in-GitHub README: '### CVE-x' headings, each followed by '- [owner/repo](url)' lines."""
    out = {}
    cur = None
    for line in text.splitlines():
        if line.startswith("### "):
            m = re.match(r"### (CVE-\d{4}-\d+)", line)
            cur = m.group(1) if m else None
            if cur:
                out.setdefault(cur, [0, ""])
        elif cur and line.startswith("- ["):
            m = re.search(r"\((https://github\.com/[^)\s]+)\)", line)
            if m:
                out[cur][0] += 1
                out[cur][1] = out[cur][1] or m.group(1)
    return out


def _cve_sort_newest(c):
    m = re.match(r"CVE-(\d{4})-(\d+)", c)
    return (-int(m.group(1)), -int(m.group(2))) if m else (0, 0)


def poc_index(http, cves, ui):
    """Which CVEs have public exploit code on GitHub (nomi-sec/PoC-in-GitHub).
    Returns ({cve: [repo count, example url]}, complete?). Count 0 = known to exist, count unknown."""
    want = set(cves)
    ui.spinner("Downloading the index of public exploits on GitHub")
    try:                                   # 1) one ~8 MB file with every CVE and its repos, no rate limit
        idx = parse_poc_readme(http.get_text(POC_README))
        if len(idx) > 1000:
            ui.ok("Exploit index loaded ({:,} CVEs have public exploit code on GitHub)".format(len(idx)))
            return {c: v for c, v in idx.items() if c in want}, True
        ui.warn("The GitHub exploit index looked incomplete; trying another way")
    except Exception as e:  # noqa: BLE001 - network or anything unexpected: try the other ways
        ui.warn("Couldn't download the GitHub exploit index ({}); trying another way".format(e))
    try:                                   # 2) GitHub API file list (rate limited: 60/hour without a token)
        tree = http.get_json(POC_TREE) or {}
        if tree.get("tree") and not tree.get("truncated"):
            have = {}
            for e in tree["tree"]:
                m = re.match(r"^\d{4}/(CVE-\d{4}-\d+)\.json$", e.get("path", ""))
                if m and m.group(1) in want:
                    have[m.group(1)] = [0, ""]
            ui.ok("Exploit index loaded from the GitHub API")
            return have, True
    except NetError as e:
        ui.warn("GitHub API unavailable too ({})".format(e))
    todo = sorted(want, key=_cve_sort_newest)[:POC_FALLBACK_MAX]   # 3) one by one, newest CVEs first
    ui.warn("Checking {:,} of {:,} CVEs for public exploits one by one (newest first)".format(len(todo), len(want)))
    have = {}
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(http.get_json, POC_RAW.format(c[4:8], c)): c for c in todo}
        for n, f in enumerate(cf.as_completed(futs), 1):
            try:
                if f.result():
                    have[futs[f]] = [0, ""]
            except NetError:
                pass
            ui.progress(n, len(todo), "CVEs checked for public exploits")
    return have, len(todo) == len(want)


def poc_details(http, cves, ui):
    """{cve: [number of repos, url]} for a few CVEs (only needed when the index had no counts)."""
    out = {}
    for c in sorted(cves):
        try:
            repos = http.get_json(POC_RAW.format(c[4:8], c)) or []
        except NetError:
            repos = []
        if repos:
            best = max(repos, key=lambda r: r.get("stargazers_count") or 0)
            out[c] = [len(repos), best.get("html_url", "")]
        else:
            out[c] = [0, ""]
    return out


class OnlineState(object):
    pass


def online_lookup(pkgs, ecosystem, http, ui):
    """Step 3 (online): which advisories affect the installed versions. Only IDs are
    fetched here - no advisory bodies - so this is one or two requests in total."""
    st = OnlineState()
    st.pkgs, st.eco = pkgs, ecosystem
    st.qpkgs, st.uniq = query_set(pkgs)
    ui.info("Your {:,} installed packages come from {:,} source packages; checking each one."
            .format(len(pkgs), len(st.qpkgs)))
    hits = osv_affected_ids(http, st.qpkgs, ecosystem, ui)
    # Per package, prefer per-CVE advisories (UBUNTU-CVE-*, DEBIAN-CVE-*): the CVE is in the id,
    # so nothing has to be downloaded to know it. USN/DSA/DLA notices repeat the same CVEs.
    st.eff = {}
    for qi, ids in hits.items():
        named = [i for i in ids if CVE_RE.search(i)]
        st.eff[qi] = sorted(set(named or ids))
    st.id_cves = {i: CVE_RE.findall(i) for ids in st.eff.values() for i in ids}
    st.details = {}
    unnamed = sorted(i for i, c in st.id_cves.items() if not c)
    if unnamed:
        ui.info("Reading {:,} advisories that don't name their CVE...".format(len(unnamed)))
        st.details.update(osv_details(http, unnamed, 16, ui))
        for i in unnamed:
            st.id_cves[i] = cves_of(st.details.get(i, {}))
    st.cves = sorted({c for cs in st.id_cves.values() for c in cs})
    ui.ok("{:,} of your source packages {} known vulnerabilities: {:,} {} in total".format(
        len(st.eff), plural(len(st.eff), "has", "have"), len(st.cves), plural(len(st.cves), "CVE", "CVEs")))
    if st.cves:
        ui.info(ui.dim("(Only the IDs were downloaded. Details come next, and only for the ones that matter.)"))
    return st


def online_exploitability(st, http, ui, epss_min, want_all, use_epss=True, workers=16):
    """Step 4 (online): rate every CVE, then download details only for the shortlist."""
    kev, epss = intel_for_cves(st.cves, http, ui, use_epss)
    pocs, st.poc_complete = poc_index(http, st.cves, ui)
    st.kev, st.epss, st.pocs = kev, epss, pocs

    def hot(i):
        return any(c in kev or c in pocs or epss.get(c, [0.0])[0] >= epss_min for c in st.id_cves[i])
    all_ids = sorted(st.id_cves)
    short = all_ids if want_all else [i for i in all_ids if hot(i)]
    st.n_hot_cves = len({c for i in short for c in st.id_cves[i]})
    if not want_all:
        ui.ok("{:,} of the {:,} CVEs {} exploited in real attacks, {} public exploit code, or {} likely "
              "to be exploited (EPSS >= {:.0f}%)".format(st.n_hot_cves, len(st.cves),
                                                         plural(st.n_hot_cves, "is", "are"),
                                                         plural(st.n_hot_cves, "has", "have"),
                                                         plural(st.n_hot_cves, "is", "are"), min(epss_min, 1) * 100))
    need = [i for i in short if i not in st.details]
    if need:
        if want_all and len(need) > 500:
            ui.warn("--all needs the full details of {:,} advisories; this can take a long time".format(len(need)))
        ui.info("Downloading details for {:,} {} (fixed version + description)...".format(
            len(need), plural(len(need), "advisory", "advisories")))
        st.details.update(osv_details(http, need, workers, ui))
    shortset = set(short)
    findings = []
    for p in st.pkgs:
        for vid in st.eff.get(st.uniq[(p.query_name, p.query_version)], []):
            if vid not in shortset:
                continue
            v = st.details.get(vid)
            if not v or v.get("withdrawn"):
                continue
            fixed = lowest_fix_above(osv_ranges_for(v, p.query_name, st.eco), p.query_version)
            findings.append(Finding(p.name, p.query_name, p.version, fixed, vid,
                                    cves_of(v) or st.id_cves[vid], summary_of(v), exploit_refs(v),
                                    severity_of(v)))
    hot_pocs = {c for f in findings for c in f.cves if c in pocs}
    no_count = {c for c in hot_pocs if not pocs[c][0]}
    if no_count:
        pocs = dict(pocs)
        pocs.update(poc_details(http, no_count, ui))
    apply_intel(findings, kev, epss, {c: pocs[c] for c in hot_pocs})
    return findings


def intel_online(findings, http, ui, use_epss=True):
    cves = sorted({c for f in findings for c in f.cves})
    kev, epss = {}, {}
    ui.spinner("Downloading CISA's list of vulnerabilities exploited in real attacks")
    try:
        data = http.get_json(KEV_URL) or {}
        for v in data.get("vulnerabilities", []):
            kev[v["cveID"]] = [v.get("dateAdded", ""),
                               v.get("knownRansomwareCampaignUse", "").lower() == "known"]
        ui.ok("CISA list loaded ({:,} actively exploited CVEs)".format(len(kev)))
    except NetError as e:
        ui.warn("Couldn't get the CISA list, so 'actively exploited' can't be checked: " + str(e))
    if use_epss and cves:
        ui.info("Getting EPSS exploit-likelihood scores for {:,} CVEs...".format(len(cves)))
        failed = 0
        for s in range(0, len(cves), 100):
            try:
                d = http.get_json(EPSS_URL.format(",".join(cves[s:s + 100]))) or {}
                for row in d.get("data", []):
                    epss[row["cve"]] = [float(row["epss"]), float(row["percentile"])]
            except NetError:
                failed += 1
            ui.progress(min(s + 100, len(cves)), len(cves), "CVEs scored")
        if failed:
            ui.warn("{} EPSS requests failed; some CVEs have no score".format(failed))
        ui.ok("Got scores for {:,} CVEs".format(len(epss)))
    return kev, epss


# =========================================================================== data source: offline DB
def script_dir():
    f = globals().get("__file__") or ""
    if f and not f.startswith("<") and os.path.exists(f):
        return os.path.dirname(os.path.abspath(f))
    return None


def find_db(explicit):
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    for d in [script_dir(), os.getcwd(), os.path.expanduser("~"), tempfile.gettempdir(), "/dev/shm"]:
        if d:
            p = os.path.join(d, DB_FILE)
            if os.path.isfile(p):
                return p
    return None


def load_db(path):
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        db = json.load(fh)
    if db.get("format") != DB_FORMAT:
        raise ValueError("database format {} isn't supported by this version; rebuild it with --build-db"
                         .format(db.get("format")))
    return db


def resolve_eco(eco, available):
    if eco in available:
        return eco
    for a in sorted(available):
        if eco_matches(a, eco) or eco_matches(eco, a):
            return a
    return None


def find_vulns_db(pkgs, ecosystem, db, ui):
    qpkgs, uniq = query_set(pkgs)
    table = db["pkgs"].get(ecosystem, {})
    ui.info("Your {:,} installed packages come from {:,} source packages; checking each one."
            .format(len(pkgs), len(qpkgs)))
    hits = {}
    for i, p in enumerate(qpkgs):
        for vid, ranges in table.get(p.query_name, []):
            if any(range_affects(r, p.query_version) for r in ranges):
                hits.setdefault(i, []).append((vid, ranges))
        if i % 50 == 0 or i == len(qpkgs) - 1:
            ui.progress(i + 1, len(qpkgs), "packages checked")
    n_adv = len({vid for h in hits.values() for vid, _ in h})
    ui.ok("{:,} source packages have at least one known vulnerability ({:,} advisories)"
          .format(len(hits), n_adv))
    findings = []
    for p in pkgs:
        for vid, ranges in hits.get(uniq[(p.query_name, p.query_version)], []):
            v = db["vulns"].get(vid, {})
            findings.append(Finding(p.name, p.query_name, p.version, lowest_fix_above(ranges, p.query_version),
                                    vid, v.get("c", []), v.get("s", ""), v.get("r", []), v.get("u", "")))
    return findings


def build_db(releases, out_path, ui):
    """Download OSV bulk data (+ CISA KEV + EPSS) and write a compact offline database."""
    releases = releases or DEFAULT_DB_RELEASES
    bases = sorted({r.split(":")[0] for r in releases})
    bad = [b for b in bases if b not in ("Debian", "Ubuntu")]
    if bad:
        raise ValueError("only Debian and Ubuntu releases are supported, not: " + ", ".join(bad))
    ui.total_steps = 4
    pkgs = {}    # eco -> pkg -> [[vid, [events...]], ...]
    vulns = {}
    tmpdir = tempfile.mkdtemp(prefix="debvulnscan-build-")
    try:
        ui.step("Downloading vulnerability data from OSV.dev ({})".format(", ".join(bases)))
        for base in bases:
            zpath = os.path.join(tmpdir, base + ".zip")
            size = download(OSV_BULK.format(base), zpath, ui, base + " advisories")
            ui.ok("{} data downloaded ({:,.0f} MB)".format(base, size / 1e6))
            with zipfile.ZipFile(zpath) as z:
                names = [n for n in z.namelist() if n.endswith(".json")]
                for k, name in enumerate(names, 1):
                    try:
                        v = json.loads(z.read(name).decode("utf-8"))
                    except ValueError:
                        continue
                    if v.get("withdrawn"):
                        continue
                    used = False
                    for aff in v.get("affected", []):
                        p = aff.get("package", {})
                        eco, name_ = p.get("ecosystem", ""), p.get("name", "")
                        if not name_ or not any(eco_matches(eco, w) for w in releases):
                            continue
                        ranges = [compact_events(r) for r in aff.get("ranges", []) if r.get("type") == "ECOSYSTEM"]
                        ranges = [r for r in ranges if r]
                        if not ranges:
                            continue
                        lst = pkgs.setdefault(eco, {}).setdefault(name_, [])
                        if lst and lst[-1][0] == v["id"]:
                            lst[-1][1].extend(ranges)
                        else:
                            lst.append([v["id"], ranges])
                        used = True
                    if used:
                        vulns[v["id"]] = {"c": cves_of(v), "s": summary_of(v), "r": exploit_refs(v),
                                          "u": severity_of(v)}
                    if k % 500 == 0 or k == len(names):
                        ui.progress(k, len(names), base + " advisories processed")
            os.remove(zpath)
        if not vulns:
            raise ValueError("no advisories matched {}; check the release names (e.g. Debian:12, "
                             "Ubuntu:22.04)".format(", ".join(releases)))
        ui.ok("Kept {:,} advisories for {} release(s): {}".format(
            len(vulns), len(pkgs), ", ".join(eco_label(e) for e in sorted(pkgs))))

        all_cves = {c for v in vulns.values() for c in v["c"]}
        ui.step("Downloading CISA's list of vulnerabilities exploited in real attacks")
        kev = {}
        try:
            kpath = os.path.join(tmpdir, "kev.json")
            download(KEV_URL, kpath, ui, "CISA KEV")
            with open(kpath, encoding="utf-8") as fh:
                for v in json.load(fh).get("vulnerabilities", []):
                    if v["cveID"] in all_cves:
                        kev[v["cveID"]] = [v.get("dateAdded", ""),
                                           v.get("knownRansomwareCampaignUse", "").lower() == "known"]
            ui.ok("{:,} of the CVEs in your database {} being exploited in real attacks".format(
                len(kev), plural(len(kev), "is", "are")))
        except NetError as e:
            ui.warn("Skipping CISA KEV: " + str(e))

        ui.step("Downloading exploit data (EPSS scores and the GitHub exploit index)")
        epss = {}
        try:
            epath = os.path.join(tmpdir, "epss.csv.gz")
            download(EPSS_BULK, epath, ui, "EPSS scores")
            with gzip.open(epath, "rt", encoding="utf-8") as fh:
                for row in csv.reader(fh):
                    if row and row[0] in all_cves:
                        try:
                            epss[row[0]] = [float(row[1]), float(row[2])]
                        except (IndexError, ValueError):
                            pass
            ui.ok("Got EPSS scores for {:,} CVEs".format(len(epss)))
        except (NetError, OSError) as e:
            ui.warn("Skipping EPSS: " + str(e))

        poc = {}
        try:
            poc, complete = poc_index(Http(None, 0), sorted(all_cves), ui)
            if not complete:
                ui.warn("The exploit index is incomplete in this database")
            ui.ok("{:,} of the CVEs in your database have public exploit code on GitHub".format(len(poc)))
        except Exception as e:  # noqa: BLE001
            ui.warn("Skipping the GitHub exploit index: {}".format(e))

        ui.step("Writing the offline database")
        db = {"format": DB_FORMAT, "tool": "debvulnscan " + __version__, "repo": REPO,
              "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "built_ts": int(time.time()),
              "releases": sorted(pkgs), "pkgs": pkgs, "vulns": vulns, "kev": kev, "epss": epss, "poc": poc}
        tmp = out_path + ".part"
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(db, fh, separators=(",", ":"))
        os.replace(tmp, out_path)
        ui.ok("Saved {} ({:,.1f} MB)".format(out_path, os.path.getsize(out_path) / 1e6))
        return db
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# =========================================================================== shared scoring
def apply_intel(findings, kev, epss, poc=None):
    poc = poc or {}
    for f in findings:
        for c in f.cves:
            if c in poc:
                f.poc = True
                cnt, url = (poc[c] + [0, ""])[:2] if isinstance(poc[c], list) else (0, "")
                if cnt >= f.poc_count:
                    f.poc_count, f.poc_url = cnt, url or f.poc_url
            if c in kev:
                f.in_kev = True
                f.kev_date_added = f.kev_date_added or kev[c][0]
                f.kev_ransomware = f.kev_ransomware or bool(kev[c][1])
            if c in epss and (f.epss is None or epss[c][0] > f.epss):
                f.epss, f.epss_percentile = epss[c][0], epss[c][1]


def scan(pkgs, ecosystem, http=None, ui=None, workers=16, use_epss=True, db=None):
    """Programmatic entry point."""
    ui = ui or UI(quiet=True)
    if db is not None:
        eco = resolve_eco(ecosystem, db["pkgs"]) or ecosystem
        findings = find_vulns_db(pkgs, eco, db, ui)
        apply_intel(findings, db.get("kev", {}), db.get("epss", {}) if use_epss else {})
    else:
        st = online_lookup(pkgs, ecosystem, http, ui)
        findings = online_exploitability(st, http, ui, 0.0, True, use_epss, workers) if st.cves else []
    return findings


def is_exploitable(f, epss_min):
    return f.in_kev or f.poc or bool(f.exploit_refs) or (f.epss is not None and f.epss >= epss_min)


def select(findings, epss_min, include_unfixed, all_vulns):
    sel = [f for f in findings
           if (include_unfixed or f.outdated) and (all_vulns or is_exploitable(f, epss_min))]
    return sorted(sel, key=lambda f: (-f.risk_score, f.package, f.advisory))


# =========================================================================== report
class Group(object):
    """One source package = one upgrade decision."""

    def __init__(self, source, installed):
        self.source, self.installed = source, installed
        self.fixed = None
        self.binaries = []
        self.findings = []

    @property
    def score(self):
        return max(f.risk_score for f in self.findings)

    @property
    def level(self):
        if any(f.in_kev for f in self.findings):
            return "URGENT"
        if any(f.exploit_refs or f.poc or (f.epss or 0) >= 0.5 for f in self.findings):
            return "HIGH"
        return "ELEVATED"


def group_findings(rows):
    groups = {}
    for f in rows:
        g = groups.setdefault(f.source, Group(f.source, f.installed))
        if f.package not in g.binaries:
            g.binaries.append(f.package)
        if f.advisory not in {x.advisory for x in g.findings}:
            g.findings.append(f)
        if f.fixed and (g.fixed is None or dpkg_cmp(f.fixed, g.fixed) > 0):
            g.fixed = f.fixed   # the highest fix clears all advisories
    out = sorted(groups.values(), key=lambda g: (-g.score, g.source))
    for g in out:
        g.findings.sort(key=lambda f: -f.risk_score)
    return out


def why(f, ui):
    bits = []
    if f.in_kev:
        s = "being exploited in real attacks (CISA KEV"
        s += ", since {})".format(f.kev_date_added) if f.kev_date_added else ")"
        if f.kev_ransomware:
            s += ", used by ransomware"
        bits.append(ui.red(s))
    if f.poc:
        s = "public exploit code on GitHub"
        if f.poc_count:
            s += " ({} {}, e.g. {})".format(f.poc_count, plural(f.poc_count, "repo", "repos"), f.poc_url) \
                if f.poc_url else " ({} repos)".format(f.poc_count)
        bits.append(ui.yellow(s))
    elif f.exploit_refs:
        bits.append(ui.yellow("public exploit code is available"))
    if f.epss is not None and f.epss >= 0.01:
        bits.append("{:.0f}% chance of exploitation in the next 30 days (EPSS)".format(f.epss * 100))
    if not bits:
        bits.append(ui.dim("no known exploitation"))
    return "; ".join(bits)


def plural(n, one, many):
    return one if n == 1 else many


def render_report(rows, all_findings, ui, ctx):
    L = []
    rule = ui.s_rule * 72
    L += ["", ui.bold(rule), ui.bold("  RESULTS") + ui.dim("   debvulnscan v{} by {}".format(__version__, AUTHOR)),
          ui.bold(rule), ""]
    groups = group_findings(rows)

    if not groups:
        L.append(ui.green("  " + ui.s_ok + " Good news: none of the outdated packages have vulnerabilities that are "
                          "known to be exploited."))
        L.append("")
    else:
        head = "vulnerabilities" if ctx["all"] else "EXPLOITABLE vulnerabilities"
        L.append("  {} {} upgrading because of {}. Most urgent first:\n".format(
            ui.bold(str(len(groups))), plural(len(groups), "package needs", "packages need"), head))
        colors = {"URGENT": ui.red, "HIGH": ui.yellow, "ELEVATED": ui.cyan}
        for n, g in enumerate(groups, 1):
            tag = colors[g.level]("[" + g.level + "]")
            target = ui.green(g.fixed) if g.fixed else ui.yellow("no fix released yet")
            L.append("  {:>2}. {} {}   {}  {}  {}".format(n, tag, ui.bold(g.source), g.installed, ui.s_arrow, target))
            held = sorted({f.package for f in g.findings if f.held} |
                          {b for b in g.binaries if b in ctx.get("held", ())})
            if held:
                L.append(ui.red("        ON HOLD: {} {} pinned with apt-mark hold, so updates skip {}".format(
                    ", ".join(held), plural(len(held), "is", "are"), plural(len(held), "it", "them"))))
            others = [b for b in g.binaries if b != g.source]
            if others:
                shown = ", ".join(others[:6]) + (" and {} more".format(len(others) - 6) if len(others) > 6 else "")
                L.append(ui.dim("        installed packages affected: " + shown))
            for f in g.findings[:5]:
                ids = ", ".join(f.cves[:3]) or f.advisory
                nick = next((NICKNAMES[c] for c in f.cves if c in NICKNAMES), "")
                if nick:
                    ids += " " + ui.magenta("\"" + nick + "\"")
                L.append("        {} {}: {}".format(ui.s_bullet, ui.bold(ids), why(f, ui)))
                if f.summary:
                    for line in textwrap.wrap(f.summary, width=ctx.get("width", 100) - 10):
                        L.append(ui.dim("          " + line))
            if len(g.findings) > 5:
                L.append(ui.dim("        {} ...and {} more vulnerabilities in this package".format(
                    ui.s_bullet, len(g.findings) - 5)))
            L.append("")

    fixable = {(f.source, f.advisory) for f in all_findings if f.fixed}
    unfixed = {(f.source, f.advisory) for f in all_findings if not f.fixed}
    shown = {(f.source, f.advisory) for f in rows}
    L.append(ui.bold("  Summary"))
    L.append("    Host: {}   Release: {}".format(ctx["host"], ctx["eco_label"]))
    L.append("    Data: {}".format(ctx["source"]))
    st = ctx.get("stats")
    if st and not ctx["all"]:
        L.append("    Checked {:,} installed packages. They have {:,} known {}; {:,} of those {} exploited in real "
                 "attacks, {} public exploit code, or {} likely to be exploited, and only those were examined in "
                 "detail.".format(ctx["n_pkgs"], st["cves"], plural(st["cves"], "CVE", "CVEs"), st["hot"],
                                  plural(st["hot"], "is", "are"), plural(st["hot"], "has", "have"),
                                  plural(st["hot"], "is", "are")))
        L.append("    Of those, {:,} can be fixed by upgrading and {:,} {} no fix released yet{}.".format(
            len(fixable), len(unfixed), plural(len(unfixed), "has", "have"), " (add --include-unfixed to list them)" if unfixed and not
            ctx.get("include_unfixed") else ""))
        if st["cves"] - st["hot"]:
            L.append(ui.dim("    The other {:,} CVEs have no known exploit. To list every one anyway (much slower): "
                        "python3 {} --all".format(st["cves"] - st["hot"], ctx["prog"])))
    else:
        L.append("    Checked {:,} installed packages. Known vulnerabilities affecting them: {:,} "
                 "({:,} fixable by upgrading, {:,} with no fix released yet).".format(
                     ctx["n_pkgs"], len(fixable | unfixed), len(fixable), len(unfixed)))
    if not ctx["all"] and not st:
        hidden = len(fixable - shown)
        L.append("    Shown above: the {:,} that attackers are known to use, or are likely to (EPSS >= {:.0f}%)."
                 .format(len(shown), ctx["epss_min"] * 100))
        if hidden:
            L.append(ui.dim("    {:,} other fixable {} known to be exploited. To see them too: python3 {} --all"
                            .format(hidden, plural(hidden, "vulnerability isn't", "vulnerabilities aren't"),
                                    ctx["prog"])))
    if ctx.get("unmapped"):
        L.append(ui.yellow("    Note: {} packages couldn't be matched to their source package, so some "
                           "vulnerabilities may be missed.".format(ctx["unmapped"])))
    L.append("")

    upgrade = sorted({b for g in groups if g.fixed for b in g.binaries})
    if upgrade:
        L.append(ui.bold("  What to do"))
        L.append("    Install the fixes (this step needs admin rights; the scan itself didn't):")
        L.append("")
        held_up = [b for b in upgrade if b in ctx.get("held", ())]
        if held_up:
            L.append("      " + ui.dim("# these are on hold; release them first or apt will skip them:"))
            L.append(ui.cyan("      sudo apt-mark unhold " + " ".join(held_up)))
        L.append(ui.cyan("      sudo apt update && sudo apt install --only-upgrade " + " ".join(upgrade)))
        L.append("")
        L.append("    Then restart affected services (or reboot if the kernel or libc was upgraded)")
        L.append("    and run the scan again to confirm everything is fixed.")
        L.append("")
    L.append(ui.dim("  Found this useful? Star it or report issues at " + REPO))
    L.append("")
    return "\n".join(L)


def write_machine(rows, fmt, fh):
    if fmt == "json":
        json.dump([f.as_dict() for f in rows], fh, indent=2)
        fh.write("\n")
    else:
        w = csv.writer(fh)
        w.writerow(["package", "source", "installed", "fixed", "advisory", "cves", "in_kev",
                    "kev_ransomware", "epss", "epss_percentile", "exploit_refs", "severity", "summary"])
        for f in rows:
            w.writerow([f.package, f.source, f.installed, f.fixed or "", f.advisory, " ".join(f.cves),
                        f.in_kev, f.kev_ransomware, "" if f.epss is None else f.epss,
                        "" if f.epss_percentile is None else f.epss_percentile,
                        " ".join(f.exploit_refs), f.severity, f.summary])


# =========================================================================== CLI
def eco_label(eco):
    parts = eco.split(":")
    if len(parts) < 2:
        return eco
    return parts[0] + " " + parts[1] + (" LTS" if parts[-1] == "LTS" else "")


def prog_name():
    a = os.path.basename(sys.argv[0] or "")
    return a if a and a not in ("-", "-c") else "debvulnscan.py"


def ask_ecosystem(ui):
    if not sys.stdin.isatty():
        return None
    ui.warn("Couldn't tell which Debian/Ubuntu release this is.")
    opts = ["Debian:13", "Debian:12", "Debian:11", "Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS"]
    for i, o in enumerate(opts, 1):
        ui.info("  {}) {}".format(i, eco_label(o)))
    try:
        ans = input("      Pick a number (or type e.g. Debian:12): ").strip()
    except EOFError:
        return None
    if ans.isdigit() and 1 <= int(ans) <= len(opts):
        return opts[int(ans) - 1]
    return ans or None


def explain_offline(ui, prog, saved, eco, why_):
    ui.quiet = False   # the user must see this, even with --quiet
    ui.warn("This machine can't reach the internet ({}), and no offline database ({}) was found."
            .format(why_ or "no connection", DB_FILE))
    ui._w("\n")
    if saved:
        ui.info(ui.bold("Your package list has been saved to:") + " " + ui.cyan(saved))
        ui._w("\n")
    ui.info(ui.bold("Option A") + " - scan here, with no internet (LinPEAS-style):")
    ui.info("  1. On any machine WITH internet run:   python3 {} --build-db {}".format(
        prog, eco.split(":LTS")[0] if eco else ""))
    ui.info("  2. Copy {} next to {} on this machine (or into /tmp)".format(DB_FILE, prog))
    ui.info("  3. Run it again here:                   python3 {}".format(prog))
    ui._w("\n")
    if saved:
        ui.info(ui.bold("Option B") + " - scan this machine from somewhere else:")
        ui.info("  Copy {} to a machine with internet and run:".format(os.path.basename(saved)))
        ui.info("     python3 {} --dpkg-list {}".format(prog, os.path.basename(saved)))
        ui._w("\n")
    ui.info("Nothing was changed on this system.")


def run(a, ui):
    prog = prog_name()

    # ---------------------------------------------------------------- build offline database
    if a.build_db is not None:
        out = a.db or os.path.join(writable_dirs()[0] if writable_dirs() else ".", DB_FILE)
        ui.info("Building an offline database so the scan can run on machines without internet.")
        ok, why_ = internet_check()
        if not ok:
            ui.warn("Building the database needs internet, and this machine has none ({}).".format(why_))
            return 3
        db = build_db(a.build_db, out, ui)
        ui._w("\n")
        ui.ok(ui.bold("Done in {}. Next:".format(ui.elapsed())))
        ui.info("  Copy both files to the machine you want to scan:  {}  and  {}".format(prog, out))
        ui.info("  Then run there:  python3 {}".format(prog))
        ui.info(ui.dim("  (Rebuild every few days; vulnerability data changes daily. Releases inside: {})"
                       .format(", ".join(eco_label(e) for e in db["releases"]))))
        return 0

    # ---------------------------------------------------------------- 1. inventory
    ui.step("Reading the list of installed packages")
    unmapped = 0
    raw = None
    host = socket.gethostname()
    kv = {}
    if a.dpkg_list:
        src = "standard input" if a.dpkg_list == "-" else a.dpkg_list
        try:
            if a.dpkg_list == "-":
                text = sys.stdin.read()
            else:
                with io.open(a.dpkg_list, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
        except (OSError, IOError) as e:
            ui.warn("Can't read {}: {}".format(src, e.strerror))
            return 2
        pkgs = parse_dpkg_l(text)
        host = header_value(text, "host") or "(from {})".format(os.path.basename(src))
        ui.ok("Read {:,} installed packages from {}".format(len(pkgs), src))
        if pkgs and not pkgs[0].source:
            if shutil.which("apt-cache"):
                ui.spinner("Plain `dpkg -l` output lacks source-package names; looking them up with apt-cache")
                n = fill_sources_from_apt(pkgs)
                ui.ok("Matched {:,} packages to their source package".format(n))
            unmapped = sum(1 for p in pkgs if not p.source)
            if unmapped:
                ui.warn("{:,} packages have no source name, so they're checked by their own name "
                        "(a few vulnerabilities may be missed)".format(unmapped))
    else:
        if not shutil.which("dpkg-query"):
            ui.warn("This doesn't look like a Debian or Ubuntu system (dpkg-query isn't available).")
            ui.info("To scan another machine, run `dpkg -l > pkgs.txt` there, copy the file here and use:")
            ui.info("  python3 {} --dpkg-list pkgs.txt --ecosystem Debian:12".format(prog))
            return 2
        try:
            raw = dpkg_query_text()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
            ui.warn("dpkg-query failed: {}".format((getattr(e, "stderr", "") or "").strip() or e))
            return 2
        pkgs = parse_dpkg_query(raw)
        ui.ok("Found {:,} installed packages (read from dpkg; no admin rights needed)".format(len(pkgs)))
    if not pkgs:
        ui.warn("No installed packages found in the input. Is it really `dpkg -l` output?")
        return 2

    # ---------------------------------------------------------------- 2. release
    ui.step("Working out which Debian/Ubuntu release to check against")
    eco = a.ecosystem
    if eco:
        ui.ok("Using {} (from --ecosystem)".format(eco_label(eco)))
    else:
        if a.dpkg_list:
            e = header_value(text, "ecosystem")
            eco = e if e and e != "unknown" else None
        else:
            kv = read_os_release()
            eco = detect_ecosystem(kv)
        if eco:
            ui.ok("{} is {}".format("This system" if not a.dpkg_list else "That system", eco_label(eco)))
        else:
            eco = ask_ecosystem(ui)
            if not eco:
                ui.warn("Please tell me the release, e.g.  --ecosystem Debian:12  or  --ecosystem Ubuntu:22.04:LTS")
                return 2
            ui.ok("Using " + eco_label(eco))

    # ---------------------------------------------------------------- pick data source
    db = None
    db_path = None if a.online else find_db(a.db)
    if a.db and not db_path:
        ui.warn("Offline database not found: " + a.db)
        return 2
    if db_path:
        ui.spinner("Loading offline database " + db_path)
        try:
            cand = load_db(db_path)
        except (OSError, ValueError, EOFError) as e:
            ui.warn("Can't use {}: {}".format(db_path, e))
            cand = None
        if cand is not None:
            match = resolve_eco(eco, cand["pkgs"])
            age = (time.time() - cand.get("built_ts", 0)) / 86400
            if match:
                db, eco = cand, match
                ui.ok("Using offline database {} (built {}, {:.0f} days old) - no internet needed".format(
                    db_path, cand.get("built", "?")[:10], age))
                if age > 7:
                    ui.warn("The database is over a week old; newer vulnerabilities won't show up. "
                            "Rebuild it with --build-db when you can.")
            else:
                ui.warn("{} doesn't contain {} (it has: {}); trying the internet instead".format(
                    db_path, eco_label(eco), ", ".join(eco_label(e) for e in cand["pkgs"]) or "nothing"))

    http = None
    source_desc = ""
    if db is not None:
        source_desc = "offline database built {} ({})".format(db.get("built", "?")[:10], os.path.basename(db_path))
    else:
        ui.spinner("Checking internet access (max {}s)".format(NET_CHECK_SECONDS))
        ok, why_ = (False, "--offline was given") if a.offline else internet_check()
        if not ok:
            ui.stop_spinner()
            saved = save_package_list(raw, eco, kv) if raw is not None else None
            explain_offline(ui, prog, saved, eco, why_)
            return 4
        ui.ok("Internet is reachable; using live data from OSV.dev, CISA and FIRST")
        cache = None if a.no_cache else pick_cache_dir(a.cache_dir)
        http = Http(cache, a.cache_ttl)
        source_desc = "live (OSV.dev, CISA KEV, FIRST EPSS, GitHub exploit index) at " + time.strftime("%Y-%m-%d %H:%M")

    # ---------------------------------------------------------------- 3. vulnerabilities
    ui.step("Looking up known vulnerabilities")
    stats = None
    if db is not None:
        findings = find_vulns_db(pkgs, eco, db, ui)
        fixable = {(f.source, f.advisory) for f in findings if f.fixed}
        if findings:
            ui.ok("{:,} of those vulnerabilities already have a fix you haven't installed".format(len(fixable)))
        else:
            ui.ok("No known vulnerabilities affect your installed package versions")
    else:
        st = online_lookup(pkgs, eco, http, ui)
        if not st.cves:
            ui.ok("No known vulnerabilities affect your installed package versions")

    # ---------------------------------------------------------------- 4. exploitability
    ui.step("Checking which vulnerabilities attackers actually use")
    epss_min = 2.0 if a.kev_only else a.epss_min
    if db is not None:
        if not findings:
            ui.ok("Nothing to check")
        else:
            kev, epss = db.get("kev", {}), ({} if a.no_epss else db.get("epss", {}))
            apply_intel(findings, kev, epss, db.get("poc", {}))
            if "poc" not in db:
                ui.warn("This database is from an older version and has no public-exploit data; rebuild it "
                        "with --build-db to catch bugs like Pack2TheRoot")
            ui.ok("Matched against {:,} actively exploited {} (CISA KEV) and {:,} EPSS scores from the database"
                  .format(len(kev), plural(len(kev), "CVE", "CVEs"), len(epss)))
    elif not st.cves:
        findings = []
        ui.ok("Nothing to check")
    else:
        findings = online_exploitability(st, http, ui, epss_min, a.all, use_epss=not a.no_epss,
                                         workers=a.workers)
        stats = dict(cves=len(st.cves), hot=st.n_hot_cves)

    # ---------------------------------------------------------------- 5. report
    ui.step("Preparing the report")
    held_names = {p.name for p in pkgs if p.held}
    for f in findings:
        f.held = f.package in held_names
    held_vuln = sorted({f.package for f in findings if f.held and f.fixed})
    if held_vuln:
        ui.warn("{} on hold (apt-mark hold), so apt will never upgrade {}: {}".format(
            plural(len(held_vuln), "This vulnerable package is", "These vulnerable packages are"),
            plural(len(held_vuln), "it", "them"), ", ".join(held_vuln)))
    rows_src = [f for f in findings if f.in_kev] if a.kev_only else findings
    rows = select(rows_src, epss_min, a.include_unfixed, a.all)
    ui.ok("Done in " + ui.elapsed())
    ctx = dict(n_pkgs=len(pkgs), eco_label=eco_label(eco), all=a.all, epss_min=a.epss_min, prog=prog,
               unmapped=unmapped, host=host, source=source_desc, stats=stats, held=held_names,
               width=max(70, min(120, shutil.get_terminal_size((100, 24)).columns)),
               include_unfixed=a.include_unfixed)
    if a.format == "text":
        ui.legend()
        report = render_report(rows, findings, ui if not a.output else UI(quiet=True, color="never"), ctx)
        if a.output:
            with io.open(a.output, "w", encoding="utf-8") as fh:
                fh.write(report + "\n")
            ui.ok("Report saved to " + a.output)
        else:
            try:
                sys.stdout.write(report + "\n")
            except UnicodeEncodeError:
                sys.stdout.write(report.encode("ascii", "replace").decode("ascii") + "\n")
    else:
        if a.output:
            with io.open(a.output, "w", newline="", encoding="utf-8") as fh:
                write_machine(rows, a.format, fh)
            ui.ok("{} report with {} findings saved to {}".format(a.format.upper(), len(rows), a.output))
        else:
            write_machine(rows, a.format, sys.stdout)
    return 1 if rows else 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=prog_name(),
        description="debvulnscan v{} by {} - find outdated Debian/Ubuntu packages that have exploitable "
                    "vulnerabilities. Just run it with no options; no sudo needed. {}".format(
                        __version__, AUTHOR, REPO),
        epilog="No internet on the target? On a machine with internet run `--build-db`, copy "
               "debvulnscan.db next to the script on the target, and run it there.")
    g = ap.add_argument_group("what to show")
    g.add_argument("--all", action="store_true", help="show every fixable vulnerability, not only exploitable ones")
    g.add_argument("--kev-only", action="store_true", help="only CVEs exploited in real attacks (CISA KEV)")
    g.add_argument("--epss-min", type=float, default=0.1,
                   help="EPSS probability that counts as 'likely exploited' (default 0.1 = 10%%)")
    g.add_argument("--include-unfixed", action="store_true", help="also show vulnerabilities with no fix yet")
    g = ap.add_argument_group("output")
    g.add_argument("--format", choices=["text", "json", "csv"], default="text")
    g.add_argument("-o", "--output", metavar="FILE", help="save the report to FILE")
    g.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                   help="'always' keeps colours when piping, e.g. into tee")
    g.add_argument("-q", "--quiet", action="store_true", help="no banner or progress, just the report")
    g = ap.add_argument_group("offline use")
    g.add_argument("--build-db", nargs="*", metavar="RELEASE",
                   help="download an offline database (needs internet). Optionally limit it to releases, "
                        "e.g. Debian:12 Ubuntu:22.04 (default: all Debian and Ubuntu)")
    g.add_argument("--db", metavar="FILE", help="offline database to use / write (default: " + DB_FILE +
                   " next to the script, in the current folder, ~, /tmp or /dev/shm)")
    g.add_argument("--online", action="store_true", help="ignore any offline database and use live data")
    g.add_argument("--offline", action="store_true", help="never touch the network")
    g = ap.add_argument_group("other machines")
    g.add_argument("--dpkg-list", metavar="FILE",
                   help="scan a package list from another machine ('-' = stdin): `dpkg -l` output or the "
                        "file this tool saves when a machine is offline")
    g.add_argument("--ecosystem", metavar="RELEASE",
                   help="release to check against, e.g. Debian:12 or Ubuntu:22.04:LTS (normally automatic)")
    g = ap.add_argument_group("advanced")
    g.add_argument("--cache-dir", help="where to keep live-mode downloads (default ~/.cache/debvulnscan)")
    g.add_argument("--cache-ttl", type=int, default=6 * 3600, help="seconds to reuse downloads (default 6h)")
    g.add_argument("--no-cache", action="store_true")
    g.add_argument("--no-epss", action="store_true", help="skip EPSS scores")
    g.add_argument("--workers", type=int, default=16, help=argparse.SUPPRESS)
    ap.add_argument("-V", "--version", action="version", version="debvulnscan " + __version__ + " by " + AUTHOR)
    a = ap.parse_args(argv)

    ui = UI(quiet=a.quiet, color=a.color)
    ui.banner()
    try:
        return run(a, ui)
    except NetError as e:
        ui.warn(str(e))
        ui.info("Nothing was changed on this system.")
        return 3
    except ValueError as e:
        ui.warn(str(e))
        return 2
    except KeyboardInterrupt:
        ui.stop_spinner()
        ui._w("\n")
        ui.warn("Stopped. Nothing was changed on this system.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
