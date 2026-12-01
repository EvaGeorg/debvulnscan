```
     _      _                _
  __| | ___| |____   ___   _| |_ __  ___  ___ __ _ _ __
 / _` |/ _ \ '_ \ \ / / | | | | '_ \/ __|/ __/ _` | '_ \
| (_| |  __/ |_) \ V /| |_| | | | | \__ \ (_| (_| | | | |
 \__,_|\___|_.__/ \_/  \__,_|_|_| |_|___/\___\__,_|_| |_|
```

**Find outdated Debian/Ubuntu packages that have *exploitable* vulnerabilities, without root and even without internet.**

by [EvaGeorg](https://github.com/EvaGeorg)

---

Most package scanners print hundreds of CVEs. `debvulnscan` shows you only the ones that matter right now:
packages where **a fix is already available** *and* the vulnerability is **being exploited in real attacks**
(CISA KEV), has **public exploit code** on GitHub, or is **likely to be exploited soon** (EPSS).
Local root bugs like Pack2TheRoot or PwnKit score low on EPSS, so the public-exploit check makes sure they still show up.

- **One file.** Python 3.5+ standard library only. Nothing to install.
- **No root.** It reads the dpkg database, which every user can read.
- **Works offline.** Drop it on a box with no internet, LinPEAS-style, along with an offline database file.
- **Never hangs.** It checks the internet connection in at most 6 seconds and tells you exactly what to do if there's none.
- **Tells you what's going on.** Numbered steps, progress bars, and a plain-English report that ends with the `apt` command to fix it.
- **Fast.** Full details are downloaded only for vulnerabilities that matter. A host with ~6,000 known CVEs needs about a dozen requests.
- **Catches held packages.** Packages pinned with `apt-mark hold` never get updates, so they're flagged **ON HOLD** with the `unhold` command to fix it.

## Quick start

```bash
python3 debvulnscan.py
```

That's it. On a machine with internet it uses live data from OSV.dev, CISA and FIRST.

Or straight from GitHub:

```bash
curl -sL https://raw.githubusercontent.com/EvaGeorg/debvulnscan/main/debvulnscan.py | python3 -
wget -qO- https://raw.githubusercontent.com/EvaGeorg/debvulnscan/main/debvulnscan.py | python3 -
```

## Machines without internet (LinPEAS-style)

**1. On any machine with internet**, build the offline database:

```bash
python3 debvulnscan.py --build-db                       # all Debian + Ubuntu releases
python3 debvulnscan.py --build-db Debian:12 Ubuntu:22.04  # smaller, just what you need
```

**2. Copy both files to the target** (scp, a web server, a USB stick…):

```
debvulnscan.py
debvulnscan.db
```

**3. Run it on the target.** No internet, no root:

```bash
python3 debvulnscan.py
```

The database is found automatically next to the script, in the current folder, `~`, `/tmp` or `/dev/shm`
(so `cat debvulnscan.py | python3 -` works too if the `.db` is in one of those). Use `--db FILE` for anywhere else.
Rebuild it every few days, because vulnerability data changes daily.

**No database on the target either?** The tool saves the package list to `debvulnscan-packages-<host>.txt`
and tells you to copy it out and scan it elsewhere:

```bash
python3 debvulnscan.py --dpkg-list debvulnscan-packages-web01.txt
```

The release is read from the file, so no other options are needed. A plain `dpkg -l > pkgs.txt` works too (add `--ecosystem Debian:12`).

## What it looks like

```
[1/5] Reading the list of installed packages
      ✓ Found 664 installed packages (read from dpkg; no admin rights needed)
[2/5] Working out which Debian/Ubuntu release to check against
      ✓ This system is Ubuntu 24.04 LTS
[3/5] Looking up known vulnerabilities
      ✓ 117 of your source packages have known vulnerabilities: 5,836 CVEs in total
[4/5] Checking which vulnerabilities attackers actually use
      ✓ 135 of the 5,836 CVEs are exploited in real attacks, have public exploit code, or are likely to be exploited
[5/5] Preparing the report

  19 packages need upgrading because of EXPLOITABLE vulnerabilities. Most urgent first:

   1. [URGENT] open-vm-tools   2:12.4.5-1~ubuntu0.24.04.1  →  2:12.5.0-1~ubuntu0.24.04.2
        • CVE-2025-41244: being exploited in real attacks (CISA KEV, since 2025-10-30); public exploit
          code on GitHub (3 repos, …); 14% chance of exploitation in the next 30 days (EPSS)
          VMware Aria Operations and VMware Tools contain a local privilege escalation vulnerability.

   5. [HIGH] packagekit   1.2.8-2ubuntu1.2  →  1.2.8-2ubuntu1.5
        ON HOLD: packagekit is pinned with apt-mark hold, so updates skip it
        • CVE-2026-41651 "Pack2TheRoot (PackageKit local root)": public exploit code on GitHub (13 repos, …)
          In versions 1.0.2 through 1.3.4, a time-of-check to time-of-use race in the transaction
          handling lets an unprivileged local user install or remove packages as root.

  What to do
      sudo apt-mark unhold packagekit
      sudo apt update && sudo apt install --only-upgrade open-vm-tools packagekit packagekit-tools …
```

| Label        | Meaning                                                        |
|--------------|----------------------------------------------------------------|
| **URGENT**   | In CISA's Known Exploited Vulnerabilities catalog              |
| **HIGH**     | Public exploit code (GitHub, exploit-db, Packet Storm) or EPSS ≥ 50% |
| **ELEVATED** | EPSS ≥ 10% (change with `--epss-min`)                          |

## Options

None are needed. These are for when you want something different.

| Option | What it does |
|---|---|
| `--all` | Show every fixable vulnerability, not only exploitable ones |
| `--kev-only` | Only vulnerabilities exploited in real attacks |
| `--include-unfixed` | Also show vulnerabilities with no fix released yet |
| `--format json\|csv`, `-o FILE` | Machine-readable output / save to a file |
| `--color always` | Keep colours when piping, e.g. `\| tee report.txt` |
| `-q` | No banner or progress, just the report (warnings still show) |
| `--build-db [RELEASE…]` | Build the offline database (needs internet) |
| `--db FILE` | Use or write the offline database at FILE |
| `--online` / `--offline` | Force live data / never touch the network |
| `--dpkg-list FILE` | Scan a package list from another machine |
| `--ecosystem RELEASE` | e.g. `Debian:12`, `Ubuntu:22.04:LTS` (normally detected automatically) |

**Exit codes:** `0` nothing found · `1` findings · `2` bad input · `3` network error · `4` offline with no database (package list saved) · `130` interrupted

## How it works

1. Reads installed packages and their **source** packages with `dpkg-query`. Advisories are filed under
   source names, e.g. `libssl3` comes from `openssl`.
2. Finds advisories affecting the installed versions, using [OSV.dev](https://osv.dev) (Debian DSA/DLA/DEBIAN-CVE, Ubuntu USN/UBUNTU-CVE).
   Versions are compared with the exact `dpkg --compare-versions` algorithm.
3. Keeps advisories where a **fixed version newer than the installed one exists**.
4. Rates every CVE with the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
   [EPSS](https://www.first.org/epss/) scores and the [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) exploit index.
   Only the IDs are downloaded up to this point.
5. Downloads full details only for the CVEs that passed step 4, to get the fixed version and a short
   description. A host with 5,900 known CVEs typically needs about a dozen requests.

## Data sources & credits

- Vulnerability data: [OSV.dev](https://osv.dev), from the Debian Security Tracker and Ubuntu Security Notices
- Known exploited vulnerabilities: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Public exploit index: [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- Exploit prediction: [EPSS by FIRST](https://www.first.org/epss/) (see FIRST's terms for EPSS data use and attribution)

## Disclaimer

Only scan systems you own or are authorised to assess. This tool reports known vulnerabilities and
suggested upgrades. It doesn't exploit anything or change anything on the system. Results are only as
complete as the public data behind them.

## License

MIT © EvaGeorg
