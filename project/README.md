<!-- file: README.md -->
# vulntriage (`vt`)

`vt` scans hosts you are authorized to test and ranks the vulnerabilities it finds by real-world
risk. It answers three questions in order. Is this being exploited now? Is it likely to be? How
severe is it?

The result is one HTML report. It opens with a plain-language summary for business owners and
ends with the details an auditor needs to repeat the scan.

> **Legal notice:** only scan systems you own or have written permission to test. `vt` refuses
> any target that is not in your scope file, but you are responsible for that file being accurate.

## Why not sort by CVSS?

CVSS measures how bad a vulnerability could be. It does not say whether anyone is exploiting it.
In a scan of two services on an Ubuntu 24.04 lab machine, `vt` matched 105 CVEs. Of those,
66 scored 7.0 or higher on CVSS, but only 11 landed in the two most urgent tiers.

## Features

- **Authorization is enforced in code.** Every scan needs a scope file with an owner, an approver,
  a reference, and an expiry date. Ranges larger than a /24 are refused.
- **Dry run by default.** `vt` prints the exact Nmap command and stops unless you add `--execute`.
- **No root needed.** It uses a TCP connect scan with port probes limited to 100 per second.
- **Most gaps are shown.** A finding with missing KEV, EPSS, or CVSS data is kept and marked
  incomplete. A failed vulners.com lookup is not shown; see [Limitations](#limitations).
- **The report is self-contained.** It is a single file with no scripts, and opening it loads
  nothing from the internet.

## Requirements

- Linux or WSL (developed on WSL Ubuntu)
- Python 3.12 or newer
- Nmap, which includes the `vulners` script
- Internet access during a scan

The Python packages are installed for you: `requests`, `papermill`, `nbconvert`, `ipykernel`, and
`matplotlib`. [docs/decisions.md](docs/decisions.md) explains why each one is needed.

## Install

    sudo apt install git nmap python3-venv
    git clone https://github.com/ajelx64/cyb333.git
    cd cyb333/project
    python3 -m venv .venv
    source .venv/bin/activate
    pip install .
    vt --version

Run `source .venv/bin/activate` again whenever you open a new terminal.

`vt` is also the name of VirusTotal's command. If you use both, rename this one in
`pyproject.toml` under `[project.scripts]` before installing.

## Quick start

**1. Create your scope file.** It is ignored by git, so your real targets stay private.

    cp examples/scope.example.toml scope.toml

Edit `scope.toml`: fill in the authorization, set `expires` to a future date, and list your targets.

**2. Do a dry run.** Nothing is scanned. Check that the target in the printed command is correct.

    vt run

**3. Run it for real.** Add `--ports 22,80` to scan specific ports. The default is Nmap's 1,000
most common ports.

    vt run --execute

**4. Open the report.** `vt` prints its location, such as `reports/20261207T045607Z/report.html`.
From WSL, this opens the newest one in your Windows browser:

    explorer.exe "$(wslpath -w "$(ls -td reports/*/ | head -1)report.html")"

### Try it without scanning anything

This builds a report from sample data. It sends no network traffic.

    python demo/demo_report.py demo

The report is written to `demo/reports/report.html`.

### Optional: a faster NVD lookup

`vt` works without an API key, but NVD allows only about one request every 6 seconds. With a free
key, the 105 CVEs above took about 80 seconds. [Request a key](https://nvd.nist.gov/developers/request-an-api-key),
then:

    cp .env.example .env              # add your key to .env, which git ignores
    set -a; source .env; set +a       # load it into this terminal

## Commands

| Command | What it does |
|---------|--------------|
| `vt run --execute` | Runs every stage below in order |
| `vt scan --execute` | Checks the scope, scans, and writes `scan.json` |
| `vt enrich --run-dir scans/<run>` | Adds KEV, EPSS, and CVSS data and writes `enriched.json` |
| `vt score --run-dir scans/<run>` | Assigns the tiers and writes `scored.json` |
| `vt report --run-dir scans/<run>` | Writes `reports/<run>/report.html` |

Without `--execute`, `vt run` and `vt scan` are dry runs. Both accept `--target` (repeatable, and it
must be in scope), `--ports`, and `--scope`. Add `--help` to any command for its options.

Each stage reads the file the one before it wrote. If a data source was down, you can repeat a
later stage without scanning again.

| Exit code | Meaning |
|-----------|---------|
| 0 | Success (this does not prove the CVE lookup worked) |
| 1 | Something failed, such as no target responding |
| 2 | Refused or invalid input, such as a target that is not in scope |
| 3 | Finished, but some data was missing |

## Priority tiers

The first rule that matches decides the tier. An incomplete finding is ranked on the data it has, so
its real tier may be higher.

| Tier | Rule | Action |
|------|------|--------|
| PRI-1 | Listed in the CISA Known Exploited Vulnerabilities (KEV) catalog | Fix now |
| PRI-2 | EPSS of 0.10 or higher (a 10% chance of exploitation in the next 30 days) | Fix soon |
| PRI-3 | CVSS of 9.0 or higher | Prioritize |
| PRI-4 | CVSS of 7.0 or higher | Plan |
| PRI-5 | Everything else | Monitor |

These cut-offs are starting points and not an industry standard. You can change them in the
`[scoring]` table of `scope.toml`. Changes apply to new scans only.

## Limitations

Read these before acting on a report.

- **Zero findings does not prove a system is clean.** Nmap's `vulners` script looks up CVEs on
  vulners.com. If that site cannot be reached, the script stops without an error, and the report
  says no vulnerabilities were found. The same happens when every port is filtered or Nmap cannot
  identify a version. A failed lookup can also affect one service while others show
  findings. Check `scans/<run>/scan.xml` for open ports with a product and version, and scan again if
  vulners.com may have been unavailable.
- **Some findings will be false positives.** CVEs are matched by version number. Ubuntu and other
  distributions often patch a flaw without changing the version Nmap sees. On the host, check
  the changelog of the version that is installed:

      apt changelog "openssh-server=$(dpkg-query -W -f='${Version}' openssh-server)" | grep CVE-2024-6387

  Name the version as shown. Without it, `apt` can show the changelog of a newer version that is not
  installed yet. Read the matching entry to confirm it is a fix. No match does not settle it either way.
- **Only CVEs known to `vulners` are found.** `vt` does not test for misconfigurations or weak passwords.
- **Some targets may be missed.** The report header shows how many hosts responded. Compare it with
  the number you expected, because a host that did not respond was not checked.

## Troubleshooting

| What you see | What to do |
|--------------|------------|
| `no target responded` | Check the address with `ping`. Under WSL's mirrored networking, Nmap may report 127.0.0.1 as down, show its ports as filtered, or show Windows services. |
| WSL cannot reach a VMware virtual machine | Mirrored networking may not include VMware's NAT network. Switch the machine to bridged, and only on a network you control. |
| `vt` is quiet after "Scan saved" | It is looking up each CVE and shows no progress. Without an API key, allow about 6 seconds per CVE. |
| `authorization expired` | Renew the approval, then update `expires` in `scope.toml`. |
| A warning about a kernel running over TCP | It comes from the Jupyter kernel that builds the report on your own computer. |

## What leaves your computer

| Sent to | What is sent |
|---------|--------------|
| vulners.com (by Nmap) | The names and versions of the software Nmap detects |
| Your DNS server (by Nmap) | Target hostnames and the addresses of hosts that respond |
| FIRST and NVD | CVE IDs, plus your API key to NVD if you set one |
| CISA | Nothing about your systems; `vt` downloads the whole KEV catalog |

Results stay on your computer. `scans/`, `reports/`, `.cache/`, `scope.toml`, and `.env` are all
ignored by git. Files you save under other names are not. [SECURITY.md](SECURITY.md) covers how to handle them.

## Development

    pip install -e ".[dev]"
    python -m pytest
    ruff check src tests tools demo

The tests run offline. After editing `tools/build_report_template.py`, run it to rebuild the
report notebook.

| Path | Purpose |
|------|---------|
| `src/vulntriage/scope.py` | Loads the scope file and refuses unauthorized targets |
| `src/vulntriage/scanner.py` | Runs Nmap and parses its output |
| `src/vulntriage/enrich.py` | Looks up KEV, EPSS, and CVSS, with caching and retries |
| `src/vulntriage/score.py` | Assigns PRI-1 to PRI-5 |
| `src/vulntriage/report.py`, `report_data.py` | Build the HTML report from a notebook |
| `src/vulntriage/cli.py` | The `vt` command |
| `docs/` | The design and the decisions log |

## About this project

I built `vulntriage` for CYB 333 (Security Automation) with help from Claude, an AI assistant.
Claude drafted the design and plan, wrote some modules, and guided me through others. I ran the
tests and made every commit. A separate Claude agent reviewed most pull requests before I merged them.

## Data sources

Vulnerability data comes from [NVD](https://nvd.nist.gov/), [FIRST EPSS](https://www.first.org/epss/),
the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and
[Vulners](https://vulners.com/).

This product uses the NVD API but is not endorsed or certified by the NVD.
