# vulntriage: Design Spec

Date: 2026-11-28
Status: Approved design; implementation plan written
Repository: `project/` in the public course repository `ajelx64/cyb333`, so the instructor can follow
progress commit by commit. It can be split off to its own `vulntriage` repository at v1.0.

## 1. Purpose

`vulntriage` scans authorized hosts for known vulnerabilities and ranks every finding by real-world
risk instead of severity alone. It answers three questions in order: is this vulnerability being
exploited in the wild, is it likely to be, and how bad would it be. The output is one self-contained
HTML report that a business owner, a security lead, a security analyst, and an auditor can each read
to the depth they need.

## 2. Requirements

| ID | Requirement |
|----|-------------|
| R1 | Scan local or remote targets over the network with Nmap and the `vulners` script. No file import. |
| R2 | Refuse any target not authorized in a scope file, enforced in code. |
| R3 | Enrich each CVE with NVD (CVSS), FIRST EPSS, and CISA KEV data. |
| R4 | Rank findings into five tiers, PRI-1 (highest) to PRI-5 (lowest). |
| R5 | Produce one tiered HTML report with a BLUF box, built from a Jupyter notebook. |
| R6 | Install as a lightweight pip/pipx package with the command `vt`. Nmap is the only system prerequisite. |
| R7 | Keep secrets and real scan data out of git from the first commit. |
| R8 | Document every dependency and design decision with its reasoning. |

## 3. Architecture

A command-line pipeline whose report stage runs a template notebook.

```
vt scan    -> scans/<run>/scan.json       (scope check, Nmap, XML parse)
vt enrich  -> scans/<run>/enriched.json   (NVD, EPSS, KEV, cached)
vt score   -> scans/<run>/scored.json     (PRI-1..PRI-5)
vt report  -> reports/<run>/report.html   (papermill + nbconvert, code hidden)
vt run     -> all four stages in order
```

Each stage reads and writes JSON, so any stage reruns alone. A report can be rebuilt offline without
rescanning or calling the APIs.

### File layout

```
project/
  pyproject.toml                 # package "vulntriage", console script "vt"
  src/vulntriage/
    cli.py                       # argparse subcommands: scan, enrich, score, report, run
    models.py                    # Finding dataclass shared by every stage
    scope.py                     # load and enforce scope.toml
    scanner.py                   # run Nmap, parse XML with the standard library
    enrich.py                    # NVD, EPSS, KEV lookups with on-disk cache
    score.py                     # PRI-1..PRI-5 rules
    report.py                    # papermill execution and nbconvert export
  notebooks/report_template.ipynb
  tests/                         # pytest, fixtures, mocked HTTP, no network
  examples/scope.example.toml
  docs/decisions.md              # decision and dependency log
  docs/design/                   # this spec
  .env.example  .gitignore  README.md  SECURITY.md
```

### Dependencies

Standard library for Nmap execution (`subprocess`), XML parsing (`xml.etree.ElementTree`), and the
scope file (`tomllib`). Third-party: `requests` (HTTP), `papermill` (run the notebook with
parameters), `nbconvert` and `ipykernel` (export and execute the notebook), `matplotlib` (charts).
Development only: `pytest`, `ruff`. Python 3.12 (the `cyb333` environment). Each dependency and its
reason is recorded in `docs/decisions.md`.

## 4. Scope enforcement and safety

`scope.toml` is never committed. `examples/scope.example.toml` is the tracked template.

```toml
[authorization]
owner = "Lab network owner"
approved_by = "Name"
reference = "Written approval or ticket ID"
expires = 2026-12-31

[targets]
hosts = ["127.0.0.1", "192.168.56.10"]
networks = ["192.168.56.0/28"]
```

Rules enforced before any packet is sent:

1. All four authorization fields must be present, and `expires` must not be in the past.
2. Each target must be listed in `hosts` or fall inside a listed network. Hostnames must be listed by
   name; they are not matched by resolved address.
3. Any listed network larger than /24 is refused.
4. `vt scan` is a dry run by default. It prints the scope decision and the exact Nmap command.
   `--execute` performs the scan.

Scan profile: `nmap -sT -sV -T3 --max-rate 100 --script vulners -oX <file>`. `-T3` is Nmap's
default timing; `--max-rate 100` caps probes per second so a remote scan stays gentle. No root is
required. No exploit scripts, OS fingerprinting, or UDP scanning.

## 5. Secrets and sensitive output

- `NVD_API_KEY` is optional, read from the environment, documented in `.env.example`, and never
  logged or written to any output.
- `.gitignore` covers `scope.toml`, `.env`, `scans/`, `reports/`, and `.cache/` from the first commit.
- Scan and report files are written with mode `0600`.
- `SECURITY.md` states responsible-use and legal terms.
- The course repository is public, so every push is preceded by a secrets check across the full
  history. At v1.0 the project can be split off with `git subtree split --prefix=project`.

## 6. Enrichment

| Source | Question answered | Fetch pattern | Cache lifetime |
|--------|-------------------|---------------|----------------|
| NVD API 2.0 | Severity (CVSS score and vector) | One CVE per request, paced to the rate limit | 7 days |
| FIRST EPSS API | Likelihood of exploitation (probability, percentile) | Batched, many CVEs per request | 1 day |
| CISA KEV feed | Exploited in the wild, plus CISA due date | Full catalog once, then local lookup | 1 day |

Every HTTP call has a timeout and three retries with backoff. A source that still fails marks its
fields `unknown`. The finding is kept, flagged incomplete, and listed in the audit appendix with the
source's fetch time and cache age. Duplicate findings (same host, port, and CVE) are merged.

## 7. Scoring

| Tier | Rule | Label |
|------|------|-------|
| PRI-1 | On the CISA KEV catalog | Fix now |
| PRI-2 | EPSS >= 0.10 | Fix soon |
| PRI-3 | CVSS >= 9.0 | Prioritize |
| PRI-4 | CVSS >= 7.0 | Plan |
| PRI-5 | Everything else | Monitor |

Rules apply top to bottom; the first match wins. Thresholds can be overridden in an optional
`[scoring]` table in `scope.toml` (`epss_threshold`, `critical_cvss`, `high_cvss`); the defaults above
are starting points rather than industry standards. A finding missing data is tiered on the data
it has and flagged incomplete. Within a tier, findings sort by EPSS descending, then CVSS descending.
Each host takes its worst tier.

## 8. Report

One self-contained HTML file. Charts are embedded, code cells are hidden, and print styling breaks
pages between sections.

- Header: title, scope name, scan window, generation time, tool version, and a "CONFIDENTIAL: contains
  vulnerability details" marking.
- BLUF box (top): an auto-generated headline, counts per tier, the single most urgent finding with its
  fix, a data-gap warning only when one exists, and the recommended next action.
- Executive summary (business owners, stakeholders): systems needing action with their worst tier, and
  a bar chart of findings per tier.
- Risk overview (security leadership): CVSS versus EPSS chart with KEV findings highlighted, and the top
  ten prioritized fixes.
- Technical findings (security team): every finding grouped by host, with port, service and version,
  CVE linked to NVD, CVSS, EPSS, KEV status, tier, and CISA due date where present.
- Audit appendix (auditors): authorization fields, target list, exact Nmap command and version, scan
  start and end, per-source fetch time and cache age, tier thresholds, failed lookups, tool version and
  git commit.

## 9. Error handling

| Exit code | Meaning | Examples |
|-----------|---------|----------|
| 0 | Success | Report written |
| 1 | Runtime failure | Nmap missing (message gives install steps), scan failed, notebook cell failed (message names the cell) |
| 2 | Refused or invalid input | Target out of scope, expired authorization, network larger than /24, malformed scope file |
| 3 | Completed with data gaps | A source was unavailable; affected fields are `unknown` and flagged in the BLUF |

No raw tracebacks reach the user.

## 10. Testing

pytest with no network access. Coverage targets the risky logic:

- Scope: allowed, refused, expired, /24 cap, hostname handling.
- Parser: fixture Nmap XML containing `vulners` output.
- Scoring: exact boundary values for every tier.
- Enrichment: mocked responses, including failures that must produce `unknown`.
- Report: a smoke test that builds the HTML from fixture data.

`ruff` for linting.

## 11. Collaboration model

AJ drives development and Claude runs reviews.

| Piece | Owner |
|-------|-------|
| `scope.py`, `scanner.py`, `score.py` | AJ driven dev |
| `enrich.py` | AJ driven dev |
| Report notebook, HTML styling, packaging | AJ driven dev |
| Tests and documentation | Shared |

Work happens on `feature/project` with one pull request per stage: write, test, review, merge.

## 12. Cut order if the schedule slips

1. The CVSS versus EPSS chart.
2. CISA due dates in the technical table.

The BLUF, the five tiers, scope enforcement, and the audit appendix are never cut.

## 13. Known constraints

- The command `vt` matches VirusTotal's official CLI. Installing both shadows one. The README states
  this; renaming is a one-line change in `pyproject.toml`.
- Version detection from banners is approximate, so CVE matches from `vulners` can include false
  positives. The report's methodology section says so.
- Under WSL mirrored networking, closed ports on `127.0.0.1` appear filtered and Windows services are
  visible. Documented in the README.
