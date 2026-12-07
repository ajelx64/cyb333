<!-- file: docs/decisions.md -->
# Design decisions and dependencies

Each entry records what was decided and why. Added as decisions are made.

| # | Decision | Reason |
|---|----------|--------|
| D1 | Network scan only (Nmap + vulners), no file import | The requirement is to scan local or remote targets; one input path keeps the tool small. |
| D2 | One HTML report built by a notebook (papermill + nbconvert) | Keeps the Python-and-Jupyter approach from the proposal and produces a single file to share. |
| D3 | One tiered report (BLUF, executive summary, risk overview, technical findings, audit appendix) | Serves business owners, security leads, analysts, and auditors from one run. |
| D4 | pip/pipx package with the command `vt` | Lightweight and uses the host network directly; Docker complicates scanning on Windows/WSL. `vt` clashes with VirusTotal's CLI and is a one-line rename in pyproject.toml. |
| D5 | Build in `cyb333/project` and make the `cyb333` course repository public | The instructor can follow progress commit by commit in the repository already used for the course. Secrets are checked across the full history before every push. The project can be split off to its own `vulntriage` repository at v1.0 with `git subtree split --prefix=project`. |
| D6 | CLI pipeline with the notebook as the report engine | Testable modules plus the notebook report; a notebook-only design is hard to test. |
| D7 | Scope file with authorization and expiry, allowlist, /24 cap, dry run by default | A public tool that scans remote hosts must enforce authorization in code. |
| D8 | PRI-1 (KEV) to PRI-5 tiers | Orders by "exploited now", then "likely exploited", then severity. Thresholds are starting points, not standards. |
| D9 | Report template lives inside the package | A pipx install only ships files inside the package. |
| D10 | Parse Nmap XML with the standard library, not defusedxml | The XML is Nmap's own output file, and Python 3.12's bundled expat does not fetch external entities and limits entity expansion (billion laughs). defusedxml would add a dependency for no added protection here. Revisit if vt ever imports XML from other sources. |
| D11 | ruff rule set pinned in pyproject.toml | ruff 0.16 widened its default rules; pinning keeps lint results the same on every machine. |
| D12 | Stage documents are created as 0600, not tightened after writing | Writing first and calling chmod afterward leaves a moment where another local user can read a file that lists hosts and their weaknesses. `os.open` with mode 0600 closes that window; `fchmod` covers a file that already existed with looser permissions. |
| D13 | Accept that a failed `vulners` lookup looks like a clean result (review blocker waived by AJ, Dec 6) | Nmap's `vulners` script stops without an error when vulners.com cannot be reached, so `vt` reports zero findings. A review flagged this as blocking PR F. It was accepted as a known limitation for the course deadline and is documented in the README. A later version should report how many services were checked and treat a missing lookup as a data gap. |
| D14 | A scan in which no host responds is a failure, not an empty result | Nmap exits 0 even when every target is down, so an unreachable host produced a report that looked clean. `vt` now exits 1 and writes no report. |
| D15 | No time limit on scans | A full /24 at 100 packets per second can take more than 40 minutes, so a fixed limit could stop a valid scan. Ctrl+C stops one cleanly. |
| D16 | The report contains no scripts and sets a Content Security Policy | nbconvert's default page loads scripts from the internet, which would reveal that a confidential report had been opened. Service banners are chosen by the scanned host, so blocking scripts also backs up the HTML escaping. |

## Dependencies

| Package | Why it is needed | Alternative rejected |
|---------|------------------|----------------------|
| requests | HTTP calls to NVD, EPSS, and KEV with timeouts and sessions | urllib: more code for retries and headers |
| papermill | Runs the report notebook with the results file as a parameter | Running notebooks by hand: not automatable |
| nbconvert | Exports the executed notebook to HTML with code hidden | Hand-written HTML: drops the notebook approach |
| ipykernel | The kernel papermill executes the notebook in | None; required to run a notebook |
| matplotlib | Charts in the report | plotly: heavier, needs JavaScript in the output |
| pytest (dev) | Test runner | unittest: more boilerplate |
| ruff (dev) | Linting | flake8: slower, more plugins to manage |
| Nmap (system) | Network scanning with the vulners script | Writing a scanner: reinvents a mature tool |
