# file: src/vulntriage/cli.py
"""Command-line entry point: vt scan | enrich | score | report | run.

Exit codes: 0 success, 1 runtime failure, 2 refused or invalid input, 3 completed with data
gaps. Every known failure prints one line to stderr instead of a traceback.
Depends on: every other vulntriage module.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .enrich import Cache, Http, enrich
from .models import load_doc, save_doc
from .report import ReportError, build_report
from .scanner import ScanError, build_command, host_counts, nmap_version, parse_nmap_xml, run_scan
from .scope import ScopeError, check_target, load_scope
from .score import Thresholds, score_findings

OK, FAIL, REFUSED, GAPS = 0, 1, 2, 3


def _now() -> str:
    """Return the current UTC time in ISO 8601."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tool_commit() -> str:
    """Return the short git commit of the installed source, or '' outside a checkout."""
    try:
        out = subprocess.run(["git", "-C", str(Path(__file__).parent), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def cmd_scan(args) -> tuple[int, Path | None]:
    """Check scope, then print the plan (dry run) or run Nmap and save scan.json."""
    # Step 1: scope check before anything else
    scope = load_scope(Path(args.scope))
    # Same cleanup as check_target, so Nmap gets exactly the name that was approved.
    targets = [t.strip().lower() for t in args.target or scope.targets()]
    for target in targets:
        check_target(scope, target)
    run_dir = Path(args.out_dir) / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    xml_path = run_dir / "scan.xml"
    command = build_command(targets, xml_path, args.ports)
    auth = {k: str(v) for k, v in scope.authorization.items()}  # dates become ISO strings for JSON
    print(f"Scope OK: {len(targets)} target(s), approved by {auth['approved_by']} "
          f"(ref {auth['reference']}), expires {auth['expires']}.")
    print("Command: " + " ".join(command))
    if not args.execute:
        print("Dry run: nothing scanned. Add --execute to run this scan.")
        return OK, None
    # Step 2: run Nmap and save the parsed findings
    version = nmap_version()
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)
    start = _now()
    run_scan(command)
    end = _now()
    os.chmod(xml_path, 0o600)
    xml_text = xml_path.read_text(encoding="utf-8")
    up, total = host_counts(xml_text)
    findings = parse_nmap_xml(xml_text)
    meta = {"tool_version": __version__, "tool_commit": _tool_commit(), "authorization": auth,
            "targets": targets, "scoring": scope.scoring, "nmap_command": " ".join(command),
            "nmap_version": version, "scan_start": start, "scan_end": end,
            "hosts_responded": f"{up} of {total}"}
    save_doc(run_dir / "scan.json", meta, findings)
    print(f"{up} of {total} host(s) responded.")
    print(f"Scan saved: {run_dir / 'scan.json'} ({len(findings)} finding(s))")
    return OK, run_dir


def cmd_enrich(run_dir: Path, cache_dir: Path) -> int:
    """Enrich scan.json into enriched.json; exit 3 when any data is missing."""
    meta, findings = load_doc(run_dir / "scan.json")
    findings, status = enrich(findings, Cache(cache_dir), Http(), nvd_key=os.environ.get("NVD_API_KEY"))
    meta["sources"] = status
    meta["enriched_at"] = _now()
    save_doc(run_dir / "enriched.json", meta, findings)
    gaps = any(f.incomplete for f in findings) or not all(s["ok"] for s in status.values())
    note = " with data gaps (see the report appendix)." if gaps else "."
    print(f"Enriched {len(findings)} finding(s){note}")
    return GAPS if gaps else OK


def cmd_score(run_dir: Path) -> int:
    """Score enriched.json into scored.json using any [scoring] overrides from the scope."""
    meta, findings = load_doc(run_dir / "enriched.json")
    thresholds = Thresholds.from_mapping(meta.get("scoring"))
    scored = score_findings(findings, thresholds)
    meta["thresholds"] = asdict(thresholds)
    save_doc(run_dir / "scored.json", meta, scored)
    print(f"Scored {len(scored)} finding(s): {run_dir / 'scored.json'}")
    return OK

def cmd_report(run_dir: Path, report_dir: Path) -> int:
    """Build reports/<run>/report.html from scored.json."""
    scored = run_dir / "scored.json"
    if not scored.exists():
        raise FileNotFoundError(2, "missing", str(scored))
    html = build_report(scored, report_dir / run_dir.name)
    print(f"Report: {html}")
    return OK


def cmd_run(args) -> int:
    """Run every stage; without --execute this stops after the dry-run scan."""
    code, run_dir = cmd_scan(args)
    if run_dir is None:
        return code
    enrich_code = cmd_enrich(run_dir, Path(args.cache_dir))
    cmd_score(run_dir)
    cmd_report(run_dir, Path(args.report_dir))
    return GAPS if enrich_code == GAPS else OK


def build_parser() -> argparse.ArgumentParser:
    """Define the vt command and its subcommands."""
    parser = argparse.ArgumentParser(
        prog="vt", description="Scan authorized hosts and rank vulnerabilities by real-world risk."
    )
    parser.add_argument("--version", action="version", version=f"vt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def scan_args(p):
        """Options shared by scan and run."""
        p.add_argument("--scope", default="scope.toml", help="scope file (default: scope.toml)")
        p.add_argument("--target", action="append", help="target to scan; repeatable; must be in scope")
        p.add_argument("--ports", help="Nmap port list, e.g. 22,80,443 or 1-1024 (default: Nmap top 1000)")
        p.add_argument("--out-dir", default="scans", help="where run folders are created")
        p.add_argument("--execute", action="store_true", help="actually scan (default is a dry run)")

    p = sub.add_parser("scan", help="check scope and scan with Nmap")
    scan_args(p)
    p.set_defaults(handler=lambda a: cmd_scan(a)[0])

    p = sub.add_parser("enrich", help="add NVD, EPSS, and KEV data")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--cache-dir", default=".cache")
    p.set_defaults(handler=lambda a: cmd_enrich(Path(a.run_dir), Path(a.cache_dir)))

    p = sub.add_parser("score", help="assign PRI-1 to PRI-5")
    p.add_argument("--run-dir", required=True)
    p.set_defaults(handler=lambda a: cmd_score(Path(a.run_dir)))

    p = sub.add_parser("report", help="build the HTML report")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--report-dir", default="reports")
    p.set_defaults(handler=lambda a: cmd_report(Path(a.run_dir), Path(a.report_dir)))

    p = sub.add_parser("run", help="scan, enrich, score, and report in one go")
    scan_args(p)
    p.add_argument("--cache-dir", default=".cache")
    p.add_argument("--report-dir", default="reports")
    p.set_defaults(handler=cmd_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the handler, and map known failures to exit codes."""
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except ScopeError as exc:
        print(f"vt: refused: {exc}", file=sys.stderr)
        return REFUSED
    except FileNotFoundError as exc:
        print(f"vt: missing input: {exc.filename}. Run the earlier stage first.", file=sys.stderr)
        return REFUSED
    except (ScanError, ReportError) as exc:
        print(f"vt: {exc}", file=sys.stderr)
        return FAIL
    except KeyboardInterrupt:
        print("vt: stopped by Ctrl+C", file=sys.stderr)
        return FAIL
    except Exception as exc:  # last resort: one line instead of a traceback
        print(f"vt: unexpected error: {exc}", file=sys.stderr)
        return FAIL
