"""Build a SAMPLE report from the test-fixture findings, outside the repo, for a screenshot.

Nothing here scans a network or calls an API: the findings mirror tests/fixtures/nmap_vulners.xml
and the enrichment values used in the test suite. Output goes to the folder given as argv[1].
"""

import sys
from dataclasses import asdict
from pathlib import Path

from vulntriage.models import Finding, save_doc
from vulntriage.report import build_report
from vulntriage.scanner import build_command
from vulntriage.score import Thresholds, score_findings

out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/vt-demo")
target = "192.168.56.10"
findings = [
    Finding(host=target, hostname="lab-server.local", port=80, service="http", product="Apache httpd",
            version="2.4.49", cve="CVE-2021-41773", kev=True, kev_due_date="2021-11-17", epss=0.94, cvss=7.5),
    Finding(host=target, hostname="lab-server.local", port=22, service="ssh", product="OpenSSH",
            version="7.4", cve="CVE-2023-38408", kev=False, epss=None, cvss=9.8),
]
thresholds = Thresholds()
scored = score_findings(findings, thresholds)
meta = {
    "tool_version": "1.0.0",
    "tool_commit": "sample",
    "authorization": {"owner": "Lab owner (sample data)", "approved_by": "Aaron Jay Elamparo",
                      "reference": "SAMPLE DATA - not a live scan", "expires": "2026-12-31"},
    "targets": [target],
    "nmap_command": " ".join(build_command([target], out / "run" / "scan.xml")),
    "nmap_version": "sample (from test fixture)",
    "scan_start": "2026-12-06T00:00:00Z",
    "scan_end": "2026-12-06T00:01:00Z",
    "enriched_at": "2026-12-06T00:01:30Z",
    "sources": {"kev": {"ok": True}, "epss": {"ok": True}, "nvd": {"ok": True}},
    "thresholds": asdict(thresholds),
}
path = save_doc(out / "run" / "scored.json", meta, scored)
html = build_report(path, out / "reports")
print(f"report: {html}")
