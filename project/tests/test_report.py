# file: tests/test_report.py
"""End-to-end report build: papermill executes the template and nbconvert hides the code."""

import pytest

from vulntriage.models import Finding, save_doc

pytest.importorskip("papermill")


def test_report_builds_code_free_html(tmp_path):
    """The HTML has every report section and no code from the notebook."""
    from vulntriage.report import build_report

    findings = [
        Finding(host="10.0.0.5", port=80, cve="CVE-2021-41773", product="Apache httpd", version="2.4.49",
                kev=True, kev_due_date="2021-11-17", epss=0.94, cvss=7.5, tier="PRI-1"),
    ]
    meta = {
        "tool_version": "0.1.0", "authorization": {"owner": "Lab", "approved_by": "AJ", "reference": "T-1",
        "expires": "2026-12-31"}, "targets": ["10.0.0.5"], "nmap_command": "nmap -sT", "nmap_version": "7.94",
        "scan_start": "2026-11-28T00:00:00Z", "scan_end": "2026-11-28T00:01:00Z",
        "sources": {"kev": {"ok": True}, "epss": {"ok": True}, "nvd": {"ok": True}},
        "thresholds": {"epss_threshold": 0.1, "critical_cvss": 9.0, "high_cvss": 7.0},
    }
    scored = save_doc(tmp_path / "run" / "scored.json", meta, findings)
    html = build_report(scored, tmp_path / "reports").read_text(encoding="utf-8")
    for section in ("BLUF", "Executive Summary", "Risk Overview", "Technical Findings", "Audit Appendix",
                    "CONFIDENTIAL"):
        assert section in html
    assert "load_doc(" not in html
    assert "<script" not in html.lower() and "cdnjs" not in html
    assert "Content-Security-Policy" in html
