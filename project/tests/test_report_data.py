# file: tests/test_report_data.py
"""Report content: BLUF wording, tier counts, data-gap warnings, and HTML escaping."""

from vulntriage import report_data as rd
from vulntriage.models import Finding


def scored():
    """Return findings as score_findings would leave them, most urgent first."""
    return [
        Finding(host="10.0.0.5", port=80, cve="CVE-2021-41773", product="Apache httpd", version="2.4.49",
                kev=True, epss=0.94, cvss=7.5, tier="PRI-1"),
        Finding(host="10.0.0.6", port=22, cve="CVE-2023-38408", product="OpenSSH", version="7.4",
                kev=False, epss=None, cvss=9.8, tier="PRI-3", incomplete=True),
    ]


def test_tier_counts_include_zero_tiers():
    """Every tier appears, even with no findings."""
    assert rd.tier_counts(scored()) == {"PRI-1": 1, "PRI-2": 0, "PRI-3": 1, "PRI-4": 0, "PRI-5": 0}


def test_bluf_names_pri1_systems_and_most_urgent_finding():
    """The headline names actively exploited systems; the most urgent finding is spelled out."""
    lines = rd.bluf(scored(), {"sources": {"kev": {"ok": True}}})
    assert "1 system(s)" in lines[0] and "10.0.0.5" in lines[0]
    assert any("CVE-2021-41773 on 10.0.0.5:80" in line for line in lines)
    assert 3 <= len(lines) <= 5


def test_bluf_warns_about_data_gaps():
    """Incomplete findings and failed sources produce a data-gap line."""
    lines = rd.bluf(scored(), {"sources": {"nvd": {"ok": False}}})
    gap = next(line for line in lines if line.startswith("Data gap"))
    assert "1 finding(s)" in gap and "nvd" in gap


def test_untrusted_banner_text_is_escaped():
    """A malicious service banner cannot inject markup into the report."""
    evil = Finding(host="h", port=1, cve="CVE-2024-0001", product="<script>alert(1)</script>", tier="PRI-5")
    html = rd.findings_html([evil])
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_empty_scan_still_has_a_bluf():
    """No findings still yields a plain-language headline."""
    assert "No vulnerabilities" in rd.bluf([], {})[0]
