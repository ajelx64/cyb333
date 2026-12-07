# file: src/vulntriage/report_data.py
"""Turn scored findings into report sections as tested, pure functions.

The notebook template only lays these out and draws charts. Every value from a scan is
untrusted (a host chooses its own service banner), so all of it is HTML-escaped here.
Called by the report template notebook. Depends on: models, score.
"""

from __future__ import annotations

import html as _html
from collections import Counter

from .models import Finding
from .score import LABELS, host_worst_tier

TIERS = list(LABELS)
NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"

STYLE = """<style>
.vt-banner{background:#7a1f1f;color:#fff;padding:6px 10px;font-weight:bold;letter-spacing:.5px}
.vt-bluf{border:3px solid #7a1f1f;background:#fff4f4;padding:10px 16px;margin:16px 0}
.vt-bluf li{margin:4px 0}
table.vt{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}
table.vt th,table.vt td{border:1px solid #ccc;padding:4px 6px;text-align:left !important;vertical-align:top}
tr.PRI-1{background:#f8d0d0} tr.PRI-2{background:#fde2c4} tr.PRI-3{background:#fff3c4}
@media print{h2{page-break-before:always} .vt-banner,tr.PRI-1,tr.PRI-2,tr.PRI-3{print-color-adjust:exact}}
</style>"""


def _e(value) -> str:
    """Escape any value for HTML; None becomes an empty string."""
    return _html.escape("" if value is None else str(value))


def _table(headers: list[str], rows: list[list[str]], row_classes: list[str] | None = None) -> str:
    """Render a table from cells that are already escaped."""
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = ""
    for i, row in enumerate(rows):
        cls = f' class="{row_classes[i]}"' if row_classes else ""
        body += f"<tr{cls}>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
    return f'<table class="vt"><tr>{head}</tr>{body}</table>'


def tier_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings per tier, including tiers with none."""
    counts = Counter(f.tier for f in findings)
    return {t: counts.get(t, 0) for t in TIERS}


def top_fixes(findings: list[Finding], n: int = 10) -> list[Finding]:
    """Return the n most urgent findings; scored findings are already sorted."""
    return findings[:n]


def _next_action(counts: dict[str, int]) -> str:
    """Return the single recommended next step for the most urgent tier present."""
    if counts["PRI-1"]:
        return "Next action: patch or isolate the PRI-1 systems now, then schedule PRI-2 fixes."
    if counts["PRI-2"] or counts["PRI-3"]:
        return "Next action: schedule fixes for PRI-2 and PRI-3 findings in this patch cycle."
    return "Next action: keep the normal patch cadence and rescan after changes."


def bluf(findings: list[Finding], meta: dict) -> list[str]:
    """Return three to five plain-language lines for the top of the report."""
    # Step 1: headline
    counts = tier_counts(findings)
    hosts = host_worst_tier(findings)
    exploited = sorted(h for h, t in hosts.items() if t == "PRI-1")
    if exploited:
        lines = [(f"{len(exploited)} system(s) have vulnerabilities being actively exploited (PRI-1). "
                  f"Fix now: {', '.join(exploited)}.")]
    elif findings:
        worst = min(hosts.values())
        lines = [f"No actively exploited vulnerabilities were found. The most urgent tier is {worst} "
                 f"({LABELS[worst]})."]
    else:
        return ["No vulnerabilities with known CVEs were found on the scanned targets.",
                _next_action(counts)]
    # Step 2: counts and the single most urgent finding
    lines.append("Findings by tier: " + ", ".join(f"{t} {n}" for t, n in counts.items()) + ".")
    top = findings[0]
    lines.append(f"Most urgent: {top.cve} on {top.host}:{top.port} ({top.product} {top.version}). "
                 f"Update or patch this service.")
    # Step 3: data gaps, only when present
    failed = sorted(name for name, s in meta.get("sources", {}).items() if not s.get("ok"))
    incomplete = sum(1 for f in findings if f.incomplete)
    if failed or incomplete:
        detail = f"; unavailable sources: {', '.join(failed)}" if failed else ""
        lines.append(f"Data gap: {incomplete} finding(s) are incomplete{detail}. See the audit appendix.")
    lines.append(_next_action(counts))
    return lines[:5]


def bluf_html(findings: list[Finding], meta: dict) -> str:
    """Render the BLUF box."""
    items = "".join(f"<li>{_e(line)}</li>" for line in bluf(findings, meta))
    return f'<div class="vt-bluf"><strong>BLUF (bottom line up front)</strong><ul>{items}</ul></div>'


def header_html(meta: dict) -> str:
    """Render the confidentiality banner and the report header table."""
    auth = meta.get("authorization", {})
    rows = [
        ["Authorization reference", _e(auth.get("reference"))],
        ["Scope owner", _e(auth.get("owner"))],
        ["Scan window", f"{_e(meta.get('scan_start'))} to {_e(meta.get('scan_end'))}"],
        ["Report generated", _e(meta.get("report_generated"))],
        ["Targets", _e(", ".join(meta.get("targets", [])))],
        ["Hosts that responded", _e(meta.get("hosts_responded"))],
        ["Tool version", _e(meta.get("tool_version"))],
    ]
    return ('<div class="vt-banner">CONFIDENTIAL: contains vulnerability details</div>'
            "<h1>Vulnerability Triage Report</h1>" + _table(["Field", "Value"], rows))


def systems_html(findings: list[Finding]) -> str:
    """Render each system with its most urgent tier, most urgent first."""
    worst = sorted(host_worst_tier(findings).items(), key=lambda kv: (kv[1], kv[0]))
    rows = [[_e(h), _e(t), _e(LABELS[t])] for h, t in worst]
    return _table(["System", "Most urgent tier", "Action"], rows, [t for _, t in worst])


def findings_html(findings: list[Finding]) -> str:
    """Render findings as a table; every scan-derived value is escaped."""
    def yes_no(value):
        """Show unknown distinctly from no."""
        return "Unknown" if value is None else ("Yes" if value else "No")

    rows = [[
        _e(f.tier),
        _e(f"{f.host}:{f.port}/{f.protocol}"),
        _e(f"{f.service} {f.product} {f.version}".strip()),
        f'<a href="{NVD_DETAIL}{_e(f.cve)}">{_e(f.cve)}</a>',
        _e(f.cvss),
        _e("" if f.epss is None else f"{f.epss:.3f}"),
        _e(yes_no(f.kev)),
        _e(f.kev_due_date),
        _e("incomplete" if f.incomplete else ""),
    ] for f in findings]
    headers = ["Tier", "Host:port", "Service", "CVE", "CVSS", "EPSS", "KEV", "CISA due", "Data"]
    return _table(headers, rows, [f.tier or "" for f in findings])


def findings_by_host_html(findings: list[Finding]) -> str:
    """Render one findings table per host, hosts ordered by their worst tier."""
    worst = host_worst_tier(findings)
    parts = []
    for host in sorted(worst, key=lambda h: (worst[h], h)):
        parts.append(f"<h3>{_e(host)}</h3>" + findings_html([f for f in findings if f.host == host]))
    return "".join(parts) or "<p>No findings.</p>"


def appendix_html(meta: dict) -> str:
    """Render the audit appendix: everything needed to reproduce and verify the run."""
    auth = meta.get("authorization", {})
    sources = meta.get("sources", {})
    rows = [[_e(k), _e(auth.get(k))] for k in ("owner", "approved_by", "reference", "expires")]
    rows += [
        ["Targets", _e(", ".join(meta.get("targets", [])))],
        ["Nmap command", _e(meta.get("nmap_command"))],
        ["Nmap version", _e(meta.get("nmap_version"))],
        ["Scan start / end", f"{_e(meta.get('scan_start'))} / {_e(meta.get('scan_end'))}"],
        ["Enriched at", _e(meta.get("enriched_at"))],
        ["Thresholds", _e(meta.get("thresholds"))],
        ["Tool version / commit", f"{_e(meta.get('tool_version'))} / {_e(meta.get('tool_commit'))}"],
    ]
    rows += [[_e(f"Source: {name}"), _e(s)] for name, s in sources.items()]
    note = ("<p><em>Method note:</em> CVEs come from Nmap service version banners matched by the vulners "
            "script. Banners can be imprecise, so some matches may be false positives and should be "
            "verified on the host before remediation is closed.</p>")
    return _table(["Item", "Value"], rows) + note
