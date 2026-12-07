# file: src/vulntriage/score.py
"""Assign PRI-1 (fix now) through PRI-5 (monitor): KEV first, then EPSS, then CVSS.

The order answers "is it exploited now?", then "is it likely to be?", then "how bad would it
be?". Called by cli.py and report_data.py. Depends on: models.Finding.
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from .models import Finding

LABELS = {"PRI-1": "Fix now", "PRI-2": "Fix soon", "PRI-3": "Prioritize", "PRI-4": "Plan", "PRI-5": "Monitor"}


@dataclass(frozen=True)
class Thresholds:
    """Tier cut-offs. The defaults are starting points, not industry standards."""

    epss_threshold: float = 0.10
    critical_cvss: float = 9.0
    high_cvss: float = 7.0

    @classmethod
    def from_mapping(cls, data: dict | None) -> Thresholds:
        """Build thresholds from a [scoring] table, keeping defaults for keys not given."""
        known = {f.name for f in fields(cls)}
        return cls(**{k: float(v) for k, v in (data or {}).items() if k in known})


def tier_for(f: Finding, t: Thresholds) -> str:
    """Return the first matching tier; rules run top to bottom."""
    if f.kev:
        return "PRI-1"
    if f.epss is not None and f.epss >= t.epss_threshold:
        return "PRI-2"
    if f.cvss is not None and f.cvss >= t.critical_cvss:
        return "PRI-3"
    if f.cvss is not None and f.cvss >= t.high_cvss:
        return "PRI-4"
    return "PRI-5"


def score_findings(findings: list[Finding], t: Thresholds) -> list[Finding]:
    """Tier every finding, flag missing data, and sort by tier, then EPSS, then CVSS."""
    for f in findings:
        f.tier = tier_for(f, t)
        f.incomplete = f.incomplete or f.kev is None or f.epss is None or f.cvss is None
    # "PRI-1" < "PRI-5" as strings, so a plain sort puts the most urgent tier first.
    return sorted(findings, key=lambda f: (f.tier, -(f.epss or 0.0), -(f.cvss or 0.0)))


def host_worst_tier(findings: list[Finding]) -> dict[str, str]:
    """Map each host to its most urgent tier."""
    worst: dict[str, str] = {}
    for f in findings:
        if f.tier and (f.host not in worst or f.tier < worst[f.host]):
            worst[f.host] = f.tier
    return worst
