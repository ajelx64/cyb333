# file: src/vulntriage/score.py
"""Assign PRI-1 (fix now) through PRI-5 (monitor): KEV first, then EPSS, then CVSS.

The order answers "is it exploited now?", then "is it likely to be?", then "how bad would it
be?". Called by cli.py and report_data.py. Depends on: models.Finding.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, fields

from .models import Finding

LABELS = {"PRI-1": "Fix now", "PRI-2": "Fix soon", "PRI-3": "Prioritize", "PRI-4": "Plan", "PRI-5": "Monitor"}


@dataclass(frozen=True)
class Thresholds:
    """Tier cut-offs. The defaults are starting points, not industry standards."""

    epss_threshold: float = 0.10
    critical_cvss: float = 9.0
    high_cvss: float = 7.0

    def __post_init__(self) -> None:
        """Refuse cut-offs that would make a tier unreachable or put everything in one."""
        if not 0.0 <= self.epss_threshold <= 1.0:
            raise ValueError(f"epss_threshold must be between 0 and 1, got {self.epss_threshold}")
        for name in ("critical_cvss", "high_cvss"):
            if not 0.0 <= getattr(self, name) <= 10.0:
                raise ValueError(f"{name} must be between 0 and 10, got {getattr(self, name)}")
        if self.high_cvss > self.critical_cvss:
            raise ValueError("high_cvss cannot be above critical_cvss, or PRI-4 could never happen")

    @classmethod
    def from_mapping(cls, data: dict | None) -> Thresholds:
        """Build thresholds from a [scoring] table, keeping defaults for keys not given."""
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("[scoring] must be a table of numbers")
        names = {f.name for f in fields(cls)}
        values = {}
        for key, value in data.items():
            if key not in names:
                continue
            # bool is a subclass of int in Python, so True would otherwise pass as 1.
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"{key} must be a number, got {value!r}")
            values[key] = float(value)
        return cls(**values)


def known(value) -> bool:
    """Return True for a real number; None and NaN both mean the source did not give one."""
    return value is not None and math.isfinite(value)


def tier_for(f: Finding, t: Thresholds) -> str:
    """Return the first matching tier; rules run top to bottom."""
    if f.kev is True:
        return "PRI-1"
    if known(f.epss) and f.epss >= t.epss_threshold:
        return "PRI-2"
    if known(f.cvss) and f.cvss >= t.critical_cvss:
        return "PRI-3"
    if known(f.cvss) and f.cvss >= t.high_cvss:
        return "PRI-4"
    return "PRI-5"


def score_findings(findings: list[Finding], t: Thresholds) -> list[Finding]:
    """Tier every finding, flag missing data, and sort by tier, then EPSS, then CVSS."""
    for f in findings:
        f.tier = tier_for(f, t)
        f.incomplete = f.incomplete or f.kev is None or not known(f.epss) or not known(f.cvss)
    # "PRI-1" < "PRI-5" as strings, so a plain sort puts the most urgent tier first.
    # host, port, and CVE break exact ties, so the same scan always gives the same report order.
    return sorted(findings, key=lambda f: (
        f.tier,
        -(f.epss if known(f.epss) else 0.0),
        -(f.cvss if known(f.cvss) else 0.0),
        f.host,
        f.port,
        f.cve,
    ))


def host_worst_tier(findings: list[Finding]) -> dict[str, str]:
    """Map each host to its most urgent tier."""
    worst: dict[str, str] = {}
    for f in findings:
        if f.tier and (f.host not in worst or f.tier < worst[f.host]):
            worst[f.host] = f.tier
    return worst
