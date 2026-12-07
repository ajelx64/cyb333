# file: tests/test_score.py
"""Tier boundaries, incomplete flags, sort order, host roll-up, and threshold overrides."""

import pytest

from vulntriage.models import Finding
from vulntriage.score import Thresholds, host_worst_tier, score_findings, tier_for

T = Thresholds()


def f(**overrides):
    """Build a fully known finding, then apply overrides."""
    base = {"host": "h", "port": 1, "cve": "CVE-2024-0001", "kev": False, "epss": 0.0, "cvss": 0.0}
    base.update(overrides)
    return Finding(**base)


@pytest.mark.parametrize(
    ("overrides", "tier"),
    [
        ({"kev": True, "cvss": 1.0}, "PRI-1"),
        ({"epss": 0.10}, "PRI-2"),
        ({"epss": 0.0999, "cvss": 9.0}, "PRI-3"),
        ({"cvss": 8.99}, "PRI-4"),
        ({"cvss": 7.0}, "PRI-4"),
        ({"cvss": 6.99}, "PRI-5"),
    ],
)
def test_tier_boundaries(overrides, tier):
    """Each threshold is inclusive and the first matching rule wins."""
    assert tier_for(f(**overrides), T) == tier


def test_missing_data_is_flagged_not_hidden():
    """Unknown KEV and EPSS still tier on CVSS and are flagged incomplete."""
    [out] = score_findings([f(kev=None, epss=None, cvss=9.8)], T)
    assert out.tier == "PRI-3"
    assert out.incomplete is True


def test_sort_order_and_host_rollup():
    """Findings sort most urgent first; each host takes its worst tier."""
    a = f(host="a", cve="A", cvss=7.5)
    b = f(host="b", cve="B", kev=True)
    c = f(host="a", cve="C", epss=0.5)
    out = score_findings([a, b, c], T)
    assert [x.cve for x in out] == ["B", "C", "A"]
    assert host_worst_tier(out) == {"b": "PRI-1", "a": "PRI-2"}


def test_thresholds_override_from_scope():
    """Known keys override defaults; unknown keys are ignored."""
    t = Thresholds.from_mapping({"epss_threshold": 0.5, "ignored": 1})
    assert t.epss_threshold == 0.5
    assert t.critical_cvss == 9.0
