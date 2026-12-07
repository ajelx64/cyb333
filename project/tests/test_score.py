# file: tests/test_score.py
"""Tier boundaries, incomplete flags, sort order, host roll-up, and threshold overrides."""

import math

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


# --- Added after the PR D review: order inside a tier, kept flags, overrides, bad input ---


def test_same_tier_sorts_by_epss_then_cvss_then_host_port_cve():
    """Inside one tier: higher EPSS first, then higher CVSS, then host, port, and CVE for exact ties."""
    low = f(cve="LOW", epss=0.2, cvss=9.9)
    high = f(cve="HIGH", epss=0.9, cvss=1.0)
    mid_a = f(host="a", cve="MID", epss=0.5, cvss=8.0)  # the same CVE on two hosts: only host differs
    mid_b = f(host="b", cve="MID", epss=0.5, cvss=8.0)
    mid_cvss = f(cve="MID-CVSS", epss=0.5, cvss=9.5)
    for order in ([low, mid_b, high, mid_cvss, mid_a], [mid_a, mid_cvss, high, mid_b, low]):
        out = score_findings(list(order), T)
        assert [(x.cve, x.host) for x in out] == [
            ("HIGH", "h"), ("MID-CVSS", "h"), ("MID", "a"), ("MID", "b"), ("LOW", "h"),
        ]


def test_incomplete_flag_from_enrichment_survives_scoring():
    """A finding already flagged incomplete stays flagged, even when all three values are present."""
    [out] = score_findings([f(cvss=9.8, incomplete=True)], T)
    assert out.incomplete is True


def test_cvss_thresholds_override_changes_tiers():
    """Moving the CVSS cut-offs moves findings between PRI-3, PRI-4, and PRI-5."""
    t = Thresholds.from_mapping({"critical_cvss": 8.0, "high_cvss": 5.0})
    assert [tier_for(f(cvss=c), t) for c in (8.0, 7.9, 5.0, 4.9)] == ["PRI-3", "PRI-4", "PRI-4", "PRI-5"]


@pytest.mark.parametrize(
    "scoring",
    [
        {"epss_threshold": -0.1},
        {"epss_threshold": 1.5},
        {"epss_threshold": True},
        {"epss_threshold": "0.1"},
        {"epss_threshold": math.nan},
        {"critical_cvss": 11},
        {"high_cvss": math.inf},
        {"high_cvss": 9.5, "critical_cvss": 9.0},
        5,
    ],
)
def test_invalid_thresholds_refused(scoring):
    """Out-of-range, non-numeric, or contradictory cut-offs are refused instead of skewing tiers."""
    with pytest.raises(ValueError):
        Thresholds.from_mapping(scoring)


def test_nan_scores_are_unknown():
    """A NaN EPSS or CVSS counts as unknown: it never sets a tier, and it flags the finding incomplete."""
    [out] = score_findings([f(epss=math.nan, cvss=9.8)], T)
    assert (out.tier, out.incomplete) == ("PRI-3", True)
    [out] = score_findings([f(cvss=math.nan)], T)
    assert (out.tier, out.incomplete) == ("PRI-5", True)


def test_only_a_true_kev_is_pri_1():
    """KEV must be exactly True; any other value, such as the string "false", is not proof of exploitation."""
    assert tier_for(f(kev="false"), T) == "PRI-5"
